//! Interface layer-3 addresses on NX-API REST (DME).
//!
//! An address of an interface in VRF `V` is an `ipv4Addr`/`ipv6Addr` under
//! `sys/ipv4/inst/dom-V/if-[ethX/Y]` (or `sys/ipv6/…`), keyed by its
//! `addr` (`192.0.2.1/24`); an IPv4 address's `type` is `primary` or
//! `secondary`. The interface's table is its `nwRtVrfMbr` relation, so an
//! address is always written where the interface currently routes.
//!
//! Every write reads first and changes only what differs, in one request per
//! operation. A switch port (layer 2) is refused rather than made routed, and
//! so is a secondary IPv4 address without a primary, or removing the primary
//! while secondaries remain, which NX-OS itself rejects.

#![allow(clippy::manual_async_fn)]

use crate::neutral::after;
use crate::operation::parse_interface;
use crate::routing::{attribute, children};
use crate::{Client, DriverError, Error, EthernetInterface};
use network_device::{
    Change, EnsureInterfaceAddress, Execute, GetInterfaceAddresses, InterfaceAddress, IpPrefix,
    RemoveInterfaceAddress, SetInterfaceAddresses,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::future::Future;
use std::net::IpAddr;

/// DME names of one address family.
#[derive(Clone, Copy)]
struct Family {
    entity: &'static str,
    domain: &'static str,
    interface: &'static str,
    address: &'static str,
}

const IPV4: Family = Family {
    entity: "ipv4",
    domain: "ipv4Dom",
    interface: "ipv4If",
    address: "ipv4Addr",
};
const IPV6: Family = Family {
    entity: "ipv6",
    domain: "ipv6Dom",
    interface: "ipv6If",
    address: "ipv6Addr",
};

const fn family_of(address: IpAddr) -> Family {
    match address {
        IpAddr::V4(_) => IPV4,
        IpAddr::V6(_) => IPV6,
    }
}

/// The DME key of an address.
fn key(address: InterfaceAddress) -> String {
    format!("{}/{}", address.address(), address.prefix_length())
}

fn address_attributes(address: InterfaceAddress) -> Value {
    if address.address().is_ipv4() {
        let role = if address.is_secondary() {
            "secondary"
        } else {
            "primary"
        };
        json!({"addr":key(address),"type":role})
    } else {
        json!({"addr":key(address)})
    }
}

/// Where the addresses of one interface live in one family.
struct Location {
    family: Family,
    vrf: String,
    interface: String,
}

impl Location {
    fn domain_path(&self) -> String {
        format!(
            "/api/mo/sys/{}/inst/dom-{}.json",
            self.family.entity, self.vrf
        )
    }

    fn interface_path(&self) -> String {
        format!(
            "/api/mo/sys/{}/inst/dom-{}/if-[{}].json?rsp-subtree=children",
            self.family.entity, self.vrf, self.interface
        )
    }

    /// One request changing the interface's addresses.
    fn payload(&self, addresses: Vec<Value>) -> Value {
        let address_class = self.family.address;
        json!({ (self.family.domain): {"attributes":{"name":self.vrf},"children":[
            { (self.family.interface): {"attributes":{"id":self.interface},"children":
                addresses.into_iter()
                    .map(|attributes| json!({ (address_class): {"attributes":attributes} }))
                    .collect::<Vec<_>>()
            }}
        ]}})
    }
}

fn parse_address(family: Family, object: &Value) -> Result<InterfaceAddress, Error> {
    let unexpected = || Error::Response("unexpected interface address");
    let prefix = attribute(object, "addr")
        .and_then(|text| text.parse::<IpPrefix>().ok())
        .ok_or_else(unexpected)?;
    let secondary = family.entity == "ipv4" && attribute(object, "type") == Some("secondary");
    if secondary {
        InterfaceAddress::new_secondary(prefix.address(), prefix.prefix_length())
    } else {
        InterfaceAddress::new(prefix.address(), prefix.prefix_length())
    }
    .map_err(|_| unexpected())
}

impl Client {
    /// Where the interface routes: the VRF name its addresses live in.
    async fn address_location(
        &self,
        interface: &EthernetInterface,
        family: Family,
    ) -> Result<Location, Error> {
        let table = self.interface_table(interface).await?;
        let vrf = table
            .strip_prefix("sys/inst-")
            .ok_or(Error::Response("unexpected VRF membership target"))?;
        Ok(Location {
            family,
            vrf: vrf.to_owned(),
            interface: interface.as_str().to_owned(),
        })
    }

    async fn read_addresses(&self, location: &Location) -> Result<Vec<InterfaceAddress>, Error> {
        let body = self
            .request(Method::GET, &location.interface_path(), None, true)
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing interface address data"))?;
        let mut addresses = Vec::new();
        for item in items {
            let interface = item
                .get(location.family.interface)
                .ok_or(Error::Response("unexpected interface address data"))?;
            for child in children(interface) {
                if let Some(object) = child.get(location.family.address) {
                    addresses.push(parse_address(location.family, object)?);
                }
            }
        }
        addresses.sort();
        Ok(addresses)
    }
}

impl Execute<EnsureInterfaceAddress> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureInterfaceAddress,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let wanted = operation.address;
            let location = self
                .address_location(&interface, family_of(wanted.address()))
                .await
                .map_err(DriverError::Request)?;
            let current = self
                .read_addresses(&location)
                .await
                .map_err(DriverError::Request)?;
            if current.contains(&wanted) {
                return Ok(Change::Unchanged);
            }
            self.require_routed(&interface)
                .await
                .map_err(DriverError::Request)?;
            let mut changes = Vec::new();
            for present in &current {
                let same_ip = present.address() == wanted.address();
                let replaced_primary = wanted.is_primary_ipv4() && present.is_primary_ipv4();
                // A changed prefix length is a different DME key.
                if (same_ip && present.prefix_length() != wanted.prefix_length())
                    || (!same_ip && replaced_primary)
                {
                    changes.push(json!({"addr":key(*present),"status":"deleted"}));
                }
            }
            let keeps_primary = current
                .iter()
                .any(|present| present.is_primary_ipv4() && present.address() != wanted.address());
            if wanted.is_secondary() && !keeps_primary {
                return Err(DriverError::Request(Error::Configuration(
                    "a secondary address needs a primary address on the interface",
                )));
            }
            changes.push(address_attributes(wanted));
            self.request(
                Method::POST,
                &location.domain_path(),
                Some(location.payload(changes)),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveInterfaceAddress> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveInterfaceAddress,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let location = self
                .address_location(&interface, family_of(operation.address))
                .await
                .map_err(DriverError::Request)?;
            let current = self
                .read_addresses(&location)
                .await
                .map_err(DriverError::Request)?;
            let Some(present) = current
                .iter()
                .find(|present| present.address() == operation.address)
            else {
                return Ok(Change::Unchanged);
            };
            if present.is_primary_ipv4() && current.iter().any(|other| other.is_secondary()) {
                return Err(DriverError::Request(Error::Configuration(
                    "the primary address cannot be removed while secondary addresses remain",
                )));
            }
            self.request(
                Method::POST,
                &location.domain_path(),
                Some(location.payload(vec![json!({"addr":key(*present),"status":"deleted"})])),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

/// The changes turning `current` into exactly `wanted`, for one family:
/// deletions of keys no longer wanted, then the wanted addresses that differ.
fn exact_changes(current: &[InterfaceAddress], wanted: &[InterfaceAddress]) -> Vec<Value> {
    let mut changes: Vec<Value> = current
        .iter()
        .filter(|present| !wanted.iter().any(|address| key(*address) == key(**present)))
        .map(|present| json!({"addr":key(*present),"status":"deleted"}))
        .collect();
    let mut additions: Vec<InterfaceAddress> = wanted
        .iter()
        .filter(|address| !current.contains(address))
        .copied()
        .collect();
    // The primary first: a secondary IPv4 address needs one.
    additions.sort_by_key(|address| address.is_secondary());
    changes.extend(additions.into_iter().map(address_attributes));
    changes
}

impl Execute<SetInterfaceAddresses> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: SetInterfaceAddresses,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let ipv4 = self
                .address_location(&interface, IPV4)
                .await
                .map_err(DriverError::Request)?;
            let ipv6 = Location {
                family: IPV6,
                vrf: ipv4.vrf.clone(),
                interface: ipv4.interface.clone(),
            };
            let mut requests = Vec::new();
            for location in [ipv4, ipv6] {
                let current = self
                    .read_addresses(&location)
                    .await
                    .map_err(DriverError::Request)?;
                let wanted: Vec<InterfaceAddress> = operation
                    .addresses
                    .iter()
                    .filter(|address| {
                        address.address().is_ipv4() == (location.family.entity == "ipv4")
                    })
                    .collect();
                let changes = exact_changes(&current, &wanted);
                if !changes.is_empty() {
                    requests.push((location, changes));
                }
            }
            if requests.is_empty() {
                return Ok(Change::Unchanged);
            }
            if !operation.addresses.is_empty() {
                self.require_routed(&interface)
                    .await
                    .map_err(DriverError::Request)?;
            }
            let mut writes = 0;
            for (location, changes) in requests {
                self.request(
                    Method::POST,
                    &location.domain_path(),
                    Some(location.payload(changes)),
                    true,
                )
                .await
                .map_err(|error| after(writes, error))?;
                writes += 1;
            }
            Ok(Change::from_writes(writes))
        }
    }
}

impl Execute<GetInterfaceAddresses> for Client {
    type Output = Vec<InterfaceAddress>;

    fn execute<'a>(
        &'a self,
        operation: GetInterfaceAddresses,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let ipv4 = self
                .address_location(&interface, IPV4)
                .await
                .map_err(DriverError::Request)?;
            let ipv6 = Location {
                family: IPV6,
                vrf: ipv4.vrf.clone(),
                interface: ipv4.interface.clone(),
            };
            let mut addresses = self
                .read_addresses(&ipv4)
                .await
                .map_err(DriverError::Request)?;
            addresses.extend(
                self.read_addresses(&ipv6)
                    .await
                    .map_err(DriverError::Request)?,
            );
            addresses.sort();
            Ok(addresses)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(family: Family) -> Location {
        Location {
            family,
            vrf: "blue".into(),
            interface: "eth1/10".into(),
        }
    }

    #[test]
    fn addresses_live_in_the_family_domain_of_the_interface_vrf() {
        let v4 = location(IPV4);
        assert_eq!(v4.domain_path(), "/api/mo/sys/ipv4/inst/dom-blue.json");
        assert_eq!(
            v4.interface_path(),
            "/api/mo/sys/ipv4/inst/dom-blue/if-[eth1/10].json?rsp-subtree=children"
        );
        let primary: InterfaceAddress = "192.0.2.1/24".parse().unwrap();
        assert_eq!(
            v4.payload(vec![address_attributes(primary)]),
            json!({"ipv4Dom":{"attributes":{"name":"blue"},"children":[
                {"ipv4If":{"attributes":{"id":"eth1/10"},"children":[
                    {"ipv4Addr":{"attributes":{"addr":"192.0.2.1/24","type":"primary"}}}]}}]}})
        );
        let v6: InterfaceAddress = "2001:db8::1/64".parse().unwrap();
        assert_eq!(address_attributes(v6), json!({"addr":"2001:db8::1/64"}));
        assert_eq!(
            location(IPV6).domain_path(),
            "/api/mo/sys/ipv6/inst/dom-blue.json"
        );
    }

    #[test]
    fn exact_changes_delete_the_rest_and_add_the_primary_first() {
        let a = |text: &str| text.parse::<InterfaceAddress>().unwrap();
        let current = [a("192.0.2.1/24"), a("198.51.100.1/24 secondary")];
        let wanted = [a("203.0.113.1/24 secondary"), a("192.0.2.1/25")];
        assert_eq!(
            exact_changes(&current, &wanted),
            vec![
                json!({"addr":"192.0.2.1/24","status":"deleted"}),
                json!({"addr":"198.51.100.1/24","status":"deleted"}),
                json!({"addr":"192.0.2.1/25","type":"primary"}),
                json!({"addr":"203.0.113.1/24","type":"secondary"}),
            ]
        );
        assert!(exact_changes(&current, &current).is_empty());
        // A changed role keeps the key and rewrites the address.
        assert_eq!(
            exact_changes(&[a("192.0.2.1/24 secondary")], &[a("192.0.2.1/24")]),
            vec![json!({"addr":"192.0.2.1/24","type":"primary"})]
        );
    }

    #[test]
    fn dme_addresses_parse_with_their_role() {
        let secondary = json!({"attributes":{"addr":"198.51.100.1/24","type":"secondary"}});
        assert_eq!(
            parse_address(IPV4, &secondary).unwrap(),
            "198.51.100.1/24 secondary".parse().unwrap()
        );
        let v6 = json!({"attributes":{"addr":"2001:db8::1/64","type":"primary"}});
        assert_eq!(
            parse_address(IPV6, &v6).unwrap(),
            "2001:db8::1/64".parse().unwrap()
        );
        assert!(parse_address(IPV4, &json!({"attributes":{"addr":"junk"}})).is_err());
    }
}
