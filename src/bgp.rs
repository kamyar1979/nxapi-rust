//! Per-VRF BGP instances on NX-API REST (DME).
//!
//! The instance of a VRF `V` is `sys/bgp/inst/dom-V` with one `bgpDomAf` per
//! address family, each redistributing connected and static routes
//! (`bgpInterLeakP`). NX-OS redistributes only through a route map, so one
//! that permits everything, `<prefix>-all`, is created once and shared by
//! every VRF; it stays when an instance is removed. `advertise l2vpn evpn`
//! (`advertL2vpnEvpn`) marks an instance that uses the VRF's overlay.
//!
//! NX-OS would accept an instance of a VRF that does not exist and would
//! create a BGP process of any AS number, so both are checked first.

#![allow(clippy::manual_async_fn)]

use crate::neutral::after;
use crate::routing::{attribute, check_owned, children, family_of_type, family_type};
use crate::{Client, DriverError, Error};
use network_device::{
    AddressFamily, Asn, BgpVrf, Change, EnsureBgpVrf, Execute, GetBgpVrf, RemoveBgpVrf, VrfName,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;

pub(crate) const SYSTEM_PATH: &str = "/api/mo/sys.json";
pub(crate) const PROCESS_PATH: &str = "/api/mo/sys/bgp/inst.json";
/// Route sources an instance announces.
const SOURCES: [&str; 2] = ["direct", "static"];

fn rejected(message: &'static str) -> DriverError {
    DriverError::Request(Error::Configuration(message))
}

/// An AS number in plain (`65536`) or dotted (`1.0`) notation.
pub(crate) fn parse_asn(text: &str) -> Option<Asn> {
    let number = match text.split_once('.') {
        Some((high, low)) => {
            (u32::from(high.parse::<u16>().ok()?) << 16) | u32::from(low.parse::<u16>().ok()?)
        }
        None => text.parse().ok()?,
    };
    Asn::new(number)
}

/// One family of an instance as the DME holds it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ObservedFamily {
    /// Route map of each source it redistributes.
    sources: BTreeMap<String, String>,
    overlay: bool,
}

/// An instance as the DME holds it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ObservedBgp {
    families: BTreeMap<AddressFamily, ObservedFamily>,
    neighbours: bool,
}

impl ObservedBgp {
    pub(crate) fn has_family(&self, family: AddressFamily) -> bool {
        self.families.contains_key(&family)
    }
}

fn parse_instance(domain: &Value) -> ObservedBgp {
    let mut observed = ObservedBgp {
        neighbours: children(domain).any(|child| child.get("bgpPeer").is_some()),
        ..ObservedBgp::default()
    };
    for object in children(domain).filter_map(|child| child.get("bgpDomAf")) {
        let Some(family) = attribute(object, "type").and_then(family_of_type) else {
            continue;
        };
        let sources = children(object)
            .filter_map(|child| child.get("bgpInterLeakP"))
            .filter_map(|leak| {
                Some((
                    attribute(leak, "proto")?.to_owned(),
                    attribute(leak, "rtMap")?.to_owned(),
                ))
            })
            .collect();
        observed.families.insert(
            family,
            ObservedFamily {
                sources,
                overlay: attribute(object, "advertL2vpnEvpn") == Some("enabled"),
            },
        );
    }
    observed
}

/// Whether `current` announces what `instance` asks for, through `map`.
/// Other sources it redistributes are left alone.
fn announces(current: &ObservedBgp, instance: &BgpVrf, map: &str) -> bool {
    current.families.keys().eq(instance.address_families())
        && current.families.values().all(|family| {
            family.overlay == instance.uses_overlay()
                && SOURCES
                    .iter()
                    .all(|source| family.sources.get(*source).map(String::as_str) == Some(map))
        })
}

/// One request making the instance and the route map it needs.
fn instance_payload(instance: &BgpVrf, current: Option<&ObservedBgp>, map: &str) -> Value {
    let overlay = if instance.uses_overlay() {
        "enabled"
    } else {
        "disabled"
    };
    let mut families: Vec<Value> = instance
        .address_families()
        .iter()
        .map(|family| {
            let sources: Vec<Value> = SOURCES
                .iter()
                .map(|source| {
                    json!({"bgpInterLeakP":{"attributes":{"proto":source,"scope":"inter",
                        "asn":"none","inst":"none","rtMap":map}}})
                })
                .collect();
            json!({"bgpDomAf":{"attributes":
                {"type":family_type(*family),"advertL2vpnEvpn":overlay},"children":sources}})
        })
        .collect();
    families.extend(
        current
            .into_iter()
            .flat_map(|current| current.families.keys())
            .filter(|family| !instance.address_families().contains(family))
            .map(|family| {
                json!({"bgpDomAf":{"attributes":{"type":family_type(*family),"status":"deleted"}}})
            }),
    );
    json!({"topSystem":{"children":[
        {"rpmEntity":{"children":[{"rtmapRule":{"attributes":{"name":map},"children":[
            {"rtmapEntry":{"attributes":{"order":"10","action":"permit"}}}]}}]}},
        {"bgpEntity":{"children":[{"bgpInst":{"children":[
            {"bgpDom":{"attributes":{"name":instance.vrf().as_str()},"children":families}}]}}]}},
    ]}})
}

impl Client {
    fn redistribution_map(&self) -> String {
        format!("{}-all", self.policy_prefix())
    }

    /// The AS number of the switch's BGP process, when it runs one.
    pub(crate) async fn process_asn(&self) -> Result<Option<Asn>, Error> {
        match self.object(PROCESS_PATH, "bgpInst").await? {
            Some(process) => match attribute(&process, "asn") {
                None | Some("" | "none" | "0") => Ok(None),
                Some(text) => parse_asn(text)
                    .map(Some)
                    .ok_or(Error::Response("unexpected AS number")),
            },
            None => Ok(None),
        }
    }

    pub(crate) async fn read_instance(&self, name: &VrfName) -> Result<Option<ObservedBgp>, Error> {
        let path = format!(
            "/api/mo/sys/bgp/inst/dom-{}.json?rsp-subtree=full&rsp-prop-include=config-only",
            name.as_str()
        );
        Ok(self
            .object(&path, "bgpDom")
            .await?
            .as_ref()
            .map(parse_instance))
    }

    /// Whether the shared route map still permits everything.
    async fn redistribution_map_exists(&self, map: &str) -> Result<bool, Error> {
        let path = format!("/api/mo/sys/rpm/rtmap-[{map}]/ent-10.json");
        Ok(self
            .object(&path, "rtmapEntry")
            .await?
            .is_some_and(|entry| attribute(&entry, "action") == Some("permit")))
    }
}

impl Execute<EnsureBgpVrf> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureBgpVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let instance = operation.instance;
            check_owned(instance.vrf())?;
            match self.process_asn().await.map_err(DriverError::Request)? {
                None => return Err(rejected("the switch runs no BGP process")),
                Some(asn) if asn != instance.local_asn() => {
                    return Err(rejected("the switch runs BGP with another AS number"));
                }
                Some(_) => {}
            }
            let vrf = self
                .read_vrf(instance.vrf().as_str())
                .await
                .map_err(DriverError::Request)?
                .ok_or_else(|| rejected("VRF is not defined on the device"))?;
            match (instance.uses_overlay(), vrf.encap.is_some()) {
                (true, false) => return Err(rejected("the VRF has no overlay")),
                // NX-OS 9.3 shares such a VRF's routes whatever the setting.
                (false, true) => {
                    return Err(rejected("a VRF with an overlay shares its routes over it"));
                }
                _ => {}
            }
            let map = self.redistribution_map();
            let current = self
                .read_instance(instance.vrf())
                .await
                .map_err(DriverError::Request)?;
            if current
                .as_ref()
                .is_some_and(|current| announces(current, &instance, &map))
                && self
                    .redistribution_map_exists(&map)
                    .await
                    .map_err(DriverError::Request)?
            {
                return Ok(Change::Unchanged);
            }
            self.request(
                Method::POST,
                SYSTEM_PATH,
                Some(instance_payload(&instance, current.as_ref(), &map)),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveBgpVrf> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveBgpVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            check_owned(&operation.vrf)?;
            match self
                .read_instance(&operation.vrf)
                .await
                .map_err(DriverError::Request)?
            {
                None => return Ok(Change::Unchanged),
                Some(current) if current.neighbours => {
                    return Err(rejected("the VRF still has BGP neighbours"));
                }
                Some(_) => {}
            }
            self.request(
                Method::POST,
                PROCESS_PATH,
                Some(json!({"bgpInst":{"children":[{"bgpDom":{"attributes":
                    {"name":operation.vrf.as_str(),"status":"deleted"}}}]}})),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetBgpVrf> for Client {
    type Output = Option<BgpVrf>;

    fn execute<'a>(
        &'a self,
        operation: GetBgpVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let Some(observed) = self
                .read_instance(&operation.vrf)
                .await
                .map_err(DriverError::Request)?
            else {
                return Ok(None);
            };
            // An instance without a family announces nothing yet.
            if observed.families.is_empty() {
                return Ok(None);
            }
            let asn = self
                .process_asn()
                .await
                .map_err(DriverError::Request)?
                .ok_or(DriverError::Request(Error::Response("missing AS number")))?;
            let overlay = observed.families.values().all(|family| family.overlay);
            BgpVrf::new(operation.vrf, asn, observed.families.into_keys())
                .map(|instance| Some(instance.overlay(overlay)))
                .map_err(|_| DriverError::Request(Error::Response("unexpected BGP instance")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_numbers_read_in_both_notations() {
        assert_eq!(parse_asn("65000"), Asn::new(65000));
        assert_eq!(parse_asn("64086.59904"), Asn::new(4_200_000_000));
        assert_eq!(parse_asn("0"), None);
        assert_eq!(parse_asn("65536.0"), None);
    }

    #[test]
    fn a_written_instance_reads_back_as_itself() {
        let instance = BgpVrf::new(
            VrfName::new("blue").unwrap(),
            Asn::new(65000).unwrap(),
            [AddressFamily::Ipv4, AddressFamily::Ipv6],
        )
        .unwrap()
        .overlay(true);
        let payload = instance_payload(&instance, None, "nxapi-all");
        let domain = payload
            .pointer("/topSystem/children/1/bgpEntity/children/0/bgpInst/children/0/bgpDom")
            .unwrap();
        let observed = parse_instance(domain);
        assert!(announces(&observed, &instance, "nxapi-all"));
        assert!(!announces(&observed, &instance, "other-all"));
        let narrowed = BgpVrf::new(
            instance.vrf().clone(),
            instance.local_asn(),
            [AddressFamily::Ipv4],
        )
        .unwrap()
        .overlay(true);
        assert!(!announces(&observed, &narrowed, "nxapi-all"));
        assert!(
            instance_payload(&narrowed, Some(&observed), "nxapi-all")
                .to_string()
                .contains(
                    r#"{"bgpDomAf":{"attributes":{"status":"deleted","type":"ipv6-ucast"}}}"#
                )
        );
    }
}
