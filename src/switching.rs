//! VLANs and switch-port settings on NX-API REST (DME).
//!
//! A VLAN is an `l2BD` under `sys/bd`, keyed by its `fabEncap`
//! (`vlan-10`); a VLAN without a name carries the NX-OS default name
//! (`VLAN0010`). A switch port's settings are attributes of its `l1PhysIf`:
//! `mode` (`access` or `trunk`), `accessVlan`, `nativeVlan` and
//! `trunkVlans` (ranges such as `10-12,30`).
//!
//! Every write reads first and changes only what differs. A routed port is
//! refused rather than made switched, and so is an access VLAN the switch
//! does not define, the default VLAN's removal and the VLANs NX-OS reserves.

#![allow(clippy::manual_async_fn)]

use crate::neutral::after;
use crate::operation::parse_interface;
use crate::routing::attribute;
use crate::{Client, DriverError, Error, EthernetInterface};
use network_device::{
    Change, EnsureVlan, Execute, GetSwitchPort, GetVlan, InterfaceLayer, RemoveVlan, SetSwitchPort,
    SwitchPortMode, Vlan, VlanId, VlanName, VlanSet,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::future::Future;

/// First VLAN of the range NX-OS reserves for internal use by default.
pub(crate) const FIRST_RESERVED_VLAN: u16 = 3968;

fn encap(id: VlanId) -> String {
    format!("vlan-{id}")
}

fn parse_encap(text: &str) -> Option<VlanId> {
    VlanId::new(text.strip_prefix("vlan-")?.parse().ok()?).ok()
}

/// The name NX-OS gives a VLAN that has none.
fn default_name(id: VlanId) -> String {
    format!("VLAN{:04}", id.get())
}

fn vlan_path(id: VlanId) -> String {
    format!("/api/mo/sys/bd/bd-[{}].json", encap(id))
}

const VLANS_PATH: &str = "/api/mo/sys/bd.json";

fn vlan_payload(attributes: Value) -> Value {
    json!({"bdEntity":{"children":[{"l2BD":{"attributes":attributes}}]}})
}

fn parse_vlan(object: &Value) -> Result<Vlan, Error> {
    let id = attribute(object, "fabEncap")
        .and_then(parse_encap)
        .ok_or(Error::Response("unexpected VLAN"))?;
    let vlan = Vlan::new(id);
    Ok(match attribute(object, "name") {
        None | Some("") => vlan,
        Some(name) if name == default_name(id) => vlan,
        Some(name) => {
            vlan.named(VlanName::new(name).map_err(|_| Error::Response("unexpected VLAN name"))?)
        }
    })
}

/// The DME text of a VLAN set: ranges, or empty for none.
fn trunk_text(allowed: &VlanSet) -> String {
    if allowed.is_empty() {
        String::new()
    } else {
        allowed.to_string()
    }
}

fn mode_attributes(interface: &EthernetInterface, mode: &SwitchPortMode) -> Value {
    match mode {
        SwitchPortMode::Access { vlan } => json!({
            "id": interface.as_str(), "mode": "access", "accessVlan": encap(*vlan),
        }),
        SwitchPortMode::Trunk { native, allowed } => json!({
            "id": interface.as_str(), "mode": "trunk",
            "nativeVlan": encap(*native), "trunkVlans": trunk_text(allowed),
        }),
    }
}

fn parse_mode(object: &Value) -> Result<SwitchPortMode, Error> {
    let vlan = |name| {
        attribute(object, name)
            .and_then(parse_encap)
            .ok_or(Error::Response("unexpected switch-port VLAN"))
    };
    match attribute(object, "mode") {
        Some("access") => Ok(SwitchPortMode::Access {
            vlan: vlan("accessVlan")?,
        }),
        Some("trunk") => Ok(SwitchPortMode::Trunk {
            native: vlan("nativeVlan")?,
            allowed: match attribute(object, "trunkVlans") {
                None | Some("") => VlanSet::none(),
                Some(text) => text
                    .parse()
                    .map_err(|_| Error::Response("unexpected trunk VLANs"))?,
            },
        }),
        _ => Err(Error::Configuration(
            "the switch port is in a mode other than access or trunk",
        )),
    }
}

impl Client {
    async fn read_vlan(&self, id: VlanId) -> Result<Option<Vlan>, Error> {
        let body = self
            .request(Method::GET, &vlan_path(id), None, true)
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing VLAN data"))?;
        match items.as_slice() {
            [] => Ok(None),
            [item] => item
                .get("l2BD")
                .ok_or(Error::Response("unexpected VLAN data"))
                .and_then(parse_vlan)
                .map(Some),
            _ => Err(Error::Response("ambiguous VLAN")),
        }
    }

    /// The port's switching settings, refusing a routed port.
    async fn switch_port(&self, interface: &EthernetInterface) -> Result<SwitchPortMode, Error> {
        let port = self.read_port(interface).await?;
        if port.layer == InterfaceLayer::Routed {
            return Err(Error::Configuration(
                "interface is a routed port; make it a switch port first",
            ));
        }
        parse_mode(&port.object)
    }
}

impl Execute<EnsureVlan> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureVlan,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let vlan = operation.vlan;
            let id = vlan.id();
            if id.get() >= FIRST_RESERVED_VLAN {
                return Err(DriverError::Request(Error::Configuration(
                    "VLANs 3968 to 4094 are reserved by NX-OS",
                )));
            }
            let current = self.read_vlan(id).await.map_err(DriverError::Request)?;
            if current.as_ref() == Some(&vlan) {
                return Ok(Change::Unchanged);
            }
            let name = vlan
                .name()
                .map_or_else(|| default_name(id), |name| name.as_str().to_owned());
            self.request(
                Method::POST,
                VLANS_PATH,
                Some(vlan_payload(json!({"fabEncap":encap(id),"name":name}))),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveVlan> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveVlan,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            if operation.id == VlanId::DEFAULT {
                return Err(DriverError::Request(Error::Configuration(
                    "the default VLAN cannot be removed",
                )));
            }
            if self
                .read_vlan(operation.id)
                .await
                .map_err(DriverError::Request)?
                .is_none()
            {
                return Ok(Change::Unchanged);
            }
            self.request(
                Method::POST,
                VLANS_PATH,
                Some(vlan_payload(
                    json!({"fabEncap":encap(operation.id),"status":"deleted"}),
                )),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetVlan> for Client {
    type Output = Option<Vlan>;

    fn execute<'a>(
        &'a self,
        operation: GetVlan,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            self.read_vlan(operation.id)
                .await
                .map_err(DriverError::Request)
        }
    }
}

impl Execute<SetSwitchPort> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: SetSwitchPort,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let port = self
                .read_port(&interface)
                .await
                .map_err(DriverError::Request)?;
            if port.layer == InterfaceLayer::Routed {
                return Err(DriverError::Request(Error::Configuration(
                    "interface is a routed port; make it a switch port first",
                )));
            }
            if parse_mode(&port.object).ok().as_ref() == Some(&operation.mode) {
                return Ok(Change::Unchanged);
            }
            if let SwitchPortMode::Access { vlan } = operation.mode
                && self
                    .read_vlan(vlan)
                    .await
                    .map_err(DriverError::Request)?
                    .is_none()
            {
                return Err(DriverError::Request(Error::Configuration(
                    "the access VLAN does not exist on the switch",
                )));
            }
            self.request(
                Method::POST,
                &crate::dme::interface_path(&interface),
                Some(json!({"l1PhysIf":{"attributes":
                    mode_attributes(&interface, &operation.mode)}})),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetSwitchPort> for Client {
    type Output = SwitchPortMode;

    fn execute<'a>(
        &'a self,
        operation: GetSwitchPort,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            self.switch_port(&interface)
                .await
                .map_err(DriverError::Request)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u16) -> VlanId {
        VlanId::new(value).unwrap()
    }

    #[test]
    fn vlans_parse_with_the_default_name_as_none() {
        let named = json!({"attributes":{"fabEncap":"vlan-10","name":"customer-a"}});
        assert_eq!(
            parse_vlan(&named).unwrap(),
            Vlan::new(id(10)).named(VlanName::new("customer-a").unwrap())
        );
        let unnamed = json!({"attributes":{"fabEncap":"vlan-10","name":"VLAN0010"}});
        assert_eq!(parse_vlan(&unnamed).unwrap(), Vlan::new(id(10)));
        assert!(parse_vlan(&json!({"attributes":{"fabEncap":"vxlan-10"}})).is_err());
    }

    #[test]
    fn switch_port_modes_round_trip_through_dme_attributes() {
        let port: EthernetInterface = "Ethernet1/10".parse().unwrap();
        for mode in [
            SwitchPortMode::Access { vlan: id(10) },
            SwitchPortMode::Trunk {
                native: id(1),
                allowed: "10-12,30".parse().unwrap(),
            },
            SwitchPortMode::Trunk {
                native: id(1),
                allowed: VlanSet::none(),
            },
        ] {
            let attributes = mode_attributes(&port, &mode);
            assert_eq!(
                parse_mode(&json!({ "attributes": attributes })).unwrap(),
                mode
            );
        }
        assert_eq!(
            mode_attributes(&port, &SwitchPortMode::Access { vlan: id(10) }),
            json!({"id":"eth1/10","mode":"access","accessVlan":"vlan-10"})
        );
    }
}
