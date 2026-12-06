//! Whether a port routes or switches, on NX-API REST (DME).
//!
//! The layer is the `layer` attribute of the port's `l1PhysIf` (`Layer3` or
//! `Layer2`), written with the `admin_layer` user-configured flag so NX-OS
//! keeps it as configured rather than as the platform default. A port is
//! made switched only when it holds no address and routes in the default
//! VRF, so no layer-3 configuration is lost as a side effect.

#![allow(clippy::manual_async_fn)]

use crate::neutral::after;
use crate::operation::parse_interface;
use crate::routing::attribute;
use crate::{Client, DriverError, Error, EthernetInterface};
use network_device::{
    Change, Execute, GetInterfaceAddresses, GetInterfaceLayer, InterfaceLayer, SetInterfaceLayer,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::future::Future;

const ADMIN_LAYER: &str = "admin_layer";

/// The port's DME attributes: its layer and its user-configured flags.
pub(crate) struct Port {
    pub(crate) layer: InterfaceLayer,
    flags: String,
    /// The port's `l1PhysIf` object, for its switching attributes.
    pub(crate) object: Value,
}

fn layer_value(layer: InterfaceLayer) -> &'static str {
    match layer {
        InterfaceLayer::Routed => "Layer3",
        InterfaceLayer::Switched => "Layer2",
    }
}

/// `flags` with `admin_layer` added, keeping every other flag.
fn with_admin_layer(flags: &str) -> String {
    let mut all: Vec<&str> = flags.split(',').filter(|flag| !flag.is_empty()).collect();
    if !all.contains(&ADMIN_LAYER) {
        all.push(ADMIN_LAYER);
    }
    all.join(",")
}

fn layer_payload(interface: &EthernetInterface, layer: InterfaceLayer, flags: &str) -> Value {
    json!({"l1PhysIf":{"attributes":{
        "id": interface.as_str(),
        "layer": layer_value(layer),
        "userCfgdFlags": with_admin_layer(flags),
    }}})
}

impl Client {
    pub(crate) async fn read_port(&self, interface: &EthernetInterface) -> Result<Port, Error> {
        let body = self
            .request(
                Method::GET,
                &crate::dme::interface_path(interface),
                None,
                true,
            )
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing interface data"))?;
        let [item] = items.as_slice() else {
            return Err(Error::Configuration("interface does not exist"));
        };
        let object = item
            .get("l1PhysIf")
            .ok_or(Error::Response("unexpected interface data"))?;
        let layer = match attribute(object, "layer") {
            Some("Layer2") => InterfaceLayer::Switched,
            Some("Layer3") => InterfaceLayer::Routed,
            _ => return Err(Error::Response("unexpected interface layer")),
        };
        Ok(Port {
            layer,
            flags: attribute(object, "userCfgdFlags").unwrap_or("").to_owned(),
            object: object.clone(),
        })
    }

    /// Refuses a switch port: an address needs a routed interface.
    pub(crate) async fn require_routed(&self, interface: &EthernetInterface) -> Result<(), Error> {
        match self.read_port(interface).await?.layer {
            InterfaceLayer::Routed => Ok(()),
            InterfaceLayer::Switched => Err(Error::Configuration(
                "interface is a switch port; make it routed before addressing it",
            )),
        }
    }
}

impl Execute<SetInterfaceLayer> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: SetInterfaceLayer,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let port = self
                .read_port(&interface)
                .await
                .map_err(DriverError::Request)?;
            if port.layer == operation.layer {
                return Ok(Change::Unchanged);
            }
            if operation.layer == InterfaceLayer::Switched {
                let table = self
                    .interface_table(&interface)
                    .await
                    .map_err(DriverError::Request)?;
                if table != "sys/inst-default" {
                    return Err(DriverError::Request(Error::Configuration(
                        "the interface belongs to a VRF; return it to the global table before making it a switch port",
                    )));
                }
                let addresses = Execute::<GetInterfaceAddresses>::execute(
                    self,
                    GetInterfaceAddresses::new(operation.interface.clone()),
                )
                .await?;
                if !addresses.is_empty() {
                    return Err(DriverError::Request(Error::Configuration(
                        "the interface holds addresses; remove them before making it a switch port",
                    )));
                }
            }
            self.request(
                Method::POST,
                &crate::dme::interface_path(&interface),
                Some(layer_payload(&interface, operation.layer, &port.flags)),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetInterfaceLayer> for Client {
    type Output = InterfaceLayer;

    fn execute<'a>(
        &'a self,
        operation: GetInterfaceLayer,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            Ok(self
                .read_port(&interface)
                .await
                .map_err(DriverError::Request)?
                .layer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layer_is_written_with_the_admin_layer_flag_kept_beside_others() {
        let port: EthernetInterface = "Ethernet1/10".parse().unwrap();
        assert_eq!(
            layer_payload(&port, InterfaceLayer::Routed, "admin_state"),
            json!({"l1PhysIf":{"attributes":{
                "id":"eth1/10","layer":"Layer3","userCfgdFlags":"admin_state,admin_layer"}}})
        );
        assert_eq!(with_admin_layer(""), "admin_layer");
        assert_eq!(
            with_admin_layer("admin_layer,admin_state"),
            "admin_layer,admin_state"
        );
    }
}
