//! VRF overlays (L3 VNIs over EVPN/VXLAN) on NX-API REST (DME).
//!
//! A VRF's overlay is its VNI (`l3Inst` `encap`), a second route-target
//! control of type `l2vpn-evpn` in each address family, and what NX-OS needs
//! to forward the VNI: a transit VLAN mapped to it (`l2BD` `accEncap`), that
//! VLAN's interface in the VRF, forwarding without an address of its own, and
//! the VNI on the tunnel endpoint (`nvoNw` with `associateVrfFlag`).
//!
//! The transit VLAN is the lowest free one of the range reserved with
//! [`ClientBuilder::overlay_vlans`](crate::ClientBuilder::overlay_vlans), and
//! stays with the VRF until its overlay goes. A VLAN already carrying the VNI
//! for this VRF is reused, whoever made it. The tunnel endpoint is never
//! created or changed otherwise.

#![allow(clippy::manual_async_fn)]

use crate::client::complete_class_items;
use crate::neutral::after;
use crate::routing::{
    DERIVED_DISTINGUISHER, EVPN_TYPE, NO_DISTINGUISHER, ObservedVrf, Targets, attribute,
    check_owned, children, family_type,
};
use crate::{Client, DriverError, Error};
use network_device::{
    AddressFamily, Change, EnsureVrfOverlay, Execute, GetVrfOverlay, RemoveVrfOverlay, Unsupported,
    Vni, VrfName, VrfOverlay,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::future::Future;

/// Objects of several subsystems, written in one request.
const SYSTEM_PATH: &str = "/api/mo/sys.json";
/// The tunnel endpoint; NX-OS has one, `nve1`.
const ENDPOINT_PATH: &str = "/api/mo/sys/eps/epId-1.json";
/// ICMP settings of a transit interface: redirects off.
const NO_REDIRECTS: &str = "port-unreachable";

fn encap(vni: Vni) -> String {
    format!("vxlan-{vni}")
}

fn vni_of(encap: &str) -> Result<Vni, Error> {
    encap
        .strip_prefix("vxlan-")
        .and_then(|vni| vni.parse().ok())
        .and_then(|vni| Vni::new(vni).ok())
        .ok_or(Error::Response("unexpected VNI"))
}

fn rejected(message: &'static str) -> DriverError {
    DriverError::Request(Error::Configuration(message))
}

/// The VLAN number of `vlan-3000` or `vlan3000`.
fn vlan_number(text: &str) -> Option<u16> {
    text.strip_prefix("vlan")?
        .trim_start_matches('-')
        .parse()
        .ok()
}

/// The EVPN controls that make every family of `vrf` exchange `wanted`.
fn evpn_families(vrf: &ObservedVrf, wanted: &Targets) -> Vec<Value> {
    let none = Targets::default();
    vrf.families
        .keys()
        .map(|family| {
            let had = vrf.evpn.get(family).unwrap_or(&none);
            json!({"rtctrlDomAf":{"attributes":{"type":family_type(*family)},
                "children":[wanted.control(EVPN_TYPE, had)]}})
        })
        .collect()
}

/// One request giving `vrf` its overlay on `vlan`.
fn overlay_payload(overlay: &VrfOverlay, vrf: &ObservedVrf, vlan: u16) -> Value {
    let name = overlay.vrf().as_str();
    let interface = format!("vlan{vlan}");
    let wanted = Targets {
        import: overlay.imports().clone(),
        export: overlay.exports().clone(),
    };
    let mut domain = json!({"name":name});
    if vrf.distinguisher.is_none() && !vrf.derived {
        domain["rd"] = json!(DERIVED_DISTINGUISHER);
    }
    let mut objects = vec![
        json!({"l3Inst":{"attributes":{"name":name,"encap":encap(overlay.vni())},"children":[
            {"rtctrlDom":{"attributes":domain,"children":evpn_families(vrf, &wanted)}}]}}),
        json!({"bdEntity":{"children":[{"l2BD":{"attributes":
            {"fabEncap":format!("vlan-{vlan}"),"accEncap":encap(overlay.vni())}}}]}}),
        json!({"interfaceEntity":{"children":[
            {"sviIf":{"attributes":{"id":interface,"adminSt":"up"},"children":[
                {"nwRtVrfMbr":{"attributes":{"tDn":format!("sys/inst-{name}")}}}]}}]}}),
        json!({"nvoEps":{"children":[{"nvoEp":{"attributes":{"epId":"1"},"children":[
            {"nvoNws":{"children":[{"nvoNw":{"attributes":
                {"vni":overlay.vni().to_string(),"associateVrfFlag":"yes"}}}]}}]}}]}}),
    ];
    if vrf.families.contains_key(&AddressFamily::Ipv4) {
        objects.push(json!({"ipv4Entity":{"children":[{"ipv4Inst":{"children":[
            {"ipv4Dom":{"attributes":{"name":name},"children":[
                {"ipv4If":{"attributes":{"id":interface,"forward":"enabled"}}}]}}]}}]}}));
        objects.push(
            json!({"icmpv4Entity":{"children":[{"icmpv4Inst":{"children":[
            {"icmpv4Dom":{"attributes":{"name":name},"children":[
                {"icmpv4If":{"attributes":{"id":interface,"ctrl":NO_REDIRECTS}}}]}}]}}]}}),
        );
    }
    if vrf.families.contains_key(&AddressFamily::Ipv6) {
        objects.push(json!({"ipv6Entity":{"children":[{"ipv6Inst":{"children":[
            {"ipv6Dom":{"attributes":{"name":name},"children":[
                {"ipv6If":{"attributes":{"id":interface,"useLinkLocalAddr":"enabled"}}}]}}]}}]}}));
        objects.push(
            json!({"icmpv6Entity":{"children":[{"icmpv6Inst":{"children":[
            {"icmpv6If":{"attributes":{"id":interface,"ctrl":""}}}]}}]}}),
        );
    }
    json!({"topSystem":{"children":objects}})
}

/// One request making `vrf` local, freeing the VLAN and VNI it used.
fn local_payload(name: &VrfName, vrf: &ObservedVrf, vni: Option<Vni>, vlan: Option<u16>) -> Value {
    let mut objects = Vec::new();
    if let Some(vni) = vni {
        objects.push(
            json!({"nvoEps":{"children":[{"nvoEp":{"attributes":{"epId":"1"},"children":[
            {"nvoNws":{"children":[{"nvoNw":{"attributes":
                {"vni":vni.to_string(),"status":"deleted"}}}]}}]}}]}}),
        );
    }
    if let Some(vlan) = vlan {
        objects.push(json!({"interfaceEntity":{"children":[
            {"sviIf":{"attributes":{"id":format!("vlan{vlan}"),"status":"deleted"}}}]}}));
        objects.push(json!({"bdEntity":{"children":[
            {"l2BD":{"attributes":{"fabEncap":format!("vlan-{vlan}"),"status":"deleted"}}}]}}));
    }
    let families: Vec<Value> = vrf
        .evpn
        .keys()
        .map(|family| {
            json!({"rtctrlDomAf":{"attributes":{"type":family_type(*family)},"children":[
                {"rtctrlAfCtrl":{"attributes":{"type":EVPN_TYPE,"status":"deleted"}}}]}})
        })
        .collect();
    let mut domain = json!({"name":name.as_str()});
    if vrf.derived {
        domain["rd"] = json!(NO_DISTINGUISHER);
    }
    objects.push(
        json!({"l3Inst":{"attributes":{"name":name.as_str(),"encap":"unknown"},"children":[
            {"rtctrlDom":{"attributes":domain,"children":families}}]}}),
    );
    json!({"topSystem":{"children":objects}})
}

impl Client {
    /// The attributes and children of one managed object, when it exists.
    pub(crate) async fn object(
        &self,
        path: &str,
        class: &'static str,
    ) -> Result<Option<Value>, Error> {
        let mut body = self.request(Method::GET, path, None, true).await?;
        let items = body["imdata"]
            .as_array_mut()
            .ok_or(Error::Response("missing DME object data"))?;
        match items.as_mut_slice() {
            [] => Ok(None),
            [item] => item
                .get_mut(class)
                .map(|object| Some(object.take()))
                .ok_or(Error::Response("unexpected DME object")),
            _ => Err(Error::Response("ambiguous DME object")),
        }
    }

    /// Whether the switch has a working tunnel endpoint that learns by BGP.
    async fn has_tunnel_endpoint(&self) -> Result<bool, Error> {
        Ok(self
            .object(ENDPOINT_PATH, "nvoEp")
            .await?
            .is_some_and(|endpoint| {
                attribute(&endpoint, "adminSt") == Some("enabled")
                    && attribute(&endpoint, "hostReach") == Some("bgp")
            }))
    }

    /// Whether a VRF other than `name` has `vni`.
    async fn vni_in_other_vrf(&self, name: &VrfName, vni: Vni) -> Result<bool, Error> {
        let path = format!(
            "/api/class/l3Inst.json?query-target-filter=eq(l3Inst.encap,\"{}\")",
            encap(vni)
        );
        let body = self.request(Method::GET, &path, None, true).await?;
        Ok(complete_class_items(&body, "missing VRF data")?
            .iter()
            .any(|item| {
                item.get("l3Inst").and_then(|vrf| attribute(vrf, "name")) != Some(name.as_str())
            }))
    }

    /// The VLAN mapped to `vni`, if any.
    async fn vlan_of_vni(&self, vni: Vni) -> Result<Option<u16>, Error> {
        let path = format!(
            "/api/class/l2BD.json?query-target-filter=eq(l2BD.accEncap,\"{}\")",
            encap(vni)
        );
        let body = self.request(Method::GET, &path, None, true).await?;
        match complete_class_items(&body, "missing VLAN data")?.as_slice() {
            [] => Ok(None),
            [item] => item
                .get("l2BD")
                .and_then(|vlan| attribute(vlan, "fabEncap"))
                .and_then(vlan_number)
                .map(Some)
                .ok_or(Error::Response("unexpected VLAN")),
            _ => Err(Error::Response("several VLANs carry one VNI")),
        }
    }

    /// The VLAN's interface, with its VRF membership.
    async fn vlan_interface(&self, vlan: u16) -> Result<Option<Value>, Error> {
        let path = format!("/api/mo/sys/intf/svi-[vlan{vlan}].json?rsp-subtree=children");
        self.object(&path, "sviIf").await
    }

    /// The VLAN carrying `vni` for the VRF `name`. One that serves anything
    /// else, such as a bridged segment or another VRF, is an error.
    async fn transit_vlan(
        &self,
        name: &VrfName,
        vni: Vni,
    ) -> Result<Option<(u16, Option<Value>)>, Error> {
        let Some(vlan) = self.vlan_of_vni(vni).await? else {
            return Ok(None);
        };
        let interface = self.vlan_interface(vlan).await?;
        let ours = match &interface {
            Some(interface) => member_of(interface, name),
            None => self.overlay_vlans().any(|reserved| reserved == vlan),
        };
        if ours {
            Ok(Some((vlan, interface)))
        } else {
            Err(Error::Configuration(
                "the VNI is in use by a VLAN of the switch",
            ))
        }
    }

    /// The lowest reserved VLAN that neither exists nor has an interface.
    async fn free_vlan(&self) -> Result<Option<u16>, Error> {
        let mut used = BTreeSet::new();
        for (path, class, key) in [
            (
                "/api/class/l2BD.json?rsp-prop-include=config-only",
                "l2BD",
                "fabEncap",
            ),
            (
                "/api/class/sviIf.json?rsp-prop-include=config-only",
                "sviIf",
                "id",
            ),
        ] {
            let body = self.request(Method::GET, path, None, true).await?;
            used.extend(
                complete_class_items(&body, "missing VLAN data")?
                    .iter()
                    .filter_map(|item| attribute(item.get(class)?, key))
                    .filter_map(vlan_number),
            );
        }
        Ok(self.overlay_vlans().find(|vlan| !used.contains(vlan)))
    }

    /// Whether the switch forwards the VRF's VNI on `vlan` in every family.
    async fn forwards_overlay(
        &self,
        name: &VrfName,
        vrf: &ObservedVrf,
        vni: Vni,
        vlan: u16,
        interface: Option<Value>,
    ) -> Result<bool, Error> {
        if !interface.is_some_and(|interface| {
            attribute(&interface, "adminSt") == Some("up") && member_of(&interface, name)
        }) {
            return Ok(false);
        }
        let name = name.as_str();
        let id = format!("if-[vlan{vlan}]");
        let mut wanted: Vec<(String, &'static str, Setting)> = vec![(
            format!("sys/eps/epId-1/nws/vni-{vni}"),
            "nvoNw",
            Setting::Is("associateVrfFlag", "yes"),
        )];
        if vrf.families.contains_key(&AddressFamily::Ipv4) {
            wanted.push((
                format!("sys/ipv4/inst/dom-{name}/{id}"),
                "ipv4If",
                Setting::Is("forward", "enabled"),
            ));
            wanted.push((
                format!("sys/icmpv4/inst/dom-{name}/{id}"),
                "icmpv4If",
                Setting::NoRedirect,
            ));
        }
        if vrf.families.contains_key(&AddressFamily::Ipv6) {
            wanted.push((
                format!("sys/ipv6/inst/dom-{name}/{id}"),
                "ipv6If",
                Setting::Is("useLinkLocalAddr", "enabled"),
            ));
            wanted.push((
                format!("sys/icmpv6/inst/{id}"),
                "icmpv6If",
                Setting::NoRedirect,
            ));
        }
        for (dn, class, setting) in wanted {
            let object = self.object(&format!("/api/mo/{dn}.json"), class).await?;
            if !object.is_some_and(|object| setting.holds(&object)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn write_system(&self, payload: Value, writes: usize) -> Result<(), DriverError> {
        self.request(Method::POST, SYSTEM_PATH, Some(payload), true)
            .await
            .map(|_| ())
            .map_err(|error| after(writes, error))
    }
}

fn member_of(interface: &Value, name: &VrfName) -> bool {
    children(interface)
        .filter_map(|child| child.get("nwRtVrfMbr"))
        .filter_map(|member| attribute(member, "tDn"))
        .any(|table| table.strip_prefix("sys/inst-") == Some(name.as_str()))
}

/// What a transit object must say.
enum Setting {
    Is(&'static str, &'static str),
    NoRedirect,
}

impl Setting {
    fn holds(&self, object: &Value) -> bool {
        match self {
            Self::Is(name, value) => attribute(object, name) == Some(value),
            Self::NoRedirect => !attribute(object, "ctrl")
                .unwrap_or("")
                .split(',')
                .any(|flag| flag == "redirect"),
        }
    }
}

impl Execute<EnsureVrfOverlay> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureVrfOverlay,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let overlay = operation.overlay;
            let (name, vni) = (overlay.vrf(), overlay.vni());
            check_owned(name)?;
            let mut vrf = self
                .read_vrf(name.as_str())
                .await
                .map_err(DriverError::Request)?
                .ok_or_else(|| rejected("VRF is not defined on the device"))?;
            if !self
                .has_tunnel_endpoint()
                .await
                .map_err(DriverError::Request)?
            {
                return Err(rejected(
                    "the switch has no enabled tunnel endpoint that uses BGP",
                ));
            }
            if self
                .vni_in_other_vrf(name, vni)
                .await
                .map_err(DriverError::Request)?
            {
                return Err(rejected("the VNI is in use by another VRF"));
            }
            let vlan = match self
                .transit_vlan(name, vni)
                .await
                .map_err(DriverError::Request)?
            {
                Some((vlan, interface)) => {
                    if vrf.encap == Some(encap(vni))
                        && has_targets(&vrf, &overlay)
                        && self
                            .forwards_overlay(name, &vrf, vni, vlan, interface)
                            .await
                            .map_err(DriverError::Request)?
                    {
                        return Ok(Change::Unchanged);
                    }
                    vlan
                }
                None if self.overlay_vlans().next().is_none() => {
                    return Err(DriverError::Unsupported(Unsupported::new(
                        "ensure_vrf_overlay",
                    )));
                }
                None => self
                    .free_vlan()
                    .await
                    .map_err(DriverError::Request)?
                    .ok_or_else(|| rejected("every VLAN reserved for overlays is in use"))?,
            };
            let mut writes = 0;
            // NX-OS changes a VRF's VNI only by removing the old one first.
            if let Some(old) = vrf.encap.clone().filter(|old| *old != encap(vni)) {
                let old = vni_of(&old).map_err(DriverError::Request)?;
                let used = self
                    .transit_vlan(name, old)
                    .await
                    .map_err(DriverError::Request)?
                    .map(|(vlan, _)| vlan);
                self.write_system(local_payload(name, &vrf, Some(old), used), writes)
                    .await?;
                writes += 1;
                vrf.evpn.clear();
                vrf.derived = false;
            }
            self.write_system(overlay_payload(&overlay, &vrf, vlan), writes)
                .await?;
            Ok(Change::from_writes(writes + 1))
        }
    }
}

/// Whether every family exchanges exactly the overlay's targets, and the VRF
/// has a distinguisher.
fn has_targets(vrf: &ObservedVrf, overlay: &VrfOverlay) -> bool {
    (vrf.derived || vrf.distinguisher.is_some())
        && vrf.families.keys().all(|family| {
            vrf.evpn.get(family).map_or(
                overlay.imports().is_empty() && overlay.exports().is_empty(),
                |targets| {
                    targets.import == *overlay.imports() && targets.export == *overlay.exports()
                },
            )
        })
}

impl Execute<RemoveVrfOverlay> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveVrfOverlay,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let name = &operation.vrf;
            check_owned(name)?;
            let Some(vrf) = self
                .read_vrf(name.as_str())
                .await
                .map_err(DriverError::Request)?
            else {
                return Ok(Change::Unchanged);
            };
            if vrf.encap.is_none() && vrf.evpn.is_empty() {
                return Ok(Change::Unchanged);
            }
            let vni = vrf
                .encap
                .as_deref()
                .map(vni_of)
                .transpose()
                .map_err(DriverError::Request)?;
            let vlan = match vni {
                Some(vni) => self
                    .transit_vlan(name, vni)
                    .await
                    .map_err(DriverError::Request)?
                    .map(|(vlan, _)| vlan),
                None => None,
            };
            self.write_system(local_payload(name, &vrf, vni, vlan), 0)
                .await?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetVrfOverlay> for Client {
    type Output = Option<VrfOverlay>;

    fn execute<'a>(
        &'a self,
        operation: GetVrfOverlay,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let Some(vrf) = self
                .read_vrf(operation.vrf.as_str())
                .await
                .map_err(DriverError::Request)?
            else {
                return Ok(None);
            };
            let Some(encap) = &vrf.encap else {
                return Ok(None);
            };
            let vni = vni_of(encap).map_err(DriverError::Request)?;
            Ok(Some(vrf.evpn.values().fold(
                VrfOverlay::new(operation.vrf, vni),
                |overlay, targets| {
                    overlay
                        .import_targets(targets.import.iter().copied())
                        .export_targets(targets.export.iter().copied())
                },
            )))
        }
    }
}
