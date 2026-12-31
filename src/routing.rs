//! VRFs, interface VRF membership and static routes on NX-API REST (DME).
//!
//! A neutral VRF `V` is the `l3Inst` `sys/inst-V` with its `rtctrlDom`
//! carrying the route distinguisher, one `rtctrlDomAf`/`rtctrlAfCtrl` per
//! address family, and the same import and export route targets in every
//! family. EVPN route targets are a second `rtctrlAfCtrl` in each family; they
//! and a distinguisher the switch derives (`rd auto`) belong to the VRF's
//! overlay (`overlay.rs`) and are left alone here. An interface's table is its `nwRtVrfMbr` relation (`vrf member`).
//! A static route is an `ipv4Nexthop`/`ipv6Nexthop` under the route's prefix
//! in the VRF's `ipv4Dom`/`ipv6Dom`; the global table is the `default` VRF.
//!
//! Every write converges: an operation reads first and writes only what
//! differs. The device's own `default` and `management` VRFs are never
//! defined or removed, and a VRF with member interfaces is not removed, so no
//! interface loses its addressing as a side effect.

#![allow(clippy::manual_async_fn)]

use crate::client::complete_class_items;
use crate::neutral::{after, partial};
use crate::operation::parse_interface;
use crate::{Client, DriverError, Error, EthernetInterface};
use network_device::{
    AddressFamily, Change, EnsureStaticRoute, EnsureVrf, Execute, ExtendedCommunity, GetVrf,
    NextHop, RemoveStaticRoute, RemoveVrf, SetInterfaceVrf, StaticRouteKey, Vrf, VrfMembership,
    VrfName,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

/// The VRF NX-OS calls its global routing table.
const DEFAULT_VRF: &str = "default";
/// VRFs the device owns; the driver never defines or removes them.
const RESERVED_VRFS: [&str; 2] = [DEFAULT_VRF, "management"];
/// What the DME stores for "no route distinguisher".
pub(crate) const NO_DISTINGUISHER: &str = "unknown:unknown:0:0";
/// What the DME stores for one the switch derives (`rd auto`). It can only be
/// set while there is none.
pub(crate) const DERIVED_DISTINGUISHER: &str = "rd:unknown:0:0";
/// The type of a family's EVPN route-target control.
pub(crate) const EVPN_TYPE: &str = "l2vpn-evpn";

pub(crate) fn family_type(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4-ucast",
        AddressFamily::Ipv6 => "ipv6-ucast",
    }
}

pub(crate) fn family_of_type(value: &str) -> Option<AddressFamily> {
    match value {
        "ipv4-ucast" => Some(AddressFamily::Ipv4),
        "ipv6-ucast" => Some(AddressFamily::Ipv6),
        _ => None,
    }
}

/// `as2-nn2:65000:100`, `as2-nn4:65000:70000`, `ipv4-nn2:192.0.2.1:7` or
/// `as4-nn2:4200000000:7`. NX-OS refuses the `nn4` spelling of a number that
/// fits two bytes.
fn community_body(value: ExtendedCommunity) -> String {
    match value {
        ExtendedCommunity::TwoByteAsn { asn, number } if number <= u32::from(u16::MAX) => {
            format!("as2-nn2:{asn}:{number}")
        }
        ExtendedCommunity::TwoByteAsn { asn, number } => format!("as2-nn4:{asn}:{number}"),
        ExtendedCommunity::Ipv4 { address, number } => format!("ipv4-nn2:{address}:{number}"),
        ExtendedCommunity::FourByteAsn { asn, number } => format!("as4-nn2:{asn}:{number}"),
    }
}

fn distinguisher_dme(value: Option<ExtendedCommunity>) -> String {
    value.map_or_else(
        || NO_DISTINGUISHER.to_owned(),
        |value| format!("rd:{}", community_body(value)),
    )
}

fn target_dme(value: ExtendedCommunity) -> String {
    format!("route-target:{}", community_body(value))
}

/// Reads a DME `rd:` or `route-target:` value; `Ok(None)` for an unset one.
fn community_of_dme(value: &str, prefix: &str) -> Result<Option<ExtendedCommunity>, Error> {
    if value.is_empty() || value.starts_with("unknown:") || value == DERIVED_DISTINGUISHER {
        return Ok(None);
    }
    let body = value
        .strip_prefix(prefix)
        .and_then(|rest| rest.split_once(':'))
        .filter(|(kind, _)| matches!(*kind, "as2-nn2" | "as2-nn4" | "ipv4-nn2" | "as4-nn2"))
        .map(|(_, neutral)| neutral)
        .ok_or(Error::Response("unexpected route distinguisher or target"))?;
    body.parse()
        .map(Some)
        .map_err(|_| Error::Response("unexpected route distinguisher or target"))
}

pub(crate) fn check_owned(name: &VrfName) -> Result<(), DriverError> {
    if RESERVED_VRFS.contains(&name.as_str()) {
        return Err(DriverError::Request(Error::Configuration(
            "the default and management VRFs belong to the device",
        )));
    }
    Ok(())
}

fn vrf_path(name: &str) -> String {
    format!("/api/mo/sys/inst-{name}.json")
}

fn membership_path(interface: &EthernetInterface) -> String {
    format!(
        "/api/mo/sys/intf/phys-[{}]/rtvrfMbr.json",
        interface.as_str()
    )
}

fn membership_target(membership: &VrfMembership) -> String {
    match membership {
        VrfMembership::Global => format!("sys/inst-{DEFAULT_VRF}"),
        VrfMembership::Vrf(name) => format!("sys/inst-{}", name.as_str()),
    }
}

/// Route targets of one family.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Targets {
    pub(crate) import: BTreeSet<ExtendedCommunity>,
    pub(crate) export: BTreeSet<ExtendedCommunity>,
}

impl Targets {
    /// The control of `kind` holding exactly these targets, deleting what
    /// `had` has beyond them.
    pub(crate) fn control(&self, kind: &str, had: &Self) -> Value {
        let policy = |direction: &str,
                      wanted: &BTreeSet<ExtendedCommunity>,
                      had: &BTreeSet<ExtendedCommunity>| {
            let mut entries: Vec<Value> = wanted
                .iter()
                .map(|target| json!({"rtctrlRttEntry":{"attributes":{"rtt":target_dme(*target)}}}))
                .collect();
            entries.extend(had.difference(wanted).map(|target| {
                json!({"rtctrlRttEntry":{"attributes":{"rtt":target_dme(*target),"status":"deleted"}}})
            }));
            json!({"rtctrlRttP":{"attributes":{"type":direction},"children":entries}})
        };
        json!({"rtctrlAfCtrl":{"attributes":{"type":kind},"children":[
            policy("import", &self.import, &had.import),
            policy("export", &self.export, &had.export),
        ]}})
    }

    fn read(control: &Value) -> Result<Self, Error> {
        let mut targets = Self::default();
        for policy in children(control).filter_map(|child| child.get("rtctrlRttP")) {
            let slot = match attribute(policy, "type") {
                Some("import") => &mut targets.import,
                Some("export") => &mut targets.export,
                _ => continue,
            };
            for entry in children(policy).filter_map(|child| child.get("rtctrlRttEntry")) {
                slot.extend(community_of_dme(
                    attribute(entry, "rtt").unwrap_or(""),
                    "route-target:",
                )?);
            }
        }
        Ok(targets)
    }
}

/// A VRF as the DME holds it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ObservedVrf {
    pub(crate) distinguisher: Option<ExtendedCommunity>,
    pub(crate) families: BTreeMap<AddressFamily, Targets>,
    /// Whether the switch derives the distinguisher.
    pub(crate) derived: bool,
    /// The `encap` of an L3 VNI (`vxlan-50100`), when it has one.
    pub(crate) encap: Option<String>,
    /// EVPN route targets of the families that have a control for them.
    pub(crate) evpn: BTreeMap<AddressFamily, Targets>,
}

impl ObservedVrf {
    fn wanted(vrf: &Vrf) -> Self {
        let targets = Targets {
            import: vrf.imports().clone(),
            export: vrf.exports().clone(),
        };
        Self {
            distinguisher: vrf.distinguisher(),
            families: vrf
                .address_families()
                .iter()
                .map(|family| (*family, targets.clone()))
                .collect(),
            ..Self::default()
        }
    }

    /// Whether the VRF itself is `wanted`, its overlay aside.
    fn defines(&self, wanted: &Self) -> bool {
        self.distinguisher == wanted.distinguisher && self.families == wanted.families
    }

    fn into_vrf(self, name: VrfName) -> Result<Vrf, Error> {
        let mut import = BTreeSet::new();
        let mut export = BTreeSet::new();
        for targets in self.families.values() {
            import.extend(targets.import.iter().copied());
            export.extend(targets.export.iter().copied());
        }
        let vrf = Vrf::new(name, self.families.into_keys())
            .map_err(|_| Error::Response("VRF routes no address family"))?
            .import_targets(import)
            .export_targets(export);
        Ok(match self.distinguisher {
            Some(distinguisher) => vrf.route_distinguisher(distinguisher),
            None => vrf,
        })
    }
}

pub(crate) fn children(object: &Value) -> impl Iterator<Item = &Value> {
    object
        .get("children")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

pub(crate) fn attribute<'a>(object: &'a Value, name: &str) -> Option<&'a str> {
    object.pointer(&format!("/attributes/{name}"))?.as_str()
}

fn parse_vrf(body: &Value) -> Result<Option<ObservedVrf>, Error> {
    let items = body["imdata"]
        .as_array()
        .ok_or(Error::Response("missing VRF data"))?;
    let instance = match items.as_slice() {
        [] => return Ok(None),
        [item] => item
            .get("l3Inst")
            .ok_or(Error::Response("unexpected VRF data"))?,
        _ => return Err(Error::Response("ambiguous VRF data")),
    };
    let mut observed = ObservedVrf {
        encap: attribute(instance, "encap")
            .filter(|encap| encap.starts_with("vxlan-"))
            .map(str::to_owned),
        ..ObservedVrf::default()
    };
    for domain in children(instance).filter_map(|child| child.get("rtctrlDom")) {
        let distinguisher = attribute(domain, "rd").unwrap_or("");
        observed.derived = distinguisher == DERIVED_DISTINGUISHER;
        observed.distinguisher = community_of_dme(distinguisher, "rd:")?;
        for af in children(domain).filter_map(|child| child.get("rtctrlDomAf")) {
            let Some(family) = attribute(af, "type").and_then(family_of_type) else {
                continue;
            };
            observed.families.entry(family).or_default();
            for control in children(af).filter_map(|child| child.get("rtctrlAfCtrl")) {
                match attribute(control, "type") {
                    Some(EVPN_TYPE) => {
                        observed.evpn.insert(family, Targets::read(control)?);
                    }
                    Some(kind) if kind == family_type(family) => {
                        observed.families.insert(family, Targets::read(control)?);
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(Some(observed))
}

/// One request making the VRF `wanted`, deleting what `current` has beyond it.
fn vrf_payload(name: &str, wanted: &ObservedVrf, current: Option<&ObservedVrf>) -> Value {
    let empty = Targets::default();
    let mut families: Vec<Value> = wanted
        .families
        .iter()
        .map(|(family, targets)| {
            let had = current
                .and_then(|current| current.families.get(family))
                .unwrap_or(&empty);
            let kind = family_type(*family);
            json!({"rtctrlDomAf":{"attributes":{"type":kind},"children":[targets.control(kind, had)]}})
        })
        .collect();
    if let Some(current) = current {
        families.extend(
            current
                .families
                .keys()
                .filter(|family| !wanted.families.contains_key(family))
                .map(|family| {
                    json!({"rtctrlDomAf":{"attributes":{"type":family_type(*family),"status":"deleted"}}})
                }),
        );
    }
    let mut domain = json!({"name":name});
    // An unchanged distinguisher is not repeated: the switch may derive it.
    if current.is_none_or(|current| current.distinguisher != wanted.distinguisher) {
        domain["rd"] = json!(distinguisher_dme(wanted.distinguisher));
    }
    json!({"l3Inst":{"attributes":{"name":name},"children":[
        {"rtctrlDom":{"attributes":domain,"children":families}}
    ]}})
}

/// DME names of one family's static-route classes and paths.
struct RouteClasses {
    entity: &'static str,
    domain: &'static str,
    route: &'static str,
    next_hop: &'static str,
    host_length: u8,
    any: &'static str,
}

fn route_classes(family: AddressFamily) -> RouteClasses {
    match family {
        AddressFamily::Ipv4 => RouteClasses {
            entity: "ipv4",
            domain: "ipv4Dom",
            route: "ipv4Route",
            next_hop: "ipv4Nexthop",
            host_length: 32,
            any: "0.0.0.0/0",
        },
        AddressFamily::Ipv6 => RouteClasses {
            entity: "ipv6",
            domain: "ipv6Dom",
            route: "ipv6Route",
            next_hop: "ipv6Nexthop",
            host_length: 128,
            any: "::/0",
        },
    }
}

/// Where a static route lives in the DME.
struct RouteLocation {
    classes: RouteClasses,
    vrf: String,
    prefix: String,
    interface: &'static str,
    address: String,
}

impl RouteLocation {
    fn of(key: &StaticRouteKey) -> Self {
        let classes = route_classes(key.family());
        let (interface, address) = match key.next_hop() {
            NextHop::Address(address) => {
                ("unspecified", format!("{address}/{}", classes.host_length))
            }
            NextHop::Discard => ("null0", classes.any.to_owned()),
        };
        Self {
            vrf: key.vrf().map_or(DEFAULT_VRF, VrfName::as_str).to_owned(),
            prefix: key.destination().to_string(),
            classes,
            interface,
            address,
        }
    }

    fn domain_path(&self) -> String {
        format!(
            "/api/mo/sys/{}/inst/dom-{}.json",
            self.classes.entity, self.vrf
        )
    }

    fn route_path(&self) -> String {
        format!(
            "/api/mo/sys/{}/inst/dom-{}/rt-[{}].json",
            self.classes.entity, self.vrf, self.prefix
        )
    }

    fn next_hop_path(&self) -> String {
        format!(
            "/api/mo/sys/{}/inst/dom-{}/rt-[{}]/nh-[{}]-addr-[{}]-vrf-[{}].json",
            self.classes.entity, self.vrf, self.prefix, self.interface, self.address, self.vrf
        )
    }

    fn next_hop_attributes(&self) -> Value {
        json!({"nhIf":self.interface,"nhAddr":self.address,"nhVrf":self.vrf})
    }

    fn route_payload(&self, next_hop: Value) -> Value {
        json!({ (self.classes.route): {"attributes":{"prefix":self.prefix},
            "children":[{ (self.classes.next_hop): {"attributes":next_hop} }]}})
    }
}

impl Client {
    pub(crate) async fn read_vrf(&self, name: &str) -> Result<Option<ObservedVrf>, Error> {
        let path = format!("{}?rsp-subtree=full", vrf_path(name));
        let body = self.request(Method::GET, &path, None, true).await?;
        parse_vrf(&body)
    }

    async fn vrf_exists(&self, name: &str) -> Result<bool, Error> {
        let body = self
            .request(Method::GET, &vrf_path(name), None, true)
            .await?;
        Ok(!body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing VRF data"))?
            .is_empty())
    }

    async fn require_vrf(&self, name: Option<&VrfName>) -> Result<(), Error> {
        match name {
            Some(name) if !self.vrf_exists(name.as_str()).await? => {
                Err(Error::Configuration("VRF is not defined on the device"))
            }
            _ => Ok(()),
        }
    }

    async fn vrf_has_members(&self, name: &str) -> Result<bool, Error> {
        let path = format!(
            "/api/class/nwRtVrfMbr.json?query-target-filter=eq(nwRtVrfMbr.tDn,\"sys/inst-{name}\")"
        );
        let body = self.request(Method::GET, &path, None, true).await?;
        Ok(!complete_class_items(&body, "missing VRF membership data")?.is_empty())
    }

    pub(crate) async fn interface_table(
        &self,
        interface: &EthernetInterface,
    ) -> Result<String, Error> {
        let body = self
            .request(Method::GET, &membership_path(interface), None, true)
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing VRF membership data"))?;
        match items.as_slice() {
            [] => Ok(format!("sys/inst-{DEFAULT_VRF}")),
            [item] => item
                .pointer("/nwRtVrfMbr/attributes/tDn")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(Error::Response("missing VRF membership target")),
            _ => Err(Error::Response("ambiguous VRF membership")),
        }
    }

    /// The next hop's `(pref, tag)`, when the route exists.
    async fn read_next_hop(
        &self,
        location: &RouteLocation,
    ) -> Result<Option<(String, String)>, Error> {
        let body = self
            .request(Method::GET, &location.next_hop_path(), None, true)
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing static route data"))?;
        match items.as_slice() {
            [] => Ok(None),
            [item] => {
                let attributes = item
                    .get(location.classes.next_hop)
                    .and_then(|object| object.get("attributes"))
                    .ok_or(Error::Response("unexpected static route data"))?;
                let text = |name: &str, default: &str| {
                    attributes
                        .get(name)
                        .and_then(Value::as_str)
                        .unwrap_or(default)
                        .to_owned()
                };
                Ok(Some((text("pref", "1"), text("tag", "0"))))
            }
            _ => Err(Error::Response("ambiguous static route data")),
        }
    }

    async fn route_has_next_hops(&self, location: &RouteLocation) -> Result<bool, Error> {
        let path = format!("{}?rsp-subtree=children", location.route_path());
        let body = self.request(Method::GET, &path, None, true).await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing static route data"))?;
        Ok(items.iter().any(|item| {
            item.get(location.classes.route)
                .map(|route| {
                    children(route).any(|child| child.get(location.classes.next_hop).is_some())
                })
                .unwrap_or(false)
        }))
    }
}

impl Execute<EnsureVrf> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let name = operation.vrf.name();
            check_owned(name)?;
            let wanted = ObservedVrf::wanted(&operation.vrf);
            let current = self
                .read_vrf(name.as_str())
                .await
                .map_err(DriverError::Request)?;
            if current
                .as_ref()
                .is_some_and(|current| current.defines(&wanted))
            {
                return Ok(Change::Unchanged);
            }
            self.request(
                Method::POST,
                &vrf_path(name.as_str()),
                Some(vrf_payload(name.as_str(), &wanted, current.as_ref())),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveVrf> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let name = operation.name.as_str();
            check_owned(&operation.name)?;
            if !self.vrf_exists(name).await.map_err(DriverError::Request)? {
                return Ok(Change::Unchanged);
            }
            if self
                .vrf_has_members(name)
                .await
                .map_err(DriverError::Request)?
            {
                return Err(DriverError::Request(Error::Configuration(
                    "VRF still has member interfaces",
                )));
            }
            self.request(
                Method::POST,
                &vrf_path(name),
                Some(json!({"l3Inst":{"attributes":{"name":name,"status":"deleted"}}})),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<SetInterfaceVrf> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: SetInterfaceVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let interface = parse_interface(&operation.interface)?;
            let wanted = membership_target(&operation.membership);
            let current = self
                .interface_table(&interface)
                .await
                .map_err(DriverError::Request)?;
            if current == wanted {
                return Ok(Change::Unchanged);
            }
            if let VrfMembership::Vrf(name) = &operation.membership {
                self.require_vrf(Some(name))
                    .await
                    .map_err(DriverError::Request)?;
            }
            self.request(
                Method::POST,
                &crate::dme::interface_path(&interface),
                Some(
                    json!({"l1PhysIf":{"attributes":{"id":interface.as_str()},"children":[
                        {"nwRtVrfMbr":{"attributes":{"tDn":wanted}}}
                    ]}}),
                ),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetVrf> for Client {
    type Output = Option<Vrf>;

    fn execute<'a>(
        &'a self,
        operation: GetVrf,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            match self
                .read_vrf(operation.name.as_str())
                .await
                .map_err(DriverError::Request)?
            {
                Some(observed) => observed
                    .into_vrf(operation.name)
                    .map(Some)
                    .map_err(DriverError::Request),
                None => Ok(None),
            }
        }
    }
}

impl Execute<EnsureStaticRoute> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureStaticRoute,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let route = operation.route;
            let location = RouteLocation::of(route.key());
            let wanted = (
                route.administrative_distance().get().to_string(),
                route.route_tag().unwrap_or(0).to_string(),
            );
            if self
                .read_next_hop(&location)
                .await
                .map_err(DriverError::Request)?
                .as_ref()
                == Some(&wanted)
            {
                return Ok(Change::Unchanged);
            }
            self.require_vrf(route.vrf())
                .await
                .map_err(DriverError::Request)?;
            let mut next_hop = location.next_hop_attributes();
            next_hop["pref"] = json!(wanted.0);
            next_hop["tag"] = json!(wanted.1);
            self.request(
                Method::POST,
                &location.route_path(),
                Some(location.route_payload(next_hop)),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveStaticRoute> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveStaticRoute,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let location = RouteLocation::of(&operation.route);
            let mut writes = 0;
            if self
                .read_next_hop(&location)
                .await
                .map_err(DriverError::Request)?
                .is_none()
            {
                return Ok(Change::Unchanged);
            }
            let mut next_hop = location.next_hop_attributes();
            next_hop["status"] = json!("deleted");
            self.request(
                Method::POST,
                &location.route_path(),
                Some(location.route_payload(next_hop)),
                true,
            )
            .await
            .map_err(|error| after(writes, error))?;
            writes += 1;
            // The prefix goes with its last next hop.
            if !self
                .route_has_next_hops(&location)
                .await
                .map_err(|error| after(writes, error))?
            {
                let domain = json!({ (location.classes.domain): {"attributes":{"name":location.vrf},
                    "children":[{ (location.classes.route): {"attributes":{"prefix":location.prefix,"status":"deleted"}} }]}});
                self.request(Method::POST, &location.domain_path(), Some(domain), true)
                    .await
                    .map_err(|error| partial((writes, error)))?;
                writes += 1;
            }
            Ok(Change::from_writes(writes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn community(text: &str) -> ExtendedCommunity {
        text.parse().unwrap()
    }

    #[test]
    fn communities_use_the_dme_spelling_both_ways() {
        for (neutral, dme) in [
            ("65000:100", "as2-nn2:65000:100"),
            ("65000:70000", "as2-nn4:65000:70000"),
            ("192.0.2.1:7", "ipv4-nn2:192.0.2.1:7"),
            ("4200000000:7", "as4-nn2:4200000000:7"),
        ] {
            assert_eq!(community_body(community(neutral)), dme);
            assert_eq!(
                community_of_dme(&format!("rd:{dme}"), "rd:").unwrap(),
                Some(community(neutral))
            );
            assert_eq!(
                community_of_dme(&target_dme(community(neutral)), "route-target:").unwrap(),
                Some(community(neutral))
            );
        }
        assert_eq!(distinguisher_dme(None), NO_DISTINGUISHER);
        assert_eq!(community_of_dme(NO_DISTINGUISHER, "rd:").unwrap(), None);
        assert!(community_of_dme("rd:bogus:1:2", "rd:").is_err());
    }

    fn blue() -> Vrf {
        Vrf::new(
            VrfName::new("blue").unwrap(),
            [AddressFamily::Ipv4, AddressFamily::Ipv6],
        )
        .unwrap()
        .route_distinguisher(community("65000:1"))
        .import_targets([community("65000:1"), community("65000:2")])
        .export_targets([community("65000:1")])
    }

    #[test]
    fn a_written_vrf_reads_back_as_itself() {
        let wanted = ObservedVrf::wanted(&blue());
        let payload = vrf_payload("blue", &wanted, None);
        let observed = parse_vrf(&json!({"imdata":[payload]})).unwrap().unwrap();
        assert_eq!(observed, wanted);
        assert_eq!(
            observed.into_vrf(VrfName::new("blue").unwrap()).unwrap(),
            blue()
        );
    }

    #[test]
    fn a_vrf_update_deletes_what_is_no_longer_wanted() {
        let current = ObservedVrf::wanted(&blue());
        let narrowed = Vrf::new(VrfName::new("blue").unwrap(), [AddressFamily::Ipv4])
            .unwrap()
            .import_targets([community("65000:1")])
            .export_targets([community("65000:1")]);
        let payload = vrf_payload("blue", &ObservedVrf::wanted(&narrowed), Some(&current));
        let text = payload.to_string();
        assert!(text.contains(r#""rd":"unknown:unknown:0:0""#));
        assert!(text.contains(
            r#"{"rtctrlRttEntry":{"attributes":{"rtt":"route-target:as2-nn2:65000:2","status":"deleted"}}}"#
        ));
        assert!(text.contains(
            r#"{"rtctrlDomAf":{"attributes":{"status":"deleted","type":"ipv6-ucast"}}}"#
        ));
    }

    /// `rd auto` and EVPN targets, as NX-OS 9.3(6) returns them.
    #[test]
    fn an_overlay_is_not_part_of_the_vrf_itself() {
        let control = |kind: &str, target: &str| {
            json!({"rtctrlAfCtrl":{"attributes":{"type":kind},"children":[
                {"rtctrlRttP":{"attributes":{"type":"import"},"children":[
                    {"rtctrlRttEntry":{"attributes":{"rtt":target}}}]}}]}})
        };
        let body = json!({"imdata":[{"l3Inst":{
            "attributes":{"name":"blue","encap":"vxlan-50100"},"children":[
            {"rtctrlDom":{"attributes":{"name":"blue","rd":"rd:unknown:0:0"},"children":[
                {"rtctrlDomAf":{"attributes":{"type":"ipv4-ucast"},"children":[
                    control("ipv4-ucast", "route-target:as2-nn2:65000:1"),
                    control("l2vpn-evpn", "route-target:as2-nn2:65000:9")]}}]}}]}}]});
        let observed = parse_vrf(&body).unwrap().unwrap();
        assert!(observed.derived);
        assert_eq!(observed.encap.as_deref(), Some("vxlan-50100"));
        assert_eq!(
            observed.evpn[&AddressFamily::Ipv4].import,
            [community("65000:9")].into()
        );
        let vrf = Vrf::new(VrfName::new("blue").unwrap(), [AddressFamily::Ipv4])
            .unwrap()
            .import_targets([community("65000:1")]);
        assert!(observed.defines(&ObservedVrf::wanted(&vrf)));
        let wider = ObservedVrf::wanted(&vrf.clone().export_targets([community("65000:1")]));
        let payload = vrf_payload("blue", &wider, Some(&observed)).to_string();
        assert!(!payload.contains(r#""rd""#) && !payload.contains("evpn"));
        assert_eq!(
            observed.into_vrf(VrfName::new("blue").unwrap()).unwrap(),
            vrf
        );
    }

    #[test]
    fn routes_live_in_the_family_domain_of_their_vrf() {
        let key = StaticRouteKey::new(
            "10.20.0.0/16".parse().unwrap(),
            NextHop::Address("192.0.2.1".parse().unwrap()),
        )
        .unwrap()
        .in_vrf(VrfName::new("blue").unwrap());
        let location = RouteLocation::of(&key);
        assert_eq!(
            location.next_hop_path(),
            "/api/mo/sys/ipv4/inst/dom-blue/rt-[10.20.0.0/16]/nh-[unspecified]-addr-[192.0.2.1/32]-vrf-[blue].json"
        );
        let discard =
            StaticRouteKey::new("2001:db8::/32".parse().unwrap(), NextHop::Discard).unwrap();
        let location = RouteLocation::of(&discard);
        assert_eq!(
            location.next_hop_path(),
            "/api/mo/sys/ipv6/inst/dom-default/rt-[2001:db8::/32]/nh-[null0]-addr-[::/0]-vrf-[default].json"
        );
    }

    #[test]
    fn the_device_keeps_its_own_vrfs() {
        assert!(check_owned(&VrfName::new("default").unwrap()).is_err());
        assert!(check_owned(&VrfName::new("management").unwrap()).is_err());
        assert!(check_owned(&VrfName::new("blue").unwrap()).is_ok());
    }
}
