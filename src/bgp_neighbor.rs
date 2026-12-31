//! BGP neighbours of a VRF on NX-API REST (DME).
//!
//! A neighbour is `bgpPeer` `peer-[address]` in the VRF's `bgpDom`, with one
//! `bgpPeerAf` holding the prefix list it is filtered by (`bgpPfxCtrlP`) and
//! its limit (`bgpMaxPfxP`). All of it goes in one request, so the session
//! never runs without them.
//!
//! The switch returns a password only in an encoded form, always the same one
//! for the same password. The driver therefore writes the wanted password,
//! which does not disturb a session already using it, and compares the encoded
//! form before and after.
//!
//! NX-OS accepts a neighbour with a missing prefix list, which then filters
//! nothing, and one with the switch's own AS number, which is an internal
//! session. Both are checked first.

#![allow(clippy::manual_async_fn)]

use crate::bgp::{PROCESS_PATH, SYSTEM_PATH, parse_asn};
use crate::neutral::after;
use crate::routing::{attribute, check_owned, children, family_type};
use crate::{Client, DriverError, Error};
use network_device::{
    AddressFamily, BgpAdvertisement, BgpNeighbor, BgpNeighborState, BgpPassword, BgpSessionState,
    Change, EnsureBgpNeighbor, Execute, GetBgpNeighbor, PrefixLimit, PrefixListName,
    RemoveBgpNeighbor, VrfName,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::future::Future;
use std::net::IpAddr;

/// Longest description NX-OS takes.
const MAX_DESCRIPTION: usize = 80;

fn rejected(message: &'static str) -> DriverError {
    DriverError::Request(Error::Configuration(message))
}

/// The part of a description the switch can hold.
fn description(neighbor: &BgpNeighbor) -> &str {
    let text = neighbor.description_text().unwrap_or_default();
    &text[..text.floor_char_boundary(MAX_DESCRIPTION)]
}

const fn enabled(value: bool) -> &'static str {
    if value { "enabled" } else { "disabled" }
}

/// A neighbour as the DME holds it. It has no `Debug`: `password` is a secret.
struct ObservedNeighbor {
    object: Value,
}

impl ObservedNeighbor {
    /// The encoded password, when the session has one.
    fn password(&self) -> Option<&str> {
        attribute(&self.object, "password").filter(|text| !text.is_empty())
    }

    fn families(&self) -> impl Iterator<Item = (&str, &Value)> {
        children(&self.object)
            .filter_map(|child| child.get("bgpPeerAf"))
            .filter_map(|family| Some((attribute(family, "type")?, family)))
    }

    fn family(&self, family: AddressFamily) -> Option<&Value> {
        self.families()
            .find(|(kind, _)| *kind == family_type(family))
            .map(|(_, object)| object)
    }

    /// The settings, when the operations can express them.
    fn settings(&self, vrf: &VrfName, peer: IpAddr, default_list: &str) -> Option<BgpNeighbor> {
        let object = &self.object;
        if self.families().count() != 1 || attribute(object, "adminSt") == Some("disabled") {
            return None;
        }
        let family = self.family(AddressFamily::of(peer))?;
        let filter = |direction| {
            children(family)
                .filter_map(|child| child.get("bgpPfxCtrlP"))
                .find(|filter| attribute(filter, "direction") == Some(direction))
                .and_then(|filter| attribute(filter, "list"))
                .filter(|list| !list.is_empty())
        };
        let limit = children(family).find_map(|child| child.get("bgpMaxPfxP"))?;
        if attribute(limit, "action") != Some("restart") {
            return None;
        }
        let advertisement = match (
            attribute(family, "defOrg") == Some("enabled"),
            filter("out"),
        ) {
            (false, None) => BgpAdvertisement::VrfRoutes,
            (true, Some(list)) if list == default_list => BgpAdvertisement::DefaultRoute,
            _ => return None,
        };
        let settings = BgpNeighbor::new(
            vrf.clone(),
            peer,
            parse_asn(attribute(object, "asn")?)?,
            PrefixListName::new(filter("in")?).ok()?,
            PrefixLimit::new(
                attribute(limit, "maxPfx")?.parse().ok()?,
                attribute(limit, "restartTime")?.parse().ok()?,
            ),
        )
        .advertise(advertisement)
        .as_override(attribute(family, "asOverride") == Some("enabled"));
        Some(match attribute(object, "name") {
            None | Some("") => settings,
            Some(text) => settings.description(text),
        })
    }

    fn entry(&self) -> Option<&Value> {
        children(&self.object).find_map(|child| child.get("bgpPeerEntry"))
    }

    fn session(&self) -> BgpSessionState {
        // The entry appears some time after the neighbour.
        let Some(entry) = self.entry() else {
            return BgpSessionState::Idle;
        };
        match attribute(entry, "operSt") {
            Some("established") => BgpSessionState::Established,
            Some("open-confirm") => BgpSessionState::OpenConfirm,
            Some("open-sent") => BgpSessionState::OpenSent,
            Some("active") => BgpSessionState::Active,
            Some("connect") => BgpSessionState::Connect,
            Some("shut") if attribute(entry, "shutStQual") == Some("exceeded-pfxlimit") => {
                BgpSessionState::LimitExceeded
            }
            _ => BgpSessionState::Idle,
        }
    }

    fn accepted_prefixes(&self, family: AddressFamily) -> Option<u32> {
        if self.session() != BgpSessionState::Established {
            return None;
        }
        children(self.entry()?)
            .filter_map(|child| child.get("bgpPeerAfEntry"))
            .find(|entry| attribute(entry, "type") == Some(family_type(family)))
            .and_then(|entry| attribute(entry, "acceptedPaths")?.parse().ok())
    }
}

/// Whether the switch already has every setting of `wanted`.
fn matches(current: &ObservedNeighbor, wanted: &BgpNeighbor, default_list: &str) -> bool {
    let kept = description(wanted);
    let wanted = with_description(wanted, kept);
    current.settings(wanted.vrf(), wanted.peer(), default_list) == Some(wanted)
}

/// `neighbor` with `text` as its description.
fn with_description(neighbor: &BgpNeighbor, text: &str) -> BgpNeighbor {
    let copy = BgpNeighbor::new(
        neighbor.vrf().clone(),
        neighbor.peer(),
        neighbor.peer_asn(),
        neighbor.accept().clone(),
        neighbor.limit(),
    )
    .advertise(neighbor.advertisement())
    .as_override(neighbor.overrides_as());
    if text.is_empty() {
        copy
    } else {
        copy.description(text)
    }
}

/// The neighbour in its place below the BGP process.
fn in_process(vrf: &VrfName, attributes: Value, children: Vec<Value>) -> Value {
    json!({"bgpInst":{"children":[{"bgpDom":{"attributes":{"name":vrf.as_str()},"children":[
        {"bgpPeer":{"attributes":attributes,"children":children}}]}}]}})
}

fn password_attributes(attributes: &mut Value, password: &str) {
    attributes["passwdType"] = "0".into();
    attributes["password"] = password.into();
}

fn neighbor_payload(
    wanted: &BgpNeighbor,
    password: Option<&BgpPassword>,
    current: Option<&ObservedNeighbor>,
    default_list: &str,
) -> Value {
    let mut attributes = json!({"addr":wanted.peer().to_string(),
        "asn":wanted.peer_asn().get().to_string(),"name":description(wanted),"adminSt":"enabled"});
    match password {
        Some(password) => password_attributes(&mut attributes, password.expose()),
        None if current.is_some_and(|current| current.password().is_some()) => {
            password_attributes(&mut attributes, "");
        }
        None => {}
    }
    let default_only = wanted.advertisement() == BgpAdvertisement::DefaultRoute;
    let limit = wanted.limit();
    let mut policies = vec![
        json!({"bgpPfxCtrlP":{"attributes":{"direction":"in","list":wanted.accept().as_str()}}}),
        json!({"bgpMaxPfxP":{"attributes":{"maxPfx":limit.maximum.to_string(),
            "action":"restart","restartTime":limit.restart_after_minutes.to_string()}}}),
    ];
    if default_only {
        policies
            .push(json!({"bgpPfxCtrlP":{"attributes":{"direction":"out","list":default_list}}}));
    } else if current.is_some() {
        policies.push(json!({"bgpPfxCtrlP":{"attributes":{"direction":"out","status":"deleted"}}}));
    }
    let family = family_type(wanted.family());
    let mut families = vec![json!({"bgpPeerAf":{"attributes":{"type":family,
        "asOverride":enabled(wanted.overrides_as()),"defOrg":enabled(default_only)},
        "children":policies}})];
    families.extend(
        current
            .into_iter()
            .flat_map(ObservedNeighbor::families)
            .filter(|(kind, _)| *kind != family)
            .map(|(kind, _)| json!({"bgpPeerAf":{"attributes":{"type":kind,"status":"deleted"}}})),
    );
    in_process(wanted.vrf(), attributes, families)
}

impl Client {
    async fn read_neighbor(
        &self,
        vrf: &VrfName,
        peer: IpAddr,
    ) -> Result<Option<ObservedNeighbor>, Error> {
        let path = format!(
            "/api/mo/sys/bgp/inst/dom-{}/peer-[{peer}].json?rsp-subtree=full",
            vrf.as_str()
        );
        Ok(self
            .object(&path, "bgpPeer")
            .await?
            .map(|object| ObservedNeighbor { object }))
    }

    /// Checks what NX-OS would accept although the neighbour could not work,
    /// or would work without its filter.
    async fn check_neighbor(&self, neighbor: &BgpNeighbor) -> Result<(), DriverError> {
        match self.process_asn().await.map_err(DriverError::Request)? {
            None => return Err(rejected("the switch runs no BGP process")),
            Some(asn) if asn == neighbor.peer_asn() => {
                return Err(rejected("the neighbour has the switch's own AS number"));
            }
            Some(_) => {}
        }
        if !self
            .read_instance(neighbor.vrf())
            .await
            .map_err(DriverError::Request)?
            .ok_or_else(|| rejected("the VRF has no BGP instance"))?
            .has_family(neighbor.family())
        {
            return Err(rejected(
                "the VRF's BGP instance does not carry the neighbour's address family",
            ));
        }
        if neighbor.accept().as_str() == self.default_route_list() {
            return Err(rejected("this prefix list belongs to the driver"));
        }
        // An empty list permits everything.
        if self
            .read_prefix_list(neighbor.accept().as_str(), neighbor.family())
            .await
            .map_err(DriverError::Request)?
            .is_none_or(|list| list.is_empty())
        {
            return Err(rejected("the neighbour's prefix list is not defined"));
        }
        Ok(())
    }
}

impl Execute<EnsureBgpNeighbor> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsureBgpNeighbor,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let EnsureBgpNeighbor { neighbor, password } = operation;
            let (vrf, peer) = (neighbor.vrf(), neighbor.peer());
            check_owned(vrf)?;
            self.check_neighbor(&neighbor).await?;
            let default_list = self.default_route_list();
            let policy = match neighbor.advertisement() {
                BgpAdvertisement::VrfRoutes => None,
                BgpAdvertisement::DefaultRoute => self
                    .missing_default_route_list(neighbor.family())
                    .await
                    .map_err(DriverError::Request)?,
            };
            let current = self
                .read_neighbor(vrf, peer)
                .await
                .map_err(DriverError::Request)?;
            let had_password = current.as_ref().and_then(ObservedNeighbor::password);
            if policy.is_none()
                && let Some(current) = &current
                && matches(current, &neighbor, &default_list)
                && had_password.is_some() == password.is_some()
            {
                let Some(password) = &password else {
                    return Ok(Change::Unchanged);
                };
                let mut attributes = json!({"addr":peer.to_string()});
                password_attributes(&mut attributes, password.expose());
                self.request(
                    Method::POST,
                    PROCESS_PATH,
                    Some(in_process(vrf, attributes, vec![])),
                    true,
                )
                .await
                .map_err(|error| after(0, error))?;
                let written = self
                    .read_neighbor(vrf, peer)
                    .await
                    .map_err(|error| after(1, error))?;
                let has_password = written.as_ref().and_then(ObservedNeighbor::password);
                return Ok(if has_password == had_password {
                    Change::Unchanged
                } else {
                    Change::from_writes(1)
                });
            }
            let process = neighbor_payload(
                &neighbor,
                password.as_ref(),
                current.as_ref(),
                &default_list,
            );
            let mut objects: Vec<Value> = policy.into_iter().collect();
            objects.push(json!({"bgpEntity":{"children":[process]}}));
            self.request(
                Method::POST,
                SYSTEM_PATH,
                Some(json!({"topSystem":{"children":objects}})),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemoveBgpNeighbor> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemoveBgpNeighbor,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let RemoveBgpNeighbor { vrf, peer } = operation;
            check_owned(&vrf)?;
            if self
                .read_neighbor(&vrf, peer)
                .await
                .map_err(DriverError::Request)?
                .is_none()
            {
                return Ok(Change::Unchanged);
            }
            self.request(
                Method::POST,
                PROCESS_PATH,
                Some(in_process(
                    &vrf,
                    json!({"addr":peer.to_string(),"status":"deleted"}),
                    vec![],
                )),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<GetBgpNeighbor> for Client {
    type Output = Option<BgpNeighborState>;

    fn execute<'a>(
        &'a self,
        operation: GetBgpNeighbor,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let GetBgpNeighbor { vrf, peer } = operation;
            Ok(self
                .read_neighbor(&vrf, peer)
                .await
                .map_err(DriverError::Request)?
                .map(|observed| BgpNeighborState {
                    settings: observed.settings(&vrf, peer, &self.default_route_list()),
                    password_protected: observed.password().is_some(),
                    session: observed.session(),
                    accepted_prefixes: observed.accepted_prefixes(AddressFamily::of(peer)),
                }))
        }
    }
}
