//! Prefix lists on NX-API REST (DME).
//!
//! A list `L` is `sys/rpm/pfxlistv4-[L]` or `pfxlistv6-[L]`, one `rtpfxEntry`
//! per network. Every entry permits, so their order does not matter: entries
//! already on the switch keep their sequence number, and the others are added
//! and deleted in the same request.
//!
//! `<prefix>-default`, which permits only a default route, belongs to the
//! driver: every neighbour that is sent nothing else shares it.

#![allow(clippy::manual_async_fn)]

use crate::neutral::after;
use crate::routing::{attribute, children, family_type};
use crate::{Client, DriverError, Error};
use network_device::{
    AddressFamily, Change, EnsurePrefixList, Execute, IpPrefix, PrefixList, PrefixListName,
    PrefixMatch, RemovePrefixList,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;

const POLICY_PATH: &str = "/api/mo/sys/rpm.json";
/// Distance between the sequence numbers of new entries, as NX-OS picks them.
const ORDER_STEP: u32 = 5;

fn rejected(message: &'static str) -> DriverError {
    DriverError::Request(Error::Configuration(message))
}

const fn list_class(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "rtpfxRuleV4",
        AddressFamily::Ipv6 => "rtpfxRuleV6",
    }
}

fn list_path(name: &str, family: AddressFamily) -> String {
    let kind = match family {
        AddressFamily::Ipv4 => "pfxlistv4",
        AddressFamily::Ipv6 => "pfxlistv6",
    };
    format!("/api/mo/sys/rpm/{kind}-[{name}].json?rsp-subtree=full&rsp-prop-include=config-only")
}

/// The entries of a list by sequence number; `None` for one that no
/// [`PrefixMatch`] describes.
pub(crate) type ObservedList = BTreeMap<u32, Option<PrefixMatch>>;

fn parse_entry(entry: &Value) -> Option<PrefixMatch> {
    if attribute(entry, "action") != Some("permit") {
        return None;
    }
    let network: IpPrefix = attribute(entry, "pfx")?.parse().ok()?;
    let length = |name| match attribute(entry, name) {
        None | Some("" | "0" | "unspecified") => Some(None),
        Some(text) => text.parse::<u8>().ok().map(Some),
    };
    if length("fromPfxLen")?.is_some() {
        return None;
    }
    match length("toPfxLen")? {
        Some(longest) => PrefixMatch::new(network, longest),
        None if attribute(entry, "criteria") == Some("inexact") => return None,
        None => PrefixMatch::exact(network),
    }
    .ok()
}

fn parse_list(list: &Value) -> Result<ObservedList, Error> {
    children(list)
        .filter_map(|child| child.get("rtpfxEntry"))
        .map(|entry| {
            let order = attribute(entry, "order")
                .and_then(|order| order.parse().ok())
                .ok_or(Error::Response("unexpected prefix-list entry"))?;
            Ok((order, parse_entry(entry)))
        })
        .collect()
}

/// Whether the list accepts exactly the entries of `wanted`.
fn holds(current: &ObservedList, wanted: &PrefixList) -> bool {
    current.len() == wanted.entries().len()
        && current
            .values()
            .all(|entry| entry.is_some_and(|entry| wanted.entries().contains(&entry)))
}

/// The policy object giving `wanted` its entries.
fn list_payload(wanted: &PrefixList, current: &ObservedList) -> Value {
    let kept: Vec<PrefixMatch> = current
        .values()
        .flatten()
        .copied()
        .filter(|entry| wanted.entries().contains(entry))
        .collect();
    // A deleted entry's number is not used again in the same request.
    let free = (1..)
        .map(|index| index * ORDER_STEP)
        .filter(|order| !current.contains_key(order));
    let mut entries: Vec<Value> = wanted
        .entries()
        .iter()
        .filter(|entry| !kept.contains(entry))
        .zip(free)
        .map(|(entry, order)| {
            let mut attributes = json!({"order":order.to_string(),"action":"permit",
                "pfx":entry.network().to_string()});
            if entry.longest() == entry.network().prefix_length() {
                attributes["criteria"] = "exact".into();
            } else {
                attributes["criteria"] = "inexact".into();
                attributes["toPfxLen"] = entry.longest().to_string().into();
            }
            json!({"rtpfxEntry":{"attributes":attributes}})
        })
        .collect();
    entries.extend(
        current
            .iter()
            .filter(|(_, entry)| !entry.is_some_and(|entry| kept.contains(&entry)))
            .map(|(order, _)| {
                json!({"rtpfxEntry":{"attributes":{"order":order.to_string(),"status":"deleted"}}})
            }),
    );
    json!({"rpmEntity":{"children":[{list_class(wanted.family()):
        {"attributes":{"name":wanted.name().as_str()},"children":entries}}]}})
}

impl Client {
    pub(crate) fn default_route_list(&self) -> String {
        format!("{}-default", self.policy_prefix())
    }

    pub(crate) async fn read_prefix_list(
        &self,
        name: &str,
        family: AddressFamily,
    ) -> Result<Option<ObservedList>, Error> {
        self.object(&list_path(name, family), list_class(family))
            .await?
            .as_ref()
            .map(parse_list)
            .transpose()
    }

    /// The policy object giving the switch the shared list that permits only
    /// a default route; `None` when it has it.
    pub(crate) async fn missing_default_route_list(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Value>, Error> {
        const INVALID: Error = Error::Configuration("policy prefix does not name a prefix list");
        let everything: IpPrefix = match family {
            AddressFamily::Ipv4 => "0.0.0.0/0",
            AddressFamily::Ipv6 => "::/0",
        }
        .parse()
        .expect("a default route is a prefix");
        let list = PrefixList::new(
            PrefixListName::new(self.default_route_list()).map_err(|_| INVALID)?,
            [PrefixMatch::exact(everything).expect("a default route has no host bits")],
        )
        .expect("one entry makes a list");
        let current = self.read_prefix_list(list.name().as_str(), family).await?;
        if current
            .as_ref()
            .is_some_and(|current| holds(current, &list))
        {
            return Ok(None);
        }
        Ok(Some(list_payload(&list, &current.unwrap_or_default())))
    }

    fn check_list_name(&self, name: &PrefixListName) -> Result<(), DriverError> {
        if name.as_str() == self.default_route_list() {
            return Err(rejected("this prefix list belongs to the driver"));
        }
        Ok(())
    }

    /// Whether a BGP neighbour of any VRF filters its routes with the list.
    async fn prefix_list_is_used(
        &self,
        name: &PrefixListName,
        family: AddressFamily,
    ) -> Result<bool, Error> {
        let path = format!(
            "/api/class/bgpPfxCtrlP.json?query-target-filter=eq(bgpPfxCtrlP.list,\"{}\")",
            name.as_str()
        );
        let body = self.request(Method::GET, &path, None, true).await?;
        let family = format!("/af-[{}]/", family_type(family));
        Ok(body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing DME object data"))?
            .iter()
            .filter_map(|item| item.get("bgpPfxCtrlP"))
            .any(|filter| {
                attribute(filter, "list") == Some(name.as_str())
                    && attribute(filter, "dn").is_none_or(|dn| dn.contains(&family))
            }))
    }
}

impl Execute<EnsurePrefixList> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: EnsurePrefixList,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let list = operation.list;
            self.check_list_name(list.name())?;
            let current = self
                .read_prefix_list(list.name().as_str(), list.family())
                .await
                .map_err(DriverError::Request)?;
            if current
                .as_ref()
                .is_some_and(|current| holds(current, &list))
            {
                return Ok(Change::Unchanged);
            }
            self.request(
                Method::POST,
                POLICY_PATH,
                Some(list_payload(&list, &current.unwrap_or_default())),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

impl Execute<RemovePrefixList> for Client {
    type Output = Change;

    fn execute<'a>(
        &'a self,
        operation: RemovePrefixList,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + 'a {
        async move {
            let RemovePrefixList { name, family } = operation;
            self.check_list_name(&name)?;
            if self
                .read_prefix_list(name.as_str(), family)
                .await
                .map_err(DriverError::Request)?
                .is_none()
            {
                return Ok(Change::Unchanged);
            }
            // NX-OS would delete it and leave the neighbour without its filter.
            if self
                .prefix_list_is_used(&name, family)
                .await
                .map_err(DriverError::Request)?
            {
                return Err(rejected("a BGP neighbour still uses the prefix list"));
            }
            self.request(
                Method::POST,
                POLICY_PATH,
                Some(
                    json!({"rpmEntity":{"children":[{list_class(family):{"attributes":
                    {"name":name.as_str(),"status":"deleted"}}}]}}),
                ),
                true,
            )
            .await
            .map_err(|error| after(0, error))?;
            Ok(Change::from_writes(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(network: &str, longest: u8) -> PrefixMatch {
        PrefixMatch::new(network.parse().unwrap(), longest).unwrap()
    }

    fn list(entries: &[PrefixMatch]) -> PrefixList {
        PrefixList::new(
            PrefixListName::new("blue").unwrap(),
            entries.iter().copied(),
        )
        .unwrap()
    }

    fn written(payload: &Value) -> ObservedList {
        parse_list(
            payload
                .pointer("/rpmEntity/children/0/rtpfxRuleV4")
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_written_list_reads_back_as_itself() {
        let wanted = list(&[entry("10.20.0.0/16", 24), entry("192.0.2.0/24", 24)]);
        let observed = written(&list_payload(&wanted, &ObservedList::new()));
        assert!(holds(&observed, &wanted));
        assert_eq!(observed.keys().copied().collect::<Vec<_>>(), [5, 10]);
        assert!(!holds(&observed, &list(&[entry("10.20.0.0/16", 24)])));
        assert!(!holds(
            &observed,
            &list(&[entry("10.20.0.0/16", 25), entry("192.0.2.0/24", 24)])
        ));
    }

    #[test]
    fn an_edit_touches_only_the_entries_that_differ() {
        let kept = entry("10.20.0.0/16", 24);
        let current = ObservedList::from([
            (5, Some(kept)),
            (10, Some(entry("192.0.2.0/24", 24))),
            (20, None),
        ]);
        let payload = list_payload(&list(&[kept, entry("192.0.2.0/24", 28)]), &current);
        assert_eq!(
            payload
                .pointer("/rpmEntity/children/0/rtpfxRuleV4/children")
                .unwrap(),
            &json!([
                {"rtpfxEntry":{"attributes":{"order":"15","action":"permit","pfx":"192.0.2.0/24",
                    "criteria":"inexact","toPfxLen":"28"}}},
                {"rtpfxEntry":{"attributes":{"order":"10","status":"deleted"}}},
                {"rtpfxEntry":{"attributes":{"order":"20","status":"deleted"}}},
            ])
        );
    }

    #[test]
    fn an_entry_that_permits_something_else_is_not_mistaken() {
        for attributes in [
            json!({"action":"deny","pfx":"10.0.0.0/8","criteria":"exact"}),
            json!({"action":"permit","pfx":"10.0.0.0/8","criteria":"inexact","fromPfxLen":"16","toPfxLen":"24"}),
            json!({"action":"permit","pfx":"10.0.0.0/8","criteria":"inexact","fromPfxLen":"0","toPfxLen":"0"}),
        ] {
            assert_eq!(parse_entry(&json!({"attributes":attributes})), None);
        }
    }
}
