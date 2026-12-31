use async_trait::async_trait;
use network_device::{
    AccessEntry, AccessList, AccessListName, AdministrativeState, AttachBandwidthPolicy,
    BandwidthLimit, BandwidthLimits, BandwidthPolicy as NeutralPolicy, BitsPerSecond, Change,
    DetachBandwidthPolicy, DeviceError, DriverConnector, EnsureAccessList, EnsureBandwidthPolicy,
    ErrorKind, GetInterfacePolicies, GetInterfaceState, InterfaceName, PolicyName as NeutralName,
    PolicyScope, RemoveAccessList, Run, SetInterfaceState, operation,
};
use nxapi::{
    AssignBandwidthPolicy, Client, ClientBuilder, DefineIpBandwidthPolicy, Direction,
    EnforcementOperation as Op, Error, IpAddress, IpMatch, IpQosClassifier, NxapiAuthentication,
    NxapiConnector, SessionStore, SessionStoreError, StoredSession,
};
use serde_json::{Value, json};
use std::{num::NonZeroU64, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
    task::JoinHandle,
};

#[derive(Clone)]
struct TestSessionStore(watch::Sender<Option<StoredSession>>);

impl TestSessionStore {
    fn new() -> Self {
        let (sender, _) = watch::channel(None);
        Self(sender)
    }

    fn saved(&self) -> Option<StoredSession> {
        self.0.borrow().clone()
    }
}

#[async_trait]
impl SessionStore for TestSessionStore {
    async fn load(&self, _: &str) -> Result<Option<StoredSession>, SessionStoreError> {
        Ok(self.saved())
    }

    async fn save(&self, _: &str, session: &StoredSession) -> Result<(), SessionStoreError> {
        self.0.send_replace(Some(session.clone()));
        Ok(())
    }

    async fn delete(&self, _: &str) -> Result<(), SessionStoreError> {
        self.0.send_replace(None);
        Ok(())
    }
}

#[derive(Debug)]
struct Recorded {
    head: String,
    body: Value,
}

async fn server(responses: Vec<(u16, String)>) -> (String, JoinHandle<Vec<Recorded>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut records = vec![];
        for (status, body) in responses {
            let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut data = Vec::new();
            let header_end = loop {
                let byte = socket.read_u8().await.unwrap();
                data.push(byte);
                if data.ends_with(b"\r\n\r\n") {
                    break data.len();
                }
            };
            let head = String::from_utf8(data).unwrap();
            let length = head
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut payload = vec![0; length];
            socket.read_exact(&mut payload).await.unwrap();
            records.push(Recorded {
                head,
                body: if length == 0 {
                    Value::Null
                } else {
                    serde_json::from_slice(&payload).unwrap()
                },
            });
            let redirect = if status == 302 {
                "Location: http://127.0.0.1:1/leak\r\n"
            } else {
                ""
            };
            let response = format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{redirect}\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            assert!(header_end > 0);
        }
        records
    });
    (origin, task)
}

fn client_builder(origin: &str) -> ClientBuilder {
    Client::builder(origin)
        .allow_http(true)
        .policy_prefix("edge")
}
fn client(origin: &str) -> Client {
    let mut c = client_builder(origin).build().unwrap();
    c.set_session_cookie("APIC-cookie=test-token").unwrap();
    c
}
fn interface() -> nxapi::EthernetInterface {
    "Ethernet1/10".parse().unwrap()
}
fn throttle(direction: Direction) -> Op {
    Op::Throttle {
        interface: interface(),
        direction,
        rate_bps: NonZeroU64::new(10_000_000).unwrap(),
        burst_bytes: NonZeroU64::new(8192),
    }
}
fn success() -> (u16, String) {
    (200, r#"{"imdata":[]}"#.into())
}

#[tokio::test]
async fn connector_authenticates_client_with_resolved_credentials() {
    let (url, task) = server(vec![(
        200,
        json!({"imdata":[{"aaaLogin":{"attributes":{"token":"secret","refreshTimeoutSeconds":"600"}}}]}).to_string(),
    )])
    .await;
    let target = client_builder(&url);

    let client = NxapiConnector
        .connect(
            &target,
            NxapiAuthentication::new("operator", "resolved-password"),
        )
        .await
        .unwrap();

    assert!(client.session_metadata().is_some());
    let requests = task.await.unwrap();
    assert_eq!(
        requests[0].body,
        json!({"aaaUser":{"attributes":{"name":"operator","pwd":"resolved-password"}}})
    );
}

fn named_policy() -> (nxapi::PolicyName, nxapi::BandwidthPolicy) {
    (
        "rate-10m".parse().unwrap(),
        nxapi::BandwidthPolicy {
            rate_bps: NonZeroU64::new(10_000_000).unwrap(),
            burst_bytes: NonZeroU64::new(8192),
        },
    )
}

#[tokio::test]
async fn operational_edsl_sets_interface_state_through_existing_apply() {
    let (url, task) = server(vec![success()]).await;
    let client = client(&url);
    let interface = InterfaceName::try_from("Ethernet1/10").unwrap();

    let report = operation(SetInterfaceState::new(
        interface,
        AdministrativeState::Disabled,
    ))
    .run(&client)
    .await
    .unwrap();

    assert_eq!(report, Change::Changed { writes: 1 });
    let records = task.await.unwrap();
    assert!(
        records[0]
            .head
            .starts_with("POST /api/mo/sys/intf/phys-[eth1/10].json ")
    );
    assert_eq!(records[0].body["l1PhysIf"]["attributes"]["adminSt"], "down");
}

#[tokio::test]
async fn operational_edsl_reads_interface_state_through_existing_client() {
    let response = json!({
        "imdata": [{"l1PhysIf": {"attributes": {"adminSt": "up"}}}]
    })
    .to_string();
    let (url, task) = server(vec![(200, response)]).await;
    let client = client(&url);
    let interface = InterfaceName::try_from("Ethernet1/10").unwrap();

    let state = operation(GetInterfaceState::new(interface))
        .run(&client)
        .await
        .unwrap();

    assert_eq!(state, AdministrativeState::Enabled);
    let records = task.await.unwrap();
    assert!(
        records[0]
            .head
            .starts_with("GET /api/mo/sys/intf/phys-[eth1/10].json ")
    );
}

fn policy_present() -> (u16, String) {
    (
        200,
        json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m"}}}]}).to_string(),
    )
}

fn ip_policy_present(class_name: &str) -> (u16, String) {
    (
        200,
        json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m"},
            "children":[{"ipqosMatchCMap":{"attributes":{"name":class_name},
                "children":[{"ipqosPolice":{"attributes":{"cirRate":"10000000"}}}]}}]
        }}]})
        .to_string(),
    )
}

fn ip_classifier_preflight() -> Vec<(u16, String)> {
    vec![
        ip_policy_present("classifier-42"),
        (
            200,
            json!({"imdata":[{"ipqosCMapInst":{"attributes":{"name":"classifier-42","matchType":"match-all"},
                "children":[{"ipqosAcl":{"attributes":{"name":"classifier-42"}}}]}}]})
            .to_string(),
        ),
        (
            200,
            json!({"imdata":[{"ipv4aclACL":{"attributes":{"name":"classifier-42"},
            "children":[{"ipv4aclACE":{"attributes":{
                "srcPrefix":"192.0.2.42","srcPrefixLength":"32",
                "dstPrefix":"0.0.0.0","dstPrefixLength":"0","protocol":"ip",
                "action":"permit","seqNum":"10"
            }}}]}}]})
            .to_string(),
        ),
        (200, json!({"totalCount":"0","imdata":[]}).to_string()),
        (
            200,
            json!({"totalCount":"1","imdata":[{"ipqosMatchCMap":{"attributes":{
                "name":"classifier-42",
                "dn":"sys/ipqos/dflt/p/name-rate-10m/cmap-classifier-42"
            }}}]})
            .to_string(),
        ),
        (
            200,
            json!({"totalCount":"1","imdata":[{"ipqosAcl":{"attributes":{
                "name":"classifier-42",
                "dn":"sys/ipqos/dflt/c/name-classifier-42/acl-classifier-42"
            }}}]})
            .to_string(),
        ),
    ]
}

#[tokio::test]
async fn removes_only_unattached_unshared_ip_policy_objects() {
    let mut responses = ip_classifier_preflight();
    responses.extend([success(), success(), success()]);
    let (url, task) = server(responses).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let report = client(&url)
        .remove_ip_policy(&classifier, &named_policy().0)
        .await
        .unwrap();
    assert_eq!(report.requests_completed, 3);
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 9);
    assert!(
        requests[3]
            .head
            .starts_with("GET /api/class/ipqosInst.json ")
    );
    assert!(
        requests[4]
            .head
            .starts_with("GET /api/class/ipqosMatchCMap.json ")
    );
    assert!(
        requests[5]
            .head
            .starts_with("GET /api/class/ipqosAcl.json ")
    );
    assert!(
        requests[6]
            .head
            .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
    );
    assert!(
        requests[7]
            .head
            .starts_with("POST /api/mo/sys/ipqos/dflt/c.json ")
    );
    assert!(
        requests[8]
            .head
            .starts_with("POST /api/mo/sys/acl/ipv4.json ")
    );
}

#[tokio::test]
async fn ip_policy_removal_refuses_shared_classifier_without_writing() {
    let mut responses = ip_classifier_preflight();
    responses[4] = (
        200,
        json!({"totalCount":"1","imdata":[{"ipqosMatchCMap":{"attributes":{
            "name":"classifier-42",
            "dn":"sys/ipqos/dflt/p/name-other-policy/cmap-classifier-42"
        }}}]})
        .to_string(),
    );
    responses.truncate(5);
    let (url, task) = server(responses).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let failure = client(&url)
        .remove_ip_policy(&classifier, &named_policy().0)
        .await
        .unwrap_err();
    assert_eq!(failure.requests_completed, 0);
    assert!(matches!(failure.source, Error::Configuration(_)));
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|request| request.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn ip_policy_removal_refuses_attached_policy_without_writing() {
    let mut responses = ip_classifier_preflight();
    responses[3] = (
        200,
        json!({"totalCount":"1","imdata":[{"ipqosInst":{"attributes":{"name":"rate-10m"}}}]})
            .to_string(),
    );
    responses.truncate(4);
    let (url, task) = server(responses).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let failure = client(&url)
        .remove_ip_policy(&classifier, &named_policy().0)
        .await
        .unwrap_err();
    assert_eq!(failure.requests_completed, 0);
    assert!(matches!(failure.source, Error::Configuration(_)));
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|request| request.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn policy_removal_refuses_incomplete_attachment_listing() {
    let (url, task) = server(vec![(
        200,
        json!({"totalCount":"2","imdata":[]}).to_string(),
    )])
    .await;
    let failure = client(&url)
        .remove_policy(&named_policy().0)
        .await
        .unwrap_err();
    assert!(matches!(failure, Error::Response(_)));
    assert_eq!(task.await.unwrap().len(), 1);
}

#[tokio::test]
async fn ip_policy_removal_reports_partial_delete() {
    let mut responses = ip_classifier_preflight();
    responses.extend([success(), (500, json!({"imdata":[]}).to_string())]);
    let (url, task) = server(responses).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let failure = client(&url)
        .remove_ip_policy(&classifier, &named_policy().0)
        .await
        .unwrap_err();
    assert_eq!(failure.requests_completed, 1);
    assert_eq!(task.await.unwrap().len(), 8);
}

#[tokio::test]
async fn defines_ip_classified_policy_with_guarded_dme_writes() {
    let (url, task) = server(vec![
        success(),
        success(),
        success(),
        success(),
        success(),
        success(),
    ])
    .await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let (name, policy) = named_policy();
    let report = client(&url)
        .define_ip_policy(&classifier, &name, &policy)
        .await
        .unwrap();
    assert_eq!(report.requests_completed, 3);

    let requests = task.await.unwrap();
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/mo/sys/acl/ipv4/name-classifier-42.json ")
    );
    assert!(
        requests[1]
            .head
            .starts_with("GET /api/mo/sys/ipqos/dflt/c/name-classifier-42.json ")
    );
    assert!(
        requests[2]
            .head
            .starts_with("GET /api/mo/sys/ipqos/dflt/p/name-rate-10m.json ")
    );
    assert!(
        requests[3]
            .head
            .starts_with("POST /api/mo/sys/acl/ipv4.json ")
    );
    let ace = &requests[3].body["ipv4aclAF"]["children"][0]["ipv4aclACL"]["children"][0]["ipv4aclACE"]
        ["attributes"];
    assert_eq!(ace["srcPrefix"], "192.0.2.42");
    assert_eq!(ace["srcPrefixLength"], "32");
    assert_eq!(ace["dstPrefixLength"], "0");
    assert_eq!(ace["protocol"], "ip");
    assert!(
        requests[4]
            .head
            .starts_with("POST /api/mo/sys/ipqos/dflt/c/name-classifier-42.json ")
    );
    assert_eq!(
        requests[4].body["ipqosCMapInst"]["children"][0]["ipqosAcl"]["attributes"]["name"],
        "classifier-42"
    );
    let class = &requests[5].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"]["children"][0]
        ["ipqosMatchCMap"];
    assert_eq!(class["attributes"]["name"], "classifier-42");
    assert_eq!(
        class["children"][0]["ipqosPolice"]["attributes"]["cirRate"],
        "10000000"
    );
}

#[tokio::test]
async fn operational_edsl_defines_and_assigns_ipv4_and_ipv6_classified_policies() {
    for (classifier_name, address, family, acl_family, direction, suffix) in [
        (
            "classifier-v4",
            "192.0.2.42",
            "ipv4",
            "ipv4aclAF",
            Direction::Ingress,
            "in",
        ),
        (
            "classifier-v6",
            "2001:db8::42",
            "ipv6",
            "ipv6aclAF",
            Direction::Egress,
            "out",
        ),
    ] {
        let (url, task) = server(vec![
            success(),        // ACL preflight
            success(),        // class-map preflight
            success(),        // policy-map preflight
            success(),        // ACL creation
            success(),        // class-map creation
            success(),        // policy-map creation
            policy_present(), // assignment policy preflight
            success(),        // attachment preflight
            success(),        // interface attachment
        ])
        .await;
        let client = client(&url);
        let (name, policy) = named_policy();
        let classifier = IpQosClassifier::new(
            classifier_name,
            IpMatch::source(address.parse::<IpAddress>().unwrap()),
        )
        .unwrap();
        let interface = interface();

        operation(DefineIpBandwidthPolicy::new(
            classifier,
            name.clone(),
            policy,
        ))
        .then(operation(AssignBandwidthPolicy::new(
            name, interface, direction,
        )))
        .run(&client)
        .await
        .unwrap();

        let requests = task.await.unwrap();
        assert_eq!(requests.len(), 9);
        assert!(
            requests[3]
                .head
                .starts_with(&format!("POST /api/mo/sys/acl/{family}.json "))
        );
        let acl = &requests[3].body[acl_family]["children"][0];
        let ace = &acl[if family == "ipv4" {
            "ipv4aclACL"
        } else {
            "ipv6aclACL"
        }]["children"][0][if family == "ipv4" {
            "ipv4aclACE"
        } else {
            "ipv6aclACE"
        }]["attributes"];
        assert_eq!(ace["srcPrefix"], address);
        assert_eq!(
            ace["srcPrefixLength"],
            if family == "ipv4" { "32" } else { "128" }
        );
        assert_eq!(
            ace["protocol"],
            if family == "ipv4" { "ip" } else { "ipv6" }
        );
        assert!(
            requests[4]
                .head
                .starts_with("POST /api/mo/sys/ipqos/dflt/c/name-classifier-")
        );
        assert!(
            requests[5]
                .head
                .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
        );
        assert!(requests[8].head.starts_with(&format!(
            "POST /api/mo/sys/ipqos/dflt/policy/{suffix}/intf-[eth1/10].json "
        )));
        assert_eq!(
            requests[8].body["ipqosIf"]["children"][0]["ipqosInst"]["attributes"]["name"],
            "rate-10m"
        );
    }
}

#[tokio::test]
async fn ip_policy_reports_partial_mutation() {
    let failure = (500, r#"{"imdata":[]}"#.into());
    let (url, task) = server(vec![success(), success(), success(), success(), failure]).await;
    let classifier = IpQosClassifier::new(
        "classifier-v6",
        IpMatch::destination("2001:db8::42".parse().unwrap()),
    )
    .unwrap();
    let (name, policy) = named_policy();
    let error = client(&url)
        .define_ip_policy(&classifier, &name, &policy)
        .await
        .unwrap_err();
    assert_eq!(error.requests_completed, 1);
    let requests = task.await.unwrap();
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/mo/sys/acl/ipv6/name-classifier-v6.json ")
    );
    let ace = &requests[3].body["ipv6aclAF"]["children"][0]["ipv6aclACL"]["children"][0]["ipv6aclACE"]
        ["attributes"];
    assert_eq!(ace["dstPrefix"], "2001:db8::42");
    assert_eq!(ace["dstPrefixLength"], "128");
    assert_eq!(ace["protocol"], "ipv6");
}

#[tokio::test]
async fn ip_policy_refuses_any_object_at_exact_acl_name() {
    let (url, task) = server(vec![(
        200,
        json!({"imdata":[{"unexpected":{}}]}).to_string(),
    )])
    .await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let (name, policy) = named_policy();
    let error = client(&url)
        .define_ip_policy(&classifier, &name, &policy)
        .await
        .unwrap_err();
    assert_eq!(error.requests_completed, 0);
    assert!(matches!(error.source, Error::Configuration(_)));
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/mo/sys/acl/ipv4/name-classifier-42.json ")
    );
}

#[tokio::test]
async fn edits_only_the_expected_named_ip_policy_class() {
    let (url, task) = server(vec![ip_policy_present("classifier-42"), success()]).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let (name, mut policy) = named_policy();
    policy.rate_bps = NonZeroU64::new(25_000_000).unwrap();
    policy.burst_bytes = None;
    client(&url)
        .edit_ip_policy(&classifier, &name, &policy)
        .await
        .unwrap();

    let requests = task.await.unwrap();
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/mo/sys/ipqos/dflt/p/name-rate-10m.json?rsp-subtree=children ")
    );
    let class = &requests[1].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"]["children"][0]
        ["ipqosMatchCMap"];
    assert_eq!(class["attributes"]["name"], "classifier-42");
    assert_eq!(
        class["children"][0]["ipqosPolice"]["attributes"]["cirRate"],
        "25000000"
    );
    assert!(
        class["children"][0]["ipqosPolice"]["attributes"]
            .get("bcRate")
            .is_none()
    );
}

#[tokio::test]
async fn ip_policy_edit_refuses_wrong_or_extra_classes_without_writing() {
    let wrong = ip_policy_present("unrelated");
    let extra = (
        200,
        json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m"},
        "children":[
            {"ipqosMatchCMap":{"attributes":{"name":"classifier-42"}}},
            {"ipqosMatchCMap":{"attributes":{"name":"unrelated"}}}
        ]}}]})
        .to_string(),
    );
    let (url, task) = server(vec![wrong, extra]).await;
    let classifier = IpQosClassifier::new(
        "classifier-42",
        IpMatch::source("192.0.2.42".parse().unwrap()),
    )
    .unwrap();
    let (name, policy) = named_policy();
    let c = client(&url);
    for _ in 0..2 {
        assert!(matches!(
            c.edit_ip_policy(&classifier, &name, &policy).await,
            Err(Error::Configuration(_))
        ));
    }
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|request| request.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn separate_policy_lifecycle() {
    for (direction, path_direction) in [(Direction::Ingress, "in"), (Direction::Egress, "out")] {
        let (url, task) = server(vec![
            success(),
            success(),
            policy_present(),
            success(),
            policy_present(),
            success(),
            success(),
            attachment("rate-10m"),
            success(),
            (200, json!({"totalCount":"0","imdata":[]}).to_string()),
            policy_present(),
            success(),
        ])
        .await;
        let c = client(&url);
        let (name, mut policy) = named_policy();
        c.define_policy(&name, &policy).await.unwrap();
        policy.rate_bps = NonZeroU64::new(20_000_000).unwrap();
        policy.burst_bytes = None;
        c.edit_policy(&name, &policy).await.unwrap();
        c.assign_policy(&name, &interface(), direction)
            .await
            .unwrap();
        c.unassign_policy(&name, &interface(), direction)
            .await
            .unwrap();
        let removal = c.remove_policy(&name).await;
        let requests = task.await.unwrap();
        removal.unwrap();
        assert_eq!(requests.len(), 12);
        assert!(
            requests[0]
                .head
                .starts_with("GET /api/mo/sys/ipqos/dflt/p/name-rate-10m.json ")
        );
        for (index, rate) in [(1, "10000000"), (3, "20000000")] {
            assert!(
                requests[index]
                    .head
                    .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
            );
            let map = &requests[index].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"];
            assert_eq!(map["attributes"]["name"], "rate-10m");
            let attrs =
                &map["children"][0]["ipqosMatchCMap"]["children"][0]["ipqosPolice"]["attributes"];
            assert_eq!(attrs["cirRate"], rate);
            assert_eq!(attrs["cirUnit"], "bps");
            if index == 1 {
                assert_eq!(attrs["bcRate"], "8192");
            } else {
                assert!(attrs.get("bcRate").is_none());
            }
        }
        for index in [6, 8] {
            assert!(requests[index].head.starts_with(&format!(
                "POST /api/mo/sys/ipqos/dflt/policy/{path_direction}/intf-[eth1/10].json "
            )));
            let attrs = &requests[index].body["ipqosIf"]["children"][0]["ipqosInst"]["attributes"];
            assert_eq!(attrs["name"], "rate-10m");
            if index == 8 {
                assert_eq!(attrs["status"], "deleted");
            } else {
                assert_eq!(attrs["stats"], "yes");
            }
            assert!(requests[index].body.get("ipqosPMapEntity").is_none());
        }
        assert_eq!(
            requests[11].body,
            json!({"ipqosPMapEntity":{"children":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m","status":"deleted"}}}]}})
        );
    }
}

#[tokio::test]
async fn separate_policy_preconditions_prevent_writes() {
    let (name, policy) = named_policy();
    let (url, task) = server(vec![
        policy_present(),
        success(),
        success(),
        policy_present(),
        attachment("unrelated"),
        attachment("unrelated"),
        success(),
        (200, json!({"imdata":[{}]}).to_string()),
    ])
    .await;
    let c = client(&url);
    assert!(matches!(
        c.define_policy(&name, &policy).await,
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        c.edit_policy(&name, &policy).await,
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        c.assign_policy(&name, &interface(), Direction::Ingress)
            .await,
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        c.unassign_policy(&name, &interface(), Direction::Ingress)
            .await,
        Err(Error::Configuration(_))
    ));
    c.unassign_policy(&name, &interface(), Direction::Ingress)
        .await
        .unwrap();
    assert!(matches!(
        c.edit_policy(&name, &policy).await,
        Err(Error::Response(_))
    ));
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn separate_policy_mutation_errors_are_returned() {
    let failure = || {
        (
            200,
            json!({"imdata":[{"error":{"attributes":{"code":"400","text":"rejected"}}}]})
                .to_string(),
        )
    };
    let (url, task) = server(vec![
        success(),
        failure(),
        policy_present(),
        failure(),
        policy_present(),
        failure(),
        attachment("rate-10m"),
        failure(),
        failure(),
    ])
    .await;
    let c = client(&url);
    let (name, policy) = named_policy();
    assert!(matches!(
        c.define_policy(&name, &policy).await,
        Err(Error::Device { .. })
    ));
    assert!(matches!(
        c.edit_policy(&name, &policy).await,
        Err(Error::Device { .. })
    ));
    assert!(matches!(
        c.assign_policy(&name, &interface(), Direction::Ingress)
            .await,
        Err(Error::Device { .. })
    ));
    assert!(matches!(
        c.unassign_policy(&name, &interface(), Direction::Ingress)
            .await,
        Err(Error::Device { .. })
    ));
    assert!(matches!(
        c.remove_policy(&name).await,
        Err(Error::Device { .. })
    ));
    assert_eq!(task.await.unwrap().len(), 9);
}

#[tokio::test]
async fn policy_removal_refuses_attached_policy_without_writing() {
    let (url, task) = server(vec![(
        200,
        json!({"totalCount":"1","imdata":[{"ipqosInst":{"attributes":{"name":"rate-10m"}}}]})
            .to_string(),
    )])
    .await;
    let error = client(&url)
        .remove_policy(&named_policy().0)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Configuration(_)));
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/class/ipqosInst.json ")
    );
}

#[tokio::test]
async fn policy_removal_fails_closed_on_malformed_attachment_listing() {
    let (url, task) = server(vec![(
        200,
        json!({"totalCount":"1","imdata":[{"unexpected":{}}]}).to_string(),
    )])
    .await;
    let error = client(&url)
        .remove_policy(&named_policy().0)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Response(_)));
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .head
            .starts_with("GET /api/class/ipqosInst.json ")
    );
}

#[tokio::test]
async fn assign_same_attachment_is_idempotent() {
    let (url, task) = server(vec![policy_present(), attachment("rate-10m")]).await;
    client(&url)
        .assign_policy(&named_policy().0, &interface(), Direction::Ingress)
        .await
        .unwrap();
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.head.starts_with("GET ")));
}

#[tokio::test]
async fn assign_foreign_attachment_refuses_without_write() {
    let (url, task) = server(vec![policy_present(), attachment("other")]).await;
    assert!(matches!(
        client(&url)
            .assign_policy(&named_policy().0, &interface(), Direction::Ingress)
            .await,
        Err(Error::Configuration(_))
    ));
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn remove_absent_policy_is_idempotent() {
    let (url, task) = server(vec![
        (200, json!({"totalCount":"0","imdata":[]}).to_string()),
        success(),
    ])
    .await;
    client(&url).remove_policy(&named_policy().0).await.unwrap();
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn define_conflicting_policy_refuses_without_write() {
    let (url, task) = server(vec![policy_present(), policy_present()]).await;
    assert!(matches!(
        client(&url)
            .define_policy(&named_policy().0, &named_policy().1)
            .await,
        Err(Error::Configuration(_))
    ));
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn define_matching_policy_is_idempotent() {
    let existing = json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m","matchType":"match-all"},"children":[{"ipqosMatchCMap":{"attributes":{"name":"class-default"},"children":[{"ipqosPolice":{"attributes":{"cirRate":"10000000","cirUnit":"bps","bcRate":"8192","bcUnit":"bytes","conformAction":"transmit","exceedAction":"unspecified"}}}]}}]}}]}).to_string();
    let (url, task) = server(vec![policy_present(), (200, existing)]).await;
    client(&url)
        .define_policy(&named_policy().0, &named_policy().1)
        .await
        .unwrap();
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[test]
fn policy_names_are_validated() {
    for name in ["", "../foo", "a/b", "a b", "a?b", "é", &"a".repeat(40)] {
        assert!(name.parse::<nxapi::PolicyName>().is_err(), "{name}");
    }
    for name in ["rate-10m", "policy_1", &"a".repeat(39)] {
        assert_eq!(name.parse::<nxapi::PolicyName>().unwrap().as_str(), name);
    }
}

#[tokio::test]
async fn invalid_login_tokens_clear_session() {
    for token in ["", "bad;cookie=x", "bad token", "bad\r\ntoken"] {
        let (url, task) = server(vec![(
            200,
            json!({"aaaLogin":{"attributes":{"token":token,"refreshTimeoutSeconds":"600"}}})
                .to_string(),
        )])
        .await;
        let mut c = client(&url);
        assert!(c.login("user", "password").await.is_err());
        assert!(matches!(
            c.remove_policy(&named_policy().0).await,
            Err(Error::Unauthenticated)
        ));
        assert_eq!(task.await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn login_block_unblock_and_readback_use_real_http() {
    let (url, task) = server(vec![
        (
            200,
            json!({"imdata":[{"aaaLogin":{"attributes":{"token":"secret","refreshTimeoutSeconds":"600"}}}]}).to_string(),
        ),
        success(),
        success(),
        (
            200,
            json!({"imdata":[{"l1PhysIf":{"attributes":{"adminSt":"up"}}}]}).to_string(),
        ),
    ])
    .await;
    let mut c = client_builder(&url).build().unwrap();
    c.login("operator", "password").await.unwrap();
    for enabled in [false, true] {
        assert_eq!(
            c.apply(&Op::SetAdminState {
                interface: interface(),
                enabled
            })
            .await
            .unwrap()
            .requests_completed,
            1
        );
    }
    assert!(c.admin_state(&interface()).await.unwrap());
    let requests = task.await.unwrap();
    assert!(requests[0].head.starts_with("POST /api/aaaLogin.json "));
    assert_eq!(
        requests[0].body,
        json!({"aaaUser":{"attributes":{"name":"operator","pwd":"password"}}})
    );
    assert!(!requests[0].head.to_lowercase().contains("cookie:"));
    for (index, state) in [(1, "down"), (2, "up")] {
        assert!(
            requests[index]
                .head
                .starts_with("POST /api/mo/sys/intf/phys-[eth1/10].json ")
        );
        assert!(requests[index].head.contains("APIC-cookie=secret"));
        assert_eq!(
            requests[index].body["l1PhysIf"]["attributes"]["adminSt"],
            state
        );
    }
    assert!(requests[3].head.starts_with("GET "));
    assert!(!format!("{c:?}").contains("secret"));
}

#[tokio::test]
async fn login_parses_timing_metadata_and_hides_secrets() {
    let attrs = json!({
        "token":"do-not-log-this-token",
        "refreshTimeoutSeconds":"600",
        "guiIdleTimeoutSeconds":"1200",
        "restTimeoutSeconds":"0",
        "creationTime":"1435631774",
        "firstLoginTime":1435631775,
        "userName":"operator",
        "version":"10.6(1)",
        "buildTime":"Tue Jun 23 04:05:41 PDT 2015",
        "remoteUser":"false"
    });
    let (url, task) = server(vec![(
        200,
        json!({"imdata":[{"aaaLogin":{"attributes":attrs}}]}).to_string(),
    )])
    .await;
    let mut c = client_builder(&url).build().unwrap();
    let metadata = c
        .login("operator", "do-not-log-this-password")
        .await
        .unwrap();
    assert_eq!(metadata.refresh_timeout_seconds, 600);
    assert_eq!(metadata.gui_idle_timeout_seconds, Some(1200));
    assert_eq!(metadata.rest_timeout_seconds, Some(0));
    assert_eq!(metadata.creation_time, Some(1_435_631_774));
    assert_eq!(metadata.first_login_time, Some(1_435_631_775));
    assert_eq!(metadata.user_name.as_deref(), Some("operator"));
    assert_eq!(metadata.version.as_deref(), Some("10.6(1)"));
    assert_eq!(
        metadata.build_time.as_deref(),
        Some("Tue Jun 23 04:05:41 PDT 2015")
    );
    assert_eq!(metadata.remote_user, Some(false));
    assert!(metadata.refresh_deadline > metadata.received_at);
    assert!(!metadata.refresh_due());
    assert!(!metadata.refresh_due_within(Duration::from_secs(30)));
    assert!(format!("{metadata:?}").find("do-not-log-this").is_none());
    assert!(format!("{c:?}").find("do-not-log-this").is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn login_requires_valid_refresh_timeout() {
    for attributes in [
        json!({"token":"abc"}),
        json!({"token":"abc","refreshTimeoutSeconds":"soon"}),
        json!({"token":"abc","refreshTimeoutSeconds":0}),
    ] {
        let (url, task) = server(vec![(
            200,
            json!({"aaaLogin":{"attributes":attributes}}).to_string(),
        )])
        .await;
        let mut c = client_builder(&url).build().unwrap();
        assert!(matches!(
            c.login("user", "password").await,
            Err(Error::Response(_))
        ));
        assert!(c.session_metadata().is_none());
        task.await.unwrap();
    }
}

#[tokio::test]
async fn refresh_replaces_cookie_and_metadata_only_after_success() {
    let (url, task) = server(vec![
        (200, json!({"aaaLogin":{"attributes":{"token":"old-secret","refreshTimeoutSeconds":"60"}}}).to_string()),
        (200, json!({"aaaRefresh":{"attributes":{"token":"new-secret","refreshTimeoutSeconds":"900","userName":"operator"}}}).to_string()),
        (200, json!({"imdata":[{"l1PhysIf":{"attributes":{"adminSt":"up"}}}]}).to_string()),
    ]).await;
    let mut c = client_builder(&url).build().unwrap();
    c.login("user", "password").await.unwrap();
    let refreshed = c.refresh().await.unwrap();
    assert_eq!(refreshed.refresh_timeout_seconds, 900);
    assert_eq!(c.session_metadata(), Some(&refreshed));
    assert!(c.admin_state(&interface()).await.unwrap());
    let requests = task.await.unwrap();
    assert!(requests[1].head.starts_with("POST /api/aaaRefresh.json "));
    assert!(requests[1].head.contains("APIC-cookie=old-secret"));
    assert!(requests[1].body.is_null());
    assert!(requests[2].head.contains("APIC-cookie=new-secret"));
    assert!(!format!("{c:?}").contains("new-secret"));
}

#[tokio::test]
async fn builder_restores_saved_session_without_another_login() {
    let (url, task) = server(vec![
        (
            200,
            json!({"aaaLogin":{"attributes":{"token":"saved-secret","refreshTimeoutSeconds":"600"}}}).to_string(),
        ),
        success(),
    ])
    .await;
    let store = TestSessionStore::new();
    let mut first = Client::builder(&url)
        .allow_http(true)
        .timeout(Duration::from_secs(5))
        .policy_prefix("edge")
        .max_response_bytes(1024 * 1024)
        .session_store(store.clone(), "switch-1/operator")
        .build()
        .unwrap();
    first.login("operator", "password").await.unwrap();
    let saved = store.saved().unwrap();
    assert_eq!(saved.cookie, "APIC-cookie=saved-secret");
    assert!(!format!("{saved:?}").contains("saved-secret"));

    let mut second = Client::builder(&url)
        .allow_http(true)
        .session_store(store, "switch-1/operator")
        .build()
        .unwrap();
    second
        .ensure_authenticated("operator", "password")
        .await
        .unwrap();
    assert!(second.session_metadata().is_none());
    second
        .apply(&Op::SetAdminState {
            interface: interface(),
            enabled: false,
        })
        .await
        .unwrap();
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].head.contains("APIC-cookie=saved-secret"));
}

#[tokio::test]
async fn stored_session_is_refreshed_and_replaced() {
    let (url, task) = server(vec![
        (
            200,
            json!({"aaaLogin":{"attributes":{"token":"old-secret","refreshTimeoutSeconds":"1"}}}).to_string(),
        ),
        (
            200,
            json!({"aaaRefresh":{"attributes":{"token":"new-secret","refreshTimeoutSeconds":"600"}}}).to_string(),
        ),
        success(),
    ])
    .await;
    let store = TestSessionStore::new();
    let mut first = Client::builder(&url)
        .allow_http(true)
        .session_store(store.clone(), "switch-1/operator")
        .build()
        .unwrap();
    first.login("operator", "password").await.unwrap();

    let mut second = Client::builder(&url)
        .allow_http(true)
        .session_store(store.clone(), "switch-1/operator")
        .build()
        .unwrap();
    second
        .ensure_authenticated("operator", "password")
        .await
        .unwrap();
    assert_eq!(store.saved().unwrap().cookie, "APIC-cookie=new-secret");
    second
        .apply(&Op::SetAdminState {
            interface: interface(),
            enabled: false,
        })
        .await
        .unwrap();
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[1].head.contains("APIC-cookie=old-secret"));
    assert!(requests[2].head.contains("APIC-cookie=new-secret"));
}

#[tokio::test]
async fn failed_refresh_preserves_session_but_explicit_unauthorized_clears_it() {
    let (url, task) = server(vec![
        (
            200,
            json!({"aaaLogin":{"attributes":{"token":"still-valid","refreshTimeoutSeconds":"60"}}})
                .to_string(),
        ),
        (
            200,
            json!({"aaaLogin":{"attributes":{"token":"replacement"}}}).to_string(),
        ),
        (403, "{}".into()),
    ])
    .await;
    let mut c = client_builder(&url).build().unwrap();
    c.login("user", "password").await.unwrap();
    let prior = c.session_metadata().unwrap().clone();
    assert!(matches!(c.refresh().await, Err(Error::Response(_))));
    assert_eq!(c.session_metadata(), Some(&prior));
    assert!(matches!(c.refresh().await, Err(Error::Http(403))));
    assert!(c.session_metadata().is_none());
    assert!(!format!("{c:?}").contains("still-valid"));
    let requests = task.await.unwrap();
    assert!(requests[1].head.contains("APIC-cookie=still-valid"));
    assert!(requests[2].head.contains("APIC-cookie=still-valid"));
}

#[tokio::test]
async fn refresh_without_session_fails_without_request() {
    let mut c = client_builder("http://127.0.0.1:1").build().unwrap();
    assert!(matches!(c.refresh().await, Err(Error::Unauthenticated)));
}

#[tokio::test]
async fn direct_login_response_is_supported() {
    let (url, task) = server(vec![(
        200,
        json!({"aaaLogin":{"attributes":{"token":"abc","refreshTimeoutSeconds":600}}}).to_string(),
    )])
    .await;
    client_builder(&url)
        .build()
        .unwrap()
        .login("user", "pass")
        .await
        .unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn policing_payload_and_attachment_are_generated_for_both_directions() {
    for (direction, suffix) in [(Direction::Ingress, "in"), (Direction::Egress, "out")] {
        let (url, task) = server(vec![success(), success()]).await;
        assert_eq!(
            client(&url)
                .apply(&throttle(direction))
                .await
                .unwrap()
                .requests_completed,
            2
        );
        let requests = task.await.unwrap();
        assert!(
            requests[0]
                .head
                .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
        );
        let policy = &requests[0].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"];
        assert_eq!(
            policy["attributes"]["name"],
            format!("edge-eth1-10-{suffix}")
        );
        assert_eq!(
            policy["children"][0]["ipqosMatchCMap"]["children"][0]["ipqosPolice"]["attributes"],
            json!({"cirRate":"10000000","cirUnit":"bps","bcRate":"8192","bcUnit":"bytes",
                "conformAction":"transmit","exceedAction":"unspecified"})
        );
        assert!(
            requests[1]
                .head
                .contains(&format!("/policy/{suffix}/intf-[eth1/10].json"))
        );
    }
}

fn attachment(name: &str) -> (u16, String) {
    (
        200,
        json!({"imdata":[{"ipqosInst":{"attributes":{"name":name}}}]}).to_string(),
    )
}

fn removal(direction: Direction) -> Op {
    Op::RemoveThrottle {
        interface: interface(),
        direction,
    }
}

#[tokio::test]
async fn removal_detaches_then_deletes_owned_map_in_both_directions() {
    for (direction, suffix) in [(Direction::Ingress, "in"), (Direction::Egress, "out")] {
        let name = format!("edge-eth1-10-{suffix}");
        let (url, task) = server(vec![attachment(&name), success(), success()]).await;
        let report = client(&url).apply(&removal(direction)).await.unwrap();
        assert_eq!(report.requests_completed, 2);
        let records = task.await.unwrap();
        assert_eq!(records.len(), 3);
        assert!(records[0].head.starts_with(&format!(
            "GET /api/mo/sys/ipqos/dflt/policy/{suffix}/intf-[eth1/10]/pmap.json "
        )));
        assert!(records[1].head.starts_with(&format!(
            "POST /api/mo/sys/ipqos/dflt/policy/{suffix}/intf-[eth1/10].json "
        )));
        assert_eq!(
            records[1].body,
            json!({"ipqosIf":{"attributes":{"name":"eth1/10"},"children":[
                {"ipqosInst":{"attributes":{"name":name,"status":"deleted"}}}
            ]}})
        );
        assert!(
            records[2]
                .head
                .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
        );
        assert_eq!(
            records[2].body,
            json!({"ipqosPMapEntity":{"children":[
                {"ipqosPMapInst":{"attributes":{"name":name,"status":"deleted"}}}
            ]}})
        );
        for record in &records {
            assert!(!record.body.to_string().contains("adminSt"));
            assert!(!record.body.to_string().contains("ipqosPolice"));
            assert!(record.head.contains("APIC-cookie=test-token"));
        }
    }
}

#[tokio::test]
async fn removal_cleans_up_already_detached_map_without_touching_attachment() {
    for absent in [success(), attachment("")] {
        let (url, task) = server(vec![absent, success()]).await;
        assert_eq!(
            client(&url)
                .apply(&removal(Direction::Ingress))
                .await
                .unwrap()
                .requests_completed,
            1
        );
        let records = task.await.unwrap();
        assert_eq!(records.len(), 2);
        assert!(
            records[1]
                .head
                .starts_with("POST /api/mo/sys/ipqos/dflt/p.json ")
        );
    }
}

#[tokio::test]
async fn removal_rejects_unowned_or_malformed_attachment_before_any_write() {
    for response in [
        attachment("MANUAL-POLICY"),
        (
            200,
            json!({"imdata":[{"ipqosInst":{"attributes":{}}}]}).to_string(),
        ),
        (200, json!({"imdata":[{},{}]}).to_string()),
        (403, "{}".into()),
        (
            200,
            json!({"imdata":[{"error":{"attributes":{"code":"400"}}}]}).to_string(),
        ),
    ] {
        let (url, task) = server(vec![response]).await;
        let error = client(&url)
            .apply(&removal(Direction::Ingress))
            .await
            .unwrap_err();
        assert_eq!(error.requests_completed, 0);
        let records = task.await.unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].head.starts_with("GET "));
    }
}

#[tokio::test]
async fn removal_stops_on_detach_or_delete_failure_and_reports_write_progress() {
    for failed_step in [0, 1] {
        for failure in [
            (500, "{}".into()),
            (
                200,
                json!({"imdata":[{"error":{"attributes":{"code":"400"}}}]}).to_string(),
            ),
        ] {
            let mut responses = vec![attachment("edge-eth1-10-in")];
            if failed_step == 1 {
                responses.push(success());
            }
            responses.push(failure);
            let (url, task) = server(responses).await;
            let error = client(&url)
                .apply(&removal(Direction::Ingress))
                .await
                .unwrap_err();
            assert_eq!(error.requests_completed, failed_step);
            assert!(matches!(
                error.source,
                Error::Http(500) | Error::Device { .. }
            ));
            assert_eq!(task.await.unwrap().len(), failed_step + 2);
        }
    }
}

#[tokio::test]
async fn dme_error_stops_before_attachment_even_on_http_200() {
    let (url, task) = server(vec![(
        200,
        json!({"imdata":[{"error":{"attributes":{"code":"400","text":"secret"}}}]}).to_string(),
    )])
    .await;
    let error = client(&url)
        .apply(&throttle(Direction::Ingress))
        .await
        .unwrap_err();
    assert_eq!(error.requests_completed, 0);
    assert!(matches!(error.source, Error::Device { .. }));
    assert!(!format!("{error:?}").contains("secret"));
    assert_eq!(task.await.unwrap().len(), 1);
}

#[tokio::test]
async fn attachment_failure_reports_partial_application() {
    let (url, task) = server(vec![success(), (500, "error".into())]).await;
    let error = client(&url)
        .apply(&throttle(Direction::Ingress))
        .await
        .unwrap_err();
    assert_eq!(error.requests_completed, 1);
    assert!(matches!(error.source, Error::Http(500)));
    task.await.unwrap();
}

#[tokio::test]
async fn malformed_missing_and_oversized_responses_fail() {
    for body in ["not json", "{}", r#"{"imdata":{}}"#] {
        let (url, task) = server(vec![(200, body.into())]).await;
        assert!(matches!(
            client(&url)
                .apply(&throttle(Direction::Ingress))
                .await
                .unwrap_err()
                .source,
            Error::Response(_)
        ));
        task.await.unwrap();
    }
    let (url, task) = server(vec![success()]).await;
    let mut c = client_builder(&url).max_response_bytes(2).build().unwrap();
    c.set_session_cookie("APIC-cookie=abc").unwrap();
    assert!(matches!(
        c.apply(&throttle(Direction::Ingress))
            .await
            .unwrap_err()
            .source,
        Error::Response(_)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn redirect_and_unauthorized_are_not_retried() {
    for status in [302, 401] {
        let (url, task) = server(vec![(status, "{}".into())]).await;
        assert!(
            matches!(client(&url).apply(&throttle(Direction::Ingress)).await.unwrap_err().source, Error::Http(s) if s == status)
        );
        task.await.unwrap();
    }
}

#[tokio::test]
async fn failed_login_clears_previous_session() {
    let (url, task) = server(vec![(401, "{}".into())]).await;
    let mut c = client(&url);
    assert!(c.login("user", "wrong").await.is_err());
    assert!(matches!(
        c.apply(&throttle(Direction::Ingress))
            .await
            .unwrap_err()
            .source,
        Error::Unauthenticated
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn request_timeout_is_returned() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut c = client_builder(&url)
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    c.set_session_cookie("APIC-cookie=abc").unwrap();
    let error = c
        .apply(&throttle(Direction::Ingress))
        .await
        .unwrap_err()
        .source;
    let message = error.to_string();
    let Error::Transport(context) = error else {
        panic!("expected transport error, got {message}");
    };
    assert_eq!(context.kind(), "timeout");
    assert!(context.operation().contains("sending POST"));
    assert!(context.operation().contains(&url));
    assert!(message.contains("operation timed out"));
    assert!(!message.contains("APIC-cookie"));
    assert!(!message.contains("abc"));
}

#[test]
fn rejects_unsafe_configuration_and_headers() {
    for endpoint in [
        "http://192.0.2.1",
        "https://user:pass@192.0.2.1",
        "https://example.com/api",
        "https://example.com/?x=1",
    ] {
        assert!(Client::new(endpoint).is_err());
    }
    let mut c = Client::new("https://192.0.2.1").unwrap();
    assert!(
        c.set_session_cookie("APIC-cookie=a\r\nInjected: value")
            .is_err()
    );
    assert!(
        Client::builder("https://192.0.2.1")
            .policy_prefix("../x")
            .build()
            .is_err()
    );
}

fn map_present(name: &str) -> (u16, String) {
    (
        200,
        json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":name}}}]}).to_string(),
    )
}

fn policer_body(name: &str, rate: &str) -> (u16, String) {
    (
        200,
        json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":name,"matchType":"match-all"},"children":[{"ipqosMatchCMap":{"attributes":{"name":"class-default"},"children":[{"ipqosPolice":{"attributes":{"cirRate":rate,"cirUnit":"bps","conformAction":"transmit","exceedAction":"unspecified"}}}]}}]}}]}).to_string(),
    )
}

fn neutral_name() -> NeutralName {
    NeutralName::new("rate-10m").unwrap()
}

fn rate(value: u64) -> BandwidthLimit {
    BandwidthLimit::new(BitsPerSecond::new(NonZeroU64::new(value).unwrap()))
}

fn port() -> InterfaceName {
    InterfaceName::new("Ethernet1/10").unwrap()
}

#[tokio::test]
async fn ensuring_a_policy_writes_only_the_direction_that_differs() {
    let no_maps = (200, json!({"totalCount":"0","imdata":[]}).to_string());
    let (url, task) = server(vec![
        success(),
        success(),
        no_maps.clone(),
        map_present("rate-10m-out"),
        policer_body("rate-10m-out", "20000000"),
        no_maps,
    ])
    .await;
    let policy = NeutralPolicy::new(
        neutral_name(),
        BandwidthLimits::new(Some(rate(10_000_000)), Some(rate(20_000_000))).unwrap(),
    );

    let change = operation(EnsureBandwidthPolicy::new(policy))
        .run(&client(&url))
        .await
        .unwrap();

    assert_eq!(change, Change::Changed { writes: 1 });
    let requests = task.await.unwrap();
    let methods: Vec<_> = requests
        .iter()
        .map(|r| r.head.split(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(methods, ["GET", "POST", "GET", "GET", "GET", "GET"]);
    assert!(requests[2].head.contains("/api/class/ipqosPMapInst.json"));
    assert!(requests[0].head.contains("/p/name-rate-10m-in.json"));
    let written = &requests[1].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"];
    assert_eq!(written["attributes"]["name"], "rate-10m-in");
    assert_eq!(
        written["children"][0]["ipqosMatchCMap"]["children"][0]["ipqosPolice"]["attributes"]["cirRate"],
        "10000000"
    );
}

#[tokio::test]
async fn attaching_a_policy_writes_only_missing_attachments() {
    let (url, task) = server(vec![
        map_present("rate-10m-in"),
        success(),
        success(),
        success(),
    ])
    .await;

    let change = operation(AttachBandwidthPolicy::new(
        neutral_name(),
        port(),
        PolicyScope::Interface,
    ))
    .run(&client(&url))
    .await
    .unwrap();

    assert_eq!(change, Change::Changed { writes: 1 });
    let requests = task.await.unwrap();
    assert!(
        requests[1]
            .head
            .contains("/policy/in/intf-[eth1/10]/pmap.json")
    );
    assert!(requests[2].head.starts_with("POST "));
    assert_eq!(
        requests[2].body["ipqosIf"]["children"][0]["ipqosInst"]["attributes"]["name"],
        "rate-10m-in"
    );
    assert!(requests[3].head.contains("/p/name-rate-10m-out.json"));
}

#[tokio::test]
async fn attaching_an_undefined_policy_is_rejected_without_writing() {
    let (url, task) = server(vec![success(), success()]).await;

    let error = operation(AttachBandwidthPolicy::new(
        neutral_name(),
        port(),
        PolicyScope::Interface,
    ))
    .run(&client(&url))
    .await
    .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::Rejected);
    assert!(
        task.await
            .unwrap()
            .iter()
            .all(|r| r.head.starts_with("GET "))
    );
}

#[tokio::test]
async fn reading_interface_policies_separates_policies_from_the_throttle() {
    let (url, task) = server(vec![
        attachment("rate-10m-in"),
        attachment("edge-eth1-10-out"),
        policer_body("edge-eth1-10-out", "5000000"),
    ])
    .await;

    let observed = operation(GetInterfacePolicies::new(port()))
        .run(&client(&url))
        .await
        .unwrap();

    assert_eq!(observed.attachments.len(), 1);
    assert_eq!(observed.attachments[0].name, neutral_name());
    assert_eq!(observed.attachments[0].scope, PolicyScope::Interface);
    let limit = observed.bandwidth_limit.unwrap();
    assert!(limit.ingress().is_none());
    assert_eq!(limit.egress().unwrap().rate.get(), 5_000_000);
    assert!(task.await.unwrap()[2].head.contains("rsp-subtree=full"));
}

fn list_name() -> AccessListName {
    AccessListName::new("list-1").unwrap()
}

fn list() -> AccessList {
    AccessList::new(
        list_name(),
        vec![
            AccessEntry::from_source("192.0.2.20/32".parse().unwrap()),
            AccessEntry::to_destination("192.0.2.20/32".parse().unwrap()),
        ],
    )
    .unwrap()
}

fn acl_body(entries: &[(&str, &str, &str, &str, &str)]) -> (u16, String) {
    let children: Vec<Value> = entries
        .iter()
        .map(|(seq, src, src_len, dst, dst_len)| {
            json!({"ipv4aclACE":{"attributes":{"action":"permit","protocol":"ip","seqNum":seq,
                "srcPrefix":src,"srcPrefixLength":src_len,"dstPrefix":dst,"dstPrefixLength":dst_len}}})
        })
        .collect();
    (
        200,
        json!({"imdata":[{"ipv4aclACL":{"attributes":{"name":"list-1"},"children":children}}]})
            .to_string(),
    )
}

fn methods(requests: &[Recorded]) -> Vec<String> {
    requests
        .iter()
        .map(|r| r.head.split(' ').next().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn ensuring_an_access_list_writes_each_family_once() {
    let (url, task) = server(vec![success(), success(), success()]).await;

    let change = operation(EnsureAccessList::new(list()))
        .run(&client(&url))
        .await
        .unwrap();

    assert_eq!(change, Change::Changed { writes: 1 });
    let requests = task.await.unwrap();
    assert_eq!(methods(&requests), ["GET", "POST", "GET"]);
    assert!(requests[0].head.contains("/acl/ipv4/name-list-1.json"));
    let aces = &requests[1].body["ipv4aclAF"]["children"][0]["ipv4aclACL"]["children"];
    assert_eq!(
        aces[0]["ipv4aclACE"]["attributes"]["srcPrefix"],
        "192.0.2.20"
    );
    assert_eq!(aces[0]["ipv4aclACE"]["attributes"]["seqNum"], "10");
    assert_eq!(
        aces[1]["ipv4aclACE"]["attributes"]["dstPrefix"],
        "192.0.2.20"
    );
    assert_eq!(aces[1]["ipv4aclACE"]["attributes"]["seqNum"], "20");
    assert!(requests[2].head.contains("/acl/ipv6/name-list-1.json"));
}

#[tokio::test]
async fn a_matching_access_list_is_left_untouched() {
    let (url, task) = server(vec![
        acl_body(&[
            ("10", "192.0.2.20", "32", "0.0.0.0", "0"),
            ("20", "0.0.0.0", "0", "192.0.2.20", "32"),
        ]),
        success(),
    ])
    .await;

    let change = operation(EnsureAccessList::new(list()))
        .run(&client(&url))
        .await
        .unwrap();

    assert_eq!(change, Change::Unchanged);
    assert!(methods(&task.await.unwrap()).iter().all(|m| m == "GET"));
}

#[tokio::test]
async fn attaching_to_an_access_list_builds_the_interface_map() {
    let (url, task) = server(vec![
        policer_body("rate-10m-in", "10000000"),
        success(),
        success(),
        success(),
        success(),
        success(),
        success(),
        success(),
    ])
    .await;

    let change = operation(AttachBandwidthPolicy::new(
        NeutralName::new("rate-10m").unwrap(),
        port(),
        PolicyScope::AccessList(list_name()),
    ))
    .run(&client(&url))
    .await
    .unwrap();

    assert_eq!(change, Change::Changed { writes: 3 });
    let requests = task.await.unwrap();
    assert_eq!(
        methods(&requests),
        ["GET", "GET", "POST", "GET", "POST", "GET", "POST", "GET"]
    );
    assert!(requests[1].head.contains("/ipqos/dflt/c/name-list-1.json"));
    assert_eq!(
        requests[2].body["ipqosCMapInst"]["children"][0]["ipqosAcl"]["attributes"]["name"],
        "list-1"
    );
    let map = &requests[4].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"];
    assert_eq!(map["attributes"]["name"], "rate-10m-eth1-10-in");
    assert_eq!(
        map["children"][0]["ipqosMatchCMap"]["attributes"]["name"],
        "list-1"
    );
    assert_eq!(
        map["children"][0]["ipqosMatchCMap"]["children"][0]["ipqosPolice"]["attributes"]["cirRate"],
        "10000000"
    );
    assert_eq!(
        requests[6].body["ipqosIf"]["children"][0]["ipqosInst"]["attributes"]["name"],
        "rate-10m-eth1-10-in"
    );
    assert!(requests[7].head.contains("/p/name-rate-10m-out.json"));
}

#[tokio::test]
async fn detaching_the_last_access_list_removes_the_interface_map() {
    let map = json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m-eth1-10-in"},
        "children":[{"ipqosMatchCMap":{"attributes":{"name":"list-1"}}}]}}]})
    .to_string();
    let (url, task) = server(vec![
        (200, map),
        success(),
        attachment("rate-10m-eth1-10-in"),
        success(),
        success(),
        success(),
    ])
    .await;

    let change = operation(DetachBandwidthPolicy::new(
        NeutralName::new("rate-10m").unwrap(),
        port(),
        PolicyScope::AccessList(list_name()),
    ))
    .run(&client(&url))
    .await
    .unwrap();

    assert_eq!(change, Change::Changed { writes: 3 });
    let requests = task.await.unwrap();
    assert_eq!(
        methods(&requests),
        ["GET", "POST", "GET", "POST", "POST", "GET"]
    );
    assert_eq!(
        requests[1].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"]["children"][0]["ipqosMatchCMap"]
            ["attributes"]["status"],
        "deleted"
    );
    assert_eq!(
        requests[3].body["ipqosIf"]["children"][0]["ipqosInst"]["attributes"]["status"],
        "deleted"
    );
    assert_eq!(
        requests[4].body["ipqosPMapEntity"]["children"][0]["ipqosPMapInst"]["attributes"]["status"],
        "deleted"
    );
}

#[tokio::test]
async fn an_access_list_in_use_is_not_removed() {
    let classes =
        json!({"totalCount":"1","imdata":[{"ipqosMatchCMap":{"attributes":{"name":"list-1"}}}]})
            .to_string();
    let (url, task) = server(vec![(200, classes)]).await;

    let error = operation(RemoveAccessList::new(list_name()))
        .run(&client(&url))
        .await
        .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::Rejected);
    assert!(methods(&task.await.unwrap()).iter().all(|m| m == "GET"));
}

#[tokio::test]
async fn interface_maps_read_back_as_access_list_attachments() {
    let map = json!({"imdata":[{"ipqosPMapInst":{"attributes":{"name":"rate-10m-eth1-10-in"},
        "children":[{"ipqosMatchCMap":{"attributes":{"name":"list-1"}}}]}}]})
    .to_string();
    let (url, _task) = server(vec![
        attachment("rate-10m-eth1-10-in"),
        (200, map),
        success(),
    ])
    .await;

    let observed = operation(GetInterfacePolicies::new(port()))
        .run(&client(&url))
        .await
        .unwrap();

    assert_eq!(observed.attachments.len(), 1);
    assert_eq!(observed.attachments[0].name.as_str(), "rate-10m");
    assert_eq!(
        observed.attachments[0].scope,
        PolicyScope::AccessList(list_name())
    );
    assert!(observed.bandwidth_limit.is_none());
}

mod routing {
    use super::*;
    use network_device::{
        AddressFamily, EnsureStaticRoute, EnsureVrf, GetVrf, NextHop, RemoveStaticRoute, RemoveVrf,
        SetInterfaceVrf, StaticRoute, StaticRouteKey, Vrf, VrfMembership, VrfName,
    };

    fn blue() -> VrfName {
        VrfName::new("blue").unwrap()
    }

    fn vrf() -> Vrf {
        Vrf::new(blue(), [AddressFamily::Ipv4])
            .unwrap()
            .route_distinguisher("65000:1".parse().unwrap())
            .import_targets(["65000:1".parse().unwrap()])
            .export_targets(["65000:1".parse().unwrap()])
    }

    fn vrf_on_switch() -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l3Inst":{"attributes":{"name":"blue"},"children":[
                {"rtctrlDom":{"attributes":{"name":"blue","rd":"rd:as2-nn2:65000:1"},"children":[
                    {"rtctrlDomAf":{"attributes":{"type":"ipv4-ucast"},"children":[
                        {"rtctrlAfCtrl":{"attributes":{"type":"ipv4-ucast"},"children":[
                            {"rtctrlRttP":{"attributes":{"type":"import"},"children":[
                                {"rtctrlRttEntry":{"attributes":{"rtt":"route-target:as2-nn2:65000:1"}}}]}},
                            {"rtctrlRttP":{"attributes":{"type":"export"},"children":[
                                {"rtctrlRttEntry":{"attributes":{"rtt":"route-target:as2-nn2:65000:1"}}}]}}
                        ]}}
                    ]}}
                ]}}
            ]}}]})
            .to_string(),
        )
    }

    fn route() -> StaticRoute {
        StaticRoute::new(
            "10.20.0.0/16".parse().unwrap(),
            NextHop::Address("192.0.2.1".parse().unwrap()),
        )
        .unwrap()
        .in_vrf(blue())
    }

    const NEXT_HOP: &str = "/api/mo/sys/ipv4/inst/dom-blue/rt-[10.20.0.0/16]/nh-[unspecified]-addr-[192.0.2.1/32]-vrf-[blue].json";

    fn next_hop_on_switch(pref: &str) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"ipv4Nexthop":{"attributes":{
                "nhIf":"unspecified","nhAddr":"192.0.2.1/32","nhVrf":"blue","pref":pref,"tag":"0"}}}]})
            .to_string(),
        )
    }

    #[tokio::test]
    async fn a_new_vrf_is_written_once_and_then_left_alone() {
        let (url, task) = server(vec![success(), success(), vrf_on_switch()]).await;
        let switch = client(&url);

        let first = operation(EnsureVrf::new(vrf())).run(&switch).await.unwrap();
        let again = operation(EnsureVrf::new(vrf())).run(&switch).await.unwrap();

        assert_eq!(first, Change::Changed { writes: 1 });
        assert_eq!(again, Change::Unchanged);
        let records = task.await.unwrap();
        assert!(
            records[0]
                .head
                .starts_with("GET /api/mo/sys/inst-blue.json?rsp-subtree=full ")
        );
        assert!(
            records[1]
                .head
                .starts_with("POST /api/mo/sys/inst-blue.json ")
        );
        assert_eq!(
            records[1].body["l3Inst"]["children"][0]["rtctrlDom"]["attributes"]["rd"],
            "rd:as2-nn2:65000:1"
        );
        let read = operation(GetVrf::new(blue()));
        let (url, _task) = server(vec![vrf_on_switch()]).await;
        assert_eq!(read.run(&client(&url)).await.unwrap(), Some(vrf()));
    }

    #[tokio::test]
    async fn the_device_vrfs_are_never_touched() {
        let client = client("http://127.0.0.1:1");
        for name in ["default", "management"] {
            let error = operation(RemoveVrf::new(VrfName::new(name).unwrap()))
                .run(&client)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Rejected);
        }
    }

    #[tokio::test]
    async fn a_vrf_with_members_is_not_removed() {
        let members = json!({"totalCount":"1","imdata":[
            {"nwRtVrfMbr":{"attributes":{"tDn":"sys/inst-blue"}}}]})
        .to_string();
        let (url, task) = server(vec![
            (
                200,
                json!({"imdata":[{"l3Inst":{"attributes":{"name":"blue"}}}]}).to_string(),
            ),
            (200, members),
        ])
        .await;
        let error = operation(RemoveVrf::new(blue()))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert_eq!(error.completed_writes(), 0);
        let records = task.await.unwrap();
        assert!(records.iter().all(|record| record.head.starts_with("GET ")));
        assert!(records[1].head.contains("/api/class/nwRtVrfMbr.json"));
    }

    #[tokio::test]
    async fn an_interface_joins_an_existing_vrf() {
        let (url, task) = server(vec![
            success(),
            (
                200,
                json!({"imdata":[{"l3Inst":{"attributes":{"name":"blue"}}}]}).to_string(),
            ),
            success(),
        ])
        .await;
        let change = operation(SetInterfaceVrf::new(
            InterfaceName::try_from("Ethernet1/10").unwrap(),
            VrfMembership::Vrf(blue()),
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert!(
            records[0]
                .head
                .starts_with("GET /api/mo/sys/intf/phys-[eth1/10]/rtvrfMbr.json ")
        );
        assert_eq!(
            records[2].body["l1PhysIf"]["children"][0]["nwRtVrfMbr"]["attributes"]["tDn"],
            "sys/inst-blue"
        );
    }

    #[tokio::test]
    async fn a_route_needs_its_vrf_and_converges_on_distance() {
        let (url, task) = server(vec![success(), success()]).await;
        let error = operation(EnsureStaticRoute::new(route()))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert!(
            task.await.unwrap()[0]
                .head
                .starts_with(&format!("GET {NEXT_HOP} "))
        );

        let (url, task) = server(vec![next_hop_on_switch("1")]).await;
        let change = operation(EnsureStaticRoute::new(route()))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        assert_eq!(task.await.unwrap().len(), 1);

        let (url, task) = server(vec![
            next_hop_on_switch("5"),
            (
                200,
                json!({"imdata":[{"l3Inst":{"attributes":{"name":"blue"}}}]}).to_string(),
            ),
            success(),
        ])
        .await;
        let change = operation(EnsureStaticRoute::new(route()))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        let next_hop = &records[2].body["ipv4Route"]["children"][0]["ipv4Nexthop"]["attributes"];
        assert_eq!(next_hop["pref"], "1");
        assert_eq!(next_hop["nhVrf"], "blue");
    }

    #[tokio::test]
    async fn removing_the_last_next_hop_removes_the_prefix() {
        let (url, task) = server(vec![
            next_hop_on_switch("1"),
            success(),
            success(),
            success(),
        ])
        .await;
        let key: StaticRouteKey = route().key().clone();
        let change = operation(RemoveStaticRoute::new(key))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 2 });
        let records = task.await.unwrap();
        assert_eq!(
            records[1].body["ipv4Route"]["children"][0]["ipv4Nexthop"]["attributes"]["status"],
            "deleted"
        );
        assert!(
            records[3]
                .head
                .starts_with("POST /api/mo/sys/ipv4/inst/dom-blue.json ")
        );
        assert_eq!(
            records[3].body["ipv4Dom"]["children"][0]["ipv4Route"]["attributes"]["status"],
            "deleted"
        );

        let (url, _) = server(vec![success()]).await;
        let absent = operation(RemoveStaticRoute::new(route().key().clone()))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(absent, Change::Unchanged);
    }
}

mod addressing {
    use super::*;
    use network_device::{
        EnsureInterfaceAddress, GetInterfaceAddresses, InterfaceAddress, RemoveInterfaceAddress,
    };

    fn port() -> InterfaceName {
        InterfaceName::try_from("Ethernet1/10").unwrap()
    }

    fn address(text: &str) -> InterfaceAddress {
        text.parse().unwrap()
    }

    fn in_vrf(name: &str) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"nwRtVrfMbr":{"attributes":{"tDn":format!("sys/inst-{name}")}}}]})
                .to_string(),
        )
    }

    fn ipv4_addresses(addresses: &[(&str, &str)]) -> (u16, String) {
        let children: Vec<Value> = addresses
            .iter()
            .map(|(addr, kind)| json!({"ipv4Addr":{"attributes":{"addr":addr,"type":kind}}}))
            .collect();
        (
            200,
            json!({"imdata":[{"ipv4If":{"attributes":{"id":"eth1/10"},"children":children}}]})
                .to_string(),
        )
    }

    fn layer(layer: &str) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l1PhysIf":{"attributes":{"id":"eth1/10","layer":layer}}}]})
                .to_string(),
        )
    }

    #[tokio::test]
    async fn a_new_primary_replaces_the_old_one_in_one_write() {
        let (url, task) = server(vec![
            in_vrf("blue"),
            ipv4_addresses(&[
                ("192.0.2.1/24", "primary"),
                ("198.51.100.1/24", "secondary"),
            ]),
            layer("Layer3"),
            success(),
        ])
        .await;
        let change = operation(EnsureInterfaceAddress::new(
            port(),
            address("203.0.113.1/24"),
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert!(
            records[1]
                .head
                .starts_with("GET /api/mo/sys/ipv4/inst/dom-blue/if-[eth1/10].json")
        );
        assert!(
            records[3]
                .head
                .starts_with("POST /api/mo/sys/ipv4/inst/dom-blue.json ")
        );
        assert_eq!(
            records[3].body["ipv4Dom"]["children"][0]["ipv4If"]["children"],
            json!([
                {"ipv4Addr":{"attributes":{"addr":"192.0.2.1/24","status":"deleted"}}},
                {"ipv4Addr":{"attributes":{"addr":"203.0.113.1/24","type":"primary"}}}
            ])
        );
    }

    #[tokio::test]
    async fn a_present_address_is_left_alone() {
        let (url, task) = server(vec![
            success(),
            ipv4_addresses(&[("192.0.2.1/24", "primary")]),
        ])
        .await;
        let change = operation(EnsureInterfaceAddress::new(port(), address("192.0.2.1/24")))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        let records = task.await.unwrap();
        assert!(
            records[1]
                .head
                .starts_with("GET /api/mo/sys/ipv4/inst/dom-default/if-[eth1/10].json")
        );
    }

    #[tokio::test]
    async fn a_switch_port_or_a_lone_secondary_is_refused_without_writing() {
        let (url, task) = server(vec![success(), success(), layer("Layer2")]).await;
        let error = operation(EnsureInterfaceAddress::new(port(), address("192.0.2.1/24")))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert!(
            task.await
                .unwrap()
                .iter()
                .all(|record| record.head.starts_with("GET "))
        );

        let (url, task) = server(vec![success(), success(), layer("Layer3")]).await;
        let error = operation(EnsureInterfaceAddress::new(
            port(),
            address("192.0.2.1/24 secondary"),
        ))
        .run(&client(&url))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert_eq!(error.completed_writes(), 0);
        assert!(
            task.await
                .unwrap()
                .iter()
                .all(|record| record.head.starts_with("GET "))
        );
    }

    #[tokio::test]
    async fn the_primary_stays_while_secondaries_remain() {
        let current = ipv4_addresses(&[
            ("192.0.2.1/24", "primary"),
            ("198.51.100.1/24", "secondary"),
        ]);
        let (url, _task) = server(vec![success(), current.clone()]).await;
        let error = operation(RemoveInterfaceAddress::new(
            port(),
            "192.0.2.1".parse().unwrap(),
        ))
        .run(&client(&url))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);

        let (url, task) = server(vec![success(), current, success()]).await;
        let change = operation(RemoveInterfaceAddress::new(
            port(),
            "198.51.100.1".parse().unwrap(),
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        assert_eq!(
            task.await.unwrap()[2].body["ipv4Dom"]["children"][0]["ipv4If"]["children"][0]["ipv4Addr"]
                ["attributes"],
            json!({"addr":"198.51.100.1/24","status":"deleted"})
        );

        let (url, _task) = server(vec![success(), success()]).await;
        let absent = operation(RemoveInterfaceAddress::new(
            port(),
            "2001:db8::1".parse().unwrap(),
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(absent, Change::Unchanged);
    }

    #[tokio::test]
    async fn addresses_of_both_families_are_read_from_the_interface_vrf() {
        let (url, task) = server(vec![
            in_vrf("blue"),
            ipv4_addresses(&[("192.0.2.1/24", "primary")]),
            (
                200,
                json!({"imdata":[{"ipv6If":{"attributes":{"id":"eth1/10"},"children":[
                    {"ipv6Addr":{"attributes":{"addr":"2001:db8::1/64"}}}]}}]})
                .to_string(),
            ),
        ])
        .await;
        let addresses = operation(GetInterfaceAddresses::new(port()))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(
            addresses,
            [address("192.0.2.1/24"), address("2001:db8::1/64")]
        );
        assert!(
            task.await.unwrap()[2]
                .head
                .starts_with("GET /api/mo/sys/ipv6/inst/dom-blue/if-[eth1/10].json")
        );
    }
}

mod layer {
    use super::*;
    use network_device::{GetInterfaceLayer, InterfaceLayer, SetInterfaceLayer};

    fn port() -> InterfaceName {
        InterfaceName::try_from("Ethernet1/10").unwrap()
    }

    fn physical(layer: &str, flags: &str) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l1PhysIf":{"attributes":{
                "id":"eth1/10","layer":layer,"userCfgdFlags":flags}}}]})
            .to_string(),
        )
    }

    #[tokio::test]
    async fn a_switch_port_is_made_routed_keeping_its_other_flags() {
        let (url, task) = server(vec![physical("Layer2", "admin_state"), success()]).await;
        let change = operation(SetInterfaceLayer::new(port(), InterfaceLayer::Routed))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert!(
            records[1]
                .head
                .starts_with("POST /api/mo/sys/intf/phys-[eth1/10].json ")
        );
        assert_eq!(
            records[1].body,
            json!({"l1PhysIf":{"attributes":{
                "id":"eth1/10","layer":"Layer3","userCfgdFlags":"admin_state,admin_layer"}}})
        );
    }

    #[tokio::test]
    async fn the_current_layer_is_read_and_left_alone() {
        let (url, task) = server(vec![
            physical("Layer3", ""),
            physical("Layer3", "admin_layer"),
        ])
        .await;
        let driver = client(&url);
        let change = operation(SetInterfaceLayer::new(port(), InterfaceLayer::Routed))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        let layer = operation(GetInterfaceLayer::new(port()))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(layer, InterfaceLayer::Routed);
        assert!(
            task.await
                .unwrap()
                .iter()
                .all(|record| record.head.starts_with("GET "))
        );
    }

    #[tokio::test]
    async fn a_routed_port_with_layer_3_configuration_stays_routed() {
        let in_vrf = (
            200,
            json!({"imdata":[{"nwRtVrfMbr":{"attributes":{"tDn":"sys/inst-blue"}}}]}).to_string(),
        );
        let (url, task) = server(vec![physical("Layer3", ""), in_vrf]).await;
        let error = operation(SetInterfaceLayer::new(port(), InterfaceLayer::Switched))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        task.await.unwrap();

        let addressed = (
            200,
            json!({"imdata":[{"ipv4If":{"attributes":{"id":"eth1/10"},"children":[
                {"ipv4Addr":{"attributes":{"addr":"192.0.2.1/24","type":"primary"}}}]}}]})
            .to_string(),
        );
        let (url, task) = server(vec![
            physical("Layer3", ""),
            success(),
            success(),
            addressed,
            success(),
        ])
        .await;
        let error = operation(SetInterfaceLayer::new(port(), InterfaceLayer::Switched))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert!(
            task.await
                .unwrap()
                .iter()
                .all(|record| record.head.starts_with("GET "))
        );
    }

    #[tokio::test]
    async fn a_bare_routed_port_becomes_a_switch_port() {
        let (url, task) = server(vec![
            physical("Layer3", "admin_layer"),
            success(),
            success(),
            success(),
            success(),
            success(),
        ])
        .await;
        let change = operation(SetInterfaceLayer::new(port(), InterfaceLayer::Switched))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert_eq!(
            records[5].body,
            json!({"l1PhysIf":{"attributes":{
                "id":"eth1/10","layer":"Layer2","userCfgdFlags":"admin_layer"}}})
        );
    }
}

mod switching {
    use super::*;
    use network_device::{
        EnsureVlan, GetSwitchPort, RemoveVlan, SetSwitchPort, SwitchPortMode, Vlan, VlanId,
        VlanName,
    };

    fn port() -> InterfaceName {
        InterfaceName::try_from("Ethernet1/10").unwrap()
    }

    fn id(value: u16) -> VlanId {
        VlanId::new(value).unwrap()
    }

    fn vlan(encap: &str, name: &str) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l2BD":{"attributes":{"fabEncap":encap,"name":name}}}]}).to_string(),
        )
    }

    fn physical(attributes: Value) -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l1PhysIf":{"attributes":attributes}}]}).to_string(),
        )
    }

    fn only_reads(records: &[Recorded]) -> bool {
        records.iter().all(|record| record.head.starts_with("GET "))
    }

    #[tokio::test]
    async fn a_vlan_is_created_once_with_its_name() {
        let (url, task) = server(vec![success(), success(), vlan("vlan-10", "customer-a")]).await;
        let driver = client(&url);
        let wanted = Vlan::new(id(10)).named(VlanName::new("customer-a").unwrap());
        let change = operation(EnsureVlan::new(wanted.clone()))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let again = operation(EnsureVlan::new(wanted))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(again, Change::Unchanged);
        let records = task.await.unwrap();
        assert!(
            records[0]
                .head
                .starts_with("GET /api/mo/sys/bd/bd-[vlan-10].json")
        );
        assert!(records[1].head.starts_with("POST /api/mo/sys/bd.json "));
        assert_eq!(
            records[1].body,
            json!({"bdEntity":{"children":[{"l2BD":{"attributes":{
                "fabEncap":"vlan-10","name":"customer-a"}}}]}})
        );
    }

    #[tokio::test]
    async fn removal_converges_and_spares_the_default_vlan() {
        let (url, task) = server(vec![success(), vlan("vlan-20", "VLAN0020"), success()]).await;
        let driver = client(&url);
        let error = operation(RemoveVlan::new(VlanId::DEFAULT))
            .run(&driver)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        let missing = operation(RemoveVlan::new(id(20)))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(missing, Change::Unchanged);
        let removed = operation(RemoveVlan::new(id(20)))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(removed, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert_eq!(
            records[2].body,
            json!({"bdEntity":{"children":[{"l2BD":{"attributes":{
                "fabEncap":"vlan-20","status":"deleted"}}}]}})
        );
    }

    #[tokio::test]
    async fn a_switch_port_becomes_an_access_port_in_an_existing_vlan() {
        let (url, task) = server(vec![
            physical(json!({"id":"eth1/10","layer":"Layer2","mode":"trunk",
                "nativeVlan":"vlan-1","trunkVlans":"1-4094"})),
            vlan("vlan-10", "VLAN0010"),
            success(),
        ])
        .await;
        let change = operation(SetSwitchPort::new(
            port(),
            SwitchPortMode::Access { vlan: id(10) },
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert!(
            records[2]
                .head
                .starts_with("POST /api/mo/sys/intf/phys-[eth1/10].json ")
        );
        assert_eq!(
            records[2].body,
            json!({"l1PhysIf":{"attributes":{"id":"eth1/10","mode":"access","accessVlan":"vlan-10"}}})
        );
    }

    #[tokio::test]
    async fn a_routed_port_or_a_missing_vlan_is_refused_without_writing() {
        let (url, task) = server(vec![physical(json!({"id":"eth1/10","layer":"Layer3"}))]).await;
        let error = operation(SetSwitchPort::new(
            port(),
            SwitchPortMode::Access { vlan: id(10) },
        ))
        .run(&client(&url))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert!(only_reads(&task.await.unwrap()));

        let (url, task) = server(vec![
            physical(
                json!({"id":"eth1/10","layer":"Layer2","mode":"access","accessVlan":"vlan-1"}),
            ),
            success(),
        ])
        .await;
        let error = operation(SetSwitchPort::new(
            port(),
            SwitchPortMode::Access { vlan: id(10) },
        ))
        .run(&client(&url))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert!(only_reads(&task.await.unwrap()));
    }

    #[tokio::test]
    async fn trunk_settings_are_read_and_left_alone_when_they_match() {
        let trunk = json!({"id":"eth1/10","layer":"Layer2","mode":"trunk",
            "nativeVlan":"vlan-1","trunkVlans":"10-12,30"});
        let (url, task) = server(vec![physical(trunk.clone()), physical(trunk)]).await;
        let driver = client(&url);
        let mode = operation(GetSwitchPort::new(port()))
            .run(&driver)
            .await
            .unwrap();
        let expected = SwitchPortMode::Trunk {
            native: VlanId::DEFAULT,
            allowed: "10-12,30".parse().unwrap(),
        };
        assert_eq!(mode, expected);
        let change = operation(SetSwitchPort::new(port(), expected))
            .run(&driver)
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        assert!(only_reads(&task.await.unwrap()));
    }
}

mod exact_addresses {
    use super::*;
    use network_device::{InterfaceAddressSet, SetInterfaceAddresses};

    fn port() -> InterfaceName {
        InterfaceName::try_from("Ethernet1/10").unwrap()
    }

    fn set(addresses: &[&str]) -> InterfaceAddressSet {
        InterfaceAddressSet::new(addresses.iter().map(|text| text.parse().unwrap())).unwrap()
    }

    fn ipv4(addresses: &[(&str, &str)]) -> (u16, String) {
        let children: Vec<Value> = addresses
            .iter()
            .map(|(addr, kind)| json!({"ipv4Addr":{"attributes":{"addr":addr,"type":kind}}}))
            .collect();
        (
            200,
            json!({"imdata":[{"ipv4If":{"attributes":{"id":"eth1/10"},"children":children}}]})
                .to_string(),
        )
    }

    fn ipv6(addresses: &[&str]) -> (u16, String) {
        let children: Vec<Value> = addresses
            .iter()
            .map(|addr| json!({"ipv6Addr":{"attributes":{"addr":addr}}}))
            .collect();
        (
            200,
            json!({"imdata":[{"ipv6If":{"attributes":{"id":"eth1/10"},"children":children}}]})
                .to_string(),
        )
    }

    fn routed() -> (u16, String) {
        (
            200,
            json!({"imdata":[{"l1PhysIf":{"attributes":{"id":"eth1/10","layer":"Layer3"}}}]})
                .to_string(),
        )
    }

    #[tokio::test]
    async fn addresses_inventory_no_longer_lists_are_removed() {
        let (url, task) = server(vec![
            success(),
            ipv4(&[
                ("192.0.2.1/24", "primary"),
                ("198.51.100.1/24", "secondary"),
            ]),
            ipv6(&["2001:db8::1/64"]),
            routed(),
            success(),
            success(),
        ])
        .await;
        let change = operation(SetInterfaceAddresses::new(port(), set(&["192.0.2.1/24"])))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Changed { writes: 2 });
        let records = task.await.unwrap();
        assert!(
            records[4]
                .head
                .starts_with("POST /api/mo/sys/ipv4/inst/dom-default.json ")
        );
        assert_eq!(
            records[4].body["ipv4Dom"]["children"][0]["ipv4If"]["children"],
            json!([{"ipv4Addr":{"attributes":{"addr":"198.51.100.1/24","status":"deleted"}}}])
        );
        assert_eq!(
            records[5].body["ipv6Dom"]["children"][0]["ipv6If"]["children"],
            json!([{"ipv6Addr":{"attributes":{"addr":"2001:db8::1/64","status":"deleted"}}}])
        );
    }

    #[tokio::test]
    async fn a_matching_port_is_left_alone_and_an_empty_set_only_deletes() {
        let (url, task) = server(vec![
            success(),
            ipv4(&[("192.0.2.1/24", "primary")]),
            success(),
        ])
        .await;
        let change = operation(SetInterfaceAddresses::new(port(), set(&["192.0.2.1/24"])))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        assert!(
            task.await
                .unwrap()
                .iter()
                .all(|record| record.head.starts_with("GET "))
        );

        // Clearing needs no layer check: it only deletes.
        let (url, task) = server(vec![
            success(),
            ipv4(&[("192.0.2.1/24", "primary")]),
            success(),
            success(),
        ])
        .await;
        let change = operation(SetInterfaceAddresses::new(
            port(),
            InterfaceAddressSet::empty(),
        ))
        .run(&client(&url))
        .await
        .unwrap();
        assert_eq!(change, Change::Changed { writes: 1 });
        let records = task.await.unwrap();
        assert!(records[3].head.starts_with("POST "));
    }
}

/// VRF overlays and BGP instances, with the objects NX-OS 9.3(6) returns.
mod overlay {
    use super::*;
    use network_device::{
        AddressFamily, Asn, BgpVrf, EnsureBgpVrf, EnsureVrfOverlay, GetBgpVrf, GetVrfOverlay,
        RemoveBgpVrf, RemoveVrfOverlay, Vni, VrfName, VrfOverlay,
    };

    fn blue() -> VrfName {
        VrfName::new("blue").unwrap()
    }

    fn wanted() -> VrfOverlay {
        let target = || "65000:1".parse().unwrap();
        VrfOverlay::new(blue(), Vni::new(50100).unwrap())
            .import_targets([target()])
            .export_targets([target()])
    }

    fn instance() -> BgpVrf {
        BgpVrf::new(blue(), Asn::new(65000).unwrap(), [AddressFamily::Ipv4])
            .unwrap()
            .overlay(true)
    }

    fn driver(origin: &str) -> Client {
        let mut client = client_builder(origin)
            .overlay_vlans(3000, 3001)
            .build()
            .unwrap();
        client.set_session_cookie("APIC-cookie=test-token").unwrap();
        client
    }

    fn objects(items: Value) -> (u16, String) {
        let count = items.as_array().unwrap().len().to_string();
        (200, json!({"totalCount":count,"imdata":items}).to_string())
    }

    fn one(class: &str, attributes: Value) -> (u16, String) {
        objects(json!([{ (class): {"attributes":attributes} }]))
    }

    fn none() -> (u16, String) {
        objects(json!([]))
    }

    fn control(kind: &str) -> Value {
        let policy = |direction: &str| {
            json!({"rtctrlRttP":{"attributes":{"type":direction},"children":[
                {"rtctrlRttEntry":{"attributes":{"rtt":"route-target:as2-nn2:65000:1"}}}]}})
        };
        json!({"rtctrlAfCtrl":{"attributes":{"type":kind},
            "children":[policy("export"), policy("import")]}})
    }

    fn vrf(encap: &str, distinguisher: &str, controls: Value) -> (u16, String) {
        objects(
            json!([{"l3Inst":{"attributes":{"name":"blue","encap":encap},"children":[
            {"rtctrlDom":{"attributes":{"name":"blue","rd":distinguisher},"children":[
                {"rtctrlDomAf":{"attributes":{"type":"ipv4-ucast"},"children":controls}}]}}]}}]),
        )
    }

    fn local_vrf() -> (u16, String) {
        vrf(
            "unknown",
            "unknown:unknown:0:0",
            json!([control("ipv4-ucast")]),
        )
    }

    fn carried_vrf(encap: &str) -> (u16, String) {
        vrf(
            encap,
            "rd:unknown:0:0",
            json!([control("ipv4-ucast"), control("l2vpn-evpn")]),
        )
    }

    fn endpoint() -> (u16, String) {
        one(
            "nvoEp",
            json!({"epId":"1","adminSt":"enabled","hostReach":"bgp"}),
        )
    }

    fn vlan(vlan: &str) -> (u16, String) {
        one("l2BD", json!({"fabEncap":vlan,"accEncap":"vxlan-50100"}))
    }

    fn interface(table: &str) -> (u16, String) {
        objects(
            json!([{"sviIf":{"attributes":{"id":"vlan3000","adminSt":"up"},"children":[
            {"nwRtVrfMbr":{"attributes":{"tDn":table}}}]}}]),
        )
    }

    fn kind(error: &nxapi::DriverError) -> ErrorKind {
        error.kind()
    }

    #[tokio::test]
    async fn an_overlay_takes_the_first_free_vlan_in_one_write() {
        let (url, task) = server(vec![
            local_vrf(),
            endpoint(),
            none(),
            none(),
            objects(json!([
                {"l2BD":{"attributes":{"fabEncap":"vlan-1","accEncap":"unknown"}}},
                {"l2BD":{"attributes":{"fabEncap":"vlan-3000","accEncap":"vxlan-50099"}}}])),
            objects(json!([{"sviIf":{"attributes":{"id":"vlan3000"}}}])),
            none(),
        ])
        .await;
        let change = operation(EnsureVrfOverlay::new(wanted()))
            .run(&driver(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::from_writes(1));
        let requests = task.await.unwrap();
        let write = requests.last().unwrap();
        assert!(write.head.starts_with("POST /api/mo/sys.json "));
        let body = write.body.to_string();
        for part in [
            r#""encap":"vxlan-50100""#,
            r#""rd":"rd:unknown:0:0""#,
            r#""type":"l2vpn-evpn""#,
            r#"{"accEncap":"vxlan-50100","fabEncap":"vlan-3001"}"#,
            r#"{"adminSt":"up","id":"vlan3001"}"#,
            r#"{"tDn":"sys/inst-blue"}"#,
            r#"{"forward":"enabled","id":"vlan3001"}"#,
            r#"{"associateVrfFlag":"yes","vni":"50100"}"#,
        ] {
            assert!(body.contains(part), "{part} is missing");
        }
        // The VRF routes no IPv6, so the interface gets none.
        assert!(!body.contains("ipv6"));
    }

    fn complete() -> Vec<(u16, String)> {
        vec![
            carried_vrf("vxlan-50100"),
            endpoint(),
            one("l3Inst", json!({"name":"blue","encap":"vxlan-50100"})),
            vlan("vlan-3000"),
            interface("sys/inst-blue"),
            one("nvoNw", json!({"vni":"50100","associateVrfFlag":"yes"})),
            one("ipv4If", json!({"id":"vlan3000","forward":"enabled"})),
            one(
                "icmpv4If",
                json!({"id":"vlan3000","ctrl":"port-unreachable"}),
            ),
        ]
    }

    #[tokio::test]
    async fn a_complete_overlay_is_left_alone_even_without_a_vlan_range() {
        let (url, task) = server(complete()).await;
        let change = operation(EnsureVrfOverlay::new(wanted()))
            .run(&client(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::Unchanged);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_incomplete_overlay_is_repaired_on_its_own_vlan() {
        let mut responses = complete();
        responses.truncate(5);
        responses.extend([none(), none()]);
        let (url, task) = server(responses).await;
        let change = operation(EnsureVrfOverlay::new(wanted()))
            .run(&driver(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::from_writes(1));
        let body = task.await.unwrap().pop().unwrap().body.to_string();
        assert!(body.contains(r#""fabEncap":"vlan-3000""#));
        assert!(!body.contains(r#""rd""#));
    }

    #[tokio::test]
    async fn another_vni_replaces_the_old_one_after_removing_it() {
        let (url, task) = server(vec![
            carried_vrf("vxlan-50099"),
            endpoint(),
            none(),
            none(),
            objects(json!([{"l2BD":{"attributes":{"fabEncap":"vlan-3000"}}}])),
            none(),
            vlan("vlan-3000"),
            interface("sys/inst-blue"),
            none(),
            none(),
        ])
        .await;
        let change = operation(EnsureVrfOverlay::new(wanted()))
            .run(&driver(&url))
            .await
            .unwrap();
        assert_eq!(change, Change::from_writes(2));
        let mut requests = task.await.unwrap();
        let added = requests.pop().unwrap().body.to_string();
        let removed = requests.pop().unwrap().body.to_string();
        assert!(removed.contains(r#"{"status":"deleted","vni":"50099"}"#));
        assert!(removed.contains(r#"{"fabEncap":"vlan-3000","status":"deleted"}"#));
        assert!(added.contains(r#""fabEncap":"vlan-3001""#));
        assert!(added.contains(r#""rd":"rd:unknown:0:0""#));
    }

    #[tokio::test]
    async fn an_overlay_the_switch_cannot_take_is_refused_without_writing() {
        let other_vrf = one("l3Inst", json!({"name":"red","encap":"vxlan-50100"}));
        let full = objects(json!([
            {"l2BD":{"attributes":{"fabEncap":"vlan-3000"}}},
            {"l2BD":{"attributes":{"fabEncap":"vlan-3001"}}}]));
        for (responses, reason) in [
            (vec![none()], "not defined"),
            (vec![local_vrf(), none()], "tunnel endpoint"),
            (vec![local_vrf(), endpoint(), other_vrf], "another VRF"),
            (
                vec![local_vrf(), endpoint(), none(), vlan("vlan-10"), none()],
                "VLAN of the switch",
            ),
            (
                vec![
                    local_vrf(),
                    endpoint(),
                    none(),
                    vlan("vlan-3000"),
                    interface("sys/inst-red"),
                ],
                "VLAN of the switch",
            ),
            (
                vec![local_vrf(), endpoint(), none(), none(), full, none()],
                "reserved for overlays",
            ),
        ] {
            let (url, task) = server(responses).await;
            let error = operation(EnsureVrfOverlay::new(wanted()))
                .run(&driver(&url))
                .await
                .unwrap_err();
            assert_eq!(kind(&error), ErrorKind::Rejected);
            let cause = std::error::Error::source(&error).unwrap().to_string();
            assert!(cause.contains(reason), "{cause}");
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn without_reserved_vlans_an_overlay_is_unsupported() {
        let (url, task) = server(vec![local_vrf(), endpoint(), none(), none()]).await;
        let error = operation(EnsureVrfOverlay::new(wanted()))
            .run(&client(&url))
            .await
            .unwrap_err();
        assert_eq!(kind(&error), ErrorKind::Unsupported);
        task.await.unwrap();
        for (first, last) in [(1, 10), (20, 10), (3900, 3968)] {
            assert!(
                client_builder("http://127.0.0.1:1")
                    .overlay_vlans(first, last)
                    .build()
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn an_overlay_is_read_and_removed_with_its_vlan() {
        let (url, task) = server(vec![
            carried_vrf("vxlan-50100"),
            carried_vrf("vxlan-50100"),
            vlan("vlan-3000"),
            interface("sys/inst-blue"),
            none(),
            local_vrf(),
            local_vrf(),
            none(),
        ])
        .await;
        let driver = driver(&url);
        assert_eq!(
            operation(GetVrfOverlay::new(blue()))
                .run(&driver)
                .await
                .unwrap(),
            Some(wanted())
        );
        let remove = || RemoveVrfOverlay::new(blue());
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::from_writes(1)
        );
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        assert_eq!(
            operation(GetVrfOverlay::new(blue()))
                .run(&driver)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        let body = task.await.unwrap()[4].body.to_string();
        for part in [
            r#""encap":"unknown""#,
            r#""rd":"unknown:unknown:0:0""#,
            r#"{"id":"vlan3000","status":"deleted"}"#,
            r#"{"status":"deleted","type":"l2vpn-evpn"}"#,
        ] {
            assert!(body.contains(part), "{part} is missing");
        }
    }

    fn process(asn: &str) -> (u16, String) {
        one("bgpInst", json!({"asn":asn}))
    }

    fn domain(map: &str, neighbour: bool) -> (u16, String) {
        let leak = |source: &str| json!({"bgpInterLeakP":{"attributes":{"proto":source,"rtMap":map,"scope":"inter"}}});
        let mut children = vec![json!({"bgpDomAf":{
            "attributes":{"type":"ipv4-ucast","advertL2vpnEvpn":"enabled"},
            "children":[leak("static"), leak("direct")]}})];
        if neighbour {
            children.push(json!({"bgpPeer":{"attributes":{"addr":"192.0.2.2"}}}));
        }
        objects(json!([{"bgpDom":{"attributes":{"name":"blue"},"children":children}}]))
    }

    #[tokio::test]
    async fn an_instance_is_written_once_with_its_route_map() {
        let (url, task) = server(vec![
            process("65000"),
            carried_vrf("vxlan-50100"),
            none(),
            none(),
            process("65000"),
            carried_vrf("vxlan-50100"),
            domain("edge-all", true),
            one("rtmapEntry", json!({"order":"10","action":"permit"})),
        ])
        .await;
        let driver = driver(&url);
        let ensure = || EnsureBgpVrf::new(instance());
        assert_eq!(
            operation(ensure()).run(&driver).await.unwrap(),
            Change::from_writes(1)
        );
        assert_eq!(
            operation(ensure()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        let body = task.await.unwrap()[3].body.to_string();
        for part in [
            r#""advertL2vpnEvpn":"enabled""#,
            r#""proto":"direct","rtMap":"edge-all""#,
            r#""proto":"static","rtMap":"edge-all""#,
            r#"{"action":"permit","order":"10"}"#,
        ] {
            assert!(body.contains(part), "{part} is missing");
        }
        // The process is the switch's own.
        assert!(!body.contains(r#""asn":"65000""#));
    }

    #[tokio::test]
    async fn an_instance_the_switch_cannot_have_is_refused_without_writing() {
        for (responses, reason) in [
            (vec![none()], "no BGP process"),
            (vec![process("65001")], "another AS number"),
            (vec![process("65000"), none()], "not defined"),
            (vec![process("65000"), local_vrf()], "no overlay"),
        ] {
            let (url, task) = server(responses).await;
            let error = operation(EnsureBgpVrf::new(instance()))
                .run(&driver(&url))
                .await
                .unwrap_err();
            assert_eq!(kind(&error), ErrorKind::Rejected);
            let cause = std::error::Error::source(&error).unwrap().to_string();
            assert!(cause.contains(reason), "{cause}");
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_instance_is_read_and_stays_while_it_has_neighbours() {
        let (url, task) = server(vec![
            domain("edge-all", false),
            process("65000"),
            domain("edge-all", true),
            domain("edge-all", false),
            none(),
            none(),
        ])
        .await;
        let driver = driver(&url);
        assert_eq!(
            operation(GetBgpVrf::new(blue()))
                .run(&driver)
                .await
                .unwrap(),
            Some(instance())
        );
        let remove = || RemoveBgpVrf::new(blue());
        let error = operation(remove()).run(&driver).await.unwrap_err();
        assert_eq!(kind(&error), ErrorKind::Rejected);
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::from_writes(1)
        );
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        assert_eq!(
            task.await.unwrap()[4].body,
            json!({"bgpInst":{"children":[
                {"bgpDom":{"attributes":{"name":"blue","status":"deleted"}}}]}})
        );
    }
}

mod bgp_neighbor {
    use super::*;
    use network_device::{
        AddressFamily, Asn, BgpAdvertisement, BgpNeighbor, BgpPassword, BgpSessionState,
        EnsureBgpNeighbor, EnsurePrefixList, GetBgpNeighbor, PrefixLimit, PrefixList,
        PrefixListName, PrefixMatch, RemoveBgpNeighbor, RemovePrefixList, VrfName,
    };
    use std::num::{NonZeroU16, NonZeroU32};

    const PEER: &str = "192.0.2.2";

    fn vrf() -> VrfName {
        VrfName::new("blue").unwrap()
    }

    fn list_name() -> PrefixListName {
        PrefixListName::new("blue_hq").unwrap()
    }

    fn wanted() -> BgpNeighbor {
        BgpNeighbor::new(
            vrf(),
            PEER.parse().unwrap(),
            Asn::new(64512).unwrap(),
            list_name(),
            PrefixLimit::new(NonZeroU32::new(5).unwrap(), NonZeroU16::new(30).unwrap()),
        )
        .description("Head quarters")
    }

    fn list() -> PrefixList {
        PrefixList::new(
            list_name(),
            [PrefixMatch::new("10.20.0.0/16".parse().unwrap(), 24).unwrap()],
        )
        .unwrap()
    }

    fn driver(origin: &str) -> Client {
        let mut driver = client_builder(origin).build().unwrap();
        driver.set_session_cookie("APIC-cookie=test").unwrap();
        driver
    }

    fn objects(items: Value) -> (u16, String) {
        (200, json!({"imdata":items}).to_string())
    }

    fn none() -> (u16, String) {
        objects(json!([]))
    }

    fn process(asn: &str) -> (u16, String) {
        objects(json!([{"bgpInst":{"attributes":{"asn":asn}}}]))
    }

    fn instance(family: &str) -> (u16, String) {
        objects(json!([{"bgpDom":{"attributes":{"name":"blue"},"children":[
            {"bgpDomAf":{"attributes":{"type":family}}}]}}]))
    }

    fn stored_list(network: &str) -> (u16, String) {
        objects(
            json!([{"rtpfxRuleV4":{"attributes":{"name":"blue_hq"},"children":[
            {"rtpfxEntry":{"attributes":{"order":"5","action":"permit","pfx":network,
                "criteria":"inexact","fromPfxLen":"0","toPfxLen":"24"}}}]}}]),
        )
    }

    /// The reads that precede looking at the neighbour itself.
    fn checks() -> Vec<(u16, String)> {
        vec![
            process("65000"),
            instance("ipv4-ucast"),
            stored_list("10.20.0.0/16"),
        ]
    }

    fn after_checks(rest: Vec<(u16, String)>) -> Vec<(u16, String)> {
        checks().into_iter().chain(rest).collect()
    }

    fn peer(password: &str, limit: &str, state: Value) -> (u16, String) {
        objects(json!([{"bgpPeer":{"attributes":{"addr":PEER,"asn":"64512",
            "name":"Head quarters","adminSt":"enabled","password":password,
            "passwdType":if password.is_empty() { "LINE" } else { "3" }},"children":[
            {"bgpPeerAf":{"attributes":{"type":"ipv4-ucast","asOverride":"disabled",
                "defOrg":"disabled"},"children":[
                {"bgpPfxCtrlP":{"attributes":{"direction":"in","list":"blue_hq"}}},
                {"bgpMaxPfxP":{"attributes":{"maxPfx":limit,"action":"restart",
                    "restartTime":"30"}}}]}},
            {"bgpPeerEntry":{"attributes":state,"children":[
                {"bgpPeerAfEntry":{"attributes":{"type":"ipv4-ucast","acceptedPaths":"3"}}}]}}
        ]}}]))
    }

    fn established() -> Value {
        json!({"operSt":"established","shutStQual":"unspecified"})
    }

    fn protected() -> EnsureBgpNeighbor {
        EnsureBgpNeighbor::new(wanted()).password(BgpPassword::new("Secret-1").unwrap())
    }

    fn cause(error: &nxapi::DriverError) -> String {
        std::error::Error::source(error).unwrap().to_string()
    }

    #[tokio::test]
    async fn a_neighbour_its_filter_limit_and_password_go_in_one_write() {
        let (url, task) = server(after_checks(vec![none(), none()])).await;
        assert_eq!(
            operation(protected()).run(&driver(&url)).await.unwrap(),
            Change::from_writes(1)
        );
        let requests = task.await.unwrap();
        let write = requests.last().unwrap();
        assert!(write.head.starts_with("POST /api/mo/sys.json "));
        assert_eq!(
            write.body,
            json!({"topSystem":{"children":[{"bgpEntity":{"children":[{"bgpInst":{"children":[
                {"bgpDom":{"attributes":{"name":"blue"},"children":[
                {"bgpPeer":{"attributes":{"addr":PEER,"asn":"64512","name":"Head quarters",
                    "adminSt":"enabled","passwdType":"0","password":"Secret-1"},"children":[
                    {"bgpPeerAf":{"attributes":{"type":"ipv4-ucast","asOverride":"disabled",
                        "defOrg":"disabled"},"children":[
                        {"bgpPfxCtrlP":{"attributes":{"direction":"in","list":"blue_hq"}}},
                        {"bgpMaxPfxP":{"attributes":{"maxPfx":"5","action":"restart",
                            "restartTime":"30"}}}]}}]}}]}}]}}]}}]}})
        );
    }

    #[tokio::test]
    async fn a_neighbour_that_matches_is_left_alone() {
        let (url, task) = server(after_checks(vec![peer("", "5", established())])).await;
        assert_eq!(
            operation(EnsureBgpNeighbor::new(wanted()))
                .run(&driver(&url))
                .await
                .unwrap(),
            Change::Unchanged
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_password_is_compared_by_its_encoded_form() {
        for (encoded, change) in [
            ("encoded-1", Change::Unchanged),
            ("encoded-2", Change::from_writes(1)),
        ] {
            let (url, task) = server(after_checks(vec![
                peer("encoded-1", "5", established()),
                none(),
                peer(encoded, "5", established()),
            ]))
            .await;
            assert_eq!(
                operation(protected()).run(&driver(&url)).await.unwrap(),
                change
            );
            assert_eq!(
                task.await.unwrap()[4].body,
                json!({"bgpInst":{"children":[{"bgpDom":{"attributes":{"name":"blue"},
                    "children":[{"bgpPeer":{"attributes":{"addr":PEER,"passwdType":"0",
                        "password":"Secret-1"},"children":[]}}]}}]}})
            );
        }
    }

    #[tokio::test]
    async fn a_password_no_longer_wanted_is_removed() {
        let (url, task) = server(after_checks(vec![
            peer("encoded-1", "5", established()),
            none(),
        ]))
        .await;
        assert_eq!(
            operation(EnsureBgpNeighbor::new(wanted()))
                .run(&driver(&url))
                .await
                .unwrap(),
            Change::from_writes(1)
        );
        let body = task.await.unwrap()[4].body.to_string();
        assert!(body.contains(r#""passwdType":"0","password":"""#), "{body}");
    }

    #[tokio::test]
    async fn sending_only_a_default_route_brings_its_shared_list() {
        let (url, task) = server(after_checks(vec![
            none(),
            peer("", "5", established()),
            none(),
        ]))
        .await;
        operation(EnsureBgpNeighbor::new(
            wanted()
                .advertise(BgpAdvertisement::DefaultRoute)
                .as_override(true),
        ))
        .run(&driver(&url))
        .await
        .unwrap();
        let body = task.await.unwrap()[5].body.to_string();
        for part in [
            r#""name":"edge-default""#,
            r#"{"action":"permit","criteria":"exact","order":"5","pfx":"0.0.0.0/0"}"#,
            r#""asOverride":"enabled","defOrg":"enabled""#,
            r#"{"direction":"out","list":"edge-default"}"#,
        ] {
            assert!(body.contains(part), "{part} is missing");
        }
    }

    #[tokio::test]
    async fn sending_the_routes_again_drops_the_outgoing_filter() {
        let (url, task) = server(after_checks(vec![peer("", "6", established()), none()])).await;
        operation(EnsureBgpNeighbor::new(wanted()))
            .run(&driver(&url))
            .await
            .unwrap();
        let body = task.await.unwrap()[4].body.to_string();
        assert!(
            body.contains(r#"{"direction":"out","status":"deleted"}"#),
            "{body}"
        );
    }

    #[tokio::test]
    async fn a_neighbour_that_could_not_work_is_refused_without_writing() {
        let empty_list = || objects(json!([{"rtpfxRuleV4":{"attributes":{"name":"blue_hq"}}}]));
        for (responses, reason) in [
            (vec![none()], "no BGP process"),
            (vec![process("64512")], "own AS number"),
            (vec![process("65000"), none()], "no BGP instance"),
            (
                vec![process("65000"), instance("ipv6-ucast")],
                "address family",
            ),
            (
                vec![process("65000"), instance("ipv4-ucast"), none()],
                "prefix list is not defined",
            ),
            (
                vec![process("65000"), instance("ipv4-ucast"), empty_list()],
                "prefix list is not defined",
            ),
        ] {
            let (url, task) = server(responses).await;
            let error = operation(protected()).run(&driver(&url)).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Rejected);
            assert!(cause(&error).contains(reason), "{}", cause(&error));
            assert!(!format!("{error:?} {error}").contains("Secret-1"));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_refused_write_does_not_show_the_password() {
        let refused = json!({"imdata":[{"error":{"attributes":
            {"code":"1","text":"password Secret-1 is not accepted"}}}]});
        let (url, task) = server(after_checks(vec![none(), (200, refused.to_string())])).await;
        let error = operation(protected()).run(&driver(&url)).await.unwrap_err();
        assert!(!format!("{error:?} {error} {}", cause(&error)).contains("Secret-1"));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_neighbour_reads_back_with_its_session() {
        let closed = json!({"operSt":"shut","shutStQual":"exceeded-pfxlimit"});
        let (url, task) = server(vec![
            peer("encoded-1", "5", established()),
            peer("", "5", closed),
            peer("", "5", json!({"operSt":"shut","shutStQual":"admin"})),
            none(),
        ])
        .await;
        let driver = driver(&url);
        let read = || operation(GetBgpNeighbor::new(vrf(), PEER.parse().unwrap()));
        let state = read().run(&driver).await.unwrap().unwrap();
        assert_eq!(state.settings, Some(wanted()));
        assert!(state.password_protected);
        assert_eq!(state.session, BgpSessionState::Established);
        assert_eq!(state.accepted_prefixes, Some(3));
        let state = read().run(&driver).await.unwrap().unwrap();
        assert!(!state.password_protected);
        assert_eq!(state.session, BgpSessionState::LimitExceeded);
        assert_eq!(state.accepted_prefixes, None);
        let state = read().run(&driver).await.unwrap().unwrap();
        assert_eq!(state.session, BgpSessionState::Idle);
        assert_eq!(read().run(&driver).await.unwrap(), None);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_neighbour_is_removed_once() {
        let (url, task) = server(vec![peer("", "5", established()), none(), none()]).await;
        let driver = driver(&url);
        let remove = || RemoveBgpNeighbor::new(vrf(), PEER.parse().unwrap());
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::from_writes(1)
        );
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        let body = task.await.unwrap()[1].body.to_string();
        assert!(body.contains(r#"{"addr":"192.0.2.2","status":"deleted"}"#));
    }

    #[tokio::test]
    async fn a_prefix_list_is_written_only_when_it_differs() {
        let (url, task) = server(vec![
            none(),
            none(),
            stored_list("10.20.0.0/16"),
            stored_list("10.21.0.0/16"),
            none(),
        ])
        .await;
        let driver = driver(&url);
        for change in [
            Change::from_writes(1),
            Change::Unchanged,
            Change::from_writes(1),
        ] {
            assert_eq!(
                operation(EnsurePrefixList::new(list()))
                    .run(&driver)
                    .await
                    .unwrap(),
                change
            );
        }
        let requests = task.await.unwrap();
        assert!(
            requests[0]
                .head
                .contains("/sys/rpm/pfxlistv4-[blue_hq].json")
        );
        assert_eq!(
            requests[1].body,
            json!({"rpmEntity":{"children":[{"rtpfxRuleV4":{"attributes":{"name":"blue_hq"},
                "children":[{"rtpfxEntry":{"attributes":{"order":"5","action":"permit",
                    "pfx":"10.20.0.0/16","criteria":"inexact","toPfxLen":"24"}}}]}}]}})
        );
    }

    #[tokio::test]
    async fn a_prefix_list_stays_while_a_neighbour_uses_it() {
        let user = |family: &str| {
            objects(
                json!([{"bgpPfxCtrlP":{"attributes":{"direction":"in","list":"blue_hq",
                "dn":format!("sys/bgp/inst/dom-blue/peer-[{PEER}]/af-[{family}]/pfxctrl-[in]")}}}]),
            )
        };
        let (url, task) = server(vec![
            stored_list("10.20.0.0/16"),
            user("ipv4-ucast"),
            // Another family's list may have the same name.
            stored_list("10.20.0.0/16"),
            user("ipv6-ucast"),
            none(),
            none(),
        ])
        .await;
        let driver = driver(&url);
        let remove = || RemovePrefixList::new(list_name(), AddressFamily::Ipv4);
        let error = operation(remove()).run(&driver).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Rejected);
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::from_writes(1)
        );
        assert_eq!(
            operation(remove()).run(&driver).await.unwrap(),
            Change::Unchanged
        );
        let shared = PrefixListName::new("edge-default").unwrap();
        let error = operation(RemovePrefixList::new(shared, AddressFamily::Ipv4))
            .run(&driver)
            .await
            .unwrap_err();
        assert!(cause(&error).contains("belongs to the driver"));
        task.await.unwrap();
    }
}
