use crate::{
    BandwidthPolicy, Direction, EnforcementOperation, EthernetInterface, IpQosClassifier,
    PolicyName, StoredSession, dme, ipqos, session::SessionStore, switching::FIRST_RESERVED_VLAN,
};
use reqwest::{
    Method, Url,
    header::{COOKIE, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    error::Error as StdError,
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use thiserror::Error;

/// Failures from configuration, authentication or a single device request.
/// Raw response bodies and authentication secrets are never included.
#[derive(Debug, Error)]
pub enum Error {
    /// Invalid endpoint, cookie or client options.
    #[error("invalid NX-API configuration: {0}")]
    Configuration(&'static str),
    /// Network or TLS failure with safe request context and the URL stripped
    /// from the underlying HTTP error.
    #[error("NX-API transport failed: {0}")]
    Transport(#[source] TransportError),
    /// HTTP status outside the successful range.
    #[error("NX-API returned HTTP {0}")]
    Http(u16),
    /// A Cisco DME error, including errors inside HTTP 200 responses.
    #[error("NX-API DME error (code {code})")]
    Device {
        /// Cisco numeric code, if supplied.
        code: String,
    },
    /// JSON or response structure did not match the DME protocol.
    #[error("invalid NX-API response: {0}")]
    Response(&'static str),
    /// The authenticated session is missing.
    #[error("NX-API authentication required; call login or set_session_cookie")]
    Unauthenticated,
    /// Session persistence failed.
    #[error("NX-API session storage failed: {0}")]
    SessionStorage(#[source] crate::SessionStoreError),
}

/// A network, TLS, timeout, or response-body failure with safe request context.
///
/// Credentials, cookies, request bodies, and response bodies are never retained.
#[derive(Debug)]
pub struct TransportError {
    kind: &'static str,
    operation: String,
    detail: String,
    source: reqwest::Error,
}

impl TransportError {
    /// Broad category suitable for logs and metrics.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Safe operation description containing only method, sanitized origin and path.
    pub fn operation(&self) -> &str {
        &self.operation
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} while {}: {}",
            self.kind, self.operation, self.detail
        )
    }
}

impl StdError for TransportError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
    }
}

/// Failure during an operation. Requests before this failure may have applied.
#[derive(Debug, Error)]
#[error("NX-API operation failed after {requests_completed} completed requests: {source}")]
pub struct ApplyError {
    /// Number of prior mutation requests acknowledged by the device (excludes reads).
    pub requests_completed: usize,
    /// Underlying request failure. A transport failure can have an unknown outcome.
    #[source]
    pub source: Error,
}

/// Successful device acknowledgements, not proof of hardware forwarding state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyReport {
    /// Number of successfully acknowledged mutation requests (excludes reads).
    pub requests_completed: usize,
}

#[derive(Debug, Clone)]
struct ClientOptions {
    /// Per-request deadline, including reading the response body.
    pub timeout: Duration,
    /// Explicit lab opt-in to plain HTTP. Defaults to false.
    pub allow_http: bool,
    /// Explicit lab opt-in to invalid TLS certificates. Defaults to false.
    pub insecure_skip_tls_verify: bool,
    /// Prefix for SDK-owned per-interface policy maps. Defaults to "nxapi".
    /// Set it to an existing prefix to manage policies created under that prefix.
    pub policy_prefix: String,
    /// VLANs the driver may use to carry VRFs over VXLAN. Defaults to none.
    pub overlay_vlans: Option<(u16, u16)>,
    /// Maximum response size in bytes.
    pub max_response_bytes: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            allow_http: false,
            insecure_skip_tls_verify: false,
            policy_prefix: "nxapi".into(),
            overlay_vlans: None,
            max_response_bytes: 1024 * 1024,
        }
    }
}

/// Configures a client, optionally attaching a session store.
#[derive(Clone)]
pub struct ClientBuilder {
    endpoint: String,
    options: ClientOptions,
    session_storage: Option<SessionStorage>,
}

impl ClientBuilder {
    /// Set the per-request timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.options.timeout = timeout;
        self
    }

    /// Explicitly allow HTTP for a lab endpoint.
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.options.allow_http = allow;
        self
    }

    /// Explicitly disable TLS certificate verification for a lab endpoint.
    pub fn insecure_skip_tls_verify(mut self, skip: bool) -> Self {
        self.options.insecure_skip_tls_verify = skip;
        self
    }

    /// Set the prefix for SDK-owned policy maps.
    pub fn policy_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.options.policy_prefix = prefix.into();
        self
    }

    /// Reserve the VLANs `first` through `last` for carrying VRFs over VXLAN,
    /// one per VRF. Nothing else may use them. Without a range the driver
    /// cannot add an overlay to a VRF.
    pub fn overlay_vlans(mut self, first: u16, last: u16) -> Self {
        self.options.overlay_vlans = Some((first, last));
        self
    }

    /// Set the maximum accepted response size in bytes.
    pub fn max_response_bytes(mut self, maximum: usize) -> Self {
        self.options.max_response_bytes = maximum;
        self
    }

    /// Attach a store and a key unique to this device and login identity.
    pub fn session_store<S: SessionStore + 'static>(
        mut self,
        store: S,
        key: impl Into<String>,
    ) -> Self {
        self.session_storage = Some(SessionStorage {
            store: Arc::new(store),
            key: key.into(),
        });
        self
    }

    /// Attach a shared trait object when the store is already reference counted.
    pub fn shared_session_store(
        mut self,
        store: Arc<dyn SessionStore>,
        key: impl Into<String>,
    ) -> Self {
        self.session_storage = Some(SessionStorage {
            store,
            key: key.into(),
        });
        self
    }

    /// Validate the options and construct the client.
    pub fn build(self) -> Result<Client, Error> {
        if self
            .session_storage
            .as_ref()
            .is_some_and(|storage| storage.key.is_empty())
        {
            return Err(Error::Configuration(
                "session storage key must not be empty",
            ));
        }
        let mut client = Client::build_with_options(&self.endpoint, self.options)?;
        client.session_storage = self.session_storage;
        Ok(client)
    }
}

#[derive(Clone)]
struct SessionStorage {
    store: Arc<dyn SessionStore>,
    key: String,
}

/// Async NX-API REST DME client. Reuses its HTTP connection pool and session.
/// Redirects are refused. No automatic retries or rollback are performed.
pub struct Client {
    http: reqwest::Client,
    origin: Url,
    cookie: Option<HeaderValue>,
    session: Option<SessionMetadata>,
    options: ClientOptions,
    session_storage: Option<SessionStorage>,
}

/// Non-secret timing and identity metadata returned by Cisco `aaaLogin`.
///
/// The refresh deadline is calculated from a monotonic clock when the response
/// is received; it is a local renewal hint, not proof the device still accepts
/// the session. Session tokens and session IDs are intentionally not exposed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMetadata {
    /// Monotonic instant at which the successful login response was received.
    pub received_at: Instant,
    /// Monotonic deadline derived from `refreshTimeoutSeconds`.
    pub refresh_deadline: Instant,
    /// Device-provided refresh timeout, in seconds.
    pub refresh_timeout_seconds: u64,
    /// Optional GUI idle timeout, in seconds.
    pub gui_idle_timeout_seconds: Option<u64>,
    /// Optional REST timeout, in seconds (`0` is retained as reported).
    pub rest_timeout_seconds: Option<u64>,
    /// Optional device session creation time (Unix seconds).
    pub creation_time: Option<u64>,
    /// Optional first-login time (Unix seconds).
    pub first_login_time: Option<u64>,
    /// Optional username reported by the device.
    pub user_name: Option<String>,
    /// Optional device software version.
    pub version: Option<String>,
    /// Optional device build timestamp.
    pub build_time: Option<String>,
    /// Whether the device marked this as a remote user session, when reported.
    pub remote_user: Option<bool>,
}

impl SessionMetadata {
    /// Whether the locally calculated refresh deadline has passed.
    pub fn refresh_due(&self) -> bool {
        Instant::now() >= self.refresh_deadline
    }

    /// Remaining time until the local refresh deadline, saturating at zero.
    pub fn refresh_in(&self) -> Duration {
        self.refresh_deadline
            .saturating_duration_since(Instant::now())
    }

    /// Whether the local refresh deadline is within `margin` of now.
    pub fn refresh_due_within(&self, margin: Duration) -> bool {
        self.refresh_in() <= margin
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.origin)
            .field("authenticated", &self.cookie.is_some())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Begin configuring a client with individual options and optional storage.
    pub fn builder(endpoint: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            endpoint: endpoint.into(),
            options: ClientOptions::default(),
            session_storage: None,
        }
    }

    /// Construct a client for an HTTPS origin, e.g. https://192.0.2.10.
    pub fn new(endpoint: &str) -> Result<Self, Error> {
        Self::builder(endpoint).build()
    }

    fn build_with_options(endpoint: &str, options: ClientOptions) -> Result<Self, Error> {
        let origin = Url::parse(endpoint).map_err(|_| Error::Configuration("invalid endpoint"))?;
        if origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !(origin.scheme() == "https" || (origin.scheme() == "http" && options.allow_http))
        {
            return Err(Error::Configuration(
                "expected an HTTPS origin (HTTP requires allow_http)",
            ));
        }
        if options.timeout.is_zero() || options.max_response_bytes == 0 {
            return Err(Error::Configuration(
                "timeout and response size must be positive",
            ));
        }
        if options
            .overlay_vlans
            .is_some_and(|(first, last)| first < 2 || last < first || last >= FIRST_RESERVED_VLAN)
        {
            return Err(Error::Configuration(
                "overlay VLANs must be a range within 2 to 3967",
            ));
        }
        if options.policy_prefix.is_empty()
            || options.policy_prefix.len() > 16
            || !options
                .policy_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Configuration(
                "policy prefix must be 1-16 letters, digits, hyphens or underscores",
            ));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(options.timeout)
            .tls_danger_accept_invalid_certs(options.insecure_skip_tls_verify)
            .build()
            .map_err(|error| transport(error, "building the HTTP client".into()))?;
        Ok(Self {
            http,
            origin,
            options,
            cookie: None,
            session: None,
            session_storage: None,
        })
    }

    /// Set a preauthenticated cookie, e.g. `APIC-cookie=token`.
    /// The caller owns session expiration and renewal.
    pub fn set_session_cookie(&mut self, cookie: &str) -> Result<(), Error> {
        if cookie.trim().is_empty() || !cookie.contains('=') {
            return Err(Error::Configuration("expected a nonempty session cookie"));
        }
        let mut header = HeaderValue::from_str(cookie)
            .map_err(|_| Error::Configuration("invalid cookie header"))?;
        header.set_sensitive(true);
        self.cookie = Some(header);
        self.session = None;
        Ok(())
    }

    /// Authenticate via aaaLogin and retain the returned APIC session cookie.
    /// A failed login clears any previous session. Passwords are not stored.
    pub async fn login(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<SessionMetadata, Error> {
        self.cookie = None;
        self.session = None;
        if username.is_empty() || password.is_empty() {
            return Err(Error::Configuration(
                "username and password must be nonempty",
            ));
        }
        if let Some(storage) = &self.session_storage {
            storage
                .store
                .delete(&storage.key)
                .await
                .map_err(Error::SessionStorage)?;
        }
        let body = self
            .request(
                Method::POST,
                "/api/aaaLogin.json",
                Some(json!({"aaaUser":{"attributes":{"name":username,"pwd":password}}})),
                false,
            )
            .await?;
        let (token, metadata) = parse_login_response(&body)?;
        let cookie = format!("APIC-cookie={token}");
        self.set_session_cookie(&cookie)?;
        self.save_session(&cookie, &metadata).await?;
        self.session = Some(metadata.clone());
        Ok(metadata)
    }

    /// Refresh the current device session using its existing cookie.
    ///
    /// Transient or malformed responses preserve the current cookie and
    /// metadata. An explicit HTTP 401/403 clears them. Successful refresh
    /// atomically replaces the cookie and timing metadata.
    pub async fn refresh(&mut self) -> Result<SessionMetadata, Error> {
        if self.cookie.is_none() {
            return Err(Error::Unauthenticated);
        }
        let body = match self
            .request(Method::POST, "/api/aaaRefresh.json", None, true)
            .await
        {
            Ok(body) => body,
            Err(error @ Error::Http(401 | 403)) => {
                self.cookie = None;
                self.session = None;
                if let Some(storage) = &self.session_storage {
                    storage
                        .store
                        .delete(&storage.key)
                        .await
                        .map_err(Error::SessionStorage)?;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let (token, metadata) = parse_login_response(&body)?;
        let cookie = format!("APIC-cookie={token}");
        let mut header = HeaderValue::from_str(&cookie)
            .map_err(|_| Error::Response("invalid refreshed login token"))?;
        header.set_sensitive(true);
        self.save_session(&cookie, &metadata).await?;
        self.cookie = Some(header);
        self.session = Some(metadata.clone());
        Ok(metadata)
    }

    /// Restore a previously saved cookie, if storage was configured and has one.
    /// This does not check its deadline or contact the device; use
    /// [`Self::ensure_authenticated`] for automatic refresh or login. Restored
    /// cookies have no in-process [`SessionMetadata`].
    pub async fn restore_session(&mut self) -> Result<bool, Error> {
        let Some(storage) = &self.session_storage else {
            return Ok(false);
        };
        let Some(saved) = storage
            .store
            .load(&storage.key)
            .await
            .map_err(Error::SessionStorage)?
        else {
            return Ok(false);
        };
        self.set_session_cookie(&saved.cookie)?;
        Ok(true)
    }

    /// Use a saved session, refresh it near its deadline, or log in anew.
    ///
    /// This method does not serialize simultaneous callers on different clients.
    /// A shared store needs separate coordination to guarantee a single login.
    pub async fn ensure_authenticated(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<(), Error> {
        if let Some(storage) = &self.session_storage
            && let Some(saved) = storage
                .store
                .load(&storage.key)
                .await
                .map_err(Error::SessionStorage)?
        {
            self.set_session_cookie(&saved.cookie)?;
            if saved.refresh_at > SystemTime::now() + Duration::from_secs(30) {
                return Ok(());
            }
            match self.refresh().await {
                Ok(_) => return Ok(()),
                Err(Error::Http(401 | 403)) => {}
                Err(error) => return Err(error),
            }
        }
        self.login(username, password).await?;
        Ok(())
    }

    async fn save_session(&self, cookie: &str, metadata: &SessionMetadata) -> Result<(), Error> {
        if let Some(storage) = &self.session_storage {
            let refresh_at = SystemTime::now()
                .checked_add(metadata.refresh_in())
                .ok_or(Error::Response("session refresh time is out of range"))?;
            storage
                .store
                .save(
                    &storage.key,
                    &StoredSession {
                        cookie: cookie.to_owned(),
                        refresh_at,
                    },
                )
                .await
                .map_err(Error::SessionStorage)?;
        }
        Ok(())
    }

    /// Metadata for a login-established session, if available.
    /// Manually supplied cookies have no device timing metadata.
    pub fn session_metadata(&self) -> Option<&SessionMetadata> {
        self.session.as_ref()
    }

    /// Define a new named class-default bandwidth policy without assigning it.
    /// Fails if the name exists. Existence checks are not atomic: callers must
    /// serialize policy management with other writers.
    pub async fn define_policy(
        &self,
        name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<(), Error> {
        if self.policy_exists(name).await? {
            // A retry after an acknowledged write is a successful desired-state
            // reconciliation.  Never overwrite a definition we cannot prove is
            // the one requested by this call.
            if self.policy_matches(name, policy).await? {
                return Ok(());
            }
            return Err(Error::Configuration(
                "policy already exists with different settings",
            ));
        }
        self.write_policy(name, policy).await
    }

    pub(crate) async fn policy_matches(
        &self,
        name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<bool, Error> {
        let body = self
            .request(
                Method::GET,
                &format!("{}?rsp-subtree=children", ipqos::policy_path(name)),
                None,
                true,
            )
            .await?;
        let Some(items) = body["imdata"].as_array() else {
            return Err(Error::Response("missing policy data"));
        };
        if items.len() != 1 {
            return Ok(false);
        }
        let Some(map) = items[0].get("ipqosPMapInst") else {
            return Ok(false);
        };
        if map.pointer("/attributes/name").and_then(Value::as_str) != Some(name.as_str())
            || !matches!(
                map.pointer("/attributes/matchType").and_then(Value::as_str),
                Some("match-all" | "1")
            )
        {
            return Ok(false);
        }
        let Some(children) = map.get("children").and_then(Value::as_array) else {
            return Ok(false);
        };
        if children.len() != 1
            || children[0]
                .pointer("/ipqosMatchCMap/attributes/name")
                .and_then(Value::as_str)
                != Some("class-default")
        {
            return Ok(false);
        }
        let police = children[0].pointer("/ipqosMatchCMap/children/0/ipqosPolice/attributes");
        let Some(attrs) = police else {
            return Ok(false);
        };
        let rate = attrs.get("cirRate").and_then(Value::as_str);
        let burst = attrs.get("bcRate").and_then(Value::as_str);
        let expected_rate = policy.rate_bps.to_string();
        let expected_burst = policy.burst_bytes.map(|b| b.to_string());
        let actions_ok = attrs.get("cirUnit").and_then(Value::as_str) == Some("bps")
            && attrs.get("conformAction").and_then(Value::as_str) == Some("transmit")
            && attrs.get("exceedAction").and_then(Value::as_str) == Some("unspecified")
            && (policy.burst_bytes.is_none()
                || attrs.get("bcUnit").and_then(Value::as_str) == Some("bytes"));
        Ok(
            rate == Some(expected_rate.as_str())
                && burst == expected_burst.as_deref()
                && actions_ok,
        )
    }

    /// Define an ACL-classified bandwidth policy without assigning it.
    ///
    /// All three names are checked before mutation, so an existing ACL,
    /// class-map, or policy-map is never overwritten. The checks are not
    /// atomic; callers must serialize configuration writers. On failure,
    /// [`ApplyError::requests_completed`] identifies how many of the ACL,
    /// class-map, and policy-map writes were acknowledged. No automatic
    /// cleanup is attempted.
    pub async fn define_ip_policy(
        &self,
        classifier: &IpQosClassifier,
        policy_name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<ApplyReport, ApplyError> {
        let checks = [
            (ipqos::named_acl_path(classifier), "ACL already exists"),
            (
                ipqos::class_map_path(classifier),
                "class-map already exists",
            ),
            (ipqos::policy_path(policy_name), "policy already exists"),
        ];
        for (path, message) in checks {
            let body = self
                .request(Method::GET, &path, None, true)
                .await
                .map_err(|source| ApplyError {
                    requests_completed: 0,
                    source,
                })?;
            if dme_object_exists(&body).map_err(|source| ApplyError {
                requests_completed: 0,
                source,
            })? {
                return Err(ApplyError {
                    requests_completed: 0,
                    source: Error::Configuration(message),
                });
            }
        }

        let mut police = json!({"cirRate":policy.rate_bps.to_string(),"cirUnit":"bps",
            "conformAction":"transmit","exceedAction":"unspecified"});
        if let Some(burst) = policy.burst_bytes {
            police["bcRate"] = json!(burst.to_string());
            police["bcUnit"] = json!("bytes");
        }
        let policy_request = dme::named_policer(policy_name.as_str(), &classifier.name, police);
        let writes = [
            (
                ipqos::acl_path(classifier.address.address).to_owned(),
                ipqos::acl_payload(classifier),
            ),
            (
                ipqos::class_map_path(classifier),
                ipqos::class_map_payload(classifier),
            ),
            (policy_request.path, policy_request.body),
        ];
        let mut completed = 0;
        for (path, body) in writes {
            self.request(Method::POST, &path, Some(body), true)
                .await
                .map_err(|source| ApplyError {
                    requests_completed: completed,
                    source,
                })?;
            completed += 1;
        }
        Ok(ApplyReport {
            requests_completed: completed,
        })
    }

    /// Edit an existing policy's class-default policer without changing assignments.
    /// This affects every interface using the policy. None for burst preserves it.
    /// Do not use this for a policy created by [`Self::define_ip_policy`]: its
    /// policer belongs to a named class rather than `class-default`.
    /// Fails if absent; callers must serialize edits with other policy writers.
    pub async fn edit_policy(
        &self,
        name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<(), Error> {
        if !self.policy_exists(name).await? {
            return Err(Error::Configuration("policy does not exist"));
        }
        self.write_policy(name, policy).await
    }

    /// Edit the policer on the named class of an IP-classified policy.
    ///
    /// The policy map must contain exactly the expected class-map reference;
    /// `class-default` is never changed. This affects every interface to which
    /// the policy is assigned. A missing burst value leaves the existing burst
    /// setting unchanged. Callers must serialize configuration writers.
    pub async fn edit_ip_policy(
        &self,
        classifier: &IpQosClassifier,
        name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<(), Error> {
        // DME defaults rsp-subtree to "no", so the named class is absent
        // unless children are requested explicitly.
        let path = format!("{}?rsp-subtree=children", ipqos::policy_path(name));
        let body = self.request(Method::GET, &path, None, true).await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing policy data"))?;
        if items.len() != 1 {
            return Err(Error::Configuration(
                "IP policy does not exist or is ambiguous",
            ));
        }
        let map = items[0]
            .get("ipqosPMapInst")
            .ok_or(Error::Response("unexpected policy data"))?;
        if map.pointer("/attributes/name").and_then(Value::as_str) != Some(name.as_str()) {
            return Err(Error::Response("unexpected policy name"));
        }
        let children = map["children"]
            .as_array()
            .ok_or(Error::Response("missing policy classes"))?;
        if children.len() != 1
            || children[0]
                .pointer("/ipqosMatchCMap/attributes/name")
                .and_then(Value::as_str)
                != Some(classifier.name.as_str())
        {
            return Err(Error::Configuration(
                "policy is not the expected SDK IP policy",
            ));
        }

        let mut police = json!({"cirRate":policy.rate_bps.to_string(),"cirUnit":"bps",
            "conformAction":"transmit","exceedAction":"unspecified"});
        if let Some(burst) = policy.burst_bytes {
            police["bcRate"] = json!(burst.to_string());
            police["bcUnit"] = json!("bytes");
        }
        let request = dme::named_policer(name.as_str(), &classifier.name, police);
        self.request(Method::POST, &request.path, Some(request.body), true)
            .await?;
        Ok(())
    }

    /// Remove an IP-classified policy and its dedicated class-map and ACL.
    ///
    /// The classifier must be the one used when defining the policy. This
    /// operation first verifies all three objects and their references, and
    /// refuses to write if the policy is attached or either classifier object
    /// is shared. The checks and writes are not atomic: callers must serialize
    /// configuration changes, and a failed later write leaves earlier deletes
    /// in place. Device-specific DME behavior should be verified in a lab.
    pub async fn remove_ip_policy(
        &self,
        classifier: &IpQosClassifier,
        name: &PolicyName,
    ) -> Result<ApplyReport, ApplyError> {
        let preflight = async {
            let policy = self
                .request(
                    Method::GET,
                    &format!("{}?rsp-subtree=children", ipqos::policy_path(name)),
                    None,
                    true,
                )
                .await?;
            let policy = one_dme_object(&policy, "ipqosPMapInst", name.as_str())?;
            single_named_child(policy, "ipqosMatchCMap", &classifier.name)?;
            let class = &policy["children"][0]["ipqosMatchCMap"];
            if class
                .get("children")
                .and_then(Value::as_array)
                .is_none_or(|children| {
                    children.len() != 1 || children[0].get("ipqosPolice").is_none()
                })
            {
                return Err(Error::Configuration("policy is not an IP policer"));
            }

            let class_map = self
                .request(
                    Method::GET,
                    &format!("{}?rsp-subtree=children", ipqos::class_map_path(classifier)),
                    None,
                    true,
                )
                .await?;
            let class_map = one_dme_object(&class_map, "ipqosCMapInst", &classifier.name)?;
            single_named_child(class_map, "ipqosAcl", &classifier.name)?;
            if !matches!(
                class_map
                    .pointer("/attributes/matchType")
                    .and_then(Value::as_str),
                Some("match-all" | "1")
            ) {
                return Err(Error::Configuration("class-map match type is unexpected"));
            }

            let acl = self
                .request(
                    Method::GET,
                    &format!("{}?rsp-subtree=children", ipqos::named_acl_path(classifier)),
                    None,
                    true,
                )
                .await?;
            verify_classifier_acl(&acl, classifier)?;

            self.ensure_policy_unattached(name).await?;
            self.ensure_unique_reference(
                "ipqosMatchCMap",
                &classifier.name,
                &format!(
                    "/ipqos/dflt/p/name-{}/cmap-{}",
                    name.as_str(),
                    classifier.name
                ),
            )
            .await?;
            self.ensure_unique_reference(
                "ipqosAcl",
                &classifier.name,
                &format!(
                    "/ipqos/dflt/c/name-{}/acl-{}",
                    classifier.name, classifier.name
                ),
            )
            .await
        };
        preflight.await.map_err(|source| ApplyError {
            requests_completed: 0,
            source,
        })?;

        let deletes = [
            (
                "/api/mo/sys/ipqos/dflt/p.json",
                json!({"ipqosPMapEntity":{"children":[{"ipqosPMapInst":{"attributes":{"name":name.as_str(),"status":"deleted"}}}]}}),
            ),
            (
                "/api/mo/sys/ipqos/dflt/c.json",
                json!({"ipqosCMapEntity":{"children":[{"ipqosCMapInst":{"attributes":{"name":classifier.name,"status":"deleted"}}}]}}),
            ),
            (
                ipqos::acl_path(classifier.address.address),
                ipqos::acl_delete_payload(classifier),
            ),
        ];
        for (completed, (path, body)) in deletes.into_iter().enumerate() {
            self.request(Method::POST, path, Some(body), true)
                .await
                .map_err(|source| ApplyError {
                    requests_completed: completed,
                    source,
                })?;
        }
        Ok(ApplyReport {
            requests_completed: 3,
        })
    }

    async fn ensure_policy_unattached(&self, name: &PolicyName) -> Result<(), Error> {
        let body = self
            .request(Method::GET, "/api/class/ipqosInst.json", None, true)
            .await?;
        let items = complete_class_items(&body, "missing QoS attachment data")?;
        for item in items {
            let attached = item
                .pointer("/ipqosInst/attributes/name")
                .and_then(Value::as_str)
                .ok_or(Error::Response("missing attached policy name"))?;
            if attached == name.as_str() {
                return Err(Error::Configuration(
                    "refusing to delete an attached policy",
                ));
            }
        }
        Ok(())
    }

    async fn ensure_unique_reference(
        &self,
        class: &str,
        target_name: &str,
        expected_dn_suffix: &str,
    ) -> Result<(), Error> {
        let body = self
            .request(Method::GET, &format!("/api/class/{class}.json"), None, true)
            .await?;
        let items = complete_class_items(&body, "missing classifier reference data")?;
        let mut owned = 0;
        for item in items {
            let attrs = item
                .get(class)
                .and_then(|value| value.get("attributes"))
                .ok_or(Error::Response("invalid classifier reference data"))?;
            let name = attrs
                .get("name")
                .and_then(Value::as_str)
                .ok_or(Error::Response("missing classifier reference name"))?;
            if name != target_name {
                continue;
            }
            let dn = attrs
                .get("dn")
                .and_then(Value::as_str)
                .ok_or(Error::Response("missing classifier reference DN"))?;
            if !dn.ends_with(expected_dn_suffix) {
                return Err(Error::Configuration(
                    "classifier is shared by another policy",
                ));
            }
            owned += 1;
        }
        if owned != 1 {
            return Err(Error::Response("expected one owned classifier reference"));
        }
        Ok(())
    }

    /// Delete a named policy definition, never implicitly unassigning interfaces.
    /// Caller must first unassign it everywhere and must own the definition.
    /// Device rejection (including an in-use policy) is propagated unchanged.
    pub async fn remove_policy(&self, name: &PolicyName) -> Result<(), Error> {
        self.ensure_policy_unattached(name).await?;
        if !self.policy_exists(name).await? {
            return Ok(());
        }
        self.request(
            Method::POST,
            "/api/mo/sys/ipqos/dflt/p.json",
            Some(json!({
                "ipqosPMapEntity":{"children":[{"ipqosPMapInst":{"attributes":{
                    "name":name.as_str(),"status":"deleted"
                }}}]}
            })),
            true,
        )
        .await?;
        Ok(())
    }

    /// Assign an existing policy without creating or editing its definition.
    /// Replaces this direction's existing attachment; caller must own the port.
    pub async fn assign_policy(
        &self,
        name: &PolicyName,
        interface: &EthernetInterface,
        direction: Direction,
    ) -> Result<(), Error> {
        if !self.policy_exists(name).await? {
            return Err(Error::Configuration("policy does not exist"));
        }
        let path = format!("{}/pmap.json", Self::assignment_path(interface, direction));
        if self.owns_attachment(&path, name.as_str()).await? {
            return Ok(());
        }
        self.write_assignment(name, interface, direction, false)
            .await
    }

    /// Detach the expected policy, preserving its definition and other ports.
    /// An absent attachment is a no-op; a different attached name is an error.
    /// The read/check/write is not atomic; callers must serialize port changes.
    pub async fn unassign_policy(
        &self,
        name: &PolicyName,
        interface: &EthernetInterface,
        direction: Direction,
    ) -> Result<(), Error> {
        let path = format!("{}/pmap.json", Self::assignment_path(interface, direction));
        if self.owns_attachment(&path, name.as_str()).await? {
            self.write_assignment(name, interface, direction, true)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn policy_exists(&self, name: &PolicyName) -> Result<bool, Error> {
        let path = format!("/api/mo/sys/ipqos/dflt/p/name-{}.json", name.as_str());
        let body = self.request(Method::GET, &path, None, true).await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing policy data"))?;
        if items.is_empty() {
            return Ok(false);
        }
        if items.len() != 1
            || items[0]
                .pointer("/ipqosPMapInst/attributes/name")
                .and_then(Value::as_str)
                != Some(name.as_str())
        {
            return Err(Error::Response("unexpected policy data"));
        }
        Ok(true)
    }

    pub(crate) async fn write_policy(
        &self,
        name: &PolicyName,
        policy: &BandwidthPolicy,
    ) -> Result<(), Error> {
        let mut attrs = json!({"cirRate":policy.rate_bps.to_string(),"cirUnit":"bps", "conformAction":"transmit","exceedAction":"unspecified"});
        if let Some(burst) = policy.burst_bytes {
            attrs["bcRate"] = json!(burst.to_string());
            attrs["bcUnit"] = json!("bytes");
        }
        let request = dme::policer(name.as_str(), attrs);
        self.request(Method::POST, &request.path, Some(request.body), true)
            .await?;
        Ok(())
    }

    pub(crate) fn assignment_path(interface: &EthernetInterface, direction: Direction) -> String {
        let direction = match direction {
            Direction::Ingress => "in",
            Direction::Egress => "out",
        };
        format!(
            "/api/mo/sys/ipqos/dflt/policy/{direction}/intf-[{}]",
            interface.as_str()
        )
    }

    pub(crate) async fn write_assignment(
        &self,
        name: &PolicyName,
        interface: &EthernetInterface,
        direction: Direction,
        remove: bool,
    ) -> Result<(), Error> {
        let attrs = if remove {
            json!({"name":name.as_str(),"status":"deleted"})
        } else {
            json!({"name":name.as_str(),"stats":"yes"})
        };
        self.request(Method::POST, &format!("{}.json", Self::assignment_path(interface, direction)), Some(json!({
            "ipqosIf":{"attributes":{"name":interface.as_str()},"children":[{"ipqosInst":{"attributes":attrs}}]}
        })), true).await?;
        Ok(())
    }

    /// Apply one operation on a caller-owned interface.
    /// Throttle creates the policer before attaching it. On error, no later
    /// request is sent; earlier changes remain. No automatic retry is attempted.
    /// RemoveThrottle checks attachment ownership, detaches it, then deletes
    /// the owned policy map. It never changes interface administrative state.
    pub async fn apply(&self, operation: &EnforcementOperation) -> Result<ApplyReport, ApplyError> {
        let requests = dme::requests(operation, &self.options.policy_prefix);
        let skip_detach = if let EnforcementOperation::RemoveThrottle {
            interface,
            direction,
        } = operation
        {
            let (direction, name) = dme::policy(interface, *direction, &self.options.policy_prefix);
            let path = format!(
                "/api/mo/sys/ipqos/dflt/policy/{direction}/intf-[{}]/pmap.json",
                interface.as_str()
            );
            !self
                .owns_attachment(&path, &name)
                .await
                .map_err(|source| ApplyError {
                    requests_completed: 0,
                    source,
                })?
        } else {
            false
        };
        let mut completed = 0;
        for request in requests.into_iter().skip(usize::from(skip_detach)) {
            let result = self
                .request(Method::POST, &request.path, Some(request.body), true)
                .await;
            result.map_err(|source| ApplyError {
                requests_completed: completed,
                source,
            })?;
            completed += 1;
        }
        Ok(ApplyReport {
            requests_completed: completed,
        })
    }

    /// Read back the configured administrative state (not physical link state).
    pub async fn admin_state(&self, interface: &EthernetInterface) -> Result<bool, Error> {
        let body = self
            .request(Method::GET, &dme::interface_path(interface), None, true)
            .await?;
        let state = body["imdata"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find_map(|item| item.pointer("/l1PhysIf/attributes/adminSt"))
            })
            .and_then(Value::as_str);
        match state {
            Some("up") => Ok(true),
            Some("down") => Ok(false),
            _ => Err(Error::Response("missing interface administrative state")),
        }
    }

    // ipqosInst is a singleton: its name is not part of its DN. Never delete
    // that slot without checking which policy is currently attached.
    /// Reads an SDK-shaped policy map (one `class-default` policer) back into
    /// its rate and burst; `None` when the map does not exist.
    pub(crate) async fn read_policer(
        &self,
        name: &PolicyName,
    ) -> Result<Option<BandwidthPolicy>, Error> {
        let body = self
            .request(
                Method::GET,
                &format!("{}?rsp-subtree=full", ipqos::policy_path(name)),
                None,
                true,
            )
            .await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing policy data"))?;
        if items.is_empty() {
            return Ok(None);
        }
        let attrs = items
            .first()
            .and_then(|item| item.get("ipqosPMapInst"))
            .and_then(|map| map.get("children"))
            .and_then(Value::as_array)
            .filter(|children| children.len() == 1)
            .and_then(|children| {
                children[0].pointer("/ipqosMatchCMap/children/0/ipqosPolice/attributes")
            })
            .ok_or(Error::Response("policy is not a single policer"))?;
        let number = |key: &str| {
            attrs
                .get(key)
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<u64>().ok())
                .and_then(std::num::NonZeroU64::new)
        };
        let rate_bps = number("cirRate").ok_or(Error::Response("missing policer rate"))?;
        Ok(Some(BandwidthPolicy {
            rate_bps,
            burst_bytes: number("bcRate"),
        }))
    }

    /// Name of the policy attached to an interface in one direction, if any.
    pub(crate) async fn attached_policy(
        &self,
        interface: &EthernetInterface,
        direction: Direction,
    ) -> Result<Option<String>, Error> {
        let path = format!("{}/pmap.json", Self::assignment_path(interface, direction));
        let body = self.request(Method::GET, &path, None, true).await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing attachment data"))?;
        match items.as_slice() {
            [] => Ok(None),
            [item] => Ok(item
                .pointer("/ipqosInst/attributes/name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)),
            _ => Err(Error::Response("ambiguous interface policy attachment")),
        }
    }

    /// Name prefix of the per-interface throttle policies.
    /// The VLANs reserved for overlays, in order; empty without a range.
    pub(crate) fn overlay_vlans(&self) -> impl Iterator<Item = u16> + use<> {
        let (first, last) = self.options.overlay_vlans.unwrap_or((1, 0));
        first..=last
    }

    pub(crate) fn policy_prefix(&self) -> &str {
        &self.options.policy_prefix
    }

    pub(crate) async fn owns_attachment(&self, path: &str, expected: &str) -> Result<bool, Error> {
        let body = self.request(Method::GET, path, None, true).await?;
        let items = body["imdata"]
            .as_array()
            .ok_or(Error::Response("missing attachment data"))?;
        if items.is_empty() {
            return Ok(false);
        }
        if items.len() != 1 {
            return Err(Error::Response("ambiguous interface policy attachment"));
        }
        let name = items[0]
            .pointer("/ipqosInst/attributes/name")
            .and_then(Value::as_str)
            .ok_or(Error::Response("missing attached policy name"))?;
        if name.is_empty() {
            return Ok(false);
        }
        if name != expected {
            return Err(Error::Configuration(
                "refusing to detach a policy not owned by this operation",
            ));
        }
        Ok(true)
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<Value, Error> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| Error::Configuration("invalid generated path"))?;
        let operation = format!(
            "sending {method} {}{path}",
            self.origin.as_str().trim_end_matches('/')
        );
        let mut request = self
            .http
            .request(method, url)
            .header("accept", "application/json");
        if authenticated {
            request = request.header(
                COOKIE,
                self.cookie.as_ref().ok_or(Error::Unauthenticated)?.clone(),
            );
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|error| transport(error, operation.clone()))?;
        if !response.status().is_success() {
            return Err(Error::Http(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| transport(error, format!("reading the response to {operation}")))?
        {
            if chunk.len() > self.options.max_response_bytes.saturating_sub(bytes.len()) {
                return Err(Error::Response("response exceeded size limit"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::Response("malformed JSON"))?;
        check_device_error(&value)?;
        if authenticated
            && path != "/api/aaaRefresh.json"
            && !value.get("imdata").is_some_and(Value::is_array)
        {
            return Err(Error::Response("missing imdata array"));
        }
        Ok(value)
    }
}

pub(crate) fn dme_object_exists(body: &Value) -> Result<bool, Error> {
    let items = body["imdata"]
        .as_array()
        .ok_or(Error::Response("missing DME object data"))?;
    Ok(!items.is_empty())
}

fn dme_items<'a>(body: &'a Value, message: &'static str) -> Result<&'a Vec<Value>, Error> {
    body.get("imdata")
        .and_then(Value::as_array)
        .ok_or(Error::Response(message))
}

pub(crate) fn complete_class_items<'a>(
    body: &'a Value,
    message: &'static str,
) -> Result<&'a Vec<Value>, Error> {
    let items = dme_items(body, message)?;
    let count = body
        .get("totalCount")
        .and_then(|value| {
            value
                .as_str()
                .and_then(|value| value.parse::<usize>().ok())
                .or_else(|| value.as_u64().and_then(|value| usize::try_from(value).ok()))
        })
        .ok_or(Error::Response("missing or invalid class query count"))?;
    if count != items.len() {
        return Err(Error::Response("incomplete class query response"));
    }
    Ok(items)
}

fn one_dme_object<'a>(
    body: &'a Value,
    class: &str,
    expected_name: &str,
) -> Result<&'a Value, Error> {
    let items = dme_items(body, "missing DME object data")?;
    if items.len() != 1 {
        return Err(Error::Response("expected exactly one DME object"));
    }
    let object = items[0]
        .get(class)
        .ok_or(Error::Response("unexpected DME object class"))?;
    if object.pointer("/attributes/name").and_then(Value::as_str) != Some(expected_name) {
        return Err(Error::Response("unexpected DME object name"));
    }
    Ok(object)
}

fn single_named_child(parent: &Value, class: &str, expected_name: &str) -> Result<(), Error> {
    let children = parent
        .get("children")
        .and_then(Value::as_array)
        .ok_or(Error::Response("missing DME object children"))?;
    if children.len() != 1
        || children[0]
            .get(class)
            .and_then(|child| child.pointer("/attributes/name"))
            .and_then(Value::as_str)
            != Some(expected_name)
    {
        return Err(Error::Configuration("classifier ownership is ambiguous"));
    }
    Ok(())
}

fn verify_classifier_acl(body: &Value, classifier: &IpQosClassifier) -> Result<(), Error> {
    let (class, entry) = if classifier.address.address.as_std().is_ipv4() {
        ("ipv4aclACL", "ipv4aclACE")
    } else {
        ("ipv6aclACL", "ipv6aclACE")
    };
    let acl = one_dme_object(body, class, &classifier.name)?;
    let actual = acl
        .get("children")
        .and_then(Value::as_array)
        .and_then(|children| {
            (children.len() == 1)
                .then(|| children[0].get(entry))
                .flatten()
        })
        .and_then(|entry| entry.get("attributes"))
        .ok_or(Error::Response("unexpected classifier ACL entries"))?;
    let expected = ipqos::acl_payload(classifier);
    let expected = expected
        .get(if classifier.address.address.as_std().is_ipv4() {
            "ipv4aclAF"
        } else {
            "ipv6aclAF"
        })
        .and_then(|family| family.get("children"))
        .and_then(Value::as_array)
        .and_then(|children| children.first())
        .and_then(|child| child.get(class))
        .and_then(|acl| acl.get("children"))
        .and_then(Value::as_array)
        .and_then(|children| children.first())
        .and_then(|child| child.get(entry))
        .and_then(|entry| entry.get("attributes"))
        .ok_or(Error::Response("invalid generated classifier ACL"))?;
    for key in [
        "srcPrefix",
        "srcPrefixLength",
        "dstPrefix",
        "dstPrefixLength",
        "protocol",
        "action",
        "seqNum",
    ] {
        if actual.get(key) != expected.get(key) {
            return Err(Error::Configuration(
                "classifier ACL differs from expected definition",
            ));
        }
    }
    Ok(())
}

fn transport(error: reqwest::Error, operation: String) -> Error {
    let source = error.without_url();
    let kind = if source.is_timeout() {
        "timeout"
    } else if source.is_connect() {
        "connection failure"
    } else if source.is_body() {
        "response body failure"
    } else if source.is_decode() {
        "response decoding failure"
    } else if source.is_builder() {
        "request construction failure"
    } else if source.is_request() {
        "request failure"
    } else {
        "transport failure"
    };
    let mut causes = Vec::new();
    let mut current = source.source();
    while let Some(cause) = current {
        causes.push(cause.to_string());
        current = cause.source();
    }
    let detail = if causes.is_empty() {
        source.to_string()
    } else {
        causes.join(": ")
    };
    Error::Transport(TransportError {
        kind,
        operation,
        detail,
        source,
    })
}

fn parse_login_response(value: &Value) -> Result<(String, SessionMetadata), Error> {
    let login = value
        .get("aaaLogin")
        .or_else(|| value.get("aaaRefresh"))
        .or_else(|| {
            value
                .get("imdata")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .find_map(|item| item.get("aaaLogin").or_else(|| item.get("aaaRefresh")))
                })
        });
    let attributes = login
        .and_then(|entry| entry.get("attributes"))
        .and_then(Value::as_object)
        .ok_or(Error::Response("missing login attributes"))?;
    let token = attributes
        .get("token")
        .and_then(value_as_text)
        .filter(|text| {
            !text.is_empty() && !text.contains(';') && !text.chars().any(char::is_whitespace)
        })
        .ok_or(Error::Response("missing or invalid login token"))?
        .to_owned();
    let refresh_timeout_seconds = required_seconds(attributes, "refreshTimeoutSeconds")?;
    if refresh_timeout_seconds == 0 {
        return Err(Error::Response("invalid refreshTimeoutSeconds"));
    }
    let received_at = Instant::now();
    let refresh_deadline = received_at
        .checked_add(Duration::from_secs(refresh_timeout_seconds))
        .ok_or(Error::Response("refreshTimeoutSeconds is out of range"))?;
    let metadata = SessionMetadata {
        received_at,
        refresh_deadline,
        refresh_timeout_seconds,
        gui_idle_timeout_seconds: optional_seconds(attributes, "guiIdleTimeoutSeconds")?,
        rest_timeout_seconds: optional_seconds(attributes, "restTimeoutSeconds")?,
        creation_time: optional_seconds(attributes, "creationTime")?,
        first_login_time: optional_seconds(attributes, "firstLoginTime")?,
        user_name: optional_text(attributes, "userName")?,
        version: optional_text(attributes, "version")?,
        build_time: optional_text(attributes, "buildTime")?,
        remote_user: optional_bool(attributes, "remoteUser")?,
    };
    Ok((token, metadata))
}

fn value_as_text(value: &Value) -> Option<&str> {
    value.as_str()
}

fn required_seconds(
    attributes: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<u64, Error> {
    optional_seconds(attributes, key)?.ok_or(Error::Response("missing refreshTimeoutSeconds"))
}

fn optional_seconds(
    attributes: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<u64>, Error> {
    let Some(value) = attributes.get(key) else {
        return Ok(None);
    };
    let parsed = value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .ok_or(Error::Response("invalid login timing attribute"))?;
    Ok(Some(parsed))
}

fn optional_text(
    attributes: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<String>, Error> {
    let Some(value) = attributes.get(key) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or(Error::Response("invalid login metadata attribute"))?;
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

fn optional_bool(
    attributes: &serde_json::Map<String, Value>,
    key: &'static str,
) -> Result<Option<bool>, Error> {
    let Some(value) = attributes.get(key) else {
        return Ok(None);
    };
    let parsed = value
        .as_bool()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        .ok_or(Error::Response("invalid login metadata attribute"))?;
    Ok(Some(parsed))
}

fn check_device_error(value: &Value) -> Result<(), Error> {
    // Walk children as well: an error MO must never be interpreted as success.
    match value {
        Value::Object(object) => {
            if let Some(error) = object.get("error") {
                let code = error
                    .pointer("/attributes/code")
                    .map(|c| {
                        c.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| c.to_string())
                    })
                    .unwrap_or_else(|| "unknown".into());
                return Err(Error::Device { code });
            }
            for child in object.values() {
                check_device_error(child)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_device_error(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}
