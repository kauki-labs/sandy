//! mTLS client for the credential broker's lease API, shared by `sandyd`'s staged path and the
//! egress proxy's fetch path (proxy credential injection, amendment A2).
//!
//! - `POST /v1/leases`: [`BrokerClient::mint`]
//! - `GET /v1/leases/{id}`: [`BrokerClient::revalidate`]
//! - `DELETE /v1/leases/{id}`: [`BrokerClient::release`]
//!
//! The client is async and owns no runtime. It makes exactly one attempt per call: retry policy
//! belongs to the caller, which knows whether a failure should keep or drop a credential.
//!
//! Transport: `https` only, no redirects, no proxy (the environment's `HTTPS_PROXY` is ignored),
//! and with a configured CA the broker is trusted through that CA alone.
//!
//! Secret handling (INV-2): the client key is read once, from a `0600` file, into [`Zeroizing`]
//! memory sized up front so reading it does not leave grown copies, and dropped after the TLS
//! identity is built; the response body buffer is [`Zeroizing`] and never reallocates; the lease
//! token is a [`Zeroizing`] string; `Debug` output redacts both; and no error text carries a broker
//! response body. Not covered: copies inside `reqwest`, `rustls` and `serde_json` (the TLS identity,
//! the hyper chunk buffers, the parsed JSON value) are outside this crate's control and are not
//! zeroized.

use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Longest broker response body read; anything larger is rejected.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Largest buffer reserved up front for the key file; a real PEM key is far smaller.
const MAX_KEY_PREALLOC: usize = 64 * 1024;

/// Why a broker call failed. No variant carries a response body, a token or key material.
#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    /// The client could not be built: an unreadable or too-open key, certificate or CA file, or a
    /// bad broker URL.
    #[error("{0}")]
    Config(String),
    /// The lease id is empty, `.`, `..` or holds an ASCII control character.
    #[error("invalid lease id: {0}")]
    InvalidLeaseId(&'static str),
    /// The request did not complete: connect, TLS handshake (a certificate the broker rejects
    /// lands here) or deadline.
    #[error("broker transport: {0}")]
    Transport(String),
    /// The broker answered a status the call does not accept.
    #[error("broker answered {status}")]
    Status {
        /// The HTTP status code.
        status: u16,
    },
    /// The broker answered an accepted status with a body this client cannot use.
    #[error("malformed broker response: {0}")]
    Malformed(&'static str),
}

/// Read the CA file `SANDY_CRED_CA` names and return every certificate in it, so a bundle (a system
/// store, a chain, a rotation overlap) is valid and the broker's root can sit anywhere in it.
///
/// Fails closed: an unreadable file, one with no certificate, and one with any malformed certificate
/// (bad PEM framing, base64 or DER) are all errors, never a smaller trust set. Errors name the
/// variable and the path, never the file's content.
///
/// # Errors
/// [`BrokerError::Config`] as above.
pub fn load_ca_bundle(path: &Path) -> Result<Vec<reqwest::Certificate>, BrokerError> {
    let pem = std::fs::read(path)
        .map_err(|e| BrokerError::Config(format!("SANDY_CRED_CA {}: cannot read: {e}", path.display())))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| {
        BrokerError::Config(format!(
            "SANDY_CRED_CA {}: a certificate is not valid PEM",
            path.display()
        ))
    })?;
    if certs.is_empty() {
        return Err(BrokerError::Config(format!(
            "SANDY_CRED_CA {}: holds no certificate",
            path.display()
        )));
    }
    // The DER of each entry is only checked when a client loads it, so load them into a throwaway one.
    reqwest::Client::builder()
        .use_rustls_tls()
        .tls_certs_only(certs.clone())
        .build()
        .map_err(|_| {
            BrokerError::Config(format!(
                "SANDY_CRED_CA {}: a certificate is not a valid X.509 certificate",
                path.display()
            ))
        })?;
    Ok(certs)
}

/// Where and as whom to reach the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    /// Broker base URL, for example `https://127.0.0.1:8443`.
    pub url: String,
    /// PEM file of one or more CA certificates that alone are trusted for the broker, see [`load_ca_bundle`]. `None`
    /// trusts the system roots.
    pub ca_path: Option<PathBuf>,
    /// Client certificate PEM.
    pub cert_path: PathBuf,
    /// Client private key PEM: a regular file, owned by the current user, mode `0600` or tighter.
    pub key_path: PathBuf,
    /// Wall-clock deadline for one call.
    pub call_deadline: Duration,
}

/// Memory mount mode: read-only or read-write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryMountMode {
    /// Read-only access.
    #[serde(rename = "ro")]
    Ro,
    /// Read-write access.
    #[serde(rename = "rw")]
    Rw,
}

/// A memory bank mount request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryMount {
    /// Memory bank name (for example `org/curated`).
    pub bank: String,
    /// Mount mode (`ro` or `rw`).
    pub mode: MemoryMountMode,
}

/// Route delivery mode from the broker catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Static single-token route.
    Direct,
    /// Deterministic round-robin account rotation pool.
    RoundRobin,
    /// On-demand signed token mint (e.g. OpenBao memory JWT).
    Mint,
    /// Pass-through without credential injection.
    PassThrough,
}

/// HTTP header injection specification for authenticated routes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionSpec {
    /// Target header name (for example `Authorization` or `x-api-key`).
    pub header_name: String,
    /// Optional header scheme (for example `Bearer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Additional headers to inject into the upstream request.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

/// Broker-returned upstream route specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSpec {
    /// Verified HTTPS upstream URL.
    pub upstream_url: String,
    /// Credential delivery mode.
    pub delivery_mode: DeliveryMode,
    /// Optional header injection specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection: Option<InjectionSpec>,
}

/// A lease request: the v1 body plus the optional v2 fields. Unset fields are left out of the
/// body, so a request that sets none is today's request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseRequest {
    /// Credential target in the broker, for example `api.github.com`.
    pub target: String,
    /// Requested lifetime in seconds.
    pub ttl_secs: Option<u64>,
    /// Repositories to narrow the lease to.
    pub repositories: Option<Vec<String>>,
    /// Permissions to narrow the lease to.
    pub permissions: Option<HashMap<String, String>>,
    /// Memory mounts to narrow the lease to.
    pub mounts: Option<Vec<MemoryMount>>,
    /// Run the lease belongs to (1 to 64 of `A-Za-z0-9_-`); the broker validates it.
    pub run_id: Option<String>,
    /// Identity profile name; the broker validates it.
    pub profile: Option<String>,
    /// Id of a lease of the same identity and profile that the broker releases after minting
    /// this one.
    pub supersedes: Option<String>,
}

/// A minted lease. `Debug` redacts the token.
pub struct Lease {
    /// The broker's id for the lease; not secret.
    pub lease_id: String,
    /// The credential; `None` only for `pass_through` routes.
    pub token: Option<Zeroizing<String>>,
    /// When the broker says the lease ends, or `now + ttl` when it did not say.
    pub expires_at: SystemTime,
    /// Upstream route specification (additive v2).
    pub route: Option<RouteSpec>,
}

impl Lease {
    /// Token string slice if present.
    #[must_use]
    pub fn token_str(&self) -> Option<&str> {
        self.token.as_deref().map(|s| s.as_str())
    }
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token_disp = match &self.token {
            Some(_) => "[redacted]",
            None => "None",
        };
        f.debug_struct("Lease")
            .field("lease_id", &self.lease_id)
            .field("token", &token_disp)
            .field("expires_at", &self.expires_at)
            .field("route", &self.route)
            .finish()
    }
}

/// Why the broker refused to keep a lease alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// `runner-locked`: the identity is locked out.
    RunnerLocked,
    /// `policy-denied`: policy no longer allows the identity.
    PolicyDenied,
    /// A `403` with a reason this client does not know, or none. Still a refusal.
    Unspecified,
}

/// The broker's answer to a revalidation that completed. A broker fault is a [`BrokerError`]
/// instead, so a caller can drop the credential on a refusal and keep it on a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revalidation {
    /// `200`: policy still allows the lease, which ends at `expires_at`.
    Active {
        /// When the broker says the lease ends.
        expires_at: SystemTime,
    },
    /// `403`: the broker refuses.
    Denied(DenyReason),
    /// `404`: unknown lease, or one owned by another identity.
    NotFound,
    /// `410`: revoked or expired.
    Gone,
}

/// A broker client holding one mTLS identity. `Debug` prints the URL only.
pub struct BrokerClient {
    leases_url: reqwest::Url,
    http: reqwest::Client,
}

impl std::fmt::Debug for BrokerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerClient")
            .field("leases_url", &self.leases_url.as_str())
            .field("identity", &"[redacted]")
            .finish()
    }
}

impl BrokerClient {
    /// Build a client: check and read the key once, load the certificate and CA, and set up
    /// rustls mTLS.
    ///
    /// # Errors
    /// [`BrokerError::Config`] when a file is unreadable or invalid, the key is a symlink, not a
    /// regular file, not owned by the current user or readable by group or others, or the URL is
    /// not a usable `https` base URL.
    pub fn new(config: &ClientConfig) -> Result<Self, BrokerError> {
        let mut leases_url =
            reqwest::Url::parse(&config.url).map_err(|e| BrokerError::Config(format!("broker url: {e}")))?;
        if leases_url.scheme() != "https" {
            return Err(BrokerError::Config("broker url must be https".to_string()));
        }
        leases_url
            .path_segments_mut()
            .map_err(|()| BrokerError::Config("broker url cannot be a base URL".to_string()))?
            .pop_if_empty()
            .extend(["v1", "leases"]);

        let key_pem = read_client_key_0600(&config.key_path)?;
        let cert_pem = std::fs::read(&config.cert_path)
            .map_err(|e| BrokerError::Config(format!("read client cert {}: {e}", config.cert_path.display())))?;
        let mut identity_pem = Zeroizing::new(Vec::with_capacity(cert_pem.len() + 1 + key_pem.len()));
        identity_pem.extend_from_slice(&cert_pem);
        identity_pem.push(b'\n');
        identity_pem.extend_from_slice(&key_pem);
        let identity = reqwest::Identity::from_pem(&identity_pem)
            .map_err(|e| BrokerError::Config(format!("parse mTLS identity: {e}")))?;

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .identity(identity)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(config.call_deadline);
        if let Some(ca) = &config.ca_path {
            builder = builder.tls_certs_only(load_ca_bundle(ca)?);
        }
        let http = builder
            .build()
            .map_err(|e| BrokerError::Config(format!("build mTLS client: {e}")))?;

        Ok(Self { leases_url, http })
    }

    /// `POST /v1/leases`.
    ///
    /// # Errors
    /// [`BrokerError::Transport`], [`BrokerError::Status`] for anything but `201`, or
    /// [`BrokerError::Malformed`] for a `201` without a usable lease.
    pub async fn mint(&self, request: &LeaseRequest) -> Result<Lease, BrokerError> {
        let scope_narrow = (request.repositories.is_some()
            || request.permissions.is_some()
            || request.mounts.is_some())
        .then_some(ScopeNarrow {
            repositories: request.repositories.as_deref(),
            permissions: request.permissions.as_ref(),
            mounts: request.mounts.as_deref(),
        });
        let body = CreateLeaseBody {
            target: &request.target,
            ttl_secs: request.ttl_secs,
            scope_narrow,
            run_id: request.run_id.as_deref(),
            profile: request.profile.as_deref(),
            supersedes: request.supersedes.as_deref(),
        };
        let response = send(self.http.post(self.leases_url.clone()).json(&body)).await?;
        let status = response.status();
        if status != reqwest::StatusCode::CREATED {
            return Err(BrokerError::Status {
                status: status.as_u16(),
            });
        }
        let bytes = read_capped(response).await?;
        // serde's own message can quote the offending value, so none of it is kept.
        let parsed: CreateLeaseResponse = serde_json::from_slice(&bytes)
            .map_err(|_| BrokerError::Malformed("lease body is not the expected JSON"))?;
        // INV-4: an expiry that is missing, unreadable or out of range is never `now`.
        let expires_at = match parsed.expires_at.as_ref() {
            Some(value) => parse_expires_at(value).ok_or(BrokerError::Malformed("lease expires_at is not a time"))?,
            None => request
                .ttl_secs
                .and_then(|ttl| SystemTime::now().checked_add(Duration::from_secs(ttl)))
                .ok_or(BrokerError::Malformed("lease has no usable expiry"))?,
        };

        if let Some(ref route) = parsed.route {
            validate_upstream_url(&route.upstream_url)?;
            match route.delivery_mode {
                DeliveryMode::PassThrough => {
                    if parsed.token.is_some() {
                        return Err(BrokerError::Malformed("pass_through route must have token == null"));
                    }
                    if route.injection.is_some() {
                        return Err(BrokerError::Malformed(
                            "pass_through route must not have injection spec",
                        ));
                    }
                }
                DeliveryMode::Direct | DeliveryMode::RoundRobin | DeliveryMode::Mint => {
                    if parsed.token.as_ref().is_none_or(|t| t.is_empty()) {
                        return Err(BrokerError::Malformed(
                            "non-pass-through route must have non-empty token",
                        ));
                    }
                    let injection = route.injection.as_ref().ok_or(BrokerError::Malformed(
                        "non-pass-through route must have injection spec",
                    ))?;
                    validate_header_name(&injection.header_name)?;
                    if let Some(ref scheme) = injection.scheme {
                        validate_scheme(scheme)?;
                    }
                    for (k, v) in &injection.extra_headers {
                        validate_header_name(k)?;
                        validate_header_value(v)?;
                    }
                }
            }
        } else if parsed.token.as_ref().is_none_or(|t| t.is_empty()) {
            return Err(BrokerError::Malformed("legacy lease token is missing or empty"));
        }

        Ok(Lease {
            lease_id: parsed.lease_id,
            token: parsed.token.map(Zeroizing::new),
            expires_at,
            route: parsed.route,
        })
    }

    /// `GET /v1/leases/{id}`: ask the broker whether the runner identity may still hold the lease.
    ///
    /// # Errors
    /// [`BrokerError::InvalidLeaseId`] before any request; [`BrokerError::Transport`];
    /// [`BrokerError::Status`] for a status other than `200`, `403`, `404` or `410`;
    /// [`BrokerError::Malformed`] for a `200` without an active state and an expiry.
    pub async fn revalidate(&self, lease_id: &str) -> Result<Revalidation, BrokerError> {
        let response = send(self.http.get(self.lease_url(lease_id)?)).await?;
        match response.status().as_u16() {
            200 => {
                let bytes = read_capped(response).await?;
                let parsed: RevalidateResponse = serde_json::from_slice(&bytes)
                    .map_err(|_| BrokerError::Malformed("revalidate body is not the expected JSON"))?;
                let expires_at = parse_expires_at(&parsed.expires_at)
                    .ok_or(BrokerError::Malformed("revalidate expires_at is not a time"))?;
                if parsed.state != "active" {
                    return Err(BrokerError::Malformed("revalidate state is not active"));
                }
                Ok(Revalidation::Active { expires_at })
            }
            403 => {
                let reason = read_capped(response)
                    .await
                    .ok()
                    .and_then(|b| serde_json::from_slice::<DeniedResponse>(&b).ok())
                    .and_then(|d| d.reason);
                Ok(Revalidation::Denied(match reason.as_deref() {
                    Some("runner-locked") => DenyReason::RunnerLocked,
                    Some("policy-denied") => DenyReason::PolicyDenied,
                    _ => DenyReason::Unspecified,
                }))
            }
            404 => Ok(Revalidation::NotFound),
            410 => Ok(Revalidation::Gone),
            status => Err(BrokerError::Status { status }),
        }
    }

    /// `DELETE /v1/leases/{id}`. A `404` counts as released: the call is idempotent.
    ///
    /// # Errors
    /// [`BrokerError::InvalidLeaseId`] before any request; [`BrokerError::Transport`];
    /// [`BrokerError::Status`] for any non-success status other than `404`.
    pub async fn release(&self, lease_id: &str) -> Result<(), BrokerError> {
        let response = send(self.http.delete(self.lease_url(lease_id)?)).await?;
        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(BrokerError::Status {
                status: status.as_u16(),
            })
        }
    }

    /// `/v1/leases/{id}` with the id as one percent-encoded path segment, so it cannot steer the
    /// request to another path. An id with an ASCII control character is refused first: `url`
    /// drops tab, LF and CR from a segment, so `".\t."` would otherwise become `..`.
    fn lease_url(&self, lease_id: &str) -> Result<reqwest::Url, BrokerError> {
        if lease_id.is_empty() {
            return Err(BrokerError::InvalidLeaseId("empty"));
        }
        if lease_id == "." || lease_id == ".." {
            return Err(BrokerError::InvalidLeaseId("dot segment"));
        }
        if lease_id.chars().any(|c| c.is_ascii_control()) {
            return Err(BrokerError::InvalidLeaseId("control character"));
        }
        let mut url = self.leases_url.clone();
        url.path_segments_mut()
            .map_err(|()| BrokerError::Config("broker url cannot be a base URL".to_string()))?
            .push(lease_id);
        Ok(url)
    }
}

async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, BrokerError> {
    request.send().await.map_err(|e| {
        // The URL carries the lease id, which logs and errors must not (telemetry rule).
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(cause) = source {
            text.push_str(": ");
            text.push_str(&cause.to_string());
            source = cause.source();
        }
        BrokerError::Transport(text)
    })
}

/// Read a response body of at most [`MAX_BODY_BYTES`] into a buffer reserved once, so it never
/// reallocates and leaves no stale copy behind.
async fn read_capped(mut response: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, BrokerError> {
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_BODY_BYTES));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BrokerError::Transport("read broker response body".to_string()))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(BrokerError::Malformed("response body too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Serialize)]
struct ScopeNarrow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    repositories: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<&'a HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mounts: Option<&'a [MemoryMount]>,
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
];

fn validate_header_name(name: &str) -> Result<(), BrokerError> {
    if name.is_empty() {
        return Err(BrokerError::Malformed("header name must not be empty"));
    }
    if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
        return Err(BrokerError::Malformed("invalid HTTP header name"));
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("proxy-") || FORBIDDEN_HEADERS.contains(&lower.as_str()) {
        return Err(BrokerError::Malformed("forbidden header in injection spec (INV-2)"));
    }
    Ok(())
}

fn validate_header_value(val: &str) -> Result<(), BrokerError> {
    if val
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0' || (c.is_ascii() && c.is_ascii_control() && c != '\t'))
    {
        return Err(BrokerError::Malformed("invalid characters in header value"));
    }
    Ok(())
}

fn validate_scheme(scheme: &str) -> Result<(), BrokerError> {
    if scheme.is_empty() || scheme.chars().any(|c| c.is_ascii_control() || c == ' ') {
        return Err(BrokerError::Malformed("invalid characters in scheme"));
    }
    Ok(())
}

fn validate_upstream_url(raw: &str) -> Result<(), BrokerError> {
    let url = reqwest::Url::parse(raw).map_err(|_| BrokerError::Malformed("upstream_url is not a valid URL"))?;
    if url.scheme() != "https" {
        return Err(BrokerError::Malformed("upstream_url scheme must be https (INV-7)"));
    }
    if url.host_str().is_none_or(|h| h.is_empty()) {
        return Err(BrokerError::Malformed("upstream_url must have a non-empty host"));
    }
    if !url.username().is_empty() || url.password().is_some() || raw.contains('@') {
        return Err(BrokerError::Malformed("upstream_url must not contain userinfo (INV-7)"));
    }
    if url.query().is_some() || raw.contains('?') {
        return Err(BrokerError::Malformed("upstream_url must not contain query (INV-7)"));
    }
    if url.fragment().is_some() || raw.contains('#') {
        return Err(BrokerError::Malformed("upstream_url must not contain fragment (INV-7)"));
    }
    Ok(())
}

#[derive(Serialize)]
struct CreateLeaseBody<'a> {
    target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope_narrow: Option<ScopeNarrow<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supersedes: Option<&'a str>,
}

#[derive(Deserialize)]
struct CreateLeaseResponse {
    lease_id: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    expires_at: Option<serde_json::Value>,
    #[serde(default)]
    route: Option<RouteSpec>,
}

#[derive(Deserialize)]
struct RevalidateResponse {
    expires_at: serde_json::Value,
    state: String,
}

#[derive(Deserialize)]
struct DeniedResponse {
    reason: Option<String>,
}

/// Checked read of the mTLS client key: must be a regular file, owned by the current UID,
/// not a symlink (`O_NOFOLLOW`), and mode `0600` or tighter (INV-1, INV-4).
///
/// # Errors
/// [`BrokerError::Config`] naming the path and the failed check.
pub fn read_client_key_0600(path: &Path) -> Result<Zeroizing<Vec<u8>>, BrokerError> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP => BrokerError::Config(format!(
            "client key {} is a symlink; refusing to follow it",
            path.display()
        )),
        other => BrokerError::Config(format!(
            "open client key {}: {}",
            path.display(),
            std::io::Error::from(other)
        )),
    })?;

    let mut file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| BrokerError::Config(format!("stat client key {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(BrokerError::Config(format!(
            "client key {} is not a regular file",
            path.display()
        )));
    }
    let current_uid = rustix::process::getuid().as_raw();
    if meta.uid() != current_uid {
        return Err(BrokerError::Config(format!(
            "client key {} is owned by uid {}, not current uid {}",
            path.display(),
            meta.uid(),
            current_uid
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(BrokerError::Config(format!(
            "client key {} is group/world accessible (mode {mode:#o}); must be mode 0600 or tighter (INV-1)",
            path.display()
        )));
    }

    // One byte over the file size, so reading to EOF never has to grow the buffer.
    let reserve = usize::try_from(meta.len()).map_or(MAX_KEY_PREALLOC, |len| len.min(MAX_KEY_PREALLOC));
    let mut bytes = Zeroizing::new(Vec::with_capacity(reserve + 1));
    file.read_to_end(&mut bytes)
        .map_err(|e| BrokerError::Config(format!("read client key {}: {e}", path.display())))?;
    Ok(bytes)
}

/// Digits only: `str::parse` would also take a sign.
fn digits(b: &[u8]) -> Option<u64> {
    b.iter().try_fold(0u64, |acc, &c| {
        c.is_ascii_digit().then(|| acc * 10 + u64::from(c - b'0'))
    })
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Epoch seconds from a decimal number or exactly `YYYY-MM-DDTHH:MM:SSZ`. Offsets, fractions,
/// lowercase letters, a leap second and trailing text are refused rather than guessed at: an
/// expiry read in the wrong zone would outlive its lease (INV-4).
fn parse_rfc3339_secs(s: &str) -> Option<u64> {
    if let Ok(secs) = s.parse::<u64>() {
        return Some(secs);
    }
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return None;
    }
    let year = digits(&b[0..4])?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    let hour = digits(&b[11..13])?;
    let min = digits(&b[14..16])?;
    let sec = digits(&b[17..19])?;
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    // Days from 1970-01-01 (Hinnant's days_from_civil, years from March).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// An absolute expiry from a broker value: epoch seconds, or an RFC 3339 UTC string. `None` when
/// the value is not a time or does not fit a `SystemTime`.
fn parse_expires_at(val: &serde_json::Value) -> Option<SystemTime> {
    let secs = match val {
        serde_json::Value::Number(n) => n.as_u64()?,
        serde_json::Value::String(s) => parse_rfc3339_secs(s)?,
        _ => return None,
    };
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}
