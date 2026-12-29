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
//! Secret handling (INV-2): the client key is read once, from a `0600` file, into [`Zeroizing`]
//! memory and dropped after the TLS identity is built; the lease token is a [`Zeroizing`] string;
//! `Debug` output redacts both; and no error text carries a broker response body.

use std::{
    collections::HashMap,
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

/// Why a broker call failed. No variant carries a response body, a token or key material.
#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    /// The client could not be built: an unreadable or too-open key, certificate or CA file, or a
    /// bad broker URL.
    #[error("{0}")]
    Config(String),
    /// The lease id is empty, `.` or `..`.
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

/// Where and as whom to reach the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    /// Broker base URL, for example `https://127.0.0.1:8443`.
    pub url: String,
    /// CA certificate PEM to trust for the broker, besides the system roots.
    pub ca_path: Option<PathBuf>,
    /// Client certificate PEM.
    pub cert_path: PathBuf,
    /// Client private key PEM: a regular file, owned by the current user, mode `0600` or tighter.
    pub key_path: PathBuf,
    /// Wall-clock deadline for one call.
    pub call_deadline: Duration,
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
    /// The credential.
    pub token: Zeroizing<String>,
    /// When the broker says the lease ends, or `now + ttl` when it did not say.
    pub expires_at: SystemTime,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("lease_id", &self.lease_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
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
    /// not a usable base URL.
    pub fn new(config: &ClientConfig) -> Result<Self, BrokerError> {
        let mut leases_url =
            reqwest::Url::parse(&config.url).map_err(|e| BrokerError::Config(format!("broker url: {e}")))?;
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
            .timeout(config.call_deadline);
        if let Some(ca) = &config.ca_path {
            let ca_pem =
                std::fs::read(ca).map_err(|e| BrokerError::Config(format!("read CA cert {}: {e}", ca.display())))?;
            let ca_cert = reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|e| BrokerError::Config(format!("parse CA certificate: {e}")))?;
            builder = builder.add_root_certificate(ca_cert);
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
        let scope_narrow = (request.repositories.is_some() || request.permissions.is_some()).then_some(ScopeNarrow {
            repositories: request.repositories.as_deref(),
            permissions: request.permissions.as_ref(),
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
        let fallback = SystemTime::now() + Duration::from_secs(request.ttl_secs.unwrap_or(0));
        Ok(Lease {
            lease_id: parsed.lease_id,
            token: Zeroizing::new(parsed.token),
            expires_at: parse_expires_at(parsed.expires_at.as_ref()).unwrap_or(fallback),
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
                let expires_at = parse_expires_at(Some(&parsed.expires_at))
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
    /// request to another path.
    fn lease_url(&self, lease_id: &str) -> Result<reqwest::Url, BrokerError> {
        if lease_id.is_empty() {
            return Err(BrokerError::InvalidLeaseId("empty"));
        }
        if lease_id == "." || lease_id == ".." {
            return Err(BrokerError::InvalidLeaseId("dot segment"));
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

async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>, BrokerError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BrokerError::Transport("read broker response body".to_string()))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY_BYTES {
            return Err(BrokerError::Malformed("response body too large"));
        }
    }
    Ok(body)
}

#[derive(Serialize)]
struct ScopeNarrow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    repositories: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<&'a HashMap<String, String>>,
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
    token: String,
    #[serde(default)]
    expires_at: Option<serde_json::Value>,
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

    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes)
        .map_err(|e| BrokerError::Config(format!("read client key {}: {e}", path.display())))?;
    Ok(bytes)
}

fn parse_rfc3339_secs(s: &str) -> Option<u64> {
    if let Ok(secs) = s.parse::<u64>() {
        return Some(secs);
    }
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let m = (if month > 2 { month - 3 } else { month + 9 }) as u64;
    let doy = (153 * m + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146097 + (doe as i64)) - 719468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86400 + (hour as u64) * 3600 + (min as u64) * 60 + (sec as u64))
}

/// An absolute expiry from a broker value: epoch seconds, or an RFC 3339 UTC string.
fn parse_expires_at(val: Option<&serde_json::Value>) -> Option<SystemTime> {
    let secs = match val? {
        serde_json::Value::Number(n) => n.as_u64()?,
        serde_json::Value::String(s) => parse_rfc3339_secs(s)?,
        _ => return None,
    };
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}
