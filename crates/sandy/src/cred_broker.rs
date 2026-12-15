//! Live credential-broker adapter (Mode B lease API / SPIFFE mTLS).
//!
//! Connects to an upstream `credential-broker` over mTLS using client certificates
//! (OpenBao PKI SPIFFE URI SAN identity) and mints / revokes scoped leases via:
//! - `POST /v1/leases`: `{"target": "<target>", "ttl_secs": <u64>, "scope_narrow": {...}}`
//! - `DELETE /v1/leases/{lease_id}`
//!
//! Client private keys must be regular files owned by the current user and mode 0600 or tighter
//! (checked with `O_NOFOLLOW` before reading, INV-1 & INV-4).

use std::{
    collections::HashMap,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    cred::{
        CredError, CredentialHandle, CredentialProvider, Lease, MAX_TTL_SECS, Minted, Scope, render_github_permissions,
    },
    cred_github::CALL_DEADLINE,
};

/// Strip owner prefix from target (e.g. "owner/repo" -> "repo").
#[must_use]
pub fn bare_repo(target: &str) -> String {
    target.rsplit('/').next().unwrap_or(target).to_string()
}

/// Configuration for the Mode B broker credential provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    /// Base URL of the credential broker (e.g. `https://127.0.0.1:8443`).
    pub url: String,
    /// Path to the mTLS client certificate PEM.
    pub cert_path: PathBuf,
    /// Path to the mTLS client private key PEM (must be 0600 owned by current user).
    pub key_path: PathBuf,
    /// Path to the CA certificate PEM.
    pub ca_path: Option<PathBuf>,
    /// Target credential name in the broker (defaults to "api.github.com").
    pub target: String,
    /// Target repositories allowed/defaulted for scoping.
    pub targets: Vec<String>,
    /// Configured credential trust-root name.
    pub name: Option<String>,
}

impl BrokerConfig {
    /// Read broker configuration from environment variables:
    /// - `SANDY_CRED_BROKER_URL`
    /// - `SANDY_CRED_CERT`
    /// - `SANDY_CRED_KEY`
    /// - `SANDY_CRED_CA`
    /// - `SANDY_CRED_TARGET` (optional, defaults to "api.github.com")
    /// - `SANDY_CRED_REPOS` (optional comma-separated default target repositories)
    /// - `SANDY_CRED_NAME` (optional name for the broker trust root)
    ///
    /// Returns `Ok(None)` if `SANDY_CRED_BROKER_URL` is unset or empty.
    /// Returns `Err` if `SANDY_CRED_BROKER_URL` is set but any companion var is missing.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_get(|k| std::env::var(k).ok())
    }

    /// Read broker configuration using a custom environment getter.
    pub fn from_get(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(url) = get("SANDY_CRED_BROKER_URL") else {
            return Ok(None);
        };
        let url = url.trim().to_string();
        if url.is_empty() {
            return Ok(None);
        }
        let cert_path = get("SANDY_CRED_CERT")
            .ok_or_else(|| "SANDY_CRED_BROKER_URL is set but SANDY_CRED_CERT is missing".to_string())?;
        let key_path = get("SANDY_CRED_KEY")
            .ok_or_else(|| "SANDY_CRED_BROKER_URL is set but SANDY_CRED_KEY is missing".to_string())?;
        let ca_path = get("SANDY_CRED_CA").map(PathBuf::from);
        let target = get("SANDY_CRED_TARGET").unwrap_or_else(|| "api.github.com".to_string());
        let targets = get("SANDY_CRED_REPOS")
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let name = get("SANDY_CRED_NAME");

        Ok(Some(Self {
            url,
            cert_path: PathBuf::from(cert_path),
            key_path: PathBuf::from(key_path),
            ca_path,
            target,
            targets,
            name,
        }))
    }
}

/// Checked read of the mTLS client key: must be a regular file, owned by current UID,
/// non-symlink (`O_NOFOLLOW`), and mode 0600 or tighter.
pub fn read_client_key_0600(path: &Path) -> Result<Zeroizing<Vec<u8>>, CredError> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP => CredError::Mint(format!(
            "client key {} is a symlink; refusing to follow it",
            path.display()
        )),
        other => CredError::Mint(format!(
            "open client key {}: {}",
            path.display(),
            std::io::Error::from(other)
        )),
    })?;

    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| CredError::Mint(format!("stat client key {}: {e}", path.display())))?;

    if !meta.is_file() {
        return Err(CredError::Mint(format!(
            "client key {} is not a regular file",
            path.display()
        )));
    }

    let current_uid = rustix::process::getuid().as_raw();
    if meta.uid() != current_uid {
        return Err(CredError::Mint(format!(
            "client key {} is owned by uid {}, not current uid {}",
            path.display(),
            meta.uid(),
            current_uid
        )));
    }

    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CredError::Mint(format!(
            "client key {} is group/world accessible (mode {mode:#o}); must be mode 0600 or tighter (INV-1)",
            path.display()
        )));
    }

    let mut bytes = Zeroizing::new(Vec::new());
    let mut file = file;
    file.read_to_end(&mut bytes)
        .map_err(|e| CredError::Mint(format!("read client key {}: {e}", path.display())))?;
    Ok(bytes)
}

#[derive(Serialize)]
struct ScopeNarrow {
    #[serde(skip_serializing_if = "Option::is_none")]
    repositories: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
struct CreateLeaseBody<'a> {
    target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope_narrow: Option<ScopeNarrow>,
}

#[derive(Deserialize)]
struct CreateLeaseResponse {
    lease_id: String,
    token: String,
    #[serde(default)]
    expires_at: Option<serde_json::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    revocable: Option<bool>,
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
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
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

fn parse_expires_at(val: Option<&serde_json::Value>, fallback: SystemTime) -> SystemTime {
    match val {
        Some(serde_json::Value::Number(n)) => {
            if let Some(secs) = n.as_u64() {
                SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
            } else {
                fallback
            }
        }
        Some(serde_json::Value::String(s)) => {
            if let Some(secs) = parse_rfc3339_secs(s) {
                SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
            } else {
                fallback
            }
        }
        _ => fallback,
    }
}

/// A credential provider connecting to a remote `credential-broker` Mode B lease service
/// over SPIFFE mTLS.
pub struct BrokerCredentialProvider {
    broker_url: String,
    target: String,
    runtime: tokio::runtime::Runtime,
    client: reqwest::Client,
    call_deadline: Duration,
    mints: Mutex<HashMap<String, Scope>>,
}

impl BrokerCredentialProvider {
    /// Create a new broker provider connecting to `broker_url` for `target`.
    ///
    /// Validates `key_path` permissions (0600, non-symlink, owner matches current uid) and
    /// configures rustls mTLS client certificates.
    ///
    /// # Errors
    /// Returns [`CredError::Mint`] if key verification fails, certificate parsing fails, or
    /// the HTTP client cannot be constructed.
    pub fn new(
        broker_url: impl Into<String>,
        target: impl Into<String>,
        cert_path: &Path,
        key_path: &Path,
        ca_path: Option<&Path>,
    ) -> Result<Self, CredError> {
        Self::with_call_deadline(broker_url, target, cert_path, key_path, ca_path, CALL_DEADLINE)
    }

    /// Create a new broker provider with a customized call deadline.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn with_call_deadline(
        broker_url: impl Into<String>,
        target: impl Into<String>,
        cert_path: &Path,
        key_path: &Path,
        ca_path: Option<&Path>,
        call_deadline: Duration,
    ) -> Result<Self, CredError> {
        let key_pem = read_client_key_0600(key_path)?;
        let cert_pem = std::fs::read(cert_path)
            .map_err(|e| CredError::Mint(format!("read client cert {}: {e}", cert_path.display())))?;

        let mut combined_pem = Vec::with_capacity(cert_pem.len() + 1 + key_pem.len());
        combined_pem.extend_from_slice(&cert_pem);
        combined_pem.push(b'\n');
        combined_pem.extend_from_slice(&key_pem);

        let identity = reqwest::Identity::from_pem(&combined_pem)
            .map_err(|e| CredError::Mint(format!("parse mTLS identity: {e}")))?;

        let mut client_builder = reqwest::Client::builder()
            .use_rustls_tls()
            .identity(identity)
            .timeout(call_deadline);

        if let Some(ca) = ca_path {
            let ca_pem =
                std::fs::read(ca).map_err(|e| CredError::Mint(format!("read CA cert {}: {e}", ca.display())))?;
            let ca_cert = reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|e| CredError::Mint(format!("parse CA certificate: {e}")))?;
            client_builder = client_builder.add_root_certificate(ca_cert);
        }

        let client = client_builder
            .build()
            .map_err(|e| CredError::Mint(format!("build mTLS reqwest client: {e}")))?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| CredError::Mint(format!("build tokio runtime: {e}")))?;

        let mut url = broker_url.into();
        if url.ends_with('/') {
            url.pop();
        }

        Ok(Self {
            broker_url: url,
            target: target.into(),
            runtime,
            client,
            call_deadline,
            mints: Mutex::new(HashMap::new()),
        })
    }

    /// Override the wall-clock deadline for provider calls.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.call_deadline = deadline;
        self
    }
}

impl CredentialProvider for BrokerCredentialProvider {
    fn mint(&self, scope: &Scope, ttl_hint: Duration) -> Result<Minted, CredError> {
        let ttl_secs = if ttl_hint.is_zero() {
            u64::from(MAX_TTL_SECS)
        } else {
            ttl_hint.as_secs().min(u64::from(MAX_TTL_SECS))
        };

        let repos: Vec<String> = scope.targets.iter().map(|t| bare_repo(&t.0)).collect();
        let perms: HashMap<String, String> = render_github_permissions(&scope.capabilities).into_iter().collect();

        let repositories = if repos.is_empty() { None } else { Some(repos) };
        let permissions = if perms.is_empty() { None } else { Some(perms) };

        let scope_narrow = match (repositories, permissions) {
            (None, None) => None,
            (r, p) => Some(ScopeNarrow {
                repositories: r,
                permissions: p,
            }),
        };

        let body = CreateLeaseBody {
            target: &self.target,
            ttl_secs: Some(ttl_secs),
            scope_narrow,
        };

        let url = format!("{}/v1/leases", self.broker_url);
        let client = self.client.clone();

        let response = self.runtime.block_on(async {
            client
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| CredError::Mint(format!("call broker {url}: {e}")))
        })?;

        let status = response.status();
        if status != reqwest::StatusCode::CREATED {
            let body_text = self
                .runtime
                .block_on(async { response.text().await.unwrap_or_default() });
            return Err(CredError::Mint(format!(
                "broker POST /v1/leases failed with {status}: {body_text}"
            )));
        }

        let resp: CreateLeaseResponse = self.runtime.block_on(async {
            response
                .json()
                .await
                .map_err(|e| CredError::Mint(format!("parse broker response: {e}")))
        })?;

        let fallback_exp = SystemTime::now() + Duration::from_secs(ttl_secs);
        let expires_at = parse_expires_at(resp.expires_at.as_ref(), fallback_exp);
        let handle = CredentialHandle {
            id: resp.lease_id.clone(),
        };

        self.mints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(resp.lease_id, scope.clone());

        Ok(Minted::new(resp.token, expires_at, handle))
    }

    fn revoke(&self, lease: &Lease) -> Result<(), CredError> {
        let _ = self
            .mints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&lease.handle.id);

        let url = format!("{}/v1/leases/{}", self.broker_url, lease.handle.id);
        let client = self.client.clone();

        let response = self.runtime.block_on(async {
            client
                .delete(&url)
                .send()
                .await
                .map_err(|e| CredError::Revoke(format!("call broker {url}: {e}")))
        })?;

        let status = response.status();
        // 204 No Content, 200 OK, or 404 Not Found (already revoked / idempotent) are success
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            let body_text = self
                .runtime
                .block_on(async { response.text().await.unwrap_or_default() });
            Err(CredError::Revoke(format!(
                "broker DELETE /v1/leases/{} failed with {status}: {body_text}",
                lease.handle.id
            )))
        }
    }

    fn refresh(&self, lease: &Lease) -> Result<Minted, CredError> {
        let scope = self
            .mints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&lease.handle.id)
            .cloned()
            .unwrap_or_default();

        self.mint(&scope, Duration::from_secs(u64::from(MAX_TTL_SECS)))
    }
}
