//! Live credential-broker adapter (Mode B lease API / SPIFFE mTLS).
//!
//! Connects to an upstream `credential-broker` over mTLS using client certificates
//! (OpenBao PKI SPIFFE URI SAN identity) and mints / revokes scoped leases via:
//! - `POST /v1/leases`: `{"target": "<target>", "ttl_secs": <u64>, "scope_narrow": {...}}`
//! - `DELETE /v1/leases/{lease_id}`
//!
//! The HTTP, mTLS and lease handling lives in [`sandy_broker_client`], shared with the egress
//! proxy; this module adapts it to [`CredentialProvider`].
//!
//! Client private keys must be regular files owned by the current user and mode 0600 or tighter
//! (checked with `O_NOFOLLOW` before reading, INV-1 & INV-4).

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    time::Duration,
};

use sandy_broker_client::{BrokerClient, ClientConfig, LeaseRequest};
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
    /// Path to the CA certificate PEM file (one or more certificates).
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
    sandy_broker_client::read_client_key_0600(path).map_err(|e| CredError::Mint(e.to_string()))
}

/// A credential provider connecting to a remote `credential-broker` Mode B lease service
/// over SPIFFE mTLS.
pub struct BrokerCredentialProvider {
    target: String,
    runtime: tokio::runtime::Runtime,
    client: BrokerClient,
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
        let client = BrokerClient::new(&ClientConfig {
            url: broker_url.into(),
            ca_path: ca_path.map(Path::to_path_buf),
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            call_deadline,
        })
        .map_err(|e| CredError::Mint(e.to_string()))?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| CredError::Mint(format!("build tokio runtime: {e}")))?;

        Ok(Self {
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

        let request = LeaseRequest {
            target: self.target.clone(),
            ttl_secs: Some(ttl_secs),
            repositories: (!repos.is_empty()).then_some(repos),
            permissions: (!perms.is_empty()).then_some(perms),
            ..LeaseRequest::default()
        };
        let lease = self
            .runtime
            .block_on(self.client.mint(&request))
            .map_err(|e| CredError::Mint(e.to_string()))?;

        self.mints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(lease.lease_id.clone(), scope.clone());

        let handle = CredentialHandle {
            id: lease.lease_id.clone(),
        };
        let token = lease
            .token
            .as_ref()
            .ok_or_else(|| CredError::Mint("broker lease has no token".to_string()))?;
        Ok(Minted::new(token.to_string(), lease.expires_at, handle))
    }

    fn revoke(&self, lease: &Lease) -> Result<(), CredError> {
        let _ = self
            .mints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&lease.handle.id);

        self.runtime
            .block_on(self.client.release(&lease.handle.id))
            .map_err(|e| CredError::Revoke(e.to_string()))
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
