//! Per-run Memory Seam v2 bearer token lifecycle (`POST :8443/v2/tokens`, `DELETE :8443/v2/tokens/{id}`).
//!
//! Enforces:
//! - Host policy ceiling (`SANDY_MEMORY_ALLOWED_BANKS`): refuses any requested bank or write mode outside the host
//!   allowlist before minting or booting (fail closed).
//! - Server-side trust boundary: always stamps `trust_stamp = "untrusted"` on every sandbox token; callers cannot
//!   request elevated trust tiers.
//! - Private `0600` token staging inside a `0700` dir, zeroized in memory, never logged (INV-1, INV-7).
//! - Guaranteed revocation on normal exit, cancellation, timeout, or drop (`MemoryTokenBracket`).
//! - Startup orphan sweep (`sweep_orphaned_memory_tokens`) revoking tokens recorded by a crashed/SIGKILLed executor
//!   process.

use std::{
    collections::HashSet,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sandy_api::backend::{SecretRef, SecretSource};
use sandy_executor_proto::{MemoryBankMount, MemorySpec};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default wall-clock timeout for Memory Seam v2 token mint/revoke RPCs.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum lifetime permitted for a single sandbox memory token (24 hours, matching `memory-gateway`).
pub const MAX_MEMORY_TOKEN_TTL_SECS: u32 = 86_400;

/// Environment variable name staged into the guest's secret share for the per-run bearer token.
pub const MEMORY_TOKEN_SECRET_NAME: &str = "MEMORY_TOKEN";

/// Errors returned while configuring, authorizing, minting, staging, or revoking Memory Seam v2 tokens.
#[derive(Debug, thiserror::Error)]
pub enum MemoryTokenError {
    /// Host has no Memory Seam v2 gateway configured or its config is incomplete.
    #[error("memory gateway configuration invalid or absent: {0}")]
    NotConfigured(String),
    /// Requested bank mounts violated `SANDY_MEMORY_ALLOWED_BANKS` or were malformed.
    #[error("memory mount policy denied: {0}")]
    PolicyDenied(String),
    /// HTTP/TLS call to `memory-gateway` failed or returned an error status.
    #[error("memory gateway RPC failed: {0}")]
    Gateway(String),
    /// Local staging or ledger I/O failed.
    #[error("memory token staging failed: {0}")]
    Staging(String),
}

/// Allowed access mode for a mounted memory bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BankMode {
    /// Read-only access (`list-banks`, `recall`).
    Ro,
    /// Read-write access (`list-banks`, `recall`, `remember`, `forget`, `link`).
    Rw,
}

impl BankMode {
    fn parse(raw: &str) -> Result<Self, MemoryTokenError> {
        match raw.trim() {
            "ro" => Ok(Self::Ro),
            "rw" => Ok(Self::Rw),
            other => Err(MemoryTokenError::PolicyDenied(format!(
                "invalid memory mount mode {other:?} (expected \"ro\" or \"rw\")"
            ))),
        }
    }

    /// Whether a request for `requested` is permitted under a ceiling of `self`.
    #[must_use]
    pub const fn permits(self, requested: Self) -> bool {
        matches!((self, requested), (Self::Rw, _) | (Self::Ro, Self::Ro))
    }
}

/// One host policy entry from `SANDY_MEMORY_ALLOWED_BANKS` (e.g. `org/curated:ro` or `sandbox/*:rw`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankPolicyRule {
    /// Exact bank name (e.g. `org/curated`) or prefix wildcard ending in `/*` (e.g. `sandbox/*`).
    pub pattern: String,
    /// Maximum access mode permitted for matching banks.
    pub max_mode: BankMode,
}

impl BankPolicyRule {
    /// Parse a comma-separated `SANDY_MEMORY_ALLOWED_BANKS` list.
    ///
    /// Format: `bank[:ro|:rw],...`. Omitting `:mode` defaults to `:ro` (least privilege).
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::NotConfigured`] on malformed entries.
    pub fn parse_allowlist(raw: &str) -> Result<Vec<Self>, MemoryTokenError> {
        let mut rules = Vec::new();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (pattern, mode) = match item.split_once(':') {
                Some((pat, m)) => (
                    pat.trim(),
                    BankMode::parse(m).map_err(|e| MemoryTokenError::NotConfigured(e.to_string()))?,
                ),
                None => (item, BankMode::Ro),
            };
            if pattern.is_empty() {
                return Err(MemoryTokenError::NotConfigured(
                    "SANDY_MEMORY_ALLOWED_BANKS contains an empty bank pattern".to_string(),
                ));
            }
            let valid_pattern = if let Some(prefix) = pattern.strip_suffix("/*") {
                is_valid_bank_name(prefix)
            } else {
                is_valid_bank_name(pattern)
            };
            if !valid_pattern {
                return Err(MemoryTokenError::NotConfigured(format!(
                    "SANDY_MEMORY_ALLOWED_BANKS contains invalid bank pattern {pattern:?}"
                )));
            }
            rules.push(Self {
                pattern: pattern.to_owned(),
                max_mode: mode,
            });
        }
        Ok(rules)
    }

    fn matches_bank(&self, bank: &str) -> bool {
        if let Some(prefix) = self.pattern.strip_suffix("/*") {
            bank.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|child| !child.is_empty() && !child.contains("..") && !child.contains("//"))
        } else {
            self.pattern == bank
        }
    }
}

/// Validated mount sent to `POST :8443/v2/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedMount {
    /// Target bank identifier.
    pub bank: String,
    /// Access mode (`ro` or `rw`).
    pub mode: BankMode,
}

/// Check that a bank identifier contains only safe characters and no traversal or empty segments.
fn is_valid_bank_name(bank: &str) -> bool {
    if bank.is_empty()
        || bank.len() > 128
        || bank.contains("..")
        || bank.contains("//")
        || bank.starts_with('/')
        || bank.ends_with('/')
    {
        return false;
    }
    let mut chars = bank.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '/' | '-'))
}

/// Check that a gateway `token_id` is a single safe URL path segment (no `/`, `..`, `?`, `#`, `%`, or whitespace).
fn is_valid_token_id(token_id: &str) -> bool {
    !token_id.is_empty()
        && token_id.len() <= 128
        && token_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Validate `spec.mounts` against the host's `allowed_banks` ceiling (fail-closed intersection).
///
/// # Errors
/// Returns [`MemoryTokenError::PolicyDenied`] if the allowlist is empty, `mounts` is empty, any bank
/// name or mode is invalid, any bank is listed more than once, or any requested mount exceeds the
/// host's policy ceiling.
pub fn validate_mounts_against_policy(
    spec: &MemorySpec,
    allowed_banks: &[BankPolicyRule],
) -> Result<Vec<ValidatedMount>, MemoryTokenError> {
    if allowed_banks.is_empty() {
        return Err(MemoryTokenError::PolicyDenied(
            "SANDY_MEMORY_ALLOWED_BANKS is empty; refusing all sandbox memory mounts".to_string(),
        ));
    }
    if spec.mounts.is_empty() {
        return Err(MemoryTokenError::PolicyDenied(
            "memory_spec.mounts must name at least one bank".to_string(),
        ));
    }

    let mut seen = HashSet::with_capacity(spec.mounts.len());
    let mut validated = Vec::with_capacity(spec.mounts.len());
    for MemoryBankMount { bank, mode } in &spec.mounts {
        if !is_valid_bank_name(bank) {
            return Err(MemoryTokenError::PolicyDenied(format!(
                "invalid bank identifier {bank:?}"
            )));
        }
        if !seen.insert(bank.as_str()) {
            return Err(MemoryTokenError::PolicyDenied(format!(
                "duplicate memory bank mount {bank:?}"
            )));
        }
        let parsed_mode = BankMode::parse(mode)?;
        let permitted = allowed_banks
            .iter()
            .any(|rule| rule.matches_bank(bank) && rule.max_mode.permits(parsed_mode));
        if !permitted {
            return Err(MemoryTokenError::PolicyDenied(format!(
                "requested mount {bank}:{mode} exceeds SANDY_MEMORY_ALLOWED_BANKS host ceiling"
            )));
        }
        validated.push(ValidatedMount {
            bank: bank.clone(),
            mode: parsed_mode,
        });
    }
    Ok(validated)
}

/// Host-executor configuration for communicating with `memory-gateway:8443`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryGatewayConfig {
    /// Base URL of the human/admin listener (e.g. `https://memory.apps.int.kauki.xyz`).
    pub gateway_url: String,
    /// Optional SPIFFE mTLS client certificate PEM path.
    pub cert_path: Option<PathBuf>,
    /// Optional SPIFFE mTLS client private key PEM path (verified 0600, non-symlink).
    pub key_path: Option<PathBuf>,
    /// Optional PEM CA certificate bundle path.
    pub ca_path: Option<PathBuf>,
    /// Optional `0600` admin bearer token file (alternative to SPIFFE mTLS for bootstrap/tests).
    pub admin_token_file: Option<PathBuf>,
    /// Host ceiling policy parsed from `SANDY_MEMORY_ALLOWED_BANKS`.
    pub allowed_banks: Vec<BankPolicyRule>,
    /// Private `0700` directory holding active lease ledger records for startup orphan sweep.
    pub ledger_dir: PathBuf,
}

impl MemoryGatewayConfig {
    /// Read configuration from process environment variables (`SANDY_MEMORY_*`).
    ///
    /// Returns `Ok(None)` when `SANDY_MEMORY_GATEWAY_URL` is unset or empty.
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::NotConfigured`] if `SANDY_MEMORY_GATEWAY_URL` is set but
    /// credentials or allowlist variables are invalid or incomplete.
    pub fn from_env() -> Result<Option<Self>, MemoryTokenError> {
        Self::from_get(|k| std::env::var(k).ok())
    }

    /// Read configuration using a custom environment getter (for pure unit tests).
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::NotConfigured`] on invalid or incomplete configuration.
    pub fn from_get(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, MemoryTokenError> {
        let Some(raw_url) = get("SANDY_MEMORY_GATEWAY_URL") else {
            return Ok(None);
        };
        let url = raw_url.trim().trim_end_matches('/').to_owned();
        if url.is_empty() {
            return Ok(None);
        }
        if !url.starts_with("https://") {
            return Err(MemoryTokenError::NotConfigured(
                "SANDY_MEMORY_GATEWAY_URL must use https://".to_string(),
            ));
        }
        let cert_path = get("SANDY_MEMORY_CERT")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let key_path = get("SANDY_MEMORY_KEY")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        if cert_path.is_some() != key_path.is_some() {
            return Err(MemoryTokenError::NotConfigured(
                "SANDY_MEMORY_CERT and SANDY_MEMORY_KEY must both be set or both unset".to_string(),
            ));
        }
        let admin_token_file = get("SANDY_MEMORY_ADMIN_TOKEN_FILE")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        if cert_path.is_none() && admin_token_file.is_none() {
            return Err(MemoryTokenError::NotConfigured(
                "SANDY_MEMORY_GATEWAY_URL requires either SANDY_MEMORY_CERT/SANDY_MEMORY_KEY or \
                 SANDY_MEMORY_ADMIN_TOKEN_FILE"
                    .to_string(),
            ));
        }
        let ca_path = get("SANDY_MEMORY_CA")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let allowed_raw = get("SANDY_MEMORY_ALLOWED_BANKS").unwrap_or_default();
        let allowed_banks = BankPolicyRule::parse_allowlist(&allowed_raw)?;
        let ledger_dir = get("SANDY_MEMORY_LEDGER_DIR")
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| std::env::temp_dir().join("sandy-memory-leases"), PathBuf::from);

        Ok(Some(Self {
            gateway_url: url,
            cert_path,
            key_path,
            ca_path,
            admin_token_file,
            allowed_banks,
            ledger_dir,
        }))
    }
}

#[derive(Serialize)]
struct MintTokenRequest<'a> {
    principal: &'a str,
    role: &'a str,
    mounts: &'a [ValidatedMount],
    trust_stamp: &'static str,
    run_id: &'a str,
    ttl_secs: i64,
}

#[derive(Deserialize)]
struct MintTokenResponse {
    token_id: String,
    bearer_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    expires_at: Option<String>,
}

/// Minted per-run bearer token returned by `POST :8443/v2/tokens`.
pub struct MintedMemoryToken {
    /// Revocable token UUID.
    pub token_id: String,
    /// Opaque bearer token bytes (zeroized on drop; never logged).
    pub bearer_token: Zeroizing<String>,
}

impl std::fmt::Debug for MintedMemoryToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedMemoryToken")
            .field("token_id", &self.token_id)
            .field("bearer_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// HTTP/mTLS client for `memory-gateway:8443` token minting and revocation.
pub struct MemoryTokenClient {
    gateway_url: String,
    admin_token: Option<Zeroizing<String>>,
    client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
}

impl std::fmt::Debug for MemoryTokenClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTokenClient")
            .field("gateway_url", &self.gateway_url)
            .finish_non_exhaustive()
    }
}

impl MemoryTokenClient {
    /// Construct a client from validated [`MemoryGatewayConfig`].
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::NotConfigured`] if client keys fail `0600` validation or TLS
    /// client setup fails.
    pub fn from_config(config: &MemoryGatewayConfig) -> Result<Self, MemoryTokenError> {
        Self::with_timeout(config, DEFAULT_CALL_TIMEOUT)
    }

    /// Construct a client with an explicit HTTP timeout (always enforcing HTTPS, including redirects).
    ///
    /// # Errors
    /// As [`from_config`](Self::from_config).
    pub fn with_timeout(config: &MemoryGatewayConfig, timeout: Duration) -> Result<Self, MemoryTokenError> {
        Self::build_client(config, timeout, true)
    }

    #[cfg(test)]
    fn with_timeout_insecure_http_for_test(
        config: &MemoryGatewayConfig,
        timeout: Duration,
    ) -> Result<Self, MemoryTokenError> {
        Self::build_client(config, timeout, false)
    }

    fn build_client(
        config: &MemoryGatewayConfig,
        timeout: Duration,
        https_only: bool,
    ) -> Result<Self, MemoryTokenError> {
        if https_only && !config.gateway_url.starts_with("https://") {
            return Err(MemoryTokenError::NotConfigured(
                "memory gateway URL must use https://".to_string(),
            ));
        }
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .https_only(https_only)
            .timeout(timeout);

        if let (Some(cert_path), Some(key_path)) = (&config.cert_path, &config.key_path) {
            let key_pem =
                sandy::read_client_key_0600(key_path).map_err(|e| MemoryTokenError::NotConfigured(e.to_string()))?;
            let cert_pem = std::fs::read(cert_path).map_err(|e| {
                MemoryTokenError::NotConfigured(format!("read client cert {}: {e}", cert_path.display()))
            })?;
            let mut combined = Zeroizing::new(Vec::with_capacity(cert_pem.len() + 1 + key_pem.len()));
            combined.extend_from_slice(&cert_pem);
            combined.push(b'\n');
            combined.extend_from_slice(&key_pem);
            let identity = reqwest::Identity::from_pem(&combined)
                .map_err(|e| MemoryTokenError::NotConfigured(format!("parse mTLS identity: {e}")))?;
            builder = builder.identity(identity);
        }

        if let Some(ca_path) = &config.ca_path {
            let ca_pem = std::fs::read(ca_path)
                .map_err(|e| MemoryTokenError::NotConfigured(format!("read CA cert {}: {e}", ca_path.display())))?;
            let ca_cert = reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|e| MemoryTokenError::NotConfigured(format!("parse CA cert: {e}")))?;
            builder = builder.add_root_certificate(ca_cert);
        }

        let admin_token = match &config.admin_token_file {
            Some(path) => {
                let raw =
                    sandy::read_client_key_0600(path).map_err(|e| MemoryTokenError::NotConfigured(e.to_string()))?;
                let text = String::from_utf8(raw.to_vec())
                    .map_err(|e| MemoryTokenError::NotConfigured(format!("admin token not UTF-8: {e}")))?;
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(MemoryTokenError::NotConfigured(format!(
                        "admin token file {} is empty",
                        path.display()
                    )));
                }
                Some(Zeroizing::new(trimmed))
            }
            None => None,
        };

        let client = builder
            .build()
            .map_err(|e| MemoryTokenError::NotConfigured(format!("build reqwest client: {e}")))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| MemoryTokenError::NotConfigured(format!("build tokio runtime: {e}")))?;

        Ok(Self {
            gateway_url: config.gateway_url.clone(),
            admin_token,
            client,
            runtime,
        })
    }

    /// Mint a per-run bearer token with `trust_stamp` unconditionally forced to `"untrusted"`.
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::Gateway`] on network/TLS failure or non-2xx response.
    pub fn mint_run_token(
        &self,
        run_id: &str,
        principal: &str,
        role: &str,
        mounts: &[ValidatedMount],
        ttl_secs: u32,
    ) -> Result<MintedMemoryToken, MemoryTokenError> {
        let clamped_ttl = i64::from(ttl_secs.clamp(1, MAX_MEMORY_TOKEN_TTL_SECS));
        let body = MintTokenRequest {
            principal,
            role,
            mounts,
            // Security invariant: sandbox runs ALWAYS receive "untrusted" trust stamp.
            trust_stamp: "untrusted",
            run_id,
            ttl_secs: clamped_ttl,
        };
        let url = format!("{}/v2/tokens", self.gateway_url);
        let client = self.client.clone();
        let admin_token = self.admin_token.clone();

        self.runtime.block_on(async move {
            let mut req = client.post(&url).json(&body);
            if let Some(tok) = admin_token {
                req = req.bearer_auth(tok.as_str());
            }
            let resp = req
                .send()
                .await
                .map_err(|e| MemoryTokenError::Gateway(format!("POST {url}: {e}")))?;
            let status = resp.status();
            if !status.is_success() {
                let err_body = resp.text().await.unwrap_or_default();
                return Err(MemoryTokenError::Gateway(format!(
                    "POST {url} returned {status}: {err_body}"
                )));
            }
            let parsed: MintTokenResponse = resp
                .json()
                .await
                .map_err(|e| MemoryTokenError::Gateway(format!("decode mint response: {e}")))?;
            if !is_valid_token_id(&parsed.token_id) || parsed.bearer_token.trim().is_empty() {
                return Err(MemoryTokenError::Gateway(
                    "gateway returned invalid token_id or empty bearer_token".to_string(),
                ));
            }
            Ok(MintedMemoryToken {
                token_id: parsed.token_id,
                bearer_token: Zeroizing::new(parsed.bearer_token),
            })
        })
    }

    /// Revoke a previously minted token via `DELETE :8443/v2/tokens/{token_id}`.
    ///
    /// Treats HTTP 200, 204, and 404 (already expired/revoked) as success.
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::Gateway`] on invalid `token_id`, transport failure, or
    /// unexpected error status.
    pub fn revoke_token(&self, token_id: &str) -> Result<(), MemoryTokenError> {
        if !is_valid_token_id(token_id) {
            return Err(MemoryTokenError::Gateway(format!(
                "refusing to revoke invalid token_id {token_id:?}"
            )));
        }
        let url = format!("{}/v2/tokens/{token_id}", self.gateway_url);
        let client = self.client.clone();
        let admin_token = self.admin_token.clone();

        self.runtime.block_on(async move {
            let mut req = client.delete(&url);
            if let Some(tok) = admin_token {
                req = req.bearer_auth(tok.as_str());
            }
            let resp = req
                .send()
                .await
                .map_err(|e| MemoryTokenError::Gateway(format!("DELETE {url}: {e}")))?;
            let status = resp.status();
            if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
                return Ok(());
            }
            let err_body = resp.text().await.unwrap_or_default();
            Err(MemoryTokenError::Gateway(format!(
                "DELETE {url} returned {status}: {err_body}"
            )))
        })
    }
}

/// On-disk record written to `ledger_dir` while a sandbox token is live, enabling startup orphan sweep.
///
/// Never stores bearer token bytes — only `token_id`, `run_id`, `pid`, and the private staging dir path.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeaseLedgerRecord {
    pid: u32,
    token_id: String,
    run_id: String,
    #[serde(default)]
    staging_dir: Option<PathBuf>,
}

fn remove_orphaned_staging_dir(dir: &Path) -> Result<(), std::io::Error> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    let Some(name) = dir.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "staging dir path has no valid file name",
        ));
    };
    if !name.starts_with("memtok-") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to remove non-memtok staging dir {name:?}"),
        ));
    }
    sandy_fsutil::validate_private_dir(dir)
        .map_err(|msg| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg))?;
    let token_path = dir.join(MEMORY_TOKEN_SECRET_NAME);
    match std::fs::remove_file(&token_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn ensure_private_ledger_dir(dir: &Path) -> Result<(), MemoryTokenError> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)
            .map_err(|e| MemoryTokenError::Staging(format!("create ledger dir {}: {e}", dir.display())))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| MemoryTokenError::Staging(format!("chmod ledger dir {}: {e}", dir.display())))?;
    }
    sandy_fsutil::validate_private_dir(dir).map_err(MemoryTokenError::Staging)
}

fn ledger_file_name(pid: u32, token_id: &str) -> String {
    let safe_id: String = token_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    format!("sandy-mem-{pid}-{safe_id}.json")
}

/// Scoped per-run memory token lifecycle bracket.
///
/// Mints and stages a `0600` `MEMORY_TOKEN` file before boot, records the `token_id` in the local
/// orphan ledger, and revokes + deletes both the staged file and ledger entry on [`revoke`](Self::revoke)
/// or [`Drop`].
pub struct MemoryTokenBracket {
    client: Arc<MemoryTokenClient>,
    token_id: String,
    staging_dir: PathBuf,
    token_path: PathBuf,
    ledger_path: PathBuf,
    revoked: Mutex<bool>,
}

impl std::fmt::Debug for MemoryTokenBracket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTokenBracket")
            .field("token_id", &self.token_id)
            .field("token_path", &self.token_path)
            .finish_non_exhaustive()
    }
}

impl MemoryTokenBracket {
    /// Validate `spec` against `config.allowed_banks`, mint a scoped `"untrusted"` token, record its
    /// ledger entry, and stage `MEMORY_TOKEN` (`0600`) inside a private `0700` dir.
    ///
    /// Fail-closed: if staging or ledger persistence fails after minting, the token is immediately
    /// revoked before returning the error.
    ///
    /// # Errors
    /// Returns [`MemoryTokenError`] on policy denial, gateway failure, or staging I/O error.
    pub fn mint_and_stage(
        config: &MemoryGatewayConfig,
        spec: &MemorySpec,
        run_id: &str,
        run_timeout_secs: u32,
    ) -> Result<Self, MemoryTokenError> {
        let client = Arc::new(MemoryTokenClient::from_config(config)?);
        Self::mint_and_stage_with_client(config, client, spec, run_id, run_timeout_secs)
    }

    fn mint_and_stage_with_client(
        config: &MemoryGatewayConfig,
        client: Arc<MemoryTokenClient>,
        spec: &MemorySpec,
        run_id: &str,
        run_timeout_secs: u32,
    ) -> Result<Self, MemoryTokenError> {
        let mounts = validate_mounts_against_policy(spec, &config.allowed_banks)?;
        let ttl_secs = run_timeout_secs
            .saturating_add(spec.ttl_slack_secs.max(30))
            .min(MAX_MEMORY_TOKEN_TTL_SECS);
        let principal = format!("sandbox:{run_id}");
        let minted = client.mint_run_token(run_id, &principal, "sandbox", &mounts, ttl_secs)?;

        let mut created_ledger: Option<PathBuf> = None;
        let mut created_staging_dir: Option<PathBuf> = None;
        let mut created_token_path: Option<PathBuf> = None;

        let stage_res = (|| -> Result<(PathBuf, PathBuf, PathBuf), MemoryTokenError> {
            ensure_private_ledger_dir(&config.ledger_dir)?;
            let ledger_dir = sandy_fsutil::OwnedDir::open_private_0700(&config.ledger_dir).map_err(|e| {
                MemoryTokenError::Staging(format!("open ledger dir {}: {e}", config.ledger_dir.display()))
            })?;

            let staging = sandy_fsutil::private_staging_dir("memtok")
                .map_err(|e| MemoryTokenError::Staging(format!("create memory token staging dir: {e}")))?;
            let staging_dir = staging.path().to_path_buf();
            created_staging_dir = Some(staging_dir.clone());

            let ledger_name = ledger_file_name(std::process::id(), &minted.token_id);
            let record = LeaseLedgerRecord {
                pid: std::process::id(),
                token_id: minted.token_id.clone(),
                run_id: run_id.to_owned(),
                staging_dir: Some(staging_dir.clone()),
            };
            let record_bytes = serde_json::to_vec(&record)
                .map_err(|e| MemoryTokenError::Staging(format!("serialize ledger record: {e}")))?;
            let ledger_path = ledger_dir
                .write_secret(&ledger_name, &record_bytes)
                .map_err(|e| MemoryTokenError::Staging(format!("write ledger {ledger_name}: {e}")))?;
            created_ledger = Some(ledger_path.clone());

            let token_path = staging
                .write_secret(MEMORY_TOKEN_SECRET_NAME, minted.bearer_token.as_bytes())
                .map_err(|e| MemoryTokenError::Staging(format!("write token file {MEMORY_TOKEN_SECRET_NAME}: {e}")))?;
            created_token_path = Some(token_path.clone());
            Ok((staging_dir, token_path, ledger_path))
        })();

        let (staging_dir, token_path, ledger_path) = match stage_res {
            Ok(paths) => paths,
            Err(err) => {
                if let Some(p) = created_token_path {
                    let _ = std::fs::remove_file(p);
                }
                if let Some(d) = created_staging_dir {
                    let _ = std::fs::remove_dir(d);
                }
                // Only drop the ledger entry once revocation succeeds; if revocation fails,
                // leave the ledger file on disk so startup orphan sweep can retry.
                if client.revoke_token(&minted.token_id).is_ok()
                    && let Some(l) = created_ledger
                {
                    let _ = std::fs::remove_file(l);
                }
                return Err(err);
            }
        };

        Ok(Self {
            client,
            token_id: minted.token_id,
            staging_dir,
            token_path,
            ledger_path,
            revoked: Mutex::new(false),
        })
    }

    /// The revocable `token_id` minted for this run.
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Host-side `0600` file holding the minted bearer token (consumed by [`crate::memory_proxy::MemoryProxyGuard`]
    /// so the token never enters the guest under INV-1).
    #[must_use]
    pub fn token_path(&self) -> &Path {
        &self.token_path
    }

    /// File-sourced secret reference exposing `MEMORY_TOKEN` inside the guest's secret share.
    #[must_use]
    pub fn secret_ref(&self) -> SecretRef {
        SecretRef {
            root: None,
            name: MEMORY_TOKEN_SECRET_NAME.to_owned(),
            source: SecretSource::File(self.token_path.clone()),
        }
    }

    /// Revoke the token at `memory-gateway` and wipe the staged token file and ledger record.
    ///
    /// Synchronized and retryable: local staged files are wiped immediately, and the bracket is
    /// marked revoked only after the gateway confirms revocation so a transient error remains
    /// retryable (including on [`Drop`]).
    ///
    /// # Errors
    /// Returns [`MemoryTokenError::Gateway`] if the revoke HTTP call fails (local staged files are
    /// always wiped regardless, and the ledger record stays on disk for retry or orphan sweep).
    pub fn revoke(&self) -> Result<(), MemoryTokenError> {
        let mut revoked = self.revoked.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *revoked {
            return Ok(());
        }
        let _ = std::fs::remove_file(&self.token_path);
        let _ = std::fs::remove_dir(&self.staging_dir);
        match self.client.revoke_token(&self.token_id) {
            Ok(()) => {
                let _ = std::fs::remove_file(&self.ledger_path);
                *revoked = true;
                Ok(())
            }
            Err(err) => {
                tracing::warn!(
                    token_id = %self.token_id,
                    error = %err,
                    "failed to revoke per-run memory token; leaving ledger entry for retry or orphan sweep"
                );
                Err(err)
            }
        }
    }
}

impl Drop for MemoryTokenBracket {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

fn process_is_alive(pid: u32) -> bool {
    use rustix::process::{Pid, test_kill_process};

    let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return true;
    };
    !matches!(test_kill_process(pid), Err(rustix::io::Errno::SRCH))
}

/// Revoke orphaned per-run memory tokens left in `ledger_dir` by dead executor processes.
///
/// Leaves records belonging to this process or any live PID untouched. Best-effort: returns the
/// count of tokens successfully revoked and cleaned up.
#[must_use]
pub fn sweep_orphaned_memory_tokens(ledger_dir: &Path, client: &MemoryTokenClient) -> usize {
    sweep_orphaned_memory_tokens_until(ledger_dir, client, None)
}

/// As [`sweep_orphaned_memory_tokens`], stopping early if `deadline` is reached so an unreachable
/// gateway cannot delay executor startup indefinitely.
#[must_use]
pub fn sweep_orphaned_memory_tokens_until(
    ledger_dir: &Path,
    client: &MemoryTokenClient,
    deadline: Option<Instant>,
) -> usize {
    let Ok(entries) = std::fs::read_dir(ledger_dir) else {
        return 0;
    };
    let own_pid = std::process::id();
    let uid = rustix::process::getuid().as_raw();
    let mut swept = 0;

    for entry in entries.filter_map(Result::ok) {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            tracing::warn!("memory token orphan sweep reached startup deadline; remaining entries deferred");
            break;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.uid() != uid {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<LeaseLedgerRecord>(&bytes) else {
            continue;
        };
        if record.pid == own_pid || process_is_alive(record.pid) {
            continue;
        }
        if !is_valid_token_id(&record.token_id) {
            tracing::warn!(
                path = %path.display(),
                "skipping malformed memory token ledger record with invalid token_id"
            );
            continue;
        }
        match client.revoke_token(&record.token_id) {
            Ok(()) => {
                if let Some(ref staging_dir) = record.staging_dir
                    && let Err(err) = remove_orphaned_staging_dir(staging_dir)
                {
                    tracing::warn!(
                        token_id = %record.token_id,
                        staging_dir = %staging_dir.display(),
                        error = %err,
                        "failed to remove orphaned memory token staging dir; preserving ledger record"
                    );
                    continue;
                }
                let _ = std::fs::remove_file(&path);
                swept += 1;
            }
            Err(err) => {
                tracing::warn!(
                    token_id = %record.token_id,
                    run_id = %record.run_id,
                    error = %err,
                    "failed to revoke orphaned memory token during startup sweep"
                );
            }
        }
    }
    swept
}

#[cfg(test)]
mod tests {
    use std::{fs::OpenOptions, io::Write as _, os::unix::fs::OpenOptionsExt as _};

    use anyhow::Context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn policy_should_enforce_bank_and_mode_ceiling_fail_closed() -> anyhow::Result<()> {
        let allow = BankPolicyRule::parse_allowlist("org/curated:ro,sandbox/*:rw")?;

        let ok_spec = MemorySpec {
            mounts: vec![
                MemoryBankMount {
                    bank: "org/curated".to_owned(),
                    mode: "ro".to_owned(),
                },
                MemoryBankMount {
                    bank: "sandbox/run-42".to_owned(),
                    mode: "rw".to_owned(),
                },
            ],
            ttl_slack_secs: 60,
        };
        let mounts = validate_mounts_against_policy(&ok_spec, &allow)?;
        assert_eq!(mounts.len(), 2);

        // Requesting rw on a :ro bank must fail closed.
        let escalated = MemorySpec {
            mounts: vec![MemoryBankMount {
                bank: "org/curated".to_owned(),
                mode: "rw".to_owned(),
            }],
            ttl_slack_secs: 60,
        };
        assert!(matches!(
            validate_mounts_against_policy(&escalated, &allow),
            Err(MemoryTokenError::PolicyDenied(_))
        ));

        // Requesting an unallowlisted bank must fail closed.
        let foreign = MemorySpec {
            mounts: vec![MemoryBankMount {
                bank: "private/secrets".to_owned(),
                mode: "ro".to_owned(),
            }],
            ttl_slack_secs: 60,
        };
        assert!(matches!(
            validate_mounts_against_policy(&foreign, &allow),
            Err(MemoryTokenError::PolicyDenied(_))
        ));

        // Empty host allowlist must fail closed.
        assert!(matches!(
            validate_mounts_against_policy(&ok_spec, &[]),
            Err(MemoryTokenError::PolicyDenied(_))
        ));

        // Duplicate bank mount must fail closed.
        let duplicate = MemorySpec {
            mounts: vec![
                MemoryBankMount {
                    bank: "org/curated".to_owned(),
                    mode: "ro".to_owned(),
                },
                MemoryBankMount {
                    bank: "org/curated".to_owned(),
                    mode: "ro".to_owned(),
                },
            ],
            ttl_slack_secs: 60,
        };
        assert!(matches!(
            validate_mounts_against_policy(&duplicate, &allow),
            Err(MemoryTokenError::PolicyDenied(_))
        ));

        // Empty path segment (`//`) and invalid allowlist patterns must fail closed.
        let double_slash = MemorySpec {
            mounts: vec![MemoryBankMount {
                bank: "sandbox//run-1".to_owned(),
                mode: "ro".to_owned(),
            }],
            ttl_slack_secs: 60,
        };
        assert!(matches!(
            validate_mounts_against_policy(&double_slash, &allow),
            Err(MemoryTokenError::PolicyDenied(_))
        ));
        assert!(matches!(
            BankPolicyRule::parse_allowlist("/*:ro"),
            Err(MemoryTokenError::NotConfigured(_))
        ));
        Ok(())
    }

    type RecordedRequests = Arc<Mutex<Vec<(String, String)>>>;

    /// Spawn a tiny loopback HTTP/1.1 mock of `memory-gateway:8443` recording requests.
    fn start_mock_gateway() -> anyhow::Result<(String, RecordedRequests)> {
        start_mock_gateway_with_delete_failures(0)
    }

    fn start_mock_gateway_with_delete_failures(fail_deletes: u32) -> anyhow::Result<(String, RecordedRequests)> {
        let recorded = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr");
                let _ = addr_tx.send(format!("http://{addr}"));
                let mut counter = 0u32;
                let mut delete_failures_left = fail_deletes;
                while let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = raw.lines().next().unwrap_or_default().to_owned();
                    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned();
                    recorded_srv.lock().expect("lock").push((first_line.clone(), body));
                    if first_line.starts_with("POST /v2/tokens ") {
                        counter += 1;
                        let resp_body = format!(
                            r#"{{"token_id":"tok-{counter}","bearer_token":"ms2_live_secret_{counter}","expires_at":"2030-01-01T00:00:00Z"}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("DELETE /v2/tokens/") {
                        let resp = if delete_failures_left > 0 {
                            delete_failures_left -= 1;
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            });
        });

        let url = addr_rx.recv().context("mock gateway addr")?;
        Ok((url, recorded))
    }

    fn write_admin_token_0600(dir: &Path) -> anyhow::Result<PathBuf> {
        let p = dir.join("admin.token");
        let mut f = OpenOptions::new().create_new(true).write(true).mode(0o600).open(&p)?;
        f.write_all(b"ms2_admin_bootstrap_test\n")?;
        Ok(p)
    }

    #[test]
    fn gateway_config_and_client_should_reject_plaintext_http() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let admin_tok = write_admin_token_0600(tmp.path())?;
        let env = [
            (
                "SANDY_MEMORY_GATEWAY_URL",
                "http://memory.apps.int.kauki.xyz".to_owned(),
            ),
            ("SANDY_MEMORY_ADMIN_TOKEN_FILE", admin_tok.display().to_string()),
        ];
        assert!(matches!(
            MemoryGatewayConfig::from_get(|k| env.iter().find(|(ek, _)| *ek == k).map(|(_, v)| v.clone())),
            Err(MemoryTokenError::NotConfigured(_))
        ));

        let cfg = MemoryGatewayConfig {
            gateway_url: "http://127.0.0.1:8443".to_owned(),
            cert_path: None,
            key_path: None,
            ca_path: None,
            admin_token_file: Some(admin_tok),
            allowed_banks: Vec::new(),
            ledger_dir: tmp.path().join("ledger"),
        };
        assert!(matches!(
            MemoryTokenClient::from_config(&cfg),
            Err(MemoryTokenError::NotConfigured(_))
        ));
        Ok(())
    }

    #[test]
    fn bracket_should_mint_untrusted_stage_0600_and_revoke_on_drop() -> anyhow::Result<()> {
        let (url, recorded) = start_mock_gateway()?;
        let tmp = tempfile::tempdir()?;
        let admin_tok = write_admin_token_0600(tmp.path())?;
        let ledger_dir = tmp.path().join("ledger");

        let cfg = MemoryGatewayConfig {
            gateway_url: url,
            cert_path: None,
            key_path: None,
            ca_path: None,
            admin_token_file: Some(admin_tok),
            allowed_banks: BankPolicyRule::parse_allowlist("org/curated:ro,sandbox/*:rw")?,
            ledger_dir: ledger_dir.clone(),
        };
        let spec = MemorySpec {
            mounts: vec![MemoryBankMount {
                bank: "sandbox/run-9".to_owned(),
                mode: "rw".to_owned(),
            }],
            ttl_slack_secs: 45,
        };

        let client = Arc::new(MemoryTokenClient::with_timeout_insecure_http_for_test(
            &cfg,
            DEFAULT_CALL_TIMEOUT,
        )?);
        let bracket = MemoryTokenBracket::mint_and_stage_with_client(&cfg, client, &spec, "run-9", 300)?;
        let SecretSource::File(token_path) = bracket.secret_ref().source else {
            anyhow::bail!("expected file-sourced secret");
        };
        let meta = std::fs::metadata(&token_path)?;
        assert_eq!(meta.mode() & 0o777, 0o600, "staged memory token must be mode 0600");
        assert_eq!(std::fs::read_to_string(&token_path)?, "ms2_live_secret_1");

        // Verify POST body forced trust_stamp = "untrusted".
        {
            let calls = recorded.lock().expect("lock");
            assert_eq!(calls.len(), 1);
            let parsed: serde_json::Value = serde_json::from_str(&calls[0].1)?;
            assert_eq!(parsed["trust_stamp"], "untrusted");
            assert_eq!(parsed["run_id"], "run-9");
            assert_eq!(parsed["ttl_secs"], 345);
        }

        // Dropping the bracket (cancel / timeout / exit) must revoke and clean up.
        drop(bracket);
        assert!(!token_path.exists(), "staged token file must be wiped on drop");
        assert_eq!(
            std::fs::read_dir(&ledger_dir)?.count(),
            0,
            "ledger record must be removed"
        );

        let calls = recorded.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert!(calls[1].0.starts_with("DELETE /v2/tokens/tok-1 "));
        Ok(())
    }

    #[test]
    fn bracket_revoke_should_retry_after_transient_gateway_failure() -> anyhow::Result<()> {
        let (url, recorded) = start_mock_gateway_with_delete_failures(1)?;
        let tmp = tempfile::tempdir()?;
        let admin_tok = write_admin_token_0600(tmp.path())?;
        let ledger_dir = tmp.path().join("ledger");

        let cfg = MemoryGatewayConfig {
            gateway_url: url,
            cert_path: None,
            key_path: None,
            ca_path: None,
            admin_token_file: Some(admin_tok),
            allowed_banks: BankPolicyRule::parse_allowlist("sandbox/*:rw")?,
            ledger_dir: ledger_dir.clone(),
        };
        let spec = MemorySpec {
            mounts: vec![MemoryBankMount {
                bank: "sandbox/run-retry".to_owned(),
                mode: "rw".to_owned(),
            }],
            ttl_slack_secs: 30,
        };

        let client = Arc::new(MemoryTokenClient::with_timeout_insecure_http_for_test(
            &cfg,
            DEFAULT_CALL_TIMEOUT,
        )?);
        let bracket = MemoryTokenBracket::mint_and_stage_with_client(&cfg, client, &spec, "run-retry", 120)?;
        let SecretSource::File(token_path) = bracket.secret_ref().source else {
            anyhow::bail!("expected file-sourced secret");
        };

        // First revoke hits HTTP 503: token file is wiped, ledger remains, and retry stays enabled.
        assert!(bracket.revoke().is_err());
        assert!(
            !token_path.exists(),
            "staged token file must be wiped even on gateway error"
        );
        assert_eq!(
            std::fs::read_dir(&ledger_dir)?.count(),
            1,
            "ledger record must remain when revocation fails"
        );

        // Drop retries revocation and succeeds (HTTP 204), clearing the ledger.
        drop(bracket);
        assert_eq!(
            std::fs::read_dir(&ledger_dir)?.count(),
            0,
            "ledger record must be cleared after retry succeeds"
        );
        let calls = recorded.lock().expect("lock");
        assert_eq!(calls.len(), 3, "expected 1 POST + 2 DELETE calls");
        assert!(calls[1].0.starts_with("DELETE /v2/tokens/tok-1 "));
        assert!(calls[2].0.starts_with("DELETE /v2/tokens/tok-1 "));
        Ok(())
    }

    #[test]
    fn startup_sweep_should_revoke_only_dead_pid_orphans() -> anyhow::Result<()> {
        let (url, recorded) = start_mock_gateway()?;
        let tmp = tempfile::tempdir()?;
        let admin_tok = write_admin_token_0600(tmp.path())?;
        let ledger_dir = tmp.path().join("ledger");
        ensure_private_ledger_dir(&ledger_dir)?;

        // Obtain a guaranteed-dead PID via a short-lived child process.
        let mut child = std::process::Command::new(std::env::current_exe()?)
            .arg("--help")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        let dead_pid = child.id();
        child.wait()?;

        // Simulate a SIGKILLed staging dir (`memtok-.../MEMORY_TOKEN`) owned by this user.
        let orphan_staging = sandy_fsutil::private_staging_dir("memtok")?;
        let orphan_staging_dir = orphan_staging.path().to_path_buf();
        drop(orphan_staging);
        let orphan_token_file = orphan_staging_dir.join(MEMORY_TOKEN_SECRET_NAME);
        std::fs::write(&orphan_token_file, b"ms2_orphaned_secret")?;

        let dead_file = ledger_dir.join(ledger_file_name(dead_pid, "tok-orphan"));
        std::fs::write(
            &dead_file,
            serde_json::to_vec(&LeaseLedgerRecord {
                pid: dead_pid,
                token_id: "tok-orphan".to_owned(),
                run_id: "run-crashed".to_owned(),
                staging_dir: Some(orphan_staging_dir.clone()),
            })?,
        )?;
        let live_file = ledger_dir.join(ledger_file_name(std::process::id(), "tok-live"));
        std::fs::write(
            &live_file,
            serde_json::to_vec(&LeaseLedgerRecord {
                pid: std::process::id(),
                token_id: "tok-live".to_owned(),
                run_id: "run-active".to_owned(),
                staging_dir: None,
            })?,
        )?;

        let cfg = MemoryGatewayConfig {
            gateway_url: url,
            cert_path: None,
            key_path: None,
            ca_path: None,
            admin_token_file: Some(admin_tok),
            allowed_banks: Vec::new(),
            ledger_dir: ledger_dir.clone(),
        };
        let client = MemoryTokenClient::with_timeout_insecure_http_for_test(&cfg, DEFAULT_CALL_TIMEOUT)?;
        let swept = sweep_orphaned_memory_tokens(&ledger_dir, &client);
        assert_eq!(swept, 1);
        assert!(!dead_file.exists(), "dead PID ledger record must be removed");
        assert!(
            !orphan_token_file.exists() && !orphan_staging_dir.exists(),
            "orphaned memtok staging dir and MEMORY_TOKEN must be removed"
        );
        assert!(live_file.exists(), "live PID ledger record must remain untouched");

        let calls = recorded.lock().expect("lock");
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.starts_with("DELETE /v2/tokens/tok-orphan "));
        Ok(())
    }

    #[test]
    fn revoke_and_sweep_should_reject_path_traversal_token_ids() -> anyhow::Result<()> {
        let (url, recorded) = start_mock_gateway()?;
        let tmp = tempfile::tempdir()?;
        let admin_tok = write_admin_token_0600(tmp.path())?;
        let ledger_dir = tmp.path().join("ledger");
        ensure_private_ledger_dir(&ledger_dir)?;

        let mut child = std::process::Command::new(std::env::current_exe()?)
            .arg("--help")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        let dead_pid = child.id();
        child.wait()?;

        let poisoned = ledger_dir.join("sandy-mem-poison.json");
        std::fs::write(
            &poisoned,
            serde_json::to_vec(&LeaseLedgerRecord {
                pid: dead_pid,
                token_id: "../admin/all".to_owned(),
                run_id: "run-poison".to_owned(),
                staging_dir: None,
            })?,
        )?;

        let cfg = MemoryGatewayConfig {
            gateway_url: url,
            cert_path: None,
            key_path: None,
            ca_path: None,
            admin_token_file: Some(admin_tok),
            allowed_banks: Vec::new(),
            ledger_dir: ledger_dir.clone(),
        };
        let client = MemoryTokenClient::with_timeout_insecure_http_for_test(&cfg, DEFAULT_CALL_TIMEOUT)?;

        assert!(matches!(
            client.revoke_token("../admin/all"),
            Err(MemoryTokenError::Gateway(_))
        ));
        assert!(matches!(
            client.revoke_token("tok?force=1"),
            Err(MemoryTokenError::Gateway(_))
        ));

        let swept = sweep_orphaned_memory_tokens(&ledger_dir, &client);
        assert_eq!(swept, 0);
        assert!(
            recorded.lock().expect("lock").is_empty(),
            "invalid token_id must never emit an HTTP request"
        );
        Ok(())
    }
}
