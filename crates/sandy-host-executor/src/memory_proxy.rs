//! Host-side Unix-domain-socket HTTP/1.1 -> HTTPS reverse proxy for Memory Seam v2 (`vsock:5005`).
//!
//! Keeps the Memory Seam v2 bearer token strictly on the host (INV-1) while allowing NIC-less
//! microVM guests to reach `https://memory-sandbox.apps.int.kauki.xyz/mcp` over `127.0.0.1:5005`
//! -> `sandy-agent memory-relay` -> `vsock:5005` -> `MemoryRelayGuard` -> per-job `memory.sock`
//! -> this proxy -> verified HTTPS upstream with `Authorization: Bearer <token>` injected on the host.
//!
//! Reuses [`sandy_egress_proxy::LlmProxy`] for INV-5/INV-6/INV-7 header stripping, secret file
//! validation (`O_NOFOLLOW`, `0600`, UID, `Zeroizing`), verified rustls TLS, and redirect blocking,
//! and watches the token file's `(mtime, len, ino)` so rotated host tokens take effect immediately.

use std::{
    convert::Infallible,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::SystemTime,
};

use hyper::{Response, StatusCode, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_egress_proxy::{ALLOW_LEGACY_HOST_SECRETS_ENV, LlmAuthHeader, LlmProxy, LlmRouteConfig};
use thiserror::Error;
use tokio::{net::UnixListener, runtime::Handle, sync::watch, task::JoinHandle};
use url::Url;
use zeroize::Zeroizing;

/// Environment variable specifying the verified HTTPS Memory Seam v2 MCP endpoint on the host.
pub const MEMORY_PROXY_UPSTREAM_URL_ENV: &str = "SANDY_MEMORY_PROXY_UPSTREAM_URL";

/// Environment variable pointing to a host-side `0600` bearer token file (fallback when no per-run
/// `MemoryTokenBracket` minted token is attached).
pub const MEMORY_TOKEN_FILE_ENV: &str = "SANDY_MEMORY_TOKEN_FILE";

/// Environment variable enabling automatic per-job host memory proxy pairing (`1|true|yes`).
pub const ACP_MEMORY_AUTO_ENV: &str = "SANDY_ACP_MEMORY_AUTO";

/// Target used by default when minting memory leases.
pub const DEFAULT_MEMORY_BROKER_TARGET: &str = "memory-sandbox.apps.int.kauki.xyz";

/// Environment variable overriding default memory broker target.
pub const MEMORY_BROKER_TARGET_ENV: &str = "SANDY_MEMORY_BROKER_TARGET";

/// Source of bearer tokens for the host memory proxy: a 0600 file on disk or an in-memory zeroizing token.
#[derive(Clone)]
pub enum MemoryTokenSource {
    /// Legacy host secret file (0600, non-symlink).
    File(PathBuf),
    /// Zero-disk in-memory token source, updated dynamically.
    Memory(Arc<RwLock<Option<Zeroizing<String>>>>),
    /// Broker-backed in-memory token source.
    Broker(Arc<RwLock<Option<Zeroizing<String>>>>),
}

impl From<PathBuf> for MemoryTokenSource {
    fn from(path: PathBuf) -> Self {
        Self::File(path)
    }
}

/// Errors returned while configuring or starting the host-side memory proxy.
#[derive(Debug, Error)]
pub enum MemoryProxyError {
    /// Upstream URL or environment variable configuration is invalid or insecure.
    #[error("invalid memory proxy configuration: {0}")]
    Config(String),
    /// Reading or validating the host bearer token file failed.
    #[error("invalid host memory token file {path}: {reason}")]
    TokenFile {
        /// Host token file path.
        path: String,
        /// Validation or I/O failure reason.
        reason: String,
    },
    /// Binding or securing the per-job Unix socket failed.
    #[error("binding memory proxy socket {path}: {reason}")]
    Socket {
        /// Socket path.
        path: String,
        /// Failure details.
        reason: String,
    },
    /// Building the upstream HTTPS client failed.
    #[error("building upstream HTTPS client: {0}")]
    Client(String),
}

/// Validated host configuration for the Memory Seam v2 reverse proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryProxyConfig {
    /// Verified `https://` upstream base URL (for example `https://memory-sandbox.apps.int.kauki.xyz`).
    pub upstream_url: String,
    /// Optional fallback host token file when no per-run `MemoryTokenBracket` is used.
    pub token_file: Option<PathBuf>,
    /// Whether ACP/memory-enabled jobs automatically pair a host memory proxy.
    pub auto_enable: bool,
}

fn validate_upstream_url(raw: &str, allow_insecure_test: bool) -> Result<String, MemoryProxyError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| MemoryProxyError::Config(format!("invalid URL {trimmed:?}: {e}")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_test => {}
        other => {
            return Err(MemoryProxyError::Config(format!(
                "refusing non-HTTPS memory proxy upstream scheme {other:?} (INV-7)"
            )));
        }
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(MemoryProxyError::Config(format!(
            "memory proxy upstream URL {trimmed:?} must include a host"
        )));
    }
    Ok(trimmed.to_owned())
}

fn parse_bool_env(name: &str, raw: Option<&str>) -> Result<bool, MemoryProxyError> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "0" | "false" | "no") => Ok(false),
        Some("1" | "true" | "yes") => Ok(true),
        Some(bad) => Err(MemoryProxyError::Config(format!(
            "{name}={bad:?} is not one of 1, true, yes, 0, false, no (or empty)"
        ))),
    }
}

impl MemoryProxyConfig {
    /// Parse host memory proxy configuration from environment variables.
    ///
    /// Returns `Ok(None)` when `SANDY_MEMORY_PROXY_UPSTREAM_URL` is unset or empty.
    ///
    /// # Errors
    /// Fails closed on plain `http://` URLs (INV-7), malformed URLs, or invalid `SANDY_ACP_MEMORY_AUTO` spellings.
    pub fn from_env() -> Result<Option<Self>, MemoryProxyError> {
        Self::from_get(|k| std::env::var(k).ok())
    }

    /// Parse host memory proxy configuration using an injected env lookup function.
    ///
    /// # Errors
    /// Fails closed on invalid URLs, non-HTTPS schemes, or invalid boolean spellings.
    pub fn from_get(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, MemoryProxyError> {
        let auto_raw = get(ACP_MEMORY_AUTO_ENV);
        let auto_enable = parse_bool_env(ACP_MEMORY_AUTO_ENV, auto_raw.as_deref())?;
        let Some(raw_url) = get(MEMORY_PROXY_UPSTREAM_URL_ENV).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let upstream_url = validate_upstream_url(&raw_url, false)?;
        let token_file = get(MEMORY_TOKEN_FILE_ENV)
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        if token_file.is_some() {
            let legacy_allowed = get(ALLOW_LEGACY_HOST_SECRETS_ENV).as_deref().is_some_and(|v| {
                let trimmed = v.trim();
                trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
            });
            if !legacy_allowed {
                return Err(MemoryProxyError::Config(format!(
                    "{MEMORY_TOKEN_FILE_ENV} is configured but legacy host secrets are disabled (set \
                     {ALLOW_LEGACY_HOST_SECRETS_ENV}=1 to allow transitional fallback, INV-8)"
                )));
            }
        }
        Ok(Some(Self {
            upstream_url,
            token_file,
            auto_enable,
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    ino: u64,
}

fn read_file_stamp(path: &Path) -> Result<FileStamp, MemoryProxyError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| MemoryProxyError::TokenFile {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    if !meta.file_type().is_file() {
        return Err(MemoryProxyError::TokenFile {
            path: path.display().to_string(),
            reason: "not a regular file".to_owned(),
        });
    }
    Ok(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        ino: meta.ino(),
    })
}

fn build_llm_proxy(
    mcp_upstream: &str,
    token_path: &Path,
    allow_insecure_test: bool,
) -> Result<LlmProxy, MemoryProxyError> {
    let route = LlmRouteConfig {
        prefix: "/mcp".to_owned(),
        upstream: mcp_upstream.to_owned(),
        secret_file: token_path.to_path_buf(),
        auth_header: LlmAuthHeader::AuthorizationBearer,
    };
    LlmProxy::new(&[route], allow_insecure_test).map_err(|e| match e {
        sandy_egress_proxy::LlmProxyError::InvalidSecretFile(_, reason) => MemoryProxyError::TokenFile {
            path: token_path.display().to_string(),
            reason,
        },
        sandy_egress_proxy::LlmProxyError::SecretIo { source, .. } => MemoryProxyError::TokenFile {
            path: token_path.display().to_string(),
            reason: source.to_string(),
        },
        other => MemoryProxyError::Client(other.to_string()),
    })
}

enum CachedTokenState {
    File(FileStamp, Arc<LlmProxy>),
    Memory(String, Arc<LlmProxy>),
}

struct LiveMemoryProxy {
    mcp_upstream: String,
    token_source: MemoryTokenSource,
    allow_insecure_test: bool,
    cached: RwLock<Option<CachedTokenState>>,
}

impl LiveMemoryProxy {
    fn new(
        mcp_upstream: String,
        token_source: MemoryTokenSource,
        allow_insecure_test: bool,
    ) -> Result<Self, MemoryProxyError> {
        let live = Self {
            mcp_upstream,
            token_source,
            allow_insecure_test,
            cached: RwLock::new(None),
        };
        let _ = live.current()?;
        Ok(live)
    }

    fn current(&self) -> Result<Arc<LlmProxy>, MemoryProxyError> {
        match &self.token_source {
            MemoryTokenSource::File(token_path) => {
                let stamp = read_file_stamp(token_path)?;
                {
                    let guard = self.cached.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(CachedTokenState::File(s, proxy)) = guard.as_ref()
                        && *s == stamp
                    {
                        return Ok(Arc::clone(proxy));
                    }
                }
                let fresh = Arc::new(build_llm_proxy(
                    &self.mcp_upstream,
                    token_path,
                    self.allow_insecure_test,
                )?);
                let mut guard = self.cached.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(CachedTokenState::File(stamp, Arc::clone(&fresh)));
                Ok(fresh)
            }
            MemoryTokenSource::Memory(token_holder) | MemoryTokenSource::Broker(token_holder) => {
                let token_opt = token_holder
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let Some(token) = token_opt else {
                    return Err(MemoryProxyError::TokenFile {
                        path: "memory".to_owned(),
                        reason: "token is None (cleared or revoked)".to_owned(),
                    });
                };
                {
                    let guard = self.cached.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(CachedTokenState::Memory(cached_tok, proxy)) = guard.as_ref()
                        && cached_tok == token.as_str()
                    {
                        return Ok(Arc::clone(proxy));
                    }
                }
                let fresh = Arc::new(
                    LlmProxy::for_single_route(
                        "/mcp",
                        &self.mcp_upstream,
                        LlmAuthHeader::AuthorizationBearer,
                        Arc::new(token.clone()),
                        self.allow_insecure_test,
                    )
                    .map_err(|e| MemoryProxyError::Client(e.to_string()))?,
                );
                let mut guard = self.cached.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(CachedTokenState::Memory(token.as_str().to_owned(), Arc::clone(&fresh)));
                Ok(fresh)
            }
        }
    }
}

/// Running host-side UDS reverse proxy; shuts down and unlinks its socket on [`Drop`].
pub struct MemoryProxyGuard {
    socket_path: PathBuf,
    _owned_dir: Option<tempfile::TempDir>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl MemoryProxyGuard {
    /// Start a verified-HTTPS memory proxy bound to `socket_path` (inside a validated `0700` dir).
    ///
    /// # Errors
    /// Fails closed on non-HTTPS upstream URLs, unsafe socket parent dirs, or unreadable/non-0600 token files.
    pub fn start(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_source: impl Into<MemoryTokenSource>,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_with_token_source(rt, socket_path, owned_dir, upstream_url, token_source.into())
    }

    /// Start a memory proxy with an arbitrary [`MemoryTokenSource`] (file or in-memory zero-disk source).
    pub fn start_with_token_source(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_source: MemoryTokenSource,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_inner(rt, socket_path, owned_dir, upstream_url, token_source, false)
    }

    #[cfg(test)]
    /// Start test memory proxy bound to an insecure plain HTTP upstream with file-backed token.
    pub fn start_insecure_for_test(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_path: PathBuf,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_inner(
            rt,
            socket_path,
            owned_dir,
            upstream_url,
            MemoryTokenSource::File(token_path),
            true,
        )
    }

    #[cfg(test)]
    /// Start test memory proxy bound to an insecure plain HTTP upstream with arbitrary token source.
    pub fn start_insecure_with_token_source_for_test(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_source: MemoryTokenSource,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_inner(rt, socket_path, owned_dir, upstream_url, token_source, true)
    }

    fn start_inner(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_source: MemoryTokenSource,
        allow_insecure_test: bool,
    ) -> Result<Self, MemoryProxyError> {
        if !socket_path.is_absolute() {
            return Err(MemoryProxyError::Socket {
                path: socket_path.display().to_string(),
                reason: "memory proxy socket path must be absolute".to_owned(),
            });
        }
        let parent = socket_path.parent().ok_or_else(|| MemoryProxyError::Socket {
            path: socket_path.display().to_string(),
            reason: "memory proxy socket path has no parent directory".to_owned(),
        })?;
        sandy_fsutil::validate_private_dir(parent).map_err(|reason| MemoryProxyError::Socket {
            path: socket_path.display().to_string(),
            reason,
        })?;

        let validated_upstream = validate_upstream_url(upstream_url, allow_insecure_test)?;
        // If caller passed an upstream URL ending in `/mcp`, keep it; otherwise mount `/mcp` onto it.
        let mcp_upstream = if validated_upstream.ends_with("/mcp") {
            validated_upstream
        } else {
            format!("{validated_upstream}/mcp")
        };

        let live = Arc::new(LiveMemoryProxy::new(mcp_upstream, token_source, allow_insecure_test)?);

        let _ = std::fs::remove_file(&socket_path);
        let listener = {
            let _enter = rt.enter();
            UnixListener::bind(&socket_path).map_err(|e| MemoryProxyError::Socket {
                path: socket_path.display().to_string(),
                reason: e.to_string(),
            })?
        };
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = std::fs::remove_file(&socket_path);
            MemoryProxyError::Socket {
                path: socket_path.display().to_string(),
                reason: format!("chmod 0600 failed: {e}"),
            }
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let accept_task = rt.spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let live = Arc::clone(&live);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let live = Arc::clone(&live);
                                async move {
                                    let resp = match live.current() {
                                        Ok(proxy) => proxy.handle_request(req).await,
                                        Err(err) => {
                                            tracing::warn!(error = %err, "host memory token unavailable");
                                            Response::builder()
                                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                                .body(sandy_egress_proxy::llm::BoxedBody::default())
                                                .expect("static 503 response")
                                        }
                                    };
                                    Ok::<_, Infallible>(resp)
                                }
                            });
                            if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                                tracing::debug!(error = %err, "memory proxy HTTP/1.1 connection closed");
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            _owned_dir: owned_dir,
            shutdown_tx,
            accept_task,
        })
    }

    /// Path of the bound Unix domain socket to pass to `with_memory_socket`.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for MemoryProxyGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Dynamically minted and refreshed Memory Seam token source driven by `sandy-broker-client`.
pub struct BrokerMemoryTokenSource {
    token_holder: Arc<RwLock<Option<Zeroizing<String>>>>,
    lease_id: Arc<RwLock<Option<String>>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

impl BrokerMemoryTokenSource {
    /// Mint initial memory lease and spawn background revalidate/supersede task.
    pub async fn mint_and_start<B>(
        broker: B,
        target: &str,
        requested_mounts: &[sandy_executor_proto::MemoryBankMount],
        allowed_banks_raw: &str,
        run_id: Option<String>,
        profile: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<Self, MemoryProxyError>
    where
        B: sandy_egress_proxy::credential::LeaseBroker + Clone + Send + Sync + 'static,
    {
        Self::mint_and_start_with_interval(
            broker,
            target,
            requested_mounts,
            allowed_banks_raw,
            run_id,
            profile,
            ttl_secs,
            sandy_egress_proxy::credential::REFRESH_INTERVAL,
        )
        .await
    }

    /// Mint initial memory lease and spawn background revalidate/supersede task with custom refresh cadence.
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_and_start_with_interval<B>(
        broker: B,
        target: &str,
        requested_mounts: &[sandy_executor_proto::MemoryBankMount],
        allowed_banks_raw: &str,
        run_id: Option<String>,
        profile: Option<String>,
        ttl_secs: Option<u64>,
        refresh_interval: std::time::Duration,
    ) -> Result<Self, MemoryProxyError>
    where
        B: sandy_egress_proxy::credential::LeaseBroker + Clone + Send + Sync + 'static,
    {
        let rules = crate::memory_tokens::BankPolicyRule::parse_allowlist(allowed_banks_raw)
            .map_err(|e| MemoryProxyError::Config(format!("SANDY_MEMORY_ALLOWED_BANKS invalid: {e}")))?;
        let spec = sandy_executor_proto::MemorySpec {
            mounts: requested_mounts.to_vec(),
            ttl_slack_secs: 0,
        };
        let validated = crate::memory_tokens::validate_mounts_against_policy(&spec, &rules)
            .map_err(|e| MemoryProxyError::Config(format!("memory mounts policy denied: {e}")))?;

        let mounts: Vec<sandy_broker_client::MemoryMount> = validated
            .into_iter()
            .map(|m| sandy_broker_client::MemoryMount {
                bank: m.bank,
                mode: match m.mode {
                    crate::memory_tokens::BankMode::Ro => sandy_broker_client::MemoryMountMode::Ro,
                    crate::memory_tokens::BankMode::Rw => sandy_broker_client::MemoryMountMode::Rw,
                },
            })
            .collect();

        let req = sandy_broker_client::LeaseRequest {
            target: target.to_owned(),
            ttl_secs,
            repositories: None,
            permissions: None,
            run_id: run_id.clone(),
            profile: profile.clone(),
            supersedes: None,
            mounts: Some(mounts),
        };

        let lease = broker
            .mint(&req)
            .await
            .map_err(|e| MemoryProxyError::Client(format!("mint memory lease failed: {e}")))?;
        let token = lease
            .token
            .ok_or_else(|| MemoryProxyError::Client("lease missing token".to_owned()))?;

        let token_holder = Arc::new(RwLock::new(Some(token)));
        let lease_id = Arc::new(RwLock::new(Some(lease.lease_id)));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task_broker = broker.clone();
        let task_holder = Arc::clone(&token_holder);
        let task_lease = Arc::clone(&lease_id);
        let initial_expires_at = lease.expires_at;
        let base_req = req;

        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(refresh_interval);
            let mut current_expires_at = initial_expires_at;
            let mut last_seen_id = task_lease.read().unwrap().clone();
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let cur_id = {
                            let g = task_lease.read().unwrap();
                            g.clone()
                        };
                        let Some(id) = cur_id else {
                            break;
                        };
                        if last_seen_id.as_ref() != Some(&id) {
                            last_seen_id = Some(id.clone());
                            let fallback_ttl = base_req.ttl_secs.unwrap_or(3600);
                            current_expires_at = std::time::SystemTime::now() + std::time::Duration::from_secs(fallback_ttl);
                        }

                        let ttl_quarter = base_req
                            .ttl_secs
                            .map(|s| std::time::Duration::from_millis(s.saturating_mul(250)))
                            .unwrap_or(std::time::Duration::ZERO);
                        let mut renew_lead = refresh_interval.saturating_mul(2).max(ttl_quarter);
                        if let Some(ttl) = base_req.ttl_secs {
                            let max_lead = std::time::Duration::from_millis(ttl.saturating_mul(750));
                            renew_lead = renew_lead.min(max_lead);
                        }

                        let now = std::time::SystemTime::now();
                        if now + renew_lead >= current_expires_at {
                            let mut supersede_req = base_req.clone();
                            supersede_req.supersedes = Some(id.clone());
                            match task_broker.mint(&supersede_req).await {
                                Ok(new_lease) => {
                                    if let Some(new_token) = new_lease.token {
                                        current_expires_at = new_lease.expires_at;
                                        last_seen_id = Some(new_lease.lease_id.clone());
                                        *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(new_token);
                                        *task_lease.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(new_lease.lease_id);
                                    } else {
                                        tracing::warn!("superseded lease missing token; clearing token fail-closed");
                                        *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                        break;
                                    }
                                }
                                Err(sandy_broker_client::BrokerError::Status { status: 403 | 404 | 410 }) => {
                                    tracing::warn!(lease_id = %id, "memory lease supersede denied/revoked; clearing in-memory token immediately");
                                    *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                    break;
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "memory lease supersede transient error");
                                    if std::time::SystemTime::now() >= current_expires_at {
                                        tracing::warn!(lease_id = %id, "memory lease expired after transient supersede error; clearing token fail-closed");
                                        *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                        break;
                                    }
                                }
                            }
                        } else {
                            match task_broker.revalidate(&id).await {
                                Ok(sandy_broker_client::Revalidation::Active { expires_at }) => {
                                    current_expires_at = expires_at;
                                }
                                Ok(sandy_broker_client::Revalidation::Denied(_))
                                | Ok(sandy_broker_client::Revalidation::NotFound)
                                | Ok(sandy_broker_client::Revalidation::Gone)
                                | Err(sandy_broker_client::BrokerError::Status { status: 403 | 404 | 410 }) => {
                                    tracing::warn!(lease_id = %id, "memory lease denied/revoked; clearing in-memory token immediately");
                                    *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                    break;
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "memory lease revalidation transient error");
                                    if std::time::SystemTime::now() >= current_expires_at {
                                        tracing::warn!(lease_id = %id, "memory lease expired after transient revalidation error; clearing token fail-closed");
                                        *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            *task_holder.write().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            let id_to_release = task_lease
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(id) = id_to_release {
                let _ = task_broker.release(&id).await;
            }
        });

        Ok(Self {
            token_holder,
            lease_id,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Return an in-memory token source for pairing with [`MemoryProxyGuard`].
    #[must_use]
    pub fn token_source(&self) -> MemoryTokenSource {
        MemoryTokenSource::Broker(Arc::clone(&self.token_holder))
    }

    /// Return the raw in-memory token holder handle.
    #[must_use]
    pub fn token_holder(&self) -> Arc<RwLock<Option<Zeroizing<String>>>> {
        Arc::clone(&self.token_holder)
    }

    /// Explicitly supersede the active token and lease ID.
    pub fn supersede(&self, new_token: Zeroizing<String>, new_lease_id: String) {
        *self
            .token_holder
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(new_token);
        *self.lease_id.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(new_lease_id);
    }

    /// Graceful shutdown releasing active lease.
    pub async fn shutdown(mut self) -> Result<(), sandy_broker_client::BrokerError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        Ok(())
    }
}

impl From<&BrokerMemoryTokenSource> for MemoryTokenSource {
    fn from(b: &BrokerMemoryTokenSource) -> Self {
        b.token_source()
    }
}

impl Drop for BrokerMemoryTokenSource {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
mod memory_proxy_tests {
    use std::collections::HashMap;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[test]
    fn config_should_refuse_insecure_http_and_invalid_auto_flag() {
        let http_env: HashMap<&str, &str> =
            HashMap::from([(MEMORY_PROXY_UPSTREAM_URL_ENV, "http://memory.internal/mcp")]);
        assert!(matches!(
            MemoryProxyConfig::from_get(|k| http_env.get(k).map(|v| (*v).to_owned())),
            Err(MemoryProxyError::Config(_))
        ));

        let bad_auto: HashMap<&str, &str> = HashMap::from([
            (
                MEMORY_PROXY_UPSTREAM_URL_ENV,
                "https://memory-sandbox.apps.int.kauki.xyz",
            ),
            (ACP_MEMORY_AUTO_ENV, "maybe"),
        ]);
        assert!(matches!(
            MemoryProxyConfig::from_get(|k| bad_auto.get(k).map(|v| (*v).to_owned())),
            Err(MemoryProxyError::Config(_))
        ));
    }

    #[test]
    fn config_should_accept_valid_https_and_auto_flag() -> anyhow::Result<()> {
        let env: HashMap<&str, &str> = HashMap::from([
            (
                MEMORY_PROXY_UPSTREAM_URL_ENV,
                "https://memory-sandbox.apps.int.kauki.xyz",
            ),
            (MEMORY_TOKEN_FILE_ENV, "/run/sandy/memory-token"),
            (ACP_MEMORY_AUTO_ENV, "true"),
            (ALLOW_LEGACY_HOST_SECRETS_ENV, "1"),
        ]);
        let cfg = MemoryProxyConfig::from_get(|k| env.get(k).map(|v| (*v).to_owned()))?
            .ok_or_else(|| anyhow::anyhow!("expected Some(config)"))?;
        assert_eq!(cfg.upstream_url, "https://memory-sandbox.apps.int.kauki.xyz");
        assert_eq!(cfg.token_file, Some(PathBuf::from("/run/sandy/memory-token")));
        assert!(cfg.auto_enable);
        Ok(())
    }

    #[test]
    fn legacy_host_secrets_should_be_refused_when_allow_legacy_flag_is_unset() {
        let env: HashMap<&str, &str> = HashMap::from([
            (
                MEMORY_PROXY_UPSTREAM_URL_ENV,
                "https://memory-sandbox.apps.int.kauki.xyz",
            ),
            (MEMORY_TOKEN_FILE_ENV, "/run/sandy/memory-token"),
        ]);
        let res = MemoryProxyConfig::from_get(|k| env.get(k).map(|v| (*v).to_owned()));
        assert!(
            matches!(res, Err(MemoryProxyError::Config(ref msg)) if msg.contains(ALLOW_LEGACY_HOST_SECRETS_ENV)),
            "expected refusal of legacy host secrets without flag, got: {res:?}"
        );
    }

    #[tokio::test]
    async fn proxy_should_strip_guest_auth_inject_host_bearer_reload_rotated_token_and_cleanup_on_drop()
    -> anyhow::Result<()> {
        // Start a mock upstream HTTP server handling 2 sequential requests and echoing Authorization.
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut conn, _)) = upstream.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let auth_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("NONE");
                let body = format!("GOT:{auth_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = conn.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempfile::Builder::new().prefix("sandy-mem-proxy-test-").tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let token_path = dir.path().join("MEMORY_TOKEN");
        std::fs::write(&token_path, "host-secret-token-v1\n")?;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
        let sock_path = dir.path().join("memory.sock");

        let guard = MemoryProxyGuard::start_insecure_for_test(
            &Handle::current(),
            sock_path.clone(),
            None,
            &format!("http://{upstream_addr}"),
            token_path.clone(),
        )?;

        let send_once = |sock: PathBuf| async move {
            let mut client = tokio::net::UnixStream::connect(&sock).await?;
            client
                .write_all(
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nAuthorization: Bearer guest-spoofed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            Ok::<_, anyhow::Error>(String::from_utf8_lossy(&resp).into_owned())
        };

        let resp1 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp1.contains("200 OK"), "unexpected response 1: {resp1}");
        assert!(
            resp1.contains("Bearer host-secret-token-v1"),
            "missing v1 token: {resp1}"
        );
        assert!(!resp1.contains("guest-spoofed"), "guest auth leaked: {resp1}");

        // Atomically rotate the host token file (new inode + new content).
        let rotated_tmp = dir.path().join("MEMORY_TOKEN.tmp");
        std::fs::write(&rotated_tmp, "host-secret-token-v2-rotated\n")?;
        std::fs::set_permissions(&rotated_tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&rotated_tmp, &token_path)?;

        let resp2 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp2.contains("200 OK"), "unexpected response 2: {resp2}");
        assert!(
            resp2.contains("Bearer host-secret-token-v2-rotated"),
            "rotated v2 token not picked up: {resp2}"
        );
        assert!(
            !resp2.contains("host-secret-token-v1"),
            "stale v1 token served: {resp2}"
        );

        drop(guard);
        assert!(!sock_path.exists(), "memory.sock must be unlinked on Drop");
        let _ = server_task.await;
        Ok(())
    }

    #[derive(Clone)]
    struct MockMemoryBroker {
        mint_calls: Arc<RwLock<Vec<sandy_broker_client::LeaseRequest>>>,
        release_calls: Arc<RwLock<Vec<String>>>,
        revalidate_result: Arc<RwLock<Result<sandy_broker_client::Revalidation, u16>>>,
        lease_expiries: Arc<RwLock<HashMap<String, std::time::SystemTime>>>,
    }

    impl MockMemoryBroker {
        fn new() -> Self {
            Self {
                mint_calls: Arc::new(RwLock::new(Vec::new())),
                release_calls: Arc::new(RwLock::new(Vec::new())),
                revalidate_result: Arc::new(RwLock::new(Ok(sandy_broker_client::Revalidation::Active {
                    expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                }))),
                lease_expiries: Arc::new(RwLock::new(HashMap::new())),
            }
        }
    }

    impl sandy_egress_proxy::credential::LeaseBroker for MockMemoryBroker {
        fn mint(
            &self,
            req: &sandy_broker_client::LeaseRequest,
        ) -> impl std::future::Future<Output = Result<sandy_broker_client::Lease, sandy_broker_client::BrokerError>> + Send
        {
            self.mint_calls.write().unwrap().push(req.clone());
            let (lease_id, token_val) = if req.supersedes.as_deref() == Some("lease-mem-1") {
                ("lease-mem-2".to_owned(), "jwt-token-v2".to_owned())
            } else {
                ("lease-mem-1".to_owned(), "jwt-token-v1".to_owned())
            };
            let ttl = req.ttl_secs.unwrap_or(3600);
            let expires_at = std::time::SystemTime::now() + std::time::Duration::from_secs(ttl);
            self.lease_expiries
                .write()
                .unwrap()
                .insert(lease_id.clone(), expires_at);
            let lease = sandy_broker_client::Lease {
                lease_id,
                token: Some(zeroize::Zeroizing::new(token_val)),
                expires_at,
                route: None,
            };
            async move { Ok(lease) }
        }

        fn revalidate(
            &self,
            lease_id: &str,
        ) -> impl std::future::Future<
            Output = Result<sandy_broker_client::Revalidation, sandy_broker_client::BrokerError>,
        > + Send {
            let res = *self.revalidate_result.read().unwrap();
            let stored_exp = self.lease_expiries.read().unwrap().get(lease_id).copied();
            async move {
                match res {
                    Ok(rev) => {
                        let expires_at = stored_exp.unwrap_or(match rev {
                            sandy_broker_client::Revalidation::Active { expires_at } => expires_at,
                            other => return Ok(other),
                        });
                        Ok(sandy_broker_client::Revalidation::Active { expires_at })
                    }
                    Err(status) => Err(sandy_broker_client::BrokerError::Status { status }),
                }
            }
        }

        fn release(
            &self,
            lease_id: &str,
        ) -> impl std::future::Future<Output = Result<(), sandy_broker_client::BrokerError>> + Send {
            self.release_calls.write().unwrap().push(lease_id.to_owned());
            async move { Ok(()) }
        }
    }

    #[tokio::test]
    async fn memory_proxy_guard_should_mint_supersede_and_release_with_zero_disk_files_when_broker_driven()
    -> anyhow::Result<()> {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut conn, _)) = upstream.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let auth_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("NONE");
                let body = format!("GOT:{auth_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = conn.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempfile::Builder::new()
            .prefix("sandy-mem-proxy-zero-disk-")
            .tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock_path = dir.path().join("memory.sock");

        let broker = MockMemoryBroker::new();
        let broker_source = BrokerMemoryTokenSource::mint_and_start(
            broker.clone(),
            "memory-sandbox.apps.int.kauki.xyz",
            &[sandy_executor_proto::MemoryBankMount {
                bank: "org-shared".into(),
                mode: "ro".into(),
            }],
            "org-shared:ro",
            Some("run-123".into()),
            None,
            Some(3600),
        )
        .await?;

        assert_eq!(broker.mint_calls.read().unwrap().len(), 1);

        let guard = MemoryProxyGuard::start_insecure_with_token_source_for_test(
            &Handle::current(),
            sock_path.clone(),
            None,
            &format!("http://{upstream_addr}"),
            broker_source.token_source(),
        )?;

        let send_once = |sock: PathBuf| async move {
            let mut client = tokio::net::UnixStream::connect(&sock).await?;
            client
                .write_all(
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nAuthorization: Bearer guest-spoofed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            Ok::<_, anyhow::Error>(String::from_utf8_lossy(&resp).into_owned())
        };

        let resp1 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp1.contains("200 OK"), "unexpected response 1: {resp1}");
        assert!(resp1.contains("Bearer jwt-token-v1"), "missing v1 token: {resp1}");
        assert!(!resp1.contains("guest-spoofed"), "guest auth leaked: {resp1}");

        // Supersede with token v2
        broker_source.supersede(
            zeroize::Zeroizing::new("jwt-token-v2-superseded".to_owned()),
            "lease-mem-2".to_owned(),
        );

        let resp2 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp2.contains("200 OK"), "unexpected response 2: {resp2}");
        assert!(
            resp2.contains("Bearer jwt-token-v2-superseded"),
            "missing superseded token: {resp2}"
        );

        // Verify zero files other than memory.sock exist in dir
        let dir_entries: Vec<_> = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(dir_entries, vec!["memory.sock"]);

        // Teardown releases lease
        broker_source.shutdown().await?;
        assert_eq!(*broker.release_calls.read().unwrap(), vec!["lease-mem-2".to_owned()]);

        drop(guard);
        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn memory_proxy_guard_should_clear_token_and_return_503_when_revalidation_is_denied() -> anyhow::Result<()> {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let server_task = tokio::spawn(async move {
            let Ok((mut conn, _)) = upstream.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let auth_line = req_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("NONE");
            let body = format!("GOT:{auth_line}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = conn.write_all(resp.as_bytes()).await;
        });

        let dir = tempfile::Builder::new().prefix("sandy-mem-proxy-revoked-").tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock_path = dir.path().join("memory.sock");

        let broker = MockMemoryBroker::new();
        let broker_source = BrokerMemoryTokenSource::mint_and_start_with_interval(
            broker.clone(),
            "memory-sandbox.apps.int.kauki.xyz",
            &[sandy_executor_proto::MemoryBankMount {
                bank: "org-shared".into(),
                mode: "ro".into(),
            }],
            "org-shared:ro",
            Some("run-123".into()),
            None,
            Some(3600),
            tokio::time::Duration::from_millis(20),
        )
        .await?;

        let guard = MemoryProxyGuard::start_insecure_with_token_source_for_test(
            &Handle::current(),
            sock_path.clone(),
            None,
            &format!("http://{upstream_addr}"),
            broker_source.token_source(),
        )?;

        let send_once = |sock: PathBuf| async move {
            let mut client = tokio::net::UnixStream::connect(&sock).await?;
            client
                .write_all(
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nAuthorization: Bearer guest-spoofed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            Ok::<_, anyhow::Error>(String::from_utf8_lossy(&resp).into_owned())
        };

        let resp1 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp1.contains("200 OK"), "unexpected response 1: {resp1}");

        // Now set revalidation to return 403 Forbidden
        *broker.revalidate_result.write().unwrap() = Err(403);

        // Wait for revalidation tick to observe the 403 and clear the token
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        let resp2 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(
            resp2.contains("503 Service Unavailable"),
            "expected 503 after revalidation revocation, got: {resp2}"
        );

        let _ = broker_source.shutdown().await;
        drop(guard);
        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn broker_memory_token_source_drop_without_shutdown_should_release_lease() -> anyhow::Result<()> {
        let broker = MockMemoryBroker::new();
        let source = BrokerMemoryTokenSource::mint_and_start(
            broker.clone(),
            "memory-sandbox.apps.int.kauki.xyz",
            &[sandy_executor_proto::MemoryBankMount {
                bank: "org-shared".into(),
                mode: "ro".into(),
            }],
            "org-shared:ro",
            Some("run-123".into()),
            None,
            Some(3600),
        )
        .await?;

        assert_eq!(broker.mint_calls.read().unwrap().len(), 1);
        assert!(broker.release_calls.read().unwrap().is_empty());

        // Drop the source without calling .shutdown().await
        drop(source);

        // Give the background task a moment to observe the shutdown/drop and release the lease
        for _ in 0..50 {
            if !broker.release_calls.read().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        }

        assert_eq!(*broker.release_calls.read().unwrap(), vec!["lease-mem-1".to_owned()]);
        Ok(())
    }

    #[tokio::test]
    async fn memory_proxy_guard_should_auto_supersede_across_tick_without_disk_files() -> anyhow::Result<()> {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut conn, _)) = upstream.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let auth_line = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .unwrap_or("NONE");
                let body = format!("GOT:{auth_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = conn.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempfile::Builder::new()
            .prefix("sandy-mem-proxy-auto-supersede-")
            .tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock_path = dir.path().join("memory.sock");

        let broker = MockMemoryBroker::new();
        let broker_source = BrokerMemoryTokenSource::mint_and_start_with_interval(
            broker.clone(),
            "memory-sandbox.apps.int.kauki.xyz",
            &[sandy_executor_proto::MemoryBankMount {
                bank: "org-shared".into(),
                mode: "ro".into(),
            }],
            "org-shared:ro",
            Some("run-123".into()),
            None,
            Some(2),
            tokio::time::Duration::from_millis(150),
        )
        .await?;

        assert_eq!(broker.mint_calls.read().unwrap().len(), 1);

        let guard = MemoryProxyGuard::start_insecure_with_token_source_for_test(
            &Handle::current(),
            sock_path.clone(),
            None,
            &format!("http://{upstream_addr}"),
            broker_source.token_source(),
        )?;

        let send_once = |sock: PathBuf| async move {
            let mut client = tokio::net::UnixStream::connect(&sock).await?;
            client
                .write_all(
                    b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nAuthorization: Bearer guest-spoofed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await?;
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await?;
            Ok::<_, anyhow::Error>(String::from_utf8_lossy(&resp).into_owned())
        };

        let resp1 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp1.contains("200 OK"), "unexpected response 1: {resp1}");
        assert!(resp1.contains("Bearer jwt-token-v1"), "missing v1 token: {resp1}");
        assert!(!resp1.contains("guest-spoofed"), "guest auth leaked: {resp1}");

        // Wait across automatic supersede tick (NO manual .supersede() call!)
        let mut superseded = false;
        for _ in 0..30 {
            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
            if broker.mint_calls.read().unwrap().len() >= 2 {
                superseded = true;
                break;
            }
        }
        assert!(superseded, "expected automatic supersede to trigger");
        assert_eq!(
            broker.mint_calls.read().unwrap()[1].supersedes.as_deref(),
            Some("lease-mem-1")
        );

        let resp2 = send_once(guard.socket_path().to_path_buf()).await?;
        assert!(resp2.contains("200 OK"), "unexpected response 2: {resp2}");
        assert!(
            resp2.contains("Bearer jwt-token-v2"),
            "missing superseded token: {resp2}"
        );

        let dir_entries: Vec<_> = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(dir_entries, vec!["memory.sock"]);

        broker_source.shutdown().await?;
        assert_eq!(*broker.release_calls.read().unwrap(), vec!["lease-mem-2".to_owned()]);

        drop(guard);
        let _ = server_task.await;
        Ok(())
    }
}
