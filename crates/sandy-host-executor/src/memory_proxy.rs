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
use sandy_egress_proxy::{LlmAuthHeader, LlmProxy, LlmRouteConfig};
use thiserror::Error;
use tokio::{net::UnixListener, runtime::Handle, sync::watch, task::JoinHandle};
use url::Url;

/// Environment variable specifying the verified HTTPS Memory Seam v2 MCP endpoint on the host.
pub const MEMORY_PROXY_UPSTREAM_URL_ENV: &str = "SANDY_MEMORY_PROXY_UPSTREAM_URL";

/// Environment variable pointing to a host-side `0600` bearer token file (fallback when no per-run
/// `MemoryTokenBracket` minted token is attached).
pub const MEMORY_TOKEN_FILE_ENV: &str = "SANDY_MEMORY_TOKEN_FILE";

/// Environment variable enabling automatic per-job host memory proxy pairing (`1|true|yes`).
pub const ACP_MEMORY_AUTO_ENV: &str = "SANDY_ACP_MEMORY_AUTO";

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

struct LiveMemoryProxy {
    mcp_upstream: String,
    token_path: PathBuf,
    allow_insecure_test: bool,
    cached: RwLock<(FileStamp, Arc<LlmProxy>)>,
}

impl LiveMemoryProxy {
    fn new(mcp_upstream: String, token_path: PathBuf, allow_insecure_test: bool) -> Result<Self, MemoryProxyError> {
        let stamp = read_file_stamp(&token_path)?;
        let proxy = Arc::new(build_llm_proxy(&mcp_upstream, &token_path, allow_insecure_test)?);
        Ok(Self {
            mcp_upstream,
            token_path,
            allow_insecure_test,
            cached: RwLock::new((stamp, proxy)),
        })
    }

    fn current(&self) -> Result<Arc<LlmProxy>, MemoryProxyError> {
        let stamp = read_file_stamp(&self.token_path)?;
        {
            let guard = self.cached.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.0 == stamp {
                return Ok(Arc::clone(&guard.1));
            }
        }
        let fresh = Arc::new(build_llm_proxy(
            &self.mcp_upstream,
            &self.token_path,
            self.allow_insecure_test,
        )?);
        let mut guard = self.cached.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = (stamp, Arc::clone(&fresh));
        Ok(fresh)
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
        token_path: PathBuf,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_inner(rt, socket_path, owned_dir, upstream_url, token_path, false)
    }

    #[cfg(test)]
    fn start_insecure_for_test(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_path: PathBuf,
    ) -> Result<Self, MemoryProxyError> {
        Self::start_inner(rt, socket_path, owned_dir, upstream_url, token_path, true)
    }

    fn start_inner(
        rt: &Handle,
        socket_path: PathBuf,
        owned_dir: Option<tempfile::TempDir>,
        upstream_url: &str,
        token_path: PathBuf,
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

        let live = Arc::new(LiveMemoryProxy::new(mcp_upstream, token_path, allow_insecure_test)?);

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
        ]);
        let cfg = MemoryProxyConfig::from_get(|k| env.get(k).map(|v| (*v).to_owned()))?
            .ok_or_else(|| anyhow::anyhow!("expected Some(config)"))?;
        assert_eq!(cfg.upstream_url, "https://memory-sandbox.apps.int.kauki.xyz");
        assert_eq!(cfg.token_file, Some(PathBuf::from("/run/sandy/memory-token")));
        assert!(cfg.auto_enable);
        Ok(())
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
}
