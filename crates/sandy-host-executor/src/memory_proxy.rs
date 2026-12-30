//! Host-side Unix-domain-socket HTTP/1.1 -> HTTPS reverse proxy for Memory Seam v2 (`vsock:5005`).
//!
//! Keeps the Memory Seam v2 bearer token strictly on the host (INV-1) while allowing NIC-less
//! microVM guests to reach `https://memory-sandbox.apps.int.kauki.xyz/mcp` over `127.0.0.1:5005`
//! -> `sandy-agent memory-relay` -> `vsock:5005` -> `MemoryRelayGuard` -> per-job `memory.sock`
//! -> this proxy -> verified HTTPS upstream with `Authorization: Bearer <token>` injected on the host.

use std::path::{Path, PathBuf};

use thiserror::Error;
use tokio::runtime::Handle;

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
    /// Reading the host bearer token file failed.
    #[error("reading host memory token file {path}: {source}")]
    TokenRead {
        /// Host token file path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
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
    pub fn from_get(_get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, MemoryProxyError> {
        Err(MemoryProxyError::Config("not implemented".to_owned()))
    }
}

/// Running host-side UDS reverse proxy; shuts down and unlinks its socket on [`Drop`].
pub struct MemoryProxyGuard {
    socket_path: PathBuf,
}

impl MemoryProxyGuard {
    /// Start a verified-HTTPS memory proxy bound to `socket_path` (inside a validated `0700` dir).
    ///
    /// # Errors
    /// Fails closed on non-HTTPS upstream URLs, unsafe socket parent dirs, or unreadable token files.
    pub fn start(
        _rt: &Handle,
        _socket_path: PathBuf,
        _upstream_url: &str,
        _token_path: PathBuf,
    ) -> Result<Self, MemoryProxyError> {
        Err(MemoryProxyError::Config("not implemented".to_owned()))
    }

    /// Path of the bound Unix domain socket to pass to `with_memory_socket`.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(test)]
mod memory_proxy_tests {
    use super::*;

    use std::collections::HashMap;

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
}
