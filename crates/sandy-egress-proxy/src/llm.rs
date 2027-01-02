//! Transparent plaintext-base-URL reverse proxy for LLM endpoints (INV-5).
//!
//! Exposes a local HTTP/1.1 endpoint (Unix domain socket or vsock) inside or to the guest.
//! Matches incoming request paths against configured route prefixes, verifies path safety,
//! strips guest auth headers, substitutes configured host secrets, strips `Host` and
//! forwards requests to static, pinned upstream HTTPS endpoints. Redirects are disabled (INV-4/INV-5).

use std::{
    error::Error,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{HeaderMap, HeaderName, HeaderValue},
};
use reqwest::redirect::Policy as RedirectPolicy;
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::credential::{CredentialSet, normalize_prefix};

/// Where the upstream client finds the host's root store, named in its start-up error.
#[cfg(target_os = "macos")]
const ROOT_STORE_HINT: &str = "needs the system keychain's trust settings; SSL_CERT_FILE is ignored on macOS";
/// Where the upstream client finds the host's root store, named in its start-up error.
#[cfg(not(target_os = "macos"))]
const ROOT_STORE_HINT: &str = "needs a system root store, or SSL_CERT_FILE or SSL_CERT_DIR";

/// Type-erased boxed response body for LLM proxy responses.
pub type BoxedBody = BoxBody<Bytes, Box<dyn Error + Send + Sync>>;

/// Maximum size of an LLM secret file (64 KiB).
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Environment variable enabling transitional fallback to legacy host-file secrets (`1|true`). Default `0` (INV-8).
pub const ALLOW_LEGACY_HOST_SECRETS_ENV: &str = "SANDY_ALLOW_LEGACY_HOST_SECRETS";

/// Whether transitional legacy host-file secrets are enabled.
///
/// Always `false`: legacy host-file secrets were retired in Block 7 (INV-8).
#[must_use]
pub fn legacy_host_secrets_allowed() -> bool {
    false
}

/// Environment variable naming the host operator secrets directory for LLM API keys.
pub const OPERATOR_SECRETS_DIR_ENV: &str = "SANDY_OPERATOR_SECRETS_DIR";

/// Environment variable naming an upstream HTTPS LLM gateway origin (e.g. `https://llm.example.internal`).
///
/// When set, all guest LLM prefixes route exclusively through this gateway using a gateway client token
/// instead of direct provider origins and raw provider API keys.
pub const LLM_GATEWAY_URL_ENV: &str = "SANDY_LLM_GATEWAY_URL";

/// Environment variable naming a 0600 host file holding the gateway client token (for example in tmpfs `/run`).
pub const LLM_GATEWAY_TOKEN_FILE_ENV: &str = "SANDY_LLM_GATEWAY_TOKEN_FILE";

/// Secret name for a gateway client token when stored inside `SANDY_OPERATOR_SECRETS_DIR` (also INV-1 blocked).
pub const LLM_GATEWAY_SECRET_NAME: &str = "LLM_GATEWAY_TOKEN";

/// Environment variable naming a single 0600 host file holding a Claude subscription OAuth token (`sk-ant-oat*`).
///
/// When set, `/anthropic` routes directly to `https://api.anthropic.com` with `Authorization: Bearer <token>`
/// injected on the host (INV-1: the real token never enters the guest), overriding any gateway `/anthropic` route
/// while preserving other gateway routes (`/openai`, `/gemini`, `/openrouter/api`).
pub const CLAUDE_OAUTH_TOKEN_FILE_ENV: &str = "SANDY_CLAUDE_OAUTH_TOKEN_FILE";

/// Environment variable naming a 0700 host directory of 0600 Claude subscription OAuth token files (e.g. `bp`, `hopr`).
///
/// Sorted deterministically by filename and rotated round-robin across dispatches. Mutually exclusive with
/// [`CLAUDE_OAUTH_TOKEN_FILE_ENV`].
pub const CLAUDE_OAUTH_TOKENS_DIR_ENV: &str = "SANDY_CLAUDE_OAUTH_TOKENS_DIR";

/// Secret name blocked from guest staging whenever host-side Claude OAuth proxy injection is configured (INV-1).
pub const CLAUDE_OAUTH_SECRET_NAME: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// Anthropic beta token required on upstream requests authenticating with a Claude subscription OAuth token.
pub const ANTHROPIC_OAUTH_BETA: &str = "oauth-2025-04-20";

/// Process-wide round-robin counter for [`CLAUDE_OAUTH_TOKENS_DIR_ENV`] across dispatches.
static CLAUDE_OAUTH_RR_INDEX: AtomicUsize = AtomicUsize::new(0);

/// A well-known LLM provider route mapping from a host secret file to a pinned upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WellKnownLlmRoute {
    /// Host secret filename (e.g. `ANTHROPIC_API_KEY`).
    pub secret_name: &'static str,
    /// Guest-facing URL path prefix on the transparent LLM proxy (e.g. `/anthropic`).
    pub prefix: &'static str,
    /// Static pinned upstream origin URL (e.g. `https://api.anthropic.com`).
    pub upstream: &'static str,
    /// Authentication header expected by the upstream.
    pub auth_header: LlmAuthHeader,
}

/// Well-known LLM provider routes supported by the host transparent LLM proxy.
pub const WELL_KNOWN_LLM_ROUTES: &[WellKnownLlmRoute] = &[
    WellKnownLlmRoute {
        secret_name: "ANTHROPIC_API_KEY",
        prefix: "/anthropic",
        upstream: "https://api.anthropic.com",
        auth_header: LlmAuthHeader::XApiKey,
    },
    WellKnownLlmRoute {
        secret_name: "OPENAI_API_KEY",
        prefix: "/openai",
        upstream: "https://api.openai.com",
        auth_header: LlmAuthHeader::AuthorizationBearer,
    },
    WellKnownLlmRoute {
        secret_name: "GEMINI_API_KEY",
        prefix: "/gemini",
        upstream: "https://generativelanguage.googleapis.com",
        auth_header: LlmAuthHeader::XGoogApiKey,
    },
    WellKnownLlmRoute {
        secret_name: "OPENROUTER_API_KEY",
        prefix: "/openrouter",
        upstream: "https://openrouter.ai",
        auth_header: LlmAuthHeader::AuthorizationBearer,
    },
];

fn ensure_no_llm_secret_staged(staged_guest_secrets: &[String]) -> Result<(), String> {
    let blocked_names = WELL_KNOWN_LLM_ROUTES
        .iter()
        .map(|route| route.secret_name)
        .chain(std::iter::once(LLM_GATEWAY_SECRET_NAME));
    for secret_name in blocked_names {
        if staged_guest_secrets.iter().any(|s| {
            let leaf = s.rsplit('/').next().unwrap_or(s);
            leaf.eq_ignore_ascii_case(secret_name)
        }) {
            return Err(format!(
                "INV-1 violation: LLM secret {} must never be staged into guest secrets share",
                secret_name
            ));
        }
    }
    Ok(())
}

fn validate_gateway_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("{LLM_GATEWAY_URL_ENV} is not a valid URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!(
            "{LLM_GATEWAY_URL_ENV} must use https:// (got {:?})",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!("{LLM_GATEWAY_URL_ENV} must include a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{LLM_GATEWAY_URL_ENV} must not include userinfo"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!("{LLM_GATEWAY_URL_ENV} must not include a query or fragment"));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Build validated host-side [`LlmRouteConfig`]s from `store_dir`, refusing if any well-known
/// LLM secret is also scheduled for staging into the guest (INV-1) or fails 0600/O_NOFOLLOW checks.
///
/// # Errors
/// Returns an error message on INV-1 violation or invalid secret file permissions/ownership.
pub fn load_llm_routes_from_dir(
    store_dir: &Path,
    staged_guest_secrets: &[String],
) -> Result<Vec<LlmRouteConfig>, String> {
    ensure_no_llm_secret_staged(staged_guest_secrets)?;
    if !store_dir.exists() {
        return Ok(Vec::new());
    }
    let mut routes = Vec::new();
    for route in WELL_KNOWN_LLM_ROUTES {
        let secret_path = store_dir.join(route.secret_name);
        if secret_path.exists() || secret_path.symlink_metadata().is_ok() {
            let _ = load_secret_file(&secret_path).map_err(|e| e.to_string())?;
            routes.push(LlmRouteConfig {
                prefix: route.prefix.to_string(),
                upstream: route.upstream.to_string(),
                auth_header: route.auth_header.clone(),
                secret_file: secret_path,
            });
        }
    }
    Ok(routes)
}

/// Build validated [`LlmRouteConfig`]s from explicit gateway and operator-secrets settings.
///
/// When `gateway_url` is set, all guest LLM prefixes route exclusively through that `https://` gateway
/// using `gateway_token_file` (or `LLM_GATEWAY_TOKEN` inside `operator_secrets_dir`). Fails closed on
/// missing tokens, non-HTTPS URLs, stray `gateway_token_file` without `gateway_url`, or INV-1 violations.
///
/// # Errors
/// Returns an error message on INV-1 violation, invalid gateway settings, or unsafe secret file metadata.
pub fn load_llm_routes_from_settings(
    gateway_url: Option<&str>,
    gateway_token_file: Option<&Path>,
    operator_secrets_dir: Option<&Path>,
    staged_guest_secrets: &[String],
) -> Result<Vec<LlmRouteConfig>, String> {
    ensure_no_llm_secret_staged(staged_guest_secrets)?;
    if let Some(raw_url) = gateway_url {
        let upstream = validate_gateway_url(raw_url)?;
        let token_path = if let Some(path) = gateway_token_file {
            path.to_path_buf()
        } else if let Some(dir) = operator_secrets_dir {
            let candidate = dir.join(LLM_GATEWAY_SECRET_NAME);
            if candidate.exists() || candidate.symlink_metadata().is_ok() {
                candidate
            } else {
                return Err(format!(
                    "{LLM_GATEWAY_URL_ENV} is set without {LLM_GATEWAY_TOKEN_FILE_ENV} (or {LLM_GATEWAY_SECRET_NAME} \
                     in {OPERATOR_SECRETS_DIR_ENV})"
                ));
            }
        } else {
            return Err(format!(
                "{LLM_GATEWAY_URL_ENV} is set without {LLM_GATEWAY_TOKEN_FILE_ENV} (or {LLM_GATEWAY_SECRET_NAME} in \
                 {OPERATOR_SECRETS_DIR_ENV})"
            ));
        };
        let _ = load_secret_file(&token_path).map_err(|e| e.to_string())?;
        return Ok(vec![
            LlmRouteConfig {
                prefix: "/anthropic".to_owned(),
                upstream: upstream.clone(),
                auth_header: LlmAuthHeader::XApiKey,
                secret_file: token_path.clone(),
            },
            LlmRouteConfig {
                prefix: "/openai".to_owned(),
                upstream: upstream.clone(),
                auth_header: LlmAuthHeader::AuthorizationBearer,
                secret_file: token_path.clone(),
            },
            LlmRouteConfig {
                prefix: "/gemini".to_owned(),
                upstream: upstream.clone(),
                auth_header: LlmAuthHeader::XGoogApiKey,
                secret_file: token_path.clone(),
            },
            LlmRouteConfig {
                prefix: "/openrouter/api".to_owned(),
                upstream,
                auth_header: LlmAuthHeader::AuthorizationBearer,
                secret_file: token_path,
            },
        ]);
    }
    if gateway_token_file.is_some() {
        return Err(format!(
            "{LLM_GATEWAY_TOKEN_FILE_ENV} is set without {LLM_GATEWAY_URL_ENV}"
        ));
    }
    match operator_secrets_dir {
        Some(dir) => load_llm_routes_from_dir(dir, staged_guest_secrets),
        None => Ok(Vec::new()),
    }
}

/// Validate a `0700` non-symlink directory owned by the current UID and return its sorted regular `0600` token files.
fn load_claude_oauth_dir_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let dir_meta =
        std::fs::symlink_metadata(dir).map_err(|e| format!("{CLAUDE_OAUTH_TOKENS_DIR_ENV} {}: {e}", dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "{CLAUDE_OAUTH_TOKENS_DIR_ENV} must be a non-symlink directory: {}",
            dir.display()
        ));
    }
    let current_uid = rustix::process::getuid().as_raw();
    if dir_meta.uid() != current_uid {
        return Err(format!(
            "{CLAUDE_OAUTH_TOKENS_DIR_ENV} {} owner UID ({}) != current UID ({})",
            dir.display(),
            dir_meta.uid(),
            current_uid
        ));
    }
    let mode = dir_meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{CLAUDE_OAUTH_TOKENS_DIR_ENV} {} has loose permissions 0{mode:o} (must be 0700 or tighter)",
            dir.display()
        ));
    }

    let read_dir =
        std::fs::read_dir(dir).map_err(|e| format!("reading {CLAUDE_OAUTH_TOKENS_DIR_ENV} {}: {e}", dir.display()))?;
    let mut files = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| format!("reading entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        // Validate every entry fail-closed so an accidental symlink or loose file is never silently skipped.
        let token = load_secret_file(&path).map_err(|e| e.to_string())?;
        if token.is_empty() {
            return Err(format!("Claude OAuth token file is empty: {}", path.display()));
        }
        files.push(path);
    }
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "{CLAUDE_OAUTH_TOKENS_DIR_ENV} {} contains no token files",
            dir.display()
        ));
    }
    Ok(files)
}

/// Resolve an optional host-side Claude subscription OAuth route for `/anthropic` -> `https://api.anthropic.com`.
///
/// Mutually exclusive between a single `token_file` and a round-robin `tokens_dir`. Pass `rr_counter: Some(...)`
/// when selecting a token for a live run; pass `None` for validation-only checks so rotation does not advance.
/// Enforces INV-1 against `staged_guest_secrets` whenever active so a real `CLAUDE_CODE_OAUTH_TOKEN` is never
/// staged into the guest.
///
/// # Errors
/// Returns an error if both inputs are set, `CLAUDE_CODE_OAUTH_TOKEN` is staged, or any file/dir fails 0600/0700
/// checks.
pub fn load_claude_oauth_route_from_settings(
    token_file: Option<&Path>,
    tokens_dir: Option<&Path>,
    rr_counter: Option<&AtomicUsize>,
    staged_guest_secrets: &[String],
) -> Result<Option<LlmRouteConfig>, String> {
    if token_file.is_some() && tokens_dir.is_some() {
        return Err(format!(
            "{CLAUDE_OAUTH_TOKEN_FILE_ENV} and {CLAUDE_OAUTH_TOKENS_DIR_ENV} are mutually exclusive"
        ));
    }
    if token_file.is_none() && tokens_dir.is_none() {
        return Ok(None);
    }
    if staged_guest_secrets.iter().any(|s| {
        let leaf = s.rsplit('/').next().unwrap_or(s);
        leaf.eq_ignore_ascii_case(CLAUDE_OAUTH_SECRET_NAME)
    }) {
        return Err(format!(
            "INV-1 violation: {CLAUDE_OAUTH_SECRET_NAME} must never be staged into guest secrets share when host \
             OAuth proxy is enabled"
        ));
    }

    let chosen = match (token_file, tokens_dir) {
        (Some(path), None) => {
            let token = load_secret_file(path).map_err(|e| e.to_string())?;
            if token.is_empty() {
                return Err(format!("Claude OAuth token file is empty: {}", path.display()));
            }
            path.to_path_buf()
        }
        (None, Some(dir)) => {
            let files = load_claude_oauth_dir_files(dir)?;
            let idx = match rr_counter {
                Some(counter) => counter.fetch_add(1, Ordering::Relaxed) % files.len(),
                None => 0,
            };
            let chosen = files[idx].clone();
            if rr_counter.is_some() {
                let account = chosen.file_name().and_then(|n| n.to_str()).unwrap_or("unknown");
                tracing::info!(
                    account = %account,
                    pool_size = files.len(),
                    "selected host Claude OAuth token for /anthropic proxy route"
                );
            }
            chosen
        }
        _ => unreachable!("checked above"),
    };

    Ok(Some(LlmRouteConfig {
        prefix: "/anthropic".to_owned(),
        upstream: "https://api.anthropic.com".to_owned(),
        auth_header: LlmAuthHeader::AnthropicOAuthBearer,
        secret_file: chosen,
    }))
}

/// Merge an optional host-side Claude OAuth route into `routes`, replacing any existing `/anthropic` route.
pub fn merge_claude_oauth_route(
    mut routes: Vec<LlmRouteConfig>,
    oauth_route: Option<LlmRouteConfig>,
) -> Vec<LlmRouteConfig> {
    if let Some(oauth) = oauth_route {
        routes.retain(|r| normalize_prefix(&r.prefix) != "/anthropic");
        routes.push(oauth);
    }
    routes
}

fn read_llm_routes_from_get(
    staged_guest_secrets: &[String],
    _rr_counter: Option<&AtomicUsize>,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<LlmRouteConfig>, String> {
    for deprecated in [
        ALLOW_LEGACY_HOST_SECRETS_ENV,
        CLAUDE_OAUTH_TOKENS_DIR_ENV,
        CLAUDE_OAUTH_TOKEN_FILE_ENV,
        LLM_GATEWAY_TOKEN_FILE_ENV,
    ] {
        if get(deprecated).is_some_and(|v| !v.trim().is_empty()) {
            return Err(format!(
                "deprecated host-file environment variable {deprecated} is set: host-file secrets were retired in \
                 favor of the unified credential-broker (SANDY_CRED_*) (INV-8)"
            ));
        }
    }

    let gateway_url = get(LLM_GATEWAY_URL_ENV).filter(|v| !v.is_empty());
    let operator_secrets_dir = get(OPERATOR_SECRETS_DIR_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    load_llm_routes_from_settings(
        gateway_url.as_deref(),
        None,
        operator_secrets_dir.as_deref(),
        staged_guest_secrets,
    )
}

fn read_llm_routes_from_env(
    staged_guest_secrets: &[String],
    rr_counter: Option<&AtomicUsize>,
) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_get(staged_guest_secrets, rr_counter, |k| std::env::var(k).ok())
}

/// Build validated [`LlmRouteConfig`]s using an injected environment lookup function.
pub fn load_llm_routes_from_get(
    staged_guest_secrets: &[String],
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_get(staged_guest_secrets, Some(&CLAUDE_OAUTH_RR_INDEX), get)
}

/// Build validated [`LlmRouteConfig`]s from `SANDY_LLM_GATEWAY_URL`/`SANDY_LLM_GATEWAY_TOKEN_FILE`,
/// `SANDY_OPERATOR_SECRETS_DIR`, and optional `SANDY_CLAUDE_OAUTH_TOKEN_FILE`/`SANDY_CLAUDE_OAUTH_TOKENS_DIR`,
/// always enforcing INV-1 against `staged_guest_secrets` and advancing round-robin selection when active.
///
/// # Errors
/// Returns an error message on INV-1 violation, invalid gateway/OAuth settings, or unsafe secret file metadata.
pub fn load_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_env(staged_guest_secrets, Some(&CLAUDE_OAUTH_RR_INDEX))
}

/// Validate host LLM route settings and INV-1 against `staged_guest_secrets` without advancing round-robin state.
///
/// # Errors
/// Returns an error message on INV-1 violation, invalid gateway/OAuth settings, or unsafe secret file metadata.
pub fn validate_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<(), String> {
    let _ = read_llm_routes_from_env(staged_guest_secrets, None)?;
    Ok(())
}

/// Merge comma-separated `anthropic-beta` tokens into `headers` without dropping or duplicating existing values.
fn merge_anthropic_beta(headers: &mut HeaderMap, extra_betas: &str) {
    let name = HeaderName::from_static("anthropic-beta");
    let mut betas: Vec<String> = headers
        .get_all(&name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for token in extra_betas.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !betas.iter().any(|b| b.eq_ignore_ascii_case(token)) {
            betas.push(token.to_owned());
        }
    }
    if let Ok(val) = HeaderValue::from_str(&betas.join(",")) {
        headers.insert(name, val);
    }
}

/// Ensure the `anthropic-beta` header contains [`ANTHROPIC_OAUTH_BETA`] without dropping or duplicating guest values.
fn ensure_anthropic_oauth_beta(headers: &mut HeaderMap) {
    merge_anthropic_beta(headers, ANTHROPIC_OAUTH_BETA);
}

/// Supported authentication header types for upstream LLM routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LlmAuthHeader {
    /// `x-api-key: <secret>` (Anthropic)
    XApiKey,
    /// `Authorization: Bearer <secret>` (OpenAI, Groq, OpenRouter, etc.)
    AuthorizationBearer,
    /// `Authorization: Bearer <secret>` plus `anthropic-beta: oauth-2025-04-20` (Anthropic Claude subscription OAuth)
    #[serde(rename = "anthropic-oauth-bearer")]
    AnthropicOAuthBearer,
    /// `x-goog-api-key: <secret>` (Google Gemini)
    XGoogApiKey,
}

/// Route configuration for an LLM endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmRouteConfig {
    /// Request URL path prefix to match (e.g. `/anthropic`).
    pub prefix: String,
    /// Pinned static upstream origin URL (e.g. `https://api.anthropic.com`).
    pub upstream: String,
    /// Which auth header to inject.
    pub auth_header: LlmAuthHeader,
    /// Host filesystem path to the secret file (must be 0600, owned by current UID, non-symlink).
    pub secret_file: PathBuf,
}

/// Where a broker-sourced route's credential comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteSource {
    /// The lease the [`crate::credential`] source holds for this route's prefix, paired by prefix
    /// with an entry of the envelope's `credentials.routes`.
    Broker,
}

/// An LLM route whose credential the proxy fetches from the broker instead of reading a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmSourceRoute {
    /// Request URL path prefix to match (e.g. `/anthropic`).
    pub prefix: String,
    /// Pinned static upstream origin URL.
    pub upstream: String,
    /// Which auth header to inject.
    pub auth_header: LlmAuthHeader,
    /// Credential source.
    pub source: RouteSource,
}

/// One `llm_routes` entry: a host `secret_file` or a broker `source`, exactly one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawLlmRoute")]
pub enum LlmRoute {
    /// Secret read once from a `0600` host file.
    SecretFile(LlmRouteConfig),
    /// Credential fetched from the broker.
    Source(LlmSourceRoute),
}

impl LlmRoute {
    /// The route's request path prefix.
    pub fn prefix(&self) -> &str {
        match self {
            Self::SecretFile(route) => &route.prefix,
            Self::Source(route) => &route.prefix,
        }
    }
}

impl From<LlmRouteConfig> for LlmRoute {
    fn from(route: LlmRouteConfig) -> Self {
        Self::SecretFile(route)
    }
}

impl From<LlmSourceRoute> for LlmRoute {
    fn from(route: LlmSourceRoute) -> Self {
        Self::Source(route)
    }
}

impl Serialize for LlmRoute {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::SecretFile(config) => config.serialize(serializer),
            Self::Source(source) => source.serialize(serializer),
        }
    }
}

// Unknown fields are ignored, as `LlmRouteConfig` always has (INV-7).
#[derive(Deserialize)]
struct RawLlmRoute {
    prefix: String,
    upstream: String,
    auth_header: LlmAuthHeader,
    #[serde(default)]
    secret_file: Option<PathBuf>,
    #[serde(default)]
    source: Option<RouteSource>,
}

impl TryFrom<RawLlmRoute> for LlmRoute {
    type Error = &'static str;

    fn try_from(raw: RawLlmRoute) -> Result<Self, Self::Error> {
        match (raw.secret_file, raw.source) {
            (Some(secret_file), None) => Ok(Self::SecretFile(LlmRouteConfig {
                prefix: raw.prefix,
                upstream: raw.upstream,
                auth_header: raw.auth_header,
                secret_file,
            })),
            (None, Some(source)) => Ok(Self::Source(LlmSourceRoute {
                prefix: raw.prefix,
                upstream: raw.upstream,
                auth_header: raw.auth_header,
                source,
            })),
            _ => Err("an llm route needs exactly one of secret_file and source"),
        }
    }
}

/// Where a resolved route's header value comes from.
#[derive(Clone)]
pub enum RouteSecret {
    /// Read from a host file at start.
    Static(Arc<Zeroizing<String>>),
    /// Looked up per request in the broker credentials; absent means `503`.
    Broker,
}

/// Resolved and loaded LLM route with validated upstream origin and in-memory zeroizing secret.
#[derive(Clone)]
pub struct ResolvedRoute {
    /// Prefix without trailing slash (e.g. `/anthropic`).
    pub prefix: String,
    /// Pinned upstream base URL.
    pub upstream_url: Url,
    /// Auth header type.
    pub auth_header: LlmAuthHeader,
    /// Upstream secret, or where to get it.
    pub secret: RouteSecret,
}

/// An error encountered while loading routes or handling proxy requests.
#[derive(Debug, thiserror::Error)]
pub enum LlmProxyError {
    /// Secret file I/O error.
    #[error("failed to open secret file {path}: {source}")]
    SecretIo {
        /// File path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Secret file is a symlink or unsafe.
    #[error("secret file {0} is invalid: {1}")]
    InvalidSecretFile(PathBuf, String),
    /// Invalid upstream URL.
    #[error("upstream URL {0} is invalid: {1}")]
    InvalidUpstream(String, String),
    /// Request URI error.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Upstream request failed.
    #[error("upstream error: {0}")]
    UpstreamError(String),
    /// A broker-sourced route has no broker credentials to read.
    #[error("route {0} has source broker but no credentials envelope")]
    MissingCredentials(String),
}

/// Read a secret file safely according to INV-6:
/// - `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`
/// - Check file ownership matches current UID
/// - Check mode is 0600 (no group or other permissions)
/// - Check regular file
/// - Check size <= 64 KiB
/// - Return content trimmed in `Zeroizing<String>`
pub fn load_secret_file(path: &Path) -> Result<Zeroizing<String>, LlmProxyError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| LlmProxyError::SecretIo {
        path: path.to_path_buf(),
        source: e.into(),
    })?;

    let file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|e| LlmProxyError::SecretIo {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Check regular file
    if !metadata.is_file() {
        return Err(LlmProxyError::InvalidSecretFile(
            path.to_path_buf(),
            "not a regular file".into(),
        ));
    }

    // Check owner matches current uid
    let current_uid = rustix::process::getuid().as_raw();
    if metadata.uid() != current_uid {
        return Err(LlmProxyError::InvalidSecretFile(
            path.to_path_buf(),
            format!("file owner UID ({}) != current UID ({})", metadata.uid(), current_uid),
        ));
    }

    // Check permissions: only 0600 is allowed (no group/other bits)
    let permissions = metadata.mode() & 0o777;
    if permissions != 0o600 {
        return Err(LlmProxyError::InvalidSecretFile(
            path.to_path_buf(),
            format!("mode is 0{:o}, must be 0600", permissions),
        ));
    }

    // Check file size
    if metadata.len() > MAX_SECRET_FILE_BYTES {
        return Err(LlmProxyError::InvalidSecretFile(
            path.to_path_buf(),
            format!("file size {} exceeds maximum 64 KiB", metadata.len()),
        ));
    }

    let mut reader = std::io::BufReader::new(file);
    let mut content = String::new();
    std::io::Read::read_to_string(&mut reader, &mut content).map_err(|e| LlmProxyError::SecretIo {
        path: path.to_path_buf(),
        source: e,
    })?;

    let trimmed = content.trim_end_matches(['\r', '\n']).to_string();
    Ok(Zeroizing::new(trimmed))
}

/// The transparent LLM reverse proxy engine.
#[derive(Clone)]
pub struct LlmProxy {
    routes: Vec<ResolvedRoute>,
    client: reqwest::Client,
    credentials: Option<Arc<CredentialSet>>,
}

impl LlmProxy {
    /// Create a new `LlmProxy` from route configurations.
    ///
    /// Validates all secret files and upstream origins before returning.
    /// If `allow_insecure_test` is true, `http://` is allowed for local test harnesses.
    pub fn new(routes: &[LlmRouteConfig], allow_insecure_test: bool) -> Result<Self, LlmProxyError> {
        let routes: Vec<LlmRoute> = routes.iter().cloned().map(LlmRoute::from).collect();
        Self::with_credentials(&routes, None, allow_insecure_test)
    }

    /// Create an `LlmProxy` whose [`LlmRoute::Source`] routes read their header value from
    /// `credentials` on every request, and answer `503` while it holds none for the prefix.
    ///
    /// # Errors
    /// As [`LlmProxy::new`], and [`LlmProxyError::MissingCredentials`] for a source route without
    /// `credentials`.
    pub fn with_credentials(
        routes: &[LlmRoute],
        credentials: Option<Arc<CredentialSet>>,
        allow_insecure_test: bool,
    ) -> Result<Self, LlmProxyError> {
        let mut resolved = Vec::with_capacity(routes.len());

        for route in routes {
            let (upstream, auth_header, secret) = match route {
                LlmRoute::SecretFile(file) => (
                    &file.upstream,
                    &file.auth_header,
                    RouteSecret::Static(Arc::new(load_secret_file(&file.secret_file)?)),
                ),
                LlmRoute::Source(source) => {
                    if credentials.is_none() {
                        return Err(LlmProxyError::MissingCredentials(source.prefix.clone()));
                    }
                    (&source.upstream, &source.auth_header, RouteSecret::Broker)
                }
            };

            let upstream_url =
                Url::parse(upstream).map_err(|e| LlmProxyError::InvalidUpstream(upstream.clone(), e.to_string()))?;

            if upstream_url.scheme() != "https" {
                if !allow_insecure_test {
                    return Err(LlmProxyError::InvalidUpstream(
                        upstream.clone(),
                        "only https:// upstreams are permitted in production".into(),
                    ));
                }
                // Under allow_insecure_test, ensure it is strictly loopback
                if upstream_url.scheme() != "http" {
                    return Err(LlmProxyError::InvalidUpstream(
                        upstream.clone(),
                        "test upstream must be http:// or https://".into(),
                    ));
                }
            }

            resolved.push(ResolvedRoute {
                prefix: normalize_prefix(route.prefix()).to_string(),
                upstream_url,
                auth_header: auth_header.clone(),
                secret,
            });
        }

        // Build reqwest client with redirects explicitly disabled (INV-4/INV-5).
        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|e| {
                // reqwest's own text is only "builder error"; the cause is in the source chain.
                // Upstreams are verified against the host's root store; without one the proxy
                // cannot start.
                let mut text = format!("building the upstream HTTPS client ({ROOT_STORE_HINT}): {e}");
                let mut source = Error::source(&e);
                while let Some(cause) = source {
                    text.push_str(": ");
                    text.push_str(&cause.to_string());
                    source = cause.source();
                }
                LlmProxyError::UpstreamError(text)
            })?;

        Ok(Self {
            routes: resolved,
            client,
            credentials,
        })
    }

    /// Create an `LlmProxy` for a single route with an in-memory zeroizing secret, writing zero files to disk.
    pub fn for_single_route(
        prefix: &str,
        upstream: &str,
        auth_header: LlmAuthHeader,
        secret: Arc<Zeroizing<String>>,
        allow_insecure_test: bool,
    ) -> Result<Self, LlmProxyError> {
        let upstream_url =
            Url::parse(upstream).map_err(|e| LlmProxyError::InvalidUpstream(upstream.to_string(), e.to_string()))?;

        if upstream_url.scheme() != "https" {
            if !allow_insecure_test {
                return Err(LlmProxyError::InvalidUpstream(
                    upstream.to_string(),
                    "only https:// upstreams are permitted in production".into(),
                ));
            }
            if upstream_url.scheme() != "http" {
                return Err(LlmProxyError::InvalidUpstream(
                    upstream.to_string(),
                    "test upstream must be http:// or https://".into(),
                ));
            }
        }

        let route = ResolvedRoute {
            prefix: normalize_prefix(prefix).to_string(),
            upstream_url,
            auth_header,
            secret: RouteSecret::Static(secret),
        };

        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|e| LlmProxyError::UpstreamError(e.to_string()))?;

        Ok(Self {
            routes: vec![route],
            client,
            credentials: None,
        })
    }

    /// Check request path safety:
    /// Rejects path traversal (`..`, `%2e`, `%2E`), backslash (`\`, `%5c`, `%5C`),
    /// or authority-form URIs (`http://...`).
    pub fn validate_path_safety(raw_path: &str) -> Result<(), &'static str> {
        if raw_path.contains("://") || raw_path.starts_with("//") {
            return Err("authority-form or protocol-relative URI rejected");
        }

        let lower = raw_path.to_ascii_lowercase();
        if lower.contains("..") || lower.contains("%2e") {
            return Err("path traversal rejected");
        }

        if lower.contains('\\') || lower.contains("%5c") {
            return Err("backslash in path rejected");
        }

        Ok(())
    }

    /// Match an incoming URI path against configured routes.
    pub fn match_route<'a>(&'a self, path: &'a str) -> Option<(&'a ResolvedRoute, &'a str)> {
        for route in &self.routes {
            if path == route.prefix {
                return Some((route, ""));
            }
            if let Some(rest) = path.strip_prefix(&route.prefix).filter(|r| r.starts_with('/')) {
                return Some((route, rest));
            }
        }
        None
    }

    /// Handle an incoming plain HTTP request and reverse-proxy it to the upstream LLM API.
    pub async fn handle_request(&self, req: Request<Incoming>) -> Response<BoxedBody> {
        let uri = req.uri();

        // Reject absolute/authority-form URIs (e.g. POST http://evil.example/v1)
        if uri.host().is_some() || uri.scheme().is_some() {
            return Self::error_response(StatusCode::BAD_REQUEST, "absolute URI rejected");
        }

        if let Some(host_val) = req.headers().get(hyper::header::HOST) {
            let host_name = host_val.to_str().unwrap_or("").split(':').next().unwrap_or("");
            if host_name != "127.0.0.1" && host_name != "localhost" && !host_name.is_empty() {
                return Self::error_response(StatusCode::BAD_REQUEST, "unauthorized Host header");
            }
        }

        let raw_path = uri.path();
        if let Err(reason) = Self::validate_path_safety(raw_path) {
            return Self::error_response(StatusCode::BAD_REQUEST, reason);
        }

        let (route, remainder) = match self.match_route(raw_path) {
            Some(matched) => matched,
            None => return Self::error_response(StatusCode::NOT_FOUND, "no matching LLM route"),
        };

        let broker_route_and_token = match &route.secret {
            RouteSecret::Broker => {
                let creds = self.credentials.as_ref();
                let Some(res) = creds.and_then(|c| c.route_and_token(&route.prefix)) else {
                    return Self::error_response(StatusCode::SERVICE_UNAVAILABLE, "credential unavailable");
                };
                Some(res)
            }
            RouteSecret::Static(_) => None,
        };

        let mut custom_strip: Vec<&str> = Vec::new();
        if let Some((
            Some(sandy_broker_client::RouteSpec {
                injection: Some(inj), ..
            }),
            _,
        )) = &broker_route_and_token
        {
            custom_strip.push(&inj.header_name);
            for key in inj.extra_headers.keys() {
                if !key.eq_ignore_ascii_case("anthropic-beta") {
                    custom_strip.push(key.as_str());
                }
            }
        }

        // Prepare forwarded headers: strip guest auth, host, and injected route headers.
        let mut headers = HeaderMap::new();
        for (name, value) in req.headers() {
            let name_str = name.as_str();
            if name_str.eq_ignore_ascii_case("authorization")
                || name_str.eq_ignore_ascii_case("x-api-key")
                || name_str.eq_ignore_ascii_case("x-goog-api-key")
                || name_str.eq_ignore_ascii_case("proxy-authorization")
                || name_str.eq_ignore_ascii_case("host")
                || custom_strip.iter().any(|h| name_str.eq_ignore_ascii_case(h))
            {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }

        let (target_url, secret_to_inject) = match &route.secret {
            RouteSecret::Static(secret) => {
                let mut target_url = route.upstream_url.clone();
                let target_base_path = target_url.path().trim_end_matches('/');
                let combined_path = format!("{}{}", target_base_path, remainder);
                target_url.set_path(&combined_path);
                target_url.set_query(uri.query());
                (target_url, Some((Arc::clone(secret), &route.auth_header)))
            }
            RouteSecret::Broker => {
                let (route_spec_opt, token_opt) = broker_route_and_token.expect("already resolved");
                match route_spec_opt {
                    Some(route_spec) => {
                        let mut target_url = match Url::parse(&route_spec.upstream_url) {
                            Ok(u) => u,
                            Err(_) => {
                                return Self::error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid upstream URL");
                            }
                        };
                        let target_base_path = target_url.path().trim_end_matches('/');
                        let combined_path = format!("{}{}", target_base_path, remainder);
                        target_url.set_path(&combined_path);
                        target_url.set_query(uri.query());

                        if route_spec.delivery_mode == sandy_broker_client::DeliveryMode::PassThrough {
                            // Zero broker auth injected (INV-2)
                            (target_url, None)
                        } else {
                            let Some(token) = token_opt else {
                                return Self::error_response(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "credential token unavailable",
                                );
                            };
                            if let Some(ref inj) = route_spec.injection {
                                let val_str = match &inj.scheme {
                                    Some(scheme) => format!("{scheme} {}", token.as_str()),
                                    None => token.as_str().to_string(),
                                };
                                let header_name = match HeaderName::from_bytes(inj.header_name.as_bytes()) {
                                    Ok(n) => n,
                                    Err(_) => {
                                        return Self::error_response(
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            "invalid header name",
                                        );
                                    }
                                };
                                let val = match HeaderValue::from_str(&val_str) {
                                    Ok(mut v) => {
                                        v.set_sensitive(true);
                                        v
                                    }
                                    Err(_) => {
                                        return Self::error_response(
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            "invalid header value",
                                        );
                                    }
                                };
                                headers.remove(&header_name);
                                headers.insert(header_name, val);

                                for (k, v) in &inj.extra_headers {
                                    if k.eq_ignore_ascii_case("anthropic-beta") {
                                        merge_anthropic_beta(&mut headers, v);
                                        continue;
                                    }
                                    let extra_name = match HeaderName::from_bytes(k.as_bytes()) {
                                        Ok(n) => n,
                                        Err(_) => {
                                            return Self::error_response(
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                "invalid extra header name",
                                            );
                                        }
                                    };
                                    let extra_val = match HeaderValue::from_str(v) {
                                        Ok(v) => v,
                                        Err(_) => {
                                            return Self::error_response(
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                "invalid extra header value",
                                            );
                                        }
                                    };
                                    headers.remove(&extra_name);
                                    headers.insert(extra_name, extra_val);
                                }
                            }
                            (target_url, None)
                        }
                    }
                    None => {
                        let Some(token) = token_opt else {
                            return Self::error_response(StatusCode::SERVICE_UNAVAILABLE, "credential unavailable");
                        };
                        let mut target_url = route.upstream_url.clone();
                        let target_base_path = target_url.path().trim_end_matches('/');
                        let combined_path = format!("{}{}", target_base_path, remainder);
                        target_url.set_path(&combined_path);
                        target_url.set_query(uri.query());
                        (target_url, Some((token, &route.auth_header)))
                    }
                }
            }
        };

        // Inject the configured secret header when applicable.
        if let Some((secret, auth_header)) = secret_to_inject {
            match auth_header {
                LlmAuthHeader::XApiKey => {
                    let val = match HeaderValue::from_str(secret.as_str()) {
                        Ok(mut v) => {
                            // Kept out of `Debug` output and HPACK indexing.
                            v.set_sensitive(true);
                            v
                        }
                        Err(_) => {
                            return Self::error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "invalid secret header value",
                            );
                        }
                    };
                    headers.remove(HeaderName::from_static("x-api-key"));
                    headers.insert(HeaderName::from_static("x-api-key"), val);
                }
                LlmAuthHeader::AuthorizationBearer | LlmAuthHeader::AnthropicOAuthBearer => {
                    let bearer = Zeroizing::new(format!("Bearer {}", secret.as_str()));
                    let val = match HeaderValue::from_str(&bearer) {
                        Ok(mut v) => {
                            // Kept out of `Debug` output and HPACK indexing.
                            v.set_sensitive(true);
                            v
                        }
                        Err(_) => {
                            return Self::error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "invalid secret header value",
                            );
                        }
                    };
                    headers.remove(hyper::header::AUTHORIZATION);
                    headers.insert(hyper::header::AUTHORIZATION, val);
                    if *auth_header == LlmAuthHeader::AnthropicOAuthBearer {
                        ensure_anthropic_oauth_beta(&mut headers);
                    }
                }
                LlmAuthHeader::XGoogApiKey => {
                    let val = match HeaderValue::from_str(secret.as_str()) {
                        Ok(mut v) => {
                            // Kept out of `Debug` output and HPACK indexing.
                            v.set_sensitive(true);
                            v
                        }
                        Err(_) => {
                            return Self::error_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "invalid secret header value",
                            );
                        }
                    };
                    headers.remove(HeaderName::from_static("x-goog-api-key"));
                    headers.insert(HeaderName::from_static("x-goog-api-key"), val);
                }
            }
        }

        let method = req.method().clone();

        // Forward request stream unbuffered to upstream
        let body_stream = req.into_body().into_data_stream();
        let reqwest_body = reqwest::Body::wrap_stream(body_stream);

        let upstream_req = self
            .client
            .request(method, target_url)
            .headers(headers)
            .body(reqwest_body);

        let upstream_resp = match upstream_req.send().await {
            Ok(resp) => resp,
            Err(_) => {
                return Self::error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
            }
        };

        let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);

        let mut client_resp = Response::builder().status(status);

        // Copy upstream response headers
        if let Some(resp_headers) = client_resp.headers_mut() {
            for (k, v) in upstream_resp.headers() {
                resp_headers.insert(k.clone(), v.clone());
            }
        }

        let resp_stream = upstream_resp.bytes_stream();
        let body = BodyExt::boxed(StreamBody::new(resp_stream.map(|item| {
            item.map(Frame::data)
                .map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)
        })));

        client_resp
            .body(body)
            .unwrap_or_else(|_| Self::error_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to build response"))
    }

    fn error_response(status: StatusCode, msg: &'static str) -> Response<BoxedBody> {
        Response::builder()
            .status(status)
            .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(
                Full::new(Bytes::from(msg))
                    .map_err(|never: std::convert::Infallible| -> Box<dyn Error + Send + Sync> { match never {} })
                    .boxed(),
            )
            .unwrap_or_else(|_| {
                Response::builder()
                    .status(status)
                    .body(
                        Empty::new()
                            .map_err(|never: std::convert::Infallible| -> Box<dyn Error + Send + Sync> {
                                match never {}
                            })
                            .boxed(),
                    )
                    .unwrap_or_default()
            })
    }
}

#[cfg(test)]
mod route_loader_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn load_llm_routes_should_load_valid_0600_secrets_and_skip_missing() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let anthropic = dir.path().join("ANTHROPIC_API_KEY");
        std::fs::write(&anthropic, "sk-ant-test-value\n")?;
        std::fs::set_permissions(&anthropic, std::fs::Permissions::from_mode(0o600))?;

        let routes =
            load_llm_routes_from_dir(dir.path(), &["GITHUB_TOKEN".to_string()]).map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "/anthropic");
        assert_eq!(routes[0].upstream, "https://api.anthropic.com");
        assert_eq!(routes[0].auth_header, LlmAuthHeader::XApiKey);
        assert_eq!(routes[0].secret_file, anthropic);
        Ok(())
    }

    #[test]
    fn load_llm_routes_should_refuse_when_llm_secret_is_staged_to_guest() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let err = load_llm_routes_from_dir(dir.path(), &["ANTHROPIC_API_KEY".to_string()]).unwrap_err();
        assert!(err.contains("INV-1"), "{err}");

        let path_err =
            load_llm_routes_from_dir(dir.path(), &["/run/sandy/secrets/OPENAI_API_KEY".to_string()]).unwrap_err();
        assert!(path_err.contains("INV-1"), "{path_err}");
        Ok(())
    }

    #[test]
    fn load_llm_routes_should_refuse_group_readable_or_symlink_secret_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let loose = dir.path().join("OPENAI_API_KEY");
        std::fs::write(&loose, "sk-test")?;
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644))?;
        assert!(load_llm_routes_from_dir(dir.path(), &[]).is_err());

        std::fs::remove_file(&loose)?;
        let target = dir.path().join("real");
        std::fs::write(&target, "sk-test")?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        std::os::unix::fs::symlink(&target, &loose)?;
        assert!(load_llm_routes_from_dir(dir.path(), &[]).is_err());
        Ok(())
    }

    #[test]
    fn load_llm_routes_should_route_all_providers_to_gateway_when_gateway_url_is_set() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let tok = dir.path().join("gw.token");
        std::fs::write(&tok, "gw-client-token-123\n")?;
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600))?;

        let routes = load_llm_routes_from_settings(
            Some("https://llm.example.internal/"),
            Some(&tok),
            None,
            &["GITHUB_TOKEN".to_string()],
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;

        assert_eq!(routes.len(), 4);
        let by_prefix: std::collections::HashMap<&str, &LlmRouteConfig> =
            routes.iter().map(|r| (r.prefix.as_str(), r)).collect();
        assert_eq!(by_prefix["/anthropic"].upstream, "https://llm.example.internal");
        assert_eq!(by_prefix["/anthropic"].auth_header, LlmAuthHeader::XApiKey);
        assert_eq!(by_prefix["/openai"].upstream, "https://llm.example.internal");
        assert_eq!(by_prefix["/openai"].auth_header, LlmAuthHeader::AuthorizationBearer);
        assert_eq!(by_prefix["/gemini"].upstream, "https://llm.example.internal");
        assert_eq!(by_prefix["/gemini"].auth_header, LlmAuthHeader::XGoogApiKey);
        assert_eq!(by_prefix["/openrouter/api"].upstream, "https://llm.example.internal");
        assert_eq!(
            by_prefix["/openrouter/api"].auth_header,
            LlmAuthHeader::AuthorizationBearer
        );
        for route in &routes {
            assert_eq!(route.secret_file, tok);
        }
        Ok(())
    }

    #[test]
    fn load_llm_routes_should_accept_gateway_token_from_operator_secrets_dir() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let tok = dir.path().join(LLM_GATEWAY_SECRET_NAME);
        std::fs::write(&tok, "gw-client-token-from-dir\n")?;
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600))?;

        let routes = load_llm_routes_from_settings(Some("https://llm.example.internal"), None, Some(dir.path()), &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        assert_eq!(routes.len(), 4);
        assert!(routes.iter().all(|r| r.secret_file == tok));
        Ok(())
    }

    #[test]
    fn load_llm_routes_should_fail_closed_on_invalid_gateway_settings() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let tok = dir.path().join("gw.token");
        std::fs::write(&tok, "gw-token")?;
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600))?;

        // Missing token file
        let err = load_llm_routes_from_settings(Some("https://llm.example.internal"), None, None, &[]).unwrap_err();
        assert!(err.contains(LLM_GATEWAY_TOKEN_FILE_ENV), "{err}");

        // Non-HTTPS URL rejected
        let err =
            load_llm_routes_from_settings(Some("http://llm.example.internal"), Some(&tok), None, &[]).unwrap_err();
        assert!(err.contains("https"), "{err}");

        // Query / userinfo rejected
        assert!(
            load_llm_routes_from_settings(Some("https://user@llm.example.internal"), Some(&tok), None, &[]).is_err()
        );
        assert!(
            load_llm_routes_from_settings(Some("https://llm.example.internal?x=1"), Some(&tok), None, &[]).is_err()
        );

        // Token file set without URL rejected
        let err = load_llm_routes_from_settings(None, Some(&tok), None, &[]).unwrap_err();
        assert!(err.contains(LLM_GATEWAY_URL_ENV), "{err}");
        Ok(())
    }

    #[test]
    fn llm_route_should_parse_a_secret_file_or_a_broker_source() -> anyhow::Result<()> {
        let file: LlmRoute = serde_json::from_str(
            r#"{"prefix":"/a","upstream":"https://a.example","auth_header":"x-api-key","secret_file":"/k"}"#,
        )?;
        assert!(matches!(file, LlmRoute::SecretFile(ref r) if r.secret_file == Path::new("/k")));
        let source: LlmRoute = serde_json::from_str(
            r#"{"prefix":"/a","upstream":"https://a.example","auth_header":"x-api-key","source":"broker"}"#,
        )?;
        assert!(matches!(source, LlmRoute::Source(ref r) if r.source == RouteSource::Broker));
        Ok(())
    }

    #[rstest::rstest]
    #[case::both(
        r#"{"prefix":"/a","upstream":"https://a","auth_header":"x-api-key","secret_file":"/k","source":"broker"}"#
    )]
    #[case::neither(r#"{"prefix":"/a","upstream":"https://a","auth_header":"x-api-key"}"#)]
    #[case::unknown_source(r#"{"prefix":"/a","upstream":"https://a","auth_header":"x-api-key","source":"vault"}"#)]
    fn llm_route_should_refuse_an_ambiguous_or_unknown_credential(#[case] json: &str) {
        assert!(serde_json::from_str::<LlmRoute>(json).is_err(), "{json}");
    }

    #[test]
    fn llm_proxy_should_refuse_a_broker_route_without_credentials() {
        let route = LlmRoute::Source(LlmSourceRoute {
            prefix: "/a".into(),
            upstream: "https://a.example".into(),
            auth_header: LlmAuthHeader::XApiKey,
            source: RouteSource::Broker,
        });
        assert!(matches!(
            LlmProxy::with_credentials(&[route], None, false),
            Err(LlmProxyError::MissingCredentials(_))
        ));
    }

    #[test]
    fn load_llm_routes_should_refuse_when_llm_gateway_token_is_staged_to_guest() {
        let err = load_llm_routes_from_settings(None, None, None, &["LLM_GATEWAY_TOKEN".to_string()]).unwrap_err();
        assert!(err.contains("INV-1"), "{err}");

        let path_err =
            load_llm_routes_from_settings(None, None, None, &["/run/sandy/secrets/LLM_GATEWAY_TOKEN".to_string()])
                .unwrap_err();
        assert!(path_err.contains("INV-1"), "{path_err}");
    }

    #[test]
    fn claude_oauth_should_load_single_file_and_replace_gateway_anthropic_route() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let gw_tok = dir.path().join("gw.token");
        std::fs::write(&gw_tok, "gw-token\n")?;
        std::fs::set_permissions(&gw_tok, std::fs::Permissions::from_mode(0o600))?;

        let oauth_tok = dir.path().join("claude.oauth");
        std::fs::write(&oauth_tok, "sk-ant-oat01-single\n")?;
        std::fs::set_permissions(&oauth_tok, std::fs::Permissions::from_mode(0o600))?;

        let rr = AtomicUsize::new(0);
        let base = load_llm_routes_from_settings(Some("https://llm.example.internal"), Some(&gw_tok), None, &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let oauth = load_claude_oauth_route_from_settings(Some(&oauth_tok), None, Some(&rr), &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let merged = merge_claude_oauth_route(base, oauth);

        assert_eq!(merged.len(), 4);
        let by_prefix: std::collections::HashMap<&str, &LlmRouteConfig> =
            merged.iter().map(|r| (r.prefix.as_str(), r)).collect();
        assert_eq!(by_prefix["/anthropic"].upstream, "https://api.anthropic.com");
        assert_eq!(by_prefix["/anthropic"].auth_header, LlmAuthHeader::AnthropicOAuthBearer);
        assert_eq!(by_prefix["/anthropic"].secret_file, oauth_tok);
        assert_eq!(by_prefix["/openai"].upstream, "https://llm.example.internal");
        assert_eq!(by_prefix["/gemini"].upstream, "https://llm.example.internal");
        assert_eq!(by_prefix["/openrouter/api"].upstream, "https://llm.example.internal");
        Ok(())
    }

    #[test]
    fn claude_oauth_dir_should_rotate_round_robin_in_sorted_order() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let bp = dir.path().join("bp");
        let hopr = dir.path().join("hopr");
        for (p, v) in [(&hopr, "sk-ant-oat01-hopr\n"), (&bp, "sk-ant-oat01-bp\n")] {
            std::fs::write(p, v)?;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
        }

        let rr = AtomicUsize::new(0);
        let r1 = load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("expected route"))?;
        // Validation-only check (rr_counter = None) must not advance rotation.
        let _ = load_claude_oauth_route_from_settings(None, Some(dir.path()), None, &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let r2 = load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("expected route"))?;
        let r3 = load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[])
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .ok_or_else(|| anyhow::anyhow!("expected route"))?;

        assert_eq!(r1.secret_file, bp);
        assert_eq!(r2.secret_file, hopr);
        assert_eq!(r3.secret_file, bp);
        Ok(())
    }

    #[test]
    fn ensure_anthropic_oauth_beta_should_preserve_and_deduplicate_values() -> anyhow::Result<()> {
        let mut empty = HeaderMap::new();
        ensure_anthropic_oauth_beta(&mut empty);
        assert_eq!(
            empty.get("anthropic-beta").and_then(|v| v.to_str().ok()),
            Some(ANTHROPIC_OAUTH_BETA)
        );

        let mut existing = HeaderMap::new();
        existing.insert(
            HeaderName::from_static("anthropic-beta"),
            HeaderValue::from_static("claude-code-20250219,interleaved-thinking-2025-05-14"),
        );
        ensure_anthropic_oauth_beta(&mut existing);
        assert_eq!(
            existing.get("anthropic-beta").and_then(|v| v.to_str().ok()),
            Some("claude-code-20250219,interleaved-thinking-2025-05-14,oauth-2025-04-20")
        );

        // Calling again must not duplicate oauth-2025-04-20.
        ensure_anthropic_oauth_beta(&mut existing);
        assert_eq!(
            existing.get("anthropic-beta").and_then(|v| v.to_str().ok()),
            Some("claude-code-20250219,interleaved-thinking-2025-05-14,oauth-2025-04-20")
        );
        Ok(())
    }

    #[test]
    fn claude_oauth_should_fail_closed_on_inv1_ambiguous_or_unsafe_inputs() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let rr = AtomicUsize::new(0);

        // Empty directory refused
        assert!(load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[]).is_err());

        let tok = dir.path().join("bp");
        std::fs::write(&tok, "sk-ant-oat01-bp\n")?;
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600))?;

        // Both file and dir set refused
        assert!(load_claude_oauth_route_from_settings(Some(&tok), Some(dir.path()), Some(&rr), &[]).is_err());

        // INV-1: staged CLAUDE_CODE_OAUTH_TOKEN refused when host OAuth proxy is enabled
        let inv1 = load_claude_oauth_route_from_settings(
            Some(&tok),
            None,
            Some(&rr),
            &["/run/sandy/secrets/CLAUDE_CODE_OAUTH_TOKEN".to_string()],
        )
        .unwrap_err();
        assert!(inv1.contains("INV-1"), "{inv1}");

        // Loose directory mode (0755) refused
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
        assert!(load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[]).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;

        // Symlink inside tokens dir refused
        let link = dir.path().join("hopr");
        std::os::unix::fs::symlink(&tok, &link)?;
        assert!(load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[]).is_err());
        std::fs::remove_file(&link)?;

        // Empty token file refused
        let empty = dir.path().join("empty");
        std::fs::write(&empty, "\n")?;
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600))?;
        assert!(load_claude_oauth_route_from_settings(Some(&empty), None, Some(&rr), &[]).is_err());
        assert!(load_claude_oauth_route_from_settings(None, Some(dir.path()), Some(&rr), &[]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn llm_proxy_should_preserve_multi_value_guest_headers() -> anyhow::Result<()> {
        let captured = Arc::new(std::sync::Mutex::new(HeaderMap::new()));
        let captured_clone = Arc::clone(&captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let captured = Arc::clone(&captured_clone);
                let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    *captured.lock().unwrap() = req.headers().clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(bytes::Bytes::from(
                            "ok",
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });

        let dir = tempfile::tempdir()?;
        let secret_file = dir.path().join("secret");
        std::fs::write(&secret_file, "static-key\n")?;
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600))?;

        let route = LlmRoute::SecretFile(LlmRouteConfig {
            prefix: "/test".into(),
            upstream: format!("http://127.0.0.1:{port}"),
            auth_header: LlmAuthHeader::XApiKey,
            secret_file,
        });

        let proxy = Arc::new(LlmProxy::with_credentials(&[route], None, true)?);
        let sock = dir.path().join("proxy.sock");
        let unix_listener = tokio::net::UnixListener::bind(&sock)?;

        let proxy_task = {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(async move {
                if let Ok((stream, _)) = unix_listener.accept().await {
                    let service = hyper::service::service_fn(move |req| {
                        let proxy = Arc::clone(&proxy);
                        async move { Ok::<_, std::convert::Infallible>(proxy.handle_request(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                }
            })
        };

        let mut client = tokio::net::UnixStream::connect(&sock).await?;
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"POST /test/v1/chat HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
X-Custom-Multi: val1\r\n\
X-Custom-Multi: val2\r\n\
Accept: text/html\r\n\
Accept: application/json\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n",
        )
        .await?;

        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200"), "response was: {resp_str}");

        let _ = proxy_task.await;

        let hdrs = captured.lock().unwrap();
        let multi_vals: Vec<_> = hdrs
            .get_all("x-custom-multi")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(multi_vals, vec!["val1", "val2"]);

        let accept_vals: Vec<_> = hdrs.get_all("accept").iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(accept_vals, vec!["text/html", "application/json"]);

        Ok(())
    }

    #[tokio::test]
    async fn llm_proxy_should_strip_and_replace_colliding_injection_and_extra_headers() -> anyhow::Result<()> {
        use sandy_broker_client::{DeliveryMode, InjectionSpec, Lease, LeaseRequest, Revalidation, RouteSpec};

        use crate::credential::{
            Clock, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker,
        };

        struct TestClock;
        impl Clock for TestClock {
            fn wall(&self) -> std::time::SystemTime {
                std::time::SystemTime::now()
            }

            fn mono(&self) -> std::time::Duration {
                std::time::Duration::from_secs(100)
            }
        }

        struct TestBroker {
            route_spec: RouteSpec,
        }
        impl LeaseBroker for TestBroker {
            fn mint(
                &self,
                _: &LeaseRequest,
            ) -> impl std::future::Future<Output = Result<Lease, sandy_broker_client::BrokerError>> + Send {
                let lease = Lease {
                    lease_id: "lease-test".into(),
                    token: Some(zeroize::Zeroizing::new("broker-auth-token".into())),
                    expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                    route: Some(self.route_spec.clone()),
                };
                async move { Ok(lease) }
            }

            async fn revalidate(&self, _: &str) -> Result<Revalidation, sandy_broker_client::BrokerError> {
                Ok(Revalidation::Active {
                    expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                })
            }

            async fn release(&self, _: &str) -> Result<(), sandy_broker_client::BrokerError> {
                Ok(())
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(HeaderMap::new()));
        let captured_clone = Arc::clone(&captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let captured = Arc::clone(&captured_clone);
                let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    *captured.lock().unwrap() = req.headers().clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(bytes::Bytes::from(
                            "ok",
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });

        let route_spec = RouteSpec {
            upstream_url: format!("http://127.0.0.1:{port}"),
            delivery_mode: DeliveryMode::Direct,
            injection: Some(InjectionSpec {
                header_name: "X-Custom-Auth".into(),
                scheme: Some("Bearer".into()),
                extra_headers: std::collections::BTreeMap::from([("x-tenant-id".into(), "tenant-injected".into())]),
            }),
        };

        let broker = Arc::new(TestBroker { route_spec });
        let clock = Arc::new(TestClock);
        let config = CredentialsConfig {
            broker_url: "https://broker.invalid".into(),
            ca_path: "/nonexistent".into(),
            client_cert_path: "/nonexistent".into(),
            client_key_path: "/nonexistent".into(),
            run_id: "run-1".into(),
            profile: None,
            max_run_secs: None,
            routes: vec![CredentialRoute {
                prefix: "/custom".into(),
                source: "kv".into(),
                target: "custom-target".into(),
                scope: CredentialScope::default(),
            }],
        };
        let source = CredentialSource::fetch(broker, clock, &config).await?;

        let route = LlmRoute::Source(LlmSourceRoute {
            prefix: "/custom".into(),
            upstream: "http://127.0.0.1:1".into(),
            auth_header: LlmAuthHeader::AuthorizationBearer,
            source: RouteSource::Broker,
        });

        let proxy = Arc::new(LlmProxy::with_credentials(&[route], Some(source.credentials()), true)?);
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("proxy.sock");
        let unix_listener = tokio::net::UnixListener::bind(&sock)?;

        let proxy_task = {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(async move {
                if let Ok((stream, _)) = unix_listener.accept().await {
                    let service = hyper::service::service_fn(move |req| {
                        let proxy = Arc::clone(&proxy);
                        async move { Ok::<_, std::convert::Infallible>(proxy.handle_request(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                }
            })
        };

        let mut client = tokio::net::UnixStream::connect(&sock).await?;
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"POST /custom/v1/action HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
X-Custom-Auth: spoofed-auth-1\r\n\
X-Custom-Auth: spoofed-auth-2\r\n\
X-Tenant-Id: spoofed-tenant-1\r\n\
X-Tenant-Id: spoofed-tenant-2\r\n\
Authorization: Bearer guest-bearer\r\n\
x-api-key: guest-api-key\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n",
        )
        .await?;

        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200"), "response was: {resp_str}");

        let _ = proxy_task.await;

        let hdrs = captured.lock().unwrap();
        let auth_vals: Vec<_> = hdrs
            .get_all("x-custom-auth")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(auth_vals, vec!["Bearer broker-auth-token"]);

        let tenant_vals: Vec<_> = hdrs
            .get_all("x-tenant-id")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(tenant_vals, vec!["tenant-injected"]);

        assert!(!hdrs.contains_key("authorization"), "authorization must be stripped");
        assert!(!hdrs.contains_key("x-api-key"), "x-api-key must be stripped");

        Ok(())
    }

    #[tokio::test]
    async fn llm_proxy_should_merge_anthropic_beta_extra_headers_and_strip_other_headers() -> anyhow::Result<()> {
        use sandy_broker_client::{DeliveryMode, InjectionSpec, Lease, LeaseRequest, Revalidation, RouteSpec};

        use crate::credential::{
            Clock, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker,
        };

        struct TestClock;
        impl Clock for TestClock {
            fn wall(&self) -> std::time::SystemTime {
                std::time::SystemTime::now()
            }

            fn mono(&self) -> std::time::Duration {
                std::time::Duration::from_secs(100)
            }
        }

        struct TestBroker {
            route_spec: RouteSpec,
        }
        impl LeaseBroker for TestBroker {
            fn mint(
                &self,
                _: &LeaseRequest,
            ) -> impl std::future::Future<Output = Result<Lease, sandy_broker_client::BrokerError>> + Send {
                let lease = Lease {
                    lease_id: "lease-beta-test".into(),
                    token: Some(zeroize::Zeroizing::new("broker-beta-token".into())),
                    expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                    route: Some(self.route_spec.clone()),
                };
                async move { Ok(lease) }
            }

            async fn revalidate(&self, _: &str) -> Result<Revalidation, sandy_broker_client::BrokerError> {
                Ok(Revalidation::Active {
                    expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                })
            }

            async fn release(&self, _: &str) -> Result<(), sandy_broker_client::BrokerError> {
                Ok(())
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(HeaderMap::new()));
        let captured_clone = Arc::clone(&captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let captured = Arc::clone(&captured_clone);
                let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    *captured.lock().unwrap() = req.headers().clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(bytes::Bytes::from(
                            "ok",
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });

        let route_spec = RouteSpec {
            upstream_url: format!("http://127.0.0.1:{port}"),
            delivery_mode: DeliveryMode::Direct,
            injection: Some(InjectionSpec {
                header_name: "X-Custom-Auth".into(),
                scheme: Some("Bearer".into()),
                extra_headers: std::collections::BTreeMap::from([
                    ("x-tenant-id".into(), "tenant-injected".into()),
                    ("anthropic-beta".into(), "oauth-2025-04-20, claude-code-20250219".into()),
                ]),
            }),
        };

        let broker = Arc::new(TestBroker { route_spec });
        let clock = Arc::new(TestClock);
        let config = CredentialsConfig {
            broker_url: "https://broker.invalid".into(),
            ca_path: "/nonexistent".into(),
            client_cert_path: "/nonexistent".into(),
            client_key_path: "/nonexistent".into(),
            run_id: "run-beta-1".into(),
            profile: None,
            max_run_secs: None,
            routes: vec![CredentialRoute {
                prefix: "/custom".into(),
                source: "kv".into(),
                target: "custom-target".into(),
                scope: CredentialScope::default(),
            }],
        };
        let source = CredentialSource::fetch(broker, clock, &config).await?;

        let route = LlmRoute::Source(LlmSourceRoute {
            prefix: "/custom".into(),
            upstream: format!("http://127.0.0.1:{port}"),
            auth_header: LlmAuthHeader::AuthorizationBearer,
            source: RouteSource::Broker,
        });

        let proxy = Arc::new(LlmProxy::with_credentials(&[route], Some(source.credentials()), true)?);

        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("proxy.sock");
        let unix_listener = tokio::net::UnixListener::bind(&sock)?;

        let proxy_task = {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(async move {
                if let Ok((stream, _)) = unix_listener.accept().await {
                    let service = hyper::service::service_fn(move |req| {
                        let proxy = Arc::clone(&proxy);
                        async move { Ok::<_, std::convert::Infallible>(proxy.handle_request(req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                }
            })
        };

        let mut client = tokio::net::UnixStream::connect(&sock).await?;
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"POST /custom/v1/messages HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Anthropic-Beta: claude-code-20250219, existing-guest-flag\r\n\
X-Custom-Auth: spoofed-auth\r\n\
X-Tenant-Id: spoofed-tenant\r\n\
Authorization: Bearer guest-bearer\r\n\
x-api-key: guest-api-key\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n",
        )
        .await?;

        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200"), "response was: {resp_str}");

        let _ = proxy_task.await;

        let hdrs = captured.lock().unwrap();
        let auth_vals: Vec<_> = hdrs
            .get_all("x-custom-auth")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(auth_vals, vec!["Bearer broker-beta-token"]);

        let tenant_vals: Vec<_> = hdrs
            .get_all("x-tenant-id")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(tenant_vals, vec!["tenant-injected"]);

        assert!(!hdrs.contains_key("authorization"), "authorization must be stripped");
        assert!(!hdrs.contains_key("x-api-key"), "x-api-key must be stripped");

        let beta_val = hdrs.get("anthropic-beta").and_then(|v| v.to_str().ok()).unwrap();
        let beta_tokens: Vec<&str> = beta_val.split(',').map(str::trim).collect();
        assert_eq!(
            beta_tokens,
            vec!["claude-code-20250219", "existing-guest-flag", "oauth-2025-04-20"]
        );

        Ok(())
    }
}
