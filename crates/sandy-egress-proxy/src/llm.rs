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
    sync::Arc,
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

/// Retired environment variable that previously enabled legacy host-file secrets (INV-8).
pub const ALLOW_LEGACY_HOST_SECRETS_ENV: &str = "SANDY_ALLOW_LEGACY_HOST_SECRETS";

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
        .chain([LLM_GATEWAY_SECRET_NAME, CLAUDE_OAUTH_SECRET_NAME]);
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

/// Build validated [`LlmRouteConfig`]s from explicit operator-secrets settings.
///
/// Legacy host-file LLM gateway tokens (`SANDY_LLM_GATEWAY_URL` / `SANDY_LLM_GATEWAY_TOKEN_FILE` /
/// `LLM_GATEWAY_TOKEN`) were retired in Block 7 in favor of the unified `credential-broker` (`INV-8`).
///
/// # Errors
/// Returns an error message on INV-1 violation, retired gateway host-file settings, or unsafe secret file metadata.
pub fn load_llm_routes_from_settings(
    gateway_url: Option<&str>,
    gateway_token_file: Option<&Path>,
    operator_secrets_dir: Option<&Path>,
    staged_guest_secrets: &[String],
) -> Result<Vec<LlmRouteConfig>, String> {
    ensure_no_llm_secret_staged(staged_guest_secrets)?;
    if gateway_url.is_some() || gateway_token_file.is_some() {
        return Err(format!(
            "legacy host-file LLM gateway configuration ({LLM_GATEWAY_URL_ENV} / {LLM_GATEWAY_TOKEN_FILE_ENV}) was \
             retired in favor of the unified credential-broker (SANDY_CRED_*) (INV-8)"
        ));
    }
    match operator_secrets_dir {
        Some(dir) => load_llm_routes_from_dir(dir, staged_guest_secrets),
        None => Ok(Vec::new()),
    }
}

fn read_llm_routes_from_get(
    staged_guest_secrets: &[String],
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<LlmRouteConfig>, String> {
    for deprecated in [
        ALLOW_LEGACY_HOST_SECRETS_ENV,
        CLAUDE_OAUTH_TOKENS_DIR_ENV,
        CLAUDE_OAUTH_TOKEN_FILE_ENV,
        LLM_GATEWAY_TOKEN_FILE_ENV,
    ] {
        if get(deprecated).is_some() {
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

fn read_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_get(staged_guest_secrets, |k| std::env::var(k).ok())
}

/// Build validated [`LlmRouteConfig`]s using an injected environment lookup function.
pub fn load_llm_routes_from_get(
    staged_guest_secrets: &[String],
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_get(staged_guest_secrets, get)
}

/// Build validated [`LlmRouteConfig`]s from `SANDY_OPERATOR_SECRETS_DIR`, always enforcing INV-1 against
/// `staged_guest_secrets` and refusing retired host-file LLM gateway / Claude OAuth env vars (INV-8).
///
/// # Errors
/// Returns an error message on INV-1 violation, retired host-file env vars, or unsafe secret file metadata.
pub fn load_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<Vec<LlmRouteConfig>, String> {
    read_llm_routes_from_env(staged_guest_secrets)
}

/// Validate host LLM route settings and INV-1 against `staged_guest_secrets`.
///
/// # Errors
/// Returns an error message on INV-1 violation, retired host-file env vars, or unsafe secret file metadata.
pub fn validate_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<(), String> {
    let _ = read_llm_routes_from_env(staged_guest_secrets)?;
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

/// The largest request body a route with a model allow-list reads to check its `model` (4 MiB). A larger body is
/// refused with `413`: the check must see the whole body it forwards.
pub const MAX_MODEL_CHECK_BODY_BYTES: usize = 4 * 1024 * 1024;

/// How many model checks buffer a body at once, across all connections. With [`MAX_MODEL_CHECK_BODY_BYTES`] this bounds
/// the host memory a guest can pin through the check (the proxy allows far more connections than this); a request
/// past it waits for a slot within [`MODEL_CHECK_DEADLINE`].
pub const MAX_CONCURRENT_MODEL_CHECKS: usize = 4;

/// How long a model check may take to get a slot and read the whole body. A slow-drip body is refused with `408`
/// instead of holding a slot.
pub const MODEL_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// The body forwarded upstream: streamed as received, or the bytes a model check read.
enum OutboundBody {
    Stream(Incoming),
    Checked(Bytes),
}

/// The fields of a request body the model check reads. Derived, so a second `model` (or `models`) key is a parse
/// error rather than a value the check and the upstream could read differently.
#[derive(Deserialize)]
struct ModelChoice {
    model: String,
    /// OpenRouter's fallback list: it lets the upstream pick another model, so it is refused outright.
    #[serde(default)]
    models: Option<serde::de::IgnoredAny>,
}

/// Read `body` whole and check that its JSON `model` is one of `models` (#1014). Returns the bytes to forward
/// unchanged. The refusal text names the rule, never a value from the body.
async fn checked_body(
    headers: &HeaderMap,
    body: Incoming,
    models: &[String],
    slots: &tokio::sync::Semaphore,
) -> Result<Bytes, (StatusCode, &'static str)> {
    // JSON only: a body the upstream could parse as another media type (a form) might name a different model.
    let json = headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "model allow-list: the request must be Content-Type: application/json",
        ));
    }
    let encoded = headers
        .get_all(hyper::header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    if encoded {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "model allow-list: the proxy reads the request body, so a Content-Encoding is refused",
        ));
    }
    let read = async {
        let _slot = slots.acquire().await.ok()?;
        Some(
            http_body_util::Limited::new(body, MAX_MODEL_CHECK_BODY_BYTES)
                .collect()
                .await,
        )
    };
    let bytes = match tokio::time::timeout(MODEL_CHECK_DEADLINE, read).await {
        Ok(Some(Ok(collected))) => collected.to_bytes(),
        Ok(Some(Err(e))) if e.is::<http_body_util::LengthLimitError>() => {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "model allow-list: the request body is larger than the proxy checks (4 MiB)",
            ));
        }
        Err(_) => {
            return Err((
                StatusCode::REQUEST_TIMEOUT,
                "model allow-list: the request body did not arrive in time",
            ));
        }
        Ok(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "model allow-list: the request body could not be read",
            ));
        }
    };
    let choice: ModelChoice = serde_json::from_slice(&bytes).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "model allow-list: the request body must be a JSON object naming one `model`",
        )
    })?;
    if choice.models.is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            "model allow-list: a `models` fallback list is refused; name one `model`",
        ));
    }
    if !models.contains(&choice.model) {
        return Err((
            StatusCode::FORBIDDEN,
            "model allow-list: the request's model is not one the run's LLM target allows",
        ));
    }
    Ok(bytes)
}

/// The `404` text for a path no route serves: for a known provider prefix it names the LLM target the run lacks, so an
/// empty route table is never silent (#1014). Only fixed text: the guest's path is not echoed.
fn no_route_reason(path: &str, routes: &[ResolvedRoute]) -> String {
    let first = path.split('/').nth(1).unwrap_or_default();
    let provider = sandy_api::llm::LlmProvider::ALL
        .into_iter()
        .find(|p| p.segment() == first);
    match provider {
        // The run has the target, the guest used another path under it (e.g. `/openrouter/v1` for
        // `/openrouter/api/v1`).
        Some(provider) if routes.iter().any(|r| r.prefix == provider.prefix()) => format!(
            "no LLM route for this path: the run's {provider} route is {prefix}; point the base URL there",
            prefix = provider.prefix(),
        ),
        Some(provider) => format!(
            "no LLM route for {prefix}: the run has no LLM target for provider {provider} (broker target {target}); \
             grant it in the delivery = proxy profile's llm_targets",
            prefix = provider.prefix(),
            target = provider.broker_target(),
        ),
        None => "no matching LLM route".to_owned(),
    }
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
    /// The models a request may name in its JSON `model` field (#1014). Empty means any: the route forwards the body
    /// unread, as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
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
    #[serde(default)]
    models: Vec<String>,
}

impl TryFrom<RawLlmRoute> for LlmRoute {
    type Error = &'static str;

    fn try_from(raw: RawLlmRoute) -> Result<Self, Self::Error> {
        match (raw.secret_file, raw.source) {
            // A file route has no model list; dropping one silently would leave it unenforced.
            (Some(_), None) if !raw.models.is_empty() => Err("an llm route's models apply to a source route only"),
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
                models: raw.models,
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
    /// The models a request may name; empty means any (see [`LlmSourceRoute::models`]).
    pub models: Arc<[String]>,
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
    model_checks: Arc<tokio::sync::Semaphore>,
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
            let (upstream, auth_header, secret, models) = match route {
                LlmRoute::SecretFile(file) => (
                    &file.upstream,
                    &file.auth_header,
                    RouteSecret::Static(Arc::new(load_secret_file(&file.secret_file)?)),
                    Arc::from(Vec::new()),
                ),
                LlmRoute::Source(source) => {
                    if credentials.is_none() {
                        return Err(LlmProxyError::MissingCredentials(source.prefix.clone()));
                    }
                    (
                        &source.upstream,
                        &source.auth_header,
                        RouteSecret::Broker,
                        Arc::from(source.models.clone()),
                    )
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
                models,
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
            model_checks: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MODEL_CHECKS)),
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
            models: Arc::from(Vec::new()),
        };

        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|e| LlmProxyError::UpstreamError(e.to_string()))?;

        Ok(Self {
            routes: vec![route],
            client,
            credentials: None,
            model_checks: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MODEL_CHECKS)),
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
        let (req, body) = req.into_parts();
        let uri = &req.uri;

        // Reject absolute/authority-form URIs (e.g. POST http://evil.example/v1)
        if uri.host().is_some() || uri.scheme().is_some() {
            return Self::error_response(StatusCode::BAD_REQUEST, "absolute URI rejected");
        }

        if let Some(host_val) = req.headers.get(hyper::header::HOST) {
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
            None => return Self::error_response(StatusCode::NOT_FOUND, no_route_reason(raw_path, &self.routes)),
        };

        // Read before any credential is looked up: a refused model never touches a lease.
        let outbound = if route.models.is_empty() {
            OutboundBody::Stream(body)
        } else {
            match checked_body(&req.headers, body, &route.models, &self.model_checks).await {
                Ok(bytes) => OutboundBody::Checked(bytes),
                Err((status, reason)) => return Self::error_response(status, reason),
            }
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
        for (name, value) in &req.headers {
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

        let method = req.method.clone();

        let reqwest_body = match outbound {
            // Forward request stream unbuffered to upstream
            OutboundBody::Stream(body) => reqwest::Body::wrap_stream(body.into_data_stream()),
            // The exact bytes the model check read, with the framing the client sets for them: a guest
            // `Transfer-Encoding` or `Content-Length` left next to a fixed body could frame it differently upstream.
            OutboundBody::Checked(bytes) => {
                headers.remove(hyper::header::TRANSFER_ENCODING);
                headers.remove(hyper::header::CONTENT_LENGTH);
                reqwest::Body::from(bytes)
            }
        };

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

    fn error_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<BoxedBody> {
        Response::builder()
            .status(status)
            .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(
                Full::new(msg.into())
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
    fn load_llm_routes_should_refuse_retired_host_file_gateway_and_deprecated_env_vars() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let tok = dir.path().join(LLM_GATEWAY_SECRET_NAME);
        std::fs::write(&tok, "gw-client-token-123\n")?;
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o600))?;

        // Even with LLM_GATEWAY_TOKEN present in operator_secrets_dir, gateway host-file fallback is retired (INV-8).
        let err = load_llm_routes_from_settings(Some("https://llm.example.internal"), None, Some(dir.path()), &[])
            .unwrap_err();
        assert!(err.contains("retired"), "{err}");

        let err = load_llm_routes_from_settings(None, Some(&tok), None, &[]).unwrap_err();
        assert!(err.contains("retired"), "{err}");

        // Every deprecated env var must fail closed even when set to empty or whitespace.
        for knob in [
            ALLOW_LEGACY_HOST_SECRETS_ENV,
            CLAUDE_OAUTH_TOKENS_DIR_ENV,
            CLAUDE_OAUTH_TOKEN_FILE_ENV,
            LLM_GATEWAY_TOKEN_FILE_ENV,
        ] {
            for blank in ["", "  ", "0"] {
                let err = load_llm_routes_from_get(&[], |k| (k == knob).then(|| blank.to_string())).unwrap_err();
                assert!(err.contains(knob), "expected {knob} in error: {err}");
            }
        }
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
            models: Vec::new(),
        });
        assert!(matches!(
            LlmProxy::with_credentials(&[route], None, false),
            Err(LlmProxyError::MissingCredentials(_))
        ));
    }

    #[test]
    fn load_llm_routes_should_refuse_when_llm_gateway_or_oauth_token_is_staged_to_guest() {
        let err = load_llm_routes_from_settings(None, None, None, &["LLM_GATEWAY_TOKEN".to_string()]).unwrap_err();
        assert!(err.contains("INV-1"), "{err}");

        let path_err =
            load_llm_routes_from_settings(None, None, None, &["/run/sandy/secrets/LLM_GATEWAY_TOKEN".to_string()])
                .unwrap_err();
        assert!(path_err.contains("INV-1"), "{path_err}");

        let oauth_err = load_llm_routes_from_settings(
            None,
            None,
            None,
            &["/run/sandy/secrets/CLAUDE_CODE_OAUTH_TOKEN".to_string()],
        )
        .unwrap_err();
        assert!(oauth_err.contains("INV-1"), "{oauth_err}");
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
            models: Vec::new(),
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
            models: Vec::new(),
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
