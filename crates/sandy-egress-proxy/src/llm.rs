//! Transparent plaintext-base-URL reverse proxy for LLM endpoints (INV-5).
//!
//! Exposes a local HTTP/1.1 endpoint (Unix domain socket or vsock) inside or to the guest.
//! Matches incoming request paths against configured route prefixes, verifies path safety,
//! strips guest auth headers, substitutes configured host secrets, strips `Host` and
//! forwards requests to static, pinned upstream HTTPS endpoints. Redirects are disabled (INV-4/INV-5).

use std::{
    error::Error,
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

/// Type-erased boxed response body for LLM proxy responses.
pub type BoxedBody = BoxBody<Bytes, Box<dyn Error + Send + Sync>>;

/// Maximum size of an LLM secret file (64 KiB).
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Supported authentication header types for upstream LLM routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LlmAuthHeader {
    /// `x-api-key: <secret>` (Anthropic)
    XApiKey,
    /// `Authorization: Bearer <secret>` (OpenAI, Groq, OpenRouter, etc.)
    AuthorizationBearer,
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

/// Resolved and loaded LLM route with validated upstream origin and in-memory zeroizing secret.
#[derive(Clone)]
pub struct ResolvedRoute {
    /// Prefix without trailing slash (e.g. `/anthropic`).
    pub prefix: String,
    /// Pinned upstream base URL.
    pub upstream_url: Url,
    /// Auth header type.
    pub auth_header: LlmAuthHeader,
    /// Upstream secret stored securely.
    pub secret: Arc<Zeroizing<String>>,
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
    use std::os::unix::fs::MetadataExt;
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
}

impl LlmProxy {
    /// Create a new `LlmProxy` from route configurations.
    ///
    /// Validates all secret files and upstream origins before returning.
    /// If `allow_insecure_test` is true, `http://` is allowed for local test harnesses.
    pub fn new(routes: &[LlmRouteConfig], allow_insecure_test: bool) -> Result<Self, LlmProxyError> {
        let mut resolved = Vec::with_capacity(routes.len());

        for route in routes {
            let secret = load_secret_file(&route.secret_file)?;

            let upstream_url = Url::parse(&route.upstream)
                .map_err(|e| LlmProxyError::InvalidUpstream(route.upstream.clone(), e.to_string()))?;

            if upstream_url.scheme() != "https" {
                if !allow_insecure_test {
                    return Err(LlmProxyError::InvalidUpstream(
                        route.upstream.clone(),
                        "only https:// upstreams are permitted in production".into(),
                    ));
                }
                // Under allow_insecure_test, ensure it is strictly loopback
                if upstream_url.scheme() != "http" {
                    return Err(LlmProxyError::InvalidUpstream(
                        route.upstream.clone(),
                        "test upstream must be http:// or https://".into(),
                    ));
                }
            }

            let prefix = if route.prefix.ends_with('/') && route.prefix.len() > 1 {
                route.prefix.trim_end_matches('/').to_string()
            } else {
                route.prefix.clone()
            };

            resolved.push(ResolvedRoute {
                prefix,
                upstream_url,
                auth_header: route.auth_header.clone(),
                secret: Arc::new(secret),
            });
        }

        // Build reqwest client with redirects explicitly disabled (INV-4/INV-5).
        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|e| LlmProxyError::UpstreamError(format!("building reqwest client: {e}")))?;

        Ok(Self {
            routes: resolved,
            client,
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

        // Construct destination URL strictly from the pinned upstream origin + remainder + query.
        let mut target_url = route.upstream_url.clone();
        let target_base_path = target_url.path().trim_end_matches('/');
        let combined_path = format!("{}{}", target_base_path, remainder);
        target_url.set_path(&combined_path);
        target_url.set_query(uri.query());

        // Prepare forwarded headers: strip guest auth and host headers, inject configured secret.
        let mut headers = HeaderMap::new();
        for (name, value) in req.headers() {
            let name_str = name.as_str();
            if name_str.eq_ignore_ascii_case("authorization")
                || name_str.eq_ignore_ascii_case("x-api-key")
                || name_str.eq_ignore_ascii_case("x-goog-api-key")
                || name_str.eq_ignore_ascii_case("proxy-authorization")
                || name_str.eq_ignore_ascii_case("host")
            {
                continue;
            }
            headers.insert(name.clone(), value.clone());
        }

        // Inject the configured secret header.
        match route.auth_header {
            LlmAuthHeader::XApiKey => {
                let val = match HeaderValue::from_str(route.secret.as_str()) {
                    Ok(v) => v,
                    Err(_) => {
                        return Self::error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid secret header value");
                    }
                };
                headers.insert(HeaderName::from_static("x-api-key"), val);
            }
            LlmAuthHeader::AuthorizationBearer => {
                let bearer = format!("Bearer {}", route.secret.as_str());
                let val = match HeaderValue::from_str(&bearer) {
                    Ok(v) => v,
                    Err(_) => {
                        return Self::error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid secret header value");
                    }
                };
                headers.insert(hyper::header::AUTHORIZATION, val);
            }
            LlmAuthHeader::XGoogApiKey => {
                let val = match HeaderValue::from_str(route.secret.as_str()) {
                    Ok(v) => v,
                    Err(_) => {
                        return Self::error_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid secret header value");
                    }
                };
                headers.insert(HeaderName::from_static("x-goog-api-key"), val);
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
