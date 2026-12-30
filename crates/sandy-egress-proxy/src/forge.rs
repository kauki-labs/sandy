//! The `/forge` route: git and REST access to the run's repositories with no credential in the
//! guest (proxy credential injection, Block 5; REQ-3, INV-1, INV-5).
//!
//! The guest's git rewrites `https://github.com/<owner>/<repo>` to
//! `http://127.0.0.1:3129/forge/git/<owner>/<repo>` (the relay exports the `insteadOf` entries), and
//! REST clients use `/forge/api/...`. The proxy maps:
//!
//! - `/forge/git/<owner>/<repo>[.git]/...` to the git upstream (`https://github.com`), the suffix kept as sent. Only
//!   `GET info/refs?service=git-upload-pack` and `POST git-upload-pack` pass, and the `git-receive-pack` pair only when
//!   the lease has `contents: write` ([`CredentialScope::grants_write`]). Anything else is `403`.
//! - `/forge/api/repos/<owner>/<repo>[/...]` to the API upstream (`https://api.github.com`). `GET` and `HEAD` always;
//!   `POST`, `PUT`, `PATCH` and `DELETE` only with write; other methods `405`. GraphQL and every other path `403`.
//!
//! [`decide`] is the pure route decision; [`ForgeProxy`] does the forwarding. The guest's
//! `Authorization`, `Proxy-Authorization`, `Cookie` and `Host` never reach the upstream, a redirect
//! answers `502` and is never followed, and no log line carries a body, a credential or a path
//! beyond `/forge/git` or `/forge/api` (INV-8).

use std::{collections::BTreeSet, error::Error, sync::Arc};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Frame, Incoming},
    header::{self, HeaderMap, HeaderValue},
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    credential::{CredentialScope, CredentialSet},
    llm::BoxedBody,
};

/// The route prefix, and the `credentials.routes[].prefix` of the forge lease.
pub const FORGE_PREFIX: &str = "/forge";

/// The pinned git upstream.
pub const GITHUB_GIT_UPSTREAM: &str = "https://github.com";

/// The pinned REST upstream.
pub const GITHUB_API_UPSTREAM: &str = "https://api.github.com";

/// The envelope's `forge` object: which repositories the run may reach.
///
/// The repositories the token covers come from the paired lease's `scope.repositories` (bare names,
/// as the broker takes them); `targets` adds the owner the route needs to check paths.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeConfig {
    /// `<owner>/<repo>` of each repository, one owner for all (one App installation).
    pub targets: Vec<String>,
    /// Git upstream override; accepted only with `--allow-insecure-test`.
    #[serde(default)]
    pub git_upstream: Option<String>,
    /// REST upstream override; accepted only with `--allow-insecure-test`.
    #[serde(default)]
    pub api_upstream: Option<String>,
}

/// Why the forge route could not be set up. No variant carries a credential.
#[derive(Debug, thiserror::Error)]
pub enum ForgeError {
    /// The envelope breaks a rule.
    #[error("{0}")]
    Config(&'static str),
    /// An upstream override is not usable.
    #[error("forge {which} is invalid: {reason}")]
    Upstream {
        /// `git_upstream` or `api_upstream`.
        which: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The upstream HTTPS client could not be built.
    #[error("building the forge upstream client: {0}")]
    Client(String),
}

/// What a run may reach on the forge: one owner, its repositories, and whether it may write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeScope {
    /// Lowercase: GitHub owner and repository names are case-insensitive.
    owner: String,
    /// Lowercase bare repository names.
    repos: BTreeSet<String>,
    write: bool,
}

impl ForgeScope {
    /// Check `config` against the paired lease's narrowing.
    ///
    /// # Errors
    /// [`ForgeError::Config`] naming the rule, never a value from the envelope.
    pub fn new(config: &ForgeConfig, lease: &CredentialScope) -> Result<Self, ForgeError> {
        if config.targets.is_empty() {
            return Err(ForgeError::Config("forge.targets is empty"));
        }
        let leased: BTreeSet<String> = lease
            .repositories
            .as_ref()
            .ok_or(ForgeError::Config(
                "the /forge credentials route needs scope.repositories",
            ))?
            .iter()
            .map(|r| r.to_ascii_lowercase())
            .collect();
        let mut owner: Option<String> = None;
        let mut repos = BTreeSet::new();
        for target in &config.targets {
            let (o, r) = target
                .split_once('/')
                .filter(|(o, r)| valid_owner(o) && valid_repo(r))
                .ok_or(ForgeError::Config(
                    "forge.targets entries must be <owner>/<repo> with valid names",
                ))?;
            let o = o.to_ascii_lowercase();
            if owner.as_ref().is_some_and(|known| *known != o) {
                return Err(ForgeError::Config("forge.targets must share one owner"));
            }
            let r = r.to_ascii_lowercase();
            if !leased.contains(&r) {
                return Err(ForgeError::Config(
                    "every forge target must be in the /forge lease's scope.repositories",
                ));
            }
            owner = Some(o);
            repos.insert(r);
        }
        Ok(Self {
            owner: owner.unwrap_or_default(),
            repos,
            write: lease.grants_write(),
        })
    }

    /// Whether pushes and REST writes pass.
    pub fn write(&self) -> bool {
        self.write
    }

    fn allows(&self, owner: &str, repo: &str) -> bool {
        owner.eq_ignore_ascii_case(&self.owner) && self.repos.contains(&repo.to_ascii_lowercase())
    }
}

/// GitHub login rules: 1 to 39 of `A-Za-z0-9-`, not starting with `-`.
fn valid_owner(name: &str) -> bool {
    (1..=39).contains(&name.len())
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The broker's repository-name rule, without a `.git` suffix (the route strips one).
fn valid_repo(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && !name.to_ascii_lowercase().ends_with(".git")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Which upstream a request goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream {
    /// Smart-HTTP git.
    Git,
    /// REST API.
    Api,
}

/// The route's answer to one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Forward to `upstream` at `path` (starts with `/`) and `query`.
    Forward {
        /// Git or REST.
        upstream: Upstream,
        /// Upstream path, as the guest sent it below the route prefix.
        path: String,
        /// Query string, as sent.
        query: Option<String>,
    },
    /// Answer `status` and forward nothing.
    Deny {
        /// `400`, `403` or `405`.
        status: StatusCode,
        /// A fixed reason; never a value from the request.
        reason: &'static str,
    },
}

const fn deny(status: StatusCode, reason: &'static str) -> Decision {
    Decision::Deny { status, reason }
}

/// Whether a request path belongs to the forge route.
pub fn claims(path: &str) -> bool {
    path == FORGE_PREFIX || path.starts_with("/forge/")
}

/// The route decision for one request: pure, no I/O.
pub fn decide(scope: &ForgeScope, method: &Method, uri: &Uri, host: Option<&HeaderValue>) -> Decision {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return deny(StatusCode::BAD_REQUEST, "absolute URI rejected");
    }
    if !host.is_some_and(is_loopback_host) {
        return deny(StatusCode::BAD_REQUEST, "Host must be the loopback relay");
    }
    let path = uri.path();
    if let Err(reason) = check_path(path) {
        return deny(StatusCode::BAD_REQUEST, reason);
    }
    let query = uri.query();
    let Some(rest) = path.strip_prefix("/forge/") else {
        return deny(StatusCode::FORBIDDEN, "not a forge route");
    };
    if let Some(git) = rest.strip_prefix("git/") {
        decide_git(scope, method, git, query)
    } else if let Some(api) = rest.strip_prefix("api/") {
        decide_api(scope, method, api, query)
    } else {
        deny(StatusCode::FORBIDDEN, "not a forge route")
    }
}

fn decide_git(scope: &ForgeScope, method: &Method, rest: &str, query: Option<&str>) -> Decision {
    let mut parts = rest.splitn(3, '/');
    let (Some(owner), Some(repo), Some(tail)) = (parts.next(), parts.next(), parts.next()) else {
        return deny(StatusCode::FORBIDDEN, "not a smart-HTTP git endpoint");
    };
    let bare = strip_git_suffix(repo);
    if !scope.allows(owner, bare) {
        return deny(StatusCode::FORBIDDEN, "repository is not a target of this run");
    }
    let push = match (method, tail, query) {
        (&Method::GET, "info/refs", Some("service=git-upload-pack")) | (&Method::POST, "git-upload-pack", None) => {
            false
        }
        (&Method::GET, "info/refs", Some("service=git-receive-pack")) | (&Method::POST, "git-receive-pack", None) => {
            true
        }
        _ => return deny(StatusCode::FORBIDDEN, "not a smart-HTTP git endpoint"),
    };
    if push && !scope.write {
        return deny(StatusCode::FORBIDDEN, "push needs a lease with contents: write");
    }
    Decision::Forward {
        upstream: Upstream::Git,
        path: format!("/{rest}"),
        query: query.map(str::to_owned),
    }
}

fn decide_api(scope: &ForgeScope, method: &Method, rest: &str, query: Option<&str>) -> Decision {
    let mut parts = rest.splitn(4, '/');
    let (Some("repos"), Some(owner), Some(repo)) = (parts.next(), parts.next(), parts.next()) else {
        return deny(StatusCode::FORBIDDEN, "only /repos/<owner>/<repo> of a target");
    };
    if !scope.allows(owner, repo) {
        return deny(StatusCode::FORBIDDEN, "repository is not a target of this run");
    }
    let allowed = match *method {
        Method::GET | Method::HEAD => true,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE => scope.write,
        _ => false,
    };
    if !allowed {
        return deny(StatusCode::METHOD_NOT_ALLOWED, "method not allowed for this run");
    }
    Decision::Forward {
        upstream: Upstream::Api,
        path: format!("/{rest}"),
        query: query.map(str::to_owned),
    }
}

fn strip_git_suffix(repo: &str) -> &str {
    match repo.len().checked_sub(4) {
        Some(cut) if repo.is_char_boundary(cut) && repo[cut..].eq_ignore_ascii_case(".git") => &repo[..cut],
        _ => repo,
    }
}

/// `127.0.0.1` or `localhost`, with an optional port: what the guest relay is reached as.
fn is_loopback_host(value: &HeaderValue) -> bool {
    let Ok(host) = value.to_str() else { return false };
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return false,
        None => host,
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

/// Refuse what could change which repository or endpoint a path names: backslashes, empty, `.` and
/// `..` segments, and any percent escape of a byte other than an unreserved non-dot character.
fn check_path(path: &str) -> Result<(), &'static str> {
    if path.contains('\\') {
        return Err("backslash in path rejected");
    }
    // A trailing slash is the only empty segment allowed; any other is a double slash.
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    if trimmed
        .split('/')
        .skip(1)
        .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err("empty or dot segment in path rejected");
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let decoded = bytes
                .get(i + 1..i + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or("malformed percent escape rejected")?;
            if matches!(decoded, b'.' | b'/' | b'\\' | b'%') || decoded.is_ascii_control() {
                return Err("encoded dot, slash, backslash or control byte rejected");
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Request headers never forwarded: the guest's credentials and `Host`, method overrides (the
/// method gate checks the request line only), and hop-by-hop headers.
const STRIPPED_REQUEST: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Response headers never returned: hop-by-hop headers, and `location` (no redirect reaches the guest).
const STRIPPED_RESPONSE: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "location",
];

/// The `/forge` reverse proxy.
pub struct ForgeProxy {
    scope: ForgeScope,
    git: Url,
    api: Url,
    client: reqwest::Client,
    credentials: Arc<CredentialSet>,
}

impl std::fmt::Debug for ForgeProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeProxy")
            .field("scope", &self.scope)
            .field("git", &self.git.as_str())
            .field("api", &self.api.as_str())
            .finish_non_exhaustive()
    }
}

impl ForgeProxy {
    /// Build the route for `config`, whose lease is narrowed by `lease` and held in `credentials`
    /// under [`FORGE_PREFIX`].
    ///
    /// # Errors
    /// A bad `config` ([`ForgeScope::new`]), an upstream override without `allow_insecure_test`,
    /// or a client that cannot be built.
    pub fn new(
        config: &ForgeConfig,
        lease: &CredentialScope,
        credentials: Arc<CredentialSet>,
        allow_insecure_test: bool,
    ) -> Result<Self, ForgeError> {
        let scope = ForgeScope::new(config, lease)?;
        let git = upstream(
            "git_upstream",
            config.git_upstream.as_deref(),
            GITHUB_GIT_UPSTREAM,
            allow_insecure_test,
        )?;
        let api = upstream(
            "api_upstream",
            config.api_upstream.as_deref(),
            GITHUB_API_UPSTREAM,
            allow_insecure_test,
        )?;
        let client = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .build()
            .map_err(|e| {
                let mut text = e.to_string();
                let mut source = Error::source(&e);
                while let Some(cause) = source {
                    text.push_str(": ");
                    text.push_str(&cause.to_string());
                    source = cause.source();
                }
                ForgeError::Client(text)
            })?;
        Ok(Self {
            scope,
            git,
            api,
            client,
            credentials,
        })
    }

    /// Route, inject and forward one guest request.
    pub async fn handle_request(&self, req: Request<Incoming>) -> Response<BoxedBody> {
        let route = route_label(req.uri().path());
        let decision = decide(&self.scope, req.method(), req.uri(), req.headers().get(header::HOST));
        let (upstream, path, query) = match decision {
            Decision::Forward { upstream, path, query } => (upstream, path, query),
            Decision::Deny { status, reason } => {
                tracing::info!(route, status = status.as_u16(), reason, "forge request refused");
                return text_response(status, reason);
            }
        };
        let Some(token) = self.credentials.token(FORGE_PREFIX) else {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "credential unavailable");
        };
        let (base, auth) = match upstream {
            Upstream::Git => {
                let mut pair = Zeroizing::new(String::from("x-access-token:"));
                pair.push_str(token.as_str());
                let mut value = Zeroizing::new(String::from("Basic "));
                value.push_str(&base64_encode(pair.as_bytes()));
                (&self.git, value)
            }
            Upstream::Api => {
                let mut value = Zeroizing::new(String::from("Bearer "));
                value.push_str(token.as_str());
                (&self.api, value)
            }
        };
        let Ok(mut auth) = HeaderValue::from_str(&auth) else {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "invalid credential header value");
        };
        auth.set_sensitive(true);

        let mut target = base.clone();
        target.set_path(&path);
        target.set_query(query.as_deref());

        let mut headers = HeaderMap::new();
        for (name, value) in req.headers() {
            if !STRIPPED_REQUEST.contains(&name.as_str()) {
                headers.append(name.clone(), value.clone());
            }
        }
        headers.insert(header::AUTHORIZATION, auth);

        let method = req.method().clone();
        let body = reqwest::Body::wrap_stream(req.into_body().into_data_stream());
        let upstream_resp = match self
            .client
            .request(method, target)
            .headers(headers)
            .body(body)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(_) => {
                // The error text names the URL, a path beyond the route prefix (INV-8).
                tracing::warn!(route, "forge upstream request failed");
                return text_response(StatusCode::BAD_GATEWAY, "upstream request failed");
            }
        };
        // A redirect is never followed or passed on. 304 is a 3xx but not a redirect: it answers a
        // conditional read and carries no Location to follow.
        if upstream_resp.status().is_redirection() && upstream_resp.status() != reqwest::StatusCode::NOT_MODIFIED {
            tracing::warn!(route, "forge upstream answered a redirect; not followed");
            return text_response(StatusCode::BAD_GATEWAY, "upstream redirect refused");
        }
        let status = StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut resp = Response::builder().status(status);
        if let Some(out) = resp.headers_mut() {
            for (name, value) in upstream_resp.headers() {
                if !STRIPPED_RESPONSE.contains(&name.as_str()) {
                    out.append(name.clone(), value.clone());
                }
            }
        }
        let body = BodyExt::boxed(StreamBody::new(upstream_resp.bytes_stream().map(|item| {
            item.map(Frame::data)
                .map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)
        })));
        resp.body(body)
            .unwrap_or_else(|_| text_response(StatusCode::INTERNAL_SERVER_ERROR, "failed to build response"))
    }
}

/// The route prefix a log line may name (INV-8).
fn route_label(path: &str) -> &'static str {
    if path.starts_with("/forge/git/") {
        "/forge/git"
    } else if path.starts_with("/forge/api/") {
        "/forge/api"
    } else {
        FORGE_PREFIX
    }
}

/// The pinned `default`, or an override: only with `allow_insecure_test`, `http` or `https`, a
/// bare origin.
fn upstream(
    which: &'static str,
    raw: Option<&str>,
    default: &str,
    allow_insecure_test: bool,
) -> Result<Url, ForgeError> {
    let Some(raw) = raw else {
        return Url::parse(default).map_err(|_| ForgeError::Upstream {
            which,
            reason: "the pinned default does not parse",
        });
    };
    let bad = |reason| ForgeError::Upstream { which, reason };
    if !allow_insecure_test {
        return Err(bad("an override needs --allow-insecure-test"));
    }
    let url = Url::parse(raw).map_err(|_| bad("not a URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(bad("must be an http(s) origin"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(bad("must not carry userinfo, a query or a fragment"));
    }
    if url.path() != "/" {
        return Err(bad("must be a bare origin"));
    }
    Ok(url)
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<BoxedBody> {
    let body = Full::new(Bytes::from_static(msg.as_bytes()))
        .map_err(|never: std::convert::Infallible| -> Box<dyn Error + Send + Sync> { match never {} })
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// Standard base64 with padding, into zeroizing memory: the credential header must not linger.
fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |n: u32, shift: u32| char::from(ALPHABET[((n >> shift) & 0x3f) as usize]);
    let mut out = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
    for chunk in input.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        out.push(sextet(n, 18));
        out.push(sextet(n, 12));
        out.push(if chunk.len() > 1 { sextet(n, 6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(n, 0) } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;

    use super::*;

    fn lease(repos: &[&str], contents: Option<&str>) -> CredentialScope {
        CredentialScope {
            repositories: Some(repos.iter().map(|r| (*r).to_owned()).collect()),
            permissions: contents.map(|c| HashMap::from([("contents".to_owned(), c.to_owned())])),
        }
    }

    fn config(targets: &[&str]) -> ForgeConfig {
        ForgeConfig {
            targets: targets.iter().map(|t| (*t).to_owned()).collect(),
            git_upstream: None,
            api_upstream: None,
        }
    }

    fn scope(write: bool) -> ForgeScope {
        let contents = if write { "write" } else { "read" };
        ForgeScope::new(&config(&["Acme/Widget"]), &lease(&["widget"], Some(contents))).expect("valid scope")
    }

    fn run(scope: &ForgeScope, method: &str, target: &str) -> Decision {
        let method = Method::from_bytes(method.as_bytes()).expect("method");
        let uri: Uri = target.parse().expect("uri");
        decide(scope, &method, &uri, Some(&HeaderValue::from_static("127.0.0.1:3129")))
    }

    fn status(decision: &Decision) -> u16 {
        match decision {
            Decision::Forward { .. } => 200,
            Decision::Deny { status, .. } => status.as_u16(),
        }
    }

    #[rstest]
    #[case(
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-upload-pack",
        Upstream::Git,
        "/acme/widget.git/info/refs"
    )]
    #[case(
        "POST",
        "/forge/git/acme/widget/git-upload-pack",
        Upstream::Git,
        "/acme/widget/git-upload-pack"
    )]
    #[case(
        "POST",
        "/forge/git/ACME/WIDGET.GIT/git-upload-pack",
        Upstream::Git,
        "/ACME/WIDGET.GIT/git-upload-pack"
    )]
    #[case("GET", "/forge/api/repos/acme/widget", Upstream::Api, "/repos/acme/widget")]
    #[case("GET", "/forge/api/repos/acme/widget/", Upstream::Api, "/repos/acme/widget/")]
    #[case(
        "GET",
        "/forge/api/repos/acme/widget/contents/a%20b",
        Upstream::Api,
        "/repos/acme/widget/contents/a%20b"
    )]
    fn reads_forward_the_path_as_sent(
        #[case] method: &str,
        #[case] target: &str,
        #[case] upstream: Upstream,
        #[case] path: &str,
    ) {
        match run(&scope(false), method, target) {
            Decision::Forward {
                upstream: u, path: p, ..
            } => {
                assert_eq!(u, upstream);
                assert_eq!(p, path);
            }
            other => panic!("{target}: {other:?}"),
        }
    }

    #[rstest]
    #[case::receive_refs("GET", "/forge/git/acme/widget.git/info/refs?service=git-receive-pack", 403)]
    #[case::receive_pack("POST", "/forge/git/acme/widget.git/git-receive-pack", 403)]
    #[case::rest_put("PUT", "/forge/api/repos/acme/widget/contents/x", 405)]
    #[case::rest_delete("DELETE", "/forge/api/repos/acme/widget", 405)]
    fn writes_need_contents_write(#[case] method: &str, #[case] target: &str, #[case] read_only: u16) {
        assert_eq!(status(&run(&scope(false), method, target)), read_only);
        assert_eq!(status(&run(&scope(true), method, target)), 200);
    }

    #[rstest]
    #[case::wrong_method_refs("POST", "/forge/git/acme/widget.git/info/refs?service=git-upload-pack")]
    #[case::wrong_method_pack("GET", "/forge/git/acme/widget.git/git-upload-pack")]
    #[case::query_on_pack("POST", "/forge/git/acme/widget.git/git-upload-pack?x=1")]
    #[case::repo_only("GET", "/forge/git/acme/widget.git")]
    #[case::owner_only("GET", "/forge/git/acme")]
    #[case::double_suffix("GET", "/forge/git/acme/widget.git.git/info/refs?service=git-upload-pack")]
    #[case::graphql("POST", "/forge/api/graphql")]
    #[case::orgs("GET", "/forge/api/orgs/acme/repos")]
    #[case::repos_listing("GET", "/forge/api/repos")]
    fn other_endpoints_are_forbidden(#[case] method: &str, #[case] target: &str) {
        assert_eq!(status(&run(&scope(true), method, target)), 403, "{target}");
    }

    #[rstest]
    #[case::trailing_slash_after_double("/forge/api/repos/acme//widget/")]
    #[case::percent_percent("/forge/api/repos/acme/widget/%25")]
    #[case::malformed_escape("/forge/api/repos/acme/widget/%zz")]
    #[case::short_escape("/forge/api/repos/acme/widget/%2")]
    #[case::encoded_tab("/forge/api/repos/acme/widget/%09")]
    #[case::dot_dot_trailing("/forge/api/repos/acme/widget/../")]
    fn unsafe_paths_are_bad_requests(#[case] target: &str) {
        assert_eq!(status(&run(&scope(true), "GET", target)), 400, "{target}");
    }

    #[rstest]
    #[case("127.0.0.1", true)]
    #[case("127.0.0.1:3129", true)]
    #[case("localhost:3129", true)]
    #[case("127.0.0.1:", false)]
    #[case("127.0.0.1:x", false)]
    #[case("127.0.0.2", false)]
    #[case("[::1]:3129", false)]
    #[case("github.com", false)]
    fn host_must_be_the_loopback_relay(#[case] host: &'static str, #[case] ok: bool) {
        assert_eq!(is_loopback_host(&HeaderValue::from_static(host)), ok, "{host}");
    }

    #[rstest]
    #[case::no_targets(&[], &["widget"])]
    #[case::bare(&["widget"], &["widget"])]
    #[case::three_parts(&["acme/widget/x"], &["widget"])]
    #[case::git_suffix(&["acme/widget.git"], &["widget.git"])]
    #[case::dot_dot(&["acme/.."], &[".."])]
    #[case::bad_owner(&["-acme/widget"], &["widget"])]
    #[case::not_leased(&["acme/gadget"], &["widget"])]
    #[case::two_owners(&["acme/widget", "other/widget"], &["widget"])]
    fn a_bad_config_is_refused(#[case] targets: &[&str], #[case] repos: &[&str]) {
        assert!(
            ForgeScope::new(&config(targets), &lease(repos, None)).is_err(),
            "{targets:?}"
        );
    }

    #[test]
    fn a_lease_without_repositories_is_refused() {
        let lease = CredentialScope::default();
        assert!(ForgeScope::new(&config(&["acme/widget"]), &lease).is_err());
    }

    #[rstest]
    #[case::none(None, false)]
    #[case::read(Some("read"), false)]
    #[case::write(Some("write"), true)]
    fn write_follows_contents_permission(#[case] contents: Option<&str>, #[case] write: bool) {
        let scope = ForgeScope::new(&config(&["acme/widget"]), &lease(&["widget"], contents)).expect("scope");
        assert_eq!(scope.write(), write);
    }

    #[test]
    fn pull_requests_write_alone_does_not_open_the_gate() {
        let lease = CredentialScope {
            repositories: Some(vec!["widget".into()]),
            permissions: Some(HashMap::from([("pull_requests".into(), "write".into())])),
        };
        assert!(!lease.grants_write());
    }

    #[rstest]
    #[case(None, true)]
    #[case(Some("http://127.0.0.1:9"), false)]
    fn an_override_needs_the_test_flag(#[case] raw: Option<&str>, #[case] ok_without_flag: bool) {
        assert_eq!(
            upstream("git_upstream", raw, GITHUB_GIT_UPSTREAM, false).is_ok(),
            ok_without_flag
        );
        assert!(upstream("git_upstream", raw, GITHUB_GIT_UPSTREAM, true).is_ok());
    }

    #[rstest]
    #[case::path("http://127.0.0.1:9/base")]
    #[case::userinfo("http://u:p@127.0.0.1:9")]
    #[case::query("http://127.0.0.1:9/?a=1")]
    #[case::scheme("ftp://127.0.0.1:9")]
    fn a_bad_override_is_refused_even_with_the_flag(#[case] raw: &str) {
        assert!(
            upstream("git_upstream", Some(raw), GITHUB_GIT_UPSTREAM, true).is_err(),
            "{raw}"
        );
    }

    #[rstest]
    #[case(b"", "")]
    #[case(b"f", "Zg==")]
    #[case(b"fo", "Zm8=")]
    #[case(b"foo", "Zm9v")]
    #[case(b"x-access-token:tok", "eC1hY2Nlc3MtdG9rZW46dG9r")]
    fn base64_matches_rfc4648(#[case] input: &[u8], #[case] expected: &str) {
        assert_eq!(base64_encode(input).as_str(), expected);
    }

    proptest::proptest! {
        /// Whatever the guest sends, a forwarded request names a target repository at the start of
        /// its path, and carries no dot segment, empty segment or encoded separator.
        #[test]
        fn a_forwarded_path_always_names_a_target(path in "/forge/(git|api)/[a-zA-Z0-9%./_-]{0,40}") {
            let Ok(uri) = path.parse::<Uri>() else { return Ok(()) };
            for method in ["GET", "POST", "PUT"] {
                if let Decision::Forward { upstream, path: p, .. } = run(&scope(true), method, &uri.to_string()) {
                    let lower = p.to_ascii_lowercase();
                    let expected = match upstream {
                        Upstream::Git => "/acme/widget",
                        Upstream::Api => "/repos/acme/widget",
                    };
                    proptest::prop_assert!(lower.starts_with(expected), "{p}");
                    proptest::prop_assert!(!lower.contains("%2f") && !lower.contains("%2e") && !lower.contains("//"));
                    proptest::prop_assert!(!p.split('/').any(|s| s == "." || s == ".."));
                }
            }
        }
    }
}
