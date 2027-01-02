//! Block 6 E2E Integration Test: Unified credential-broker LLM and forge routes.
//!
//! Verifies that `CredentialsConfig` carrying both `/forge` and broker LLM routes
//! (`/anthropic`, `/openai`, `/gemini`, `/openrouter/api`) successfully:
//! 1. Mints dynamic leases for all routes from the credential broker.
//! 2. Serves requests through `LlmProxy::with_credentials`.
//! 3. Strips spoofed guest authentication headers.
//! 4. Injects broker-supplied bearer tokens and extra headers (e.g. `anthropic-beta`).
//! 5. Releases all active leases on shutdown / release_all (INV-2, INV-7).

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::Result;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_broker_client::{BrokerError, DeliveryMode, InjectionSpec, Lease, LeaseRequest, Revalidation, RouteSpec};
use sandy_egress_proxy::{
    LlmAuthHeader, LlmProxy, LlmRoute, LlmSourceRoute, RouteSource,
    credential::{Clock, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker},
    forge::{self, ForgeConfig, ForgeProxy},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
};
use zeroize::Zeroizing;

struct FakeClock(Mutex<(SystemTime, Duration)>);

impl FakeClock {
    fn new() -> Self {
        Self(Mutex::new((SystemTime::now(), Duration::ZERO)))
    }
}

impl Clock for FakeClock {
    fn wall(&self) -> SystemTime {
        self.0.lock().expect("clock lock").0
    }

    fn mono(&self) -> Duration {
        self.0.lock().expect("clock lock").1
    }
}

struct MultiRouteMockBroker {
    clock: Arc<FakeClock>,
    upstreams: HashMap<String, String>,
    released: Mutex<Vec<String>>,
}

impl MultiRouteMockBroker {
    fn new(clock: Arc<FakeClock>, upstreams: HashMap<String, String>) -> Self {
        Self {
            clock,
            upstreams,
            released: Mutex::new(Vec::new()),
        }
    }

    fn released_leases(&self) -> Vec<String> {
        self.released.lock().expect("lock").clone()
    }
}

impl LeaseBroker for MultiRouteMockBroker {
    fn mint(&self, req: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        let target = req.target.clone();
        let upstream_url = self
            .upstreams
            .get(&target)
            .cloned()
            .unwrap_or_else(|| "http://127.0.0.1:9999".into());

        let (token, injection) = match target.as_str() {
            "api.anthropic.com" => (
                "anthropic-broker-secret",
                Some(InjectionSpec {
                    header_name: "Authorization".into(),
                    scheme: Some("Bearer".into()),
                    extra_headers: BTreeMap::from([("anthropic-beta".into(), "oauth-2025-04-20".into())]),
                }),
            ),
            "api.openai.com" => (
                "openai-broker-secret",
                Some(InjectionSpec {
                    header_name: "Authorization".into(),
                    scheme: Some("Bearer".into()),
                    extra_headers: BTreeMap::new(),
                }),
            ),
            "generativelanguage.googleapis.com" => (
                "gemini-broker-secret",
                Some(InjectionSpec {
                    header_name: "x-goog-api-key".into(),
                    scheme: None,
                    extra_headers: BTreeMap::new(),
                }),
            ),
            "openrouter.ai" => (
                "openrouter-broker-secret",
                Some(InjectionSpec {
                    header_name: "Authorization".into(),
                    scheme: Some("Bearer".into()),
                    extra_headers: BTreeMap::new(),
                }),
            ),
            "github-main" => (
                "forge-broker-secret",
                Some(InjectionSpec {
                    header_name: "Authorization".into(),
                    scheme: Some("Bearer".into()),
                    extra_headers: BTreeMap::new(),
                }),
            ),
            _ => ("unknown-secret", None),
        };

        let lease = Lease {
            lease_id: format!("lease-{}", target.replace('.', "-")),
            token: Some(Zeroizing::new(token.into())),
            expires_at: self.clock.wall() + Duration::from_secs(3600),
            route: Some(RouteSpec {
                upstream_url,
                delivery_mode: DeliveryMode::Direct,
                injection,
            }),
        };

        async move { Ok(lease) }
    }

    async fn revalidate(&self, _: &str) -> Result<Revalidation, BrokerError> {
        Ok(Revalidation::Active {
            expires_at: SystemTime::now() + Duration::from_secs(3600),
        })
    }

    fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send {
        self.released.lock().expect("lock").push(lease_id.to_string());
        async move { Ok(()) }
    }
}

async fn start_echo_upstream() -> Result<(String, Arc<Mutex<HashMap<String, String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let captured = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let captured = Arc::clone(&captured_clone);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let mut map = HashMap::new();
                for (k, v) in req.headers() {
                    map.insert(k.as_str().to_string(), v.to_str().unwrap_or("").to_string());
                }
                *captured.lock().unwrap() = map;
                async move { Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("upstream-ok")))) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });

    Ok((format!("http://127.0.0.1:{port}"), captured))
}

async fn serve_proxy(llm: Arc<LlmProxy>, forge: Arc<ForgeProxy>, sock: &Path) -> Result<()> {
    let listener = UnixListener::bind(sock)?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let llm = Arc::clone(&llm);
            let forge = Arc::clone(&forge);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let llm = Arc::clone(&llm);
                    let forge = Arc::clone(&forge);
                    async move {
                        let resp = if forge::claims(req.uri().path()) {
                            forge.handle_request(req).await
                        } else {
                            llm.handle_request(req).await
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok(())
}

async fn send_request(sock: &Path, method: &str, path: &str, extra_headers: &[(&str, &str)]) -> Result<String> {
    let mut client = UnixStream::connect(sock).await?;
    let mut req_bytes =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n");
    for (k, v) in extra_headers {
        req_bytes.push_str(&format!("{k}: {v}\r\n"));
    }
    req_bytes.push_str("\r\n");

    client.write_all(req_bytes.as_bytes()).await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut resp)).await??;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

async fn post_request(sock: &Path, path: &str, extra_headers: &[(&str, &str)]) -> Result<String> {
    send_request(sock, "POST", path, extra_headers).await
}

#[tokio::test]
async fn unified_broker_e2e_should_serve_all_llm_routes_inject_tokens_and_release_on_shutdown() -> Result<()> {
    // 1. Spin up echo upstreams for all routes
    let (anthropic_url, anthropic_headers) = start_echo_upstream().await?;
    let (openai_url, openai_headers) = start_echo_upstream().await?;
    let (gemini_url, gemini_headers) = start_echo_upstream().await?;
    let (openrouter_url, openrouter_headers) = start_echo_upstream().await?;
    let (forge_url, forge_headers) = start_echo_upstream().await?;

    let mut upstreams = HashMap::new();
    upstreams.insert("api.anthropic.com".to_string(), anthropic_url);
    upstreams.insert("api.openai.com".to_string(), openai_url);
    upstreams.insert("generativelanguage.googleapis.com".to_string(), gemini_url);
    upstreams.insert("openrouter.ai".to_string(), openrouter_url);
    upstreams.insert("github-main".to_string(), forge_url.clone());

    let clock = Arc::new(FakeClock::new());
    let broker = Arc::new(MultiRouteMockBroker::new(Arc::clone(&clock), upstreams));

    // 2. Build CredentialsConfig containing forge + all LLM routes
    let forge_scope = CredentialScope {
        repositories: Some(vec!["widget".into()]),
        permissions: Some(HashMap::from([("metadata".into(), "read".into())])),
    };
    let config = CredentialsConfig {
        broker_url: "https://broker.example:8443".into(),
        ca_path: "/etc/sandy/broker-ca.pem".into(),
        client_cert_path: "/etc/sandy/runner.pem".into(),
        client_key_path: "/etc/sandy/runner.key".into(),
        run_id: "job-unified-e2e-1".into(),
        profile: Some("antigravity".into()),
        max_run_secs: Some(600),
        routes: vec![
            CredentialRoute {
                prefix: "/forge".into(),
                source: "forge".into(),
                target: "github-main".into(),
                scope: forge_scope.clone(),
            },
            CredentialRoute {
                prefix: "/anthropic".into(),
                source: "kv-pool".into(),
                target: "api.anthropic.com".into(),
                scope: CredentialScope::default(),
            },
            CredentialRoute {
                prefix: "/gemini".into(),
                source: "kv".into(),
                target: "generativelanguage.googleapis.com".into(),
                scope: CredentialScope::default(),
            },
            CredentialRoute {
                prefix: "/openai".into(),
                source: "kv".into(),
                target: "api.openai.com".into(),
                scope: CredentialScope::default(),
            },
            CredentialRoute {
                prefix: "/openrouter/api".into(),
                source: "kv".into(),
                target: "openrouter.ai".into(),
                scope: CredentialScope::default(),
            },
        ],
    };

    let dyn_clock: Arc<dyn Clock + Send + Sync> = Arc::clone(&clock) as _;
    let source = CredentialSource::fetch(Arc::clone(&broker), dyn_clock, &config).await?;

    // 3. Configure LlmRoutes with RouteSource::Broker
    let routes = vec![
        LlmRoute::Source(LlmSourceRoute {
            prefix: "/anthropic".into(),
            upstream: "http://127.0.0.1:9".into(), // overridden by broker route
            auth_header: LlmAuthHeader::AuthorizationBearer,
            source: RouteSource::Broker,
            models: Vec::new(),
        }),
        LlmRoute::Source(LlmSourceRoute {
            prefix: "/gemini".into(),
            upstream: "http://127.0.0.1:9".into(),
            auth_header: LlmAuthHeader::XGoogApiKey,
            source: RouteSource::Broker,
            models: Vec::new(),
        }),
        LlmRoute::Source(LlmSourceRoute {
            prefix: "/openai".into(),
            upstream: "http://127.0.0.1:9".into(),
            auth_header: LlmAuthHeader::AuthorizationBearer,
            source: RouteSource::Broker,
            models: Vec::new(),
        }),
        LlmRoute::Source(LlmSourceRoute {
            prefix: "/openrouter/api".into(),
            upstream: "http://127.0.0.1:9".into(),
            auth_header: LlmAuthHeader::AuthorizationBearer,
            source: RouteSource::Broker,
            models: Vec::new(),
        }),
    ];

    let proxy = Arc::new(LlmProxy::with_credentials(&routes, Some(source.credentials()), true)?);
    let forge = Arc::new(ForgeProxy::new(
        &ForgeConfig {
            targets: vec!["acme/widget".into()],
            git_upstream: None,
            api_upstream: Some(forge_url),
        },
        &forge_scope,
        source.credentials(),
        true,
    )?);
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("unified_proxy.sock");
    serve_proxy(proxy, forge, &sock).await?;

    // 4. Test Anthropic route: strips guest headers, injects Authorization: Bearer and anthropic-beta
    let resp = post_request(
        &sock,
        "/anthropic/v1/messages",
        &[
            ("Authorization", "Bearer spoofed-token"),
            ("x-api-key", "spoofed-key"),
            ("anthropic-beta", "guest-beta"),
        ],
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "anthropic response: {resp}");
    let headers = anthropic_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer anthropic-broker-secret")
    );
    assert_eq!(
        headers.get("anthropic-beta").map(String::as_str),
        Some("guest-beta,oauth-2025-04-20")
    );
    assert_eq!(headers.get("x-api-key"), None);

    // 5. Test OpenAI route: injects Authorization: Bearer
    let resp = post_request(
        &sock,
        "/openai/v1/chat/completions",
        &[("Authorization", "Bearer spoofed-openai-token")],
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "openai response: {resp}");
    let headers = openai_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer openai-broker-secret")
    );

    // 6. Test Gemini route: injects x-goog-api-key
    let resp = post_request(
        &sock,
        "/gemini/v1/models/gemini-pro:generateContent",
        &[("x-goog-api-key", "spoofed-gemini-key")],
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "gemini response: {resp}");
    let headers = gemini_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("x-goog-api-key").map(String::as_str),
        Some("gemini-broker-secret")
    );

    // 7. Test OpenRouter route: injects Authorization: Bearer
    let resp = post_request(
        &sock,
        "/openrouter/api/v1/chat/completions",
        &[("Authorization", "Bearer spoofed-or-token")],
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "openrouter response: {resp}");
    let headers = openrouter_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer openrouter-broker-secret")
    );

    // 8. Test scoped ForgeProxy route (in-scope allowed, out-of-scope refused)
    let resp = send_request(
        &sock,
        "GET",
        "/forge/api/repos/acme/widget",
        &[("Authorization", "Bearer spoofed-forge-token")],
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "forge response: {resp}");
    let headers = forge_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer forge-broker-secret")
    );
    let denied = send_request(&sock, "GET", "/forge/api/repos/other/repo", &[]).await?;
    assert!(
        denied.starts_with("HTTP/1.1 403"),
        "out-of-scope forge refused: {denied}"
    );

    // 9. Shutdown & Lease Release: release_all releases all 5 leases on broker
    source.release_all().await;
    let mut released = broker.released_leases();
    released.sort();
    assert_eq!(
        released,
        vec![
            "lease-api-anthropic-com",
            "lease-api-openai-com",
            "lease-generativelanguage-googleapis-com",
            "lease-github-main",
            "lease-openrouter-ai",
        ]
    );

    // After release, subsequent requests are refused with 503
    let resp = post_request(&sock, "/anthropic/v1/messages", &[]).await?;
    assert!(resp.starts_with("HTTP/1.1 503"), "refused after release: {resp}");

    Ok(())
}
