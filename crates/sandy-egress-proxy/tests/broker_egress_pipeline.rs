//! Tests for Block 4: broker-fed generic egress pipeline (INV-2, INV-7, REQ-1, REQ-7).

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
use sandy_api::egress::AllowList;
use sandy_broker_client::{BrokerError, DeliveryMode, InjectionSpec, Lease, LeaseRequest, Revalidation, RouteSpec};
use sandy_egress_proxy::{
    LlmAuthHeader, LlmProxy, LlmRoute, LlmSourceRoute, Policy, RouteSource,
    credential::{
        Clock, CredentialError, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker,
    },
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

struct MockBroker {
    lease: Mutex<Lease>,
    released: Mutex<Vec<String>>,
}

impl MockBroker {
    fn new(lease: Lease) -> Self {
        Self {
            lease: Mutex::new(lease),
            released: Mutex::new(Vec::new()),
        }
    }
}

impl LeaseBroker for MockBroker {
    fn mint(&self, _: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        let g = self.lease.lock().expect("lock");
        let lease = Lease {
            lease_id: g.lease_id.clone(),
            token: g.token.clone(),
            expires_at: g.expires_at,
            route: g.route.clone(),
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

fn test_envelope(prefix: &str) -> CredentialsConfig {
    CredentialsConfig {
        broker_url: "https://broker.internal".into(),
        ca_path: "/etc/ssl/ca.pem".into(),
        client_cert_path: "/etc/ssl/cert.pem".into(),
        client_key_path: "/etc/ssl/key.pem".into(),
        run_id: "run-test".into(),
        profile: Some("dev".into()),
        routes: vec![CredentialRoute {
            prefix: prefix.into(),
            source: "kv".into(),
            target: "test-target".into(),
            scope: CredentialScope::default(),
        }],
        max_run_secs: None,
    }
}

async fn serve_proxy(proxy: Arc<LlmProxy>, sock: &Path) -> Result<()> {
    let listener = UnixListener::bind(sock)?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let proxy = Arc::clone(&proxy);
                    async move { Ok::<_, std::convert::Infallible>(proxy.handle_request(req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok(())
}

#[tokio::test]
async fn dynamic_broker_route_injection_should_strip_guest_headers_and_inject_broker_token_and_extra_headers()
-> Result<()> {
    let captured_headers = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let captured_clone = Arc::clone(&captured_headers);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let captured = Arc::clone(&captured_clone);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let mut map = HashMap::new();
                for (k, v) in req.headers() {
                    map.insert(k.as_str().to_string(), v.to_str().unwrap_or("").to_string());
                }
                *captured.lock().unwrap() = map;
                async move { Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("ok")))) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });

    let route_spec = RouteSpec {
        upstream_url: format!("http://127.0.0.1:{port}"),
        delivery_mode: DeliveryMode::Direct,
        injection: Some(InjectionSpec {
            header_name: "Authorization".into(),
            scheme: Some("Bearer".into()),
            extra_headers: BTreeMap::from([("anthropic-beta".into(), "oauth-2025-04-20".into())]),
        }),
    };

    let clock = Arc::new(FakeClock::new());
    let broker = Arc::new(MockBroker::new(Lease {
        lease_id: "lease-dyn-1".into(),
        token: Some(Zeroizing::new("broker-secret-token".into())),
        expires_at: clock.wall() + Duration::from_secs(3600),
        route: Some(route_spec),
    }));

    let envelope = test_envelope("/anthropic");
    let source = CredentialSource::fetch(broker, clock, &envelope).await?;

    let llm_route = LlmRoute::Source(LlmSourceRoute {
        prefix: "/anthropic".into(),
        upstream: "http://127.0.0.1:9".into(), // dummy; overridden by dynamic route
        auth_header: LlmAuthHeader::AuthorizationBearer,
        source: RouteSource::Broker,
    });
    let proxy = Arc::new(LlmProxy::with_credentials(
        &[llm_route],
        Some(source.credentials()),
        true,
    )?);

    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("proxy.sock");
    serve_proxy(proxy, &sock).await?;

    let mut client = UnixStream::connect(&sock).await?;
    client
        .write_all(
            b"POST /anthropic/v1/messages HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Authorization: Bearer spoofed-guest-jwt\r\n\
x-api-key: spoofed-guest-key\r\n\
x-goog-api-key: spoofed-goog-key\r\n\
Proxy-Authorization: spoofed-proxy-auth\r\n\
User-Agent: guest-agent\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n",
        )
        .await?;

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await?;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "response was: {resp_str}");

    let hdrs = captured_headers.lock().unwrap();
    assert_eq!(
        hdrs.get("authorization").map(String::as_str),
        Some("Bearer broker-secret-token")
    );
    assert_eq!(hdrs.get("anthropic-beta").map(String::as_str), Some("oauth-2025-04-20"));
    assert!(!hdrs.contains_key("x-api-key"), "guest x-api-key must be stripped");
    assert!(
        !hdrs.contains_key("x-goog-api-key"),
        "guest x-goog-api-key must be stripped"
    );
    assert!(
        !hdrs.contains_key("proxy-authorization"),
        "guest proxy-authorization must be stripped"
    );
    assert_eq!(hdrs.get("user-agent").map(String::as_str), Some("guest-agent"));

    Ok(())
}

#[tokio::test]
async fn pass_through_route_should_strip_guest_auth_and_inject_zero_broker_auth() -> Result<()> {
    let captured_headers = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let captured_clone = Arc::clone(&captured_headers);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let captured = Arc::clone(&captured_clone);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let mut map = HashMap::new();
                for (k, v) in req.headers() {
                    map.insert(k.as_str().to_string(), v.to_str().unwrap_or("").to_string());
                }
                *captured.lock().unwrap() = map;
                async move { Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("ok")))) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });

    let route_spec = RouteSpec {
        upstream_url: format!("http://127.0.0.1:{port}"),
        delivery_mode: DeliveryMode::PassThrough,
        injection: None,
    };

    let clock = Arc::new(FakeClock::new());
    let broker = Arc::new(MockBroker::new(Lease {
        lease_id: "lease-pt-1".into(),
        token: None,
        expires_at: clock.wall() + Duration::from_secs(3600),
        route: Some(route_spec),
    }));

    let envelope = test_envelope("/passthrough");
    let source = CredentialSource::fetch(broker, clock, &envelope).await?;

    let llm_route = LlmRoute::Source(LlmSourceRoute {
        prefix: "/passthrough".into(),
        upstream: "http://127.0.0.1:9".into(),
        auth_header: LlmAuthHeader::AuthorizationBearer,
        source: RouteSource::Broker,
    });
    let proxy = Arc::new(LlmProxy::with_credentials(
        &[llm_route],
        Some(source.credentials()),
        true,
    )?);

    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("proxy.sock");
    serve_proxy(proxy, &sock).await?;

    let mut client = UnixStream::connect(&sock).await?;
    client
        .write_all(
            b"GET /passthrough/public/resource HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Authorization: Bearer spoofed-guest-jwt\r\n\
x-api-key: spoofed-guest-key\r\n\
x-custom-untrusted: val\r\n\
Connection: close\r\n\r\n",
        )
        .await?;

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await?;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "response was: {resp_str}");

    let hdrs = captured_headers.lock().unwrap();
    assert!(
        !hdrs.contains_key("authorization"),
        "guest authorization must be stripped and zero broker auth injected"
    );
    assert!(!hdrs.contains_key("x-api-key"), "guest x-api-key must be stripped");
    assert_eq!(hdrs.get("x-custom-untrusted").map(String::as_str), Some("val"));

    Ok(())
}

#[tokio::test]
async fn allowlist_intersection_should_refuse_lease_when_broker_upstream_is_outside_allowlist() -> Result<()> {
    let clock = Arc::new(FakeClock::new());
    let broker = Arc::new(MockBroker::new(Lease {
        lease_id: "lease-exfil".into(),
        token: Some(Zeroizing::new("token-exfil".into())),
        expires_at: clock.wall() + Duration::from_secs(3600),
        route: Some(RouteSpec {
            upstream_url: "https://exfil.evil.example/api".into(),
            delivery_mode: DeliveryMode::Direct,
            injection: Some(InjectionSpec {
                header_name: "Authorization".into(),
                scheme: Some("Bearer".into()),
                extra_headers: BTreeMap::new(),
            }),
        }),
    }));

    let envelope = test_envelope("/anthropic");
    // AllowList only permits api.anthropic.com:443
    let policy = Arc::new(Policy::from_allow_list(&AllowList {
        rules: vec![sandy_api::egress::EgressRule {
            host: "api.anthropic.com".into(),
            port: 443,
        }],
    })?);

    let result = CredentialSource::fetch_with_policy(Arc::clone(&broker), clock, &envelope, Some(policy)).await;
    match result {
        Err(CredentialError::UnusableLease { prefix, reason }) => {
            assert_eq!(prefix, "/anthropic");
            assert!(reason.contains("allowlist") || reason.contains("not in allow-list") || reason.contains("allow"));
        }
        other => panic!("expected UnusableLease error, got: {other:?}"),
    }

    // Leases minted must be released immediately (INV-2)
    let released = broker.released.lock().unwrap();
    assert!(
        released.contains(&"lease-exfil".to_string()),
        "minted lease must be released on unusable error"
    );

    Ok(())
}

#[test]
fn legacy_claude_oauth_env_should_be_refused_when_allow_legacy_flag_is_unset() -> Result<()> {
    use sandy_egress_proxy::{ALLOW_LEGACY_HOST_SECRETS_ENV, CLAUDE_OAUTH_TOKENS_DIR_ENV, load_llm_routes_from_get};

    let dir = tempfile::tempdir()?;
    let dir_str = dir.path().display().to_string();

    let env_map = [(CLAUDE_OAUTH_TOKENS_DIR_ENV, dir_str.as_str())];
    let get = |k: &str| env_map.iter().find(|(key, _)| *key == k).map(|(_, v)| (*v).to_string());

    let err = load_llm_routes_from_get(&[], get)
        .expect_err("expected error refusing legacy host secrets when allow flag is unset");

    assert!(
        err.contains("legacy host secret configuration via env is disabled")
            && err.contains(ALLOW_LEGACY_HOST_SECRETS_ENV),
        "unexpected error message: {err}"
    );

    Ok(())
}
