//! A broker-sourced LLM route with a model allow-list (#1014), served in process with a fake broker: the proxy
//! forwards only a body whose one JSON `model` is on the list, and a path with no route names the LLM target it lacks.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::Result;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_broker_client::{BrokerError, Lease, LeaseRequest, Revalidation};
use sandy_egress_proxy::{
    LlmAuthHeader, LlmProxy, LlmRoute, LlmSourceRoute, RouteSource,
    credential::{Clock, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
};
use zeroize::Zeroizing;

const TOKEN: &str = "tok-live-openrouter";

struct FixedClock;

impl Clock for FixedClock {
    fn wall(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn mono(&self) -> Duration {
        Duration::ZERO
    }
}

struct Broker;

impl LeaseBroker for Broker {
    fn mint(&self, _: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        let lease = Lease {
            lease_id: "lease-1".into(),
            token: Some(Zeroizing::new(TOKEN.into())),
            expires_at: FixedClock.wall() + Duration::from_secs(3600),
            route: None,
        };
        async move { Ok(lease) }
    }

    async fn revalidate(&self, _: &str) -> Result<Revalidation, BrokerError> {
        Err(BrokerError::Status { status: 500 })
    }

    async fn release(&self, _: &str) -> Result<(), BrokerError> {
        Ok(())
    }
}

/// An upstream that counts requests and echoes the `authorization` it got and the body it read.
async fn upstream() -> Result<(String, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                counter.fetch_add(1, Ordering::SeqCst);
                async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|b| b.to_bytes())
                        .unwrap_or_default();
                    let text = format!("auth:{auth}|body:{}", String::from_utf8_lossy(&body));
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(text))))
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });
    Ok((format!("http://127.0.0.1:{port}"), hits))
}

fn serve(proxy: Arc<LlmProxy>, sock: &Path) -> Result<()> {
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

struct Harness {
    hits: Arc<AtomicUsize>,
    _source: CredentialSource<Arc<Broker>>,
    _dir: tempfile::TempDir,
    sock: std::path::PathBuf,
}

/// One `/openrouter/api` route leased from the fake broker, with `models` as its allow-list.
async fn harness(models: &[&str]) -> Result<Harness> {
    let config = CredentialsConfig {
        broker_url: "https://broker.invalid".into(),
        ca_path: "/nonexistent".into(),
        client_cert_path: "/nonexistent".into(),
        client_key_path: "/nonexistent".into(),
        run_id: "run-1".into(),
        profile: None,
        max_run_secs: None,
        routes: vec![CredentialRoute {
            prefix: "/openrouter/api".into(),
            source: "openrouter".into(),
            target: "openrouter.ai".into(),
            scope: CredentialScope::default(),
        }],
    };
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock);
    let source = CredentialSource::fetch(Arc::new(Broker), clock, &config).await?;
    let (upstream, hits) = upstream().await?;
    let route = LlmRoute::Source(LlmSourceRoute {
        prefix: "/openrouter/api".into(),
        upstream,
        auth_header: LlmAuthHeader::AuthorizationBearer,
        source: RouteSource::Broker,
        models: models.iter().map(|m| (*m).to_owned()).collect(),
    });
    let proxy = Arc::new(LlmProxy::with_credentials(&[route], Some(source.credentials()), true)?);
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("llm.sock");
    serve(proxy, &sock)?;
    Ok(Harness {
        hits,
        _source: source,
        _dir: dir,
        sock,
    })
}

/// Send `head` (request line and headers, without the blank line) and `body` raw, return the whole response.
async fn raw(sock: &Path, head: &str, body: &[u8]) -> Result<String> {
    let mut client = UnixStream::connect(sock).await?;
    client
        .write_all(format!("{head}\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    client.write_all(body).await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut resp)).await??;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

async fn chat(sock: &Path, body: &str) -> Result<String> {
    let head = format!(
        "POST /openrouter/api/v1/chat/completions HTTP/1.1\r\nauthorization: Bearer \
         guest-placeholder\r\ncontent-type: application/json\r\nContent-Length: {}",
        body.len()
    );
    raw(sock, &head, body.as_bytes()).await
}

#[tokio::test]
async fn llm_proxy_should_forward_exact_body_with_broker_token_when_model_is_allowed() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let body = r#"{"model":"allowed/model","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;
    let resp = chat(&h.sock, body).await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains(&format!("auth:Bearer {TOKEN}|")), "{resp}");
    assert!(
        resp.contains(&format!("|body:{body}")),
        "forwarded byte for byte: {resp}"
    );
    assert!(!resp.contains("guest-placeholder"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn llm_proxy_should_forward_chunked_body_when_model_is_allowed() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let json = r#"{"model":"allowed/model"}"#;
    let chunked = format!("{:x}\r\n{json}\r\n0\r\n\r\n", json.len());
    let head = "POST /openrouter/api/v1/chat/completions HTTP/1.1\r\ncontent-type: \
                application/json\r\nTransfer-Encoding: chunked";
    let resp = raw(&h.sock, head, chunked.as_bytes()).await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains(&format!("|body:{json}")), "{resp}");
    Ok(())
}

#[tokio::test]
async fn llm_proxy_should_refuse_with_403_and_never_reach_upstream_when_model_is_outside_list() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    for body in [
        r#"{"model":"other/model"}"#,
        // A second key the check and the upstream could read differently.
        r#"{"model":"allowed/model","model":"other/model"}"#,
        r#"{"model":"other/model","model":"allowed/model"}"#,
        // OpenRouter's fallback list lets the upstream pick another model.
        r#"{"model":"allowed/model","models":["other/model"]}"#,
        r#"{"messages":[]}"#,
        r#"{"model":["allowed/model"]}"#,
        "not json",
        "",
        r#"{"model":"allowed/model"} trailing"#,
    ] {
        let resp = chat(&h.sock, body).await?;
        assert!(resp.starts_with("HTTP/1.1 403"), "{body}: {resp}");
        assert!(resp.contains("model allow-list"), "{body}: {resp}");
        assert!(!resp.contains("other/model"), "echoed the body: {resp}");
        assert!(!resp.contains(TOKEN), "{resp}");
    }
    assert_eq!(
        h.hits.load(Ordering::SeqCst),
        0,
        "a refused request never reaches the upstream"
    );
    Ok(())
}

#[tokio::test]
async fn llm_proxy_should_refuse_encoded_body_when_model_list_is_set() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let body = r#"{"model":"allowed/model"}"#;
    let head = format!(
        "POST /openrouter/api/v1/chat/completions HTTP/1.1\r\ncontent-type: application/json\r\nContent-Encoding: \
         gzip\r\nContent-Length: {}",
        body.len()
    );
    let resp = raw(&h.sock, &head, body.as_bytes()).await?;
    assert!(resp.starts_with("HTTP/1.1 415"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A body the upstream could read as another media type (a form naming `model=other`) is refused: JSON only.
#[tokio::test]
async fn llm_proxy_should_refuse_non_json_content_type_when_model_list_is_set() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let body = r#"{"model":"allowed/model","x":"&model=other&y="}"#;
    for content_type in [
        "",
        "\r\ncontent-type: application/x-www-form-urlencoded",
        "\r\ncontent-type: text/plain",
    ] {
        let head = format!(
            "POST /openrouter/api/v1/chat/completions HTTP/1.1{content_type}\r\nContent-Length: {}",
            body.len()
        );
        let resp = raw(&h.sock, &head, body.as_bytes()).await?;
        assert!(resp.starts_with("HTTP/1.1 415"), "{content_type:?}: {resp}");
    }
    let head = format!(
        "POST /openrouter/api/v1/chat/completions HTTP/1.1\r\ncontent-type: Application/JSON; \
         charset=utf-8\r\nContent-Length: {}",
        body.len()
    );
    assert!(raw(&h.sock, &head, body.as_bytes()).await?.starts_with("HTTP/1.1 200"));
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    Ok(())
}

/// An escaped key is the same key once decoded, so it is a duplicate, not a second field the upstream reads.
#[tokio::test]
async fn llm_proxy_should_refuse_escaped_duplicate_model_key() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let resp = chat(&h.sock, r#"{"model":"allowed/model","model":"other/model"}"#).await?;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A body that never finishes holds no slot past the deadline (paused clock: no real wait).
#[tokio::test(start_paused = true)]
async fn llm_proxy_should_time_out_a_slow_body_when_model_list_is_set() -> Result<()> {
    let h = harness(&["allowed/model"]).await?;
    let mut client = UnixStream::connect(&h.sock).await?;
    client
        .write_all(
            b"POST /openrouter/api/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\ncontent-type: \
              application/json\r\nContent-Length: 100\r\n\r\n{\"model\"",
        )
        .await?;
    let mut resp = Vec::new();
    tokio::time::timeout(
        sandy_egress_proxy::llm::MODEL_CHECK_DEADLINE + Duration::from_secs(5),
        client.read_to_end(&mut resp),
    )
    .await??;
    let resp = String::from_utf8_lossy(&resp);
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn llm_proxy_should_forward_any_model_when_route_has_no_model_list() -> Result<()> {
    let h = harness(&[]).await?;
    let resp = chat(&h.sock, r#"{"model":"any/model"}"#).await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn llm_proxy_should_name_missing_llm_target_when_no_route_serves_a_provider_prefix() -> Result<()> {
    let h = harness(&[]).await?;
    let resp = raw(
        &h.sock,
        "POST /anthropic/v1/messages HTTP/1.1\r\nContent-Length: 2",
        b"{}",
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert!(resp.contains("provider anthropic"), "{resp}");
    assert!(resp.contains("api.anthropic.com"), "{resp}");

    // The run has the openrouter target; an old base URL under the same provider is pointed at the served prefix,
    // not told the target is missing.
    let resp = raw(
        &h.sock,
        "POST /openrouter/v1/chat/completions HTTP/1.1\r\nContent-Length: 2",
        b"{}",
    )
    .await?;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert!(resp.contains("route is /openrouter/api"), "{resp}");
    assert!(!resp.contains("has no LLM target"), "{resp}");

    let resp = raw(&h.sock, "GET /secret-probe-path HTTP/1.1", b"").await?;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert!(resp.contains("no matching LLM route"), "{resp}");
    assert!(
        !resp.contains("secret-probe-path"),
        "the guest path is never echoed: {resp}"
    );
    assert_eq!(h.hits.load(Ordering::SeqCst), 0);
    Ok(())
}
