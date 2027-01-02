//! A broker-sourced LLM route served in process, driven with a fake broker and a fake clock
//! (Block 4): a refused or expired credential answers `503` and the upstream never sees a request.

use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::Result;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_broker_client::{BrokerError, DenyReason, Lease, LeaseRequest, Revalidation};
use sandy_egress_proxy::{
    LlmAuthHeader, LlmProxy, LlmRoute, LlmSourceRoute, RouteSource,
    credential::{Clock, CredentialRoute, CredentialScope, CredentialSource, CredentialsConfig, LeaseBroker},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
};
use zeroize::Zeroizing;

struct FakeClock(Mutex<(SystemTime, Duration)>);

impl FakeClock {
    fn advance(&self, by: Duration) {
        let mut now = self.0.lock().expect("clock lock");
        now.0 += by;
        now.1 += by;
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

/// Mints one lease with `token`, expiring `ttl` after the fake now; answers revalidations from a queue.
struct Broker {
    clock: Arc<FakeClock>,
    ttl: Duration,
    revalidations: Mutex<VecDeque<Result<Revalidation, BrokerError>>>,
}

impl LeaseBroker for Broker {
    fn mint(&self, _: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        let lease = Lease {
            lease_id: "lease-1".into(),
            token: Some(Zeroizing::new("tok-live".into())),
            expires_at: self.clock.wall() + self.ttl,
            route: None,
        };
        async move { Ok(lease) }
    }

    fn revalidate(&self, _: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send {
        let answer = self
            .revalidations
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(Err(BrokerError::Status { status: 500 }));
        async move { answer }
    }

    async fn release(&self, _: &str) -> Result<(), BrokerError> {
        Ok(())
    }
}

/// An upstream that counts requests and echoes the `x-api-key` it got.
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
                let key = req
                    .headers()
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                async move { Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(format!("key:{key}"))))) }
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

async fn request(sock: &Path) -> Result<String> {
    let mut client = UnixStream::connect(sock).await?;
    client
        .write_all(
            b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nx-api-key: \
              guest-key\r\nContent-Length: 0\r\n\r\n",
        )
        .await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut resp)).await??;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

struct Harness {
    clock: Arc<FakeClock>,
    broker: Arc<Broker>,
    source: CredentialSource<Arc<Broker>>,
    hits: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
    sock: std::path::PathBuf,
}

async fn harness(ttl: Duration) -> Result<Harness> {
    let clock = Arc::new(FakeClock(Mutex::new((
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        Duration::ZERO,
    ))));
    let broker = Arc::new(Broker {
        clock: Arc::clone(&clock),
        ttl,
        revalidations: Mutex::new(VecDeque::new()),
    });
    let config = CredentialsConfig {
        broker_url: "https://broker.invalid".into(),
        ca_path: "/nonexistent".into(),
        client_cert_path: "/nonexistent".into(),
        client_key_path: "/nonexistent".into(),
        run_id: "run-1".into(),
        profile: None,
        max_run_secs: None,
        routes: vec![CredentialRoute {
            prefix: "/anthropic".into(),
            source: "kv".into(),
            target: "anthropic-key".into(),
            scope: CredentialScope::default(),
        }],
    };
    let dyn_clock: Arc<dyn Clock + Send + Sync> = Arc::clone(&clock) as _;
    let source = CredentialSource::fetch(Arc::clone(&broker), dyn_clock, &config).await?;
    let (upstream, hits) = upstream().await?;
    let route = LlmRoute::Source(LlmSourceRoute {
        prefix: "/anthropic".into(),
        upstream,
        auth_header: LlmAuthHeader::XApiKey,
        source: RouteSource::Broker,
        models: Vec::new(),
    });
    let proxy = Arc::new(LlmProxy::with_credentials(&[route], Some(source.credentials()), true)?);
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("llm.sock");
    serve(proxy, &sock)?;
    Ok(Harness {
        clock,
        broker,
        source,
        hits,
        _dir: dir,
        sock,
    })
}

#[tokio::test]
async fn a_revoked_credential_should_answer_503_and_never_reach_the_upstream() -> Result<()> {
    let h = harness(Duration::from_secs(3600)).await?;
    let resp = request(&h.sock).await?;
    assert!(resp.contains("key:tok-live"), "{resp}");
    assert!(!resp.contains("guest-key"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);

    h.clock.advance(Duration::from_secs(300));
    h.broker
        .revalidations
        .lock()
        .expect("lock")
        .push_back(Ok(Revalidation::Denied(DenyReason::RunnerLocked)));
    h.source.refresh().await;

    let resp = request(&h.sock).await?;
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
    assert!(!resp.contains("tok-live"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1, "never forwarded after the refusal");
    Ok(())
}

#[tokio::test]
async fn a_broker_error_should_keep_serving_until_expiry_then_answer_503() -> Result<()> {
    let h = harness(Duration::from_secs(900)).await?;

    h.clock.advance(Duration::from_secs(300));
    h.source.refresh().await; // the fake answers 500
    let resp = request(&h.sock).await?;
    assert!(resp.contains("key:tok-live"), "kept on a broker error: {resp}");

    h.clock.advance(Duration::from_secs(600));
    let resp = request(&h.sock).await?;
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_released_credential_should_answer_503() -> Result<()> {
    let h = harness(Duration::from_secs(3600)).await?;
    let resp = request(&h.sock).await?;
    assert!(resp.contains("key:tok-live"), "served before release: {resp}");
    h.source.release_all().await;
    let resp = request(&h.sock).await?;
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
    assert_eq!(h.hits.load(Ordering::SeqCst), 1, "never forwarded after release");
    Ok(())
}
