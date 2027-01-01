//! Crate-boundary tests: the client against a fake broker over real mTLS.

mod common;

use std::{
    os::unix::fs::symlink,
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context as _;
use common::{FakeBroker, Files, Pki, Reply, write_files, write_mode};
use sandy_broker_client::{
    BrokerClient, BrokerError, ClientConfig, DeliveryMode, DenyReason, LeaseRequest, MemoryMount, MemoryMountMode,
    Revalidation, read_client_key_0600,
};
use serde_json::json;

const TOKEN: &str = "ghp_super_secret_token_value";

fn config(broker: &FakeBroker, files: &Files) -> ClientConfig {
    ClientConfig {
        url: broker.url(),
        ca_path: Some(files.ca.clone()),
        cert_path: files.cert.clone(),
        key_path: files.key.clone(),
        call_deadline: Duration::from_secs(5),
    }
}

fn lease_reply() -> Reply {
    Reply::json(
        201,
        json!({"lease_id": "lease-1", "token": TOKEN, "expires_at": "2030-01-01T00:00:00Z"}),
    )
}

fn request() -> LeaseRequest {
    LeaseRequest {
        target: "api.github.com".to_string(),
        ..LeaseRequest::default()
    }
}

fn expires_2030() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000)
}

#[tokio::test]
async fn mint_revalidate_release_each_return_the_typed_result() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v1/leases") => lease_reply(),
        ("GET", "/v1/leases/lease-1") => Reply::json(
            200,
            json!({"lease_id": "lease-1", "expires_at": "2030-01-01T00:00:00Z", "state": "active"}),
        ),
        ("DELETE", "/v1/leases/lease-1") => Reply::empty(204),
        _ => Reply::empty(404),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files)).context("build client")?;

    let lease = client.mint(&request()).await.context("mint")?;
    assert_eq!(lease.lease_id, "lease-1");
    assert_eq!(lease.token_str(), Some(TOKEN));
    assert_eq!(lease.expires_at, expires_2030());

    let status = client.revalidate(&lease.lease_id).await.context("revalidate")?;
    assert_eq!(
        status,
        Revalidation::Active {
            expires_at: expires_2030()
        }
    );

    client.release(&lease.lease_id).await.context("release")?;
    let seen: Vec<_> = broker.recorded().into_iter().map(|r| (r.method, r.path)).collect();
    assert_eq!(
        seen,
        [
            ("POST".to_string(), "/v1/leases".to_string()),
            ("GET".to_string(), "/v1/leases/lease-1".to_string()),
            ("DELETE".to_string(), "/v1/leases/lease-1".to_string()),
        ]
    );
    Ok(())
}

#[tokio::test]
async fn mint_body_omits_unset_fields_and_carries_the_v2_ones() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    client.mint(&request()).await?;
    client
        .mint(&LeaseRequest {
            target: "api.github.com".to_string(),
            ttl_secs: Some(300),
            repositories: Some(vec!["repo".to_string()]),
            permissions: Some([("contents".to_string(), "read".to_string())].into()),
            run_id: Some("run_1".to_string()),
            profile: Some("ci".to_string()),
            supersedes: Some("lease-0".to_string()),
            mounts: None,
        })
        .await?;

    let bodies: Vec<_> = broker.recorded().into_iter().map(|r| r.body).collect();
    assert_eq!(
        bodies[0],
        json!({"target": "api.github.com"}),
        "today's body is unchanged"
    );
    assert_eq!(
        bodies[1],
        json!({
            "target": "api.github.com",
            "ttl_secs": 300,
            "scope_narrow": {"repositories": ["repo"], "permissions": {"contents": "read"}},
            "run_id": "run_1",
            "profile": "ci",
            "supersedes": "lease-0",
        })
    );
    Ok(())
}

#[tokio::test]
async fn revalidate_separates_each_refusal_from_a_broker_error() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match req.path.as_str() {
        "/v1/leases/locked" => Reply::json(403, json!({"reason": "runner-locked"})),
        "/v1/leases/denied" => Reply::json(403, json!({"reason": "policy-denied"})),
        "/v1/leases/odd" => Reply::json(403, json!({"reason": "something-new"})),
        "/v1/leases/bare" => Reply::empty(403),
        "/v1/leases/unknown" => Reply::empty(404),
        "/v1/leases/gone" => Reply::empty(410),
        "/v1/leases/boom" => Reply::json(500, json!({"error": "upstream"})),
        "/v1/leases/garbled" => Reply::json(200, json!({"nope": 1})),
        _ => Reply::empty(418),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    for (id, want) in [
        ("locked", Revalidation::Denied(DenyReason::RunnerLocked)),
        ("denied", Revalidation::Denied(DenyReason::PolicyDenied)),
        // An unrecognised or missing reason is still a refusal: fail closed.
        ("odd", Revalidation::Denied(DenyReason::Unspecified)),
        ("bare", Revalidation::Denied(DenyReason::Unspecified)),
        ("unknown", Revalidation::NotFound),
        ("gone", Revalidation::Gone),
    ] {
        assert_eq!(client.revalidate(id).await?, want, "lease {id}");
    }
    for id in ["boom", "garbled", "teapot"] {
        let err = client.revalidate(id).await.expect_err(id);
        assert!(!matches!(err, BrokerError::InvalidLeaseId(_)), "{id}: {err}");
    }
    assert!(matches!(
        client.revalidate("boom").await,
        Err(BrokerError::Status { status: 500, .. })
    ));
    Ok(())
}

#[tokio::test]
async fn release_is_idempotent_on_404_and_fails_on_a_server_error() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match req.path.as_str() {
        "/v1/leases/gone" => Reply::empty(404),
        "/v1/leases/ok" => Reply::empty(200),
        _ => Reply::empty(500),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    client.release("gone").await?;
    client.release("ok").await?;
    assert!(matches!(
        client.release("stuck").await,
        Err(BrokerError::Status { status: 500, .. })
    ));
    Ok(())
}

#[tokio::test]
async fn a_lease_id_cannot_steer_the_request_path() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| Reply::empty(204))?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    // `url` strips ASCII tab, LF and CR from a pushed segment, so each of these would collapse to a
    // dot segment, an empty segment or another lease if it were not refused first.
    for bad in [
        "",
        ".",
        "..",
        "\t",
        ".\t.",
        "\n..",
        "..\r",
        ".\n",
        "lease\tid",
        "lease\nid",
        "lease\0id",
        "lease\x7fid",
    ] {
        let err = client.release(bad).await.expect_err(bad);
        assert!(matches!(err, BrokerError::InvalidLeaseId(_)), "{bad:?}: {err}");
        let err = client.revalidate(bad).await.expect_err(bad);
        assert!(matches!(err, BrokerError::InvalidLeaseId(_)), "{bad:?}: {err}");
    }
    // A separator is encoded into one path segment, never a new one.
    client.release("a/b?c#d").await?;
    client.release("../admin").await?;
    let paths: Vec<_> = broker.recorded().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        ["/v1/leases/a%2Fb%3Fc%23d", "/v1/leases/..%2Fadmin"],
        "invalid ids sent nothing"
    );
    Ok(())
}

#[tokio::test]
async fn trailing_slash_on_the_broker_url_is_tolerated() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    let mut cfg = config(&broker, &files);
    cfg.url.push('/');
    BrokerClient::new(&cfg)?.mint(&request()).await?;
    assert_eq!(broker.recorded()[0].path, "/v1/leases");
    Ok(())
}

#[tokio::test]
async fn wrong_client_certificate_is_a_typed_error_without_retry() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.rogue_client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    let started = Instant::now();
    let err = client.mint(&request()).await.expect_err("untrusted client cert");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "failed fast, not at the deadline"
    );
    assert!(matches!(err, BrokerError::Transport(_)), "got {err:?}");
    assert_eq!(broker.accepts.load(Ordering::SeqCst), 1, "one attempt, no retry loop");
    assert!(broker.recorded().is_empty(), "no request reached the handler");

    for text in [err.to_string(), format!("{err:?}")] {
        assert!(!text.contains(TOKEN), "token in error: {text}");
        assert!(!text.contains(key_slice(&pki.rogue_client)), "key in error: {text}");
    }
    Ok(())
}

/// A slice from the middle of a key PEM, distinctive enough to detect a leak.
fn key_slice(identity: &common::Identity) -> &str {
    let body = identity.key_pem.lines().nth(1).expect("key body line");
    &body[8..40]
}

#[tokio::test]
async fn debug_output_never_prints_the_token_or_the_key() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;
    let lease = client.mint(&request()).await?;

    let key_slice = key_slice(&pki.client);
    for dump in [
        format!("{lease:?}"),
        format!("{lease:#?}"),
        format!("{client:?}"),
        format!("{client:#?}"),
    ] {
        assert!(!dump.contains(TOKEN), "token printed: {dump}");
        assert!(!dump.contains(key_slice), "key printed: {dump}");
    }
    let lease_dump = format!("{lease:?}");
    assert!(lease_dump.contains("[redacted]"), "{lease_dump}");
    assert!(lease_dump.contains("lease-1"), "the id is not secret: {lease_dump}");
    Ok(())
}

#[tokio::test]
async fn error_text_never_echoes_a_broker_response_body() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match req.path.as_str() {
        // 200 instead of 201, but carrying a token.
        "/v1/leases" if req.method == "POST" && req.body["target"] == "ok-status" => {
            Reply::json(200, json!({"lease_id": "l", "token": TOKEN}))
        }
        // Right status, wrong shape: serde's own message would quote the string.
        "/v1/leases" => Reply::json(201, json!({"lease_id": 7, "token": TOKEN})),
        _ => Reply::empty(500),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    for target in ["ok-status", "bad-shape"] {
        let err = client
            .mint(&LeaseRequest {
                target: target.to_string(),
                ..LeaseRequest::default()
            })
            .await
            .expect_err(target);
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(TOKEN), "{target}: token in error: {text}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn mint_refusal_is_a_status_error_after_a_single_request() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| Reply::json(403, json!({"reason": "policy-denied"})))?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    let err = client.mint(&request()).await.expect_err("refused");
    assert!(matches!(err, BrokerError::Status { status: 403, .. }), "got {err:?}");
    assert_eq!(broker.recorded().len(), 1);
    Ok(())
}

#[test]
fn client_key_must_be_a_private_regular_file() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let good = dir.path().join("good.pem");
    let loose = dir.path().join("loose.pem");
    let link = dir.path().join("link.pem");
    write_mode(&good, "secret-key", 0o600)?;
    write_mode(&loose, "secret-key", 0o644)?;
    symlink(&good, &link)?;

    assert_eq!(read_client_key_0600(&good)?.as_slice(), b"secret-key");
    let loose_err = read_client_key_0600(&loose).expect_err("loose mode");
    assert!(loose_err.to_string().contains("group/world accessible"), "{loose_err}");
    let link_err = read_client_key_0600(&link).expect_err("symlink");
    assert!(link_err.to_string().contains("symlink"), "{link_err}");
    assert!(read_client_key_0600(&dir.path().join("missing.pem")).is_err());
    Ok(())
}

#[test]
fn client_refuses_a_loose_key_at_construction() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;
    write_mode(&files.key, &pki.client.key_pem, 0o640)?;
    let cfg = ClientConfig {
        url: "https://127.0.0.1:1".to_string(),
        ca_path: Some(files.ca.clone()),
        cert_path: files.cert.clone(),
        key_path: files.key.clone(),
        call_deadline: Duration::from_secs(1),
    };
    let err = BrokerClient::new(&cfg).expect_err("loose key");
    assert!(matches!(err, BrokerError::Config(_)), "got {err:?}");
    assert!(!err.to_string().contains(key_slice(&pki.client)));
    Ok(())
}

fn lease_with_expiry(expires_at: serde_json::Value) -> Reply {
    Reply::json(201, json!({"lease_id": "l", "token": TOKEN, "expires_at": expires_at}))
}

#[tokio::test]
async fn an_out_of_range_expiry_is_malformed_not_a_panic() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match req.method.as_str() {
        "POST" if req.body["ttl_secs"] == u64::MAX => Reply::json(201, json!({"lease_id": "l", "token": TOKEN})),
        "POST" if req.body["target"] == "number" => lease_with_expiry(json!(u64::MAX)),
        "POST" => lease_with_expiry(json!(u64::MAX.to_string())),
        _ if req.path.ends_with("/number") => Reply::json(200, json!({"expires_at": u64::MAX, "state": "active"})),
        _ => Reply::json(200, json!({"expires_at": u64::MAX.to_string(), "state": "active"})),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    for target in ["number", "string"] {
        let result = client
            .mint(&LeaseRequest {
                target: target.to_string(),
                ..LeaseRequest::default()
            })
            .await;
        assert!(
            matches!(result, Err(BrokerError::Malformed(_))),
            "mint {target}: {result:?}"
        );
        let result = client.revalidate(target).await;
        assert!(
            matches!(result, Err(BrokerError::Malformed(_))),
            "revalidate {target}: {result:?}"
        );
    }
    let result = client
        .mint(&LeaseRequest {
            ttl_secs: Some(u64::MAX),
            ..request()
        })
        .await;
    assert!(matches!(result, Err(BrokerError::Malformed(_))), "huge ttl: {result:?}");
    Ok(())
}

#[tokio::test]
async fn a_lease_without_any_expiry_is_malformed() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| Reply::json(201, json!({"lease_id": "l", "token": TOKEN})))?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    let result = client.mint(&request()).await;
    assert!(
        matches!(result, Err(BrokerError::Malformed(_))),
        "no ttl, no expiry: {result:?}"
    );

    let lease = client
        .mint(&LeaseRequest {
            ttl_secs: Some(300),
            ..request()
        })
        .await
        .context("ttl alone is enough")?;
    let remaining = lease.expires_at.duration_since(SystemTime::now())?;
    assert!(remaining <= Duration::from_secs(300) && remaining > Duration::from_secs(290));
    Ok(())
}

#[tokio::test]
async fn expiry_strings_other_than_strict_utc_are_refused() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| {
        let stamp = req
            .path
            .trim_start_matches("/v1/leases/")
            .replace("%3A", ":")
            .replace("%2B", "+");
        Reply::json(200, json!({"expires_at": stamp, "state": "active"}))
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    for bad in [
        "2030-01-01T00:00:00+14:00",
        "2030-01-01T00:00:00-05:00",
        "2030-01-01T00:00:00.5Z",
        "2030-01-01T00:00:00Zjunk",
        "2030-01-01T00:00:00",
        "2030-01-01t00:00:00z",
        "2030-02-31T00:00:00Z",
        "2029-02-29T00:00:00Z",
        "2030-13-01T00:00:00Z",
        "2030-04-31T00:00:00Z",
        "2030-01-01T24:00:00Z",
        "2030-01-01T00:00:60Z",
        "+030-01-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
    ] {
        let result = client.revalidate(bad).await;
        assert!(matches!(result, Err(BrokerError::Malformed(_))), "{bad}: {result:?}");
    }
    let leap = client.revalidate("2028-02-29T00:00:00Z").await?;
    assert_eq!(
        leap,
        Revalidation::Active {
            expires_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_835_395_200)
        }
    );
    Ok(())
}

#[test]
fn client_refuses_a_plain_http_broker_url() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;
    let cfg = ClientConfig {
        url: "http://127.0.0.1:1".to_string(),
        ca_path: Some(files.ca.clone()),
        cert_path: files.cert.clone(),
        key_path: files.key.clone(),
        call_deadline: Duration::from_secs(1),
    };
    let err = BrokerClient::new(&cfg).expect_err("http url");
    assert!(matches!(err, BrokerError::Config(_)), "got {err:?}");
    Ok(())
}

#[tokio::test]
async fn a_redirect_is_an_error_and_is_not_followed() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |req| match req.path.as_str() {
        "/v1/leases/moved" => Reply::redirect(307, "/v1/leases/elsewhere"),
        "/v1/leases" => Reply::redirect(307, "/v1/leases/elsewhere"),
        _ => Reply::empty(204),
    })?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    let result = client.release("moved").await;
    assert!(matches!(result, Err(BrokerError::Status { status: 307 })), "{result:?}");
    let result = client.mint(&request()).await;
    assert!(matches!(result, Err(BrokerError::Status { status: 307 })), "{result:?}");
    assert_eq!(broker.recorded().len(), 2, "the Location was never requested");
    Ok(())
}

const CHILD_URL: &str = "BROKER_CHILD_URL";
const CHILD_CA: &str = "BROKER_CHILD_CA";
const CHILD_CERT: &str = "BROKER_CHILD_CERT";
const CHILD_KEY: &str = "BROKER_CHILD_KEY";

/// The client config a child test process is handed through the environment, or `None` in a
/// normal run, where the child tests are no-ops.
fn child_config() -> Option<ClientConfig> {
    let env = |name| std::env::var_os(name).map(std::path::PathBuf::from);
    Some(ClientConfig {
        url: std::env::var(CHILD_URL).ok()?,
        ca_path: Some(env(CHILD_CA)?),
        cert_path: env(CHILD_CERT)?,
        key_path: env(CHILD_KEY)?,
        call_deadline: Duration::from_secs(5),
    })
}

/// Run one test of this binary again in a child process with extra environment variables. The
/// crate forbids `unsafe`, so a test cannot set process environment itself.
fn run_child(test: &str, ca: &std::path::Path, files: &Files, url: &str, env: &[(&str, &str)]) -> anyhow::Result<()> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD_URL, url)
        .env(CHILD_CA, ca)
        .env(CHILD_CERT, &files.cert)
        .env(CHILD_KEY, &files.key)
        .envs(env.iter().copied())
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "child {test} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn proxy_child() -> anyhow::Result<()> {
    let Some(cfg) = child_config() else { return Ok(()) };
    BrokerClient::new(&cfg)?
        .mint(&request())
        .await
        .context("mint with HTTPS_PROXY set")?;
    Ok(())
}

#[test]
fn client_ignores_the_proxy_environment() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    // Port 1 refuses connections: a client that honours the variable cannot reach the broker.
    run_child(
        "proxy_child",
        &files.ca,
        &files,
        &broker.url(),
        &[
            ("HTTPS_PROXY", "http://127.0.0.1:1"),
            ("https_proxy", "http://127.0.0.1:1"),
            ("ALL_PROXY", "http://127.0.0.1:1"),
        ],
    )
}

#[tokio::test]
async fn trust_child() -> anyhow::Result<()> {
    let Some(cfg) = child_config() else { return Ok(()) };
    let result = BrokerClient::new(&cfg)?.mint(&request()).await;
    anyhow::ensure!(
        matches!(result, Err(BrokerError::Transport(_))),
        "the broker's CA is in the system store but not configured: {result:?}"
    );
    Ok(())
}

/// `ca_path` replaces the system roots. The child sees the broker's real CA in the system store
/// (`SSL_CERT_FILE`, honoured by the Linux platform verifier) yet is configured with another CA,
/// so it must refuse the broker. On macOS the platform verifier ignores `SSL_CERT_FILE`, so this
/// passes there without the fix; the Linux run is the one that proves it.
#[test]
fn client_trusts_only_the_configured_ca() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    let rogue_ca = files.dir.path().join("rogue-ca.pem");
    write_mode(&rogue_ca, &pki.rogue_ca_pem, 0o644)?;
    let system_roots = files.ca.to_str().context("utf-8 path")?;
    run_child(
        "trust_child",
        &rogue_ca,
        &files,
        &broker.url(),
        &[("SSL_CERT_FILE", system_roots)],
    )?;
    assert!(broker.recorded().is_empty(), "no request reached the broker");
    Ok(())
}

#[tokio::test]
async fn transport_errors_never_name_the_lease_id() -> anyhow::Result<()> {
    const LEASE_ID: &str = "lease-ID-7f3e9a";
    let pki = Pki::new()?;

    // A rogue client certificate: the handshake fails after the request URL is known.
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let rogue = write_files(&pki, &pki.rogue_client)?;
    let client = BrokerClient::new(&config(&broker, &rogue))?;
    let mut errors = vec![
        client.revalidate(LEASE_ID).await.expect_err("rogue cert"),
        client.release(LEASE_ID).await.expect_err("rogue cert"),
    ];

    // A broker that is gone: connection refused.
    let files = write_files(&pki, &pki.client)?;
    let cfg = config(&broker, &files);
    drop(broker);
    let client = BrokerClient::new(&cfg)?;
    errors.push(client.revalidate(LEASE_ID).await.expect_err("refused"));
    errors.push(client.release(LEASE_ID).await.expect_err("refused"));

    for err in errors {
        assert!(matches!(err, BrokerError::Transport(_)), "got {err:?}");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(LEASE_ID), "lease id in error: {text}");
        }
    }
    Ok(())
}

/// A config whose CA file holds `pem`, next to the standard client files.
fn config_with_ca(broker: &FakeBroker, files: &Files, pem: &str) -> anyhow::Result<ClientConfig> {
    let ca = files.dir.path().join("bundle.pem");
    write_mode(&ca, pem, 0o644)?;
    Ok(ClientConfig {
        ca_path: Some(ca),
        ..config(broker, files)
    })
}

/// A PEM block that frames valid base64 which is not a certificate.
const NOT_A_CERT_DER: &str = "-----BEGIN CERTIFICATE-----\nAAAAAAAAAAAAAAAA\n-----END CERTIFICATE-----\n";
/// A PEM block whose body is not base64 at all.
const BAD_BASE64: &str = "-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n";

#[tokio::test]
async fn a_bundle_trusts_the_broker_root_wherever_it_sits() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    for (name, bundle) in [
        ("second", format!("{}{}", pki.rogue_ca_pem, pki.ca_pem)),
        ("last of three", format!("{0}{0}{1}", pki.rogue_ca_pem, pki.ca_pem)),
        (
            "with comments between",
            format!("# system roots\n{}\n# broker\n{}", pki.rogue_ca_pem, pki.ca_pem),
        ),
    ] {
        let client = BrokerClient::new(&config_with_ca(&broker, &files, &bundle)?).with_context(|| name.to_string())?;
        let lease = client
            .mint(&request())
            .await
            .with_context(|| format!("mint, root {name}"))?;
        assert_eq!(lease.lease_id, "lease-1", "root {name}");
    }
    Ok(())
}

#[tokio::test]
async fn a_bundle_without_the_broker_root_is_refused_at_the_handshake() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    for bundle in [pki.rogue_ca_pem.clone(), format!("{0}{0}", pki.rogue_ca_pem)] {
        let client = BrokerClient::new(&config_with_ca(&broker, &files, &bundle)?)?;
        let err = client.mint(&request()).await.expect_err("wrong CA must not verify");
        assert!(matches!(err, BrokerError::Transport(_)), "got {err:?}");
    }
    assert!(broker.recorded().is_empty(), "no request reached the broker");
    Ok(())
}

#[test]
fn a_ca_file_with_no_certificate_fails_closed_without_echoing_its_content() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    for content in [
        "",
        "  \n\t\n",
        "hunter2-garbage-not-a-pem",
        "-----BEGIN PRIVATE KEY-----\nc2VjcmV0LWtleS1tYXRlcmlhbA==\n-----END PRIVATE KEY-----\n",
    ] {
        let err = BrokerClient::new(&config_with_ca(&broker, &files, content)?).expect_err("no certificate");
        let BrokerError::Config(msg) = &err else {
            anyhow::bail!("want Config, got {err:?}")
        };
        assert!(msg.contains("SANDY_CRED_CA"), "error names the variable: {msg}");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(
                !text.contains("hunter2") && !text.contains("c2VjcmV0"),
                "file content in error: {text}"
            );
        }
    }
    Ok(())
}

#[test]
fn one_malformed_certificate_among_valid_ones_fails_closed() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    for bad in [NOT_A_CERT_DER, BAD_BASE64] {
        for bundle in [
            format!("{}{bad}{}", pki.ca_pem, pki.rogue_ca_pem),
            format!("{bad}{}", pki.ca_pem),
            format!("{}{bad}", pki.ca_pem),
        ] {
            let err = BrokerClient::new(&config_with_ca(&broker, &files, &bundle)?).expect_err("malformed entry");
            assert!(matches!(err, BrokerError::Config(_)), "got {err:?}");
            assert!(err.to_string().contains("SANDY_CRED_CA"), "names the variable: {err}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn v2_lease_serde_round_trip_for_all_delivery_modes() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;

    let cases = [
        (
            json!({
                "lease_id": "lease-direct",
                "token": "tok-direct",
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://api.github.com",
                    "delivery_mode": "direct",
                    "injection": {
                        "header_name": "Authorization",
                        "scheme": "Bearer",
                        "extra_headers": {}
                    }
                }
            }),
            DeliveryMode::Direct,
            Some("tok-direct"),
        ),
        (
            json!({
                "lease_id": "lease-rr",
                "token": "tok-rr",
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://api.anthropic.com",
                    "delivery_mode": "round_robin",
                    "injection": {
                        "header_name": "Authorization",
                        "scheme": "Bearer",
                        "extra_headers": {
                            "anthropic-beta": "oauth-2025-04-20"
                        }
                    }
                }
            }),
            DeliveryMode::RoundRobin,
            Some("tok-rr"),
        ),
        (
            json!({
                "lease_id": "lease-mint",
                "token": "jwt-token",
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://memory-sandbox.apps.int.kauki.xyz",
                    "delivery_mode": "mint",
                    "injection": {
                        "header_name": "Authorization",
                        "scheme": "Bearer",
                        "extra_headers": {}
                    }
                }
            }),
            DeliveryMode::Mint,
            Some("jwt-token"),
        ),
        (
            json!({
                "lease_id": "lease-pass",
                "token": null,
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://pypi.org",
                    "delivery_mode": "pass_through",
                    "injection": null
                }
            }),
            DeliveryMode::PassThrough,
            None,
        ),
    ];

    for (body, expected_mode, expected_token) in cases {
        let reply_body = body.clone();
        let broker = FakeBroker::start(&pki, move |_| Reply::json(201, reply_body.clone()))?;
        let client = BrokerClient::new(&config(&broker, &files))?;
        let lease = client.mint(&request()).await?;

        assert_eq!(lease.token_str(), expected_token);
        let route = lease.route.as_ref().expect("route should be present");
        assert_eq!(route.delivery_mode, expected_mode);

        let debug_str = format!("{lease:?}");
        if expected_token.is_some() {
            assert!(debug_str.contains("[redacted]"));
            assert!(!debug_str.contains("tok-"));
            assert!(!debug_str.contains("jwt-"));
        } else {
            assert!(debug_str.contains("None"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn v1_backward_compatibility_omitting_route() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;
    let broker = FakeBroker::start(&pki, |_| {
        Reply::json(
            201,
            json!({
                "lease_id": "lease-v1",
                "token": "tok-legacy-v1",
                "expires_at": "2030-01-01T00:00:00Z"
            }),
        )
    })?;
    let client = BrokerClient::new(&config(&broker, &files))?;
    let lease = client.mint(&request()).await?;
    assert_eq!(lease.lease_id, "lease-v1");
    assert_eq!(lease.token_str(), Some("tok-legacy-v1"));
    assert_eq!(lease.route, None);
    Ok(())
}

#[tokio::test]
async fn lease_request_with_mounts_serializes_scope_narrow_mounts() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let broker = FakeBroker::start(&pki, |_| lease_reply())?;
    let files = write_files(&pki, &pki.client)?;
    let client = BrokerClient::new(&config(&broker, &files))?;

    let mut req = request();
    req.mounts = Some(vec![MemoryMount {
        bank: "org/curated".to_string(),
        mode: MemoryMountMode::Ro,
    }]);

    client.mint(&req).await?;

    let bodies: Vec<_> = broker.recorded().into_iter().map(|r| r.body).collect();
    assert_eq!(
        bodies[0],
        json!({
            "target": "api.github.com",
            "scope_narrow": {
                "mounts": [
                    {
                        "bank": "org/curated",
                        "mode": "ro"
                    }
                ]
            }
        })
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_insecure_http_upstream_rejected() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;
    let broker = FakeBroker::start(&pki, |_| {
        Reply::json(
            201,
            json!({
                "lease_id": "lease-bad",
                "token": "tok-bad",
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "http://api.anthropic.com",
                    "delivery_mode": "direct",
                    "injection": {
                        "header_name": "Authorization"
                    }
                }
            }),
        )
    })?;
    let client = BrokerClient::new(&config(&broker, &files))?;
    let err = client.mint(&request()).await.expect_err("http upstream must fail");
    assert!(
        matches!(err, BrokerError::Malformed(_)),
        "expected Malformed, got {err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_upstream_url_with_userinfo_query_fragment_rejected() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;

    for bad_url in [
        "https://user:pass@api.anthropic.com",
        "https://user@api.anthropic.com",
        "https://api.anthropic.com/v1?query=yes",
        "https://api.anthropic.com/v1#fragment",
    ] {
        let broker = FakeBroker::start(&pki, move |_| {
            Reply::json(
                201,
                json!({
                    "lease_id": "lease-bad-url",
                    "token": "tok-bad",
                    "expires_at": "2030-01-01T00:00:00Z",
                    "route": {
                        "upstream_url": bad_url,
                        "delivery_mode": "direct",
                        "injection": {
                            "header_name": "Authorization"
                        }
                    }
                }),
            )
        })?;
        let client = BrokerClient::new(&config(&broker, &files))?;
        let err = client.mint(&request()).await.expect_err("bad url must fail");
        assert!(
            matches!(err, BrokerError::Malformed(_)),
            "expected Malformed for {bad_url}, got {err:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_forbidden_injection_headers_rejected() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;

    let bad_routes = [
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Host"
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Transfer-Encoding"
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Proxy-Connection"
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Proxy-Custom"
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Authorization",
                "extra_headers": {
                    "Proxy-Connection": "keep-alive"
                }
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Authorization",
                "extra_headers": {
                    "Host": "evil.example"
                }
            }
        }),
        json!({
            "upstream_url": "https://api.anthropic.com",
            "delivery_mode": "direct",
            "injection": {
                "header_name": "Authorization",
                "extra_headers": {
                    "x-forwarded-for": "1.2.3.4"
                }
            }
        }),
    ];

    for bad_route in bad_routes {
        let broker = FakeBroker::start(&pki, move |_| {
            Reply::json(
                201,
                json!({
                    "lease_id": "lease-bad-hdr",
                    "token": "tok-bad",
                    "expires_at": "2030-01-01T00:00:00Z",
                    "route": bad_route.clone()
                }),
            )
        })?;
        let client = BrokerClient::new(&config(&broker, &files))?;
        let err = client.mint(&request()).await.expect_err("forbidden header must fail");
        assert!(
            matches!(err, BrokerError::Malformed(_)),
            "expected Malformed, got {err:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_null_token_on_non_pass_through_rejected() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;
    let broker = FakeBroker::start(&pki, |_| {
        Reply::json(
            201,
            json!({
                "lease_id": "lease-no-tok",
                "token": null,
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://api.github.com",
                    "delivery_mode": "direct",
                    "injection": {
                        "header_name": "Authorization"
                    }
                }
            }),
        )
    })?;
    let client = BrokerClient::new(&config(&broker, &files))?;
    let err = client
        .mint(&request())
        .await
        .expect_err("null token on direct must fail");
    assert!(
        matches!(err, BrokerError::Malformed(_)),
        "expected Malformed, got {err:?}"
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_pass_through_invariants_enforced() -> anyhow::Result<()> {
    let pki = Pki::new()?;
    let files = write_files(&pki, &pki.client)?;

    // pass_through with non-null token must fail
    let broker = FakeBroker::start(&pki, |_| {
        Reply::json(
            201,
            json!({
                "lease_id": "lease-pt-tok",
                "token": "unexpected-token",
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://pypi.org",
                    "delivery_mode": "pass_through",
                    "injection": null
                }
            }),
        )
    })?;
    let client = BrokerClient::new(&config(&broker, &files))?;
    let err = client
        .mint(&request())
        .await
        .expect_err("pass_through with token must fail");
    assert!(
        matches!(err, BrokerError::Malformed(_)),
        "expected Malformed, got {err:?}"
    );

    // pass_through with injection spec must fail
    let broker2 = FakeBroker::start(&pki, |_| {
        Reply::json(
            201,
            json!({
                "lease_id": "lease-pt-inj",
                "token": null,
                "expires_at": "2030-01-01T00:00:00Z",
                "route": {
                    "upstream_url": "https://pypi.org",
                    "delivery_mode": "pass_through",
                    "injection": {
                        "header_name": "Authorization"
                    }
                }
            }),
        )
    })?;
    let client2 = BrokerClient::new(&config(&broker2, &files))?;
    let err2 = client2
        .mint(&request())
        .await
        .expect_err("pass_through with injection must fail");
    assert!(
        matches!(err2, BrokerError::Malformed(_)),
        "expected Malformed, got {err2:?}"
    );

    Ok(())
}
