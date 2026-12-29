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
    BrokerClient, BrokerError, ClientConfig, DenyReason, LeaseRequest, Revalidation, read_client_key_0600,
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
    assert_eq!(lease.token.as_str(), TOKEN);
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

    for bad in ["", ".", ".."] {
        let err = client.release(bad).await.expect_err(bad);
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
