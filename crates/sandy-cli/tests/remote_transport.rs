//! Remote mode end to end (Refs #997): the CLI's mutual-TLS transport against a stand-in broker that admits a client
//! chain to a throwaway CA. The handshake is real; the broker's authorization is not under test here.
//!
//! Library tests drive [`sandy_cli::remote::RemoteClient`]; process tests run the `sandy` binary, so flags, env
//! fallbacks, exit bands and what reaches stdout and stderr are the user's.

#[path = "common/broker.rs"]
mod broker;

use std::{os::unix::fs::PermissionsExt, process::Command};

use anyhow::{Context, Result};
use broker::{Mode, TestBroker, start};
use hyper::Method;
use sandy_cli::remote::{
    BrokerUrl, IdentitySource, Limits, RemoteClient, RemoteConfig,
    client::{RemoteError, job_body},
};
use sandy_conn::Fingerprint;
use sandy_test_support::pki::Ca;
use serde_json::json;

const OPERATOR: &str = "spiffe://kauki.xyz/operator/alice";
const SENTINEL: &str = "SENTINELKEYBYTES";

/// An identity directory holding an operator leaf from `ca`: `cert.pem` and a `0600` `key.pem`.
fn identity_dir(ca: &Ca) -> Result<(tempfile::TempDir, Vec<u8>)> {
    let leaf = ca.operator(OPERATOR)?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cert.pem"), &leaf.chain_pem)?;
    let key = dir.path().join("key.pem");
    std::fs::write(&key, &leaf.key_pem)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    Ok((dir, leaf.der))
}

fn config(broker: &TestBroker, fingerprint: Fingerprint, identity: IdentitySource) -> Result<RemoteConfig> {
    Ok(RemoteConfig {
        url: BrokerUrl::parse(&broker.url()).map_err(|e| anyhow::anyhow!("{e}"))?,
        fingerprint,
        identity,
    })
}

fn submit_body() -> serde_json::Value {
    json!({
        "manifest": "e30=",
        "manifest_encoding": "flake/v1",
        "required_isolation_class": "untrusted",
        "profile": "forge-rw",
    })
}

/// A submit through the transport reaches the broker, which saw the operator's own leaf from the chain handshake, the
/// `profile` field in the body, and the client gets the job id back.
#[tokio::test]
async fn a_submit_reaches_the_broker_with_the_operator_certificate_and_returns_the_job_id() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, leaf_der) = identity_dir(&ca)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;

    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    let job_id = client.submit_job(&submit_body()).await?;
    assert_eq!(job_id, "job-1");

    let seen = broker.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("POST", "/v1/jobs"));
    assert_eq!(seen[0].leaf.as_deref(), Some(leaf_der.as_slice()), "the operator leaf");
    let body: serde_json::Value = serde_json::from_str(&seen[0].body)?;
    assert_eq!(body["profile"], "forge-rw");
    Ok(())
}

/// `GET /v1/jobs/{id}` rides the same transport.
#[tokio::test]
async fn a_job_status_read_returns_the_record() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    let status = client.job_status("job-1").await?;
    assert_eq!(status["state"], "running");
    Ok(())
}

/// A pin that is not the broker's certificate is refused in the handshake: the request never reaches the broker.
#[tokio::test]
async fn a_wrong_broker_fingerprint_is_refused_at_the_handshake() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let wrong = Fingerprint::from_hex(&"ab".repeat(32))?;
    let cfg = config(&broker, wrong, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    let err = client.submit_job(&submit_body()).await.err().context("a refusal")?;
    assert!(matches!(err, RemoteError::Tls(_)), "a TLS failure: {err}");
    assert!(broker.requests().is_empty(), "nothing reached the broker");
    Ok(())
}

/// A client certificate from another CA is refused by the broker's handshake.
#[tokio::test]
async fn a_certificate_from_another_ca_is_refused() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&Ca::root("foreign")?)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    assert!(client.submit_job(&submit_body()).await.is_err());
    assert!(broker.requests().is_empty(), "nothing reached the broker");
    Ok(())
}

/// A job id is a path segment: anything but a plain token is refused before a request is made.
#[tokio::test]
async fn a_job_id_that_is_not_a_plain_token_is_refused_before_any_request() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    for bad in [
        "",
        "..",
        ".",
        ".hidden",
        "../x",
        "job-1/output",
        "job 1",
        "job-1?x=1",
        "a\r\nb",
    ] {
        let err = client.job_status(bad).await.err().with_context(|| format!("{bad:?}"))?;
        assert!(matches!(err, RemoteError::BadJobId), "{bad:?}: {err}");
    }
    assert!(broker.requests().is_empty());
    Ok(())
}

/// A response body beyond the client's cap is an error, not an unbounded read.
#[tokio::test]
async fn a_response_larger_than_the_cap_is_refused() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::HugeBody)?;
    let (dir, _) = identity_dir(&ca)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    let err = client
        .request(Method::GET, "/v1/jobs", None)
        .await
        .err()
        .context("a refusal")?;
    assert!(matches!(err, RemoteError::Http(_)), "{err}");
    Ok(())
}

/// A pinned but hostile or buggy broker cannot write escape sequences to the user's terminal through the job id or
/// the error code.
#[tokio::test]
async fn a_job_id_or_error_code_with_escape_sequences_is_not_echoed() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Escapes)?;
    let (dir, _) = identity_dir(&ca)?;
    let cfg = config(&broker, broker.fingerprint, IdentitySource::Dir(dir.path().to_owned()))?;
    let client = RemoteClient::open(&cfg, Limits::default()).await?;
    let err = client.submit_job(&submit_body()).await.err().context("a refusal")?;
    assert!(matches!(err, RemoteError::Shape), "{err}");
    let err = client.job_status("job-1").await.err().context("a refusal")?;
    let shown = err.to_string();
    assert!(!shown.contains('\u{1b}') && !shown.contains("RED"), "{shown:?}");
    Ok(())
}

/// The broker API has no field for these, so they are refused rather than dropped.
#[test]
fn submit_fields_the_broker_has_no_field_for_are_refused() {
    use sandy_control_proto::{IsolationClass, SubmitRequest};
    let base = SubmitRequest {
        manifest: b"{}".to_vec(),
        manifest_encoding: "flake/v1".to_owned(),
        required_isolation_class: IsolationClass::Untrusted.into(),
        ..SubmitRequest::default()
    };
    assert!(job_body(&base).is_ok());
    let cases = [
        (
            "--credential",
            SubmitRequest {
                credential: Some("c".into()),
                ..base.clone()
            },
        ),
        (
            "--digests",
            SubmitRequest {
                digests: true,
                ..base.clone()
            },
        ),
        (
            "--cap-file",
            SubmitRequest {
                submitter_caps: vec![vec![1]],
                ..base.clone()
            },
        ),
    ];
    for (flag, request) in cases {
        match job_body(&request) {
            Err(RemoteError::Unsupported(got)) => assert_eq!(got, flag),
            other => panic!("{flag}: {other:?}"),
        }
    }
}

// --- the binary -----------------------------------------------------------------------------------------------

fn sandy(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandy"));
    cmd.env("SANDY_HOME", home)
        .env_remove("SANDY_SOCK")
        .env_remove("SANDY_BROKER_URL")
        .env_remove("SANDY_BROKER_FINGERPRINT")
        .env_remove("SANDY_IDENTITY_DIR");
    cmd
}

fn remote_args(broker: &TestBroker, dir: &std::path::Path) -> Vec<String> {
    vec![
        "--broker".into(),
        broker.url(),
        "--broker-fingerprint".into(),
        broker.fingerprint.to_hex(),
        "--identity-dir".into(),
        dir.display().to_string(),
    ]
}

const SUBMIT: [&str; 6] = [
    "daemon",
    "submit",
    "github:acme/guest",
    "--isolation-class",
    "untrusted",
    "--profile=forge-rw",
];

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `sandy daemon submit` with the remote flags submits to the broker and prints the job id like the local path.
#[test]
fn the_binary_submits_through_the_broker_and_prints_the_job_id() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, leaf_der) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .args(remote_args(&broker, dir.path()))
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "submitted job job-1");
    let seen = broker.requests();
    assert_eq!(seen[0].leaf.as_deref(), Some(leaf_der.as_slice()));
    let body: serde_json::Value = serde_json::from_str(&seen[0].body)?;
    assert_eq!(body["profile"], "forge-rw");
    assert_eq!(body["required_isolation_class"], "untrusted");
    Ok(())
}

/// The environment variables stand in for the flags, and `-o json` prints the id as JSON.
#[test]
fn the_environment_variables_stand_in_for_the_flags() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .env("SANDY_BROKER_URL", broker.url())
        .env("SANDY_BROKER_FINGERPRINT", broker.fingerprint.to_hex())
        .env("SANDY_IDENTITY_DIR", dir.path())
        .args(["-o", "json"])
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(printed["job_id"], "job-1");
    Ok(())
}

/// Remote flags and a local `$SANDY_SOCK` together are refused, whichever supplies the remote side, and nothing is
/// dialed.
#[test]
fn remote_flags_with_sandy_sock_are_refused() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .env("SANDY_SOCK", home.path().join("sandyd.sock"))
        .args(remote_args(&broker, dir.path()))
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("SANDY_SOCK"), "{}", text(&out.stderr));
    let out = sandy(home.path())
        .env("SANDY_SOCK", home.path().join("sandyd.sock"))
        .env("SANDY_BROKER_URL", broker.url())
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("SANDY_SOCK"), "{}", text(&out.stderr));
    assert!(broker.requests().is_empty());
    Ok(())
}

/// A missing pin is an error, never trust-anything; so is a missing or doubled identity source.
#[test]
fn an_incomplete_remote_configuration_is_refused() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let run =
        |args: Vec<&str>| -> Result<std::process::Output> { Ok(sandy(home.path()).args(args).args(SUBMIT).output()?) };
    let url = broker.url();
    let dir_s = dir.path().display().to_string();
    let no_pin = run(vec!["--broker", &url, "--identity-dir", &dir_s])?;
    assert_eq!(no_pin.status.code(), Some(2));
    assert!(text(&no_pin.stderr).contains("fingerprint"), "{}", text(&no_pin.stderr));
    let fp = broker.fingerprint.to_hex();
    let no_identity = run(vec!["--broker", &url, "--broker-fingerprint", &fp])?;
    assert_eq!(no_identity.status.code(), Some(2));
    assert!(
        text(&no_identity.stderr).contains("give exactly one of"),
        "{}",
        text(&no_identity.stderr)
    );
    let both = run(vec![
        "--broker",
        &url,
        "--broker-fingerprint",
        &fp,
        "--identity-dir",
        &dir_s,
        "--identity-cmd",
        "true",
    ])?;
    assert_eq!(both.status.code(), Some(2));
    assert!(
        text(&both.stderr).contains("give exactly one of"),
        "{}",
        text(&both.stderr)
    );
    let no_url = run(vec!["--broker-fingerprint", &fp, "--identity-dir", &dir_s])?;
    assert_eq!(no_url.status.code(), Some(2));
    assert!(
        text(&no_url.stderr).contains("--broker (or SANDY_BROKER_URL) is required"),
        "{}",
        text(&no_url.stderr)
    );
    assert!(broker.requests().is_empty());
    Ok(())
}

/// Adversarial URLs: a non-https scheme, userinfo (the password must not be echoed), a path, a query and a fragment
/// are all refused before anything is dialed.
#[test]
fn hostile_broker_urls_are_refused_without_echoing_them() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let port = broker.addr.port();
    let urls = [
        format!("http://127.0.0.1:{port}"),
        format!("https://user:hunter2@127.0.0.1:{port}"),
        format!("https://hunter2@127.0.0.1:{port}"),
        format!("https://127.0.0.1:{port}/v1/jobs"),
        format!("https://127.0.0.1:{port}/?x=1"),
        format!("https://127.0.0.1:{port}/#hunter2"),
        format!("ftp://127.0.0.1:{port}"),
        "not a url hunter2".to_owned(),
        String::new(),
    ];
    for url in urls {
        let out = sandy(home.path())
            .args([
                "--broker",
                &url,
                "--broker-fingerprint",
                &broker.fingerprint.to_hex(),
                "--identity-dir",
            ])
            .arg(dir.path())
            .args(SUBMIT)
            .output()?;
        assert_eq!(out.status.code(), Some(2), "{url}: {}", text(&out.stderr));
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(!all.contains("hunter2"), "{url}: the refusal echoes the URL: {all}");
    }
    assert!(broker.requests().is_empty());
    Ok(())
}

/// A wrong pin fails the process at the handshake (exit 3) and the broker sees nothing.
#[test]
fn the_binary_refuses_a_wrong_pin() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let mut args = remote_args(&broker, dir.path());
    args[3] = "cd".repeat(32);
    let out = sandy(home.path()).args(args).args(SUBMIT).output()?;
    assert_eq!(out.status.code(), Some(3));
    assert!(
        text(&out.stderr).contains("TLS to the broker failed"),
        "{}",
        text(&out.stderr)
    );
    assert!(broker.requests().is_empty());
    Ok(())
}

/// Commands that are not wired over the broker yet say so instead of silently using the local socket.
#[test]
fn commands_not_wired_over_the_broker_are_refused() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    for args in [
        vec!["doctor"],
        vec!["ls"],
        vec!["daemon", "status", "job-1"],
        vec!["status", "job-1"],
    ] {
        let out = sandy(home.path())
            .args(remote_args(&broker, dir.path()))
            .args(&args)
            .output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stderr));
        let err = text(&out.stderr);
        let want = if args[0] == "doctor" {
            "does not use a broker"
        } else {
            "not available over --broker"
        };
        assert!(err.contains(want), "{args:?}: {err}");
    }
    // `--wait` is refused before anything is sent.
    let out = sandy(home.path())
        .args(remote_args(&broker, dir.path()))
        .args(SUBMIT)
        .arg("--wait")
        .output()?;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(broker.requests().is_empty());
    Ok(())
}

/// An identity command that fails the process cleanly: nonzero exit, and the key it printed never reaches stdout or
/// stderr.
#[test]
fn an_expired_identity_from_a_command_fails_without_leaking_the_key() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Normal)?;
    let leaf = ca.operator(OPERATOR)?;
    let home = tempfile::tempdir()?;
    let issued = json!({"cert": leaf.chain_pem, "key": format!("{}{SENTINEL}", leaf.key_pem), "not_after": "2001-01-01T00:00:00Z"});
    let payload = home.path().join("issued.json");
    std::fs::write(&payload, issued.to_string())?;
    let script = home.path().join("issue.sh");
    std::fs::write(&script, format!("#!/bin/sh\ncat '{}'\n", payload.display()))?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    let out = sandy(home.path())
        .args([
            "--broker",
            &broker.url(),
            "--broker-fingerprint",
            &broker.fingerprint.to_hex(),
        ])
        .arg("--identity-cmd")
        .arg(script.display().to_string())
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(all.contains("expired"), "{all}");
    assert!(
        !all.contains(SENTINEL) && !all.contains("PRIVATE KEY"),
        "key bytes leaked: {all}"
    );
    assert!(broker.requests().is_empty());
    Ok(())
}

/// A remote variable alone must not break commands that never use the broker, and an explicit remote flag on them is
/// refused.
#[test]
fn broker_free_commands_ignore_the_remote_environment() -> Result<()> {
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .env("SANDY_IDENTITY_DIR", "/nonexistent")
        .args(["mesh", "key", "fingerprint", "/nonexistent"])
        .output()?;
    assert!(!text(&out.stderr).contains("--broker"), "{}", text(&out.stderr));
    let out = sandy(home.path())
        .args(["--broker", "https://h"])
        .arg("doctor")
        .output()?;
    assert!(
        text(&out.stderr).contains("does not use a broker"),
        "{}",
        text(&out.stderr)
    );
    Ok(())
}

/// A permanent broker refusal (here 403 for a profile) is a caller error, band 2, not a retryable infrastructure
/// fault; an unreachable broker stays band 3.
#[test]
fn a_permanent_broker_refusal_is_band_two_and_an_unreachable_broker_band_three() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let broker = start(&ca, Mode::Forbidden)?;
    let (dir, _) = identity_dir(&ca)?;
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .args(remote_args(&broker, dir.path()))
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("403"), "{}", text(&out.stderr));
    let mut args = remote_args(&broker, dir.path());
    args[1] = "https://127.0.0.1:1".to_owned();
    let out = sandy(home.path()).args(args).args(SUBMIT).output()?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    Ok(())
}

/// A non-UTF-8 `SANDY_BROKER_URL` is a configuration error, not a silent fall back to the local socket.
#[test]
fn a_non_utf8_broker_url_in_the_environment_is_refused_not_ignored() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let home = tempfile::tempdir()?;
    let out = sandy(home.path())
        .env("SANDY_BROKER_URL", std::ffi::OsStr::from_bytes(b"https://h\xff"))
        .args(SUBMIT)
        .output()?;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("broker"), "{}", text(&out.stderr));
    Ok(())
}
