//! The proxy binary with a `credentials` envelope against a fake mTLS broker (Block 4): fetch
//! before `READY`, no `READY` when the broker fails, injection with the guest header stripped,
//! release on every terminal path, and a secret-exposure scan.

mod common;

use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bytes::Bytes;
use common::{FakeBroker, Files, Pki, Recorded, Reply};
use http_body_util::Full;
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rstest::rstest;
use rustix::process::{Pid, Signal, kill_process};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};

/// A token value no other code path produces, so finding it anywhere means it leaked.
const TOKEN: &str = "tok-CANARY-6f1d0c2a9b";

/// A broker that mints `lease-N` with [`TOKEN`]-`N` for an hour and accepts every release.
fn minting_broker(pki: &Pki) -> Result<FakeBroker> {
    let mints = Arc::new(AtomicUsize::new(0));
    FakeBroker::start(pki, move |req: &Recorded| match req.method.as_str() {
        "POST" => {
            let n = mints.fetch_add(1, Ordering::SeqCst) + 1;
            Reply::json(
                201,
                serde_json::json!({
                    "lease_id": format!("lease-{n}"),
                    "token": format!("{TOKEN}-{n}"),
                    "expires_at": epoch_in(3600),
                }),
            )
        }
        "DELETE" => Reply::empty(204),
        _ => Reply::empty(500),
    })
}

fn epoch_in(secs: u64) -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() + secs)
        .unwrap_or(secs)
}

fn policy(broker_url: &str, files: &Files, upstream: &str, prefixes: &[&str]) -> String {
    let llm_routes: Vec<_> = prefixes
        .iter()
        .map(|p| {
            serde_json::json!({
                "prefix": p,
                "upstream": upstream,
                "auth_header": "authorization-bearer",
                "source": "broker",
            })
        })
        .collect();
    let routes: Vec<_> = prefixes
        .iter()
        .map(|p| serde_json::json!({"prefix": p, "source": "kv", "target": format!("{}-key", &p[1..])}))
        .collect();
    serde_json::json!({
        "llm_routes": llm_routes,
        "credentials": {
            "broker_url": broker_url,
            "ca_path": files.ca,
            "client_cert_path": files.cert,
            "client_key_path": files.key,
            "run_id": "run-1",
            "profile": "dev",
            "routes": routes,
        }
    })
    .to_string()
}

struct Spawned {
    child: Child,
    sock: PathBuf,
    stderr_log: PathBuf,
    run_dir: tempfile::TempDir,
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn the proxy as the backend does: cleared environment plus `PATH` (and `extra_env`),
/// policy on stdin, stderr to a log file in the run directory's sibling.
fn spawn(policy: &str, extra_env: &[(&str, &str)], log_dir: &Path) -> Result<Spawned> {
    spawn_at(policy, extra_env, log_dir, "llm.sock")
}

fn spawn_at(policy: &str, extra_env: &[(&str, &str)], log_dir: &Path, sock_name: &str) -> Result<Spawned> {
    spawn_with(policy, extra_env, log_dir, sock_name, &[])
}

/// [`spawn_at`] with `extra_args` before the LLM listener flags (for example a CONNECT listener).
fn spawn_with(
    policy: &str,
    extra_env: &[(&str, &str)],
    log_dir: &Path,
    sock_name: &str,
    extra_args: &[&std::ffi::OsStr],
) -> Result<Spawned> {
    let run_dir = tempfile::tempdir()?;
    let sock = run_dir.path().join(sock_name);
    let stderr_log = log_dir.join("proxy.stderr");
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"));
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    // The host's root store, which the upstream client loads: a host has one in /etc/ssl, the
    // nix build sandbox has none, so the fake PKI's CA stands in for it.
    if let Some(ca) = serde_json::from_str::<serde_json::Value>(policy)
        .ok()
        .and_then(|p| p["credentials"]["ca_path"].as_str().map(String::from))
    {
        command.env("SSL_CERT_FILE", ca);
    }
    for (k, v) in extra_env {
        command.env(k, v);
    }
    let mut child = command
        .args(extra_args)
        .arg("--llm-unix")
        .arg(&sock)
        .arg("--allow-insecure-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&stderr_log)?)
        .spawn()
        .context("spawn proxy")?;
    child.stdin.take().context("stdin")?.write_all(policy.as_bytes())?;
    Ok(Spawned {
        child,
        sock,
        stderr_log,
        run_dir,
    })
}

/// How long a test waits for a child's first stdout line.
const LINE_DEADLINE: Duration = Duration::from_secs(20);

/// The proxy's first stdout line, or empty when it exits first. Bounded by [`LINE_DEADLINE`].
fn first_line(proxy: &mut Spawned) -> Result<String> {
    first_line_of(&mut proxy.child, Some(&proxy.stderr_log))
}

/// A child's first stdout line, or empty at EOF. A child that keeps stdout open and writes
/// nothing is killed and reaped at [`LINE_DEADLINE`], and the test fails with its stderr.
fn first_line_of(child: &mut Child, stderr_log: Option<&Path>) -> Result<String> {
    let stdout = child.stdout.take().context("stdout")?;
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = line_tx.send(read);
    });
    match line_rx.recv_timeout(LINE_DEADLINE) {
        Ok(read) => Ok(read?),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = stderr_log
                .map(|p| std::fs::read_to_string(p).unwrap_or_default())
                .unwrap_or_default();
            anyhow::bail!("no stdout line within {LINE_DEADLINE:?}; child killed; stderr:\n{stderr}")
        }
    }
}

/// Assert the proxy exits 0, showing its stderr when it does not.
fn expect_clean_exit(proxy: &mut Spawned) -> Result<()> {
    let status = wait_exit(&mut proxy.child, Duration::from_secs(20))?;
    if !status.success() {
        let stderr = std::fs::read_to_string(&proxy.stderr_log).unwrap_or_default();
        anyhow::bail!("expected a clean exit, got {status:?}; proxy stderr:\n{stderr}");
    }
    Ok(())
}

/// Assert the proxy's first line is `READY`, showing its stderr when it is not.
fn expect_ready(proxy: &mut Spawned) -> Result<()> {
    let line = first_line(proxy)?;
    if line != "READY\n" {
        let _ = wait_exit(&mut proxy.child, Duration::from_secs(5));
        let stderr = std::fs::read_to_string(&proxy.stderr_log).unwrap_or_default();
        anyhow::bail!("expected READY, got {line:?}; proxy stderr:\n{stderr}");
    }
    Ok(())
}

fn wait_exit(child: &mut Child, within: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        anyhow::ensure!(Instant::now() < deadline, "proxy did not exit within {within:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal(child: &Child, sig: Signal) -> Result<()> {
    let pid = Pid::from_child(child);
    kill_process(pid, sig).context("signal proxy")
}

fn methods(recorded: &[Recorded]) -> Vec<(String, String)> {
    recorded.iter().map(|r| (r.method.clone(), r.path.clone())).collect()
}

/// An upstream that answers with the `authorization` header it received; counts requests.
async fn echo_upstream() -> Result<(String, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                counter.fetch_add(1, Ordering::SeqCst);
                let auth: Vec<String> = req
                    .headers()
                    .get_all("authorization")
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(String::from))
                    .collect();
                async move {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(format!(
                        "auth:{}",
                        auth.join(",")
                    )))))
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });
    Ok((format!("http://127.0.0.1:{port}"), hits))
}

async fn guest_request(sock: &Path, path: &str) -> Result<String> {
    let mut client = UnixStream::connect(sock).await?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer \
         forged\r\nContent-Length: 0\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut resp)).await??;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

#[tokio::test]
async fn ready_should_appear_only_after_the_first_lease_arrives() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let gate = common::ReplyGate::default();
    let held = gate.clone();
    let broker = FakeBroker::start(&pki, move |req: &Recorded| match req.method.as_str() {
        "POST" => {
            // The mint reply is held until the test opens the gate.
            held.wait(Duration::from_secs(8));
            Reply::json(
                201,
                serde_json::json!({"lease_id": "lease-1", "token": format!("{TOKEN}-1"), "expires_at": epoch_in(3600)}),
            )
        }
        "DELETE" => Reply::empty(204),
        _ => Reply::empty(500),
    })?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]),
        &[],
        files.dir.path(),
    )?;

    // The mint request has arrived and its reply is held.
    let deadline = Instant::now() + Duration::from_secs(10);
    while broker.recorded().is_empty() {
        anyhow::ensure!(Instant::now() < deadline, "the proxy never asked for a lease");
        std::thread::sleep(Duration::from_millis(20));
    }
    let stdout = proxy.child.stdout.take().context("stdout")?;
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = line_tx.send(line);
    });
    match line_rx.recv_timeout(Duration::from_secs(1)) {
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        other => anyhow::bail!("stdout before the lease arrived: {other:?}"),
    }

    gate.open();
    let line = line_rx.recv_timeout(Duration::from_secs(20))?;
    assert_eq!(line, "READY\n", "READY once the lease arrived");
    let seen = broker.recorded();
    assert_eq!(methods(&seen), vec![("POST".into(), "/v1/leases".into())]);
    let body = &seen[0].body;
    assert_eq!(body["target"], "anthropic-key");
    assert_eq!(body["run_id"], "run-1");
    assert_eq!(body["profile"], "dev");
    assert_eq!(body["ttl_secs"], 3600);
    assert!(body.get("supersedes").is_none());
    Ok(())
}

#[rstest]
#[case::refused_403(Some(403))]
#[case::broker_500(Some(500))]
#[case::connection_refused(None)]
#[tokio::test]
async fn proxy_should_exit_without_ready_when_the_first_fetch_fails(#[case] status: Option<u16>) -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = FakeBroker::start(&pki, move |_| Reply::json(status.unwrap_or(500), serde_json::json!({})))?;
    let url = match status {
        Some(_) => broker.url(),
        None => {
            let closed = std::net::TcpListener::bind("127.0.0.1:0")?;
            let port = closed.local_addr()?.port();
            drop(closed);
            format!("https://localhost:{port}")
        }
    };
    let mut proxy = spawn(
        &policy(&url, &files, "http://127.0.0.1:9", &["/anthropic"]),
        &[],
        files.dir.path(),
    )?;

    assert_eq!(first_line(&mut proxy)?, "", "no READY");
    let status = wait_exit(&mut proxy.child, Duration::from_secs(20))?;
    assert_eq!(status.code(), Some(2));
    assert!(!proxy.sock.exists(), "nothing bound");
    Ok(())
}

#[tokio::test]
async fn a_start_failure_after_the_fetch_should_release_the_minted_leases() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    // A socket in a directory that does not exist: the bind fails after both leases are minted.
    let mut proxy = spawn_at(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic", "/openai"]),
        &[],
        files.dir.path(),
        "missing/llm.sock",
    )?;

    assert_eq!(first_line(&mut proxy)?, "", "no READY");
    assert_eq!(wait_exit(&mut proxy.child, Duration::from_secs(20))?.code(), Some(2));
    let mut released: Vec<String> = broker
        .recorded()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    released.sort();
    assert_eq!(released, vec!["/v1/leases/lease-1", "/v1/leases/lease-2"]);
    Ok(())
}

#[tokio::test]
async fn the_guest_authorization_header_should_be_replaced_by_the_broker_token() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let (upstream, hits) = echo_upstream().await?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, &upstream, &["/openai"]),
        &[],
        files.dir.path(),
    )?;
    expect_ready(&mut proxy)?;

    let resp = guest_request(&proxy.sock, "/openai/v1/chat/completions").await?;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains(&format!("auth:Bearer {TOKEN}-1")), "{resp}");
    assert!(!resp.contains("forged"), "guest header reached the upstream: {resp}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_stop_during_the_fetch_should_release_and_exit_without_ready() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let mints = Arc::new(AtomicUsize::new(0));
    let broker = FakeBroker::start(&pki, move |req: &Recorded| match req.method.as_str() {
        "POST" => {
            // Slow mint: the stop lands while the proxy waits for it.
            std::thread::sleep(Duration::from_millis(1500));
            let n = mints.fetch_add(1, Ordering::SeqCst) + 1;
            Reply::json(
                201,
                serde_json::json!({"lease_id": format!("lease-{n}"), "token": format!("{TOKEN}-{n}"), "expires_at": epoch_in(3600)}),
            )
        }
        "DELETE" => Reply::empty(204),
        _ => Reply::empty(500),
    })?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]),
        &[],
        files.dir.path(),
    )?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while broker.accepts.load(Ordering::SeqCst) == 0 {
        anyhow::ensure!(Instant::now() < deadline, "proxy never reached the broker");
        std::thread::sleep(Duration::from_millis(20));
    }

    signal(&proxy.child, Signal::TERM)?;
    assert_eq!(first_line(&mut proxy)?, "", "no READY after a stop");
    expect_clean_exit(&mut proxy)?;
    let released: Vec<String> = broker
        .recorded()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    assert_eq!(released, vec!["/v1/leases/lease-1"]);
    Ok(())
}

#[rstest]
#[case::term(Signal::TERM)]
#[case::int(Signal::INT)]
#[case::hup(Signal::HUP)]
#[tokio::test]
async fn a_stop_signal_should_release_every_held_lease(#[case] sig: Signal) -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic", "/openai"]),
        &[],
        files.dir.path(),
    )?;
    expect_ready(&mut proxy)?;

    signal(&proxy.child, sig)?;
    let status = wait_exit(&mut proxy.child, Duration::from_secs(20))?;
    assert!(status.success(), "{status:?}");
    let mut released: Vec<String> = broker
        .recorded()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    released.sort();
    assert_eq!(released, vec!["/v1/leases/lease-1", "/v1/leases/lease-2"]);
    Ok(())
}

/// The nix build sandbox's condition: an env-cleared proxy on a host with no root store. The
/// upstream client cannot be built, so the proxy exits without READY, releases what it minted,
/// and says why.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_host_without_a_root_store_should_exit_without_ready_and_say_so() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let empty = files.dir.path().join("no-roots.pem");
    std::fs::write(&empty, "")?;
    let empty = empty.to_str().context("utf-8 path")?.to_owned();
    let mut proxy = spawn(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]),
        &[("SSL_CERT_FILE", &empty)],
        files.dir.path(),
    )?;

    assert_eq!(first_line(&mut proxy)?, "", "no READY");
    assert_eq!(wait_exit(&mut proxy.child, Duration::from_secs(20))?.code(), Some(2));
    let stderr = std::fs::read_to_string(&proxy.stderr_log)?;
    assert!(
        stderr.contains("root store"),
        "the error names the missing root store: {stderr}"
    );
    let released = broker.recorded().iter().filter(|r| r.method == "DELETE").count();
    assert_eq!(released, 1, "the minted lease is released");
    Ok(())
}

#[tokio::test]
async fn a_failed_release_should_log_no_lease_id() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let log_dir = tempfile::tempdir()?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]),
        &[("RUST_LOG", "debug")],
        log_dir.path(),
    )?;
    expect_ready(&mut proxy)?;

    // The broker goes away: the release on stop fails with a transport error.
    drop(broker);
    signal(&proxy.child, Signal::TERM)?;
    wait_exit(&mut proxy.child, Duration::from_secs(30))?;

    let log = std::fs::read_to_string(&proxy.stderr_log)?;
    assert!(log.contains("release failed"), "the failed release is logged: {log}");
    assert!(!log.contains("lease-1"), "lease id in the proxy log: {log}");
    Ok(())
}

#[tokio::test]
async fn max_run_secs_should_release_and_exit_2_naming_the_ceiling() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let mut envelope: serde_json::Value =
        serde_json::from_str(&policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]))?;
    envelope["credentials"]["max_run_secs"] = serde_json::json!(2);
    let mut proxy = spawn(&envelope.to_string(), &[], files.dir.path())?;
    expect_ready(&mut proxy)?;

    let status = wait_exit(&mut proxy.child, Duration::from_secs(20))?;
    assert_eq!(status.code(), Some(2));
    let released: Vec<String> = broker
        .recorded()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    assert_eq!(released, vec!["/v1/leases/lease-1"]);
    let log = std::fs::read_to_string(&proxy.stderr_log)?;
    assert!(log.contains("max_run_secs"), "the exit names the ceiling: {log}");
    Ok(())
}

#[tokio::test]
async fn an_orphaned_proxy_should_release_its_leases_and_exit() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let dir = tempfile::tempdir()?;
    let policy_file = dir.path().join("policy.json");
    std::fs::write(
        &policy_file,
        policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]),
    )?;
    let out = dir.path().join("proxy.out");
    let err = dir.path().join("proxy.err");
    let sock = dir.path().join("llm.sock");

    // A parent that starts the proxy and is then killed without stopping it, as the backend's
    // SIGKILL leaves things.
    let mut parent = Command::new("/bin/sh");
    parent.env_clear().env("SSL_CERT_FILE", &files.ca);
    if let Some(path) = std::env::var_os("PATH") {
        parent.env("PATH", path);
    }
    let parent = parent
        .arg("-c")
        .arg(r#""$0" --llm-unix "$1" --allow-insecure-test < "$2" > "$3" 2>"$4" & echo $!; wait"#)
        .arg(env!("CARGO_BIN_EXE_sandy-egress-proxy"))
        .arg(&sock)
        .arg(&policy_file)
        .arg(&out)
        .arg(&err)
        .stdout(Stdio::piped())
        .spawn()?;
    // From here every early return kills and reaps the parent, and the proxy once its pid is known.
    let mut reaper = Reaper {
        parent: Some(parent),
        proxy: None,
    };
    let pid: i32 = first_line_of(reaper.parent.as_mut().context("parent")?, Some(&err))?
        .trim()
        .parse()
        .context("proxy pid")?;
    let proxy = Pid::from_raw(pid).context("proxy pid is positive")?;
    reaper.proxy = Some(proxy);

    let deadline = Instant::now() + Duration::from_secs(20);
    while !std::fs::read_to_string(&out).unwrap_or_default().contains("READY") {
        anyhow::ensure!(
            Instant::now() < deadline,
            "proxy never wrote READY; stdout: {:?}; stderr:\n{}",
            std::fs::read_to_string(&out).unwrap_or_default(),
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    if let Some(mut parent) = reaper.parent.take() {
        parent.kill()?;
        parent.wait()?;
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let released = broker.recorded().iter().any(|r| r.method == "DELETE");
        let gone = rustix::process::test_kill_process(proxy).is_err();
        if released && gone {
            // Exited: never signal a pid the system may hand out again.
            reaper.proxy = None;
            break;
        }
        if Instant::now() >= deadline {
            let _ = kill_process(proxy, Signal::KILL);
            anyhow::bail!("orphan: released={released} exited={gone}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let released: Vec<String> = broker
        .recorded()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.path)
        .collect();
    assert_eq!(released, vec!["/v1/leases/lease-1"]);
    Ok(())
}

/// Kills and reaps the orphan test's parent shell and kills its proxy, on every path out.
struct Reaper {
    parent: Option<Child>,
    proxy: Option<Pid>,
}

impl Drop for Reaper {
    fn drop(&mut self) {
        if let Some(proxy) = self.proxy {
            let _ = kill_process(proxy, Signal::KILL);
        }
        if let Some(parent) = self.parent.as_mut() {
            let _ = parent.kill();
            let _ = parent.wait();
        }
    }
}

/// Argv and environment of a running process.
fn process_surface(child: &Child) -> Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        let mut out = std::fs::read(format!("/proc/{}/cmdline", child.id()))?;
        out.extend(std::fs::read(format!("/proc/{}/environ", child.id()))?);
        Ok(out)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // `-E` appends the environment to the command line (own processes only).
        let out = Command::new("ps")
            .args(["-E", "-ww", "-o", "command=", "-p", &child.id().to_string()])
            .output()?;
        anyhow::ensure!(out.status.success(), "ps failed");
        anyhow::ensure!(!out.stdout.is_empty(), "ps printed nothing for the proxy");
        Ok(out.stdout)
    }
}

/// Every file under `dir`, read as bytes (sockets and unreadable entries skipped).
fn tree_bytes(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            out.extend(tree_bytes(&path)?);
        } else if meta.is_file() {
            out.push((path.clone(), std::fs::read(&path)?));
        }
    }
    Ok(out)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The secret needles: the token prefix and each base64 line of the client key's body.
fn needles(key_pem: &str) -> Vec<Vec<u8>> {
    let mut out = vec![TOKEN.as_bytes().to_vec()];
    out.extend(
        key_pem
            .lines()
            .filter(|l| !l.starts_with("-----") && l.len() >= 16)
            .map(|l| l.as_bytes().to_vec()),
    );
    out
}

fn leaks(surface: &[u8], needles: &[Vec<u8>]) -> bool {
    needles.iter().any(|n| contains(surface, n))
}

#[tokio::test]
async fn no_token_or_key_bytes_should_reach_env_argv_logs_or_the_run_directory() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let needles = needles(&pki.client.key_pem);
    let broker = minting_broker(&pki)?;
    let (upstream, _) = echo_upstream().await?;
    let log_dir = tempfile::tempdir()?;
    let mut proxy = spawn(
        &policy(&broker.url(), &files, &upstream, &["/openai"]),
        &[("RUST_LOG", "trace")],
        log_dir.path(),
    )?;
    expect_ready(&mut proxy)?;

    // Use the credential, so the injection path runs and logs what it logs.
    let resp = guest_request(&proxy.sock, "/openai/v1/models").await?;
    assert!(resp.contains(&format!("{TOKEN}-1")), "the token was injected: {resp}");

    let surface = process_surface(&proxy.child)?;
    assert!(!leaks(&surface, &needles), "secret in argv or environment");

    // Positive control for the argv/environment surface: the same binary, waiting on stdin, with
    // the token planted in its environment, must be found.
    let mut control = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"));
    control.env_clear().env("PLANTED", format!("{TOKEN}-1"));
    let mut control = control
        .args(["--llm-unix", "/nonexistent/control.sock"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Read until the exec has happened: right after spawn, Linux `/proc/<pid>/environ` can still
    // show the forked child's pre-exec environment.
    let deadline = Instant::now() + Duration::from_secs(5);
    let found = loop {
        let found = process_surface(&control).is_ok_and(|s| leaks(&s, &needles));
        if found || Instant::now() >= deadline {
            break found;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = control.kill();
    let _ = control.wait();
    assert!(found, "scanner must find a token planted in the environment");

    let run_files = tree_bytes(proxy.run_dir.path())?;

    signal(&proxy.child, Signal::TERM)?;
    expect_clean_exit(&mut proxy)?;

    let mut log = Vec::new();
    std::fs::File::open(&proxy.stderr_log)?.read_to_end(&mut log)?;
    assert!(!log.is_empty(), "trace logging produced output to scan");
    assert!(!leaks(&log, &needles), "secret in the proxy log");
    // Telemetry rule: logs name the route prefix, never a lease id.
    assert!(!contains(&log, b"lease-1"), "lease id in the proxy log");
    assert!(contains(&log, b"/openai"), "the log names the route prefix");
    for (path, bytes) in run_files.iter().chain(tree_bytes(proxy.run_dir.path())?.iter()) {
        assert!(
            !leaks(bytes, &needles),
            "secret in run directory file {}",
            path.display()
        );
    }

    // Positive control: the same scanner finds a planted canary in each surface kind.
    let planted = proxy.run_dir.path().join("planted");
    std::fs::write(&planted, format!("x{TOKEN}-1y"))?;
    assert!(
        tree_bytes(proxy.run_dir.path())?
            .iter()
            .any(|(_, b)| leaks(b, &needles)),
        "scanner must find a planted token"
    );
    let mut key_log = log.clone();
    key_log.extend_from_slice(pki.client.key_pem.as_bytes());
    assert!(leaks(&key_log, &needles), "scanner must find planted key bytes");
    Ok(())
}

/// Block 7 (REQ-9, INV-3): with credentials held, the CONNECT listener is still an opaque byte copy. A TLS
/// `ClientHello` sent through the tunnel reaches the upstream byte for byte, the proxy answers it with nothing of its
/// own (no `ServerHello`, so no TLS termination), and no credential is injected on that path.
#[tokio::test]
async fn the_connect_path_stays_an_opaque_copy_with_credentials_held() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    // An upstream that records every byte up to the client's half-close, then answers with a fixed marker. Reading to
    // EOF, not a fixed length, catches a proxy that adds bytes of its own after the ClientHello.
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let port = upstream.local_addr()?.port();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<std::io::Result<Vec<u8>>>();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = upstream.accept().await {
            let mut seen = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut seen)).await;
            let outcome = match read {
                Ok(Ok(_)) => stream.write_all(b"upstream-says-hi").await.map(|()| seen),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(std::io::Error::other("no EOF from the tunnel within 10 s")),
            };
            let _ = seen_tx.send(outcome);
        }
    });
    let mut policy: serde_json::Value =
        serde_json::from_str(&policy(&broker.url(), &files, "http://127.0.0.1:9", &["/anthropic"]))?;
    policy["allow"] = serde_json::json!({"rules": [{"host": "127.0.0.1", "port": port}]});
    let connect_dir = tempfile::tempdir()?;
    let connect_sock = connect_dir.path().join("connect.sock");
    let mut proxy = spawn_with(
        &policy.to_string(),
        &[],
        files.dir.path(),
        "llm.sock",
        &[std::ffi::OsStr::new("--unix"), connect_sock.as_os_str()],
    )?;
    expect_ready(&mut proxy)?;

    let mut client = UnixStream::connect(&connect_sock).await?;
    client
        .write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
        .await?;
    client.write_all(CLIENT_HELLO).await?;
    // Half-close: the tunnel carries the EOF to the upstream, which then knows it has every byte.
    client.shutdown().await?;
    let seen = tokio::time::timeout(Duration::from_secs(15), seen_rx)
        .await??
        .context("upstream capture")?;
    assert_eq!(
        seen, CLIENT_HELLO,
        "exactly the ClientHello reached the upstream, nothing added"
    );
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply)).await;
    let text = String::from_utf8_lossy(&reply);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(head, body)| {
            assert!(head.starts_with("HTTP/1.1 200"), "tunnel established: {head}");
            body
        })
        .context("a CONNECT reply head")?;
    assert_eq!(
        body, "upstream-says-hi",
        "only the upstream's bytes come back, no TLS record of the proxy's own"
    );
    assert!(!text.contains(TOKEN), "no credential on the CONNECT path");

    signal(&proxy.child, Signal::TERM)?;
    expect_clean_exit(&mut proxy)
}

/// The first bytes of a TLS 1.2 `ClientHello` record: what a guest's TLS client sends first through a tunnel.
const CLIENT_HELLO: &[u8] = &[
    0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
];
