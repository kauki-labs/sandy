//! The proxy binary's `/forge` route against a fake broker and a fake GitHub (Block 5): git and
//! REST access to the run's repositories with the credential injected, and every refusal of the
//! route contract (other repositories, GraphQL, writes without `contents: write`, path tricks,
//! redirects) answered before anything reaches the upstream.
//!
//! The git rows replay the smart-HTTP requests `git clone` and `git push` make, so they need no git
//! binary. `a_real_git_clone_and_push_should_work_through_the_route` drives a real `git`; it is
//! ignored because the nix test derivation has no git on `PATH` (kauki-labs/sandy#953).

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::Bytes;
use common::{FakeBroker, Files, Pki, Recorded, Reply};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rstest::rstest;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};

/// A token value no other code path produces, so finding it anywhere means it leaked.
const TOKEN: &str = "ghs-FORGE-CANARY-3b7e91";

/// The repository the run may use, and its owner.
const OWNER: &str = "acme";
const REPO: &str = "widget";

fn epoch_in(secs: u64) -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() + secs)
        .unwrap_or(secs)
}

/// A broker that mints `lease-N` with [`TOKEN`] for an hour and accepts every release.
fn minting_broker(pki: &Pki) -> Result<FakeBroker> {
    let mints = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    FakeBroker::start(pki, move |req: &Recorded| match req.method.as_str() {
        "POST" => {
            let n = mints.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Reply::json(
                201,
                serde_json::json!({"lease_id": format!("lease-{n}"), "token": TOKEN, "expires_at": epoch_in(3600)}),
            )
        }
        "DELETE" => Reply::empty(204),
        _ => Reply::empty(500),
    })
}

/// One request the fake GitHub saw.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    query: Option<String>,
    authorization: Vec<String>,
    host: Option<String>,
    /// Method-override header values that reached the upstream.
    overrides: Vec<String>,
    body: Vec<u8>,
}

/// A plain-HTTP fake GitHub that records every request. A path naming `redirect-me` answers
/// `302` to `/followed`, one naming `not-modified` answers `304`; every other path answers
/// `200 upstream-ok`.
struct FakeGithub {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl FakeGithub {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (record, location) = (Arc::clone(&seen), format!("{url}/followed"));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (record, location) = (Arc::clone(&record), location.clone());
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (record, location) = (Arc::clone(&record), location.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body.collect().await.map(|b| b.to_bytes().to_vec()).unwrap_or_default();
                        let header = |name: &str| {
                            parts
                                .headers
                                .get_all(name)
                                .iter()
                                .filter_map(|v| v.to_str().ok().map(String::from))
                                .collect::<Vec<_>>()
                        };
                        let path = parts.uri.path().to_string();
                        record.lock().expect("seen lock").push(Seen {
                            method: parts.method.to_string(),
                            path: path.clone(),
                            query: parts.uri.query().map(String::from),
                            authorization: header("authorization"),
                            host: header("host").into_iter().next(),
                            overrides: ["x-http-method-override", "x-http-method", "x-method-override"]
                                .iter()
                                .flat_map(|h| header(h))
                                .collect(),
                            body,
                        });
                        let resp = if path.contains("redirect-me") {
                            Response::builder()
                                .status(302)
                                .header("location", location)
                                .body(Full::new(Bytes::new()))
                        } else if path.contains("not-modified") {
                            Response::builder()
                                .status(304)
                                .header("etag", "\"v1\"")
                                .body(Full::new(Bytes::new()))
                        } else {
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(b"upstream-ok")))
                        };
                        Ok::<_, std::convert::Infallible>(resp.unwrap_or_default())
                    }
                });
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self { url, seen })
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen lock").clone()
    }
}

/// The envelope for one forge run: `targets` owner-qualified, the lease narrowed to
/// `repositories` with `permissions`, both upstreams pointed at the fake.
fn forge_policy(
    broker_url: &str,
    files: &Files,
    upstream: &str,
    targets: &[&str],
    repositories: &[&str],
    permissions: serde_json::Value,
) -> String {
    serde_json::json!({
        "forge": {
            "targets": targets,
            "git_upstream": upstream,
            "api_upstream": upstream,
        },
        "credentials": {
            "broker_url": broker_url,
            "ca_path": files.ca,
            "client_cert_path": files.cert,
            "client_key_path": files.key,
            "run_id": "run-1",
            "profile": "dev",
            "routes": [{
                "prefix": "/forge",
                "source": "github",
                "target": "api.github.com",
                "scope": {"repositories": repositories, "permissions": permissions},
            }],
        }
    })
    .to_string()
}

fn read_scope() -> serde_json::Value {
    serde_json::json!({"contents": "read", "metadata": "read"})
}

fn write_scope() -> serde_json::Value {
    serde_json::json!({"contents": "write", "metadata": "read"})
}

struct Spawned {
    child: Child,
    sock: PathBuf,
    stderr_log: PathBuf,
    _run_dir: tempfile::TempDir,
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawn the proxy as the backend does (cleared environment plus `PATH`), policy on stdin, stderr
/// to a log in `files.dir`.
fn spawn(policy: &str, files: &Files, insecure: bool) -> Result<Spawned> {
    let run_dir = tempfile::tempdir()?;
    let sock = run_dir.path().join("llm.sock");
    let stderr_log = files.dir.path().join("proxy.stderr");
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"));
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    // The host's root store, which the upstream client loads: the nix build sandbox has none, so
    // the fake PKI's CA stands in for it.
    command.env("SSL_CERT_FILE", &files.ca);
    command.arg("--llm-unix").arg(&sock);
    if insecure {
        command.arg("--allow-insecure-test");
    }
    let mut child = command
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
        _run_dir: run_dir,
    })
}

/// The proxy's first stdout line, or empty when it exits first.
fn first_line(proxy: &mut Spawned) -> Result<String> {
    let stdout = proxy.child.stdout.take().context("stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = tx.send(read);
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(read) => Ok(read?),
        Err(_) => anyhow::bail!("no stdout line within 20 s"),
    }
}

fn expect_ready(proxy: &mut Spawned) -> Result<()> {
    let line = first_line(proxy)?;
    if line != "READY\n" {
        let _ = proxy.child.kill();
        let _ = proxy.child.wait();
        let stderr = std::fs::read_to_string(&proxy.stderr_log).unwrap_or_default();
        anyhow::bail!("expected READY, got {line:?}; proxy stderr:\n{stderr}");
    }
    Ok(())
}

/// Start a broker, a fake GitHub and a proxy for one forge run; the proxy is `READY`.
struct Run {
    _broker: FakeBroker,
    github: FakeGithub,
    proxy: Spawned,
    _files: Files,
}

async fn start_run(targets: &[&str], repositories: &[&str], permissions: serde_json::Value) -> Result<Run> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let github = FakeGithub::start().await?;
    let mut proxy = spawn(
        &forge_policy(&broker.url(), &files, &github.url, targets, repositories, permissions),
        &files,
        true,
    )?;
    expect_ready(&mut proxy)?;
    Ok(Run {
        _broker: broker,
        github,
        proxy,
        _files: files,
    })
}

async fn start_default(permissions: serde_json::Value) -> Result<Run> {
    start_run(&[&format!("{OWNER}/{REPO}")], &[REPO], permissions).await
}

/// One raw guest request: `method target` with `Host: host`, the forged guest credential, and a
/// small body. Returns the status code and the whole response text.
async fn raw_request(sock: &Path, method: &str, target: &str, host: Option<&str>) -> Result<(u16, String)> {
    let mut client = UnixStream::connect(sock).await?;
    let host_line = host.map(|h| format!("Host: {h}\r\n")).unwrap_or_default();
    let req = format!(
        "{method} {target} HTTP/1.1\r\n{host_line}Connection: close\r\nAuthorization: Bearer forged\r\nCookie: \
         session=guest\r\nX-HTTP-Method-Override: DELETE\r\nX-HTTP-Method: PUT\r\nIf-None-Match: \
         \"v1\"\r\nContent-Length: 4\r\n\r\nbody"
    );
    client.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut resp)).await??;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("no status line in {text:?}"))?;
    Ok((status, text))
}

async fn guest(run: &Run, method: &str, target: &str) -> Result<(u16, String)> {
    raw_request(&run.proxy.sock, method, target, Some("127.0.0.1:3129")).await
}

fn basic(token: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"))
    )
}

// ---- Verification (positive) ----

#[tokio::test]
async fn clone_should_reach_upload_pack_with_an_injected_authorization() -> Result<()> {
    let run = start_default(read_scope()).await?;

    let (status, _) = guest(
        &run,
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-upload-pack",
    )
    .await?;
    assert_eq!(status, 200);
    let (status, body) = guest(&run, "POST", "/forge/git/acme/widget.git/git-upload-pack").await?;
    assert_eq!(status, 200);
    assert!(body.ends_with("upstream-ok"), "{body}");

    let seen = run.github.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/acme/widget.git/info/refs")
    );
    assert_eq!(seen[0].query.as_deref(), Some("service=git-upload-pack"));
    assert_eq!(
        (seen[1].method.as_str(), seen[1].path.as_str()),
        ("POST", "/acme/widget.git/git-upload-pack")
    );
    assert_eq!(seen[1].body, b"body", "the request body is forwarded");
    for s in &seen {
        assert_eq!(s.authorization, vec![basic(TOKEN)], "exactly the injected credential");
        assert_ne!(
            s.host.as_deref(),
            Some("127.0.0.1:3129"),
            "the guest Host never reaches the upstream"
        );
    }
    Ok(())
}

#[tokio::test]
async fn clone_without_the_git_suffix_should_keep_the_path_as_sent() -> Result<()> {
    let run = start_default(read_scope()).await?;
    let (status, _) = guest(&run, "GET", "/forge/git/acme/widget/info/refs?service=git-upload-pack").await?;
    assert_eq!(status, 200);
    let (status, _) = guest(&run, "POST", "/forge/git/acme/widget/git-upload-pack").await?;
    assert_eq!(status, 200);
    let paths: Vec<String> = run.github.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(paths, vec!["/acme/widget/info/refs", "/acme/widget/git-upload-pack"]);
    Ok(())
}

#[tokio::test]
async fn push_with_write_scope_should_reach_receive_pack() -> Result<()> {
    let run = start_default(write_scope()).await?;
    let (status, _) = guest(
        &run,
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-receive-pack",
    )
    .await?;
    assert_eq!(status, 200);
    let (status, _) = guest(&run, "POST", "/forge/git/acme/widget.git/git-receive-pack").await?;
    assert_eq!(status, 200);
    let seen = run.github.seen();
    assert_eq!(
        seen.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
        vec!["/acme/widget.git/info/refs", "/acme/widget.git/git-receive-pack"]
    );
    assert_eq!(seen[0].query.as_deref(), Some("service=git-receive-pack"));
    assert!(seen.iter().all(|s| s.authorization == vec![basic(TOKEN)]));
    Ok(())
}

#[rstest]
#[case::get("GET", "/forge/api/repos/acme/widget/pulls?state=open", "/repos/acme/widget/pulls")]
#[case::head("HEAD", "/forge/api/repos/acme/widget", "/repos/acme/widget")]
#[case::owner_case("GET", "/forge/api/repos/ACME/Widget/issues", "/repos/ACME/Widget/issues")]
#[tokio::test]
async fn rest_reads_of_a_target_should_reach_the_api_with_a_bearer_token(
    #[case] method: &str,
    #[case] target: &str,
    #[case] upstream_path: &str,
) -> Result<()> {
    let run = start_default(read_scope()).await?;
    let (status, _) = guest(&run, method, target).await?;
    assert_eq!(status, 200);
    let seen = run.github.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, method);
    assert_eq!(seen[0].path, upstream_path);
    assert_eq!(seen[0].authorization, vec![format!("Bearer {TOKEN}")]);
    // A read-only gate must not be bypassable by a method override the upstream might honour.
    assert!(seen[0].overrides.is_empty(), "{:?}", seen[0].overrides);
    Ok(())
}

#[tokio::test]
async fn a_not_modified_answer_should_reach_the_guest_as_304() -> Result<()> {
    // 304 is a 3xx but not a redirect: a conditional REST read must still work.
    let run = start_run(&["acme/not-modified"], &["not-modified"], read_scope()).await?;
    let (status, text) = guest(&run, "GET", "/forge/api/repos/acme/not-modified").await?;
    assert_eq!(status, 304, "{text}");
    assert!(text.to_ascii_lowercase().contains("etag: \"v1\""), "{text}");
    assert_eq!(run.github.seen().len(), 1);
    Ok(())
}

#[rstest]
#[case::post("POST")]
#[case::put("PUT")]
#[case::patch("PATCH")]
#[case::delete("DELETE")]
#[tokio::test]
async fn rest_writes_with_write_scope_should_reach_the_api(#[case] method: &str) -> Result<()> {
    let run = start_default(write_scope()).await?;
    let (status, _) = guest(&run, method, "/forge/api/repos/acme/widget/issues/1/labels").await?;
    assert_eq!(status, 200);
    assert_eq!(run.github.seen().len(), 1);
    Ok(())
}

// ---- Adversarial (negative) ----

#[rstest]
#[case::other_owner_and_repo("/forge/git/other/repo.git/info/refs?service=git-upload-pack")]
#[case::other_repo_same_owner("/forge/git/acme/gadget.git/info/refs?service=git-upload-pack")]
#[case::target_repo_other_owner("/forge/git/other/widget.git/info/refs?service=git-upload-pack")]
#[case::target_prefix("/forge/git/acme/widget-extra.git/info/refs?service=git-upload-pack")]
#[case::rest_other_repo("/forge/api/repos/other/repo")]
#[case::rest_target_repo_other_owner("/forge/api/repos/other/widget/contents/README.md")]
#[tokio::test]
async fn another_repository_should_get_403_and_the_upstream_nothing(#[case] target: &str) -> Result<()> {
    let run = start_default(write_scope()).await?;
    let (status, _) = guest(&run, "GET", target).await?;
    assert_eq!(status, 403);
    assert!(run.github.seen().is_empty(), "{:?}", run.github.seen());
    Ok(())
}

#[rstest]
#[case::graphql_read(read_scope())]
#[case::graphql_write(write_scope())]
#[tokio::test]
async fn graphql_should_get_403(#[case] permissions: serde_json::Value) -> Result<()> {
    let run = start_default(permissions).await?;
    for (method, target) in [
        ("POST", "/forge/api/graphql"),
        ("GET", "/forge/api/graphql"),
        ("POST", "/forge/api/graphql/"),
    ] {
        let (status, _) = guest(&run, method, target).await?;
        assert_eq!(status, 403, "{method} {target}");
    }
    assert!(run.github.seen().is_empty());
    Ok(())
}

#[rstest]
#[case::read_only(read_scope())]
#[case::no_permissions(serde_json::Value::Null)]
#[case::pulls_write_only(serde_json::json!({"pull_requests": "write"}))]
#[tokio::test]
async fn push_without_write_should_get_403_on_receive_pack(#[case] permissions: serde_json::Value) -> Result<()> {
    let run = start_default(permissions).await?;
    let (status, _) = guest(
        &run,
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-receive-pack",
    )
    .await?;
    assert_eq!(status, 403);
    let (status, _) = guest(&run, "POST", "/forge/git/acme/widget.git/git-receive-pack").await?;
    assert_eq!(status, 403);
    assert!(run.github.seen().is_empty());
    Ok(())
}

#[rstest]
#[case::put("PUT")]
#[case::delete("DELETE")]
#[case::post("POST")]
#[case::patch("PATCH")]
#[tokio::test]
async fn rest_writes_without_write_scope_should_get_405(#[case] method: &str) -> Result<()> {
    let run = start_default(read_scope()).await?;
    let (status, _) = guest(&run, method, "/forge/api/repos/acme/widget/contents/README.md").await?;
    assert_eq!(status, 405);
    assert!(run.github.seen().is_empty());
    Ok(())
}

#[rstest]
#[case::options("OPTIONS")]
#[case::trace("TRACE")]
#[tokio::test]
async fn other_rest_methods_should_get_405_even_with_write(#[case] method: &str) -> Result<()> {
    let run = start_default(write_scope()).await?;
    let (status, _) = guest(&run, method, "/forge/api/repos/acme/widget").await?;
    assert_eq!(status, 405);
    assert!(run.github.seen().is_empty());
    Ok(())
}

#[rstest]
#[case::dot_dot("/forge/git/acme/widget.git/../../other/repo.git/info/refs?service=git-upload-pack")]
#[case::dot_dot_rest("/forge/api/repos/acme/widget/../../../orgs/acme")]
#[case::encoded_dot("/forge/api/repos/acme/widget/%2e%2e/%2e%2e/other/repo")]
#[case::encoded_slash_repo("/forge/git/acme%2fwidget.git/info/refs?service=git-upload-pack")]
#[case::encoded_slash_upper("/forge/api/repos/acme/widget%2F..%2Fother")]
#[case::encoded_slash_rest("/forge/api/repos/acme/widget/contents/a%2Fb")]
#[case::encoded_backslash("/forge/api/repos/acme/widget%5c..")]
#[case::encoded_owner("/forge/git/%61cme/widget.git/info/refs?service=git-upload-pack")]
#[case::double_slash("/forge/git//acme/widget.git/info/refs?service=git-upload-pack")]
#[case::double_slash_mid("/forge/api/repos/acme//widget")]
#[case::double_slash_tail("/forge/api/repos/acme/widget//contents")]
#[case::single_dot("/forge/api/repos/acme/./widget")]
#[case::backslash("/forge/api/repos/acme/widget\\..\\other")]
#[case::nul("/forge/api/repos/acme/widget%00")]
#[case::absolute_form("http://evil.example/forge/git/acme/widget.git/info/refs?service=git-upload-pack")]
#[case::absolute_form_loopback("http://127.0.0.1:3129/forge/api/repos/acme/widget")]
#[case::dumb_http("/forge/git/acme/widget.git/HEAD")]
#[case::dumb_objects("/forge/git/acme/widget.git/objects/info/packs")]
#[case::lfs("/forge/git/acme/widget.git/info/lfs/objects/batch")]
#[case::service_substring("/forge/git/acme/widget.git/info/refs?service=git-upload-pack-x")]
#[case::service_extra("/forge/git/acme/widget.git/info/refs?service=git-upload-pack&service=git-receive-pack")]
#[case::service_missing("/forge/git/acme/widget.git/info/refs")]
#[case::forge_root("/forge")]
#[case::forge_other("/forge/other/acme/widget")]
#[case::api_root("/forge/api/")]
#[case::api_user("/forge/api/user")]
#[case::api_installation("/forge/api/installation/repositories")]
#[case::api_repo_without_name("/forge/api/repos/acme")]
#[tokio::test]
async fn path_tricks_should_get_400_or_403_and_forward_nothing(#[case] target: &str) -> Result<()> {
    let run = start_default(write_scope()).await?;
    for method in ["GET", "POST"] {
        let (status, text) = guest(&run, method, target).await?;
        assert!(matches!(status, 400 | 403), "{method} {target}: {status}\n{text}");
    }
    assert!(run.github.seen().is_empty(), "{:?}", run.github.seen());
    Ok(())
}

#[rstest]
#[case::foreign_host(Some("evil.example"))]
#[case::github_host(Some("github.com"))]
#[case::foreign_with_port(Some("api.github.com:443"))]
#[case::missing(None)]
#[tokio::test]
async fn a_host_other_than_loopback_should_get_400(#[case] host: Option<&str>) -> Result<()> {
    let run = start_default(write_scope()).await?;
    let (status, _) = raw_request(&run.proxy.sock, "GET", "/forge/api/repos/acme/widget", host).await?;
    assert_eq!(status, 400);
    assert!(run.github.seen().is_empty());
    Ok(())
}

#[rstest]
#[case::rest("/forge/api/repos/acme/redirect-me/pulls", "/repos/acme/redirect-me/pulls")]
#[case::git(
    "/forge/git/acme/redirect-me.git/info/refs?service=git-upload-pack",
    "/acme/redirect-me.git/info/refs"
)]
#[tokio::test]
async fn an_upstream_redirect_should_not_be_followed_and_answer_502(
    #[case] target: &str,
    #[case] upstream_path: &str,
) -> Result<()> {
    // The fake redirects every path that names `redirect-me`.
    let run = start_run(&["acme/redirect-me"], &["redirect-me"], read_scope()).await?;
    let (status, text) = guest(&run, "GET", target).await?;
    assert_eq!(status, 502, "{text}");
    assert!(!text.to_ascii_lowercase().contains("location:"), "{text}");
    let paths: Vec<String> = run.github.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(
        paths,
        vec![upstream_path],
        "exactly one upstream request: the redirect was followed"
    );
    Ok(())
}

#[tokio::test]
async fn without_a_forge_config_the_forge_path_should_behave_as_before() -> Result<()> {
    // INV-7: an envelope without `forge` leaves /forge to the LLM proxy, which has no such route.
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let policy = serde_json::json!({"allow": {"rules": []}, "llm_routes": []}).to_string();
    let mut proxy = spawn(&policy, &files, true)?;
    expect_ready(&mut proxy)?;
    let (status, _) = raw_request(
        &proxy.sock,
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-upload-pack",
        Some("127.0.0.1"),
    )
    .await?;
    assert_eq!(status, 404);
    Ok(())
}

#[rstest]
#[case::target_not_in_lease(&["acme/gadget"], &["widget"])]
#[case::lease_without_repositories(&["acme/widget"], &[])]
#[case::two_owners(&["acme/widget", "other/widget"], &["widget"])]
#[case::bare_target(&["widget"], &["widget"])]
#[case::target_with_dot_dot(&["acme/.."], &[".."])]
#[case::no_targets(&[], &["widget"])]
#[tokio::test]
async fn a_bad_forge_envelope_should_exit_without_ready(
    #[case] targets: &[&str],
    #[case] repositories: &[&str],
) -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let github = FakeGithub::start().await?;
    let mut policy: serde_json::Value = serde_json::from_str(&forge_policy(
        &broker.url(),
        &files,
        &github.url,
        targets,
        repositories,
        read_scope(),
    ))?;
    if repositories.is_empty() {
        policy["credentials"]["routes"][0]["scope"]
            .as_object_mut()
            .context("scope")?
            .remove("repositories");
    }
    let mut proxy = spawn(&policy.to_string(), &files, true)?;
    assert_eq!(first_line(&mut proxy)?, "", "no READY");
    assert_eq!(proxy.child.wait()?.code(), Some(2));
    Ok(())
}

#[tokio::test]
async fn an_upstream_override_without_the_test_flag_should_exit_without_ready() -> Result<()> {
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let policy = forge_policy(
        &broker.url(),
        &files,
        "https://forge.example",
        &["acme/widget"],
        &["widget"],
        read_scope(),
    );
    let mut proxy = spawn(&policy, &files, false)?;
    assert_eq!(first_line(&mut proxy)?, "", "no READY");
    assert_eq!(proxy.child.wait()?.code(), Some(2));
    Ok(())
}

#[tokio::test]
async fn the_forge_token_should_never_reach_the_proxy_log() -> Result<()> {
    let run = start_default(read_scope()).await?;
    let _ = guest(
        &run,
        "GET",
        "/forge/git/acme/widget.git/info/refs?service=git-upload-pack",
    )
    .await?;
    let _ = guest(&run, "GET", "/forge/api/repos/acme/widget/pulls").await?;
    let _ = guest(&run, "POST", "/forge/api/graphql").await?;
    let _ = guest(
        &run,
        "GET",
        "/forge/git/other/repo.git/info/refs?service=git-upload-pack",
    )
    .await?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{TOKEN}"));

    // Positive control: the canary is real, the upstream saw it in both forms.
    let seen = run.github.seen();
    assert!(seen.iter().any(|s| s.authorization == vec![basic(TOKEN)]));
    assert!(seen.iter().any(|s| s.authorization == vec![format!("Bearer {TOKEN}")]));

    let log = std::fs::read_to_string(&run.proxy.stderr_log)?;
    assert!(!log.contains(TOKEN), "token in the proxy log:\n{log}");
    assert!(!log.contains(&encoded), "encoded token in the proxy log:\n{log}");
    assert!(
        !log.contains("other/repo"),
        "a path beyond the route prefix in the log:\n{log}"
    );
    Ok(())
}

// ---- Real git (needs a git binary; not in the nix test derivation) ----

/// A smart-HTTP fake GitHub backed by `git upload-pack`/`git receive-pack --stateless-rpc` over
/// bare repositories under `root`. Records the `authorization` header of every request.
async fn git_backend(root: PathBuf) -> Result<(String, Arc<Mutex<Vec<(String, Vec<String>)>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (root, record) = (root.clone(), Arc::clone(&record));
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let (root, record) = (root.clone(), Arc::clone(&record));
                async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.map(|b| b.to_bytes().to_vec()).unwrap_or_default();
                    let auth = parts
                        .headers
                        .get_all("authorization")
                        .iter()
                        .filter_map(|v| v.to_str().ok().map(String::from))
                        .collect();
                    let path = parts.uri.path().to_string();
                    record.lock().expect("seen lock").push((path.clone(), auth));
                    Ok::<_, std::convert::Infallible>(smart_http(&root, &path, parts.uri.query(), &body))
                }
            });
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok((url, seen))
}

fn smart_http(root: &Path, path: &str, query: Option<&str>, body: &[u8]) -> Response<Full<Bytes>> {
    let fail = || {
        Response::builder()
            .status(404)
            .body(Full::new(Bytes::new()))
            .unwrap_or_default()
    };
    let (repo, service, advertise) = if let Some(repo) = path.strip_suffix("/info/refs") {
        match query.and_then(|q| q.strip_prefix("service=")) {
            Some(service) => (repo, service.to_string(), true),
            None => return fail(),
        }
    } else if let Some((repo, service)) = path.rsplit_once('/') {
        (repo, service.to_string(), false)
    } else {
        return fail();
    };
    let Some(sub) = service.strip_prefix("git-") else {
        return fail();
    };
    let dir = root.join(repo.trim_start_matches('/'));
    let dir = if dir.exists() {
        dir
    } else {
        root.join(format!("{}.git", repo.trim_start_matches('/')))
    };
    let mut cmd = Command::new("git");
    cmd.arg(sub).arg("--stateless-rpc");
    if advertise {
        cmd.arg("--advertise-refs");
    }
    let Ok(mut child) = cmd.arg(&dir).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else {
        return fail();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body);
    }
    let Ok(out) = child.wait_with_output() else {
        return fail();
    };
    let mut payload = Vec::new();
    let kind = if advertise {
        let line = format!("# service={service}\n");
        payload.extend_from_slice(format!("{:04x}{line}0000", line.len() + 4).as_bytes());
        "advertisement"
    } else {
        "result"
    };
    payload.extend_from_slice(&out.stdout);
    Response::builder()
        .status(200)
        .header("content-type", format!("application/x-{service}-{kind}"))
        .header("cache-control", "no-cache")
        .body(Full::new(Bytes::from(payload)))
        .unwrap_or_default()
}

fn git(dir: &Path, args: &[&str], env: &[(String, String)]) -> Result<std::process::Output> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .output()
        .context("run git")?;
    Ok(out)
}

/// TCP on loopback relayed to the proxy's unix socket, as the guest relay does.
async fn tcp_relay(sock: PathBuf) -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let sock = sock.clone();
            tokio::spawn(async move {
                if let Ok(mut unix) = UnixStream::connect(&sock).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                }
            });
        }
    });
    Ok(port)
}

#[ignore = "needs git on PATH; the nix test derivation has none (kauki-labs/sandy#953)"]
#[tokio::test(flavor = "multi_thread")]
async fn a_real_git_clone_and_push_should_work_through_the_route() -> Result<()> {
    let work = tempfile::tempdir()?;
    let root = work.path().join("upstream");
    let seed = work.path().join("seed");
    std::fs::create_dir_all(root.join(OWNER))?;
    std::fs::create_dir_all(&seed)?;
    let bare = root.join(OWNER).join(format!("{REPO}.git"));
    let ok = |o: std::process::Output| -> Result<()> {
        anyhow::ensure!(o.status.success(), "git: {}", String::from_utf8_lossy(&o.stderr));
        Ok(())
    };
    ok(git(
        work.path(),
        &["init", "--bare", "-b", "main", &bare.display().to_string()],
        &[],
    )?)?;
    ok(git(&seed, &["init", "-b", "main"], &[])?)?;
    std::fs::write(seed.join("README"), "hello\n")?;
    ok(git(&seed, &["add", "README"], &[])?)?;
    ok(git(
        &seed,
        &["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "init"],
        &[],
    )?)?;
    ok(git(&seed, &["push", &bare.display().to_string(), "main"], &[])?)?;

    let (upstream, seen) = git_backend(root).await?;
    let pki = Pki::new()?;
    let files = common::write_files(&pki, &pki.client)?;
    let broker = minting_broker(&pki)?;
    let mut proxy = spawn(
        &forge_policy(
            &broker.url(),
            &files,
            &upstream,
            &["acme/widget"],
            &["widget"],
            write_scope(),
        ),
        &files,
        true,
    )?;
    expect_ready(&mut proxy)?;
    let port = tcp_relay(proxy.sock.clone()).await?;
    // What the guest relay exports for this target.
    let env = vec![
        ("GIT_CONFIG_COUNT".to_string(), "1".to_string()),
        (
            "GIT_CONFIG_KEY_0".to_string(),
            format!("url.http://127.0.0.1:{port}/forge/git/acme/widget.insteadOf"),
        ),
        (
            "GIT_CONFIG_VALUE_0".to_string(),
            "https://github.com/acme/widget".to_string(),
        ),
    ];

    for (dest, url) in [
        ("with-suffix", "https://github.com/acme/widget.git"),
        ("without-suffix", "https://github.com/acme/widget"),
    ] {
        ok(tokio::task::block_in_place(|| {
            git(work.path(), &["clone", url, dest], &env)
        })?)?;
        assert_eq!(
            std::fs::read_to_string(work.path().join(dest).join("README"))?,
            "hello\n"
        );
    }
    let clone = work.path().join("with-suffix");
    std::fs::write(clone.join("NEW"), "pushed\n")?;
    ok(git(&clone, &["add", "NEW"], &env)?)?;
    ok(git(
        &clone,
        &["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "push"],
        &env,
    )?)?;
    ok(tokio::task::block_in_place(|| {
        git(&clone, &["push", "origin", "main"], &env)
    })?)?;
    let log = git(
        work.path(),
        &["--git-dir", &bare.display().to_string(), "log", "--oneline"],
        &[],
    )?;
    assert!(
        String::from_utf8_lossy(&log.stdout).contains("push"),
        "push reached the upstream"
    );

    let seen = seen.lock().expect("seen lock").clone();
    assert!(seen.iter().any(|(p, _)| p.ends_with("/git-receive-pack")), "{seen:?}");
    assert!(
        seen.iter().any(|(p, _)| p == "/acme/widget/info/refs"),
        "suffix kept as sent: {seen:?}"
    );
    assert!(seen.iter().all(|(_, a)| a == &vec![basic(TOKEN)]), "{seen:?}");

    // A clone of another repository fails through the same rewrite.
    let other_env = vec![
        ("GIT_CONFIG_COUNT".to_string(), "1".to_string()),
        (
            "GIT_CONFIG_KEY_0".to_string(),
            format!("url.http://127.0.0.1:{port}/forge/git/.insteadOf"),
        ),
        ("GIT_CONFIG_VALUE_0".to_string(), "https://github.com/".to_string()),
    ];
    let denied = tokio::task::block_in_place(|| {
        git(
            work.path(),
            &["clone", "https://github.com/other/repo", "other"],
            &other_env,
        )
    })?;
    assert!(!denied.status.success());
    Ok(())
}
