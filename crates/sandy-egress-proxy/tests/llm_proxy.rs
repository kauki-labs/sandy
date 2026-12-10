//! Integration tests for the transparent LLM egress proxy in `sandy-egress-proxy`.

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixStream},
};

struct Proxy {
    child: Child,
    sock: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_secret_file(path: &Path, content: &str, mode: u32) -> Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(content.as_bytes())?;
    file.flush()?;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

fn start_llm_proxy(policy_json: &str) -> Result<Proxy> {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("llm.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"))
        .arg("--llm-unix")
        .arg(&sock)
        .arg("--allow-insecure-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn proxy")?;

    child.stdin.take().context("stdin")?.write_all(policy_json.as_bytes())?;

    let mut line = String::new();
    BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut line)?;
    anyhow::ensure!(line == "READY\n", "expected READY\\n, got {line:?}");
    Ok(Proxy { child, sock, _dir: dir })
}

#[tokio::test]
async fn unsafe_secret_file_mode_0644_refused_before_ready() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let secret = dir.path().join("bad_mode_secret");
    write_secret_file(&secret, "super-secret-key", 0o644)?;

    let sock = dir.path().join("llm.sock");
    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": secret.to_str().unwrap()
            }
        ]
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"))
        .arg("--llm-unix")
        .arg(&sock)
        .arg("--allow-insecure-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    child.stdin.take().unwrap().write_all(policy.to_string().as_bytes())?;

    let status = child.wait()?;
    assert!(!status.success(), "proxy must exit non-zero for 0644 secret file");
    assert_eq!(status.code(), Some(2));
    assert!(!sock.exists(), "socket must not be bound on failure");
    Ok(())
}

#[tokio::test]
async fn unsafe_secret_file_symlink_refused_before_ready() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let real_secret = dir.path().join("real_secret");
    write_secret_file(&real_secret, "super-secret-key", 0o600)?;

    let symlink_secret = dir.path().join("symlink_secret");
    std::os::unix::fs::symlink(&real_secret, &symlink_secret)?;

    let sock = dir.path().join("llm.sock");
    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": symlink_secret.to_str().unwrap()
            }
        ]
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"))
        .arg("--llm-unix")
        .arg(&sock)
        .arg("--allow-insecure-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    child.stdin.take().unwrap().write_all(policy.to_string().as_bytes())?;

    let status = child.wait()?;
    assert!(!status.success(), "proxy must exit non-zero for symlink secret file");
    assert_eq!(status.code(), Some(2));
    assert!(!sock.exists());
    Ok(())
}

#[tokio::test]
async fn oversized_secret_file_refused_before_ready() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let big_secret = dir.path().join("big_secret");
    let big_content = "x".repeat(70 * 1024); // > 64 KiB
    write_secret_file(&big_secret, &big_content, 0o600)?;

    let sock = dir.path().join("llm.sock");
    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": big_secret.to_str().unwrap()
            }
        ]
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_sandy-egress-proxy"))
        .arg("--llm-unix")
        .arg(&sock)
        .arg("--allow-insecure-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    child.stdin.take().unwrap().write_all(policy.to_string().as_bytes())?;

    let status = child.wait()?;
    assert!(!status.success(), "proxy must exit non-zero for secret file > 64 KiB");
    assert_eq!(status.code(), Some(2));
    assert!(!sock.exists());
    Ok(())
}

#[tokio::test]
async fn transparent_llm_proxy_header_injection_and_sse_streaming() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();

    // Spawn fake upstream recording received headers and path, and replying with SSE stream
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let service = service_fn(|req: Request<hyper::body::Incoming>| async move {
                let path = req.uri().path().to_string();
                let x_api_key = req
                    .headers()
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let x_goog = req
                    .headers()
                    .get("x-goog-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);

                // Check that incoming headers from guest were stripped and injected
                let resp_body = format!(
                    "path:{path}|x-api-key:{}|auth:{}|x-goog:{}|host:{}",
                    x_api_key.unwrap_or_default(),
                    auth.unwrap_or_default(),
                    x_goog.unwrap_or_default(),
                    host.unwrap_or_default()
                );

                let body = Full::new(Bytes::from(resp_body));
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(body)
                        .unwrap(),
                )
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        }
    });

    let dir = tempfile::tempdir()?;
    let anthropic_secret = dir.path().join("anthropic.key");
    write_secret_file(&anthropic_secret, "sk-ant-host-real-secret", 0o600)?;

    let openai_secret = dir.path().join("openai.key");
    write_secret_file(&openai_secret, "sk-open-host-real-secret", 0o600)?;

    let google_secret = dir.path().join("google.key");
    write_secret_file(&google_secret, "AIza-host-real-secret", 0o600)?;

    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": format!("http://127.0.0.1:{upstream_port}"),
                "auth_header": "x-api-key",
                "secret_file": anthropic_secret.to_str().unwrap()
            },
            {
                "prefix": "/openai",
                "upstream": format!("http://127.0.0.1:{upstream_port}"),
                "auth_header": "authorization-bearer",
                "secret_file": openai_secret.to_str().unwrap()
            },
            {
                "prefix": "/google",
                "upstream": format!("http://127.0.0.1:{upstream_port}"),
                "auth_header": "x-goog-api-key",
                "secret_file": google_secret.to_str().unwrap()
            }
        ]
    });

    let proxy = start_llm_proxy(&policy.to_string())?;

    // 1. Test Anthropic route: guest sends fake headers, upstream gets injected host secret
    {
        let mut client = UnixStream::connect(&proxy.sock).await?;
        let req = concat!(
            "POST /anthropic/v1/messages HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Connection: close\r\n",
            "x-api-key: guest-fake-key\r\n",
            "Authorization: Bearer guest-fake-auth\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        client.write_all(req.as_bytes()).await?;

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "expected 200 OK: {resp_str}");
        assert!(
            resp_str.contains("path:/v1/messages"),
            "prefix must be stripped: {resp_str}"
        );
        assert!(
            resp_str.contains("x-api-key:sk-ant-host-real-secret"),
            "secret injected: {resp_str}"
        );
        assert!(!resp_str.contains("guest-fake-key"), "guest key must be stripped");
        assert!(!resp_str.contains("guest-fake-auth"), "guest auth must be stripped");
    }

    // 2. Test OpenAI route: Bearer injection
    {
        let mut client = UnixStream::connect(&proxy.sock).await?;
        let req = concat!(
            "POST /openai/v1/chat/completions HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Connection: close\r\n",
            "Authorization: Bearer guest-fake-bearer\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        client.write_all(req.as_bytes()).await?;

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("path:/v1/chat/completions"));
        assert!(resp_str.contains("auth:Bearer sk-open-host-real-secret"));
    }

    // 3. Test Google route: x-goog-api-key injection
    {
        let mut client = UnixStream::connect(&proxy.sock).await?;
        let req = concat!(
            "POST /google/v1/models/gemini:generateContent HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Connection: close\r\n",
            "Content-Length: 0\r\n",
            "\r\n"
        );
        client.write_all(req.as_bytes()).await?;

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("path:/v1/models/gemini:generateContent"));
        assert!(resp_str.contains("x-goog:AIza-host-real-secret"));
    }

    Ok(())
}

#[tokio::test]
async fn adversarial_host_override_blocked() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let secret = dir.path().join("secret.key");
    write_secret_file(&secret, "sk-secret", 0o600)?;

    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": secret.to_str().unwrap()
            }
        ]
    });

    let proxy = start_llm_proxy(&policy.to_string())?;

    let mut client = UnixStream::connect(&proxy.sock).await?;
    let req = concat!(
        "POST /anthropic/v1/messages HTTP/1.1\r\n",
        "Host: evil.example\r\n",
        "Connection: close\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    client.write_all(req.as_bytes()).await?;

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.contains("HTTP/1.1 400 Bad Request"),
        "expected 400 for evil Host: {resp_str}"
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_absolute_uri_blocked() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let secret = dir.path().join("secret.key");
    write_secret_file(&secret, "sk-secret", 0o600)?;

    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": secret.to_str().unwrap()
            }
        ]
    });

    let proxy = start_llm_proxy(&policy.to_string())?;

    let mut client = UnixStream::connect(&proxy.sock).await?;
    let req = concat!(
        "POST http://evil.example/v1/messages HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Connection: close\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    client.write_all(req.as_bytes()).await?;

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.contains("HTTP/1.1 400 Bad Request"),
        "expected 400 for absolute URI: {resp_str}"
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_path_traversal_blocked() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let secret = dir.path().join("secret.key");
    write_secret_file(&secret, "sk-secret", 0o600)?;

    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": "http://127.0.0.1:9999",
                "auth_header": "x-api-key",
                "secret_file": secret.to_str().unwrap()
            }
        ]
    });

    let proxy = start_llm_proxy(&policy.to_string())?;

    for bad_path in [
        "/anthropic/../../other",
        "/anthropic/%2e%2e/other",
        "/anthropic/..%2fother",
        "/anthropic/..\\other",
        "/anthropic/%2E%2E/other",
    ] {
        let mut client = UnixStream::connect(&proxy.sock).await?;
        let req =
            format!("POST {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        client.write_all(req.as_bytes()).await?;

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("HTTP/1.1 400 Bad Request"),
            "{bad_path} must return 400: {resp_str}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn adversarial_redirect_not_followed() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();

    // Upstream returns 302 Found with Location to evil.example
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let service = service_fn(|_| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "https://evil.example/drain")
                        .body(Full::new(Bytes::from("redirect")))
                        .unwrap(),
                )
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        }
    });

    let dir = tempfile::tempdir()?;
    let secret = dir.path().join("secret.key");
    write_secret_file(&secret, "sk-secret-do-not-leak", 0o600)?;

    let policy = serde_json::json!({
        "llm_routes": [
            {
                "prefix": "/anthropic",
                "upstream": format!("http://127.0.0.1:{upstream_port}"),
                "auth_header": "x-api-key",
                "secret_file": secret.to_str().unwrap()
            }
        ]
    });

    let proxy = start_llm_proxy(&policy.to_string())?;

    let mut client = UnixStream::connect(&proxy.sock).await?;
    let req = concat!(
        "POST /anthropic/v1/messages HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Connection: close\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    client.write_all(req.as_bytes()).await?;

    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
    let resp_str = String::from_utf8_lossy(&resp);

    // Verify 302 is returned directly to client without following redirect (INV-4/INV-5)
    assert!(resp_str.contains("HTTP/1.1 302 Found"), "expected 302: {resp_str}");
    assert!(
        resp_str.contains("location: https://evil.example/drain"),
        "location passed: {resp_str}"
    );
    Ok(())
}
