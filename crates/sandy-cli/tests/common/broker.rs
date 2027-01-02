//! A minimal stand-in for the hosted broker: a real mutual-TLS listener (`listen_tls_with_ca`) that admits a client
//! chain to its CA, records what it receives, and answers with canned responses. It is not the broker's authorization
//! logic; it proves what the CLI puts on the wire and that the handshake pins and authenticates.
#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use sandy_conn::{ClientCa, Fingerprint, TlsIdentity, listen_tls_with_ca};
use sandy_test_support::pki::Ca;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One request the stand-in broker received.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The client's leaf certificate (DER), as the handshake reported it. `None` in what a handler is given.
    pub leaf: Option<Vec<u8>>,
    pub method: String,
    pub path: String,
    pub body: String,
}

/// How a response body is framed on the wire.
#[derive(Clone, Copy)]
pub enum Framing {
    /// A correct `Content-Length`.
    Length,
    /// No length: the body ends when the connection closes (a stream).
    Close,
    /// A `Content-Length` this many bytes longer than what is sent, then the connection closes.
    Truncated(usize),
    /// `Transfer-Encoding: chunked`, as the real broker streams, one chunk per line; ends with the terminating chunk.
    Chunked,
    /// The body without a length, then the connection stays open (a quiet stream) for a long while.
    Hold,
}

/// One canned answer.
pub struct Canned {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub framing: Framing,
    /// How long the broker waits before it answers.
    pub delay: Duration,
}

impl Canned {
    pub fn json(status: &'static str, body: &str) -> Self {
        Self {
            status,
            body: body.as_bytes().to_vec(),
            framing: Framing::Length,
            delay: Duration::ZERO,
        }
    }

    pub fn after(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// A `200` NDJSON stream that ends when the broker closes the connection.
    pub fn stream(lines: &[String]) -> Self {
        let mut body = Vec::new();
        for line in lines {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        }
        Self {
            status: "200 OK",
            body,
            framing: Framing::Close,
            delay: Duration::ZERO,
        }
    }

    pub fn framed(mut self, framing: Framing) -> Self {
        self.framing = framing;
        self
    }
}

/// Answers a request; the second argument counts the earlier requests with the same method and path.
pub type Handler = Arc<dyn Fn(&Seen, usize) -> Canned + Send + Sync>;

/// What the stand-in answers.
#[derive(Clone, Copy)]
pub enum Mode {
    /// `202 {"job_id":"job-1"}` for a submit, `200` for `GET /v1/jobs/job-1`, `404` otherwise.
    Normal,
    /// A `200` body far larger than the client reads.
    HugeBody,
    /// Answers every request with a job id and an error code that carry terminal escape sequences.
    Escapes,
    /// `403 {"code":"forbidden"}` for every request.
    Forbidden,
}

pub struct TestBroker {
    pub addr: SocketAddr,
    /// The broker certificate's pin.
    pub fingerprint: Fingerprint,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl TestBroker {
    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen lock").clone()
    }

    /// The `METHOD path` of every request so far, in arrival order.
    pub fn lines(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .map(|s| format!("{} {}", s.method, s.path))
            .collect()
    }
}

fn builtin(mode: Mode, method: &str, path: &str) -> Canned {
    match (mode, method, path) {
        (Mode::Forbidden, ..) => Canned::json("403 Forbidden", r#"{"code":"forbidden"}"#),
        (Mode::Escapes, "POST", _) => Canned::json("202 Accepted", r#"{"job_id":"job\u001b[31mRED"}"#),
        (Mode::Escapes, ..) => Canned::json("403 Forbidden", r#"{"code":"bad\u001b[31mRED"}"#),
        (Mode::HugeBody, ..) => Canned::json("200 OK", &format!("\"{}\"", "a".repeat(4 * 1024 * 1024))),
        (_, "POST", "/v1/jobs") => Canned::json("202 Accepted", r#"{"job_id":"job-1","state":"pending"}"#),
        (_, "GET", "/v1/jobs/job-1") => Canned::json("200 OK", r#"{"job_id":"job-1","state":"running"}"#),
        _ => Canned::json("404 Not Found", r#"{"code":"not_found"}"#),
    }
}

/// Start the stand-in on a loopback port, trusting `ca` for client certificates.
pub fn start(ca: &Ca, mode: Mode) -> anyhow::Result<TestBroker> {
    start_with(ca, Arc::new(move |seen, _| builtin(mode, &seen.method, &seen.path)))
}

/// Start the stand-in with its own answers.
pub fn start_with(ca: &Ca, handler: Handler) -> anyhow::Result<TestBroker> {
    let ca_pem = ca.cert_pem();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async move {
            let identity = TlsIdentity::generate().expect("server identity");
            let fingerprint = identity.fingerprint();
            let ca = ClientCa::from_pem(ca_pem.as_bytes()).expect("client CA");
            let listener = listen_tls_with_ca(
                "127.0.0.1:0".parse().expect("addr"),
                identity,
                std::collections::HashSet::new(),
                ca,
                Duration::from_secs(5),
                None,
            )
            .await
            .expect("listen");
            tx.send((listener.local_addr().expect("local addr"), fingerprint))
                .expect("report the address");
            loop {
                let Ok(raw) = listener.accept_raw().await else { continue };
                let record = Arc::clone(&record);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok((mut conn, _peer, leaf)) = raw.handshake_with_leaf().await else {
                        return;
                    };
                    let Some((method, path, body)) = read_request(&mut conn).await else {
                        return;
                    };
                    let request = Seen {
                        leaf: None,
                        method,
                        path,
                        body,
                    };
                    let count = {
                        let mut seen = record.lock().expect("seen lock");
                        let earlier = seen
                            .iter()
                            .filter(|s| s.method == request.method && s.path == request.path)
                            .count();
                        seen.push(Seen {
                            leaf: leaf.map(|l| l.as_ref().to_vec()),
                            ..request.clone()
                        });
                        earlier
                    };
                    let canned = handler(&request, count);
                    tokio::time::sleep(canned.delay).await;
                    let mut head = format!("HTTP/1.1 {}\r\nContent-Type: application/json\r\n", canned.status);
                    match canned.framing {
                        Framing::Length => head.push_str(&format!("Content-Length: {}\r\n", canned.body.len())),
                        Framing::Truncated(extra) => {
                            head.push_str(&format!("Content-Length: {}\r\n", canned.body.len() + extra));
                        }
                        Framing::Chunked => head.push_str("Transfer-Encoding: chunked\r\n"),
                        Framing::Close | Framing::Hold => {}
                    }
                    head.push_str("Connection: close\r\n\r\n");
                    let mut response = head.into_bytes();
                    if matches!(canned.framing, Framing::Chunked) {
                        for line in canned.body.split_inclusive(|b| *b == b'\n') {
                            response.extend_from_slice(format!("{:x}\r\n", line.len()).as_bytes());
                            response.extend_from_slice(line);
                            response.extend_from_slice(b"\r\n");
                        }
                        response.extend_from_slice(b"0\r\n\r\n");
                    } else {
                        response.extend_from_slice(&canned.body);
                    }
                    let _ = conn.write_all(&response).await;
                    if matches!(canned.framing, Framing::Hold) {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    let _ = conn.shutdown().await;
                });
            }
        });
    });
    let (addr, fingerprint) = rx.recv_timeout(Duration::from_secs(10))?;
    Ok(TestBroker {
        addr,
        fingerprint,
        seen,
    })
}

async fn read_request(conn: &mut Box<dyn sandy_conn::Conn>) -> Option<(String, String, String)> {
    let mut raw = Vec::new();
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = conn.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let length: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap_or(0))
        })
        .unwrap_or(0);
    while raw.len() < head_end + length {
        let mut chunk = [0u8; 4096];
        let n = conn.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    Some((
        method,
        path,
        String::from_utf8_lossy(&raw[head_end..head_end + length]).into_owned(),
    ))
}
