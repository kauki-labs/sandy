//! A minimal stand-in for the hosted broker: a real mutual-TLS listener (`listen_tls_with_ca`) that admits a client
//! chain to its CA, records what it receives, and answers the submit routes with canned JSON. It is not the broker's
//! authorization logic; it proves what the CLI puts on the wire and that the handshake pins and authenticates.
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
    /// The client's leaf certificate (DER), as the handshake reported it.
    pub leaf: Option<Vec<u8>>,
    pub method: String,
    pub path: String,
    pub body: String,
}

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
}

/// Start the stand-in on a loopback port, trusting `ca` for client certificates.
pub fn start(ca: &Ca, mode: Mode) -> anyhow::Result<TestBroker> {
    let ca_pem = ca.cert_pem();
    let seen = Arc::new(Mutex::new(Vec::new()));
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
                tokio::spawn(async move {
                    let Ok((mut conn, _peer, leaf)) = raw.handshake_with_leaf().await else {
                        return;
                    };
                    let Some((method, path, body)) = read_request(&mut conn).await else {
                        return;
                    };
                    record.lock().expect("seen lock").push(Seen {
                        leaf: leaf.map(|l| l.as_ref().to_vec()),
                        method: method.clone(),
                        path: path.clone(),
                        body,
                    });
                    let (status, payload) = match (mode, method.as_str(), path.as_str()) {
                        (Mode::Forbidden, ..) => ("403 Forbidden", r#"{"code":"forbidden"}"#.to_owned()),
                        (Mode::Escapes, "POST", _) => ("202 Accepted", r#"{"job_id":"job\u001b[31mRED"}"#.to_owned()),
                        (Mode::Escapes, ..) => ("403 Forbidden", r#"{"code":"bad\u001b[31mRED"}"#.to_owned()),
                        (Mode::HugeBody, ..) => ("200 OK", format!("\"{}\"", "a".repeat(4 * 1024 * 1024))),
                        (_, "POST", "/v1/jobs") => {
                            ("202 Accepted", r#"{"job_id":"job-1","state":"pending"}"#.to_owned())
                        }
                        (_, "GET", "/v1/jobs/job-1") => {
                            ("200 OK", r#"{"job_id":"job-1","state":"running"}"#.to_owned())
                        }
                        _ => ("404 Not Found", r#"{"code":"not_found"}"#.to_owned()),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
                         close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = conn.write_all(response.as_bytes()).await;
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
