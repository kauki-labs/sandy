//! A fake credential broker speaking mTLS, and the throwaway PKI it needs.
//!
//! A copy of `sandy-broker-client`'s test helper (test code cannot be shared across crates
//! without a test-support crate); keep the two in step.

#![allow(dead_code, reason = "each test binary uses a subset of the helpers")]
#![allow(
    deprecated,
    reason = "rustls builder() without an explicit provider, as the sandy cred_broker test does"
)]

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One request the fake broker saw after a completed handshake.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub body: serde_json::Value,
}

/// What the fake broker answers.
pub struct Reply {
    pub status: u16,
    pub body: String,
    /// `Location` header, for redirect replies.
    pub location: Option<String>,
}

impl Reply {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            body: body.to_string(),
            location: None,
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            body: String::new(),
            location: None,
        }
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self {
            status,
            body: String::new(),
            location: Some(location.to_string()),
        }
    }
}

/// A one-shot gate a broker handler can wait on, so a test holds a reply until it says so.
#[derive(Clone, Default)]
pub struct ReplyGate {
    open: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl ReplyGate {
    /// Block the handler until [`ReplyGate::open`], or `limit` passes (so a broken test cannot
    /// hang the broker thread for ever). Returns whether the gate was opened.
    pub fn wait(&self, limit: std::time::Duration) -> bool {
        let (lock, cvar) = &*self.open;
        let guard = lock.lock().expect("gate lock");
        let (guard, _) = cvar.wait_timeout_while(guard, limit, |open| !*open).expect("gate lock");
        *guard
    }

    /// Let every waiting and later handler through.
    pub fn open(&self) {
        let (lock, cvar) = &*self.open;
        *lock.lock().expect("gate lock") = true;
        cvar.notify_all();
    }
}

fn der_to_pem(tag: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {tag}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {tag}-----\n"));
    pem
}

/// A client identity: certificate and key PEM.
pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A trusted CA with a server and a client certificate, and a second CA the broker does not trust.
pub struct Pki {
    pub ca_pem: String,
    /// A second private CA that signs nothing the broker presents.
    pub rogue_ca_pem: String,
    ca_der: CertificateDer<'static>,
    server_cert_der: CertificateDer<'static>,
    server_key_der: PrivateKeyDer<'static>,
    pub client: Identity,
    pub rogue_client: Identity,
}

fn new_ca() -> anyhow::Result<(rcgen::CertificateParams, rcgen::KeyPair, rcgen::Certificate)> {
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((params, key, cert))
}

fn leaf(
    names: Vec<String>,
    ca_params: &rcgen::CertificateParams,
    ca_key: &rcgen::KeyPair,
) -> anyhow::Result<(rcgen::Certificate, rcgen::KeyPair)> {
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(names)?.signed_by(&key, &issuer)?;
    Ok((cert, key))
}

impl Pki {
    pub fn new() -> anyhow::Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ca_params, ca_key, ca_cert) = new_ca()?;
        let (rogue_params, rogue_key, rogue_ca) = new_ca()?;

        let (server, server_key) = leaf(vec!["localhost".into()], &ca_params, &ca_key)?;
        let (client, client_key) = leaf(vec!["sandy-client".into()], &ca_params, &ca_key)?;
        let (rogue, rogue_client_key) = leaf(vec!["sandy-client".into()], &rogue_params, &rogue_key)?;

        Ok(Self {
            ca_pem: der_to_pem("CERTIFICATE", ca_cert.der()),
            rogue_ca_pem: der_to_pem("CERTIFICATE", rogue_ca.der()),
            ca_der: CertificateDer::from(ca_cert.der().to_vec()),
            server_cert_der: CertificateDer::from(server.der().to_vec()),
            server_key_der: PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
            client: Identity {
                cert_pem: der_to_pem("CERTIFICATE", client.der()),
                key_pem: der_to_pem("PRIVATE KEY", &client_key.serialize_der()),
            },
            rogue_client: Identity {
                cert_pem: der_to_pem("CERTIFICATE", rogue.der()),
                key_pem: der_to_pem("PRIVATE KEY", &rogue_client_key.serialize_der()),
            },
        })
    }
}

/// Certificate, key and CA files on disk, key at `0600`.
pub struct Files {
    pub dir: tempfile::TempDir,
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub fn write_files(pki: &Pki, identity: &Identity) -> anyhow::Result<Files> {
    let dir = tempfile::tempdir()?;
    let ca = dir.path().join("ca.pem");
    let cert = dir.path().join("client.crt");
    let key = dir.path().join("client.key");
    write_mode(&ca, &pki.ca_pem, 0o644)?;
    write_mode(&cert, &identity.cert_pem, 0o644)?;
    write_mode(&key, &identity.key_pem, 0o600)?;
    Ok(Files { dir, ca, cert, key })
}

pub fn write_mode(path: &Path, content: &str, mode: u32) -> anyhow::Result<()> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

type Handler = dyn Fn(&Recorded) -> Reply + Send + Sync;

/// An mTLS broker on `127.0.0.1` that answers every request through `handler`.
pub struct FakeBroker {
    pub addr: SocketAddr,
    /// TCP connections accepted, handshake outcome aside.
    pub accepts: Arc<AtomicUsize>,
    pub requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FakeBroker {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl FakeBroker {
    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub fn recorded(&self) -> Vec<Recorded> {
        self.requests.lock().expect("requests lock").clone()
    }

    pub fn start(pki: &Pki, handler: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> anyhow::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca_der.clone())?;
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        let config = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![pki.server_cert_der.clone()], pki.server_key_der.clone_key())?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let (stop, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();

        let (accepts_t, requests_t) = (Arc::clone(&accepts), Arc::clone(&requests));
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("broker runtime");
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let _ = addr_tx.send(listener.local_addr().expect("local addr"));
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            accepts_t.fetch_add(1, Ordering::SeqCst);
                            tokio::spawn(serve(
                                acceptor.clone(),
                                stream,
                                Arc::clone(&handler),
                                Arc::clone(&requests_t),
                            ));
                        }
                    }
                }
            });
        });

        Ok(Self {
            addr: addr_rx.recv()?,
            accepts,
            requests,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

async fn serve(
    acceptor: tokio_rustls::TlsAcceptor,
    stream: tokio::net::TcpStream,
    handler: Arc<Handler>,
    requests: Arc<Mutex<Vec<Recorded>>>,
) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let (head_len, body_len) = loop {
        let Ok(n) = tls.read(&mut chunk).await else { return };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let len = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (pos + 4, len);
        }
    };
    while buf.len() < head_len + body_len {
        let Ok(n) = tls.read(&mut chunk).await else { return };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_len]).to_string();
    let mut first = head.lines().next().unwrap_or_default().split_whitespace();
    let recorded = Recorded {
        method: first.next().unwrap_or_default().to_string(),
        path: first.next().unwrap_or_default().to_string(),
        body: serde_json::from_slice(&buf[head_len..]).unwrap_or(serde_json::Value::Null),
    };
    requests.lock().expect("requests lock").push(recorded.clone());
    let reply = handler(&recorded);
    let location = reply
        .location
        .as_ref()
        .map_or_else(String::new, |l| format!("Location: {l}\r\n"));
    let response = format!(
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nConnection: close\r\n{location}Content-Length: \
         {}\r\n\r\n{}",
        reply.status,
        reply.body.len(),
        reply.body
    );
    let _ = tls.write_all(response.as_bytes()).await;
    let _ = tls.shutdown().await;
}
