//! Integration tests for BrokerCredentialProvider and mTLS lease lifecycle.

use std::{
    fs::{self, File},
    io::Write,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sandy::{
    BrokerCredentialProvider, Capability, CredError, CredentialBracket, CredentialProvider, DirFingerprint, Scope,
    StagingTarget, Target, read_client_key_0600,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn der_to_pem(tag: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {tag}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("valid ascii b64"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {tag}-----\n"));
    pem
}

struct CertBundle {
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    client_cert_pem: String,
    client_key_pem: String,
    server_cert_der: CertificateDer<'static>,
    server_key_der: PrivateKeyDer<'static>,
}

#[allow(deprecated)]
fn generate_certs() -> anyhow::Result<CertBundle> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Generate CA
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    // 2. Generate Server Cert signed by CA
    let server_params = rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let server_key = rcgen::KeyPair::generate()?;
    let server_cert = server_params.signed_by(&server_key, &ca_issuer)?;

    // 3. Generate Client Cert signed by CA
    let client_params = rcgen::CertificateParams::new(vec!["sandy-client".to_string()])?;
    let client_key = rcgen::KeyPair::generate()?;
    let client_cert = client_params.signed_by(&client_key, &ca_issuer)?;

    let ca_cert_pem = der_to_pem("CERTIFICATE", ca_cert.der());
    let ca_cert_der = CertificateDer::from(ca_cert.der().to_vec());

    let server_cert_der = CertificateDer::from(server_cert.der().to_vec());
    let server_key_der = PrivateKeyDer::Pkcs8(server_key.serialize_der().into());

    let client_cert_pem = der_to_pem("CERTIFICATE", client_cert.der());
    let client_key_pem = der_to_pem("PRIVATE KEY", &client_key.serialize_der());

    Ok(CertBundle {
        ca_cert_pem,
        ca_cert_der,
        client_cert_pem,
        client_key_pem,
        server_cert_der,
        server_key_der,
    })
}

struct FakeBroker {
    addr: SocketAddr,
    leases_created: Arc<Mutex<Vec<String>>>,
    leases_deleted: Arc<Mutex<Vec<String>>>,
    post_bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    status_override: Arc<Mutex<Option<u16>>>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FakeBroker {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl FakeBroker {
    fn start(bundle: &CertBundle) -> anyhow::Result<Self> {
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots
            .add(bundle.ca_cert_der.clone())
            .map_err(|e| anyhow::anyhow!("add client root: {e}"))?;

        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no default crypto provider installed"))?;
        let client_verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()
                .map_err(|e| anyhow::anyhow!("build client verifier: {e}"))?;

        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("select protocol versions: {e}"))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![bundle.server_cert_der.clone()], bundle.server_key_der.clone_key())
            .map_err(|e| anyhow::anyhow!("build server config: {e}"))?;

        let leases_created = Arc::new(Mutex::new(Vec::new()));
        let leases_deleted = Arc::new(Mutex::new(Vec::new()));
        let post_bodies = Arc::new(Mutex::new(Vec::new()));
        let status_override = Arc::new(Mutex::new(None));
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();

        let created_clone = Arc::clone(&leases_created);
        let deleted_clone = Arc::clone(&leases_deleted);
        let bodies_clone = Arc::clone(&post_bodies);
        let status_clone = Arc::clone(&status_override);

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build broker runtime");

            rt.block_on(async move {
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
                let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = addr_tx.send(Err(anyhow::anyhow!("bind failed: {e}")));
                        return;
                    }
                };
                let local_addr = match listener.local_addr() {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = addr_tx.send(Err(anyhow::anyhow!("local_addr failed: {e}")));
                        return;
                    }
                };
                let _ = addr_tx.send(Ok(local_addr));

                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        accept_res = listener.accept() => {
                            let Ok((stream, _)) = accept_res else { break };
                            let acceptor = acceptor.clone();
                            let created = Arc::clone(&created_clone);
                            let deleted = Arc::clone(&deleted_clone);
                            let bodies = Arc::clone(&bodies_clone);
                            let status_ov = Arc::clone(&status_clone);

                            tokio::spawn(async move {
                                let mut tls_stream = match acceptor.accept(stream).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        eprintln!("FakeBroker TLS accept failed: {e:?}");
                                        return;
                                    }
                                };
                                let mut buf = Vec::new();
                                let mut temp = [0u8; 1024];
                                let (header_len, content_len) = loop {
                                    let Ok(n) = tls_stream.read(&mut temp).await else { return };
                                    if n == 0 { return; }
                                    buf.extend_from_slice(&temp[..n]);
                                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                                        let mut cl = 0;
                                        for line in headers_str.lines() {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                cl = v.trim().parse::<usize>().unwrap_or(0);
                                            }
                                        }
                                        break (pos + 4, cl);
                                    }
                                };
                                while buf.len() < header_len + content_len {
                                    let Ok(n) = tls_stream.read(&mut temp).await else { return };
                                    if n == 0 { break; }
                                    buf.extend_from_slice(&temp[..n]);
                                }
                                let request = String::from_utf8_lossy(&buf[..header_len]);
                                let body_bytes = &buf[header_len..header_len + content_len];

                                let status_to_return = *status_ov.lock().unwrap();
                                if let Some(status) = status_to_return {
                                    let resp = format!("HTTP/1.1 {status} Error\r\nContent-Length: 0\r\n\r\n");
                                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                                    return;
                                }

                                if request.starts_with("POST /v1/leases") {
                                    let lease_id = "lease-test-123".to_string();
                                    created.lock().unwrap().push(lease_id.clone());
                                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body_bytes) {
                                        bodies.lock().unwrap().push(v);
                                    }
                                    let body = serde_json::json!({
                                        "lease_id": lease_id,
                                        "token": "ghp_fake_secret_token_val",
                                        "expires_at": "2030-01-01T00:00:00Z",
                                        "revocable": true
                                    }).to_string();
                                    let resp = format!(
                                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                        body.len(),
                                        body
                                    );
                                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                                } else if request.starts_with("DELETE /v1/leases/") {
                                    let first_line = request.lines().next().unwrap_or_default();
                                    let path = first_line.split_whitespace().nth(1).unwrap_or_default();
                                    let lease_id = path.trim_start_matches("/v1/leases/").to_string();
                                    deleted.lock().unwrap().push(lease_id);
                                    let resp = "HTTP/1.1 204 No Content\r\n\r\n";
                                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                                } else {
                                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                                }
                            });
                        }
                    }
                }
            });
        });

        let addr = addr_rx.recv()??;

        Ok(Self {
            addr,
            leases_created,
            leases_deleted,
            post_bodies,
            status_override,
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        })
    }
}

fn write_file_with_mode(path: &Path, content: &str, mode: u32) -> anyhow::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(content.as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn make_staging_target(tmp: &Path) -> anyhow::Result<StagingTarget> {
    let dir = tmp.join("staging");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let (dev, ino) = sandy_fsutil::OwnedDir::open(&dir)?.dev_ino()?;
    Ok(StagingTarget {
        dir,
        fingerprint: DirFingerprint { dev, ino },
        secret_name: "GITHUB_TOKEN".to_string(),
        remove_dir_on_revoke: true,
    })
}

#[test]
fn test_read_client_key_0600_permissions_and_symlinks() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let key_0600 = dir.path().join("key_0600.pem");
    let key_0644 = dir.path().join("key_0644.pem");
    let key_symlink = dir.path().join("key_symlink.pem");

    write_file_with_mode(&key_0600, "secret-key", 0o600)?;
    write_file_with_mode(&key_0644, "secret-key", 0o644)?;
    std::os::unix::fs::symlink(&key_0600, &key_symlink)?;

    // Mode 0600 succeeds
    let key_bytes = read_client_key_0600(&key_0600)?;
    assert_eq!(key_bytes.as_slice(), b"secret-key");

    // Mode 0644 is refused (loose permissions)
    let err_0644 = read_client_key_0600(&key_0644).unwrap_err();
    assert!(
        matches!(err_0644, CredError::Mint(ref msg) if msg.contains("group/world accessible") || msg.contains("0600 or tighter")),
        "expected loose permissions refusal, got: {err_0644:?}"
    );

    // Symlink is refused (O_NOFOLLOW)
    let err_symlink = read_client_key_0600(&key_symlink).unwrap_err();
    assert!(
        matches!(err_symlink, CredError::Mint(ref msg) if msg.contains("symlink") || msg.contains("open")),
        "expected symlink refusal, got: {err_symlink:?}"
    );

    // Non-existent key is refused
    let err_missing = read_client_key_0600(&dir.path().join("missing.pem")).unwrap_err();
    assert!(matches!(err_missing, CredError::Mint(_)));

    Ok(())
}

#[test]
fn test_broker_provider_mint_revoke_and_bracket_lifecycle() -> anyhow::Result<()> {
    let bundle = generate_certs()?;
    let broker = FakeBroker::start(&bundle)?;

    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.crt");
    let key_path = dir.path().join("client.key");

    write_file_with_mode(&ca_path, &bundle.ca_cert_pem, 0o644)?;
    write_file_with_mode(&cert_path, &bundle.client_cert_pem, 0o644)?;
    write_file_with_mode(&key_path, &bundle.client_key_pem, 0o600)?;

    let broker_url = format!("https://localhost:{}", broker.addr.port());
    let provider = Arc::new(BrokerCredentialProvider::new(
        broker_url,
        "owner/repo".to_string(),
        &cert_path,
        &key_path,
        Some(&ca_path),
    )?);

    let target = make_staging_target(dir.path())?;
    let token_file = target.dir.join("GITHUB_TOKEN");

    let scope = Scope {
        targets: vec![Target("owner/repo".to_string())],
        capabilities: vec![Capability::ReadCode, Capability::ReadPr],
    };

    // 1. Mint & stage via CredentialBracket
    let bracket =
        CredentialBracket::mint_and_stage(provider.clone(), &scope, target.clone(), 300, Duration::from_secs(5))?;

    assert_eq!(bracket.handle().map(|h| h.id), Some("lease-test-123".to_string()));
    assert!(token_file.exists(), "staged token must exist");

    // Verify 0600 permissions on staged token
    let meta = fs::metadata(&token_file)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let token_content = fs::read_to_string(&token_file)?;
    assert_eq!(token_content, "ghp_fake_secret_token_val");

    // Verify TokenRedactor masks the staged secret
    let redactor = bracket.redactor();
    let message = "cloning with ghp_fake_secret_token_val from remote";
    let redacted = redactor.redact_bytes(message.as_bytes().to_vec()).expect("redaction");
    assert_eq!(
        String::from_utf8_lossy(&redacted),
        "cloning with [redacted] from remote"
    );

    // 2. Revoke removes token file, staging dir, and calls DELETE /v1/leases/{id}
    bracket.revoke()?;
    assert!(!token_file.exists(), "token file must be unlinked");
    assert!(!target.dir.exists(), "staging dir must be unlinked");

    let deleted = broker.leases_deleted.lock().unwrap().clone();
    assert_eq!(deleted, vec!["lease-test-123".to_string()]);

    let created = broker.leases_created.lock().unwrap().clone();
    assert_eq!(created, vec!["lease-test-123".to_string()]);

    Ok(())
}

#[test]
fn test_bracket_drop_sends_delete_and_cleans_up() -> anyhow::Result<()> {
    let bundle = generate_certs()?;
    let broker = FakeBroker::start(&bundle)?;

    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.crt");
    let key_path = dir.path().join("client.key");

    write_file_with_mode(&ca_path, &bundle.ca_cert_pem, 0o644)?;
    write_file_with_mode(&cert_path, &bundle.client_cert_pem, 0o644)?;
    write_file_with_mode(&key_path, &bundle.client_key_pem, 0o600)?;

    let broker_url = format!("https://localhost:{}", broker.addr.port());
    let provider = Arc::new(BrokerCredentialProvider::new(
        broker_url,
        "owner/repo".to_string(),
        &cert_path,
        &key_path,
        Some(&ca_path),
    )?);

    let target = make_staging_target(dir.path())?;
    let token_file = target.dir.join("GITHUB_TOKEN");

    let scope = Scope::default();
    let bracket = CredentialBracket::mint_and_stage(provider, &scope, target.clone(), 300, Duration::from_secs(5))?;

    assert!(token_file.exists());

    // Dropping bracket without explicit revoke must still revoke and clean up
    drop(bracket);

    // Allow asynchronous drop cleanup thread to complete
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !broker
        .leases_deleted
        .lock()
        .unwrap()
        .contains(&"lease-test-123".to_string())
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(broker.leases_deleted.lock().unwrap().as_slice(), &["lease-test-123"]);
    assert!(!token_file.exists(), "token file must be cleaned on drop");

    Ok(())
}

#[test]
fn test_broker_adversarial_failures_fail_closed() -> anyhow::Result<()> {
    let bundle = generate_certs()?;
    let broker = FakeBroker::start(&bundle)?;

    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.crt");
    let key_path = dir.path().join("client.key");

    write_file_with_mode(&ca_path, &bundle.ca_cert_pem, 0o644)?;
    write_file_with_mode(&cert_path, &bundle.client_cert_pem, 0o644)?;
    write_file_with_mode(&key_path, &bundle.client_key_pem, 0o600)?;

    // Case 1: Broker unreachable fails closed
    let dead_provider = Arc::new(BrokerCredentialProvider::new(
        "https://127.0.0.1:59999".to_string(),
        "owner/repo".to_string(),
        &cert_path,
        &key_path,
        Some(&ca_path),
    )?);
    let target1 = make_staging_target(dir.path())?;
    let err_unreachable = CredentialBracket::mint_and_stage(
        dead_provider,
        &Scope::default(),
        target1.clone(),
        300,
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(err_unreachable, CredError::Mint(_)));
    assert!(!target1.dir.join("GITHUB_TOKEN").exists());

    // Case 2: Broker returns 403 Forbidden
    *broker.status_override.lock().unwrap() = Some(403);
    let live_provider = Arc::new(BrokerCredentialProvider::new(
        format!("https://localhost:{}", broker.addr.port()),
        "owner/repo".to_string(),
        &cert_path,
        &key_path,
        Some(&ca_path),
    )?);
    let target2 = make_staging_target(dir.path())?;
    let err_forbidden = CredentialBracket::mint_and_stage(
        live_provider.clone(),
        &Scope::default(),
        target2.clone(),
        300,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(matches!(err_forbidden, CredError::Mint(_)));
    assert!(!target2.dir.join("GITHUB_TOKEN").exists());

    // Case 3: Broker returns 500 Internal Server Error
    *broker.status_override.lock().unwrap() = Some(500);
    let target3 = make_staging_target(dir.path())?;
    let err_server_error = CredentialBracket::mint_and_stage(
        live_provider,
        &Scope::default(),
        target3.clone(),
        300,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(matches!(err_server_error, CredError::Mint(_)));
    assert!(!target3.dir.join("GITHUB_TOKEN").exists());

    Ok(())
}

#[test]
fn test_broker_provider_optional_ca_none() -> anyhow::Result<()> {
    let bundle = generate_certs()?;
    let dir = tempfile::tempdir()?;
    let cert_path = dir.path().join("client.crt");
    let key_path = dir.path().join("client.key");
    write_file_with_mode(&cert_path, &bundle.client_cert_pem, 0o644)?;
    write_file_with_mode(&key_path, &bundle.client_key_pem, 0o600)?;

    let _provider =
        BrokerCredentialProvider::new("https://127.0.0.1:8443", "api.github.com", &cert_path, &key_path, None)?;
    Ok(())
}

#[test]
fn test_broker_provider_scope_narrow_wire_format() -> anyhow::Result<()> {
    let bundle = generate_certs()?;
    let broker = FakeBroker::start(&bundle)?;

    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.crt");
    let key_path = dir.path().join("client.key");

    write_file_with_mode(&ca_path, &bundle.ca_cert_pem, 0o644)?;
    write_file_with_mode(&cert_path, &bundle.client_cert_pem, 0o644)?;
    write_file_with_mode(&key_path, &bundle.client_key_pem, 0o600)?;

    let broker_url = format!("https://localhost:{}", broker.addr.port());
    let provider = BrokerCredentialProvider::new(broker_url, "api.github.com", &cert_path, &key_path, Some(&ca_path))?;

    // 1. Mint with empty targets, only ReadCode capability
    let scope_empty_targets = Scope {
        targets: vec![],
        capabilities: vec![Capability::ReadCode],
    };
    let _ = provider.mint(&scope_empty_targets, Duration::from_secs(60))?;

    let bodies = broker.post_bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let body = &bodies[0];
    let scope_narrow = body.get("scope_narrow").expect("scope_narrow present");
    assert!(
        scope_narrow.get("repositories").is_none(),
        "repositories must be omitted when scope.targets is empty, but was {:?}",
        scope_narrow.get("repositories")
    );

    Ok(())
}
