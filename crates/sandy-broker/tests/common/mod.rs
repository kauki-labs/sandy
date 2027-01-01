//! Shared fixture for the broker's tier-2 acceptance tests: an in-process sandyd on
//! a real UDS, the broker in front of it, and a real HTTP client.
#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use reqwest::{Client as Http, StatusCode};
use sandy_broker::{BrokerConfig, CertPin, Client, IsolationClass, Running, TlsConfig, Tuning, serve_with_tuning};
use sandy_conn::{Conn, Fingerprint, TlsIdentity, connect_tls};
use sandy_fabric_local::{agent::TTY_STDOUT, channel::MembershipId};
use sandy_proto::{MessageType, Tty};
use sandyd::{
    dispatch::JobRegistry, environment_store::EnvironmentStore, host_registry::HostRegistry, store::JobStore,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{UnixListener, UnixStream};

pub const TOKEN_A: &str = "token-of-client-a";
pub const TOKEN_B: &str = "token-of-client-b";
pub const TOKEN_C: &str = "token-of-client-c";

pub struct Fixture {
    pub base: String,
    pub store: Arc<JobStore>,
    pub registry: Arc<JobRegistry>,
    /// Every cap (hex) the broker presented on the attach socket, in order.
    pub caps: Arc<std::sync::Mutex<Vec<String>>>,
    pub environments: Arc<EnvironmentStore>,
    pub http: Http,
    pub _broker: Running,
    pub _dir: tempfile::TempDir,
    pub root_a: std::path::PathBuf,
    /// Keeps the stand-in host's dispatch channel open for the fixture's life.
    pub _host_dispatch: tokio::sync::mpsc::Receiver<sandy_executor_proto::Dispatch>,
    /// The mTLS side, when [`Opts::mtls`] is set.
    pub mtls: Option<Mtls>,
}

/// What a caller needs to reach a broker running in mTLS mode.
pub struct Mtls {
    /// Where to connect: loopback and the broker's port (the broker itself is bound to every address).
    pub addr: std::net::SocketAddr,
    /// The broker's fingerprint, which a caller pins.
    pub broker: Fingerprint,
    /// One generated identity per client id.
    pub identities: Vec<(String, TlsIdentity)>,
    /// The client CA side, when [`Opts::pki`] is set.
    pub pki: Option<Pki>,
}

/// The operator URIs the [`Opts::pki`] fixture has records for.
pub const ALICE: &str = "spiffe://kauki.xyz/operator/alice";
pub const BOB: &str = "spiffe://kauki.xyz/operator/bob";

/// The two roots of the fixture's client CA file (decision 11: a rotation runs two).
pub struct Pki {
    pub ca1: rcgen::Issuer<'static, rcgen::KeyPair>,
    pub ca2: rcgen::Issuer<'static, rcgen::KeyPair>,
    pub ca_file: std::path::PathBuf,
}

/// Throwaway certificates for the client-CA tests (decision 11). Keys stay in memory; only public roots are written to
/// the test's temp dir.
pub mod pki {
    use anyhow::Result;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    pub struct Minted {
        pub der: CertificateDer<'static>,
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
    }

    impl Minted {
        pub fn key_der(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::Pkcs8(self.key.serialize_der().into())
        }

        pub fn into_issuer(self) -> rcgen::Issuer<'static, rcgen::KeyPair> {
            rcgen::Issuer::new(self.params, self.key)
        }
    }

    /// A self-signed CA root.
    pub fn root(cn: &str) -> Result<Minted> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let der = params.self_signed(&key)?.der().clone();
        Ok(Minted { der, params, key })
    }

    fn leaf_params(sans: Vec<rcgen::SanType>) -> Result<rcgen::CertificateParams> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "leaf");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = sans;
        Ok(params)
    }

    pub fn uri(s: &str) -> Result<rcgen::SanType> {
        Ok(rcgen::SanType::URI(s.try_into()?))
    }

    /// A client-auth leaf signed by `issuer` carrying `sans`; `edit` adjusts it before signing.
    pub fn issue(
        issuer: &rcgen::Issuer<'_, rcgen::KeyPair>,
        sans: Vec<rcgen::SanType>,
        edit: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Result<Minted> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = leaf_params(sans)?;
        edit(&mut params);
        let der = params.signed_by(&key, issuer)?.der().clone();
        Ok(Minted { der, params, key })
    }

    /// A client-auth leaf whose one SAN is the URI `s`.
    pub fn operator(issuer: &rcgen::Issuer<'_, rcgen::KeyPair>, s: &str) -> Result<Minted> {
        issue(issuer, vec![uri(s)?], |_| {})
    }

    /// A self-signed client-auth certificate carrying `sans`, for pinning.
    pub fn self_signed(sans: Vec<rcgen::SanType>) -> Result<Minted> {
        let key = rcgen::KeyPair::generate()?;
        let params = leaf_params(sans)?;
        let der = params.self_signed(&key)?.der().clone();
        Ok(Minted { der, params, key })
    }

    pub fn cert_pem(der: &[u8]) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<String> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    pub fn fingerprint(der: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(der))
    }
}

/// Pins the broker's certificate by fingerprint, for a client that presents a CA-issued chain.
#[derive(Debug)]
struct PinBroker(String, Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for PinBroker {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if pki::fingerprint(end_entity) == self.0 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the broker".to_owned()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.1.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.1.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

/// Open a TLS connection to `addr` presenting `chain` (leaf first) and `key`, pinning `broker`.
pub async fn connect_chain(
    addr: std::net::SocketAddr,
    broker: Fingerprint,
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Box<dyn Conn>> {
    // The broker's start installed the process provider.
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .context("a crypto provider is installed")?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinBroker(broker.to_hex(), provider)))
        .with_client_auth_cert(chain, key)?;
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .context("TLS handshake")?;
    Ok(Box::new(tls))
}

impl Mtls {
    pub fn identity(&self, client: &str) -> &TlsIdentity {
        &self
            .identities
            .iter()
            .find(|(id, _)| id == client)
            .expect("a fixture client")
            .1
    }

    /// Open a TLS connection as `identity`, pinning the broker.
    pub async fn connect(&self, identity: &TlsIdentity) -> Result<Box<dyn Conn>> {
        connect_tls(self.addr, identity, self.broker, None)
            .await
            .context("connect over mutual TLS")
    }

    /// One request as `client` on its own connection, closed after the response.
    pub async fn call(
        &self,
        client: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
    ) -> Result<(u16, Value)> {
        let mut conn = self.connect(self.identity(client)).await?;
        http_over(&mut conn, method, path, body.as_ref(), bearer, true).await
    }

    /// Open a TLS connection presenting `leaf` (and `intermediates` after it), pinning the broker.
    pub async fn connect_leaf(&self, leaf: &pki::Minted, intermediates: &[&pki::Minted]) -> Result<Box<dyn Conn>> {
        let mut chain = vec![leaf.der.clone()];
        chain.extend(intermediates.iter().map(|m| m.der.clone()));
        connect_chain(self.addr, self.broker, chain, leaf.key_der()).await
    }

    /// One request presenting `leaf`, on its own connection.
    pub async fn call_leaf(
        &self,
        leaf: &pki::Minted,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let mut conn = self.connect_leaf(leaf, &[]).await?;
        http_over(&mut conn, method, path, body.as_ref(), None, true).await
    }
}

/// One HTTP/1.1 request on `conn`, and its response. `close` asks the broker to end the connection after it; without it
/// the connection stays open for another request.
pub async fn http_over(
    conn: &mut Box<dyn Conn>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    bearer: Option<&str>,
    close: bool,
) -> Result<(u16, Value)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: broker\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        request.push_str("Content-Type: application/json\r\n");
    }
    if let Some(token) = bearer {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if close {
        request.push_str("Connection: close\r\n");
    }
    request.push_str("\r\n");
    request.push_str(&payload);
    conn.write_all(request.as_bytes()).await.context("write the request")?;
    conn.flush().await?;

    let mut raw = Vec::new();
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = conn.read(&mut chunk).await.context("read the response head")?;
        anyhow::ensure!(n > 0, "the connection closed before a response head");
        raw.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .context("a status line")?
        .parse()
        .context("a numeric status")?;
    let chunked = head.to_ascii_lowercase().contains("transfer-encoding: chunked");
    let text = if chunked {
        loop {
            if let Some(body) = decode_chunked(&raw[head_end..]) {
                break String::from_utf8_lossy(&body).into_owned();
            }
            let mut chunk = [0u8; 4096];
            let n = conn
                .read(&mut chunk)
                .await
                .context("read a chunk of the response body")?;
            anyhow::ensure!(n > 0, "the connection closed inside a chunked body");
            raw.extend_from_slice(&chunk[..n]);
        }
    } else {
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
            let n = conn.read(&mut chunk).await.context("read the response body")?;
            anyhow::ensure!(n > 0, "the connection closed inside the body");
            raw.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&raw[head_end..head_end + length]).into_owned()
    };
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::String(text))))
}

/// Knobs for [`fixture_with_opts`].
#[derive(Clone, Copy)]
pub struct Opts {
    /// Bind sandyd's attach data-plane socket. Without it every join fails.
    pub attach_socket: bool,
    /// How long a stream ticket lives.
    pub ticket_ttl: Duration,
    /// How long a write to a client that stopped reading may block.
    pub send_timeout: Duration,
    /// Bytes of one job's output the broker keeps.
    pub output_job_cap: usize,
    /// Bytes of output the broker keeps across all clients.
    pub output_total_cap: usize,
    /// How long a finished job's output stays readable.
    pub output_retention: Duration,
    /// Most collectors one client may run at once.
    pub output_collectors_per_client: usize,
    /// Most collectors the broker may run at once.
    pub output_collectors_total: usize,
    /// Wait between a collector's attach tries.
    pub output_join_backoff: Duration,
    /// Run sandyd as if a trusted-only environment backend were active.
    pub trusted_only_backend: bool,
    /// Declare `transfer` and `shares_submitter_filesystem` on the stand-in host, so a submit with host paths of
    /// every kind (a secret path needs the shared filesystem) can be placed.
    pub path_host: bool,
    /// Declare a remote VM host (`shares_submitter_filesystem: false`) supporting `acp_bridge`, `egress_proxy`,
    /// `broker_credential_mint`, and `proxy_credentials`, with `forge-rw` / `forge-llm` configured on sandyd.
    pub remote_acp_vm_host: bool,
    /// Serve mutual TLS only (decision 10), bound to every address, with clients `a`, `b` and `c` pinned to
    /// certificates the fixture generates and no bearer tokens.
    pub mtls: bool,
    /// With `mtls`: the `not_after` (unix seconds) of client `c`'s pin.
    pub mtls_not_after_c: Option<u64>,
    /// With `mtls`: also a client CA file of two roots and operator records [`ALICE`] (trusted, `root_a`) and [`BOB`]
    /// (untrusted), beside the pinned clients (decision 11).
    pub pki: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            attach_socket: true,
            ticket_ttl: Duration::from_secs(30),
            send_timeout: Duration::from_secs(30),
            output_job_cap: Tuning::default().output_job_cap,
            output_total_cap: Tuning::default().output_total_cap,
            output_retention: Tuning::default().output_retention,
            output_collectors_per_client: Tuning::default().output_collectors_per_client,
            output_collectors_total: Tuning::default().output_collectors_total,
            output_join_backoff: Tuning::default().output_join_backoff,
            trusted_only_backend: false,
            path_host: false,
            remote_acp_vm_host: false,
            mtls: false,
            mtls_not_after_c: None,
            pki: false,
        }
    }
}

pub fn client(id: &str, token: &str, max: IsolationClass, roots: Vec<std::path::PathBuf>) -> Client {
    Client {
        certs: Vec::new(),
        id: id.to_owned(),
        uri: None,
        token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
        max_isolation_class: max,
        max_environments: 4,
        max_environment_records: 64,
        profiles: ["dev", "prod", "other", "forge-rw"].map(String::from).to_vec(),
        roots,
    }
}

pub async fn fixture() -> Result<Fixture> {
    fixture_with_env_quota(4).await
}

pub async fn fixture_with_opts(opts: Opts) -> Result<Fixture> {
    build(4, 64, opts, None, None).await
}

/// A fixture whose client `a` may hold `max_environments` environments.
pub async fn fixture_with_env_quota(max_environments: usize) -> Result<Fixture> {
    fixture_with_limits(max_environments, 64).await
}

/// A fixture whose client `a` may hold `max_environments` live environments and ever
/// create `max_environment_records`.
pub async fn fixture_with_limits(max_environments: usize, max_environment_records: usize) -> Result<Fixture> {
    fixture_with_row_cap(max_environments, max_environment_records, None).await
}

/// [`fixture_with_limits`] over a sandyd whose environment table holds at most `row_cap` live rows.
pub async fn fixture_with_row_cap(
    max_environments: usize,
    max_environment_records: usize,
    row_cap: Option<usize>,
) -> Result<Fixture> {
    build(
        max_environments,
        max_environment_records,
        Opts::default(),
        row_cap,
        None,
    )
    .await
}

/// [`fixture_with_limits`] with `owners_json` written as the broker's owner table before it
/// starts. `seed` runs first on sandyd's store so the table can name rows that exist there.
pub async fn fixture_with_owner_table(
    max_environments: usize,
    max_environment_records: usize,
    seed: impl FnOnce(&EnvironmentStore) -> Result<String> + 'static,
) -> Result<Fixture> {
    build(
        max_environments,
        max_environment_records,
        Opts::default(),
        None,
        Some(Box::new(seed)),
    )
    .await
}

type OwnerSeed = Box<dyn FnOnce(&EnvironmentStore) -> Result<String>>;

async fn build(
    max_environments: usize,
    max_environment_records: usize,
    opts: Opts,
    row_cap: Option<usize>,
    owner_seed: Option<OwnerSeed>,
) -> Result<Fixture> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("sandyd.sock");
    let store = Arc::new(JobStore::open_in_memory()?);
    // sandyd refuses an environment whose profile is not in its registry (#704).
    let entry = |name: &str| {
        format!(r#"{{"name":"{name}","credential":"github-main","targets":["o/r"],"capabilities":["read_code"]}}"#)
    };
    let forge_rw = r#"{"name":"forge-rw","delivery":"proxy","egress_preset":"forge-llm","credential":"api.github.com","targets":["kauki-labs/sandy"],"capabilities":["read_code","write_code","write_pr"]}"#;
    let registry_json = format!(
        r#"{{"profiles":[{},{},{},{},{}]}}"#,
        entry("dev"),
        entry("prod"),
        entry("other"),
        entry("harness"),
        forge_rw
    );
    let profiles = Arc::new(sandy::IdentityProfiles::parse(&registry_json)?);
    let presets = Arc::new(sandy::EgressPresets::parse(
        r#"{"presets":[{"name":"forge-llm","allow":["github.com:443","api.github.com:443","api.anthropic.com:443"]}]}"#,
    )?);
    let environments = Arc::new(
        EnvironmentStore::open_in_memory()?
            .with_max_rows(row_cap)
            .with_profiles(Arc::clone(&profiles)),
    );
    if opts.trusted_only_backend {
        environments.require_trusted_submitter();
    }
    if let Some(seed) = owner_seed {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let json = seed(&environments)?;
        let state = dir.path().join("state");
        std::fs::create_dir(&state)?;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(state.join("owners.json"))?;
        std::io::Write::write_all(&mut file, json.as_bytes())?;
    }
    let registry = Arc::new(if opts.remote_acp_vm_host {
        JobRegistry::new()?.with_profiles(Arc::clone(&profiles), Arc::clone(&presets))
    } else {
        JobRegistry::new()?
    });
    let hosts = Arc::new(HostRegistry::default());
    // A Submit with no capable host is refused (#868): register a stand-in host that declares both classes.
    let host_dispatch = {
        use sandy_executor_proto::{Arch, Capabilities, IsolationClass as HostClass, SandboxKind};
        let peer_ip: std::net::IpAddr = "100.64.0.7".parse()?;
        let fingerprint = sandy_conn::Fingerprint::from_hex(&"aa".repeat(32))?;
        let sandbox_kinds = if opts.remote_acp_vm_host {
            vec![SandboxKind::Process.into(), SandboxKind::Vm.into()]
        } else {
            vec![SandboxKind::Process.into()]
        };
        hosts
            .register(
                &sandyd::host_registry::ExecutorAllowlist::new([(peer_ip, fingerprint)]),
                peer_ip,
                fingerprint,
                "stand-in-host".to_owned(),
                Capabilities {
                    path_root: opts.path_host,
                    digests: false,
                    supported_sandbox_kinds: sandbox_kinds,
                    arch: Arch::X8664.into(),
                    attestation: false,
                    supported_isolation_classes: vec![HostClass::Trusted.into(), HostClass::Untrusted.into()],
                    shares_submitter_filesystem: opts.path_host,
                    transfer: opts.path_host,
                    egress_proxy: opts.remote_acp_vm_host,
                    acp_bridge: opts.remote_acp_vm_host,
                    broker_credential_mint: opts.remote_acp_vm_host,
                    proxy_credentials: opts.remote_acp_vm_host,
                },
            )
            .map_err(|e| anyhow::anyhow!("register the stand-in host: {e:?}"))?
            .dispatch_rx
    };
    let listener = UnixListener::bind(&socket)?;
    let caps = Arc::new(std::sync::Mutex::new(Vec::new()));
    if opts.attach_socket {
        // sandyd's accept loop listens on a private path. The canonical attach path holds a
        // recording proxy, so a test can see which cap the broker presented.
        let real_path = dir.path().join("real-attach.sock");
        let real = UnixListener::bind(&real_path)?;
        let (r, h) = (Arc::clone(&registry), Arc::clone(&hosts));
        tokio::spawn(async move { sandyd::attach_relay::serve_attach_accept_loop(&real, &r, &h).await });
        let proxy = UnixListener::bind(sandy_control_proto::attach_socket_path(&socket))?;
        let seen = Arc::clone(&caps);
        tokio::spawn(async move {
            while let Ok((client, _)) = proxy.accept().await {
                tokio::spawn(record_and_forward(client, real_path.clone(), Arc::clone(&seen)));
            }
        });
    }
    let (s, e, r, h) = (
        Arc::clone(&store),
        Arc::clone(&environments),
        Arc::clone(&registry),
        hosts,
    );
    let forward_back: std::net::SocketAddr = "100.64.0.1:9000".parse()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(sandyd::serve_connection(
                stream,
                Arc::clone(&s),
                Arc::clone(&e),
                Arc::clone(&r),
                Arc::clone(&h),
                Some(forward_back),
                sandyd::Caller::Broker,
            ));
        }
    });
    let root_a = dir.path().join("root-a");
    std::fs::create_dir(&root_a)?;
    let mut clients = vec![
        Client {
            max_environments,
            max_environment_records,
            ..client("a", TOKEN_A, IsolationClass::Trusted, vec![root_a.clone()])
        },
        client("b", TOKEN_B, IsolationClass::Untrusted, vec![]),
        client("c", TOKEN_C, IsolationClass::Trusted, vec![]),
    ];
    let mut identities = Vec::new();
    if opts.mtls {
        // mTLS mode has no bearer: each client is pinned to a certificate of its own.
        for client in &mut clients {
            let identity = TlsIdentity::generate()?;
            client.token_sha256.clear();
            client.certs = vec![CertPin {
                sha256: identity.fingerprint().to_hex(),
                not_after: if client.id == "c" { opts.mtls_not_after_c } else { None },
            }];
            identities.push((client.id.clone(), identity));
        }
    }
    let pki = if opts.mtls && opts.pki {
        let (ca1, ca2) = (pki::root("apps-ca-1")?, pki::root("apps-ca-2")?);
        let ca_file = dir.path().join("client-ca.pem");
        std::fs::write(
            &ca_file,
            format!("{}{}", pki::cert_pem(&ca1.der), pki::cert_pem(&ca2.der)),
        )?;
        let operator = |uri: &str, max, roots| Client {
            id: String::new(),
            uri: Some(uri.to_owned()),
            token_sha256: String::new(),
            ..client("unused", "unused", max, roots)
        };
        clients.push(operator(ALICE, IsolationClass::Trusted, vec![root_a.clone()]));
        clients.push(operator(BOB, IsolationClass::Untrusted, vec![]));
        Some(Pki {
            ca1: ca1.into_issuer(),
            ca2: ca2.into_issuer(),
            ca_file,
        })
    } else {
        None
    };
    let broker = serve_with_tuning(
        BrokerConfig {
            tls: opts.mtls.then(|| TlsConfig {
                identity_dir: dir.path().join("broker-tls"),
                client_ca: pki.as_ref().map(|p| p.ca_file.clone()),
            }),
            control_socket: socket,
            rpc_deadline: std::time::Duration::from_secs(30),
            state_dir: dir.path().join("state"),
            bind: if opts.mtls { "0.0.0.0:0" } else { "127.0.0.1:0" }.parse()?,
            clients,
        },
        Tuning {
            ticket_ttl: opts.ticket_ttl,
            send_timeout: opts.send_timeout,
            output_job_cap: opts.output_job_cap,
            output_total_cap: opts.output_total_cap,
            output_retention: opts.output_retention,
            output_collectors_per_client: opts.output_collectors_per_client,
            output_collectors_total: opts.output_collectors_total,
            output_join_backoff: opts.output_join_backoff,
        },
    )
    .await?;
    let mtls = match &broker.fingerprint {
        Some(fingerprint) if opts.mtls => Some(Mtls {
            addr: std::net::SocketAddr::from(([127, 0, 0, 1], broker.addr.port())),
            broker: Fingerprint::from_hex(fingerprint)?,
            identities,
            pki,
        }),
        _ => None,
    };
    Ok(Fixture {
        mtls,
        base: format!("http://{}", broker.addr),
        store,
        registry,
        caps,
        environments,
        http: Http::new(),
        _broker: broker,
        _dir: dir,
        root_a,
        _host_dispatch: host_dispatch,
    })
}

async fn record_and_forward(
    mut client: UnixStream,
    real: std::path::PathBuf,
    seen: Arc<std::sync::Mutex<Vec<String>>>,
) {
    use sandy_fabric_local::link::{LinkFrame, read_frame, write_frame};
    let Ok(Some(join)) = read_frame(&mut client).await else {
        return;
    };
    if let LinkFrame::Join { cap, .. } = &join
        && let Ok(mut seen) = seen.lock()
    {
        seen.push(cap.clone());
    }
    let Ok(mut upstream) = UnixStream::connect(real).await else {
        return;
    };
    if write_frame(&mut upstream, &join).await.is_ok() {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}

pub fn submit_body() -> Value {
    json!({"manifest": "bQ==", "manifest_encoding": "test/v1", "required_isolation_class": "trusted"})
}

impl Fixture {
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        let mut req = self.http.request(method.parse()?, format!("{}{path}", self.base));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::String(text))))
    }

    pub async fn submit(&self, token: &str) -> Result<String> {
        let (status, body) = self.call("POST", "/v1/jobs", Some(token), Some(submit_body())).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "submit failed: {body}");
        Ok(body["job_id"].as_str().context("job_id")?.to_owned())
    }
}

/// The job's agent, joined to its channel: posts output the way the sandbox agent does.
pub struct Agent {
    channel: Arc<
        sandy_fabric_local::channel::Channel<sandy_fabric_local::inmem::InMem, sandy_fabric_local::SharedCapAuthority>,
    >,
    membership: MembershipId,
}

impl Agent {
    pub async fn post(&self, content_type: &str, bytes: &[u8]) -> Result<()> {
        self.channel
            .post(
                &self.membership,
                Some(MessageType::Tty(Tty {})),
                content_type,
                bytes.to_vec(),
            )
            .await
            .context("agent post")?;
        Ok(())
    }

    pub async fn stdout(&self, bytes: &[u8]) -> Result<()> {
        self.post(TTY_STDOUT, bytes).await
    }
}

impl Fixture {
    pub fn agent(&self, job_id: &str) -> Result<Agent> {
        let job = self.registry.get(job_id).context("job has no channel")?;
        let membership = job.channel.join(&job.agent_cap).context("agent join")?;
        Ok(Agent {
            channel: Arc::clone(&job.channel),
            membership,
        })
    }

    /// Ends the job in sandyd's store, as a finished run would.
    pub fn finish(&self, job_id: &str, status: sandy_control_proto::JobStatus) -> Result<()> {
        self.store.finish(job_id, status, Some(0), "")?;
        Ok(())
    }

    /// `POST /v1/jobs/{id}/attach` as `token`, returning the `stream_url`.
    pub async fn attach(&self, id: &str, token: &str) -> Result<String> {
        let (status, body) = self
            .call("POST", &format!("/v1/jobs/{id}/attach"), Some(token), Some(json!({})))
            .await?;
        assert_eq!(status, StatusCode::OK, "attach failed: {body}");
        Ok(body["stream_url"].as_str().context("stream_url")?.to_owned())
    }

    /// Opens a stream URL with `token`'s bearer.
    pub async fn open_stream(&self, url: &str, token: Option<&str>) -> Result<reqwest::Response> {
        let mut req = self.http.get(format!("{}{url}", self.base));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        Ok(req.send().await?)
    }
}

/// Reads NDJSON lines off a streaming response.
pub struct Lines {
    resp: reqwest::Response,
    buf: Vec<u8>,
    /// Every line read so far, raw, for leak scans.
    pub transcript: String,
}

impl Lines {
    pub fn new(resp: reqwest::Response) -> Self {
        Self {
            resp,
            buf: Vec::new(),
            transcript: String::new(),
        }
    }

    /// The next line as JSON, or `None` when the body ended. Fails after 15 s of silence.
    pub async fn next(&mut self) -> Result<Option<Value>> {
        loop {
            if let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=end).collect();
                self.transcript.push_str(&String::from_utf8_lossy(&line));
                return Ok(Some(
                    serde_json::from_slice(&line[..line.len() - 1]).context("a line is JSON")?,
                ));
            }
            let chunk = tokio::time::timeout(Duration::from_secs(15), self.resp.chunk())
                .await
                .context("stream went silent")??;
            match chunk {
                Some(c) => self.buf.extend_from_slice(&c),
                None => {
                    assert!(self.buf.is_empty(), "the body ended inside a line");
                    return Ok(None);
                }
            }
        }
    }

    /// Reads `output` lines until `want` bytes arrived, returning the decoded bytes.
    pub async fn output_bytes(&mut self, want: usize) -> Result<Vec<u8>> {
        use base64::Engine;
        let mut got = Vec::new();
        while got.len() < want {
            let line = self.next().await?.context("the stream ended early")?;
            assert_eq!(line["type"], "output", "unexpected line {line}");
            got.extend(base64::engine::general_purpose::STANDARD.decode(line["data"].as_str().context("data")?)?);
        }
        Ok(got)
    }

    /// Reads to the end, returning the last line.
    pub async fn last(&mut self) -> Result<Value> {
        let mut last = None;
        while let Some(line) = self.next().await? {
            last = Some(line);
        }
        last.context("empty stream")
    }
}

/// The body of a complete `Transfer-Encoding: chunked` message, or `None` while it is still incomplete.
fn decode_chunked(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).ok()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return (rest.len() >= 2).then_some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}
