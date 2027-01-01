//! Tier-2 acceptance for remote operators over mutual TLS with the apps PKI (#996, `docs/decisions/broker-api.md`
//! decision 11): a certificate chaining to the client CA is accepted only when its one operator URI SAN equals a
//! client record's `uri`, the client id is that URI, the leaf's notAfter ends requests and streams, and pinned clients
//! keep working beside it.

mod common;

use anyhow::{Context, Result};
use common::{ALICE, BOB, Opts, fixture_with_opts, http_over, pki, submit_body};
use sandy_broker::{BrokerConfig, BrokerError, CertPin, Client, IsolationClass, Running, TlsConfig, serve};
use serde_json::{Value, json};

fn pki_opts() -> Opts {
    Opts {
        mtls: true,
        pki: true,
        ..Opts::default()
    }
}

/// A request that got no response (the handshake refused the certificate) or a `401`. A dial error counts as a
/// refusal only because each caller also proves the same dial path works with a positive control.
fn assert_refused(what: &str, got: Result<(u16, Value)>) {
    match got {
        Err(e) => assert!(
            !format!("{e:#}").contains("not the broker"),
            "{what}: the client refused the broker, not the reverse: {e:#}"
        ),
        Ok((401, _)) => {}
        Ok((status, body)) => panic!("{what}: expected a refusal, got {status} {body}"),
    }
}

/// An operator certificate from the CA with a record is accepted, and the job it submits is owned by the client whose
/// id is the whole URI, as `sandyd` records it.
#[tokio::test]
async fn an_operator_certificate_with_a_record_is_accepted_and_the_id_is_its_uri() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;
    let alice = pki::operator(&p.ca1, ALICE)?;

    let (status, job) = m.call_leaf(&alice, "POST", "/v1/jobs", Some(submit_body())).await?;
    assert_eq!(status, 202, "{job}");
    let id = job["job_id"].as_str().context("job id")?;
    assert_eq!(f.store.client_id(id)?.as_deref(), Some(ALICE));

    // Bob's record is untrusted: the record's policy applies, not the chain's.
    let bob = pki::operator(&p.ca1, BOB)?;
    let (status, body) = m.call_leaf(&bob, "POST", "/v1/jobs", Some(submit_body())).await?;
    assert_eq!((status, &body["code"]), (403, &json!("forbidden")), "{body}");
    Ok(())
}

/// A CA file with two roots: a leaf of either is accepted.
#[tokio::test]
async fn a_leaf_of_either_root_in_the_ca_file_is_accepted() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;
    for (name, issuer) in [("first root", &p.ca1), ("second root", &p.ca2)] {
        let alice = pki::operator(issuer, ALICE)?;
        let (status, body) = m.call_leaf(&alice, "GET", "/v1/jobs", None).await?;
        assert_eq!(status, 200, "{name}: {body}");
    }
    Ok(())
}

/// Each acceptance refusal of #996, and the adversarial SAN shapes of decision 11: a runner SAN, no SAN, two operator
/// URI SANs, another CA, an expired leaf, a SAN that contains, extends or embeds a record's URI, one that differs in
/// case or by a trailing slash, userinfo, a port, percent-encoding, a query or a fragment, the operator string in a DNS
/// or email SAN, the bare prefix, an operator with no record, and a leaf without the client-auth EKU.
#[tokio::test]
async fn certificates_that_do_not_map_exactly_to_a_record_are_refused() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;
    let ca = &p.ca1;
    let uri = pki::uri;
    let dns = |s: &str| -> Result<rcgen::SanType> { Ok(rcgen::SanType::DnsName(s.try_into()?)) };
    let email = |s: &str| -> Result<rcgen::SanType> { Ok(rcgen::SanType::Rfc822Name(s.try_into()?)) };
    let foreign = pki::root("foreign")?.into_issuer();

    let cases: Vec<(&str, pki::Minted)> = vec![
        ("runner SAN", pki::operator(ca, "spiffe://kauki.xyz/runner/ci-1")?),
        ("no SAN", pki::issue(ca, vec![], |_| {})?),
        (
            "two operator URI SANs",
            pki::issue(ca, vec![uri(ALICE)?, uri(BOB)?], |_| {})?,
        ),
        (
            "the same operator URI twice",
            pki::issue(ca, vec![uri(ALICE)?, uri(ALICE)?], |_| {})?,
        ),
        ("another CA", pki::operator(&foreign, ALICE)?),
        (
            "expired",
            pki::issue(ca, vec![uri(ALICE)?], |p| {
                p.not_before = rcgen::date_time_ymd(2000, 1, 1);
                p.not_after = rcgen::date_time_ymd(2001, 1, 1);
            })?,
        ),
        ("extends the URI", pki::operator(ca, &format!("{ALICE}-evil"))?),
        ("a child path", pki::operator(ca, &format!("{ALICE}/x"))?),
        ("embeds the URI", pki::operator(ca, &format!("x{ALICE}"))?),
        (
            "embeds the URI in a path",
            pki::operator(ca, &format!("spiffe://evil.example/{ALICE}"))?,
        ),
        (
            "differs in case",
            pki::operator(ca, "spiffe://kauki.xyz/operator/Alice")?,
        ),
        (
            "scheme in upper case",
            pki::operator(ca, "SPIFFE://kauki.xyz/operator/alice")?,
        ),
        (
            "trust domain in upper case",
            pki::operator(ca, "spiffe://KAUKI.xyz/operator/alice")?,
        ),
        ("a trailing slash", pki::operator(ca, &format!("{ALICE}/"))?),
        (
            "userinfo",
            pki::operator(ca, "spiffe://alice@kauki.xyz/operator/alice")?,
        ),
        ("a port", pki::operator(ca, "spiffe://kauki.xyz:443/operator/alice")?),
        (
            "percent-encoded",
            pki::operator(ca, "spiffe://kauki.xyz/operator/%61lice")?,
        ),
        ("a query", pki::operator(ca, &format!("{ALICE}?x=1"))?),
        ("a fragment", pki::operator(ca, &format!("{ALICE}#x"))?),
        (
            "the operator URI in a DNS SAN",
            pki::issue(ca, vec![dns(ALICE)?], |_| {})?,
        ),
        (
            "the operator URI in an email SAN",
            pki::issue(ca, vec![email(ALICE)?], |_| {})?,
        ),
        ("the bare prefix", pki::operator(ca, "spiffe://kauki.xyz/operator/")?),
        (
            "an operator with no record",
            pki::operator(ca, "spiffe://kauki.xyz/operator/carol")?,
        ),
        (
            "no EKU",
            pki::issue(ca, vec![uri(ALICE)?], |p| p.extended_key_usages = vec![])?,
        ),
        (
            "serverAuth only",
            pki::issue(ca, vec![uri(ALICE)?], |p| {
                p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            })?,
        ),
    ];
    for (name, leaf) in &cases {
        assert_refused(name, m.call_leaf(leaf, "GET", "/v1/jobs", None).await);
    }
    // Positive control on the same fixture and client path: the refusals above are the broker's, not a broken dial.
    let alice = pki::operator(ca, ALICE)?;
    let (status, body) = m.call_leaf(&alice, "GET", "/v1/jobs", None).await?;
    assert_eq!(status, 200, "the control leaf must be served: {body}");
    Ok(())
}

/// Other SAN types and URI SANs with another prefix are ignored for matching (decision 11): a leaf with Alice's URI,
/// a runner URI and a DNS name maps as Alice.
#[tokio::test]
async fn other_san_types_and_other_prefix_uris_do_not_change_the_mapping() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;
    let leaf = pki::issue(
        &p.ca1,
        vec![
            pki::uri("spiffe://kauki.xyz/runner/ci-1")?,
            rcgen::SanType::DnsName("alice.kauki.xyz".try_into()?),
            pki::uri(ALICE)?,
        ],
        |_| {},
    )?;
    let (status, job) = m.call_leaf(&leaf, "POST", "/v1/jobs", Some(submit_body())).await?;
    assert_eq!(status, 202, "{job}");
    let id = job["job_id"].as_str().context("job id")?;
    assert_eq!(f.store.client_id(id)?.as_deref(), Some(ALICE));
    Ok(())
}

/// A chain through an intermediate CA is accepted; a leaf signed by another leaf (an issuer that is not a CA) is not,
/// even when the signing leaf is a valid operator certificate.
#[tokio::test]
async fn an_intermediate_is_accepted_and_a_leaf_signed_by_a_leaf_is_not() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;

    let intermediate = pki::issue(&p.ca1, vec![], |params| {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        params.extended_key_usages = vec![];
    })?;
    let intermediate_der = intermediate.der.clone();
    let leaf = pki::operator(&intermediate.into_issuer(), ALICE)?;
    let mut conn = common::connect_chain(
        m.addr,
        m.broker,
        vec![leaf.der.clone(), intermediate_der],
        leaf.key_der(),
    )
    .await?;
    let (status, body) = http_over(&mut conn, "GET", "/v1/jobs", None, None, true).await?;
    assert_eq!(status, 200, "a chain through an intermediate: {body}");

    let signer = pki::operator(&p.ca1, BOB)?;
    let signer_der = signer.der.clone();
    let forged = pki::operator(&signer.into_issuer(), ALICE)?;
    let got = async {
        let mut conn =
            common::connect_chain(m.addr, m.broker, vec![forged.der.clone(), signer_der], forged.key_der()).await?;
        http_over(&mut conn, "GET", "/v1/jobs", None, None, true).await
    }
    .await;
    assert_refused("a leaf signed by a leaf", got);
    Ok(())
}

/// Pinned clients work beside the client CA, and their id is still their pinned record's.
#[tokio::test]
async fn pinned_clients_still_work_beside_the_client_ca() -> Result<()> {
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let (status, job) = m.call("a", "POST", "/v1/jobs", Some(submit_body()), None).await?;
    assert_eq!(status, 202, "{job}");
    let id = job["job_id"].as_str().context("job id")?;
    assert_eq!(f.store.client_id(id)?.as_deref(), Some("a"));
    Ok(())
}

/// A leaf whose notAfter passes while a connection is open stops working for the next request on it, and an attach
/// stream admitted before it is cut with `fault:credential expired`.
#[tokio::test]
async fn a_leaf_that_expires_ends_its_requests_and_its_stream() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = fixture_with_opts(pki_opts()).await?;
    let m = f.mtls.as_ref().context("an mTLS fixture")?;
    let p = m.pki.as_ref().context("a PKI fixture")?;
    let deadline = std::time::SystemTime::now() + std::time::Duration::from_secs(10);
    let alice = pki::issue(&p.ca1, vec![pki::uri(ALICE)?], |params| {
        params.not_after = deadline.into()
    })?;

    let (status, job) = m.call_leaf(&alice, "POST", "/v1/jobs", Some(submit_body())).await?;
    assert_eq!(status, 202, "{job}");
    let id = job["job_id"].as_str().context("job id")?.to_owned();
    let agent = f.agent(&id)?;
    let (status, ticket) = m
        .call_leaf(&alice, "POST", &format!("/v1/jobs/{id}/attach"), Some(json!({})))
        .await?;
    assert_eq!(status, 200, "{ticket}");
    let url = ticket["stream_url"].as_str().context("stream_url")?.to_owned();
    let mut requests = m.connect_leaf(&alice, &[]).await?;
    let mut stream = m.connect_leaf(&alice, &[]).await?;
    stream
        .write_all(format!("GET {url} HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    agent.stdout(b"before\n").await?;
    let (status, _) = http_over(&mut requests, "GET", "/v1/jobs", None, None, false).await?;
    assert_eq!(status, 200, "valid before notAfter");

    // Keep the request connection busy (the broker drops one idle past its header timeout) until a request on it is
    // refused, while the stream runs to its end.
    let poll = async {
        let give_up = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let (status, _) = http_over(&mut requests, "GET", "/v1/jobs", None, None, false).await?;
            if status != 200 || std::time::Instant::now() > give_up {
                return anyhow::Ok((status, std::time::SystemTime::now()));
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    let mut body = Vec::new();
    let read = async {
        let r = tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_to_end(&mut body)).await;
        (r, std::time::SystemTime::now())
    };
    let ((ended, ended_at), polled) = tokio::join!(read, poll);
    let text = String::from_utf8_lossy(&body).into_owned();
    ended
        .with_context(|| format!("the stream outlived the leaf by more than the bound: {text}"))?
        .with_context(|| format!("the stream ended on a read error: {text}"))?;
    assert!(ended_at > deadline, "ended before notAfter: {text}");
    assert!(
        text.contains("\"type\":\"output\""),
        "output before the deadline: {text}"
    );
    assert!(
        text.contains("\"reason\":\"fault:credential expired\""),
        "the stream must end with the fixed fault text: {text}"
    );
    let (status, refused_at) = polled?;
    assert_eq!(status, 401, "the same connection must stop working after notAfter");
    assert!(refused_at > deadline, "a request was refused before notAfter");
    Ok(())
}

fn operator_record(uri: &str) -> Client {
    Client {
        id: String::new(),
        uri: Some(uri.to_owned()),
        token_sha256: String::new(),
        certs: Vec::new(),
        max_isolation_class: IsolationClass::Trusted,
        max_environments: 4,
        max_environment_records: 64,
        profiles: Vec::new(),
        roots: Vec::new(),
    }
}

fn pinned_record(id: &str, der: &[u8]) -> Client {
    Client {
        id: id.to_owned(),
        uri: None,
        certs: vec![CertPin {
            sha256: pki::fingerprint(der),
            not_after: None,
        }],
        ..operator_record("unused")
    }
}

/// A broker on loopback whose sandyd does not exist: an authenticated `GET /v1/jobs` is `503`, a refused one `401` or
/// no response.
async fn start(dir: &std::path::Path, clients: Vec<Client>, ca_pem: Option<&str>) -> Result<Running, BrokerError> {
    let client_ca = ca_pem.map(|pem| {
        let path = dir.join("client-ca.pem");
        std::fs::write(&path, pem).map(|()| path)
    });
    let client_ca = match client_ca {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => return Err(BrokerError::Tls(e.to_string())),
        None => None,
    };
    serve(BrokerConfig {
        control_socket: std::path::Path::new("/nonexistent").to_path_buf(),
        rpc_deadline: std::time::Duration::from_secs(5),
        state_dir: dir.join("state"),
        bind: "127.0.0.1:0".parse().map_err(|e| BrokerError::Tls(format!("{e}")))?,
        clients,
        tls: Some(TlsConfig {
            identity_dir: dir.join("tls"),
            client_ca,
        }),
    })
    .await
}

async fn get_jobs(broker: &Running, leaf: &pki::Minted) -> Result<(u16, Value)> {
    let fp = sandy_conn::Fingerprint::from_hex(broker.fingerprint.as_deref().context("a TLS broker")?)?;
    let mut conn = common::connect_chain(broker.addr, fp, vec![leaf.der.clone()], leaf.key_der()).await?;
    http_over(&mut conn, "GET", "/v1/jobs", None, None, true).await
}

/// A pinned certificate takes the pin path, and if its leaf also carries an operator URI the request is refused, so a
/// pin and a URI can never select two records (decision 11). That holds for a self-signed pinned leaf and for a
/// CA-issued operator leaf that is also pinned. A pinned leaf with no operator URI works.
#[tokio::test]
async fn a_pinned_certificate_that_carries_an_operator_uri_is_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = pki::root("apps-ca")?;
    let ca_pem = pki::cert_pem(&root.der);
    let issuer = root.into_issuer();
    let self_signed = pki::self_signed(vec![pki::uri(ALICE)?])?;
    let ca_issued = pki::operator(&issuer, ALICE)?;
    let plain = pki::self_signed(vec![rcgen::SanType::DnsName("sandy-mesh".try_into()?)])?;
    let broker = start(
        dir.path(),
        vec![
            operator_record(ALICE),
            pinned_record("self-signed", &self_signed.der),
            pinned_record("ca-issued", &ca_issued.der),
            pinned_record("plain", &plain.der),
        ],
        Some(&ca_pem),
    )
    .await?;

    assert_refused(
        "a self-signed pinned leaf with an operator URI",
        get_jobs(&broker, &self_signed).await,
    );
    assert_refused("a pinned CA-issued operator leaf", get_jobs(&broker, &ca_issued).await);
    let (status, body) = get_jobs(&broker, &plain).await?;
    assert_eq!(status, 503, "a pinned leaf with no operator URI authenticates: {body}");
    Ok(())
}

/// A broker with operator records and no pins starts, and serves its operators.
#[tokio::test]
async fn a_broker_with_only_operator_records_starts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = pki::root("apps-ca")?;
    let ca_pem = pki::cert_pem(&root.der);
    let alice = pki::operator(&root.into_issuer(), ALICE)?;
    let broker = start(dir.path(), vec![operator_record(ALICE)], Some(&ca_pem)).await?;
    let (status, body) = get_jobs(&broker, &alice).await?;
    assert_eq!(status, 503, "authenticated, then sandyd is unreachable: {body}");
    Ok(())
}

/// Startup fails closed (decision 11): a URI record with no CA file, a record with both pins and a URI or with
/// neither, a URI outside the operator prefix or the bare prefix, a URI on two records, an id that is not the URI, a
/// URI too long for a client id, and a CA file that is unreadable, empty, holds no certificate or a malformed one.
#[tokio::test]
async fn startup_refuses_inconsistent_operator_records_and_bad_ca_files() -> Result<()> {
    let root = pki::root("apps-ca")?;
    let ca_pem = pki::cert_pem(&root.der);
    let pinned = pki::self_signed(vec![])?;
    let both = Client {
        certs: pinned_record("x", &pinned.der).certs,
        ..operator_record(ALICE)
    };
    let neither = Client {
        uri: None,
        id: "neither".to_owned(),
        ..operator_record(ALICE)
    };
    let other_id = Client {
        id: "alice".to_owned(),
        ..operator_record(ALICE)
    };
    let long = format!("{ALICE}{}", "x".repeat(128));
    let record_cases: Vec<(&str, Vec<Client>, Option<&str>)> = vec![
        ("a URI and no CA file", vec![operator_record(ALICE)], None),
        ("pins and a URI", vec![both], Some(&ca_pem)),
        (
            "neither pins nor a URI",
            vec![operator_record(ALICE), neither],
            Some(&ca_pem),
        ),
        (
            "a runner URI",
            vec![operator_record("spiffe://kauki.xyz/runner/ci-1")],
            Some(&ca_pem),
        ),
        (
            "the bare prefix",
            vec![operator_record("spiffe://kauki.xyz/operator/")],
            Some(&ca_pem),
        ),
        (
            "a URI on two records",
            vec![operator_record(ALICE), operator_record(ALICE)],
            Some(&ca_pem),
        ),
        ("an id that is not the URI", vec![other_id], Some(&ca_pem)),
        (
            "a URI too long for a client id",
            vec![operator_record(&long)],
            Some(&ca_pem),
        ),
    ];
    for (name, clients, ca) in record_cases {
        let dir = tempfile::tempdir()?;
        let got = start(dir.path(), clients, ca).await;
        assert!(
            matches!(got, Err(BrokerError::InvalidClients(_) | BrokerError::Tls(_))),
            "{name}: {got:?}"
        );
    }

    let ca_cases = [
        ("empty", String::new()),
        ("no certificate", "not a certificate\n".to_owned()),
        (
            "malformed",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_owned(),
        ),
    ];
    for (name, pem) in ca_cases {
        let dir = tempfile::tempdir()?;
        let got = start(dir.path(), vec![operator_record(ALICE)], Some(&pem)).await;
        assert!(
            matches!(got, Err(BrokerError::Tls(_))),
            "a CA file that is {name}: {got:?}"
        );
    }
    let dir = tempfile::tempdir()?;
    let got = serve(BrokerConfig {
        control_socket: std::path::Path::new("/nonexistent").to_path_buf(),
        rpc_deadline: std::time::Duration::from_secs(5),
        state_dir: dir.path().join("state"),
        bind: "127.0.0.1:0".parse()?,
        clients: vec![operator_record(ALICE)],
        tls: Some(TlsConfig {
            identity_dir: dir.path().join("tls"),
            client_ca: Some(dir.path().join("missing.pem")),
        }),
    })
    .await;
    assert!(
        matches!(got, Err(BrokerError::Tls(_))),
        "an unreadable CA file: {got:?}"
    );
    Ok(())
}

/// A URI record is refused in bearer mode: there is no certificate to map.
#[tokio::test]
async fn a_uri_record_is_refused_in_bearer_mode() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let got = serve(BrokerConfig {
        control_socket: std::path::Path::new("/nonexistent").to_path_buf(),
        rpc_deadline: std::time::Duration::from_secs(5),
        state_dir: dir.path().join("state"),
        bind: "127.0.0.1:0".parse()?,
        clients: vec![operator_record(ALICE)],
        tls: None,
    })
    .await;
    assert!(matches!(got, Err(BrokerError::InvalidClients(_))), "{got:?}");
    Ok(())
}
