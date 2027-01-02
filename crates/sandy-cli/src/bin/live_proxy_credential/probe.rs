//! An in-process broker probe: one mutual-TLS `GET /v1/jobs` with a given client identity, classified.
//!
//! The `sandy` CLI cannot serve the adversarial checks: it refuses an expired certificate itself before connecting,
//! and its exit band puts a refused handshake and an unreachable broker both in band 3. The probe tells them apart.
//!
//! The broker admits an operator URI at the handshake (decision 11), so a refused certificate shows either as a failed
//! handshake or, in TLS 1.3, as a connection closed by the server's alert before any HTTP response (the client's side
//! of the handshake is complete before the server verifies it). Only a fatal alert the server sends for a client
//! certificate it rejects (or a `401`/`403`) counts as a refusal: a close or a handshake failure without such an alert
//! (a broker restarting, a wrong broker pin on our side) is a generic transport error and never passes. A broker that
//! is down also closes connections, so a refusal also only counts while a probe with the valid identity gets `200`.

use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use sandy_cli::remote::BrokerUrl;
use sandy_conn::{ConnError, Fingerprint, TlsIdentity};

/// A whole probe, resolution to status line.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// What one probe saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// An HTTP status came back.
    Status(u16),
    /// The server sent a fatal alert that rejects the client certificate (its name, e.g. `CertificateUnknown`).
    CertRejected(&'static str),
    /// The TLS handshake failed without a client-certificate alert from the server.
    HandshakeRefused,
    /// The handshake completed on our side, then the connection ended without an HTTP response or such an alert.
    ClosedAfterHandshake,
    /// An answer came back that is not HTTP.
    Malformed,
    /// No TCP connection (resolution or connect failed).
    Unreachable,
    /// No answer within the probe's deadline.
    TimedOut,
}

impl Probe {
    /// A refusal of the client by the broker: a client-certificate alert, or `401`/`403`.
    pub(crate) fn is_refusal(self) -> bool {
        matches!(self, Self::CertRejected(_) | Self::Status(401 | 403))
    }

    pub(crate) fn label(self) -> String {
        match self {
            Self::Status(code) => format!("http {code}"),
            Self::CertRejected(alert) => format!("client certificate rejected (TLS alert {alert})"),
            Self::HandshakeRefused => "handshake refused".to_owned(),
            Self::ClosedAfterHandshake => "closed after the handshake".to_owned(),
            Self::Malformed => "malformed response".to_owned(),
            Self::Unreachable => "unreachable".to_owned(),
            Self::TimedOut => "timed out".to_owned(),
        }
    }
}

/// Probe the broker at `url` (pinned by `pin`) as `identity`.
pub(crate) fn probe(url: &BrokerUrl, pin: Fingerprint, identity: &TlsIdentity) -> Probe {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return Probe::Unreachable;
    };
    runtime.block_on(async {
        tokio::time::timeout(PROBE_TIMEOUT, attempt(url, pin, identity))
            .await
            .unwrap_or(Probe::TimedOut)
    })
}

async fn attempt(url: &BrokerUrl, pin: Fingerprint, identity: &TlsIdentity) -> Probe {
    let Ok(addrs) = tokio::net::lookup_host((url.host.as_str(), url.port)).await else {
        return Probe::Unreachable;
    };
    let mut seen = Probe::Unreachable;
    for addr in addrs {
        match sandy_conn::connect_tls(addr, identity, pin, None).await {
            Ok(conn) => return exchange(conn, &url.authority()).await,
            Err(ConnError::Tls(msg)) => seen = cert_alert(&msg).map_or(Probe::HandshakeRefused, Probe::CertRejected),
            Err(_) => {}
        }
    }
    seen
}

async fn exchange(conn: Box<dyn sandy_conn::Conn>, authority: &str) -> Probe {
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(TokioIo::new(conn)).await else {
        return Probe::ClosedAfterHandshake;
    };
    let driver = tokio::spawn(connection);
    let Ok(request) = Request::get("/v1/jobs")
        .header(hyper::header::HOST, authority)
        .header(hyper::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
    else {
        return Probe::ClosedAfterHandshake;
    };
    match sender.send_request(request).await {
        Ok(response) => {
            let status = response.status().as_u16();
            // Drain so the server sees a clean close; the body itself is not used.
            let _ = response.into_body().collect().await;
            Probe::Status(status)
        }
        // A reply that is not HTTP is neither a refusal nor a close.
        Err(send) if send.is_parse() => Probe::Malformed,
        Err(send) => {
            // The alert surfaces on the connection driver, or on the request's own error chain.
            let mut texts = chain(&send);
            if let Ok(Ok(Err(conn))) = tokio::time::timeout(Duration::from_secs(2), driver).await {
                texts.extend(chain(&conn));
            }
            texts
                .iter()
                .find_map(|t| cert_alert(t).or_else(|| post_handshake_failure(t)))
                .map_or(Probe::ClosedAfterHandshake, Probe::CertRejected)
        }
    }
}

/// The Display text of an error and each of its sources.
fn chain(err: &(dyn std::error::Error + 'static)) -> Vec<String> {
    std::iter::successors(Some(err), |e| e.source())
        .map(ToString::to_string)
        .collect()
}

/// TLS alerts a server sends when it rejects the client's certificate (RFC 8446 section 6.2). `HandshakeFailure` and
/// the others are not in the list: they also mean a cipher or protocol problem.
const CERT_ALERTS: &[&str] = &[
    "BadCertificate",
    "UnsupportedCertificate",
    "CertificateRevoked",
    "CertificateExpired",
    "CertificateUnknown",
    "UnknownCA",
    "AccessDenied",
    "CertificateRequired",
];

/// A `HandshakeFailure` alert received after our side of the handshake completed. In TLS 1.3 the cipher suite and
/// the server's certificate are settled by then, so the only thing the server still judges is our certificate: the
/// broker's client verifier (`sandy-conn`) rejects an unadmitted or unchained leaf with exactly this alert. During
/// the handshake the same alert can also mean a cipher or protocol mismatch, so it is not read there.
fn post_handshake_failure(text: &str) -> Option<&'static str> {
    let (_, rest) = text.split_once("received fatal alert: ")?;
    let name: String = rest.chars().take_while(char::is_ascii_alphanumeric).collect();
    (name == "HandshakeFailure").then_some("HandshakeFailure")
}

/// The client-certificate alert named in `text` (rustls: `received fatal alert: <Name>`), if any. An alert we sent
/// ourselves (a wrong broker pin) reads differently and never matches.
pub(crate) fn cert_alert(text: &str) -> Option<&'static str> {
    let (_, rest) = text.split_once("received fatal alert: ")?;
    let name: String = rest.chars().take_while(char::is_ascii_alphanumeric).collect();
    CERT_ALERTS.iter().copied().find(|a| *a == name)
}

#[cfg(test)]
pub(crate) mod fake {
    //! A stand-in broker for the probe tests: mutual TLS trusting one CA, admitting a leaf at the handshake only when
    //! it carries exactly one operator URI from `admitted` (decision 11's shape), and answering `200 []` to any
    //! request, or `401` once the leaf's `notAfter` has passed (the per-request check).

    use std::{
        collections::HashSet,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use sandy_conn::{ClientCa, Fingerprint, TlsIdentity, listen_tls_with_ca};
    use sandy_test_support::pki::Ca;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    pub(crate) const PREFIX: &str = "spiffe://kauki.xyz/operator/";

    pub(crate) struct FakeBroker {
        pub(crate) addr: SocketAddr,
        pub(crate) pin: Fingerprint,
        /// The admitted operator URIs; tests remove one to revoke it.
        pub(crate) admitted: Arc<Mutex<HashSet<String>>>,
        /// While false, the listener closes every connection at once (a broker restarting or down).
        pub(crate) up: Arc<std::sync::atomic::AtomicBool>,
        /// While true, the broker answers every request with bytes that are not HTTP.
        pub(crate) garbage: Arc<std::sync::atomic::AtomicBool>,
    }

    impl FakeBroker {
        pub(crate) fn url(&self) -> String {
            format!("https://127.0.0.1:{}", self.addr.port())
        }
    }

    fn operator_uris(der: &[u8]) -> Vec<String> {
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
            return vec![String::new(), String::new()];
        };
        let Ok(Some(san)) = cert.subject_alternative_name() else {
            return Vec::new();
        };
        san.value
            .general_names
            .iter()
            .filter_map(|n| match n {
                x509_parser::extensions::GeneralName::URI(u) if u.starts_with(PREFIX) => Some((*u).to_owned()),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn start(ca: &Ca, admitted: &[&str]) -> FakeBroker {
        let ca_pem = ca.cert_pem();
        let admitted = Arc::new(Mutex::new(
            admitted.iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>(),
        ));
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let garbage = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bad = Arc::clone(&garbage);
        let (tx, rx) = std::sync::mpsc::channel();
        let (list, live) = (Arc::clone(&admitted), Arc::clone(&up));
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let identity = TlsIdentity::generate().expect("server identity");
                let pin = identity.fingerprint();
                let admit_list = Arc::clone(&list);
                let client_ca = ClientCa::from_pem(ca_pem.as_bytes())
                    .expect("client CA")
                    .admit_only(move |leaf| {
                        let uris = operator_uris(leaf.as_ref());
                        uris.len() == 1 && admit_list.lock().expect("admitted").contains(&uris[0])
                    });
                let listener = listen_tls_with_ca(
                    "127.0.0.1:0".parse().expect("addr"),
                    identity,
                    HashSet::new(),
                    client_ca,
                    std::time::Duration::from_secs(5),
                    None,
                )
                .await
                .expect("listen");
                tx.send((listener.local_addr().expect("addr"), pin)).expect("report");
                loop {
                    let Ok(raw) = listener.accept_raw().await else { continue };
                    if !live.load(std::sync::atomic::Ordering::SeqCst) {
                        drop(raw);
                        continue;
                    }
                    let bad = bad.load(std::sync::atomic::Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Ok((mut conn, _peer, leaf)) = raw.handshake_with_leaf().await else {
                            return;
                        };
                        let mut buf = vec![0u8; 8192];
                        let mut got = Vec::new();
                        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => got.extend_from_slice(&buf[..n]),
                            }
                        }
                        let expired = leaf
                            .and_then(|l| {
                                x509_parser::parse_x509_certificate(l.as_ref())
                                    .ok()
                                    .map(|(_, c)| c.validity().not_after.timestamp())
                            })
                            .is_some_and(|t| t < crate::identity::now_unix());
                        let reply: &[u8] = if bad {
                            b"GARBAGE \x01\x02 not http at all\r\n\r\n"
                        } else if expired {
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
                        };
                        let _ = conn.write_all(reply).await;
                        let _ = conn.shutdown().await;
                    });
                }
            });
        });
        let (addr, pin) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("fake broker up");
        FakeBroker {
            addr,
            pin,
            admitted,
            up,
            garbage,
        }
    }
}

#[cfg(test)]
mod tests {
    use sandy_test_support::pki::Ca;

    use super::{fake::PREFIX, *};
    use crate::identity::load_pem;

    fn tls(leaf: &sandy_test_support::pki::Leaf) -> TlsIdentity {
        load_pem(leaf.chain_pem.as_bytes(), leaf.key_pem.as_bytes())
            .expect("identity")
            .0
    }

    #[test]
    fn the_probe_tells_an_admitted_identity_from_a_refused_one_and_from_a_dead_broker() {
        let ca = Ca::root("apps").expect("ca");
        let alice = format!("{PREFIX}alice");
        let broker = fake::start(&ca, &[&alice]);
        let url = BrokerUrl::parse(&broker.url()).expect("url");

        assert_eq!(
            probe(&url, broker.pin, &tls(&ca.operator(&alice).expect("leaf"))),
            Probe::Status(200)
        );

        let refused = [
            ca.operator(&format!("{PREFIX}mallory")).expect("no record"),
            ca.issue(&["spiffe://kauki.xyz/runner/r1"], &[], |_| {})
                .expect("runner"),
            ca.issue(&[&alice, &format!("{PREFIX}bob")], &[], |_| {}).expect("two"),
            Ca::root("foreign")
                .expect("foreign")
                .operator(&alice)
                .expect("foreign issuer"),
        ];
        for leaf in &refused {
            let got = probe(&url, broker.pin, &tls(leaf));
            assert!(
                matches!(got, Probe::CertRejected(_)),
                "the server's alert is identified: {got:?}"
            );
        }

        let wrong_pin = Fingerprint::from_hex(&"00".repeat(32)).expect("pin");
        let got = probe(&url, wrong_pin, &tls(&ca.operator(&alice).expect("leaf")));
        assert!(
            !got.is_refusal(),
            "a wrong broker pin fails on our side, with no server alert, so it is not a refusal: {got:?}"
        );

        // A broker that accepts TCP and closes at once (restarting) is a generic transport error, not a refusal.
        broker.up.store(false, std::sync::atomic::Ordering::SeqCst);
        let got = probe(&url, broker.pin, &tls(&ca.operator(&alice).expect("leaf")));
        assert!(!got.is_refusal(), "{got:?}");
        broker.up.store(true, std::sync::atomic::Ordering::SeqCst);

        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead = BrokerUrl::parse(&format!(
            "https://127.0.0.1:{}",
            closed.local_addr().expect("addr").port()
        ))
        .expect("url");
        drop(closed);
        assert_eq!(
            probe(&dead, broker.pin, &tls(&ca.operator(&alice).expect("leaf"))),
            Probe::Unreachable
        );
    }

    #[test]
    fn a_malformed_reply_is_not_a_refusal() {
        let ca = Ca::root("apps").expect("ca");
        let alice = format!("{PREFIX}alice");
        let broker = fake::start(&ca, &[&alice]);
        broker.garbage.store(true, std::sync::atomic::Ordering::SeqCst);
        let url = BrokerUrl::parse(&broker.url()).expect("url");
        let got = probe(&url, broker.pin, &tls(&ca.operator(&alice).expect("leaf")));
        assert_eq!(got, Probe::Malformed);
        assert!(!got.is_refusal());
    }

    #[test]
    fn an_expired_leaf_reaches_the_broker_because_the_probe_does_not_check_expiry_itself() {
        let ca = Ca::root("apps").expect("ca");
        let alice = format!("{PREFIX}alice");
        let broker = fake::start(&ca, &[&alice]);
        let url = BrokerUrl::parse(&broker.url()).expect("url");
        let expired = ca
            .issue(&[&alice], &[], |p| {
                p.not_before = rcgen::date_time_ymd(2020, 1, 1);
                p.not_after = rcgen::date_time_ymd(2021, 1, 1);
            })
            .expect("expired");
        let got = probe(&url, broker.pin, &tls(&expired));
        assert!(matches!(got, Probe::CertRejected(_)), "{got:?}");
    }

    #[test]
    fn only_client_certificate_alerts_are_read_from_error_text() {
        assert_eq!(
            cert_alert("TLS handshake: received fatal alert: CertificateUnknown"),
            Some("CertificateUnknown")
        );
        assert_eq!(
            cert_alert("received fatal alert: BadCertificate then more"),
            Some("BadCertificate")
        );
        for text in [
            "received fatal alert: HandshakeFailure",
            "TLS handshake: invalid peer certificate: fingerprint not pinned",
            "connection closed before message completed",
            "received fatal alert: CertificateUnknownish",
        ] {
            assert_eq!(cert_alert(text), None, "{text}");
        }
    }

    #[test]
    fn only_a_client_certificate_alert_or_401_403_count_as_a_refusal() {
        for p in [
            Probe::CertRejected("CertificateUnknown"),
            Probe::Status(401),
            Probe::Status(403),
        ] {
            assert!(p.is_refusal(), "{p:?}");
        }
        for p in [
            Probe::Status(200),
            Probe::Status(404),
            Probe::Status(500),
            Probe::HandshakeRefused,
            Probe::ClosedAfterHandshake,
            Probe::Unreachable,
            Probe::TimedOut,
        ] {
            assert!(!p.is_refusal(), "{p:?}");
        }
    }
}
