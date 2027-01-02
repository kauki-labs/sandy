//! Scenarios 3 (revocation) and 5 (stolen-cert window): host-side checks against the broker, no guest.
//!
//! Both use the in-process probe (`probe.rs`), and both bracket every refusal with a probe as the shared identity that
//! must get `200`: a refusal only counts while the broker is up and accepting its operator, so a broker restart, a
//! crash or a changed broker pin cannot pass as a refusal.
//!
//! **Stolen-cert window.** Certificates that must not be accepted, per case:
//!
//! - an operator-supplied fixture in `SANDY_LIVE_STOLEN_DIR/<case>/` (`cert.pem`, `key.pem`; never written or deleted
//!   by the suite), when present, is probed against the broker;
//! - `sibling-issuer` is otherwise generated in memory from a scratch CA the broker does not trust, carrying the shared
//!   identity's operator URI. `expired` needs a fixture from the trusted PKI (an operator certificate kept past its
//!   hour): a generated one would be refused for its issuer and prove nothing about expiry, so it is skipped without;
//! - `other-operator`, `runner` and `two-uris` cannot be fixtures: the operator PKI role refuses to issue them, and
//!   that refusal is the control. With `SANDY_LIVE_PKI_PROBE_CMD` the suite asks the role to issue each and requires
//!   `400` or `403`; without it the case is skipped.
//!
//! Before probing, each certificate is checked on the client side (the key matches, the SAN and validity are what the
//! case claims, and everything else matches an accepted leaf: the shared identity's issuer and the client-auth EKU), so
//! a broken fixture fails as a broken fixture instead of passing as a refusal. A case that cannot be shown is skipped,
//! never failed.
//!
//! The measured bound is how long a leaked shared certificate stays usable: `notAfter` minus the time the identity
//! command returned it. The PKI backdates `notBefore` (30 s seen live), so `notAfter - notBefore` overstates the
//! window; for an operator-supplied identity directory, where the issue time is unknown, the bound is
//! `notAfter - notBefore` less an allowance of [`NOT_BEFORE_SKEW_SECS`]. Either must be at most the role maximum.
//!
//! **Revocation.** The operator's hooks remove and restore the broker record of a dedicated test operator
//! (`SANDY_LIVE_REVOKE_IDENTITY_DIR`), never the shared identity, so a failed restore cannot lock the operator out and
//! the shared identity stays available as the live control. A refusal of the test operator counts only in a poll
//! round where the shared identity gets `200`. The restore runs on every path, and the scenario fails if the test
//! operator is not accepted again afterwards. The latency printed is how long the broker took to apply the revocation
//! (a restart), not a property of the credential. The running-job half (the job loses new leases) cannot run: leases
//! are minted by the egress proxy with the runner certificate at the credential broker, the operator record does not
//! enter that path, and one refresh interval (300 s) equals the executor's job cap (300 s).

use std::{
    path::Path,
    time::{Duration, Instant},
};

use sandy_conn::TlsIdentity;

use crate::{
    identity::{load_pem, now_unix},
    probe::Probe,
    runner::Verdict,
};

/// The URI SAN prefix an operator leaf carries (broker decision 11).
pub(crate) const OPERATOR_PREFIX: &str = "spiffe://kauki.xyz/operator/";

/// What the suite needs to know about a leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafFacts {
    pub(crate) operator_uris: Vec<String>,
    pub(crate) uri_count: usize,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) issuer: String,
    /// `Some(true)` when the leaf lists the client-auth EKU, `Some(false)` when it lists EKUs without it, `None` when
    /// it has no EKU extension.
    pub(crate) client_auth: Option<bool>,
}

/// Facts about the first certificate of a PEM chain. Errors name a class, never bytes.
pub(crate) fn leaf_facts(chain_pem: &[u8]) -> Result<LeafFacts, String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem).map_err(|_| "the chain is not PEM".to_owned())?;
    let cert = pem
        .parse_x509()
        .map_err(|_| "the leaf does not parse as X.509".to_owned())?;
    let uris: Vec<String> = match cert.subject_alternative_name() {
        Ok(Some(san)) => san
            .value
            .general_names
            .iter()
            .filter_map(|n| match n {
                x509_parser::extensions::GeneralName::URI(u) => Some((*u).to_owned()),
                _ => None,
            })
            .collect(),
        Ok(None) => Vec::new(),
        Err(_) => return Err("the leaf's SAN extension does not parse".to_owned()),
    };
    let client_auth = match cert.extended_key_usage() {
        Ok(Some(eku)) => Some(eku.value.client_auth),
        Ok(None) => None,
        Err(_) => return Err("the leaf's EKU extension does not parse".to_owned()),
    };
    Ok(LeafFacts {
        operator_uris: uris
            .iter()
            .filter(|u| u.starts_with(OPERATOR_PREFIX))
            .cloned()
            .collect(),
        uri_count: uris.len(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        issuer: cert.issuer().to_string(),
        client_auth,
    })
}

/// A certificate read from an operator-supplied directory.
pub(crate) struct Fixture {
    pub(crate) facts: LeafFacts,
    pub(crate) tls: TlsIdentity,
}

/// Read `dir/cert.pem` and `dir/key.pem`. `Ok(None)` when the directory does not exist. The directory must not be
/// accessible to group or others, and the key must match the certificate.
pub(crate) fn read_fixture(dir: &Path) -> Result<Option<Fixture>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot be inspected ({})", e.kind())),
    };
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err("must be a directory with mode 0700".to_owned());
    }
    let read = |name: &str| {
        std::fs::read(dir.join(name))
            .map(zeroize::Zeroizing::new)
            .map_err(|e| format!("{name} cannot be read ({})", e.kind()))
    };
    let (cert, key) = (read("cert.pem")?, read("key.pem")?);
    let facts = leaf_facts(&cert)?;
    let (tls, _) = load_pem(&cert, &key)?;
    Ok(Some(Fixture { facts, tls }))
}

/// A stolen-cert case: its directory name, and what its leaf must look like for the case to mean anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Case {
    OtherOperator,
    Runner,
    SiblingIssuer,
    Expired,
    TwoUris,
    NoUri,
    NoEku,
    UriLetters,
    UriSlash,
}

impl Case {
    /// Further cases, run when their fixture exists.
    pub(crate) const OPTIONAL: [Self; 4] = [Self::NoUri, Self::NoEku, Self::UriLetters, Self::UriSlash];
    /// The issue's cases: a missing fixture is a skipped sub-check.
    pub(crate) const REQUIRED: [Self; 5] = [
        Self::OtherOperator,
        Self::Runner,
        Self::SiblingIssuer,
        Self::Expired,
        Self::TwoUris,
    ];

    pub(crate) fn dir(self) -> &'static str {
        match self {
            Self::OtherOperator => "other-operator",
            Self::Runner => "runner",
            Self::SiblingIssuer => "sibling-issuer",
            Self::Expired => "expired",
            Self::TwoUris => "two-uris",
            Self::NoUri => "no-uri",
            Self::NoEku => "no-eku",
            Self::UriLetters => "uri-case",
            Self::UriSlash => "uri-slash",
        }
    }

    /// Whether `leaf` has this case's shape, judged against the shared (accepted) leaf. `Err` says what is off.
    pub(crate) fn check_shape(self, leaf: &LeafFacts, shared: &LeafFacts, now: i64) -> Result<(), &'static str> {
        let live = leaf.not_before <= now && now < leaf.not_after;
        let me = shared.operator_uris.first().map(String::as_str).unwrap_or_default();
        let one = |uri: &str| leaf.operator_uris.len() == 1 && leaf.operator_uris[0] == uri;
        // Only the property the case names may differ from an accepted leaf: the same issuer as the shared identity
        // (except `sibling-issuer`) and the client-auth EKU listed (except `no-eku`), so the broker cannot refuse it
        // for another reason and make the case pass.
        let trusted = self == Self::SiblingIssuer || leaf.issuer == shared.issuer;
        let eku = self == Self::NoEku || leaf.client_auth == Some(true);
        if !trusted {
            return Err("is from another issuer than the shared identity, so a refusal may be for the issuer");
        }
        if !eku {
            return Err("does not list the client-auth EKU, so a refusal may be for the EKU");
        }
        let ok = match self {
            Self::OtherOperator => leaf.operator_uris.len() == 1 && leaf.operator_uris[0] != me && live,
            Self::Runner => leaf.operator_uris.is_empty() && leaf.uri_count >= 1 && live,
            Self::SiblingIssuer => one(me) && leaf.issuer != shared.issuer && live,
            Self::Expired => one(me) && leaf.not_after < now,
            Self::TwoUris => leaf.operator_uris.len() >= 2 && live,
            Self::NoUri => leaf.uri_count == 0 && live,
            Self::NoEku => one(me) && leaf.client_auth.is_none() && live,
            Self::UriLetters => {
                leaf.operator_uris.len() == 1
                    && leaf.operator_uris[0] != me
                    && leaf.operator_uris[0].eq_ignore_ascii_case(me)
                    && live
            }
            Self::UriSlash => one(&format!("{me}/")) && live,
        };
        if ok {
            Ok(())
        } else {
            Err(match self {
                Self::OtherOperator => "needs one operator URI that is not the shared identity's, inside its validity",
                Self::Runner => "needs a non-operator URI SAN and no operator URI, inside its validity",
                Self::SiblingIssuer => {
                    "needs the shared identity's operator URI from a different issuer, inside its validity"
                }
                Self::Expired => "needs the shared identity's operator URI and a notAfter in the past",
                Self::TwoUris => "needs two or more operator URIs, inside its validity",
                Self::NoUri => "needs no URI SAN, inside its validity",
                Self::NoEku => "needs the shared identity's operator URI and no EKU extension, inside its validity",
                Self::UriLetters => "needs the shared identity's operator URI in another letter case",
                Self::UriSlash => "needs the shared identity's operator URI with a trailing slash",
            })
        }
    }
}

/// Generate `sibling-issuer` in memory: a leaf with the shared identity's operator URI, signed by a fresh scratch CA
/// the broker does not trust. `expired` is not generated: an expired leaf from an untrusted CA would be refused for
/// its issuer and prove nothing about expiry, so only a trusted-PKI fixture shows it. Nothing touches disk; the keys
/// are dropped with the returned identity.
pub(crate) fn generate(case: Case, operator_uri: &str) -> Option<Result<Fixture, String>> {
    let now = time::OffsetDateTime::now_utc();
    let (not_before, not_after) = match case {
        Case::SiblingIssuer => (now - time::Duration::minutes(5), now + time::Duration::minutes(55)),
        _ => return None,
    };
    let build = || -> Result<Fixture, rcgen::Error> {
        let ca_key = rcgen::KeyPair::generate()?;
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new())?;
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "sandy-live scratch CA");
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate()?;
        let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new())?;
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "sandy-live stolen-cert case");
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        leaf.subject_alt_names = vec![rcgen::SanType::URI(operator_uri.try_into()?)];
        leaf.not_before = not_before;
        leaf.not_after = not_after;
        let cert = leaf.signed_by(&key, &issuer)?;
        let chain = zeroize::Zeroizing::new(format!(
            "{}{}",
            pem("CERTIFICATE", cert.der()),
            pem("CERTIFICATE", ca_cert.der())
        ));
        let key_pem = zeroize::Zeroizing::new(pem("PRIVATE KEY", &key.serialize_der()));
        let facts = leaf_facts(chain.as_bytes()).map_err(|_| rcgen::Error::CouldNotParseCertificate)?;
        let (tls, _) =
            load_pem(chain.as_bytes(), key_pem.as_bytes()).map_err(|_| rcgen::Error::CouldNotParseKeyPair)?;
        Ok(Fixture { facts, tls })
    };
    Some(build().map_err(|e| format!("could not generate the {} case ({e})", case.dir())))
}

/// One PEM section (the workspace builds rcgen without its `pem` feature).
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// How far the PKI may backdate a leaf's `notBefore` (clock-skew allowance; 30 s observed).
pub(crate) const NOT_BEFORE_SKEW_SECS: i64 = 60;

/// The leak window bound: `notAfter` minus the issue time when it is known, else the documented skew allowance.
pub(crate) fn window(shared: &LeafFacts, issued_at: Option<i64>, max_ttl: i64) -> Verdict {
    let (bound, how) = match issued_at {
        Some(t) => (
            shared.not_after - t,
            "notAfter minus the time the identity command returned it",
        ),
        None => (
            shared.not_after - shared.not_before - NOT_BEFORE_SKEW_SECS,
            "notAfter minus notBefore, less the 60 s notBefore backdating allowance (issue time unknown)",
        ),
    };
    let lifetime = shared.not_after - shared.not_before;
    if bound <= max_ttl && lifetime <= max_ttl + NOT_BEFORE_SKEW_SECS {
        Verdict::Pass(format!(
            "measured bound: a leaked operator certificate works for at most {bound} s ({how}; maximum {max_ttl} s; \
             notBefore to notAfter is {lifetime} s)"
        ))
    } else {
        Verdict::Fail(format!(
            "a leaked operator certificate works for {bound} s ({how}; notBefore to notAfter {lifetime} s), over the \
             {max_ttl} s maximum"
        ))
    }
}

/// The PKI role's answer per case, or why the check could not run; `None` when no PKI probe command is configured.
pub(crate) type RoleAnswer = Option<Result<Vec<(Case, u16)>, String>>;
/// Asks the operator PKI role to issue the given cases.
pub(crate) type RoleCheck<'a> = dyn Fn(&[Case]) -> RoleAnswer + 'a;

/// What the stolen-cert check calls out to.
pub(crate) struct StolenIo<'a> {
    /// A case's certificate: a fixture, or a generated one (`Ok(None)`: none).
    pub(crate) fixture: &'a dyn Fn(Case) -> Result<Option<Fixture>, String>,
    /// Ask the operator PKI role to issue the role-refused cases: each case's HTTP status, or why the check could not
    /// run. `None` when no PKI probe command is configured.
    pub(crate) role_check: &'a RoleCheck<'a>,
    /// Probe the broker with an identity.
    pub(crate) probe: &'a dyn Fn(&TlsIdentity) -> Probe,
    /// Probe the broker with the shared identity.
    pub(crate) control: &'a dyn Fn() -> Probe,
}

impl Case {
    /// Cases the operator PKI role refuses to issue, so no trusted fixture can exist; the role's refusal is shown
    /// instead.
    pub(crate) const ROLE_REFUSED: [Self; 3] = [Self::OtherOperator, Self::Runner, Self::TwoUris];
}

/// The verdict for a role-refused case from the PKI's answer.
fn role_verdict(status: u16) -> Verdict {
    match status {
        400 | 403 => Verdict::Pass(format!("the operator PKI role refuses to issue it (http {status})")),
        200..=299 => Verdict::Fail(format!("the operator PKI role ISSUED it (http {status})")),
        other => Verdict::Fail(format!("the operator PKI role answered http {other}, not a refusal")),
    }
}

/// The stolen-cert verdict.
pub(crate) fn stolen_cert(shared: &LeafFacts, window_verdict: Verdict, now: i64, io: &StolenIo<'_>) -> Verdict {
    let (fixture, probe, control) = (io.fixture, io.probe, io.control);
    let window = window_verdict;
    let before = control();
    if before != Probe::Status(200) {
        return Verdict::Fail(format!(
            "the control probe as the shared identity got {} instead of 200, so no refusal can be attributed to a \
             certificate",
            before.label()
        ));
    }
    let mut parts = vec![("window".to_owned(), window)];
    let fixtures: Vec<(Case, Result<Option<Fixture>, String>)> = Case::REQUIRED
        .into_iter()
        .chain(Case::OPTIONAL)
        .map(|c| (c, fixture(c)))
        .collect();
    let role_cases: Vec<Case> = fixtures
        .iter()
        .filter(|(c, f)| Case::ROLE_REFUSED.contains(c) && matches!(f, Ok(None)))
        .map(|(c, _)| *c)
        .collect();
    let roles = if role_cases.is_empty() {
        None
    } else {
        (io.role_check)(&role_cases)
    };
    for (case, found) in fixtures {
        let verdict = match found {
            Ok(None) if Case::ROLE_REFUSED.contains(&case) => match &roles {
                None => Verdict::Skip(
                    "no fixture can exist (the PKI role refuses it) and SANDY_LIVE_PKI_PROBE_CMD is not set, so the \
                     role's refusal is not shown"
                        .to_owned(),
                ),
                Some(Err(e)) => Verdict::Fail(format!("the PKI probe command failed: {e}")),
                Some(Ok(answers)) => answers.iter().find(|(c, _)| *c == case).map_or_else(
                    || Verdict::Skip("the PKI probe command gave no answer for this case".to_owned()),
                    |(_, status)| role_verdict(*status),
                ),
            },
            Ok(None) if Case::REQUIRED.contains(&case) => {
                Verdict::Skip("no fixture, so this refusal is not shown".to_owned())
            }
            Ok(None) => continue,
            Err(e) => Verdict::Fail(format!("fixture unusable: {e}")),
            Ok(Some(f)) => match case.check_shape(&f.facts, shared, now) {
                Err(why) => Verdict::Fail(format!("the fixture does not have the case's shape: it {why}")),
                Ok(()) => match (probe(&f.tls), control()) {
                    (p, c) if c != Probe::Status(200) => Verdict::Fail(format!(
                        "got {} while the shared identity got {}: not attributable to the certificate",
                        p.label(),
                        c.label()
                    )),
                    (p, _) if p.is_refusal() => Verdict::Pass(format!("refused ({})", p.label())),
                    (Probe::Status(code @ 200..=299), _) => {
                        Verdict::Fail(format!("ACCEPTED by the broker (http {code})"))
                    }
                    (p, _) => Verdict::Fail(format!("not a refusal: {}", p.label())),
                },
            },
        };
        parts.push((case.dir().to_owned(), verdict));
    }
    let after = control();
    if after != Probe::Status(200) {
        parts.push((
            "control after".to_owned(),
            Verdict::Fail(format!(
                "the shared identity got {}: the refusals above do not count",
                after.label()
            )),
        ));
    }
    Verdict::combine(parts.iter().map(|(n, v)| (n.as_str(), v.clone())).collect())
}

/// What the revocation flow calls out to; the live run wires the hooks, the probes and the CLI, the tests fakes.
pub(crate) struct RevocationIo<'a> {
    /// Probe as the test operator.
    pub(crate) victim: &'a dyn Fn() -> Probe,
    /// Probe as the shared identity (the control).
    pub(crate) control: &'a dyn Fn() -> Probe,
    /// Run the revoke (`true`) or restore (`false`) hook; `Err` says why it did not succeed.
    pub(crate) hook: &'a dyn Fn(bool) -> Result<(), String>,
    /// `sandy daemon list` as the test operator: its exit code and the client-certificate alert its stderr names (the
    /// stderr itself is never echoed); `None` when it could not run.
    pub(crate) cli_exit: &'a dyn Fn() -> Option<(i32, Option<&'static str>)>,
    /// How long to wait for the broker to apply a hook.
    pub(crate) wait: Duration,
    /// Pause between poll rounds.
    pub(crate) poll: Duration,
    /// True once the run is interrupted: the revoke poll stops (the restore still runs and is checked).
    pub(crate) stopped: &'a dyn Fn() -> bool,
}

/// Poll until a round where `victim_ok(victim probe)` holds and the control gets `200`. Returns the time it took.
/// Two rounds in a row are needed, so one connection dropped by a broker shutting down cannot pass as a refusal.
fn poll_until(
    io: &RevocationIo<'_>,
    victim_ok: fn(Probe) -> bool,
    stoppable: bool,
) -> Result<Duration, (Probe, Probe)> {
    let started = Instant::now();
    let mut streak = 0;
    loop {
        let (v, c) = ((io.victim)(), (io.control)());
        streak = if victim_ok(v) && c == Probe::Status(200) {
            streak + 1
        } else {
            0
        };
        if streak >= 2 {
            return Ok(started.elapsed());
        }
        if started.elapsed() >= io.wait || (stoppable && (io.stopped)()) {
            return Err((v, c));
        }
        std::thread::sleep(io.poll);
    }
}

/// Runs the restore hook when dropped unless `done`, so a panic between revoke and restore still restores.
struct RestoreGuard<'a, 'b> {
    io: &'a RevocationIo<'b>,
    done: bool,
}

impl RestoreGuard<'_, '_> {
    fn restore(&mut self) -> Result<(), String> {
        self.done = true;
        (self.io.hook)(false)
    }
}

impl Drop for RestoreGuard<'_, '_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = (self.io.hook)(false);
        }
    }
}

/// The revocation verdict.
pub(crate) fn revocation(io: &RevocationIo<'_>) -> Verdict {
    let (v, c) = ((io.victim)(), (io.control)());
    if v != Probe::Status(200) || c != Probe::Status(200) {
        return Verdict::Fail(format!(
            "before revoking, the test operator got {} and the shared identity {}; both must get 200",
            v.label(),
            c.label()
        ));
    }
    let mut guard = RestoreGuard { io, done: false };
    let revoked = match (io.hook)(true) {
        Err(e) => Verdict::Fail(format!("the revoke hook failed: {e}")),
        Ok(()) => match poll_until(io, Probe::is_refusal, true) {
            Ok(took) => Verdict::Pass(format!(
                "the test operator was refused while the shared identity was accepted, {:.1} s after the hook (the \
                 broker's time to apply it)",
                took.as_secs_f64()
            )),
            Err((v, c)) => Verdict::Fail(format!(
                "not refused within {} s: the test operator got {}, the shared identity {}",
                io.wait.as_secs(),
                v.label(),
                c.label()
            )),
        },
    };
    let band = if matches!(revoked, Verdict::Pass(_)) {
        // The broker refuses an unknown operator at the TLS handshake, which the CLI maps to band 3 (retryable), not
        // band 2. Either band passes only when the refusal is identifiable as the broker rejecting the client
        // certificate: an alert named on the CLI's stderr, or the same identity refused with such an alert (or
        // 401/403) right after while the shared identity is accepted. A generic transport error never passes.
        match (io.cli_exit)() {
            Some((code @ (2 | 3), alert)) => {
                let identified = alert.map(|a| format!("TLS alert {a} on the CLI's stderr")).or_else(|| {
                    let (v, c) = ((io.victim)(), (io.control)());
                    (v.is_refusal() && c == Probe::Status(200)).then(|| format!("a probe right after: {}", v.label()))
                });
                match identified {
                    Some(how) => Verdict::Pass(format!(
                        "the next broker call exits band {code} (observed), identified as a broker refusal ({how})"
                    )),
                    None => Verdict::Fail(format!(
                        "the next broker call exits band {code}, but nothing identifies it as a broker refusal of the \
                         client certificate (a generic transport error does not count)"
                    )),
                }
            }
            Some((0, _)) => Verdict::Fail("the next broker call SUCCEEDED for a revoked operator".to_owned()),
            Some((code, _)) => Verdict::Fail(format!("the next broker call exits {code}, not band 2 or 3")),
            None => Verdict::Fail("the sandy CLI could not be run".to_owned()),
        }
    } else {
        Verdict::Skip("not checked: the revocation itself was not shown".to_owned())
    };
    let running_job = Verdict::Skip(
        "not runnable: leases are minted by the proxy with the runner certificate, not the operator record, and one \
         refresh interval (300 s) equals the job cap (300 s)"
            .to_owned(),
    );
    let restored = match guard.restore() {
        Err(e) => Verdict::Fail(format!(
            "the restore hook failed ({e}): the test operator may still be revoked; run SANDY_LIVE_RESTORE_CMD by hand"
        )),
        Ok(()) => match poll_until(io, |p| p == Probe::Status(200), false) {
            Ok(_) => Verdict::Pass("the test operator is accepted again".to_owned()),
            Err((v, _)) => Verdict::Fail(format!(
                "after the restore the test operator still gets {}; run SANDY_LIVE_RESTORE_CMD by hand",
                v.label()
            )),
        },
    };
    Verdict::combine(vec![
        ("record removed", revoked),
        ("cli band", band),
        ("running job", running_job),
        ("restore", restored),
    ])
}

/// Both identities must outlive the scenario by a margin, or an expiry would look like a revocation.
///
/// The scenario can take two poll windows, both hooks at their limit, the CLI call at its request deadline and the
/// probes in between; the certificate must outlive all of it with a margin.
pub(crate) fn outlives(not_after: i64, wait: Duration) -> bool {
    let hooks = 2 * crate::HOOK_TIMEOUT.as_secs();
    let cli_and_probes = 60;
    let need = wait.as_secs().saturating_mul(2) + hooks + cli_and_probes + 120;
    not_after - now_unix() > i64::try_from(need).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, collections::HashMap};

    use sandy_test_support::pki::{Ca, Leaf};

    use super::*;

    const ME: &str = "spiffe://kauki.xyz/operator/alice";

    fn facts(leaf: &Leaf) -> LeafFacts {
        leaf_facts(leaf.chain_pem.as_bytes()).expect("facts")
    }

    fn tls(leaf: &Leaf) -> TlsIdentity {
        load_pem(leaf.chain_pem.as_bytes(), leaf.key_pem.as_bytes())
            .expect("tls")
            .0
    }

    fn short_lived(p: &mut rcgen::CertificateParams) {
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::minutes(5);
        p.not_after = now + time::Duration::minutes(55);
    }

    struct Pki {
        shared: Leaf,
        cases: HashMap<&'static str, Leaf>,
    }

    fn pki() -> Pki {
        let ca = Ca::root("apps").expect("ca");
        let sibling = Ca::root("sibling").expect("sibling");
        let mut cases = HashMap::new();
        let live = short_lived;
        cases.insert(
            "other-operator",
            ca.issue(&["spiffe://kauki.xyz/operator/bob"], &[], live).expect("x"),
        );
        cases.insert(
            "runner",
            ca.issue(&["spiffe://kauki.xyz/runner/r1"], &[], live).expect("x"),
        );
        cases.insert("sibling-issuer", sibling.issue(&[ME], &[], live).expect("x"));
        cases.insert(
            "expired",
            ca.issue(&[ME], &[], |p| {
                p.not_before = rcgen::date_time_ymd(2020, 1, 1);
                p.not_after = rcgen::date_time_ymd(2021, 1, 1);
            })
            .expect("x"),
        );
        cases.insert(
            "two-uris",
            ca.issue(&[ME, "spiffe://kauki.xyz/operator/bob"], &[], live)
                .expect("x"),
        );
        cases.insert("uri-slash", ca.issue(&[&format!("{ME}/")], &[], live).expect("x"));
        Pki {
            shared: ca.issue(&[ME], &[], live).expect("shared"),
            cases,
        }
    }

    fn run(p: &Pki, probe: &dyn Fn(&TlsIdentity) -> Probe, control: &dyn Fn() -> Probe) -> Verdict {
        run_with(p, probe, control, &|_| None)
    }

    fn run_with(
        p: &Pki,
        probe: &dyn Fn(&TlsIdentity) -> Probe,
        control: &dyn Fn() -> Probe,
        role_check: &RoleCheck<'_>,
    ) -> Verdict {
        let fixture = |c: Case| {
            Ok(p.cases.get(c.dir()).map(|l| Fixture {
                facts: facts(l),
                tls: tls(l),
            }))
        };
        let shared = facts(&p.shared);
        stolen_cert(
            &shared,
            window(&shared, None, 3600),
            now_unix(),
            &StolenIo {
                fixture: &fixture,
                role_check,
                probe,
                control,
            },
        )
    }

    #[test]
    fn every_case_refused_with_live_controls_passes_and_states_the_bound() {
        let p = pki();
        let v = run(&p, &|_| Probe::CertRejected("CertificateUnknown"), &|| {
            Probe::Status(200)
        });
        let Verdict::Pass(d) = v else { panic!("{v:?}") };
        assert!(d.contains("measured bound") && d.contains("maximum 3600 s"), "{d}");
        assert!(d.contains("uri-slash"), "an optional case with a fixture runs: {d}");
        assert!(
            !d.contains("no-eku"),
            "an optional case without a fixture is not listed: {d}"
        );
    }

    #[test]
    fn an_accepted_certificate_fails_and_a_missing_required_fixture_is_skipped() {
        let p = pki();
        let v = run(&p, &|_| Probe::Status(200), &|| Probe::Status(200));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("ACCEPTED")), "{v:?}");

        let mut p = pki();
        p.cases.remove("expired");
        let v = run(&p, &|_| Probe::CertRejected("UnknownCA"), &|| Probe::Status(200));
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("expired: no fixture")),
            "{v:?}"
        );
    }

    #[test]
    fn with_no_fixtures_at_all_the_scenario_is_skipped_not_failed() {
        let mut p = pki();
        p.cases.clear();
        let v = run(&p, &|_| Probe::Status(200), &|| Probe::Status(200));
        assert!(matches!(&v, Verdict::Skip(_)), "{v:?}");
    }

    #[test]
    fn role_refused_cases_pass_only_on_a_400_or_403_from_the_pki_role() {
        let mut p = pki();
        for c in Case::ROLE_REFUSED {
            p.cases.remove(c.dir());
        }
        let asked = std::cell::RefCell::new(Vec::new());
        let answers = |status: u16| {
            move |cases: &[Case]| -> RoleAnswer { Some(Ok(cases.iter().map(|c| (*c, status)).collect())) }
        };
        let record = |cases: &[Case]| {
            asked.borrow_mut().extend_from_slice(cases);
            Some(Ok(cases.iter().map(|c| (*c, 403)).collect()))
        };
        let refused = || Probe::CertRejected("UnknownCA");
        let v = run_with(&p, &|_| refused(), &|| Probe::Status(200), &record);
        assert!(
            matches!(&v, Verdict::Pass(d) if d.contains("runner: the operator PKI role refuses")),
            "{v:?}"
        );
        assert_eq!(*asked.borrow(), Case::ROLE_REFUSED, "asked once, for the three cases");
        let v = run_with(&p, &|_| refused(), &|| Probe::Status(200), &answers(400));
        assert!(matches!(v, Verdict::Pass(_)), "{v:?}");
        let v = run_with(&p, &|_| refused(), &|| Probe::Status(200), &answers(200));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("ISSUED")), "{v:?}");
        let v = run_with(&p, &|_| refused(), &|| Probe::Status(200), &answers(500));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("not a refusal")), "{v:?}");
        let v = run_with(&p, &|_| refused(), &|| Probe::Status(200), &|_| {
            Some(Err("exit status 1".into()))
        });
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("PKI probe command failed")),
            "{v:?}"
        );
        let v = run(&p, &|_| refused(), &|| Probe::Status(200));
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("SANDY_LIVE_PKI_PROBE_CMD")),
            "{v:?}"
        );
    }

    #[test]
    fn generated_cases_have_their_shape_and_are_refused_by_a_broker_that_trusts_only_the_pki() {
        use sandy_cli::remote::BrokerUrl;

        use crate::probe::{fake, probe};

        let ca = Ca::root("apps").expect("ca");
        let shared_leaf = ca.issue(&[ME], &[], short_lived).expect("shared");
        let shared = facts(&shared_leaf);
        let broker = fake::start(&ca, &[ME]);
        let url = BrokerUrl::parse(&broker.url()).expect("url");
        let f = generate(Case::SiblingIssuer, ME).expect("generated").expect("built");
        assert_eq!(Case::SiblingIssuer.check_shape(&f.facts, &shared, now_unix()), Ok(()));
        let got = probe(&url, broker.pin, &f.tls);
        assert!(matches!(got, Probe::CertRejected(_)), "{got:?}");
        // An expired leaf from an untrusted CA would be refused for its issuer, proving nothing about expiry: none is
        // generated, and the trusted-PKI fixture is the only way to show the expiry check.
        assert!(generate(Case::Expired, ME).is_none());
        assert!(generate(Case::Runner, ME).is_none());
    }

    #[test]
    fn a_fixture_refused_for_the_wrong_reason_has_the_wrong_shape() {
        let p = pki();
        let shared = facts(&p.shared);
        let now = now_unix();
        let sibling = Ca::root("sibling").expect("sibling");
        // Expired, but from a CA the broker does not trust: the broker refuses it for the issuer.
        let foreign_expired = sibling
            .issue(&[ME], &[], |p| {
                p.not_before = rcgen::date_time_ymd(2020, 1, 1);
                p.not_after = rcgen::date_time_ymd(2021, 1, 1);
            })
            .expect("leaf");
        assert!(
            Case::Expired
                .check_shape(&facts(&foreign_expired), &shared, now)
                .is_err()
        );
        // A runner leaf without the client-auth EKU: refused for the EKU, not for the runner URI.
        let ca = Ca::root("apps").expect("ca");
        let no_eku = ca
            .issue(&["spiffe://kauki.xyz/runner/r1"], &[], |p| {
                short_lived(p);
                p.extended_key_usages = Vec::new();
            })
            .expect("leaf");
        let shared_same_ca = facts(&ca.issue(&[ME], &[], short_lived).expect("shared"));
        assert!(Case::Runner.check_shape(&facts(&no_eku), &shared_same_ca, now).is_err());
        // The no-eku case itself needs the missing EKU, from the trusted issuer.
        let me_no_eku = ca
            .issue(&[ME], &[], |p| {
                short_lived(p);
                p.extended_key_usages = Vec::new();
            })
            .expect("leaf");
        assert_eq!(
            Case::NoEku.check_shape(&facts(&me_no_eku), &shared_same_ca, now),
            Ok(())
        );
    }

    #[test]
    fn the_window_is_measured_from_the_issue_time_not_the_backdated_not_before() {
        let ca = Ca::root("apps").expect("ca");
        // Issued now for one hour, notBefore backdated by 30 s: 3630 s from notBefore to notAfter.
        let leaf = ca
            .issue(&[ME], &[], |p| {
                let now = time::OffsetDateTime::now_utc();
                p.not_before = now - time::Duration::seconds(30);
                p.not_after = now + time::Duration::seconds(3600);
            })
            .expect("leaf");
        let f = facts(&leaf);
        let v = window(&f, Some(now_unix()), 3600);
        assert!(
            matches!(&v, Verdict::Pass(d) if d.contains("the time the identity command returned it")),
            "{v:?}"
        );
        let v = window(&f, None, 3600);
        assert!(
            matches!(&v, Verdict::Pass(d) if d.contains("60 s notBefore backdating allowance")),
            "{v:?}"
        );
        // Backdated by more than the allowance, or living longer than an hour from issue: fail.
        let long = ca
            .issue(&[ME], &[], |p| {
                let now = time::OffsetDateTime::now_utc();
                p.not_before = now - time::Duration::seconds(120);
                p.not_after = now + time::Duration::seconds(3600);
            })
            .expect("leaf");
        assert!(matches!(window(&facts(&long), None, 3600), Verdict::Fail(_)));
        assert!(matches!(window(&f, Some(now_unix() - 60), 3600), Verdict::Fail(_)));
    }

    #[test]
    fn a_refusal_does_not_count_when_the_broker_refuses_the_shared_identity_too() {
        let p = pki();
        let v = run(&p, &|_| Probe::CertRejected("UnknownCA"), &|| Probe::Unreachable);
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("control probe")), "{v:?}");
        let calls = Cell::new(0);
        let control = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Probe::Status(200)
            } else {
                Probe::ClosedAfterHandshake
            }
        };
        let v = run(&p, &|_| Probe::CertRejected("CertificateUnknown"), &control);
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("not attributable")),
            "{v:?}"
        );
        let v = run(&p, &|_| Probe::Unreachable, &|| Probe::Status(200));
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("not a refusal: unreachable")),
            "{v:?}"
        );
    }

    #[test]
    fn a_fixture_with_the_wrong_shape_fails_instead_of_passing_as_a_refusal() {
        let mut p = pki();
        let runner_in_place_of_sibling = p.cases.remove("runner").expect("runner");
        p.cases.insert("sibling-issuer", runner_in_place_of_sibling);
        let v = run(&p, &|_| Probe::CertRejected("UnknownCA"), &|| Probe::Status(200));
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("sibling-issuer: the fixture does not have")),
            "{v:?}"
        );
    }

    #[test]
    fn a_certificate_living_longer_than_the_maximum_fails_the_window() {
        let ca = Ca::root("apps").expect("ca");
        let long = ca.issue(&[ME], &[], |_| {}).expect("long");
        let v = window(&facts(&long), Some(now_unix()), 3600);
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("over the 3600 s maximum")),
            "{v:?}"
        );
    }

    #[test]
    fn the_case_shapes_are_checked_against_the_shared_leaf() {
        let p = pki();
        let shared = facts(&p.shared);
        let now = now_unix();
        for (dir, case) in [
            ("other-operator", Case::OtherOperator),
            ("runner", Case::Runner),
            ("sibling-issuer", Case::SiblingIssuer),
            ("expired", Case::Expired),
            ("two-uris", Case::TwoUris),
            ("uri-slash", Case::UriSlash),
        ] {
            let leaf = facts(&p.cases[dir]);
            assert_eq!(case.check_shape(&leaf, &shared, now), Ok(()), "{dir}");
            assert!(
                case.check_shape(&shared, &shared, now).is_err(),
                "{dir}: the accepted leaf is not a case"
            );
        }
    }

    #[test]
    fn a_fixture_directory_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let p = pki();
        let dir = tempfile::tempdir().expect("dir");
        let case = dir.path().join("runner");
        std::fs::create_dir(&case).expect("mkdir");
        std::fs::write(case.join("cert.pem"), &p.cases["runner"].chain_pem).expect("w");
        std::fs::write(case.join("key.pem"), &p.cases["runner"].key_pem).expect("w");
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(read_fixture(&case).is_err());
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(read_fixture(&case).expect("read").is_some());
        assert!(read_fixture(&dir.path().join("absent")).expect("absent").is_none());
    }

    /// A scripted broker: the victim is refused from the round after the revoke hook until the round after the
    /// restore hook.
    struct Scripted {
        revoked: Cell<bool>,
        cli_ran: Cell<bool>,
        hooks: std::cell::RefCell<Vec<bool>>,
        revoke_ok: bool,
        restore_works: bool,
        control: Probe,
        cli: Option<(i32, Option<&'static str>)>,
        /// The victim probe after the CLI call (the band check's identification).
        after_cli: Probe,
    }

    impl Scripted {
        fn new() -> Self {
            Self {
                revoked: Cell::new(false),
                cli_ran: Cell::new(false),
                hooks: std::cell::RefCell::new(Vec::new()),
                revoke_ok: true,
                restore_works: true,
                control: Probe::Status(200),
                cli: Some((2, None)),
                after_cli: Probe::CertRejected("CertificateUnknown"),
            }
        }

        fn run(&self) -> Verdict {
            let victim = || {
                if self.revoked.get() && self.cli_ran.get() {
                    self.after_cli
                } else if self.revoked.get() {
                    Probe::CertRejected("CertificateUnknown")
                } else {
                    Probe::Status(200)
                }
            };
            let control = || {
                if self.hooks.borrow().len() == 1 {
                    self.control
                } else {
                    Probe::Status(200)
                }
            };
            let hook = |revoke: bool| {
                self.hooks.borrow_mut().push(revoke);
                if revoke {
                    if !self.revoke_ok {
                        return Err("exit status 1".to_owned());
                    }
                    self.revoked.set(true);
                } else if self.restore_works {
                    self.revoked.set(false);
                }
                Ok(())
            };
            let cli = || {
                self.cli_ran.set(true);
                self.cli
            };
            revocation(&RevocationIo {
                victim: &victim,
                control: &control,
                hook: &hook,
                cli_exit: &cli,
                wait: Duration::from_millis(50),
                poll: Duration::from_millis(5),
                stopped: &|| false,
            })
        }
    }

    #[test]
    fn a_shown_revocation_with_band_2_and_a_restore_is_still_skipped_for_the_running_job_half() {
        let s = Scripted::new();
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("running job: not runnable")),
            "{v:?}"
        );
        assert_eq!(*s.hooks.borrow(), [true, false], "revoke, then restore");
    }

    #[test]
    fn band_3_passes_only_when_the_refusal_is_identified_and_reports_the_band() {
        let s = Scripted {
            cli: Some((3, None)),
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("exits band 3 (observed)")),
            "{v:?}"
        );
        let s = Scripted {
            cli: Some((3, Some("CertificateUnknown"))),
            after_cli: Probe::ClosedAfterHandshake,
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("TLS alert CertificateUnknown")),
            "{v:?}"
        );
        // A generic transport error: no alert on stderr and the next probe is just a close.
        let s = Scripted {
            cli: Some((3, None)),
            after_cli: Probe::ClosedAfterHandshake,
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("generic transport error")),
            "{v:?}"
        );
        let s = Scripted {
            cli: Some((0, None)),
            ..Scripted::new()
        };
        assert!(matches!(&s.run(), Verdict::Fail(d) if d.contains("SUCCEEDED")));
    }

    #[test]
    fn a_refusal_while_the_control_is_also_refused_is_a_broker_outage_not_a_revocation() {
        let s = Scripted {
            control: Probe::Unreachable,
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("not refused within")),
            "{v:?}"
        );
        assert_eq!(*s.hooks.borrow(), [true, false], "the restore still ran");
    }

    #[test]
    fn revocation_over_real_mutual_tls_counts_only_while_the_control_is_accepted() {
        use std::sync::atomic::Ordering;

        use sandy_cli::remote::BrokerUrl;

        use crate::probe::{fake, probe};

        let ca = Ca::root("apps").expect("ca");
        let victim_uri = "spiffe://kauki.xyz/operator/test-victim";
        let broker = fake::start(&ca, &[ME, victim_uri]);
        let url = BrokerUrl::parse(&broker.url()).expect("url");
        let shared = tls(&ca.issue(&[ME], &[], short_lived).expect("shared"));
        let victim = tls(&ca.issue(&[victim_uri], &[], short_lived).expect("victim"));
        // The broker goes down for the whole revoke window: every probe fails, which must not pass as a revocation.
        let outage = |revoke: bool| {
            broker.up.store(!revoke, Ordering::SeqCst);
            Ok(())
        };
        let v = revocation(&RevocationIo {
            victim: &|| probe(&url, broker.pin, &victim),
            control: &|| probe(&url, broker.pin, &shared),
            hook: &outage,
            cli_exit: &|| Some((2, None)),
            wait: Duration::from_millis(300),
            poll: Duration::from_millis(50),
            stopped: &|| false,
        });
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("not refused within")),
            "{v:?}"
        );
        // A real record removal: only the test operator is refused.
        let remove = |revoke: bool| {
            let mut admitted = broker.admitted.lock().expect("admitted");
            if revoke {
                admitted.remove(victim_uri);
            } else {
                admitted.insert(victim_uri.to_owned());
            }
            Ok(())
        };
        let v = revocation(&RevocationIo {
            victim: &|| probe(&url, broker.pin, &victim),
            control: &|| probe(&url, broker.pin, &shared),
            hook: &remove,
            cli_exit: &|| Some((2, None)),
            wait: Duration::from_secs(5),
            poll: Duration::from_millis(50),
            stopped: &|| false,
        });
        assert!(
            matches!(&v, Verdict::Skip(d) if d.contains("record removed: the test operator was refused")
                && d.contains("restore: the test operator is accepted again")),
            "{v:?}"
        );
    }

    #[test]
    fn a_failed_revoke_hook_still_restores_and_a_failed_restore_says_so() {
        let s = Scripted {
            revoke_ok: false,
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("revoke hook failed")),
            "{v:?}"
        );
        assert_eq!(*s.hooks.borrow(), [true, false]);

        let s = Scripted {
            restore_works: false,
            ..Scripted::new()
        };
        let v = s.run();
        assert!(
            matches!(&v, Verdict::Fail(d) if d.contains("run SANDY_LIVE_RESTORE_CMD by hand")),
            "{v:?}"
        );
    }

    #[test]
    fn an_identity_must_outlive_both_hooks_and_the_cli_call_not_just_the_polls() {
        let wait = Duration::from_secs(10);
        // 141 s passed the old check (2 x 10 + 120) but cannot cover two 120 s hooks.
        assert!(!outlives(now_unix() + 141, wait));
        assert!(outlives(now_unix() + 3000, wait));
    }
}
