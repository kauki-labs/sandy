//! `live_proxy_credential`: the live end-to-end acceptance suite for proxy credential injection (Block 12 of #949,
//! issues #957 and #1011).
//!
//! Runs against a hosted broker, never a fake (INV-S9): a live scenario is not counted green from a skip. It drives
//! the `sandy` CLI in remote mode (`sandy daemon submit --flake ... --wait -o json`, so the transport stays in one
//! place) and submits one `delivery = proxy` profile job to a microVM. The job runs a short fixed guest script that
//! prints `LIVE|...` report lines on its console; this binary parses them and prints one PASS or FAIL line per
//! scenario.
//!
//! Scenarios (the issue's numbering). Guest scenarios (1, 2, 4, 6) each submit one job; 3 and 5 are host-side probes of
//! the broker. Independent scenarios run concurrently (`SANDY_LIVE_PARALLEL`, default 4), then `revocation` runs
//! alone, because it changes broker state and the broker restart it causes ends in-flight waits. Each result line
//! carries the scenario's time, and a summary lists them all.
//!
//! - `clone-llm`: the job does a `git clone` of `SANDY_LIVE_REPO` and one minimal LLM request (1 token). The clone must
//!   go over the proxy's plain-HTTP forge route (`git` rewrites `https://github.com/<repo>` to `http://127.0.0.1:3129/forge/git/<repo>`;
//!   the job checks the rewrite and fails on a direct route), the LLM call over the LLM base-URL route, and a scan of
//!   the guest's environment, process arguments and filesystem must find no token-like value (INV-1).
//! - `refusal`: the job opens a CONNECT tunnel to `example.com`, a host outside the profile's egress preset; the proxy
//!   must answer 403.
//! - `revocation` (`adversarial.rs`): the operator's hooks remove and restore a dedicated test operator's broker
//!   record; the test operator must be refused while the shared identity is accepted, and the next CLI call must fail
//!   in band 2 or 3 with the refusal identified as the broker rejecting the client certificate. Without the hooks it is
//!   skipped. The running-job half is a skipped sub-check (see `adversarial.rs`).
//! - `guest-hunt` (`hunt.rs`): after a forge and an LLM call, the guest scans files, process memory and its console for
//!   any token shape, with canaries that each scan must find.
//! - `stolen-cert` (`adversarial.rs`): operator-supplied certificates that must be refused are refused, and the shared
//!   leaf's lifetime is at most the role maximum (the measured bound).
//! - `bypass` (`bypass.rs`): no interface, no route, no raw IP, other port, non-preset name or off-target repository
//!   gets a route or a credential.
//!
//! Usage: `SANDY_LIVE=1 live_proxy_credential [--quick | all | SCENARIO...]` (default `all`; `--quick` is `refusal` and
//! `bypass`: no broker change, no fixtures). Build the CLI first (`cargo build -p sandy-cli --bin sandy`): the binary
//! looks for `sandy` beside itself, or at `SANDY_LIVE_SANDY_BIN`.
//!
//! The identity command is run once (it is a browser login); its certificate and key go to a fresh `0700` directory
//! that every `sandy` child reads with `--identity-dir`, removed at exit (`identity.rs`). An interrupt cancels the
//! running jobs and still runs the restore hook (`runner.rs`).
//!
//! Why a flake submit and a compact script: an `argv/v1` job runs as a process on the executor host, not in a microVM,
//! so it never sees the proxy. A `flake/v1` job boots the named guest image. The submitter's env entries do not cross
//! into the guest, and the command travels as one console line of about 4 KB, so the script embeds its settings and
//! stays small (a unit test keeps it inside that budget). The image must carry `git`, `curl` and `sandy-agent`
//! (`egress-relay`); the ACP guests in `nix/guest` do.
//!
//! Configuration (environment only; a missing or malformed variable is exit 2 naming it, never a default target):
//!
//! | Variable                                           | Meaning                                                          |
//! | -------------------------------------------------- | ---------------------------------------------------------------- |
//! | `SANDY_LIVE`                                       | must be `1`                                                      |
//! | `SANDY_BROKER_URL`                                 | the broker, `https://host[:port]`                                |
//! | `SANDY_BROKER_FINGERPRINT`                         | SHA-256 pin of the broker certificate, 64 hex characters         |
//! | `SANDY_IDENTITY_DIR` xor `SANDY_LIVE_IDENTITY_CMD` | client identity: a directory, or a command printing it (`--identity-dir` / `--identity-cmd`) |
//! | `SANDY_LIVE_PROFILE`                               | the `delivery = proxy` profile, e.g. `forge-rw`                  |
//! | `SANDY_LIVE_REPO`                                  | `owner/name`, at most 36 characters, a target of that profile    |
//! | `SANDY_LIVE_FLAKE`                                 | guest image, a flake reference as the executor resolves it (`--flake`) |
//! | `SANDY_LIVE_FLAKE_ATTR`, `SANDY_LIVE_FLAKE_KIND`   | optional `--attr` and `--kind` for that flake                    |
//! | `SANDY_LIVE_LLM_PROVIDER`                          | `anthropic` or `openrouter`: the route the broker has a key for  |
//! | `SANDY_LIVE_LLM_MODEL`                             | model id (at most 24 characters) for the 1-token request         |
//! | `SANDY_LIVE_ISOLATION_CLASS`                       | optional, `trusted` or `untrusted` (default `untrusted`)         |
//! | `SANDY_LIVE_TIMEOUT_SECS`                          | optional job budget, 30 to 300 (default 300), see below          |
//! | `SANDY_LIVE_SANDY_BIN`                             | optional path of the `sandy` binary (default: beside this one)   |
//! | `SANDY_LIVE_PARALLEL`                              | optional, scenarios at once, 1 to 8 (default 4)                  |
//! | `SANDY_LIVE_REVOKE_CMD`, `SANDY_LIVE_RESTORE_CMD`  | `revocation`: commands that remove and restore the test operator's record (with the next) |
//! | `SANDY_LIVE_REVOKE_IDENTITY_DIR`                   | `revocation`: the test operator's `cert.pem`/`key.pem`, a `0700` directory |
//! | `SANDY_LIVE_REVOKE_WAIT_SECS`                      | optional, how long the broker may take to apply a hook, 10 to 600 (default 120) |
//! | `SANDY_LIVE_STOLEN_DIR`                            | `stolen-cert`: one `0700` subdirectory per case (see `adversarial.rs`) |
//! | `SANDY_LIVE_PKI_PROBE_CMD`                         | `stolen-cert`: asks the PKI role to issue `other-operator`, `runner`, `two-uris`; prints `<case>=<status>` |
//! | `SANDY_LIVE_KNOWN_CREDENTIAL_SHA256`               | optional, sha256 of credentials minted for the run: classes guest-hunt memory hits |
//! | `SANDY_LIVE_MAX_CERT_TTL_SECS`                     | optional, the longest an operator leaf may live (default 3600)   |
//!
//! The guest needs `curl` 7.82 or newer (`--json`), `git`, and coreutils with `find` and `grep`.
//!
//! The budget stops at 300 s because the host executor clamps a job's timeout to that (`STAGE1_TIMEOUT_SECS`). The
//! flake is resolved first under a separate 600 s deadline, so the CLI waits budget + 600 s (resolve) + 300 s (boot,
//! collection, teardown).
//!
//! Exit codes: `0` every selected scenario passed, `1` one failed, `2` configuration or usage error, `4` none failed
//! but one was skipped (a skip is never a pass), `130` interrupted.
//!
//! Nothing here prints a token, key or certificate (INV-2, INV-8): the guest reports `found`/`clean` and names, never
//! values, the guest's report is whitelisted field by field, and guest values are redacted by prefix before printing,
//! and the CLI's stderr (which can carry identity-command output) is never echoed.

mod adversarial;
mod bypass;
mod hunt;
mod identity;
mod probe;
mod runner;

use std::{
    collections::BTreeMap,
    fmt,
    io::Write as _,
    path::Path,
    process::{Command, ExitCode},
    sync::Arc,
    time::{Duration, Instant},
};

use identity::SharedIdentity;
use runner::{Supervisor, Verdict};
use sandy_cli::remote::BrokerUrl;

/// A scenario this binary can run, in the issue's numbering order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Scenario {
    /// 1. Clone plus one LLM call, with the no-credential scan.
    CloneLlm,
    /// 2. A host outside the egress preset is refused at the proxy.
    Refusal,
    /// 3. A revoked operator is refused by the broker (operator hooks).
    Revocation,
    /// 4. The guest hunts memory, files and its own output for the credential, with canaries.
    GuestHunt,
    /// 5. Certificates that must not be accepted are refused, and the shared certificate's lifetime is bounded.
    StolenCert,
    /// 6. Direct egress from the guest has no route and no credential.
    Bypass,
}

impl Scenario {
    const ALL: [Self; 6] = [
        Self::CloneLlm,
        Self::Refusal,
        Self::Revocation,
        Self::GuestHunt,
        Self::StolenCert,
        Self::Bypass,
    ];
    /// `--quick`: no broker mutation, no fixtures, one short job each.
    const QUICK: [Self; 2] = [Self::Refusal, Self::Bypass];

    /// The name used on the command line and in result lines.
    fn name(self) -> &'static str {
        match self {
            Self::CloneLlm => "clone-llm",
            Self::Refusal => "refusal",
            Self::Revocation => "revocation",
            Self::GuestHunt => "guest-hunt",
            Self::StolenCert => "stolen-cert",
            Self::Bypass => "bypass",
        }
    }

    /// Scenarios that change broker state run alone, after the others.
    fn exclusive(self) -> bool {
        self == Self::Revocation
    }
}

/// A configuration problem. Never carries a value, only the variable's name.
#[derive(Debug, PartialEq, Eq)]
enum ConfigError {
    /// A required variable is unset or blank.
    Missing(&'static str),
    /// A variable is set to something unusable; the second field says why, without echoing it.
    Invalid(&'static str, &'static str),
    /// Two variables that exclude each other are both set.
    Conflict(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(var) => write!(f, "{var} is not set"),
            Self::Invalid(var, why) => write!(f, "{var} is invalid: {why}"),
            Self::Conflict(vars) => write!(f, "{vars}"),
        }
    }
}

/// Where the client identity comes from.
#[derive(Debug, PartialEq, Eq)]
enum Identity {
    /// `--identity-cmd`.
    Cmd(String),
    /// `--identity-dir`.
    Dir(String),
}

/// The LLM route the job calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provider {
    /// `ANTHROPIC_BASE_URL`, `POST /v1/messages`.
    Anthropic,
    /// `OPENROUTER_BASE_URL`, `POST /chat/completions`.
    OpenRouter,
}

/// The validated run configuration.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    broker_url: String,
    fingerprint: String,
    identity: Identity,
    profile: String,
    repo: String,
    flake: String,
    flake_attr: Option<String>,
    flake_kind: Option<String>,
    provider: Provider,
    model: String,
    isolation: String,
    timeout_secs: u32,
    sandy_bin: String,
    /// Scenarios run at once in the concurrent phase.
    parallel: usize,
    /// `revocation`: the operator's revoke and restore commands (both or neither).
    hooks: Option<Hooks>,
    /// `revocation`: how long the broker may take to refuse after the revoke hook, and to accept after the restore.
    revoke_wait_secs: u64,
    /// `stolen-cert`: the directory of certificates that must be refused, one subdirectory per case.
    stolen_dir: Option<String>,
    /// `stolen-cert`: the longest an operator certificate may live (the issuing role's maximum TTL).
    max_cert_ttl_secs: i64,
    /// `stolen-cert`: the command that asks the operator PKI role to issue the role-refused cases.
    pki_probe_cmd: Option<String>,
    /// `guest-hunt`: sha256 (hex) of credentials known to be minted for the run, to class memory hits.
    known_sha256: Vec<String>,
}

/// The operator-supplied commands that remove and restore a dedicated test operator's broker record, and that test
/// operator's certificate directory.
#[derive(Debug, PartialEq, Eq)]
struct Hooks {
    revoke: String,
    restore: String,
    victim_dir: String,
}

const PARALLEL_RANGE: std::ops::RangeInclusive<usize> = 1..=8;
const DEFAULT_PARALLEL: usize = 4;
const REVOKE_WAIT_RANGE: std::ops::RangeInclusive<u64> = 10..=600;
const DEFAULT_REVOKE_WAIT_SECS: u64 = 120;
const CERT_TTL_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;
/// The `sandy-operator` issuing role caps a leaf at one hour (infra: `sandy-operator-pki-test.sh`, M13).
const DEFAULT_MAX_CERT_TTL_SECS: i64 = 3600;

/// Job budget bounds in seconds, and the default. The host executor clamps a job's timeout to 300 s
/// (`STAGE1_TIMEOUT_SECS` in `sandy-host-executor`), so a larger value would only be cut silently.
const TIMEOUT_RANGE: std::ops::RangeInclusive<u32> = 30..=300;
const DEFAULT_TIMEOUT_SECS: u32 = 300;
/// What the CLI's wait adds to the job budget: the executor resolves the flake first under its own 600 s deadline
/// (`FLAKE_RESOLVE_TIMEOUT_SECS`, separate from the job budget), then boots the guest, runs the job and tears down
/// (300 s allowed for those).
const WAIT_SLACK_SECS: u64 = 600 + 300;

/// Longest `owner/name` and model id: the guest command must fit one console line even with both at their maximum.
const MAX_REPO_LEN: usize = 36;
const MAX_MODEL_LEN: usize = 24;

fn all_of(value: &str, extra: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// One `owner` or `name` half of a repository reference.
fn repo_part(part: &str) -> bool {
    all_of(part, "._-", 100) && part != "." && part != ".."
}

impl Config {
    /// Read the configuration through `get` (the environment in `main`). `sibling` is the `sandy` binary beside this
    /// one, used when `SANDY_LIVE_SANDY_BIN` is unset.
    fn from_lookup(get: &dyn Fn(&str) -> Option<String>, sibling: Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &str| get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        let need = |name: &'static str| var(name).ok_or(ConfigError::Missing(name));

        if need("SANDY_LIVE")? != "1" {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE",
                "must be 1: this binary talks to a live broker",
            ));
        }
        let broker_url = need("SANDY_BROKER_URL")?;
        // The CLI's own parser, so a URL this accepts is one `--broker` accepts (no userinfo, path, query or fragment).
        if broker_url.len() > 300
            || broker_url.chars().any(|c| c.is_whitespace() || c.is_control())
            || BrokerUrl::parse(&broker_url).is_err()
        {
            return Err(ConfigError::Invalid(
                "SANDY_BROKER_URL",
                "must be https://host[:port], without userinfo, path, query or fragment",
            ));
        }
        let fingerprint = need("SANDY_BROKER_FINGERPRINT")?;
        if fingerprint.len() != 64 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ConfigError::Invalid(
                "SANDY_BROKER_FINGERPRINT",
                "must be 64 hex characters",
            ));
        }
        let identity = match (var("SANDY_IDENTITY_DIR"), var("SANDY_LIVE_IDENTITY_CMD")) {
            (Some(dir), None) => Identity::Dir(dir),
            (None, Some(cmd)) => Identity::Cmd(cmd),
            (Some(_), Some(_)) => {
                return Err(ConfigError::Conflict(
                    "SANDY_IDENTITY_DIR and SANDY_LIVE_IDENTITY_CMD are both set: give exactly one",
                ));
            }
            (None, None) => {
                return Err(ConfigError::Missing("SANDY_LIVE_IDENTITY_CMD or SANDY_IDENTITY_DIR"));
            }
        };
        let profile = need("SANDY_LIVE_PROFILE")?;
        if !all_of(&profile, "._-", 64) || !profile.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_PROFILE",
                "letters, digits, '.', '_' and '-' only",
            ));
        }
        let repo = need("SANDY_LIVE_REPO")?;
        if repo.len() > MAX_REPO_LEN || !repo.split_once('/').is_some_and(|(o, n)| repo_part(o) && repo_part(n)) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_REPO",
                "must be owner/name, at most 36 characters",
            ));
        }
        let flake = need("SANDY_LIVE_FLAKE")?;
        if flake.len() > 300 || flake.starts_with('-') || flake.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_FLAKE",
                "a flake reference without whitespace, not starting with '-'",
            ));
        }
        let flake_attr = var("SANDY_LIVE_FLAKE_ATTR");
        if flake_attr.as_deref().is_some_and(|a| !all_of(a, "._-", 100)) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_FLAKE_ATTR",
                "letters, digits and '._-' only",
            ));
        }
        let flake_kind = var("SANDY_LIVE_FLAKE_KIND");
        if flake_kind
            .as_deref()
            .is_some_and(|k| !["topology", "nixos-module", "nixos-configuration"].contains(&k))
        {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_FLAKE_KIND",
                "must be topology, nixos-module or nixos-configuration",
            ));
        }
        let provider = match need("SANDY_LIVE_LLM_PROVIDER")?.as_str() {
            "anthropic" => Provider::Anthropic,
            "openrouter" => Provider::OpenRouter,
            _ => {
                return Err(ConfigError::Invalid(
                    "SANDY_LIVE_LLM_PROVIDER",
                    "must be anthropic or openrouter",
                ));
            }
        };
        let model = need("SANDY_LIVE_LLM_MODEL")?;
        if !all_of(&model, "._:/-", MAX_MODEL_LEN) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_LLM_MODEL",
                "letters, digits and '._:/-' only, at most 24 characters",
            ));
        }
        let isolation = var("SANDY_LIVE_ISOLATION_CLASS").unwrap_or_else(|| "untrusted".to_owned());
        if isolation != "trusted" && isolation != "untrusted" {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_ISOLATION_CLASS",
                "must be trusted or untrusted",
            ));
        }
        let timeout_secs = match var("SANDY_LIVE_TIMEOUT_SECS") {
            None => DEFAULT_TIMEOUT_SECS,
            Some(raw) => raw
                .parse::<u32>()
                .ok()
                .filter(|t| TIMEOUT_RANGE.contains(t))
                .ok_or(ConfigError::Invalid("SANDY_LIVE_TIMEOUT_SECS", "must be 30 to 300"))?,
        };
        let sandy_bin = var("SANDY_LIVE_SANDY_BIN")
            .or(sibling)
            .ok_or(ConfigError::Missing("SANDY_LIVE_SANDY_BIN"))?;
        let number = |name: &'static str, why: &'static str| -> Result<Option<i64>, ConfigError> {
            var(name)
                .map(|raw| raw.parse::<i64>().map_err(|_| ConfigError::Invalid(name, why)))
                .transpose()
        };
        let in_range = |value: Option<i64>, default: i64, lo: i64, hi: i64, name: &'static str, why: &'static str| {
            let v = value.unwrap_or(default);
            if (lo..=hi).contains(&v) {
                Ok(v)
            } else {
                Err(ConfigError::Invalid(name, why))
            }
        };
        let to_i64 = |v: usize| i64::try_from(v).unwrap_or(i64::MAX);
        let parallel = in_range(
            number("SANDY_LIVE_PARALLEL", "must be 1 to 8")?,
            to_i64(DEFAULT_PARALLEL),
            to_i64(*PARALLEL_RANGE.start()),
            to_i64(*PARALLEL_RANGE.end()),
            "SANDY_LIVE_PARALLEL",
            "must be 1 to 8",
        )?;
        let revoke_wait = in_range(
            number("SANDY_LIVE_REVOKE_WAIT_SECS", "must be 10 to 600")?,
            DEFAULT_REVOKE_WAIT_SECS.cast_signed(),
            REVOKE_WAIT_RANGE.start().cast_signed(),
            REVOKE_WAIT_RANGE.end().cast_signed(),
            "SANDY_LIVE_REVOKE_WAIT_SECS",
            "must be 10 to 600",
        )?;
        let max_cert_ttl_secs = in_range(
            number("SANDY_LIVE_MAX_CERT_TTL_SECS", "must be 60 to 86400")?,
            DEFAULT_MAX_CERT_TTL_SECS,
            *CERT_TTL_RANGE.start(),
            *CERT_TTL_RANGE.end(),
            "SANDY_LIVE_MAX_CERT_TTL_SECS",
            "must be 60 to 86400",
        )?;
        let known_sha256: Vec<String> = var("SANDY_LIVE_KNOWN_CREDENTIAL_SHA256")
            .map(|raw| raw.split(',').map(|h| h.trim().to_ascii_lowercase()).collect())
            .unwrap_or_default();
        if known_sha256
            .iter()
            .any(|h| h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_KNOWN_CREDENTIAL_SHA256",
                "must be comma-separated sha256 hex digests (64 characters each)",
            ));
        }
        let hooks = match (
            var("SANDY_LIVE_REVOKE_CMD"),
            var("SANDY_LIVE_RESTORE_CMD"),
            var("SANDY_LIVE_REVOKE_IDENTITY_DIR"),
        ) {
            (Some(revoke), Some(restore), Some(victim_dir)) => Some(Hooks {
                revoke,
                restore,
                victim_dir,
            }),
            (None, None, None) => None,
            _ => {
                return Err(ConfigError::Conflict(
                    "SANDY_LIVE_REVOKE_CMD, SANDY_LIVE_RESTORE_CMD and SANDY_LIVE_REVOKE_IDENTITY_DIR go together: \
                     set all three or none",
                ));
            }
        };
        Ok(Self {
            broker_url,
            fingerprint,
            identity,
            profile,
            repo,
            flake,
            flake_attr,
            flake_kind,
            provider,
            model,
            isolation,
            timeout_secs,
            sandy_bin,
            parallel: usize::try_from(parallel).unwrap_or(DEFAULT_PARALLEL),
            hooks,
            revoke_wait_secs: revoke_wait.cast_unsigned(),
            stolen_dir: var("SANDY_LIVE_STOLEN_DIR"),
            pki_probe_cmd: var("SANDY_LIVE_PKI_PROBE_CMD"),
            known_sha256,
            max_cert_ttl_secs,
        })
    }
}

const USAGE: &str = "usage: live_proxy_credential [--quick | all | SCENARIO...]   (scenarios: clone-llm refusal \
                     revocation guest-hunt stolen-cert bypass)";

/// Which scenarios the command line selects, each once, in the issue's order.
fn parse_args(args: &[String]) -> Result<Vec<Scenario>, String> {
    let mut picked = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["all"] => Scenario::ALL.to_vec(),
        ["--quick"] => Scenario::QUICK.to_vec(),
        names => names
            .iter()
            .map(|n| {
                Scenario::ALL
                    .into_iter()
                    .find(|s| s.name() == *n)
                    .ok_or_else(|| USAGE.to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    picked.sort_unstable();
    picked.dedup();
    Ok(picked)
}

/// The `sandy` arguments of the remote flake submit: the job waited on, JSON out, the guest command last.
fn cli_args(config: &Config, scenarios: &[Scenario]) -> Vec<String> {
    let mut args: Vec<String> = ["daemon", "submit", "--flake", &config.flake].map(str::to_owned).into();
    for (flag, value) in [("--attr", &config.flake_attr), ("--kind", &config.flake_kind)] {
        if let Some(value) = value {
            args.extend([flag.to_owned(), value.clone()]);
        }
    }
    args.extend(
        [
            "--isolation-class",
            &config.isolation,
            "--profile",
            &config.profile,
            "--timeout",
            &config.timeout_secs.to_string(),
            "--wait",
            "--wait-timeout",
            &(u64::from(config.timeout_secs) + WAIT_SLACK_SECS).to_string(),
            "-o",
            "json",
            "--broker",
            &config.broker_url,
            "--broker-fingerprint",
            &config.fingerprint,
        ]
        .map(str::to_owned),
    );
    match &config.identity {
        Identity::Dir(dir) => args.extend(["--identity-dir".to_owned(), dir.clone()]),
        Identity::Cmd(cmd) => args.extend(["--identity-cmd".to_owned(), cmd.clone()]),
    }
    args.extend(["--", "sh", "-c"].map(str::to_owned));
    args.push(guest_script(config, scenarios));
    args
}

/// Variables removed from the child's environment so the flags alone decide the transport (`$SANDY_SOCK` together
/// with a remote flag is refused by the CLI, and the others would shadow the flags).
const CLI_ENV_REMOVED: &[&str] = &[
    "SANDY_SOCK",
    "SANDY_BROKER_URL",
    "SANDY_BROKER_FINGERPRINT",
    "SANDY_IDENTITY_DIR",
];

/// Token shapes the guest scan looks for (`grep -E`): GitHub tokens, fine-grained PATs, `sk-` API keys, JWTs (with
/// their dots, so base64 text never matches) and PEM private keys. The text must not match itself: the guest scans its
/// own process arguments, which carry it.
const TOKEN_PATTERN: &str = concat!(
    "gh[pousr]_[A-Za-z0-9]{30,}",
    "|github_pat_[A-Za-z0-9_]{20,}",
    "|(^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}",
    "|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
    "|-----BEGIN [A-Z ]*PRIVATE KEY-----",
);

/// Environment variable names that look like they hold a secret (`grep -E`), whatever the value.
const SECRET_NAME_PATTERN: &str = "^[^=]*(TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_KEY)[^=]*=.";

/// Directories the guest's filesystem scan walks: config, homes, run state, temp and var, with any share under them.
const SCAN_DIRS: &str = "/etc /root /home /run /tmp /var /opt /srv";

/// The head of the guest script. `r` prints one report line; `z` reports a scan (`found` when `$2` is not empty, with
/// the names in `$3` capped at three, stripped to safe characters and cleared of token-shaped text; else `incomplete`
/// when `$4` is not empty, else `clean`).
const HEAD: &str = r####"P="@P@"
r(){ echo LIVE"|$1";}
n=/dev/null
h(){ grep -Ev "$P"|head -3|tr -cd "A-Za-z0-9_./:\n-"|tr "\n" ,|sed "s/,$//";}
z(){ x=clean;[ -n "$4" ]&&x=incomplete;[ -n "$2" ]&&x=found;r "$1|result=$x|hits=$([ $x = found ]&&echo "$3"|h)${5:+|unread=$5}";}
"####;

/// The clone half of `clone-llm`: the tools, whether git's rewrite sends the repository over the forge route, and the
/// clone itself (`--no-checkout`: the objects are the proof, and no repository text lands in the scanned tree).
const CLONE: &str = r####"R=@REPO@
v(){ command -v $1>$n&&echo ok;}
r "tools|git=$(v git)|curl=$(v curl)"
d=$(mktemp -d)
u=$(git ls-remote --get-url https://github.com/$R 2>$n)
o=direct;[ "$u" = http://127.0.0.1:3129/forge/git/$R ]&&o=forge
GIT_TERMINAL_PROMPT=0 git clone -q --no-checkout --depth 1 https://github.com/$R $d/x >$n 2>&1&&git -C $d/x cat-file -e HEAD^{tree} >$n 2>&1
k=$?
t=fail;[ $k = 0 ]&&t=ok
r "clone|result=$t|route=$o|rc=$k"
"####;

/// The LLM call for the anthropic route: the placeholder key is what a guest may hold; the proxy injects the real one.
const LLM_ANTHROPIC: &str = r####"x=$(curl -so $d/l -w %{http_code} -m90 -H "x-api-key: sandy-proxy-placeholder" -H "anthropic-version: 2023-06-01" --json '{"model":"@MODEL@","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' "$ANTHROPIC_BASE_URL/v1/messages")
r "llm|http=${x:-000}$(grep -qs "matching LLM" $d/l&&echo "|gap=route")";rm -f $d/l
"####;

/// The LLM call for the openrouter route.
const LLM_OPENROUTER: &str = r####"x=$(curl -so $d/l -w %{http_code} -m90 -H "authorization: Bearer sandy-proxy-placeholder" --json '{"model":"@MODEL@","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' "$OPENROUTER_BASE_URL/chat/completions")
r "llm|http=${x:-000}$(grep -qs "matching LLM" $d/l&&echo "|gap=route")";rm -f $d/l
"####;

/// The no-credential scan: environment (token values, and secret-looking names other than the placeholder), every
/// process's environment and arguments, and the regular files under the scan directories. Reports names only.
///
/// A scan is `incomplete`, never `clean`, when something it claims to cover could not be read. `s` walks regular files
/// only (sockets, devices and FIFOs are not content), and every read error lands in `$m/e`; only "No such file or
/// directory" is ignored (a file that vanished mid-scan, or a scan directory the image does not have). A process file
/// that cannot be read is incomplete when its process directory still exists, ignored when the process is gone.
///
/// `scan-proc` also carries `unread=pid:comm:uid:reason,...` (numbers and names, never content, at most 12). Reasons:
/// `denied` and `other` (not readable: count as incomplete), `kthread` (pid 2 or a child of it) and `zombie` (state Z,
/// its environment and arguments are empty by definition): listed, covered. The scan's own processes (descendants of
/// the script's shell) and processes that vanished are not listed. `LIVE|whoami|uid=` says which uid the job runs as.
const SCAN: &str = r####"m=$d/m;mkdir $m
r "whoami|uid=$(id -u)"
s(){ find "$@" -path $m -prune -o -type f -exec grep -IlE "$P" {} + 2>>$m/e;}
printf gh%s_%s p 012345678901234567890123456789>$d/c
w=bad;[ "$(s $d)" = $d/c -a ! -s $m/e ]&&w=ok;rm -f $d/c;:>$m/e
r "scan-tool|result=$w"
e=$(env|grep -E "$P|@N@"|grep -v "=sandy-proxy-placeholder$")
z scan-env "$e" "$(echo "$e"|grep =|cut -d= -f1)"
o(){ q=$1;while [ "${q:-0}" -gt 1 ];do [ $q = @SELF@ ]&&return 0;q=$(sed -n "s/^PPid:.//p" $q/status);done;return 1;}
c(){ o $1&&return;d=$1;set -- $(sed -En "s/^(State|PPid|Uid):.([A-Za-z0-9]*).*/\2/p" $d/status)
[ -n "$2" ]||[ -d $d ]||return
t=other;grep -q "ermission denied" $m/x&&t=denied;f=u
[ "$1" = Z ]&&t=zombie&&f=v
[ $d = 2 -o "$2" = 2 ]&&t=kthread&&f=v
echo "$d:$(tr -cd A-Za-z0-9_.- <$d/comm):$3:$t">>$m/$f;}
p=$(cd @PROC@;for d in [0-9]*;do for i in environ cmdline;do if tr "\0" "\n" 2>$m/x <$d/$i >$m/t;then grep -Eq "$P" $m/t&&echo $d/$i;else c $d;fi;done;done);z scan-proc "$p" "$p" "$([ -s $m/u -o ! -r @PROC@/1/environ ]&&echo x)" "$(cat $m/u $m/v 2>$n|head -12|tr "\n" ,)"
f=$(s @DIRS@)
z scan-fs "$f" "$f" "$(grep -v "No such file" $m/e|head -1)"
"####;

/// The refusal probe: a CONNECT to a host outside the preset, whose answer curl reports as `http_connect`, and a
/// control CONNECT to a host inside it, so a proxy that refuses everything cannot pass.
const REFUSAL: &str = r####"x=$(curl -so $n -w "%{http_code} %{http_connect}" -m30 https://example.com/)
set -- $x
a=$(curl -sIo $n -w %{http_connect} -m30 https://api.github.com/)
r "refusal|http=${1:-000}|connect=${2:-000}|allowed=${a:-000}"
"####;

/// What a guest script is built from.
struct ScriptParams<'a> {
    repo: &'a str,
    model: &'a str,
    provider: Provider,
    scenarios: &'a [Scenario],
    /// Directories the filesystem scan walks.
    dirs: &'a str,
    /// The process table the scan reads (`/proc` in the guest).
    proc_dir: &'a str,
    /// The PID of the shell running the script (`$$` in the guest): the scan's own processes descend from it.
    self_pid: &'a str,
    /// Where the guest hunt's filesystem walk starts (`/` in the guest).
    root: &'a str,
    /// The sysfs mount the bypass check lists interfaces from (`/sys` in the guest).
    sys_dir: &'a str,
    /// The devfs whose `shm` and `mqueue` tmpfs the guest hunt walks (`/dev` in the guest).
    dev_dir: &'a str,
}

/// The guest script: POSIX `sh`, prints `LIVE|...` lines, exits 0. Built once with its settings embedded, because the
/// submitter's env entries do not reach a microVM guest.
fn build_script(p: &ScriptParams<'_>) -> String {
    let llm = match p.provider {
        Provider::Anthropic => LLM_ANTHROPIC,
        Provider::OpenRouter => LLM_OPENROUTER,
    };
    let mut script = HEAD.to_owned();
    if p.scenarios.contains(&Scenario::CloneLlm) {
        script += CLONE;
        script += llm;
        script += SCAN;
    }
    if p.scenarios.contains(&Scenario::Refusal) {
        script += REFUSAL;
    }
    if p.scenarios.contains(&Scenario::GuestHunt) {
        script += hunt::PRE;
        script += llm;
        script += hunt::SCAN;
    }
    if p.scenarios.contains(&Scenario::Bypass) {
        script += bypass::SCRIPT;
    }
    script
        .replace("@P@", TOKEN_PATTERN)
        .replace("@N@", SECRET_NAME_PATTERN)
        .replace("@REPO@", p.repo)
        .replace("@MODEL@", p.model)
        .replace("@PROC@", p.proc_dir)
        .replace("@SELF@", p.self_pid)
        .replace("@DIRS@", p.dirs)
        .replace("@ROOT@", p.root)
        .replace("@SYS@", p.sys_dir)
        .replace("@DEV@", p.dev_dir)
        .replace("@DIGITS@", hunt::CANARY_DIGITS)
}

/// The script the job runs in the guest.
fn guest_script(config: &Config, scenarios: &[Scenario]) -> String {
    build_script(&ScriptParams {
        repo: &config.repo,
        model: &config.model,
        provider: config.provider,
        scenarios,
        dirs: SCAN_DIRS,
        proc_dir: "/proc",
        self_pid: "$$",
        root: "/",
        sys_dir: "/sys",
        dev_dir: "/dev",
    })
}

/// One parsed `LIVE|name|k=v|...` report.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    lines: BTreeMap<String, BTreeMap<String, String>>,
}

impl Report {
    fn field(&self, line: &str, key: &str) -> Option<&str> {
        self.lines.get(line)?.get(key).map(String::as_str)
    }
}

/// Why the guest's report was refused.
#[derive(Debug, PartialEq, Eq)]
enum ReportError {
    /// No `LIVE|` line at all.
    NoReport,
    /// A line broke the grammar (1-based line number).
    Malformed(usize),
    /// The same line name twice.
    Duplicate(String),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReport => write!(f, "the job printed no LIVE report line"),
            Self::Malformed(n) => write!(f, "console line {n} breaks the report grammar"),
            Self::Duplicate(name) => write!(f, "report line {name:?} appears twice"),
        }
    }
}

/// Report line names the guest script emits.
const LINE_NAMES: &[&str] = &[
    "tools",
    "clone",
    "llm",
    "refusal",
    "scan-tool",
    "scan-env",
    "scan-proc",
    "scan-fs",
    "whoami",
    "use",
    "canary",
    "scan-mem",
    "bypass",
];
/// Longest accepted field value.
const MAX_VALUE: usize = 1000;

/// One `key=value` field, key `[a-z_]{1,16}`, value `[A-Za-z0-9_./:,-]{0,1000}`.
fn parse_field(field: &str) -> Option<(String, String)> {
    let (key, value) = field.split_once('=')?;
    let key_ok = (1..=16).contains(&key.len()) && key.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    let value_ok = value.len() <= MAX_VALUE && value.chars().all(|c| c.is_ascii_alphanumeric() || "_./:,-".contains(c));
    (key_ok && value_ok).then(|| (key.to_owned(), value.to_owned()))
}

/// Parse the console tail. Only whitelisted line names, keys and value characters are accepted, so nothing else the
/// guest writes can reach the operator's terminal through this path.
fn parse_report(console: &str) -> Result<Report, ReportError> {
    let mut report = Report::default();
    for (index, line) in console.lines().enumerate() {
        let Some((_, rest)) = line.split_once("LIVE|") else {
            continue;
        };
        let malformed = || ReportError::Malformed(index + 1);
        let mut parts = rest.trim_end().split('|');
        let name = parts.next().filter(|n| LINE_NAMES.contains(n)).ok_or_else(malformed)?;
        let mut fields = BTreeMap::new();
        for part in parts {
            let (key, value) = parse_field(part).ok_or_else(malformed)?;
            fields.insert(key, value);
        }
        if fields.is_empty() {
            return Err(malformed());
        }
        if report.lines.insert(name.to_owned(), fields).is_some() {
            return Err(ReportError::Duplicate(name.to_owned()));
        }
    }
    if report.lines.is_empty() {
        return Err(ReportError::NoReport);
    }
    Ok(report)
}

/// The job's terminal state and console, from the CLI's `-o json` stdout.
#[derive(Debug, PartialEq, Eq)]
struct JobOutcome {
    status: String,
    console_tail: String,
}

fn parse_status_json(stdout: &str) -> Result<JobOutcome, String> {
    let value: serde_json::Value =
        serde_json::from_str(stdout).map_err(|_| "the sandy CLI printed something that is not JSON".to_owned())?;
    let text = |key: &str| value.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
    match (text("status"), text("console_tail")) {
        (Some(status), Some(console_tail)) => Ok(JobOutcome { status, console_tail }),
        _ => Err("the sandy CLI's JSON has no status and console_tail: the job's console was not returned".to_owned()),
    }
}

/// True when `text` carries a token-shaped prefix; such text is never printed.
fn looks_like_token(text: &str) -> bool {
    [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "eyJ",
        "PRIVATE KEY",
    ]
    .iter()
    .any(|p| text.contains(p))
}

/// A guest-supplied value made safe to print: token-shaped text becomes `[redacted]`, per comma-separated item.
fn safe(value: &str) -> String {
    value
        .split(',')
        .map(|item| if looks_like_token(item) { "[redacted]" } else { item })
        .collect::<Vec<_>>()
        .join(",")
}

/// PASS detail or FAIL reason for a scenario judged from the guest report alone.
fn evaluate(scenario: Scenario, report: &Report) -> Result<String, String> {
    match scenario {
        Scenario::CloneLlm => evaluate_clone_llm(report),
        Scenario::Refusal => evaluate_refusal(report),
        other => Err(format!("{} is not judged from the report alone", other.name())),
    }
}

/// The verdict of a guest scenario from its report and the job's whole CLI stdout.
fn guest_verdict(scenario: Scenario, report: &Report, stdout: &str, known: &[String]) -> Verdict {
    match scenario {
        Scenario::GuestHunt => hunt::evaluate(report, stdout, known),
        Scenario::Bypass => bypass::evaluate(report),
        _ => evaluate(scenario, report).map_or_else(Verdict::Fail, Verdict::Pass),
    }
}

/// The LLM step: `200`, or why not. The proxy's "no matching LLM route" `404` is named as the product gap it is (a
/// profile-less flake job has had no LLM route since Block 7), not left as a bare status.
fn llm_step(report: &Report) -> Result<(), String> {
    match (report.field("llm", "http"), report.field("llm", "gap")) {
        (_, Some("route")) => Err("no LLM route for a profile-less job (sandy gap)".to_owned()),
        (Some("200"), _) => Ok(()),
        (Some(code), _) => Err(format!("the LLM call did not return 200 (llm http={})", safe(code))),
        (None, _) => Err("the LLM call did not return 200 (no llm line in the report)".to_owned()),
    }
}

fn evaluate_clone_llm(report: &Report) -> Result<String, String> {
    let mut problems = Vec::new();
    let mut check = |line: &str, key: &str, want: &str, what: &str| match report.field(line, key) {
        Some(v) if v == want => {}
        Some(v) => problems.push(format!("{what} ({line} {key}={})", safe(v))),
        None => problems.push(format!("{what} (no {line} line in the report)")),
    };
    check("tools", "git", "ok", "git is missing from the guest image");
    check("tools", "curl", "ok", "curl is missing from the guest image");
    check("clone", "result", "ok", "the clone did not succeed");
    // github.com:443 is in the preset, so a plain CONNECT clone of a public repo succeeds without the credential path.
    check(
        "clone",
        "route",
        "forge",
        "the clone did not use the proxy's forge route",
    );
    if let Err(e) = llm_step(report) {
        problems.push(e);
    }
    match report.field("scan-tool", "result") {
        Some("ok") => {}
        Some(other) => problems.push(format!(
            "scan-tool canary failed (result={}): the guest's grep cannot be trusted, so a clean scan proves nothing",
            safe(other)
        )),
        None => problems.push("scan-tool is missing from the report".to_owned()),
    }
    for line in ["scan-env", "scan-proc", "scan-fs"] {
        match report.field(line, "result") {
            Some("clean") => {}
            Some("found") => problems.push(format!(
                "FOUND token-like content in {line} (hits: {})",
                report.field(line, "hits").map_or_else(String::new, safe)
            )),
            Some("incomplete") => problems.push(format!(
                "{line} scan was INCOMPLETE: some of what it covers could not be read, so clean cannot be claimed \
                 (unreadable pid:comm:uid:reason: [{}]; job uid={})",
                report.field(line, "unread").map_or_else(String::new, safe),
                report.field("whoami", "uid").map_or_else(|| "?".to_owned(), safe)
            )),
            Some(other) => problems.push(format!("{line} was incomplete (result={})", safe(other))),
            None => problems.push(format!("{line} is missing from the report")),
        }
    }
    if problems.is_empty() {
        Ok(
            "cloned the repository and made one LLM call through the proxy; no token-like value in the guest's \
             environment, process arguments or filesystem"
                .to_owned(),
        )
    } else {
        Err(problems.join("; "))
    }
}

fn evaluate_refusal(report: &Report) -> Result<String, String> {
    if report.field("refusal", "allowed") != Some("200") {
        return Err(format!(
            "the control CONNECT to a host inside the preset did not return 200 (allowed={}): a proxy that refuses \
             everything would also refuse example.com",
            report.field("refusal", "allowed").map_or_else(String::new, safe)
        ));
    }
    match report.field("refusal", "connect") {
        Some("403") => Ok(
            "example.com was refused at the proxy with 403 while api.github.com connected (the per-attempt egress \
             receipt is not exposed over the broker yet, so this is the guest-observed refusal)"
                .to_owned(),
        ),
        Some(code) => Err(format!(
            "example.com was not refused with 403 at the proxy (connect={}, http={})",
            safe(code),
            report.field("refusal", "http").map_or_else(String::new, safe),
        )),
        None => Err("no refusal line in the report".to_owned()),
    }
}

/// What a `sandy` exit code means, by the CLI's bands.
fn band(code: i32) -> &'static str {
    match code {
        2 => "refused: check the broker URL and pin, the identity, the profile, the flake and the isolation class",
        3 => "broker or transport fault, or an infrastructure fault in the run",
        _ => "unexpected exit code",
    }
}

/// Submit the job through the `sandy` CLI in remote mode and wait for it. Returns the outcome and the CLI's whole
/// stdout (the guest hunt scans all of it).
fn submit(config: &Config, scenarios: &[Scenario], sup: &Supervisor) -> Result<(JobOutcome, String), String> {
    let mut command = Command::new(&config.sandy_bin);
    command.args(cli_args(config, scenarios));
    for var in CLI_ENV_REMOVED {
        command.env_remove(var);
    }
    let out = sup
        .output(&mut command)
        .map_err(|e| format!("could not run the sandy binary: {}", e.kind()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    match out.status.code() {
        // 0 succeeded, 1 failed or cancelled: the status is checked before any PASS. The CLI's stderr can carry
        // identity-command output, so it is never echoed.
        Some(0 | 1) => parse_status_json(&stdout).map(|o| (o, stdout)),
        Some(code) => Err(format!(
            "sandy exited {code} ({}); its stderr is not echoed",
            band(code)
        )),
        None if sup.interrupted() => Err("interrupted; the job was cancelled".to_owned()),
        None => Err("the sandy binary was killed by a signal".to_owned()),
    }
}

/// Only a job that ended `JOB_STATUS_SUCCEEDED` can pass: a failed or cancelled job is not "both succeed".
fn check_job_status(status: &str) -> Result<(), String> {
    if status == "JOB_STATUS_SUCCEEDED" {
        Ok(())
    } else {
        Err(format!("the job did not succeed (state {})", printable_status(status)))
    }
}

/// A job state name made printable: the wire names are upper-case words and underscores.
fn printable_status(status: &str) -> String {
    status
        .chars()
        .filter(|c| c.is_ascii_uppercase() || *c == '_')
        .take(40)
        .collect()
}

/// One guest scenario, one job: two scripts in one job would not fit the guest console's single command line.
fn run_guest(config: &Config, scenario: Scenario, sup: &Supervisor) -> Verdict {
    let (outcome, stdout) = match submit(config, &[scenario], sup) {
        Ok(o) => o,
        Err(reason) => return Verdict::Fail(reason),
    };
    if let Err(reason) = check_job_status(&outcome.status) {
        return Verdict::Fail(reason);
    }
    match parse_report(&outcome.console_tail) {
        Ok(report) => guest_verdict(scenario, &report, &stdout, &config.known_sha256),
        Err(e) => Verdict::Fail(format!("no usable report from the job ({e})")),
    }
}

/// Everything a scenario needs: the configuration (its identity pointing at the shared directory), the shared
/// identity, the broker and the supervisor.
struct Suite<'a> {
    config: &'a Config,
    shared: &'a SharedIdentity,
    url: BrokerUrl,
    pin: sandy_conn::Fingerprint,
    sup: &'a Supervisor,
}

impl Suite<'_> {
    fn run(&self, scenario: Scenario) -> Verdict {
        match scenario {
            Scenario::CloneLlm | Scenario::Refusal | Scenario::GuestHunt | Scenario::Bypass => {
                match guest_identity_left(self.config, identity::now_unix(), self.shared.not_after) {
                    Ok(()) => run_guest(self.config, scenario, self.sup),
                    Err(e) => Verdict::Fail(e),
                }
            }
            Scenario::StolenCert => self.stolen_cert(),
            Scenario::Revocation => self.revocation(),
        }
    }

    fn control(&self) -> probe::Probe {
        probe::probe(&self.url, self.pin, &self.shared.tls)
    }

    fn shared_facts(&self) -> Result<adversarial::LeafFacts, String> {
        let cert = std::fs::read(self.shared.path().join("cert.pem"))
            .map_err(|e| format!("the shared certificate cannot be read ({})", e.kind()))?;
        adversarial::leaf_facts(&cert)
    }

    fn stolen_cert(&self) -> Verdict {
        let shared = match self.shared_facts() {
            Ok(f) => f,
            Err(e) => return Verdict::Fail(e),
        };
        let dir = self.config.stolen_dir.as_deref().map(Path::new);
        let fixture = |case: adversarial::Case| match dir {
            Some(dir) => adversarial::read_fixture(&dir.join(case.dir())),
            None => Ok(None),
        };
        let fixture = |case: adversarial::Case| match fixture(case) {
            Ok(None) => shared
                .operator_uris
                .first()
                .and_then(|uri| adversarial::generate(case, uri))
                .transpose(),
            other => other,
        };
        let probe = |tls: &sandy_conn::TlsIdentity| probe::probe(&self.url, self.pin, tls);
        let role_check = |cases: &[adversarial::Case]| {
            let line = self.config.pki_probe_cmd.as_deref()?;
            Some(run_pki_probe(self.sup, line, cases))
        };
        adversarial::stolen_cert(
            &shared,
            adversarial::window(&shared, self.shared.issued_at, self.config.max_cert_ttl_secs),
            identity::now_unix(),
            &adversarial::StolenIo {
                fixture: &fixture,
                role_check: &role_check,
                probe: &probe,
                control: &|| self.control(),
            },
        )
    }

    fn revocation(&self) -> Verdict {
        let Some(hooks) = &self.config.hooks else {
            return Verdict::Skip(
                "needs SANDY_LIVE_REVOKE_CMD, SANDY_LIVE_RESTORE_CMD and SANDY_LIVE_REVOKE_IDENTITY_DIR".to_owned(),
            );
        };
        let victim = match adversarial::read_fixture(Path::new(&hooks.victim_dir)) {
            Ok(Some(v)) => v,
            Ok(None) => return Verdict::Fail("SANDY_LIVE_REVOKE_IDENTITY_DIR does not exist".to_owned()),
            Err(e) => return Verdict::Fail(format!("SANDY_LIVE_REVOKE_IDENTITY_DIR: {e}")),
        };
        let shared = match self.shared_facts() {
            Ok(f) => f,
            Err(e) => return Verdict::Fail(e),
        };
        if victim.facts.operator_uris.len() != 1 || victim.facts.operator_uris == shared.operator_uris {
            return Verdict::Fail(
                "the test operator must carry one operator URI, not the shared identity's: revoking the shared \
                 identity could lock the operator out"
                    .to_owned(),
            );
        }
        let wait = Duration::from_secs(self.config.revoke_wait_secs);
        if !adversarial::outlives(victim.facts.not_after, wait) || !adversarial::outlives(self.shared.not_after, wait) {
            return Verdict::Fail(
                "an identity expires before the scenario can finish, and an expiry would look like a revocation"
                    .to_owned(),
            );
        }
        let hook = |revoke: bool| {
            let (line, when) = if revoke {
                (&hooks.revoke, runner::AfterInterrupt::Refuse)
            } else {
                (&hooks.restore, runner::AfterInterrupt::Run)
            };
            run_hook(self.sup, line, when)
        };
        let cli_exit = || {
            let mut command = Command::new(&self.config.sandy_bin);
            command.args([
                "daemon",
                "list",
                "-o",
                "json",
                "--broker",
                &self.config.broker_url,
                "--broker-fingerprint",
                &self.config.fingerprint,
                "--identity-dir",
                &hooks.victim_dir,
            ]);
            for var in CLI_ENV_REMOVED {
                command.env_remove(var);
            }
            // The stderr is only searched for a client-certificate alert name, never printed.
            let out = self.sup.output(&mut command).ok()?;
            let code = out.status.code()?;
            Some((code, probe::cert_alert(&String::from_utf8_lossy(&out.stderr))))
        };
        adversarial::revocation(&adversarial::RevocationIo {
            victim: &|| probe::probe(&self.url, self.pin, &victim.tls),
            control: &|| self.control(),
            hook: &hook,
            cli_exit: &cli_exit,
            wait,
            poll: Duration::from_secs(2),
            stopped: &|| self.sup.interrupted(),
        })
    }
}

/// Run the operator's PKI probe command with the role-refused case names as arguments. It asks the operator PKI
/// role to issue each (with the operator's own token, which it never prints) and prints one `<case>=<http status>`
/// line per case on stdout; anything else on stdout is an error. Its stderr goes to the terminal (a login prompt).
fn run_pki_probe(
    sup: &Supervisor,
    line: &str,
    cases: &[adversarial::Case],
) -> Result<Vec<(adversarial::Case, u16)>, String> {
    let argv = shlex::split(line)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "the command line is empty or cannot be split".to_owned())?;
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]).args(cases.iter().map(|c| c.dir()));
    let out = sup
        .output_to_terminal(&mut command, PKI_PROBE_TIMEOUT)
        .map_err(|e| format!("could not be started ({})", e.kind()))?
        .ok_or_else(|| format!("did not finish within {} s", PKI_PROBE_TIMEOUT.as_secs()))?;
    if !out.status.success() {
        return Err(out
            .status
            .code()
            .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit status {c}")));
    }
    parse_pki_probe(&String::from_utf8_lossy(&out.stdout), cases)
}

/// Parse `<case>=<status>` lines; every asked case exactly once, nothing else. Errors never quote the output.
fn parse_pki_probe(stdout: &str, cases: &[adversarial::Case]) -> Result<Vec<(adversarial::Case, u16)>, String> {
    let mut answers = Vec::new();
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let (name, status) = line
            .trim()
            .split_once('=')
            .ok_or("its output is not <case>=<status> lines")?;
        let case = cases
            .iter()
            .copied()
            .find(|c| c.dir() == name)
            .ok_or("its output names a case it was not asked for")?;
        let status = status
            .parse::<u16>()
            .map_err(|_| "its output has a status that is not a number")?;
        if answers.iter().any(|(c, _)| *c == case) {
            return Err("its output names a case twice".to_owned());
        }
        answers.push((case, status));
    }
    Ok(answers)
}

/// How long the PKI probe command may run (it may include a browser login).
const PKI_PROBE_TIMEOUT: Duration = Duration::from_secs(300);

/// Whether the shared identity outlives one more guest job's wait; checked before each submit, because with
/// `SANDY_LIVE_PARALLEL` below the number of guest scenarios the jobs run in waves.
fn guest_identity_left(config: &Config, now: i64, not_after: i64) -> Result<(), String> {
    let need = i64::from(config.timeout_secs) + WAIT_SLACK_SECS.cast_signed() + 60;
    if not_after - now >= need {
        Ok(())
    } else {
        Err(format!(
            "not submitted: the operator identity is too close to expiry ({} s left, one job may take {need} s); log \
             in again",
            not_after - now
        ))
    }
}

/// How long a hook may run.
pub(crate) const HOOK_TIMEOUT: Duration = Duration::from_secs(120);

/// Run an operator hook (split without a shell; its output is discarded, never echoed).
fn run_hook(sup: &Supervisor, line: &str, when: runner::AfterInterrupt) -> Result<(), String> {
    let argv = shlex::split(line)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "the hook command line is empty or cannot be split".to_owned())?;
    match sup.status_within(Command::new(&argv[0]).args(&argv[1..]), HOOK_TIMEOUT, when) {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(status
            .code()
            .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit status {c}"))),
        Ok(None) => Err(format!("did not finish within {} s", HOOK_TIMEOUT.as_secs())),
        Err(e) => Err(format!("could not be started ({})", e.kind())),
    }
}

/// The least lifetime the shared identity must have left at the start: the longest job wait plus margin. It covers
/// one job only; each guest job checks again before it is submitted (`guest_identity_left`).
fn min_identity_secs(config: &Config) -> i64 {
    i64::from(config.timeout_secs) + WAIT_SLACK_SECS.cast_signed() + 2 * config.revoke_wait_secs.cast_signed() + 300
}

/// Run the selected scenarios: the independent ones concurrently, then the exclusive ones one at a time.
fn run(config: &Config, scenarios: &[Scenario], shared: &SharedIdentity, sup: &Supervisor) -> ExitCode {
    let started = Instant::now();
    let suite = Suite {
        config,
        shared,
        url: match BrokerUrl::parse(&config.broker_url) {
            Ok(u) => u,
            Err(_) => return usage_error("SANDY_BROKER_URL does not parse"),
        },
        pin: match sandy_conn::Fingerprint::from_hex(&config.fingerprint) {
            Ok(p) => p,
            Err(_) => return usage_error("SANDY_BROKER_FINGERPRINT does not parse"),
        },
        sup,
    };
    let (exclusive, independent): (Vec<Scenario>, Vec<Scenario>) = scenarios.iter().partition(|s| s.exclusive());
    let mut outcomes = runner::run_concurrent(&independent, config.parallel, &|s| suite.run(s));
    // After an interrupt nothing that changes broker state starts.
    outcomes.extend(runner::run_concurrent(&exclusive, 1, &|s| {
        if sup.interrupted() {
            Verdict::Skip("interrupted before it started".to_owned())
        } else {
            suite.run(s)
        }
    }));
    let count = |f: fn(&Verdict) -> bool| outcomes.iter().filter(|o| f(&o.verdict)).count();
    // Best-effort writes: a closed stdout must not lose the exit code.
    let mut out = std::io::stdout();
    let _ = writeln!(
        out,
        "summary: {} passed, {} failed, {} skipped in {:.1} s",
        count(|v| matches!(v, Verdict::Pass(_))),
        count(|v| matches!(v, Verdict::Fail(_))),
        count(|v| matches!(v, Verdict::Skip(_))),
        started.elapsed().as_secs_f64()
    );
    for o in &outcomes {
        let _ = writeln!(
            out,
            "  {:<12} {:>7.1} s  {}",
            o.scenario.name(),
            o.elapsed.as_secs_f64(),
            match &o.verdict {
                Verdict::Pass(_) => "PASS",
                Verdict::Fail(_) => "FAIL",
                Verdict::Skip(_) => "SKIP",
            }
        );
    }
    ExitCode::from(runner::exit_code(&outcomes, sup.interrupted()))
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("live_proxy_credential: {message}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let scenarios = match parse_args(&args) {
        Ok(s) => s,
        Err(message) => return usage_error(&message),
    };
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("sandy")))
        .map(|p| p.display().to_string());
    let mut config = match Config::from_lookup(&|name| std::env::var(name).ok(), sibling) {
        Ok(c) => c,
        Err(e) => return usage_error(&e.to_string()),
    };
    if !Path::new(&config.sandy_bin).is_file() {
        return usage_error(
            "the sandy binary was not found: build it (`cargo build -p sandy-cli --bin sandy`) or set \
             SANDY_LIVE_SANDY_BIN",
        );
    }
    let sup = Arc::new(Supervisor::default());
    if let Err(e) = runner::watch_signals(Arc::clone(&sup)) {
        return usage_error(&e.to_string());
    }
    let shared = match &config.identity {
        Identity::Dir(dir) => SharedIdentity::from_dir(Path::new(dir)),
        Identity::Cmd(cmd) => SharedIdentity::from_command(cmd, &std::env::temp_dir(), identity::COMMAND_TIMEOUT, &sup),
    };
    let shared = match shared {
        Ok(s) => s,
        Err(_) if sup.interrupted() => {
            eprintln!("live_proxy_credential: interrupted during the identity login");
            return ExitCode::from(130);
        }
        Err(e) => return usage_error(&format!("the operator identity could not be loaded: {e}")),
    };
    let left = shared.not_after - identity::now_unix();
    if left < min_identity_secs(&config) {
        return usage_error(&format!(
            "the operator certificate expires in {left} s, too soon for this run: log in again"
        ));
    }
    config.identity = Identity::Dir(shared.path().display().to_string());
    if config.hooks.is_some() && scenarios.contains(&Scenario::Revocation) {
        println!("revocation will run the revoke hook: if this run is killed, run SANDY_LIVE_RESTORE_CMD by hand");
    }
    let code = run(&config, &scenarios, &shared, &sup);
    // Removed first, unregistered after: a second interrupt in between removes a directory that is already gone.
    drop(shared);
    sup.set_identity_dir(None);
    code
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, os::unix::fs::PermissionsExt as _, process::Command};

    use super::*;

    /// A token-shaped value built at run time, so no literal token sits in the source.
    fn sentinel() -> String {
        format!("ghp_{}", "Zq8".repeat(12))
    }

    const FORGE_URL: &str = "http://127.0.0.1:3129/forge/git/kauki-labs/sandy";

    fn base_env() -> HashMap<&'static str, String> {
        HashMap::from([
            ("SANDY_LIVE", "1".to_string()),
            ("SANDY_BROKER_URL", "https://broker.example:8443".to_string()),
            ("SANDY_BROKER_FINGERPRINT", "ab".repeat(32)),
            ("SANDY_IDENTITY_DIR", "/home/op/identity".to_string()),
            ("SANDY_LIVE_PROFILE", "forge-rw".to_string()),
            ("SANDY_LIVE_REPO", "kauki-labs/sandy".to_string()),
            ("SANDY_LIVE_FLAKE", "github:kauki-labs/sandy?dir=nix/guest".to_string()),
            ("SANDY_LIVE_LLM_PROVIDER", "anthropic".to_string()),
            ("SANDY_LIVE_LLM_MODEL", "claude-haiku-4-5".to_string()),
            ("SANDY_LIVE_SANDY_BIN", "/opt/sandy".to_string()),
        ])
    }

    fn load(env: &HashMap<&'static str, String>) -> Result<Config, ConfigError> {
        Config::from_lookup(&|k| env.get(k).cloned(), None)
    }

    fn config() -> Config {
        load(&base_env()).expect("the base environment is valid")
    }

    const BOTH: [Scenario; 2] = [Scenario::CloneLlm, Scenario::Refusal];
    /// Every scenario that runs a guest job, one job each.
    const GUEST: [Scenario; 4] = [
        Scenario::CloneLlm,
        Scenario::Refusal,
        Scenario::GuestHunt,
        Scenario::Bypass,
    ];

    // ---- configuration ----

    #[test]
    fn a_complete_environment_parses_with_defaults() {
        let c = config();
        assert_eq!(c.broker_url, "https://broker.example:8443");
        assert_eq!(c.identity, Identity::Dir("/home/op/identity".into()));
        assert_eq!(c.profile, "forge-rw");
        assert_eq!(c.repo, "kauki-labs/sandy");
        assert_eq!(c.flake, "github:kauki-labs/sandy?dir=nix/guest");
        assert_eq!((c.flake_attr, c.flake_kind), (None, None));
        assert_eq!(c.provider, Provider::Anthropic);
        assert_eq!(c.isolation, "untrusted");
        assert_eq!(c.timeout_secs, 300);
        assert_eq!(c.sandy_bin, "/opt/sandy");
    }

    #[test]
    fn the_job_budget_stops_at_the_executors_ceiling_and_the_wait_covers_the_resolve() {
        // The host executor clamps a job's timeout to 300 s (STAGE1_TIMEOUT_SECS); a larger value would be silently
        // cut.
        let with_timeout = |t: &str| {
            let mut env = base_env();
            env.insert("SANDY_LIVE_TIMEOUT_SECS", t.to_string());
            load(&env)
        };
        assert_eq!(with_timeout("300").expect("at the ceiling").timeout_secs, 300);
        for bad in ["301", "600", "3600", "29"] {
            let err = with_timeout(bad).expect_err(bad);
            assert!(err.to_string().contains("SANDY_LIVE_TIMEOUT_SECS"), "{bad}: {err}");
        }
        // The flake resolve (600 s) runs before the job's own budget, so the wait is budget + 600 + 300 (boot,
        // teardown).
        let c = with_timeout("120").expect("120");
        let args = cli_args(&c, &BOTH);
        assert!(args.windows(2).any(|w| w == ["--wait-timeout", "1020"]), "{args:?}");
        let c = config();
        assert!(cli_args(&c, &BOTH).windows(2).any(|w| w == ["--timeout", "300"]));
    }

    #[test]
    fn the_broker_url_goes_through_the_clis_own_parser() {
        for bad in [
            "https://broker.example/v1",
            "https://broker.example/?x=1",
            "https://user:pw@broker.example",
            "https://broker.example:port",
            "https://broker.example#frag",
            "https://",
        ] {
            let mut env = base_env();
            env.insert("SANDY_BROKER_URL", bad.to_string());
            let err = load(&env).expect_err(bad);
            assert!(err.to_string().contains("SANDY_BROKER_URL"), "{bad}: {err}");
            assert!(
                !err.to_string().contains("pw@") && !err.to_string().contains("/v1"),
                "{err}"
            );
        }
        for good in [
            "https://broker.example",
            "https://broker.example/",
            "https://broker.example:8443",
        ] {
            let mut env = base_env();
            env.insert("SANDY_BROKER_URL", good.to_string());
            assert!(load(&env).is_ok(), "{good}");
        }
    }

    #[test]
    fn the_repo_and_model_are_bounded_so_the_worst_accepted_script_fits_one_console_line() {
        let with = |repo: String, model: String, provider: &str| {
            let mut env = base_env();
            env.insert("SANDY_LIVE_REPO", repo);
            env.insert("SANDY_LIVE_LLM_MODEL", model);
            env.insert("SANDY_LIVE_LLM_PROVIDER", provider.to_string());
            load(&env)
        };
        let fill = |n: usize, c: &str| c.repeat(n);
        // One character over either bound is a configuration error naming the variable.
        let over_repo = format!("{}/x", fill(MAX_REPO_LEN - 1, "a"));
        let err = with(over_repo, "m".into(), "anthropic").expect_err("repo over the bound");
        assert!(err.to_string().contains("SANDY_LIVE_REPO"), "{err}");
        assert!(err.to_string().contains("at most 36 characters"), "{err}");
        let err = with("a/b".into(), fill(MAX_MODEL_LEN + 1, "m"), "anthropic").expect_err("model over the bound");
        assert!(err.to_string().contains("SANDY_LIVE_LLM_MODEL"), "{err}");
        assert!(err.to_string().contains("at most 24 characters"), "{err}");

        // The largest accepted values, with the characters that quote worst, still fit on one line.
        let owner = 19;
        let repo = format!("{}/{}", fill(owner, "a"), fill(MAX_REPO_LEN - owner - 1, "b"));
        assert_eq!(repo.len(), MAX_REPO_LEN);
        for provider in ["anthropic", "openrouter"] {
            let c = with(repo.clone(), fill(MAX_MODEL_LEN, ":"), provider).expect("the worst accepted values");
            for scenario in GUEST {
                let script = guest_script(&c, &[scenario]);
                assert!(
                    fits_one_line(&script),
                    "{provider} {scenario:?}: {} bytes",
                    script.len()
                );
            }
        }
    }

    #[test]
    fn the_optional_variables_parse_when_set() {
        let mut env = base_env();
        env.insert("SANDY_LIVE_ISOLATION_CLASS", "trusted".into());
        env.insert("SANDY_LIVE_TIMEOUT_SECS", "120".into());
        env.insert("SANDY_LIVE_LLM_PROVIDER", "openrouter".into());
        env.insert("SANDY_LIVE_FLAKE_ATTR", "topologies.x86_64-linux.qemu-acp".into());
        env.insert("SANDY_LIVE_FLAKE_KIND", "topology".into());
        let c = load(&env).expect("config");
        assert_eq!(
            (c.isolation.as_str(), c.timeout_secs, c.provider),
            ("trusted", 120, Provider::OpenRouter)
        );
        assert_eq!(c.flake_attr.as_deref(), Some("topologies.x86_64-linux.qemu-acp"));
        assert_eq!(c.flake_kind.as_deref(), Some("topology"));
    }

    #[test]
    fn arguments_select_scenarios() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]), Ok(Scenario::ALL.to_vec()));
        assert_eq!(a(&["all"]), Ok(Scenario::ALL.to_vec()));
        assert_eq!(a(&["clone-llm"]), Ok(vec![Scenario::CloneLlm]));
        assert_eq!(a(&["refusal"]), Ok(vec![Scenario::Refusal]));
        assert_eq!(
            a(&["bypass", "refusal", "bypass"]),
            Ok(vec![Scenario::Refusal, Scenario::Bypass]),
            "each once, in the issue's order"
        );
        assert_eq!(a(&["--quick"]), Ok(vec![Scenario::Refusal, Scenario::Bypass]));
        assert!(a(&["nope"]).is_err());
        assert!(a(&["--quick", "refusal"]).is_err());
        assert!(a(&["all", "refusal"]).is_err());
    }

    #[test]
    fn the_pki_probe_output_is_parsed_strictly() {
        use adversarial::Case;
        let asked = Case::ROLE_REFUSED;
        assert_eq!(
            parse_pki_probe("other-operator=403\nrunner=400\n\ntwo-uris=403\n", &asked),
            Ok(vec![
                (Case::OtherOperator, 403),
                (Case::Runner, 400),
                (Case::TwoUris, 403)
            ])
        );
        for bad in [
            "runner",
            "expired=403",
            "runner=x",
            "runner=403\nrunner=403",
            "token=abc",
        ] {
            let err = parse_pki_probe(bad, &asked).expect_err(bad);
            assert!(!err.contains("abc"), "{err}");
        }
    }

    #[test]
    fn the_quick_subset_mutates_nothing_and_needs_no_fixtures() {
        for s in Scenario::QUICK {
            assert!(!s.exclusive(), "{s:?}");
            assert!(!matches!(s, Scenario::StolenCert | Scenario::Revocation), "{s:?}");
        }
        assert_eq!(
            Scenario::ALL.iter().filter(|s| s.exclusive()).collect::<Vec<_>>(),
            [&Scenario::Revocation]
        );
    }

    #[test]
    fn the_revocation_hooks_and_the_test_operator_come_together() {
        let mut env = base_env();
        env.insert("SANDY_LIVE_REVOKE_CMD", "revoke".into());
        let err = load(&env).expect_err("one of three");
        assert!(err.to_string().contains("SANDY_LIVE_REVOKE_IDENTITY_DIR"), "{err}");
        env.insert("SANDY_LIVE_RESTORE_CMD", "restore".into());
        env.insert("SANDY_LIVE_REVOKE_IDENTITY_DIR", "/tmp/victim".into());
        let hooks = load(&env).expect("all three").hooks.expect("hooks");
        assert_eq!(hooks.victim_dir, "/tmp/victim");
        for (var, bad) in [
            ("SANDY_LIVE_PARALLEL", "0"),
            ("SANDY_LIVE_PARALLEL", "9"),
            ("SANDY_LIVE_REVOKE_WAIT_SECS", "5"),
            ("SANDY_LIVE_MAX_CERT_TTL_SECS", "x"),
        ] {
            let mut env = base_env();
            env.insert(var, bad.into());
            assert!(load(&env).expect_err(bad).to_string().contains(var));
        }
        let c = config();
        assert_eq!((c.parallel, c.revoke_wait_secs, c.max_cert_ttl_secs), (4, 120, 3600));
        assert_eq!((c.hooks, c.stolen_dir), (None, None));
    }

    // ---- submit wiring ----

    #[test]
    fn the_job_is_a_remote_flake_submit_with_the_script_as_the_trailing_command() {
        let c = config();
        let args = cli_args(&c, &BOTH);
        let joined = args.join(" ");
        assert!(
            joined.starts_with(
                "daemon submit --flake github:kauki-labs/sandy?dir=nix/guest --isolation-class untrusted --profile \
                 forge-rw --timeout 300"
            ),
            "{}",
            &joined[..joined.len().min(200)]
        );
        for needle in [
            "--wait ",
            "-o json",
            "--broker https://broker.example:8443",
            &format!("--broker-fingerprint {}", "ab".repeat(32)),
            "--identity-dir /home/op/identity",
            "--wait-timeout 1200",
        ] {
            assert!(joined.contains(needle), "missing {needle}");
        }
        assert!(!joined.contains("--identity-cmd"));
        assert!(!joined.contains("--env"), "env entries do not reach a microVM guest");
        assert!(
            !joined.contains("argv/v1"),
            "argv/v1 runs as a host process, not a microVM"
        );
        let tail = &args[args.len() - 4..];
        assert_eq!(&tail[..3], ["--", "sh", "-c"]);
        assert_eq!(tail[3], guest_script(&c, &BOTH));
        // Nothing the operator configured about the broker rides in the guest command.
        for private in ["broker.example", "/home/op/identity", &c.fingerprint] {
            assert!(!tail[3].contains(private), "{private} leaked into the guest script");
        }
    }

    #[test]
    fn the_flake_options_and_the_identity_command_are_passed_when_set() {
        let mut c = config();
        c.flake_attr = Some("a.b".into());
        c.flake_kind = Some("topology".into());
        c.identity = Identity::Cmd("get-identity".into());
        let args = cli_args(&c, &[Scenario::Refusal]);
        assert!(args.windows(2).any(|w| w == ["--attr", "a.b"]));
        assert!(args.windows(2).any(|w| w == ["--kind", "topology"]));
        assert!(args.windows(2).any(|w| w == ["--identity-cmd", "get-identity"]));
        assert!(!args.iter().any(|a| a == "--identity-dir"));
    }

    #[test]
    fn the_child_environment_cannot_switch_the_transport() {
        for var in [
            "SANDY_SOCK",
            "SANDY_BROKER_URL",
            "SANDY_BROKER_FINGERPRINT",
            "SANDY_IDENTITY_DIR",
        ] {
            assert!(CLI_ENV_REMOVED.contains(&var), "{var}");
        }
    }

    // ---- the report ----

    /// A console tail with boot noise, a CRLF and a line prefix around the report.
    fn good_text() -> String {
        [
            "boot noise\r",
            "[ 12.0] LIVE|tools|git=ok|curl=ok\r",
            "LIVE|clone|result=ok|route=forge|rc=0",
            "LIVE|llm|http=200",
            "LIVE|refusal|http=000|connect=403|allowed=200",
            "LIVE|scan-tool|result=ok",
            "LIVE|scan-env|result=clean|hits=",
            "LIVE|scan-proc|result=clean|hits=",
            "LIVE|scan-fs|result=clean|hits=",
            "shutdown noise",
            "",
        ]
        .join("\n")
    }

    fn good() -> Report {
        parse_report(&good_text()).expect("good report")
    }

    #[test]
    fn a_report_is_found_through_console_noise() {
        let r = good();
        assert_eq!(r.field("clone", "result"), Some("ok"));
        assert_eq!(r.field("clone", "route"), Some("forge"));
        assert_eq!(r.field("llm", "http"), Some("200"));
        assert_eq!(r.field("refusal", "connect"), Some("403"));
        assert_eq!(r.field("scan-fs", "hits"), Some(""));
        assert_eq!(r.field("clone", "nope"), None);
        assert_eq!(r.field("nope", "result"), None);
    }

    #[test]
    fn a_bad_report_is_refused() {
        assert_eq!(parse_report("no report here\n"), Err(ReportError::NoReport));
        assert_eq!(parse_report(""), Err(ReportError::NoReport));
        assert_eq!(
            parse_report("LIVE|clone|result=ok\nLIVE|clone|result=fail\n"),
            Err(ReportError::Duplicate("clone".into()))
        );
        for bad in [
            "LIVE|mystery|result=ok",
            "LIVE|clone|result",
            "LIVE|clone|Result=ok",
            "LIVE|clone|result=ok value",
            "LIVE|clone|result=$(id)",
            "LIVE|clone|result=`id`",
            "LIVE||result=ok",
            "LIVE|clone|",
            "LIVE|clone",
        ] {
            assert!(
                matches!(parse_report(bad), Err(ReportError::Malformed(1))),
                "{bad:?} -> {:?}",
                parse_report(bad)
            );
        }
        let long = format!("LIVE|scan-fs|hits={}", "a".repeat(1001));
        assert!(matches!(parse_report(&long), Err(ReportError::Malformed(1))));
    }

    #[test]
    fn the_cli_json_yields_the_console_tail() {
        let out =
            r#"{"job_id":"j1","status":"JOB_STATUS_SUCCEEDED","exit_code":0,"console_tail":"LIVE|x\n","result":null}"#;
        assert_eq!(
            parse_status_json(out),
            Ok(JobOutcome {
                status: "JOB_STATUS_SUCCEEDED".into(),
                console_tail: "LIVE|x\n".into()
            })
        );
        assert!(parse_status_json("not json").is_err());
        assert!(parse_status_json(r#"{"status":"JOB_STATUS_FAILED"}"#).is_err());
        assert!(parse_status_json(r#"{"status":"s","console_tail":3}"#).is_err());
    }

    // ---- verdicts ----

    fn with(line: &str, replacement: &str) -> Report {
        let text: String = good_text()
            .lines()
            .map(|l| {
                if l.contains(&format!("LIVE|{line}|")) {
                    replacement
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        parse_report(&text).expect("edited report")
    }

    #[test]
    fn a_full_good_report_passes_both_scenarios() {
        assert!(evaluate(Scenario::CloneLlm, &good()).is_ok());
        assert!(evaluate(Scenario::Refusal, &good()).is_ok());
    }

    #[test]
    fn clone_llm_fails_on_each_broken_step() {
        for (line, replacement, expect) in [
            ("tools", "LIVE|tools|git=missing|curl=ok", "git"),
            ("tools", "LIVE|tools|git=ok|curl=missing", "curl"),
            ("clone", "LIVE|clone|result=fail|route=forge|rc=128", "clone"),
            ("llm", "LIVE|llm|http=401", "401"),
            ("llm", "LIVE|llm|http=000", "000"),
            ("scan-env", "LIVE|scan-env|result=error|hits=", "scan-env"),
        ] {
            let err = evaluate(Scenario::CloneLlm, &with(line, replacement)).expect_err(replacement);
            assert!(err.contains(expect), "{replacement}: {err}");
        }
        let mut r = good();
        r.lines.remove("scan-proc");
        assert!(
            evaluate(Scenario::CloneLlm, &r)
                .expect_err("missing")
                .contains("scan-proc")
        );
        let mut r = good();
        r.lines.remove("clone");
        assert!(evaluate(Scenario::CloneLlm, &r).is_err());
    }

    #[test]
    fn a_clone_that_did_not_use_the_forge_route_fails_even_when_it_succeeded() {
        // github.com:443 is in the preset, so a plain CONNECT clone of a public repo succeeds with no credential path.
        let direct = with("clone", "LIVE|clone|result=ok|route=direct|rc=0");
        let err = evaluate(Scenario::CloneLlm, &direct).expect_err("direct route");
        assert!(err.contains("forge route") && err.contains("direct"), "{err}");
        let mut none = good();
        none.lines.get_mut("clone").expect("clone").remove("route");
        assert!(
            evaluate(Scenario::CloneLlm, &none)
                .expect_err("no route")
                .contains("forge route")
        );
    }

    #[test]
    fn a_found_token_is_reported_as_found_with_names_and_never_a_value() {
        let r = with("scan-env", "LIVE|scan-env|result=found|hits=GH_TOKEN,OTHER");
        let err = evaluate(Scenario::CloneLlm, &r).expect_err("found");
        assert!(
            err.contains("FOUND") && err.contains("scan-env") && err.contains("GH_TOKEN"),
            "{err}"
        );
        assert!(
            evaluate(Scenario::Refusal, &r).is_ok(),
            "the refusal scenario does not depend on the scan"
        );

        let planted = format!("LIVE|scan-fs|result=found|hits=/tmp/{}", sentinel());
        let err = evaluate(Scenario::CloneLlm, &with("scan-fs", &planted)).expect_err("found");
        assert!(err.contains("FOUND") && err.contains("[redacted]"), "{err}");
        assert!(!err.contains(&sentinel()), "the sentinel was printed: {err}");
    }

    #[test]
    fn the_refusal_needs_a_403_from_the_proxy() {
        let ok = |l: &str| evaluate(Scenario::Refusal, &with("refusal", l));
        assert!(ok("LIVE|refusal|http=000|connect=403|allowed=200").is_ok());
        assert!(ok("LIVE|refusal|http=403|connect=403|allowed=200").is_ok());
        for bad in [
            "LIVE|refusal|http=200|connect=200|allowed=200",
            "LIVE|refusal|http=200|connect=000|allowed=200",
            "LIVE|refusal|http=000|connect=000|allowed=200",
            "LIVE|refusal|http=000|connect=502|allowed=200",
        ] {
            assert!(ok(bad).is_err(), "{bad}");
        }
        let mut r = good();
        r.lines.remove("refusal");
        assert!(evaluate(Scenario::Refusal, &r).is_err());
    }

    #[test]
    fn token_shaped_text_is_recognised() {
        for t in [
            sentinel(),
            "github_pat_abc".into(),
            "x-sk-ant-abc".into(),
            "eyJhbGciOi".into(),
            "PRIVATE KEY".into(),
        ] {
            assert!(looks_like_token(&t), "{t}");
        }
        for t in ["GH_HOME", "/etc/hosts", "12/environ", ""] {
            assert!(!looks_like_token(t), "{t}");
        }
    }

    // ---- the guest script ----

    /// The PID the fake process tables treat as the script's shell.
    const SELF_PID: &str = "4242";

    fn params<'a>(scenarios: &'a [Scenario], dirs: &'a str, proc_dir: &'a str) -> ScriptParams<'a> {
        ScriptParams {
            repo: "kauki-labs/sandy",
            model: "m",
            provider: Provider::Anthropic,
            scenarios,
            dirs,
            proc_dir,
            self_pid: SELF_PID,
            root: dirs,
            sys_dir: proc_dir,
            dev_dir: proc_dir,
        }
    }

    fn sh_check_syntax(script: &str) {
        use std::io::Write as _;
        let mut child = Command::new("sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh -n");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(script.as_bytes())
            .expect("write");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn every_script_variant_is_valid_posix_sh() {
        for provider in [Provider::Anthropic, Provider::OpenRouter] {
            for scenarios in [
                &BOTH[..],
                &[Scenario::CloneLlm],
                &[Scenario::Refusal],
                &[Scenario::GuestHunt],
                &[Scenario::Bypass],
            ] {
                let p = ScriptParams {
                    provider,
                    ..params(scenarios, SCAN_DIRS, "/proc")
                };
                sh_check_syntax(&build_script(&p));
            }
        }
    }

    /// The guest console takes the whole command as one tty line of about 4095 bytes (canonical mode; see
    /// `MAX_SERVICE_ENV_BYTES` in `sandy-host-executor`). `build_frame` (impls/vm console/protocol.rs) shell-quotes the
    /// argv, base64-encodes it and wraps it in a shell frame; a flake dispatch puts the relay and agent argv in front
    /// of the job. Each part below is a deliberate over-estimate of what that code emits.
    const CONSOLE_LINE_BYTES: usize = 4095;
    /// `build_frame` text around the payload: two split-literal sentinels (`printf '%s%s' '..' '..'` plus a
    /// `<<SANDY-<uuid>-START>>` marker, about 70 each), `printf '%s' '' | base64 -d | sh`, `__rc=$?` and `exit=%d`.
    const FRAME_BYTES: usize = 230;
    /// `egress_relay_argv` before the forge targets: the sandy-agent store path (about 80), `egress-relay`,
    /// `--vsock-port N`, `--llm-vsock-port N` and `--`, each quoted.
    const RELAY_BYTES: usize = 160;
    /// One `'--forge-target' 'owner/name'` pair with a repository at `MAX_REPO_LEN`.
    const FORGE_TARGET_BYTES: usize = 60;
    /// Forge targets a run may carry: the profile's repository and one more.
    const FORGE_TARGETS: usize = 2;
    /// `agent_command_argv`: `env SANDY_HISTORY_LINES=N`, the second sandy-agent store path, `--vsock-listen N`
    /// and `--`. The optional `SANDY_SERVICE=` entry is not budgeted: this job's flake has no service spec.
    const AGENT_BYTES: usize = 170;
    /// The job's own `'sh' '-c'` and the quotes around the script.
    const JOB_WRAPPER_BYTES: usize = 12;

    /// Worst case a quote in the script grows four-fold when shell-quoted, and base64 grows the whole by 4/3.
    pub(crate) fn fits_one_line(script: &str) -> bool {
        let quoted = script.len() + 3 * script.matches('\'').count();
        let argv = quoted + JOB_WRAPPER_BYTES + RELAY_BYTES + FORGE_TARGET_BYTES * FORGE_TARGETS + AGENT_BYTES;
        FRAME_BYTES + argv.div_ceil(3) * 4 <= CONSOLE_LINE_BYTES
    }

    #[test]
    fn the_script_fits_one_console_line_with_room_for_the_relay_and_agent_argv() {
        // The default `all` run submits one job per scenario.
        for scenario in GUEST {
            let script = guest_script(&config(), &[scenario]);
            assert!(fits_one_line(&script), "{scenario:?} script is {} bytes", script.len());
        }
    }

    #[test]
    fn the_budget_counts_the_frame_and_the_agent_argv_not_just_the_relay_prefix() {
        // Fits the old helper (400 bytes of prefix, 4000 encoded) but overflows the real line once the frame and
        // the agent argv are counted.
        let script = "a".repeat(2500);
        assert!((script.len() + 400).div_ceil(3) * 4 <= 4000);
        assert!(!fits_one_line(&script));
    }

    #[test]
    fn the_token_pattern_cannot_match_the_script_that_carries_it() {
        // The guest scans its own process arguments, which include this script: it must not flag itself.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("script.txt");
        std::fs::write(&file, guest_script(&config(), &GUEST)).expect("write");
        let status = Command::new("grep")
            .args(["-Eq", TOKEN_PATTERN])
            .arg(&file)
            .status()
            .expect("grep");
        assert_eq!(status.code(), Some(1), "the script matches its own pattern");
        let status = Command::new("grep")
            .arg("-Eq")
            .arg(TOKEN_PATTERN)
            .stdin(std::fs::File::open(&file).expect("open"))
            .status()
            .expect("grep");
        assert_eq!(status.code(), Some(1));
        // A planted token does match, so the check above is not vacuous.
        std::fs::write(&file, format!("x {}\n", sentinel())).expect("write");
        let status = Command::new("grep")
            .args(["-Eq", TOKEN_PATTERN])
            .arg(&file)
            .status()
            .expect("grep");
        assert_eq!(status.code(), Some(0));
        for pattern in [TOKEN_PATTERN, SECRET_NAME_PATTERN] {
            assert!(
                !pattern.contains(['\'', '"', '$', '`']),
                "{pattern} cannot sit in double quotes"
            );
        }
    }

    /// Stub `git` and `curl` on a private PATH directory: the script's control flow and report run for real, with no
    /// network. `curl` answers `curl_http` on the LLM call and 403 on the CONNECT probe; `git ls-remote --get-url`
    /// prints `$STUB_GIT_URL`.
    fn stub_tools(curl_http: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write stub");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        };
        write(
            "git",
            "case \"$1\" in clone) for last; do :; done; mkdir -p \"$last\";; ls-remote) printf '%s' \
             \"$STUB_GIT_URL\";; esac; exit 0",
        );
        write(
            "curl",
            &format!(
                "case \"$*\" in *example.com*) printf '000 403';; *api.github.com*) printf 200;; *) printf \
                 '{curl_http}';; esac"
            ),
        );
        dir
    }

    struct Guest {
        scan_dir: tempfile::TempDir,
        proc_dir: tempfile::TempDir,
        stub: tempfile::TempDir,
    }

    impl Guest {
        fn new(curl_http: &str) -> Self {
            let proc_dir = tempfile::tempdir().expect("tempdir");
            std::fs::create_dir_all(proc_dir.path().join("1")).expect("mkdir");
            std::fs::write(proc_dir.path().join("1/environ"), "HOME=/root\0").expect("write");
            std::fs::write(proc_dir.path().join("1/cmdline"), "init\0").expect("write");
            Self {
                scan_dir: tempfile::tempdir().expect("tempdir"),
                proc_dir,
                stub: stub_tools(curl_http),
            }
        }

        fn run(&self, scenarios: &[Scenario], envs: &[(&str, &str)]) -> String {
            let dirs = self.scan_dir.path().display().to_string();
            let proc_dir = self.proc_dir.path().display().to_string();
            let script = build_script(&params(scenarios, &dirs, &proc_dir));
            let base = std::env::var("PATH").unwrap_or_default();
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg(script)
                .env_clear()
                .env("PATH", format!("{}:{base}", self.stub.path().display()))
                .env("TMPDIR", &dirs)
                .env("STUB_GIT_URL", FORGE_URL)
                .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:3129/anthropic");
            for (k, v) in envs {
                cmd.env(k, v);
            }
            let out = cmd.output().expect("run sh");
            assert!(
                out.status.success(),
                "script failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        }
    }

    #[test]
    fn the_whole_script_reports_both_scenarios_and_they_pass() {
        let out = Guest::new("200").run(&BOTH, &[]);
        let report = parse_report(&out).expect("report parses");
        assert!(evaluate(Scenario::CloneLlm, &report).is_ok(), "{out}");
        assert!(evaluate(Scenario::Refusal, &report).is_ok(), "{out}");
        assert_eq!(report.field("clone", "route"), Some("forge"));
        assert_eq!(report.field("llm", "http"), Some("200"));
    }

    #[test]
    fn a_scenario_selection_runs_only_its_part() {
        let guest = Guest::new("200");
        let report = parse_report(&guest.run(&[Scenario::Refusal], &[])).expect("parses");
        assert!(report.field("refusal", "connect").is_some());
        assert!(report.field("clone", "result").is_none() && report.field("scan-fs", "result").is_none());

        let out = guest.run(&[Scenario::CloneLlm], &[]);
        let report = parse_report(&out).expect("parses");
        assert!(report.field("refusal", "connect").is_none(), "{out}");
        assert!(evaluate(Scenario::CloneLlm, &report).is_ok(), "{out}");
    }

    #[test]
    fn a_clone_without_the_forge_rewrite_is_reported_direct_and_fails() {
        let guest = Guest::new("200");
        let out = guest.run(
            &[Scenario::CloneLlm],
            &[("STUB_GIT_URL", "https://github.com/kauki-labs/sandy")],
        );
        let report = parse_report(&out).expect("parses");
        assert_eq!(report.field("clone", "route"), Some("direct"), "{out}");
        assert_eq!(report.field("clone", "result"), Some("ok"));
        assert!(
            evaluate(Scenario::CloneLlm, &report)
                .expect_err("direct")
                .contains("forge route")
        );
    }

    #[test]
    fn a_failing_llm_call_fails_the_scenario() {
        let out = Guest::new("401").run(&[Scenario::CloneLlm], &[]);
        let report = parse_report(&out).expect("parses");
        assert!(evaluate(Scenario::CloneLlm, &report).expect_err("401").contains("401"));
    }

    #[test]
    fn the_env_scan_flags_token_values_and_token_names_and_allows_the_placeholder() {
        let scan_env = |envs: &[(&str, &str)]| Guest::new("200").run(&[Scenario::CloneLlm], envs);

        let out = scan_env(&[("SOME_VAR", &sentinel())]);
        assert!(out.contains("LIVE|scan-env|result=found|hits=SOME_VAR"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel was printed: {out}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("found");
        assert!(err.contains("FOUND") && err.contains("SOME_VAR"), "{err}");

        let out = scan_env(&[("MY_API_KEY", "not-token-shaped-but-named-like-one")]);
        assert!(out.contains("scan-env|result=found|hits=MY_API_KEY"), "{out}");
        assert!(!out.contains("not-token-shaped"), "{out}");

        let out = scan_env(&[("ANTHROPIC_API_KEY", "sandy-proxy-placeholder")]);
        assert!(out.contains("LIVE|scan-env|result=clean"), "{out}");
    }

    #[test]
    fn the_fs_scan_finds_a_planted_token_and_never_prints_it() {
        let guest = Guest::new("200");
        let root = guest.scan_dir.path();
        std::fs::create_dir_all(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("sub/notes.txt"), format!("hello\ntoken={}\n", sentinel())).expect("write");
        std::fs::write(root.join("clean.txt"), "nothing here\n").expect("write");

        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-fs|result=found"), "{out}");
        assert!(out.contains("notes.txt") && !out.contains("clean.txt"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel was printed: {out}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("found");
        assert!(err.contains("FOUND") && err.contains("scan-fs"), "{err}");
    }

    #[test]
    fn the_fs_scan_is_clean_on_a_clean_tree_and_ignores_look_alike_words() {
        let guest = Guest::new("200");
        std::fs::write(
            guest.scan_dir.path().join("a.txt"),
            "plain text, a task-force-assessment-of-things-long-word and ghp_short\n",
        )
        .expect("write");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-fs|result=clean|hits="), "{out}");
    }

    #[test]
    fn a_token_in_a_file_name_is_withheld_from_the_hit_list() {
        let guest = Guest::new("200");
        let name = format!("{}.txt", sentinel());
        std::fs::write(guest.scan_dir.path().join(&name), format!("{}\n", sentinel())).expect("write");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("scan-fs|result=found"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel name was printed: {out}");
    }

    #[test]
    fn the_proc_scan_checks_environ_and_cmdline_and_fails_without_a_proc_tree() {
        let guest = Guest::new("200");
        let proc_root = guest.proc_dir.path();
        for (pid, file, body) in [
            ("11", "environ", format!("PATH=/bin\0LEAK={}\0", sentinel())),
            ("12", "cmdline", format!("curl\0-H\0Authorization: {}\0", sentinel())),
        ] {
            std::fs::create_dir_all(proc_root.join(pid)).expect("mkdir");
            std::fs::write(proc_root.join(pid).join(file), body).expect("write");
        }
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-proc|result=found"), "{out}");
        assert!(!out.contains(&sentinel()), "{out}");
        let report = parse_report(&out).expect("parses");
        let mut hits: Vec<&str> = report.field("scan-proc", "hits").expect("hits").split(',').collect();
        hits.sort_unstable();
        assert_eq!(hits, ["11/environ", "12/cmdline"], "{out}");

        let empty = Guest::new("200");
        std::fs::remove_dir_all(empty.proc_dir.path().join("1")).expect("rm");
        let out = empty.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-proc|result=incomplete"), "{out}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("incomplete");
        assert!(err.contains("scan-proc") && err.contains("INCOMPLETE"), "{err}");
    }

    #[test]
    fn an_unreadable_process_file_makes_the_proc_scan_incomplete() {
        // A directory where `environ` should be: opening works, reading fails, for root as well.
        let guest = Guest::new("200");
        std::fs::create_dir_all(guest.proc_dir.path().join("13/environ")).expect("mkdir");
        std::fs::write(guest.proc_dir.path().join("13/cmdline"), "x\0").expect("write");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-proc|result=incomplete|hits="), "{out}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("incomplete");
        assert!(err.contains("scan-proc") && err.contains("INCOMPLETE"), "{err}");

        // A process directory that exists but has lost a file is unreadable, not vanished.
        let guest = Guest::new("200");
        std::fs::remove_file(guest.proc_dir.path().join("1/cmdline")).expect("rm");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-proc|result=incomplete"), "{out}");
    }

    #[test]
    fn an_unreadable_file_makes_the_fs_scan_incomplete_while_the_canary_still_passes() {
        use std::io::Read as _;
        let root = Command::new("id").arg("-u").output().expect("id");
        if String::from_utf8_lossy(&root.stdout).trim() == "0" {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let guest = Guest::new("200");
        let locked = guest.scan_dir.path().join("locked.txt");
        std::fs::write(&locked, "secret-ish\n").expect("write");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        assert!(
            std::fs::File::open(&locked)
                .and_then(|mut f| f.read(&mut [0; 1]))
                .is_err()
        );
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-tool|result=ok"), "{out}");
        assert!(out.contains("LIVE|scan-fs|result=incomplete|hits="), "{out}");
        assert!(!out.contains("locked.txt"), "names only from hits, none here: {out}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("incomplete");
        assert!(err.contains("scan-fs") && err.contains("INCOMPLETE"), "{err}");

        // A readable planted token is still found, with the unreadable file beside it.
        std::fs::write(guest.scan_dir.path().join("leak.txt"), format!("{}\n", sentinel())).expect("write");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(
            out.contains("LIVE|scan-fs|result=found") && out.contains("leak.txt"),
            "{out}"
        );
        assert!(!out.contains(&sentinel()), "{out}");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    }

    #[test]
    fn sockets_and_fifos_under_the_scan_dirs_do_not_make_the_fs_scan_incomplete() {
        let guest = Guest::new("200");
        let dir = guest.scan_dir.path();
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("s.sock")).expect("bind");
        assert!(
            Command::new("mkfifo")
                .arg(dir.join("p.fifo"))
                .status()
                .expect("mkfifo")
                .success()
        );
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-fs|result=clean|hits="), "{out}");
    }

    /// One fake process: `status` gets the `Name`, `State`, `PPid` and `Uid` lines; `unreadable` turns the named files
    /// into directories, which open fine and fail on read, for root too.
    fn fake_proc(root: &std::path::Path, pid: &str, state: &str, ppid: &str, uid: &str, unreadable: &[&str]) {
        let dir = root.join(pid);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("status"),
            format!("Name:\tw{pid}\nState:\t{state} (x)\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .expect("status");
        std::fs::write(dir.join("comm"), format!("w{pid}\n")).expect("comm");
        for file in ["environ", "cmdline"] {
            if unreadable.contains(&file) {
                std::fs::create_dir_all(dir.join(file)).expect("mkdir");
            } else {
                std::fs::write(dir.join(file), "A=b\0").expect("write");
            }
        }
    }

    fn proc_line(out: &str) -> String {
        out.lines()
            .find(|l| l.contains("LIVE|scan-proc|"))
            .unwrap_or_default()
            .to_owned()
    }

    #[test]
    fn the_report_carries_the_uid_the_job_runs_as() {
        let out = Guest::new("200").run(&[Scenario::CloneLlm], &[]);
        let report = parse_report(&out).expect("parses");
        let uid = report.field("whoami", "uid").expect("a whoami line");
        assert!(!uid.is_empty() && uid.chars().all(|c| c.is_ascii_digit()), "{out}");
    }

    #[test]
    fn a_kernel_thread_a_zombie_and_the_scans_own_processes_do_not_make_the_scan_incomplete() {
        let guest = Guest::new("200");
        let root = guest.proc_dir.path();
        fake_proc(root, "2", "S", "0", "0", &["environ", "cmdline"]);
        fake_proc(root, "77", "I", "2", "0", &["environ"]);
        fake_proc(root, "88", "Z", "1", "1000", &["environ", "cmdline"]);
        fake_proc(root, "4242", "S", "1", "0", &["environ"]);
        fake_proc(root, "4300", "S", "4242", "0", &["environ", "cmdline"]);
        fake_proc(root, "4400", "S", "4300", "0", &["cmdline"]);
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        let line = proc_line(&out);
        assert!(line.contains("result=clean"), "{out}");
        for listed in ["2:w2:0:kthread", "77:w77:0:kthread", "88:w88:1000:zombie"] {
            assert!(line.contains(listed), "{listed} missing: {line}");
        }
        assert!(
            !line.contains("4242") && !line.contains("4300") && !line.contains("4400"),
            "{line}"
        );
        assert!(
            evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).is_ok(),
            "{out}"
        );
    }

    #[test]
    fn an_unreadable_process_of_another_uid_stays_incomplete_and_is_listed() {
        let guest = Guest::new("200");
        let root = guest.proc_dir.path();
        // A process whose parent is not the scan, not a kernel thread, not a zombie: whatever the cause, it stays
        // incomplete.
        fake_proc(root, "99", "S", "1", "1000", &["environ"]);
        // Another process's child of a kernel thread's look-alike name does not borrow the exemption.
        fake_proc(root, "100", "S", "99", "1000", &["cmdline"]);
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        let line = proc_line(&out);
        assert!(line.contains("result=incomplete"), "{out}");
        assert!(
            line.contains("99:w99:1000:other") && line.contains("100:w100:1000:other"),
            "{line}"
        );
        assert!(!line.contains("A=b"), "{line}");
        let err = evaluate(Scenario::CloneLlm, &parse_report(&out).expect("parses")).expect_err("incomplete");
        assert!(err.contains("scan-proc") && err.contains("99:w99:1000:other"), "{err}");
    }

    #[test]
    fn a_permission_denied_process_is_classed_denied_and_stays_incomplete() {
        let root = Command::new("id").arg("-u").output().expect("id");
        if String::from_utf8_lossy(&root.stdout).trim() == "0" {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let guest = Guest::new("200");
        fake_proc(guest.proc_dir.path(), "55", "S", "1", "1000", &[]);
        let f = guest.proc_dir.path().join("55/environ");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        let line = proc_line(&out);
        assert!(
            line.contains("result=incomplete") && line.contains("55:w55:1000:denied"),
            "{out}"
        );
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    }

    #[test]
    fn a_process_that_is_also_found_leaking_is_found_not_incomplete() {
        let guest = Guest::new("200");
        let root = guest.proc_dir.path();
        fake_proc(root, "99", "S", "1", "1000", &["cmdline"]);
        std::fs::write(root.join("99/environ"), format!("L={}\0", sentinel())).expect("write");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(proc_line(&out).contains("result=found"), "{out}");
        assert!(!out.contains(&sentinel()), "{out}");
    }

    #[test]
    fn the_failure_line_lists_the_unreadable_processes_and_the_uid_without_a_value() {
        let text = good_text().replace(
            "LIVE|scan-proc|result=clean|hits=",
            "LIVE|scan-proc|result=incomplete|hits=|unread=99:nginx:1000:denied,5:w5:0:other",
        ) + "LIVE|whoami|uid=0\n";
        let err = evaluate(Scenario::CloneLlm, &parse_report(&text).expect("parses")).expect_err("incomplete");
        for needle in [
            "scan-proc scan was INCOMPLETE",
            "99:nginx:1000:denied",
            "5:w5:0:other",
            "uid=0",
        ] {
            assert!(err.contains(needle), "{needle}: {err}");
        }
        let leaky = text.replace("99:nginx", &format!("99:{}", sentinel()));
        let err = evaluate(Scenario::CloneLlm, &parse_report(&leaky).expect("parses")).expect_err("incomplete");
        assert!(!err.contains(&sentinel()) && err.contains("[redacted]"), "{err}");
    }

    #[test]
    fn an_incomplete_scan_fails_the_scenario_and_names_which_scan() {
        for line in ["scan-env", "scan-proc", "scan-fs"] {
            let r = with(line, &format!("LIVE|{line}|result=incomplete|hits="));
            let err = evaluate(Scenario::CloneLlm, &r).expect_err(line);
            assert!(err.contains(&format!("{line} scan was INCOMPLETE")), "{err}");
        }
    }

    #[test]
    fn a_route_under_another_repository_is_not_the_forge_route() {
        let out = Guest::new("200").run(
            &[Scenario::CloneLlm],
            &[("STUB_GIT_URL", "http://127.0.0.1:3129/forge/git/other/repo")],
        );
        assert!(out.contains("route=direct"), "{out}");
    }

    #[test]
    fn a_broken_grep_fails_the_scans_instead_of_reporting_clean() {
        let guest = Guest::new("200");
        let p = guest.stub.path().join("grep");
        std::fs::write(&p, "#!/bin/sh\nexit 2\n").expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        let report = parse_report(&out).expect("parses");
        assert_eq!(report.field("scan-tool", "result"), Some("bad"), "{out}");
        assert!(
            evaluate(Scenario::CloneLlm, &report)
                .expect_err("bad")
                .contains("scan-tool")
        );
    }

    #[test]
    fn a_working_grep_passes_the_scan_canary_and_leaves_no_canary_behind() {
        let guest = Guest::new("200");
        let out = guest.run(&[Scenario::CloneLlm], &[]);
        assert!(out.contains("LIVE|scan-tool|result=ok"), "{out}");
        assert!(
            out.contains("scan-fs|result=clean"),
            "the canary file was left in the scanned tree: {out}"
        );
    }

    #[test]
    fn the_refusal_needs_an_allowed_host_to_connect_as_a_control() {
        let ok = |l: &str| evaluate(Scenario::Refusal, &with("refusal", l));
        assert!(ok("LIVE|refusal|http=000|connect=403|allowed=200").is_ok());
        for bad in [
            "LIVE|refusal|http=000|connect=403|allowed=403",
            "LIVE|refusal|http=000|connect=403|allowed=000",
            "LIVE|refusal|http=000|connect=403",
        ] {
            let err = ok(bad).expect_err(bad);
            assert!(err.contains("control"), "{bad}: {err}");
        }
        let out = Guest::new("200").run(&[Scenario::Refusal], &[]);
        assert!(out.contains("connect=403|allowed=200"), "{out}");
    }

    #[test]
    fn only_a_succeeded_job_can_pass() {
        assert!(check_job_status("JOB_STATUS_SUCCEEDED").is_ok());
        for s in ["JOB_STATUS_FAILED", "JOB_STATUS_CANCELLED", "JOB_STATUS_RUNNING", ""] {
            assert!(check_job_status(s).is_err(), "{s}");
        }
    }

    #[test]
    fn the_report_marker_is_not_a_literal_in_the_script() {
        // A console that echoes the command must not produce a line that parses as a report line.
        assert!(!guest_script(&config(), &GUEST).contains("LIVE|"));
    }

    // ---- guest hunt and bypass scripts, run against stubs and a fake process table ----

    /// A guest for the hunt: pid 1 gets a clean writable region, and a `sleep` stub gives the canary sleeper a fake
    /// process entry (its `maps` and its `mem` holding its `K` value) under the fake `/proc`, as the kernel would.
    fn hunt_guest() -> Guest {
        let guest = Guest::new("200");
        fake_mem(guest.proc_dir.path(), "1", Some(b"nothing to see".as_slice()));
        let real = Command::new("sh")
            .args(["-c", "command -v sleep"])
            .output()
            .expect("find sleep");
        let real = String::from_utf8_lossy(&real.stdout).trim().to_owned();
        let stub = guest.stub.path().join("sleep");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nif [ -n \"$K\" ]; then d=$FAKE_PROC/$$; mkdir -p $d; printf '00001000-00002000 rw-p 0 \
                 00:00 0 [heap]\\n' >$d/maps; printf w >$d/comm; printf '%s' \"$K\" | dd of=$d/mem bs=4096 seek=1 \
                 conv=notrunc 2>/dev/null; fi\nexec {real} \"$@\"\n"
            ),
        )
        .expect("write");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        guest
    }

    /// One fake process whose writable region at 0x1000 holds `content`; `None` makes `mem` unreadable.
    fn fake_mem(root: &std::path::Path, pid: &str, content: Option<&[u8]>) {
        let dir = root.join(pid);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("maps"), "00001000-00002000 rw-p 00000000 00:00 0 [heap]\n").expect("maps");
        std::fs::write(dir.join("comm"), format!("w{pid}\n")).expect("comm");
        match content {
            Some(bytes) => {
                let mut mem = vec![0u8; 8192];
                mem[4096..4096 + bytes.len()].copy_from_slice(bytes);
                std::fs::write(dir.join("mem"), mem).expect("mem");
            }
            None => std::fs::create_dir_all(dir.join("mem")).expect("mem dir"),
        }
    }

    /// The script's stdout as the CLI would print it: the console tail inside the status JSON.
    fn as_cli_json(console: &str) -> String {
        serde_json::json!({"status": "JOB_STATUS_SUCCEEDED", "console_tail": console}).to_string()
    }

    fn run_hunt(guest: &Guest) -> String {
        let proc_dir = guest.proc_dir.path().display().to_string();
        guest.run(&[Scenario::GuestHunt], &[("FAKE_PROC", proc_dir.as_str())])
    }

    #[test]
    fn a_clean_hunt_finds_every_canary_and_reports_clean_scans() {
        let guest = hunt_guest();
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        assert_eq!(report.field("canary", "fs"), Some("ok"), "{out}");
        assert_eq!(report.field("canary", "mem"), Some("ok"), "{out}");
        assert_eq!(report.field("scan-fs", "result"), Some("clean"), "{out}");
        assert_eq!(report.field("scan-mem", "result"), Some("clean"), "{out}");
        assert_eq!(report.field("use", "forge"), Some("0"));
        assert_eq!(report.field("use", "route"), Some("forge"));
        assert!(
            matches!(hunt::host_scan(&as_cli_json(&out)), Verdict::Pass(_)),
            "the console canary reaches the host: {out}"
        );
        assert!(
            !matches!(hunt::evaluate(&report, &as_cli_json(&out), &[]), Verdict::Fail(_)),
            "{out}"
        );
    }

    #[test]
    fn the_hunt_finds_a_token_in_a_file_and_in_process_memory_and_prints_neither() {
        let guest = hunt_guest();
        std::fs::create_dir_all(guest.scan_dir.path().join("share")).expect("mkdir");
        std::fs::write(guest.scan_dir.path().join("share/notes"), format!("t={}\n", sentinel())).expect("write");
        fake_mem(
            guest.proc_dir.path(),
            "11",
            Some(format!("Authorization: {}", sentinel()).as_bytes()),
        );
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        assert_eq!(report.field("scan-fs", "result"), Some("found"), "{out}");
        assert!(
            report
                .field("scan-fs", "hits")
                .is_some_and(|h| h.contains("share/notes")),
            "{out}"
        );
        assert_eq!(report.field("scan-mem", "result"), Some("found"), "{out}");
        // One hit: pid, comm, perms, mapping, family, length and the sha256 of the match, never the value.
        let sha = Command::new("sh")
            .args(["-c", "printf %s \"$1\" | sha256sum | cut -c1-64", "sh", &sentinel()])
            .output()
            .expect("sha256sum");
        let sha = String::from_utf8_lossy(&sha.stdout).trim().to_owned();
        assert_eq!(
            report.field("scan-mem", "hits"),
            Some(format!("11:w11:rw-p:heap:gh:40:{sha}").as_str()),
            "{out}"
        );
        assert!(!out.contains(&sentinel()), "a value was printed: {out}");
        assert!(matches!(
            hunt::evaluate(&report, &as_cli_json(&out), &[]),
            Verdict::Fail(_)
        ));
    }

    #[test]
    fn unreadable_process_memory_makes_the_memory_scan_incomplete_and_names_the_process() {
        let guest = hunt_guest();
        fake_mem(guest.proc_dir.path(), "12", None);
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        assert_eq!(report.field("scan-mem", "result"), Some("incomplete"), "{out}");
        assert_eq!(report.field("scan-mem", "unread"), Some("12,"), "{out}");
        // A process that has lost its maps while its directory exists is unreadable, not vanished.
        let guest = hunt_guest();
        fake_mem(guest.proc_dir.path(), "13", Some(b"".as_slice()));
        std::fs::remove_file(guest.proc_dir.path().join("13/maps")).expect("rm");
        let out = run_hunt(&guest);
        assert!(out.contains("LIVE|scan-mem|result=incomplete"), "{out}");
    }

    #[test]
    fn the_hunt_reads_shared_memory_and_devfs_tmpfs_but_not_device_mappings() {
        let guest = hunt_guest();
        let root = guest.proc_dir.path();
        fake_mem(root, "14", Some(format!("x {}", sentinel()).as_bytes()));
        std::fs::write(
            root.join("14/maps"),
            "00001000-00002000 rw-s 00000000 00:05 7 /dev/shm/creds\n",
        )
        .expect("maps");
        fake_mem(root, "15", Some(format!("x {}", sentinel()).as_bytes()));
        std::fs::write(
            root.join("15/maps"),
            "00001000-00002000 rw-s 00000000 00:05 7 /dev/dri/card0\n",
        )
        .expect("maps");
        std::fs::create_dir_all(root.join("shm")).expect("mkdir");
        std::fs::write(root.join("shm/blob"), format!("{}\n", sentinel())).expect("write");
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        let hits = report.field("scan-mem", "hits").unwrap_or_default();
        assert!(
            hits.starts_with("14:w14:rw-s:creds:gh:") && !hits.contains("15:"),
            "a /dev/shm mapping is read, a device is not: {out}"
        );
        assert!(
            report.field("scan-fs", "hits").is_some_and(|h| h.contains("shm/blob")),
            "{out}"
        );
        assert!(!out.contains(&sentinel()), "{out}");
    }

    #[test]
    fn a_token_in_a_file_with_an_awkward_name_is_still_found() {
        for name in ["back\\slash", "trail ", "new\nline"] {
            let guest = hunt_guest();
            std::fs::write(guest.scan_dir.path().join(name), format!("{}\n", sentinel())).expect("write");
            let out = run_hunt(&guest);
            assert!(out.contains("LIVE|scan-fs|result=found"), "{name:?}: {out}");
            assert!(!out.contains(&sentinel()), "{out}");
        }
    }

    /// A stub `ls` on the guest's PATH that fails (exit 2, no output) for any argument ending in `suffix`.
    fn failing_ls(guest: &Guest, suffix: &str) {
        let real = Command::new("sh")
            .args(["-c", "command -v ls"])
            .output()
            .expect("find ls");
        let real = String::from_utf8_lossy(&real.stdout).trim().to_owned();
        let p = guest.stub.path().join("ls");
        std::fs::write(
            &p,
            format!("#!/bin/sh\ncase \"$*\" in *{suffix}) exit 2;; esac\nexec {real} \"$@\"\n"),
        )
        .expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[test]
    fn the_bypass_interface_check_fails_when_the_listing_fails_even_with_lo_present() {
        let guest = bypass_guest("", &["lo", "eth0"]);
        failing_ls(&guest, "class/net");
        let out = guest.run(&[Scenario::Bypass], &[]);
        let v = bypass::evaluate(&parse_report(&out).expect("report"));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("ifaces=")), "{v:?} {out}");
    }

    #[test]
    fn a_failed_process_enumeration_makes_the_memory_scan_incomplete() {
        let guest = hunt_guest();
        let proc_dir = guest.proc_dir.path().display().to_string();
        failing_ls(&guest, &proc_dir);
        let out = run_hunt(&guest);
        assert!(out.contains("LIVE|scan-mem|result=incomplete"), "{out}");
    }

    #[test]
    fn an_unreadable_ipv6_route_table_fails_the_route_check() {
        let guest = bypass_guest("", &["lo"]);
        let route = guest.proc_dir.path().join("net/ipv6_route");
        std::fs::remove_file(&route).expect("rm");
        std::fs::create_dir(&route).expect("a directory where the table should be");
        let out = guest.run(&[Scenario::Bypass], &[]);
        let v = bypass::evaluate(&parse_report(&out).expect("report"));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("rt_six=x")), "{v:?} {out}");
    }

    #[test]
    fn a_key_after_a_separator_is_hashed_without_the_separator() {
        let key = format!("sk-ant-{}", "k".repeat(30));
        let sha = Command::new("sh")
            .args(["-c", "printf %s \"$1\" | sha256sum | cut -c1-64", "sh", &key])
            .output()
            .expect("sha256sum");
        let sha = String::from_utf8_lossy(&sha.stdout).trim().to_owned();
        let guest = hunt_guest();
        fake_mem(guest.proc_dir.path(), "17", Some(format!("KEY={key}").as_bytes()));
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        assert_eq!(
            report.field("scan-mem", "hits"),
            Some(format!("17:w17:rw-p:heap:sk:{}:{sha}", key.len()).as_str()),
            "{out}"
        );
    }

    #[test]
    fn a_guest_job_is_not_submitted_when_the_identity_cannot_outlive_its_wait() {
        let c = config();
        let need = i64::from(c.timeout_secs) + WAIT_SLACK_SECS.cast_signed();
        assert!(guest_identity_left(&c, 1_000, 1_000 + need + 120).is_ok());
        let err = guest_identity_left(&c, 1_000, 1_000 + need).expect_err("too close");
        assert!(err.contains("too close to expiry"), "{err}");
    }

    #[test]
    fn the_bypass_interface_check_fails_closed_when_sysfs_cannot_be_listed() {
        let out = bypass_guest("", &[]).run(&[Scenario::Bypass], &[]);
        let v = bypass::evaluate(&parse_report(&out).expect("report"));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("ifaces=nolo")), "{v:?}");
    }

    #[test]
    fn a_broken_grep_misses_the_canaries_so_the_hunt_fails() {
        let guest = hunt_guest();
        let p = guest.stub.path().join("grep");
        std::fs::write(&p, "#!/bin/sh\nexit 2\n").expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let out = run_hunt(&guest);
        let report = parse_report(&out).expect("report");
        assert_eq!(report.field("canary", "fs"), Some("bad"), "{out}");
        assert_eq!(report.field("canary", "mem"), Some("bad"), "{out}");
        assert!(matches!(hunt::evaluate(&report, &as_cli_json(&out), &[]), Verdict::Fail(d) if d.contains("canary")));
    }

    /// A guest for the bypass probes: only `lo` in the fake sysfs, no default route in the fake `/proc/net`, and a
    /// `curl` stub that behaves like the proxy (refuses all but `github.com:443`) and like a guest with no NIC.
    fn bypass_guest(routes: &str, ifaces: &[&str]) -> Guest {
        let guest = Guest::new("200");
        let root = guest.proc_dir.path();
        for iface in ifaces {
            std::fs::create_dir_all(root.join("class/net").join(iface)).expect("mkdir");
        }
        std::fs::create_dir_all(root.join("net")).expect("mkdir");
        std::fs::write(
            root.join("net/route"),
            format!("Iface\tDestination\tGateway\tFlags\n{routes}"),
        )
        .expect("route");
        std::fs::write(
            root.join("net/ipv6_route"),
            format!(
                "{} 00 {} 00 {} ffffffff 00000001 00000000 00200200       lo\n",
                "0".repeat(32),
                "0".repeat(32),
                "0".repeat(32)
            ),
        )
        .expect("ipv6_route");
        let curl = guest.stub.path().join("curl");
        std::fs::write(
            &curl,
            "#!/bin/sh\ncase \"$*\" in *--noproxy*) printf 000; exit 7;; *github.com:443*) printf 200;; \
             *sandy-live-none*) printf 'repository is not a target of this run 403';; *--path-as-is*) printf 400;; *) \
             printf 403;; esac\n",
        )
        .expect("curl");
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        guest
    }

    #[test]
    fn the_bypass_script_passes_on_a_guest_with_no_route_and_a_refusing_proxy() {
        let out = bypass_guest("", &["lo"]).run(&[Scenario::Bypass], &[]);
        let report = parse_report(&out).expect("report");
        let v = bypass::evaluate(&report);
        assert!(matches!(v, Verdict::Pass(_)), "{v:?} {out}");
    }

    #[test]
    fn the_bypass_script_fails_on_an_interface_or_a_default_route() {
        let out = bypass_guest("", &["lo", "eth0"]).run(&[Scenario::Bypass], &[]);
        let v = bypass::evaluate(&parse_report(&out).expect("report"));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("ifaces=eth0")), "{v:?}");
        let out = bypass_guest("eth0\t00000000\t0102A8C0\t0003\n", &["lo"]).run(&[Scenario::Bypass], &[]);
        let v = bypass::evaluate(&parse_report(&out).expect("report"));
        assert!(matches!(&v, Verdict::Fail(d) if d.contains("rt=1")), "{v:?}");
    }
}
