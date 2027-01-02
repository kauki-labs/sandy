//! `live_proxy_credential`: the live acceptance for proxy credential injection (Block 12 of #949, issue #957).
//!
//! Runs against a hosted broker, never a fake (INV-S9): a live scenario is not counted green from a skip. It drives
//! the `sandy` CLI in remote mode (`sandy daemon submit --wait -o json`, so the transport stays in one place) and
//! submits one `delivery = proxy` profile job. The job runs a fixed guest script that reports short `LIVE|...` lines
//! on its console; this binary parses them and prints one PASS or FAIL line per scenario.
//!
//! Scenarios (positive only):
//!
//! - `clone-llm`: the job does a `git clone` of `SANDY_LIVE_REPO` over the proxy's plain-HTTP forge route and one
//!   minimal LLM request (1 token) over the LLM base-URL route; both must succeed, and a scan of the guest's
//!   environment, process arguments and filesystem must find no token-like value (INV-1).
//! - `refusal`: the job opens a CONNECT tunnel to `example.com`, a host outside the profile's egress preset; the proxy
//!   must answer 403.
//!
//! Usage: `SANDY_LIVE=1 live_proxy_credential [all|clone-llm|refusal]` (default `all`). Build the CLI first
//! (`cargo build -p sandy-cli --bin sandy`): the binary looks for `sandy` beside itself, or at `SANDY_LIVE_SANDY_BIN`.
//!
//! Configuration (environment only; a missing or malformed variable is exit 2 naming it, never a default target):
//!
//! | Variable                                           | Meaning                                                          |
//! | -------------------------------------------------- | ---------------------------------------------------------------- |
//! | `SANDY_LIVE`                                       | must be `1`                                                      |
//! | `SANDY_BROKER_URL`                                 | the broker, `https://host[:port]`                                |
//! | `SANDY_BROKER_FINGERPRINT`                         | SHA-256 pin of the broker certificate, 64 hex characters         |
//! | `SANDY_IDENTITY_DIR` xor `SANDY_LIVE_IDENTITY_CMD` | client identity: a directory, or a command printing it (the CLI's `--identity-dir` / `--identity-cmd`) |
//! | `SANDY_LIVE_PROFILE`                               | the `delivery = proxy` profile, e.g. `forge-rw`                  |
//! | `SANDY_LIVE_REPO`                                  | `owner/name`, a target of that profile                           |
//! | `SANDY_LIVE_LLM_PROVIDER`                          | `anthropic` or `openrouter`: the route the broker has a key for  |
//! | `SANDY_LIVE_LLM_MODEL`                             | model id for the 1-token request                                 |
//! | `SANDY_LIVE_ISOLATION_CLASS`                       | optional, `trusted` or `untrusted` (default `untrusted`)         |
//! | `SANDY_LIVE_TIMEOUT_SECS`                          | optional job budget, 30 to 3600 (default 600)                    |
//! | `SANDY_LIVE_SANDY_BIN`                             | optional path of the `sandy` binary (default: beside this one)   |
//!
//! Exit codes: `0` every selected scenario passed, `1` one failed, `2` configuration or usage error.
//!
//! Nothing here prints a token, key or certificate (INV-2, INV-8): the guest reports `found`/`clean` and names, never
//! values, the guest's report is whitelisted field by field, and anything token-shaped is redacted before printing.

use std::{
    collections::BTreeMap,
    fmt,
    io::Write as _,
    path::Path,
    process::{Command, ExitCode, Stdio},
};

/// A scenario this binary can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    /// Clone plus one LLM call, with the no-credential scan.
    CloneLlm,
    /// A host outside the egress preset is refused at the proxy.
    Refusal,
}

impl Scenario {
    /// The name used on the command line and in result lines.
    fn name(self) -> &'static str {
        match self {
            Self::CloneLlm => "clone-llm",
            Self::Refusal => "refusal",
        }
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

impl Provider {
    /// The value the guest script switches on.
    fn name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenRouter => "openrouter",
        }
    }
}

/// The validated run configuration.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    broker_url: String,
    fingerprint: String,
    identity: Identity,
    profile: String,
    repo: String,
    provider: Provider,
    model: String,
    isolation: String,
    timeout_secs: u32,
    sandy_bin: String,
}

/// Job budget bounds in seconds, and the default.
const TIMEOUT_RANGE: std::ops::RangeInclusive<u32> = 30..=3600;
const DEFAULT_TIMEOUT_SECS: u32 = 600;
/// Slack the CLI's wait adds to the job budget for boot, collection and teardown.
const WAIT_SLACK_SECS: u64 = 600;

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
        if !broker_url.starts_with("https://")
            || broker_url.len() > 300
            || broker_url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ConfigError::Invalid("SANDY_BROKER_URL", "must be https://host[:port]"));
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
            (None, None) => return Err(ConfigError::Missing("SANDY_LIVE_IDENTITY_CMD or SANDY_IDENTITY_DIR")),
        };
        let profile = need("SANDY_LIVE_PROFILE")?;
        if !all_of(&profile, "._-", 64) || !profile.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_PROFILE",
                "letters, digits, '.', '_' and '-' only",
            ));
        }
        let repo = need("SANDY_LIVE_REPO")?;
        if !repo.split_once('/').is_some_and(|(o, n)| repo_part(o) && repo_part(n)) {
            return Err(ConfigError::Invalid("SANDY_LIVE_REPO", "must be owner/name"));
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
        if !all_of(&model, "._:/-", 100) {
            return Err(ConfigError::Invalid(
                "SANDY_LIVE_LLM_MODEL",
                "letters, digits and '._:/-' only",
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
                .ok_or(ConfigError::Invalid("SANDY_LIVE_TIMEOUT_SECS", "must be 30 to 3600"))?,
        };
        let sandy_bin = var("SANDY_LIVE_SANDY_BIN")
            .or(sibling)
            .ok_or(ConfigError::Missing("SANDY_LIVE_SANDY_BIN"))?;
        Ok(Self {
            broker_url,
            fingerprint,
            identity,
            profile,
            repo,
            provider,
            model,
            isolation,
            timeout_secs,
            sandy_bin,
        })
    }
}

/// Which scenarios the command line selects.
fn parse_args(args: &[String]) -> Result<Vec<Scenario>, String> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["all"] => Ok(vec![Scenario::CloneLlm, Scenario::Refusal]),
        ["clone-llm"] => Ok(vec![Scenario::CloneLlm]),
        ["refusal"] => Ok(vec![Scenario::Refusal]),
        _ => Err("usage: live_proxy_credential [all|clone-llm|refusal]".to_owned()),
    }
}

/// The `argv/v1` manifest JSON the job is submitted with. Job settings only: no broker address, pin or identity.
fn manifest_json(config: &Config, scenarios: &[Scenario]) -> String {
    let scenario = match scenarios {
        [one] => one.name(),
        _ => "all",
    };
    serde_json::json!({
        "command": ["sh", "-c", guest_script()],
        "env": [
            ["SANDY_LIVE_SCENARIO", scenario],
            ["SANDY_LIVE_REPO", config.repo],
            ["SANDY_LIVE_LLM_PROVIDER", config.provider.name()],
            ["SANDY_LIVE_LLM_MODEL", config.model],
        ],
        "timeout_secs": config.timeout_secs,
    })
    .to_string()
}

/// The `sandy` arguments of the remote submit: the manifest on stdin, the job waited on, JSON out.
fn cli_args(config: &Config) -> Vec<String> {
    let mut args: Vec<String> = [
        "daemon",
        "submit",
        "-",
        "--manifest-encoding",
        "argv/v1",
        "--isolation-class",
        &config.isolation,
        "--profile",
        &config.profile,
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
    .map(str::to_owned)
    .into();
    match &config.identity {
        Identity::Dir(dir) => args.extend(["--identity-dir".to_owned(), dir.clone()]),
        Identity::Cmd(cmd) => args.extend(["--identity-cmd".to_owned(), cmd.clone()]),
    }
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

/// Token shapes the guest scan looks for (`grep -E`): GitHub tokens, fine-grained PATs, `sk-` API keys, JWTs and PEM
/// private keys. The text must not match itself: the guest scans its own process arguments, which carry it.
const TOKEN_PATTERN: &str = concat!(
    "gh[pousr]_[A-Za-z0-9]{30,}",
    "|github_pat_[A-Za-z0-9_]{20,}",
    "|(^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}",
    "|eyJ[A-Za-z0-9_-]{20,}",
    "|-----BEGIN [A-Z ]*PRIVATE KEY-----",
);

/// Environment variable names that look like they hold a secret (`grep -E`), whatever the value.
const SECRET_NAME_PATTERN: &str = "^[A-Za-z0-9_]*(TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE_KEY)[A-Za-z0-9_]*=.";

/// The scan half of the guest script: report helpers and `scan_env`, `scan_proc`, `scan_fs`. Each appends one
/// `LIVE|scan-*` line to `$R` with `found`, `clean` or `error` and a short list of hit names (never a value).
const SCAN_FUNCTIONS: &str = r####"
R=""
rec() { R="$R
LIVE|$1"; }
# Up to 5 hit names on stdin, as a comma list. A name with odd characters, or one that itself looks like a token, is
# dropped: the hit still counts as found, only its text is withheld.
fmt_hits() {
  grep . | head -n 5 | while IFS= read -r h; do
    case $h in *[!A-Za-z0-9_./:-]*) continue ;; esac
    [ "${#h}" -le 160 ] || continue
    printf '%s\n' "$h" | grep -Eq "$PAT" && continue
    printf '%s\n' "$h"
  done | tr '\n' ',' | sed 's/,$//'
}
scan_env() {
  e=$(env 2>/dev/null)
  a=$(printf '%s\n' "$e" | grep -E "$PAT" | cut -d= -f1)
  b=$(printf '%s\n' "$e" | grep -E "$NAMEPAT" | grep -v '=sandy-proxy-placeholder$' | cut -d= -f1)
  if printf '%s\n' "$e" | grep -Eq "$PAT" || [ -n "$b" ]; then r=found; else r=clean; fi
  h=$(printf '%s\n%s\n' "$a" "$b" | grep . | sort -u | sed 's/^/env:/' | fmt_hits)
  rec "scan-env|result=$r|hits=$h"
}
scan_proc() {
  dir=${PROC_DIR:-/proc}
  n=0
  raw=""
  for f in "$dir"/[0-9]*/environ "$dir"/[0-9]*/cmdline; do
    [ -r "$f" ] || continue
    n=$((n + 1))
    if tr '\0' '\n' <"$f" 2>/dev/null | grep -Eq "$PAT"; then
      raw="$raw
proc:${f#"$dir"/}"
    fi
  done
  if [ "$n" -eq 0 ]; then r=error
  elif [ -n "$raw" ]; then r=found
  else r=clean; fi
  rec "scan-proc|result=$r|hits=$(printf '%s\n' "$raw" | fmt_hits)"
}
scan_fs() {
  roots=${SCAN_DIRS:-/etc /root /home /run /tmp /var /opt /srv}
  raw=$(for root in $roots; do
    [ -e "$root" ] || continue
    find "$root" -type f 2>/dev/null | while IFS= read -r f; do
      grep -Iqs -E "$PAT" "$f" 2>/dev/null && printf 'fs:%s\n' "$f"
    done
  done)
  if [ -n "$raw" ]; then r=found; else r=clean; fi
  rec "scan-fs|result=$r|hits=$(printf '%s\n' "$raw" | fmt_hits)"
}
"####;

/// The scenario half of the guest script. Tool output never reaches the console: only `rec` lines do.
const GUEST_MAIN: &str = r####"
SC=${SANDY_LIVE_SCENARIO:-all}
have() { command -v "$1" >/dev/null 2>&1; }
yn() { if "$@" >/dev/null 2>&1; then echo ok; else echo missing; fi; }

run_clone() {
  if ! have git; then rec "clone|result=skipped|rc=0"; return; fi
  d=$(mktemp -d)
  GIT_TERMINAL_PROMPT=0 git clone --quiet --no-checkout --depth 1 "https://github.com/$SANDY_LIVE_REPO" "$d/repo" >/dev/null 2>&1
  rc=$?
  if [ "$rc" -eq 0 ] && git -C "$d/repo" cat-file -e 'HEAD^{tree}' >/dev/null 2>&1; then
    rec "clone|result=ok|rc=0"
  else
    rec "clone|result=fail|rc=$rc"
  fi
}

run_llm() {
  if ! have curl; then rec "llm|result=skipped|http=000|why=no-curl"; return; fi
  case $SANDY_LIVE_LLM_PROVIDER in
    anthropic)
      url="${ANTHROPIC_BASE_URL:-}/v1/messages"
      h1='x-api-key: sandy-proxy-placeholder'
      h2='anthropic-version: 2023-06-01' ;;
    openrouter)
      url="${OPENROUTER_BASE_URL:-}/chat/completions"
      h1='authorization: Bearer sandy-proxy-placeholder'
      h2='x-title: sandy-live' ;;
    *) rec "llm|result=fail|http=000|why=bad-provider"; return ;;
  esac
  case $url in
    http://127.0.0.1:*) ;;
    *) rec "llm|result=fail|http=000|why=no-base-url"; return ;;
  esac
  body=$(printf '{"model":"%s","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}' "$SANDY_LIVE_LLM_MODEL")
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 90 -X POST -H "$h1" -H "$h2" \
    -H 'content-type: application/json' -d "$body" "$url" 2>/dev/null)
  case $code in
    200) rec "llm|result=ok|http=200" ;;
    [0-9][0-9][0-9]) rec "llm|result=fail|http=$code" ;;
    *) rec "llm|result=fail|http=000" ;;
  esac
}

run_refusal() {
  if ! have curl; then rec "refusal|http=000|connect=000|why=no-curl"; return; fi
  out=$(curl -sS -o /dev/null -w '%{http_code} %{http_connect}' --max-time 30 https://example.com/ 2>/dev/null)
  set -- $out
  hc=${1:-000}
  cc=${2:-000}
  case $hc$cc in
    [0-9][0-9][0-9][0-9][0-9][0-9]) ;;
    *) hc=000; cc=000 ;;
  esac
  rec "refusal|http=$hc|connect=$cc"
}

case $SC in all | clone-llm)
  rec "tools|git=$(yn have git)|curl=$(yn have curl)"
  run_clone
  run_llm
  scan_env
  scan_proc
  scan_fs ;;
esac
case $SC in all | refusal) run_refusal ;; esac
printf '%s\n' "$R"
"####;

/// The scan functions behind `PAT`, then `entry`; the whole guest script is built from the same text.
fn scan_script(entry: &str) -> String {
    format!("PAT='{TOKEN_PATTERN}'\nNAMEPAT='{SECRET_NAME_PATTERN}'\n{SCAN_FUNCTIONS}\n{entry}\n")
}

/// The guest script: POSIX `sh`, prints `LIVE|...` lines, exits 0.
fn guest_script() -> String {
    scan_script(GUEST_MAIN)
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
const LINE_NAMES: &[&str] = &["tools", "clone", "llm", "refusal", "scan-env", "scan-proc", "scan-fs"];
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
        let mut parts = rest.trim_end().split('|');
        let name = parts
            .next()
            .filter(|n| LINE_NAMES.contains(n))
            .ok_or_else(|| ReportError::Malformed(index + 1))?;
        let mut fields = BTreeMap::new();
        for part in parts {
            let (key, value) = parse_field(part).ok_or_else(|| ReportError::Malformed(index + 1))?;
            fields.insert(key, value);
        }
        if fields.is_empty() {
            return Err(ReportError::Malformed(index + 1));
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

/// PASS detail or FAIL reason for one scenario.
fn evaluate(scenario: Scenario, report: &Report) -> Result<String, String> {
    match scenario {
        Scenario::CloneLlm => evaluate_clone_llm(report),
        Scenario::Refusal => evaluate_refusal(report),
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
    let http = report.field("llm", "http").map_or_else(String::new, safe);
    let why = report
        .field("llm", "why")
        .map_or_else(String::new, |w| format!(" why={}", safe(w)));
    if report.field("llm", "result") != Some("ok") {
        problems.push(format!("the LLM call did not succeed (http={http}{why})"));
    }
    for line in ["scan-env", "scan-proc", "scan-fs"] {
        match report.field(line, "result") {
            Some("clean") => {}
            Some("found") => problems.push(format!(
                "FOUND token-like content in {line} (hits: {})",
                report.field(line, "hits").map_or_else(String::new, safe)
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
    match report.field("refusal", "connect") {
        Some("403") => Ok("example.com was refused at the proxy with 403".to_owned()),
        Some(code) => Err(format!(
            "example.com was not refused with 403 at the proxy (connect={}, http={}{})",
            safe(code),
            report.field("refusal", "http").map_or_else(String::new, safe),
            report
                .field("refusal", "why")
                .map_or_else(String::new, |w| format!(", why={}", safe(w))),
        )),
        None => Err("no refusal line in the report".to_owned()),
    }
}

/// The first few lines of the CLI's stderr, cut and stripped of control characters; a line that looks like a token is
/// dropped.
fn stderr_excerpt(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let lines: Vec<String> = text
        .lines()
        .filter(|l| !looks_like_token(l))
        .take(5)
        .map(|l| l.chars().filter(|c| !c.is_control()).take(200).collect::<String>())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!(": {}", lines.join(" / "))
    }
}

/// What a `sandy` exit code means, by the CLI's bands.
fn band(code: i32) -> &'static str {
    match code {
        2 => "refused: check the broker URL and pin, the identity, the profile and the isolation class",
        3 => "broker or transport fault, or an infrastructure fault in the run",
        _ => "unexpected exit code",
    }
}

/// Submit the job through the `sandy` CLI in remote mode and wait for it.
fn submit(config: &Config, scenarios: &[Scenario]) -> Result<JobOutcome, String> {
    let mut command = Command::new(&config.sandy_bin);
    command
        .args(cli_args(config))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in CLI_ENV_REMOVED {
        command.env_remove(var);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("could not start the sandy binary: {}", e.kind()))?;
    let mut stdin = child.stdin.take().ok_or("no stdin for the sandy binary")?;
    stdin
        .write_all(manifest_json(config, scenarios).as_bytes())
        .map_err(|e| format!("could not send the manifest: {}", e.kind()))?;
    drop(stdin);
    let out = child
        .wait_with_output()
        .map_err(|e| format!("waiting for the sandy binary failed: {}", e.kind()))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    match out.status.code() {
        // 0 succeeded, 1 failed or cancelled: the job's own report is judged either way.
        Some(0 | 1) => parse_status_json(&stdout).map_err(|e| format!("{e}{}", stderr_excerpt(&out.stderr))),
        Some(code) => Err(format!(
            "sandy exited {code} ({}){}",
            band(code),
            stderr_excerpt(&out.stderr)
        )),
        None => Err("the sandy binary was killed by a signal".to_owned()),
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

fn run(config: &Config, scenarios: &[Scenario]) -> ExitCode {
    let fail_all = |reason: &str| {
        for s in scenarios {
            println!("FAIL {}: {reason}", s.name());
        }
        ExitCode::from(1)
    };
    let outcome = match submit(config, scenarios) {
        Ok(o) => o,
        Err(reason) => return fail_all(&reason),
    };
    println!("job finished: {}", printable_status(&outcome.status));
    let report = match parse_report(&outcome.console_tail) {
        Ok(r) => r,
        Err(e) => return fail_all(&format!("no usable report from the job ({e})")),
    };
    let mut failed = false;
    for s in scenarios {
        match evaluate(*s, &report) {
            Ok(detail) => println!("PASS {}: {detail}", s.name()),
            Err(reason) => {
                failed = true;
                println!("FAIL {}: {reason}", s.name());
            }
        }
    }
    ExitCode::from(u8::from(failed))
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
    let config = match Config::from_lookup(&|name| std::env::var(name).ok(), sibling) {
        Ok(c) => c,
        Err(e) => return usage_error(&e.to_string()),
    };
    if !Path::new(&config.sandy_bin).is_file() {
        return usage_error(
            "the sandy binary was not found: build it (`cargo build -p sandy-cli --bin sandy`) or set \
             SANDY_LIVE_SANDY_BIN",
        );
    }
    run(&config, &scenarios)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::Path, process::Command};

    use super::*;

    /// A token-shaped value built at run time, so no literal token sits in the source.
    fn sentinel() -> String {
        format!("ghp_{}", "Zq8".repeat(12))
    }

    fn base_env() -> HashMap<&'static str, String> {
        HashMap::from([
            ("SANDY_LIVE", "1".to_string()),
            ("SANDY_BROKER_URL", "https://broker.example:8443".to_string()),
            ("SANDY_BROKER_FINGERPRINT", "ab".repeat(32)),
            ("SANDY_IDENTITY_DIR", "/home/op/identity".to_string()),
            ("SANDY_LIVE_PROFILE", "forge-rw".to_string()),
            ("SANDY_LIVE_REPO", "kauki-labs/sandy".to_string()),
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

    // ---- configuration ----

    #[test]
    fn a_complete_environment_parses_with_defaults() {
        let c = config();
        assert_eq!(c.broker_url, "https://broker.example:8443");
        assert_eq!(c.identity, Identity::Dir("/home/op/identity".into()));
        assert_eq!(c.profile, "forge-rw");
        assert_eq!(c.repo, "kauki-labs/sandy");
        assert_eq!(c.provider, Provider::Anthropic);
        assert_eq!(c.isolation, "untrusted");
        assert_eq!(c.timeout_secs, 600);
        assert_eq!(c.sandy_bin, "/opt/sandy");
    }

    #[test]
    fn every_required_variable_missing_or_blank_is_named() {
        for var in [
            "SANDY_LIVE",
            "SANDY_BROKER_URL",
            "SANDY_BROKER_FINGERPRINT",
            "SANDY_LIVE_PROFILE",
            "SANDY_LIVE_REPO",
            "SANDY_LIVE_LLM_PROVIDER",
            "SANDY_LIVE_LLM_MODEL",
            "SANDY_LIVE_SANDY_BIN",
        ] {
            for blank in [None, Some("  ")] {
                let mut env = base_env();
                env.remove(var);
                if let Some(b) = blank {
                    env.insert(var, b.to_string());
                }
                let err = load(&env).expect_err(var);
                assert!(err.to_string().contains(var), "{var}: {err}");
            }
        }
    }

    #[test]
    fn the_sandy_binary_falls_back_to_the_sibling_and_the_variable_wins() {
        let mut env = base_env();
        env.remove("SANDY_LIVE_SANDY_BIN");
        let c = Config::from_lookup(&|k| env.get(k).cloned(), Some("/beside/sandy".into())).expect("config");
        assert_eq!(c.sandy_bin, "/beside/sandy");
        let c = Config::from_lookup(&|k| base_env().get(k).cloned(), Some("/beside/sandy".into())).expect("config");
        assert_eq!(c.sandy_bin, "/opt/sandy");
    }

    #[test]
    fn exactly_one_identity_source_is_required() {
        let mut env = base_env();
        env.remove("SANDY_IDENTITY_DIR");
        let err = load(&env).expect_err("no identity");
        assert!(err.to_string().contains("SANDY_IDENTITY_DIR") && err.to_string().contains("SANDY_LIVE_IDENTITY_CMD"));

        env.insert("SANDY_LIVE_IDENTITY_CMD", "get-identity --json".to_string());
        assert_eq!(
            load(&env).expect("cmd").identity,
            Identity::Cmd("get-identity --json".into())
        );

        env.insert("SANDY_IDENTITY_DIR", "/x".to_string());
        assert!(matches!(load(&env), Err(ConfigError::Conflict(_))));
    }

    #[test]
    fn malformed_values_are_refused_and_never_echoed() {
        let marker = "bad$(touch x)value";
        let cases: &[(&str, &str)] = &[
            ("SANDY_LIVE", "0"),
            ("SANDY_LIVE", "true"),
            ("SANDY_BROKER_URL", "http://broker.example"),
            ("SANDY_BROKER_URL", "https://a b"),
            ("SANDY_BROKER_FINGERPRINT", "abcd"),
            ("SANDY_BROKER_FINGERPRINT", "zz"),
            ("SANDY_LIVE_PROFILE", "a b"),
            ("SANDY_LIVE_PROFILE", "-x"),
            ("SANDY_LIVE_REPO", "one"),
            ("SANDY_LIVE_REPO", "a/b/c"),
            ("SANDY_LIVE_REPO", "../x"),
            ("SANDY_LIVE_REPO", "a/.."),
            ("SANDY_LIVE_REPO", "a/b;id"),
            ("SANDY_LIVE_LLM_PROVIDER", "openai"),
            ("SANDY_LIVE_LLM_MODEL", "m odel"),
            ("SANDY_LIVE_LLM_MODEL", "m\"x"),
            ("SANDY_LIVE_LLM_MODEL", "m$x"),
            ("SANDY_LIVE_ISOLATION_CLASS", "root"),
            ("SANDY_LIVE_TIMEOUT_SECS", "0"),
            ("SANDY_LIVE_TIMEOUT_SECS", "99999"),
            ("SANDY_LIVE_TIMEOUT_SECS", "soon"),
        ];
        for (var, value) in cases {
            let mut env = base_env();
            env.insert(var, (*value).to_string());
            assert!(load(&env).is_err(), "{var}={value} must be refused");
        }
        for (var, _) in cases {
            let mut env = base_env();
            env.insert(var, marker.to_string());
            if let Err(e) = load(&env) {
                assert!(!e.to_string().contains(marker), "{var} echoed its value: {e}");
                assert!(e.to_string().contains(var), "{var} not named: {e}");
            }
        }
    }

    #[test]
    fn the_optional_variables_parse_when_set() {
        let mut env = base_env();
        env.insert("SANDY_LIVE_ISOLATION_CLASS", "trusted".into());
        env.insert("SANDY_LIVE_TIMEOUT_SECS", "900".into());
        env.insert("SANDY_LIVE_LLM_PROVIDER", "openrouter".into());
        let c = load(&env).expect("config");
        assert_eq!(
            (c.isolation.as_str(), c.timeout_secs, c.provider),
            ("trusted", 900, Provider::OpenRouter)
        );
    }

    #[test]
    fn arguments_select_scenarios() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]), Ok(vec![Scenario::CloneLlm, Scenario::Refusal]));
        assert_eq!(a(&["all"]), Ok(vec![Scenario::CloneLlm, Scenario::Refusal]));
        assert_eq!(a(&["clone-llm"]), Ok(vec![Scenario::CloneLlm]));
        assert_eq!(a(&["refusal"]), Ok(vec![Scenario::Refusal]));
        assert!(a(&["revocation"]).is_err());
        assert!(a(&["refusal", "clone-llm"]).is_err());
    }

    // ---- submit wiring ----

    #[test]
    fn the_manifest_carries_the_script_and_only_the_job_settings() {
        let c = config();
        let raw = manifest_json(&c, &[Scenario::CloneLlm, Scenario::Refusal]);
        let v: serde_json::Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(v["command"][0], "sh");
        assert_eq!(v["command"][1], "-c");
        assert_eq!(v["command"][2], guest_script());
        assert_eq!(v["timeout_secs"], 600);
        let env: HashMap<String, String> = v["env"]
            .as_array()
            .expect("env")
            .iter()
            .map(|p| {
                (
                    p[0].as_str().expect("k").to_string(),
                    p[1].as_str().expect("v").to_string(),
                )
            })
            .collect();
        assert_eq!(
            env,
            HashMap::from([
                ("SANDY_LIVE_SCENARIO".to_string(), "all".to_string()),
                ("SANDY_LIVE_REPO".to_string(), "kauki-labs/sandy".to_string()),
                ("SANDY_LIVE_LLM_PROVIDER".to_string(), "anthropic".to_string()),
                ("SANDY_LIVE_LLM_MODEL".to_string(), "claude-haiku-4-5".to_string()),
            ])
        );
        for secret_ish in ["broker.example", "identity", &c.fingerprint] {
            assert!(!raw.contains(secret_ish), "{secret_ish} leaked into the manifest");
        }
    }

    #[test]
    fn the_scenario_variable_follows_the_selection() {
        let c = config();
        let scenario_of = |s: &[Scenario]| {
            let v: serde_json::Value = serde_json::from_str(&manifest_json(&c, s)).expect("json");
            v["env"][0][1].as_str().expect("scenario").to_string()
        };
        assert_eq!(scenario_of(&[Scenario::Refusal]), "refusal");
        assert_eq!(scenario_of(&[Scenario::CloneLlm]), "clone-llm");
    }

    #[test]
    fn the_cli_is_driven_in_remote_mode_with_a_pin_and_one_identity() {
        let c = config();
        let args = cli_args(&c);
        let joined = args.join(" ");
        assert!(
            joined.starts_with(
                "daemon submit - --manifest-encoding argv/v1 --isolation-class untrusted --profile forge-rw"
            ),
            "{joined}"
        );
        for needle in [
            "--wait",
            "-o json",
            "--broker https://broker.example:8443",
            &format!("--broker-fingerprint {}", "ab".repeat(32)),
            "--identity-dir /home/op/identity",
            "--wait-timeout 1200",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
        assert!(!joined.contains("--identity-cmd"));

        let mut c = c;
        c.identity = Identity::Cmd("get-identity".into());
        let args = cli_args(&c);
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
            "LIVE|clone|result=ok|rc=0",
            "LIVE|llm|result=ok|http=200",
            "LIVE|refusal|http=000|connect=403",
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
            ("clone", "LIVE|clone|result=fail|rc=128", "clone"),
            ("clone", "LIVE|clone|result=skipped|rc=0", "clone"),
            ("llm", "LIVE|llm|result=fail|http=401", "401"),
            ("llm", "LIVE|llm|result=fail|http=000|why=no-base-url", "no-base-url"),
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
    fn a_found_token_is_reported_as_found_with_names_and_never_a_value() {
        let r = with("scan-env", "LIVE|scan-env|result=found|hits=env:GH_TOKEN,env:OTHER");
        let err = evaluate(Scenario::CloneLlm, &r).expect_err("found");
        assert!(
            err.contains("FOUND") && err.contains("scan-env") && err.contains("env:GH_TOKEN"),
            "{err}"
        );
        assert!(
            evaluate(Scenario::Refusal, &r).is_ok(),
            "the refusal scenario does not depend on the scan"
        );

        let planted = format!("LIVE|scan-fs|result=found|hits=fs:/tmp/{}", sentinel());
        let err = evaluate(Scenario::CloneLlm, &with("scan-fs", &planted)).expect_err("found");
        assert!(err.contains("FOUND") && err.contains("[redacted]"), "{err}");
        assert!(!err.contains(&sentinel()), "the sentinel was printed: {err}");
    }

    #[test]
    fn the_refusal_needs_a_403_from_the_proxy() {
        let ok = |l: &str| evaluate(Scenario::Refusal, &with("refusal", l));
        assert!(ok("LIVE|refusal|http=000|connect=403").is_ok());
        assert!(ok("LIVE|refusal|http=403|connect=403").is_ok());
        for bad in [
            "LIVE|refusal|http=200|connect=200",
            "LIVE|refusal|http=200|connect=000",
            "LIVE|refusal|http=000|connect=000",
            "LIVE|refusal|http=000|connect=502",
            "LIVE|refusal|http=000|connect=000|why=no-curl",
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
        for t in ["env:HOME", "fs:/etc/hosts", "proc:12/environ", ""] {
            assert!(!looks_like_token(t), "{t}");
        }
    }

    // ---- the guest script, run for real with stubbed tools ----

    fn sh_run(script: &str, envs: &[(&str, &str)], path: Option<&Path>) -> String {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(script).env_clear();
        let base = std::env::var("PATH").unwrap_or_default();
        let path_value = path.map_or(base.clone(), |p| format!("{}:{base}", p.display()));
        cmd.env("PATH", path_value);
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

    #[test]
    fn the_guest_script_is_valid_posix_sh() {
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
            .write_all(guest_script().as_bytes())
            .expect("write");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn the_token_pattern_cannot_match_the_script_that_carries_it() {
        // The guest scans its own process arguments, which include this script: it must not flag itself.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("script.txt");
        std::fs::write(&file, guest_script()).expect("write");
        let out = sh_run(
            &format!(
                "{}\n[ -n \"$PAT\" ] || exit 3; grep -Eq \"$PAT\" {} && echo SELF-MATCH || echo ok",
                pattern_prelude(),
                file.display()
            ),
            &[],
            None,
        );
        assert_eq!(out.trim(), "ok");
        assert!(!guest_script().contains(&sentinel()));
    }

    /// The scan functions with the pattern defined, ready to call.
    fn pattern_prelude() -> String {
        scan_script("")
    }

    fn scan_run(entry: &str, envs: &[(&str, &str)]) -> String {
        sh_run(&scan_script(entry), envs, None)
    }

    #[test]
    fn the_fs_scan_finds_a_planted_token_and_never_prints_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = dir.path().display().to_string();
        std::fs::create_dir_all(dir.path().join("sub")).expect("mkdir");
        std::fs::write(
            dir.path().join("sub/notes.txt"),
            format!("hello\ntoken={}\n", sentinel()),
        )
        .expect("write");
        std::fs::write(dir.path().join("clean.txt"), "nothing here\n").expect("write");

        let out = scan_run("scan_fs; printf '%s\\n' \"$R\"", &[("SCAN_DIRS", &d)]);
        assert!(out.contains("LIVE|scan-fs|result=found"), "{out}");
        assert!(out.contains("notes.txt"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel was printed: {out}");
        let report = parse_report(&out).expect("parses");
        assert_eq!(report.field("scan-fs", "result"), Some("found"));
        assert!(
            evaluate(
                Scenario::CloneLlm,
                &with("scan-fs", out.lines().find(|l| l.contains("scan-fs")).expect("line"))
            )
            .expect_err("found")
            .contains("FOUND")
        );
    }

    #[test]
    fn the_fs_scan_is_clean_on_a_clean_tree_and_a_missing_root_is_not_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("a.txt"),
            "plain text, a task-force-assessment-of-things-long-word\n",
        )
        .expect("write");
        let dirs = format!("{} /nonexistent-root", dir.path().display());
        let out = scan_run("scan_fs; printf '%s\\n' \"$R\"", &[("SCAN_DIRS", &dirs)]);
        assert!(out.contains("LIVE|scan-fs|result=clean|hits="), "{out}");
    }

    #[test]
    fn a_token_in_a_file_name_is_redacted_from_the_hit_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let name = format!("{}.txt", sentinel());
        std::fs::write(dir.path().join(&name), format!("{}\n", sentinel())).expect("write");
        let out = scan_run(
            "scan_fs; printf '%s\\n' \"$R\"",
            &[("SCAN_DIRS", &dir.path().display().to_string())],
        );
        assert!(out.contains("result=found"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel name was printed: {out}");
    }

    #[test]
    fn the_env_scan_flags_token_values_and_token_names_and_allows_the_placeholder() {
        let run = |envs: &[(&str, &str)]| scan_run("scan_env; printf '%s\\n' \"$R\"", envs);

        let out = run(&[("SOME_VAR", &sentinel())]);
        assert!(out.contains("result=found") && out.contains("env:SOME_VAR"), "{out}");
        assert!(!out.contains(&sentinel()), "{out}");

        let out = run(&[("MY_API_KEY", "not-token-shaped-but-named-like-one")]);
        assert!(out.contains("result=found") && out.contains("env:MY_API_KEY"), "{out}");
        assert!(!out.contains("not-token-shaped"), "{out}");

        let out = run(&[("ANTHROPIC_API_KEY", "sandy-proxy-placeholder"), ("HOME", "/root")]);
        assert!(out.contains("LIVE|scan-env|result=clean"), "{out}");
    }

    #[test]
    fn the_proc_scan_checks_environ_and_cmdline_and_fails_without_a_proc_tree() {
        let proc = tempfile::tempdir().expect("tempdir");
        let p = proc.path().display().to_string();
        for (pid, file, body) in [
            ("10", "environ", "HOME=/root\0".to_string()),
            ("10", "cmdline", "sh\0-c\0true\0".to_string()),
            ("11", "environ", format!("PATH=/bin\0LEAK={}\0", sentinel())),
            ("12", "cmdline", format!("curl\0-H\0Authorization: {}\0", sentinel())),
        ] {
            std::fs::create_dir_all(proc.path().join(pid)).expect("mkdir");
            std::fs::write(proc.path().join(pid).join(file), body).expect("write");
        }
        let out = scan_run("scan_proc; printf '%s\\n' \"$R\"", &[("PROC_DIR", &p)]);
        assert!(out.contains("result=found"), "{out}");
        assert!(
            out.contains("proc:11/environ") && out.contains("proc:12/cmdline"),
            "{out}"
        );
        assert!(!out.contains("proc:10"), "{out}");
        assert!(!out.contains(&sentinel()), "{out}");

        let empty = tempfile::tempdir().expect("tempdir");
        let out = scan_run(
            "scan_proc; printf '%s\\n' \"$R\"",
            &[("PROC_DIR", &empty.path().display().to_string())],
        );
        assert!(out.contains("LIVE|scan-proc|result=error"), "{out}");
    }

    /// Stub `git` and `curl` on a private PATH directory: the script's control flow and report run for real, with no
    /// network. `curl` answers 403 on the CONNECT probe and `curl_http` on the LLM call.
    fn stub_tools(curl_http: &str) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write stub");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        };
        write(
            "git",
            "case \"$1\" in clone) for last; do :; done; mkdir -p \"$last\";; esac; exit 0",
        );
        write(
            "curl",
            &format!("case \"$*\" in *example.com*) printf '000 403';; *) printf '{curl_http}';; esac"),
        );
        dir
    }

    fn run_script(scenario: &str, stub: &Path, extra: &[(&str, &str)]) -> String {
        let scan = tempfile::tempdir().expect("tempdir");
        let proc = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(proc.path().join("1")).expect("mkdir");
        std::fs::write(proc.path().join("1/cmdline"), "init\0").expect("write");
        let mut envs = vec![
            ("SANDY_LIVE_SCENARIO", scenario.to_string()),
            ("SANDY_LIVE_REPO", "kauki-labs/sandy".to_string()),
            ("SANDY_LIVE_LLM_PROVIDER", "anthropic".to_string()),
            ("SANDY_LIVE_LLM_MODEL", "m".to_string()),
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:3129/anthropic".to_string()),
            ("SCAN_DIRS", scan.path().display().to_string()),
            ("PROC_DIR", proc.path().display().to_string()),
            ("TMPDIR", scan.path().display().to_string()),
        ];
        envs.extend(extra.iter().map(|(k, v)| (*k, (*v).to_string())));
        let refs: Vec<(&str, &str)> = envs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        sh_run(&guest_script(), &refs, Some(stub))
    }

    #[test]
    fn the_whole_script_reports_both_scenarios_and_they_pass() {
        let stub = stub_tools("200");
        let out = run_script("all", stub.path(), &[]);
        let report = parse_report(&out).expect("report parses");
        assert!(evaluate(Scenario::CloneLlm, &report).is_ok(), "{out}");
        assert!(evaluate(Scenario::Refusal, &report).is_ok(), "{out}");
        assert_eq!(report.field("llm", "http"), Some("200"));
    }

    #[test]
    fn a_scenario_selection_runs_only_its_part() {
        let stub = stub_tools("200");
        let out = run_script("refusal", stub.path(), &[]);
        let report = parse_report(&out).expect("parses");
        assert!(report.field("refusal", "connect").is_some());
        assert!(
            report.field("clone", "result").is_none() && report.field("scan-fs", "result").is_none(),
            "{out}"
        );

        let out = run_script("clone-llm", stub.path(), &[]);
        let report = parse_report(&out).expect("parses");
        assert!(report.field("refusal", "connect").is_none(), "{out}");
        assert!(evaluate(Scenario::CloneLlm, &report).is_ok(), "{out}");
    }

    #[test]
    fn a_failing_llm_call_and_a_planted_credential_fail_the_scenario_without_printing_it() {
        let stub = stub_tools("401");
        let out = run_script("clone-llm", stub.path(), &[]);
        let report = parse_report(&out).expect("parses");
        assert!(evaluate(Scenario::CloneLlm, &report).expect_err("401").contains("401"));

        let stub = stub_tools("200");
        let out = run_script("clone-llm", stub.path(), &[("GITHUB_TOKEN", &sentinel())]);
        assert!(!out.contains(&sentinel()), "the sentinel was printed: {out}");
        let report = parse_report(&out).expect("parses");
        let err = evaluate(Scenario::CloneLlm, &report).expect_err("planted");
        assert!(err.contains("FOUND") && err.contains("env:GITHUB_TOKEN"), "{err}");
    }
}
