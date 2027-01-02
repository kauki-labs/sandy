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
//! - `refusal`: the job opens a CONNECT tunnel to `example.com`, a host outside the profile's egress preset; the
//!   proxy must answer 403.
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

use std::process::ExitCode;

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
        todo!()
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

impl std::fmt::Display for ConfigError {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!()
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
    provider: Provider,
    model: String,
    isolation: String,
    timeout_secs: u32,
    sandy_bin: String,
}

impl Config {
    /// Read the configuration through `get` (the environment in `main`). `sibling` is the `sandy` binary beside this
    /// one, used when `SANDY_LIVE_SANDY_BIN` is unset.
    fn from_lookup(_get: &dyn Fn(&str) -> Option<String>, _sibling: Option<String>) -> Result<Self, ConfigError> {
        todo!()
    }
}

/// Which scenarios the command line selects.
fn parse_args(_args: &[String]) -> Result<Vec<Scenario>, String> {
    todo!()
}

/// The `argv/v1` manifest JSON the job is submitted with.
fn manifest_json(_config: &Config, _scenarios: &[Scenario]) -> String {
    todo!()
}

/// The `sandy` arguments of the remote submit.
fn cli_args(_config: &Config) -> Vec<String> {
    todo!()
}

/// Variables removed from the child's environment so the flags alone decide the transport.
const CLI_ENV_REMOVED: &[&str] = &[];

/// The scan functions behind `PAT`, then `entry`; the whole guest script is built from the same text.
fn scan_script(_entry: &str) -> String {
    todo!()
}

/// The guest script: POSIX `sh`, prints `LIVE|...` lines, exits 0.
fn guest_script() -> String {
    todo!()
}

/// One parsed `LIVE|name|k=v|...` report.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    lines: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
}

impl Report {
    fn field(&self, _line: &str, _key: &str) -> Option<&str> {
        todo!()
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

/// Parse the console tail. Only whitelisted line names, keys and value characters are accepted.
fn parse_report(_console: &str) -> Result<Report, ReportError> {
    todo!()
}

/// The job's terminal state and console, from the CLI's `-o json` stdout.
#[derive(Debug, PartialEq, Eq)]
struct JobOutcome {
    status: String,
    console_tail: String,
}

fn parse_status_json(_stdout: &str) -> Result<JobOutcome, String> {
    todo!()
}

/// PASS detail or FAIL reason for one scenario.
fn evaluate(_scenario: Scenario, _report: &Report) -> Result<String, String> {
    todo!()
}

/// True when `text` carries a token-shaped prefix; such text is never printed.
fn looks_like_token(_text: &str) -> bool {
    todo!()
}

fn main() -> ExitCode {
    ExitCode::from(2)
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
        assert_eq!((c.isolation.as_str(), c.timeout_secs, c.provider), ("trusted", 900, Provider::OpenRouter));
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
            .map(|p| (p[0].as_str().expect("k").to_string(), p[1].as_str().expect("v").to_string()))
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
            joined.starts_with("daemon submit - --manifest-encoding argv/v1 --isolation-class untrusted --profile forge-rw"),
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
        for var in ["SANDY_SOCK", "SANDY_BROKER_URL", "SANDY_BROKER_FINGERPRINT", "SANDY_IDENTITY_DIR"] {
            assert!(CLI_ENV_REMOVED.contains(&var), "{var}");
        }
    }

    // ---- the report ----

    const GOOD: &str = "boot noise\r\n\
        [ 12.0] LIVE|tools|git=ok|curl=ok\r\n\
        LIVE|clone|result=ok|rc=0\n\
        LIVE|llm|result=ok|http=200\n\
        LIVE|refusal|http=000|connect=403\n\
        LIVE|scan-env|result=clean|hits=\n\
        LIVE|scan-proc|result=clean|hits=\n\
        LIVE|scan-fs|result=clean|hits=\n\
        shutdown noise\n";

    fn good() -> Report {
        parse_report(GOOD).expect("good report")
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
        let long = format!("LIVE|scan-fs|hits={}", "a".repeat(401));
        assert!(matches!(parse_report(&long), Err(ReportError::Malformed(1))));
    }

    #[test]
    fn the_cli_json_yields_the_console_tail() {
        let out = r#"{"job_id":"j1","status":"JOB_STATUS_SUCCEEDED","exit_code":0,"console_tail":"LIVE|x\n","result":null}"#;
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
        let text: String = GOOD
            .lines()
            .map(|l| if l.contains(&format!("LIVE|{line}|")) { replacement } else { l })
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
        assert!(evaluate(Scenario::CloneLlm, &r).expect_err("missing").contains("scan-proc"));
        let mut r = good();
        r.lines.remove("clone");
        assert!(evaluate(Scenario::CloneLlm, &r).is_err());
    }

    #[test]
    fn a_found_token_is_reported_as_found_with_names_and_never_a_value() {
        let r = with("scan-env", "LIVE|scan-env|result=found|hits=env:GH_TOKEN,env:OTHER");
        let err = evaluate(Scenario::CloneLlm, &r).expect_err("found");
        assert!(err.contains("FOUND") && err.contains("scan-env") && err.contains("env:GH_TOKEN"), "{err}");
        assert!(evaluate(Scenario::Refusal, &r).is_ok(), "the refusal scenario does not depend on the scan");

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
        for t in [sentinel(), "github_pat_abc".into(), "x-sk-ant-abc".into(), "eyJhbGciOi".into(), "PRIVATE KEY".into()] {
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
        assert!(out.status.success(), "script failed: {}", String::from_utf8_lossy(&out.stderr));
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
        child.stdin.take().expect("stdin").write_all(guest_script().as_bytes()).expect("write");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn the_token_pattern_cannot_match_the_script_that_carries_it() {
        // The guest scans its own process arguments, which include this script: it must not flag itself.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("script.txt");
        std::fs::write(&file, guest_script()).expect("write");
        let out = sh_run(
            &format!("{}\n[ -n \"$PAT\" ] || exit 3; grep -Eq \"$PAT\" {} && echo SELF-MATCH || echo ok", pattern_prelude(), file.display()),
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
        std::fs::write(dir.path().join("sub/notes.txt"), format!("hello\ntoken={}\n", sentinel())).expect("write");
        std::fs::write(dir.path().join("clean.txt"), "nothing here\n").expect("write");

        let out = scan_run("scan_fs; printf '%s\\n' \"$R\"", &[("SCAN_DIRS", &d)]);
        assert!(out.contains("LIVE|scan-fs|result=found"), "{out}");
        assert!(out.contains("notes.txt"), "{out}");
        assert!(!out.contains(&sentinel()), "the sentinel was printed: {out}");
        let report = parse_report(&out).expect("parses");
        assert_eq!(report.field("scan-fs", "result"), Some("found"));
        assert!(evaluate(Scenario::CloneLlm, &with("scan-fs", out.lines().find(|l| l.contains("scan-fs")).expect("line")))
            .expect_err("found")
            .contains("FOUND"));
    }

    #[test]
    fn the_fs_scan_is_clean_on_a_clean_tree_and_a_missing_root_is_not_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("a.txt"), "plain text, a task-force-assessment-of-things-long-word\n").expect("write");
        let dirs = format!("{} /nonexistent-root", dir.path().display());
        let out = scan_run("scan_fs; printf '%s\\n' \"$R\"", &[("SCAN_DIRS", &dirs)]);
        assert!(out.contains("LIVE|scan-fs|result=clean|hits="), "{out}");
    }

    #[test]
    fn a_token_in_a_file_name_is_redacted_from_the_hit_list() {
        let dir = tempfile::tempdir().expect("tempdir");
        let name = format!("{}.txt", sentinel());
        std::fs::write(dir.path().join(&name), format!("{}\n", sentinel())).expect("write");
        let out = scan_run("scan_fs; printf '%s\\n' \"$R\"", &[("SCAN_DIRS", &dir.path().display().to_string())]);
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
        assert!(out.contains("proc:11/environ") && out.contains("proc:12/cmdline"), "{out}");
        assert!(!out.contains("proc:10"), "{out}");
        assert!(!out.contains(&sentinel()), "{out}");

        let empty = tempfile::tempdir().expect("tempdir");
        let out = scan_run("scan_proc; printf '%s\\n' \"$R\"", &[("PROC_DIR", &empty.path().display().to_string())]);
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
            &format!(
                "case \"$*\" in *example.com*) printf '000 403';; *) printf '{curl_http}';; esac"
            ),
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
        assert!(report.field("clone", "result").is_none() && report.field("scan-fs", "result").is_none(), "{out}");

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
