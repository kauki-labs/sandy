//! Every broker route the CLI has a command for, over the remote transport (Refs #998): status, list, cancel, wait,
//! submit with `--wait`, `run`, and attach (the attach and stream routes). Each test runs the `sandy` binary against a
//! stand-in broker that completes the real mutual-TLS handshake; the broker's authorization is not under test.
//!
//! Routes with no command on the local socket either (environments, `tasks end`, the output reader) have no test:
//! the README lists them as known limits.

#[path = "common/broker.rs"]
mod broker;

use std::{
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use base64::Engine as _;
use broker::{Canned, Framing, Handler, Seen, TestBroker, start_with};
use sandy_test_support::pki::Ca;
use serde_json::{Value, json};

const OPERATOR: &str = "spiffe://kauki.xyz/operator/alice";
const SENTINEL: &str = "SENTINELKEYBYTES";
const TICKET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn identity_dir(ca: &Ca) -> Result<tempfile::TempDir> {
    let leaf = ca.operator(OPERATOR)?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cert.pem"), &leaf.chain_pem)?;
    let key = dir.path().join("key.pem");
    std::fs::write(&key, &leaf.key_pem)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    Ok(dir)
}

fn sandy(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandy"));
    cmd.env("SANDY_HOME", home)
        .env_remove("SANDY_SOCK")
        .env_remove("SANDY_BROKER_URL")
        .env_remove("SANDY_BROKER_FINGERPRINT")
        .env_remove("SANDY_IDENTITY_DIR");
    cmd
}

fn remote_args(broker: &TestBroker, dir: &std::path::Path) -> Vec<String> {
    vec![
        "--broker".into(),
        broker.url(),
        "--broker-fingerprint".into(),
        broker.fingerprint.to_hex(),
        "--identity-dir".into(),
        dir.display().to_string(),
    ]
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// What a scripted job does.
#[derive(Clone)]
struct Script {
    /// Status polls that answer `running` before the job ends.
    polls: usize,
    /// The terminal state: `succeeded`, `failed` or `cancelled`.
    end: &'static str,
    /// The NDJSON lines the stream route sends.
    stream: Vec<String>,
    /// What the attach route answers as the stream location; `None` is the well-formed one.
    stream_url: Option<String>,
    /// The stream stays open and quiet after its lines, as a running job's does.
    hold_stream: bool,
    /// The submit answer comes this late.
    submit_delay: Duration,
    /// The cancel answer comes this late.
    cancel_delay: Duration,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            polls: 2,
            end: "succeeded",
            stream: vec![output_line(b"hello\n"), exit_line("closed")],
            stream_url: None,
            hold_stream: false,
            submit_delay: Duration::ZERO,
            cancel_delay: Duration::ZERO,
        }
    }
}

fn output_line(bytes: &[u8]) -> String {
    json!({"type": "output", "data": base64::engine::general_purpose::STANDARD.encode(bytes)}).to_string()
}

fn exit_line(reason: &str) -> String {
    json!({"type": "exit", "reason": reason}).to_string()
}

/// A broker that runs `script`. Host paths under `/outside` are refused with `403`, as the broker does for a path
/// its roots do not cover.
fn jobs(script: Script) -> (Handler, Arc<AtomicBool>) {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancelled);
    let handler: Handler = Arc::new(move |seen: &Seen, n: usize| {
        let stream_path = format!("/v1/jobs/job-1/stream/{TICKET}");
        match (seen.method.as_str(), seen.path.as_str()) {
            ("POST", "/v1/jobs") if seen.body.contains("\"/outside/") => {
                Canned::json("403 Forbidden", r#"{"code":"forbidden"}"#)
            }
            ("POST", "/v1/jobs") => {
                Canned::json("202 Accepted", r#"{"job_id":"job-1","state":"pending"}"#).after(script.submit_delay)
            }
            ("GET", "/v1/jobs/job-1") => {
                let state = if flag.load(Ordering::SeqCst) {
                    "cancelled"
                } else if n < script.polls {
                    "running"
                } else {
                    script.end
                };
                let mut body = json!({"job_id": "job-1", "state": state});
                if matches!(state, "succeeded" | "failed") {
                    body["exit_code"] = json!(if state == "succeeded" { 0 } else { 7 });
                    body["console_tail"] = json!("tail-text");
                }
                Canned::json("200 OK", &body.to_string())
            }
            ("GET", "/v1/jobs") => Canned::json(
                "200 OK",
                r#"{"jobs":[{"job_id":"job-1","state":"running"},{"job_id":"job-2","state":"succeeded"}]}"#,
            ),
            ("POST", "/v1/jobs/job-1/cancel") => {
                flag.store(true, Ordering::SeqCst);
                Canned::json("200 OK", r#"{"job_id":"job-1","state":"cancelled"}"#).after(script.cancel_delay)
            }
            ("POST", "/v1/jobs/job-denied/cancel") => Canned::json("403 Forbidden", r#"{"code":"forbidden"}"#),
            ("GET", "/v1/jobs/job-down") => Canned::json("503 Service Unavailable", r#"{"code":"unavailable"}"#),
            ("POST", "/v1/jobs/job-1/attach") => Canned::json(
                "200 OK",
                &json!({"stream_url": script.stream_url.clone().unwrap_or_else(|| stream_path.clone()), "expires_in_s": 30})
                    .to_string(),
            ),
            // The real broker streams chunked.
            ("GET", path) if path == stream_path => Canned::stream(&script.stream).framed(if script.hold_stream {
                Framing::Hold
            } else {
                Framing::Chunked
            }),
            _ => Canned::json("404 Not Found", r#"{"code":"not_found"}"#),
        }
    });
    (handler, cancelled)
}

struct Rig {
    broker: TestBroker,
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

fn make_rig(script: Script) -> Result<Rig> {
    rig_with(jobs(script).0)
}

fn rig_with(handler: Handler) -> Result<Rig> {
    let ca = Ca::root("apps-ca")?;
    let broker = start_with(&ca, handler)?;
    Ok(Rig {
        dir: identity_dir(&ca)?,
        home: tempfile::tempdir()?,
        broker,
    })
}

impl Rig {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = sandy(self.home.path());
        cmd.args(remote_args(&self.broker, self.dir.path())).args(args);
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<std::process::Output> {
        Ok(self.cmd(args).output()?)
    }
}

const SUBMIT: [&str; 5] = [
    "daemon",
    "submit",
    "github:acme/guest",
    "--isolation-class",
    "untrusted",
];

// --- get, list, cancel ---------------------------------------------------------------------------------------

/// `status` and `daemon status` print what the local path prints, from `GET /v1/jobs/{id}`.
#[test]
fn status_reads_the_job_record() -> Result<()> {
    let rig = make_rig(Script {
        polls: usize::MAX,
        ..Script::default()
    })?;
    for args in [vec!["status", "job-1"], vec!["daemon", "status", "job-1"]] {
        let out = rig.run(&args)?;
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", text(&out.stderr));
        assert_eq!(text(&out.stdout).trim(), "job job-1: JOB_STATUS_RUNNING", "{args:?}");
    }
    let out = rig.run(&["-o", "json", "status", "job-1"])?;
    let printed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(printed["job_id"], "job-1");
    assert_eq!(printed["status"], "JOB_STATUS_RUNNING");
    assert_eq!(rig.broker.lines()[0], "GET /v1/jobs/job-1");
    Ok(())
}

#[test]
fn list_prints_each_job() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig.run(&["ls"])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(
        shown.contains("job-1") && shown.contains("JOB_STATUS_RUNNING") && shown.contains("JOB_STATUS_SUCCEEDED"),
        "{shown}"
    );
    let out = rig.run(&["-o", "json", "daemon", "list"])?;
    let printed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(printed.as_array().map(Vec::len), Some(2));
    assert_eq!(rig.broker.lines(), ["GET /v1/jobs", "GET /v1/jobs"]);
    Ok(())
}

/// `kill` and `daemon cancel` post the cancel; the local "no attach token" warning does not apply over a broker,
/// which holds the token.
#[test]
fn cancel_posts_to_the_broker_without_the_local_token_warning() -> Result<()> {
    let rig = make_rig(Script::default())?;
    for args in [vec!["kill", "job-1"], vec!["daemon", "cancel", "job-1"]] {
        let out = rig.run(&args)?;
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", text(&out.stderr));
        assert_eq!(text(&out.stdout).trim(), "cancelled job job-1");
        assert!(!text(&out.stderr).contains("attach token"), "{}", text(&out.stderr));
    }
    assert_eq!(
        rig.broker.lines(),
        ["POST /v1/jobs/job-1/cancel", "POST /v1/jobs/job-1/cancel"]
    );
    Ok(())
}

/// Broker refusals exit in the band the local path uses for a daemon refusal (2), with the status in the message; a
/// broker fault is band 3.
#[test]
fn broker_errors_exit_like_the_local_path() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let denied = rig.run(&["kill", "job-denied"])?;
    assert_eq!(denied.status.code(), Some(2), "{}", text(&denied.stderr));
    assert!(text(&denied.stderr).contains("403"), "{}", text(&denied.stderr));
    let missing = rig.run(&["status", "job-404"])?;
    assert_eq!(missing.status.code(), Some(2), "{}", text(&missing.stderr));
    assert!(text(&missing.stderr).contains("404"), "{}", text(&missing.stderr));
    let down = rig.run(&["status", "job-down"])?;
    assert_eq!(down.status.code(), Some(3), "{}", text(&down.stderr));
    Ok(())
}

// --- wait ----------------------------------------------------------------------------------------------------

/// `submit --wait` submits, polls until the job ends and exits by the job's band, as the local `--wait` does.
#[test]
fn submit_wait_follows_the_job_to_its_band() -> Result<()> {
    for (end, code, shown) in [
        ("succeeded", 0, "job job-1: JOB_STATUS_SUCCEEDED (exit 0)"),
        ("failed", 1, "job job-1: JOB_STATUS_FAILED (exit 7)"),
        ("cancelled", 1, "job job-1: JOB_STATUS_CANCELLED"),
    ] {
        let rig = make_rig(Script {
            end,
            ..Script::default()
        })?;
        let out = rig.cmd(&SUBMIT).arg("--wait").output()?;
        assert_eq!(out.status.code(), Some(code), "{end}: {}", text(&out.stderr));
        assert_eq!(text(&out.stdout).trim(), shown, "{end}");
        let lines = rig.broker.lines();
        assert_eq!(lines[0], "POST /v1/jobs");
        assert_eq!(
            lines.iter().filter(|l| *l == "GET /v1/jobs/job-1").count(),
            3,
            "{lines:?}"
        );
    }
    Ok(())
}

/// `run` over a broker is a submit that waits: no "submit without --wait" refusal.
#[test]
fn run_submits_and_waits_over_the_broker() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig.run(&["run", "github:acme/guest", "--profile", "forge-rw"])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("--wait"), "{}", text(&out.stderr));
    let body: Value = serde_json::from_str(&rig.broker.requests()[0].body)?;
    assert_eq!(body["required_isolation_class"], "untrusted");
    assert_eq!(body["profile"], "forge-rw");
    Ok(())
}

#[test]
fn wait_reports_the_terminal_state_and_times_out_with_the_state_it_saw() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig.run(&["wait", "job-1"])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout).trim(), "job job-1: JOB_STATUS_SUCCEEDED (exit 0)");
    let rig = make_rig(Script {
        polls: usize::MAX,
        ..Script::default()
    })?;
    let out = rig.run(&["daemon", "wait", "job-1", "--wait-timeout", "1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("JOB_STATUS_RUNNING"),
        "{}",
        text(&out.stderr)
    );
    let unknown = rig.run(&["wait", "job-404"])?;
    assert_eq!(unknown.status.code(), Some(2), "{}", text(&unknown.stderr));
    Ok(())
}

fn wait_for(rig: &Rig, line: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !rig.broker.lines().iter().any(|l| l == line) {
        anyhow::ensure!(Instant::now() < deadline, "the broker never saw {line}");
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn finish(mut child: std::process::Child) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            anyhow::bail!("the client never exited");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn interrupt(child: &std::process::Child) -> Result<()> {
    signal(child, "INT")
}

fn signal(child: &std::process::Child, name: &str) -> Result<()> {
    let sent = Command::new("kill")
        .args([&format!("-{name}"), &child.id().to_string()])
        .status()?;
    anyhow::ensure!(sent.success(), "kill -{name} failed");
    Ok(())
}

/// The exit status, or an error when the client is still running after `limit` (it is killed then).
fn exit_within(mut child: std::process::Child, limit: Duration) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            anyhow::bail!("the client was still running {limit:?} after the second signal");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The second signal while a request is in flight ends the command at once, well before the stalled answer, with
/// the signal's code and one line saying the job may exist.
fn double_signal(rig: &Rig, args: &[&str], first: &str, second: &str, await_line: &str) -> Result<(i32, String)> {
    let mut child = rig.cmd(args).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    wait_for(rig, await_line)?;
    signal(&child, first)?;
    std::thread::sleep(Duration::from_millis(300));
    signal(&child, second)?;
    let mut stderr = child.stderr.take().context("stderr")?;
    let status = exit_within(child, Duration::from_secs(8))?;
    let mut err = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut err)?;
    Ok((status.code().context("no exit code")?, err))
}

/// A second Ctrl-C while `submit --wait` still waits for the job id leaves at once: the job id is unknown.
#[test]
fn a_second_interrupt_during_the_submit_request_exits_at_once() -> Result<()> {
    let rig = make_rig(Script {
        submit_delay: Duration::from_secs(20),
        ..Script::default()
    })?;
    let (code, err) = double_signal(
        &rig,
        &[&SUBMIT[..], &["--wait"]].concat(),
        "INT",
        "INT",
        "POST /v1/jobs",
    )?;
    assert_eq!(code, 130, "{err}");
    assert!(err.contains("job id is not known"), "{err}");
    Ok(())
}

/// SIGTERM as the second signal exits `143`.
#[test]
fn a_second_sigterm_during_the_submit_request_exits_143() -> Result<()> {
    let rig = make_rig(Script {
        submit_delay: Duration::from_secs(20),
        ..Script::default()
    })?;
    let (code, err) = double_signal(
        &rig,
        &[&SUBMIT[..], &["--wait"]].concat(),
        "INT",
        "TERM",
        "POST /v1/jobs",
    )?;
    assert_eq!(code, 143, "{err}");
    Ok(())
}

/// A second Ctrl-C while the cancel call is in flight leaves at once and names the job, which may still run.
#[test]
fn a_second_interrupt_during_the_cancel_call_exits_at_once() -> Result<()> {
    let rig = make_rig(Script {
        polls: usize::MAX,
        cancel_delay: Duration::from_secs(20),
        ..Script::default()
    })?;
    let mut child = rig
        .cmd(&[&SUBMIT[..], &["--wait"]].concat())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_for(&rig, "GET /v1/jobs/job-1")?;
    interrupt(&child)?;
    wait_for(&rig, "POST /v1/jobs/job-1/cancel")?;
    std::thread::sleep(Duration::from_millis(300));
    interrupt(&child)?;
    let mut stderr = child.stderr.take().context("stderr")?;
    let status = exit_within(child, Duration::from_secs(8))?;
    let mut err = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut err)?;
    assert_eq!(status.code(), Some(130), "{err}");
    assert!(err.contains("job-1") && err.contains("may still be running"), "{err}");
    Ok(())
}

/// Ctrl-C during `submit --wait` cancels the job it submitted, then reports it (exit 1, as the local path).
#[test]
fn an_interrupt_during_submit_wait_cancels_the_job() -> Result<()> {
    let rig = make_rig(Script {
        polls: usize::MAX,
        ..Script::default()
    })?;
    let child = rig
        .cmd(&SUBMIT)
        .arg("--wait")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    wait_for(&rig, "GET /v1/jobs/job-1")?;
    interrupt(&child)?;
    let status = finish(child)?;
    assert_eq!(status.code(), Some(1));
    assert!(rig.broker.lines().contains(&"POST /v1/jobs/job-1/cancel".to_owned()));
    Ok(())
}

/// Ctrl-C while the submit is still unanswered must not orphan the job: the submit finishes, the job is cancelled.
#[test]
fn an_interrupt_before_the_submit_answer_still_cancels_the_job() -> Result<()> {
    let rig = make_rig(Script {
        polls: usize::MAX,
        submit_delay: Duration::from_secs(2),
        ..Script::default()
    })?;
    let child = rig
        .cmd(&SUBMIT)
        .arg("--wait")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    wait_for(&rig, "POST /v1/jobs")?;
    interrupt(&child)?;
    let status = finish(child)?;
    assert_eq!(status.code(), Some(1));
    assert!(rig.broker.lines().contains(&"POST /v1/jobs/job-1/cancel".to_owned()));
    Ok(())
}

/// Ctrl-C during `wait` stops the wait only: the job was not submitted by this command, so it is not cancelled.
#[test]
fn an_interrupt_during_wait_leaves_the_job_running() -> Result<()> {
    let rig = make_rig(Script {
        polls: usize::MAX,
        ..Script::default()
    })?;
    let child = rig
        .cmd(&["wait", "job-1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    wait_for(&rig, "GET /v1/jobs/job-1")?;
    interrupt(&child)?;
    let status = finish(child)?;
    assert_eq!(status.code(), Some(1));
    assert!(!rig.broker.lines().iter().any(|l| l.contains("cancel")));
    Ok(())
}

// --- attach and stream ---------------------------------------------------------------------------------------

/// `daemon attach` opens the stream (attach, then stream) and writes the job's bytes to stdout as they arrive.
#[test]
fn attach_streams_the_job_output() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "hello\n");
    assert_eq!(
        rig.broker.lines(),
        [
            "POST /v1/jobs/job-1/attach".to_owned(),
            format!("GET /v1/jobs/job-1/stream/{TICKET}")
        ]
    );
    // The ticket is single-use and never printed.
    assert!(!text(&out.stderr).contains(TICKET));
    Ok(())
}

/// `-o json` is NDJSON: output events, then the exit line. The broker never hands out the attach cap, so there is no
/// `attached` line.
#[test]
fn attach_json_is_ndjson_without_a_cap() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig.run(&["-o", "json", "daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        lines,
        [
            json!({"type": "output", "data": "aGVsbG8K"}),
            json!({"type": "exit", "reason": "closed"})
        ]
    );
    Ok(())
}

/// Ctrl-C on a quiet attach drops the connection and exits 130; the job is not cancelled (a disconnect does not affect
/// it).
#[test]
fn an_interrupt_during_attach_detaches_without_cancelling() -> Result<()> {
    let rig = make_rig(Script {
        stream: vec![output_line(b"hello\n")],
        hold_stream: true,
        ..Script::default()
    })?;
    let child = rig
        .cmd(&["daemon", "attach", "job-1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    wait_for(&rig, &format!("GET /v1/jobs/job-1/stream/{TICKET}"))?;
    std::thread::sleep(Duration::from_millis(300));
    interrupt(&child)?;
    let status = finish(child)?;
    assert_eq!(status.code(), Some(130));
    assert!(!rig.broker.lines().iter().any(|l| l.contains("cancel")));
    Ok(())
}

/// A stream that ends by a fault, or that the broker closes before any exit line, is an infrastructure fault.
#[test]
fn a_faulted_or_cut_stream_is_band_three() -> Result<()> {
    let fault = make_rig(Script {
        stream: vec![output_line(b"partial"), exit_line("fault:data plane error")],
        ..Script::default()
    })?;
    let out = fault.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "partial");
    assert!(
        text(&out.stderr).contains("fault:data plane error"),
        "{}",
        text(&out.stderr)
    );

    let truncated = make_rig(Script {
        stream: vec![
            output_line(b"partial"),
            exit_line("job_terminal_truncated:JOB_STATUS_FAILED"),
        ],
        ..Script::default()
    })?;
    let out = truncated.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));

    let cut = make_rig(Script {
        stream: vec![output_line(b"partial")],
        ..Script::default()
    })?;
    let out = cut.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "partial");
    assert!(text(&out.stderr).contains("ended without"), "{}", text(&out.stderr));
    Ok(())
}

/// One stream line far over the cap is refused, not buffered whole; nothing of it reaches stdout.
#[test]
fn an_oversize_stream_line_is_refused() -> Result<()> {
    let big = output_line(&vec![b'A'; 4 * 1024 * 1024]);
    let rig = make_rig(Script {
        stream: vec![output_line(b"first"), big, exit_line("closed")],
        ..Script::default()
    })?;
    let out = rig.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "first");
    Ok(())
}

/// A stream location that is not this job's own `/v1/jobs/{id}/stream/{ticket}` is never requested.
#[test]
fn a_hostile_stream_location_is_not_followed() -> Result<()> {
    for url in [
        "https://evil.example/v1/jobs/job-1/stream/abc",
        "/v1/jobs/job-2/stream/abc",
        "/v1/jobs/job-1/stream/../../cancel",
        "/v1/jobs/job-1/stream/abc?x=1",
        "/v1/jobs/job-1/stream/a\u{1b}[31mRED",
        "/v1/jobs/job-1/cancel",
        "",
    ] {
        let rig = make_rig(Script {
            stream_url: Some(url.to_owned()),
            ..Script::default()
        })?;
        let out = rig.run(&["daemon", "attach", "job-1"])?;
        assert_eq!(out.status.code(), Some(3), "{url:?}: {}", text(&out.stderr));
        assert_eq!(rig.broker.lines(), ["POST /v1/jobs/job-1/attach"], "{url:?}");
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(
            !all.contains('\u{1b}') && !all.contains("evil.example"),
            "{url:?}: {all}"
        );
    }
    Ok(())
}

/// A hostile exit reason is shown without its escape sequences; malformed lines are a fault.
#[test]
fn a_hostile_exit_reason_or_line_is_not_echoed() -> Result<()> {
    let rig = make_rig(Script {
        stream: vec![exit_line("fault:\u{1b}[31mRED\u{7}")],
        ..Script::default()
    })?;
    let out = rig.run(&["daemon", "attach", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!all.contains('\u{1b}') && !all.contains('\u{7}'), "{all:?}");

    for line in [
        "not json".to_owned(),
        json!({"type": "output", "data": "!!not base64!!"}).to_string(),
        json!({"type": "output"}).to_string(),
    ] {
        let rig = make_rig(Script {
            stream: vec![line.clone(), exit_line("closed")],
            ..Script::default()
        })?;
        let out = rig.run(&["daemon", "attach", "job-1"])?;
        assert_eq!(out.status.code(), Some(3), "{line:?}: {}", text(&out.stderr));
        assert!(text(&out.stdout).is_empty(), "{line:?}");
    }
    Ok(())
}

// --- hostile ids and answers ---------------------------------------------------------------------------------

/// A job id is a path segment: a traversal, an escape sequence, whitespace or an oversize id is refused before any
/// request (band 2) on every command that takes one, and is not echoed raw.
#[test]
fn hostile_job_ids_are_refused_before_any_request() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let long = "a".repeat(300);
    for id in [
        "../x",
        "..",
        "job-1/cancel",
        "job\u{1b}[31mRED",
        "job 1",
        "job-1?x=1",
        &long,
        ".hidden",
    ] {
        for verb in [
            vec!["status", id],
            vec!["kill", id],
            vec!["wait", id],
            vec!["daemon", "attach", id],
            vec!["daemon", "cancel", id],
        ] {
            let out = rig.run(&verb)?;
            assert_eq!(out.status.code(), Some(2), "{verb:?}: {}", text(&out.stderr));
            assert!(
                text(&out.stderr).contains("not a job id"),
                "{verb:?}: {}",
                text(&out.stderr)
            );
            let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
            assert!(!all.contains('\u{1b}') && !all.contains(&long), "{verb:?}: {all:?}");
        }
    }
    assert!(rig.broker.requests().is_empty());
    Ok(())
}

/// Answers that are not the documented shape are a broker fault (band 3), and what they carry is not echoed.
#[test]
fn malformed_broker_answers_are_faults_and_not_echoed() -> Result<()> {
    let answers: [(&str, &str); 6] = [
        ("GET", r#"{"job_id":"job-1","state":"exploded"}"#),
        ("GET", r#"{"job_id":"job\u001b[31mRED","state":"running"}"#),
        ("GET", r#"{"job_id":"job-1","state":"failed","exit_code":"seven"}"#),
        ("GET", r#"{"job_id":"job-1","state":"failed","exit_code":99999999999}"#),
        ("LIST", r#"{"jobs":[{"job_id":"job\u001b[31mRED","state":"running"}]}"#),
        ("LIST", r#"{"jobs":"none"}"#),
    ];
    for (kind, body) in answers {
        let handler: Handler = Arc::new(move |seen: &Seen, _| match (kind, seen.path.as_str()) {
            ("GET", "/v1/jobs/job-1") | ("LIST", "/v1/jobs") => Canned::json("200 OK", body),
            _ => Canned::json("404 Not Found", r#"{"code":"not_found"}"#),
        });
        let rig = rig_with(handler)?;
        let args: &[&str] = if kind == "GET" { &["status", "job-1"] } else { &["ls"] };
        let out = rig.run(args)?;
        assert_eq!(out.status.code(), Some(3), "{body}: {}", text(&out.stderr));
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(!all.contains('\u{1b}') && !all.contains("RED"), "{body}: {all:?}");
    }
    Ok(())
}

/// A truncated body and an oversize body are errors, not partial results.
#[test]
fn a_truncated_or_oversize_answer_is_a_fault() -> Result<()> {
    let truncated: Handler = Arc::new(|_, _| Canned {
        status: "200 OK",
        body: br#"{"job_id":"job-1","sta"#.to_vec(),
        framing: Framing::Truncated(40),
        delay: Duration::ZERO,
    });
    let rig = rig_with(truncated)?;
    let out = rig.run(&["status", "job-1"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(text(&out.stdout).is_empty());

    let huge: Handler = Arc::new(|_, _| Canned::json("200 OK", &format!("{{\"jobs\":[\"{}\"]}}", "a".repeat(4 << 20))));
    let rig = rig_with(huge)?;
    let out = rig.run(&["ls"])?;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    Ok(())
}

// --- submit with host paths ----------------------------------------------------------------------------------

/// A host path the broker roots do not cover is refused by the broker (403); the message says so, and the exit is 2.
#[test]
fn a_host_path_outside_the_broker_roots_fails_with_a_clear_message() -> Result<()> {
    let rig = make_rig(Script::default())?;
    for flag in [
        ["--input", "/outside/data:d"],
        ["--out", "/outside/out"],
        ["--secret", "tok=@/outside/tok"],
    ] {
        let out = rig.cmd(&SUBMIT).args(flag).output()?;
        assert_eq!(out.status.code(), Some(2), "{flag:?}: {}", text(&out.stderr));
        let err = text(&out.stderr);
        assert!(err.contains("403") && err.contains("roots"), "{flag:?}: {err}");
        assert!(
            err.contains("host path") && err.contains("profile") && err.contains("isolation class"),
            "{flag:?}: {err}"
        );
    }
    // A path under a root is sent as typed.
    let out = rig.cmd(&SUBMIT).args(["--input", "/srv/in/data:d"]).output()?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let last = rig.broker.requests().pop().context("a request")?;
    let body: Value = serde_json::from_str(&last.body)?;
    assert_eq!(body["inputs"][0]["host"], "/srv/in/data");
    Ok(())
}

/// A relative or `..` path names nothing on the broker host: refused locally, nothing sent.
#[test]
fn a_relative_host_path_is_refused_before_any_request() -> Result<()> {
    let rig = make_rig(Script::default())?;
    for flag in [
        ["--input", "rel/data:d"],
        ["--out", "../out"],
        ["--secret", "tok=@rel/tok"],
    ] {
        let out = rig.cmd(&SUBMIT).args(flag).output()?;
        assert_eq!(out.status.code(), Some(2), "{flag:?}: {}", text(&out.stderr));
    }
    assert!(rig.broker.requests().is_empty());
    Ok(())
}

/// A flake reference rides in the manifest as typed: the executor resolves it on its own host, so a path flake is
/// not uploaded and is not resolved against this machine's working directory.
#[test]
fn a_flake_reference_is_sent_as_typed() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let out = rig
        .cmd(&[
            "daemon",
            "submit",
            "--flake",
            "./local-flake",
            "--isolation-class",
            "untrusted",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let body: Value = serde_json::from_str(&rig.broker.requests()[0].body)?;
    let manifest = base64::engine::general_purpose::STANDARD.decode(body["manifest"].as_str().context("manifest")?)?;
    let manifest: Value = serde_json::from_slice(&manifest)?;
    assert_eq!(manifest["flake"], "./local-flake");
    assert_eq!(body["manifest_encoding"], "flake/v1");
    Ok(())
}

// --- commands without a route, transport rules, secrets ---------------------------------------------------------

/// `gc` and `daemon prune` have no broker route: refused (band 2) with nothing sent.
#[test]
fn gc_has_no_broker_route() -> Result<()> {
    let rig = make_rig(Script::default())?;
    for args in [vec!["gc"], vec!["daemon", "prune", "--keep-last", "5"]] {
        let out = rig.run(&args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("no broker route"), "{}", text(&out.stderr));
    }
    assert!(rig.broker.requests().is_empty());
    Ok(())
}

/// Remote flags and `$SANDY_SOCK` together are refused on every command that takes a job, and nothing is dialed.
#[test]
fn remote_flags_still_refuse_sandy_sock_on_every_route_command() -> Result<()> {
    let rig = make_rig(Script::default())?;
    let sock = rig.home.path().join("sandyd.sock");
    for args in [
        vec!["status", "job-1"],
        vec!["ls"],
        vec!["kill", "job-1"],
        vec!["wait", "job-1"],
        vec!["gc"],
        vec!["daemon", "attach", "job-1"],
        vec!["run", "github:acme/guest"],
    ] {
        let out = rig.cmd(&args).env("SANDY_SOCK", &sock).output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("SANDY_SOCK"), "{args:?}");
    }
    assert!(rig.broker.requests().is_empty());
    Ok(())
}

/// The key an identity command printed never reaches stdout or stderr on any route command, even when the command
/// fails before a request is made.
#[test]
fn no_route_command_prints_key_bytes() -> Result<()> {
    let ca = Ca::root("apps-ca")?;
    let rig = rig_with(jobs(Script::default()).0)?;
    let leaf = ca.operator(OPERATOR)?;
    let issued = json!({"cert": leaf.chain_pem, "key": format!("{}{SENTINEL}", leaf.key_pem), "not_after": "2001-01-01T00:00:00Z"});
    let payload = rig.home.path().join("issued.json");
    std::fs::write(&payload, issued.to_string())?;
    let script = rig.home.path().join("issue.sh");
    std::fs::write(&script, format!("#!/bin/sh\ncat '{}'\n", payload.display()))?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    for args in [
        vec!["status", "job-1"],
        vec!["ls"],
        vec!["kill", "job-1"],
        vec!["wait", "job-1"],
        vec!["daemon", "attach", "job-1"],
    ] {
        let out = sandy(rig.home.path())
            .args([
                "--broker",
                &rig.broker.url(),
                "--broker-fingerprint",
                &rig.broker.fingerprint.to_hex(),
            ])
            .arg("--identity-cmd")
            .arg(script.display().to_string())
            .args(&args)
            .output()?;
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", text(&out.stderr));
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(
            !all.contains(SENTINEL) && !all.contains("PRIVATE KEY"),
            "{args:?}: {all}"
        );
    }
    assert!(rig.broker.requests().is_empty());
    Ok(())
}
