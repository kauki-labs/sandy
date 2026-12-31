//! `--profile` on `sandy run` and `sandy daemon submit` (Refs #957), at the process boundary.
//!
//! The daemon here is a fake that records the `SubmitRequest` it receives and refuses it, so the test sees exactly what
//! the CLI put on the wire. `--profile` is the identity profile `sandyd` resolves (`SANDY_PROFILES`); it is not
//! `--agent-profile`, the executor's `sandyProfiles.json` catalog.

use std::{
    process::{Command, Output},
    sync::mpsc,
    time::{Duration, Instant},
};

use anyhow::Context;
use sandy_control_proto::{
    ControlError, ControlRequest, ControlResponse, SubmitRequest, control_request, control_response, read_frame,
    write_frame,
};
use tokio::net::UnixListener;

const REFUSAL: &str = "fake daemon refuses every submit";

/// A fake `sandyd` that answers its first Submit with a refusal and hands the request back.
struct FakeDaemon {
    sock: std::path::PathBuf,
    submitted: mpsc::Receiver<SubmitRequest>,
}

fn fake_daemon(dir: &std::path::Path) -> anyhow::Result<FakeDaemon> {
    let sock = dir.join("sandyd.sock");
    let (tx, submitted) = mpsc::channel();
    let path = sock.clone();
    std::thread::spawn(move || -> anyhow::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("runtime")?;
        rt.block_on(async {
            let listener = UnixListener::bind(&path).context("bind")?;
            let (mut stream, _) = listener.accept().await.context("accept")?;
            while let Some(request) = read_frame::<ControlRequest>(&mut stream).await? {
                let Some(control_request::Op::Submit(submit)) = request.op else {
                    anyhow::bail!("expected a Submit");
                };
                let _ = tx.send(submit);
                write_frame(
                    &mut stream,
                    &ControlResponse {
                        request_id: request.request_id,
                        result: Some(control_response::Result::Error(ControlError {
                            message: REFUSAL.to_owned(),
                        })),
                    },
                )
                .await?;
            }
            Ok(())
        })
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        anyhow::ensure!(Instant::now() < deadline, "the fake daemon never bound its socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(FakeDaemon { sock, submitted })
}

fn sandy(sock: &std::path::Path, home: &std::path::Path, args: &[&str]) -> anyhow::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_sandy"))
        .env("SANDY_HOME", home)
        .env("SANDY_SOCK", sock)
        .args(args)
        .output()
        .context("running sandy")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Both submit paths, with `extra` flags appended to a template Submit.
fn submit_paths(extra: &[&str]) -> Vec<Vec<String>> {
    let with = |head: &[&str], tail: &[&str]| -> Vec<String> {
        head.iter().chain(extra).chain(tail).map(|s| (*s).to_owned()).collect()
    };
    vec![
        with(&["run", "github:acme/guest"], &[]),
        with(
            &[
                "daemon",
                "submit",
                "github:acme/guest",
                "--isolation-class",
                "untrusted",
            ],
            &[],
        ),
    ]
}

/// Run each submit path against a fresh fake daemon and return the Submit it received, with the CLI's own output.
fn captured_submits(extra: &[&str]) -> anyhow::Result<Vec<(Vec<String>, SubmitRequest, Output)>> {
    let mut seen = Vec::new();
    for args in submit_paths(extra) {
        let tmp = tempfile::tempdir().context("temp dir")?;
        let daemon = fake_daemon(tmp.path())?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = sandy(&daemon.sock, tmp.path(), &refs)?;
        let submit = daemon
            .submitted
            .recv_timeout(Duration::from_secs(10))
            .with_context(|| format!("{args:?} sent no Submit: {}", stderr(&out)))?;
        seen.push((args, submit, out));
    }
    Ok(seen)
}

#[test]
fn profile_reaches_the_submit_request_on_both_paths() -> anyhow::Result<()> {
    for (args, submit, out) in captured_submits(&["--profile", "forge-rw"])? {
        assert_eq!(submit.profile.as_deref(), Some("forge-rw"), "{args:?}");
        assert!(stderr(&out).contains(REFUSAL), "{args:?}: {}", stderr(&out));
        assert_ne!(out.status.code(), Some(0), "{args:?}");
    }
    Ok(())
}

/// INV-7: no flag, no profile on the wire.
#[test]
fn no_profile_flag_sends_no_profile_on_both_paths() -> anyhow::Result<()> {
    for (args, submit, _) in captured_submits(&[])? {
        assert_eq!(submit.profile, None, "{args:?}");
    }
    Ok(())
}

/// `--profile` and `--agent-profile` name different things and combine: the agent profile picks the template, the
/// identity profile rides on the request. Neither changes the other.
#[test]
fn profile_and_agent_profile_combine_and_each_works_alone() -> anyhow::Result<()> {
    let agent_only = |tail: &[&str]| -> Vec<Vec<String>> {
        vec![
            [&["run", "--agent-profile", "claude"][..], tail].concat(),
            [
                &[
                    "daemon",
                    "submit",
                    "--agent-profile",
                    "claude",
                    "--isolation-class",
                    "untrusted",
                ][..],
                tail,
            ]
            .concat(),
        ]
        .into_iter()
        .map(|v| v.into_iter().map(str::to_owned).collect())
        .collect()
    };
    for (tail, want) in [(&[][..], None), (&["--profile", "forge-rw"][..], Some("forge-rw"))] {
        for args in agent_only(tail) {
            let tmp = tempfile::tempdir().context("temp dir")?;
            let daemon = fake_daemon(tmp.path())?;
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = sandy(&daemon.sock, tmp.path(), &refs)?;
            let submit = daemon
                .submitted
                .recv_timeout(Duration::from_secs(10))
                .with_context(|| format!("{args:?} sent no Submit: {}", stderr(&out)))?;
            assert_eq!(submit.profile.as_deref(), want, "{args:?}");
            assert!(
                String::from_utf8_lossy(&submit.manifest).contains("claude"),
                "{args:?}: the agent profile still selects the manifest"
            );
        }
    }
    Ok(())
}

/// An empty or whitespace-only name is refused client-side, naming the flag, before any connection.
#[test]
fn a_blank_profile_is_refused_naming_the_flag_with_no_daemon() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir().context("temp dir")?;
    let dead = tmp.path().join("no-daemon.sock");
    for blank in ["", "   "] {
        for args in submit_paths(&["--profile", blank]) {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = sandy(&dead, tmp.path(), &refs)?;
            let text = stderr(&out);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {text}");
            assert!(text.contains("--profile"), "{args:?}: {text}");
            assert!(!text.contains("could not connect"), "{args:?}: {text}");
        }
    }
    Ok(())
}
