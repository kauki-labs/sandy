//! The daemon loads `SANDY_EGRESS_PRESETS` next to `SANDY_PROFILES` (Block 6b, #973): a registry it cannot trust, or a
//! profile naming a preset the registry lacks, stops it with a message that names the setting, never a value.

use std::{
    io::{BufRead, BufReader, Read},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

/// A preset name that must never reach the log.
const PRESET: &str = "forge-secret-preset";

/// How long a daemon gets to exit on a bad registry, or to log that it listens on a good one.
const BOUND: Duration = Duration::from_secs(20);

fn write_private(path: &Path, text: &str, mode: u32) -> Result<()> {
    std::fs::write(path, text).context("write registry")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).context("chmod registry")?;
    Ok(())
}

fn presets_text(name: &str) -> String {
    format!(r#"{{"presets":[{{"name":"{name}","allow":["github.com:443","api.github.com:443"]}}]}}"#)
}

fn profiles_text(preset: &str) -> String {
    format!(
        r#"{{"profiles":[{{"name":"harness","credential":"c","targets":["o/r"],"capabilities":["read_code"],"egress_preset":"{preset}"}}]}}"#
    )
}

/// sandyd with `SANDY_PROFILES` at `profiles` and `SANDY_EGRESS_PRESETS` at `presets` (unset when `None`).
fn spawn(dir: &Path, profiles: &Path, presets: Option<&Path>) -> Result<Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sandyd"));
    command
        .env("SANDY_PROFILES", profiles)
        .env("SANDY_SOCK", dir.join("sandyd.sock"))
        .env("SANDY_DB", dir.join("sandyd.db"))
        .env_remove("SANDY_EGRESS_PRESETS")
        .env_remove("SANDY_ENV_BACKEND")
        .env_remove("SANDY_AUDIT_LOG")
        .env_remove("SANDY_MAX_JOBS")
        .env_remove("SANDY_MAX_ENVIRONMENTS")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(presets) = presets {
        command.env("SANDY_EGRESS_PRESETS", presets);
    }
    command.spawn().context("spawn sandyd")
}

/// Run sandyd and return its exit code and log. A daemon that does not exit within the bound is killed and the test
/// fails: every caller expects a refusal.
fn run_refused(dir: &Path, profiles: &Path, presets: Option<&Path>) -> Result<(Option<i32>, String)> {
    let mut child = spawn(dir, profiles, presets)?;
    let deadline = Instant::now() + BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for sandyd")? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().context("kill a daemon that did not exit")?;
            child.wait().context("reap sandyd")?;
            anyhow::bail!("sandyd kept running on a registry it must refuse");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // tracing's default writer is stdout; stderr is read too in case that changes.
    let mut log = String::new();
    child
        .stdout
        .take()
        .context("stdout")?
        .read_to_string(&mut log)
        .context("read sandyd log")?;
    child
        .stderr
        .take()
        .context("stderr")?
        .read_to_string(&mut log)
        .context("read sandyd log")?;
    Ok((status.code(), log))
}

/// A refusal: exit 1, the log names `SANDY_EGRESS_PRESETS`, and never the preset name.
fn assert_refused(what: &str, (code, log): (Option<i32>, String)) -> Result<()> {
    ensure!(code == Some(1), "{what}: exit {code:?}: {log}");
    ensure!(
        log.contains("SANDY_EGRESS_PRESETS"),
        "{what}: the log must name the setting: {log}"
    );
    ensure!(!log.contains(PRESET), "{what}: the log repeated a value: {log}");
    Ok(())
}

/// A directory with a valid profiles registry naming `PRESET`.
fn setup() -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let profiles = dir.path().join("profiles.json");
    write_private(&profiles, &profiles_text(PRESET), 0o600)?;
    Ok((dir, profiles))
}

#[test]
fn a_valid_registry_naming_every_profile_preset_starts_the_daemon() -> Result<()> {
    let (dir, profiles) = setup()?;
    let presets = dir.path().join("presets.json");
    write_private(&presets, &presets_text(PRESET), 0o600)?;
    assert_starts(dir.path(), &profiles, Some(&presets))
}

/// INV-7: a daemon whose profiles name no preset needs no preset registry.
#[test]
fn profiles_without_presets_start_with_no_registry_set() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let profiles = dir.path().join("profiles.json");
    write_private(
        &profiles,
        r#"{"profiles":[{"name":"harness","credential":"c","targets":["o/r"],"capabilities":["read_code"]}]}"#,
        0o600,
    )?;
    assert_starts(dir.path(), &profiles, None)
}

/// sandyd logs that it listens within the bound and is still running.
fn assert_starts(dir: &Path, profiles: &Path, presets: Option<&Path>) -> Result<()> {
    let mut child = spawn(dir, profiles, presets)?;
    let stdout = child.stdout.take().context("stdout")?;
    let (tx, rx) = mpsc::channel();
    // A reader thread: a line that never comes fails on the timeout instead of hanging the run.
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("sandyd listening") {
                let _ = tx.send(());
                return;
            }
        }
    });
    let listening = rx.recv_timeout(BOUND);
    let exited = child.try_wait().context("poll sandyd")?;
    child.kill().ok();
    child.wait().context("reap sandyd")?;
    ensure!(exited.is_none(), "sandyd exited: {exited:?}");
    ensure!(listening.is_ok(), "sandyd never logged that it listens");
    Ok(())
}

/// #973 review: an environment created before its profile gained a preset would reprovision with open egress, so the
/// daemon refuses to start while one is live, naming the field and never the preset.
#[test]
fn a_live_environment_whose_profile_names_a_preset_stops_the_daemon() -> Result<()> {
    use prost::Message;
    let (dir, profiles) = setup()?;
    let presets = dir.path().join("presets.json");
    write_private(&presets, &presets_text(PRESET), 0o600)?;
    let spec = sandy_control_proto::v1::EnvironmentSpec {
        profile: "harness".to_owned(),
        lifetime: Some(sandy_control_proto::v1::EnvironmentLifetime {
            kind: sandy_control_proto::v1::EnvironmentLifetimeKind::Persistent.into(),
            ttl_secs: 0,
        }),
        ..Default::default()
    };
    sandyd::environment_store::EnvironmentStore::open(&dir.path().join("sandyd.db"))?.create_for(
        "k1",
        "env-1",
        &spec.encode_to_vec(),
        sandyd::environment::SPEC_ENCODING,
        true,
    )?;
    let (code, log) = run_refused(dir.path(), &profiles, Some(&presets))?;
    ensure!(code == Some(1), "exit {code:?}: {log}");
    ensure!(log.contains("egress_preset"), "the log must name the field: {log}");
    ensure!(!log.contains(PRESET), "the log repeated a value: {log}");
    Ok(())
}

#[test]
fn a_profile_naming_a_preset_the_registry_lacks_stops_the_daemon() -> Result<()> {
    let (dir, profiles) = setup()?;
    let presets = dir.path().join("presets.json");
    write_private(&presets, &presets_text("other"), 0o600)?;
    assert_refused("missing preset", run_refused(dir.path(), &profiles, Some(&presets))?)
}

#[test]
fn a_profile_naming_a_preset_with_no_registry_set_stops_the_daemon() -> Result<()> {
    let (dir, profiles) = setup()?;
    assert_refused("no registry", run_refused(dir.path(), &profiles, None)?)
}

/// A directory with a valid profiles registry that names no preset, so a refusal can only come from the preset
/// registry file itself, never from the missing-reference check.
fn setup_plain() -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let profiles = dir.path().join("profiles.json");
    write_private(
        &profiles,
        r#"{"profiles":[{"name":"harness","credential":"c","targets":["o/r"],"capabilities":["read_code"]}]}"#,
        0o600,
    )?;
    Ok((dir, profiles))
}

/// A refusal by the registry loader: exit 1 with its own diagnostic, never a preset name.
fn assert_load_refused(what: &str, (code, log): (Option<i32>, String)) -> Result<()> {
    ensure!(code == Some(1), "{what}: exit {code:?}: {log}");
    ensure!(
        log.contains("could not load SANDY_EGRESS_PRESETS"),
        "{what}: the loader must refuse the file: {log}"
    );
    ensure!(!log.contains(PRESET), "{what}: the log repeated a value: {log}");
    Ok(())
}

#[test]
fn a_registry_others_can_read_stops_the_daemon() -> Result<()> {
    let (dir, profiles) = setup_plain()?;
    let presets = dir.path().join("presets.json");
    write_private(&presets, &presets_text(PRESET), 0o644)?;
    assert_load_refused("mode 0644", run_refused(dir.path(), &profiles, Some(&presets))?)
}

#[test]
fn a_symlinked_registry_stops_the_daemon() -> Result<()> {
    let (dir, profiles) = setup_plain()?;
    let real = dir.path().join("real.json");
    write_private(&real, &presets_text(PRESET), 0o600)?;
    let link = dir.path().join("presets.json");
    symlink(&real, &link)?;
    assert_load_refused("symlink", run_refused(dir.path(), &profiles, Some(&link))?)
}

#[test]
fn an_oversized_registry_stops_the_daemon() -> Result<()> {
    let (dir, profiles) = setup_plain()?;
    let presets = dir.path().join("presets.json");
    write_private(&presets, &" ".repeat(1024 * 1024 + 1), 0o600)?;
    assert_load_refused("over 1 MiB", run_refused(dir.path(), &profiles, Some(&presets))?)
}

#[test]
fn a_malformed_registry_stops_the_daemon_without_echoing_it() -> Result<()> {
    let (dir, profiles) = setup_plain()?;
    let presets = dir.path().join("presets.json");
    // An unknown field holding a credential-shaped value: the parser refuses it without repeating the value. (A preset
    // name of a safe shape may be named, Block 6, so the profile's preset is not the probe here.)
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let text = format!(r#"{{"presets":[{{"name":"forge","allow":["github.com:443"],"extra":"{secret}"}}]}}"#);
    write_private(&presets, &text, 0o600)?;
    let outcome = run_refused(dir.path(), &profiles, Some(&presets))?;
    ensure!(!outcome.1.contains(secret), "the log repeated the file: {}", outcome.1);
    assert_load_refused("unknown field", outcome)
}
