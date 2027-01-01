//! The client identity sources of remote mode (Refs #997): `--identity-cmd` and `--identity-dir`.
//!
//! Every failure is checked for its class and for the absence of key bytes: the test key carries a sentinel, and no
//! error text (`Display` or `Debug`) may contain it.

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use anyhow::{Context, Result};
use sandy_cli::remote::{
    IdentityError, IdentitySource, Limits,
    identity::{DEFAULT_MAX_BYTES, load},
};
use sandy_test_support::pki::{Ca, Leaf};
use serde_json::json;
use time::OffsetDateTime;

const SENTINEL: &str = "SENTINELKEYBYTES";

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn in_a_day() -> String {
    (now() + time::Duration::days(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("format")
}

fn leaf() -> Result<Leaf> {
    Ok(Ca::root("ca")?.operator("spiffe://kauki.xyz/operator/alice")?)
}

/// An executable script in `dir` with `body`.
fn script(dir: &Path, name: &str, body: &str) -> Result<String> {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(path.display().to_string())
}

/// A script that prints `payload` from a file, so no quoting of the JSON is involved.
fn printing(dir: &Path, name: &str, payload: &str) -> Result<String> {
    let file = dir.join(format!("{name}.out"));
    std::fs::write(&file, payload)?;
    script(dir, name, &format!("cat '{}'", file.display()))
}

async fn run(cmd: String, limits: Limits) -> std::result::Result<sandy_conn::TlsIdentity, IdentityError> {
    load(&IdentitySource::Command(cmd), limits, now()).await
}

fn assert_no_key_bytes(what: &str, err: &IdentityError) {
    for text in [err.to_string(), format!("{err:?}")] {
        assert!(!text.contains(SENTINEL), "{what}: key bytes in the error: {text}");
        assert!(!text.contains("PRIVATE KEY"), "{what}: PEM text in the error: {text}");
    }
}

/// The happy path: a command that prints a valid identity yields one, and it holds no file on disk.
#[tokio::test]
async fn a_command_that_prints_a_valid_identity_yields_it() -> Result<()> {
    let leaf = leaf()?;
    let dir = tempfile::tempdir()?;
    let issued = json!({"cert": leaf.chain_pem, "key": leaf.key_pem, "not_after": in_a_day()});
    let cmd = printing(dir.path(), "issue", &issued.to_string())?;
    run(cmd, Limits::default()).await?;
    let names: Vec<_> = std::fs::read_dir(dir.path())?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()?;
    assert_eq!(names.len(), 2, "only the test's own script and payload: {names:?}");
    Ok(())
}

/// Failure classes of the command, each a clear error with no key bytes even though the command printed a key first.
#[tokio::test]
async fn a_command_that_fails_times_out_or_misbehaves_is_refused_by_class() -> Result<()> {
    let leaf = leaf()?;
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let key_first = format!("printf '%s' '{SENTINEL}'");
    let good =
        |not_after: &str| json!({"cert": leaf.chain_pem, "key": leaf.key_pem, "not_after": not_after}).to_string();
    let tight = Limits {
        timeout: Duration::from_millis(400),
        max_bytes: 2048,
    };

    // Exits nonzero after printing key text: the output is ignored, the failure reported.
    let failing = script(p, "fails", &format!("{key_first}\nexit 7"))?;
    let err = run(failing, tight).await.err().context("fails")?;
    assert!(matches!(err, IdentityError::Failed(ref c) if c.contains('7')), "{err}");
    assert_no_key_bytes("fails", &err);

    // Never exits.
    let hang = script(p, "hangs", &format!("{key_first}\nexec sleep 30"))?;
    let started = std::time::Instant::now();
    let err = run(hang, tight).await.err().context("hangs")?;
    assert!(matches!(err, IdentityError::TimedOut(_)), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10), "the timeout ends the wait");
    assert_no_key_bytes("hangs", &err);

    // Closes stdout and then never exits.
    let lingers = script(p, "lingers", &format!("{key_first}\nexec >&-\nexec sleep 30"))?;
    let err = run(lingers, tight).await.err().context("lingers")?;
    assert!(matches!(err, IdentityError::TimedOut(_)), "{err}");

    // More output than the cap, starting with the key text.
    let big = script(
        p,
        "big",
        &format!("{key_first}\nyes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA | head -c 10000000"),
    )?;
    let err = run(big, tight).await.err().context("big")?;
    assert!(matches!(err, IdentityError::Oversize(2048)), "{err}");
    assert_no_key_bytes("big", &err);

    // Malformed JSON, with the key text inside it.
    for (name, payload) in [
        ("truncated", format!("{{\"cert\": \"x\", \"key\": \"{SENTINEL}\"")),
        ("missing fields", format!("{{\"key\": \"{SENTINEL}\"}}")),
        (
            "wrong types",
            format!("{{\"cert\": 1, \"key\": \"{SENTINEL}\", \"not_after\": []}}"),
        ),
        ("not an object", format!("\"{SENTINEL}\"")),
        ("empty", String::new()),
    ] {
        let cmd = printing(p, &format!("m-{}", name.replace(' ', "-")), &payload)?;
        let err = run(cmd, Limits::default())
            .await
            .err()
            .with_context(|| name.to_owned())?;
        assert!(matches!(err, IdentityError::Malformed), "{name}: {err}");
        assert_no_key_bytes(name, &err);
    }

    // Expired, and a not_after that is not a time.
    let expired = printing(p, "expired", &good("2001-01-01T00:00:00Z"))?;
    let err = run(expired, Limits::default()).await.err().context("expired")?;
    assert!(matches!(err, IdentityError::Expired), "{err}");
    let just_now = (now() - time::Duration::seconds(1)).format(&time::format_description::well_known::Rfc3339)?;
    let err = run(printing(p, "just-now", &good(&just_now))?, Limits::default())
        .await
        .err()
        .context("just now")?;
    assert!(matches!(err, IdentityError::Expired), "{err}");
    for junk in ["tomorrow", "", "2001-01-01", "1700000000", SENTINEL] {
        let cmd = printing(p, "junk", &good(junk))?;
        let err = run(cmd, Limits::default())
            .await
            .err()
            .with_context(|| junk.to_owned())?;
        assert!(matches!(err, IdentityError::BadNotAfter), "{junk:?}: {err}");
        assert_no_key_bytes("junk not_after", &err);
    }

    // A certificate and key that do not parse, with the sentinel as the key body.
    let bad_key = json!({
        "cert": leaf.chain_pem,
        "key": format!("-----BEGIN PRIVATE KEY-----\n{SENTINEL}\n-----END PRIVATE KEY-----\n"),
        "not_after": in_a_day(),
    })
    .to_string();
    let err = run(printing(p, "badkey", &bad_key)?, Limits::default())
        .await
        .err()
        .context("bad key")?;
    assert!(matches!(err, IdentityError::Material(_)), "{err}");
    assert_no_key_bytes("bad key", &err);

    // A program that does not exist, and a line that cannot be split.
    let err = run(p.join("absent").display().to_string(), tight)
        .await
        .err()
        .context("absent")?;
    assert!(
        matches!(err, IdentityError::Spawn(std::io::ErrorKind::NotFound)),
        "{err}"
    );
    for line in ["", "   ", "'unbalanced"] {
        let err = run(line.to_owned(), tight)
            .await
            .err()
            .with_context(|| line.to_owned())?;
        assert!(matches!(err, IdentityError::BadCommandLine), "{line:?}: {err}");
    }
    Ok(())
}

/// The line is split into an argv, never handed to a shell: metacharacters are plain arguments.
#[tokio::test]
async fn shell_metacharacters_in_the_command_line_are_not_interpreted() -> Result<()> {
    let leaf = leaf()?;
    let dir = tempfile::tempdir()?;
    let issued = json!({"cert": leaf.chain_pem, "key": leaf.key_pem, "not_after": in_a_day()});
    let file = dir.path().join("issued.json");
    std::fs::write(&file, issued.to_string())?;
    let issue = script(dir.path(), "issue", &format!("cat '{}'", file.display()))?;
    let pwned = dir.path().join("pwned");
    let subst = dir.path().join("subst");
    // `;`, `&&`, a backtick, `$( )` and a redirect: the script ignores its arguments, so the only way `pwned` or
    // `subst` could appear is a shell.
    let line = format!(
        "{issue} ; touch {p} && touch {p} `touch {p}` $(touch {s}) > {s}",
        p = pwned.display(),
        s = subst.display()
    );
    run(line, Limits::default()).await?;
    assert!(!pwned.exists() && !subst.exists(), "a shell ran part of the line");

    // Quoting keeps a path with a space in one argument.
    let spaced = dir.path().join("with space");
    std::fs::create_dir(&spaced)?;
    let issue = script(&spaced, "issue", &format!("cat '{}'", file.display()))?;
    run(format!("'{issue}'"), Limits::default()).await?;
    Ok(())
}

fn write_dir(leaf: &Leaf, key_mode: u32) -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cert.pem"), &leaf.chain_pem)?;
    let key = dir.path().join("key.pem");
    std::fs::write(&key, &leaf.key_pem)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(key_mode))?;
    Ok(dir)
}

async fn from_dir(dir: &Path) -> std::result::Result<sandy_conn::TlsIdentity, IdentityError> {
    load(&IdentitySource::Dir(dir.to_owned()), Limits::default(), now()).await
}

/// A `0600` key loads; group- or world-readable (or writable) keys do not.
#[tokio::test]
async fn a_key_file_others_can_access_is_refused() -> Result<()> {
    let leaf = leaf()?;
    from_dir(write_dir(&leaf, 0o600)?.path()).await?;
    from_dir(write_dir(&leaf, 0o400)?.path()).await?;
    for mode in [0o640, 0o604, 0o660, 0o644, 0o666, 0o602] {
        let dir = write_dir(&leaf, mode)?;
        let err = from_dir(dir.path()).await.err().with_context(|| format!("{mode:o}"))?;
        assert!(matches!(err, IdentityError::File { .. }), "{mode:o}: {err}");
        assert!(err.to_string().contains("0600"), "{mode:o}: {err}");
        assert_no_key_bytes("mode", &err);
    }
    Ok(())
}

/// A symlinked key, a missing file, a directory in place of a file and an oversize file are each refused.
#[tokio::test]
async fn a_symlinked_missing_or_oversize_identity_file_is_refused() -> Result<()> {
    let leaf = leaf()?;

    let dir = write_dir(&leaf, 0o600)?;
    let real = dir.path().join("real.pem");
    std::fs::rename(dir.path().join("key.pem"), &real)?;
    std::os::unix::fs::symlink(&real, dir.path().join("key.pem"))?;
    let err = from_dir(dir.path()).await.err().context("symlinked key")?;
    assert!(err.to_string().contains("symlink"), "{err}");

    // A symlinked certificate file is not followed either.
    let dir = write_dir(&leaf, 0o600)?;
    let real = dir.path().join("real-cert.pem");
    std::fs::rename(dir.path().join("cert.pem"), &real)?;
    std::os::unix::fs::symlink(&real, dir.path().join("cert.pem"))?;
    assert!(from_dir(dir.path()).await.is_err());

    let dir = write_dir(&leaf, 0o600)?;
    std::fs::remove_file(dir.path().join("key.pem"))?;
    let err = from_dir(dir.path()).await.err().context("missing key")?;
    assert!(err.to_string().contains("does not exist"), "{err}");

    let dir = write_dir(&leaf, 0o600)?;
    std::fs::remove_file(dir.path().join("key.pem"))?;
    std::fs::create_dir(dir.path().join("key.pem"))?;
    assert!(from_dir(dir.path()).await.is_err());

    let dir = write_dir(&leaf, 0o600)?;
    std::fs::write(dir.path().join("cert.pem"), "A".repeat(DEFAULT_MAX_BYTES + 1))?;
    let err = from_dir(dir.path()).await.err().context("oversize cert")?;
    assert!(err.to_string().contains("larger"), "{err}");
    Ok(())
}

/// A certificate in the key file's place and the key in the certificate's are refused without echoing either.
#[tokio::test]
async fn swapped_files_are_refused_without_echoing_them() -> Result<()> {
    let leaf = leaf()?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cert.pem"), &leaf.key_pem)?;
    std::fs::write(dir.path().join("key.pem"), &leaf.chain_pem)?;
    std::fs::set_permissions(dir.path().join("key.pem"), std::fs::Permissions::from_mode(0o600))?;
    let err = from_dir(dir.path()).await.err().context("swapped")?;
    assert!(matches!(err, IdentityError::Material(_)), "{err}");
    assert_no_key_bytes("swapped", &err);
    Ok(())
}

/// `Debug` of the source names the kind of a command, never its line (an argument may carry a credential).
#[test]
fn the_debug_text_of_a_command_source_hides_the_line() {
    let source = IdentitySource::Command(format!("issue --token {SENTINEL}"));
    assert!(!format!("{source:?}").contains(SENTINEL));
}

/// A command that prints its identity, exits 0 and leaves a background process holding stdout is a success, not a
/// timeout, and the leftover process does not outlive the load.
#[tokio::test]
async fn a_background_process_holding_stdout_neither_stalls_nor_outlives_the_load() -> Result<()> {
    let leaf = leaf()?;
    let dir = tempfile::tempdir()?;
    let issued = json!({"cert": leaf.chain_pem, "key": leaf.key_pem, "not_after": in_a_day()});
    let file = dir.path().join("issued.json");
    std::fs::write(&file, issued.to_string())?;
    let pidfile = dir.path().join("pid");
    let cmd = script(
        dir.path(),
        "bg",
        &format!(
            "cat '{}'\nsleep 40 &\necho $! > '{}'",
            file.display(),
            pidfile.display()
        ),
    )?;
    let started = std::time::Instant::now();
    run(
        cmd,
        Limits {
            timeout: Duration::from_secs(20),
            max_bytes: DEFAULT_MAX_BYTES,
        },
    )
    .await?;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "stalled on the pipe: {:?}",
        started.elapsed()
    );
    let pid = std::fs::read_to_string(&pidfile)?.trim().to_owned();
    let mut gone = false;
    for _ in 0..50 {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()?;
        if !alive.success() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the background process {pid} outlived the load");
    Ok(())
}

/// The certificate's own notAfter is checked, whatever the JSON claims, and for a directory identity too.
#[tokio::test]
async fn an_expired_certificate_is_refused_even_when_the_json_says_otherwise() -> Result<()> {
    let ca = Ca::root("ca")?;
    let expired = ca.issue(&["spiffe://kauki.xyz/operator/alice"], &[], |p| {
        p.not_before = rcgen::date_time_ymd(2000, 1, 1);
        p.not_after = rcgen::date_time_ymd(2001, 1, 1);
    })?;
    let dir = tempfile::tempdir()?;
    let issued = json!({"cert": expired.chain_pem, "key": expired.key_pem, "not_after": in_a_day()});
    let cmd = printing(dir.path(), "issue", &issued.to_string())?;
    let err = run(cmd, Limits::default())
        .await
        .err()
        .context("expired cert via command")?;
    assert!(matches!(err, IdentityError::Expired), "{err}");
    let err = from_dir(write_dir(&expired, 0o600)?.path())
        .await
        .err()
        .context("expired cert via dir")?;
    assert!(matches!(err, IdentityError::Expired), "{err}");
    Ok(())
}

/// After a timeout, a background child of the command is killed too, not only the direct child.
#[tokio::test]
async fn a_timeout_kills_the_commands_descendants() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pidfile = dir.path().join("pid");
    let cmd = script(
        dir.path(),
        "slow",
        &format!("sleep 40 &\necho $! > '{}'\nwait", pidfile.display()),
    )?;
    let err = run(
        cmd,
        Limits {
            timeout: Duration::from_millis(600),
            max_bytes: 2048,
        },
    )
    .await
    .err()
    .context("times out")?;
    assert!(matches!(err, IdentityError::TimedOut(_)), "{err}");
    let pid = std::fs::read_to_string(&pidfile)?.trim().to_owned();
    let mut gone = false;
    for _ in 0..50 {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()?;
        if !alive.success() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the descendant {pid} outlived the timeout");
    Ok(())
}

/// Dropping the load (an interrupt ends the future) still ends the command's whole group.
#[tokio::test]
async fn dropping_the_load_kills_the_commands_group() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pidfile = dir.path().join("pid");
    let cmd = script(
        dir.path(),
        "slow",
        &format!("sleep 40 &\necho $! > '{}'\nwait", pidfile.display()),
    )?;
    let source = IdentitySource::Command(cmd);
    let load_fut = load(&source, Limits::default(), now());
    let _ = tokio::time::timeout(Duration::from_millis(600), load_fut).await;
    let pid = std::fs::read_to_string(&pidfile)?.trim().to_owned();
    let mut gone = false;
    for _ in 0..50 {
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()?;
        if !alive.success() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the descendant {pid} outlived the dropped load");
    Ok(())
}
