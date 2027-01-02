//! One operator identity for the whole run.
//!
//! The identity command is an OIDC login, so each `sandy --identity-cmd` call would prompt again. It runs once here;
//! its certificate and key go to a fresh `0700` directory (key `0600`, created exclusively) that every `sandy` child
//! reads with `--identity-dir`. The directory is removed on drop, after the key file is overwritten, and on a second
//! interrupt (see `runner`). A directory the operator supplied (`SANDY_IDENTITY_DIR`) is used as it is and never
//! removed. Nothing here prints certificate or key bytes, and the command's stdout is wiped after use.

use std::{
    io::{Read as _, Write as _},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sandy_conn::TlsIdentity;
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::runner::{AfterInterrupt, Supervisor, Target};

/// How long the identity command may run (a browser login included).
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
/// The most the command may print: a chain and a key are a few KiB.
const MAX_BYTES: usize = 64 * 1024;

/// The shared identity: where it is, and the leaf's `notAfter`.
pub(crate) struct SharedIdentity {
    path: PathBuf,
    /// Set when this run created the directory and owns its removal.
    owned: Option<tempfile::TempDir>,
    /// The leaf's `notAfter`, unix seconds.
    pub(crate) not_after: i64,
    /// When the identity command returned the certificate (unix seconds); `None` for a supplied directory.
    pub(crate) issued_at: Option<i64>,
    /// The certificate chain and key, for the in-process probes.
    pub(crate) tls: TlsIdentity,
}

impl std::fmt::Debug for SharedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedIdentity")
            .field("path", &self.path)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// The command's JSON. Its strings are wiped on drop.
#[derive(Deserialize)]
struct Issued {
    cert: String,
    key: String,
}

impl Drop for Issued {
    fn drop(&mut self) {
        self.cert.zeroize();
        self.key.zeroize();
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Load a chain and key from PEM and read the leaf's `notAfter`; expiry is not checked here (the `expired` case needs
/// an expired leaf to reach the broker). Errors name a class, never bytes.
pub(crate) fn load_pem(cert: &[u8], key: &[u8]) -> Result<(TlsIdentity, i64), String> {
    let tls = TlsIdentity::from_pem(cert, key).map_err(|_| "the certificate or key was refused".to_owned())?;
    let not_after = tls
        .not_after_unix()
        .map_err(|_| "the leaf certificate does not parse".to_owned())?;
    Ok((tls, not_after))
}

impl SharedIdentity {
    /// The directory `sandy --identity-dir` reads.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// True when this run created the directory.
    #[cfg(test)]
    pub(crate) fn owned(&self) -> bool {
        self.owned.is_some()
    }

    /// Use an operator-supplied directory in place.
    pub(crate) fn from_dir(dir: &Path) -> Result<Self, String> {
        let cert = read_capped(&dir.join("cert.pem"))?;
        let key = read_capped(&dir.join("key.pem"))?;
        let (tls, not_after) = load_pem(&cert, &key)?;
        Ok(Self {
            path: dir.to_owned(),
            owned: None,
            not_after,
            issued_at: None,
            tls,
        })
    }

    /// Run the identity command once and materialise its output in a fresh private directory under `parent`.
    pub(crate) fn from_command(line: &str, parent: &Path, timeout: Duration, sup: &Supervisor) -> Result<Self, String> {
        let out = run_identity_command(line, timeout, sup)?;
        let issued_at = now_unix();
        let issued: Issued = serde_json::from_slice(&out)
            .map_err(|_| "the identity command output is not the expected JSON (cert, key)".to_owned())?;
        let (tls, not_after) = load_pem(issued.cert.as_bytes(), issued.key.as_bytes())?;
        let dir = tempfile::Builder::new()
            .prefix("sandy-live-identity-")
            .tempdir_in(parent)
            .map_err(|e| format!("could not create the identity directory ({})", e.kind()))?;
        // Registered before any key byte is written, so a second interrupt from here on removes it.
        sup.set_identity_dir(Some(dir.path().to_owned()));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("could not restrict the identity directory ({})", e.kind()))?;
        write_private(&dir.path().join("cert.pem"), issued.cert.as_bytes())?;
        write_private(&dir.path().join("key.pem"), issued.key.as_bytes())?;
        Ok(Self {
            path: dir.path().to_owned(),
            owned: Some(dir),
            not_after,
            issued_at: Some(issued_at),
            tls,
        })
    }
}

impl Drop for SharedIdentity {
    fn drop(&mut self) {
        if let Some(dir) = self.owned.take() {
            let key = dir.path().join("key.pem");
            if let Ok(len) = std::fs::metadata(&key).map(|m| m.len())
                && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&key)
            {
                let _ = f.write_all(&vec![0; usize::try_from(len).unwrap_or(0)]);
                let _ = f.sync_all();
            }
            let _ = dir.close();
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("could not create an identity file ({})", e.kind()))?;
    f.write_all(bytes)
        .map_err(|e| format!("could not write an identity file ({})", e.kind()))
}

fn read_capped(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{} cannot be opened ({})", path.display(), e.kind()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
    f.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{} cannot be read ({})", path.display(), e.kind()))?;
    if bytes.len() > MAX_BYTES {
        return Err(format!("{} is larger than an identity file can be", path.display()));
    }
    Ok(bytes)
}

/// Run the command (split without a shell) with its stderr on the terminal for the login prompt, and return its
/// stdout. The process group is killed on a timeout or once it exits.
/// Registered with the supervisor, so an interrupt reaches the login's whole process group.
fn run_identity_command(line: &str, timeout: Duration, sup: &Supervisor) -> Result<Zeroizing<Vec<u8>>, String> {
    let argv = shlex::split(line)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "the identity command line is empty or cannot be split".to_owned())?;
    let mut child = sup
        .spawn(
            Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit()),
            AfterInterrupt::Refuse,
            Target::Group,
        )
        .map_err(|e| format!("the identity command could not be started ({})", e.kind()))?;
    let pid = child.id();
    let result = wait_identity_command(&mut child, timeout);
    crate::runner::reap_group(pid);
    sup.release(pid);
    result
}

/// Read the command's stdout and wait for it to exit, both within `timeout` of the start.
fn wait_identity_command(child: &mut std::process::Child, timeout: Duration) -> Result<Zeroizing<Vec<u8>>, String> {
    let deadline = std::time::Instant::now() + timeout;
    let group = rustix::process::Pid::from_raw(child.id().cast_signed());
    let kill_group = || {
        if let Some(g) = group {
            let _ = rustix::process::kill_process_group(g, rustix::process::Signal::KILL);
        }
    };
    let mut stdout = child.stdout.take().ok_or("the identity command has no stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
        let read = (&mut stdout).take(MAX_BYTES as u64 + 1).read_to_end(&mut out);
        let _ = tx.send(read.map(|_| out));
    });
    let out = match rx.recv_timeout(timeout) {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => {
            kill_group();
            let _ = child.wait();
            return Err(format!("the identity command output could not be read ({})", e.kind()));
        }
        Err(_) => {
            kill_group();
            let _ = child.wait();
            return Err(format!("the identity command did not finish within {timeout:?}"));
        }
    };
    if out.len() > MAX_BYTES {
        kill_group();
        let _ = child.wait();
        return Err(format!("the identity command wrote more than {MAX_BYTES} bytes"));
    }
    // The deadline still holds after stdout closes: a command that closes it and keeps running is ended too.
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => {
                kill_group();
                let _ = child.wait();
                return Err(format!("the identity command did not finish within {timeout:?}"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("the identity command could not be waited on ({})", e.kind())),
        }
    };
    if !status.success() {
        return Err(status.code().map_or_else(
            || "the identity command was killed by a signal".to_owned(),
            |c| format!("the identity command failed (exit status {c})"),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use sandy_test_support::pki::Ca;

    use super::*;

    const OPERATOR: &str = "spiffe://kauki.xyz/operator/live-test";

    /// A script printing an identity JSON for a fresh operator leaf, in a private temp dir.
    fn identity_script(dir: &Path, leaf: &sandy_test_support::pki::Leaf) -> String {
        let json =
            serde_json::json!({"cert": leaf.chain_pem, "key": leaf.key_pem, "not_after": "2100-01-01T00:00:00Z"});
        let data = dir.join("issued.json");
        std::fs::write(&data, json.to_string()).expect("write");
        let script = dir.join("issue.sh");
        std::fs::write(&script, format!("#!/bin/sh\ncat '{}'\n", data.display())).expect("write");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        script.display().to_string()
    }

    #[test]
    fn the_command_runs_once_into_a_private_directory_that_is_wiped_on_drop() {
        let ca = Ca::root("test root").expect("ca");
        let leaf = ca.operator(OPERATOR).expect("leaf");
        let work = tempfile::tempdir().expect("tempdir");
        let script = identity_script(work.path(), &leaf);
        let parent = tempfile::tempdir().expect("parent");
        let shared =
            SharedIdentity::from_command(&script, parent.path(), Duration::from_secs(10), &Supervisor::default())
                .expect("identity");
        assert!(shared.owned());
        let dir = shared.path().to_owned();
        assert_eq!(std::fs::metadata(&dir).expect("dir").mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(dir.join("key.pem")).expect("key").mode() & 0o777,
            0o600
        );
        assert!(shared.not_after > now_unix());
        // The CLI's own loader accepts what was written.
        assert!(SharedIdentity::from_dir(&dir).is_ok());
        drop(shared);
        assert!(!dir.exists(), "the identity directory outlived the run");
    }

    #[test]
    fn a_failing_or_silent_identity_command_is_an_error_without_output() {
        let parent = tempfile::tempdir().expect("parent");
        for (line, want) in [
            ("false", "failed"),
            ("true", "not the expected JSON"),
            ("/nonexistent/identity-cmd", "could not be started"),
            ("", "empty"),
        ] {
            let err =
                SharedIdentity::from_command(line, parent.path(), Duration::from_secs(10), &Supervisor::default())
                    .expect_err(line);
            assert!(err.contains(want), "{line}: {err}");
        }
        assert_eq!(
            std::fs::read_dir(parent.path()).expect("list").count(),
            0,
            "nothing left behind"
        );
    }

    #[test]
    fn an_identity_command_that_hangs_is_killed_at_the_timeout() {
        let parent = tempfile::tempdir().expect("parent");
        let started = std::time::Instant::now();
        let err = SharedIdentity::from_command(
            "sleep 30",
            parent.path(),
            Duration::from_millis(300),
            &Supervisor::default(),
        )
        .expect_err("hang");
        assert!(err.contains("did not finish"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_identity_command_that_closes_stdout_and_keeps_running_is_killed_at_the_timeout() {
        let parent = tempfile::tempdir().expect("parent");
        let started = std::time::Instant::now();
        let err = SharedIdentity::from_command(
            "sh -c 'exec 1>&-; sleep 30'",
            parent.path(),
            Duration::from_millis(500),
            &Supervisor::default(),
        )
        .expect_err("hang");
        assert!(err.contains("did not finish"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn an_interrupt_reaches_the_identity_command() {
        let sup = std::sync::Arc::new(Supervisor::default());
        let parent = tempfile::tempdir().expect("parent");
        let dir = parent.path().to_owned();
        let worker = {
            let sup = std::sync::Arc::clone(&sup);
            std::thread::spawn(move || SharedIdentity::from_command("sleep 30", &dir, Duration::from_secs(30), &sup))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !sup.has_children() {
            assert!(std::time::Instant::now() < deadline, "the login never registered");
            std::thread::sleep(Duration::from_millis(10));
        }
        let started = std::time::Instant::now();
        sup.on_signal(130);
        assert!(worker.join().expect("join").is_err());
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    }

    #[test]
    fn a_key_that_does_not_match_the_certificate_is_refused_without_echoing_it() {
        let ca = Ca::root("test root").expect("ca");
        let a = ca.operator(OPERATOR).expect("a");
        let b = ca.operator(OPERATOR).expect("b");
        let Err(err) = load_pem(a.chain_pem.as_bytes(), b.key_pem.as_bytes()) else {
            panic!("a mismatched key was accepted");
        };
        assert!(!err.contains("PRIVATE KEY") && !err.contains("BEGIN"), "{err}");
    }

    #[test]
    fn the_identity_directory_is_registered_for_the_second_interrupt_as_soon_as_it_exists() {
        let ca = Ca::root("test root").expect("ca");
        let leaf = ca.operator(OPERATOR).expect("leaf");
        let work = tempfile::tempdir().expect("tempdir");
        let script = identity_script(work.path(), &leaf);
        let parent = tempfile::tempdir().expect("parent");
        let sup = Supervisor::default();
        let shared = SharedIdentity::from_command(&script, parent.path(), Duration::from_secs(10), &sup).expect("id");
        assert_eq!(sup.identity_dir().as_deref(), Some(shared.path()));
    }
}
