//! The client identity for remote mode: a certificate chain and key from an identity command or a directory.
//!
//! The command path is for short-lived operator certificates (an OIDC login, then a PKI issue call, both living in
//! the command, not here). Its key is held in memory only. Every error names a failure class, never certificate or key
//! bytes. The command's stdout buffer and the key file buffer are wiped on drop. Copies inside serde_json's scratch
//! space, rustls' PEM decoding and `clone_key` are not (the same caveat as `sandy-broker-client`).

use std::{
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

use sandy_conn::TlsIdentity;
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::AsyncReadExt as _;
use zeroize::{Zeroize, Zeroizing};

/// How long an identity command may run.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);
/// The most an identity command or identity file may hold: a chain and a key are a few KiB.
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024;

/// Where the client identity comes from.
#[derive(Clone, PartialEq, Eq)]
pub enum IdentitySource {
    /// A command line, split without a shell. It prints `{"cert": PEM chain, "key": PEM, "not_after": RFC 3339}`.
    Command(String),
    /// A directory holding `cert.pem` and `key.pem`.
    Dir(PathBuf),
}

impl std::fmt::Debug for IdentitySource {
    /// Names the kind, never the command line: it may carry a credential argument.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Command(_) => f.write_str("IdentitySource::Command(..)"),
            Self::Dir(dir) => write!(f, "IdentitySource::Dir({})", dir.display()),
        }
    }
}

/// Bounds on an identity command.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wall-clock limit for the command to exit.
    pub timeout: Duration,
    /// Limit on its stdout, and on each identity file.
    pub max_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// Why an identity could not be loaded. Display text never holds certificate or key bytes.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// The command line is empty or has an unbalanced quote.
    #[error("the identity command line is empty or cannot be split")]
    BadCommandLine,
    /// The command could not be started.
    #[error("the identity command could not be started ({0})")]
    Spawn(std::io::ErrorKind),
    /// The command exited unsuccessfully.
    #[error("the identity command failed ({0})")]
    Failed(String),
    /// The command did not exit in time.
    #[error("the identity command did not finish within {0:?}")]
    TimedOut(Duration),
    /// The command wrote more than the limit.
    #[error("the identity command wrote more than {0} bytes")]
    Oversize(usize),
    /// The command's output could not be read.
    #[error("the identity command output could not be read ({0})")]
    Read(std::io::ErrorKind),
    /// The output is not the expected JSON object.
    #[error("the identity command output is not the expected JSON (cert, key, not_after)")]
    Malformed,
    /// `not_after` is not an RFC 3339 time.
    #[error("the identity not_after is not an RFC 3339 time")]
    BadNotAfter,
    /// `not_after` is not in the future.
    #[error("the identity has expired (the certificate's notAfter or the reported not_after is in the past)")]
    Expired,
    /// The certificate chain or key was refused.
    #[error("the identity was refused: {0}")]
    Material(String),
    /// A file of the identity directory is unusable.
    #[error("identity file {path}: {problem}")]
    File {
        /// The file.
        path: PathBuf,
        /// What is wrong, as a fixed phrase.
        problem: &'static str,
    },
}

/// The command's JSON. Its strings are wiped on drop.
#[derive(Deserialize)]
struct Issued {
    cert: String,
    key: String,
    not_after: String,
}

impl Drop for Issued {
    fn drop(&mut self) {
        self.cert.zeroize();
        self.key.zeroize();
        self.not_after.zeroize();
    }
}

/// Load the identity from `source`. `now` is the clock the command's `not_after` is judged against.
///
/// # Errors
/// [`IdentityError`] for a command that fails, times out or writes too much or malformed output, an expired or
/// unparseable `not_after`, a refused chain or key, or an unsafe identity file.
pub async fn load(source: &IdentitySource, limits: Limits, now: OffsetDateTime) -> Result<TlsIdentity, IdentityError> {
    match source {
        IdentitySource::Command(line) => from_command(line, limits, now).await,
        IdentitySource::Dir(dir) => from_dir(dir, limits.max_bytes, now),
    }
}

/// Kills a process group on drop: nothing the identity command started outlives the load.
struct GroupKill(Option<rustix::process::Pid>);

impl Drop for GroupKill {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

async fn from_command(line: &str, limits: Limits, now: OffsetDateTime) -> Result<TlsIdentity, IdentityError> {
    // No shell: the line is split into an argv and run directly, so a metacharacter is just a character.
    let argv = shlex::split(line)
        .filter(|argv| !argv.is_empty())
        .ok_or(IdentityError::BadCommandLine)?;
    let mut child = tokio::process::Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        // The command's own prompts (a device-code URL, say) reach the user's terminal.
        .stderr(std::process::Stdio::inherit())
        // Its own process group, so the whole tree can be ended, not only the direct child.
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| IdentityError::Spawn(e.kind()))?;
    let group = child
        .id()
        .and_then(|pid| rustix::process::Pid::from_raw(pid.cast_signed()));
    // Dropped on every exit, including a cancelled future, so nothing the command started outlives the load.
    let _group_kill = GroupKill(group);
    let mut stdout = child
        .stdout
        .take()
        .ok_or(IdentityError::Spawn(std::io::ErrorKind::BrokenPipe))?;
    let deadline = tokio::time::Instant::now() + limits.timeout;
    // Capacity up front: a growing buffer would leave unwiped copies of the key behind.
    let mut out = Zeroizing::new(Vec::with_capacity(limits.max_bytes + 1));
    let outcome = {
        // One byte over the limit tells "exactly the limit" from "more".
        let mut limited = (&mut stdout).take(limits.max_bytes as u64 + 1);
        let mut read = std::pin::pin!(limited.read_to_end(&mut out));
        let mut wait = std::pin::pin!(child.wait());
        let mut status = None;
        let mut read_done = None;
        let run = async {
            // A background process that inherited stdout keeps the pipe open after the command exits, so the
            // read is not waited on once the command is gone: what it already wrote is in the pipe.
            while status.is_none() || read_done.is_none() {
                tokio::select! {
                    r = &mut read, if read_done.is_none() => {
                        read_done = Some(r);
                        // Over the cap: the command is blocked writing, so do not wait for it to exit.
                        if matches!(read_done, Some(Ok(n)) if n > limits.max_bytes) { break; }
                    }
                    w = &mut wait, if status.is_none() => {
                        status = Some(w);
                        if read_done.is_none() {
                            read_done = tokio::time::timeout(Duration::from_millis(500), &mut read).await.ok();
                            if read_done.is_none() { break; }
                        }
                    }
                }
            }
        };
        match tokio::time::timeout_at(deadline, run).await {
            Err(_) => Err(IdentityError::TimedOut(limits.timeout)),
            Ok(()) => match (read_done, status) {
                (Some(Err(e)), _) | (_, Some(Err(e))) => Err(IdentityError::Read(e.kind())),
                (_, Some(Ok(status))) if !status.success() => Err(IdentityError::Failed(
                    status
                        .code()
                        .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit status {c}")),
                )),
                _ => Ok(()),
            },
        }
    };
    let _ = child.kill().await;
    outcome?;
    if out.len() > limits.max_bytes {
        return Err(IdentityError::Oversize(limits.max_bytes));
    }
    parse_issued(&out, now)
}

fn parse_issued(out: &[u8], now: OffsetDateTime) -> Result<TlsIdentity, IdentityError> {
    // serde_json's error text can quote the offending value: keep only the class.
    let issued: Issued = serde_json::from_slice(out).map_err(|_| IdentityError::Malformed)?;
    let not_after = OffsetDateTime::parse(&issued.not_after, &Rfc3339).map_err(|_| IdentityError::BadNotAfter)?;
    if not_after <= now {
        return Err(IdentityError::Expired);
    }
    let identity = TlsIdentity::from_pem(issued.cert.as_bytes(), issued.key.as_bytes())
        .map_err(|e| IdentityError::Material(e.to_string()))?;
    check_not_expired(&identity, now)?;
    Ok(identity)
}

/// The certificate's own notAfter, whatever the command reported.
fn check_not_expired(identity: &TlsIdentity, now: OffsetDateTime) -> Result<(), IdentityError> {
    let not_after = identity
        .not_after_unix()
        .map_err(|e| IdentityError::Material(e.to_string()))?;
    if not_after <= now.unix_timestamp() {
        return Err(IdentityError::Expired);
    }
    Ok(())
}

fn from_dir(dir: &Path, max_bytes: usize, now: OffsetDateTime) -> Result<TlsIdentity, IdentityError> {
    let cert = read_file(&dir.join("cert.pem"), max_bytes, false)?;
    let key = read_file(&dir.join("key.pem"), max_bytes, true)?;
    let identity = TlsIdentity::from_pem(&cert, &key).map_err(|e| IdentityError::Material(e.to_string()))?;
    check_not_expired(&identity, now)?;
    Ok(identity)
}

/// Read `path` without following a symlink. `private` also requires a regular file owned by this user that no group
/// or other can access, like the broker's own key file check.
fn read_file(path: &Path, max_bytes: usize, private: bool) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    use rustix::fs::{Mode, OFlags};
    let fail = |problem: &'static str| IdentityError::File {
        path: path.to_owned(),
        problem,
    };
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP => fail("is a symlink; refusing to follow it"),
        rustix::io::Errno::NOENT => fail("does not exist"),
        _ => fail("cannot be opened"),
    })?;
    let mut file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| fail("cannot be inspected"))?;
    if !meta.is_file() {
        return Err(fail("is not a regular file"));
    }
    if private {
        if meta.uid() != rustix::process::getuid().as_raw() {
            return Err(fail("is owned by another user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(fail("is group or world accessible; it must be mode 0600 or tighter"));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(max_bytes + 1));
    (&mut file)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("cannot be read"))?;
    if bytes.len() > max_bytes {
        return Err(fail("is larger than an identity file can be"));
    }
    Ok(bytes)
}
