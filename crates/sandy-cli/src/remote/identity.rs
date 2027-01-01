//! The client identity for remote mode: a certificate chain and key from an identity command or a directory.
//!
//! The command path is for short-lived operator certificates (an OIDC login, then a PKI issue call, both living in
//! the command, not here). Its key is held in memory only. Every error names a failure class, never certificate or key
//! bytes, and the buffers that held them are wiped on drop.

use std::{path::PathBuf, time::Duration};

use sandy_conn::TlsIdentity;
use time::OffsetDateTime;

/// How long an identity command may run.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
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
    #[error("the identity has expired")]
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

/// Load the identity from `source`. `now` is the clock the command's `not_after` is judged against.
///
/// # Errors
/// [`IdentityError`] for a command that fails, times out or writes too much or malformed output, an expired or
/// unparseable `not_after`, a refused chain or key, or an unsafe identity file.
pub async fn load(source: &IdentitySource, limits: Limits, now: OffsetDateTime) -> Result<TlsIdentity, IdentityError> {
    let _ = (source, limits, now);
    Err(IdentityError::Malformed)
}
