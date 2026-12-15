//! Security-sensitive filesystem primitives, in one place so every sandy crate
//! (the core, the backends, the light fabric impls) uses the same code (#174).
//!
//! - [`staging`]: the sandy-owned staging base under the OS temp dir (CWE-732, #138, #141).
//! - [`beneath`]: opening a host path without following a symlink at or below its leaf (#618).
//! - [`secret`]: an [`OwnedDir`] handle and the `0600` secret writer every secret staged for a job goes through
//!   (INV-1).
//!
//! Everything works through directory handles (`openat`, `renameat`, `fstat` on
//! the opened fd), never a path re-resolved after it was checked, and refuses to
//! follow a symlink where one could redirect a write.

use std::{
    io,
    path::{Path, PathBuf},
};

pub mod beneath;
pub mod secret;
pub mod staging;

pub use beneath::{Beneath, Entries, EntryKind, FileId};
pub use secret::{OwnedDir, private_staging_dir};
pub use staging::{
    STAGING_DIR_NAME, STALE_STAGING_PREFIXES, ensure_sandy_staging_base, ensure_staging_base_in,
    sweep_stale_staging_dirs, sweep_stale_staging_dirs_except, validate_private_dir,
};

/// The current process's real uid, for a receipt's `who.identity` on a direct
/// (non-sandyd) run (#361). The same `rustix::process::getuid` call
/// `staging`/`secret` already use for ownership checks; exposed here so a
/// caller outside this crate (the CLI supervisor) never needs its own `libc`
/// or `rustix` dependency just to read it.
#[must_use]
pub fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A filesystem operation failed, or a path was refused as unsafe.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// An I/O call failed.
    #[error("{action} at {}: {source}", path.display())]
    Io {
        /// What was being done.
        action: &'static str,
        /// The path it was done to.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// A write already landed at its final name (a rename already happened),
    /// but the directory sync that makes that durable failed. The file is in
    /// place and readable now; it may just not survive a crash before the
    /// next sync. Returned only by [`secret::OwnedDir::write_secret`]'s
    /// trailing fsync, so a caller that cares can tell this apart from a
    /// failure before the rename (#196).
    #[error("{action} at {}: {source} (the file is already in place)", path.display())]
    NotDurable {
        /// What was being done.
        action: &'static str,
        /// The path it was done to.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The path exists but is not safe to use: wrong owner, too-wide mode, a
    /// non-sticky world-writable parent. The reason names the rule.
    #[error("{reason} ({})", path.display())]
    Unsafe {
        /// The refused path.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
}

impl FsError {
    fn io(action: &'static str, path: &Path, source: impl Into<io::Error>) -> Self {
        Self::Io {
            action,
            path: path.to_owned(),
            source: source.into(),
        }
    }

    fn not_durable(action: &'static str, path: &Path, source: impl Into<io::Error>) -> Self {
        Self::NotDurable {
            action,
            path: path.to_owned(),
            source: source.into(),
        }
    }
}

/// fsync a directory so a preceding create or rename within it survives a crash.
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}
