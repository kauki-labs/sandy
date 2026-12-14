//! The sandy-owned staging base (CWE-732, #138): validates the host staging
//! root before any backend stages secrets or inputs under it, so a local
//! attacker who pre-creates a world-writable or symlinked base cannot redirect
//! staged bytes into a path they control.
//!
//! [`ensure_sandy_staging_base`] creates the base `0700`, owned by the current
//! uid, the first time; on every later call it re-verifies those same
//! properties and fails closed rather than repairing a base it no longer
//! trusts — a world-writable or wrong-owner base is rejected, never silently
//! chmod'd back into shape.

use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use rustix::fs::{Mode, OFlags, fstat, mkdirat, open, openat};

use crate::{FsError, secret::OwnedDir};

/// Validate that `path` is an existing, non-symlink directory owned by the current UID with mode `0700`.
///
/// # Errors
/// Returns an error message if the directory is missing, a symlink, not a directory, owned by a different UID, or not
/// mode 0700.
pub fn validate_private_dir(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symlink", path.display()));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = crate::current_uid();
        if meta.uid() != uid {
            return Err(format!(
                "{} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                uid
            ));
        }
        let mode = meta.mode() & 0o777;
        if mode != 0o700 {
            return Err(format!("{} has mode {mode:#o}, expected 0700", path.display()));
        }
    }
    Ok(())
}

/// The name of the staging base under the OS temp dir. Public so a live test can find the base the backend uses.
pub const STAGING_DIR_NAME: &str = "sandy";

/// Mode bits that would let group or other write into the staging base.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// Other-write bit (`S_IWOTH`): on the staging *parent*, it is only safe when the
/// parent is also sticky (see [`validate_parent_sticky`]).
const OTHER_WRITE: u32 = 0o002;

/// Sticky bit (`S_ISVTX`): on a world-writable directory it restricts rename/unlink
/// to the entry's owner, which is what makes a shared `/tmp` (`01777`) safe to stage
/// under.
const STICKY: u32 = 0o1000;

/// Validate (or create) the sandy-owned staging base under the OS temp dir and
/// return its path.
///
/// # Errors
///
/// Returns [`FsError`] when the base cannot be created, is a symlink, is owned
/// by a different uid, or is group/world-writable.
pub fn ensure_sandy_staging_base() -> Result<PathBuf, FsError> {
    ensure_sandy_staging_base_dir().map(|dir| dir.path().to_owned())
}

/// Same validation as [`ensure_sandy_staging_base`], returning the open,
/// already-validated directory handle instead of discarding it for a bare path.
///
/// A caller that needs a child directory under the base (`private_staging_dir`)
/// uses this directly, so it never reopens the base by path and reopens the
/// TOCTOU window this validation just closed (L-11, #138).
///
/// # Errors
///
/// As [`ensure_sandy_staging_base`].
pub fn ensure_sandy_staging_base_dir() -> Result<OwnedDir, FsError> {
    ensure_staging_base_in_dir(&std::env::temp_dir())
}

/// Same validation as [`ensure_sandy_staging_base`], against an injected
/// `parent` rather than `std::env::temp_dir()` — tests use this to run fully
/// isolated from the real `/tmp/sandy`, without the `unsafe` `env::set_var`
/// edition-2024 forbids under this workspace's `unsafe_code = "forbid"` lint.
///
/// `parent` itself is opened following symlinks (macOS's `/tmp` legitimately
/// is one, pointing at `/private/tmp`); only the staging dir name underneath
/// it is opened with `O_NOFOLLOW`, so a symlink planted at that name — before
/// `mkdirat` or racing right after it — is rejected rather than followed,
/// whether the base was just created or already existed.
///
/// The parent must not be attacker-writable: a world-writable `parent` without
/// the sticky bit lets an attacker who controls it swap the base underneath our
/// validation, so it is rejected (#141, `validate_parent_sticky`). A sticky
/// `/tmp` (`01777`) or a private `$TMPDIR` (`0700`) passes. The check `fstat`s the
/// same `parent_fd` the base is created/opened relative to, so it is TOCTOU-safe.
pub fn ensure_staging_base_in(parent: &Path) -> Result<PathBuf, FsError> {
    ensure_staging_base_in_dir(parent).map(|dir| dir.path().to_owned())
}

/// Same validation as [`ensure_staging_base_in`], returning the open,
/// already-validated directory handle. See [`ensure_sandy_staging_base_dir`].
///
/// # Errors
///
/// As [`ensure_staging_base_in`].
pub fn ensure_staging_base_in_dir(parent: &Path) -> Result<OwnedDir, FsError> {
    let base = parent.join(STAGING_DIR_NAME);
    let parent_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| staging_err("open staging parent", parent, &e))?;

    // Defence in depth (#141): reject a world-writable, non-sticky parent before
    // trusting anything created under it. fstat on the already-open fd, not a path.
    let parent_stat = fstat(&parent_fd).map_err(|e| staging_err("stat staging parent", parent, &e))?;
    #[allow(clippy::useless_conversion)]
    let parent_mode = u32::from(parent_stat.st_mode);
    validate_parent_sticky(parent_mode).map_err(|reason| FsError::Unsafe {
        path: parent.to_owned(),
        reason,
    })?;

    match mkdirat(&parent_fd, STAGING_DIR_NAME, Mode::RWXU) {
        // Just created: the umask may have cleared bits from 0700, even the
        // owner's read bit, which would make it unopenable (#204). An existing
        // base is never repaired, only validated below.
        Ok(()) => {
            if let Err(e) = crate::secret::chmod_new_dir_0700(&parent_fd, std::ffi::OsStr::new(STAGING_DIR_NAME)) {
                // Best effort: never leave a half-set-up base to block a retry.
                let _ = rustix::fs::unlinkat(&parent_fd, STAGING_DIR_NAME, rustix::fs::AtFlags::REMOVEDIR);
                return Err(staging_err("set sandy staging base to 0700", &base, &e));
            }
        }
        Err(rustix::io::Errno::EXIST) => {} // already exists — validated below
        Err(e) => return Err(staging_err("create sandy staging base", &base, &e)),
    }

    let base_fd = openat(
        &parent_fd,
        STAGING_DIR_NAME,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| staging_err("open sandy staging base (symlinked base?)", &base, &e))?;

    let stat = fstat(&base_fd).map_err(|e| staging_err("stat sandy staging base", &base, &e))?;
    let current_uid = rustix::process::getuid().as_raw();
    // `st_mode` is `u16` on macOS and `u32` on Linux: the conversion is needed on
    // macOS and a no-op clippy flags as `useless_conversion` on Linux.
    #[allow(clippy::useless_conversion)]
    let mode = u32::from(stat.st_mode);
    validate_owner_and_mode("sandy staging base", stat.st_uid, current_uid, mode).map_err(|reason| {
        FsError::Unsafe {
            path: base.clone(),
            reason,
        }
    })?;

    Ok(OwnedDir::from_handle(base_fd.into(), base))
}

/// Pure check, isolated from the filesystem so the owner-mismatch and
/// bad-mode paths are unit-testable without needing a second uid or root:
/// `uid` must match `current_uid`, and `mode` must carry no group/world write
/// bit. `what` names the directory in the refusal. A failure here is fail-closed
/// and final — the directory is never chmod'd/chowned back into shape (CWE-732,
/// INV-1).
pub(crate) fn validate_owner_and_mode(what: &str, uid: u32, current_uid: u32, mode: u32) -> Result<(), String> {
    if uid != current_uid {
        return Err(format!(
            "{what} is owned by uid {uid}, not the current uid {current_uid}; refusing to stage"
        ));
    }
    if mode & GROUP_OTHER_WRITE != 0 {
        return Err(format!(
            "{what} is group/world-writable (mode {mode:#o}); refusing to stage"
        ));
    }
    Ok(())
}

/// A world-writable staging parent must carry the sticky bit (`S_ISVTX`), or an
/// attacker who controls the parent could swap the validated base out underneath us
/// (CWE-732, #141). A sticky `/tmp` (`01777`) or a private `$TMPDIR` (`0700`) passes;
/// a world-writable non-sticky parent fails closed. Pure, so the reject path is
/// unit-testable without a real world-writable directory.
fn validate_parent_sticky(parent_mode: u32) -> Result<(), String> {
    if parent_mode & OTHER_WRITE != 0 && parent_mode & STICKY == 0 {
        return Err(format!(
            "staging parent is world-writable without the sticky bit (mode {parent_mode:#o}); an attacker controlling \
             it could redirect staged bytes; refusing to stage"
        ));
    }
    Ok(())
}

fn staging_err(action: &'static str, path: &Path, err: &rustix::io::Errno) -> FsError {
    FsError::io(action, path, *err)
}

/// Staging-dir name prefixes a drop guard removes on normal exit or panic
/// (`cred-` from [`crate::private_staging_dir`]'s credential staging, `verify-`
/// from the trust-root verify probe): SIGKILL or a crash before that guard
/// runs can leave one behind holding a live token (#195).
pub const STALE_STAGING_PREFIXES: &[&str] = &["cred-", "verify-", "acp-"];

/// Remove every directory directly under `base` whose name starts with one of
/// `prefixes` and whose mtime is at least `max_age` old (#195).
///
/// A `cred-*`/`verify-*` dir is normally removed by its owner's drop guard on
/// every exit path, a panic included; SIGKILL or a crash before that guard
/// runs can leave one behind holding a token that stays valid for up to its
/// mint TTL. Sweeping by mtime rather than a separately tracked start time
/// means a dir that is still genuinely in use keeps a fresh mtime and is
/// never swept: a `cred-*` dir is heartbeated every refresh tick for exactly
/// this reason (`sandy-cli`'s `refresh_loop`), since a provider's native token
/// TTL can outlast `max_age` between actual refreshes.
///
/// Returns the removed directories' names (not full paths).
///
/// # Errors
///
/// Returns `io::Error` only if `base` itself cannot be listed. Every
/// per-entry failure is best-effort and never aborts the sweep: an entry
/// that disappears between listing and stat'ing (a concurrent owner's own
/// cleanup, or a removal racing this sweep) is skipped, and an entry that
/// fails to remove outright (e.g. a permission error) is left in place for
/// a later sweep rather than blocking the rest of this one.
pub fn sweep_stale_staging_dirs(base: &Path, prefixes: &[&str], max_age: Duration) -> io::Result<Vec<String>> {
    sweep_stale_staging_dirs_except(base, prefixes, max_age, |_| false)
}

/// [`sweep_stale_staging_dirs`], except a dir for which `keep` returns `true` is left alone however old it is (#834:
/// the daemon keeps the dir of a live job). `keep` runs only for a dir already past `max_age`.
///
/// # Errors
///
/// As [`sweep_stale_staging_dirs`].
pub fn sweep_stale_staging_dirs_except(
    base: &Path,
    prefixes: &[&str],
    max_age: Duration,
    keep: impl Fn(&Path) -> bool,
) -> io::Result<Vec<String>> {
    sweep_stale_staging_dirs_with(base, prefixes, max_age, keep, |path| std::fs::remove_dir_all(path))
}

/// [`sweep_stale_staging_dirs`]'s body, with the removal step injected so a
/// test can force a specific entry's removal to fail deterministically,
/// rather than relying on `read_dir`'s unspecified enumeration order or a
/// real filesystem permission to produce that failure.
fn sweep_stale_staging_dirs_with(
    base: &Path,
    prefixes: &[&str],
    max_age: Duration,
    keep: impl Fn(&Path) -> bool,
    mut remove: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<Vec<String>> {
    let now = SystemTime::now();
    let mut removed = Vec::new();
    for entry in std::fs::read_dir(base)? {
        // Best-effort: a per-entry read failure (a raced removal, a transient
        // I/O error) is skipped rather than aborting the sweep. Only a
        // failure to list `base` itself does that (see `# Errors` above).
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue; // Non-UTF-8 name: never one of our own prefixed dirs.
        };
        if !prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // raced a concurrent cleanup
            // Best-effort: any other per-entry stat failure is skipped too.
            Err(_) => continue,
        };
        if !metadata.is_dir() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue; // mtime unsupported/unreadable on this platform: skip, never abort.
        };
        let Ok(age) = now.duration_since(modified) else {
            continue; // mtime in the future (clock skew): treat as fresh, never sweep.
        };
        if age < max_age || keep(&entry.path()) {
            continue;
        }
        match remove(&entry.path()) {
            Ok(()) => removed.push(name),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // Best-effort: one unremovable stale dir must never block
            // sweeping the rest, or a single stuck entry could wedge every
            // later gc run indefinitely.
            Err(_) => {}
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use anyhow::Context;

    use super::*;

    /// A `0700` temp dir, whatever the umask, so the fixture never depends on it.
    fn private_tmp() -> anyhow::Result<tempfile::TempDir> {
        let tmp = tempfile::TempDir::new().context("tempdir")?;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).context("chmod tempdir")?;
        Ok(tmp)
    }

    /// Positive: a clean, self-owned base is created `0700` and the path is
    /// returned.
    #[test]
    fn clean_self_owned_base_is_ok() -> anyhow::Result<()> {
        let tmp = private_tmp()?;

        let base = ensure_staging_base_in(tmp.path()).expect("clean base must validate");

        let mode = std::fs::metadata(&base).context("stat base")?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "freshly created base must be 0700, got {mode:#o}");
        Ok(())
    }

    /// L-11: the fd-returning variant's handle and its reported path name the
    /// same directory. A file written through the handle must be readable back
    /// at `<path>/<name>` — if the handle opened some other directory (a stale
    /// fd, a mismatched path), the path-based read would miss it or see a
    /// different file.
    #[test]
    fn the_fd_based_base_opens_the_directory_its_path_names() -> anyhow::Result<()> {
        let tmp = private_tmp()?;

        let base_dir = ensure_staging_base_in_dir(tmp.path()).expect("clean base must validate");
        let via_handle = base_dir.write_secret("marker", b"same inode")?;

        anyhow::ensure!(
            via_handle == base_dir.path().join("marker"),
            "write_secret reported a path outside the base"
        );
        let via_path = std::fs::read(base_dir.path().join("marker")).context("read marker back via the path")?;
        anyhow::ensure!(
            via_path == b"same inode",
            "the path names a different directory than the handle wrote into"
        );
        Ok(())
    }

    /// #204: a umask that clears the owner's read bit (0400 makes mkdir's 0700
    /// into 0300) must not leave a base that cannot be opened.
    /// The umask is process-wide; nextest runs each test in its own process.
    #[test]
    fn a_new_base_survives_a_umask_that_clears_owner_read() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let previous = rustix::process::umask(Mode::from_raw_mode(0o400));
        let base = ensure_staging_base_in(tmp.path());
        rustix::process::umask(previous);
        let base = base?;
        let mode = std::fs::metadata(&base).context("stat base")?.permissions().mode() & 0o777;
        anyhow::ensure!(mode == 0o700, "a created base came out {mode:#o}");
        Ok(())
    }

    /// Adversarial (CWE-732): a pre-created world-writable base must be
    /// rejected outright — fail closed, not a silent downgrade.
    #[test]
    fn world_writable_existing_base_is_rejected() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let base = tmp.path().join("sandy");
        std::fs::create_dir(&base).context("pre-create base")?;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).context("widen perms")?;

        let err = ensure_staging_base_in(tmp.path()).expect_err("a world-writable base must be rejected");

        assert!(
            err.to_string().contains("group/world-writable"),
            "expected a group/world-writable rejection, got {err}"
        );
        Ok(())
    }

    /// Adversarial (CWE-732): a base that is a symlink to an attacker-chosen
    /// directory must be rejected, not followed. `attacker_dir` is pinned to
    /// `0700` so this fails only via the `O_NOFOLLOW` symlink rejection —
    /// without the pin, a lenient create-dir umask (e.g. `0002` on
    /// user-private-group distros) could make `attacker_dir` group-writable
    /// and the test would pass for the wrong reason (the mode check, not the
    /// symlink check) if `O_NOFOLLOW` were ever dropped.
    #[test]
    fn symlinked_base_is_rejected() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let attacker_dir = tmp.path().join("attacker-controlled");
        std::fs::create_dir(&attacker_dir).context("create attacker dir")?;
        std::fs::set_permissions(&attacker_dir, std::fs::Permissions::from_mode(0o700))
            .context("pin attacker perms")?;
        let base = tmp.path().join("sandy");
        symlink(&attacker_dir, &base).context("symlink base")?;

        let err = ensure_staging_base_in(tmp.path()).expect_err("a symlinked base must be rejected");

        assert!(
            err.to_string().contains("symlinked base?"),
            "expected the symlink-rejection open to fail, got {err}"
        );
        Ok(())
    }

    /// Pure unit coverage for the owner/mode check, independent of real
    /// filesystem ownership: simulating a different uid needs root (there is
    /// no in-process way to create a file owned by another uid), so this
    /// exercises the comparison logic directly with a synthetic uid instead.
    #[test]
    fn owner_mismatch_is_rejected() {
        let result = validate_owner_and_mode("base", 999, 1000, 0o700);
        assert!(result.is_err(), "a uid mismatch must be rejected: {result:?}");
    }

    #[test]
    fn group_write_bit_is_rejected() {
        let result = validate_owner_and_mode("base", 1000, 1000, 0o720);
        assert!(result.is_err(), "a group-writable mode must be rejected: {result:?}");
    }

    #[test]
    fn world_write_bit_is_rejected() {
        let result = validate_owner_and_mode("base", 1000, 1000, 0o702);
        assert!(result.is_err(), "a world-writable mode must be rejected: {result:?}");
    }

    #[test]
    fn clean_owner_and_mode_is_ok() {
        let result = validate_owner_and_mode("base", 1000, 1000, 0o700);
        assert!(result.is_ok(), "self-owned 0700 must validate: {result:?}");
    }

    /// Adversarial (#141): a world-writable, non-sticky parent must be rejected —
    /// fail closed with a named reason, before trusting anything created under it.
    #[test]
    fn world_writable_nonsticky_parent_is_rejected() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777))
            .context("make parent world-writable, non-sticky")?;

        let err = ensure_staging_base_in(tmp.path()).expect_err("a world-writable non-sticky parent must be rejected");

        assert!(
            err.to_string().contains("sticky"),
            "expected a sticky-bit rejection naming the parent, got {err}"
        );
        Ok(())
    }

    /// Positive (#141): a world-writable parent WITH the sticky bit (like `/tmp`,
    /// `01777`) is trusted — the base is created and validated under it as usual.
    #[test]
    fn world_writable_sticky_parent_is_ok() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o1777))
            .context("make parent sticky world-writable")?;

        let base = ensure_staging_base_in(tmp.path()).expect("a sticky world-writable parent must be trusted");

        let mode = std::fs::metadata(&base).context("stat base")?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "base under a sticky parent is still created 0700, got {mode:#o}"
        );
        Ok(())
    }

    /// Pure coverage for the parent sticky check, independent of a real
    /// world-writable directory: world-writable without sticky fails; sticky,
    /// non-world-writable, and private modes pass.
    #[test]
    fn parent_sticky_check_covers_the_boundaries() {
        assert!(
            validate_parent_sticky(0o777).is_err(),
            "world-writable without sticky must be rejected"
        );
        assert!(
            validate_parent_sticky(0o1777).is_ok(),
            "world-writable WITH sticky (/tmp) must pass"
        );
        assert!(
            validate_parent_sticky(0o755).is_ok(),
            "a non-world-writable parent must pass"
        );
        assert!(validate_parent_sticky(0o700).is_ok(), "a private parent must pass");
    }

    /// Back-date `dir`'s mtime by `age` so a sweep sees it as that old.
    fn set_mtime_age(dir: &Path, age: Duration) -> anyhow::Result<()> {
        let past = SystemTime::now() - age;
        std::fs::File::open(dir)
            .context("open dir to back-date mtime")?
            .set_modified(past)
            .context("set_modified")?;
        Ok(())
    }

    /// #195: a `cred-*` dir left behind past its mint TTL (SIGKILL or a crash
    /// skipped the owner's drop guard) must be swept.
    #[test]
    fn sweep_removes_a_stale_cred_dir_past_max_age() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let base = ensure_staging_base_in(tmp.path()).context("ensure base")?;
        let stale = base.join("cred-deadbeef");
        std::fs::create_dir(&stale).context("create stale cred dir")?;
        set_mtime_age(&stale, Duration::from_secs(3600))?;

        let removed =
            sweep_stale_staging_dirs(&base, STALE_STAGING_PREFIXES, Duration::from_secs(3000)).context("sweep")?;

        assert_eq!(removed, vec!["cred-deadbeef".to_string()]);
        assert!(!stale.exists(), "the stale dir must be removed");
        Ok(())
    }

    /// #195 (MUST NOT): a `verify-*` dir younger than `max_age` is a live,
    /// in-progress stage and must survive the sweep.
    #[test]
    fn sweep_keeps_a_fresh_verify_dir() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let base = ensure_staging_base_in(tmp.path()).context("ensure base")?;
        let fresh = base.join("verify-cafef00d");
        std::fs::create_dir(&fresh).context("create fresh verify dir")?;

        let removed =
            sweep_stale_staging_dirs(&base, STALE_STAGING_PREFIXES, Duration::from_secs(3000)).context("sweep")?;

        assert!(removed.is_empty(), "a fresh dir must not be swept: {removed:?}");
        assert!(fresh.exists(), "the fresh dir must survive");
        Ok(())
    }

    /// A dir under `base` that does not carry a swept prefix must never be
    /// touched, however old. The sweep is scoped to credential staging only.
    #[test]
    fn sweep_ignores_an_unrelated_stale_dir() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let base = ensure_staging_base_in(tmp.path()).context("ensure base")?;
        let unrelated = base.join("sandyd");
        std::fs::create_dir(&unrelated).context("create unrelated dir")?;
        set_mtime_age(&unrelated, Duration::from_secs(3600))?;

        let removed =
            sweep_stale_staging_dirs(&base, STALE_STAGING_PREFIXES, Duration::from_secs(3000)).context("sweep")?;

        assert!(removed.is_empty(), "an unrelated dir must never be swept: {removed:?}");
        assert!(unrelated.exists(), "the unrelated dir must survive");
        Ok(())
    }

    /// Best-effort: a stale dir whose removal fails must not stop the sweep
    /// from removing a later stale dir in the same pass. Deterministic and
    /// order-independent: `read_dir`'s enumeration order is unspecified, so
    /// failing a *named* entry would not be enough. If the entry meant to
    /// stay stuck happened to be visited second, a broken (non-continuing)
    /// loop would already have removed the other one and returned before
    /// ever reaching the named failure, passing by luck either way. Instead
    /// the FIRST entry the loop attempts, whichever it is, is made to fail;
    /// a continuing loop still reaches the second entry in either order, a
    /// broken one never does.
    #[test]
    fn sweep_continues_past_an_injected_removal_failure() -> anyhow::Result<()> {
        let tmp = private_tmp()?;
        let base = ensure_staging_base_in(tmp.path()).context("ensure base")?;

        let first = base.join("cred-aaa");
        std::fs::create_dir(&first).context("create first stale dir")?;
        set_mtime_age(&first, Duration::from_secs(3600))?;

        let second = base.join("cred-bbb");
        std::fs::create_dir(&second).context("create second stale dir")?;
        set_mtime_age(&second, Duration::from_secs(3600))?;

        let attempted = std::cell::RefCell::new(Vec::new());
        let removed = sweep_stale_staging_dirs_with(
            &base,
            STALE_STAGING_PREFIXES,
            Duration::from_secs(3000),
            |_| false,
            |path| {
                let mut attempted = attempted.borrow_mut();
                attempted.push(path.to_path_buf());
                if attempted.len() == 1 {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected for the test"))
                } else {
                    std::fs::remove_dir_all(path)
                }
            },
        )
        .context("sweep")?;
        let attempted = attempted.into_inner();

        assert_eq!(
            attempted.len(),
            2,
            "the sweep must attempt removal of every stale entry, not stop after the first failure: {attempted:?}"
        );
        assert!(
            attempted[0].exists(),
            "the entry whose removal was injected to fail (whichever the loop visited first) must survive"
        );
        assert!(
            !attempted[1].exists(),
            "the entry visited second must still be removed despite the earlier failure"
        );
        assert_eq!(
            removed.len(),
            1,
            "exactly the second-visited entry must be reported removed: {removed:?}"
        );
        Ok(())
    }

    /// Supplemental to the deterministic test above: the same continuation
    /// behavior against a real filesystem permission failure (a
    /// permission-blocked child `remove_dir_all` can't recurse into), rather
    /// than an injected one.
    #[test]
    fn sweep_continues_past_an_unremovable_stale_dir() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = private_tmp()?;
        let base = ensure_staging_base_in(tmp.path()).context("ensure base")?;

        // A stale dir whose child is locked down so `remove_dir_all` can't
        // recurse into it and fails for the whole `cred-stuck` tree.
        let stuck = base.join("cred-stuck");
        let blocked_child = stuck.join("blocked");
        std::fs::create_dir(&stuck).context("create stuck dir")?;
        std::fs::create_dir(&blocked_child).context("create blocked child")?;
        std::fs::write(blocked_child.join("file"), b"x").context("seed blocked child")?;
        std::fs::set_permissions(&blocked_child, std::fs::Permissions::from_mode(0o000))
            .context("lock down blocked child")?;
        // root, or a non-root runner with a DAC-bypass capability (e.g.
        // CAP_DAC_OVERRIDE), ignores the lockdown above; check whether it
        // actually holds here, rather than inferring it from uid alone, so
        // the "stuck survives" assertion below is skipped only when the
        // lockdown genuinely can't force a removal failure.
        let privileged = std::fs::read_dir(&blocked_child).is_ok();
        set_mtime_age(&stuck, Duration::from_secs(3600))?;

        let removable = base.join("cred-removable");
        std::fs::create_dir(&removable).context("create removable dir")?;
        set_mtime_age(&removable, Duration::from_secs(3600))?;

        let removed =
            sweep_stale_staging_dirs(&base, STALE_STAGING_PREFIXES, Duration::from_secs(3000)).context("sweep")?;

        // Restore permissions so the tempdir's own cleanup can remove it.
        // Under a privileged runner `stuck`/`blocked_child` may already be
        // gone (the sweep removed them too), so a missing-path failure here
        // is tolerated rather than asserted on.
        let _ = std::fs::set_permissions(&blocked_child, std::fs::Permissions::from_mode(0o700));

        assert!(
            removed.contains(&"cred-removable".to_string()),
            "a removable stale dir must still be swept despite an earlier failure: {removed:?}"
        );
        assert!(!removable.exists(), "the removable dir must be gone");
        if privileged {
            // Nothing above forced a real removal failure under root, so
            // there is no "survives" claim left to check; the removable-dir
            // assertions are this test's whole claim under a privileged
            // runner.
            return Ok(());
        }
        assert!(
            stuck.exists(),
            "the unremovable dir must survive this sweep rather than wedge it"
        );
        Ok(())
    }
}
