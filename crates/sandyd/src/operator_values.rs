//! The operator secret store (#705): a directory of one file per secret name, the source for values no
//! credential provider mints (a model-provider API key). A value lives in a [`SecretValue`], which
//! redacts in `Debug` and zeroes on drop. Staging a value on an environment is a later slice.

use std::{
    fs::File,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use sandy_egress_proxy::{LlmAuthHeader, LlmRouteConfig};
use zeroize::Zeroizing;

/// The environment variable naming the operator secrets directory.
pub const OPERATOR_SECRETS_DIR_ENV: &str = "SANDY_OPERATOR_SECRETS_DIR";

/// A well-known LLM provider route mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WellKnownLlmRoute {
    /// The secret name in `SecretStore` (e.g. `ANTHROPIC_API_KEY`).
    pub secret_name: &'static str,
    /// The URL prefix inside the microVM (e.g. `/anthropic`).
    pub prefix: &'static str,
    /// The static upstream URL (e.g. `https://api.anthropic.com`).
    pub upstream: &'static str,
    /// The authentication header type expected by the upstream.
    pub auth_header: LlmAuthHeader,
}

/// The well-known LLM routes supported by `sandyd`.
pub const WELL_KNOWN_LLM_ROUTES: &[WellKnownLlmRoute] = &[
    WellKnownLlmRoute {
        secret_name: "ANTHROPIC_API_KEY",
        prefix: "/anthropic",
        upstream: "https://api.anthropic.com",
        auth_header: LlmAuthHeader::XApiKey,
    },
    WellKnownLlmRoute {
        secret_name: "OPENAI_API_KEY",
        prefix: "/openai",
        upstream: "https://api.openai.com",
        auth_header: LlmAuthHeader::AuthorizationBearer,
    },
    WellKnownLlmRoute {
        secret_name: "GEMINI_API_KEY",
        prefix: "/gemini",
        upstream: "https://generativelanguage.googleapis.com",
        auth_header: LlmAuthHeader::XGoogApiKey,
    },
    WellKnownLlmRoute {
        secret_name: "OPENROUTER_API_KEY",
        prefix: "/openrouter",
        upstream: "https://openrouter.ai",
        auth_header: LlmAuthHeader::AuthorizationBearer,
    },
];

/// Builds host-side LLM route configurations for `sandy-egress-proxy` from the operator `SecretStore`
/// (or store directory), strictly verifying that no LLM secret is staged to the guest secrets share (INV-1).
///
/// # Errors
/// Fails closed (returns `Err`) if any LLM secret is scheduled to be staged into `staged_guest_secrets`,
/// or if a secret file fails 0600 / ownership / symlink checks.
pub fn build_llm_routes_from_secret_store(
    store_dir: &Path,
    staged_guest_secrets: &[String],
) -> Result<Vec<LlmRouteConfig>, String> {
    // INV-1 check: Fail closed if ANY LLM secret name is in staged_guest_secrets
    for route in WELL_KNOWN_LLM_ROUTES {
        if staged_guest_secrets
            .iter()
            .any(|s| s == route.secret_name || s.ends_with(route.secret_name))
        {
            return Err(format!(
                "INV-1 violation: LLM secret {} must never be staged into guest secrets share",
                route.secret_name
            ));
        }
    }

    if !store_dir.exists() {
        return Ok(Vec::new());
    }

    let store = SecretStore::open(store_dir).map_err(|e| e.to_string())?;
    let mut routes = Vec::new();

    for route in WELL_KNOWN_LLM_ROUTES {
        let secret_path = store_dir.join(route.secret_name);
        if secret_path.exists() {
            // Validate through store (checks 0600, UID, non-symlink, etc.)
            let _ = store.read(route.secret_name).map_err(|e| e.to_string())?;

            routes.push(LlmRouteConfig {
                prefix: route.prefix.to_string(),
                upstream: route.upstream.to_string(),
                auth_header: route.auth_header.clone(),
                secret_file: secret_path,
            });
        }
    }

    Ok(routes)
}

/// Helper that reads `SANDY_OPERATOR_SECRETS_DIR` from the environment and builds LLM routes,
/// verifying that no LLM secrets are staged into the guest (INV-1).
pub fn build_llm_routes_from_env(staged_guest_secrets: &[String]) -> Result<Vec<LlmRouteConfig>, String> {
    match std::env::var_os(OPERATOR_SECRETS_DIR_ENV) {
        Some(dir) => build_llm_routes_from_secret_store(Path::new(&dir), staged_guest_secrets),
        None => {
            // Still enforce that no LLM secret is in staged_guest_secrets!
            for route in WELL_KNOWN_LLM_ROUTES {
                if staged_guest_secrets
                    .iter()
                    .any(|s| s == route.secret_name || s.ends_with(route.secret_name))
                {
                    return Err(format!(
                        "INV-1 violation: LLM secret {} must never be staged into guest secrets share",
                        route.secret_name
                    ));
                }
            }
            Ok(Vec::new())
        }
    }
}

/// The largest secret file the store reads.
pub const MAX_SECRET_BYTES: u64 = 64 * 1024;

/// Why a secret could not be read. A message names the secret, never its value.
#[derive(Debug, thiserror::Error)]
pub enum SecretStoreError {
    /// The store directory is unusable.
    #[error("secret store {}: {reason}", path.display())]
    Store {
        /// The store directory.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The name is not `[A-Z][A-Z0-9_]{0,63}`. The text is not echoed: it may be a secret.
    #[error("secret name is not [A-Z][A-Z0-9_]{{0,63}}")]
    BadName,
    /// The store has no file for the name.
    #[error("secret {name} is not in the store")]
    Missing {
        /// The secret name.
        name: String,
    },
    /// The file is a symlink, not a regular file, owned by another user, group- or world-accessible, or too large.
    #[error("secret {name} is refused: {reason}")]
    Refused {
        /// The secret name.
        name: String,
        /// The rule it broke.
        reason: &'static str,
    },
    /// The file could not be read.
    #[error("secret {name} could not be read: {kind}")]
    Unreadable {
        /// The secret name.
        name: String,
        /// The I/O error kind. Not the message: it may carry a path or value.
        kind: std::io::ErrorKind,
    },
}

/// A secret's bytes. `Debug` prints nothing of them and the buffer is zeroed on drop.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// The secret bytes. Callers must not log or store them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// A directory of secret files, one per name.
#[derive(Debug)]
pub struct SecretStore {
    dir: sandy_fsutil::OwnedDir,
}

impl SecretStore {
    /// Open the store at `dir`. The handle is held: every read goes through it, so a swap of the
    /// directory after this call is not followed.
    ///
    /// # Errors
    ///
    /// [`SecretStoreError::Store`] when `dir` is a symlink (with or without a trailing slash), not a
    /// directory, owned by another user, or has any group or other permission bit.
    pub fn open(dir: &Path) -> Result<Self, SecretStoreError> {
        // `Path::components` drops a trailing `/`, which would make the kernel follow a link in the leaf.
        let dir: PathBuf = dir.components().collect();
        let held = sandy_fsutil::OwnedDir::open(&dir).map_err(|e| SecretStoreError::Store {
            path: dir.clone(),
            reason: match e {
                sandy_fsutil::FsError::Unsafe { .. } => {
                    "must be owned by this user and not writable by group or other".to_owned()
                }
                sandy_fsutil::FsError::Io { source, .. } | sandy_fsutil::FsError::NotDurable { source, .. } => {
                    format!(
                        "cannot be opened as a directory (missing, a symlink, or not a directory): {}",
                        source.kind()
                    )
                }
            },
        })?;
        // The directory check refuses group and other write. Listing the names is refused too.
        let stat = rustix::fs::fstat(&held).map_err(|e| SecretStoreError::Store {
            path: dir.clone(),
            reason: format!("cannot be inspected: {}", std::io::Error::from(e).kind()),
        })?;
        if stat.st_mode & 0o077 != 0 {
            return Err(SecretStoreError::Store {
                path: dir,
                reason: "must be mode 0700 or tighter: group and other could list the secret names".to_owned(),
            });
        }
        Ok(Self { dir: held })
    }

    /// Read the secret called `name`.
    ///
    /// # Errors
    ///
    /// A [`SecretStoreError`]: a bad name, a missing file, a refused file or an I/O failure.
    pub fn read(&self, name: &str) -> Result<SecretValue, SecretStoreError> {
        use rustix::{fs::OFlags, io::Errno};

        if !name_ok(name) {
            return Err(SecretStoreError::BadName);
        }
        let refused = |reason: &'static str| SecretStoreError::Refused {
            name: name.to_owned(),
            reason,
        };
        let unreadable = |kind| SecretStoreError::Unreadable {
            name: name.to_owned(),
            kind,
        };
        // Relative to the held directory, leaf not followed. NONBLOCK keeps a fifo from blocking the open;
        // the regular-file check below refuses it.
        let fd = rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => SecretStoreError::Missing { name: name.to_owned() },
            Errno::LOOP => refused("a symlink"),
            other => unreadable(std::io::Error::from(other).kind()),
        })?;
        let mut file = File::from(fd);
        let meta = file.metadata().map_err(|e| unreadable(e.kind()))?;
        if !meta.is_file() {
            return Err(refused("not a regular file"));
        }
        if meta.uid() != sandy_fsutil::current_uid() {
            return Err(refused("owned by another user"));
        }
        if !mode_ok(meta.mode()) {
            return Err(refused("not mode 0600 or tighter"));
        }
        let declared = meta.len();
        // `echo new > KEY` truncates before it writes, so an empty file may be a rotation caught half way.
        if declared == 0 {
            return Err(refused("empty"));
        }
        if declared > MAX_SECRET_BYTES {
            return Err(refused("larger than the 64 KiB cap"));
        }
        let len = usize::try_from(declared).map_err(|_| refused("larger than the 64 KiB cap"))?;
        let bytes = read_declared(&mut file, len).map_err(|e| match e {
            ReadError::Changed => refused("changed while it was being read"),
            ReadError::Io(kind) => unreadable(kind),
        })?;
        Ok(SecretValue(bytes))
    }
}

/// Why [`read_declared`] failed.
enum ReadError {
    /// The reader held more or fewer bytes than declared.
    Changed,
    /// The read failed.
    Io(std::io::ErrorKind),
}

/// Read exactly `len` bytes from `reader`. One buffer, zeroed first and never grown, read into directly: no
/// reallocation and no stack copy leaves a second copy outside the wrapper. The extra byte detects a reader that
/// holds more than `len`; fewer is refused too.
fn read_declared(reader: &mut impl std::io::Read, len: usize) -> Result<Zeroizing<Vec<u8>>, ReadError> {
    let mut bytes = Zeroizing::new(vec![0_u8; len + 1]);
    let mut filled = 0;
    while filled < bytes.len() {
        match reader.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e.kind())),
        }
    }
    if filled != len {
        return Err(ReadError::Changed);
    }
    bytes.truncate(len);
    Ok(bytes)
}

/// Group and other bits, owner execute, setuid, setgid and sticky: the file is exactly `0600` or tighter.
fn mode_ok(mode: u32) -> bool {
    mode & 0o7177 == 0
}

/// `[A-Z][A-Z0-9_]{0,63}`: the rule `service_secrets` names follow. Checked again here because the name
/// becomes a path component.
fn name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_uppercase())
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    use anyhow::{Context, Result};

    use super::*;

    const VALUE: &[u8] = b"sk-test-0123456789-not-a-real-key";

    fn put(dir: &Path, name: &str, mode: u32, bytes: &[u8]) -> Result<PathBuf> {
        let path = dir.join(name);
        // A file left read-only by an earlier call cannot be rewritten.
        let _ = fs::remove_file(&path);
        fs::write(&path, bytes).context("write secret file")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).context("chmod secret file")?;
        Ok(path)
    }

    fn store() -> Result<(tempfile::TempDir, SecretStore)> {
        let tmp = tempfile::tempdir().context("tempdir")?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).context("chmod store")?;
        let store = SecretStore::open(tmp.path()).context("open store")?;
        Ok((tmp, store))
    }

    #[test]
    fn a_0600_file_reads_back_byte_for_byte() -> Result<()> {
        let (tmp, store) = store()?;
        put(tmp.path(), "MODEL_API_KEY", 0o600, VALUE)?;
        assert_eq!(store.read("MODEL_API_KEY").context("read")?.expose(), VALUE);
        Ok(())
    }

    #[test]
    fn a_missing_file_is_missing_and_names_the_secret() -> Result<()> {
        let (_tmp, store) = store()?;
        let err = store.read("MODEL_API_KEY").expect_err("no such file");
        assert!(
            matches!(&err, SecretStoreError::Missing { name } if name == "MODEL_API_KEY"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn a_file_with_group_or_other_bits_is_refused() -> Result<()> {
        let (tmp, store) = store()?;
        let mut skipped = Vec::new();
        for mode in [
            0o640, 0o604, 0o644, 0o660, 0o666, 0o601, 0o700, 0o500, 0o4600, 0o2600, 0o1600,
        ] {
            let path = tmp.path().join("WIDE");
            let _ = fs::remove_file(&path);
            fs::write(&path, VALUE).context("write secret file")?;
            // The OS may refuse or drop a bit it does not let this user set (setgid outside the file's group,
            // sticky on a macOS file). The row is then skipped, and the skips are bounded below.
            let set = fs::set_permissions(&path, fs::Permissions::from_mode(mode));
            let stored = fs::metadata(&path).context("stat")?.permissions().mode() & 0o7777;
            if set.is_err() || stored != mode {
                skipped.push(mode);
                continue;
            }
            let got = store.read("WIDE");
            assert!(
                matches!(got, Err(SecretStoreError::Refused { .. })),
                "mode {mode:o}: {got:?}"
            );
        }
        // Only a special bit may be skipped (the Linux Nix sandbox stores none of them); `mode_ok` covers them.
        assert!(
            skipped.iter().all(|mode| mode & 0o7000 != 0),
            "modes the OS did not store: {skipped:?}"
        );
        Ok(())
    }

    #[test]
    fn a_symlink_is_refused_even_to_a_good_file() -> Result<()> {
        let (tmp, store) = store()?;
        let real = put(tmp.path(), "REAL", 0o600, VALUE)?;
        symlink(&real, tmp.path().join("LINKED")).context("symlink")?;
        let err = store.read("LINKED").expect_err("symlink");
        assert!(matches!(err, SecretStoreError::Refused { .. }), "{err}");
        Ok(())
    }

    #[test]
    fn a_directory_in_place_of_a_file_is_refused() -> Result<()> {
        let (tmp, store) = store()?;
        fs::create_dir(tmp.path().join("DIR")).context("mkdir")?;
        let err = store.read("DIR").expect_err("a directory");
        assert!(matches!(err, SecretStoreError::Refused { .. }), "{err}");
        Ok(())
    }

    #[test]
    fn a_file_over_the_cap_is_refused_and_the_cap_itself_reads() -> Result<()> {
        let (tmp, store) = store()?;
        let cap = usize::try_from(MAX_SECRET_BYTES).context("cap")?;
        put(tmp.path(), "AT_CAP", 0o600, &vec![b'a'; cap])?;
        assert_eq!(store.read("AT_CAP").context("at the cap")?.expose().len(), cap);
        put(tmp.path(), "OVER", 0o600, &vec![b'a'; cap + 1])?;
        let err = store.read("OVER").expect_err("over the cap");
        assert!(matches!(err, SecretStoreError::Refused { .. }), "{err}");
        Ok(())
    }

    #[test]
    fn a_bad_name_is_refused_before_any_path_is_built() -> Result<()> {
        let (tmp, store) = store()?;
        put(tmp.path(), "lower", 0o600, VALUE)?;
        let too_long = format!("A{}", "B".repeat(64));
        for name in ["", "lower", "1ABC", "A-B", "../escape", "A/B", "A.B", "A B", &too_long] {
            let err = store.read(name).expect_err(name);
            assert!(matches!(err, SecretStoreError::BadName), "{name:?}: {err}");
        }
        let longest = format!("A{}", "B".repeat(63));
        put(tmp.path(), &longest, 0o600, VALUE)?;
        store.read(&longest).context("a 64 character name is allowed")?;
        Ok(())
    }

    #[test]
    fn no_error_and_no_debug_output_carries_the_value() -> Result<()> {
        let (tmp, store) = store()?;
        let path = put(tmp.path(), "MODEL_API_KEY", 0o600, VALUE)?;
        let text = String::from_utf8_lossy(VALUE).into_owned();
        let value = store.read("MODEL_API_KEY").context("read")?;
        assert_eq!(format!("{value:?}"), "SecretValue(<redacted>)");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).context("widen")?;
        let wide = store.read("MODEL_API_KEY").expect_err("wide");
        assert!(!format!("{wide} {wide:?}").contains(&text));
        // A bad name that looks like a key is not echoed either.
        let bad = store.read(&text).expect_err("bad name");
        assert!(!format!("{bad} {bad:?}").contains(&text));
        Ok(())
    }

    #[test]
    fn a_store_that_is_not_a_private_directory_is_refused() -> Result<()> {
        let tmp = tempfile::tempdir().context("tempdir")?;
        let file = tmp.path().join("not-a-dir");
        fs::write(&file, b"x").context("write")?;
        assert!(matches!(SecretStore::open(&file), Err(SecretStoreError::Store { .. })));
        assert!(matches!(
            SecretStore::open(&tmp.path().join("absent")),
            Err(SecretStoreError::Store { .. })
        ));
        for mode in [
            0o777, 0o770, 0o707, 0o720, 0o702, 0o722, 0o755, 0o750, 0o705, 0o710, 0o701,
        ] {
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode)).context("chmod")?;
            assert!(
                matches!(SecretStore::open(tmp.path()), Err(SecretStoreError::Store { .. })),
                "mode {mode:o}"
            );
        }
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).context("restore")?;
        SecretStore::open(tmp.path()).context("a 0700 directory opens")?;
        Ok(())
    }

    #[test]
    fn a_symlinked_store_directory_is_refused_with_or_without_a_trailing_slash() -> Result<()> {
        let tmp = tempfile::tempdir().context("tempdir")?;
        let real = tmp.path().join("real");
        fs::create_dir(&real).context("mkdir")?;
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).context("chmod")?;
        let link = tmp.path().join("link");
        symlink(&real, &link).context("symlink")?;
        for path in [link.clone(), PathBuf::from(format!("{}/", link.display()))] {
            assert!(
                matches!(SecretStore::open(&path), Err(SecretStoreError::Store { .. })),
                "{}",
                path.display()
            );
        }
        Ok(())
    }

    #[test]
    fn a_directory_swapped_for_a_symlink_after_open_is_not_followed() -> Result<()> {
        let tmp = tempfile::tempdir().context("tempdir")?;
        let secrets = tmp.path().join("secrets");
        fs::create_dir(&secrets).context("mkdir")?;
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).context("chmod")?;
        put(&secrets, "MODEL_API_KEY", 0o600, VALUE)?;
        let store = SecretStore::open(&secrets).context("open")?;
        // An attacker with write access to the parent swaps the directory for a link to their own.
        let evil = tmp.path().join("evil");
        fs::create_dir(&evil).context("mkdir evil")?;
        put(&evil, "MODEL_API_KEY", 0o600, b"attacker-value")?;
        fs::rename(&secrets, tmp.path().join("moved")).context("rename")?;
        symlink(&evil, &secrets).context("symlink")?;
        let read = store
            .read("MODEL_API_KEY")
            .context("read from the directory opened first")?;
        assert_eq!(
            read.expose(),
            VALUE,
            "the read must come from the directory that was checked"
        );
        Ok(())
    }

    #[test]
    fn only_exactly_0600_or_tighter_passes_the_mode_check() {
        for ok in [0o600, 0o400, 0o200, 0o000] {
            assert!(mode_ok(ok), "{ok:o}");
        }
        for bad in [
            0o700, 0o500, 0o640, 0o604, 0o660, 0o606, 0o601, 0o4600, 0o2600, 0o1600, 0o6600, 0o7600,
        ] {
            assert!(!mode_ok(bad), "{bad:o}");
        }
    }

    #[test]
    fn a_reader_that_holds_more_or_fewer_bytes_than_declared_is_refused() {
        let read = |data: &[u8], len| read_declared(&mut std::io::Cursor::new(data.to_vec()), len);
        assert!(matches!(read(b"abc", 3), Ok(v) if v.as_slice() == b"abc"));
        assert!(matches!(read(b"", 0), Ok(v) if v.is_empty()));
        assert!(matches!(read(b"abcd", 3), Err(ReadError::Changed)), "grew");
        assert!(matches!(read(b"ab", 3), Err(ReadError::Changed)), "shrank");
    }

    #[test]
    fn an_empty_file_is_refused() -> Result<()> {
        // `echo new > KEY` truncates before it writes: a read between the two must not return an empty secret.
        let (tmp, store) = store()?;
        put(tmp.path(), "EMPTY", 0o600, b"")?;
        let got = store.read("EMPTY");
        assert!(matches!(got, Err(SecretStoreError::Refused { .. })), "{got:?}");
        Ok(())
    }

    #[test]
    fn a_fifo_is_refused_without_blocking_the_open() -> Result<()> {
        let (tmp, store) = store()?;
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(tmp.path().join("FIFO"))
            .status()
            .context("run mkfifo")?;
        anyhow::ensure!(made.success(), "mkfifo failed");
        // Without O_NONBLOCK the open waits for a writer forever, so the read runs on a thread and is bounded.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(store.read("FIFO").map(|_| ()));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .context("the read of a fifo blocked")?;
        assert!(matches!(got, Err(SecretStoreError::Refused { .. })), "{got:?}");
        Ok(())
    }
}
