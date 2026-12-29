//! The egress preset registry (Block 6 of the proxy credential injection package): the operator's named allow-lists
//! a profile run may use. `SANDY_EGRESS_PRESETS` names the file; the daemon reads it once at start and a file that
//! cannot be trusted stops the daemon. Entries are destinations, but the file is still treated as untrusted text:
//! no error here repeats a value read from it, only a path, a position, a preset name of a safe shape, or a rule.
//! See `docs/decisions/operator-egress-policy-and-telemetry.md` decision 2.

use std::{
    collections::BTreeMap,
    io::Read,
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    str::FromStr,
};

use sandy_api::egress::{EgressRule, MAX_EGRESS_HOST_LEN, MAX_EGRESS_RULES};
use serde_json::Value;

use crate::identity_profile::{looks_like_secret, name_ok, strict_json, strings};

/// The registry may not be larger than this, on disk or as text.
const MAX_BYTES: u64 = 1024 * 1024;

/// The longest preset name. The same bound as a profile name.
const MAX_NAME: usize = 64;

/// The most presets in a registry.
const MAX_PRESETS: usize = 1024;

/// The keys of a preset entry.
const FIELDS: &[&str] = &["name", "allow"];

/// Why the registry could not be loaded. No variant carries a value read from the file.
#[derive(Debug, thiserror::Error)]
pub enum EgressPresetError {
    /// The file could not be opened or read.
    #[error("cannot read the egress preset registry at {}: {source}", path.display())]
    Read {
        /// The registry path.
        path: PathBuf,
        /// The operating system error.
        source: std::io::Error,
    },
    /// The file is not a private regular file the daemon user owns.
    #[error("the egress preset registry at {} {reason}", path.display())]
    Unsafe {
        /// The registry path.
        path: PathBuf,
        /// What is wrong with the file.
        reason: &'static str,
    },
    /// The file at `path` did not parse. Names the file, so the operator knows which setting to fix.
    #[error("{source} (file {})", path.display())]
    InFile {
        /// The registry path.
        path: PathBuf,
        /// The parse failure.
        source: Box<EgressPresetError>,
    },
    /// The file is not valid JSON of the expected shape.
    #[error("the egress preset registry is malformed ({0})")]
    Malformed(String),
    /// A preset entry is refused. `at` is `preset "<name>"` when the name has a safe shape, else its position.
    #[error("egress preset {at}: {reason}")]
    Invalid {
        /// The offending preset.
        at: String,
        /// What is wrong, without the offending value.
        reason: String,
    },
    /// Two presets share a name, compared without regard to case. Positions only.
    #[error("egress presets #{first} and #{second} share a name")]
    Duplicate {
        /// The earlier entry's position.
        first: usize,
        /// The later entry's position.
        second: usize,
    },
}

/// One named allow-list. Hosts are normalised: names lower-case without a trailing dot, networks masked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPreset {
    name: String,
    rules: Vec<EgressRule>,
}

impl EgressPreset {
    /// The preset's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The preset's entries, in file order.
    #[must_use]
    pub fn rules(&self) -> &[EgressRule] {
        &self.rules
    }

    /// The entry equal to `rule` after normalisation, if any. A narrower network inside a wider entry is not equal.
    #[must_use]
    pub fn entry_for(&self, rule: &EgressRule) -> Option<&EgressRule> {
        let wanted = normalise_rule(&rule.host, rule.port)?;
        self.rules.iter().find(|entry| **entry == wanted)
    }
}

/// The parsed registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPresets {
    presets: Vec<EgressPreset>,
}

impl EgressPresets {
    /// Parse the registry file's text.
    ///
    /// # Errors
    ///
    /// The first problem found, as an [`EgressPresetError`].
    pub fn parse(text: &str) -> Result<Self, EgressPresetError> {
        let malformed = |why: &str| EgressPresetError::Malformed(why.to_owned());
        if u64::try_from(text.len()).map_or(true, |len| len > MAX_BYTES) {
            return Err(malformed("the registry is too large (at most 1 MiB)"));
        }
        let value = strict_json(text).map_err(EgressPresetError::Malformed)?;
        let Some(top) = value.as_object() else {
            return Err(malformed("the top level must be an object"));
        };
        if top.len() != 1 || !top.contains_key("presets") {
            return Err(malformed("the top level must hold only `presets`"));
        }
        let Some(entries) = top["presets"].as_array() else {
            return Err(malformed("`presets` must be an array"));
        };
        if entries.len() > MAX_PRESETS {
            return Err(EgressPresetError::Malformed(format!(
                "too many presets (at most {MAX_PRESETS})"
            )));
        }
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut presets = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let preset = parse_entry(index, entry)?;
            if let Some(first) = seen.insert(preset.name.to_ascii_lowercase(), index) {
                return Err(EgressPresetError::Duplicate { first, second: index });
            }
            presets.push(preset);
        }
        Ok(Self { presets })
    }

    /// Load the registry at `path`: a regular file, mode 0600 or stricter, owned by this user, at most 1 MiB. A
    /// symlink at `path` is refused, never followed.
    ///
    /// # Errors
    ///
    /// [`EgressPresetError`]: the file is unreadable, unsafe, or does not parse.
    pub fn load(path: &Path) -> Result<Self, EgressPresetError> {
        let read = |source| EgressPresetError::Read {
            path: path.to_owned(),
            source,
        };
        let unsafe_file = |reason| EgressPresetError::Unsafe {
            path: path.to_owned(),
            reason,
        };
        // NONBLOCK: opening a FIFO for reading would otherwise wait for a writer, and the daemon would hang at start.
        // It has no effect on a regular file, and a FIFO is then refused by the type check below.
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
            .map_err(read)?;
        // Checked on the open handle, so the file cannot change between the check and the read.
        let meta = file.metadata().map_err(read)?;
        if !meta.is_file() {
            return Err(unsafe_file("is not a regular file"));
        }
        if meta.uid() != sandy_fsutil::current_uid() {
            return Err(unsafe_file("is not owned by the daemon user"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(unsafe_file("is readable or writable by others (mode must be 0600)"));
        }
        if meta.len() > MAX_BYTES {
            return Err(unsafe_file("is larger than 1 MiB"));
        }
        let mut text = String::new();
        // Bounded again: the file may have grown since `metadata`.
        (&mut file)
            .take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(read)?;
        Self::parse(&text).map_err(|source| EgressPresetError::InFile {
            path: path.to_owned(),
            source: Box::new(source),
        })
    }

    /// The preset called `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&EgressPreset> {
        self.presets.iter().find(|p| p.name == name)
    }
}

/// `host:port` as one normalised rule, or `None` when it is outside the proxy's grammar: a name, an IPv4 address or an
/// IPv4 network, and a port in 1..=65535. The proxy (`sandy-egress-proxy`, `allow.rs`) enforces the same grammar when a
/// run starts; this is checked at load so a bad entry stops the daemon instead of a run.
fn normalise_rule(host: &str, port: u16) -> Option<EgressRule> {
    if port == 0 {
        return None;
    }
    let host = match host.split_once('/') {
        Some((addr, prefix)) => {
            let addr = Ipv4Addr::from_str(addr).ok()?;
            let digits = !prefix.is_empty() && prefix.len() <= 2 && prefix.bytes().all(|b| b.is_ascii_digit());
            let prefix = prefix.parse::<u32>().ok().filter(|p| digits && *p <= 32)?;
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            let base = Ipv4Addr::from(u32::from(addr) & mask);
            if prefix == 32 {
                base.to_string()
            } else {
                format!("{base}/{prefix}")
            }
        }
        None => match Ipv4Addr::from_str(host) {
            Ok(ip) => ip.to_string(),
            Err(_) => normalise_name(host)?,
        },
    };
    Some(EgressRule { host, port })
}

/// A DNS name as the proxy reads it: ASCII labels of letters, digits and inner `-`, lower-cased, one trailing dot
/// dropped, and not all-numeric at the end (so `1.2.3` is neither a name nor an address).
fn normalise_name(host: &str) -> Option<String> {
    if !host.is_ascii() {
        return None;
    }
    let lowered = host.to_ascii_lowercase();
    let name = lowered.strip_suffix('.').unwrap_or(&lowered);
    if name.is_empty() || name.len() > MAX_EGRESS_HOST_LEN {
        return None;
    }
    let mut last = "";
    for label in name.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return None;
        }
        last = label;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(name.to_owned())
}

/// One `host:port` entry of a preset.
fn parse_rule(entry: &str) -> Option<EgressRule> {
    let (host, port) = entry.rsplit_once(':')?;
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    normalise_rule(host, port.parse().ok()?)
}

/// How an error names a preset: by name when the name has a safe shape, else by position. A name read from the file
/// may be a pasted secret, so it is never repeated unless it passes the same checks a valid name does.
fn label(index: usize, fields: &serde_json::Map<String, Value>) -> String {
    match fields.get("name").and_then(Value::as_str) {
        Some(name) if name_ok(name) && !looks_like_secret(name) => format!("preset \"{name}\""),
        _ => format!("#{index}"),
    }
}

fn parse_entry(index: usize, entry: &Value) -> Result<EgressPreset, EgressPresetError> {
    let Some(fields) = entry.as_object() else {
        return Err(invalid(&format!("#{index}"), "an entry must be an object"));
    };
    let at = label(index, fields);
    if fields.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        // The key is not shown: a pasted secret may sit where a key belongs.
        return Err(invalid(
            &at,
            format!("unknown field (expected only {})", FIELDS.join(", ")),
        ));
    }
    let name = fields.get("name").and_then(Value::as_str).unwrap_or_default();
    if !name_ok(name) || looks_like_secret(name) {
        return Err(invalid(
            &at,
            format!(
                "name must be 1 to {MAX_NAME} letters, digits, '-', '_' or '.', and must not look like a credential"
            ),
        ));
    }
    let shape = || {
        invalid(
            &at,
            format!("allow must be 1 to {MAX_EGRESS_RULES} entries of `host:port`, `IPv4:port` or `IPv4/prefix:port`"),
        )
    };
    let raw = fields.get("allow").and_then(strings).ok_or_else(shape)?;
    if raw.is_empty() || raw.len() > MAX_EGRESS_RULES {
        return Err(shape());
    }
    let mut rules: Vec<EgressRule> = Vec::with_capacity(raw.len());
    for (position, text) in raw.iter().enumerate() {
        let rule = parse_rule(text).ok_or_else(|| {
            invalid(
                &at,
                format!(
                    "entry {position} is not `host:port`, `IPv4:port` or `IPv4/prefix:port` with a port in 1..=65535"
                ),
            )
        })?;
        if let Some(first) = rules.iter().position(|r| *r == rule) {
            return Err(invalid(&at, format!("entry {position} repeats entry {first}")));
        }
        rules.push(rule);
    }
    Ok(EgressPreset {
        name: name.to_owned(),
        rules,
    })
}

fn invalid(at: &str, reason: impl Into<String>) -> EgressPresetError {
    EgressPresetError::Invalid {
        at: at.to_owned(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use anyhow::Context;
    use serde_json::json;

    use super::*;

    const GOOD: &str = r#"{"presets":[
        {"name":"forge","allow":["github.com:443","api.github.com:443"]},
        {"name":"crates","allow":["index.crates.io:443","static.crates.io:443"]},
        {"name":"lan","allow":["10.0.0.0/8:443","192.168.1.5:22"]}
    ]}"#;

    /// A token-shaped value no error text may repeat.
    const SECRET: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

    fn rule(host: &str, port: u16) -> EgressRule {
        EgressRule {
            host: host.to_owned(),
            port,
        }
    }

    fn registry(entry: &Value) -> String {
        json!({ "presets": [entry] }).to_string()
    }

    fn refused(text: &str) -> anyhow::Result<EgressPresetError> {
        EgressPresets::parse(text).err().context("the registry must be refused")
    }

    fn write(dir: &Path, name: &str, text: &str, mode: u32) -> anyhow::Result<PathBuf> {
        let path = dir.join(name);
        std::fs::write(&path, text).context("write registry")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).context("chmod registry")?;
        Ok(path)
    }

    #[test]
    fn a_valid_registry_resolves_a_preset_to_its_rules() -> anyhow::Result<()> {
        let presets = EgressPresets::parse(GOOD).context("parse")?;
        let forge = presets.get("forge").context("forge")?;
        assert_eq!(forge.name(), "forge");
        assert_eq!(forge.rules(), [rule("github.com", 443), rule("api.github.com", 443)]);
        assert!(presets.get("missing").is_none());
        Ok(())
    }

    #[test]
    fn hosts_are_normalised_so_equal_destinations_compare_equal() -> anyhow::Result<()> {
        let text = registry(&json!({"name":"p","allow":["GitHub.COM.:443","10.1.2.3/8:443","1.2.3.4/32:22"]}));
        let presets = EgressPresets::parse(&text).context("parse")?;
        let p = presets.get("p").context("p")?;
        assert_eq!(
            p.rules(),
            [rule("github.com", 443), rule("10.0.0.0/8", 443), rule("1.2.3.4", 22)]
        );
        assert!(p.entry_for(&rule("GITHUB.com", 443)).is_some());
        assert!(p.entry_for(&rule("github.com", 80)).is_none());
        // A narrower network inside a wider entry is a new destination, not a subset.
        assert!(p.entry_for(&rule("10.1.0.0/16", 443)).is_none());
        Ok(())
    }

    #[test]
    fn a_malformed_entry_fails_naming_the_preset_and_never_the_value() -> anyhow::Result<()> {
        let bad = [
            "github.com:0",
            "github.com:65536",
            "github.com:",
            "github.com",
            ":443",
            "github.com:+443",
            "[::1]:443",
            "::1:443",
            "1.2.3:443",
            "999.1.1.1:443",
            "10.0.0.0/33:443",
            "10.0.0.0/:443",
            "10.0.0.0/8/8:443",
            "10.0.0.0/+8:443",
            "-bad.example:443",
            "bad_name.example:443",
            "1234:443",
            "http://github.com:443",
            "github.com/path:443",
            "g\u{fc}thub.com:443",
        ];
        for entry in bad {
            let text = registry(&json!({"name":"forge","allow":["github.com:443", entry]}));
            match refused(&text)? {
                EgressPresetError::Invalid { at, reason } => {
                    assert_eq!(at, r#"preset "forge""#, "{entry}");
                    assert!(!reason.contains(entry), "{entry}: {reason}");
                }
                other => anyhow::bail!("{entry}: expected Invalid, got {other:?}"),
            }
        }
        Ok(())
    }

    #[test]
    fn a_preset_of_257_entries_is_refused_and_256_is_accepted() -> anyhow::Result<()> {
        let rules = |n: usize| (0..n).map(|i| format!("h{i}.example:443")).collect::<Vec<_>>();
        let ok = registry(&json!({"name":"big","allow":rules(256)}));
        assert_eq!(
            EgressPresets::parse(&ok)
                .context("256 entries")?
                .get("big")
                .context("big")?
                .rules()
                .len(),
            256
        );
        let over = registry(&json!({"name":"big","allow":rules(257)}));
        assert!(
            matches!(refused(&over)?, EgressPresetError::Invalid { at, .. } if at == r#"preset "big""#),
            "257 entries"
        );
        Ok(())
    }

    #[test]
    fn an_empty_or_duplicate_entry_list_is_refused() -> anyhow::Result<()> {
        for allow in [
            json!([]),
            json!(["a.example:443", "A.example.:443"]),
            json!("a.example:443"),
        ] {
            let text = registry(&json!({"name":"p","allow":allow}));
            assert!(
                matches!(refused(&text)?, EgressPresetError::Invalid { at, .. } if at == r#"preset "p""#),
                "{allow}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_duplicate_preset_name_is_refused_by_position_ignoring_case() -> anyhow::Result<()> {
        let text = json!({"presets":[
            {"name":"forge","allow":["a.example:443"]},
            {"name":"other","allow":["b.example:443"]},
            {"name":"FORGE","allow":["c.example:443"]}
        ]})
        .to_string();
        assert!(matches!(
            refused(&text)?,
            EgressPresetError::Duplicate { first: 0, second: 2 }
        ));
        Ok(())
    }

    /// Every shape of key a pasted secret could take.
    #[test]
    fn an_unknown_field_is_refused_and_never_echoed() -> anyhow::Result<()> {
        for key in ["token", "hunter2hunter2", "0123456789abcdef0123456789abcdef", SECRET] {
            let text = registry(&json!({"name":"p","allow":["a.example:443"], key: 1}));
            let err = refused(&text)?;
            assert!(matches!(err, EgressPresetError::Invalid { .. }), "{err}");
            assert!(!err.to_string().contains(key), "{err}");
        }
        Ok(())
    }

    #[test]
    fn a_secret_shaped_preset_name_is_refused_and_never_echoed() -> anyhow::Result<()> {
        let text = registry(&json!({"name":SECRET,"allow":["a.example:443"]}));
        let err = refused(&text)?;
        assert!(matches!(err, EgressPresetError::Invalid { .. }), "{err}");
        assert!(!err.to_string().contains(SECRET), "{err}");
        // An entry error in a preset whose name is unusable is reported by position, not name.
        let text = registry(&json!({"name":SECRET,"allow":["a.example:0"]}));
        assert!(!refused(&text)?.to_string().contains(SECRET));
        Ok(())
    }

    #[test]
    fn a_bad_shape_is_malformed_without_echoing_the_file() -> anyhow::Result<()> {
        let texts = [
            "".to_owned(),
            "[]".to_owned(),
            "{".to_owned(),
            r#"{"presets":{}}"#.to_owned(),
            r#"{"presets":[],"extra":1}"#.to_owned(),
            r#"{"presets":[{"name":"a","name":"b","allow":["a.example:443"]}]}"#.to_owned(),
            format!(r#"{{"presets":[],"{SECRET}":1}}"#),
            " ".repeat(usize::try_from(MAX_BYTES)? + 1),
        ];
        for text in texts {
            let err = refused(&text)?;
            assert!(matches!(err, EgressPresetError::Malformed(_)), "{err}");
            assert!(!err.to_string().contains(SECRET), "{err}");
        }
        Ok(())
    }

    #[test]
    fn too_many_presets_are_refused() -> anyhow::Result<()> {
        let entries: Vec<Value> = (0..=MAX_PRESETS)
            .map(|i| json!({"name": format!("p{i}"), "allow": ["a.example:443"]}))
            .collect();
        let text = json!({ "presets": entries }).to_string();
        assert!(matches!(refused(&text)?, EgressPresetError::Malformed(_)));
        Ok(())
    }

    #[test]
    fn a_private_registry_file_loads() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let presets = EgressPresets::load(&write(dir.path(), "e.json", GOOD, 0o600)?)?;
        assert!(presets.get("crates").is_some());
        Ok(())
    }

    #[test]
    fn a_registry_others_can_read_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for mode in [0o644, 0o640, 0o602] {
            let path = write(dir.path(), "e.json", GOOD, mode)?;
            let err = EgressPresets::load(&path).err().context("must refuse")?;
            assert!(matches!(err, EgressPresetError::Unsafe { .. }), "{mode:o}: {err}");
            assert!(err.to_string().contains(&*path.to_string_lossy()), "{err}");
        }
        Ok(())
    }

    #[test]
    fn a_symlink_a_directory_a_fifo_and_a_missing_file_are_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let real = write(dir.path(), "real.json", GOOD, 0o600)?;
        let link = dir.path().join("link.json");
        symlink(&real, &link)?;
        assert!(
            matches!(EgressPresets::load(&link), Err(EgressPresetError::Read { .. })),
            "symlink followed"
        );
        assert!(matches!(
            EgressPresets::load(dir.path()),
            Err(EgressPresetError::Unsafe { .. } | EgressPresetError::Read { .. })
        ));
        assert!(matches!(
            EgressPresets::load(&dir.path().join("none.json")),
            Err(EgressPresetError::Read { .. })
        ));
        let fifo = dir.path().join("e.fifo");
        anyhow::ensure!(
            std::process::Command::new("mkfifo").arg(&fifo).status()?.success(),
            "mkfifo failed"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        // A detached thread: a `load` that blocks on the FIFO fails on the timeout instead of hanging the run.
        std::thread::spawn(move || {
            let _ = tx.send(
                EgressPresets::load(&fifo)
                    .err()
                    .map(|e| matches!(e, EgressPresetError::Unsafe { .. })),
            );
        });
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .context("load blocked on a FIFO")?;
        assert_eq!(outcome, Some(true), "a FIFO is not a regular file");
        Ok(())
    }

    #[test]
    fn an_oversized_registry_file_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let big = " ".repeat(usize::try_from(MAX_BYTES)? + 1);
        let err = EgressPresets::load(&write(dir.path(), "e.json", &big, 0o600)?)
            .err()
            .context("must refuse")?;
        assert!(matches!(err, EgressPresetError::Unsafe { .. }), "{err}");
        Ok(())
    }

    #[test]
    fn a_bad_file_fails_naming_the_path_and_never_repeating_the_value() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for text in [
            registry(&json!({"name":"p","allow":[format!("{SECRET}:0")]})),
            registry(&json!({"name":"p","allow":["a.example:443"], SECRET: 1})),
        ] {
            let path = write(dir.path(), "e.json", &text, 0o600)?;
            let err = EgressPresets::load(&path).err().context("must refuse")?;
            let EgressPresetError::InFile { path: named, source } = &err else {
                anyhow::bail!("expected InFile, got {err:?}");
            };
            assert_eq!(named, &path);
            assert!(matches!(**source, EgressPresetError::Invalid { .. }), "{err}");
            assert!(err.to_string().contains(&*path.to_string_lossy()), "{err}");
            assert!(!err.to_string().contains(SECRET), "{err}");
        }
        Ok(())
    }
}
