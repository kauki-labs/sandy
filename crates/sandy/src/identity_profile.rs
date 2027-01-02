//! The identity profile registry (#592, epic #597): the operator's list of named identities an environment
//! request may pick. A profile holds names only, never a value: the trust root to mint from, the credential
//! [`Scope`], and the secret names the service may read. See `docs/design/credential-seam/identity-profiles.md`.

use std::{collections::BTreeMap, fmt};

use sandy_api::{
    cred::{Capability, Scope, Target},
    llm::LlmTarget,
};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::egress_preset::EgressPresets;

/// The longest profile or trust root name. The same bound sandyd applies to a request's `profile` field.
const MAX_NAME: usize = 64;

/// The longest repository path.
const MAX_TARGET: usize = 256;

/// The largest registry file, in bytes. The caps below run after a parse, so this bounds the parse itself.
const MAX_REGISTRY_BYTES: usize = 1024 * 1024;

/// The most profiles in a registry, and the most entries in one list of a profile.
const MAX_PROFILES: usize = 1024;
const MAX_LIST: usize = 256;

/// The keys of a profile entry.
const FIELDS: &[&str] = &[
    "name",
    "credential",
    "targets",
    "capabilities",
    "service_secrets",
    "egress_preset",
    "delivery",
    "llm_targets",
];

/// Prefixes of well-known credential formats. A name must never be, or carry, a credential. Mirrors the list in
/// `crates/sandyd/src/environment.rs`, which checks a request's `profile`; one shared rule is a follow-up.
const SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "glptt-",
    "sk-",
    "xoxb-",
    "xoxp-",
    "xapp-",
    "AKIA",
    "ASIA",
    "AIza",
    "npm_",
    "sk_",
];

/// Why a registry or a profile lookup was refused. No variant carries a value read from the registry file:
/// the text is safe to log (INV-1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityProfileError {
    /// The registry is not valid JSON of the expected shape.
    #[error("the identity profile registry is malformed ({0})")]
    Malformed(String),
    /// A profile entry is refused; `at` is its position in the file (`#0` is the first), never its name.
    #[error("identity profile {at}: {reason}")]
    Invalid {
        /// Where the entry sits in the file.
        at: String,
        /// What is wrong, without the offending value.
        reason: String,
    },
    /// Two entries share a name, compared without regard to case. Positions only: a name from the file may be a
    /// pasted secret, so the text never repeats it.
    #[error("identity profiles #{first} and #{second} share a name")]
    Duplicate {
        /// The earlier entry's position.
        first: usize,
        /// The later entry's position.
        second: usize,
    },
    /// A lookup named no profile in the registry. The text omits the name: the caller may have been handed a
    /// secret, and the known names stay private.
    #[error("unknown identity profile")]
    Unknown,
}

/// How a profile's credential reaches the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Delivery {
    /// The token is staged into the guest, as before the proxy credential injection package (INV-7).
    #[default]
    Staged,
    /// The host egress proxy holds and injects the credential; the guest holds none (INV-1).
    Proxy,
}

/// One named identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProfile {
    name: String,
    credential: String,
    scope: Scope,
    service_secrets: Vec<String>,
    egress_preset: Option<String>,
    delivery: Delivery,
    llm_targets: Vec<LlmTarget>,
}

impl IdentityProfile {
    /// The profile's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The registered trust root to mint from.
    #[must_use]
    pub fn credential(&self) -> &str {
        &self.credential
    }

    /// The scope of the credential minted for this profile.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The secret names exported to the service process. Empty unless the profile lists some.
    #[must_use]
    pub fn service_secrets(&self) -> &[String] {
        &self.service_secrets
    }

    /// The name of the egress preset that bounds this profile's runs, if the profile names one.
    #[must_use]
    pub fn egress_preset(&self) -> Option<&str> {
        self.egress_preset.as_deref()
    }

    /// How the credential reaches the run: [`Delivery::Staged`] unless the profile opts in to the proxy.
    #[must_use]
    pub const fn delivery(&self) -> Delivery {
        self.delivery
    }

    /// The LLM providers a `delivery = proxy` run may get a broker-sourced route for (#1014). Empty unless the
    /// profile lists some.
    #[must_use]
    pub fn llm_targets(&self) -> &[LlmTarget] {
        &self.llm_targets
    }
}

/// The parsed registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityProfiles {
    profiles: Vec<IdentityProfile>,
}

impl IdentityProfiles {
    /// Parse the registry file's text.
    ///
    /// # Errors
    ///
    /// The first problem found, as an [`IdentityProfileError`].
    pub fn parse(text: &str) -> Result<Self, IdentityProfileError> {
        if text.len() > MAX_REGISTRY_BYTES {
            return Err(IdentityProfileError::Malformed(format!(
                "the registry is too large (at most {MAX_REGISTRY_BYTES} bytes)"
            )));
        }
        let value = strict_json(text).map_err(IdentityProfileError::Malformed)?;
        let Some(top) = value.as_object() else {
            return Err(IdentityProfileError::Malformed(
                "the top level must be an object".to_owned(),
            ));
        };
        if top.len() != 1 || !top.contains_key("profiles") {
            return Err(IdentityProfileError::Malformed(
                "the top level must hold only `profiles`".to_owned(),
            ));
        }
        let Some(entries) = top["profiles"].as_array() else {
            return Err(IdentityProfileError::Malformed(
                "`profiles` must be an array".to_owned(),
            ));
        };
        if entries.len() > MAX_PROFILES {
            return Err(IdentityProfileError::Malformed(format!(
                "too many profiles (at most {MAX_PROFILES})"
            )));
        }
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut profiles = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let profile = parse_entry(index, entry)?;
            if let Some(first) = seen.insert(profile.name.to_ascii_lowercase(), index) {
                return Err(IdentityProfileError::Duplicate { first, second: index });
            }
            profiles.push(profile);
        }
        Ok(Self { profiles })
    }

    /// Check that every `egress_preset` a profile names exists in `presets`. The daemon runs it at start, so a profile
    /// can never name a preset that is missing when a run needs it.
    ///
    /// # Errors
    ///
    /// [`IdentityProfileError::Invalid`] for the first profile naming an unknown preset, by position, never by value.
    pub fn check_presets(&self, presets: &EgressPresets) -> Result<(), IdentityProfileError> {
        for (index, profile) in self.profiles.iter().enumerate() {
            if let Some(name) = profile.egress_preset()
                && presets.get(name).is_none()
            {
                return Err(invalid(
                    &format!("#{index}"),
                    "egress_preset names no preset in the egress preset registry (SANDY_EGRESS_PRESETS)",
                ));
            }
        }
        Ok(())
    }

    /// The profile called `name`.
    ///
    /// # Errors
    ///
    /// [`IdentityProfileError::Unknown`] when the registry has no such profile.
    pub fn resolve(&self, name: &str) -> Result<&IdentityProfile, IdentityProfileError> {
        self.profiles
            .iter()
            .find(|p| p.name == name)
            .ok_or(IdentityProfileError::Unknown)
    }
}

/// The text of the error a repeated key raises. [`IdentityProfiles::parse`] matches on it, so it is fixed here.
const DUPLICATE_KEY: &str = "duplicate key";

/// Parse `text` as JSON, refusing a repeated key. The error is text this module chose, never serde's own message, which
/// may repeat a value from the file. Shared with the egress preset registry.
pub(crate) fn strict_json(text: &str) -> Result<Value, String> {
    // Walk a `Value` by hand: serde's own messages repeat the offending value, and this text reaches logs.
    let Strict(value) = serde_json::from_str(text).map_err(|err| {
        if err.to_string().starts_with(DUPLICATE_KEY) {
            return format!("{DUPLICATE_KEY} at line {} column {}", err.line(), err.column());
        }
        let what = match err.classify() {
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Eof => "unexpected end of input",
            serde_json::error::Category::Data => "unexpected data",
            serde_json::error::Category::Io => "read error",
        };
        format!("{what} at line {} column {}", err.line(), err.column())
    })?;
    Ok(value)
}

/// A JSON value that refuses a repeated key in any object. `serde_json::Value` keeps the last of two equal keys, so
/// the file a reviewer reads could differ from the registry that loads.
struct Strict(Value);

impl<'de> de::Deserialize<'de> for Strict {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Walk;

        impl<'de> Visitor<'de> for Walk {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(Strict(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let Strict(value) = map.next_value()?;
                    if object.insert(key, value).is_some() {
                        return Err(de::Error::custom(DUPLICATE_KEY));
                    }
                }
                Ok(Value::Object(object))
            }
        }

        deserializer.deserialize_any(Walk).map(Strict)
    }
}

fn invalid(at: &str, reason: impl Into<String>) -> IdentityProfileError {
    IdentityProfileError::Invalid {
        at: at.to_owned(),
        reason: reason.into(),
    }
}

/// A name for a trust root or a profile: letters, digits, `-`, `_` and `.`, starting with a letter or digit so
/// that `.` and `..` are never a name.
pub(crate) fn name_ok(s: &str) -> bool {
    s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.len() <= MAX_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Unicode direction marks and overrides: invisible, and they reorder text.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The name of the trust root a profile mints from. It must be a name registration accepts
/// ([`validate_trust_root_name`](crate::trust_root::validate_trust_root_name): a single file name), or an operator
/// could not use a root the registration commands created. On top of that: bounded, and no control or bidi character,
/// so the name is safe wherever it is later shown.
fn credential_ok(s: &str) -> bool {
    s.len() <= MAX_NAME
        && !s.chars().any(|c| c.is_control() || is_bidi_control(c))
        && crate::trust_root::validate_trust_root_name(s).is_ok()
}

/// A repository or project path as a provider names it: `owner/repo`, or nested groups. ASCII only, so a visible
/// path is the path that is allowed, and no `.` or `..` segment.
fn target_ok(s: &str) -> bool {
    s.len() <= MAX_TARGET
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        && s.contains('/')
        && s.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Whether `s` has the shape of a credential: a well-known prefix, or a long run of hex digits. A best-effort check,
/// not a guarantee: a secret in a shape this does not know passes, so the registry file must hold names only.
pub(crate) fn looks_like_secret(s: &str) -> bool {
    let known_prefix = SECRET_PREFIXES
        .iter()
        .any(|p| s.starts_with(p) && s.len() >= p.len() + 8);
    known_prefix || (s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// An environment variable name for a secret the service may read: upper case, digits and `_`.
fn secret_name_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    s.len() <= MAX_NAME
        && bytes.next().is_some_and(|b| b.is_ascii_uppercase())
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The strings of an array, or `None` when the value is not an array of strings.
pub(crate) fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

fn parse_entry(index: usize, entry: &Value) -> Result<IdentityProfile, IdentityProfileError> {
    let at = format!("#{index}");
    let Some(fields) = entry.as_object() else {
        return Err(invalid(&at, "an entry must be an object"));
    };
    for key in fields.keys() {
        if !FIELDS.contains(&key.as_str()) {
            // The key is not shown: a pasted secret may sit where a key belongs, in a shape no prefix list knows.
            return Err(invalid(
                &at,
                format!("unknown field (expected only {})", FIELDS.join(", ")),
            ));
        }
    }
    let name = fields.get("name").and_then(Value::as_str).unwrap_or_default();
    if !name_ok(name) {
        return Err(invalid(
            &at,
            format!("name must be 1 to {MAX_NAME} letters, digits, '-', '_' or '.'"),
        ));
    }
    if looks_like_secret(name) {
        return Err(invalid(&at, "name must not look like a credential"));
    }
    let credential = fields.get("credential").and_then(Value::as_str).unwrap_or_default();
    if !credential_ok(credential) || looks_like_secret(credential) {
        return Err(invalid(
            &at,
            format!(
                "credential must name a registered trust root: a single file name of at most {MAX_NAME} bytes, with \
                 no '/', no control character, and not '.' or '..'"
            ),
        ));
    }

    let targets = fields.get("targets").and_then(strings).unwrap_or_default();
    if targets.is_empty() || targets.len() > MAX_LIST || !targets.iter().all(|t| target_ok(t)) {
        return Err(invalid(
            &at,
            format!(
                "targets must be 1 to {MAX_LIST} owner/repo paths of ASCII letters, digits, '-', '_' and '.', with no \
                 '.' or '..' segment"
            ),
        ));
    }

    let capability_error = || {
        invalid(
            &at,
            "capabilities must be a non-empty list of read_code, write_code, read_pr, write_pr",
        )
    };
    let mut capabilities = Vec::new();
    let raw_capabilities = fields.get("capabilities").and_then(strings).unwrap_or_default();
    if raw_capabilities.len() > MAX_LIST {
        return Err(capability_error());
    }
    for raw in raw_capabilities {
        capabilities
            .push(serde_json::from_value::<Capability>(Value::String(raw.to_owned())).map_err(|_| capability_error())?);
    }
    if capabilities.is_empty() {
        return Err(capability_error());
    }
    capabilities.sort();
    capabilities.dedup();

    let mut service_secrets: Vec<String> = Vec::new();
    if let Some(raw) = fields.get("service_secrets") {
        let Some(names) = strings(raw).filter(|n| n.len() <= MAX_LIST) else {
            return Err(invalid(
                &at,
                format!("service_secrets must be a list of at most {MAX_LIST} secret names"),
            ));
        };
        for secret in names {
            if !secret_name_ok(secret) || looks_like_secret(secret) {
                return Err(invalid(
                    &at,
                    format!("a service secret name must be upper case letters, digits and '_' (1 to {MAX_NAME})"),
                ));
            }
            if !service_secrets.iter().any(|s| s == secret) {
                service_secrets.push(secret.to_owned());
            }
        }
    }

    let mut unique_targets: Vec<&str> = Vec::with_capacity(targets.len());
    for target in targets {
        if !unique_targets.contains(&target) {
            unique_targets.push(target);
        }
    }

    let egress_preset = match fields.get("egress_preset") {
        None => None,
        Some(value) => match value.as_str() {
            Some(preset) if name_ok(preset) && !looks_like_secret(preset) => Some(preset.to_owned()),
            _ => {
                return Err(invalid(
                    &at,
                    format!("egress_preset must be a preset name of 1 to {MAX_NAME} letters, digits, '-', '_' or '.'"),
                ));
            }
        },
    };
    let delivery = match fields.get("delivery").map(Value::as_str) {
        None | Some(Some("staged")) => Delivery::Staged,
        Some(Some("proxy")) => Delivery::Proxy,
        Some(_) => return Err(invalid(&at, "delivery must be \"staged\" or \"proxy\"")),
    };
    let llm_targets = match fields.get("llm_targets") {
        None => Vec::new(),
        Some(raw) => parse_llm_targets(raw).map_err(|reason| invalid(&at, reason))?,
    };
    // Only the proxy holds a broker key for the guest; a staged profile would have nowhere to put one (INV-1).
    if !llm_targets.is_empty() && delivery != Delivery::Proxy {
        return Err(invalid(&at, "llm_targets needs delivery = \"proxy\""));
    }

    Ok(IdentityProfile {
        name: name.to_owned(),
        credential: credential.to_owned(),
        scope: Scope {
            targets: unique_targets.into_iter().map(|t| Target(t.to_owned())).collect(),
            capabilities,
        },
        service_secrets,
        egress_preset,
        delivery,
        llm_targets,
    })
}

/// `llm_targets`: a list of `{"provider", "models"?}` objects, one per provider.
fn parse_llm_targets(raw: &Value) -> Result<Vec<LlmTarget>, String> {
    const SHAPE: &str = "llm_targets must be a list of {\"provider\", \"models\"} objects";
    let entries = raw.as_array().filter(|a| a.len() <= MAX_LIST).ok_or(SHAPE)?;
    let mut targets = Vec::with_capacity(entries.len());
    for entry in entries {
        let fields = entry.as_object().ok_or(SHAPE)?;
        if fields.keys().any(|k| k != "provider" && k != "models") {
            return Err(SHAPE.to_owned());
        }
        let provider = fields.get("provider").and_then(Value::as_str).ok_or(SHAPE)?;
        let models: Vec<String> = match fields.get("models") {
            None => Vec::new(),
            Some(models) => strings(models).ok_or(SHAPE)?.into_iter().map(str::to_owned).collect(),
        };
        targets.push(LlmTarget::new(provider, &models).map_err(|e| e.to_string())?);
    }
    LlmTarget::check_unique(&targets).map_err(|e| e.to_string())?;
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use sandy_api::cred::{Capability, Target};
    use serde_json::json;

    use super::*;

    const VALID: &str = r#"{
        "profiles": [
            {
                "name": "dev",
                "credential": "github-main",
                "targets": ["owner/repo", "owner/other"],
                "capabilities": ["write_code", "read_code", "read_code"],
                "service_secrets": ["GITHUB_TOKEN", "ANTHROPIC_API_KEY"]
            },
            { "name": "readonly", "credential": "github-main", "targets": ["owner/repo"], "capabilities": ["read_code"] }
        ]
    }"#;

    /// A well-formed token-shaped value no error text may repeat.
    const SECRET: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";

    fn valid_entry() -> Value {
        json!({"name": "dev", "credential": "c", "targets": ["o/r"], "capabilities": ["read_code"]})
    }

    fn registry(entry: &Value) -> String {
        json!({ "profiles": [entry] }).to_string()
    }

    fn refused(text: &str) -> anyhow::Result<IdentityProfileError> {
        IdentityProfiles::parse(text)
            .err()
            .context("the registry must be refused")
    }

    #[test]
    fn a_valid_registry_resolves_a_profile_to_its_scope_trust_root_and_service_secrets() -> anyhow::Result<()> {
        let profiles = IdentityProfiles::parse(VALID).context("parse")?;
        let dev = profiles.resolve("dev").context("resolve dev")?;
        assert_eq!(dev.name(), "dev");
        assert_eq!(dev.credential(), "github-main");
        assert_eq!(
            dev.scope().targets,
            vec![Target("owner/repo".to_owned()), Target("owner/other".to_owned())]
        );
        // Sorted and deduplicated, so the scope does not depend on the file's order.
        assert_eq!(
            dev.scope().capabilities,
            vec![Capability::ReadCode, Capability::WriteCode]
        );
        assert_eq!(dev.service_secrets(), ["GITHUB_TOKEN", "ANTHROPIC_API_KEY"]);
        Ok(())
    }

    #[test]
    fn service_secrets_default_to_none() -> anyhow::Result<()> {
        let profiles = IdentityProfiles::parse(VALID).context("parse")?;
        let readonly = profiles.resolve("readonly").context("resolve readonly")?;
        assert!(readonly.service_secrets().is_empty(), "{readonly:?}");
        Ok(())
    }

    #[test]
    fn an_unknown_profile_is_refused_without_naming_it_or_listing_the_known_ones() -> anyhow::Result<()> {
        let profiles = IdentityProfiles::parse(VALID).context("parse")?;
        for asked in ["prod", SECRET] {
            let err = profiles.resolve(asked).err().context("not in the registry")?;
            assert_eq!(err, IdentityProfileError::Unknown);
            let text = err.to_string();
            assert!(
                !text.contains(asked) && !text.contains("dev") && !text.contains("readonly"),
                "{text}"
            );
        }
        Ok(())
    }

    /// Every shape of key a pasted secret could take, including formats no prefix list knows.
    #[test]
    fn an_unknown_key_is_refused_and_never_echoed() -> anyhow::Result<()> {
        let keys = [
            "token",
            "hunter2hunter2",
            "0123456789abcdef0123456789abcdef",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
            "sk_live_abcdefghijklmnop",
            "ya29.a0AfH6SMBxxxxxxxx",
            SECRET,
        ];
        for key in keys {
            let mut entry = valid_entry();
            entry[key] = json!("x");
            let err = refused(&registry(&entry))?.to_string();
            assert!(!err.contains(key), "{key}: {err}");
            assert!(err.contains("unknown field"), "{key}: {err}");
        }
        Ok(())
    }

    #[test]
    fn a_secret_in_a_known_field_is_refused_and_never_echoed() -> anyhow::Result<()> {
        for (field, value) in [
            ("name", json!(SECRET)),
            ("credential", json!(SECRET)),
            ("targets", json!(SECRET)),
            ("targets", json!([SECRET])),
            ("capabilities", json!(SECRET)),
            ("capabilities", json!([SECRET])),
            ("service_secrets", json!(SECRET)),
            ("service_secrets", json!([SECRET])),
        ] {
            let mut entry = valid_entry();
            entry[field] = value;
            let err = refused(&registry(&entry))?.to_string();
            assert!(!err.contains(SECRET), "{field}: {err}");
        }
        Ok(())
    }

    #[test]
    fn a_broken_entry_is_refused_for_the_stated_reason() -> anyhow::Result<()> {
        let long_name = "a".repeat(65);
        let many_targets: Vec<String> = (0..257).map(|i| format!("o/r{i}")).collect();
        let cases: Vec<(&str, &str, Value, &str)> = vec![
            ("empty targets", "targets", json!([]), "targets must be"),
            ("empty capabilities", "capabilities", json!([]), "capabilities must be"),
            (
                "unknown capability",
                "capabilities",
                json!(["root"]),
                "capabilities must be",
            ),
            ("blank in a target", "targets", json!(["o r"]), "targets must be"),
            ("parent segment", "targets", json!(["../x"]), "targets must be"),
            ("inner parent segment", "targets", json!(["a/../b"]), "targets must be"),
            ("absolute path", "targets", json!(["/abs"]), "targets must be"),
            ("url", "targets", json!(["https://evil/x"]), "targets must be"),
            ("empty segment", "targets", json!(["a//b"]), "targets must be"),
            (
                "zero width character",
                "targets",
                json!(["o/r\u{200b}"]),
                "targets must be",
            ),
            (
                "non-ASCII lookalike",
                "targets",
                json!(["\u{0430}/r"]),
                "targets must be",
            ),
            ("too many targets", "targets", json!(many_targets), "targets must be"),
            ("non-ASCII name", "name", json!("d\u{0435}v"), "name must be"),
            (
                "a hex string as a name",
                "name",
                json!("0123456789abcdef0123456789abcdef"),
                "must not look like a credential",
            ),
            (
                "an sk_ token as a name",
                "name",
                json!("sk_live_abcdefghijklmnop"),
                "must not look like a credential",
            ),
            (
                "a token as a credential",
                "credential",
                json!(SECRET),
                "credential must name",
            ),
            (
                "a hex string as a credential",
                "credential",
                json!("0123456789abcdef0123456789abcdef"),
                "credential must name",
            ),
            (
                "a bare name without an owner",
                "targets",
                json!(["repo"]),
                "targets must be",
            ),
            (
                "too many capabilities",
                "capabilities",
                json!(vec!["read_code"; 257]),
                "capabilities must be",
            ),
            (
                "too many service secrets",
                "service_secrets",
                json!(vec!["A"; 257]),
                "service_secrets must be",
            ),
            ("empty credential", "credential", json!(""), "credential must name"),
            ("dot dot credential", "credential", json!(".."), "credential must name"),
            ("dot dot name", "name", json!(".."), "name must be"),
            ("leading dot name", "name", json!(".x"), "name must be"),
            ("empty name", "name", json!(""), "name must be"),
            ("name over the bound", "name", json!(long_name), "name must be"),
            (
                "lowercase secret name",
                "service_secrets",
                json!(["github_token"]),
                "service secret",
            ),
            (
                "secret name with a dash",
                "service_secrets",
                json!(["A-B"]),
                "service secret",
            ),
            (
                "a credential as a secret name",
                "service_secrets",
                json!(["AKIAIOSFODNN7EXAMPLE"]),
                "service secret",
            ),
            (
                "service_secrets not a list",
                "service_secrets",
                json!("GITHUB_TOKEN"),
                "service_secrets",
            ),
        ];
        for (what, field, value, reason) in cases {
            let mut entry = valid_entry();
            entry[field] = value;
            match refused(&registry(&entry))? {
                IdentityProfileError::Invalid { reason: got, .. } => {
                    assert!(got.contains(reason), "{what}: {got}");
                }
                other => anyhow::bail!("{what}: expected Invalid, got {other:?}"),
            }
        }
        // A missing field is refused for that field.
        for field in ["credential", "targets", "capabilities", "name"] {
            let mut entry = valid_entry();
            entry.as_object_mut().context("entry is an object")?.remove(field);
            match refused(&registry(&entry))? {
                IdentityProfileError::Invalid { reason, .. } => assert!(reason.contains(field), "{field}: {reason}"),
                other => anyhow::bail!("missing {field}: expected Invalid, got {other:?}"),
            }
        }
        Ok(())
    }

    #[test]
    fn a_duplicate_key_is_refused_not_resolved_by_last_wins() -> anyhow::Result<()> {
        let entry = r#""name":"dev","credential":"c","targets":["o/r"]"#;
        let inside =
            format!(r#"{{"profiles":[{{{entry},"capabilities":["read_code"],"capabilities":["write_code"]}}]}}"#);
        let top = format!(r#"{{"profiles":[],"profiles":[{{{entry},"capabilities":["read_code"]}}]}}"#);
        for (what, text) in [("inside an entry", inside), ("at the top level", top)] {
            let err = refused(&text)?.to_string();
            assert!(err.contains("duplicate key"), "{what}: {err}");
        }
        Ok(())
    }

    #[test]
    fn a_duplicate_profile_name_is_refused_by_position_ignoring_case() -> anyhow::Result<()> {
        for second in ["dev", "Dev", "DEV"] {
            let mut other = valid_entry();
            other["name"] = json!(second);
            let text = json!({"profiles": [valid_entry(), other]}).to_string();
            let err = refused(&text)?;
            assert_eq!(err, IdentityProfileError::Duplicate { first: 0, second: 1 });
            assert!(!err.to_string().to_lowercase().contains("dev"), "{err}");
        }
        Ok(())
    }

    #[test]
    fn too_many_profiles_are_refused() -> anyhow::Result<()> {
        let entries: Vec<Value> = (0..1025)
            .map(|i| {
                let mut e = valid_entry();
                e["name"] = json!(format!("p{i}"));
                e
            })
            .collect();
        let err = refused(&json!({ "profiles": entries }).to_string())?;
        assert!(matches!(err, IdentityProfileError::Malformed(_)), "{err:?}");
        Ok(())
    }

    #[test]
    fn service_secrets_are_deduplicated_in_order() -> anyhow::Result<()> {
        let mut entry = valid_entry();
        entry["service_secrets"] = json!(["B", "A", "B", "A"]);
        let profiles = IdentityProfiles::parse(&registry(&entry)).context("parse")?;
        assert_eq!(profiles.resolve("dev").context("dev")?.service_secrets(), ["B", "A"]);
        Ok(())
    }

    #[test]
    fn a_malformed_file_is_refused_without_echoing_it() {
        for text in [
            String::new(),
            "not json".to_owned(),
            format!(r#"{{"profiles": [{{"name": "{SECRET}"#),
            format!(r#"{{"profiles": "{SECRET}"}}"#),
            format!(r#"{{"profiles": [], "{SECRET}": 1}}"#),
            format!(r#"["{SECRET}"]"#),
        ] {
            let message = match IdentityProfiles::parse(&text) {
                Ok(profiles) => panic!("{text:?} parsed as {profiles:?}"),
                Err(e) => e.to_string(),
            };
            assert!(!message.contains(SECRET), "{message}");
        }
    }

    #[test]
    fn an_empty_registry_is_valid_and_resolves_nothing() -> anyhow::Result<()> {
        let profiles = IdentityProfiles::parse(r#"{"profiles":[]}"#).context("parse")?;
        assert!(profiles.resolve("dev").is_err());
        Ok(())
    }

    #[test]
    fn a_name_of_exactly_the_bound_is_accepted() -> anyhow::Result<()> {
        // Not "a": 64 hex digits would look like a credential.
        let name = "p".repeat(64);
        let mut entry = valid_entry();
        entry["name"] = json!(name);
        let profiles = IdentityProfiles::parse(&registry(&entry)).context("parse")?;
        profiles.resolve(&name).context("resolve the 64 character name")?;
        Ok(())
    }

    #[test]
    fn a_name_collision_is_found_between_entries_that_are_not_adjacent() -> anyhow::Result<()> {
        let named = |name: &str| {
            let mut entry = valid_entry();
            entry["name"] = json!(name);
            entry
        };
        let text = json!({"profiles": [named("dev"), named("ops"), named("DEV")]}).to_string();
        assert_eq!(refused(&text)?, IdentityProfileError::Duplicate { first: 0, second: 2 });
        Ok(())
    }

    #[test]
    fn a_repeated_target_is_kept_once() -> anyhow::Result<()> {
        let mut entry = valid_entry();
        entry["targets"] = json!(["o/r", "o/s", "o/r"]);
        let profiles = IdentityProfiles::parse(&registry(&entry)).context("parse")?;
        let targets = &profiles.resolve("dev").context("dev")?.scope().targets;
        assert_eq!(targets, &[Target("o/r".to_owned()), Target("o/s".to_owned())]);
        Ok(())
    }

    #[test]
    fn a_file_over_the_size_bound_is_refused_before_it_is_parsed() -> anyhow::Result<()> {
        let padding = " ".repeat(1024 * 1024);
        let err = refused(&format!(r#"{{"profiles":[]{padding}}}"#))?;
        assert!(
            matches!(err, IdentityProfileError::Malformed(ref m) if m.contains("too large")),
            "{err:?}"
        );
        Ok(())
    }

    #[test]
    fn deeply_nested_input_is_refused_as_malformed() -> anyhow::Result<()> {
        let text = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        let err = refused(&text)?;
        assert!(matches!(err, IdentityProfileError::Malformed(_)), "{err:?}");
        Ok(())
    }

    #[test]
    fn a_wrong_shape_at_the_top_is_malformed() -> anyhow::Result<()> {
        for text in [
            r#"{"profiles":[],"extra":1}"#.to_owned(),
            format!(r#"{{"profiles":[],"{SECRET}":1}}"#),
            r#"{"other":[]}"#.to_owned(),
            r#"[]"#.to_owned(),
            r#"{"profiles":{}}"#.to_owned(),
        ] {
            let err = refused(&text)?;
            assert!(matches!(err, IdentityProfileError::Malformed(_)), "{text}: {err:?}");
        }
        Ok(())
    }

    /// A profile must be able to name every trust root registration creates (a single file name), or an operator
    /// could not use a root that `sandy cred ... register` accepted.
    #[test]
    fn a_credential_may_be_any_name_trust_root_registration_accepts() -> anyhow::Result<()> {
        for credential in [
            "_github-main",
            "My App",
            "github.main",
            ".hidden",
            "-lead",
            "\u{fc}n\u{ef}code",
        ] {
            let mut entry = valid_entry();
            entry["credential"] = json!(credential);
            let profiles = IdentityProfiles::parse(&registry(&entry))
                .with_context(|| format!("{credential:?} must be accepted"))?;
            assert_eq!(profiles.resolve("dev").context("dev")?.credential(), credential);
        }
        Ok(())
    }

    #[test]
    fn a_credential_that_is_not_a_single_safe_file_name_is_refused() -> anyhow::Result<()> {
        let too_long = "x".repeat(65);
        for credential in [
            "",
            ".",
            "..",
            "a/b",
            "/abs",
            "a\0b",
            "a\u{7}b",
            "a\u{202e}b",
            too_long.as_str(),
            SECRET,
        ] {
            let mut entry = valid_entry();
            entry["credential"] = json!(credential);
            match refused(&registry(&entry))? {
                IdentityProfileError::Invalid { reason, .. } => {
                    assert!(reason.contains("credential must name"), "{credential:?}: {reason}");
                    assert!(!reason.contains(SECRET), "{reason}");
                }
                other => anyhow::bail!("{credential:?}: expected Invalid, got {other:?}"),
            }
        }
        Ok(())
    }

    fn with_fields(extra: &Value) -> String {
        let mut entry = valid_entry();
        if let (Some(entry), Some(extra)) = (entry.as_object_mut(), extra.as_object()) {
            entry.extend(extra.clone());
        }
        registry(&entry)
    }

    #[test]
    fn a_profile_without_the_new_fields_stays_staged_with_no_preset() -> anyhow::Result<()> {
        let profiles = IdentityProfiles::parse(VALID).context("parse")?;
        let dev = profiles.resolve("dev").context("resolve dev")?;
        assert_eq!(dev.egress_preset(), None);
        assert_eq!(dev.delivery(), Delivery::Staged);
        Ok(())
    }

    #[test]
    fn a_profile_names_an_egress_preset_and_a_delivery() -> anyhow::Result<()> {
        let text = with_fields(&json!({"egress_preset": "forge", "delivery": "proxy"}));
        let profiles = IdentityProfiles::parse(&text).context("parse")?;
        let dev = profiles.resolve("dev").context("resolve dev")?;
        assert_eq!(dev.egress_preset(), Some("forge"));
        assert_eq!(dev.delivery(), Delivery::Proxy);
        let text = with_fields(&json!({"delivery": "staged"}));
        let profiles = IdentityProfiles::parse(&text).context("parse")?;
        assert_eq!(profiles.resolve("dev").context("dev")?.delivery(), Delivery::Staged);
        Ok(())
    }

    #[test]
    fn a_bad_egress_preset_or_delivery_is_refused_and_never_echoed() -> anyhow::Result<()> {
        let bad = [
            json!({"egress_preset": SECRET}),
            json!({"egress_preset": ""}),
            json!({"egress_preset": "has space"}),
            json!({"egress_preset": "a".repeat(65)}),
            json!({"egress_preset": 7}),
            json!({"egress_preset": ["forge"]}),
            json!({"delivery": "Proxy"}),
            json!({"delivery": SECRET}),
            json!({"delivery": ""}),
            json!({"delivery": true}),
        ];
        for extra in bad {
            let err = refused(&with_fields(&extra))?;
            assert!(matches!(err, IdentityProfileError::Invalid { .. }), "{extra}: {err}");
            assert!(!err.to_string().contains(SECRET), "{extra}: {err}");
        }
        Ok(())
    }

    #[test]
    fn a_profile_setting_delivery_proxy_is_accepted_now_it_is_enforced() -> anyhow::Result<()> {
        // sandyd hands the profile's lease to the host egress proxy and refuses it for environments (sandy#954).
        let profiles = IdentityProfiles::parse(&with_fields(&json!({"delivery": "proxy"}))).context("parse")?;
        assert_eq!(profiles.resolve("dev")?.delivery(), Delivery::Proxy);
        Ok(())
    }

    #[test]
    fn identity_profile_should_carry_llm_targets_when_delivery_is_proxy() -> anyhow::Result<()> {
        let text = with_fields(&json!({
            "delivery": "proxy",
            "llm_targets": [{"provider": "openrouter", "models": ["b", "a", "b"]}, {"provider": "gemini"}]
        }));
        let profiles = IdentityProfiles::parse(&text).context("parse")?;
        let targets = profiles.resolve("dev")?.llm_targets();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].provider, sandy_api::llm::LlmProvider::OpenRouter);
        assert_eq!(targets[0].models, vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(targets[1].provider, sandy_api::llm::LlmProvider::Gemini);
        assert!(IdentityProfiles::parse(VALID)?.resolve("dev")?.llm_targets().is_empty());
        Ok(())
    }

    #[test]
    fn identity_profile_should_refuse_bad_llm_targets_and_never_echo_them() -> anyhow::Result<()> {
        let bad = [
            json!({"delivery": "staged", "llm_targets": [{"provider": "openrouter"}]}),
            json!({"llm_targets": [{"provider": "openrouter"}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": SECRET}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": "openrouter.ai"}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": "openai", "models": [SECRET, "a b"]}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": "gemini", "models": ["gemini-pro"]}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": "openai"}, {"provider": "openai"}]}),
            json!({"delivery": "proxy", "llm_targets": [{"provider": "openai", "upstream": "x"}]}),
            json!({"delivery": "proxy", "llm_targets": "openai"}),
        ];
        for extra in bad {
            let err = refused(&with_fields(&extra))?;
            assert!(matches!(err, IdentityProfileError::Invalid { .. }), "{extra}: {err}");
            assert!(!err.to_string().contains(SECRET), "{extra}: {err}");
        }
        Ok(())
    }

    #[test]
    fn a_profile_setting_an_egress_preset_is_accepted_now_it_is_enforced() -> anyhow::Result<()> {
        // sandyd checks the preset at start and applies it at Submit (#973).
        let profiles = IdentityProfiles::parse(&with_fields(&json!({"egress_preset": "forge"}))).context("parse")?;
        assert_eq!(profiles.resolve("dev")?.egress_preset(), Some("forge"));
        Ok(())
    }

    #[test]
    fn a_staged_profile_with_no_preset_is_accepted() -> anyhow::Result<()> {
        IdentityProfiles::parse(&with_fields(&json!({"delivery": "staged"}))).context("staged")?;
        IdentityProfiles::parse(VALID).context("defaults")?;
        Ok(())
    }

    #[test]
    fn a_profile_naming_an_unknown_preset_fails_the_check_without_naming_it() -> anyhow::Result<()> {
        let presets =
            EgressPresets::parse(r#"{"presets":[{"name":"forge","allow":["github.com:443"]}]}"#).context("presets")?;
        let ok = IdentityProfiles::parse(&with_fields(&json!({"egress_preset": "forge"}))).context("ok")?;
        ok.check_presets(&presets).context("known preset")?;
        let none = IdentityProfiles::parse(VALID).context("none")?;
        none.check_presets(&presets).context("no preset named")?;

        let missing = IdentityProfiles::parse(&with_fields(&json!({"egress_preset": "nowhere"}))).context("missing")?;
        let err = missing.check_presets(&presets).err().context("must refuse")?;
        assert!(
            matches!(&err, IdentityProfileError::Invalid { at, .. } if at == "#0"),
            "{err}"
        );
        let text = err.to_string();
        assert!(text.contains("egress_preset") && !text.contains("nowhere"), "{text}");
        Ok(())
    }
}
