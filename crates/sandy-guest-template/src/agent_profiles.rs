//! Generic declarative agent profile catalog loader and selector.
//!
//! Reads a deployer-pushed `sandyProfiles.json` catalog (`SANDY_AGENT_PROFILES_FILE`) emitted by
//! an external flake (for example `Teebor-Choka/dotagents` via `agent-env.lib.mkProfileCatalog`).
//! Contains zero hardcoded harness names, model IDs, or private repository references: selection,
//! egress ceiling verification, and pre-realised topology loading operate solely on the catalog's
//! declared metadata.

use std::{
    collections::BTreeMap,
    io::Write as _,
    net::Ipv4Addr,
    path::{Component, Path},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ResolvedTemplate;

/// Environment variable pointing at the deployer-pushed `sandyProfiles.json` catalog file.
pub const AGENT_PROFILES_FILE_ENV: &str = "SANDY_AGENT_PROFILES_FILE";

/// Prefix used inside `FlakeManifestV1::flake` to address an agent profile instead of a Nix flake.
pub const PROFILE_REF_PREFIX: &str = "profile:";

/// Current catalog schema version understood by this loader.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Errors returned while parsing, selecting, validating, or materializing an agent profile.
#[derive(Debug, Error)]
pub enum ProfileError {
    /// Reading the catalog file from disk failed.
    #[error("reading agent profile catalog {path}: {source}")]
    Io {
        /// Catalog file path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Parsing or structurally validating the JSON catalog failed.
    #[error("invalid agent profile catalog: {0}")]
    Parse(String),
    /// Catalog `schemaVersion` is unsupported.
    #[error("unsupported agent profile catalog schemaVersion {found} (expected {expected})")]
    UnsupportedSchemaVersion {
        /// Found schema version.
        found: u32,
        /// Expected schema version.
        expected: u32,
    },
    /// Profile selector syntax was malformed or contained unknown query keys.
    #[error("invalid agent profile selector {selector:?}: {reason}")]
    InvalidSelector {
        /// Raw selector string.
        selector: String,
        /// Validation failure reason.
        reason: String,
    },
    /// No profile matched the selector.
    #[error("no agent profile matched {selector:?}; available profiles: {available}")]
    NotFound {
        /// Raw selector description.
        selector: String,
        /// Comma-separated available profiles with descriptions.
        available: String,
    },
    /// Multiple profiles matched a descriptor query; caller must narrow it.
    #[error("ambiguous agent profile selector {selector:?}; matching profiles: {matches}")]
    Ambiguous {
        /// Raw selector description.
        selector: String,
        /// Comma-separated matching profiles.
        matches: String,
    },
    /// One or more `profile.runtime.egress` endpoints exceed the job's active egress ceiling.
    #[error("agent profile {profile:?} requires egress destination(s) blocked by active egress ceiling: {blocked:?}")]
    EgressCeilingExceeded {
        /// Selected profile name.
        profile: String,
        /// Required `host:port` destinations not permitted by the active allow-list.
        blocked: Vec<String>,
    },
    /// Selected profile does not carry a pre-realised topology for this host's guest system.
    #[error(
        "agent profile {profile:?} has no pre-realised topology for guest system {guest_system:?}; run \
         deploy-sandy-profiles on the deployer"
    )]
    TopologyMissing {
        /// Selected profile name.
        profile: String,
        /// Required Nix guest system (e.g. `x86_64-linux`).
        guest_system: String,
    },
    /// Embedded pre-realised topology failed structural or hypervisor checks.
    #[error("agent profile {profile:?} topology invalid: {reason}")]
    TopologyInvalid {
        /// Selected profile name.
        profile: String,
        /// Validation failure reason.
        reason: String,
    },
}

/// Top-level `sandyProfiles.json` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentProfileCatalog {
    /// Schema version (must equal [`SUPPORTED_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Named profiles keyed by profile ID.
    pub profiles: BTreeMap<String, AgentProfile>,
}

/// One declarative agent profile entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentProfile {
    /// Profile identifier.
    pub name: String,
    /// Human- and agent-readable description of what this profile provides.
    pub description: String,
    /// Harness invocation descriptor.
    pub harness: HarnessDescriptor,
    /// Supported models and optional tier aliases.
    pub models: ModelCatalog,
    /// Declared capability tags (e.g. `acp`, `coding`, `multimodal`, `memory-v2`).
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Guest resource, egress, auth, and memory requirements.
    pub runtime: RuntimeDescriptor,
    /// Flake topology attribute references keyed by guest system.
    #[serde(default)]
    pub topologies: BTreeMap<String, String>,
    /// Pre-realised `Topology` JSON objects embedded by the deployer keyed by guest system.
    #[serde(default)]
    pub resolved_topologies: BTreeMap<String, serde_json::Value>,
    /// Declarative credential-broker targets (e.g. `api.anthropic.com`, `llm.apps.int.kauki.xyz`).
    #[serde(default)]
    pub broker_targets: Vec<String>,
}

/// Harness command and protocol metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarnessDescriptor {
    /// Harness family identifier (opaque to sandy).
    pub kind: String,
    /// Default command argv inside the guest.
    pub command: Vec<String>,
    /// Whether this harness speaks ACP.
    pub acp: bool,
}

/// Model availability metadata for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalog {
    /// Default model identifier.
    pub default: String,
    /// All model identifiers supported by this profile.
    pub supported: Vec<String>,
    /// Optional tier-to-model mapping (e.g. `light`, `execution`, `reasoning`).
    #[serde(default)]
    pub tiers: BTreeMap<String, String>,
}

/// Runtime resource and network requirements for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDescriptor {
    /// Guest memory budget in MiB.
    pub mem: u32,
    /// Guest vCPU count.
    pub vcpu: u32,
    /// Required outbound `host:port` endpoints.
    #[serde(default)]
    pub egress: Vec<String>,
    /// Authentication mechanism descriptor.
    pub auth: AuthDescriptor,
    /// Memory Seam v2 configuration descriptor.
    #[serde(default)]
    pub memory: MemoryDescriptor,
}

/// Authentication mechanism metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthDescriptor {
    /// Delivery mechanism (`secret-env`, `ro-input-dir`, `proxy`, `none`).
    pub kind: String,
    /// Secret/input/route name.
    #[serde(default)]
    pub name: String,
}

/// Memory Seam v2 descriptor on a profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryDescriptor {
    /// Whether Memory Seam v2 is enabled for this profile.
    #[serde(default)]
    pub enable: bool,
    /// Guest-to-host vsock port (default 5005).
    #[serde(default)]
    pub vsock_port: Option<u32>,
    /// Loopback gateway URL inside the guest.
    #[serde(default)]
    pub gateway_url: Option<String>,
    /// MCP HTTP path.
    #[serde(default)]
    pub mcp_path: Option<String>,
}

/// Selector choosing a profile either by exact name or by capability/harness/tier/model query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSelector {
    /// Exact profile key lookup (e.g. `profile:claude`).
    ByName(String),
    /// Capability/harness/tier/model query (e.g. `profile:?harness=antigravity&capability=acp`).
    ByDescriptor {
        /// Optional exact match on `harness.kind`.
        harness: Option<String>,
        /// Required tags that must all appear in `capabilities`.
        capabilities: Vec<String>,
        /// Optional tier key that must exist in `models.tiers`.
        tier: Option<String>,
        /// Optional model ID that must appear in `models.supported`.
        model: Option<String>,
    },
}

fn parse_host_port(entry: &str) -> Result<(&str, u16), ProfileError> {
    let (host, port_str) = entry
        .rsplit_once(':')
        .ok_or_else(|| ProfileError::Parse(format!("invalid host:port egress entry {entry:?}")))?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ProfileError::Parse(format!("invalid egress hostname in {entry:?}")));
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1)
        .ok_or_else(|| ProfileError::Parse(format!("invalid egress port in {entry:?}")))?;
    Ok((host, port))
}

fn validate_broker_target(profile_name: &str, target: &str) -> Result<(), ProfileError> {
    if target.is_empty() {
        return Err(ProfileError::Parse(format!(
            "profile {profile_name:?}: brokerTargets entry must not be empty"
        )));
    }
    if target.contains("://") || target.contains('/') || target.contains(':') || target.contains("..") {
        return Err(ProfileError::Parse(format!(
            "profile {profile_name:?}: brokerTargets entry {target:?} must be a bare hostname without scheme, port, \
             or path"
        )));
    }
    if target.starts_with('.') || target.ends_with('.') || target.starts_with('-') || target.ends_with('-') {
        return Err(ProfileError::Parse(format!(
            "profile {profile_name:?}: brokerTargets entry {target:?} must not start or end with '.' or '-'"
        )));
    }
    if !target
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(ProfileError::Parse(format!(
            "profile {profile_name:?}: brokerTargets entry {target:?} contains invalid characters (expected lowercase \
             [a-z0-9.-])"
        )));
    }
    Ok(())
}

fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn percent_decode(raw: &str, selector: &str) -> Result<String, ProfileError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProfileError::InvalidSelector {
                    selector: selector.to_owned(),
                    reason: format!("truncated percent-escape in {raw:?}"),
                });
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => {
                    return Err(ProfileError::InvalidSelector {
                        selector: selector.to_owned(),
                        reason: format!("invalid percent-escape in {raw:?}"),
                    });
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ProfileError::InvalidSelector {
        selector: selector.to_owned(),
        reason: format!("percent-decoded value in {raw:?} is not valid UTF-8"),
    })
}

fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u32)> {
    let (addr_str, prefix_len) = match raw.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok().filter(|p| *p <= 32)?),
        None => (raw, 32),
    };
    let addr: Ipv4Addr = addr_str.parse().ok()?;
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    };
    Some((u32::from(addr) & mask, mask))
}

fn host_matches_rule(req_host: &str, allow_host: &str) -> bool {
    if let Ok(req_ip) = req_host.parse::<Ipv4Addr>() {
        if let Some((net_base, mask)) = parse_ipv4_cidr(allow_host) {
            return (u32::from(req_ip) & mask) == net_base;
        }
        return false;
    }
    let req_norm = req_host.trim_end_matches('.');
    let allow_norm = allow_host.trim_end_matches('.');
    !req_norm.is_empty() && req_norm.eq_ignore_ascii_case(allow_norm)
}

fn validate_nix_store_path(profile_name: &str, field: &str, value: &str) -> Result<(), ProfileError> {
    if value.is_empty() || value.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ProfileError::TopologyInvalid {
            profile: profile_name.to_owned(),
            reason: format!("topology field {field:?} contains empty or control characters"),
        });
    }
    let Some(rest) = value.strip_prefix("/nix/store/") else {
        return Err(ProfileError::TopologyInvalid {
            profile: profile_name.to_owned(),
            reason: format!("topology field {field:?} ({value:?}) must stay under /nix/store/"),
        });
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(ProfileError::TopologyInvalid {
            profile: profile_name.to_owned(),
            reason: format!("topology field {field:?} ({value:?}) has empty store path entry"),
        });
    }
    if Path::new(value).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ProfileError::TopologyInvalid {
            profile: profile_name.to_owned(),
            reason: format!("topology field {field:?} ({value:?}) must not contain '..' traversal"),
        });
    }
    Ok(())
}

/// Parse a `FlakeManifestV1::flake` string into a [`ProfileSelector`] if it starts with `profile:`.
///
/// Returns `Ok(None)` for ordinary flake references without the `profile:` prefix.
///
/// # Errors
/// Returns [`ProfileError::InvalidSelector`] for empty selectors or unrecognized query parameters.
pub fn parse_profile_ref(raw: &str) -> Result<Option<ProfileSelector>, ProfileError> {
    let Some(rest) = raw.strip_prefix(PROFILE_REF_PREFIX) else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Err(ProfileError::InvalidSelector {
            selector: raw.to_owned(),
            reason: "profile name or ?query must not be empty".to_owned(),
        });
    }
    if let Some(query) = rest.strip_prefix('?') {
        let mut harness: Option<String> = None;
        let mut capabilities: Vec<String> = Vec::new();
        let mut tier: Option<String> = None;
        let mut model: Option<String> = None;
        let mut predicate_count = 0usize;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((raw_key, raw_value)) = pair.split_once('=') else {
                return Err(ProfileError::InvalidSelector {
                    selector: raw.to_owned(),
                    reason: format!("query token {pair:?} must be key=value"),
                });
            };
            let key = percent_decode(raw_key, raw)?;
            let value = percent_decode(raw_value, raw)?;
            if value.is_empty() {
                return Err(ProfileError::InvalidSelector {
                    selector: raw.to_owned(),
                    reason: format!("empty value for query key {key:?}"),
                });
            }
            predicate_count += 1;
            match key.as_str() {
                "harness" => {
                    if harness.replace(value).is_some() {
                        return Err(ProfileError::InvalidSelector {
                            selector: raw.to_owned(),
                            reason: "duplicate 'harness' query key".to_owned(),
                        });
                    }
                }
                "capability" | "cap" => capabilities.push(value),
                "tier" => {
                    if tier.replace(value).is_some() {
                        return Err(ProfileError::InvalidSelector {
                            selector: raw.to_owned(),
                            reason: "duplicate 'tier' query key".to_owned(),
                        });
                    }
                }
                "model" => {
                    if model.replace(value).is_some() {
                        return Err(ProfileError::InvalidSelector {
                            selector: raw.to_owned(),
                            reason: "duplicate 'model' query key".to_owned(),
                        });
                    }
                }
                other => {
                    return Err(ProfileError::InvalidSelector {
                        selector: raw.to_owned(),
                        reason: format!(
                            "unknown query key {other:?} (expected one of: harness, capability, tier, model)"
                        ),
                    });
                }
            }
        }
        if predicate_count == 0 {
            return Err(ProfileError::InvalidSelector {
                selector: raw.to_owned(),
                reason: "descriptor query after '?' must contain at least one predicate".to_owned(),
            });
        }
        return Ok(Some(ProfileSelector::ByDescriptor {
            harness,
            capabilities,
            tier,
            model,
        }));
    }

    if !is_valid_profile_name(rest) {
        return Err(ProfileError::InvalidSelector {
            selector: raw.to_owned(),
            reason: "profile name must match [a-z0-9_-]+".to_owned(),
        });
    }
    Ok(Some(ProfileSelector::ByName(rest.to_owned())))
}

impl AgentProfileCatalog {
    /// Load and validate an agent profile catalog from a JSON file on disk.
    ///
    /// # Errors
    /// Returns [`ProfileError::Io`], [`ProfileError::Parse`], or [`ProfileError::UnsupportedSchemaVersion`].
    pub fn from_file(path: &Path) -> Result<Self, ProfileError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ProfileError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_json(&raw)
    }

    /// Parse and validate an agent profile catalog from a JSON string.
    ///
    /// # Errors
    /// Returns [`ProfileError::Parse`] or [`ProfileError::UnsupportedSchemaVersion`].
    pub fn from_json(raw: &str) -> Result<Self, ProfileError> {
        let catalog: Self = serde_json::from_str(raw).map_err(|e| ProfileError::Parse(e.to_string()))?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Validate the structural invariants of the catalog and its profiles.
    ///
    /// # Errors
    /// Returns [`ProfileError::Parse`] or [`ProfileError::UnsupportedSchemaVersion`].
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(ProfileError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: SUPPORTED_SCHEMA_VERSION,
            });
        }
        for (key, profile) in &self.profiles {
            if key != &profile.name {
                return Err(ProfileError::Parse(format!(
                    "profile map key {key:?} does not match profile.name {:?}",
                    profile.name
                )));
            }
            if profile.description.trim().is_empty() {
                return Err(ProfileError::Parse(format!(
                    "profile {key:?}: description must not be empty"
                )));
            }
            if profile.harness.kind.trim().is_empty() || profile.harness.command.is_empty() {
                return Err(ProfileError::Parse(format!(
                    "profile {key:?}: harness.kind and harness.command must not be empty"
                )));
            }
            if profile.models.default.is_empty() || !profile.models.supported.contains(&profile.models.default) {
                return Err(ProfileError::Parse(format!(
                    "profile {key:?}: models.supported must include models.default ({:?})",
                    profile.models.default
                )));
            }
            if profile.runtime.mem < 512 || profile.runtime.mem == 2048 {
                return Err(ProfileError::Parse(format!(
                    "profile {key:?}: runtime.mem ({}) must be >= 512 and not exact 2048 MiB",
                    profile.runtime.mem
                )));
            }
            if profile.runtime.vcpu < 1 {
                return Err(ProfileError::Parse(format!(
                    "profile {key:?}: runtime.vcpu must be >= 1"
                )));
            }
            for entry in &profile.runtime.egress {
                let _ = parse_host_port(entry)?;
            }
            let mut seen_broker_targets = std::collections::BTreeSet::new();
            for target in &profile.broker_targets {
                validate_broker_target(key, target)?;
                if !seen_broker_targets.insert(target.as_str()) {
                    return Err(ProfileError::Parse(format!(
                        "profile {key:?}: duplicate brokerTargets entry {target:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn format_available(&self) -> String {
        if self.profiles.is_empty() {
            return "(none)".to_owned();
        }
        self.profiles
            .values()
            .map(|p| format!("{} ({})", p.name, p.description))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Resolve a [`ProfileSelector`] to a single matching [`AgentProfile`].
    ///
    /// # Errors
    /// Returns [`ProfileError::NotFound`] if zero profiles match or [`ProfileError::Ambiguous`] if multiple match.
    pub fn select(&self, selector: &ProfileSelector) -> Result<&AgentProfile, ProfileError> {
        match selector {
            ProfileSelector::ByName(name) => self.profiles.get(name).ok_or_else(|| ProfileError::NotFound {
                selector: name.clone(),
                available: self.format_available(),
            }),
            ProfileSelector::ByDescriptor {
                harness,
                capabilities,
                tier,
                model,
            } => {
                let matches: Vec<&AgentProfile> = self
                    .profiles
                    .values()
                    .filter(|p| {
                        harness.as_ref().is_none_or(|h| p.harness.kind == *h)
                            && capabilities.iter().all(|c| p.capabilities.iter().any(|pc| pc == c))
                            && tier.as_ref().is_none_or(|t| p.models.tiers.contains_key(t))
                            && model
                                .as_ref()
                                .is_none_or(|m| p.models.supported.iter().any(|pm| pm == m))
                    })
                    .collect();

                match matches.as_slice() {
                    [] => Err(ProfileError::NotFound {
                        selector: format!("{selector:?}"),
                        available: self.format_available(),
                    }),
                    [one] => Ok(*one),
                    many => Err(ProfileError::Ambiguous {
                        selector: format!("{selector:?}"),
                        matches: many
                            .iter()
                            .map(|p| format!("{} ({})", p.name, p.description))
                            .collect::<Vec<_>>()
                            .join(", "),
                    }),
                }
            }
        }
    }
}

/// Verify that every `host:port` destination in `profile.runtime.egress` is permitted by the job's
/// active egress ceiling.
///
/// When `allowed_rules` is `None` (no egress policy on the job), returns `Ok(())`.
/// When `allowed_rules` is `Some(rules)`, every required `host:port` must match a rule (case-insensitive
/// host and identical port); an empty `Some(&[])` deny-all list rejects any non-empty profile egress.
///
/// # Errors
/// Returns [`ProfileError::EgressCeilingExceeded`] or [`ProfileError::Parse`] on malformed entries.
pub fn verify_egress_ceiling(
    profile: &AgentProfile,
    allowed_rules: Option<&[(String, u16)]>,
) -> Result<(), ProfileError> {
    let Some(rules) = allowed_rules else {
        return Ok(());
    };
    let mut blocked = Vec::new();
    for entry in &profile.runtime.egress {
        let (req_host, req_port) = parse_host_port(entry)?;
        let permitted = rules
            .iter()
            .any(|(allow_host, allow_port)| *allow_port == req_port && host_matches_rule(req_host, allow_host));
        if !permitted {
            blocked.push(entry.clone());
        }
    }
    if !blocked.is_empty() {
        return Err(ProfileError::EgressCeilingExceeded {
            profile: profile.name.clone(),
            blocked,
        });
    }
    Ok(())
}

/// Materialize a profile's pre-realised topology for `guest_system` into a temporary topology JSON file.
///
/// # Errors
/// Returns [`ProfileError::TopologyMissing`] or [`ProfileError::TopologyInvalid`] fail-closed.
pub fn materialize_profile_topology(
    profile: &AgentProfile,
    guest_system: &str,
    expected_hypervisor: &str,
) -> Result<ResolvedTemplate, ProfileError> {
    let Some(topo) = profile.resolved_topologies.get(guest_system) else {
        return Err(ProfileError::TopologyMissing {
            profile: profile.name.clone(),
            guest_system: guest_system.to_owned(),
        });
    };
    let Some(obj) = topo.as_object() else {
        return Err(ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: "topology entry must be a JSON object".to_owned(),
        });
    };

    for field in ["kernel", "initrd", "agent_program"] {
        let val = obj
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ProfileError::TopologyInvalid {
                profile: profile.name.clone(),
                reason: format!("missing or non-string required topology field {field:?}"),
            })?;
        validate_nix_store_path(&profile.name, field, val)?;
    }
    let erofs = obj
        .get("store")
        .and_then(|s| s.get("erofs_image"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: "missing or non-string required topology field \"store.erofs_image\"".to_owned(),
        })?;
    validate_nix_store_path(&profile.name, "store.erofs_image", erofs)?;
    if let Some(shares) = obj.get("shares") {
        let share_arr = shares.as_array().ok_or_else(|| ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: "topology field \"shares\" must be an array".to_owned(),
        })?;
        for (idx, share) in share_arr.iter().enumerate() {
            let host =
                share
                    .get("host")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ProfileError::TopologyInvalid {
                        profile: profile.name.clone(),
                        reason: format!("topology shares[{idx}].host must be a string"),
                    })?;
            validate_nix_store_path(&profile.name, &format!("shares[{idx}].host"), host)?;
        }
    }
    let found_hv = obj
        .get("hypervisor")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: "missing or empty required topology field \"hypervisor\"".to_owned(),
        })?;
    if found_hv != expected_hypervisor {
        return Err(ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: format!("topology hypervisor {found_hv:?} does not match host hypervisor {expected_hypervisor:?}"),
        });
    }

    let bytes = serde_json::to_vec(topo).map_err(|e| ProfileError::TopologyInvalid {
        profile: profile.name.clone(),
        reason: e.to_string(),
    })?;
    let mut tmp = tempfile::Builder::new()
        .prefix("sandy-profile-topology-")
        .suffix(".json")
        .tempfile()
        .map_err(|e| ProfileError::TopologyInvalid {
            profile: profile.name.clone(),
            reason: format!("create temp topology file: {e}"),
        })?;
    tmp.write_all(&bytes).map_err(|e| ProfileError::TopologyInvalid {
        profile: profile.name.clone(),
        reason: format!("write temp topology file: {e}"),
    })?;
    tmp.flush().map_err(|e| ProfileError::TopologyInvalid {
        profile: profile.name.clone(),
        reason: format!("flush temp topology file: {e}"),
    })?;
    let kept = tmp.into_temp_path();
    let path = kept.display().to_string();
    Ok(ResolvedTemplate::Prebuilt { path, _kept: kept })
}

#[cfg(test)]
mod agent_profile_catalog_tests {
    use super::*;

    const SAMPLE_CATALOG: &str = r#"{
      "schemaVersion": 1,
      "profiles": {
        "alpha": {
          "name": "alpha",
          "description": "Primary ACP coding harness with reasoning tier",
          "harness": { "kind": "harness-a", "command": ["alpha-acp"], "acp": true },
          "models": {
            "default": "model-a-mid",
            "supported": ["model-a-fast", "model-a-mid", "model-a-strong"],
            "tiers": { "light": "model-a-fast", "execution": "model-a-mid", "reasoning": "model-a-strong" }
          },
          "capabilities": ["acp", "coding", "review", "memory-v2"],
          "runtime": {
            "mem": 2560,
            "vcpu": 2,
            "egress": ["api.alpha.example:443"],
            "auth": { "kind": "secret-env", "name": "ALPHA_TOKEN" },
            "memory": { "enable": true, "vsockPort": 5005, "gatewayUrl": "http://127.0.0.1:5005", "mcpPath": "/mcp" }
          },
          "topologies": { "x86_64-linux": "topologies.x86_64-linux.alpha" },
          "resolvedTopologies": {
            "x86_64-linux": {
              "kernel": "/nix/store/aaa-kernel/bzImage",
              "initrd": "/nix/store/bbb-initrd/initrd",
              "store": { "erofs_image": "/nix/store/ccc-store.erofs" },
              "kernel_cmdline": "console=ttyS0 reboot=t panic=-1",
              "cpu": 2,
              "mem": 2560,
              "shares": [],
              "hypervisor": "qemu",
              "agent_program": "/nix/store/ddd-sandy-agent/bin/sandy-agent"
            }
          }
        },
        "beta": {
          "name": "beta",
          "description": "Multimodal ACP harness with external auth input",
          "harness": { "kind": "harness-b", "command": ["beta-acp"], "acp": true },
          "models": {
            "default": "model-b-main",
            "supported": ["model-b-main", "model-b-fast"],
            "tiers": { "light": "model-b-fast", "execution": "model-b-main" }
          },
          "capabilities": ["acp", "coding", "multimodal", "memory-v2"],
          "runtime": {
            "mem": 2560,
            "vcpu": 2,
            "egress": ["oauth.beta.example:443", "api.beta.example:443"],
            "auth": { "kind": "ro-input-dir", "name": "beta-auth" },
            "memory": { "enable": true, "vsockPort": 5005, "gatewayUrl": "http://127.0.0.1:5005", "mcpPath": "/mcp" }
          },
          "topologies": { "x86_64-linux": "topologies.x86_64-linux.beta" },
          "resolvedTopologies": {}
        }
      }
    }"#;

    #[test]
    fn parse_profile_ref_should_ignore_non_profile_flake_refs() -> anyhow::Result<()> {
        assert_eq!(parse_profile_ref("./guest")?, None);
        assert_eq!(parse_profile_ref("github:kauki-labs/sandy")?, None);
        Ok(())
    }

    #[test]
    fn parse_profile_ref_should_parse_exact_name_and_descriptor_queries() -> anyhow::Result<()> {
        assert_eq!(
            parse_profile_ref("profile:alpha")?,
            Some(ProfileSelector::ByName("alpha".to_owned()))
        );
        assert_eq!(
            parse_profile_ref("profile:?harness=harness-b&capability=acp&capability=multimodal&tier=light")?,
            Some(ProfileSelector::ByDescriptor {
                harness: Some("harness-b".to_owned()),
                capabilities: vec!["acp".to_owned(), "multimodal".to_owned()],
                tier: Some("light".to_owned()),
                model: None,
            })
        );
        Ok(())
    }

    #[test]
    fn parse_profile_ref_should_reject_empty_and_unknown_query_keys() {
        assert!(matches!(
            parse_profile_ref("profile:"),
            Err(ProfileError::InvalidSelector { .. })
        ));
        assert!(matches!(
            parse_profile_ref("profile:?"),
            Err(ProfileError::InvalidSelector { .. })
        ));
        assert!(matches!(
            parse_profile_ref("profile:?bogus=1"),
            Err(ProfileError::InvalidSelector { .. })
        ));
    }

    #[test]
    fn catalog_should_select_by_name_and_descriptor_and_refuse_ambiguity() -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        assert_eq!(
            catalog.select(&ProfileSelector::ByName("alpha".to_owned()))?.name,
            "alpha"
        );

        let by_cap = ProfileSelector::ByDescriptor {
            harness: None,
            capabilities: vec!["multimodal".to_owned()],
            tier: None,
            model: None,
        };
        assert_eq!(catalog.select(&by_cap)?.name, "beta");

        let by_tier = ProfileSelector::ByDescriptor {
            harness: None,
            capabilities: vec!["acp".to_owned()],
            tier: Some("reasoning".to_owned()),
            model: None,
        };
        assert_eq!(catalog.select(&by_tier)?.name, "alpha");

        // Both alpha and beta have capability=acp -> must fail closed as Ambiguous.
        let ambiguous = ProfileSelector::ByDescriptor {
            harness: None,
            capabilities: vec!["acp".to_owned()],
            tier: None,
            model: None,
        };
        assert!(matches!(
            catalog.select(&ambiguous),
            Err(ProfileError::Ambiguous { .. })
        ));

        assert!(matches!(
            catalog.select(&ProfileSelector::ByName("nonexistent".to_owned())),
            Err(ProfileError::NotFound { .. })
        ));
        Ok(())
    }

    #[test]
    fn verify_egress_ceiling_should_enforce_subset_fail_closed() -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        let beta = catalog.select(&ProfileSelector::ByName("beta".to_owned()))?;

        // Unrestricted (no egress policy) is allowed.
        verify_egress_ceiling(beta, None)?;

        // Superset allow-list (case-insensitive hostname) succeeds.
        let superset = vec![
            ("OAUTH.BETA.EXAMPLE".to_owned(), 443),
            ("api.beta.example".to_owned(), 443),
            ("github.com".to_owned(), 443),
        ];
        verify_egress_ceiling(beta, Some(&superset))?;

        // Missing one required host fails closed with EgressCeilingExceeded.
        let partial = vec![("oauth.beta.example".to_owned(), 443)];
        match verify_egress_ceiling(beta, Some(&partial)) {
            Err(ProfileError::EgressCeilingExceeded { blocked, .. }) => {
                assert_eq!(blocked, vec!["api.beta.example:443".to_owned()]);
            }
            other => anyhow::bail!("expected EgressCeilingExceeded, got {other:?}"),
        }

        // Deny-all empty list blocks any profile with required egress.
        assert!(matches!(
            verify_egress_ceiling(beta, Some(&[])),
            Err(ProfileError::EgressCeilingExceeded { .. })
        ));
        Ok(())
    }

    #[test]
    fn materialize_profile_topology_should_write_prebuilt_json_and_refuse_missing_or_wrong_hypervisor()
    -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        let alpha = catalog.select(&ProfileSelector::ByName("alpha".to_owned()))?;
        let beta = catalog.select(&ProfileSelector::ByName("beta".to_owned()))?;

        let resolved = materialize_profile_topology(alpha, "x86_64-linux", "qemu")?;
        match resolved {
            ResolvedTemplate::Prebuilt { path, .. } => {
                let contents = std::fs::read_to_string(&path)?;
                assert!(contents.contains("/nix/store/aaa-kernel/bzImage"));
            }
            ResolvedTemplate::Direct(_) => anyhow::bail!("expected Prebuilt topology file"),
        }

        assert!(matches!(
            materialize_profile_topology(alpha, "x86_64-linux", "vfkit"),
            Err(ProfileError::TopologyInvalid { .. })
        ));
        assert!(matches!(
            materialize_profile_topology(beta, "x86_64-linux", "qemu"),
            Err(ProfileError::TopologyMissing { .. })
        ));
        Ok(())
    }

    #[test]
    fn materialize_profile_topology_should_reject_non_nix_store_paths_and_traversal() -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        let base = catalog.select(&ProfileSelector::ByName("alpha".to_owned()))?;

        // 1. Host path outside /nix/store/ must be refused.
        let mut outside = base.clone();
        outside.resolved_topologies.insert(
            "x86_64-linux".to_owned(),
            serde_json::json!({
                "kernel": "/etc/shadow",
                "initrd": "/nix/store/bbb-initrd/initrd",
                "store": { "erofs_image": "/nix/store/ccc-store.erofs" },
                "hypervisor": "qemu",
                "agent_program": "/nix/store/ddd-sandy-agent/bin/sandy-agent"
            }),
        );
        assert!(matches!(
            materialize_profile_topology(&outside, "x86_64-linux", "qemu"),
            Err(ProfileError::TopologyInvalid { .. })
        ));

        // 2. Traversal out of /nix/store/ via `..` must be refused.
        let mut traversal = base.clone();
        traversal.resolved_topologies.insert(
            "x86_64-linux".to_owned(),
            serde_json::json!({
                "kernel": "/nix/store/aaa/../../etc/passwd",
                "initrd": "/nix/store/bbb-initrd/initrd",
                "store": { "erofs_image": "/nix/store/ccc-store.erofs" },
                "hypervisor": "qemu",
                "agent_program": "/nix/store/ddd-sandy-agent/bin/sandy-agent"
            }),
        );
        assert!(matches!(
            materialize_profile_topology(&traversal, "x86_64-linux", "qemu"),
            Err(ProfileError::TopologyInvalid { .. })
        ));

        // 3. Untrusted host virtiofs share outside /nix/store/ must be refused.
        let mut bad_share = base.clone();
        bad_share.resolved_topologies.insert(
            "x86_64-linux".to_owned(),
            serde_json::json!({
                "kernel": "/nix/store/aaa-kernel/bzImage",
                "initrd": "/nix/store/bbb-initrd/initrd",
                "store": { "erofs_image": "/nix/store/ccc-store.erofs" },
                "shares": [{ "tag": "host-root", "host": "/etc", "guest": "/mnt" }],
                "hypervisor": "qemu",
                "agent_program": "/nix/store/ddd-sandy-agent/bin/sandy-agent"
            }),
        );
        assert!(matches!(
            materialize_profile_topology(&bad_share, "x86_64-linux", "qemu"),
            Err(ProfileError::TopologyInvalid { .. })
        ));
        Ok(())
    }

    #[test]
    fn verify_egress_ceiling_should_support_trailing_dots_and_ipv4_cidr() -> anyhow::Result<()> {
        let mut catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        let alpha = catalog.profiles.get_mut("alpha").expect("alpha present");
        alpha.runtime.egress = vec!["api.alpha.example.:443".to_owned(), "10.20.30.40:8443".to_owned()];

        let rules = vec![("API.ALPHA.EXAMPLE".to_owned(), 443), ("10.20.0.0/16".to_owned(), 8443)];
        verify_egress_ceiling(alpha, Some(&rules))?;

        let outside_cidr = vec![("api.alpha.example".to_owned(), 443), ("10.21.0.0/16".to_owned(), 8443)];
        assert!(matches!(
            verify_egress_ceiling(alpha, Some(&outside_cidr)),
            Err(ProfileError::EgressCeilingExceeded { .. })
        ));
        Ok(())
    }

    #[test]
    fn parse_profile_ref_should_percent_decode_and_ignore_trailing_ampersand() -> anyhow::Result<()> {
        assert_eq!(
            parse_profile_ref("profile:?harness=my%20harness&capability=code%2Freview&")?,
            Some(ProfileSelector::ByDescriptor {
                harness: Some("my harness".to_owned()),
                capabilities: vec!["code/review".to_owned()],
                tier: None,
                model: None,
            })
        );
        assert!(matches!(
            parse_profile_ref("profile:?harness=bad%ZZ"),
            Err(ProfileError::InvalidSelector { .. })
        ));
        Ok(())
    }

    #[test]
    fn catalog_should_deserialize_broker_targets_and_default_to_empty() -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        let alpha = catalog.select(&ProfileSelector::ByName("alpha".to_owned()))?;
        assert!(alpha.broker_targets.is_empty());

        let with_targets_raw = r#"{
          "schemaVersion": 1,
          "profiles": {
            "custom": {
              "name": "custom",
              "description": "custom profile with broker targets",
              "harness": { "kind": "test", "command": ["run"], "acp": false },
              "models": { "default": "m1", "supported": ["m1"] },
              "runtime": {
                "mem": 1024,
                "vcpu": 1,
                "egress": ["api.anthropic.com:443"],
                "auth": { "kind": "none" }
              },
              "brokerTargets": ["api.anthropic.com", "llm.apps.int.kauki.xyz"]
            }
          }
        }"#;
        let catalog = AgentProfileCatalog::from_json(with_targets_raw)?;
        let custom = catalog.select(&ProfileSelector::ByName("custom".to_owned()))?;
        assert_eq!(
            custom.broker_targets,
            vec!["api.anthropic.com".to_owned(), "llm.apps.int.kauki.xyz".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn catalog_should_reject_invalid_or_duplicate_broker_targets() -> anyhow::Result<()> {
        let make_catalog = |targets: &[&str]| -> String {
            let targets_json = serde_json::to_string(targets).unwrap();
            format!(
                r#"{{
                  "schemaVersion": 1,
                  "profiles": {{
                    "bad": {{
                      "name": "bad",
                      "description": "bad targets",
                      "harness": {{ "kind": "test", "command": ["run"], "acp": false }},
                      "models": {{ "default": "m1", "supported": ["m1"] }},
                      "runtime": {{
                        "mem": 1024,
                        "vcpu": 1,
                        "egress": [],
                        "auth": {{ "kind": "none" }}
                      }},
                      "brokerTargets": {targets_json}
                    }}
                  }}
                }}"#
            )
        };

        // Duplicates
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api.anthropic.com", "api.anthropic.com"])),
            Err(ProfileError::Parse(msg)) if msg.contains("duplicate brokerTargets")
        ));

        // Scheme
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["https://api.anthropic.com"])),
            Err(ProfileError::Parse(msg)) if msg.contains("bare hostname")
        ));

        // Port
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api.anthropic.com:443"])),
            Err(ProfileError::Parse(msg)) if msg.contains("bare hostname")
        ));

        // Slash / path
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api.anthropic.com/v1"])),
            Err(ProfileError::Parse(msg)) if msg.contains("bare hostname")
        ));

        // Consecutive dots
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api..anthropic.com"])),
            Err(ProfileError::Parse(msg)) if msg.contains("bare hostname")
        ));

        // Leading / trailing dot or hyphen
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&[".api.anthropic.com"])),
            Err(ProfileError::Parse(msg)) if msg.contains("must not start or end")
        ));
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api.anthropic.com-"])),
            Err(ProfileError::Parse(msg)) if msg.contains("must not start or end")
        ));

        // Empty target
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&[""])),
            Err(ProfileError::Parse(msg)) if msg.contains("must not be empty")
        ));

        // Whitespace / invalid chars / uppercase
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["api anthropic com"])),
            Err(ProfileError::Parse(msg)) if msg.contains("invalid characters")
        ));
        assert!(matches!(
            AgentProfileCatalog::from_json(&make_catalog(&["API.ANTHROPIC.COM"])),
            Err(ProfileError::Parse(msg)) if msg.contains("invalid characters")
        ));

        Ok(())
    }
}
