//! Generic declarative agent profile catalog loader and selector.
//!
//! Reads a deployer-pushed `sandyProfiles.json` catalog (`SANDY_AGENT_PROFILES_FILE`) emitted by
//! an external flake (for example `Teebor-Choka/dotagents` via `agent-env.lib.mkProfileCatalog`).
//! Contains zero hardcoded harness names, model IDs, or private repository references: selection,
//! egress ceiling verification, and pre-realised topology loading operate solely on the catalog's
//! declared metadata.

use std::{collections::BTreeMap, path::Path};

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
        "agent profile {profile:?} has no pre-realised topology for guest system {guest_system:?}; run deploy-sandy-profiles on the deployer"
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

/// Parse a `FlakeManifestV1::flake` string into a [`ProfileSelector`] if it starts with `profile:`.
///
/// Returns `Ok(None)` for ordinary flake references without the `profile:` prefix.
///
/// # Errors
/// Returns [`ProfileError::InvalidSelector`] for empty selectors or unrecognized query parameters.
pub fn parse_profile_ref(_raw: &str) -> Result<Option<ProfileSelector>, ProfileError> {
    Err(ProfileError::Parse("not implemented".to_owned()))
}

impl AgentProfileCatalog {
    /// Load and validate an agent profile catalog from a JSON file on disk.
    ///
    /// # Errors
    /// Returns [`ProfileError::Io`], [`ProfileError::Parse`], or [`ProfileError::UnsupportedSchemaVersion`].
    pub fn from_file(_path: &Path) -> Result<Self, ProfileError> {
        Err(ProfileError::Parse("not implemented".to_owned()))
    }

    /// Parse and validate an agent profile catalog from a JSON string.
    ///
    /// # Errors
    /// Returns [`ProfileError::Parse`] or [`ProfileError::UnsupportedSchemaVersion`].
    pub fn from_json(_raw: &str) -> Result<Self, ProfileError> {
        Err(ProfileError::Parse("not implemented".to_owned()))
    }

    /// Resolve a [`ProfileSelector`] to a single matching [`AgentProfile`].
    ///
    /// # Errors
    /// Returns [`ProfileError::NotFound`] if zero profiles match or [`ProfileError::Ambiguous`] if multiple match.
    pub fn select(&self, _selector: &ProfileSelector) -> Result<&AgentProfile, ProfileError> {
        Err(ProfileError::Parse("not implemented".to_owned()))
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
    _profile: &AgentProfile,
    _allowed_rules: Option<&[(String, u16)]>,
) -> Result<(), ProfileError> {
    Err(ProfileError::Parse("not implemented".to_owned()))
}

/// Materialize a profile's pre-realised topology for `guest_system` into a temporary topology JSON file.
///
/// # Errors
/// Returns [`ProfileError::TopologyMissing`] or [`ProfileError::TopologyInvalid`] fail-closed.
pub fn materialize_profile_topology(
    _profile: &AgentProfile,
    _guest_system: &str,
    _expected_hypervisor: &str,
) -> Result<ResolvedTemplate, ProfileError> {
    Err(ProfileError::Parse("not implemented".to_owned()))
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
        assert!(matches!(parse_profile_ref("profile:"), Err(ProfileError::InvalidSelector { .. })));
        assert!(matches!(parse_profile_ref("profile:?"), Err(ProfileError::InvalidSelector { .. })));
        assert!(matches!(
            parse_profile_ref("profile:?bogus=1"),
            Err(ProfileError::InvalidSelector { .. })
        ));
    }

    #[test]
    fn catalog_should_select_by_name_and_descriptor_and_refuse_ambiguity() -> anyhow::Result<()> {
        let catalog = AgentProfileCatalog::from_json(SAMPLE_CATALOG)?;
        assert_eq!(catalog.select(&ProfileSelector::ByName("alpha".to_owned()))?.name, "alpha");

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
        assert!(matches!(catalog.select(&ambiguous), Err(ProfileError::Ambiguous { .. })));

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
}
