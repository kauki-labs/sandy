//! Receive-dispatch handling (#263, #269, #283, M2 stage 1; the
//! `SandboxKind::Vm` branch since #332): turning an orchestrator's
//! `Dispatch` into a running sandbox whose agent link forwards back over the
//! mesh.
//!
//! Built against the real `sandy-executor-proto` contract (#277), not a
//! guessed shape: [`decode_argv_manifest`] (pinned down with sandy-d1:
//! `manifest_encoding = "argv/v1"`, `manifest` a JSON array of the command
//! and its arguments), [`check_isolation_class`] (the executor-side half of
//! #269's two-sided isolation gate, decision 6/#279/#280 is the other
//! half), and [`handle_dispatch`] (the full composition: decode, re-check,
//! launch via `ProcessBackend::with_agent` or `QemuBackend::with_agent`,
//! forward the agent's link back via
//! `sandy_fabric_local::mesh_link::relay_agent_link`). `RunSpec`'s fields
//! with no `Dispatch` wire shape yet (timeout, grants, inputs/outputs) are
//! architect-ruled stage-1 constants — see [`handle_dispatch`]'s own doc for
//! the exact values and why. The run-id + link-token prefix is encoded via
//! `sandy_executor_proto::encode_remote_link_prefix`, not duplicated here
//! (#279).
//!
//! `SandboxKind::Vm` (#332) decodes a `flake/v1` manifest (a flake reference,
//! never a prebuilt topology — ground truth confirmed on #332: a topology
//! built on the submitter's own host is useless on this one) and resolves it
//! via `sandy_guest_template::resolve_flake_template` against THIS host's own
//! `host_target()` pairing, the identical logic `sandy run --flake` runs
//! locally. Refused outright (`UnsupportedBackend`) unless
//! [`crate::capability::detect_vm_capability`] freshly re-confirms this host
//! can actually run it (defense in depth, same discipline as
//! [`check_isolation_class`]'s re-probe — never trust the orchestrator's
//! placement decision, or this host's own earlier `Register`, alone).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use sandy::{
    BrokerConfig, BrokerCredentialProvider, CredentialBracket, DirFingerprint, StagingTarget, admits_untrusted,
    bare_repo,
};
use sandy_api::{
    agent::{AgentLaunch, OnLink},
    backend::{
        BackendError, Grants, Input, Outcome, Output, RunControl, RunSpec, SandboxKind as ApiSandboxKind, SecretRef,
        SecretSource, VirtualizationBackend,
    },
    containment::{Containment, ContainmentStatus},
};
use sandy_egress_proxy::{LlmAuthHeader, LlmRoute, LlmSourceRoute, RouteSource};
use sandy_executor_proto::{Dispatch, IsolationClass, REMOTE_LINK_TOKEN_LEN, SandboxKind as ProtoSandboxKind};
use sandy_fabric_local::mesh_link::relay_agent_link;
use sandy_guest_template::manifest::MANIFEST_ENCODING_FLAKE_V1;
use sandy_impls_local::ProcessBackend;
use sandy_impls_vm::{BrokerCredentialRoute, ForgeProxyTarget, ProxyCredentials, QemuBackend, VfkitBackend};
use serde::Deserialize;

use crate::{
    input_pull::PullLimits,
    input_stage::{INPUT_PULL_TOTAL_SECS, StagedInputs, dial_data_link, stage_remote_inputs},
    output_stage::{OUTPUT_SEND_TOTAL_SECS, OutputStaging, send_staged_outputs},
};

/// The `Dispatch.manifest_encoding` tag stage 1 understands for a
/// `SandboxKind::Process` dispatch: the manifest is a JSON array of strings,
/// `argv[0]` first (the command and its arguments, nothing else).
/// Submitter-bounded capability derivation already happened
/// orchestrator-side before `Dispatch` is ever sent (decision C), so the
/// executor needs only argv — not a full `sandy_orchestrator::JobManifest`,
/// which deliberately carries no wire encoding of its own yet (confirmed
/// with sandy-d1: nothing serializes it today, so inventing one here would
/// be guessing a shape no real sender produces).
pub const MANIFEST_ENCODING_ARGV_V1: &str = "argv/v1";

/// The hypervisor behind a `SandboxKind::Vm` dispatch on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hypervisor {
    /// qemu/KVM, on every host that is not macOS.
    Qemu,
    /// vfkit over Virtualization.framework, on macOS.
    Vfkit,
}

/// The hypervisor for `os` (a `std::env::consts::OS` value).
pub(crate) fn hypervisor_for_os(os: &str) -> Hypervisor {
    if os == "macos" {
        Hypervisor::Vfkit
    } else {
        Hypervisor::Qemu
    }
}

/// The backend behind a VM dispatch, chosen by [`Hypervisor`]. Both backends build on every platform, so the choice
/// is one pure function and the Linux gate covers it.
enum VmRunner {
    Qemu(QemuBackend),
    Vfkit(VfkitBackend),
}

impl VmRunner {
    fn new(
        hypervisor: Hypervisor,
        agent: AgentLaunch,
        llm_routes: Vec<sandy_egress_proxy::LlmRoute>,
        proxy_credentials: Option<ProxyCredentials>,
    ) -> Self {
        match hypervisor {
            Hypervisor::Qemu => {
                let backend = QemuBackend::new().with_agent(agent).with_llm_routes(llm_routes);
                Self::Qemu(match proxy_credentials {
                    Some(credentials) => backend.with_proxy_credentials(credentials),
                    None => backend,
                })
            }
            Hypervisor::Vfkit => {
                let backend = VfkitBackend::new(crate::capability::vfkit_bin())
                    .with_agent(agent)
                    .with_llm_routes(llm_routes);
                Self::Vfkit(match proxy_credentials {
                    Some(credentials) => backend.with_proxy_credentials(credentials),
                    None => backend,
                })
            }
        }
    }

    fn run(&self, spec: &RunSpec<'_>) -> Result<Outcome, BackendError> {
        match self {
            Self::Qemu(backend) => backend.run(spec),
            Self::Vfkit(backend) => backend.run(spec),
        }
    }

    fn with_acp_socket(self, socket: impl Into<PathBuf>) -> Self {
        let socket = socket.into();
        match self {
            Self::Qemu(backend) => Self::Qemu(backend.with_acp_socket(socket)),
            Self::Vfkit(backend) => Self::Vfkit(backend.with_acp_socket(socket)),
        }
    }

    fn with_comms_socket(self, socket: impl Into<PathBuf>) -> Self {
        let socket = socket.into();
        match self {
            Self::Qemu(backend) => Self::Qemu(backend.with_comms_socket(socket)),
            Self::Vfkit(backend) => Self::Vfkit(backend.with_comms_socket(socket)),
        }
    }

    fn with_memory_socket(self, socket: impl Into<PathBuf>) -> Self {
        let socket = socket.into();
        match self {
            Self::Qemu(backend) => Self::Qemu(backend.with_memory_socket(socket)),
            Self::Vfkit(backend) => Self::Vfkit(backend.with_memory_socket(socket)),
        }
    }
}

/// A dispatch that cannot be honored, refused before anything runs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// A process dispatch reached a host whose process containment is not available (a macOS host, which runs VMs
    /// only). The process backend would run the job uncontained, so it is refused.
    #[error("this host has no process containment, so it runs VM jobs only")]
    ProcessContainmentUnavailable,
    /// This host's declared backend cannot provide the job's required
    /// isolation class. Fail-closed, never a silent downgrade onto
    /// trusted-process (#269's isolation-class gate, D5).
    #[error("required isolation class {required:?} is not satisfied by this host")]
    IsolationClassNotSatisfied {
        /// The class the dispatch required.
        required: IsolationClass,
    },
    /// `manifest_encoding` was not a tag this host understands for the
    /// dispatch's declared `backend`. Per `sandy-control-proto`'s own
    /// `SubmitRequest.manifest_encoding` precedent, empty/unrecognized means
    /// "undefined, reject" — never a silent default encoding.
    #[error("unrecognized manifest_encoding {0:?}")]
    UnrecognizedManifestEncoding(String),
    /// `manifest_encoding` was recognized, but the bytes did not decode as
    /// that encoding's expected shape (a JSON array of strings for
    /// `argv/v1`; a `sandy_guest_template::manifest::FlakeManifestV1` for
    /// `flake/v1`).
    #[error("malformed manifest: {0}")]
    MalformedManifest(String),
    /// An `argv/v1` manifest decoded but named no command at all —
    /// `argv[0]` is required; nothing can run without it.
    #[error("manifest names no command (empty argv)")]
    EmptyCommand,
    /// A `flake/v1` manifest declares a `service` (#589), but this executor cannot run one yet: running it as
    /// an ordinary job would start the declared service as the default account instead of its own non-root
    /// user. Refused rather than run wrong; removed once the guest agent supervises services.
    #[error("this executor cannot run a service manifest yet")]
    ServiceNotSupported,
    /// Resolving a `flake/v1` manifest's flake reference against this host
    /// failed — a `nix build`/`nix eval` fault, an unresolvable flake ref, or
    /// a template kind this host could not detect. Carries
    /// `sandy_guest_template::resolve_flake_template`'s own message, which
    /// already names what was checked.
    #[error("resolving the flake template: {0}")]
    FlakeResolve(String),
    /// Resolving the flake template passed [`FLAKE_RESOLVE_TIMEOUT_SECS`]
    /// without finishing — a distinct variant from [`Self::FlakeResolve`]
    /// (#332, CodeRabbit finding on PR #333) so the orchestrator-facing
    /// reason names a bounded, expected outcome ("timed out after Ns")
    /// rather than reading like a generic `nix` spawn/build failure.
    #[error("resolving the flake template timed out after {0}s")]
    FlakeResolveTimedOut(u64),
    /// The dispatch carries an egress policy, but a process job shares the host network and has no egress boundary
    /// to apply it with (A1, #483). Refused rather than run unfiltered.
    #[error("a process job has no egress boundary, so the dispatch's egress policy cannot be applied")]
    EgressPolicyUnsupported,
    /// A rule of the dispatch's egress policy is not a destination: an empty host or a port outside 1..=65535.
    #[error("malformed egress policy: {0}")]
    EgressPolicyInvalid(String),
    /// A process job has no VM vsock boundary for ACP bridge.
    #[error("a process job has no VM vsock boundary for ACP bridge")]
    AcpUnsupported,
    /// An ACP socket parent directory is invalid: not owned by this user, mode not 0700, or a symlink.
    #[error("ACP socket directory is invalid: {0}")]
    AcpSocketDirInvalid(String),
    /// A process job has no VM vsock boundary for comms relay.
    #[error("a process job has no VM vsock boundary for comms relay")]
    CommsUnsupported,
    /// A comms socket parent directory is invalid: not owned by this user, mode not 0700, or a symlink.
    #[error("comms socket directory is invalid: {0}")]
    CommsSocketDirInvalid(String),
    /// A process job has no VM vsock boundary for memory relay or sandbox memory mounts.
    #[error("a process job has no VM vsock boundary for memory relay")]
    MemoryUnsupported,
    /// A memory socket parent directory is invalid: not owned by this user, mode not 0700, or a symlink.
    #[error("memory socket directory is invalid: {0}")]
    MemorySocketDirInvalid(String),
    /// Memory Seam v2 mount policy or token minting failed (fail-closed before boot).
    #[error("memory token unavailable or denied: {0}")]
    MemoryToken(String),
    /// Host-side Memory Seam v2 reverse proxy configuration or startup failed (fail-closed before boot).
    #[error("memory proxy unavailable or misconfigured: {0}")]
    MemoryProxy(String),
    /// Declarative agent profile resolution, catalog loading, or egress ceiling check failed (fail-closed).
    #[error("agent profile resolution failed: {0}")]
    AgentProfile(String),
    /// A credential was requested in `dispatch.credential_spec`, but this executor
    /// has no valid credential broker configured (`SANDY_CRED_BROKER_URL` / companion vars).
    #[error("credential broker is not available on this host: {0}")]
    CredentialBrokerUnavailable(String),
    /// A requested capability in `credential_spec.capabilities` is not recognized.
    #[error("invalid credential capability {0:?}")]
    CredentialCapabilityInvalid(String),
    /// The requested repos exceeded the executor's configured repo ceiling (`SANDY_CRED_REPOS`).
    #[error("requested repos {requested:?} exceed host ceiling {allowed:?}")]
    CredentialCeilingExceeded {
        /// Repositories that were requested but not in allowlist.
        requested: Vec<String>,
        /// Repositories allowed by the host ceiling.
        allowed: Vec<String>,
    },
    /// Minting or staging the credential via the credential broker failed.
    #[error("minting credential: {0}")]
    CredentialMint(String),
    /// `proxy_credentials` cannot be honored: not a VM job behind an egress policy, named next to a staged
    /// `credential_spec`, or missing a field the proxy needs. Refused, never run with a staged token instead (INV-1).
    #[error("proxy credentials refused: {0}")]
    ProxyCredentialsInvalid(&'static str),
    /// Host LLM proxy routes or broker credentials failed to resolve.
    #[error("host LLM proxy routes: {0}")]
    LlmRoutes(String),
}

/// How a dispatch's credential reaches the run.
enum RunCredential {
    /// No credential.
    None,
    /// Minted here and staged as a secret file the guest reads (`credential_spec`).
    Staged(CredentialBracket),
    /// Leased by the host egress proxy; nothing is staged (`proxy_credentials`, INV-1).
    Proxy(ProxyCredentials),
}

impl RunCredential {
    /// The secret this credential stages into the guest, if any.
    fn staged_secret(&self) -> Option<SecretRef> {
        match self {
            Self::Staged(bracket) => Some(bracket.secret_ref()),
            Self::None | Self::Proxy(_) => None,
        }
    }

    /// Revoke a staged credential. Best effort; a proxy releases its own lease when it stops.
    fn revoke(&self) {
        if let Self::Staged(bracket) = self {
            let _ = bracket.revoke();
        }
    }
}

/// Resolve `dispatch`'s credential before anything runs, reading the host broker settings through `get`. A staged
/// credential is minted here; proxy credentials only name paths, so nothing is minted or staged for them.
///
/// # Errors
/// [`DispatchError::ProxyCredentialsInvalid`] for both kinds at once or proxy credentials on a job with no egress
/// proxy; the broker and ceiling errors of [`mint_executor_credential_from`] and [`proxy_credentials_from`].
fn run_credential(dispatch: &Dispatch, get: impl Fn(&str) -> Option<String>) -> Result<RunCredential, DispatchError> {
    match (&dispatch.credential_spec, &dispatch.proxy_credentials) {
        (Some(_), Some(_)) => Err(DispatchError::ProxyCredentialsInvalid(
            "the dispatch names both a staged credential and proxy credentials",
        )),
        (Some(spec), None) => mint_executor_credential_from(spec, get).map(RunCredential::Staged),
        (None, Some(spec)) => {
            let vm = ProtoSandboxKind::try_from(dispatch.backend) == Ok(ProtoSandboxKind::Vm);
            if !vm || dispatch.egress.is_none() {
                return Err(DispatchError::ProxyCredentialsInvalid(
                    "proxy credentials need a VM job with an egress policy, where the egress proxy runs",
                ));
            }
            proxy_credentials_from(spec, &dispatch.job_id, get).map(RunCredential::Proxy)
        }
        (None, None) => Ok(RunCredential::None),
    }
}

/// The egress proxy's credentials for a `delivery = proxy` dispatch: sandyd's resolved target, repositories,
/// permissions and profile, with this host's broker URL, CA, certificate and key paths (`SANDY_CRED_*`) read through
/// `get`. Paths only: the proxy reads the key once and holds the lease (INV-1, INV-2).
///
/// # Errors
/// [`DispatchError::CredentialBrokerUnavailable`] when the host has no broker, or no `SANDY_CRED_CA` (the proxy trusts
/// only the CA it is given); [`DispatchError::CredentialCeilingExceeded`] for a repository outside `SANDY_CRED_REPOS`;
/// [`DispatchError::ProxyCredentialsInvalid`] for a spec with no target, repository or permissions.
pub fn proxy_credentials_from(
    spec: &sandy_executor_proto::ProxyCredentialSpec,
    job_id: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<ProxyCredentials, DispatchError> {
    if spec.target.is_empty() || spec.repos.is_empty() {
        return Err(DispatchError::ProxyCredentialsInvalid(
            "the spec needs a broker target and at least one repository",
        ));
    }
    // Explicit narrowing only: with no permissions the broker could mint a token broader than the proxy's write gate.
    if spec.permissions.is_empty() {
        return Err(DispatchError::ProxyCredentialsInvalid(
            "the spec must name the lease's permissions",
        ));
    }
    // The same re-check the staged path gives capabilities: only what a profile's capabilities render to.
    let known = |(key, level): (&String, &String)| match key.as_str() {
        "metadata" => level == "read",
        "contents" | "pull_requests" => matches!(level.as_str(), "read" | "write"),
        _ => false,
    };
    if !spec.permissions.iter().all(known) {
        return Err(DispatchError::ProxyCredentialsInvalid(
            "the spec's permissions may name only metadata at read, and contents and pull_requests at read or write",
        ));
    }
    // Re-checked here, where a bad spec fails before any broker call; the routes are built later from the same list.
    spec_llm_targets(spec)?;
    let config = BrokerConfig::from_get(&get)
        .map_err(DispatchError::CredentialBrokerUnavailable)?
        .ok_or_else(|| {
            DispatchError::CredentialBrokerUnavailable(
                "no credential broker configured on this host (SANDY_CRED_BROKER_URL unset)".to_string(),
            )
        })?;
    // Fail closed even though the executor declares `proxy_credentials` only with a CA: the dispatch is re-checked.
    let ca_path = config
        .ca_path
        .filter(|ca| !ca.as_os_str().to_string_lossy().trim().is_empty())
        .ok_or_else(|| {
            DispatchError::CredentialBrokerUnavailable(
                "SANDY_CRED_CA is unset: the egress proxy trusts only the broker CA it is given".to_string(),
            )
        })?;
    check_credential_ceiling(
        &sandy_executor_proto::CredentialSpec {
            target: spec.target.clone(),
            capabilities: Vec::new(),
            repos: spec.repos.clone(),
        },
        &config.targets,
    )?;
    Ok(ProxyCredentials {
        broker_url: config.url,
        ca_path,
        client_cert_path: config.cert_path,
        client_key_path: config.key_path,
        run_id: job_id.to_owned(),
        profile: (!spec.profile.is_empty()).then(|| spec.profile.clone()),
        forge: Some(ForgeProxyTarget {
            target: spec.target.clone(),
            repos: spec.repos.clone(),
            permissions: spec.permissions.clone().into_iter().collect(),
        }),
        llm_routes: Vec::new(),
        // A dispatched job can be attached at any time, and an attached run is unlimited: no ceiling. The proxy's
        // parent-death exit and the backend's stop at run end bound the lease instead.
        max_run_secs: None,
    })
}

/// The LLM targets of a proxy credential spec (#1014): known providers only, valid model lists, one per provider.
///
/// # Errors
/// [`DispatchError::ProxyCredentialsInvalid`] naming the rule, never a value from the spec.
pub fn spec_llm_targets(
    spec: &sandy_executor_proto::ProxyCredentialSpec,
) -> Result<Vec<sandy_api::llm::LlmTarget>, DispatchError> {
    let targets = spec
        .llm_targets
        .iter()
        .map(|t| sandy_api::llm::LlmTarget::new(&t.provider, &t.models))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            DispatchError::ProxyCredentialsInvalid(
                "the spec's llm_targets must name anthropic, openai, gemini or openrouter, with valid model ids (none \
                 for gemini)",
            )
        })?;
    sandy_api::llm::LlmTarget::check_unique(&targets).map_err(|_| {
        DispatchError::ProxyCredentialsInvalid("the spec's llm_targets may name each provider at most once")
    })?;
    Ok(targets)
}

/// The broker-sourced route for one known provider, and the lease the proxy holds for it: the single table both the
/// agent profile's `broker_targets` and a spec's `llm_targets` go through (#1014).
fn provider_llm_route(provider: sandy_api::llm::LlmProvider, models: Vec<String>) -> (LlmRoute, BrokerCredentialRoute) {
    let (auth_header, source) = match provider {
        sandy_api::llm::LlmProvider::Anthropic => (LlmAuthHeader::AuthorizationBearer, "kv-pool"),
        sandy_api::llm::LlmProvider::OpenAi => (LlmAuthHeader::AuthorizationBearer, "kv"),
        sandy_api::llm::LlmProvider::Gemini => (LlmAuthHeader::XGoogApiKey, "kv"),
        sandy_api::llm::LlmProvider::OpenRouter => (LlmAuthHeader::AuthorizationBearer, "openrouter"),
    };
    (
        LlmRoute::Source(LlmSourceRoute {
            prefix: provider.prefix().to_string(),
            upstream: provider.upstream().to_string(),
            auth_header,
            source: RouteSource::Broker,
            models,
        }),
        BrokerCredentialRoute {
            prefix: provider.prefix().to_string(),
            source: source.to_string(),
            target: provider.broker_target().to_string(),
        },
    )
}

/// The allow-list a dispatch's egress policy names (A1, #483): `None` for no policy, `Some` (an empty list included)
/// for one. The same shape the direct planner builds, and the same checks `sandy run --allow` applies.
///
/// # Errors
///
/// [`DispatchError::EgressPolicyInvalid`] for a rule with an empty host or a port outside 1..=65535.
fn allow_list_from_policy(
    policy: Option<&sandy_executor_proto::EgressPolicy>,
) -> Result<Option<sandy_api::egress::AllowList>, DispatchError> {
    let Some(policy) = policy else {
        return Ok(None);
    };
    if policy.rules.len() > sandy_api::egress::MAX_EGRESS_RULES {
        return Err(DispatchError::EgressPolicyInvalid(format!(
            "{} rules: a policy takes at most {}",
            policy.rules.len(),
            sandy_api::egress::MAX_EGRESS_RULES
        )));
    }
    let rules = policy
        .rules
        .iter()
        .map(|rule| {
            let host_len = rule.host.strip_suffix('.').unwrap_or(&rule.host).len();
            if host_len > sandy_api::egress::MAX_EGRESS_HOST_LEN {
                return Err(DispatchError::EgressPolicyInvalid(format!(
                    "a host of {host_len} bytes: a host takes at most {}",
                    sandy_api::egress::MAX_EGRESS_HOST_LEN
                )));
            }
            let port = u16::try_from(rule.port).ok().filter(|port| *port != 0).ok_or_else(|| {
                DispatchError::EgressPolicyInvalid(format!(
                    "port {} of `{}` is not a TCP port in 1..=65535",
                    rule.port, rule.host
                ))
            })?;
            if rule.host.is_empty() {
                return Err(DispatchError::EgressPolicyInvalid(format!(
                    "a rule for port {port} has no host"
                )));
            }
            Ok(sandy_api::egress::EgressRule {
                host: rule.host.clone(),
                port,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(sandy_api::egress::AllowList { rules }))
}

/// If the selected agent profile requires read-only directory authentication (`ro-input-dir`)
/// and the caller did not explicitly provide that input, resolve and auto-stage it from the host's
/// operator secrets directory (`SANDY_OPERATOR_SECRETS_DIR` or `$SANDY_ACP_STACK_DIR/operator-secrets`).
pub fn stage_profile_ro_auth_dir(
    run_inputs: &mut Vec<Input>,
    selected_profile: Option<&sandy_guest_template::agent_profiles::AgentProfile>,
    get: impl Fn(&str) -> Option<String>,
) -> Result<(), DispatchError> {
    let Some(profile) = selected_profile else {
        return Ok(());
    };
    if profile.runtime.auth.kind != "ro-input-dir" {
        return Ok(());
    }
    let auth_name = profile.runtime.auth.name.trim();
    if auth_name.is_empty() {
        return Ok(());
    }

    if run_inputs.iter().any(|i| i.name == auth_name) {
        return Ok(());
    }

    if auth_name == "."
        || auth_name == ".."
        || !auth_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(DispatchError::AgentProfile(format!(
            "invalid profile auth name {auth_name:?}: must be a single safe path component"
        )));
    }

    let auth_dir = if let Some(dir) = get("SANDY_OPERATOR_SECRETS_DIR")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        PathBuf::from(dir).join(auth_name)
    } else if let Some(acp_stack) = get("SANDY_ACP_STACK_DIR")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        PathBuf::from(acp_stack).join("operator-secrets").join(auth_name)
    } else {
        return Err(DispatchError::AgentProfile(format!(
            "profile {:?} requires auth input {:?} (ro-input-dir), but neither SANDY_OPERATOR_SECRETS_DIR nor \
             SANDY_ACP_STACK_DIR is configured",
            profile.name, auth_name
        )));
    };

    if !auth_dir.exists() {
        return Err(DispatchError::AgentProfile(format!(
            "profile {:?} requires auth input {:?} at {}, but directory does not exist",
            profile.name,
            auth_name,
            auth_dir.display()
        )));
    }

    sandy_fsutil::validate_private_dir(&auth_dir).map_err(|e| {
        DispatchError::AgentProfile(format!(
            "profile auth dir {} is invalid (must be private 0700 non-symlink owned by current user): {e}",
            auth_dir.display()
        ))
    })?;

    run_inputs.push(Input {
        root: None,
        host: auth_dir,
        name: auth_name.to_owned(),
        guest_path: None,
    });

    Ok(())
}

/// Resolve LLM routes and merge broker LLM credentials into `Option<ProxyCredentials>`.
///
/// Routes come from the broker only: the agent profile's `broker_targets` and the proxy credential spec's
/// `llm_targets` (#1014). With neither, a run has no LLM route; the retired host-file loader is never a fallback
/// (#1012), so the proxy's `404` names the missing target instead of a key file serving it.
pub fn resolve_llm_routes_and_credentials(
    selected_profile: Option<&sandy_guest_template::agent_profiles::AgentProfile>,
    allow: Option<&sandy_api::egress::AllowList>,
    staged_secret_names: &[String],
    existing_credentials: Option<ProxyCredentials>,
    spec_llm_targets: &[sandy_api::llm::LlmTarget],
    job_id: &str,
    get: impl Fn(&str) -> Option<String>,
) -> Result<(Vec<sandy_egress_proxy::LlmRoute>, Option<ProxyCredentials>), DispatchError> {
    const FORBIDDEN_LLM_SECRETS: &[&str] = &[
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
        "LLM_GATEWAY_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
    ];
    for s in staged_secret_names {
        let leaf = s.rsplit('/').next().unwrap_or(s);
        if FORBIDDEN_LLM_SECRETS.iter().any(|b| leaf.eq_ignore_ascii_case(b)) {
            return Err(DispatchError::LlmRoutes(format!(
                "INV-1 violation: LLM secret {leaf} must never be staged into guest secrets share"
            )));
        }
    }

    for knob in crate::capability::DEPRECATED_HOST_SECRET_KNOBS {
        if get(knob).is_some() {
            return Err(DispatchError::LlmRoutes(format!(
                "deprecated host-file environment variable {knob} is set: host-file secrets were retired in favor of \
                 the unified credential-broker (SANDY_CRED_*) (INV-8)"
            )));
        }
    }

    let Some(allow_list) = allow else {
        sandy_egress_proxy::validate_llm_routes_from_env(staged_secret_names)
            .map_err(|e| DispatchError::LlmRoutes(format!("host LLM proxy routes: {e}")))?;
        return Ok((Vec::new(), existing_credentials));
    };

    let memory_target =
        get("SANDY_MEMORY_BROKER_TARGET").unwrap_or_else(|| "memory-sandbox.apps.int.kauki.xyz".to_string());

    let non_memory_broker_targets: Vec<String> = selected_profile
        .map(|p| p.broker_targets.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t != &memory_target)
        .collect();

    let broker_cfg = BrokerConfig::from_get(&get).map_err(DispatchError::CredentialBrokerUnavailable)?;

    if !non_memory_broker_targets.is_empty() || !spec_llm_targets.is_empty() {
        let Some(broker_cfg) = broker_cfg else {
            return Err(DispatchError::CredentialBrokerUnavailable(
                "the run requires broker LLM targets but credential broker is unconfigured (SANDY_CRED_* required; \
                 legacy host secrets are retired, INV-8)"
                    .to_string(),
            ));
        };
        if !broker_cfg.key_path.exists() {
            return Err(DispatchError::CredentialBrokerUnavailable(format!(
                "SANDY_CRED_KEY `{}` does not exist",
                broker_cfg.key_path.display()
            )));
        }
        let ca_path = broker_cfg
            .ca_path
            .filter(|ca| !ca.as_os_str().to_string_lossy().trim().is_empty())
            .ok_or_else(|| {
                DispatchError::CredentialBrokerUnavailable(
                    "SANDY_CRED_CA is unset: the egress proxy trusts only the broker CA it is given".to_string(),
                )
            })?;

        // Fail-closed INV-2 enforcement: every broker LLM target must be permitted by the effective egress allow-list
        // even when a broker lease omits RouteSpec (token-only lease).
        let egress_policy = sandy_egress_proxy::Policy::from_allow_list(allow_list)
            .map_err(|e| DispatchError::LlmRoutes(format!("invalid egress allow-list: {e}")))?;
        let spec_hosts = spec_llm_targets.iter().map(|t| t.provider.broker_target());
        for target in non_memory_broker_targets.iter().map(String::as_str).chain(spec_hosts) {
            let host = sandy_egress_proxy::classify_host(target)
                .ok_or_else(|| DispatchError::LlmRoutes(format!("invalid broker target host: {target:?}")))?;
            if egress_policy
                .check(&sandy_egress_proxy::Target { host, port: 443 })
                .is_err()
            {
                return Err(DispatchError::LlmRoutes(format!(
                    "broker target {target}:443 is not permitted by the active egress allow-list"
                )));
            }
        }

        let mut llm_routes = Vec::new();
        let mut credential_routes = Vec::new();
        let mut seen_prefixes = std::collections::HashSet::new();

        // Process known direct provider targets first so custom gateways only fill unclaimed prefixes regardless of
        // alphabetical host ordering.
        let direct_provider = |t: &str| {
            sandy_api::llm::LlmProvider::ALL
                .into_iter()
                .find(|p| p.broker_target() == t)
        };
        let is_direct_provider = |t: &str| direct_provider(t).is_some();
        let mut direct_targets: Vec<&str> = non_memory_broker_targets
            .iter()
            .map(String::as_str)
            .filter(|t| is_direct_provider(t))
            .collect();
        direct_targets.sort_unstable();
        let mut gateway_targets: Vec<&str> = non_memory_broker_targets
            .iter()
            .map(String::as_str)
            .filter(|t| !is_direct_provider(t))
            .collect();
        gateway_targets.sort_unstable();

        for target in direct_targets.into_iter().chain(gateway_targets) {
            match direct_provider(target) {
                Some(provider) => {
                    if seen_prefixes.insert(provider.prefix()) {
                        let (route, lease) = provider_llm_route(provider, Vec::new());
                        llm_routes.push(route);
                        credential_routes.push(lease);
                    }
                }
                None => {
                    let custom_gateway = target;
                    let gw_routes = [
                        ("/anthropic", LlmAuthHeader::AuthorizationBearer, "kv"),
                        ("/openai", LlmAuthHeader::AuthorizationBearer, "kv"),
                        ("/gemini", LlmAuthHeader::XGoogApiKey, "kv"),
                        ("/openrouter/api", LlmAuthHeader::AuthorizationBearer, "kv"),
                    ];
                    for (prefix, auth_header, source) in gw_routes {
                        if seen_prefixes.insert(prefix) {
                            llm_routes.push(LlmRoute::Source(LlmSourceRoute {
                                prefix: prefix.to_string(),
                                upstream: format!("https://{custom_gateway}"),
                                auth_header,
                                source: RouteSource::Broker,
                                models: Vec::new(),
                            }));
                            credential_routes.push(BrokerCredentialRoute {
                                prefix: prefix.to_string(),
                                source: source.to_string(),
                                target: custom_gateway.to_string(),
                            });
                        }
                    }
                }
            }
        }

        // The spec's targets: known providers only, so the upstream is never a host the job picked. A prefix the agent
        // profile already claims is refused, not merged: one of the two model lists would go unenforced.
        for target in spec_llm_targets {
            if !seen_prefixes.insert(target.provider.prefix()) {
                return Err(DispatchError::LlmRoutes(format!(
                    "LLM target {} and the agent profile's broker_targets both claim route {}",
                    target.provider,
                    target.provider.prefix()
                )));
            }
            let (route, lease) = provider_llm_route(target.provider, target.models.clone());
            llm_routes.push(route);
            credential_routes.push(lease);
        }

        llm_routes.sort_by(|a, b| a.prefix().cmp(b.prefix()));
        credential_routes.sort_by(|a, b| a.prefix.cmp(&b.prefix));

        let mut proxy_credentials = existing_credentials;
        if let Some(ref mut creds) = proxy_credentials {
            creds.llm_routes.extend(credential_routes);
        } else {
            proxy_credentials = Some(ProxyCredentials {
                broker_url: broker_cfg.url,
                ca_path,
                client_cert_path: broker_cfg.cert_path,
                client_key_path: broker_cfg.key_path,
                run_id: job_id.to_owned(),
                profile: selected_profile.map(|p| p.name.clone()),
                forge: None,
                llm_routes: credential_routes,
                // Matches `proxy_credentials_from`: a dispatched job can be attached and suspend its initial timeout;
                // the proxy's parent-death exit and backend teardown bound lease lifetime instead.
                max_run_secs: None,
            });
        }

        Ok((llm_routes, proxy_credentials))
    } else {
        // No broker target: no LLM route. The host-file loader is retired and never a fallback (#1012, #1014).
        Ok((Vec::new(), existing_credentials))
    }
}

/// Parse a string capability (`read-code`, `write-code`, `read-pr`, `write-pr`) into [`sandy::Capability`].
fn parse_capability(s: &str) -> Result<sandy::Capability, DispatchError> {
    match s {
        "read-code" => Ok(sandy::Capability::ReadCode),
        "write-code" => Ok(sandy::Capability::WriteCode),
        "read-pr" => Ok(sandy::Capability::ReadPr),
        "write-pr" => Ok(sandy::Capability::WritePr),
        other => Err(DispatchError::CredentialCapabilityInvalid(other.to_string())),
    }
}

fn repo_matches_ceiling(req: &str, allowed: &str) -> bool {
    let req_bare = bare_repo(req);
    let allowed_bare = bare_repo(allowed);

    if !req_bare.eq_ignore_ascii_case(&allowed_bare) {
        return false;
    }

    let req_org = req.rsplit_once('/').map(|(org, _)| org);
    let allowed_org = allowed.rsplit_once('/').map(|(org, _)| org);

    match (req_org, allowed_org) {
        (Some(ro), Some(ao)) => ro.eq_ignore_ascii_case(ao),
        _ => true,
    }
}

/// Validate that every requested repo in `spec.repos` is permitted by `allowed_repos` (INV-5 ceiling check).
fn check_credential_ceiling(
    spec: &sandy_executor_proto::CredentialSpec,
    allowed_repos: &[String],
) -> Result<(), DispatchError> {
    if allowed_repos.is_empty() || spec.repos.is_empty() {
        return Ok(());
    }
    let mut disallowed = Vec::new();
    for req in &spec.repos {
        if !allowed_repos.iter().any(|allowed| repo_matches_ceiling(req, allowed)) {
            disallowed.push(req.clone());
        }
    }
    if !disallowed.is_empty() {
        return Err(DispatchError::CredentialCeilingExceeded {
            requested: disallowed,
            allowed: allowed_repos.to_vec(),
        });
    }
    Ok(())
}

/// Mint a scoped credential using the executor host's own SPIFFE cert and stage it into a private 0700 dir.
pub fn mint_executor_credential_from(
    spec: &sandy_executor_proto::CredentialSpec,
    get: impl Fn(&str) -> Option<String>,
) -> Result<CredentialBracket, DispatchError> {
    let capabilities = if spec.capabilities.is_empty() {
        vec![sandy::Capability::ReadCode]
    } else {
        spec.capabilities
            .iter()
            .map(|c| parse_capability(c))
            .collect::<Result<Vec<_>, _>>()?
    };

    let config = BrokerConfig::from_get(get)
        .map_err(DispatchError::CredentialBrokerUnavailable)?
        .ok_or_else(|| {
            DispatchError::CredentialBrokerUnavailable(
                "no credential broker configured on this host (SANDY_CRED_BROKER_URL unset)".to_string(),
            )
        })?;

    check_credential_ceiling(spec, &config.targets)?;

    let effective_repos = if spec.repos.is_empty() {
        config.targets.clone()
    } else {
        spec.repos.clone()
    };

    let scope = sandy::Scope {
        targets: effective_repos.into_iter().map(sandy::Target).collect(),
        capabilities,
    };

    let provider: Arc<dyn sandy::CredentialProvider + Send + Sync> = Arc::new(
        BrokerCredentialProvider::new(
            &config.url,
            if spec.target.is_empty() {
                &config.target
            } else {
                &spec.target
            },
            &config.cert_path,
            &config.key_path,
            config.ca_path.as_deref(),
        )
        .map_err(|e| DispatchError::CredentialBrokerUnavailable(e.to_string()))?,
    );

    let staging_dir = sandy_fsutil::private_staging_dir("cred")
        .map_err(|e| DispatchError::CredentialMint(format!("create private staging dir: {e}")))?;
    let (dev, ino) = staging_dir
        .dev_ino()
        .map_err(|e| DispatchError::CredentialMint(format!("fingerprint staging dir: {e}")))?;
    let staging_path = staging_dir.path().to_path_buf();
    drop(staging_dir);

    let target = StagingTarget {
        dir: staging_path.clone(),
        fingerprint: DirFingerprint { dev, ino },
        secret_name: "GITHUB_TOKEN".to_string(),
        remove_dir_on_revoke: true,
    };

    let bracket =
        CredentialBracket::mint_and_stage(provider, &scope, target, sandy::MAX_TTL_SECS, Duration::from_secs(10))
            .map_err(|e| {
                let _ = std::fs::remove_dir(&staging_path);
                DispatchError::CredentialMint(e.to_string())
            })?;

    Ok(bracket)
}

/// Mint a scoped credential using environment variables (`SANDY_CRED_*`).
pub fn mint_executor_credential(
    spec: &sandy_executor_proto::CredentialSpec,
) -> Result<CredentialBracket, DispatchError> {
    mint_executor_credential_from(spec, |k| std::env::var(k).ok())
}

/// Whether `err`'s anyhow chain carries an [`std::io::Error`] of kind
/// [`std::io::ErrorKind::TimedOut`] — `run_with_deadline`'s own signal
/// (`sandy_guest_template::flake_wrap`) for a `nix` child killed at its
/// deadline, surfaced through `with_context` wrapping on its way back up
/// through `resolve_flake_template`.
fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io_err| io_err.kind() == std::io::ErrorKind::TimedOut)
}

/// `timeout_secs`'s default AND ceiling (manifest-parity #480, `sandyd.md`
/// §19): a manifest requesting more than [`STAGE1_TIMEOUT_SECS`] is clamped
/// to it, never honored past the host's own bound; a manifest requesting
/// none gets the ceiling itself as the default (today's unchanged behavior).
fn clamp_timeout_secs(requested: Option<u32>) -> u32 {
    requested.map_or(STAGE1_TIMEOUT_SECS, |t| t.min(STAGE1_TIMEOUT_SECS))
}

/// Convert `Dispatch.inputs` into the backend's own `Input` shape (#496,
/// decision 21). A pure field copy: the orchestrator only ever forwards a
/// non-empty list to a host that declared `shares_submitter_filesystem`, so
/// `host` names a path that's valid right here.
fn to_run_inputs(inputs: &[sandy_executor_proto::Input]) -> Vec<Input> {
    inputs
        .iter()
        .map(|i| Input {
            root: i.root.as_deref().map(PathBuf::from),
            host: PathBuf::from(&i.host),
            name: i.name.clone(),
            guest_path: i.guest_path.as_deref().map(PathBuf::from),
        })
        .collect()
}

/// Convert `Dispatch.outputs` into the backend's own `Output` shape.
fn to_run_outputs(outputs: &[sandy_executor_proto::Output]) -> Vec<Output> {
    outputs
        .iter()
        .map(|o| Output {
            root: o.root.as_deref().map(PathBuf::from),
            name: o.name.clone(),
            dest: PathBuf::from(&o.dest),
        })
        .collect()
}

/// Convert `Dispatch.secrets` into the backend's own `SecretRef` shape. Always
/// a file source — the only shape a `SecretRef` ever crosses this wire as
/// (`SecretSource::Fd` has no wire representation, same as the CLI's own
/// `--secret NAME=@PATH` grammar).
fn to_run_secrets(secrets: &[sandy_executor_proto::SecretRef]) -> Vec<SecretRef> {
    secrets
        .iter()
        .map(|s| SecretRef {
            root: s.root.as_deref().map(PathBuf::from),
            name: s.name.clone(),
            source: SecretSource::File(PathBuf::from(&s.host_path)),
        })
        .collect()
}

/// Set `control`'s deadline to a fresh `timeout_secs`-second budget from now.
/// `RunSpec.timeout_secs` only seeds a *newly constructed* `RunControl`
/// (`impls/local/src/process.rs`'s own doc) — every backend actually
/// enforces the budget by reading `spec.control` live, so a manifest's
/// clamped request has to reach the ALREADY-CONSTRUCTED `control`
/// `handle_dispatch`'s caller passed in, not merely `RunSpec.timeout_secs`
/// itself. Used right after decode (both branches), and again after a VM
/// dispatch's flake resolution (up to `FLAKE_RESOLVE_TIMEOUT_SECS`, longer
/// than `STAGE1_TIMEOUT_SECS`) to undo however much of the original budget
/// that resolution step ate into (CodeRabbit on #344). Delegates to
/// [`RunControl::set_deadline_if_finite`] for the check-then-set as ONE
/// locked operation: a suspended (attached) control is left alone, since
/// "unlimited while attached" already covers it, and doing the check and the
/// set as two separate calls would race a concurrent `suspend_deadline()`
/// landing in between them, silently reinstating a deadline attach just
/// lifted (CodeRabbit on #487).
fn set_deadline_from_timeout_secs(control: &RunControl, timeout_secs: u32) {
    control.set_deadline_if_finite(std::time::Instant::now() + std::time::Duration::from_secs(u64::from(timeout_secs)));
}

/// The `SANDY_HISTORY_LINES` env entry for a flake/v1 dispatch's
/// `RunSpec.env` (epic #340, phase 6): names, for whichever guest-agent code
/// wraps the job in tmux (phase 1), the scrollback/transcript line bound the
/// submitter asked for (or
/// [`sandy_guest_template::manifest::default_history_lines`] if they didn't).
///
/// `impls/vm` forwards this one entry to the guest agent (#398); no other `RunSpec.env` entry crosses.
fn history_lines_env(history_lines: u32) -> [(String, String); 1] {
    [("SANDY_HISTORY_LINES".to_owned(), history_lines.to_string())]
}

/// The env an argv/v1 run carries: the submitter's entries without `SANDY_SERVICE`. The argv manifest has no
/// service, so a submitter-set key would reach the agent's probe and port relay unvalidated (#589 review).
fn process_run_env(env: &[(String, String)]) -> Vec<(String, String)> {
    env.iter()
        .filter(|(key, _)| key != sandy_api::agent::SERVICE_ENV)
        .cloned()
        .collect()
}

/// The longest `SANDY_SERVICE` value the executor sends. The guest console takes the agent's command as one
/// line, shell-quoted and base64-encoded (about 4095 bytes in canonical mode), and quoting and encoding grow a
/// value by up to a factor of 4, so a larger spec plus the job's own argv could be cut mid-argument. A typical
/// spec is a few hundred bytes.
const MAX_SERVICE_ENV_BYTES: usize = 1024;

/// The env a flake/v1 run carries: the submitter's own entries, then the plumbing entries the executor owns.
///
/// The executor's keys (`SANDY_HISTORY_LINES`, `SANDY_SERVICE`) are removed from the submitter's entries first:
/// without that, a manifest with `service: None` could set `SANDY_SERVICE` itself and reach the agent's probe
/// with a spec `validate_service` never saw (#589 review).
///
/// # Errors
/// [`DispatchError::MalformedManifest`] if the service spec cannot be encoded or exceeds
/// [`MAX_SERVICE_ENV_BYTES`].
fn flake_run_env(
    decoded: &sandy_guest_template::manifest::FlakeManifestV1,
) -> Result<Vec<(String, String)>, DispatchError> {
    let mut env: Vec<(String, String)> = decoded
        .env
        .iter()
        .filter(|(key, _)| key != "SANDY_HISTORY_LINES" && key != sandy_api::agent::SERVICE_ENV)
        .cloned()
        .collect();
    env.extend(history_lines_env(decoded.history_lines));
    if let Some(service) = &decoded.service
        && service.restart != sandy_guest_template::manifest::RestartPolicy::Never
    {
        return Err(DispatchError::MalformedManifest(format!(
            "service restart policy {:?} is not implemented yet; refused rather than ignored",
            service.restart
        )));
    }
    let service = service_env(decoded.service.as_ref())
        .map_err(|e| DispatchError::MalformedManifest(format!("the service spec: {e}")))?;
    if let Some((_, value)) = &service
        && value.len() > MAX_SERVICE_ENV_BYTES
    {
        return Err(DispatchError::MalformedManifest(format!(
            "the service spec is {} bytes, over the {MAX_SERVICE_ENV_BYTES} byte limit",
            value.len()
        )));
    }
    env.extend(service);
    Ok(env)
}

/// The `SANDY_SERVICE` env entry for a flake/v1 dispatch that declares a service (#589): the spec as JSON for
/// the guest agent's probe loop. `None` for a plain job. `impls/vm` forwards this entry like the history bound.
///
/// # Errors
/// `serde_json`'s error if the spec cannot be serialized (it cannot in practice).
fn service_env(
    service: Option<&sandy_guest_template::manifest::ServiceSpec>,
) -> Result<Option<(String, String)>, serde_json::Error> {
    service
        .map(|spec| Ok((sandy_api::agent::SERVICE_ENV.to_owned(), serde_json::to_string(spec)?)))
        .transpose()
}

/// An `argv/v1` manifest's decoded shape (manifest-parity #480, `sandyd.md`
/// §19): a bare `["cmd", "arg", ...]` array still decodes, with every field
/// but `command` absent — the backward-compat form `scripts/cross-machine-
/// smoke.sh`, the host-executor manual smoke test, and `README.md`'s own
/// usage example all construct by hand against a real remote host-executor.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArgvManifestV1Fields {
    command: Vec<String>,
    #[serde(default)]
    env: Vec<(String, String)>,
    #[serde(default)]
    cpu: Option<u32>,
    #[serde(default)]
    mem: Option<u32>,
    #[serde(default)]
    timeout_secs: Option<u32>,
}

/// The wire shape `argv/v1` accepts: the historical bare array, or the
/// object form carrying the manifest-parity fields. `untagged` tries each
/// variant in order; a JSON array only ever matches [`Self::Bare`], a JSON
/// object only ever matches [`Self::Full`] — the two shapes never collide.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
enum ArgvManifestV1Wire {
    Bare(Vec<String>),
    Full(ArgvManifestV1Fields),
}

/// An `argv/v1` manifest, normalized to one shape regardless of which wire
/// form it decoded from.
#[derive(Debug, Clone, PartialEq)]
pub struct ArgvManifest {
    /// The command and its arguments, `argv[0]` first.
    pub command: Vec<String>,
    /// Extra environment entries for the job (manifest-parity #480). Merged
    /// ahead of the plumbing env `ProcessBackend` itself sets (share dirs,
    /// the containment passthrough list), which always applies last and
    /// wins a key collision.
    pub env: Vec<(String, String)>,
    /// A request for vCPUs; `None` keeps the backend's own default.
    pub cpu: Option<u32>,
    /// A request for memory in MiB; `None` keeps the backend's own default.
    pub mem: Option<u32>,
    /// A request for the run's wall-clock budget in seconds, clamped to the
    /// host's ceiling ([`STAGE1_TIMEOUT_SECS`]). `None` keeps the host's
    /// default.
    pub timeout_secs: Option<u32>,
}

/// Decode `Dispatch.manifest` into the argv (plus manifest-parity fields)
/// this host will run, per `manifest_encoding`. The only encoding stage 1
/// understands is [`MANIFEST_ENCODING_ARGV_V1`]; anything else — including
/// an empty tag — is refused rather than guessed at.
///
/// # Errors
/// See [`DispatchError`]'s `UnrecognizedManifestEncoding`,
/// `MalformedManifest`, and `EmptyCommand` variants.
pub fn decode_argv_manifest(manifest_encoding: &str, manifest: &[u8]) -> Result<ArgvManifest, DispatchError> {
    if manifest_encoding != MANIFEST_ENCODING_ARGV_V1 {
        return Err(DispatchError::UnrecognizedManifestEncoding(
            manifest_encoding.to_owned(),
        ));
    }
    let wire: ArgvManifestV1Wire =
        serde_json::from_slice(manifest).map_err(|e| DispatchError::MalformedManifest(e.to_string()))?;
    let decoded = match wire {
        ArgvManifestV1Wire::Bare(command) => ArgvManifest {
            command,
            env: Vec::new(),
            cpu: None,
            mem: None,
            timeout_secs: None,
        },
        ArgvManifestV1Wire::Full(fields) => ArgvManifest {
            command: fields.command,
            env: fields.env,
            cpu: fields.cpu,
            mem: fields.mem,
            timeout_secs: fields.timeout_secs,
        },
    };
    if decoded.command.is_empty() {
        return Err(DispatchError::EmptyCommand);
    }
    Ok(decoded)
}

/// Decode `Dispatch.manifest` into a
/// [`sandy_guest_template::manifest::FlakeManifestV1`], per
/// `manifest_encoding`. The only encoding this branch understands is
/// [`MANIFEST_ENCODING_FLAKE_V1`]; anything else — including an empty tag —
/// is refused rather than guessed at. Unlike [`decode_argv_manifest`], an
/// empty `command` is valid here (it means "boot the template's default
/// command", the same convention `sandy run --flake` itself uses).
///
/// # Errors
/// See [`DispatchError`]'s `UnrecognizedManifestEncoding` and
/// `MalformedManifest` variants.
fn decode_flake_dispatch_manifest(
    manifest_encoding: &str,
    manifest: &[u8],
) -> Result<sandy_guest_template::manifest::FlakeManifestV1, DispatchError> {
    if manifest_encoding != MANIFEST_ENCODING_FLAKE_V1 {
        return Err(DispatchError::UnrecognizedManifestEncoding(
            manifest_encoding.to_owned(),
        ));
    }
    let decoded = sandy_guest_template::manifest::decode_flake_manifest(manifest)
        .map_err(|e| DispatchError::MalformedManifest(e.to_string()))?;
    if decoded.service.is_some() {
        return Err(DispatchError::ServiceNotSupported);
    }
    Ok(decoded)
}

/// Re-check the dispatch's required isolation class against this host's
/// actual, freshly probed containment — independent of whatever placement
/// decision the orchestrator already made. #269's spec is explicit that this
/// is defense in depth: "the executor re-checks it independently before
/// running anything ... never trust the orchestrator's placement decision
/// alone for a fail-closed security gate." Reuses
/// [`sandy::admits_untrusted`], the same gate `ProcessBackend` itself relies
/// on, rather than a second, narrower or broader copy of the same decision.
///
/// `kind` is the sandbox kind the dispatch runs on. Untrusted jobs are VM-only
/// (#150), so an untrusted job passes only with `Vm`.
///
/// # Errors
/// [`DispatchError::IsolationClassNotSatisfied`] if `required` is
/// `Untrusted` and [`admits_untrusted`] refuses `kind`, or if `required` is
/// the zero/unspecified value — an unspecified class is never treated as the
/// weaker "trusted".
pub fn check_isolation_class(
    required: IsolationClass,
    kind: ApiSandboxKind,
    containment_status: &ContainmentStatus,
) -> Result<(), DispatchError> {
    let satisfied = match required {
        IsolationClass::Trusted => true,
        IsolationClass::Untrusted => admits_untrusted(kind, containment_status),
        IsolationClass::Unspecified => false,
    };
    if satisfied {
        Ok(())
    } else {
        Err(DispatchError::IsolationClassNotSatisfied { required })
    }
}

// The run-id + link-token prefix encoding (decision 6's mesh-accept-loop
// demux) is a shared wire seam between this crate and sandyd's accept loop
// (#279) — per infra-f3's ruling, it lives in sandy-executor-proto (both
// sides already depend on it) as encode_remote_link_prefix/
// decode_remote_link_prefix, with its own round-trip test there.

/// Stage 1's fixed per-run timeout (#269, D4). With the orchestrator→host
/// `Cancel` message deferred (no mid-run teardown in M2), this default is
/// the ONLY teardown trigger a dispatched job gets: a hung job without it
/// would wedge the host indefinitely. Matches `sandy-cli`'s own local-run
/// default (not imported — that's a CLI-local constant, this is the
/// dispatch path's own; they simply agree today, by architect ruling, not
/// by sharing a constant).
pub(crate) const STAGE1_TIMEOUT_SECS: u32 = 300;

/// Budget for resolving a `flake/v1` job's guest template on THIS host
/// (#332, CodeRabbit finding on PR #333): kind-detection probes plus the
/// guest-wrapper's `nix build`/`nix eval`, all as one shared deadline (see
/// `sandy_guest_template::resolve_flake_template`'s own doc). Deliberately
/// NOT [`STAGE1_TIMEOUT_SECS`] — a cold Nix store has to fetch the flake and
/// its inputs and build the wrapper's runner derivation before the guest
/// even boots, which can legitimately take longer than one sandbox run, and
/// a successful resolve should still leave the full run timeout available to
/// the job it then boots, not a budget already partly spent resolving it.
/// Without this (the unpatched behavior this finding describes): an
/// unresponsive git remote or a stalled substituter blocks
/// `run_dispatch_loop`'s sequential processing indefinitely — no
/// `JobResult` is ever sent, so the job stays `Running` forever and every
/// later dispatch to this host (including unrelated `argv/v1` jobs) queues
/// behind it.
const FLAKE_RESOLVE_TIMEOUT_SECS: u64 = 600;

/// A full dispatch-handling failure, refused before or during the run.
#[derive(Debug, thiserror::Error)]
pub enum HandleDispatchError {
    /// The manifest didn't decode, or the isolation class isn't satisfied —
    /// refused before a [`ProcessBackend`] is ever constructed.
    #[error(transparent)]
    Dispatch(#[from] DispatchError),
    /// `Dispatch.backend` named a sandbox kind this host-executor cannot
    /// actually run: `Unspecified`/an unrecognized value always; `Vm` when
    /// [`crate::capability::detect_vm_capability`]'s fresh re-probe says this
    /// host cannot (#332 — never silently run it through `ProcessBackend`,
    /// or `QemuBackend` without a real qemu/kvm/vsock boundary, anyway).
    #[error("backend {0:?} is not supported by this host-executor")]
    UnsupportedBackend(i32),
    /// `Dispatch.link_token` was not exactly
    /// `sandy_executor_proto::REMOTE_LINK_TOKEN_LEN` bytes — refused here
    /// rather than silently truncated or zero-padded into a prefix the
    /// orchestrator's accept loop would then decode wrong.
    #[error("link_token is {0} bytes, expected {REMOTE_LINK_TOKEN_LEN}")]
    InvalidLinkTokenLength(usize),
    /// `Dispatch.forward_back` was not a parseable socket address.
    #[error("forward_back {0:?} is not a valid socket address")]
    InvalidForwardBack(String),
    /// The run id was implausibly large to prefix (see
    /// `sandy_executor_proto::encode_remote_link_prefix`).
    #[error("encoding the run-id+token prefix: {0}")]
    PrefixEncoding(#[from] sandy_executor_proto::EncodeRemoteLinkPrefixError),
    /// Launching or running the sandbox failed.
    #[error("running the sandbox: {0}")]
    Backend(#[from] BackendError),
    /// `Dispatch.data_link_token` was neither empty nor exactly `REMOTE_LINK_TOKEN_LEN` bytes.
    #[error("data_link_token is {0} bytes, expected {REMOTE_LINK_TOKEN_LEN} or none")]
    InvalidDataLinkTokenLength(usize),
    /// The inputs could not be pulled over the data link (#482). The job never booted: this is a transfer failure,
    /// a cancel or a deadline during the pull, never a guest failure.
    #[error("staging the inputs from the data link: {0}")]
    DataLink(#[from] crate::input_stage::StageError),
    /// The staging root for the job's outputs could not be created (#482). The job never ran.
    #[error("staging the outputs: {0}")]
    OutputStaging(#[source] std::io::Error),
}

impl HandleDispatchError {
    /// The `JobResult` message that reports this failure for `job_id` (#762). A deadline or the total cap passing
    /// during the input pull is a timeout; every other failure is a plain one, and a cancel keeps its own stable text
    /// (sandyd already knows it cancelled).
    #[must_use]
    pub fn result_message(&self, job_id: String) -> sandy_executor_proto::HostExecutorMessage {
        let mut message = crate::run::failure_result_message(job_id, self.to_string());
        if matches!(
            self,
            Self::DataLink(
                crate::input_stage::StageError::DeadlinePassed | crate::input_stage::StageError::TotalCapExceeded
            )
        ) && let Some(sandy_executor_proto::host_executor_message::Op::Result(result)) = &mut message.op
        {
            result.timed_out = true;
        }
        message
    }
}

/// The executor's egress report for a run that carried an egress policy (A2b of #483): the same outcome the direct
/// path's receipt reads, `sandy::proxy_receipt_result`, in its wire shape. `PROXIED` only when the per-run egress
/// proxy served a booted guest; a refusal before boot or a guest that never booted is `FAILED` with the reason.
#[must_use]
pub fn egress_report(run: &Result<Outcome, BackendError>) -> sandy_executor_proto::EgressReport {
    use sandy_executor_proto::EgressState;
    let (state, reason) = match sandy::proxy_receipt_result(run) {
        Ok(sandy::EgressOutcome::Proxied | sandy::EgressOutcome::Enforced) => (EgressState::Proxied, None),
        Ok(sandy::EgressOutcome::Unenforced { reason }) => (EgressState::Unenforced, Some(reason)),
        Err(reason) => (EgressState::Failed, Some(reason)),
    };
    sandy_executor_proto::EgressReport {
        state: state.into(),
        reason,
    }
}

/// What a dispatch produced: the physical outcome, and whether the job's outputs went back over the data link.
#[derive(Debug)]
pub struct Dispatched {
    /// The physical outcome of the run.
    pub outcome: Outcome,
    /// True when the outputs were sent over the data link (even if the send failed), so the orchestrator must wait
    /// for them before it records the job as finished (#482).
    pub outputs_follow: bool,
    /// What the executor observed of the egress boundary: `Some` only for a run that carried a policy.
    pub egress: Option<sandy_executor_proto::EgressReport>,
}

/// Plan where a remote job's outputs are collected: `None` for a local dispatch (no data link) or a job with no
/// outputs, otherwise a private staging root.
fn stage_outputs(
    declared: &[sandy_executor_proto::Output],
    staged: Option<&StagedInputs>,
) -> Result<Option<OutputStaging>, HandleDispatchError> {
    if staged.is_none() || declared.is_empty() {
        return Ok(None);
    }
    OutputStaging::new(&std::env::temp_dir(), declared)
        .map(Some)
        .map_err(HandleDispatchError::OutputStaging)
}

/// After the run: send the staged outputs over the retained data link and say whether they follow. The staging root
/// and the link go away when this returns, on every path.
fn dispatched(
    outcome: Outcome,
    staged: Option<StagedInputs>,
    staging: Option<OutputStaging>,
    rt: &tokio::runtime::Handle,
    control: &RunControl,
    egress: Option<sandy_executor_proto::EgressReport>,
) -> Dispatched {
    let outputs_follow = match (staged, &staging) {
        (Some(mut staged), Some(staging)) => send_staged_outputs(
            &mut staged.link,
            staging,
            rt,
            control,
            std::time::Duration::from_secs(OUTPUT_SEND_TOTAL_SECS),
        ),
        _ => false,
    };
    Dispatched {
        outcome,
        outputs_follow,
        egress,
    }
}

/// Pull the dispatch's inputs over the data link, if it has one (#482, sandyd.md decision 22). `None` when the token
/// is absent. Blocks on `rt`, so it runs on the blocking thread that runs the dispatch. The returned value owns the
/// staging root and the link: keep it alive across the run and drop it after, on every path.
fn stage_data_link_inputs(
    dispatch: &Dispatch,
    data_link_token: Option<&[u8; REMOTE_LINK_TOKEN_LEN]>,
    forward_back: SocketAddr,
    rt: &tokio::runtime::Handle,
    mesh_tls: &sandy_fabric_local::mesh_link::MeshTlsIdentity,
    control: &RunControl,
) -> Result<Option<StagedInputs>, HandleDispatchError> {
    let Some(token) = data_link_token else {
        return Ok(None);
    };
    let staged = rt.block_on(async {
        let link = dial_data_link(forward_back, &dispatch.job_id, token, mesh_tls, control).await?;
        stage_remote_inputs(
            link,
            &dispatch.inputs,
            &std::env::temp_dir(),
            control,
            std::time::Duration::from_secs(INPUT_PULL_TOTAL_SECS),
            PullLimits::default(),
        )
        .await
    })?;
    Ok(Some(staged))
}

/// Cleans up the per-job ACP socket and directory when dropped.
#[derive(Debug)]
struct AcpCleanupGuard {
    dir: Option<PathBuf>,
    socket: Option<PathBuf>,
}

impl Drop for AcpCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref sock) = self.socket {
            let _ = std::fs::remove_file(sock);
        }
        if let Some(ref dir) = self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Set up the ACP host socket bridge directory and path for a VM dispatch.
fn setup_acp_socket(dispatch: &Dispatch) -> Result<(PathBuf, AcpCleanupGuard), DispatchError> {
    setup_acp_socket_in(dispatch, std::env::var_os("SANDY_ACP_SOCKET_DIR").map(PathBuf::from))
}

fn setup_acp_socket_in(
    dispatch: &Dispatch,
    acp_socket_dir: Option<PathBuf>,
) -> Result<(PathBuf, AcpCleanupGuard), DispatchError> {
    if let Some(ref sock_str) = dispatch.acp_socket
        && !sock_str.is_empty()
    {
        let sock_path = PathBuf::from(sock_str);
        let parent = sock_path
            .parent()
            .ok_or_else(|| DispatchError::AcpSocketDirInvalid("socket path has no parent directory".to_string()))?;
        let _ = sandy_fsutil::OwnedDir::open_private_0700(parent)
            .map_err(|e| DispatchError::AcpSocketDirInvalid(e.to_string()))?;
        tracing::info!(job_id = %dispatch.job_id, acp_socket = %sock_path.display(), "exposing ACP host bridge");
        return Ok((
            sock_path.clone(),
            AcpCleanupGuard {
                dir: None,
                socket: Some(sock_path),
            },
        ));
    }

    let (sock_path, cleanup_dir) = if let Some(base) = acp_socket_dir {
        if !base.is_absolute() {
            return Err(DispatchError::AcpSocketDirInvalid(format!(
                "SANDY_ACP_SOCKET_DIR must be an absolute path: {}",
                base.display()
            )));
        }
        let base = std::fs::canonicalize(&base)
            .map_err(|e| DispatchError::AcpSocketDirInvalid(format!("canonicalize {}: {e}", base.display())))?;
        if dispatch.job_id.is_empty()
            || !dispatch
                .job_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(DispatchError::AcpSocketDirInvalid(format!(
                "invalid job id for ACP socket dir: {:?}",
                dispatch.job_id
            )));
        }
        let base_dir = sandy_fsutil::OwnedDir::open_private_0700(&base)
            .map_err(|e| DispatchError::AcpSocketDirInvalid(e.to_string()))?;
        let job_dir = base_dir
            .create_private_dir(&format!("acp-{}", dispatch.job_id))
            .map_err(|e| DispatchError::AcpSocketDirInvalid(e.to_string()))?;
        let p = job_dir.path().to_owned();
        (p.join("acp.sock"), p)
    } else {
        let dir =
            sandy_fsutil::private_staging_dir("acp").map_err(|e| DispatchError::AcpSocketDirInvalid(e.to_string()))?;
        let p = dir.path().to_owned();
        (p.join("acp.sock"), p)
    };

    tracing::info!(job_id = %dispatch.job_id, acp_socket = %sock_path.display(), "exposing ACP host bridge");
    Ok((
        sock_path.clone(),
        AcpCleanupGuard {
            dir: Some(cleanup_dir),
            socket: Some(sock_path),
        },
    ))
}

fn validate_comms_socket(dispatch: &Dispatch) -> Result<Option<PathBuf>, DispatchError> {
    let Some(ref sock_str) = dispatch.comms_socket else {
        return Ok(None);
    };
    if sock_str.is_empty() {
        return Ok(None);
    }
    let sock_path = PathBuf::from(sock_str);
    if !sock_path.is_absolute() {
        return Err(DispatchError::CommsSocketDirInvalid(
            "comms socket path must be absolute".to_string(),
        ));
    }
    let parent = sock_path
        .parent()
        .ok_or_else(|| DispatchError::CommsSocketDirInvalid("socket path has no parent directory".to_string()))?;
    sandy_fsutil::validate_private_dir(parent).map_err(DispatchError::CommsSocketDirInvalid)?;
    tracing::info!(job_id = %dispatch.job_id, comms_socket = %sock_path.display(), "exposing comms relay");
    Ok(Some(sock_path))
}

/// Optional host-executor opt-in (`SANDY_ACP_COMMS_AUTO=1|true|yes`): when an ACP job has no explicit
/// `dispatch.comms_socket`, pair a sibling `comms.sock` inside the same `0700` per-job ACP directory so host-side
/// `xmpp-agent` can expose Streamable HTTP `comms-mcp` over vsock `:5004` without passing host paths over the wire.
fn resolve_comms_socket(
    dispatch: &Dispatch,
    acp_socket: Option<&std::path::Path>,
    auto_flag: Option<&str>,
) -> Result<Option<PathBuf>, DispatchError> {
    if let Some(explicit) = validate_comms_socket(dispatch)? {
        return Ok(Some(explicit));
    }
    let auto_enabled = match auto_flag.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "0" | "false" | "no") => false,
        Some("1" | "true" | "yes") => true,
        Some(bad) => {
            return Err(DispatchError::CommsSocketDirInvalid(format!(
                "SANDY_ACP_COMMS_AUTO={bad:?} is not one of 1, true, yes, 0, false, no (or empty)"
            )));
        }
    };
    if auto_enabled && let Some(acp_sock) = acp_socket {
        let sibling = acp_sock.with_file_name("comms.sock");
        tracing::info!(job_id = %dispatch.job_id, comms_socket = %sibling.display(), "exposing auto-paired comms relay");
        return Ok(Some(sibling));
    }
    Ok(None)
}

fn validate_memory_socket(dispatch: &Dispatch) -> Result<Option<PathBuf>, DispatchError> {
    let Some(ref sock_str) = dispatch.memory_socket else {
        return Ok(None);
    };
    if sock_str.is_empty() {
        return Ok(None);
    }
    let sock_path = PathBuf::from(sock_str);
    if !sock_path.is_absolute() {
        return Err(DispatchError::MemorySocketDirInvalid(
            "memory socket path must be absolute".to_string(),
        ));
    }
    let parent = sock_path
        .parent()
        .ok_or_else(|| DispatchError::MemorySocketDirInvalid("socket path has no parent directory".to_string()))?;
    sandy_fsutil::validate_private_dir(parent).map_err(DispatchError::MemorySocketDirInvalid)?;
    tracing::info!(job_id = %dispatch.job_id, memory_socket = %sock_path.display(), "exposing memory relay");
    Ok(Some(sock_path))
}

/// Plan for acquiring memory proxy credentials via `sandy-broker-client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerMemoryPlan {
    /// Broker connection configuration.
    pub broker_cfg: BrokerConfig,
    /// Upstream target service name.
    pub target: String,
    /// Intersected memory bank mounts.
    pub mounts: Vec<sandy_executor_proto::MemoryBankMount>,
    /// Raw host ceiling rules for memory bank access.
    pub allowed_banks_raw: String,
}

/// Resolved memory proxy execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedMemoryPlan {
    /// Memory proxy not needed or caller provided explicit socket.
    None,
    /// Broker-backed memory proxy token lease.
    Broker(Box<BrokerMemoryPlan>),
}

/// Resolves whether memory access is requested and which credential plan to execute.
pub fn resolve_memory_plan_from(
    dispatch: &Dispatch,
    memory_socket: Option<&Path>,
    memory_proxy_cfg: Option<&crate::memory_proxy::MemoryProxyConfig>,
    profile_wants_memory: bool,
    get: impl Fn(&str) -> Option<String>,
) -> Result<ResolvedMemoryPlan, DispatchError> {
    if memory_socket.is_some() {
        return Ok(ResolvedMemoryPlan::None);
    }

    let memory_requested = dispatch.memory_spec.is_some()
        || profile_wants_memory
        || (dispatch.acp && memory_proxy_cfg.is_some_and(|c| c.auto_enable));

    if !memory_requested {
        return Ok(ResolvedMemoryPlan::None);
    }

    for knob in crate::capability::DEPRECATED_HOST_SECRET_KNOBS {
        if get(knob).is_some() {
            return Err(DispatchError::MemoryToken(format!(
                "deprecated host-file environment variable {knob} is set: host-file secrets were retired in favor of \
                 the unified credential-broker (SANDY_CRED_*) (INV-8)"
            )));
        }
    }

    let broker_cfg = BrokerConfig::from_get(&get).map_err(DispatchError::CredentialBrokerUnavailable)?;

    let Some(broker_cfg) = broker_cfg else {
        return Err(DispatchError::MemoryToken(
            "memory requested but credential broker is not configured (SANDY_CRED_* required; legacy host secrets are \
             retired, INV-8)"
                .to_string(),
        ));
    };

    if !broker_cfg.key_path.exists() {
        return Err(DispatchError::CredentialBrokerUnavailable(format!(
            "SANDY_CRED_KEY `{}` does not exist",
            broker_cfg.key_path.display()
        )));
    }

    let target = get("SANDY_MEMORY_BROKER_TARGET").unwrap_or_else(|| "memory-sandbox.apps.int.kauki.xyz".to_string());
    let allowed_banks_raw = get("SANDY_MEMORY_ALLOWED_BANKS").unwrap_or_default();
    let rules = crate::memory_tokens::BankPolicyRule::parse_allowlist(&allowed_banks_raw)
        .map_err(|e| DispatchError::MemoryToken(format!("SANDY_MEMORY_ALLOWED_BANKS invalid: {e}")))?;

    let mounts = if let Some(ref spec) = dispatch.memory_spec {
        crate::memory_tokens::validate_mounts_against_policy(spec, &rules)
            .map_err(|e| DispatchError::MemoryToken(e.to_string()))?;
        spec.mounts.clone()
    } else {
        let derived: Vec<sandy_executor_proto::MemoryBankMount> = rules
            .iter()
            .filter(|r| !r.pattern.contains('*'))
            .map(|r| sandy_executor_proto::MemoryBankMount {
                bank: r.pattern.clone(),
                mode: match r.max_mode {
                    crate::memory_tokens::BankMode::Ro => "ro".to_string(),
                    crate::memory_tokens::BankMode::Rw => "rw".to_string(),
                },
            })
            .collect();
        if derived.is_empty() {
            return Err(DispatchError::MemoryToken(
                "SANDY_MEMORY_ALLOWED_BANKS has no concrete banks to mount for auto-enabled memory".to_string(),
            ));
        }
        derived
    };

    Ok(ResolvedMemoryPlan::Broker(Box::new(BrokerMemoryPlan {
        broker_cfg,
        target,
        mounts,
        allowed_banks_raw,
    })))
}

fn resolve_agent_profile_for_dispatch(
    selector: &sandy_guest_template::agent_profiles::ProfileSelector,
    catalog_path_env: Option<&str>,
    allow: Option<&sandy_api::egress::AllowList>,
    target: &sandy_guest_template::host_target::HostTarget,
) -> Result<
    (
        sandy_guest_template::ResolvedTemplate,
        sandy_guest_template::agent_profiles::AgentProfile,
    ),
    DispatchError,
> {
    let catalog_path = catalog_path_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DispatchError::AgentProfile(format!(
                "{} is not configured on this executor; run deploy-sandy-profiles on the deployer",
                sandy_guest_template::agent_profiles::AGENT_PROFILES_FILE_ENV
            ))
        })?;
    let catalog =
        sandy_guest_template::agent_profiles::AgentProfileCatalog::from_file(std::path::Path::new(catalog_path))
            .map_err(|e| DispatchError::AgentProfile(e.to_string()))?;
    let profile = catalog
        .select(selector)
        .map_err(|e| DispatchError::AgentProfile(e.to_string()))?;
    let allow_pairs: Option<Vec<(String, u16)>> =
        allow.map(|list| list.rules.iter().map(|r| (r.host.clone(), r.port)).collect());
    sandy_guest_template::agent_profiles::verify_egress_ceiling(profile, allow_pairs.as_deref())
        .map_err(|e| DispatchError::AgentProfile(e.to_string()))?;
    let resolved = sandy_guest_template::agent_profiles::materialize_profile_topology(
        profile,
        &target.guest_system,
        &target.hypervisor,
    )
    .map_err(|e| DispatchError::AgentProfile(e.to_string()))?;
    Ok((resolved, profile.clone()))
}

/// Handle one [`Dispatch`]: decode its manifest, independently re-check the
/// isolation class (defense in depth, #269 — never trust the orchestrator's
/// placement decision alone), launch the sandbox (a trusted process, or
/// since #332 a flake-templated VM), and forward its agent's link back to
/// the orchestrator via [`relay_agent_link`].
///
/// Blocks the calling thread for the run's whole duration —
/// [`ProcessBackend::run`]/`QemuBackend::run`'s own contract, same as
/// [`AgentLaunch::on_link`]'s "no ambient async runtime" one. Callers run
/// this on a blocking thread (`tokio::task::spawn_blocking`), never on an
/// async task directly.
///
/// `rt` is the runtime [`relay_agent_link`]'s spawned forwarding task runs
/// on; capture it with `Handle::current()` in the async context that reads
/// `Dispatch` messages off the Register connection, before calling this
/// function.
///
/// `containment` is consumed into a constructed [`ProcessBackend`] for a
/// `SandboxKind::Process` dispatch (unused for `Vm`, whose isolation comes
/// from the hypervisor itself, not host containment); its freshly probed
/// [`Containment::status`] is also what [`check_isolation_class`] re-checks
/// `dispatch.required_isolation_class` against — one probe, not two
/// independently-timed ones that could drift.
///
/// `agent_program` is the in-process `$SANDY_AGENT_PATH` this host launches
/// for a `Process` dispatch; a `Vm` dispatch ignores it (the booted guest
/// names its OWN in-guest agent path via `Topology::agent_program`, baked in
/// by the same `mkGuest` overlay every VM boot path already uses — see
/// `impls/vm/src/qemu.rs`'s own `agent.program is not used` note).
///
/// `vm_available` is [`crate::capability::detect_vm_capability`]'s verdict,
/// probed by the CALLER immediately before this call (same freshness
/// discipline as `containment`, probed fresh per dispatch by `main.rs` too)
/// — passed in rather than probed internally so this function stays a pure,
/// deterministic unit under test: a test fixes the verdict explicitly
/// instead of depending on whatever qemu/kvm/vsock/nix the test-running host
/// happens to have.
///
/// # Errors
/// See [`HandleDispatchError`].
pub fn handle_dispatch(
    dispatch: &Dispatch,
    containment: Box<dyn Containment>,
    agent_program: PathBuf,
    rt: tokio::runtime::Handle,
    vm_available: bool,
    control: RunControl,
    mesh_tls: sandy_fabric_local::mesh_link::MeshTlsIdentity,
) -> Result<Dispatched, HandleDispatchError> {
    let status = containment.status();
    let required = IsolationClass::try_from(dispatch.required_isolation_class).unwrap_or(IsolationClass::Unspecified);
    // An unknown or unset backend is checked as `Process`, the weaker kind, so
    // an untrusted job with no usable backend is refused here, first.
    let kind = match ProtoSandboxKind::try_from(dispatch.backend) {
        Ok(ProtoSandboxKind::Vm) => ApiSandboxKind::Vm,
        _ => ApiSandboxKind::Process,
    };
    check_isolation_class(required, kind, &status)?;
    // `check_isolation_class` admits a trusted job on any host. A host with no process containment (a Mac) declares
    // VM only, so a process dispatch there would run uncontained: refuse it (#483).
    if kind == ApiSandboxKind::Process && !status.is_available() {
        return Err(DispatchError::ProcessContainmentUnavailable.into());
    }

    let forward_back: SocketAddr = dispatch
        .forward_back
        .parse()
        .map_err(|_| HandleDispatchError::InvalidForwardBack(dispatch.forward_back.clone()))?;
    let link_token: [u8; REMOTE_LINK_TOKEN_LEN] = dispatch
        .link_token
        .clone()
        .try_into()
        .map_err(|token: Vec<u8>| HandleDispatchError::InvalidLinkTokenLength(token.len()))?;
    let prefix = sandy_executor_proto::encode_remote_link_prefix(&dispatch.job_id, &link_token)?;
    // Empty means no data link: the inputs, if any, are local paths (decision 21). Otherwise the host pulls them over
    // the data link before the run (decision 22), and never reads `Input.host`.
    let data_link_token: Option<[u8; REMOTE_LINK_TOKEN_LEN]> = if dispatch.data_link_token.is_empty() {
        None
    } else {
        Some(
            dispatch
                .data_link_token
                .clone()
                .try_into()
                .map_err(|token: Vec<u8>| HandleDispatchError::InvalidDataLinkTokenLength(token.len()))?,
        )
    };
    // `rt` and `mesh_tls` move into `on_link` below; the data link dial needs its own.
    let data_link_rt = rt.clone();
    let data_link_tls = mesh_tls.clone();

    // A clone kept for the closure below: `control` itself is still needed
    // by reference for both `RunSpec` literals further down.
    let control_for_relay = control.clone();
    let on_link: OnLink = Arc::new(move |_box_id, host_end, report| {
        relay_agent_link(
            &rt,
            forward_back,
            host_end,
            prefix.clone(),
            report,
            control_for_relay.clone(),
            mesh_tls.clone(),
        );
    });

    let credential = run_credential(dispatch, |k| std::env::var(k).ok())?;

    // Path fields (#496, sandyd.md decision 21): the orchestrator only ever
    // forwards these non-empty when it placed this job on a host that
    // declared `shares_submitter_filesystem` — this host IS that host, so
    // the names are valid on its own filesystem. `agent` stays the one
    // always-on grant from Stage 1 (#269, D4: cross-machine communication
    // through the agent channel, not sandbox IO); `secrets` turns on
    // precisely when a secret was actually forwarded, never unconditionally.
    let path_inputs = to_run_inputs(&dispatch.inputs);
    let path_outputs = to_run_outputs(&dispatch.outputs);
    let mut path_secrets = to_run_secrets(&dispatch.secrets);
    path_secrets.extend(credential.staged_secret());
    let grants = Grants {
        secrets: !path_secrets.is_empty(),
        agent: true,
        shares: false,
    };

    match ProtoSandboxKind::try_from(dispatch.backend).ok() {
        Some(ProtoSandboxKind::Process) => {
            // A process job shares the host network: refuse a policy before the inputs are pulled, never run it
            // unfiltered (A1, #483).
            if dispatch.egress.is_some() {
                return Err(DispatchError::EgressPolicyUnsupported.into());
            }
            if dispatch.acp {
                return Err(DispatchError::AcpUnsupported.into());
            }
            if dispatch.comms_socket.is_some() {
                return Err(DispatchError::CommsUnsupported.into());
            }
            if dispatch.memory_socket.is_some() || dispatch.memory_spec.is_some() {
                return Err(DispatchError::MemoryUnsupported.into());
            }
            let decoded = decode_argv_manifest(&dispatch.manifest_encoding, &dispatch.manifest)?;
            let timeout_secs = clamp_timeout_secs(decoded.timeout_secs);
            set_deadline_from_timeout_secs(&control, timeout_secs);
            let staged = stage_data_link_inputs(
                dispatch,
                data_link_token.as_ref(),
                forward_back,
                &data_link_rt,
                &data_link_tls,
                &control,
            )?;
            let run_inputs: &[Input] = staged.as_ref().map_or(&path_inputs[..], |s| &s.inputs[..]);
            let staging = stage_outputs(&dispatch.outputs, staged.as_ref())?;
            let run_outputs: &[Output] = staging.as_ref().map_or(&path_outputs[..], OutputStaging::run_outputs);
            let backend = ProcessBackend::with_containment(containment).with_agent(AgentLaunch {
                program: agent_program,
                on_link,
            });
            let spec = RunSpec {
                digests: dispatch.digests,
                egress: None,
                template: &dispatch.job_id,
                command: &decoded.command,
                inputs: run_inputs,
                outputs: run_outputs,
                secrets: &path_secrets,
                env: &process_run_env(&decoded.env),
                cpu: decoded.cpu,
                mem: decoded.mem,
                timeout_secs,
                grants: &grants,
                // Exit comes from the agent's own report (INV-11), never an
                // outcome file; `ProcessBackend` doesn't read this field at
                // all.
                outcome_file: None,
                secret_dir: None,
                control: &control,
            };
            let outcome = backend.run(&spec)?;
            credential.revoke();
            Ok(dispatched(outcome, staged, staging, &data_link_rt, &control, None))
        }
        // Defense in depth (#332, mirroring `check_isolation_class`'s own
        // re-probe discipline): `vm_available` is the caller's own fresh
        // re-probe, never trusting this host's earlier `Register` or the
        // orchestrator's placement decision alone. A host that lost
        // qemu/kvm/vsock access since registering (or was never redeployed
        // with VM support at all) falls through to the catch-all refusal
        // below, exactly like an unrecognized backend value.
        Some(ProtoSandboxKind::Vm) if vm_available => {
            // A policy runs the guest behind the backend's per-run egress proxy: no NIC, exactly these destinations.
            // Checked here with the other cheap refusals, before the slow flake resolution.
            let allow = allow_list_from_policy(dispatch.egress.as_ref())?;
            let acp_setup = if dispatch.acp {
                Some(setup_acp_socket(dispatch)?)
            } else {
                None
            };
            let comms_auto = std::env::var("SANDY_ACP_COMMS_AUTO").ok();
            let comms_socket = resolve_comms_socket(
                dispatch,
                acp_setup.as_ref().map(|(sock, _)| sock.as_path()),
                comms_auto.as_deref(),
            )?;
            let memory_socket = validate_memory_socket(dispatch)?;
            let decoded = decode_flake_dispatch_manifest(&dispatch.manifest_encoding, &dispatch.manifest)?;
            let memory_proxy_cfg = crate::memory_proxy::MemoryProxyConfig::from_env()
                .map_err(|e| DispatchError::MemoryProxy(e.to_string()))?;
            // Before flake resolution: validate host broker or gateway config and SANDY_MEMORY_ALLOWED_BANKS ceiling
            // so policy denials or unconfigured hosts fail closed immediately. Minting itself happens after
            // flake resolution and input staging so slow cold builds do not burn through the token TTL.
            let memory_plan = resolve_memory_plan_from(
                dispatch,
                memory_socket.as_deref(),
                memory_proxy_cfg.as_ref(),
                false,
                |k| std::env::var(k).ok(),
            )?;
            // Before flake resolution: an oversized or unencodable spec is refused at once, not after the
            // sequential dispatch loop spent up to FLAKE_RESOLVE_TIMEOUT_SECS on it (CodeRabbit on #632).
            // The manifest's own env first, the plumbing entries last so they always win a key collision
            // (see `flake_run_env`) — the same precedence `impls/local/src/process.rs` already establishes for
            // the process backend's share-dir/passthrough overlays (manifest-parity #480, `sandyd.md` §19).
            let env = flake_run_env(&decoded)?;
            let profile_selector = sandy_guest_template::agent_profiles::parse_profile_ref(&decoded.flake)
                .map_err(|e| DispatchError::AgentProfile(e.to_string()))?;
            let (resolved, selected_profile) = if let Some(selector) = profile_selector.as_ref() {
                let catalog_env = std::env::var(sandy_guest_template::agent_profiles::AGENT_PROFILES_FILE_ENV).ok();
                let target = sandy_guest_template::host_target::host_target();
                let (resolved, profile) =
                    resolve_agent_profile_for_dispatch(selector, catalog_env.as_deref(), allow.as_ref(), &target)?;
                tracing::info!(
                    job_id = %dispatch.job_id,
                    profile = %profile.name,
                    harness = %profile.harness.kind,
                    "resolved declarative agent profile without nix eval"
                );
                (resolved, Some(profile))
            } else {
                let resolved = sandy_guest_template::resolve_flake_template(
                    &decoded.flake,
                    decoded.kind.as_deref(),
                    decoded.attr.as_deref(),
                    // `--from-devshell` rides the manifest (A3, #483); an executor that predates the field refuses the
                    // manifest.
                    decoded.from_devshell,
                    // The macOS vfkit-prereq check (nix and a linux-builder) is `sandy doctor`'s, in `sandy-cli`. Here
                    // a missing builder surfaces as `FlakeResolve` with nix's own message, and `detect_vm_capability`
                    // has already confirmed vfkit, nix and the guest wrapper before the host declared `Vm`.
                    || None,
                    // #332, CodeRabbit finding on PR #333: bound this REMOTE
                    // call — unlike `sandy run --flake`'s local, interactive,
                    // unbounded path, an unresponsive git remote or a stalled
                    // substituter here would otherwise wedge this host's whole
                    // sequential dispatch loop with no terminal result ever
                    // reaching the orchestrator.
                    Some(std::time::Instant::now() + std::time::Duration::from_secs(FLAKE_RESOLVE_TIMEOUT_SECS)),
                )
                .map_err(|e| {
                    if is_timeout(&e) {
                        DispatchError::FlakeResolveTimedOut(FLAKE_RESOLVE_TIMEOUT_SECS)
                    } else {
                        DispatchError::FlakeResolve(e.to_string())
                    }
                })?;
                (resolved, None)
            };
            let profile_wants_memory = selected_profile.as_ref().is_some_and(|p| p.runtime.memory.enable);
            let memory_plan = if profile_wants_memory && matches!(memory_plan, ResolvedMemoryPlan::None) {
                resolve_memory_plan_from(
                    dispatch,
                    memory_socket.as_deref(),
                    memory_proxy_cfg.as_ref(),
                    true,
                    |k| std::env::var(k).ok(),
                )?
            } else {
                memory_plan
            };
            let effective_command: Vec<String> = if decoded.command.is_empty() {
                selected_profile
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.harness.command.clone())
            } else {
                decoded.command.clone()
            };
            let effective_cpu = decoded
                .cpu
                .or_else(|| selected_profile.as_ref().map(|p| p.runtime.vcpu));
            let effective_mem = decoded.mem.or_else(|| selected_profile.as_ref().map(|p| p.runtime.mem));
            // Flake resolution can take up to FLAKE_RESOLVE_TIMEOUT_SECS (600s),
            // longer than control's own budget set when the worker popped this
            // dispatch — without this, the VM's run and its agent-link relay
            // could start already past their own deadline (CodeRabbit on #344).
            let timeout_secs = clamp_timeout_secs(decoded.timeout_secs);
            set_deadline_from_timeout_secs(&control, timeout_secs);
            let (template, _kept_topology_file) = match resolved {
                sandy_guest_template::ResolvedTemplate::Direct(t) => (t, None),
                sandy_guest_template::ResolvedTemplate::Prebuilt { path, _kept } => (path, Some(_kept)),
            };

            // After flake resolution, so the pull starts when the run is about to: the sender's first frame is due
            // within `PullLimits::idle` of the dial.
            let staged = stage_data_link_inputs(
                dispatch,
                data_link_token.as_ref(),
                forward_back,
                &data_link_rt,
                &data_link_tls,
                &control,
            )?;
            let run_inputs: &[Input] = staged.as_ref().map_or(&path_inputs[..], |s| &s.inputs[..]);
            let mut effective_inputs: Vec<Input> = run_inputs.to_vec();
            stage_profile_ro_auth_dir(&mut effective_inputs, selected_profile.as_ref(), |k| {
                std::env::var(k).ok()
            })?;
            let staging = stage_outputs(&dispatch.outputs, staged.as_ref())?;
            let run_outputs: &[Output] = staging.as_ref().map_or(&path_outputs[..], OutputStaging::run_outputs);
            struct BrokerMemorySourceGuard<'a> {
                source: Option<crate::memory_proxy::BrokerMemoryTokenSource>,
                rt: &'a tokio::runtime::Handle,
            }

            impl<'a> BrokerMemorySourceGuard<'a> {
                fn new(source: crate::memory_proxy::BrokerMemoryTokenSource, rt: &'a tokio::runtime::Handle) -> Self {
                    Self {
                        source: Some(source),
                        rt,
                    }
                }

                fn as_ref(&self) -> Option<&crate::memory_proxy::BrokerMemoryTokenSource> {
                    self.source.as_ref()
                }

                fn shutdown(&mut self) {
                    if let Some(source) = self.source.take() {
                        let _ = self.rt.block_on(source.shutdown());
                    }
                }
            }

            impl<'a> Drop for BrokerMemorySourceGuard<'a> {
                fn drop(&mut self) {
                    self.shutdown();
                }
            }

            let mut broker_memory_source = if let ResolvedMemoryPlan::Broker(ref plan) = memory_plan {
                let client_config = sandy_broker_client::ClientConfig {
                    url: plan.broker_cfg.url.clone(),
                    ca_path: plan.broker_cfg.ca_path.clone(),
                    cert_path: plan.broker_cfg.cert_path.clone(),
                    key_path: plan.broker_cfg.key_path.clone(),
                    call_deadline: std::time::Duration::from_secs(10),
                };
                let broker_client = sandy_broker_client::BrokerClient::new(&client_config)
                    .map_err(|e| DispatchError::MemoryProxy(format!("build broker client: {e}")))?;
                let source = data_link_rt
                    .block_on(async {
                        crate::memory_proxy::BrokerMemoryTokenSource::mint_and_start(
                            Arc::new(broker_client),
                            &plan.target,
                            &plan.mounts,
                            &plan.allowed_banks_raw,
                            Some(dispatch.job_id.clone()),
                            selected_profile.as_ref().map(|p| p.name.clone()),
                            Some(timeout_secs.into()),
                        )
                        .await
                    })
                    .map_err(|e| DispatchError::MemoryProxy(format!("mint broker memory token: {e}")))?;
                Some(BrokerMemorySourceGuard::new(source, &data_link_rt))
            } else {
                None
            };
            let should_start_memory_proxy = memory_socket.is_none() && broker_memory_source.is_some();
            let memory_proxy_guard = if should_start_memory_proxy {
                let (sock_path, owned_dir) = if let Some((ref acp_sock, _)) = acp_setup {
                    (acp_sock.with_file_name("memory.sock"), None)
                } else {
                    use std::os::unix::fs::PermissionsExt as _;
                    let dir = tempfile::Builder::new()
                        .prefix("sandy-memory-proxy-")
                        .tempdir()
                        .map_err(|e| DispatchError::MemoryProxy(format!("create private socket dir: {e}")))?;
                    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| DispatchError::MemoryProxy(format!("chmod 0700 socket dir: {e}")))?;
                    (dir.path().join("memory.sock"), Some(dir))
                };
                let token_source: crate::memory_proxy::MemoryTokenSource = broker_memory_source
                    .as_ref()
                    .expect("broker memory source present when should_start_memory_proxy is true")
                    .as_ref()
                    .expect("source guard initialized")
                    .token_source();
                let upstream_url = memory_proxy_cfg
                    .as_ref()
                    .map(|c| c.upstream_url.clone())
                    .or_else(|| match &memory_plan {
                        ResolvedMemoryPlan::Broker(b) => Some(format!("https://{}", b.target)),
                        _ => None,
                    })
                    .ok_or_else(|| DispatchError::MemoryProxy("no memory proxy upstream URL configured".to_string()))?;
                let guard = crate::memory_proxy::MemoryProxyGuard::start(
                    &data_link_rt,
                    sock_path,
                    owned_dir,
                    &upstream_url,
                    token_source,
                )
                .map_err(|e| DispatchError::MemoryProxy(e.to_string()))?;
                tracing::info!(
                    job_id = %dispatch.job_id,
                    memory_socket = %guard.socket_path().display(),
                    "started host-side Memory Seam v2 reverse proxy (INV-1 token-free guest)"
                );
                Some(guard)
            } else {
                None
            };
            let vm_grants = Grants {
                secrets: !path_secrets.is_empty(),
                agent: grants.agent,
                shares: grants.shares,
            };
            let staged_secret_names: Vec<String> = path_secrets.iter().map(|s| s.name.clone()).collect();
            let initial_proxy_credentials = match &credential {
                RunCredential::Proxy(credentials) => Some(credentials.clone()),
                RunCredential::None | RunCredential::Staged(_) => None,
            };
            // Checked once already in `run_credential`, which refuses a proxy spec on a job with no egress policy.
            let spec_llm = match (&dispatch.proxy_credentials, &initial_proxy_credentials) {
                (Some(spec), Some(_)) => spec_llm_targets(spec)?,
                _ => Vec::new(),
            };
            let (llm_routes, proxy_credentials) = resolve_llm_routes_and_credentials(
                selected_profile.as_ref(),
                allow.as_ref(),
                &staged_secret_names,
                initial_proxy_credentials,
                &spec_llm,
                &dispatch.job_id,
                |k| std::env::var(k).ok(),
            )?;
            let mut backend = VmRunner::new(
                hypervisor_for_os(std::env::consts::OS),
                AgentLaunch {
                    program: agent_program,
                    on_link,
                },
                llm_routes,
                proxy_credentials,
            );
            if let Some((ref sock, _)) = acp_setup {
                backend = backend.with_acp_socket(sock);
            }
            if let Some(ref sock) = comms_socket {
                backend = backend.with_comms_socket(sock);
            }
            if let Some(ref sock) = memory_socket {
                backend = backend.with_memory_socket(sock);
            } else if let Some(ref guard) = memory_proxy_guard {
                backend = backend.with_memory_socket(guard.socket_path());
            }
            let spec = RunSpec {
                digests: dispatch.digests,
                egress: allow.as_ref(),
                template: &template,
                command: &effective_command,
                inputs: &effective_inputs,
                outputs: run_outputs,
                secrets: &path_secrets,
                env: &env,
                cpu: effective_cpu,
                mem: effective_mem,
                timeout_secs,
                grants: &vm_grants,
                outcome_file: None,
                secret_dir: None,
                control: &control,
            };
            // `_kept_topology_file` (the temp JSON file, for a Prebuilt
            // template) must outlive `backend.run`'s own read of `template`
            // — held in scope here, across the call, not dropped before it.
            let run = backend.run(&spec);
            drop(memory_proxy_guard);
            if let Some(mut source) = broker_memory_source.take() {
                source.shutdown();
            }
            credential.revoke();
            // A run that carried a policy reports what became of its boundary, read from the same facts the direct
            // path's receipt reads (A2b of #483). A run that failed to start returns the error and no report.
            let egress = allow.is_some().then(|| egress_report(&run));
            let outcome = run?;
            drop(_kept_topology_file);
            Ok(dispatched(outcome, staged, staging, &data_link_rt, &control, egress))
        }
        _ => Err(HandleDispatchError::UnsupportedBackend(dispatch.backend)),
    }
}

#[cfg(test)]
mod tests {

    /// The `JobResult` a failed dispatch reports, as the orchestrator will read it.
    fn reported(error: &HandleDispatchError) -> anyhow::Result<sandy_executor_proto::JobResult> {
        match error.result_message("job-1".to_owned()).op {
            Some(sandy_executor_proto::host_executor_message::Op::Result(result)) => Ok(result),
            other => anyhow::bail!("expected a JobResult, got {other:?}"),
        }
    }

    /// A deadline that passes during the input pull is a timeout, not a plain failure (#762).
    #[test]
    fn a_deadline_during_the_input_pull_is_reported_as_timed_out() -> anyhow::Result<()> {
        use crate::input_stage::StageError;
        for stage in [StageError::DeadlinePassed, StageError::TotalCapExceeded] {
            let result = reported(&HandleDispatchError::DataLink(stage))?;
            assert!(result.timed_out, "the job timed out during its input pull");
            assert!(!result.booted, "it never booted");
            assert!(result.transport_error.is_some(), "the reason is kept");
            assert!(!result.outputs_follow);
        }
        Ok(())
    }

    /// A cancel during the pull keeps a stable text and is not a timeout: sandyd already knows it cancelled, and a
    /// transfer failure must read differently (#762).
    #[test]
    fn a_cancel_during_the_input_pull_is_a_stable_non_timeout_failure() -> anyhow::Result<()> {
        use crate::input_stage::StageError;
        let cancelled = reported(&HandleDispatchError::DataLink(StageError::Cancelled))?;
        assert!(!cancelled.timed_out);
        assert!(!cancelled.booted);
        assert_eq!(
            cancelled.transport_error.as_deref(),
            Some("staging the inputs from the data link: the job was cancelled while its inputs were being pulled")
        );
        let failed = reported(&HandleDispatchError::DataLink(StageError::Dial("x".to_owned())))?;
        assert!(!failed.timed_out);
        assert_ne!(failed.transport_error, cancelled.transport_error);
        Ok(())
    }

    #[test]
    fn broker_unavailable_fails_closed_when_credential_spec_present() {
        let env: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
        let spec = sandy_executor_proto::CredentialSpec {
            target: "github".to_owned(),
            capabilities: vec!["read-code".to_owned()],
            repos: vec!["kauki-labs/sandy".to_owned()],
        };
        let err = mint_executor_credential_from(&spec, |k| env.get(k).cloned())
            .expect_err("must fail when broker is unconfigured");
        match err {
            DispatchError::CredentialBrokerUnavailable(_) => {}
            other => panic!("expected CredentialBrokerUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn credential_ceiling_exceeded_rejected_before_broker_call() {
        let env = std::collections::BTreeMap::from([
            ("SANDY_CRED_BROKER_URL".to_owned(), "https://127.0.0.1:8443".to_owned()),
            ("SANDY_CRED_CERT".to_owned(), "/tmp/cert.pem".to_owned()),
            ("SANDY_CRED_KEY".to_owned(), "/tmp/key.pem".to_owned()),
            (
                "SANDY_CRED_REPOS".to_owned(),
                "kauki-labs/sandy,kauki.xyz/infra".to_owned(),
            ),
        ]);
        let spec = sandy_executor_proto::CredentialSpec {
            target: "github".to_owned(),
            capabilities: vec!["read-code".to_owned()],
            repos: vec!["kauki-labs/sandy".to_owned(), "evil-org/secret-repo".to_owned()],
        };
        let err = mint_executor_credential_from(&spec, |k| env.get(k).cloned()).expect_err("must fail ceiling check");
        match err {
            DispatchError::CredentialCeilingExceeded { requested, allowed: _ } => {
                assert_eq!(requested, vec!["evil-org/secret-repo".to_owned()]);
            }
            other => panic!("expected CredentialCeilingExceeded, got {other:?}"),
        }
    }

    #[test]
    fn credential_ceiling_permits_allowlisted_and_bare_names() {
        let allowlist = vec!["kauki-labs/sandy".to_owned(), "infra".to_owned()];
        let check = |repos: &[&str]| {
            let spec = sandy_executor_proto::CredentialSpec {
                target: "github".to_owned(),
                capabilities: vec!["read-code".to_owned()],
                repos: repos.iter().map(|s| (*s).to_owned()).collect(),
            };
            check_credential_ceiling(&spec, &allowlist)
        };
        assert!(check(&["kauki-labs/sandy", "infra"]).is_ok());
        assert!(check(&["sandy"]).is_ok());
        assert!(check(&["kauki.xyz/infra"]).is_ok());
        assert!(check(&["other"]).is_err());
        assert!(check(&["evil-org/sandy"]).is_err());
    }

    #[test]
    fn credential_ceiling_rejects_mismatched_org_with_same_repo_name() {
        let spec = sandy_executor_proto::CredentialSpec {
            target: "github".to_owned(),
            capabilities: vec!["read-code".to_owned()],
            repos: vec!["evil-org/sandy".to_owned()],
        };
        let allowed = vec!["kauki-labs/sandy".to_owned()];
        let err = check_credential_ceiling(&spec, &allowed).expect_err("mismatched org must be rejected");
        match err {
            DispatchError::CredentialCeilingExceeded { requested, allowed } => {
                assert_eq!(requested, vec!["evil-org/sandy".to_owned()]);
                assert_eq!(allowed, vec!["kauki-labs/sandy".to_owned()]);
            }
            other => panic!("expected CredentialCeilingExceeded, got {other:?}"),
        }
    }

    #[test]
    fn invalid_credential_capability_rejected_fail_closed() {
        let env = std::collections::BTreeMap::from([
            ("SANDY_CRED_BROKER_URL".to_owned(), "https://127.0.0.1:8443".to_owned()),
            ("SANDY_CRED_CERT".to_owned(), "/tmp/cert.pem".to_owned()),
            ("SANDY_CRED_KEY".to_owned(), "/tmp/key.pem".to_owned()),
        ]);
        let spec = sandy_executor_proto::CredentialSpec {
            target: "github".to_owned(),
            capabilities: vec!["admin-all-orgs".to_owned()],
            repos: vec!["kauki-labs/sandy".to_owned()],
        };
        let err =
            mint_executor_credential_from(&spec, |k| env.get(k).cloned()).expect_err("must reject invalid capability");
        match err {
            DispatchError::CredentialCapabilityInvalid(cap) => {
                assert_eq!(cap, "admin-all-orgs");
            }
            other => panic!("expected CredentialCapabilityInvalid, got {other:?}"),
        }
    }
    use anyhow::Context;

    use super::*;

    fn available(isolates_untrusted: bool) -> ContainmentStatus {
        ContainmentStatus::Available { isolates_untrusted }
    }

    /// A throwaway mesh TLS config for `handle_dispatch` tests that never
    /// actually reach `relay_agent_link`'s dial (every test here fails before
    /// `on_link` is ever invoked) — a fresh, unpersisted identity is fine.
    fn test_mesh_tls_config() -> sandy_fabric_local::mesh_link::MeshTlsIdentity {
        sandy_fabric_local::mesh_link::MeshTlsIdentity {
            identity: Arc::new(sandy_conn::TlsIdentity::generate().expect("generate a throwaway test identity")),
            orchestrator_fingerprint: sandy_conn::TlsIdentity::generate()
                .expect("generate a throwaway test identity")
                .fingerprint(),
        }
    }

    /// Regression (#332, CodeRabbit finding on PR #333): a timed-out `nix`
    /// call (`run_with_deadline`'s `ErrorKind::TimedOut`, wrapped by
    /// `resolve_flake_template`'s own `with_context` chain) must map to the
    /// distinct `FlakeResolveTimedOut` reason, not the generic
    /// `FlakeResolve(String)` — the orchestrator-facing message should read
    /// "timed out after Ns", not look like an ordinary build failure.
    #[test]
    fn is_timeout_recognizes_a_wrapped_timed_out_io_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "nix timed out and was killed");
        let wrapped = anyhow::Error::new(io_err).context("spawn `nix build ...`");
        assert!(is_timeout(&wrapped));
    }

    /// Adversarial: an ordinary build failure (not a timeout) must NOT be
    /// misreported as one.
    #[test]
    fn is_timeout_is_false_for_an_unrelated_failure() {
        let err = anyhow::anyhow!("could not build the --flake guest: some other nix error");
        assert!(!is_timeout(&err));

        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "nix: command not found");
        let wrapped = anyhow::Error::new(io_err).context("spawn `nix build ...`");
        assert!(!is_timeout(&wrapped));
    }

    /// Regression (CodeRabbit on #344): a finite deadline already eaten into
    /// by slow flake resolution must be realigned forward, not left expired
    /// before the VM run (and its agent-link relay) has even started.
    #[test]
    fn set_deadline_from_timeout_secs_bumps_an_already_passed_finite_deadline_forward() {
        let control =
            sandy_api::backend::RunControl::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
        assert!(
            control.timed_out(),
            "the deadline must already be in the past for this test to be meaningful"
        );

        set_deadline_from_timeout_secs(&control, STAGE1_TIMEOUT_SECS);

        assert!(
            !control.timed_out(),
            "the deadline must be realigned to the future, not left in the past"
        );
    }

    /// Regression (CodeRabbit on #344): an attached (suspended) job's
    /// deadline must stay suspended — a fresh timeout is not a reason to
    /// reinstate a bound "unlimited while attached" already lifted.
    #[test]
    fn set_deadline_from_timeout_secs_leaves_a_suspended_control_alone() {
        let control = sandy_api::backend::RunControl::with_timeout_secs(60);
        control.suspend_deadline();
        assert_eq!(control.deadline(), None);

        set_deadline_from_timeout_secs(&control, STAGE1_TIMEOUT_SECS);

        assert_eq!(
            control.deadline(),
            None,
            "a suspended control must stay suspended, not be given a new finite deadline"
        );
    }

    #[test]
    fn clamp_timeout_secs_keeps_a_request_under_the_ceiling() {
        assert_eq!(clamp_timeout_secs(Some(60)), 60);
    }

    #[test]
    fn clamp_timeout_secs_clamps_a_request_over_the_ceiling() {
        assert_eq!(clamp_timeout_secs(Some(STAGE1_TIMEOUT_SECS + 1)), STAGE1_TIMEOUT_SECS);
    }

    #[test]
    fn clamp_timeout_secs_defaults_to_the_ceiling_when_unrequested() {
        assert_eq!(clamp_timeout_secs(None), STAGE1_TIMEOUT_SECS);
    }

    /// #589 review: until the agent runs the service (its own non-root user, its probe), an executor must not
    /// run a `service` manifest as an ordinary job: that would run the declared service as the default
    /// account, failing open on the non-root promise.
    #[test]
    fn a_service_manifest_is_refused_until_the_runtime_supports_it() -> Result<(), serde_json::Error> {
        use sandy_guest_template::manifest::{
            HealthProbe, MANIFEST_ENCODING_FLAKE_V1, ProbeCheck, RestartPolicy, ServiceSpec, encode_flake_manifest,
        };

        let manifest = |service| sandy_guest_template::manifest::FlakeManifestV1 {
            flake: ".".to_owned(),
            kind: None,
            attr: None,
            command: vec!["service".to_owned(), "serve".to_owned()],
            history_lines: 5_000,
            env: Vec::new(),
            cpu: None,
            mem: None,
            timeout_secs: None,
            from_devshell: false,
            service,
        };
        let spec = ServiceSpec {
            user: "dev".to_owned(),
            probe: HealthProbe {
                check: ProbeCheck::Tcp { port: 3773 },
                interval_secs: 2,
                timeout_secs: 1,
                max_attempts: 30,
            },
            restart: RestartPolicy::Never,
            port: None,
        };
        let with = encode_flake_manifest(&manifest(Some(spec)))?;
        let err = decode_flake_dispatch_manifest(MANIFEST_ENCODING_FLAKE_V1, &with).expect_err("must be refused");
        assert!(matches!(err, DispatchError::ServiceNotSupported), "{err:?}");
        let without = encode_flake_manifest(&manifest(None))?;
        decode_flake_dispatch_manifest(MANIFEST_ENCODING_FLAKE_V1, &without).expect("a plain job still decodes");
        Ok(())
    }

    #[test]
    fn history_lines_env_carries_the_submitter_requested_bound() {
        assert_eq!(
            history_lines_env(5_000),
            [("SANDY_HISTORY_LINES".to_owned(), "5000".to_owned())]
        );
    }

    /// #589: a service manifest reaches the guest agent as one JSON env entry; a plain job adds none.
    #[test]
    fn service_env_carries_the_spec_and_is_absent_for_a_plain_job() -> Result<(), serde_json::Error> {
        use sandy_guest_template::manifest::{HealthProbe, ProbeCheck, RestartPolicy, ServiceSpec};

        assert_eq!(service_env(None)?, None);
        let spec = ServiceSpec {
            user: "dev".to_owned(),
            probe: HealthProbe {
                check: ProbeCheck::Tcp { port: 3773 },
                interval_secs: 2,
                timeout_secs: 1,
                max_attempts: 30,
            },
            restart: RestartPolicy::Never,
            port: Some(3773),
        };
        let (key, value) = service_env(Some(&spec))?.expect("a service sets the env entry");
        assert_eq!(key, sandy_api::agent::SERVICE_ENV);
        assert_eq!(serde_json::from_str::<ServiceSpec>(&value)?, spec);
        Ok(())
    }

    fn flake_manifest(
        env: Vec<(String, String)>,
        service: Option<sandy_guest_template::manifest::ServiceSpec>,
    ) -> sandy_guest_template::manifest::FlakeManifestV1 {
        sandy_guest_template::manifest::FlakeManifestV1 {
            flake: ".".to_owned(),
            kind: None,
            attr: None,
            command: vec!["service".to_owned(), "serve".to_owned()],
            history_lines: 5_000,
            env,
            cpu: None,
            mem: None,
            timeout_secs: None,
            from_devshell: false,
            service,
        }
    }

    fn example_spec() -> sandy_guest_template::manifest::ServiceSpec {
        use sandy_guest_template::manifest::{HealthProbe, ProbeCheck, RestartPolicy, ServiceSpec};
        ServiceSpec {
            user: "dev".to_owned(),
            probe: HealthProbe {
                check: ProbeCheck::Tcp { port: 3773 },
                interval_secs: 2,
                timeout_secs: 1,
                max_attempts: 30,
            },
            restart: RestartPolicy::Never,
            port: None,
        }
    }

    /// #589 review: a submitter's own `SANDY_SERVICE` (or history bound) never reaches the agent. A plain job
    /// gets no service entry at all, and a service job gets only the executor's.
    #[test]
    fn a_submitter_cannot_set_the_executors_plumbing_env() -> Result<(), DispatchError> {
        let forged = r#"{"user":"x","probe":{"check":{"type":"tcp","port":1},"interval_secs":0}}"#;
        let env = vec![
            ("KEEP".to_owned(), "yes".to_owned()),
            ("SANDY_SERVICE".to_owned(), forged.to_owned()),
            ("SANDY_HISTORY_LINES".to_owned(), "1".to_owned()),
        ];

        let plain = flake_run_env(&flake_manifest(env.clone(), None))?;
        assert_eq!(
            plain,
            [
                ("KEEP".to_owned(), "yes".to_owned()),
                ("SANDY_HISTORY_LINES".to_owned(), "5000".to_owned())
            ],
            "a plain job carries no SANDY_SERVICE and the executor's history bound"
        );

        let service = flake_run_env(&flake_manifest(env, Some(example_spec())))?;
        let services: Vec<_> = service.iter().filter(|(key, _)| key == "SANDY_SERVICE").collect();
        assert_eq!(services.len(), 1, "exactly the executor's entry: {service:?}");
        assert_ne!(services[0].1, forged);
        Ok(())
    }

    /// A restart policy the agent cannot honour is refused at dispatch, not accepted and ignored.
    #[test]
    fn a_restart_policy_is_refused_until_it_is_implemented() {
        for policy in [
            sandy_guest_template::manifest::RestartPolicy::OnFailure,
            sandy_guest_template::manifest::RestartPolicy::Always,
        ] {
            let mut spec = example_spec();
            spec.restart = policy;
            let err = flake_run_env(&flake_manifest(Vec::new(), Some(spec))).expect_err("must be refused");
            assert!(
                matches!(err, DispatchError::MalformedManifest(ref m) if m.contains("restart")),
                "{err:?}"
            );
        }
        assert!(flake_run_env(&flake_manifest(Vec::new(), Some(example_spec()))).is_ok());
    }

    /// A spec too large for one console line is refused, not sent to be cut mid-argument.
    #[test]
    fn an_oversized_service_spec_is_refused() {
        let mut spec = example_spec();
        spec.probe.check = sandy_guest_template::manifest::ProbeCheck::Command {
            argv: vec!["x".repeat(MAX_SERVICE_ENV_BYTES)],
        };
        let err = flake_run_env(&flake_manifest(Vec::new(), Some(spec))).expect_err("must be refused");
        assert!(
            matches!(err, DispatchError::MalformedManifest(ref m) if m.contains("byte limit")),
            "{err:?}"
        );
    }

    #[test]
    fn an_argv_run_drops_a_submitter_set_service_env_and_keeps_the_rest() {
        let env = vec![
            ("FOO".to_owned(), "bar".to_owned()),
            (sandy_api::agent::SERVICE_ENV.to_owned(), "{}".to_owned()),
        ];
        assert_eq!(process_run_env(&env), [("FOO".to_owned(), "bar".to_owned())]);
    }

    #[test]
    fn history_lines_env_carries_the_default_when_unset() {
        assert_eq!(
            history_lines_env(sandy_guest_template::manifest::default_history_lines()),
            [("SANDY_HISTORY_LINES".to_owned(), "10000".to_owned())]
        );
    }

    #[test]
    fn a_trusted_requirement_is_always_satisfied() {
        assert_eq!(
            check_isolation_class(IsolationClass::Trusted, ApiSandboxKind::Process, &available(false)),
            Ok(())
        );
        assert_eq!(
            check_isolation_class(
                IsolationClass::Trusted,
                ApiSandboxKind::Process,
                &ContainmentStatus::Unavailable("no systemd".to_owned())
            ),
            Ok(())
        );
    }

    #[test]
    fn to_run_inputs_copies_every_field_including_guest_path() {
        let converted = to_run_inputs(&[
            sandy_executor_proto::Input {
                root: None,
                host: "/submitter/data".to_owned(),
                name: "in0".to_owned(),
                guest_path: Some("/workspace".to_owned()),
            },
            sandy_executor_proto::Input {
                root: None,
                host: "/submitter/plain".to_owned(),
                name: "plain".to_owned(),
                guest_path: None,
            },
        ]);
        assert_eq!(converted[0].host, PathBuf::from("/submitter/data"));
        assert_eq!(converted[0].name, "in0");
        assert_eq!(converted[0].guest_path, Some(PathBuf::from("/workspace")));
        assert_eq!(converted[1].guest_path, None);
    }

    #[test]
    fn to_run_outputs_copies_name_and_dest() {
        let converted = to_run_outputs(&[
            sandy_executor_proto::Output {
                root: None,
                name: Some("out0".to_owned()),
                dest: "/submitter/dest".to_owned(),
            },
            sandy_executor_proto::Output {
                root: None,
                name: None,
                dest: "/submitter/catchall".to_owned(),
            },
        ]);
        assert_eq!(converted[0].name, Some("out0".to_owned()));
        assert_eq!(converted[0].dest, PathBuf::from("/submitter/dest"));
        assert_eq!(converted[1].name, None);
    }

    #[test]
    fn to_run_secrets_always_produces_a_file_source() {
        let converted = to_run_secrets(&[sandy_executor_proto::SecretRef {
            root: None,
            name: "token".to_owned(),
            host_path: "/submitter/secret.txt".to_owned(),
        }]);
        assert_eq!(converted[0].name, "token");
        match &converted[0].source {
            sandy_api::backend::SecretSource::File(path) => assert_eq!(path, &PathBuf::from("/submitter/secret.txt")),
            other => panic!("expected a File source, got {other:?}"),
        }
    }

    /// The hard case: stage-1's bwrap backend (reaping only, no bus/mount
    /// isolation) must REFUSE an untrusted job, never silently accept it as
    /// if it were trusted-process-shaped.
    #[test]
    fn an_untrusted_requirement_is_refused_by_a_reaping_only_host() {
        let err = check_isolation_class(IsolationClass::Untrusted, ApiSandboxKind::Process, &available(false))
            .expect_err("a plain reaper must not admit an untrusted job");
        assert_eq!(
            err,
            DispatchError::IsolationClassNotSatisfied {
                required: IsolationClass::Untrusted
            }
        );
    }

    /// Untrusted is VM-only (process-containment.md §6, #150): an isolating
    /// process containment still refuses an untrusted job.
    #[test]
    fn an_untrusted_requirement_is_refused_even_by_an_isolating_process_host() {
        assert_eq!(
            check_isolation_class(IsolationClass::Untrusted, ApiSandboxKind::Process, &available(true)),
            Err(DispatchError::IsolationClassNotSatisfied {
                required: IsolationClass::Untrusted
            })
        );
    }

    #[test]
    fn an_unspecified_requirement_is_refused_not_treated_as_trusted() {
        let err = check_isolation_class(IsolationClass::Unspecified, ApiSandboxKind::Process, &available(true))
            .expect_err("an unspecified isolation class must never default to the weaker trusted path");
        assert_eq!(
            err,
            DispatchError::IsolationClassNotSatisfied {
                required: IsolationClass::Unspecified
            }
        );
    }

    /// The historical bare-array shape (`scripts/cross-machine-smoke.sh`,
    /// `docs/design/host-executor/spec.md`'s manual smoke test, and
    /// `README.md`'s own usage example all construct this by hand) must keep
    /// decoding unchanged, with every manifest-parity field absent.
    #[test]
    fn a_bare_array_manifest_decodes_to_its_command_with_no_parity_fields() -> anyhow::Result<()> {
        let manifest = serde_json::to_vec(&["echo", "hello"])?;
        let decoded = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, &manifest)?;
        assert_eq!(decoded.command, vec!["echo".to_string(), "hello".to_string()]);
        assert_eq!(decoded.env, Vec::<(String, String)>::new());
        assert_eq!(decoded.cpu, None);
        assert_eq!(decoded.mem, None);
        assert_eq!(decoded.timeout_secs, None);
        Ok(())
    }

    /// The object shape (manifest-parity #480) decodes every field.
    #[test]
    fn an_object_manifest_decodes_its_parity_fields() -> anyhow::Result<()> {
        let manifest = serde_json::json!({
            "command": ["echo", "hello"],
            "env": [["FOO", "bar"]],
            "cpu": 4,
            "mem": 2048,
            "timeout_secs": 120,
        });
        let decoded = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, &serde_json::to_vec(&manifest)?)?;
        assert_eq!(decoded.command, vec!["echo".to_string(), "hello".to_string()]);
        assert_eq!(decoded.env, vec![("FOO".to_string(), "bar".to_string())]);
        assert_eq!(decoded.cpu, Some(4));
        assert_eq!(decoded.mem, Some(2048));
        assert_eq!(decoded.timeout_secs, Some(120));
        Ok(())
    }

    /// Object-shape fields besides `command` are each optional, same
    /// forward-compat contract `flake/v1`'s own `history_lines` established.
    #[test]
    fn an_object_manifest_with_only_command_defaults_the_rest() -> anyhow::Result<()> {
        let manifest = serde_json::json!({ "command": ["echo"] });
        let decoded = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, &serde_json::to_vec(&manifest)?)?;
        assert_eq!(decoded.env, Vec::<(String, String)>::new());
        assert_eq!(decoded.cpu, None);
        assert_eq!(decoded.mem, None);
        assert_eq!(decoded.timeout_secs, None);
        Ok(())
    }

    /// An unrecognized field is refused, not silently dropped (manifest-parity
    /// spec #459 item 1).
    #[test]
    fn an_object_manifest_with_an_unknown_field_is_refused() -> anyhow::Result<()> {
        let manifest = serde_json::json!({ "command": ["echo"], "bogus": 1 });
        let err = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, &serde_json::to_vec(&manifest)?)
            .expect_err("an unknown field must be refused, not dropped");
        assert!(matches!(err, DispatchError::MalformedManifest(_)));
        Ok(())
    }

    #[test]
    fn an_unrecognized_encoding_is_refused_not_guessed_at() -> anyhow::Result<()> {
        let manifest = serde_json::to_vec(&["echo"])?;
        let err = decode_argv_manifest("", &manifest).expect_err("empty encoding must be refused");
        assert_eq!(err, DispatchError::UnrecognizedManifestEncoding(String::new()));

        let err = decode_argv_manifest("shell/v1", &manifest)
            .expect_err("an encoding this host doesn't understand must be refused");
        assert_eq!(err, DispatchError::UnrecognizedManifestEncoding("shell/v1".to_string()));
        Ok(())
    }

    #[test]
    fn malformed_json_is_refused() {
        let err = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, b"not json")
            .expect_err("malformed manifest bytes must be refused, not panic");
        assert!(matches!(err, DispatchError::MalformedManifest(_)));
    }

    #[test]
    fn an_empty_argv_is_refused() -> anyhow::Result<()> {
        let manifest = serde_json::to_vec(&Vec::<String>::new())?;
        let err = decode_argv_manifest(MANIFEST_ENCODING_ARGV_V1, &manifest).expect_err("empty argv names no command");
        assert_eq!(err, DispatchError::EmptyCommand);
        Ok(())
    }

    /// The acceptance requirement #283/#269 call out explicitly: a job
    /// declaring an isolation class this host's trusted-process backend
    /// can't satisfy is refused before any `ProcessBackend` is constructed
    /// or launched — fail-closed, asserting the bad behavior, not just the
    /// happy path. The manifest here is deliberately malformed (not valid
    /// JSON): if the isolation check ran anywhere but first, this test
    /// would see `MalformedManifest` instead, proving the ordering, not
    /// just asserting a single error variant in isolation.
    #[tokio::test]
    async fn handle_dispatch_refuses_an_untrusted_job_before_touching_the_backend() {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: b"not valid json".to_vec(),
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            link_token: vec![0u8; 32],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Untrusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        // A plain reaper (no bus/mount isolation): the exact host state this
        // gate exists to refuse an untrusted job on.
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            false,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("an untrusted job on a reaping-only host must be refused, never run");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::IsolationClassNotSatisfied {
                    required: IsolationClass::Untrusted
                })
            ),
            "expected IsolationClassNotSatisfied, got {err:?} — if this is a manifest error instead, the isolation \
             check ran after the manifest decode, not before it"
        );
    }

    /// Adversarial: a `Dispatch` naming `Vm` on a host whose fresh capability
    /// re-probe says it cannot actually run one (`vm_available: false`,
    /// injected here rather than probed for real so this test is
    /// deterministic regardless of the test-running host's own qemu/kvm —
    /// see `handle_dispatch`'s own doc) must be refused, never silently run
    /// through `QemuBackend` anyway (CodeRabbit finding on #284, extended by
    /// #332: the field was decoded but never checked).
    #[tokio::test]
    async fn handle_dispatch_refuses_a_vm_backend_this_host_cannot_run() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding the static test manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            false,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("a Vm dispatch must be refused when this host cannot actually run one");
        assert!(
            matches!(err, HandleDispatchError::UnsupportedBackend(backend)
                if backend == i32::from(sandy_executor_proto::SandboxKind::Vm)),
            "expected UnsupportedBackend, got {err:?}"
        );
        Ok(())
    }

    /// A `Process` dispatch whose manifest names a command that cannot start, so a run that is wrongly reached fails
    /// at spawn at once and touches nothing. `data_token` is the dispatch's data link token.
    fn process_dispatch_with_data_token(data_token: Vec<u8>, forward_back: &str) -> anyhow::Result<Dispatch> {
        Ok(Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["/nonexistent/sandy-test-command"]).context("encoding the test manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: forward_back.to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: vec![sandy_executor_proto::Input {
                root: None,
                host: "/submitter/path".to_string(),
                name: "data".to_string(),
                guest_path: None,
            }],
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: data_token,
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        })
    }

    /// `handle_dispatch` blocks (it is called from `spawn_blocking` in production), so a test that reaches the data
    /// link's `block_on` must run it on a blocking thread too.
    async fn run_blocking(dispatch: Dispatch) -> anyhow::Result<Result<Dispatched, HandleDispatchError>> {
        let rt = tokio::runtime::Handle::current();
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        tokio::task::spawn_blocking(move || {
            handle_dispatch(
                &dispatch,
                containment,
                PathBuf::from("/nonexistent/sandy-agent"),
                rt,
                false,
                sandy_api::backend::RunControl::with_timeout_secs(60),
                test_mesh_tls_config(),
            )
        })
        .await
        .context("the blocking dispatch task")
    }

    /// A data link token that is not 32 bytes is refused up front, like a bad agent link token.
    #[tokio::test]
    async fn handle_dispatch_refuses_a_data_link_token_of_the_wrong_length() -> anyhow::Result<()> {
        let dispatch = process_dispatch_with_data_token(vec![7u8; 5], "127.0.0.1:9000")?;
        let err = run_blocking(dispatch)
            .await?
            .expect_err("a short data link token must be refused");
        assert!(
            matches!(err, HandleDispatchError::InvalidDataLinkTokenLength(5)),
            "expected InvalidDataLinkTokenLength(5), got {err:?}"
        );
        Ok(())
    }

    /// A non-empty data link token makes the host dial the data link BEFORE it runs anything: with nothing
    /// listening, the dispatch fails as a data link error, not as a sandbox failure. The job never boots.
    #[tokio::test]
    async fn handle_dispatch_dials_the_data_link_before_it_runs() -> anyhow::Result<()> {
        // A port that was just free and is now closed, so the dial is refused at once.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").context("bind")?;
        let addr = closed.local_addr().context("local_addr")?;
        drop(closed);

        let dispatch = process_dispatch_with_data_token(vec![7u8; REMOTE_LINK_TOKEN_LEN], &addr.to_string())?;
        let err = run_blocking(dispatch).await?.expect_err("the dial must fail");
        assert!(
            matches!(
                err,
                HandleDispatchError::DataLink(crate::input_stage::StageError::Dial(_))
            ),
            "expected a data link dial error, got {err:?}"
        );
        Ok(())
    }

    fn an_outcome() -> Outcome {
        Outcome {
            digests: None,
            booted: true,
            guest_exit: Some(0),
            transport_error: None,
            timed_out: false,
            console: String::new(),
        }
    }

    /// `dispatched` is the one place the flag is decided: outputs follow exactly when the job has a data link AND
    /// staged outputs. A job with a link but no outputs, and a local job, send nothing and say nothing follows.
    #[tokio::test]
    async fn dispatched_says_outputs_follow_only_for_a_link_with_staged_outputs() -> anyhow::Result<()> {
        use tokio::io::AsyncReadExt as _;

        let rt = tokio::runtime::Handle::current();
        let control = sandy_api::backend::RunControl::with_timeout_secs(60);
        let declared = [sandy_executor_proto::Output {
            root: None,
            name: None,
            dest: "/submitter/all".to_owned(),
        }];

        // A local job: no link, no staging.
        let local = {
            let (rt, control) = (rt.clone(), control.clone());
            tokio::task::spawn_blocking(move || dispatched(an_outcome(), None, None, &rt, &control, None)).await?
        };
        assert!(!local.outputs_follow, "a local job has nothing following");

        // A link and no declared outputs: the link is dropped unused, nothing is written to it.
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let staged = StagedInputs::for_test(near).context("staged inputs")?;
        let linked = {
            let (rt, control) = (rt.clone(), control.clone());
            tokio::task::spawn_blocking(move || dispatched(an_outcome(), Some(staged), None, &rt, &control, None))
                .await?
        };
        assert!(!linked.outputs_follow, "no outputs declared: nothing follows");
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.context("read the link")?;
        assert!(rest.is_empty(), "nothing may be written to a link with no outputs");

        // A link and staged outputs: they are sent, the flag is set, and the link ends after them.
        let parent = tempfile::tempdir().context("parent")?;
        let staging = OutputStaging::new(parent.path(), &declared).context("stage")?;
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let staged = StagedInputs::for_test(near).context("staged inputs")?;
        let sent = {
            let (rt, control) = (rt.clone(), control.clone());
            tokio::task::spawn_blocking(move || {
                dispatched(an_outcome(), Some(staged), Some(staging), &rt, &control, None)
            })
            .await?
        };
        assert!(sent.outputs_follow, "staged outputs over a link follow");
        let mut frames = Vec::new();
        far.read_to_end(&mut frames).await.context("read the link")?;
        assert!(!frames.is_empty(), "the transfer must at least end with OutputEnd");
        Ok(())
    }

    /// An empty data link token means no dial and today's behaviour: the dispatch goes straight to the run.
    #[tokio::test]
    async fn handle_dispatch_without_a_data_link_token_runs_as_before() -> anyhow::Result<()> {
        let dispatch = process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?;
        let err = run_blocking(dispatch)
            .await?
            .expect_err("the nonexistent command cannot run");
        assert!(
            matches!(err, HandleDispatchError::Backend(_)),
            "expected a backend error, got {err:?}"
        );
        Ok(())
    }

    fn policy(rules: &[(&str, u32)]) -> sandy_executor_proto::EgressPolicy {
        sandy_executor_proto::EgressPolicy {
            rules: rules
                .iter()
                .map(|(host, port)| sandy_executor_proto::EgressRule {
                    host: (*host).to_owned(),
                    port: *port,
                })
                .collect(),
        }
    }

    /// A1 (#483): no policy is no allow-list, an empty policy is an empty one (a deny-all proxy), and rules keep their
    /// order. The same `Option<AllowList>` the direct planner hands the backend.
    #[test]
    fn an_egress_policy_becomes_the_same_allow_list_the_direct_planner_builds() -> anyhow::Result<()> {
        assert_eq!(allow_list_from_policy(None), Ok(None));
        assert_eq!(
            allow_list_from_policy(Some(&policy(&[])))?,
            Some(sandy_api::egress::AllowList::default())
        );
        let got = allow_list_from_policy(Some(&policy(&[("example.com", 443), ("10.0.0.5", 8080)])))?
            .context("a policy is an allow-list")?;
        let want: Vec<_> = [("example.com", 443u16), ("10.0.0.5", 8080)]
            .into_iter()
            .map(|(host, port)| sandy_api::egress::EgressRule {
                host: host.to_owned(),
                port,
            })
            .collect();
        assert_eq!(got.rules, want);
        Ok(())
    }

    /// A1 (#483): a rule that is not a destination is refused, never clamped or skipped.
    #[test]
    fn a_malformed_egress_rule_is_refused_by_the_executor_too() {
        for (name, rules) in [
            ("empty host", vec![("", 443u32)]),
            ("port zero", vec![("example.com", 0)]),
            ("port above u16", vec![("example.com", 65_536)]),
            ("second rule bad", vec![("example.com", 443), ("example.org", 0)]),
        ] {
            assert!(
                matches!(
                    allow_list_from_policy(Some(&policy(&rules))),
                    Err(DispatchError::EgressPolicyInvalid(_))
                ),
                "{name}"
            );
        }
    }

    /// A DNS name of 253 bytes whose labels the proxy accepts: three 63-byte labels and one of 61 bytes.
    fn valid_253_byte_host() -> String {
        let label = "a".repeat(63);
        format!("{label}.{label}.{label}.{}", "a".repeat(61))
    }

    /// #819: the executor re-checks the rule-count bound `sandyd` applies at Submit (256 rules), inclusive.
    #[test]
    fn an_egress_policy_over_the_rule_count_is_refused_by_the_executor_too() -> anyhow::Result<()> {
        let over = vec![("example.com", 443u32); 257];
        assert!(matches!(
            allow_list_from_policy(Some(&policy(&over))),
            Err(DispatchError::EgressPolicyInvalid(_))
        ));
        let at_limit = vec![("example.com", 443u32); 256];
        assert!(allow_list_from_policy(Some(&policy(&at_limit)))?.is_some());
        Ok(())
    }

    /// #819: the executor re-checks the host bound (253 bytes, as the proxy measures: one trailing dot is stripped).
    #[test]
    fn an_egress_host_over_the_length_bound_is_refused_by_the_executor_too() -> anyhow::Result<()> {
        let host = valid_253_byte_host();
        let over = format!("a{host}");
        assert!(matches!(
            allow_list_from_policy(Some(&policy(&[(over.as_str(), 443u32)]))),
            Err(DispatchError::EgressPolicyInvalid(_))
        ));
        let at_limit = vec![(host.as_str(), 443u32); 256];
        assert!(allow_list_from_policy(Some(&policy(&at_limit)))?.is_some());
        let dotted = format!("{host}.");
        assert!(
            allow_list_from_policy(Some(&policy(&[(dotted.as_str(), 443u32)])))?.is_some(),
            "a trailing dot is not counted, as in the proxy"
        );
        Ok(())
    }

    /// #618: the root of a `Dispatch` path reaches the backend's own `Input`, `Output` and `SecretRef`, where the stage
    /// opens the path beneath it. A path with no root has none.
    #[test]
    fn a_dispatch_root_reaches_the_backends_input_output_and_secret() {
        let root = Some("/srv/a".to_owned());
        let inputs = to_run_inputs(&[
            sandy_executor_proto::Input {
                root: root.clone(),
                host: "/srv/a/in".to_owned(),
                name: "in".to_owned(),
                guest_path: None,
            },
            sandy_executor_proto::Input {
                root: None,
                host: "/srv/b/in".to_owned(),
                name: "other".to_owned(),
                guest_path: None,
            },
        ]);
        let outputs = to_run_outputs(&[sandy_executor_proto::Output {
            root: root.clone(),
            name: None,
            dest: "/srv/a/out".to_owned(),
        }]);
        let secrets = to_run_secrets(&[sandy_executor_proto::SecretRef {
            root,
            name: "TOKEN".to_owned(),
            host_path: "/srv/a/token".to_owned(),
        }]);

        assert_eq!(inputs[0].root.as_deref(), Some(std::path::Path::new("/srv/a")));
        assert_eq!(inputs[1].root, None);
        assert_eq!(outputs[0].root.as_deref(), Some(std::path::Path::new("/srv/a")));
        assert_eq!(secrets[0].root.as_deref(), Some(std::path::Path::new("/srv/a")));
    }

    /// macOS runs a VM job through vfkit and every other host through qemu: the choice is a pure function of the OS.
    #[test]
    fn the_hypervisor_is_vfkit_on_macos_and_qemu_elsewhere() {
        assert_eq!(hypervisor_for_os("macos"), Hypervisor::Vfkit);
        assert_eq!(hypervisor_for_os("linux"), Hypervisor::Qemu);
    }

    /// The VM runner builds the backend its hypervisor names. Construct-only, so the Linux gate covers the vfkit arm's
    /// wiring (`vfkit_bin`, `with_agent`) that a run on a Mac would otherwise be the only check of.
    #[test]
    fn the_vm_runner_builds_the_backend_its_hypervisor_names() {
        let agent = || AgentLaunch {
            program: PathBuf::from("/nonexistent/sandy-agent"),
            on_link: Arc::new(|_, _, _| {}),
        };
        assert!(matches!(
            VmRunner::new(Hypervisor::Vfkit, agent(), Vec::new(), None),
            VmRunner::Vfkit(_)
        ));
        assert!(matches!(
            VmRunner::new(Hypervisor::Qemu, agent(), Vec::new(), None),
            VmRunner::Qemu(_)
        ));
    }

    /// Review M3: a proxy dispatch's credentials reach the backend whichever hypervisor runs it.
    #[test]
    fn the_vm_runner_hands_proxy_credentials_to_either_backend() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let credentials = proxy_credentials_from(&proxy_spec(), "job-1", |k| env.get(k).cloned())?;
        let agent = || AgentLaunch {
            program: PathBuf::from("/nonexistent/sandy-agent"),
            on_link: Arc::new(|_, _, _| {}),
        };
        for hypervisor in [Hypervisor::Qemu, Hypervisor::Vfkit] {
            let held = match VmRunner::new(hypervisor, agent(), Vec::new(), Some(credentials.clone())) {
                VmRunner::Qemu(backend) => backend.proxy_credentials().cloned(),
                VmRunner::Vfkit(backend) => backend.proxy_credentials().cloned(),
            };
            assert_eq!(held.as_ref(), Some(&credentials), "{hypervisor:?}");
        }
        Ok(())
    }

    /// A host with no process containment (a Mac, which declares VM only) refuses a process dispatch instead of
    /// running the job uncontained, even for a trusted one.
    #[tokio::test]
    async fn a_process_dispatch_is_refused_on_a_host_without_process_containment() -> anyhow::Result<()> {
        let dispatch = process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?;
        let rt = tokio::runtime::Handle::current();
        let err = tokio::task::spawn_blocking(move || {
            handle_dispatch(
                &dispatch,
                Box::new(sandy::NoContainment),
                PathBuf::from("/nonexistent/sandy-agent"),
                rt,
                true,
                sandy_api::backend::RunControl::with_timeout_secs(60),
                test_mesh_tls_config(),
            )
        })
        .await
        .context("the blocking dispatch task")?
        .expect_err("no containment, no process run");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::ProcessContainmentUnavailable)
            ),
            "expected ProcessContainmentUnavailable, got {err:?}"
        );
        Ok(())
    }

    /// A1 (#483): a process job shares the host network, so a policy on one is refused before anything runs
    /// (before the inputs are even pulled), not silently dropped.
    #[tokio::test]
    async fn a_process_dispatch_with_an_egress_policy_is_refused() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            egress: Some(policy(&[("example.com", 443)])),
            ..process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?
        };
        let err = run_blocking(dispatch).await?.expect_err("a policy cannot be applied");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::EgressPolicyUnsupported)
            ),
            "expected EgressPolicyUnsupported, got {err:?}"
        );
        Ok(())
    }

    /// A1 (#483): a VM dispatch checks its policy before the slow flake resolution, so a bad rule is refused at once.
    #[tokio::test]
    async fn a_vm_dispatch_with_a_malformed_egress_rule_is_refused_before_flake_resolution() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            manifest_encoding: MANIFEST_ENCODING_FLAKE_V1.to_string(),
            manifest: b"not a manifest".to_vec(),
            egress: Some(policy(&[("example.com", 0)])),
            ..process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?
        };
        let rt = tokio::runtime::Handle::current();
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let err = tokio::task::spawn_blocking(move || {
            handle_dispatch(
                &dispatch,
                containment,
                PathBuf::from("/nonexistent/sandy-agent"),
                rt,
                true,
                sandy_api::backend::RunControl::with_timeout_secs(60),
                test_mesh_tls_config(),
            )
        })
        .await
        .context("the blocking dispatch task")?
        .expect_err("a malformed rule must be refused");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::EgressPolicyInvalid(_))
            ),
            "expected EgressPolicyInvalid before the manifest decode, got {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_process_dispatch_with_acp_is_refused_as_unsupported() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            acp: true,
            ..process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?
        };
        let rt = tokio::runtime::Handle::current();
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let err = tokio::task::spawn_blocking(move || {
            handle_dispatch(
                &dispatch,
                containment,
                PathBuf::from("/nonexistent/sandy-agent"),
                rt,
                true,
                sandy_api::backend::RunControl::with_timeout_secs(60),
                test_mesh_tls_config(),
            )
        })
        .await
        .context("the blocking dispatch task")?
        .expect_err("acp on process must be refused");
        assert!(
            matches!(err, HandleDispatchError::Dispatch(DispatchError::AcpUnsupported)),
            "expected AcpUnsupported, got {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_vm_dispatch_with_invalid_acp_socket_dir_fails_closed() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = tempfile::tempdir()?;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o755))?;
        let invalid_sock = temp_dir.path().join("acp.sock");

        let dispatch = Dispatch {
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            acp: true,
            acp_socket: Some(invalid_sock.to_string_lossy().to_string()),
            manifest_encoding: MANIFEST_ENCODING_FLAKE_V1.to_string(),
            manifest: b"{}".to_vec(),
            ..process_dispatch_with_data_token(Vec::new(), "127.0.0.1:9000")?
        };
        let rt = tokio::runtime::Handle::current();
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let err = tokio::task::spawn_blocking(move || {
            handle_dispatch(
                &dispatch,
                containment,
                PathBuf::from("/nonexistent/sandy-agent"),
                rt,
                true,
                sandy_api::backend::RunControl::with_timeout_secs(60),
                test_mesh_tls_config(),
            )
        })
        .await
        .context("the blocking dispatch task")?
        .expect_err("invalid acp socket dir must be refused fail-closed");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::AcpSocketDirInvalid(_))
            ),
            "expected AcpSocketDirInvalid, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn setup_acp_socket_refuses_symlink_parent_dir() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let target_dir = temp_dir.path().join("target");
        std::fs::create_dir(&target_dir)?;
        let link_dir = temp_dir.path().join("symlink_dir");
        std::os::unix::fs::symlink(&target_dir, &link_dir)?;

        let dispatch = Dispatch {
            job_id: "test-symlink".to_string(),
            acp: true,
            acp_socket: Some(link_dir.join("acp.sock").display().to_string()),
            ..Default::default()
        };
        let err = setup_acp_socket(&dispatch).expect_err("symlink parent dir must be refused");
        assert!(matches!(err, DispatchError::AcpSocketDirInvalid(_)));
        Ok(())
    }

    #[test]
    fn setup_acp_socket_staging_cleans_up_on_drop() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            job_id: "test-staging-cleanup".to_string(),
            acp: true,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
            ..Default::default()
        };
        let (sock_path, guard) = setup_acp_socket(&dispatch)?;
        let parent = sock_path.parent().unwrap();
        assert!(parent.exists(), "acp parent dir must exist");
        drop(guard);
        assert!(!parent.exists(), "acp parent dir must be removed on drop");
        Ok(())
    }

    #[test]
    fn setup_acp_socket_caller_provided_preserves_parent_dir_on_drop() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let sock_path = temp_dir.path().join("acp.sock");
        std::fs::write(&sock_path, b"test-socket")?;
        assert!(sock_path.exists());

        let dispatch = Dispatch {
            job_id: "test-caller-dir".to_string(),
            acp: true,
            acp_socket: Some(sock_path.display().to_string()),
            ..Default::default()
        };
        let (resolved_sock, guard) = setup_acp_socket(&dispatch)?;
        assert_eq!(resolved_sock, sock_path);
        drop(guard);
        assert!(!sock_path.exists(), "socket file must be unlinked on drop");
        assert!(
            temp_dir.path().exists(),
            "caller parent dir must NOT be removed on drop"
        );
        Ok(())
    }

    #[test]
    fn setup_acp_socket_refuses_invalid_or_traversal_job_id() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let base = Some(temp_dir.path().to_path_buf());

        for bad_id in [
            "",
            "../traversal",
            "foo/bar",
            "foo..bar",
            "job with spaces",
            "job@bad!",
            "job;evil",
        ] {
            let dispatch = Dispatch {
                job_id: bad_id.to_string(),
                acp: true,
                acp_socket: None,
                proxy_credentials: None,
                credential_spec: None,
                ..Default::default()
            };
            let err = setup_acp_socket_in(&dispatch, base.clone())
                .expect_err(&format!("expected failure for bad job_id: {bad_id}"));
            assert!(
                matches!(err, DispatchError::AcpSocketDirInvalid(_)),
                "expected AcpSocketDirInvalid for {bad_id}, got {err:?}"
            );
        }

        let valid_dispatch = Dispatch {
            job_id: "valid_job-123".to_string(),
            acp: true,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
            ..Default::default()
        };
        let (sock, guard) = setup_acp_socket_in(&valid_dispatch, base)?;
        let job_dir = sock.parent().unwrap();
        assert!(job_dir.exists(), "job dir should be created");
        drop(guard);
        assert!(!job_dir.exists(), "job dir should be removed on drop");

        Ok(())
    }

    #[test]
    fn setup_acp_socket_refuses_relative_base() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            job_id: "test-relative-base".to_string(),
            acp: true,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
            ..Default::default()
        };
        let err = setup_acp_socket_in(&dispatch, Some(PathBuf::from("relative/path")))
            .expect_err("relative base must be refused");
        assert!(matches!(err, DispatchError::AcpSocketDirInvalid(_)));
        assert!(err.to_string().contains("absolute path"));
        Ok(())
    }

    #[test]
    fn validate_comms_socket_accepts_valid_private_dir() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let sock_path = temp_dir.path().join("comms.sock");
        let dispatch = Dispatch {
            job_id: "test-comms-valid".to_string(),
            comms_socket: Some(sock_path.display().to_string()),
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        let validated = validate_comms_socket(&dispatch)?;
        assert_eq!(validated, Some(sock_path));
        assert!(temp_dir.path().exists(), "caller parent dir must remain intact");
        Ok(())
    }

    #[test]
    fn validate_comms_socket_none_or_empty_is_ok_none() -> anyhow::Result<()> {
        let dispatch_none = Dispatch {
            job_id: "test-comms-none".to_string(),
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        assert_eq!(validate_comms_socket(&dispatch_none)?, None);

        let dispatch_empty = Dispatch {
            job_id: "test-comms-empty".to_string(),
            comms_socket: Some(String::new()),
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        assert_eq!(validate_comms_socket(&dispatch_empty)?, None);
        Ok(())
    }

    #[test]
    fn validate_comms_socket_refuses_symlink_parent_dir_without_deleting() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let target_dir = temp_dir.path().join("target");
        std::fs::create_dir(&target_dir)?;
        let link_dir = temp_dir.path().join("symlink_dir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_dir, &link_dir)?;

        let sock_path = link_dir.join("comms.sock");
        let dispatch = Dispatch {
            job_id: "test-comms-symlink".to_string(),
            comms_socket: Some(sock_path.display().to_string()),
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        let err = validate_comms_socket(&dispatch).expect_err("symlink parent dir must be refused");
        assert!(matches!(err, DispatchError::CommsSocketDirInvalid(_)));
        assert!(target_dir.exists(), "target directory must NOT be deleted");
        assert!(link_dir.exists(), "symlink must NOT be deleted");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn validate_comms_socket_refuses_loose_permissions_without_deleting() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = tempfile::tempdir()?;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o755))?;

        let sock_path = temp_dir.path().join("comms.sock");
        let dispatch = Dispatch {
            job_id: "test-comms-loose-perm".to_string(),
            comms_socket: Some(sock_path.display().to_string()),
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        let err = validate_comms_socket(&dispatch).expect_err("loose permissions parent dir must be refused");
        assert!(matches!(err, DispatchError::CommsSocketDirInvalid(_)));
        assert!(temp_dir.path().exists(), "caller directory must NOT be deleted");
        Ok(())
    }

    #[test]
    fn validate_comms_socket_refuses_relative_path() {
        let dispatch = Dispatch {
            job_id: "test-comms-relative-path".to_string(),
            comms_socket: Some("relative/path/comms.sock".to_string()),
            memory_socket: None,
            memory_spec: None,
            ..Default::default()
        };
        let err = validate_comms_socket(&dispatch).expect_err("relative path must be refused");
        assert!(matches!(err, DispatchError::CommsSocketDirInvalid(msg) if msg.contains("absolute")));
    }

    #[test]
    fn resolve_comms_socket_pairs_sibling_only_when_auto_enabled() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            job_id: "test-comms-auto".to_string(),
            acp: true,
            comms_socket: None,
            ..Default::default()
        };
        let acp_sock = PathBuf::from("/run/sandy/acp/acp-test-comms-auto/acp.sock");
        assert_eq!(resolve_comms_socket(&dispatch, Some(&acp_sock), None)?, None);
        assert_eq!(resolve_comms_socket(&dispatch, Some(&acp_sock), Some("0"))?, None);
        assert_eq!(
            resolve_comms_socket(&dispatch, Some(&acp_sock), Some("1"))?,
            Some(PathBuf::from("/run/sandy/acp/acp-test-comms-auto/comms.sock"))
        );
        assert_eq!(resolve_comms_socket(&dispatch, None, Some("1"))?, None);
        let err = resolve_comms_socket(&dispatch, Some(&acp_sock), Some("maybe"))
            .expect_err("invalid SANDY_ACP_COMMS_AUTO spelling must fail closed");
        assert!(matches!(err, DispatchError::CommsSocketDirInvalid(_)));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn validate_memory_socket_should_accept_private_0700_and_refuse_invalid_paths() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let ok_dir = tempfile::tempdir()?;
        std::fs::set_permissions(ok_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let ok_sock = ok_dir.path().join("memory.sock");
        let dispatch_ok = Dispatch {
            job_id: "test-memory-ok".to_string(),
            memory_socket: Some(ok_sock.display().to_string()),
            ..Default::default()
        };
        assert_eq!(validate_memory_socket(&dispatch_ok)?, Some(ok_sock));

        let loose_dir = tempfile::tempdir()?;
        std::fs::set_permissions(loose_dir.path(), std::fs::Permissions::from_mode(0o755))?;
        let dispatch_loose = Dispatch {
            job_id: "test-memory-loose".to_string(),
            memory_socket: Some(loose_dir.path().join("memory.sock").display().to_string()),
            ..Default::default()
        };
        assert!(matches!(
            validate_memory_socket(&dispatch_loose),
            Err(DispatchError::MemorySocketDirInvalid(_))
        ));

        let dispatch_rel = Dispatch {
            job_id: "test-memory-rel".to_string(),
            memory_socket: Some("relative/memory.sock".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            validate_memory_socket(&dispatch_rel),
            Err(DispatchError::MemorySocketDirInvalid(_))
        ));
        Ok(())
    }

    /// A2b (#483): the report the executor sends is `sandy::proxy_receipt_result` in its wire shape, one row per way a
    /// proxy-mode run can end, so the daemon's receipt reads the same fact the direct path's does.
    #[test]
    fn the_egress_report_mirrors_the_direct_proxy_receipt() {
        use sandy_executor_proto::EgressState;
        let outcome = |booted: bool| Outcome {
            booted,
            guest_exit: Some(0),
            transport_error: None,
            timed_out: false,
            console: String::new(),
            digests: None,
        };
        type Row<'a> = (&'a str, Result<Outcome, BackendError>, EgressState, Option<&'a str>);
        let rows: Vec<Row<'_>> = vec![
            ("booted guest", Ok(outcome(true)), EgressState::Proxied, None),
            (
                "guest never booted",
                Ok(outcome(false)),
                EgressState::Failed,
                Some("the guest never booted, so the egress proxy served no run"),
            ),
            (
                "refused before boot",
                Err(BackendError::Spawn("no proxy binary".to_owned())),
                EgressState::Failed,
                Some("no proxy binary"),
            ),
            (
                "proxy dead before the guest booted",
                Err(BackendError::EgressProxyDied {
                    status: Some(1),
                    booted: false,
                    guest_exit: None,
                }),
                EgressState::Failed,
                Some("the egress proxy died before the guest booted, so it served no run"),
            ),
            (
                "proxy dead after the guest booted",
                Err(BackendError::EgressProxyDied {
                    status: Some(1),
                    booted: true,
                    guest_exit: None,
                }),
                EgressState::Proxied,
                None,
            ),
        ];
        for (name, run, state, reason) in rows {
            let report = egress_report(&run);
            assert_eq!(report.state, i32::from(state), "{name}: state");
            assert_eq!(report.reason.as_deref(), reason, "{name}: reason");
        }
    }

    /// Adversarial (#332): an unrecognized/unspecified `backend` value is
    /// refused the same way, regardless of `vm_available` — the catch-all
    /// never silently defaults to either real backend.
    #[tokio::test]
    async fn handle_dispatch_refuses_an_unspecified_backend_even_when_vm_capable() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding the static test manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Unspecified.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("an unspecified backend must never be silently accepted");
        assert!(
            matches!(err, HandleDispatchError::UnsupportedBackend(backend)
                if backend == i32::from(sandy_executor_proto::SandboxKind::Unspecified)),
            "expected UnsupportedBackend, got {err:?}"
        );
        Ok(())
    }

    /// Positive (#332): a `Vm` dispatch on a capable host (`vm_available:
    /// true`, injected) reaches the flake-manifest decode — proven without a
    /// real `nix` invocation by giving it a manifest_encoding the flake
    /// branch does not understand, which fails fast at decode, before any
    /// `resolve_flake_template` call. This is the unit-level proof that the
    /// `Vm` arm is actually reachable and decodes with
    /// [`MANIFEST_ENCODING_FLAKE_V1`], not that a real flake resolves (the
    /// `live_remote_host_*` tests own that).
    #[tokio::test]
    async fn handle_dispatch_reaches_the_vm_branch_and_decodes_flake_v1() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: b"irrelevant".to_vec(),
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(), // not flake/v1
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("a non-flake/v1 encoding on the Vm branch must be refused, never guessed at");
        assert!(
            matches!(
                &err,
                HandleDispatchError::Dispatch(DispatchError::UnrecognizedManifestEncoding(encoding))
                    if encoding == MANIFEST_ENCODING_ARGV_V1
            ),
            "expected UnrecognizedManifestEncoding, got {err:?} — if this is UnsupportedBackend instead, the Vm \
             branch was never reached"
        );
        Ok(())
    }

    /// A `flake/v1` manifest that asks for `--from-devshell` reaches `resolve_flake_template` with the flag set (A3,
    /// #483): combined with a `kind` the resolver refuses it before any `nix` call, which a dropped flag would not.
    #[tokio::test]
    async fn a_from_devshell_manifest_reaches_the_resolver_with_the_flag() -> anyhow::Result<()> {
        let manifest =
            sandy_guest_template::manifest::encode_flake_manifest(&sandy_guest_template::manifest::FlakeManifestV1 {
                flake: ".".to_owned(),
                kind: Some("topology".to_owned()),
                attr: None,
                command: Vec::new(),
                history_lines: 5_000,
                env: Vec::new(),
                cpu: None,
                mem: None,
                timeout_secs: None,
                from_devshell: true,
                service: None,
            })?;
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest,
            manifest_encoding: MANIFEST_ENCODING_FLAKE_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();
        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("--from-devshell with --kind is refused by the resolver");
        assert!(
            err.to_string()
                .contains("--from-devshell cannot be combined with --kind"),
            "the flag must reach the resolver: {err}"
        );
        Ok(())
    }

    /// Untrusted is VM-only (#150): an untrusted `Vm` dispatch on a VM-capable
    /// host passes the isolation gate and reaches the `Vm` branch. Host
    /// containment is reaping-only here, because the hypervisor is the boundary
    /// for a VM job. The non-flake encoding makes the `Vm` branch fail at decode,
    /// which proves the gate let it through.
    #[tokio::test]
    async fn handle_dispatch_admits_an_untrusted_vm_dispatch_past_the_isolation_gate() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: b"irrelevant".to_vec(),
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(), // not flake/v1
            backend: sandy_executor_proto::SandboxKind::Vm.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Untrusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("the non-flake encoding must be refused on the Vm branch");
        assert!(
            matches!(
                &err,
                HandleDispatchError::Dispatch(DispatchError::UnrecognizedManifestEncoding(encoding))
                    if encoding == MANIFEST_ENCODING_ARGV_V1
            ),
            "expected UnrecognizedManifestEncoding from the Vm branch, got {err:?}. IsolationClassNotSatisfied means \
             the gate checked the Vm dispatch as a Process job"
        );
        Ok(())
    }

    /// An untrusted dispatch with an unset backend is checked as the weaker
    /// `Process` kind, so the isolation gate refuses it before anything else.
    #[tokio::test]
    async fn handle_dispatch_refuses_an_untrusted_job_with_an_unspecified_backend() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding the static test manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Unspecified.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Untrusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("an untrusted job with no backend must be refused");
        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::IsolationClassNotSatisfied {
                    required: IsolationClass::Untrusted
                })
            ),
            "expected IsolationClassNotSatisfied, got {err:?}"
        );
        Ok(())
    }

    /// Adversarial: a `link_token` that isn't exactly `REMOTE_LINK_TOKEN_LEN`
    /// bytes must be refused, never silently truncated or padded into a
    /// prefix the orchestrator's accept loop would then decode wrong — and
    /// (INV-1, issue #159's residual item) the refusal's error `Display`/
    /// `Debug` must not carry the bytes that were presented, even though
    /// `HandleDispatchError::InvalidLinkTokenLength` only carries a length by
    /// construction: a marker-containing token proves that, rather than
    /// assuming it from reading the enum definition.
    #[tokio::test]
    async fn handle_dispatch_refuses_a_malformed_link_token_length() -> anyhow::Result<()> {
        let marker = b"sandy-leak-marker-short-by-one!".to_vec();
        assert_eq!(
            marker.len(),
            REMOTE_LINK_TOKEN_LEN - 1,
            "test fixture must stay one byte short"
        );
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding the static test manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            link_token: marker.clone(),
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: None,
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            false,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("a wrong-length link_token must be refused, never silently reshaped");
        assert!(
            matches!(err, HandleDispatchError::InvalidLinkTokenLength(len) if len == REMOTE_LINK_TOKEN_LEN - 1),
            "expected InvalidLinkTokenLength, got {err:?}"
        );
        let display = err.to_string();
        let debug = format!("{err:?}");
        let marker_text = String::from_utf8_lossy(&marker).into_owned();
        let marker_hex: String = marker.iter().map(|b| format!("{b:02x}")).collect();
        for rendered in [&display, &debug] {
            assert!(
                !rendered.contains(&marker_text),
                "the presented token's decoded text leaked into the error: {rendered}"
            );
            assert!(
                !rendered.contains(&marker_hex),
                "the presented token's hex encoding leaked into the error: {rendered}"
            );
            assert!(
                !rendered.contains(&format!("{marker:?}")),
                "the presented token's raw bytes leaked into the error: {rendered}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn handle_dispatch_refuses_when_credential_spec_present_but_broker_unavailable() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: Some(sandy_executor_proto::CredentialSpec {
                target: "api.github.com".to_string(),
                capabilities: vec!["read-code".to_string()],
                repos: Vec::new(),
            }),
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            false,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("handle_dispatch must fail closed when broker is not configured");

        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::CredentialBrokerUnavailable(_))
            ),
            "expected CredentialBrokerUnavailable, got {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn handle_dispatch_refuses_invalid_credential_capability() -> anyhow::Result<()> {
        let dispatch = sandy_executor_proto::Dispatch {
            digests: false,
            job_id: "job-1".to_string(),
            manifest: serde_json::to_vec(&["echo"]).context("encoding manifest")?,
            manifest_encoding: MANIFEST_ENCODING_ARGV_V1.to_string(),
            backend: sandy_executor_proto::SandboxKind::Process.into(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_string(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
            proxy_credentials: None,
            credential_spec: Some(sandy_executor_proto::CredentialSpec {
                target: "api.github.com".to_string(),
                capabilities: vec!["admin-delete-all".to_string()],
                repos: Vec::new(),
            }),
        };
        let containment = Box::new(sandy_test_support::FakeContainment::available());
        let rt = tokio::runtime::Handle::current();

        let err = handle_dispatch(
            &dispatch,
            containment,
            PathBuf::from("/nonexistent/sandy-agent"),
            rt,
            false,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .expect_err("handle_dispatch must fail closed on invalid capability");

        assert!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::CredentialCapabilityInvalid(_))
            ),
            "expected CredentialCapabilityInvalid, got {err:?}"
        );
        Ok(())
    }

    /// Key bytes no other path produces: finding them in what the run stages or names means the key leaked.
    const KEY_CANARY: &str = "KEY-CANARY-91c4";

    fn proxy_spec() -> sandy_executor_proto::ProxyCredentialSpec {
        sandy_executor_proto::ProxyCredentialSpec {
            target: "github-main".to_owned(),
            repos: vec!["acme/widget".to_owned()],
            permissions: [("contents", "write"), ("metadata", "read")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            profile: "dev".to_owned(),
            llm_targets: Vec::new(),
        }
    }

    /// A VM dispatch behind an egress policy (empty: deny all) with `spec` as its proxy credentials.
    fn proxy_dispatch(spec: sandy_executor_proto::ProxyCredentialSpec) -> Dispatch {
        Dispatch {
            job_id: "job-proxy-1".to_owned(),
            backend: ProtoSandboxKind::Vm.into(),
            egress: Some(sandy_executor_proto::EgressPolicy { rules: Vec::new() }),
            proxy_credentials: Some(spec),
            ..Dispatch::default()
        }
    }

    /// A host broker configuration whose key file in `dir` holds [`KEY_CANARY`].
    fn broker_env(dir: &std::path::Path) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
        let key = dir.join("key.pem");
        std::fs::write(&key, KEY_CANARY).context("write key")?;
        Ok(std::collections::BTreeMap::from([
            (
                "SANDY_CRED_BROKER_URL".to_owned(),
                "https://broker.example:8443".to_owned(),
            ),
            ("SANDY_CRED_CERT".to_owned(), "/etc/sandy/runner.pem".to_owned()),
            ("SANDY_CRED_KEY".to_owned(), key.display().to_string()),
            ("SANDY_CRED_CA".to_owned(), "/etc/sandy/broker-ca.pem".to_owned()),
        ]))
    }

    /// Block 7: a `delivery = proxy` dispatch stages no secret and names the broker, CA, certificate and key by path
    /// only, with the run id, profile, repositories and explicit permissions sandyd resolved (INV-1, INV-2).
    #[test]
    fn a_proxy_dispatch_stages_nothing_and_names_paths_only() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let credential = run_credential(&proxy_dispatch(proxy_spec()), |k| env.get(k).cloned())?;

        assert!(
            credential.staged_secret().is_none(),
            "nothing reaches the guest's secret share"
        );
        let RunCredential::Proxy(credentials) = credential else {
            anyhow::bail!("expected proxy credentials");
        };
        assert_eq!(credentials.broker_url, "https://broker.example:8443");
        assert_eq!(credentials.ca_path, PathBuf::from("/etc/sandy/broker-ca.pem"));
        assert_eq!(credentials.client_cert_path, PathBuf::from("/etc/sandy/runner.pem"));
        assert_eq!(credentials.client_key_path, dir.path().join("key.pem"));
        assert_eq!(credentials.run_id, "job-proxy-1");
        assert_eq!(credentials.profile.as_deref(), Some("dev"));
        let forge = credentials.forge.as_ref().expect("forge target present");
        assert_eq!(forge.target, "github-main");
        assert_eq!(forge.repos, ["acme/widget"]);
        assert_eq!(forge.permissions.get("contents").map(String::as_str), Some("write"));
        assert!(credentials.llm_routes.is_empty());
        assert_eq!(
            credentials.max_run_secs, None,
            "a job may be attached later: no ceiling"
        );
        let rendered = format!("{credentials:?}");
        assert!(
            !rendered.contains(KEY_CANARY),
            "the key bytes are never read here: {rendered}"
        );
        Ok(())
    }

    /// Fail closed (INV-4): no broker, or no CA for the proxy to trust, refuses the dispatch before anything runs.
    #[test]
    fn a_proxy_dispatch_without_a_broker_or_its_ca_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for missing in ["SANDY_CRED_BROKER_URL", "SANDY_CRED_CA"] {
            let mut env = broker_env(dir.path())?;
            env.remove(missing);
            let refused = run_credential(&proxy_dispatch(proxy_spec()), |k| env.get(k).cloned());
            anyhow::ensure!(
                matches!(refused, Err(DispatchError::CredentialBrokerUnavailable(_))),
                "without {missing}: {:?}",
                refused.err().map(|e| e.to_string())
            );
        }
        Ok(())
    }

    /// A proxy dispatch is never turned into a staged one: both kinds at once, a process job or a job with no egress
    /// proxy are refused (INV-1).
    #[test]
    fn a_proxy_dispatch_the_egress_proxy_cannot_hold_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let both = Dispatch {
            credential_spec: Some(sandy_executor_proto::CredentialSpec {
                target: "github-main".to_owned(),
                capabilities: vec!["read-code".to_owned()],
                repos: Vec::new(),
            }),
            ..proxy_dispatch(proxy_spec())
        };
        let no_egress = Dispatch {
            egress: None,
            ..proxy_dispatch(proxy_spec())
        };
        let process = Dispatch {
            backend: ProtoSandboxKind::Process.into(),
            ..proxy_dispatch(proxy_spec())
        };
        for (case, dispatch) in [("both", both), ("no egress", no_egress), ("process", process)] {
            let refused = run_credential(&dispatch, |k| env.get(k).cloned());
            anyhow::ensure!(
                matches!(refused, Err(DispatchError::ProxyCredentialsInvalid(_))),
                "{case}: {:?}",
                refused.err().map(|e| e.to_string())
            );
        }
        Ok(())
    }

    /// The proxy must always send explicit narrowing: a spec with no permissions, repository or target is refused.
    #[test]
    fn a_proxy_spec_missing_a_field_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let cases = [
            sandy_executor_proto::ProxyCredentialSpec {
                permissions: std::collections::HashMap::new(),
                ..proxy_spec()
            },
            sandy_executor_proto::ProxyCredentialSpec {
                repos: Vec::new(),
                ..proxy_spec()
            },
            sandy_executor_proto::ProxyCredentialSpec {
                target: String::new(),
                ..proxy_spec()
            },
            // #1014: a free-form host is never an LLM target (its upstream would be the job's choice).
            sandy_executor_proto::ProxyCredentialSpec {
                llm_targets: vec![llm_target("evil.example", &[])],
                ..proxy_spec()
            },
            sandy_executor_proto::ProxyCredentialSpec {
                llm_targets: vec![llm_target("gemini", &["gemini-pro"])],
                ..proxy_spec()
            },
            sandy_executor_proto::ProxyCredentialSpec {
                llm_targets: vec![llm_target("openai", &[]), llm_target("openai", &["gpt"])],
                ..proxy_spec()
            },
        ];
        for spec in cases {
            let refused = proxy_credentials_from(&spec, "job-1", |k| env.get(k).cloned());
            anyhow::ensure!(
                matches!(refused, Err(DispatchError::ProxyCredentialsInvalid(_))),
                "{spec:?}: {:?}",
                refused.err().map(|e| e.to_string())
            );
        }
        Ok(())
    }

    /// Review M4: the executor re-checks the narrowing as it does capabilities on the staged path: only the
    /// permissions a profile's capabilities render to (`metadata`, `contents`, `pull_requests`) at `read` or `write`.
    #[test]
    fn a_proxy_spec_with_a_permission_no_capability_renders_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        for (key, level) in [
            ("administration", "write"),
            ("contents", "admin"),
            ("metadata", ""),
            ("metadata", "write"),
        ] {
            let mut spec = proxy_spec();
            spec.permissions.insert(key.to_owned(), level.to_owned());
            let refused = proxy_credentials_from(&spec, "job-1", |k| env.get(k).cloned());
            anyhow::ensure!(
                matches!(refused, Err(DispatchError::ProxyCredentialsInvalid(_))),
                "{key}={level}: {:?}",
                refused.err().map(|e| e.to_string())
            );
        }
        Ok(())
    }

    /// The host's repository ceiling (`SANDY_CRED_REPOS`) holds for proxy credentials too.
    #[test]
    fn a_proxy_spec_outside_the_host_ceiling_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut env = broker_env(dir.path())?;
        env.insert("SANDY_CRED_REPOS".to_owned(), "acme/gadget".to_owned());
        let refused = proxy_credentials_from(&proxy_spec(), "job-1", |k| env.get(k).cloned());
        match refused {
            Err(DispatchError::CredentialCeilingExceeded { requested, .. }) => {
                assert_eq!(requested, ["acme/widget"]);
            }
            Err(other) => anyhow::bail!("expected CredentialCeilingExceeded, got {other}"),
            Ok(_) => anyhow::bail!("expected CredentialCeilingExceeded, got proxy credentials"),
        }
        Ok(())
    }

    /// `handle_dispatch` resolves the proxy credentials before anything runs: with no broker on the host the dispatch
    /// fails closed, before any flake resolution or launch.
    #[tokio::test]
    async fn handle_dispatch_refuses_a_proxy_dispatch_when_the_broker_is_unavailable() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            manifest_encoding: MANIFEST_ENCODING_FLAKE_V1.to_owned(),
            link_token: vec![0u8; REMOTE_LINK_TOKEN_LEN],
            forward_back: "127.0.0.1:9000".to_owned(),
            required_isolation_class: IsolationClass::Untrusted.into(),
            ..proxy_dispatch(proxy_spec())
        };
        let err = handle_dispatch(
            &dispatch,
            Box::new(sandy_test_support::FakeContainment::available()),
            PathBuf::from("/nonexistent/sandy-agent"),
            tokio::runtime::Handle::current(),
            true,
            sandy_api::backend::RunControl::with_timeout_secs(60),
            test_mesh_tls_config(),
        )
        .err()
        .context("a proxy dispatch with no broker must fail")?;
        anyhow::ensure!(
            matches!(
                err,
                HandleDispatchError::Dispatch(DispatchError::CredentialBrokerUnavailable(_))
            ),
            "expected CredentialBrokerUnavailable, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn resolve_agent_profile_for_dispatch_should_enforce_egress_ceiling_and_fail_closed_when_unconfigured()
    -> anyhow::Result<()> {
        let target = sandy_guest_template::host_target::host_target_for("linux", "x86_64");
        let sel = sandy_guest_template::agent_profiles::ProfileSelector::ByName("alpha".to_owned());

        // Missing SANDY_AGENT_PROFILES_FILE fails closed.
        assert!(matches!(
            resolve_agent_profile_for_dispatch(&sel, None, None, &target),
            Err(DispatchError::AgentProfile(_))
        ));

        let dir = tempfile::tempdir()?;
        let catalog_path = dir.path().join("sandyProfiles.json");
        std::fs::write(
            &catalog_path,
            r#"{
              "schemaVersion": 1,
              "profiles": {
                "alpha": {
                  "name": "alpha",
                  "description": "Primary ACP profile",
                  "harness": { "kind": "alpha", "command": ["alpha-acp"], "acp": true },
                  "models": { "default": "m1", "supported": ["m1"], "tiers": {} },
                  "capabilities": ["acp"],
                  "runtime": {
                    "mem": 2560,
                    "vcpu": 2,
                    "egress": ["api.alpha.example:443"],
                    "auth": { "kind": "secret-env", "name": "ALPHA_TOKEN" },
                    "memory": { "enable": true, "vsockPort": 5005 }
                  },
                  "resolvedTopologies": {
                    "x86_64-linux": {
                      "kernel": "/nix/store/k/bzImage",
                      "initrd": "/nix/store/i/initrd",
                      "store": { "erofs_image": "/nix/store/s.erofs" },
                      "kernel_cmdline": "console=ttyS0",
                      "cpu": 2,
                      "mem": 2560,
                      "shares": [],
                      "hypervisor": "qemu",
                      "agent_program": "/nix/store/a/bin/sandy-agent"
                    }
                  }
                }
              }
            }"#,
        )?;
        let path_str = catalog_path.to_string_lossy().into_owned();

        // Active egress ceiling omitting api.alpha.example:443 must fail closed.
        let restrictive = sandy_api::egress::AllowList {
            rules: vec![sandy_api::egress::EgressRule {
                host: "github.com".to_owned(),
                port: 443,
            }],
        };
        assert!(matches!(
            resolve_agent_profile_for_dispatch(&sel, Some(&path_str), Some(&restrictive), &target),
            Err(DispatchError::AgentProfile(_))
        ));

        // Active egress ceiling covering api.alpha.example:443 succeeds with prebuilt topology.
        let permitted = sandy_api::egress::AllowList {
            rules: vec![
                sandy_api::egress::EgressRule {
                    host: "github.com".to_owned(),
                    port: 443,
                },
                sandy_api::egress::EgressRule {
                    host: "api.alpha.example".to_owned(),
                    port: 443,
                },
            ],
        };
        let (resolved, profile) = resolve_agent_profile_for_dispatch(&sel, Some(&path_str), Some(&permitted), &target)?;
        assert_eq!(profile.name, "alpha");
        assert!(matches!(
            resolved,
            sandy_guest_template::ResolvedTemplate::Prebuilt { .. }
        ));
        Ok(())
    }

    #[test]
    fn dispatch_memory_plan_should_select_broker_reject_out_of_ceiling_and_refuse_legacy_without_flag()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut env = broker_env(dir.path())?;
        env.insert(
            "SANDY_MEMORY_ALLOWED_BANKS".to_owned(),
            "org-shared:ro,org-private:rw".to_owned(),
        );
        env.insert(
            "SANDY_MEMORY_BROKER_TARGET".to_owned(),
            "memory-sandbox.apps.int.kauki.xyz".to_owned(),
        );

        let valid_dispatch = Dispatch {
            job_id: "job-mem-1".to_owned(),
            memory_spec: Some(sandy_executor_proto::MemorySpec {
                mounts: vec![sandy_executor_proto::MemoryBankMount {
                    bank: "org-shared".to_owned(),
                    mode: "ro".to_owned(),
                }],
                ttl_slack_secs: 0,
            }),
            ..Dispatch::default()
        };

        // 1. Proves dispatch selects BrokerMemoryTokenSource when broker env is configured
        let plan = resolve_memory_plan_from(&valid_dispatch, None, None, false, |k| env.get(k).cloned())?;
        let ResolvedMemoryPlan::Broker(broker_plan) = plan else {
            anyhow::bail!("expected ResolvedMemoryPlan::Broker");
        };
        assert_eq!(broker_plan.target, "memory-sandbox.apps.int.kauki.xyz");
        assert_eq!(broker_plan.mounts.len(), 1);
        assert_eq!(broker_plan.mounts[0].bank, "org-shared");
        assert_eq!(broker_plan.mounts[0].mode, "ro");

        // 2. Rejects out-of-ceiling banks fail-closed before VM spawn
        let out_of_ceiling_dispatch = Dispatch {
            job_id: "job-mem-2".to_owned(),
            memory_spec: Some(sandy_executor_proto::MemorySpec {
                mounts: vec![sandy_executor_proto::MemoryBankMount {
                    bank: "org-shared".to_owned(),
                    mode: "rw".to_owned(), // allowed ceiling is only :ro
                }],
                ttl_slack_secs: 0,
            }),
            ..Dispatch::default()
        };
        let ceiling_err =
            resolve_memory_plan_from(&out_of_ceiling_dispatch, None, None, false, |k| env.get(k).cloned());
        assert!(
            matches!(
                ceiling_err,
                Err(DispatchError::MemoryToken(ref msg))
                    if msg.contains("exceeds SANDY_MEMORY_ALLOWED_BANKS host ceiling")
            ),
            "expected policy denial for out-of-ceiling bank, got: {ceiling_err:?}"
        );

        // 3. Refuses memory when broker is unconfigured
        let mut unconfigured_broker_env = env.clone();
        unconfigured_broker_env.remove("SANDY_CRED_BROKER_URL");

        let broker_err = resolve_memory_plan_from(&valid_dispatch, None, None, false, |k| {
            unconfigured_broker_env.get(k).cloned()
        });
        assert!(
            matches!(
                broker_err,
                Err(DispatchError::MemoryToken(ref msg))
                    if msg.contains("credential broker is not configured")
            ),
            "expected refusal when credential broker is unconfigured, got: {broker_err:?}"
        );

        // 4. Missing SPIFFE key/cert fails closed (spec line 264)
        let mut missing_key_env = env.clone();
        missing_key_env.insert(
            "SANDY_CRED_KEY".to_owned(),
            dir.path().join("nonexistent-key.pem").display().to_string(),
        );
        let key_err = resolve_memory_plan_from(&valid_dispatch, None, None, false, |k| missing_key_env.get(k).cloned());
        assert!(
            matches!(key_err, Err(DispatchError::CredentialBrokerUnavailable(_))),
            "expected CredentialBrokerUnavailable when key file does not exist, got: {key_err:?}"
        );

        // 5. Refuses deprecated host-secret environment variables (INV-8)
        for deprecated_knob in [
            "SANDY_ALLOW_LEGACY_HOST_SECRETS",
            "SANDY_MEMORY_TOKEN_FILE",
            "SANDY_CLAUDE_OAUTH_TOKEN_FILE",
        ] {
            let mut dep_env = env.clone();
            dep_env.insert(deprecated_knob.to_owned(), "some-val".to_owned());
            let dep_err = resolve_memory_plan_from(&valid_dispatch, None, None, false, |k| dep_env.get(k).cloned());
            assert!(
                matches!(
                    dep_err,
                    Err(DispatchError::MemoryToken(ref msg))
                        if msg.contains(deprecated_knob) && msg.contains("retired in favor of the unified credential-broker")
                ),
                "expected refusal of deprecated {deprecated_knob}, got: {dep_err:?}"
            );
        }

        Ok(())
    }

    fn sample_test_profile(
        name: &str,
        broker_targets: &[&str],
        auth_kind: &str,
        auth_name: &str,
    ) -> sandy_guest_template::agent_profiles::AgentProfile {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "description": "test profile",
            "harness": {
                "kind": "test",
                "command": ["test"],
                "acp": false,
            },
            "models": {
                "default": "test-model",
                "supported": ["test-model"]
            },
            "runtime": {
                "mem": 1024,
                "vcpu": 1,
                "auth": {
                    "kind": auth_kind,
                    "name": auth_name,
                }
            },
            "brokerTargets": broker_targets,
        }))
        .expect("valid profile json")
    }

    fn allow_hosts(hosts: &[&str]) -> sandy_api::egress::AllowList {
        sandy_api::egress::AllowList {
            rules: hosts
                .iter()
                .map(|host| sandy_api::egress::EgressRule {
                    host: (*host).to_string(),
                    port: 443,
                })
                .collect(),
        }
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_map_claude_profile_to_broker_anthropic_route() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let profile = sample_test_profile(
            "claude",
            &["api.anthropic.com", "memory-sandbox.apps.int.kauki.xyz"],
            "none",
            "",
        );
        let allow = allow_hosts(&["api.anthropic.com"]);

        let (routes, creds) =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-claude-1", |k| {
                env.get(k).cloned()
            })?;

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix(), "/anthropic");
        match &routes[0] {
            LlmRoute::Source(s) => {
                assert_eq!(s.upstream, "https://api.anthropic.com");
                assert_eq!(s.auth_header, LlmAuthHeader::AuthorizationBearer);
                assert_eq!(s.source, RouteSource::Broker);
            }
            LlmRoute::SecretFile(_) => panic!("expected LlmRoute::Source"),
        }

        let creds = creds.expect("proxy credentials present");
        assert!(creds.forge.is_none());
        assert_eq!(creds.llm_routes.len(), 1);
        assert_eq!(creds.llm_routes[0].prefix, "/anthropic");
        assert_eq!(creds.llm_routes[0].source, "kv-pool");
        assert_eq!(creds.llm_routes[0].target, "api.anthropic.com");
        assert_eq!(creds.run_id, "job-claude-1");
        assert_eq!(creds.profile.as_deref(), Some("claude"));
        assert_eq!(creds.max_run_secs, None);

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_map_antigravity_profile_to_broker_llm_routes() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let profile = sample_test_profile(
            "antigravity",
            &["llm.apps.int.kauki.xyz", "memory-sandbox.apps.int.kauki.xyz"],
            "ro-input-dir",
            "agy-auth",
        );
        let allow = allow_hosts(&["llm.apps.int.kauki.xyz"]);

        let (routes, creds) =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-agy-1", |k| {
                env.get(k).cloned()
            })?;

        assert_eq!(routes.len(), 4);
        let prefixes: Vec<&str> = routes.iter().map(|r| r.prefix()).collect();
        assert_eq!(prefixes, ["/anthropic", "/gemini", "/openai", "/openrouter/api"]);

        for r in &routes {
            match r {
                LlmRoute::Source(s) => {
                    assert_eq!(s.upstream, "https://llm.apps.int.kauki.xyz");
                    assert_eq!(s.source, RouteSource::Broker);
                    if s.prefix == "/gemini" {
                        assert_eq!(s.auth_header, LlmAuthHeader::XGoogApiKey);
                    } else {
                        assert_eq!(s.auth_header, LlmAuthHeader::AuthorizationBearer);
                    }
                }
                LlmRoute::SecretFile(_) => panic!("expected LlmRoute::Source"),
            }
        }

        let creds = creds.expect("proxy credentials present");
        assert!(creds.forge.is_none());
        assert_eq!(creds.max_run_secs, None);
        assert_eq!(creds.llm_routes.len(), 4);
        for cr in &creds.llm_routes {
            assert_eq!(cr.source, "kv");
            assert_eq!(cr.target, "llm.apps.int.kauki.xyz");
        }

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_give_direct_providers_precedence_over_gateway() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        // Gateway hostname sorts alphabetically before both `api.openai.com` and `generativelanguage.googleapis.com`.
        let profile = sample_test_profile(
            "mixed",
            &[
                "ai-gateway.example.com",
                "api.openai.com",
                "generativelanguage.googleapis.com",
            ],
            "none",
            "",
        );
        let allow = allow_hosts(&[
            "ai-gateway.example.com",
            "api.openai.com",
            "generativelanguage.googleapis.com",
        ]);

        let (routes, creds) =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-prec-1", |k| {
                env.get(k).cloned()
            })?;

        let by_prefix: std::collections::BTreeMap<&str, &str> = routes
            .iter()
            .map(|r| match r {
                LlmRoute::Source(s) => (s.prefix.as_str(), s.upstream.as_str()),
                LlmRoute::SecretFile(_) => panic!("expected broker route"),
            })
            .collect();
        assert_eq!(by_prefix.get("/openai"), Some(&"https://api.openai.com"));
        assert_eq!(
            by_prefix.get("/gemini"),
            Some(&"https://generativelanguage.googleapis.com")
        );
        assert_eq!(by_prefix.get("/anthropic"), Some(&"https://ai-gateway.example.com"));
        assert_eq!(
            by_prefix.get("/openrouter/api"),
            Some(&"https://ai-gateway.example.com")
        );
        let creds = creds.expect("proxy credentials present");
        let target_by_prefix: std::collections::BTreeMap<&str, &str> = creds
            .llm_routes
            .iter()
            .map(|r| (r.prefix.as_str(), r.target.as_str()))
            .collect();
        assert_eq!(target_by_prefix.get("/openai"), Some(&"api.openai.com"));
        assert_eq!(
            target_by_prefix.get("/gemini"),
            Some(&"generativelanguage.googleapis.com")
        );
        assert_eq!(target_by_prefix.get("/anthropic"), Some(&"ai-gateway.example.com"));

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_refuse_broker_target_denied_by_egress_allow_list() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let profile = sample_test_profile("claude", &["api.anthropic.com"], "none", "");

        // Deny-all allow-list must refuse broker targets fail-closed (INV-2).
        let deny_all = allow_hosts(&[]);
        let err =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&deny_all), &[], None, &[], "job-deny-1", |k| {
                env.get(k).cloned()
            });
        assert!(matches!(err, Err(DispatchError::LlmRoutes(msg)) if msg.contains("not permitted")));

        // Allow-list permitting a different host must also refuse api.anthropic.com.
        let other = allow_hosts(&["example.com"]);
        let err = resolve_llm_routes_and_credentials(Some(&profile), Some(&other), &[], None, &[], "job-deny-2", |k| {
            env.get(k).cloned()
        });
        assert!(matches!(err, Err(DispatchError::LlmRoutes(msg)) if msg.contains("api.anthropic.com:443")));

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_combine_forge_and_broker_llm_routes() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let profile = sample_test_profile("coder", &["api.anthropic.com"], "proxy", "github");
        let allow = allow_hosts(&["api.anthropic.com", "api.github.com"]);

        let existing_forge = ProxyCredentials {
            broker_url: "https://broker.example:8443".to_string(),
            ca_path: PathBuf::from("/etc/sandy/broker-ca.pem"),
            client_cert_path: PathBuf::from("/etc/sandy/runner.pem"),
            client_key_path: dir.path().join("key.pem"),
            run_id: "job-combined-1".to_string(),
            profile: Some("coder".to_string()),
            forge: Some(ForgeProxyTarget {
                target: "github-main".to_string(),
                repos: vec!["acme/widget".to_string()],
                permissions: [("contents".to_string(), "write".to_string())].into_iter().collect(),
            }),
            llm_routes: Vec::new(),
            max_run_secs: None,
        };

        let (routes, creds) = resolve_llm_routes_and_credentials(
            Some(&profile),
            Some(&allow),
            &[],
            Some(existing_forge),
            &[],
            "job-combined-1",
            |k| env.get(k).cloned(),
        )?;

        assert_eq!(routes.len(), 1);
        let creds = creds.expect("proxy credentials present");
        assert!(creds.forge.is_some());
        assert_eq!(creds.forge.as_ref().unwrap().target, "github-main");
        assert_eq!(creds.llm_routes.len(), 1);
        assert_eq!(creds.llm_routes[0].prefix, "/anthropic");

        Ok(())
    }

    fn llm_target(provider: &str, models: &[&str]) -> sandy_executor_proto::LlmTarget {
        sandy_executor_proto::LlmTarget {
            provider: provider.to_owned(),
            models: models.iter().map(|m| (*m).to_owned()).collect(),
        }
    }

    /// #1014 acceptance 1: a flake job with no agent profile gets a broker-backed LLM route from its proxy credential
    /// spec, through the same `BrokerCredentialRoute` table as the profile branch, with its model list.
    #[test]
    fn resolve_llm_routes_should_build_broker_route_from_spec_llm_target_when_no_agent_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let spec = sandy_executor_proto::ProxyCredentialSpec {
            llm_targets: vec![llm_target("openrouter", &["m/allowed"])],
            ..proxy_spec()
        };
        let forge = proxy_credentials_from(&spec, "job-flake-1", |k| env.get(k).cloned())?;
        let targets = spec_llm_targets(&spec)?;
        let allow = allow_hosts(&["openrouter.ai"]);

        let (routes, creds) =
            resolve_llm_routes_and_credentials(None, Some(&allow), &[], Some(forge), &targets, "job-flake-1", |k| {
                env.get(k).cloned()
            })?;

        assert_eq!(
            routes,
            vec![LlmRoute::Source(LlmSourceRoute {
                prefix: "/openrouter/api".to_owned(),
                upstream: "https://openrouter.ai/api".to_owned(),
                auth_header: LlmAuthHeader::AuthorizationBearer,
                source: RouteSource::Broker,
                models: vec!["m/allowed".to_owned()],
            })]
        );
        let creds = creds.context("proxy credentials present")?;
        assert_eq!(
            creds.llm_routes,
            vec![BrokerCredentialRoute {
                prefix: "/openrouter/api".to_owned(),
                source: "openrouter".to_owned(),
                target: "openrouter.ai".to_owned(),
            }]
        );
        assert!(creds.forge.is_some(), "the forge lease stays");
        Ok(())
    }

    /// #1014 acceptance 5 (INV-8 regression): a valid 0600 provider key file under `SANDY_OPERATOR_SECRETS_DIR` never
    /// yields a route. Fails if the retired host-file loader comes back as a fallback for a run with no broker target,
    /// or next to broker targets.
    #[test]
    fn resolve_llm_routes_should_never_load_host_key_files_when_operator_secrets_dir_is_set() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let secrets = dir.path().join("operator-secrets");
        std::fs::create_dir(&secrets)?;
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))?;
        let key = secrets.join("OPENROUTER_API_KEY");
        std::fs::write(&key, "sk-or-host-file-canary")?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        let mut env = broker_env(dir.path())?;
        env.insert("SANDY_OPERATOR_SECRETS_DIR".to_owned(), secrets.display().to_string());
        let allow = allow_hosts(&["openrouter.ai"]);

        let (routes, creds) =
            resolve_llm_routes_and_credentials(None, Some(&allow), &[], None, &[], "job-no-target", |k| {
                env.get(k).cloned()
            })?;
        assert!(routes.is_empty(), "no broker target, no route: {routes:?}");
        assert!(creds.is_none());

        let spec = sandy_executor_proto::ProxyCredentialSpec {
            llm_targets: vec![llm_target("openai", &[])],
            ..proxy_spec()
        };
        let forge = proxy_credentials_from(&spec, "job-with-target", |k| env.get(k).cloned())?;
        let allow = allow_hosts(&["openrouter.ai", "api.openai.com"]);
        let (routes, _) = resolve_llm_routes_and_credentials(
            None,
            Some(&allow),
            &[],
            Some(forge),
            &spec_llm_targets(&spec)?,
            "job-with-target",
            |k| env.get(k).cloned(),
        )?;
        assert!(
            routes.iter().all(|r| matches!(r, LlmRoute::Source(_))),
            "never a host secret file: {routes:?}"
        );
        assert!(!routes.iter().any(|r| r.prefix() == "/openrouter"), "{routes:?}");
        Ok(())
    }

    /// #1014: a spec target must pass the same egress check as a profile target (INV-2), and may not claim a route the
    /// agent profile already serves (one model list would go unenforced).
    #[test]
    fn resolve_llm_routes_should_refuse_spec_target_denied_by_egress_or_claimed_by_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let targets = vec![sandy_api::llm::LlmTarget::new("openrouter", &[])?];

        let err = resolve_llm_routes_and_credentials(
            None,
            Some(&allow_hosts(&["example.com"])),
            &[],
            None,
            &targets,
            "job-deny",
            |k| env.get(k).cloned(),
        );
        assert!(
            matches!(&err, Err(DispatchError::LlmRoutes(msg)) if msg.contains("openrouter.ai:443")),
            "{err:?}"
        );

        let profile = sample_test_profile("router", &["openrouter.ai"], "none", "");
        let err = resolve_llm_routes_and_credentials(
            Some(&profile),
            Some(&allow_hosts(&["openrouter.ai"])),
            &[],
            None,
            &targets,
            "job-both",
            |k| env.get(k).cloned(),
        );
        assert!(
            matches!(&err, Err(DispatchError::LlmRoutes(msg)) if msg.contains("/openrouter")),
            "{err:?}"
        );
        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_fail_closed_without_broker_and_refuse_deprecated_knobs()
    -> anyhow::Result<()> {
        let profile = sample_test_profile("claude", &["api.anthropic.com"], "none", "");
        let allow = allow_hosts(&["api.anthropic.com"]);
        let empty_env = std::collections::BTreeMap::<String, String>::new();

        // 1. Unset broker fails closed
        let err =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-no-broker", |k| {
                empty_env.get(k).cloned()
            });
        assert!(
            matches!(err, Err(DispatchError::CredentialBrokerUnavailable(ref msg)) if msg.contains("broker LLM targets but credential broker is unconfigured")),
            "expected fail closed with CredentialBrokerUnavailable when broker is unconfigured, got: {err:?}"
        );

        // 2. Missing SPIFFE key fails closed
        let dir = tempfile::tempdir()?;
        let mut broker = broker_env(dir.path())?;
        broker.insert(
            "SANDY_CRED_KEY".to_string(),
            dir.path().join("missing-key.pem").display().to_string(),
        );
        let err =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-missing-key", |k| {
                broker.get(k).cloned()
            });
        assert!(
            matches!(err, Err(DispatchError::CredentialBrokerUnavailable(ref msg)) if msg.contains("SANDY_CRED_KEY")),
            "expected fail closed on missing SPIFFE key, got: {err:?}"
        );

        // 3. Every deprecated host secret knob fails closed with explicit deprecation error (INV-8)
        for knob in crate::capability::DEPRECATED_HOST_SECRET_KNOBS {
            let mut env = broker_env(dir.path())?;
            env.insert(knob.to_string(), "supersecret-token-value".to_string());
            let err = resolve_llm_routes_and_credentials(
                Some(&profile),
                Some(&allow),
                &[],
                None,
                &[],
                "job-deprecated-knob",
                |k| env.get(k).cloned(),
            );
            match err {
                Err(DispatchError::LlmRoutes(msg)) => {
                    assert!(
                        msg.contains(knob),
                        "deprecation error must name offending knob {knob}: {msg}"
                    );
                    assert!(
                        msg.contains("retired"),
                        "deprecation error must state variable was retired: {msg}"
                    );
                    assert!(
                        !msg.contains("supersecret-token-value"),
                        "deprecation error must leak zero secret bytes (INV-6): {msg}"
                    );
                }
                other => panic!("expected DispatchError::LlmRoutes for {knob}, got: {other:?}"),
            }
        }

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_refuse_when_llm_secret_is_staged_inv1() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let env = broker_env(dir.path())?;
        let profile = sample_test_profile("claude", &["api.anthropic.com"], "none", "");
        let allow = allow_hosts(&["api.anthropic.com"]);

        let err = resolve_llm_routes_and_credentials(
            Some(&profile),
            Some(&allow),
            &["secrets/ANTHROPIC_API_KEY".to_string()],
            None,
            &[],
            "job-inv1",
            |k| env.get(k).cloned(),
        );
        assert!(matches!(err, Err(DispatchError::LlmRoutes(msg)) if msg.contains("INV-1 violation")));

        Ok(())
    }

    #[test]
    fn resolve_llm_routes_and_credentials_should_refuse_when_broker_ca_is_missing() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut env = broker_env(dir.path())?;
        env.remove("SANDY_CRED_CA");
        let profile = sample_test_profile("claude", &["api.anthropic.com"], "none", "");
        let allow = allow_hosts(&["api.anthropic.com"]);

        let err =
            resolve_llm_routes_and_credentials(Some(&profile), Some(&allow), &[], None, &[], "job-ca-missing", |k| {
                env.get(k).cloned()
            });
        assert!(matches!(
            err,
            Err(DispatchError::CredentialBrokerUnavailable(msg)) if msg.contains("SANDY_CRED_CA is unset")
        ));

        Ok(())
    }

    #[test]
    fn stage_profile_ro_auth_dir_should_stage_valid_0700_dir() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let auth_dir = dir.path().join("agy-auth");
        std::fs::create_dir_all(&auth_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700))?;
        }

        let profile = sample_test_profile("antigravity", &[], "ro-input-dir", "agy-auth");
        let mut run_inputs = Vec::new();
        let env = std::collections::BTreeMap::from([(
            "SANDY_OPERATOR_SECRETS_DIR".to_string(),
            dir.path().display().to_string(),
        )]);

        stage_profile_ro_auth_dir(&mut run_inputs, Some(&profile), |k| env.get(k).cloned())?;

        assert_eq!(run_inputs.len(), 1);
        assert_eq!(run_inputs[0].name, "agy-auth");
        assert_eq!(run_inputs[0].host, auth_dir);
        assert_eq!(run_inputs[0].root, None);

        Ok(())
    }

    #[test]
    fn stage_profile_ro_auth_dir_should_refuse_symlink_or_loose_dir() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let loose_dir = dir.path().join("loose-auth");
        std::fs::create_dir_all(&loose_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755))?;
        }

        let profile = sample_test_profile("antigravity", &[], "ro-input-dir", "loose-auth");
        let mut run_inputs = Vec::new();
        let env = std::collections::BTreeMap::from([(
            "SANDY_OPERATOR_SECRETS_DIR".to_string(),
            dir.path().display().to_string(),
        )]);

        let err = stage_profile_ro_auth_dir(&mut run_inputs, Some(&profile), |k| env.get(k).cloned());
        assert!(matches!(err, Err(DispatchError::AgentProfile(msg)) if msg.contains("is invalid")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let real_dir = dir.path().join("real-auth");
            std::fs::create_dir_all(&real_dir)?;
            std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700))?;
            let symlink_dir = dir.path().join("symlink-auth");
            std::os::unix::fs::symlink(&real_dir, &symlink_dir)?;

            let sym_profile = sample_test_profile("antigravity", &[], "ro-input-dir", "symlink-auth");
            let mut sym_inputs = Vec::new();
            let sym_err = stage_profile_ro_auth_dir(&mut sym_inputs, Some(&sym_profile), |k| env.get(k).cloned());
            assert!(matches!(sym_err, Err(DispatchError::AgentProfile(msg)) if msg.contains("is invalid")));
        }

        Ok(())
    }

    #[test]
    fn stage_profile_ro_auth_dir_should_skip_when_input_already_provided() -> anyhow::Result<()> {
        let profile = sample_test_profile("antigravity", &[], "ro-input-dir", "agy-auth");
        let mut run_inputs = vec![Input {
            root: None,
            host: PathBuf::from("/caller/provided/agy-auth"),
            name: "agy-auth".to_string(),
            guest_path: None,
        }];

        // Neither SANDY_OPERATOR_SECRETS_DIR nor SANDY_ACP_STACK_DIR is set, but input is already present
        stage_profile_ro_auth_dir(&mut run_inputs, Some(&profile), |_| None)?;

        assert_eq!(run_inputs.len(), 1);
        assert_eq!(run_inputs[0].host, PathBuf::from("/caller/provided/agy-auth"));

        Ok(())
    }
}
