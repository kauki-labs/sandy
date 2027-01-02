//! A job's daemon-minted forge credential (#481, `sandyd.md` decision 37).
//!
//! A Submit naming `credential` gets a scoped token minted here, before dispatch,
//! through the reusable [`sandy::CredentialBracket`]. A mint failure refuses the
//! Submit, so no host is ever dispatched without its token. The token is staged as
//! a `0600` file in a fresh `0700` daemon-owned dir and handed to the job as the
//! [`CREDENTIAL_SECRET_NAME`] secret, by path, through the #496 path-secret field of
//! `Dispatch`. [`JobCredentials::release`] revokes it and removes the file on every
//! terminal state: finish, cancel, dispatch failure, and executor loss.
//!
//! Local dispatch only: the token file is only readable on this machine, so a
//! credentialed job must land on a host-executor that declared
//! `shares_submitter_filesystem` (#495 tracks the encrypted mesh transport a remote
//! hand-off would need).

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use sandy::{CredentialBracket, DirFingerprint, Scope, SharedProvider, StagingTarget};

use crate::store::{CredentialRecord, JobStore};

/// The secret name the job sees the token under: the same name `sandy run
/// --credential` injects.
pub const CREDENTIAL_SECRET_NAME: &str = "GITHUB_TOKEN";

/// The daemon's bound on one provider call (mint or revoke). Far below the CLI's
/// [`sandy::CALL_DEADLINE`] (1500 s): each call holds a blocking-pool thread the
/// job store also needs, so a hung forge must give it back quickly.
pub const DAEMON_CALL_TIMEOUT: Duration = Duration::from_secs(45);

/// The most credential releases that run at once. More wait for a slot; none is
/// skipped. Bounds the blocking-pool threads a hung forge's revokes can hold.
pub const MAX_CONCURRENT_RELEASES: usize = 8;

/// Builds the provider and scope for a named credential. The production resolver
/// is [`TrustRootResolver`]; a test injects a fake provider.
pub trait CredentialResolver: Send + Sync {
    /// Resolve trust root `name` with `capabilities` (CLI spellings, empty means
    /// `read-code`) into a provider and the scope to mint for.
    ///
    /// # Errors
    /// A human-readable reason: an unknown trust root, a bad capability, or an
    /// adapter that cannot be built. It never carries a token: none exists yet.
    fn resolve(&self, name: &str, capabilities: &[String]) -> Result<(SharedProvider, Scope), String>;

    /// The provider for trust root `name` alone: the caller supplies the scope (an environment's identity profile,
    /// #706).
    ///
    /// # Errors
    /// As [`CredentialResolver::resolve`].
    fn provider(&self, name: &str) -> Result<SharedProvider, String>;
}

pub use sandy::BrokerConfig;

/// The broker lease a `delivery = proxy` profile's run gets (proxy credential injection Block 7, design amendment A5):
/// the profile's `credential` as the broker target, its targets as the repositories, and its capabilities rendered to
/// explicit GitHub permissions, never left out. The proxy's forge write gate is `contents = write`, so a lease asked
/// for with no narrowing could be broader than the gate. The profile name rides along as an audit field only; the
/// broker's lockout stays per runner.
///
/// # Errors
/// The rule the profile's targets break for the proxy's forge route (`<owner>/<repo>`, one owner), checked here with
/// the proxy's own rule so a Submit is refused before any row, not at proxy start. The text names the rule, never a
/// target or the profile name.
pub fn proxy_credential_spec(
    profile: &sandy::IdentityProfile,
    requested_llm: &[sandy_control_proto::LlmTarget],
) -> Result<sandy_executor_proto::ProxyCredentialSpec, String> {
    let llm_targets = narrow_llm_targets(profile.llm_targets(), requested_llm)?;
    let scope = profile.scope();
    let repos: Vec<String> = scope.targets.iter().map(|target| target.0.clone()).collect();
    let permissions: HashMap<String, String> = sandy::render_github_permissions(&scope.capabilities)
        .into_iter()
        .collect();
    // The proxy's own check of the forge envelope, run here so a profile it would refuse never reaches a host.
    let forge = sandy_egress_proxy::forge::ForgeConfig {
        targets: repos.clone(),
        git_upstream: None,
        api_upstream: None,
    };
    let lease = sandy_egress_proxy::credential::CredentialScope {
        repositories: Some(repos.iter().map(|repo| sandy::bare_repo(repo)).collect()),
        permissions: Some(permissions.clone()),
    };
    sandy_egress_proxy::forge::ForgeScope::new(&forge, &lease).map_err(|e| {
        format!(
            "a profile with delivery = proxy needs targets the forge route serves, one GitHub owner's <owner>/<repo>: \
             {e}"
        )
    })?;
    Ok(sandy_executor_proto::ProxyCredentialSpec {
        target: profile.credential().to_owned(),
        repos,
        permissions,
        profile: profile.name().to_owned(),
        llm_targets: llm_targets
            .into_iter()
            .map(|t| sandy_executor_proto::LlmTarget {
                provider: t.provider.name().to_owned(),
                models: t.models,
            })
            .collect(),
    })
}

/// The LLM targets a run gets (#1014): the profile's, or the Submit's narrowing of them. A requested provider must be
/// one the profile grants, and when the profile lists models the request's models must be among them; a request with
/// no models takes the profile's list. The Submit can only take away, never add: the operator's profile is the grant.
///
/// # Errors
/// The rule the request breaks, never a value from it.
fn narrow_llm_targets(
    granted: &[sandy_api::llm::LlmTarget],
    requested: &[sandy_control_proto::LlmTarget],
) -> Result<Vec<sandy_api::llm::LlmTarget>, String> {
    if requested.is_empty() {
        return Ok(granted.to_vec());
    }
    let requested = requested
        .iter()
        .map(|t| sandy_api::llm::LlmTarget::new(&t.provider, &t.models))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("llm_targets: {e}"))?;
    sandy_api::llm::LlmTarget::check_unique(&requested).map_err(|e| format!("llm_targets: {e}"))?;
    requested
        .into_iter()
        .map(|want| {
            let Some(grant) = granted.iter().find(|g| g.provider == want.provider) else {
                return Err(format!(
                    "llm_targets names provider {} and the profile grants no LLM target for it",
                    want.provider
                ));
            };
            let models = match (grant.models.is_empty(), want.models.is_empty()) {
                (_, true) => grant.models.clone(),
                (true, false) => want.models,
                (false, false) if want.models.iter().all(|m| grant.models.contains(m)) => want.models,
                (false, false) => {
                    return Err(format!(
                        "llm_targets for provider {} names a model outside the profile's model list",
                        want.provider
                    ));
                }
            };
            Ok(sandy_api::llm::LlmTarget {
                provider: want.provider,
                models,
            })
        })
        .collect()
}

/// A credential resolver backed by [`sandy::BrokerCredentialProvider`].
pub struct BrokerResolver {
    /// The broker configuration.
    pub config: BrokerConfig,
}

impl BrokerResolver {
    /// Create a new resolver with `config`.
    #[must_use]
    pub fn new(config: BrokerConfig) -> Self {
        Self { config }
    }
}

impl CredentialResolver for BrokerResolver {
    fn resolve(&self, _name: &str, capabilities: &[String]) -> Result<(SharedProvider, Scope), String> {
        let provider = self.provider(_name)?;
        let mut caps = Vec::new();
        for cap_str in capabilities {
            match cap_str.as_str() {
                "read-code" => caps.push(sandy::Capability::ReadCode),
                "write-code" => caps.push(sandy::Capability::WriteCode),
                "read-pr" => caps.push(sandy::Capability::ReadPr),
                "write-pr" => caps.push(sandy::Capability::WritePr),
                other => return Err(format!("unknown capability {other:?}")),
            }
        }
        if caps.is_empty() {
            caps.push(sandy::Capability::ReadCode);
        }
        let scope = Scope {
            targets: self.config.targets.iter().map(|t| sandy::Target(t.clone())).collect(),
            capabilities: caps,
        };
        Ok((provider, scope))
    }

    fn provider(&self, _name: &str) -> Result<SharedProvider, String> {
        let provider = sandy::BrokerCredentialProvider::new(
            self.config.url.clone(),
            self.config.target.clone(),
            &self.config.cert_path,
            &self.config.key_path,
            self.config.ca_path.as_deref(),
        )
        .map_err(|e| format!("broker provider init error: {e}"))?;
        Ok(Arc::new(provider))
    }
}

/// The production resolver: the trust roots `sandy cred github register` wrote
/// under [`sandy::trust_roots_dir`], resolved by [`sandy::resolve_provider`], the
/// same resolution `sandy run --credential` uses, or [`BrokerResolver`] when broker
/// environment variables are configured.
pub struct TrustRootResolver;

impl TrustRootResolver {
    /// Resolve trust root with custom environment getter.
    pub fn resolve_with_get(
        name: &str,
        capabilities: &[String],
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<(SharedProvider, Scope), String> {
        match BrokerConfig::from_get(&get) {
            Ok(Some(broker_cfg)) => {
                let matches_name =
                    name == "broker" || name == broker_cfg.target || broker_cfg.name.as_deref() == Some(name);
                if matches_name {
                    return BrokerResolver::new(broker_cfg).resolve(name, capabilities);
                }
            }
            Err(e) => return Err(e),
            Ok(None) => {
                if name == "broker" {
                    return Err("broker credentials requested but SANDY_CRED_BROKER_URL is not set".to_string());
                }
            }
        }

        let dir = sandy::trust_roots_dir().map_err(|e| format!("trust-roots dir: {e}"))?;
        let (adapter, scope) = sandy::resolve_provider(&dir, name, capabilities)?;
        Ok((Arc::new(adapter.with_call_deadline(DAEMON_CALL_TIMEOUT)), scope))
    }

    /// Resolve provider with custom environment getter.
    pub fn provider_with_get(name: &str, get: impl Fn(&str) -> Option<String>) -> Result<SharedProvider, String> {
        match BrokerConfig::from_get(&get) {
            Ok(Some(broker_cfg)) => {
                let matches_name =
                    name == "broker" || name == broker_cfg.target || broker_cfg.name.as_deref() == Some(name);
                if matches_name {
                    return BrokerResolver::new(broker_cfg).provider(name);
                }
            }
            Err(e) => return Err(e),
            Ok(None) => {
                if name == "broker" {
                    return Err("broker credentials requested but SANDY_CRED_BROKER_URL is not set".to_string());
                }
            }
        }

        let dir = sandy::trust_roots_dir().map_err(|e| format!("trust-roots dir: {e}"))?;
        let (adapter, _targets) = sandy::resolve_adapter(&dir, name)?;
        Ok(Arc::new(adapter.with_call_deadline(DAEMON_CALL_TIMEOUT)))
    }
}

impl CredentialResolver for TrustRootResolver {
    fn resolve(&self, name: &str, capabilities: &[String]) -> Result<(SharedProvider, Scope), String> {
        Self::resolve_with_get(name, capabilities, |k| std::env::var(k).ok())
    }

    fn provider(&self, name: &str) -> Result<SharedProvider, String> {
        Self::provider_with_get(name, |k| std::env::var(k).ok())
    }
}

/// The outcome of redacting a job's staged token from some bytes.
#[derive(Debug)]
pub enum Redaction {
    /// The token was replaced wherever it occurred.
    Redacted(Vec<u8>),
    /// The job holds no live credential (none minted, or already released), so
    /// nothing could be redacted. Callers that must not store a token drop the bytes.
    NotHeld(Vec<u8>),
    /// The job holds a credential but its staged file could not be read.
    Unavailable,
}

fn unix_secs(time: std::time::SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The handle id of the record `job_id` has in `batch`, for the log line.
fn record_handle(batch: &[(String, CredentialRecord)], job_id: &str) -> String {
    batch
        .iter()
        .find(|(id, _)| id == job_id)
        .map(|(_, record)| record.handle_id.clone())
        .unwrap_or_default()
}

fn forget(store: &JobStore, job_id: &str) {
    if let Err(e) = store.clear_credential(job_id) {
        tracing::warn!(job_id, error = %e, "could not clear a credential record");
    }
}

/// Revoke the credential `record` names through trust root `record.trust_root`'s provider, then remove its staged
/// token file and dir whatever the revoke said. Blocking; run it on a thread of its own (the provider may own a
/// runtime). Also the offline `sandyd cancel`'s revoke.
///
/// # Errors
/// A human-readable reason: the trust root cannot be resolved, or the provider's revoke failed.
pub fn revoke_recorded(resolver: &dyn CredentialResolver, record: &CredentialRecord) -> Result<(), String> {
    let result = resolver.provider(&record.trust_root).and_then(|provider| {
        let lease = sandy::Lease {
            secret_ref: sandy::SecretRef {
                root: None,
                name: CREDENTIAL_SECRET_NAME.to_owned(),
                source: sandy::SecretSource::File(record.token_path.clone()),
            },
            expires_at: std::time::UNIX_EPOCH + Duration::from_secs(record.expires_at_unix),
            handle: sandy::CredentialHandle {
                id: record.handle_id.clone(),
            },
        };
        provider.revoke(&lease).map_err(|e| e.to_string())
    });
    remove_staged(&record.token_path);
    result
}

/// Start [`revoke_recorded`] on a thread of its own and return the receiver of its outcome, so the caller can bound
/// the wait. The thread owns the provider, which may own a runtime that must not drop on a runtime thread.
fn spawn_revoke(
    resolver: Arc<dyn CredentialResolver>,
    record: CredentialRecord,
) -> Result<std::sync::mpsc::Receiver<Result<(), String>>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("sandy-cred-recover".to_owned())
        .spawn(move || {
            let _ = tx.send(revoke_recorded(resolver.as_ref(), &record));
        })
        .map_err(|e| format!("could not start the revoke thread: {e}"))?;
    Ok(rx)
}

/// Wait for a revoke started by [`spawn_revoke`] until `deadline`. A revoke that is still running then is reported as
/// failed; its thread finishes (and removes the staged file) whenever the provider answers.
fn await_revoke(
    rx: &std::sync::mpsc::Receiver<Result<(), String>>,
    deadline: std::time::Instant,
) -> Result<(), String> {
    match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
        Ok(outcome) => outcome,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("the revoke did not finish within its bound".to_owned()),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err("the revoke thread panicked".to_owned()),
    }
}

/// [`revoke_recorded`] on its own thread, bounded by `timeout`: for the offline `sandyd cancel`, which must not hang on
/// a provider that never answers.
///
/// # Errors
/// As [`revoke_recorded`], or a message naming the bound when the provider did not answer in time.
pub fn revoke_recorded_bounded(
    resolver: Arc<dyn CredentialResolver>,
    record: &CredentialRecord,
    timeout: Duration,
) -> Result<(), String> {
    let rx = spawn_revoke(resolver, record.clone())?;
    await_revoke(&rx, std::time::Instant::now() + timeout)
}

/// Remove a recorded staged token file and its `cred-*` dir. Refuses a path that is not shaped like one the daemon
/// stages, so a damaged record cannot point this at another file. Best effort.
fn remove_staged(token_path: &std::path::Path) {
    let Some(dir) = token_path.parent() else { return };
    let shaped = token_path.file_name().is_some_and(|n| n == CREDENTIAL_SECRET_NAME)
        && dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("cred-"));
    if !shaped {
        tracing::warn!(path = %token_path.display(), "a credential record names a path that is not a staged token; leaving it");
        return;
    }
    match std::fs::remove_file(token_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(path = %token_path.display(), error = %e, "could not remove a staged token file"),
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(dir = %dir.display(), error = %e, "could not remove a staging dir"),
    }
}

/// What [`JobCredentials::recover`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Jobs whose credential was revoked and whose staged file is gone.
    pub revoked: Vec<String>,
    /// Jobs whose credential had already expired: nothing to revoke, the record was dropped.
    pub expired: Vec<String>,
    /// Jobs whose revoke failed: the record stays, and the next start tries again.
    pub failed: Vec<String>,
}

/// The daemon's credential configuration and the brackets of its live jobs.
pub struct JobCredentials {
    resolver: Arc<dyn CredentialResolver>,
    /// Where per-job `cred-*` dirs are created. `None` uses the sandy staging base
    /// ([`sandy_fsutil::private_staging_dir`]), whose stale `cred-*` dirs `sandy gc`
    /// sweeps after a crash.
    staging_base: Option<PathBuf>,
    /// The bound on each provider call (mint, revoke).
    call_timeout: Duration,
    /// Slots for releases running at once ([`MAX_CONCURRENT_RELEASES`]).
    release_slots: Arc<tokio::sync::Semaphore>,
    /// Where each live credential's revocation record is kept, so a restarted daemon can revoke it (#830).
    store: Option<Arc<JobStore>>,
    live: Mutex<HashMap<String, CredentialBracket>>,
}

impl JobCredentials {
    /// Credentials resolved by `resolver`, staged under the sandy staging base,
    /// with each provider call bounded by [`DAEMON_CALL_TIMEOUT`] and at most
    /// [`MAX_CONCURRENT_RELEASES`] releases at once.
    #[must_use]
    pub fn new(resolver: Arc<dyn CredentialResolver>) -> Self {
        Self {
            resolver,
            staging_base: None,
            call_timeout: DAEMON_CALL_TIMEOUT,
            release_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RELEASES)),
            store: None,
            live: Mutex::new(HashMap::new()),
        }
    }

    /// Keep each live credential's revocation record in `store` (#830): written when a job adopts its credential,
    /// cleared once the revoke succeeds, read by [`JobCredentials::recover`] after a restart.
    #[must_use]
    pub fn with_store(mut self, store: Arc<JobStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Stage per-job dirs under `base` instead of the sandy staging base.
    #[must_use]
    pub fn with_staging_base(mut self, base: PathBuf) -> Self {
        self.staging_base = Some(base);
        self
    }

    /// Bound each provider call by `timeout` instead of [`DAEMON_CALL_TIMEOUT`].
    #[must_use]
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    /// The bound on each provider call.
    #[must_use]
    pub fn call_timeout(&self) -> Duration {
        self.call_timeout
    }

    /// Run at most `max` (at least 1) releases at once instead of
    /// [`MAX_CONCURRENT_RELEASES`].
    #[must_use]
    pub fn with_max_concurrent_releases(mut self, max: usize) -> Self {
        self.release_slots = Arc::new(tokio::sync::Semaphore::new(max.max(1)));
        self
    }

    /// `bytes` with `job_id`'s staged token redacted. Blocking (reads the staged
    /// file): call it from a blocking task. Reads the file after the live-map lock
    /// is released.
    #[must_use]
    pub fn redact_bytes(&self, job_id: &str, bytes: Vec<u8>) -> Redaction {
        let redactor = self.lock_live().get(job_id).map(CredentialBracket::redactor);
        match redactor {
            None => Redaction::NotHeld(bytes),
            Some(redactor) => match redactor.redact_bytes(bytes) {
                Some(redacted) => Redaction::Redacted(redacted),
                None => Redaction::Unavailable,
            },
        }
    }

    /// The live credential handle of `job_id`, if it holds one.
    #[must_use]
    pub fn handle(&self, job_id: &str) -> Option<sandy::CredentialHandle> {
        self.lock_live().get(job_id).and_then(CredentialBracket::handle)
    }

    /// The number of jobs holding a live credential.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.lock_live().len()
    }

    /// Mint credential `name` with `capabilities` and stage it as a `0600`
    /// [`CREDENTIAL_SECRET_NAME`] file in a fresh `0700` dir. Blocking: run it off
    /// the async runtime. The returned bracket revokes on drop, so a Submit that
    /// fails after this call cannot leak the token; hand it to
    /// [`JobCredentials::adopt`] once the job exists.
    ///
    /// # Errors
    /// A human-readable reason when the trust root cannot be resolved, the dir
    /// cannot be created, or the mint or stage fails. Nothing stays staged or
    /// live on an error.
    pub fn mint(&self, name: &str, capabilities: &[String]) -> Result<CredentialBracket, String> {
        let (provider, scope) = self.resolver.resolve(name, capabilities)?;
        let dir = self
            .create_dir()
            .map_err(|e| format!("create the credential staging dir: {e}"))?;
        let (dev, ino) = dir
            .dev_ino()
            .map_err(|e| format!("fingerprint the credential staging dir: {e}"))?;
        let target = StagingTarget {
            dir: dir.path().to_path_buf(),
            fingerprint: DirFingerprint { dev, ino },
            secret_name: CREDENTIAL_SECRET_NAME.to_owned(),
            remove_dir_on_revoke: true,
        };
        drop(dir);
        let dir_path = target.dir.clone();
        CredentialBracket::mint_and_stage(provider, &scope, target, sandy::MAX_TTL_SECS, self.call_timeout).map_err(
            |e| {
                if let Err(rm) = std::fs::remove_dir(&dir_path) {
                    tracing::warn!(dir = %dir_path.display(), error = %rm, "could not remove an unused credential staging dir");
                }
                e.to_string()
            },
        )
    }

    /// Hold `bracket`, minted from trust root `trust_root`, as `job_id`'s live credential until
    /// [`JobCredentials::release`]. Blocking when a store is set (it records the revocation state): call it from a
    /// blocking task.
    pub fn adopt(&self, job_id: &str, trust_root: &str, bracket: CredentialBracket) {
        // Live first, then the record: a recovery pass that reads the record finds the job live and skips it.
        let (handle, expires_at, source) = (bracket.handle(), bracket.expires_at(), bracket.secret_ref().source);
        let previous = self.lock_live().insert(job_id.to_owned(), bracket);
        self.record(job_id, trust_root, handle, expires_at, source);
        if previous.is_some() {
            // Job ids are fresh UUIDs; a second adopt is a caller bug. The
            // displaced bracket revokes on drop, so it still does not leak.
            tracing::warn!(job_id, "a job adopted a second credential; revoking the first");
        }
    }

    /// Revoke `job_id`'s credential and remove its staged file and dir, if it
    /// holds one. Idempotent: every terminal path calls this, and only the first
    /// call finds the credential. When a tokio runtime is current, the revoke
    /// runs on the blocking pool once one of the release slots is free: a
    /// release waits for a slot, it is never skipped. A revoke failure is
    /// logged as a warning naming the job and the handle; the token then stays
    /// valid until its native expiry.
    pub fn release(&self, job_id: &str) {
        let Some(bracket) = self.lock_live().remove(job_id) else {
            return;
        };
        let job = job_id.to_owned();
        let job_id = job_id.to_owned();
        let store = self.store.clone();
        let teardown = move || {
            let handle = bracket.handle().map(|h| h.id).unwrap_or_default();
            match bracket.revoke() {
                Ok(()) => {
                    tracing::info!(
                        job_id,
                        handle,
                        "revoked the job's credential and removed its staged file"
                    );
                    // Only a revoke that worked forgets the record: a failed one stays for the next start (#830).
                    if let Some(Err(e)) = store.as_ref().map(|store| store.clear_credential(&job_id)) {
                        tracing::warn!(job_id, error = %e, "could not clear the job's credential record");
                    }
                }
                Err(e) => tracing::warn!(
                    job_id,
                    handle,
                    error = %e,
                    "credential revoke at job teardown failed; the token stays valid until its native expiry"
                ),
            }
            // `Handle::try_current` succeeds on this blocking-pool thread, so the
            // bracket's `Drop` hands the provider to a `sandy-cred-drop` thread
            // and it drops there, outside any runtime: a live adapter owns a
            // tokio runtime, which must not drop inside another one.
            drop(bracket);
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let slots = Arc::clone(&self.release_slots);
                runtime.spawn(async move {
                    // `acquire_owned` fails only on a closed semaphore, which this
                    // one never is; revoke anyway rather than skip.
                    let _slot = slots.acquire_owned().await.ok();
                    if let Err(e) = tokio::task::spawn_blocking(teardown).await {
                        tracing::warn!(job_id = job, error = %e, "the credential release task failed");
                    }
                });
            }
            Err(_) => teardown(),
        }
    }

    /// The revocation records in the store: the credentials a previous daemon left behind, when read before this daemon
    /// serves anything (every job it adopts after that has a fresh id and is not in the snapshot). Blocking.
    #[must_use]
    pub fn recoverable(&self) -> Vec<(String, CredentialRecord)> {
        let Some(store) = &self.store else { return Vec::new() };
        store.credential_records().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "could not read the credential records; nothing to recover");
            Vec::new()
        })
    }

    /// [`JobCredentials::recoverable`] then [`JobCredentials::recover_records`].
    #[must_use]
    pub fn recover(&self) -> RecoveryReport {
        self.recover_records(self.recoverable())
    }

    /// Revoke the credentials a previous daemon left behind and forget their records (#830). Blocking: run it on a
    /// blocking task, after the control socket is bound. A job this daemon holds live is skipped: its record is its
    /// own. A record past its expiry needs no revoke (the token is dead). A revoke that fails or outlasts the provider
    /// call bound leaves its record for the next start; the staged token file is removed either way once the provider
    /// returns. At most [`MAX_CONCURRENT_RELEASES`] revokes run at once.
    #[must_use]
    pub fn recover_records(&self, records: Vec<(String, CredentialRecord)>) -> RecoveryReport {
        let mut report = RecoveryReport::default();
        let Some(store) = &self.store else { return report };
        let now = unix_secs(std::time::SystemTime::now());
        let mut due = Vec::new();
        for (job_id, record) in records {
            if self.lock_live().contains_key(&job_id) {
                continue;
            }
            if record.expires_at_unix > now {
                due.push((job_id, record));
                continue;
            }
            remove_staged(&record.token_path);
            forget(store, &job_id);
            report.expired.push(job_id);
        }
        for batch in due.chunks(MAX_CONCURRENT_RELEASES) {
            let deadline = std::time::Instant::now() + self.call_timeout;
            let running: Vec<_> = batch
                .iter()
                .map(|(job_id, record)| {
                    let started = spawn_revoke(Arc::clone(&self.resolver), record.clone());
                    (job_id, record_handle(batch, job_id), started)
                })
                .collect();
            for (job_id, handle, started) in running {
                let outcome = started.and_then(|rx| await_revoke(&rx, deadline));
                match outcome {
                    Ok(()) => {
                        tracing::info!(job_id = %job_id, handle, "revoked a credential a previous sandyd left behind");
                        forget(store, job_id);
                        report.revoked.push(job_id.clone());
                    }
                    Err(e) => {
                        tracing::warn!(job_id = %job_id, handle, error = %e, "could not revoke a credential a previous sandyd left behind; keeping its record for the next start");
                        report.failed.push(job_id.clone());
                    }
                }
            }
        }
        report
    }

    /// Write `job_id`'s revocation record. A failed write is logged: the job still runs, and a crash before its release
    /// leaves the token valid until its native expiry.
    fn record(
        &self,
        job_id: &str,
        trust_root: &str,
        handle: Option<sandy::CredentialHandle>,
        expires_at: Option<std::time::SystemTime>,
        source: sandy::SecretSource,
    ) {
        let Some(store) = &self.store else { return };
        let (Some(handle), Some(expires_at), sandy::SecretSource::File(token_path)) = (handle, expires_at, source)
        else {
            return;
        };
        let record = CredentialRecord {
            trust_root: trust_root.to_owned(),
            handle_id: handle.id,
            expires_at_unix: unix_secs(expires_at),
            token_path,
        };
        if let Err(e) = store.set_credential(job_id, &record) {
            tracing::warn!(job_id, error = %e, "could not record the credential's revocation state; a crash before its release leaves the token valid until its native expiry");
        }
    }

    fn create_dir(&self) -> Result<sandy_fsutil::OwnedDir, sandy_fsutil::FsError> {
        match &self.staging_base {
            Some(base) => sandy_fsutil::OwnedDir::open_or_create(base)?
                .create_private_dir(&format!("cred-{}", uuid::Uuid::new_v4().simple())),
            None => sandy_fsutil::private_staging_dir("cred"),
        }
    }

    fn lock_live(&self) -> std::sync::MutexGuard<'_, HashMap<String, CredentialBracket>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Acceptance tests for #481, driven through the real Submit handler and the real
/// host-executor connection, over `FakeProvider` (tier-2: no forge, no VM).
#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        os::unix::fs::PermissionsExt,
        sync::{
            Arc, OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use anyhow::Context;
    use sandy::{CredError, CredentialHandle, CredentialProvider, Lease, Minted};
    use sandy_control_proto::{
        CancelRequest, ControlRequest, JobStatus, SubmitRequest, SubmitResponse, control_request, control_response,
    };
    use sandy_executor_proto::{
        Capabilities, Dispatch, HostExecutorMessage, IsolationClass, JobResult, OrchestratorMessage, Register,
        SandboxKind, host_executor_message, orchestrator_message,
    };

    /// One `delivery = proxy` profile with `targets` and `capabilities`.
    fn proxy_profile(targets: &[&str], capabilities: &[&str]) -> anyhow::Result<sandy::IdentityProfile> {
        let text = serde_json::json!({"profiles": [{
            "name": "agent",
            "credential": "github-main",
            "targets": targets,
            "capabilities": capabilities,
            "delivery": "proxy",
        }]})
        .to_string();
        let profiles = sandy::IdentityProfiles::parse(&text).context("profiles")?;
        Ok(profiles.resolve("agent").context("agent")?.clone())
    }

    /// Block 7: the profile resolves to the broker target, its repositories, explicit permissions and its name.
    #[test]
    fn a_proxy_profile_resolves_to_target_repositories_and_explicit_permissions() -> anyhow::Result<()> {
        let spec = super::proxy_credential_spec(
            &proxy_profile(&["acme/widget", "acme/gadget"], &["read_code", "write_pr"])?,
            &[],
        )
        .map_err(anyhow::Error::msg)?;
        assert_eq!(spec.target, "github-main");
        assert_eq!(spec.repos, ["acme/widget", "acme/gadget"]);
        assert_eq!(spec.profile, "agent");
        let mut permissions: Vec<_> = spec.permissions.into_iter().collect();
        permissions.sort();
        assert_eq!(
            permissions,
            [
                ("contents".to_owned(), "read".to_owned()),
                ("metadata".to_owned(), "read".to_owned()),
                ("pull_requests".to_owned(), "write".to_owned()),
            ]
        );
        Ok(())
    }

    /// The forge write gate opens only for a profile that asks for `write_code`.
    #[test]
    fn only_write_code_asks_the_lease_for_contents_write() -> anyhow::Result<()> {
        for (capabilities, contents) in [
            (&["write_code"][..], Some("write")),
            (&["read_code"][..], Some("read")),
            (&["read_pr"][..], None),
        ] {
            let spec = super::proxy_credential_spec(&proxy_profile(&["acme/widget"], capabilities)?, &[])
                .map_err(anyhow::Error::msg)?;
            assert_eq!(
                spec.permissions.get("contents").map(String::as_str),
                contents,
                "{capabilities:?}"
            );
            assert_eq!(spec.permissions.get("metadata").map(String::as_str), Some("read"));
        }
        Ok(())
    }

    /// The forge route serves one GitHub owner's `<owner>/<repo>` paths: a nested group or a second owner is refused,
    /// and the text names neither.
    #[test]
    fn a_proxy_profile_the_forge_route_cannot_serve_is_refused() -> anyhow::Result<()> {
        for targets in [&["group/sub/repo"][..], &["acme/widget", "other/gadget"][..]] {
            let refused = super::proxy_credential_spec(&proxy_profile(targets, &["read_code"])?, &[])
                .err()
                .with_context(|| format!("{targets:?} must be refused"))?;
            assert!(refused.contains("targets"), "names the field: {refused}");
            for value in ["group", "sub", "other", "gadget", "agent"] {
                assert!(!refused.contains(value), "echoed {value}: {refused}");
            }
        }
        Ok(())
    }

    fn llm_profile(llm_targets: &serde_json::Value) -> anyhow::Result<sandy::IdentityProfile> {
        let text = serde_json::json!({"profiles": [{
            "name": "agent",
            "credential": "github-main",
            "targets": ["acme/widget"],
            "capabilities": ["read_code"],
            "delivery": "proxy",
            "llm_targets": llm_targets,
        }]})
        .to_string();
        let profiles = sandy::IdentityProfiles::parse(&text).context("profiles")?;
        Ok(profiles.resolve("agent").context("agent")?.clone())
    }

    fn want(provider: &str, models: &[&str]) -> sandy_control_proto::LlmTarget {
        sandy_control_proto::LlmTarget {
            provider: provider.to_owned(),
            models: models.iter().map(|m| (*m).to_owned()).collect(),
        }
    }

    fn got(provider: &str, models: &[&str]) -> sandy_executor_proto::LlmTarget {
        sandy_executor_proto::LlmTarget {
            provider: provider.to_owned(),
            models: models.iter().map(|m| (*m).to_owned()).collect(),
        }
    }

    /// #1014: the profile's LLM targets reach the spec as they are when the Submit names none.
    #[test]
    fn proxy_credential_spec_should_carry_profile_llm_targets_when_submit_names_none() -> anyhow::Result<()> {
        let profile = llm_profile(&serde_json::json!([{"provider": "openrouter", "models": ["m-a", "m-b"]}]))?;
        let spec = super::proxy_credential_spec(&profile, &[]).map_err(anyhow::Error::msg)?;
        assert_eq!(spec.llm_targets, vec![got("openrouter", &["m-a", "m-b"])]);
        let spec = super::proxy_credential_spec(&proxy_profile(&["acme/widget"], &["read_code"])?, &[])
            .map_err(anyhow::Error::msg)?;
        assert!(spec.llm_targets.is_empty(), "no grant, no LLM target");
        Ok(())
    }

    /// #1014: a Submit narrows the grant (a granted provider, models within the list), never widens it.
    #[test]
    fn proxy_credential_spec_should_narrow_llm_targets_and_refuse_widening() -> anyhow::Result<()> {
        let profile = llm_profile(&serde_json::json!([
            {"provider": "openrouter", "models": ["m-a", "m-b"]},
            {"provider": "anthropic"}
        ]))?;
        let narrowed =
            super::proxy_credential_spec(&profile, &[want("openrouter", &["m-b"]), want("anthropic", &["c"])])
                .map_err(anyhow::Error::msg)?;
        assert_eq!(
            narrowed.llm_targets,
            vec![got("openrouter", &["m-b"]), got("anthropic", &["c"])]
        );
        let inherits =
            super::proxy_credential_spec(&profile, &[want("openrouter", &[])]).map_err(anyhow::Error::msg)?;
        assert_eq!(inherits.llm_targets, vec![got("openrouter", &["m-a", "m-b"])]);

        for (requested, names) in [
            (vec![want("openai", &[])], "grants no LLM target"),
            (vec![want("openrouter", &["m-c"])], "outside the profile's model list"),
            (vec![want("evil.example", &[])], "provider must be one of"),
            (vec![want("openrouter", &[]), want("openrouter", &[])], "at most one"),
        ] {
            let refused = super::proxy_credential_spec(&profile, &requested)
                .err()
                .with_context(|| format!("{requested:?} must be refused"))?;
            assert!(refused.contains(names), "{requested:?}: {refused}");
            assert!(
                !refused.contains("evil") && !refused.contains("m-c"),
                "echoed: {refused}"
            );
        }
        Ok(())
    }

    #[test]
    fn broker_config_from_get_defaults_and_options() {
        let mut env = std::collections::HashMap::new();
        env.insert(
            "SANDY_CRED_BROKER_URL".to_string(),
            "https://broker.example.com".to_string(),
        );
        env.insert("SANDY_CRED_CERT".to_string(), "/path/to/cert.pem".to_string());
        env.insert("SANDY_CRED_KEY".to_string(), "/path/to/key.pem".to_string());

        let cfg = super::BrokerConfig::from_get(|k| env.get(k).cloned())
            .expect("valid broker config")
            .expect("some");
        assert_eq!(cfg.target, "api.github.com");
        assert!(cfg.ca_path.is_none());
        assert_eq!(cfg.targets, Vec::<String>::new());
        assert_eq!(cfg.name, None);
    }

    #[test]
    fn trust_root_resolver_fails_closed_on_misconfigured_broker() {
        let mut env = std::collections::HashMap::new();
        env.insert(
            "SANDY_CRED_BROKER_URL".to_string(),
            "https://broker.example.com".to_string(),
        );
        // SANDY_CRED_CERT and KEY are missing!

        let err = match super::TrustRootResolver::resolve_with_get("broker", &[], |k| env.get(k).cloned()) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert!(
            err.contains("SANDY_CRED_CERT is missing"),
            "expected missing cert error, got: {err}"
        );

        let err2 = match super::TrustRootResolver::resolve_with_get("api.github.com", &[], |k| env.get(k).cloned()) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert!(
            err2.contains("SANDY_CRED_CERT is missing"),
            "expected missing cert error, got: {err2}"
        );
    }
    use sandy_test_support::FakeProvider;
    use uuid::Uuid;

    use super::*;
    use crate::{
        dispatch::JobRegistry,
        handler::handle,
        host_registry::{ExecutorAllowlist, HostRegistry},
        store::JobStore,
        test_support::SharedBuf,
    };

    /// The token every test's provider mints. A distinct string, so finding it
    /// anywhere it must not be is unambiguous.
    const TOKEN: &str = "ghs_sentinel481_never_log_me";
    /// How long a test waits for an asynchronous revoke.
    const WAIT: Duration = Duration::from_secs(5);

    fn forward_back() -> anyhow::Result<SocketAddr> {
        "100.64.0.1:9000".parse().context("forward_back literal")
    }

    fn peer_ip() -> anyhow::Result<IpAddr> {
        "100.64.0.7".parse().context("peer ip literal")
    }

    fn test_fp() -> anyhow::Result<sandy_conn::Fingerprint> {
        sandy_conn::Fingerprint::from_hex(&"aa".repeat(32)).context("fingerprint literal")
    }

    /// One process-wide log capture. A global subscriber, not a thread-local one:
    /// the revoke runs on a blocking-pool thread.
    fn captured_logs() -> &'static SharedBuf {
        static CAPTURE: OnceLock<SharedBuf> = OnceLock::new();
        CAPTURE.get_or_init(|| {
            let buf = SharedBuf::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(buf.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            buf
        })
    }

    /// What a test reads back from its provider.
    trait Observed: CredentialProvider + Send + Sync + 'static {
        /// The handle id of every revoke call, in order.
        fn revoked_ids(&self) -> Vec<String>;
    }

    impl Observed for FakeProvider {
        fn revoked_ids(&self) -> Vec<String> {
            self.revoked().into_iter().map(|h| h.id).collect()
        }
    }

    /// A provider whose mints hand out distinct handles (`h0`, `h1`, ...), whose
    /// mint and revoke can be slowed by real sleeps, and which records the peak
    /// number of revokes running at once.
    #[derive(Default)]
    struct Scripted {
        next: AtomicUsize,
        mint_delay: Duration,
        revoke_delay: Duration,
        running_revokes: AtomicUsize,
        peak_revokes: AtomicUsize,
        revoked: Mutex<Vec<String>>,
    }

    impl Scripted {
        fn peak_revokes(&self) -> usize {
            self.peak_revokes.load(Ordering::SeqCst)
        }
    }

    impl CredentialProvider for Scripted {
        fn mint(&self, _scope: &Scope, ttl: Duration) -> Result<Minted, CredError> {
            std::thread::sleep(self.mint_delay);
            let i = self.next.fetch_add(1, Ordering::SeqCst);
            Ok(Minted::new(
                TOKEN.to_owned(),
                std::time::SystemTime::now() + ttl,
                CredentialHandle { id: format!("h{i}") },
            ))
        }

        fn revoke(&self, lease: &Lease) -> Result<(), CredError> {
            let now = self.running_revokes.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_revokes.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(self.revoke_delay);
            self.running_revokes.fetch_sub(1, Ordering::SeqCst);
            self.revoked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(lease.handle.id.clone());
            Ok(())
        }

        fn refresh(&self, _lease: &Lease) -> Result<Minted, CredError> {
            Err(CredError::Mint("the daemon never refreshes".to_owned()))
        }
    }

    impl Observed for Scripted {
        fn revoked_ids(&self) -> Vec<String> {
            self.revoked.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }
    }

    struct FakeResolver<P>(Arc<P>);

    impl<P: Observed> CredentialResolver for FakeResolver<P> {
        fn resolve(&self, _name: &str, _capabilities: &[String]) -> Result<(SharedProvider, Scope), String> {
            let provider: SharedProvider = self.0.clone();
            Ok((provider, Scope::default()))
        }

        fn provider(&self, _name: &str) -> Result<SharedProvider, String> {
            let provider: SharedProvider = self.0.clone();
            Ok(provider)
        }
    }

    /// A daemon's job-side state with a fake credential provider.
    struct Daemon<P = FakeProvider> {
        store: Arc<JobStore>,
        registry: Arc<JobRegistry>,
        hosts: Arc<HostRegistry>,
        provider: Arc<P>,
        staging: PathBuf,
        _tmp: tempfile::TempDir,
    }

    fn daemon(provider: FakeProvider) -> anyhow::Result<Daemon> {
        daemon_with_store(provider, |_| Ok(JobStore::open_in_memory()?))
    }

    fn daemon_with_store(
        provider: FakeProvider,
        open_store: impl FnOnce(&std::path::Path) -> anyhow::Result<JobStore>,
    ) -> anyhow::Result<Daemon> {
        daemon_custom(provider, |c| c.with_call_timeout(WAIT), open_store)
    }

    fn daemon_custom<P: Observed>(
        provider: P,
        configure: impl FnOnce(JobCredentials) -> JobCredentials,
        open_store: impl FnOnce(&std::path::Path) -> anyhow::Result<JobStore>,
    ) -> anyhow::Result<Daemon<P>> {
        captured_logs();
        let tmp = tempfile::tempdir().context("tempdir")?;
        let staging = tmp.path().join("staging");
        let provider = Arc::new(provider);
        let store = Arc::new(open_store(tmp.path())?);
        let credentials = configure(
            JobCredentials::new(Arc::new(FakeResolver(Arc::clone(&provider))))
                .with_staging_base(staging.clone())
                .with_store(Arc::clone(&store)),
        );
        Ok(Daemon {
            store,
            registry: Arc::new(JobRegistry::new()?.with_credentials(credentials)),
            hosts: Arc::new(HostRegistry::default()),
            provider,
            staging,
            _tmp: tmp,
        })
    }

    fn capabilities(shares_submitter_filesystem: bool) -> Capabilities {
        Capabilities {
            path_root: false,
            digests: false,
            supported_sandbox_kinds: vec![SandboxKind::Process.into()],
            arch: sandy_executor_proto::Arch::X8664.into(),
            attestation: false,
            supported_isolation_classes: vec![IsolationClass::Trusted.into()],
            shares_submitter_filesystem,
            transfer: false,
            egress_proxy: false,
            acp_bridge: false,
            broker_credential_mint: false,
            proxy_credentials: false,
        }
    }

    /// Register a host directly (no wire), returning its dispatch channel.
    fn register_host<P>(
        d: &Daemon<P>,
        shares_submitter_filesystem: bool,
    ) -> anyhow::Result<tokio::sync::mpsc::Receiver<Dispatch>> {
        let allowlist = ExecutorAllowlist::new([(peer_ip()?, test_fp()?)]);
        let registration = d
            .hosts
            .register(
                &allowlist,
                peer_ip()?,
                test_fp()?,
                "host-1".to_owned(),
                capabilities(shares_submitter_filesystem),
            )
            .map_err(|e| anyhow::anyhow!("register a test host: {e}"))?;
        Ok(registration.dispatch_rx)
    }

    /// Register a local host over a real wire connection served by
    /// `serve_host_executor`, returning the host's end of it.
    async fn connect_local_host(d: &Daemon) -> anyhow::Result<(tokio::io::DuplexStream, tokio::task::JoinHandle<()>)> {
        connect_local_host_as(d, "host-1").await
    }

    async fn connect_local_host_as<P>(
        d: &Daemon<P>,
        host_id: &str,
    ) -> anyhow::Result<(tokio::io::DuplexStream, tokio::task::JoinHandle<()>)> {
        connect_host_with(d, host_id, capabilities(true)).await
    }

    async fn connect_host_with<P>(
        d: &Daemon<P>,
        host_id: &str,
        capabilities: Capabilities,
    ) -> anyhow::Result<(tokio::io::DuplexStream, tokio::task::JoinHandle<()>)> {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Register(Register {
                    host_id: host_id.to_owned(),
                    capabilities: Some(capabilities),
                })),
            },
        )
        .await?;
        let (hosts, store, registry) = (Arc::clone(&d.hosts), Arc::clone(&d.store), Arc::clone(&d.registry));
        let allowlist = ExecutorAllowlist::new([(peer_ip()?, test_fp()?)]);
        let peer = sandy_conn::PeerAddr::TcpTls(SocketAddr::new(peer_ip()?, 9000), test_fp()?);
        let serve = tokio::spawn(async move {
            crate::host_conn::serve_host_executor(Box::new(server), peer, &allowlist, &hosts, &store, &registry).await;
        });
        let registered: OrchestratorMessage = sandy_control_proto::read_frame(&mut client)
            .await?
            .context("expected Registered")?;
        anyhow::ensure!(
            matches!(registered.op, Some(orchestrator_message::Op::Registered(_))),
            "expected Registered, got {registered:?}"
        );
        Ok((client, serve))
    }

    async fn read_dispatch(client: &mut tokio::io::DuplexStream) -> anyhow::Result<Dispatch> {
        let pushed: OrchestratorMessage = tokio::time::timeout(WAIT, sandy_control_proto::read_frame(client))
            .await
            .context("timed out waiting for a Dispatch")??
            .context("connection closed before a Dispatch")?;
        match pushed.op {
            Some(orchestrator_message::Op::Dispatch(dispatch)) => Ok(dispatch),
            other => anyhow::bail!("expected a Dispatch, got {other:?}"),
        }
    }

    fn submit_req(credential: Option<&str>, cred_capabilities: Vec<String>) -> ControlRequest {
        ControlRequest {
            request_id: 1,
            op: Some(control_request::Op::Submit(SubmitRequest {
                client_id: None,
                digests: false,
                manifest: b"m".to_vec(),
                manifest_encoding: "test/v1".to_owned(),
                submitter_caps: Vec::new(),
                required_isolation_class: sandy_control_proto::IsolationClass::Trusted.into(),
                inputs: Vec::new(),
                outputs: Vec::new(),
                secrets: Vec::new(),
                credential: credential.map(str::to_owned),
                cred_capabilities,
                egress: None,
                acp: false,
                profile: None,
                llm_targets: Vec::new(),
            })),
        }
    }

    async fn submit<P>(d: &Daemon<P>, request: ControlRequest) -> anyhow::Result<control_response::Result> {
        let response = handle(
            &d.store,
            &d.registry,
            &d.hosts,
            Some(forward_back()?),
            Uuid::new_v4(),
            request,
        )
        .await?;
        response.result.context("a response carries a result")
    }

    async fn submit_ok<P>(d: &Daemon<P>) -> anyhow::Result<SubmitResponse> {
        match submit(d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Submit(ok) => Ok(ok),
            other => anyhow::bail!("expected the Submit to succeed, got {other:?}"),
        }
    }

    /// The staged token file the dispatch names, after checking it is the only
    /// path the token rides: the `GITHUB_TOKEN` secret, holding the minted token.
    fn staged_token_path(dispatch: &Dispatch) -> anyhow::Result<PathBuf> {
        let secret = dispatch
            .secrets
            .iter()
            .find(|s| s.name == CREDENTIAL_SECRET_NAME)
            .context("the dispatch must carry the minted credential as the GITHUB_TOKEN secret")?;
        let path = PathBuf::from(&secret.host_path);
        let staged = std::fs::read_to_string(&path).context("the staged token file is readable")?;
        anyhow::ensure!(staged == TOKEN, "the staged file holds the minted token");
        let mode = |p: &std::path::Path| -> anyhow::Result<u32> {
            Ok(std::fs::metadata(p).context("stat")?.permissions().mode() & 0o777)
        };
        anyhow::ensure!(mode(&path)? == 0o600, "the staged token file must be 0600");
        let dir = path.parent().context("the token file has a dir")?;
        anyhow::ensure!(mode(dir)? == 0o700, "the job's staging dir must be 0700");
        Ok(path)
    }

    async fn cancel<P>(d: &Daemon<P>, submitted: &SubmitResponse) -> anyhow::Result<()> {
        let response = handle(
            &d.store,
            &d.registry,
            &d.hosts,
            Some(forward_back()?),
            Uuid::new_v4(),
            ControlRequest {
                request_id: 2,
                op: Some(control_request::Op::Cancel(CancelRequest {
                    job_id: submitted.job_id.clone(),
                    attach_token: Some(submitted.attach_token.clone()),
                })),
            },
        )
        .await?;
        anyhow::ensure!(
            matches!(response.result, Some(control_response::Result::Cancel(_))),
            "cancel must succeed: {:?}",
            response.result
        );
        Ok(())
    }

    /// Wait until the provider saw a revoke and `path` is gone.
    async fn wait_revoked_and_removed<P: Observed>(d: &Daemon<P>, path: &std::path::Path) -> anyhow::Result<()> {
        let dir_exists = || path.parent().is_some_and(std::path::Path::exists);
        let deadline = Instant::now() + WAIT;
        while (d.provider.revoked_ids().is_empty() || path.exists() || dir_exists()) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        anyhow::ensure!(!d.provider.revoked_ids().is_empty(), "the credential must be revoked");
        anyhow::ensure!(!path.exists(), "the staged token file must be removed");
        anyhow::ensure!(!dir_exists(), "the job's staging dir must be removed");
        Ok(())
    }

    /// Wait until a captured log line holds both `job_id` and `needle`: the
    /// persister's own drop warning, a signal that it finished.
    async fn wait_for_log_line(job_id: &str, needle: &str) -> anyhow::Result<()> {
        let deadline = Instant::now() + WAIT;
        loop {
            let logs = captured_logs().contents()?;
            if logs.lines().any(|l| l.contains(job_id) && l.contains(needle)) {
                return Ok(());
            }
            anyhow::ensure!(Instant::now() < deadline, "no log line with {needle:?} for {job_id}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_status<P>(d: &Daemon<P>, job_id: &str, want: JobStatus) -> anyhow::Result<()> {
        let deadline = Instant::now() + WAIT;
        loop {
            let status = d.store.status(job_id)?;
            if status == Some(want) {
                return Ok(());
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "job {job_id} is {status:?}, expected {want:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Acceptance 1: a mint failure refuses the Submit with a named error, before
    /// any side effect. No host is dispatched and no job row exists.
    #[tokio::test]
    async fn a_mint_failure_refuses_the_submit_and_dispatches_nothing() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::failing())?;
        let mut dispatch_rx = register_host(&d, true)?;
        match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Error(e) => {
                assert!(e.message.contains("credential"), "{}", e.message);
                assert!(e.message.contains("mint"), "{}", e.message);
            }
            other => anyhow::bail!("a mint failure must refuse the Submit, got {other:?}"),
        }
        assert!(dispatch_rx.try_recv().is_err(), "no dispatch may reach a host");
        assert!(d.store.list()?.is_empty(), "a refused Submit leaves no job row");
        assert!(
            std::fs::read_dir(&d.staging)?.next().is_none(),
            "a failed mint leaves no staging dir"
        );
        Ok(())
    }

    /// Acceptance 2: a cancel mid-run revokes the credential and removes the
    /// staged file and its dir.
    #[tokio::test]
    async fn a_cancel_mid_run_revokes_and_removes_the_staged_file() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;
        assert!(d.provider.revoked().is_empty(), "nothing is revoked while the job runs");

        cancel(&d, &submitted).await?;
        wait_revoked_and_removed(&d, &path).await?;
        assert_eq!(d.registry.credentials().map(|c| c.live_count()), Some(0));
        Ok(())
    }

    /// Acceptance 3: a terminal finish reported by the host-executor revokes the
    /// credential and removes the staged file.
    #[tokio::test]
    async fn a_finished_job_revokes_and_removes_the_staged_file() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: "done\n".to_owned(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_status(&d, &submitted.job_id, JobStatus::Succeeded).await?;
        wait_revoked_and_removed(&d, &path).await?;

        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// #481 with #482: a job whose outputs follow is not terminal when its result arrives, but its credential is
    /// no longer needed: the run is over. The token must be revoked and its file removed then, not when the outputs
    /// settle (up to `OUTPUTS_WAIT` later).
    #[tokio::test]
    async fn a_job_awaiting_its_outputs_releases_its_credential_when_the_run_ends() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_host_with(
            &d,
            "host-1",
            Capabilities {
                transfer: true,
                egress_proxy: false,
                ..capabilities(true)
            },
        )
        .await?;
        let mut request = submit_req(Some("gh-test"), Vec::new());
        if let Some(control_request::Op::Submit(submit)) = request.op.as_mut() {
            submit.outputs = vec![sandy_control_proto::Output {
                root: None,
                name: Some("result".to_owned()),
                dest: "/out".to_owned(),
            }];
        }
        let submitted = match submit(&d, request).await? {
            control_response::Result::Submit(ok) => ok,
            other => anyhow::bail!("expected the Submit to succeed, got {other:?}"),
        };
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: String::new(),
                    outputs_follow: true,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_revoked_and_removed(&d, &path).await?;
        assert_eq!(d.registry.credentials().map(|c| c.live_count()), Some(0));
        assert_eq!(
            d.store.status(&submitted.job_id)?,
            Some(JobStatus::Running),
            "the job itself still waits for its outputs"
        );

        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// The credential is released when the result arrives, before the job settles. The host's console, which can
    /// hold the staged token, must still be redacted when the job is stored after its outputs arrive.
    #[tokio::test]
    async fn a_token_in_the_console_of_a_job_awaiting_its_outputs_is_still_redacted() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_host_with(
            &d,
            "host-1",
            Capabilities {
                transfer: true,
                egress_proxy: false,
                ..capabilities(true)
            },
        )
        .await?;
        let mut request = submit_req(Some("gh-test"), Vec::new());
        if let Some(control_request::Op::Submit(submit)) = request.op.as_mut() {
            submit.outputs = vec![sandy_control_proto::Output {
                root: None,
                name: Some("result".to_owned()),
                dest: "/out".to_owned(),
            }];
        }
        let submitted = match submit(&d, request).await? {
            control_response::Result::Submit(ok) => ok,
            other => anyhow::bail!("expected the Submit to succeed, got {other:?}"),
        };
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: format!("env: GITHUB_TOKEN={TOKEN}\ndone\n"),
                    outputs_follow: true,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_revoked_and_removed(&d, &path).await?;
        let job = d.registry.get(&submitted.job_id).context("the job is registered")?;
        job.outputs.publish(crate::output_slot::OutputsState::Received(
            crate::data_link_recv::Received { files: 0, bytes: 0 },
        ));
        wait_status(&d, &submitted.job_id, JobStatus::Succeeded).await?;

        let detail = d.store.detail(&submitted.job_id)?.context("job detail")?;
        assert!(!detail.console.contains(TOKEN), "console: {:?}", detail.console);
        assert!(detail.console.contains("done"), "the rest of the console is kept");

        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// A2 (#483, sandy-5e on #828): the envelope's `message` comes from the executor's own report and can hold the
    /// staged token like the console does, so it is redacted before it is stored.
    #[tokio::test]
    async fn a_token_in_the_transport_error_never_reaches_the_stored_envelope() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_host_with(&d, "host-1", capabilities(true)).await?;
        let submitted = match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Submit(ok) => ok,
            other => anyhow::bail!("expected the Submit to succeed, got {other:?}"),
        };
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: None,
                    timed_out: false,
                    transport_error: Some(format!("agent link failed: GITHUB_TOKEN={TOKEN}")),
                    console: String::new(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_revoked_and_removed(&d, &path).await?;
        wait_status(&d, &submitted.job_id, JobStatus::Failed).await?;

        let envelope = d
            .store
            .envelope(&submitted.job_id)?
            .context("a terminal job carries an envelope")?;
        assert!(!envelope.message.contains(TOKEN), "message: {:?}", envelope.message);
        assert!(
            envelope.message.contains("agent link failed"),
            "the rest of the message is kept: {:?}",
            envelope.message
        );
        let json = d.store.envelope_json(&submitted.job_id)?.unwrap_or_default();
        assert!(!json.contains(TOKEN), "the stored JSON holds no token");

        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// A2 (#483, sandy-5e F2' on #828): the message is redacted whole, then cut to its tail. Cut first, a token that
    /// straddles the cut survives as a suffix the whole-token match misses.
    #[tokio::test]
    async fn a_token_straddling_the_message_cut_is_redacted_before_the_cut() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_host_with(&d, "host-1", capabilities(true)).await?;
        let submitted = match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Submit(ok) => ok,
            other => anyhow::bail!("expected the Submit to succeed, got {other:?}"),
        };
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        // The message is 4 KiB when cut to its tail, so this one starts the cut halfway through the token.
        let filler = "z".repeat(4096 - TOKEN.len() / 2);
        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: None,
                    timed_out: false,
                    transport_error: Some(format!("{TOKEN}{filler}")),
                    console: String::new(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_revoked_and_removed(&d, &path).await?;
        wait_status(&d, &submitted.job_id, JobStatus::Failed).await?;

        let json = d.store.envelope_json(&submitted.job_id)?.unwrap_or_default();
        let half = &TOKEN[TOKEN.len() / 2..];
        assert!(!json.contains(half), "a suffix of the token survived the cut: {half:?}");

        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// Acceptance 5: a revoke failure is surfaced in the daemon log, naming the
    /// job, and the staged file is still removed.
    #[tokio::test]
    async fn a_revoke_failure_is_surfaced_and_the_staged_file_is_still_removed() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN).with_failing_revoke())?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;

        cancel(&d, &submitted).await?;
        wait_revoked_and_removed(&d, &path).await?;
        let deadline = Instant::now() + WAIT;
        loop {
            let logs = captured_logs().contents()?;
            if logs
                .lines()
                .any(|l| l.contains("WARN") && l.contains(&submitted.job_id) && l.contains("revoke"))
            {
                break;
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "a revoke failure must be logged as a warning naming the job"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    /// A restarted daemon: fresh credential state over the same store, resolver and staging base, as a new process
    /// would have after a crash.
    fn restarted<P: Observed>(d: &Daemon<P>) -> JobCredentials {
        JobCredentials::new(Arc::new(FakeResolver(Arc::clone(&d.provider))))
            .with_staging_base(d.staging.clone())
            .with_store(Arc::clone(&d.store))
            .with_call_timeout(WAIT)
    }

    async fn recover(credentials: JobCredentials) -> anyhow::Result<RecoveryReport> {
        Ok(tokio::task::spawn_blocking(move || credentials.recover()).await?)
    }

    /// #830: a daemon that died holding a job's credential revokes it at the next start: once, with the staged file
    /// and its dir removed and the record forgotten. A second start finds nothing.
    #[tokio::test]
    async fn a_restarted_daemon_revokes_the_credential_of_a_job_it_lost() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;
        let record = d
            .store
            .credential_record(&submitted.job_id)?
            .context("a live credential has a record before any crash")?;
        assert_eq!(record.trust_root, "gh-test");
        assert_eq!(record.token_path, path);
        assert!(d.provider.revoked().is_empty(), "nothing is revoked while the job runs");

        let report = recover(restarted(&d)).await?;

        assert_eq!(report.revoked, std::slice::from_ref(&submitted.job_id));
        assert_eq!(d.provider.revoked().len(), 1, "revoked exactly once");
        assert!(!path.exists(), "the staged token file is removed");
        assert!(
            !path.parent().is_some_and(std::path::Path::exists),
            "the job's dir is removed"
        );
        assert_eq!(
            d.store.credential_record(&submitted.job_id)?,
            None,
            "the record is forgotten"
        );

        let again = recover(restarted(&d)).await?;
        assert_eq!(again, RecoveryReport::default(), "a second start finds nothing");
        assert_eq!(d.provider.revoked().len(), 1);
        Ok(())
    }

    /// #830 (review): a provider that never answers a recovery revoke cannot hold the pass past the call bound; the
    /// record stays for the next start.
    #[tokio::test]
    async fn a_hung_revoke_at_recovery_ends_at_the_bound_and_keeps_the_record() -> anyhow::Result<()> {
        let provider = Scripted {
            revoke_delay: Duration::from_secs(5),
            ..Scripted::default()
        };
        let d = daemon_custom(
            provider,
            |c| c.with_call_timeout(Duration::from_millis(200)),
            |_| Ok(JobStore::open_in_memory()?),
        )?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;

        let started = Instant::now();
        let report = recover(restarted(&d).with_call_timeout(Duration::from_millis(200))).await?;

        assert_eq!(report.failed, std::slice::from_ref(&submitted.job_id), "{report:?}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        assert!(
            d.store.credential_record(&submitted.job_id)?.is_some(),
            "the record stays"
        );
        Ok(())
    }

    /// #830 (review): recovery runs beside the accept loop, so it can read a record a Submit of this daemon just wrote.
    /// A credential this daemon holds live is not revoked, and its staged file stays.
    #[tokio::test]
    async fn recovery_leaves_a_credential_this_daemon_holds_live() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;
        let credentials = Arc::clone(d.registry.credentials().context("the registry has credentials")?);

        let report = tokio::task::spawn_blocking(move || credentials.recover()).await?;

        assert_eq!(
            report,
            RecoveryReport::default(),
            "a live job's credential is not recovered"
        );
        assert!(d.provider.revoked().is_empty(), "the live token is not revoked");
        assert!(path.exists(), "the live job keeps its staged file");
        assert!(
            d.store.credential_record(&submitted.job_id)?.is_some(),
            "and its record"
        );
        Ok(())
    }

    /// #830: the normal path forgets the record too, so a clean run leaves nothing for the next start to revoke.
    #[tokio::test]
    async fn a_released_credential_leaves_no_record() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;
        assert!(d.store.credential_record(&submitted.job_id)?.is_some());

        cancel(&d, &submitted).await?;
        wait_revoked_and_removed(&d, &path).await?;
        let deadline = Instant::now() + WAIT;
        while d.store.credential_record(&submitted.job_id)?.is_some() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(d.store.credential_record(&submitted.job_id)?, None);
        assert_eq!(recover(restarted(&d)).await?, RecoveryReport::default());
        Ok(())
    }

    /// #830: a provider that fails the revoke at recovery is reported, the record stays for the next start, and the
    /// staged token is still removed: nothing is silently dropped and the daemon still starts.
    #[tokio::test]
    async fn a_failing_revoke_at_recovery_keeps_the_record() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN).with_failing_revoke())?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;

        let report = recover(restarted(&d)).await?;

        assert_eq!(report.failed, std::slice::from_ref(&submitted.job_id));
        assert!(report.revoked.is_empty());
        assert!(
            d.store.credential_record(&submitted.job_id)?.is_some(),
            "the record stays so the next start retries"
        );
        assert!(
            !path.exists(),
            "the staged token is removed even when the revoke failed"
        );
        Ok(())
    }

    /// #830: a record whose token has already expired needs no provider call (a GitHub revoke authenticates with
    /// the token, which is dead): it is dropped and reported as expired.
    #[tokio::test]
    async fn an_expired_record_is_dropped_without_a_provider_call() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        d.store.insert_pending("old-job", b"m", "test/v1")?;
        d.store.set_credential(
            "old-job",
            &crate::store::CredentialRecord {
                trust_root: "gh-test".to_owned(),
                handle_id: "h-old".to_owned(),
                expires_at_unix: 1,
                token_path: d.staging.join("cred-gone").join(CREDENTIAL_SECRET_NAME),
            },
        )?;

        let report = recover(restarted(&d)).await?;

        assert_eq!(report.expired, ["old-job"]);
        assert!(d.provider.revoked().is_empty(), "an expired token is not revoked");
        assert_eq!(d.store.credential_record("old-job")?, None);
        Ok(())
    }

    /// Acceptance 6: a credential whose job could only place on a remote host
    /// (no `shares_submitter_filesystem`) is refused with a named error, and
    /// nothing is minted.
    #[tokio::test]
    async fn a_credential_that_could_only_place_remotely_is_refused_and_nothing_is_minted() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, false)?;
        match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Error(e) => {
                assert!(e.message.contains("credential"), "{}", e.message);
                assert!(e.message.contains("#495"), "{}", e.message);
            }
            other => anyhow::bail!("a remote-only credential must be refused, got {other:?}"),
        }
        assert!(
            d.provider.mints().is_empty(),
            "nothing may be minted for a refused Submit"
        );
        assert!(dispatch_rx.try_recv().is_err(), "no dispatch may reach the remote host");
        assert!(d.store.list()?.is_empty());
        Ok(())
    }

    /// Acceptance 7: the token reaches the job only through the staged file. It
    /// never appears in the sqlite store, the daemon log, or the Dispatch's other
    /// fields.
    #[tokio::test]
    async fn the_token_never_reaches_the_store_the_logs_or_the_dispatch() -> anyhow::Result<()> {
        let d = daemon_with_store(FakeProvider::returning(TOKEN), |dir| {
            Ok(JobStore::open(&dir.join("jobs.sqlite"))?)
        })?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;
        assert!(
            !format!("{dispatch:?}").contains(TOKEN),
            "the Dispatch carries the token's path, never the token"
        );

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: "done\n".to_owned(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_status(&d, &submitted.job_id, JobStatus::Succeeded).await?;
        wait_revoked_and_removed(&d, &path).await?;
        drop(client);
        tokio::time::timeout(WAIT, serve).await??;

        for entry in std::fs::read_dir(d._tmp.path())? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("jobs.sqlite") {
                let bytes = std::fs::read(entry.path())?;
                assert!(
                    !bytes.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()),
                    "the token must not reach the store file {}",
                    entry.path().display()
                );
            }
        }
        let logs = captured_logs().contents()?;
        assert!(
            logs.contains(&submitted.job_id),
            "the capture must hold this job's log lines"
        );
        assert!(!logs.contains(TOKEN), "the token must never be logged");
        Ok(())
    }

    /// Acceptance 8: a dispatch that fails after the mint fails the job and
    /// revokes the credential.
    #[tokio::test]
    async fn a_dispatch_failure_after_the_mint_revokes() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let dispatch_rx = register_host(&d, true)?;
        drop(dispatch_rx);
        let submitted = submit_ok(&d).await?;
        assert_eq!(
            d.provider.mints().len(),
            1,
            "the credential is minted before the dispatch"
        );
        wait_status(&d, &submitted.job_id, JobStatus::Failed).await?;
        let staging_is_empty = || -> anyhow::Result<bool> { Ok(std::fs::read_dir(&d.staging)?.next().is_none()) };
        let deadline = Instant::now() + WAIT;
        while (d.provider.revoked().is_empty() || !staging_is_empty()?) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!d.provider.revoked().is_empty(), "the credential must be revoked");
        assert!(staging_is_empty()?, "no staging dir may remain");
        Ok(())
    }

    /// Executor loss: a host-executor that disconnects mid-run fails the job and
    /// revokes the credential.
    #[tokio::test]
    async fn an_executor_disconnect_mid_run_revokes() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;
        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        wait_status(&d, &submitted.job_id, JobStatus::Failed).await?;
        wait_revoked_and_removed(&d, &path).await?;
        Ok(())
    }

    /// A Submit refused after the mint (the store is full) leaves no live token:
    /// the unowned bracket revokes on drop, off the async worker.
    #[tokio::test]
    async fn a_submit_refused_after_the_mint_revokes_the_unowned_credential() -> anyhow::Result<()> {
        let d = daemon_with_store(FakeProvider::returning(TOKEN), |_| {
            Ok(JobStore::open_in_memory()?.with_max_rows(Some(0)))
        })?;
        let _dispatch_rx = register_host(&d, true)?;
        match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Error(e) => assert!(e.message.contains("capacity"), "{}", e.message),
            other => anyhow::bail!("a full store must refuse the Submit, got {other:?}"),
        }
        assert_eq!(d.provider.mints().len(), 1, "the refusal comes after the mint");
        let staging_is_empty = || -> anyhow::Result<bool> { Ok(std::fs::read_dir(&d.staging)?.next().is_none()) };
        let deadline = Instant::now() + WAIT;
        while (d.provider.revoked().is_empty() || !staging_is_empty()?) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !d.provider.revoked().is_empty(),
            "the unowned credential must be revoked"
        );
        assert!(staging_is_empty()?, "no staging dir may remain");
        assert_eq!(d.registry.credentials().map(|c| c.live_count()), Some(0));
        Ok(())
    }

    /// A credential name that is not a single file name is refused before placement
    /// and before any trust-root path is built from it.
    #[tokio::test]
    async fn a_credential_name_with_a_path_separator_is_refused() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let _dispatch_rx = register_host(&d, true)?;
        match submit(&d, submit_req(Some("../elsewhere"), Vec::new())).await? {
            control_response::Result::Error(e) => assert!(e.message.contains("single file name"), "{}", e.message),
            other => anyhow::bail!("a path-like credential name must be refused, got {other:?}"),
        }
        assert!(d.provider.mints().is_empty());
        Ok(())
    }

    /// The daemon bounds each provider call far below the CLI's `CALL_DEADLINE`,
    /// so a hung forge cannot hold blocking-pool threads for 25 minutes.
    #[test]
    fn the_daemon_bounds_provider_calls_between_30_and_60_seconds() {
        assert!(
            (Duration::from_secs(30)..=Duration::from_secs(60)).contains(&DAEMON_CALL_TIMEOUT),
            "{DAEMON_CALL_TIMEOUT:?}"
        );
        let credentials = JobCredentials::new(Arc::new(TrustRootResolver));
        assert_eq!(credentials.call_timeout(), DAEMON_CALL_TIMEOUT);
    }

    /// A mint that hangs past the daemon's bound refuses the Submit once the
    /// bound passes, not when the provider returns.
    #[tokio::test]
    async fn a_hung_mint_refuses_the_submit_at_the_bound() -> anyhow::Result<()> {
        let provider = Scripted {
            mint_delay: Duration::from_secs(3),
            ..Scripted::default()
        };
        let d = daemon_custom(
            provider,
            |c| c.with_call_timeout(Duration::from_millis(200)),
            |_| Ok(JobStore::open_in_memory()?),
        )?;
        let _dispatch_rx = register_host(&d, true)?;
        let started = Instant::now();
        match submit(&d, submit_req(Some("gh-test"), Vec::new())).await? {
            control_response::Result::Error(e) => assert!(e.message.contains("did not finish"), "{}", e.message),
            other => anyhow::bail!("a hung mint must refuse the Submit, got {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        assert!(d.store.list()?.is_empty());
        Ok(())
    }

    /// A revoke that hangs past the daemon's bound gives its thread back at the
    /// bound: the staged file is removed then, not when the provider returns.
    #[tokio::test]
    async fn a_hung_revoke_releases_at_the_bound_and_still_removes_the_file() -> anyhow::Result<()> {
        let provider = Scripted {
            revoke_delay: Duration::from_secs(3),
            ..Scripted::default()
        };
        let d = daemon_custom(
            provider,
            |c| c.with_call_timeout(Duration::from_millis(200)),
            |_| Ok(JobStore::open_in_memory()?),
        )?;
        let credentials = d.registry.credentials().context("credentials configured")?;
        let c = Arc::clone(credentials);
        let bracket = tokio::task::spawn_blocking(move || c.mint("gh-test", &[]))
            .await?
            .map_err(|e| anyhow::anyhow!(e))?;
        let sandy::SecretSource::File(path) = bracket.secret_ref().source else {
            anyhow::bail!("the staged secret is a file");
        };
        credentials.adopt("job-hung", "gh-test", bracket);
        let started = Instant::now();
        credentials.release("job-hung");
        while path.exists() && started.elapsed() < WAIT {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!path.exists(), "the staged file must be removed");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    /// Releases queue behind the concurrency cap: none is skipped, and no more
    /// than the cap revoke at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn releases_queue_behind_the_cap_and_none_is_skipped() -> anyhow::Result<()> {
        let provider = Scripted {
            revoke_delay: Duration::from_millis(150),
            ..Scripted::default()
        };
        let d = daemon_custom(
            provider,
            |c| c.with_call_timeout(WAIT).with_max_concurrent_releases(1),
            |_| Ok(JobStore::open_in_memory()?),
        )?;
        let credentials = d.registry.credentials().context("credentials configured")?;
        for job in ["job-a", "job-b", "job-c"] {
            let c = Arc::clone(credentials);
            let bracket = tokio::task::spawn_blocking(move || c.mint("gh-test", &[]))
                .await?
                .map_err(|e| anyhow::anyhow!(e))?;
            credentials.adopt(job, "gh-test", bracket);
        }
        for job in ["job-a", "job-b", "job-c"] {
            credentials.release(job);
        }
        let deadline = Instant::now() + WAIT;
        while d.provider.revoked_ids().len() < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut revoked = d.provider.revoked_ids();
        revoked.sort();
        assert_eq!(revoked, vec!["h0", "h1", "h2"], "every release must revoke");
        assert_eq!(d.provider.peak_revokes(), 1, "at most the cap may revoke at once");
        Ok(())
    }

    /// A cancel revokes exactly the handle minted for that job, not another
    /// job's.
    #[tokio::test]
    async fn a_cancel_revokes_the_handle_minted_for_that_job() -> anyhow::Result<()> {
        let d = daemon_custom(
            Scripted::default(),
            |c| c.with_call_timeout(WAIT),
            |_| Ok(JobStore::open_in_memory()?),
        )?;
        let mut dispatch_rx = register_host(&d, true)?;
        let first = submit_ok(&d).await?;
        let second = submit_ok(&d).await?;
        for _ in 0..2 {
            tokio::time::timeout(WAIT, dispatch_rx.recv())
                .await
                .context("timed out waiting for a dispatch")?
                .context("dispatch channel closed")?;
        }
        let credentials = d.registry.credentials().context("credentials configured")?;
        let first_handle = credentials
            .handle(&first.job_id)
            .context("first job holds a credential")?;
        let second_handle = credentials
            .handle(&second.job_id)
            .context("second job holds a credential")?;
        assert_ne!(first_handle, second_handle);

        cancel(&d, &first).await?;
        let deadline = Instant::now() + WAIT;
        while d.provider.revoked_ids().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(d.provider.revoked_ids(), vec![first_handle.id]);
        assert_eq!(credentials.handle(&second.job_id), Some(second_handle));
        Ok(())
    }

    /// A result for a job this host-executor was never dispatched does not
    /// revoke that job's credential: one executor cannot end another's token.
    #[tokio::test]
    async fn a_result_for_a_job_not_in_flight_on_that_connection_does_not_revoke() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let dispatch = tokio::time::timeout(WAIT, dispatch_rx.recv())
            .await
            .context("timed out waiting for the dispatch")?
            .context("dispatch channel closed")?;
        let path = staged_token_path(&dispatch)?;

        let (mut other, serve) = connect_local_host_as(&d, "host-2").await?;
        sandy_control_proto::write_frame(
            &mut other,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: String::new(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        drop(other);
        tokio::time::timeout(WAIT, serve).await??;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            d.store.status(&submitted.job_id)?,
            Some(JobStatus::Pending),
            "a foreign result must not mark the job terminal"
        );
        assert!(d.provider.revoked().is_empty(), "a foreign result must not revoke");
        assert!(path.exists(), "the staged file stays for the job's own host");
        assert_eq!(d.registry.credentials().map(|c| c.live_count()), Some(1));
        Ok(())
    }

    /// A job that prints its own token never stores it: the console the daemon
    /// records has the staged token redacted.
    #[tokio::test]
    async fn a_token_printed_by_the_job_is_redacted_from_the_stored_console() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;

        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: format!("env: GITHUB_TOKEN={TOKEN}\ndone\n"),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_status(&d, &submitted.job_id, JobStatus::Succeeded).await?;
        wait_revoked_and_removed(&d, &path).await?;

        let detail = d.store.detail(&submitted.job_id)?.context("job detail")?;
        assert!(!detail.console.contains(TOKEN), "console: {:?}", detail.console);
        assert!(detail.console.contains("[redacted]"), "console: {:?}", detail.console);
        assert!(detail.console.contains("done"), "the rest of the console is kept");
        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// The agent archives the job's terminal log. A job that prints its own token
    /// must not leave it in the stored archive either.
    #[tokio::test]
    async fn a_token_in_the_agent_archive_is_redacted_from_the_stored_archive() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let _host = register_host(&d, true)?;
        let submitted = submit_ok(&d).await?;
        let job = d.registry.get(&submitted.job_id).context("job channel")?;
        let agent = job.channel.join(&job.agent_cap)?;
        job.channel
            .post(
                &agent,
                Some(sandy_proto::MessageType::Output(sandy_proto::Output {})),
                sandy_fabric_local::agent::ARCHIVE_TRANSCRIPT,
                format!("$ echo $GITHUB_TOKEN\n{TOKEN}\n").into_bytes(),
            )
            .await?;

        let deadline = Instant::now() + WAIT;
        let archive = loop {
            if let Some(bytes) = d.store.archive(&submitted.job_id)? {
                break bytes;
            }
            anyhow::ensure!(Instant::now() < deadline, "the archive was never persisted");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let archive = String::from_utf8(archive)?;
        assert!(!archive.contains(TOKEN), "archive: {archive:?}");
        assert!(archive.contains("[redacted]"), "archive: {archive:?}");
        Ok(())
    }

    /// The archive can arrive after the job's result released the credential. With
    /// no token left to redact it is dropped, never stored raw.
    #[tokio::test]
    async fn an_archive_that_arrives_after_the_release_is_dropped_not_stored_raw() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;
        sandy_control_proto::write_frame(
            &mut client,
            &HostExecutorMessage {
                op: Some(host_executor_message::Op::Result(JobResult {
                    digests: None,
                    job_id: submitted.job_id.clone(),
                    booted: true,
                    exit_code: Some(0),
                    timed_out: false,
                    transport_error: None,
                    console: "done\n".to_owned(),
                    outputs_follow: false,
                    egress: None,
                })),
            },
        )
        .await?;
        wait_revoked_and_removed(&d, &path).await?;
        anyhow::ensure!(
            d.registry.credentials().map(|c| c.live_count()) == Some(0),
            "precondition: the credential was released"
        );

        let job = d.registry.get(&submitted.job_id).context("job channel")?;
        let agent = job.channel.join(&job.agent_cap)?;
        job.channel
            .post(
                &agent,
                Some(sandy_proto::MessageType::Output(sandy_proto::Output {})),
                sandy_fabric_local::agent::ARCHIVE_TRANSCRIPT,
                format!("$ echo $GITHUB_TOKEN\n{TOKEN}\n").into_bytes(),
            )
            .await?;
        wait_for_log_line(&submitted.job_id, "dropped the transcript").await?;
        assert_eq!(
            d.store.archive(&submitted.job_id)?,
            None,
            "the archive must not be stored"
        );
        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// A live credential whose staged file is gone cannot be redacted with: the
    /// archive is dropped, not stored raw.
    #[tokio::test]
    async fn an_archive_is_dropped_when_the_staged_token_is_unavailable() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let (mut client, serve) = connect_local_host(&d).await?;
        let submitted = submit_ok(&d).await?;
        let dispatch = read_dispatch(&mut client).await?;
        let path = staged_token_path(&dispatch)?;
        std::fs::remove_file(&path)?;

        let job = d.registry.get(&submitted.job_id).context("job channel")?;
        let agent = job.channel.join(&job.agent_cap)?;
        job.channel
            .post(
                &agent,
                Some(sandy_proto::MessageType::Output(sandy_proto::Output {})),
                sandy_fabric_local::agent::ARCHIVE_TRANSCRIPT,
                format!("{TOKEN}\n").into_bytes(),
            )
            .await?;
        wait_for_log_line(&submitted.job_id, "dropped the transcript").await?;
        assert_eq!(
            d.store.archive(&submitted.job_id)?,
            None,
            "the archive must not be stored"
        );
        anyhow::ensure!(
            d.registry.credentials().map(|c| c.live_count()) == Some(1),
            "the credential is still held"
        );
        drop(client);
        tokio::time::timeout(WAIT, serve).await??;
        Ok(())
    }

    /// A store fault on the job insert, after the mint, fails the Submit and
    /// revokes the credential no job owns.
    #[tokio::test]
    async fn a_store_fault_after_the_mint_revokes_the_credential() -> anyhow::Result<()> {
        let d = daemon_with_store(FakeProvider::returning(TOKEN), |dir| {
            let db = dir.join("jobs.sqlite");
            let store = JobStore::open(&db)?;
            rusqlite::Connection::open(&db)?.execute_batch(
                "CREATE TRIGGER refuse_insert BEFORE INSERT ON jobs BEGIN SELECT RAISE(FAIL, 'injected'); END;",
            )?;
            Ok(store)
        })?;
        let _dispatch_rx = register_host(&d, true)?;
        let outcome = handle(
            &d.store,
            &d.registry,
            &d.hosts,
            Some(forward_back()?),
            Uuid::new_v4(),
            submit_req(Some("gh-test"), Vec::new()),
        )
        .await;
        assert!(outcome.is_err(), "a store fault fails the Submit: {outcome:?}");
        assert_eq!(d.provider.mints().len(), 1, "the fault comes after the mint");
        let staging_is_empty = || -> anyhow::Result<bool> { Ok(std::fs::read_dir(&d.staging)?.next().is_none()) };
        let deadline = Instant::now() + WAIT;
        while (d.provider.revoked().is_empty() || !staging_is_empty()?) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !d.provider.revoked().is_empty(),
            "the unowned credential must be revoked"
        );
        assert!(staging_is_empty()?, "no staging dir may remain");
        Ok(())
    }

    /// `cred_capabilities` without a `credential` is refused rather than ignored.
    #[tokio::test]
    async fn a_cred_capability_without_a_credential_is_refused() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let _dispatch_rx = register_host(&d, true)?;
        match submit(&d, submit_req(None, vec!["write-code".to_owned()])).await? {
            control_response::Result::Error(e) => assert!(e.message.contains("cred_capabilities"), "{}", e.message),
            other => anyhow::bail!("cred_capabilities alone must be refused, got {other:?}"),
        }
        assert!(d.provider.mints().is_empty());
        Ok(())
    }

    fn broker_mint_capabilities() -> Capabilities {
        Capabilities {
            path_root: false,
            digests: false,
            supported_sandbox_kinds: vec![SandboxKind::Process.into()],
            arch: sandy_executor_proto::Arch::X8664.into(),
            attestation: false,
            supported_isolation_classes: vec![IsolationClass::Trusted.into()],
            shares_submitter_filesystem: false,
            transfer: false,
            egress_proxy: false,
            acp_bridge: false,
            broker_credential_mint: true,
            proxy_credentials: false,
        }
    }

    fn register_host_with_caps<P>(
        d: &Daemon<P>,
        caps: Capabilities,
    ) -> anyhow::Result<tokio::sync::mpsc::Receiver<Dispatch>> {
        let allowlist = ExecutorAllowlist::new([(peer_ip()?, test_fp()?)]);
        let registration = d
            .hosts
            .register(&allowlist, peer_ip()?, test_fp()?, "host-1".to_owned(), caps)
            .map_err(|e| anyhow::anyhow!("register a test host: {e}"))?;
        Ok(registration.dispatch_rx)
    }

    /// Remote sandyd dispatches credentialed job to executor with broker_credential_mint=true,
    /// populating credential_spec on the wire while zero tokens touch sandyd (INV-5).
    #[tokio::test]
    async fn remote_daemon_dispatches_credential_spec_to_broker_mint_executor_with_zero_tokens_in_wire()
    -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host_with_caps(&d, broker_mint_capabilities())?;

        let res = submit(&d, submit_req(Some("api.github.com"), vec!["read-code".to_owned()])).await?;
        assert!(
            matches!(res, control_response::Result::Submit(_)),
            "expected Submit success, got {res:?}"
        );

        let dispatch = dispatch_rx
            .recv()
            .await
            .context("expected a Dispatch pushed to the host")?;

        let spec = dispatch
            .credential_spec
            .as_ref()
            .context("dispatch must carry credential_spec")?;
        assert_eq!(spec.target, "api.github.com");
        assert_eq!(spec.capabilities, vec!["read-code".to_string()]);
        assert!(spec.repos.is_empty());

        assert!(
            !dispatch.secrets.iter().any(|s| s.name == CREDENTIAL_SECRET_NAME),
            "no GITHUB_TOKEN secret in dispatch when executor mints"
        );
        assert!(
            d.provider.mints().is_empty(),
            "daemon's local provider must not be called"
        );
        let staging_is_empty = !d.staging.exists() || std::fs::read_dir(&d.staging)?.next().is_none();
        assert!(staging_is_empty, "daemon must not stage any credential dir");
        Ok(())
    }

    /// Legacy single-host with shares_submitter_filesystem=true and broker_credential_mint=false
    /// keeps local JobCredentials staging path unchanged (INV-6).
    #[tokio::test]
    async fn legacy_single_host_with_shared_fs_and_no_broker_mint_preserves_daemon_staging() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let mut dispatch_rx = register_host(&d, true)?;

        let res = submit(&d, submit_req(Some("gh-test"), vec!["read-code".to_owned()])).await?;
        assert!(
            matches!(res, control_response::Result::Submit(_)),
            "expected Submit success, got {res:?}"
        );

        let dispatch = dispatch_rx
            .recv()
            .await
            .context("expected a Dispatch pushed to the host")?;

        assert!(
            dispatch.credential_spec.is_none(),
            "credential_spec must be None on legacy path"
        );
        let token_path = staged_token_path(&dispatch)?;
        assert!(token_path.exists());
        assert_eq!(d.provider.mints().len(), 1);
        Ok(())
    }

    /// Pre-upgrade executor lacking both broker_credential_mint and shares_submitter_filesystem
    /// causes band-2 placement refusal clean error before store insert.
    #[tokio::test]
    async fn credentialed_job_refused_cleanly_when_no_registered_host_supports_credentials() -> anyhow::Result<()> {
        let d = daemon(FakeProvider::returning(TOKEN))?;
        let _dispatch_rx = register_host(&d, false)?;

        let res = submit(&d, submit_req(Some("api.github.com"), vec!["read-code".to_owned()])).await?;
        match res {
            control_response::Result::Error(e) => {
                assert!(
                    e.message.contains("shares_submitter_filesystem"),
                    "unexpected error message: {}",
                    e.message
                );
            }
            other => anyhow::bail!("expected refusal error, got {other:?}"),
        }
        assert!(d.provider.mints().is_empty());
        Ok(())
    }
}
