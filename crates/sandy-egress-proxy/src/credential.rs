//! Broker-sourced route credentials: fetch before `READY`, revalidate, re-mint, drop and release
//! (proxy credential injection, Block 4; REQ-1, REQ-2, REQ-4, REQ-5).
//!
//! A [`CredentialSource`] owns a map `route prefix -> lease`. [`CredentialSource::fetch`] mints one
//! lease per route before the binary writes `READY`; a failure releases what it already minted and
//! returns an error, so the backend never launches the hypervisor (INV-4). [`run_refresh`] calls
//! [`CredentialSource::refresh`] every [`REFRESH_INTERVAL`]:
//!
//! - a refusal (`403`) drops the credential at once and for good, so its routes answer `503`;
//! - a lease the broker no longer has (`404`, `410`) is dropped at once and the route is minted afresh on the same tick
//!   (a superseding mint whose reply was lost leaves exactly this);
//! - a broker error keeps the credential until its own expiry, never past it;
//! - an active lease with under [`REMINT_BELOW`] left is replaced by a superseding mint (the broker releases the old
//!   lease, so the proxy does not `DELETE` it).
//!
//! [`CredentialSource::release_all`] runs on every terminal path: it `DELETE`s each held lease,
//! best effort, and drops the tokens, whose [`Zeroizing`] memory is wiped once the last in-flight
//! request lets go of it.
//!
//! Clock (INV-4): a broker expiry is wall-clock time. It is turned into a remaining duration once,
//! when the lease arrives, capped at the requested [`LEASE_TTL`], and from then on bounded on both
//! the monotonic and the wall clock, whichever ends first: a wall-clock step back cannot extend a
//! credential, and neither can a host suspend (which stops the monotonic clock). The request path
//! ([`CredentialSet::token`]) checks the deadline itself: a stopped timer cannot leave an expired
//! credential live.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime},
};

use sandy_broker_client::{BrokerClient, BrokerError, ClientConfig, Lease, LeaseRequest, Revalidation, RouteSpec};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::Policy;

/// How often each held lease is revalidated with the broker.
///
/// Bounds how long a revoked runner keeps access (REQ-5); confirmed or changed by OI-6.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);

/// A lease with less than this left is replaced by a superseding mint.
///
/// Two refresh intervals: with aligned 300 s ticks a lease gets one superseding attempt, at about
/// 300 s left. If that attempt fails too, the lease runs out, and the route is minted afresh on
/// each later tick until the broker answers (REQ-5, OI-6).
pub const REMINT_BELOW: Duration = Duration::from_secs(600);

/// Lifetime requested for every lease, and the cap on any expiry the broker answers.
///
/// The proxy never takes a lifetime from the envelope: a fixed, short request keeps a leaked
/// lease short-lived, and capping the broker's answer means a broker clock ahead of the host's
/// cannot stretch a credential past what was asked for.
pub const LEASE_TTL: Duration = Duration::from_secs(3600);

/// Upper bound on `credentials.max_run_secs`: 366 days.
///
/// Far beyond any run, and small enough that adding it to a clock reading cannot overflow.
pub const MAX_RUN_SECS_LIMIT: u64 = 366 * 24 * 3600;

/// Wall-clock deadline for one broker call.
///
/// Keeps a hung broker from stalling start-up, a refresh, or the release on shutdown.
pub const BROKER_CALL_DEADLINE: Duration = Duration::from_secs(10);

/// The stdin `credentials` envelope: paths and names, never values.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialsConfig {
    /// Broker base URL (`https` only).
    pub broker_url: String,
    /// CA certificate PEM that alone is trusted for the broker.
    pub ca_path: PathBuf,
    /// Runner client certificate PEM.
    pub client_cert_path: PathBuf,
    /// Runner client key PEM: owned by the proxy's user, mode `0600`, read once.
    pub client_key_path: PathBuf,
    /// Run the leases belong to.
    pub run_id: String,
    /// Identity profile name, when the run has one.
    #[serde(default)]
    pub profile: Option<String>,
    /// One lease per route.
    pub routes: Vec<CredentialRoute>,
    /// Longest the run holds credentials, in seconds; absent means no ceiling.
    ///
    /// The backend sets it for runs with a known end. An attached interactive session has none,
    /// and the parent-death exit guards an orphan instead.
    #[serde(default)]
    pub max_run_secs: Option<u64>,
}

/// One credentialed route: which proxy prefix gets a lease for which broker target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRoute {
    /// Proxy route prefix the lease serves (for example `/anthropic`).
    pub prefix: String,
    /// Broker source kind behind the target (for example `kv`); recorded in logs only.
    pub source: String,
    /// Broker target to mint for.
    pub target: String,
    /// Narrowing sent with the mint.
    #[serde(default)]
    pub scope: CredentialScope,
}

/// Narrowing for a lease.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialScope {
    /// Repositories to narrow the lease to.
    #[serde(default)]
    pub repositories: Option<Vec<String>>,
    /// Permissions to narrow the lease to.
    #[serde(default)]
    pub permissions: Option<HashMap<String, String>>,
}

impl CredentialScope {
    /// Whether the lease is narrowed to `contents: write`: the `/forge` route's write gate.
    ///
    /// Derived from the narrowing the broker mints with, not a separate flag, so the gate never
    /// opens for a lease that was not asked for write. No `permissions`, or `contents` absent or
    /// `read`, means read-only even when the broker rule would grant more.
    pub fn grants_write(&self) -> bool {
        self.permissions
            .as_ref()
            .and_then(|p| p.get("contents"))
            .is_some_and(|level| level == "write")
    }
}

impl CredentialsConfig {
    /// Check the envelope: at least one route, each prefix absolute and unique, each target and
    /// source named, the run id present.
    ///
    /// # Errors
    /// [`CredentialError::Config`] naming the rule, never a value from the envelope.
    pub fn validate(&self) -> Result<(), CredentialError> {
        if self.run_id.is_empty() {
            return Err(CredentialError::Config("credentials.run_id is empty"));
        }
        if self.routes.is_empty() {
            return Err(CredentialError::Config("credentials.routes is empty"));
        }
        match self.max_run_secs {
            Some(0) => return Err(CredentialError::Config("credentials.max_run_secs must be positive")),
            Some(secs) if secs > MAX_RUN_SECS_LIMIT => {
                return Err(CredentialError::Config(
                    "credentials.max_run_secs must be at most 366 days",
                ));
            }
            _ => {}
        }
        let mut seen = HashSet::new();
        for route in &self.routes {
            if !route.prefix.starts_with('/') || route.prefix.len() < 2 {
                return Err(CredentialError::Config(
                    "credentials route prefix must start with / and name a path",
                ));
            }
            if route.target.is_empty() || route.source.is_empty() {
                return Err(CredentialError::Config("credentials route needs a target and a source"));
            }
            if !seen.insert(normalize_prefix(&route.prefix)) {
                return Err(CredentialError::Config("credentials route prefixes must be unique"));
            }
        }
        Ok(())
    }

    /// The broker client settings for this envelope, with [`BROKER_CALL_DEADLINE`].
    pub fn client_config(&self) -> ClientConfig {
        ClientConfig {
            url: self.broker_url.clone(),
            ca_path: Some(self.ca_path.clone()),
            cert_path: self.client_cert_path.clone(),
            key_path: self.client_key_path.clone(),
            call_deadline: BROKER_CALL_DEADLINE,
        }
    }
}

/// A route prefix without its trailing slash, as [`crate::llm::LlmProxy`] stores it.
pub fn normalize_prefix(prefix: &str) -> &str {
    if prefix.len() > 1 {
        prefix.trim_end_matches('/')
    } else {
        prefix
    }
}

/// Why credentials could not be set up. No variant carries a token, key bytes or a broker body.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// The envelope breaks a rule.
    #[error("{0}")]
    Config(&'static str),
    /// The broker client could not be built.
    #[error("broker client: {0}")]
    Client(#[source] BrokerError),
    /// The mint for a route failed. Names the broker target, so a refusal (`403`) says which grant is missing.
    #[error("mint for route {prefix} (broker target {target}): {source}")]
    Mint {
        /// Route prefix.
        prefix: String,
        /// Broker target the mint asked for (a name, never a secret).
        target: String,
        /// The broker failure.
        #[source]
        source: BrokerError,
    },
    /// The broker minted a lease the proxy cannot use.
    #[error("unusable lease for route {prefix}: {reason}")]
    UnusableLease {
        /// Route prefix.
        prefix: String,
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// The broker calls the credential source makes: [`BrokerClient`] in production, a fake in tests.
pub trait LeaseBroker {
    /// `POST /v1/leases`.
    fn mint(&self, request: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send;
    /// `GET /v1/leases/{id}`.
    fn revalidate(&self, lease_id: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send;
    /// `DELETE /v1/leases/{id}`.
    fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send;
}

impl<T> LeaseBroker for Arc<T>
where
    T: LeaseBroker,
{
    fn mint(&self, request: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        T::mint(self, request)
    }

    fn revalidate(&self, lease_id: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send {
        T::revalidate(self, lease_id)
    }

    fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send {
        T::release(self, lease_id)
    }
}

impl LeaseBroker for BrokerClient {
    fn mint(&self, request: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
        BrokerClient::mint(self, request)
    }

    fn revalidate(&self, lease_id: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send {
        BrokerClient::revalidate(self, lease_id)
    }

    fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send {
        BrokerClient::release(self, lease_id)
    }
}

/// Wall and monotonic time, injectable so tests step time without sleeping.
pub trait Clock {
    /// Wall-clock now, compared only against a broker expiry when a lease or revalidation arrives.
    fn wall(&self) -> SystemTime;
    /// Monotonic time since an arbitrary fixed start; every deadline is measured on it.
    fn mono(&self) -> Duration;
}

/// The real clocks.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// A clock whose monotonic time starts now.
    pub fn new() -> Self {
        Self { start: Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }

    fn mono(&self) -> Duration {
        self.start.elapsed()
    }
}

/// One held lease.
struct Held {
    lease_id: String,
    token: Option<Arc<Zeroizing<String>>>,
    route: Option<RouteSpec>,
    deadline: Deadline,
}

/// When a held lease ends, on both clocks; it ends at whichever comes first.
///
/// The monotonic bound keeps a wall-clock step back from extending a credential; the wall bound
/// keeps a host suspend (during which the monotonic clock stops on Linux and macOS) from doing so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Deadline {
    mono: Duration,
    wall: SystemTime,
}

impl Deadline {
    /// Time left, zero once either bound has passed.
    fn remaining(&self, clock: &dyn Clock) -> Duration {
        let mono = self.mono.saturating_sub(clock.mono());
        let wall = self.wall.duration_since(clock.wall()).unwrap_or(Duration::ZERO);
        mono.min(wall)
    }

    fn min(self, other: Self) -> Self {
        Self {
            mono: self.mono.min(other.mono),
            wall: self.wall.min(other.wall),
        }
    }
}

/// The live credentials, shared with the request path. `Debug` prints prefixes only.
pub struct CredentialSet {
    held: RwLock<HashMap<String, Held>>,
    clock: Arc<dyn Clock + Send + Sync>,
    policy: Option<Arc<Policy>>,
    /// `credentials.max_run_secs` after the fetch, when set: no lease is held past it.
    run_end: Option<Deadline>,
}

impl std::fmt::Debug for CredentialSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let prefixes: Vec<String> = self
            .held
            .read()
            .map(|held| held.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("CredentialSet")
            .field("prefixes", &prefixes)
            .finish_non_exhaustive()
    }
}

impl CredentialSet {
    /// The token for `prefix`, or `None` when it was dropped, refused or has expired.
    ///
    /// Checks the deadline itself, so an expired credential is never served even when no refresh
    /// runs. A poisoned lock also answers `None`: fail closed.
    pub fn token(&self, prefix: &str) -> Option<Arc<Zeroizing<String>>> {
        let held = self.held.read().ok()?;
        held.get(normalize_prefix(prefix))
            .filter(|h| !h.deadline.remaining(self.clock.as_ref()).is_zero())
            .and_then(|h| h.token.as_ref().map(Arc::clone))
    }

    /// The active route specification and token for `prefix`, or `None` when unavailable or expired.
    #[allow(clippy::type_complexity)]
    pub fn route_and_token(&self, prefix: &str) -> Option<(Option<RouteSpec>, Option<Arc<Zeroizing<String>>>)> {
        let held = self.held.read().ok()?;
        held.get(normalize_prefix(prefix))
            .filter(|h| !h.deadline.remaining(self.clock.as_ref()).is_zero())
            .map(|h| (h.route.clone(), h.token.as_ref().map(Arc::clone)))
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Held>> {
        // Writers only remove or replace whole entries, so a poisoned map is still consistent.
        self.held.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn snapshot(&self) -> Vec<(String, String, Deadline)> {
        // A poisoned map still lists its leases: an empty list would skip their release.
        let held = self.held.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        held.iter()
            .map(|(prefix, h)| (prefix.clone(), h.lease_id.clone(), h.deadline))
            .collect()
    }

    /// A deadline that has already passed: the request path never serves it.
    fn now_deadline(&self) -> Deadline {
        Deadline {
            mono: self.clock.mono(),
            wall: self.clock.wall(),
        }
    }

    /// Make `prefix`'s `lease_id` unusable at once, keeping the entry so a later release still
    /// sees it.
    fn revoke(&self, prefix: &str, lease_id: &str) {
        let now = self.now_deadline();
        if let Some(h) = self.write().get_mut(prefix).filter(|h| h.lease_id == lease_id) {
            h.deadline = now;
        }
    }

    /// Hold an unusable lease (no token, already ended) under `prefix` until its `DELETE` returns.
    fn park(&self, prefix: &str, lease_id: &str) {
        let held = Held {
            lease_id: lease_id.to_string(),
            token: None,
            route: None,
            deadline: self.now_deadline(),
        };
        self.write().insert(prefix.to_string(), held);
    }

    /// Remove `prefix` if it still holds `lease_id` (a superseding mint may have replaced it).
    fn drop_lease(&self, prefix: &str, lease_id: &str) {
        let mut held = self.write();
        if held.get(prefix).is_some_and(|h| h.lease_id == lease_id) {
            held.remove(prefix);
        }
    }

    /// Lower the deadline of `prefix`'s `lease_id`; never raises it.
    fn shorten(&self, prefix: &str, lease_id: &str, deadline: Deadline) {
        if let Some(h) = self.write().get_mut(prefix).filter(|h| h.lease_id == lease_id) {
            h.deadline = h.deadline.min(deadline);
        }
    }

    /// The deadline of a lease the broker says ends at `expires_at`, capped at [`LEASE_TTL`];
    /// `None` when it has already ended.
    fn deadline_for(&self, expires_at: SystemTime) -> Option<Deadline> {
        let wall_now = self.clock.wall();
        let remaining = expires_at.duration_since(wall_now).ok()?.min(LEASE_TTL);
        let deadline = Deadline {
            mono: self.clock.mono() + remaining,
            wall: wall_now + remaining,
        };
        let deadline = self.run_end.map_or(deadline, |end| deadline.min(end));
        (!deadline.remaining(self.clock.as_ref()).is_zero()).then_some(deadline)
    }

    /// Check a freshly minted lease and turn it into a held entry.
    fn hold(&self, lease: Lease) -> Result<Held, (String, &'static str)> {
        // Every later revalidate and release takes this id; one the client refuses would leave the
        // credential unrevocable until its expiry.
        if !usable_lease_id(&lease.lease_id) {
            return Err((lease.lease_id, "lease id cannot be revalidated or released"));
        }
        // The token goes into a header value as is (and after `Bearer `): visible ASCII only.
        let token = match &lease.token {
            Some(tok) => {
                if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err((lease.lease_id, "token is empty or not a header-safe value"));
                }
                Some(Arc::new(tok.clone()))
            }
            None => None,
        };
        let Some(deadline) = self.deadline_for(lease.expires_at) else {
            return Err((lease.lease_id, "lease has already expired"));
        };
        if let Some(ref route) = lease.route
            && let Some(ref policy) = self.policy
        {
            let parsed = url::Url::parse(&route.upstream_url)
                .map_err(|_| (lease.lease_id.clone(), "route upstream_url cannot be parsed as a URL"))?;
            let host_str = parsed
                .host_str()
                .ok_or_else(|| (lease.lease_id.clone(), "route upstream_url has no host"))?;
            let port = parsed.port_or_known_default().unwrap_or(443);
            let host = crate::head::classify_host(host_str)
                .ok_or_else(|| (lease.lease_id.clone(), "route upstream_url host is not a valid host"))?;
            let target = crate::head::Target { host, port };
            if policy.check(&target).is_err() {
                return Err((lease.lease_id, "route upstream_url not permitted by allow-list"));
            }
        }
        Ok(Held {
            lease_id: lease.lease_id,
            token,
            route: lease.route,
            deadline,
        })
    }
}

/// Whether the broker client accepts `id` as a lease path segment (its `lease_url` rules).
fn usable_lease_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id != ".." && !id.chars().any(|c| c.is_ascii_control())
}

/// A broker answer to a mint that means "no": the credential must go, not wait for its expiry.
fn is_refusal(err: &BrokerError) -> bool {
    matches!(
        err,
        BrokerError::Status {
            status: 403 | 404 | 410
        }
    )
}

/// Fetches, holds, refreshes and releases one lease per credentialed route. `Debug` prints the
/// prefixes only.
pub struct CredentialSource<B> {
    broker: B,
    set: Arc<CredentialSet>,
    routes: Vec<CredentialRoute>,
    run_id: String,
    profile: Option<String>,
    max_run_secs: Option<u64>,
    /// Serializes refresh and release.
    gate: tokio::sync::Mutex<Gate>,
}

/// Lifecycle state, changed only under the gate.
#[derive(Debug, Default)]
struct Gate {
    /// Everything was released; nothing is minted again.
    released: bool,
    /// The release came from the run ceiling.
    ceiling: bool,
    /// Prefixes whose lease ran out (not refused): minted afresh on each refresh until one holds.
    pending: BTreeSet<String>,
}

impl<B> std::fmt::Debug for CredentialSource<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialSource")
            .field("set", &self.set)
            .field("run_id", &self.run_id)
            .finish_non_exhaustive()
    }
}

impl<B> CredentialSource<B>
where
    B: LeaseBroker + Sync,
{
    /// Validate `config` and mint one lease per route. On any failure, release what was already
    /// minted and return the error: the caller must exit without `READY`.
    ///
    /// # Errors
    /// [`CredentialError::Config`] for a bad envelope, [`CredentialError::Mint`] when the broker
    /// refuses or fails, [`CredentialError::UnusableLease`] for a lease without a usable token or
    /// expiry.
    pub async fn fetch(
        broker: B,
        clock: Arc<dyn Clock + Send + Sync>,
        config: &CredentialsConfig,
    ) -> Result<Self, CredentialError> {
        Self::fetch_with_policy(broker, clock, config, None).await
    }

    /// Like [`Self::fetch`], but intersections broker routes with `policy` fail-closed (INV-2).
    pub async fn fetch_with_policy(
        broker: B,
        clock: Arc<dyn Clock + Send + Sync>,
        config: &CredentialsConfig,
        policy: Option<Arc<Policy>>,
    ) -> Result<Self, CredentialError> {
        config.validate()?;
        let source = Self {
            broker,
            set: Arc::new(CredentialSet {
                held: RwLock::new(HashMap::new()),
                policy,
                run_end: config.max_run_secs.map(|secs| Deadline {
                    mono: clock.mono() + Duration::from_secs(secs),
                    wall: clock.wall() + Duration::from_secs(secs),
                }),
                clock,
            }),
            routes: config.routes.clone(),
            run_id: config.run_id.clone(),
            profile: config.profile.clone(),
            max_run_secs: config.max_run_secs,
            gate: tokio::sync::Mutex::new(Gate::default()),
        };
        for route in &source.routes {
            let failure = match source.broker.mint(&source.request(route, None)).await {
                Ok(lease) => match source.set.hold(lease) {
                    Ok(held) => {
                        source
                            .set
                            .write()
                            .insert(normalize_prefix(&route.prefix).to_string(), held);
                        tracing::info!(prefix = %route.prefix, source = %route.source, "credential lease minted");
                        continue;
                    }
                    Err((lease_id, reason)) => {
                        source.release_one(&route.prefix, &lease_id).await;
                        CredentialError::UnusableLease {
                            prefix: route.prefix.clone(),
                            reason,
                        }
                    }
                },
                Err(err) => CredentialError::Mint {
                    prefix: route.prefix.clone(),
                    target: route.target.clone(),
                    source: err,
                },
            };
            source.release_all().await;
            return Err(failure);
        }
        Ok(source)
    }

    fn request(&self, route: &CredentialRoute, supersedes: Option<String>) -> LeaseRequest {
        LeaseRequest {
            target: route.target.clone(),
            ttl_secs: Some(LEASE_TTL.as_secs()),
            repositories: route.scope.repositories.clone(),
            permissions: route.scope.permissions.clone(),
            run_id: Some(self.run_id.clone()),
            profile: self.profile.clone(),
            supersedes,
            mounts: None,
        }
    }

    async fn release_one(&self, prefix: &str, lease_id: &str) {
        match self.broker.release(lease_id).await {
            Ok(()) => tracing::info!(prefix, "credential lease released"),
            Err(err) => tracing::warn!(prefix, error = %err, "credential lease release failed"),
        }
    }

    /// The run ceiling from the envelope, in seconds.
    pub fn max_run_secs(&self) -> Option<u64> {
        self.max_run_secs
    }

    /// The credentials the request path reads.
    pub fn credentials(&self) -> Arc<CredentialSet> {
        Arc::clone(&self.set)
    }

    /// One refresh step: revalidate each held lease, drop refused and expired ones, and replace a
    /// lease with under [`REMINT_BELOW`] left.
    pub async fn refresh(&self) -> RefreshOutcome {
        let mut gate = self.gate.lock().await;
        if gate.released {
            return if gate.ceiling {
                RefreshOutcome::RunCeiling
            } else {
                RefreshOutcome::Continue
            };
        }
        if gate.ceiling {
            return RefreshOutcome::RunCeiling;
        }
        if self.ceiling_left() == Some(Duration::ZERO) {
            // No broker call here: the release runs in `run_until` (or the caller's
            // `release_all`), outside any future a stop can drop.
            tracing::warn!("credential run ceiling reached; releasing every lease");
            gate.ceiling = true;
            for (prefix, lease_id, _) in self.set.snapshot() {
                self.set.revoke(&prefix, &lease_id);
            }
            return RefreshOutcome::RunCeiling;
        }
        let mut tried = BTreeSet::new();
        for (prefix, lease_id, deadline) in self.set.snapshot() {
            if deadline.remaining(self.set.clock.as_ref()).is_zero() {
                tracing::warn!(prefix, "credential expired; releasing, then minting afresh");
                self.retire(&prefix, &lease_id).await;
                gate.pending.insert(prefix);
                continue;
            }
            match self.broker.revalidate(&lease_id).await {
                Ok(Revalidation::Active { expires_at }) => match self.set.deadline_for(expires_at) {
                    Some(broker_deadline) => self.set.shorten(&prefix, &lease_id, broker_deadline),
                    None => {
                        tracing::warn!(prefix, "broker reports the lease ended; releasing, then minting afresh");
                        self.retire(&prefix, &lease_id).await;
                        gate.pending.insert(prefix);
                        continue;
                    }
                },
                // 404 or 410: the lease is gone (revoked, expired, or released by a superseding mint
                // whose reply was lost), not refused. The token goes at once; the route mints afresh.
                Ok(answer @ (Revalidation::NotFound | Revalidation::Gone)) => {
                    tracing::warn!(prefix, answer = ?answer, "broker no longer has the lease; dropped, minting afresh");
                    self.retire(&prefix, &lease_id).await;
                    gate.pending.insert(prefix);
                    continue;
                }
                // 403: the runner may no longer act. Dropped for good.
                Ok(refusal) => {
                    tracing::warn!(prefix, answer = ?refusal, "broker refused the lease; credential dropped");
                    // Unusable at once; released best effort so the broker can revoke the upstream
                    // token now, not at its expiry.
                    self.retire(&prefix, &lease_id).await;
                    continue;
                }
                // INV-4: kept, but only until its own deadline, which nothing here raises.
                Err(err) => {
                    tracing::warn!(prefix, error = %err, "revalidation failed; credential kept until expiry");
                }
            }
            if self.remint_if_due(&prefix, &lease_id).await == Remint::Retry {
                // Already one mint this tick: the plain mint waits for the next one.
                tried.insert(prefix.clone());
                gate.pending.insert(prefix);
            }
        }
        // At most one mint per route per tick, so a hung broker costs one call deadline per route.
        let pending: Vec<String> = gate.pending.difference(&tried).cloned().collect();
        for prefix in pending {
            if self.mint_afresh(&prefix).await != Remint::Retry {
                gate.pending.remove(&prefix);
            }
        }
        RefreshOutcome::Continue
    }

    /// Make a lease unusable, release it, then forget it.
    ///
    /// The entry is revoked first (its token is never served again) but stays in the map until
    /// its `DELETE` returns: a refresh cancelled mid-release leaves it for `release_all`, which
    /// sends the `DELETE` again (a 404 counts as released), so a stop never loses a lease.
    async fn retire(&self, prefix: &str, lease_id: &str) {
        self.set.revoke(prefix, lease_id);
        self.release_one(prefix, lease_id).await;
        self.set.drop_lease(prefix, lease_id);
    }

    /// Release a lease that never entered the map (unusable on arrival) the same cancel-safe way.
    async fn retire_unusable(&self, prefix: &str, lease_id: &str) {
        self.set.park(prefix, lease_id);
        self.release_one(prefix, lease_id).await;
        self.set.drop_lease(prefix, lease_id);
    }

    /// Time left before `credentials.max_run_secs`, or `None` when the run has no ceiling.
    fn ceiling_left(&self) -> Option<Duration> {
        self.set.run_end.map(|end| end.remaining(self.set.clock.as_ref()))
    }

    /// A plain mint for a route whose lease ran out.
    async fn mint_afresh(&self, prefix: &str) -> Remint {
        let Some(route) = self.routes.iter().find(|r| normalize_prefix(&r.prefix) == prefix) else {
            return Remint::Done;
        };
        match self.broker.mint(&self.request(route, None)).await {
            Ok(lease) => match self.set.hold(lease) {
                Ok(held) => {
                    self.set.write().insert(prefix.to_string(), held);
                    tracing::info!(prefix, "credential lease minted again");
                    Remint::Done
                }
                Err((new_id, reason)) => {
                    tracing::warn!(prefix, reason, "minted lease unusable; retrying next refresh");
                    self.retire_unusable(prefix, &new_id).await;
                    Remint::Retry
                }
            },
            Err(err) if is_refusal(&err) => {
                tracing::warn!(prefix, error = %err, "broker refused the mint; route stays unavailable");
                Remint::Done
            }
            Err(err) => {
                tracing::warn!(prefix, error = %err, "mint failed; retrying next refresh");
                Remint::Retry
            }
        }
    }

    /// Mint a superseding lease for `prefix` when its lease has under [`REMINT_BELOW`] left.
    async fn remint_if_due(&self, prefix: &str, lease_id: &str) -> Remint {
        let clock = self.set.clock.as_ref();
        let due = self
            .set
            .snapshot()
            .into_iter()
            .any(|(p, id, deadline)| p == prefix && id == lease_id && deadline.remaining(clock) < REMINT_BELOW);
        let Some(route) = self.routes.iter().find(|r| normalize_prefix(&r.prefix) == prefix) else {
            return Remint::Done;
        };
        if !due {
            return Remint::Done;
        }
        match self.broker.mint(&self.request(route, Some(lease_id.to_string()))).await {
            Ok(lease) => match self.set.hold(lease) {
                Ok(held) => {
                    // The broker released the superseded lease; it is not released again here.
                    let orphan = {
                        let mut map = self.set.write();
                        if map.get(prefix).is_some_and(|h| h.lease_id == lease_id) {
                            tracing::info!(prefix, "credential lease superseded");
                            map.insert(prefix.to_string(), held);
                            None
                        } else {
                            Some(held.lease_id.clone())
                        }
                    };
                    // Unreachable while the gate serializes refresh, but never hold a lease unseen.
                    if let Some(new_id) = orphan {
                        self.release_one(prefix, &new_id).await;
                    }
                    Remint::Done
                }
                Err((new_id, reason)) => {
                    // The broker released the old lease when it minted this one: nothing usable is
                    // left. The new lease replaces it in the map until its `DELETE` returns.
                    tracing::warn!(prefix, reason, "superseding lease unusable; dropped, minting afresh");
                    self.retire_unusable(prefix, &new_id).await;
                    Remint::Retry
                }
            },
            // Refused: the broker kept the old lease, so it is released here (the drain on
            // release only sees leases still in the map).
            Err(err) if is_refusal(&err) => {
                tracing::warn!(prefix, error = %err, "broker refused the superseding mint; credential dropped");
                self.retire(prefix, lease_id).await;
                Remint::Done
            }
            // A 201 the client could not read: the broker committed the mint and so released the
            // old lease, which is no longer good.
            Err(err @ BrokerError::Malformed(_)) => {
                self.set.drop_lease(prefix, lease_id);
                tracing::warn!(prefix, error = %err, "superseding mint unreadable; dropped, minting afresh");
                Remint::Retry
            }
            Err(err) => {
                tracing::warn!(prefix, error = %err, "superseding mint failed; credential kept until expiry");
                Remint::Done
            }
        }
    }

    /// Release every held lease with the broker, best effort, and drop the tokens. Later
    /// refreshes and releases do nothing.
    ///
    /// Waits for a refresh in flight, so a superseding mint it is making is released too.
    pub async fn release_all(&self) {
        let mut gate = self.gate.lock().await;
        self.release_locked(&mut gate).await;
    }

    async fn release_locked(&self, gate: &mut Gate) {
        if gate.released {
            return;
        }
        gate.pending.clear();
        // Every token out of the request path at once, before any broker call.
        let held = self.set.snapshot();
        for (prefix, lease_id, _) in &held {
            self.set.revoke(prefix, lease_id);
        }
        // Each entry leaves the map only after its `DELETE` returns, and `released` is set only
        // once all have: a release cut off half way leaves the rest for the next `release_all`.
        for (prefix, lease_id, _) in held {
            self.release_one(&prefix, &lease_id).await;
            self.set.drop_lease(&prefix, &lease_id);
        }
        gate.released = true;
    }
}

/// Whether a route needs a fresh mint on the next refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Remint {
    Done,
    Retry,
}

/// What a refresh step leaves behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Keep refreshing.
    Continue,
    /// The run reached `credentials.max_run_secs`: every token is unusable and nothing more is
    /// minted; the caller releases (`run_until` does).
    RunCeiling,
}

/// How [`run_until`] ended. Every lease is released either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended<T> {
    /// The stop future resolved first.
    Stopped(T),
    /// The run reached `credentials.max_run_secs`.
    RunCeiling,
}

/// Refresh until `stop` resolves or the run ceiling is reached, then release every lease.
pub async fn run_until<B, S>(source: Arc<CredentialSource<B>>, stop: S) -> Ended<S::Output>
where
    B: LeaseBroker + Sync,
    S: Future,
{
    // A stop drops the refresh future at its current await, so the release does not wait out a
    // hung broker. A superseding or fresh mint (`mint_afresh`) cut off this way may leave its new
    // lease at the broker until its TTL (the same class as sandy#975); every lease the proxy holds
    // is still in the map and is released below. The release is outside the select, so the stop
    // cannot cut it off; a caller that aborts this future must call `release_all` again.
    let ended = tokio::select! {
        out = stop => Ended::Stopped(out),
        () = run_refresh(Arc::clone(&source)) => Ended::RunCeiling,
    };
    source.release_all().await;
    ended
}

/// Call [`CredentialSource::refresh`] every [`REFRESH_INTERVAL`], starting one interval from now.
/// Returns at the run ceiling (`credentials.max_run_secs`) without waiting for the next tick, and
/// leaves the release to the caller; otherwise runs until dropped.
pub async fn run_refresh<B>(source: Arc<CredentialSource<B>>)
where
    B: LeaseBroker + Sync,
{
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + REFRESH_INTERVAL, REFRESH_INTERVAL);
    // A refresh slower than the interval is not followed by a burst of catch-up refreshes.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        match source.ceiling_left() {
            Some(left) => tokio::select! {
                _ = ticks.tick() => {},
                () = tokio::time::sleep(left) => {},
            },
            None => {
                ticks.tick().await;
            }
        }
        if source.refresh().await == RefreshOutcome::RunCeiling {
            return;
        }
    }
}

#[cfg(test)]
mod fake_broker {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        time::{Duration, SystemTime},
    };

    use rstest::rstest;
    use sandy_broker_client::{BrokerError, DenyReason, Lease, LeaseRequest, Revalidation};
    use zeroize::Zeroizing;

    use super::*;

    /// A clock the test steps by hand; wall and monotonic time move together.
    struct FakeClock {
        now: Mutex<(SystemTime, Duration)>,
    }

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new((
                    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
                    Duration::ZERO,
                )),
            })
        }

        fn advance(&self, by: Duration) {
            let mut now = self.now.lock().expect("clock lock");
            now.0 += by;
            now.1 += by;
        }

        /// Step the wall clock only forward, as a host suspend looks to the monotonic clock.
        fn step_wall_forward(&self, by: Duration) {
            let mut now = self.now.lock().expect("clock lock");
            now.0 += by;
        }

        /// Step the wall clock only, as an NTP correction would.
        fn step_wall_back(&self, by: Duration) {
            let mut now = self.now.lock().expect("clock lock");
            now.0 -= by;
        }

        fn at(&self, from_now: Duration) -> SystemTime {
            self.wall() + from_now
        }
    }

    impl Clock for FakeClock {
        fn wall(&self) -> SystemTime {
            self.now.lock().expect("clock lock").0
        }

        fn mono(&self) -> Duration {
            self.now.lock().expect("clock lock").1
        }
    }

    type MintScript = Box<dyn Fn(&LeaseRequest, u32) -> Result<Lease, BrokerError> + Send + Sync>;

    /// An in-memory broker: scripted answers, recorded calls.
    struct FakeBroker {
        clock: Arc<FakeClock>,
        mint: MintScript,
        revalidations: Mutex<VecDeque<Result<Revalidation, BrokerError>>>,
        calls: Mutex<Vec<Call>>,
        /// Revalidations never answer, as a hung broker.
        hang: std::sync::atomic::AtomicBool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Mint { target: String, supersedes: Option<String> },
        Revalidate(String),
        Release(String),
    }

    impl FakeBroker {
        /// Mints `lease-N` with token `tok-N`, expiring `ttl` after the fake now.
        fn minting(clock: &Arc<FakeClock>, ttl: Duration) -> Arc<Self> {
            let c = Arc::clone(clock);
            Self::with_mint(
                clock,
                Box::new(move |_, n| {
                    Ok(Lease {
                        lease_id: format!("lease-{n}"),
                        token: Some(Zeroizing::new(format!("tok-{n}"))),
                        expires_at: c.at(ttl),
                        route: None,
                    })
                }),
            )
        }

        fn with_mint(clock: &Arc<FakeClock>, mint: MintScript) -> Arc<Self> {
            Arc::new(Self {
                clock: Arc::clone(clock),
                mint,
                revalidations: Mutex::new(VecDeque::new()),
                calls: Mutex::new(Vec::new()),
                hang: std::sync::atomic::AtomicBool::new(false),
            })
        }

        /// Queue revalidation answers; an empty queue answers active with the lease's own expiry
        /// unknown, so `far` after now.
        fn answer(&self, answer: Result<Revalidation, BrokerError>) {
            self.revalidations.lock().expect("lock").push_back(answer);
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("lock").clone()
        }

        fn count(&self, pick: impl Fn(&Call) -> bool) -> usize {
            self.calls().iter().filter(|c| pick(c)).count()
        }

        fn mints(&self) -> usize {
            self.count(|c| matches!(c, Call::Mint { .. }))
        }

        fn revalidates(&self) -> usize {
            self.count(|c| matches!(c, Call::Revalidate(_)))
        }

        fn releases(&self) -> Vec<String> {
            self.calls()
                .into_iter()
                .filter_map(|c| match c {
                    Call::Release(id) => Some(id),
                    _ => None,
                })
                .collect()
        }
    }

    impl LeaseBroker for FakeBroker {
        fn mint(&self, request: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
            let n = {
                let mut calls = self.calls.lock().expect("lock");
                calls.push(Call::Mint {
                    target: request.target.clone(),
                    supersedes: request.supersedes.clone(),
                });
                u32::try_from(calls.iter().filter(|c| matches!(c, Call::Mint { .. })).count()).unwrap_or(u32::MAX)
            };
            let result = (self.mint)(request, n);
            async move { result }
        }

        fn revalidate(&self, lease_id: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send {
            self.calls
                .lock()
                .expect("lock")
                .push(Call::Revalidate(lease_id.to_string()));
            let answer = self
                .revalidations
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or(Ok(Revalidation::Active {
                    expires_at: self.clock.at(Duration::from_secs(86_400)),
                }));
            let hang = self.hang.load(std::sync::atomic::Ordering::SeqCst);
            async move {
                if hang {
                    std::future::pending::<()>().await;
                }
                answer
            }
        }

        fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send {
            self.calls
                .lock()
                .expect("lock")
                .push(Call::Release(lease_id.to_string()));
            async { Ok(()) }
        }
    }

    fn route(prefix: &str, target: &str) -> CredentialRoute {
        CredentialRoute {
            prefix: prefix.to_string(),
            source: "kv".to_string(),
            target: target.to_string(),
            scope: CredentialScope::default(),
        }
    }

    fn config(routes: Vec<CredentialRoute>) -> CredentialsConfig {
        CredentialsConfig {
            broker_url: "https://broker.invalid".to_string(),
            ca_path: "/nonexistent/ca.pem".into(),
            client_cert_path: "/nonexistent/client.crt".into(),
            client_key_path: "/nonexistent/client.key".into(),
            run_id: "run-1".to_string(),
            profile: Some("dev".to_string()),
            routes,
            max_run_secs: None,
        }
    }

    fn one_route() -> CredentialsConfig {
        config(vec![route("/anthropic", "anthropic-key")])
    }

    fn token(source: &CredentialSource<Arc<FakeBroker>>, prefix: &str) -> Option<String> {
        source.credentials().token(prefix).map(|t| t.as_str().to_owned())
    }

    async fn fetched(
        broker: &Arc<FakeBroker>,
        clock: &Arc<FakeClock>,
        config: &CredentialsConfig,
    ) -> Result<CredentialSource<Arc<FakeBroker>>, CredentialError> {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::clone(clock) as _;
        CredentialSource::fetch(Arc::clone(broker), clock, config).await
    }

    #[tokio::test]
    async fn fetch_should_mint_one_lease_per_route_with_run_profile_and_capped_ttl() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let seen: Arc<Mutex<Vec<LeaseRequest>>> = Arc::default();
        let (c, s) = (Arc::clone(&clock), Arc::clone(&seen));
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |req, n| {
                s.lock().expect("lock").push(req.clone());
                Ok(Lease {
                    lease_id: format!("lease-{n}"),
                    token: Some(Zeroizing::new(format!("tok-{n}"))),
                    expires_at: c.at(LEASE_TTL),
                    route: None,
                })
            }),
        );
        let source = fetched(
            &broker,
            &clock,
            &config(vec![
                route("/anthropic", "anthropic-key"),
                route("/openai/", "openai-key"),
            ]),
        )
        .await?;

        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-1"));
        assert_eq!(token(&source, "/openai").as_deref(), Some("tok-2"));
        let seen = seen.lock().expect("lock").clone();
        assert_eq!(seen.len(), 2);
        for req in &seen {
            assert_eq!(req.run_id.as_deref(), Some("run-1"));
            assert_eq!(req.profile.as_deref(), Some("dev"));
            assert_eq!(req.ttl_secs, Some(LEASE_TTL.as_secs()));
            assert_eq!(req.supersedes, None);
        }
        Ok(())
    }

    #[rstest]
    #[case::refused(BrokerError::Status { status: 403 })]
    #[case::down(BrokerError::Transport("connection refused".into()))]
    #[case::malformed(BrokerError::Malformed("lease body is not the expected JSON"))]
    #[tokio::test]
    async fn fetch_should_fail_and_release_earlier_leases_when_a_later_mint_fails(
        #[case] failure: BrokerError,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let failure = Mutex::new(Some(failure));
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, n| match n {
                1 => Ok(Lease {
                    lease_id: "lease-1".into(),
                    token: Some(Zeroizing::new("tok-1".into())),
                    expires_at: c.at(LEASE_TTL),
                    route: None,
                }),
                _ => Err(failure
                    .lock()
                    .expect("lock")
                    .take()
                    .unwrap_or(BrokerError::Status { status: 500 })),
            }),
        );
        let result = fetched(
            &broker,
            &clock,
            &config(vec![route("/anthropic", "a"), route("/openai", "b")]),
        )
        .await;

        match result {
            Err(CredentialError::Mint { prefix, .. }) => assert_eq!(prefix, "/openai"),
            other => panic!("expected a mint error, got {other:?}"),
        }
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    /// #1014: a broker refusal at start names the status and the broker target it refused, so the run's failure says
    /// which grant the runner lacks.
    #[tokio::test]
    async fn fetch_should_name_status_and_broker_target_when_broker_refuses_a_mint() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::with_mint(&clock, Box::new(|_, _| Err(BrokerError::Status { status: 403 })));
        let Err(err) = fetched(&broker, &clock, &config(vec![route("/openrouter", "openrouter.ai")])).await else {
            anyhow::bail!("a refused mint must fail the fetch");
        };
        let text = err.to_string();
        assert!(text.contains("403"), "{text}");
        assert!(text.contains("/openrouter"), "{text}");
        assert!(text.contains("openrouter.ai"), "{text}");
        Ok(())
    }

    #[rstest]
    #[case::empty_token("", 3600)]
    #[case::newline_in_token("tok\r\nx-injected: 1", 3600)]
    #[case::space_in_token("tok en", 3600)]
    #[case::already_expired("tok-1", 0)]
    #[tokio::test]
    async fn fetch_should_refuse_and_release_an_unusable_lease(
        #[case] tok: &'static str,
        #[case] ttl_secs: u64,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, _| {
                Ok(Lease {
                    lease_id: "lease-1".into(),
                    token: Some(Zeroizing::new(tok.into())),
                    expires_at: c.at(Duration::from_secs(ttl_secs)),
                    route: None,
                })
            }),
        );
        let result = fetched(&broker, &clock, &one_route()).await;
        assert!(
            matches!(result, Err(CredentialError::UnusableLease { .. })),
            "{result:?}"
        );
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    #[rstest]
    #[case::empty("")]
    #[case::dot_dot("..")]
    #[case::control("lease\n1")]
    #[tokio::test]
    async fn fetch_should_refuse_a_lease_id_the_client_cannot_revalidate(
        #[case] id: &'static str,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, _| {
                Ok(Lease {
                    lease_id: id.into(),
                    token: Some(Zeroizing::new("tok-1".into())),
                    expires_at: c.at(LEASE_TTL),
                    route: None,
                })
            }),
        );
        let result = fetched(&broker, &clock, &one_route()).await;
        assert!(
            matches!(result, Err(CredentialError::UnusableLease { .. })),
            "{result:?}"
        );
        Ok(())
    }

    #[rstest]
    #[case::no_routes(config(vec![]))]
    #[case::relative_prefix(config(vec![route("anthropic", "a")]))]
    #[case::duplicate_prefix(config(vec![route("/a", "x"), route("/a/", "y")]))]
    #[case::empty_target(config(vec![route("/a", "")]))]
    #[tokio::test]
    async fn fetch_should_refuse_a_bad_envelope_before_any_mint(#[case] bad: CredentialsConfig) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let result = fetched(&broker, &clock, &bad).await;
        assert!(matches!(result, Err(CredentialError::Config(_))), "{result:?}");
        assert_eq!(broker.mints(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn refresh_should_revalidate_once_per_step_and_mint_nothing_until_under_600s_left() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &one_route()).await?;
        let lease_end = clock.at(LEASE_TTL);

        // t = 300 .. 3000: remaining 3300 .. 600, never under 600.
        for step in 1..=10_usize {
            clock.advance(REFRESH_INTERVAL);
            broker.answer(Ok(Revalidation::Active { expires_at: lease_end }));
            source.refresh().await;
            assert_eq!(broker.revalidates(), step, "one revalidate per step");
            assert_eq!(broker.mints(), 1, "no mint at step {step}");
            assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-1"));
        }

        // t = 3300: 300 s left, under 600: one superseding mint.
        clock.advance(REFRESH_INTERVAL);
        broker.answer(Ok(Revalidation::Active { expires_at: lease_end }));
        source.refresh().await;
        assert_eq!(broker.revalidates(), 11);
        assert_eq!(broker.mints(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn refresh_should_supersede_a_lease_with_500s_left_and_serve_the_new_token() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(500));
        let source = fetched(&broker, &clock, &one_route()).await?;
        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-1"));

        broker.answer(Ok(Revalidation::Active {
            expires_at: clock.at(Duration::from_secs(500)),
        }));
        source.refresh().await;

        assert_eq!(
            broker.calls(),
            vec![
                Call::Mint {
                    target: "anthropic-key".into(),
                    supersedes: None
                },
                Call::Revalidate("lease-1".into()),
                Call::Mint {
                    target: "anthropic-key".into(),
                    supersedes: Some("lease-1".into())
                },
            ],
            "the broker releases the superseded lease; the proxy must not DELETE it"
        );
        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-2"));

        // The next refresh revalidates the new lease, not the superseded one.
        clock.advance(REFRESH_INTERVAL);
        source.refresh().await;
        assert_eq!(broker.calls().get(3), Some(&Call::Revalidate("lease-2".into())));
        Ok(())
    }

    #[rstest]
    #[case::runner_locked(Revalidation::Denied(DenyReason::RunnerLocked))]
    #[case::policy_denied(Revalidation::Denied(DenyReason::PolicyDenied))]
    #[case::unspecified(Revalidation::Denied(DenyReason::Unspecified))]
    #[tokio::test]
    async fn refresh_should_drop_the_credential_for_good_when_the_broker_refuses(
        #[case] refusal: Revalidation,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(REFRESH_INTERVAL);
        broker.answer(Ok(refusal));
        source.refresh().await;

        assert_eq!(token(&source, "/anthropic"), None);
        assert_eq!(broker.releases(), vec!["lease-1".to_string()], "released best effort");
        // A refused route is not revalidated or re-minted again, ever.
        for _ in 0..6 {
            clock.advance(REFRESH_INTERVAL);
            source.refresh().await;
        }
        assert_eq!(broker.revalidates(), 1);
        assert_eq!(broker.mints(), 1);
        Ok(())
    }

    #[rstest]
    #[case::not_found(Revalidation::NotFound)]
    #[case::gone(Revalidation::Gone)]
    #[tokio::test]
    async fn a_lease_the_broker_no_longer_has_should_drop_at_once_and_mint_afresh(
        #[case] answer: Revalidation,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(REFRESH_INTERVAL);
        broker.answer(Ok(answer));
        source.refresh().await;

        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-2"),
            "recovered in the same tick"
        );
        assert_eq!(broker.releases(), vec!["lease-1".to_string()], "released best effort");
        assert_eq!(broker.mints(), 2, "exactly one fresh mint");
        assert_eq!(
            broker.calls().last(),
            Some(&Call::Mint {
                target: "anthropic-key".into(),
                supersedes: None
            })
        );
        Ok(())
    }

    /// The broker committed a superseding mint but the reply was lost (transport error): it
    /// released the old lease, which the next revalidation reports gone. The route recovers.
    #[rstest]
    #[case::gone(Revalidation::Gone)]
    #[case::not_found(Revalidation::NotFound)]
    #[tokio::test]
    async fn a_lost_superseding_mint_reply_should_recover_on_the_next_tick(
        #[case] answer: Revalidation,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = scripted(&clock, Duration::from_secs(500), |n| {
            (n == 2).then(|| BrokerError::Transport("deadline".into()))
        });
        let source = fetched(&broker, &clock, &one_route()).await?;

        source.refresh().await;
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "kept on a transport error"
        );

        clock.advance(REFRESH_INTERVAL);
        broker.answer(Ok(answer));
        source.refresh().await;
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-3"),
            "recovered within one tick"
        );
        let fresh = broker.count(|c| matches!(c, Call::Mint { supersedes: None, .. }));
        assert_eq!(fresh, 2, "the fetch plus exactly one fresh mint");
        Ok(())
    }

    #[tokio::test]
    async fn release_all_should_still_delete_when_the_lease_map_is_poisoned() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &one_route()).await?;
        let set = source.credentials();
        let poisoner = std::thread::spawn(move || {
            let _held = set.held.write();
            panic!("poison the lease map");
        });
        assert!(poisoner.join().is_err(), "the lock is poisoned");

        assert_eq!(token(&source, "/anthropic"), None, "a poisoned map serves nothing");
        source.release_all().await;
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    #[rstest]
    #[case::status_500(BrokerError::Status { status: 500 })]
    #[case::transport(BrokerError::Transport("deadline".into()))]
    #[case::malformed(BrokerError::Malformed("revalidate state is not active"))]
    #[tokio::test]
    async fn refresh_should_keep_the_credential_until_its_own_expiry_when_the_broker_errors(
        #[case] failure: BrokerError,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(1000));
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(REFRESH_INTERVAL);
        broker.answer(Err(failure));
        source.refresh().await;
        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-1"), "kept on error");

        clock.advance(Duration::from_secs(699));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before expiry"
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None, "dropped at its own expiry");
        Ok(())
    }

    #[tokio::test]
    async fn token_should_expire_on_the_request_path_when_no_refresh_runs() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(900));
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(Duration::from_secs(899));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before expiry"
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn revalidation_should_never_extend_a_lease_past_its_first_expiry() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(1200));
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(REFRESH_INTERVAL);
        broker.answer(Ok(Revalidation::Active {
            expires_at: clock.at(Duration::from_secs(86_400)),
        }));
        // 900 s left after the refresh: no re-mint, so only the first expiry can end it.
        source.refresh().await;
        assert_eq!(broker.mints(), 1);
        clock.advance(Duration::from_secs(899));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before expiry"
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_wall_clock_step_back_should_not_extend_a_credential() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(900));
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.step_wall_back(Duration::from_secs(3600));
        clock.advance(Duration::from_secs(899));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before expiry"
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_host_suspend_should_not_extend_a_credential() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(900));
        let source = fetched(&broker, &clock, &one_route()).await?;

        // Suspended: wall time moves on, the monotonic clock does not.
        clock.step_wall_forward(Duration::from_secs(899));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before expiry"
        );
        clock.step_wall_forward(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn an_expiry_beyond_the_requested_ttl_should_be_capped() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(10 * 86_400));
        let source = fetched(&broker, &clock, &one_route()).await?;

        clock.advance(LEASE_TTL - Duration::from_secs(1));
        assert_eq!(
            token(&source, "/anthropic").as_deref(),
            Some("tok-1"),
            "1 s before the cap"
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[rstest]
    #[case::refused(BrokerError::Status { status: 403 }, false)]
    #[case::gone(BrokerError::Status { status: 410 }, false)]
    #[case::malformed(BrokerError::Malformed("lease body is not the expected JSON"), false)]
    #[case::broker_error(BrokerError::Status { status: 502 }, true)]
    #[case::transport(BrokerError::Transport("reset".into()), true)]
    #[tokio::test]
    async fn a_failed_superseding_mint_should_drop_on_refusal_and_keep_on_error(
        #[case] failure: BrokerError,
        #[case] kept: bool,
    ) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let failure = Mutex::new(Some(failure));
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, n| match n {
                1 => Ok(Lease {
                    lease_id: "lease-1".into(),
                    token: Some(Zeroizing::new("tok-1".into())),
                    expires_at: c.at(Duration::from_secs(500)),
                    route: None,
                }),
                _ => Err(failure
                    .lock()
                    .expect("lock")
                    .take()
                    .unwrap_or(BrokerError::Status { status: 500 })),
            }),
        );
        let source = fetched(&broker, &clock, &one_route()).await?;

        source.refresh().await;
        assert_eq!(
            broker.count(|c| matches!(
                c,
                Call::Mint {
                    supersedes: Some(_),
                    ..
                }
            )),
            1,
            "one superseding attempt"
        );
        assert_eq!(token(&source, "/anthropic").is_some(), kept);
        // Kept or not, it never outlives its own expiry.
        clock.advance(Duration::from_secs(500));
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn release_all_should_delete_every_held_lease_then_hold_and_mint_nothing() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &config(vec![route("/a", "x"), route("/b", "y")])).await?;

        source.release_all().await;

        let mut released = broker.releases();
        released.sort();
        assert_eq!(released, vec!["lease-1".to_string(), "lease-2".to_string()]);
        assert_eq!(token(&source, "/a"), None);
        assert_eq!(token(&source, "/b"), None);

        let calls = broker.calls().len();
        clock.advance(LEASE_TTL - Duration::from_secs(100));
        source.refresh().await;
        source.release_all().await;
        assert_eq!(broker.calls().len(), calls, "no call after release, no double release");
        Ok(())
    }

    #[tokio::test]
    async fn release_all_should_not_release_a_lease_the_broker_already_superseded() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, Duration::from_secs(500));
        let source = fetched(&broker, &clock, &one_route()).await?;
        source.refresh().await;

        source.release_all().await;
        assert_eq!(broker.releases(), vec!["lease-2".to_string()]);
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_superseding_mint_should_release_the_old_lease() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, n| match n {
                1 => Ok(Lease {
                    lease_id: "lease-1".into(),
                    token: Some(Zeroizing::new("tok-1".into())),
                    expires_at: c.at(Duration::from_secs(500)),
                    route: None,
                }),
                _ => Err(BrokerError::Status { status: 403 }),
            }),
        );
        let source = fetched(&broker, &clock, &one_route()).await?;

        source.refresh().await;
        source.release_all().await;
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    #[tokio::test]
    async fn an_expired_route_should_be_minted_again_once_the_broker_recovers() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let c = Arc::clone(&clock);
        let broker = FakeBroker::with_mint(
            &clock,
            Box::new(move |_, n| match n {
                2 => Err(BrokerError::Status { status: 500 }),
                _ => Ok(Lease {
                    lease_id: format!("lease-{n}"),
                    token: Some(Zeroizing::new(format!("tok-{n}"))),
                    expires_at: c.at(Duration::from_secs(900)),
                    route: None,
                }),
            }),
        );
        let source = fetched(&broker, &clock, &one_route()).await?;

        // The broker is down: revalidations fail, and so does the re-mint at 300 s left.
        for _ in 0..2 {
            clock.advance(REFRESH_INTERVAL);
            broker.answer(Err(BrokerError::Status { status: 500 }));
            source.refresh().await;
        }
        assert_eq!(broker.mints(), 2);
        clock.advance(REFRESH_INTERVAL);
        assert_eq!(token(&source, "/anthropic"), None, "expired");

        // Healthy again: the next tick mints a fresh lease (no supersedes: the old one ended).
        source.refresh().await;
        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-3"));
        assert_eq!(
            broker.calls().last(),
            Some(&Call::Mint {
                target: "anthropic-key".into(),
                supersedes: None
            })
        );
        Ok(())
    }

    /// A broker that mints `lease-N`/`tok-N`, failing mint `n` with the error `fail(n)` returns.
    fn scripted(
        clock: &Arc<FakeClock>,
        ttl: Duration,
        fail: impl Fn(u32) -> Option<BrokerError> + Send + Sync + 'static,
    ) -> Arc<FakeBroker> {
        let c = Arc::clone(clock);
        FakeBroker::with_mint(
            clock,
            Box::new(move |_, n| match fail(n) {
                Some(err) => Err(err),
                None => Ok(Lease {
                    lease_id: format!("lease-{n}"),
                    token: Some(Zeroizing::new(format!("tok-{n}"))),
                    expires_at: c.at(ttl),
                    route: None,
                }),
            }),
        )
    }

    #[tokio::test]
    async fn without_max_run_secs_a_run_should_hold_credentials_for_48h() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = fetched(&broker, &clock, &one_route()).await?;

        for _ in 0..(48 * 3600 / REFRESH_INTERVAL.as_secs()) {
            clock.advance(REFRESH_INTERVAL);
            assert_eq!(source.refresh().await, RefreshOutcome::Continue);
            assert!(
                token(&source, "/anthropic").is_some(),
                "no ceiling without max_run_secs"
            );
        }
        assert!(broker.releases().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn max_run_secs_should_end_every_credential_and_release_it() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let mut cfg = one_route();
        cfg.max_run_secs = Some(7200);
        let source = fetched(&broker, &clock, &cfg).await?;

        for _ in 0..(7200 / REFRESH_INTERVAL.as_secs() - 1) {
            clock.advance(REFRESH_INTERVAL);
            assert_eq!(source.refresh().await, RefreshOutcome::Continue);
        }
        assert!(token(&source, "/anthropic").is_some(), "healthy until the ceiling");

        clock.advance(REFRESH_INTERVAL);
        assert_eq!(token(&source, "/anthropic"), None, "no credential past the ceiling");
        let calls = broker.calls().len();
        assert_eq!(source.refresh().await, RefreshOutcome::RunCeiling);
        assert_eq!(
            broker.calls().len(),
            calls,
            "the ceiling makes no broker call in refresh"
        );
        source.release_all().await;
        assert_eq!(broker.releases().len(), 1, "the live lease is released");
        let calls = broker.calls().len();
        assert_eq!(source.refresh().await, RefreshOutcome::RunCeiling);
        assert_eq!(broker.calls().len(), calls, "nothing minted after the ceiling");
        Ok(())
    }

    #[rstest]
    #[case::zero(Some(0))]
    #[tokio::test]
    async fn fetch_should_refuse_a_zero_max_run_secs(#[case] max: Option<u64>) -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let mut cfg = one_route();
        cfg.max_run_secs = max;
        let result = fetched(&broker, &clock, &cfg).await;
        assert!(matches!(result, Err(CredentialError::Config(_))), "{result:?}");
        assert_eq!(broker.mints(), 0);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn run_until_should_return_at_the_ceiling_without_waiting_for_a_tick() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let mut cfg = one_route();
        cfg.max_run_secs = Some(30);
        let source = Arc::new(fetched(&broker, &clock, &cfg).await?);
        clock.advance(Duration::from_secs(30));
        let task = tokio::spawn(run_until(Arc::clone(&source), std::future::pending::<()>()));

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(task.is_finished(), "the ceiling, not the next 300 s tick, ends the run");
        assert_eq!(task.await?, Ended::RunCeiling);
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_should_preempt_a_hanging_refresh_and_release_at_once() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = Arc::new(fetched(&broker, &clock, &one_route()).await?);
        broker.hang.store(true, std::sync::atomic::Ordering::SeqCst);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&source), stop_rx));

        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        assert_eq!(broker.revalidates(), 1, "a refresh is hanging on the broker");
        let _ = stop_tx.send(());
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(task.is_finished(), "the stop does not wait for the hanging refresh");
        assert!(matches!(task.await?, Ended::Stopped(_)));
        assert_eq!(broker.releases(), vec!["lease-1".to_string()]);
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_supersede_should_never_mint_again() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = scripted(&clock, Duration::from_secs(500), |n| {
            (n >= 2).then_some(BrokerError::Status { status: 403 })
        });
        let source = fetched(&broker, &clock, &one_route()).await?;

        source.refresh().await;
        assert_eq!(broker.mints(), 2);
        for _ in 0..6 {
            clock.advance(REFRESH_INTERVAL);
            source.refresh().await;
        }
        assert_eq!(broker.mints(), 2, "a refusal is final");
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_plain_mint_should_never_mint_again() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        // Mint 2 (supersede at 300 s left) fails with a broker error; mint 3 (afresh) is refused.
        let broker = scripted(&clock, Duration::from_secs(900), |n| match n {
            1 => None,
            2 => Some(BrokerError::Status { status: 500 }),
            _ => Some(BrokerError::Status { status: 403 }),
        });
        let source = fetched(&broker, &clock, &one_route()).await?;

        for _ in 0..3 {
            clock.advance(REFRESH_INTERVAL);
            source.refresh().await;
        }
        assert_eq!(broker.mints(), 3, "the afresh mint ran and was refused");
        for _ in 0..6 {
            clock.advance(REFRESH_INTERVAL);
            source.refresh().await;
        }
        assert_eq!(broker.mints(), 3, "a refusal is final");
        assert_eq!(token(&source, "/anthropic"), None);
        Ok(())
    }

    #[tokio::test]
    async fn an_expired_lease_should_be_released_before_the_fresh_mint() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        // The broker grants 7200 s, the proxy caps at 3600 s; the supersede at 3300 s fails.
        let broker = scripted(&clock, Duration::from_secs(7200), |n| {
            (n == 2).then_some(BrokerError::Status { status: 500 })
        });
        let source = fetched(&broker, &clock, &one_route()).await?;

        for _ in 0..12 {
            clock.advance(REFRESH_INTERVAL);
            source.refresh().await;
        }
        let calls = broker.calls();
        let released = calls
            .iter()
            .position(|c| *c == Call::Release("lease-1".into()))
            .ok_or_else(|| anyhow::anyhow!("no DELETE for the expired lease: {calls:?}"))?;
        let afresh = calls
            .iter()
            .rposition(|c| matches!(c, Call::Mint { supersedes: None, .. }))
            .ok_or_else(|| anyhow::anyhow!("no fresh mint: {calls:?}"))?;
        assert!(released < afresh, "DELETE before the fresh mint: {calls:?}");
        assert_eq!(token(&source, "/anthropic").as_deref(), Some("tok-3"));
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_supersede_reply_should_send_no_delete() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = scripted(&clock, Duration::from_secs(500), |n| {
            (n == 2).then_some(BrokerError::Malformed("lease body is not the expected JSON"))
        });
        let source = fetched(&broker, &clock, &one_route()).await?;

        source.refresh().await;
        assert!(
            broker.releases().is_empty(),
            "the broker already released the old lease"
        );
        assert_eq!(broker.mints(), 2, "one mint per route per tick: the plain mint waits");
        clock.advance(REFRESH_INTERVAL);
        source.refresh().await;
        assert!(broker.releases().is_empty());
        assert_eq!(broker.mints(), 3, "the plain mint runs on the next tick");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn run_refresh_should_tick_once_per_300s_and_not_at_start() -> anyhow::Result<()> {
        let clock = FakeClock::new();
        let broker = FakeBroker::minting(&clock, LEASE_TTL);
        let source = Arc::new(fetched(&broker, &clock, &one_route()).await?);
        let task = tokio::spawn(run_refresh(Arc::clone(&source)));

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(broker.revalidates(), 0, "no revalidate at start");
        tokio::time::sleep(REFRESH_INTERVAL).await;
        assert_eq!(broker.revalidates(), 1);
        tokio::time::sleep(REFRESH_INTERVAL * 2).await;
        assert_eq!(broker.revalidates(), 3);
        task.abort();
        Ok(())
    }
}

/// Cancel safety under preemption (review round 3, repros S1 to S8): a stop or an abort may drop
/// a refresh or a release at any await, and no lease may be lost to it.
#[cfg(test)]
mod cancel_safety {
    use std::{
        collections::VecDeque,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
        },
        time::{Duration, SystemTime},
    };

    use sandy_broker_client::{BrokerError, DenyReason, Lease, LeaseRequest, Revalidation};
    use zeroize::Zeroizing;

    use super::*;

    struct StepClock {
        now: Mutex<(SystemTime, Duration)>,
    }

    impl StepClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new((
                    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
                    Duration::ZERO,
                )),
            })
        }

        fn advance(&self, by: Duration) {
            let mut now = self.now.lock().expect("clock lock");
            now.0 += by;
            now.1 += by;
        }
    }

    impl Clock for StepClock {
        fn wall(&self) -> SystemTime {
            self.now.lock().expect("clock lock").0
        }

        fn mono(&self) -> Duration {
            self.now.lock().expect("clock lock").1
        }
    }

    /// A broker whose calls can hang; a release counts only once it completes.
    struct SlowBroker {
        clock: Arc<StepClock>,
        ttl: Duration,
        n: AtomicU32,
        empty_token_on: Mutex<Vec<u32>>,
        answers: Mutex<VecDeque<Revalidation>>,
        hang_release: Arc<AtomicBool>,
        released_done: Arc<Mutex<Vec<String>>>,
        hang_ids: Arc<Mutex<Vec<String>>>,
        mint_err_on: Mutex<Vec<(u32, u16)>>,
    }

    impl SlowBroker {
        fn new(clock: &Arc<StepClock>, ttl: Duration) -> Arc<Self> {
            Arc::new(Self {
                clock: Arc::clone(clock),
                ttl,
                n: AtomicU32::new(0),
                empty_token_on: Mutex::new(Vec::new()),
                answers: Mutex::new(VecDeque::new()),
                hang_release: Arc::new(AtomicBool::new(false)),
                released_done: Arc::new(Mutex::new(Vec::new())),
                hang_ids: Arc::new(Mutex::new(Vec::new())),
                mint_err_on: Mutex::new(Vec::new()),
            })
        }

        /// Leases whose `DELETE` completed, sorted.
        fn done(&self) -> Vec<String> {
            let mut done = self.released_done.lock().expect("lock").clone();
            done.sort();
            done
        }
    }

    async fn wait_while(flag: Arc<AtomicBool>) {
        while flag.load(SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    impl LeaseBroker for SlowBroker {
        fn mint(&self, _: &LeaseRequest) -> impl Future<Output = Result<Lease, BrokerError>> + Send {
            let n = self.n.fetch_add(1, SeqCst) + 1;
            let token = if self.empty_token_on.lock().expect("lock").contains(&n) {
                String::new()
            } else {
                format!("tok-{n}")
            };
            let lease = Lease {
                lease_id: format!("lease-{n}"),
                token: Some(Zeroizing::new(token)),
                expires_at: self.clock.wall() + self.ttl,
                route: None,
            };
            let err = self
                .mint_err_on
                .lock()
                .expect("lock")
                .iter()
                .find(|(k, _)| *k == n)
                .map(|(_, status)| *status);
            async move {
                match err {
                    Some(status) => Err(BrokerError::Status { status }),
                    None => Ok(lease),
                }
            }
        }

        fn revalidate(&self, _: &str) -> impl Future<Output = Result<Revalidation, BrokerError>> + Send {
            let answer = self
                .answers
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or(Revalidation::Active {
                    expires_at: self.clock.wall() + Duration::from_secs(86_400),
                });
            async move { Ok(answer) }
        }

        fn release(&self, lease_id: &str) -> impl Future<Output = Result<(), BrokerError>> + Send {
            let id = lease_id.to_string();
            let hang = Arc::clone(&self.hang_release);
            let done = Arc::clone(&self.released_done);
            let ids = Arc::clone(&self.hang_ids);
            async move {
                wait_while(hang).await;
                while ids.lock().expect("lock").contains(&id) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                done.lock().expect("lock").push(id);
                Ok(())
            }
        }
    }

    fn config(prefixes: &[&str], max_run_secs: Option<u64>) -> CredentialsConfig {
        CredentialsConfig {
            broker_url: "https://broker.invalid".into(),
            ca_path: "/nonexistent".into(),
            client_cert_path: "/nonexistent".into(),
            client_key_path: "/nonexistent".into(),
            run_id: "run-1".into(),
            profile: None,
            routes: prefixes
                .iter()
                .map(|p| CredentialRoute {
                    prefix: (*p).into(),
                    source: "kv".into(),
                    target: format!("t{p}"),
                    scope: CredentialScope::default(),
                })
                .collect(),
            max_run_secs,
        }
    }

    async fn source(
        broker: &Arc<SlowBroker>,
        clock: &Arc<StepClock>,
        config: &CredentialsConfig,
    ) -> anyhow::Result<Arc<CredentialSource<Arc<SlowBroker>>>> {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::clone(clock) as _;
        Ok(Arc::new(
            CredentialSource::fetch(Arc::clone(broker), clock, config).await?,
        ))
    }

    /// S1: the ceiling starts the release on a slow broker, then a stop arrives.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_the_ceiling_release_should_still_release_every_lease() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let s = source(&broker, &clock, &config(&["/a", "/b", "/c"], Some(30))).await?;
        clock.advance(Duration::from_secs(30));
        broker.hang_release.store(true, SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&s), rx));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(1)).await;
        broker.hang_release.store(false, SeqCst);
        let ended = task.await?;
        s.release_all().await;

        assert_eq!(ended, Ended::RunCeiling, "the ceiling, not a clean stop, ended the run");
        assert_eq!(
            broker.done(),
            vec!["lease-1", "lease-2", "lease-3"],
            "every lease released"
        );
        Ok(())
    }

    /// S2: the task running `release_all` is aborted mid-release, then released again.
    #[tokio::test(start_paused = true)]
    async fn an_aborted_release_should_leave_the_rest_for_the_next_release() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let s = source(&broker, &clock, &config(&["/a", "/b"], None)).await?;
        broker.hang_release.store(true, SeqCst);
        let s2 = Arc::clone(&s);
        let task = tokio::spawn(async move { s2.release_all().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        task.abort();
        let _ = task.await;
        assert_eq!(
            s.credentials().token("/a"),
            None,
            "tokens are unusable once the release starts"
        );
        broker.hang_release.store(false, SeqCst);
        s.release_all().await;

        assert_eq!(broker.done(), vec!["lease-1", "lease-2"]);
        Ok(())
    }

    /// S3: a refused lease's `DELETE` is cut off by a stop.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_refusal_release_should_not_lose_the_lease() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        broker
            .answers
            .lock()
            .expect("lock")
            .push_back(Revalidation::Denied(DenyReason::PolicyDenied));
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        broker.hang_release.store(true, SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&s), rx));
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        assert_eq!(s.credentials().token("/a"), None, "refused: unusable at once");
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(1)).await;
        broker.hang_release.store(false, SeqCst);
        task.await?;

        assert_eq!(broker.done(), vec!["lease-1"]);
        Ok(())
    }

    /// S4: an expired lease's `DELETE` is cut off by a stop.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_an_expiry_release_should_not_lose_the_lease() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        clock.advance(LEASE_TTL + Duration::from_secs(1));
        broker.hang_release.store(true, SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&s), rx));
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(1)).await;
        broker.hang_release.store(false, SeqCst);
        task.await?;

        assert_eq!(broker.done(), vec!["lease-1"]);
        Ok(())
    }

    /// S5b: a fresh mint returns an unusable lease and its `DELETE` is cut off by a stop.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_an_unusable_fresh_lease_release_should_not_lose_it() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        broker.empty_token_on.lock().expect("lock").push(2);
        broker.hang_ids.lock().expect("lock").push("lease-2".into());
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        clock.advance(LEASE_TTL + Duration::from_secs(1));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&s), rx));
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        assert_eq!(s.credentials().token("/a"), None, "an unusable lease is never served");
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(1)).await;
        broker.hang_ids.lock().expect("lock").clear();
        task.await?;

        assert_eq!(broker.done(), vec!["lease-1", "lease-2"]);
        Ok(())
    }

    /// S6: the broker says the lease ended while the proxy's own deadline is later; the token must
    /// not be served while its `DELETE` is in flight.
    #[tokio::test(start_paused = true)]
    async fn a_lease_the_broker_says_ended_should_not_be_served_during_its_release() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        broker.answers.lock().expect("lock").push_back(Revalidation::Active {
            expires_at: clock.wall() - Duration::from_secs(1),
        });
        broker.hang_release.store(true, SeqCst);
        let s2 = Arc::clone(&s);
        let task = tokio::spawn(async move { s2.refresh().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let served = s.credentials().token("/a").map(|t| t.as_str().to_owned());
        broker.hang_release.store(false, SeqCst);
        task.await?;

        assert_eq!(served, None, "token of a lease the broker says ended is still injected");
        assert_eq!(broker.done(), vec!["lease-1"]);
        Ok(())
    }

    /// Active with an expiry at or before now: the token is never served during the `DELETE`.
    #[rstest::rstest]
    #[case::at_now(Duration::ZERO)]
    #[case::before_now(Duration::from_secs(1))]
    #[tokio::test(start_paused = true)]
    async fn an_active_answer_ending_now_should_not_be_served_during_its_release(
        #[case] before: Duration,
    ) -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        broker.answers.lock().expect("lock").push_back(Revalidation::Active {
            expires_at: clock.wall() - before,
        });
        broker.hang_release.store(true, SeqCst);
        let s2 = Arc::clone(&s);
        let task = tokio::spawn(async move { s2.refresh().await });
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(s.credentials().token("/a"), None, "served during the DELETE");
        }
        broker.hang_release.store(false, SeqCst);
        task.await?;
        assert_eq!(broker.done(), vec!["lease-1"]);
        Ok(())
    }

    /// S7: a `max_run_secs` past any sane bound is a config error, never a panic.
    #[rstest::rstest]
    #[case::u64_max(u64::MAX)]
    #[case::i64_max(i64::MAX as u64)]
    #[case::two_pow_40(1_u64 << 40)]
    #[tokio::test]
    async fn a_huge_max_run_secs_should_be_a_config_error(#[case] secs: u64) -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, LEASE_TTL);
        let cfg = config(&["/a"], Some(secs));
        let joined = tokio::spawn(async move {
            let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock::new());
            CredentialSource::fetch(broker, clock, &cfg).await.map(|_| ())
        })
        .await;

        match joined {
            Ok(Err(CredentialError::Config(msg))) => assert!(msg.contains("max_run_secs"), "{msg}"),
            Ok(other) => panic!("expected a config error, got {other:?}"),
            Err(e) => panic!("fetch panicked: {e}"),
        }
        Ok(())
    }

    /// S8: a refused superseding mint's `DELETE` of the old lease is cut off by a stop.
    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_refused_supersede_release_should_not_lose_the_lease() -> anyhow::Result<()> {
        let clock = StepClock::new();
        let broker = SlowBroker::new(&clock, Duration::from_secs(500));
        broker.mint_err_on.lock().expect("lock").push((2, 403));
        broker.hang_ids.lock().expect("lock").push("lease-1".into());
        let s = source(&broker, &clock, &config(&["/a"], None)).await?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(run_until(Arc::clone(&s), rx));
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_secs(1)).await;
        let _ = tx.send(());
        tokio::time::sleep(Duration::from_millis(1)).await;
        broker.hang_ids.lock().expect("lock").clear();
        task.await?;

        assert_eq!(broker.done(), vec!["lease-1"]);
        Ok(())
    }
}
