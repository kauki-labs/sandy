//! The orchestrator side of the host-executor contract (#263, epic #205 M2):
//! authenticating `Register` against an allowlist of known executor hosts,
//! tracking connected host-executors and their declared capabilities, and
//! pushing `Dispatch` messages down a host's persistent connection.
//!
//! Host-client identity (`host_id`) is self-reported and used for bookkeeping
//! and placement only — it is NEVER the authorization boundary. Authorization
//! checks the TRANSPORT's own peer identity (the mesh IP `sandy_conn` reports
//! on accept) against [`ExecutorAllowlist`], the same "never trust a
//! self-reported value for authorization" discipline [`crate::link_auth`]
//! already applies to the agent-link stream. An unknown registrant gets
//! [`RegisterError::NotAllowed`], never [`sandy_executor_proto::Registered`],
//! and is logged by the caller — never silently dropped. A `host_id` already
//! claimed by a different allowlisted peer is refused the same way
//! ([`RegisterError::HostIdClaimedByAnotherPeer`]): an allowed peer is still
//! not allowed to impersonate someone else's self-reported identity.
//!
//! [`HostRegistry::send_dispatch`] enforces the isolation-class gate (#269):
//! a `Dispatch` whose `required_isolation_class` the target host never
//! declared is refused outright, never silently downgraded onto whatever the
//! host happens to run.
//!
//! What this does NOT do: accept network connections or drive the actual
//! connection loop. It makes no I/O calls itself — the caller (the eventual
//! mesh-accept loop) supplies the peer's IP and the parsed `Register` message,
//! and this module answers accept-or-refuse plus holds the registry state.
//! Kept this way so the authorization logic is fully unit-testable without a
//! real socket, matching [`crate::link_auth`]'s own shape.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use sandy_conn::Fingerprint;
use sandy_executor_proto::{AttachStateChanged, Cancel, Capabilities, Dispatch, IsolationClass, SandboxKind};
use tokio::sync::mpsc;

/// The mesh identities permitted to register as executor hosts: pinned
/// (peer IP, pinned-key [`Fingerprint`]) pairs (decision 20). Self-reported
/// `host_id`s are never checked against this — only the transport's own peer
/// IP AND the fingerprint its mutual-TLS certificate presented are. Checking
/// the pair, not fingerprint membership alone, matters: a listener's
/// `listen_tls` call already restricts which fingerprints may complete the
/// handshake at all, but this allowlist is the authorization boundary for
/// WHICH ip+fingerprint combination may register — a different allowlisted
/// host presenting its own genuine, pinned key from an unexpected IP is still
/// not the specific host an operator provisioned that pairing for.
#[derive(Debug, Default, Clone)]
pub struct ExecutorAllowlist(HashSet<(IpAddr, Fingerprint)>);

impl ExecutorAllowlist {
    /// An allowlist containing exactly `pairs`.
    #[must_use]
    pub fn new(pairs: impl IntoIterator<Item = (IpAddr, Fingerprint)>) -> Self {
        Self(pairs.into_iter().map(|(ip, fp)| (ip.to_canonical(), fp)).collect())
    }

    /// Whether `(peer_ip, fingerprint)` is a permitted executor host pairing.
    /// Canonicalizes `peer_ip` before comparing, for the same reason decision
    /// 6's peer check does: a dual-stack accept loop may report an IPv4 peer
    /// in its IPv4-mapped IPv6 form, which `IpAddr`'s `PartialEq` would
    /// otherwise treat as distinct from the plain IPv4 form an operator
    /// configured.
    #[must_use]
    pub fn permits(&self, peer_ip: IpAddr, fingerprint: Fingerprint) -> bool {
        self.0.contains(&(peer_ip.to_canonical(), fingerprint))
    }

    /// Whether this allowlist contains no entries at all. A caller binding a
    /// mesh listener should treat a configured-but-empty allowlist as a
    /// misconfiguration (#291) — a listener nobody can ever pass is not a
    /// deliberate "allow no one" policy, just an operator who forgot to set
    /// the allowlist alongside the listen address.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The set of every pinned fingerprint this allowlist names, with peer
    /// IPs dropped — what [`sandy_conn::listen_tls`]'s own `allowed` parameter
    /// needs: the TLS layer pins by certificate fingerprint alone (it has no
    /// IP to check yet at handshake time), so the IP side of each pair is
    /// re-checked separately, at `Register` time, by [`Self::permits`].
    #[must_use]
    pub fn fingerprints(&self) -> HashSet<Fingerprint> {
        self.0.iter().map(|(_ip, fp)| *fp).collect()
    }
}

/// Why a `Register` was refused. Carries no capability or job data — a
/// refusal must never leak more than "no" (mirrors [`crate::link_auth`]'s
/// `LinkAuthError` discipline).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The registrant's mesh identity is not on [`ExecutorAllowlist`].
    #[error("peer is not a permitted executor host")]
    NotAllowed,
    /// `host_id` is already registered from a different peer IP. A reconnect
    /// from the SAME peer replaces its own prior entry; a different
    /// allowlisted peer claiming someone else's `host_id` does not — `host_id`
    /// is self-reported (D5, #263), so without this check one allowed host
    /// could silently steal another's dispatch-eligible identity.
    #[error("host_id is already registered from a different peer")]
    HostIdClaimedByAnotherPeer,
}

/// Identifies one successful [`HostRegistry::register`] call. Its matching
/// [`HostRegistry::remove`] only evicts the entry that call created — never a
/// newer registration that has since replaced it under the same `host_id`,
/// which would otherwise happen when an old connection's teardown races a
/// fresh reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationId(u64);

/// What a Submit's path fields need from the host that runs it (#496, decision 21; #807).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathNeeds {
    /// No path field: any host qualifies.
    Anywhere,
    /// The paths must be readable on the host itself (`secrets`, a `credential`, or any path field with no transfer):
    /// the host must declare `shares_submitter_filesystem`.
    SharedFilesystem,
    /// Only `inputs` and `outputs`: the host declares `shares_submitter_filesystem` or `transfer`, because the data
    /// link carries the files (#482).
    SharedFilesystemOrTransfer,
}

/// Which path fields of a Submit carry a `root` (#618). The requirement on a host differs by field: `sandyd` opens
/// the rooted inputs and outputs of a `transfer` host itself, and the executor opens everything else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RootedPaths {
    /// An input or an output has a root.
    pub inputs_or_outputs: bool,
    /// A secret has a root.
    pub secrets: bool,
}

impl RootedPaths {
    /// Whether any path has a root.
    #[must_use]
    pub const fn any(self) -> bool {
        self.inputs_or_outputs || self.secrets
    }
}

/// Whether a host can take a Submit whose `rooted` paths the executor opens (#618): a rooted secret needs `path_root`
/// always, a rooted input or output needs it unless the host takes them over the data link (`transfer`).
fn honours_roots(capabilities: &Capabilities, rooted: RootedPaths) -> bool {
    let inputs_or_outputs = !rooted.inputs_or_outputs || capabilities.transfer || capabilities.path_root;
    let secrets = !rooted.secrets || capabilities.path_root;
    inputs_or_outputs && secrets
}

/// A registered host identified as a placement candidate (#298): its id,
/// peer IP (to bind a decision-6 remote link), and declared capabilities (to
/// decide `Dispatch.backend`), captured together so a placement decision
/// never needs a second registry lookup that could race a disconnect
/// between "picked" and "used."
///
/// `registration` identifies the exact connection picked, not just the
/// `host_id` — pass it to [`HostRegistry::send_dispatch_if_current`] so a
/// dispatch queued after the gap between picking and sending never reaches a
/// DIFFERENT connection that reclaimed the same self-reported `host_id` in
/// between (the original disconnects, a different allowlisted peer registers
/// under the same `host_id` before the send).
#[derive(Debug, Clone, PartialEq)]
pub struct PlacementCandidate {
    /// The host's self-reported id — bookkeeping only, never an auth
    /// boundary (see this module's own doc).
    pub host_id: String,
    /// Identifies the exact connection this candidate was picked from.
    pub registration: RegistrationId,
    /// The host's mesh peer IP, as the transport reported it at `Register`.
    pub peer_ip: IpAddr,
    /// The host's declared capabilities.
    pub capabilities: Capabilities,
}

/// The outcome of a successful [`HostRegistry::register`].
#[derive(Debug)]
pub struct Registration {
    /// Receiving half of this registration's dispatch channel — the
    /// connection task reads it to learn about `Dispatch`es placed on it.
    pub dispatch_rx: mpsc::Receiver<Dispatch>,
    /// Receiving half of this registration's attach-state channel (#340) —
    /// a SEPARATE queue from `dispatch_rx`, never multiplexed onto it: a
    /// `Dispatch` and an `AttachStateChanged` are sent down the same wire
    /// connection but queued independently here, so a full dispatch queue
    /// can never starve an attach-state notification (or vice versa).
    pub attach_state_rx: mpsc::Receiver<AttachStateChanged>,
    /// Receiving half of this registration's cancel channel (#477) — a
    /// client-facing Cancel RPC reaching a job already placed on this host.
    /// A separate queue from `dispatch_rx`/`attach_state_rx` for the same
    /// reason as `attach_state_rx`: a full dispatch queue must never starve
    /// a cancel, or vice versa.
    pub cancel_rx: mpsc::Receiver<Cancel>,
    /// Identifies this exact registration; pass it to the matching
    /// [`HostRegistry::remove`] and to [`HostRegistry::send_dispatch_if_current`].
    pub registration: RegistrationId,
    /// The `host_id` this registration was made under — carried here so a
    /// caller holding only a `Registration` (e.g. `host_conn`'s
    /// `relay_dispatches`) can log and call [`HostRegistry::remove`] without
    /// a separate `host_id` parameter alongside it.
    pub host_id: String,
    /// `Some(previous)` when this registration superseded a live entry the
    /// SAME peer already held under this `host_id` — a reclaim (#292 item 4).
    /// The previous connection is evicted (its dispatch channel dropped, so
    /// its task tears down) and this one becomes the sole owner. A reclaim is
    /// also logged at `warn`: a repeating reclaim means two processes are
    /// using one `host_id`, which an operator should see rather than a silent
    /// connection close. `None` for a fresh registration that replaced
    /// nothing.
    pub superseded: Option<RegistrationId>,
}

/// A connected host-executor: its declared capabilities and the channel its
/// connection task reads from to learn about `Dispatch`es placed on it.
struct ConnectedHost {
    peer_ip: IpAddr,
    registration: RegistrationId,
    capabilities: Capabilities,
    dispatch_tx: mpsc::Sender<Dispatch>,
    attach_state_tx: mpsc::Sender<AttachStateChanged>,
    cancel_tx: mpsc::Sender<Cancel>,
}

/// Every currently-connected, registered host-executor, keyed by its
/// self-reported `host_id`. A host disappears from this registry when its
/// connection task ends (dropping the last `Arc` to its entry) — the
/// connection staying open is the host's liveness signal, so there is no
/// separate expiry or heartbeat to manage here.
#[derive(Default)]
pub struct HostRegistry {
    hosts: Mutex<HashMap<String, Arc<ConnectedHost>>>,
    next_registration: AtomicU64,
}

/// `Dispatch` could not be delivered to the named host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DispatchSendError {
    /// No host is currently registered under that id (never connected, or
    /// its connection already ended).
    #[error("no such connected host")]
    NoSuchHost,
    /// The host's connection task has already ended (a race between losing
    /// the connection and this send); the registry entry just hasn't been
    /// cleaned up yet.
    #[error("the host's connection is closing")]
    ConnectionClosing,
    /// The host never declared `dispatch.required_isolation_class` among its
    /// `supported_isolation_classes` (including an unset/`Unspecified`
    /// class, which is never an implicit match). The fail-closed isolation
    /// gate (#269): the orchestrator must not place a job on a host that
    /// cannot run it, never a silent downgrade onto trusted-process.
    #[error("host does not support the dispatch's required isolation class")]
    UnsupportedIsolationClass,
    /// The host never declared `dispatch.backend` among its
    /// `supported_sandbox_kinds` (#332; including an unset/`Unspecified`
    /// kind, never an implicit match) — the same fail-closed discipline as
    /// [`Self::UnsupportedIsolationClass`], applied to the sandbox kind
    /// dimension: a VM-templated dispatch must never silently land on a
    /// Process-only host.
    #[error("host does not support the dispatch's backend sandbox kind")]
    UnsupportedSandboxKind,
    /// [`HostRegistry::send_dispatch_if_current`] found `host_id` currently
    /// registered, but under a DIFFERENT connection than the one named —
    /// the original connection ended and a different allowlisted peer
    /// registered under the same self-reported `host_id` in the gap between
    /// a placement decision picking this host and this call. Never deliver
    /// to a connection that wasn't the one actually picked.
    #[error("host_id is registered under a different connection than the one this dispatch was placed on")]
    RegistrationChanged,
}

impl HostRegistry {
    /// Authenticate `peer_ip` against `allowlist` and, if permitted, register
    /// `host_id` with `capabilities`, returning the receiving half of its
    /// dispatch channel for the connection task to read from, plus a
    /// [`RegistrationId`] to pass to the matching [`Self::remove`]. A
    /// reconnect from the SAME `peer_ip` replaces its own previous entry
    /// ([`Registration::superseded`] names the registration it evicted, and
    /// the reclaim is logged — #292 item 4); a different allowlisted peer
    /// registering under an already-claimed `host_id` is refused with
    /// [`RegisterError::HostIdClaimedByAnotherPeer`] — `host_id` is
    /// self-reported, so this is the only thing stopping one allowed host from
    /// claiming another's identity.
    ///
    /// # Errors
    /// [`RegisterError::NotAllowed`] if `peer_ip` is not on `allowlist`;
    /// [`RegisterError::HostIdClaimedByAnotherPeer`] if `host_id` is already
    /// registered under a different peer IP.
    pub fn register(
        &self,
        allowlist: &ExecutorAllowlist,
        peer_ip: IpAddr,
        fingerprint: Fingerprint,
        host_id: String,
        capabilities: Capabilities,
    ) -> Result<Registration, RegisterError> {
        let peer_ip = peer_ip.to_canonical();
        if !allowlist.permits(peer_ip, fingerprint) {
            return Err(RegisterError::NotAllowed);
        }
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let superseded = match hosts.get(&host_id) {
            // A different allowlisted peer must never take over a `host_id`
            // another peer already holds (D5, #263) — refused, not superseded.
            Some(existing) if existing.peer_ip != peer_ip => {
                return Err(RegisterError::HostIdClaimedByAnotherPeer);
            }
            // The SAME peer reclaiming its own `host_id`: a legitimate
            // reconnect that supersedes its previous registration.
            Some(existing) => Some(existing.registration),
            None => None,
        };
        let registration = RegistrationId(self.next_registration.fetch_add(1, Ordering::Relaxed));
        if let Some(superseded) = superseded {
            // #292 item 4: a reclaim used to be a silent connection close, so
            // two of an operator's own processes fighting over one `host_id`
            // (a manual debug executor and the systemd service, say) looked
            // like a flaking connection. Name it at `warn` so a repeating
            // reclaim is distinguishable from a one-off reconnect.
            tracing::warn!(
                host_id = %host_id,
                peer = %peer_ip,
                superseded = superseded.0,
                installed = registration.0,
                "host_id reclaimed: a new registration from the same peer superseded the previous connection; \
                 if this repeats, two processes are using the same host_id"
            );
        }
        let (dispatch_tx, dispatch_rx) = mpsc::channel(8);
        // Capacity 4, not 8 like `dispatch_tx`: attach-state transitions are
        // rare (one per attach/detach, never per byte of TTY traffic) and
        // the queue is drained the moment the host-executor's connection
        // task can read it again between dispatches — this never needs
        // `dispatch_tx`'s headroom.
        let (attach_state_tx, attach_state_rx) = mpsc::channel(4);
        // Capacity 4, matching `attach_state_tx`: a cancel is as rare as an
        // attach transition (at most one per client-facing Cancel RPC, never
        // per byte of job traffic), and drained just as promptly between
        // dispatches.
        let (cancel_tx, cancel_rx) = mpsc::channel(4);
        hosts.insert(
            host_id.clone(),
            Arc::new(ConnectedHost {
                peer_ip,
                registration,
                capabilities,
                dispatch_tx,
                attach_state_tx,
                cancel_tx,
            }),
        );
        Ok(Registration {
            dispatch_rx,
            attach_state_rx,
            cancel_rx,
            registration,
            host_id,
            superseded,
        })
    }

    /// Remove `host_id`'s entry, but only if it is still the one `registration`
    /// names — called by the connection task when it ends, so a host that
    /// disconnects stops being dispatch-eligible immediately rather than
    /// lingering as a stale entry other code might still send to. Guarding on
    /// `registration` keeps an old connection's teardown from evicting a
    /// newer reconnect that has already replaced it under the same `host_id`.
    pub fn remove(&self, host_id: &str, registration: RegistrationId) {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(entry) = hosts.entry(host_id.to_owned())
            && entry.get().registration == registration
        {
            entry.remove();
        }
    }

    /// Every connected host's id and declared capabilities, ordered by id (#483: `ListHosts`).
    #[must_use]
    pub fn connected(&self) -> Vec<(String, Capabilities)> {
        let mut hosts: Vec<_> = self
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, host)| (id.clone(), host.capabilities.clone()))
            .collect();
        hosts.sort_by(|a, b| a.0.cmp(&b.0));
        hosts
    }

    /// `host_id`'s declared capabilities, if it is currently connected.
    #[must_use]
    pub fn capabilities_of(&self, host_id: &str) -> Option<Capabilities> {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host_id)
            .map(|host| host.capabilities.clone())
    }

    /// Stage-1 placement (#298; the sandbox-kind dimension since #332): the
    /// first currently-registered host (arbitrary order — D5's
    /// single-executor model makes "first match" equivalent to "the match";
    /// a real scheduling policy is future work once more than one executor
    /// exists to choose between) whose declared `supported_isolation_classes`
    /// includes `required_isolation_class` AND whose declared
    /// `supported_sandbox_kinds` includes `required_sandbox_kind` — the same
    /// filtering shape for both dimensions, not a separate bolted-on
    /// mechanism for the newer one. `None` if no registered host qualifies,
    /// including when EITHER required value is `Unspecified` — the same
    /// fail-closed-on-missing-data rule [`Self::send_dispatch`] enforces,
    /// applied here too so a caller can't pick a host `send_dispatch` would
    /// then refuse anyway. The caller runs the job locally when this returns
    /// `None`.
    ///
    /// `require_local` (#496, sandyd.md decision 21) additionally filters on
    /// the host's declared `shares_submitter_filesystem` — set it when the
    /// Submit carries any path field (`inputs`/`outputs`/`secrets`), since a
    /// non-local host cannot read the submitter's files.
    ///
    /// Returns the host's capabilities alongside its id and peer IP so a
    /// caller can build a `Dispatch` (e.g. its `backend`) without a second
    /// lookup that could race a concurrent disconnect between the two calls.
    #[must_use]
    pub fn pick_host_for(
        &self,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        require_local: bool,
    ) -> Option<PlacementCandidate> {
        let needs = if require_local {
            PathNeeds::SharedFilesystem
        } else {
            PathNeeds::Anywhere
        };
        self.pick_host(required_isolation_class, required_sandbox_kind, needs)
    }

    /// [`Self::pick_host_for`] with the path rule spelled out: see [`PathNeeds`].
    #[must_use]
    pub fn pick_host(
        &self,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        needs: PathNeeds,
    ) -> Option<PlacementCandidate> {
        self.pick_host_egress(
            required_isolation_class,
            required_sandbox_kind,
            needs,
            false,
            false,
            false,
            RootedPaths::default(),
        )
    }

    /// [`Self::pick_host`] that also requires, when `require_egress_proxy` is set, a host that declared
    /// `egress_proxy` (A1, #483). An executor drops a `Dispatch.egress` it does not know without a word, so a job with
    /// an egress policy is never placed on a host that did not declare it.
    ///
    /// `rooted` says which path fields carry a `root` (#618). An executor drops a `root` it does not know without a
    /// word, so a host whose executor opens a rooted path must have declared `path_root`: a rooted secret always, and
    /// a rooted input or output unless the host has `transfer`, because `sandyd` opens the paths of a transfer host
    /// over the data link. The two are decided apart: a rooted input beside an unrooted secret needs no `path_root`
    /// on a transfer host.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn pick_host_egress(
        &self,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        needs: PathNeeds,
        require_egress_proxy: bool,
        require_digests: bool,
        require_acp: bool,
        rooted: RootedPaths,
    ) -> Option<PlacementCandidate> {
        if required_isolation_class == i32::from(IsolationClass::Unspecified) {
            tracing::debug!(
                required_isolation_class,
                "pick_host_for: required isolation class is Unspecified, refusing fail-closed"
            );
            return None;
        }
        if required_sandbox_kind == i32::from(SandboxKind::Unspecified) {
            tracing::debug!(
                required_sandbox_kind,
                "pick_host_for: required sandbox kind is Unspecified, refusing fail-closed"
            );
            return None;
        }
        let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        tracing::debug!(
            required_isolation_class,
            required_sandbox_kind,
            registered = ?hosts
                .iter()
                .map(|(host_id, host)| {
                    (
                        host_id.clone(),
                        host.capabilities.supported_isolation_classes.clone(),
                        host.capabilities.supported_sandbox_kinds.clone(),
                    )
                })
                .collect::<Vec<_>>(),
            "pick_host_for: matching against currently registered hosts"
        );
        hosts
            .iter()
            .find(|(_, host)| {
                host.capabilities
                    .supported_isolation_classes
                    .contains(&required_isolation_class)
                    && host
                        .capabilities
                        .supported_sandbox_kinds
                        .contains(&required_sandbox_kind)
                    && (!require_egress_proxy || host.capabilities.egress_proxy)
                    && (!require_digests || host.capabilities.digests)
                    && (!require_acp || host.capabilities.acp_bridge)
                    && match needs {
                        PathNeeds::Anywhere => true,
                        PathNeeds::SharedFilesystem => {
                            host.capabilities.shares_submitter_filesystem && honours_roots(&host.capabilities, rooted)
                        }
                        PathNeeds::SharedFilesystemOrTransfer => {
                            host.capabilities.transfer
                                || (host.capabilities.shares_submitter_filesystem
                                    && honours_roots(&host.capabilities, rooted))
                        }
                    }
            })
            .map(|(host_id, host)| PlacementCandidate {
                host_id: host_id.clone(),
                registration: host.registration,
                peer_ip: host.peer_ip,
                capabilities: host.capabilities.clone(),
            })
    }

    /// Whether at least one currently registered host declares `broker_credential_mint`.
    #[must_use]
    pub fn any_broker_credential_mint(&self) -> bool {
        let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts.values().any(|h| h.capabilities.broker_credential_mint)
    }

    /// Pick a registered host that declares `broker_credential_mint` and satisfies the isolation, sandbox,
    /// and other path constraints (without requiring `shares_submitter_filesystem` for the credential itself).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn pick_host_broker_mint(
        &self,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        needs: PathNeeds,
        require_egress_proxy: bool,
        require_digests: bool,
        require_acp: bool,
        rooted: RootedPaths,
    ) -> Option<PlacementCandidate> {
        self.pick_broker_host(
            false,
            required_isolation_class,
            required_sandbox_kind,
            needs,
            require_egress_proxy,
            require_digests,
            require_acp,
            rooted,
        )
    }

    /// [`Self::pick_host_broker_mint`] for a `delivery = proxy` run (#954, #982): the host must also declare
    /// `proxy_credentials`, or an executor that predates the field would drop the spec and run with no lease.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn pick_host_proxy_delivery(
        &self,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        needs: PathNeeds,
        require_egress_proxy: bool,
        require_digests: bool,
        require_acp: bool,
        rooted: RootedPaths,
    ) -> Option<PlacementCandidate> {
        self.pick_broker_host(
            true,
            required_isolation_class,
            required_sandbox_kind,
            needs,
            require_egress_proxy,
            require_digests,
            require_acp,
            rooted,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pick_broker_host(
        &self,
        require_proxy_credentials: bool,
        required_isolation_class: i32,
        required_sandbox_kind: i32,
        needs: PathNeeds,
        require_egress_proxy: bool,
        require_digests: bool,
        require_acp: bool,
        rooted: RootedPaths,
    ) -> Option<PlacementCandidate> {
        if required_isolation_class == i32::from(IsolationClass::Unspecified) {
            return None;
        }
        if required_sandbox_kind == i32::from(SandboxKind::Unspecified) {
            return None;
        }
        let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        hosts
            .iter()
            .find(|(_, host)| {
                host.capabilities.broker_credential_mint
                    && (!require_proxy_credentials || host.capabilities.proxy_credentials)
                    && host
                        .capabilities
                        .supported_isolation_classes
                        .contains(&required_isolation_class)
                    && host
                        .capabilities
                        .supported_sandbox_kinds
                        .contains(&required_sandbox_kind)
                    && (!require_egress_proxy || host.capabilities.egress_proxy)
                    && (!require_digests || host.capabilities.digests)
                    && (!require_acp || host.capabilities.acp_bridge)
                    && match needs {
                        PathNeeds::Anywhere => true,
                        PathNeeds::SharedFilesystem => {
                            host.capabilities.shares_submitter_filesystem && honours_roots(&host.capabilities, rooted)
                        }
                        PathNeeds::SharedFilesystemOrTransfer => {
                            host.capabilities.transfer
                                || (host.capabilities.shares_submitter_filesystem
                                    && honours_roots(&host.capabilities, rooted))
                        }
                    }
            })
            .map(|(host_id, host)| PlacementCandidate {
                host_id: host_id.clone(),
                registration: host.registration,
                peer_ip: host.peer_ip,
                capabilities: host.capabilities.clone(),
            })
    }

    /// Queue `dispatch` for delivery to `host_id`'s connection task, after
    /// checking the fail-closed isolation-class gate (#269): `host_id` must
    /// have declared `dispatch.required_isolation_class` among its
    /// `supported_isolation_classes`, or the send is refused outright. An
    /// unset/`Unspecified` required class never matches anything — the gate
    /// fails closed on missing data, not open.
    ///
    /// # Errors
    /// [`DispatchSendError::NoSuchHost`] if no host is registered under that
    /// id; [`DispatchSendError::ConnectionClosing`] if its connection task has
    /// already ended; [`DispatchSendError::UnsupportedIsolationClass`] if the
    /// host never declared the dispatch's required isolation class.
    pub async fn send_dispatch(&self, host_id: &str, dispatch: Dispatch) -> Result<(), DispatchSendError> {
        let host = self
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host_id)
            .cloned()
            .ok_or(DispatchSendError::NoSuchHost)?;
        Self::send_to(&host, dispatch).await
    }

    /// Like [`Self::send_dispatch`], but additionally refuses if `host_id`'s
    /// CURRENT registration is not `registration` — the exact connection a
    /// [`PlacementCandidate`] was picked from, not just whatever happens to
    /// be registered under that self-reported `host_id` now. Without this, a
    /// dispatch decided against one connection could be delivered to a
    /// DIFFERENT connection that reclaimed the same `host_id` in the gap
    /// between picking and sending (the original disconnects, a different
    /// allowlisted peer registers under the same `host_id` before this
    /// call).
    ///
    /// # Errors
    /// As [`Self::send_dispatch`], plus
    /// [`DispatchSendError::RegistrationChanged`] if `host_id` is currently
    /// registered under a different connection than `registration`.
    pub async fn send_dispatch_if_current(
        &self,
        host_id: &str,
        registration: RegistrationId,
        dispatch: Dispatch,
    ) -> Result<(), DispatchSendError> {
        let host = {
            let hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
            let host = hosts.get(host_id).ok_or(DispatchSendError::NoSuchHost)?;
            if host.registration != registration {
                return Err(DispatchSendError::RegistrationChanged);
            }
            Arc::clone(host)
        };
        Self::send_to(&host, dispatch).await
    }

    /// The isolation-class gate plus the actual channel send, shared by
    /// [`Self::send_dispatch`] and [`Self::send_dispatch_if_current`] — the
    /// only difference between them is which checks run before this point.
    async fn send_to(host: &ConnectedHost, dispatch: Dispatch) -> Result<(), DispatchSendError> {
        let required = dispatch.required_isolation_class;
        let supported = required != i32::from(IsolationClass::Unspecified)
            && host.capabilities.supported_isolation_classes.contains(&required);
        if !supported {
            return Err(DispatchSendError::UnsupportedIsolationClass);
        }
        // #332: the same fail-closed re-check for the sandbox-kind dimension
        // — `pick_host_for` already filtered on it, but this is the actual
        // delivery point, the same defense-in-depth reasoning the isolation
        // check above already applies (never trust that the caller picked
        // correctly; re-verify right before the send).
        let backend = dispatch.backend;
        let backend_supported = backend != i32::from(SandboxKind::Unspecified)
            && host.capabilities.supported_sandbox_kinds.contains(&backend);
        if !backend_supported {
            return Err(DispatchSendError::UnsupportedSandboxKind);
        }
        host.dispatch_tx
            .send(dispatch)
            .await
            .map_err(|_| DispatchSendError::ConnectionClosing)
    }

    /// Queue `msg` for delivery to `host_id`'s connection task (#340) — a
    /// job's attach-membership count (sandyd's own attach-relay, not this
    /// registry) crossing zero in either direction. No isolation-class or
    /// sandbox-kind gate here (unlike [`Self::send_dispatch`]): this is a
    /// state notification about a job the host already runs, not a
    /// placement decision to re-validate.
    ///
    /// # Errors
    /// [`DispatchSendError::NoSuchHost`] if no host is registered under that
    /// id; [`DispatchSendError::ConnectionClosing`] if its connection task
    /// has already ended. The other two variants (isolation class / sandbox
    /// kind) never apply here.
    pub async fn send_attach_state_changed(
        &self,
        host_id: &str,
        msg: AttachStateChanged,
    ) -> Result<(), DispatchSendError> {
        let host = self
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host_id)
            .cloned()
            .ok_or(DispatchSendError::NoSuchHost)?;
        host.attach_state_tx
            .send(msg)
            .await
            .map_err(|_| DispatchSendError::ConnectionClosing)
    }

    /// Queue `msg` for delivery to `host_id`'s connection task (#477) — a
    /// client-facing Cancel RPC reaching a job this host already has a
    /// `Dispatch` for. No isolation-class or sandbox-kind gate here, same as
    /// [`Self::send_attach_state_changed`]: this is a control signal about a
    /// job the host already runs, not a new placement decision.
    ///
    /// Best-effort by design: the caller's own local cancel (marking the job
    /// terminal in sandyd's store) already took effect regardless of whether
    /// this reaches the host, so a [`DispatchSendError`] here is logged, not
    /// surfaced as the RPC's own failure.
    ///
    /// # Errors
    /// [`DispatchSendError::NoSuchHost`] if no host is registered under that
    /// id; [`DispatchSendError::ConnectionClosing`] if its connection task
    /// has already ended. The other two variants (isolation class / sandbox
    /// kind) never apply here.
    pub async fn send_cancel(&self, host_id: &str, msg: Cancel) -> Result<(), DispatchSendError> {
        let host = self
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host_id)
            .cloned()
            .ok_or(DispatchSendError::NoSuchHost)?;
        host.cancel_tx
            .send(msg)
            .await
            .map_err(|_| DispatchSendError::ConnectionClosing)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn executor_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7))
    }

    fn other_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9))
    }

    /// A deterministic, distinguishable test fingerprint — not a real
    /// certificate digest, just a fixed 64-hex-char value these tests pin
    /// `executor_ip()` to in [`ExecutorAllowlist`].
    fn executor_fp() -> Fingerprint {
        Fingerprint::from_hex(&"aa".repeat(32)).expect("64-char hex literal")
    }

    /// A second, distinct test fingerprint, pinned to `other_ip()`.
    fn other_fp() -> Fingerprint {
        Fingerprint::from_hex(&"bb".repeat(32)).expect("64-char hex literal")
    }

    fn capabilities() -> Capabilities {
        Capabilities {
            path_root: false,
            digests: false,
            supported_sandbox_kinds: vec![SandboxKind::Process.into()],
            arch: sandy_executor_proto::Arch::X8664.into(),
            attestation: false,
            supported_isolation_classes: vec![sandy_executor_proto::IsolationClass::Trusted.into()],
            shares_submitter_filesystem: false,
            transfer: false,
            egress_proxy: false,
            acp_bridge: false,
            broker_credential_mint: false,
            proxy_credentials: false,
        }
    }

    fn vm_capabilities() -> Capabilities {
        Capabilities {
            path_root: false,
            digests: false,
            supported_sandbox_kinds: vec![SandboxKind::Vm.into()],
            arch: sandy_executor_proto::Arch::X8664.into(),
            attestation: false,
            supported_isolation_classes: vec![sandy_executor_proto::IsolationClass::Trusted.into()],
            shares_submitter_filesystem: false,
            transfer: false,
            egress_proxy: false,
            acp_bridge: false,
            broker_credential_mint: false,
            proxy_credentials: false,
        }
    }

    fn local_capabilities() -> Capabilities {
        Capabilities {
            shares_submitter_filesystem: true,
            transfer: false,
            egress_proxy: false,
            ..capabilities()
        }
    }

    fn dispatch() -> Dispatch {
        Dispatch {
            digests: false,
            job_id: "job-1".to_owned(),
            manifest: b"m".to_vec(),
            manifest_encoding: "test/v1".to_owned(),
            backend: SandboxKind::Process.into(),
            link_token: vec![0u8; 32],
            forward_back: "100.64.0.1:9000".to_owned(),
            required_isolation_class: sandy_executor_proto::IsolationClass::Trusted.into(),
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
        }
    }

    /// Adversarial (#263, D5 mutual auth): a registrant not on the allowlist
    /// is refused — the self-reported host_id must never be the thing that
    /// decides this.
    #[test]
    fn a_fresh_allowlist_is_empty_and_a_populated_one_is_not() {
        assert!(ExecutorAllowlist::new([]).is_empty());
        assert!(!ExecutorAllowlist::new([(executor_ip(), executor_fp())]).is_empty());
    }

    #[test]
    fn an_unknown_peer_is_refused_regardless_of_the_claimed_host_id() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let result = registry.register(
            &allowlist,
            other_ip(),
            other_fp(),
            "remote-host".to_owned(),
            capabilities(),
        );
        assert_eq!(result.err(), Some(RegisterError::NotAllowed));
    }

    /// Adversarial (decision 20): the allowlist pins an (ip, fingerprint)
    /// PAIR, not fingerprint membership alone — a peer presenting a key
    /// that's genuinely pinned, but from a DIFFERENT IP than the one it's
    /// paired with, must still be refused. A bare "is this fingerprint
    /// anywhere in the allowlist" check would wrongly accept this.
    #[test]
    fn a_pinned_fingerprint_presented_from_the_wrong_ip_is_refused() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp()), (other_ip(), other_fp())]);
        let registry = HostRegistry::default();
        // executor_fp() is genuinely pinned, just not to other_ip().
        let result = registry.register(
            &allowlist,
            other_ip(),
            executor_fp(),
            "remote-host".to_owned(),
            capabilities(),
        );
        assert_eq!(result.err(), Some(RegisterError::NotAllowed));
    }

    #[test]
    fn an_allowed_peer_registers_and_its_capabilities_are_visible() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        assert_eq!(registry.capabilities_of("remote-host"), Some(capabilities()));
        assert_eq!(registry.capabilities_of("ghost"), None);
        Ok(())
    }

    /// A dual-stack accept loop may report the executor's IPv4 peer in its
    /// IPv4-mapped IPv6 form — the allowlist must still recognize it, same
    /// reasoning as decision 6's peer-IP canonicalization.
    #[test]
    fn an_ipv4_mapped_ipv6_peer_matches_a_plain_ipv4_allowlist_entry() -> anyhow::Result<()> {
        use anyhow::Context;
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let mapped: IpAddr = "::ffff:100.64.0.7".parse().context("mapped address literal")?;
        assert!(allowlist.permits(mapped, executor_fp()));
        Ok(())
    }

    #[tokio::test]
    async fn a_dispatch_is_delivered_to_the_registered_hosts_channel() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration { mut dispatch_rx, .. } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let dispatch = dispatch();
        registry.send_dispatch("remote-host", dispatch.clone()).await?;

        let received = dispatch_rx.recv().await.expect("the dispatch must arrive");
        assert_eq!(received, dispatch);
        Ok(())
    }

    #[tokio::test]
    async fn dispatching_to_an_unregistered_host_is_refused() {
        let registry = HostRegistry::default();
        let result = registry.send_dispatch("ghost", Dispatch::default()).await;
        assert_eq!(result, Err(DispatchSendError::NoSuchHost));
    }

    /// Positive (#340): `send_attach_state_changed` reaches the registered
    /// host's OWN attach-state queue, not `dispatch_rx` — the two channels
    /// are independent, so a full dispatch queue can never block this.
    #[tokio::test]
    async fn an_attach_state_change_is_delivered_to_the_registered_hosts_channel() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration {
            mut attach_state_rx, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let msg = AttachStateChanged {
            job_id: "job-1".to_owned(),
            attached: true,
            sequence: 0,
        };
        registry.send_attach_state_changed("remote-host", msg.clone()).await?;

        let received = attach_state_rx.recv().await.expect("the message must arrive");
        assert_eq!(received, msg);
        Ok(())
    }

    /// Adversarial: no isolation-class or sandbox-kind gate applies to an
    /// attach-state notification (unlike `send_dispatch`) — a host that
    /// only declared TRUSTED/Process still receives it, since this is a
    /// state notification about a job the host already runs, not a new
    /// placement decision to re-validate.
    #[tokio::test]
    async fn an_attach_state_change_bypasses_the_isolation_and_sandbox_kind_gates() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration {
            mut attach_state_rx, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let msg = AttachStateChanged {
            job_id: "job-1".to_owned(),
            attached: false,
            sequence: 0,
        };
        registry.send_attach_state_changed("remote-host", msg.clone()).await?;
        assert_eq!(attach_state_rx.recv().await, Some(msg));
        Ok(())
    }

    #[tokio::test]
    async fn an_attach_state_change_to_an_unregistered_host_is_refused() {
        let registry = HostRegistry::default();
        let result = registry
            .send_attach_state_changed(
                "ghost",
                AttachStateChanged {
                    job_id: "job-1".to_owned(),
                    attached: true,
                    sequence: 0,
                },
            )
            .await;
        assert_eq!(result, Err(DispatchSendError::NoSuchHost));
    }

    /// Fail-closed isolation gate (#269): a host that only declared TRUSTED
    /// must never receive a dispatch requiring UNTRUSTED.
    #[tokio::test]
    async fn dispatch_requiring_an_undeclared_isolation_class_is_refused() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let mut dispatch = dispatch();
        dispatch.required_isolation_class = sandy_executor_proto::IsolationClass::Untrusted.into();
        let result = registry.send_dispatch("remote-host", dispatch).await;
        assert_eq!(result, Err(DispatchSendError::UnsupportedIsolationClass));
        Ok(())
    }

    /// The gate fails closed on missing data too: an unset required class
    /// never matches anything, even a host that declared classes.
    #[tokio::test]
    async fn dispatch_with_an_unset_isolation_class_is_refused() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let mut dispatch = dispatch();
        dispatch.required_isolation_class = sandy_executor_proto::IsolationClass::Unspecified.into();
        let result = registry.send_dispatch("remote-host", dispatch).await;
        assert_eq!(result, Err(DispatchSendError::UnsupportedIsolationClass));
        Ok(())
    }

    /// Fail-closed sandbox-kind gate (#332, the delivery-time mirror of
    /// `pick_host_for_never_falls_back_to_a_process_only_host_for_a_vm_requirement`):
    /// a host that only declared `Process` must never actually receive a
    /// dispatch whose `backend` is `Vm`, even if something upstream of
    /// `send_dispatch` picked it incorrectly.
    #[tokio::test]
    async fn dispatch_requiring_an_undeclared_sandbox_kind_is_refused() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            ) // Process only
            .expect("the allowed peer must register");

        let mut dispatch = dispatch();
        dispatch.backend = SandboxKind::Vm.into();
        let result = registry.send_dispatch("remote-host", dispatch).await;
        assert_eq!(result, Err(DispatchSendError::UnsupportedSandboxKind));
        Ok(())
    }

    /// Once a host's connection task ends and removes its entry, it stops
    /// being dispatch-eligible immediately — never a stale target.
    #[tokio::test]
    async fn a_removed_host_is_no_longer_dispatch_eligible() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration { registration, .. } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        registry.remove("remote-host", registration);

        let result = registry.send_dispatch("remote-host", Dispatch::default()).await;
        assert_eq!(result, Err(DispatchSendError::NoSuchHost));
        Ok(())
    }

    /// Positive (#298): a registered host whose declared capabilities
    /// satisfy the required class is picked, with its peer IP and
    /// capabilities returned alongside its id.
    #[test]
    fn pick_host_for_returns_a_qualifying_registered_host() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        let picked = registry
            .pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Process.into(), false)
            .expect("a Trusted-capable, Process-capable host is registered");
        assert_eq!(picked.host_id, "remote-host");
        assert_eq!(picked.peer_ip, executor_ip());
    }

    #[test]
    fn pick_host_for_skips_a_non_local_host_when_local_is_required() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            ) // shares_submitter_filesystem: false
            .expect("the allowed peer must register");

        assert_eq!(
            registry.pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Process.into(), true),
            None,
            "a host that didn't declare shares_submitter_filesystem must never be picked when require_local is set"
        );
    }

    fn register_one(capabilities: Capabilities) -> HostRegistry {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities,
            )
            .expect("the allowed peer must register");
        registry
    }

    /// #807: a host that declared `transfer` but not a shared filesystem takes a job whose only path fields are
    /// inputs and outputs, because the data link carries them.
    #[test]
    fn a_transfer_host_is_picked_for_a_job_that_only_moves_inputs_and_outputs() {
        let registry = register_one(Capabilities {
            transfer: true,
            ..capabilities()
        });
        let picked = registry.pick_host(
            IsolationClass::Trusted.into(),
            SandboxKind::Process.into(),
            PathNeeds::SharedFilesystemOrTransfer,
        );
        assert!(picked.is_some(), "a transfer host must qualify for inputs and outputs");
    }

    /// A host with neither capability is never picked for a job with inputs or outputs.
    #[test]
    fn a_host_with_neither_capability_is_not_picked_for_inputs_and_outputs() {
        let registry = register_one(capabilities());
        assert_eq!(
            registry.pick_host(
                IsolationClass::Trusted.into(),
                SandboxKind::Process.into(),
                PathNeeds::SharedFilesystemOrTransfer
            ),
            None
        );
    }

    /// `secrets` and a `credential` are files on the submitter's machine: `transfer` does not carry them, so a
    /// transfer-only host is not picked for them (#496 stays in force for those).
    #[test]
    fn a_transfer_only_host_is_not_picked_when_the_paths_must_be_local() {
        let registry = register_one(Capabilities {
            transfer: true,
            ..capabilities()
        });
        assert_eq!(
            registry.pick_host(
                IsolationClass::Trusted.into(),
                SandboxKind::Process.into(),
                PathNeeds::SharedFilesystem
            ),
            None
        );
    }

    #[test]
    fn pick_host_for_returns_a_local_host_when_required() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                local_capabilities(),
            )
            .expect("the allowed peer must register");

        let picked = registry
            .pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Process.into(), true)
            .expect("a host declaring shares_submitter_filesystem qualifies under require_local");
        assert_eq!(picked.host_id, "remote-host");
        assert_eq!(picked.capabilities, local_capabilities());
    }

    /// Adversarial (#298): no registered host at all means no placement —
    /// the caller must fall back to running the job locally, not panic or
    /// fabricate a target.
    #[test]
    fn pick_host_for_returns_none_with_no_registered_hosts() {
        let registry = HostRegistry::default();
        assert_eq!(
            registry.pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Process.into(), false),
            None
        );
    }

    /// Adversarial (#298): a registered host that does NOT declare the
    /// required class is never picked, even though it's the only host
    /// registered — the fail-closed gate applies at placement time, not
    /// only at `send_dispatch`.
    #[test]
    fn pick_host_for_skips_a_host_that_does_not_support_the_required_class() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            ) // Trusted only
            .expect("the allowed peer must register");

        assert_eq!(
            registry.pick_host_for(IsolationClass::Untrusted.into(), SandboxKind::Process.into(), false),
            None
        );
    }

    /// Adversarial (#298, the same fail-closed-on-missing-data rule
    /// `send_dispatch` enforces): an unspecified required class never
    /// matches anything, even a host that declared real classes — picking a
    /// host `send_dispatch` would then refuse anyway is strictly worse than
    /// not placing at all.
    #[test]
    fn pick_host_for_refuses_an_unspecified_required_class() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        assert_eq!(
            registry.pick_host_for(IsolationClass::Unspecified.into(), SandboxKind::Process.into(), false),
            None
        );
    }

    /// Regression (#298): a host removed from the registry (disconnected) is
    /// no longer a placement candidate, mirroring
    /// `a_removed_host_is_no_longer_dispatch_eligible` above for the picking
    /// side, not just the sending side.
    #[test]
    fn pick_host_for_skips_a_removed_host() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration { registration, .. } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");
        registry.remove("remote-host", registration);

        assert_eq!(
            registry.pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Process.into(), false),
            None
        );
    }

    // ---- Sandbox-kind placement dimension (#332) ----

    /// Positive (#332): a host that declared `Vm` is picked for a
    /// `Vm`-required placement.
    #[test]
    fn pick_host_for_returns_a_vm_capable_host_for_a_vm_requirement() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                vm_capabilities(),
            )
            .expect("the allowed peer must register");

        let picked = registry
            .pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Vm.into(), false)
            .expect("a Vm-capable host is registered");
        assert_eq!(picked.host_id, "remote-host");
    }

    /// Adversarial (#332, the issue's own acceptance bar): a VM-templated
    /// placement must NEVER silently fall back to a Process-only host, even
    /// when that host is the only one registered and satisfies the
    /// isolation-class dimension.
    #[test]
    fn pick_host_for_never_falls_back_to_a_process_only_host_for_a_vm_requirement() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            ) // Process only
            .expect("the allowed peer must register");

        assert_eq!(
            registry.pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Vm.into(), false),
            None,
            "a Process-only host must never be picked for a Vm requirement"
        );
    }

    /// Adversarial (#332, mirrors the isolation-class unspecified case): an
    /// unspecified required sandbox kind never matches anything, even a host
    /// that declared real kinds.
    #[test]
    fn pick_host_for_refuses_an_unspecified_required_sandbox_kind() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        assert_eq!(
            registry.pick_host_for(IsolationClass::Trusted.into(), SandboxKind::Unspecified.into(), false),
            None
        );
    }

    /// Regression (CodeRabbit, #301): a dispatch decided against one
    /// connection must never reach a DIFFERENT connection that reclaimed the
    /// same self-reported `host_id` in the gap between picking and sending —
    /// the original disconnects, a different allowlisted peer registers
    /// under the same `host_id` before `send_dispatch_if_current` runs.
    /// Plain `send_dispatch` (host_id alone) would have delivered to the
    /// new, wrong connection; `send_dispatch_if_current` must refuse.
    #[tokio::test]
    async fn send_dispatch_if_current_refuses_a_reclaimed_host_id() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp()), (other_ip(), other_fp())]);
        let registry = HostRegistry::default();

        // The original connection is picked for placement...
        let candidate = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .map(|registered| PlacementCandidate {
                host_id: "remote-host".to_owned(),
                registration: registered.registration,
                peer_ip: executor_ip(),
                capabilities: capabilities(),
            })
            .expect("the allowed peer must register");

        // ...then disconnects, and a DIFFERENT allowlisted peer reclaims the
        // same host_id before the dispatch is actually sent.
        registry.remove("remote-host", candidate.registration);
        let Registration {
            dispatch_rx: mut new_dispatch_rx,
            ..
        } = registry
            .register(
                &allowlist,
                other_ip(),
                other_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("a different allowlisted peer may reclaim the vacated host_id");

        let result = registry
            .send_dispatch_if_current(&candidate.host_id, candidate.registration, dispatch())
            .await;
        assert_eq!(result, Err(DispatchSendError::RegistrationChanged));
        assert!(
            new_dispatch_rx.try_recv().is_err(),
            "the reclaiming connection must never receive a dispatch placed on the connection it replaced"
        );
        Ok(())
    }

    /// Positive counterpart: when `host_id`'s registration has NOT changed
    /// since it was picked, `send_dispatch_if_current` delivers exactly like
    /// plain `send_dispatch` would.
    #[tokio::test]
    async fn send_dispatch_if_current_delivers_when_the_registration_still_matches() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration {
            mut dispatch_rx,
            registration,
            ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the allowed peer must register");

        registry
            .send_dispatch_if_current("remote-host", registration, dispatch())
            .await?;
        let received = dispatch_rx.recv().await.expect("the dispatch must arrive");
        assert_eq!(received, dispatch());
        Ok(())
    }

    /// Adversarial (#263, D5): `host_id` is self-reported, so a different
    /// allowlisted peer must never be able to claim one that's already
    /// registered — that would hand it jobs meant for the real host.
    #[test]
    fn a_different_allowed_peer_cannot_claim_an_already_registered_host_id() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp()), (other_ip(), other_fp())]);
        let registry = HostRegistry::default();
        registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the first peer must register");

        let result = registry.register(
            &allowlist,
            other_ip(),
            other_fp(),
            "remote-host".to_owned(),
            capabilities(),
        );
        assert_eq!(result.err(), Some(RegisterError::HostIdClaimedByAnotherPeer));
        Ok(())
    }

    /// The SAME peer reconnecting under its own `host_id` is a legitimate
    /// reconnect, not an impersonation — it must still succeed, with a fresh
    /// `RegistrationId` distinguishing the new connection from the old one.
    #[test]
    fn the_same_peer_can_reregister_under_its_own_host_id() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration {
            registration: first, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the first registration must succeed");
        let Registration {
            registration: second, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the reconnect must succeed");

        assert_ne!(first, second);
        Ok(())
    }

    /// Reclaim signal (#292 item 4): when the SAME peer re-registers an
    /// already-held `host_id`, the new registration cleanly supersedes the old
    /// one AND names the registration it evicted, so the churn of two
    /// processes fighting over one `host_id` is observable instead of a silent
    /// connection close. A fresh registration that replaced nothing reports
    /// `None`. This is the behaviour that distinguishes the fix from today's
    /// silent most-recent-wins replacement.
    #[test]
    fn a_same_peer_reclaim_reports_the_superseded_registration() {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();

        let first = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the first registration must succeed");
        assert_eq!(first.superseded, None, "a fresh registration supersedes nothing");

        let second = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the same-peer reclaim must succeed");
        assert_eq!(
            second.superseded,
            Some(first.registration),
            "a same-peer reclaim must name the registration it evicted (#292 item 4)"
        );
    }

    /// Reclaim is deterministic and total: after a same-peer reclaim exactly
    /// one registration is live (the newest), the superseded connection is
    /// closed (its dispatch channel ends, so its task tears down), and a
    /// dispatch reaches ONLY the newcomer — never a split where both the stale
    /// and fresh connection believe they own the slot.
    #[tokio::test]
    async fn a_same_peer_reclaim_evicts_the_stale_connection_and_makes_the_newcomer_sole_owner() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();

        let stale = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the first registration must succeed");
        let mut stale_rx = stale.dispatch_rx;

        let fresh = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the same-peer reclaim must succeed");
        let mut fresh_rx = fresh.dispatch_rx;

        // The superseded connection is evicted: its channel is closed, so the
        // old task's `recv()` returns `None` and it tears itself down. Without
        // this the stale connection would linger believing it still owns the
        // slot.
        assert_eq!(
            stale_rx.recv().await,
            None,
            "the superseded connection's dispatch channel must close so its task ends"
        );

        // The newcomer is the sole owner: the one dispatch goes to it, not the
        // stale connection.
        registry.send_dispatch("remote-host", dispatch()).await?;
        assert_eq!(
            fresh_rx.recv().await,
            Some(dispatch()),
            "the newcomer must receive the dispatch"
        );
        Ok(())
    }

    /// Regression: the OLD connection's own teardown racing a fresh reconnect
    /// must not evict the NEW registration that has already replaced it.
    #[tokio::test]
    async fn ending_an_older_registration_leaves_a_newer_one_dispatch_eligible() -> anyhow::Result<()> {
        let allowlist = ExecutorAllowlist::new([(executor_ip(), executor_fp())]);
        let registry = HostRegistry::default();
        let Registration {
            registration: stale, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the first registration must succeed");
        let Registration {
            dispatch_rx: mut rx2, ..
        } = registry
            .register(
                &allowlist,
                executor_ip(),
                executor_fp(),
                "remote-host".to_owned(),
                capabilities(),
            )
            .expect("the reconnect must succeed");

        registry.remove("remote-host", stale); // the old connection's own teardown, after the reconnect

        let dispatch = dispatch();
        registry.send_dispatch("remote-host", dispatch.clone()).await?;
        assert_eq!(rx2.recv().await, Some(dispatch));
        Ok(())
    }
}
