//! The per-launch egress proxy (#404, `docs/decisions/egress-proxy.md` decisions 1 and 2).
//!
//! In proxy mode the guest has no NIC. The backend runs one `sandy-egress-proxy` per launch
//! attempt and wraps the job in `sandy-agent egress-relay` so the guest reaches the proxy over vsock.
//! How the proxy listens depends on the host ([`ProxyListen`]):
//!
//! - qemu (#404): a random host vsock port, scoped to the CID that attempt claimed.
//! - vfkit (#405): a unix socket in the private staging base. vfkit dials it for each guest connection to the constant
//!   guest port [`EGRESS_VSOCK_PORT`].
//!
//! - [`ProxyHandle::start`] spawns the proxy with a sanitized environment, writes the policy on stdin, and waits for
//!   its `READY` line.
//! - [`egress_relay_argv`] builds the guest-side wrapper command, and [`console_command`] nests it around the agent.
//! - [`ProxyHandle::exited`] tells a proxy that died from one the backend is about to kill.
//! - A `delivery = proxy` run ([`ProxyCredentials`], proxy credential injection Block 7) adds the `credentials` and
//!   `forge` envelope (paths, never values), the forge listener and relay targets, and a longer `READY` wait for the
//!   lease fetch. Its stop is SIGTERM and a bounded grace before SIGKILL, so the proxy releases its leases; a proxy
//!   with no credentials is killed at once, as before.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use sandy::BackendError;
use sandy_api::{agent::AGENT_VSOCK_PORT, egress::AllowList};
use sandy_egress_proxy::{credential::BROKER_CALL_DEADLINE, forge::FORGE_PREFIX};
use uuid::Uuid;

use crate::agent::agent_command_argv;

/// Names the proxy binary, like `SANDY_VIRTIOFSD_BIN` names virtiofsd.
const PROXY_BIN_ENV: &str = "SANDY_EGRESS_PROXY_BIN";
/// The proxy binary looked up on `PATH` when [`PROXY_BIN_ENV`] is unset.
const PROXY_BIN_DEFAULT: &str = "sandy-egress-proxy";
/// The vsock port the guest relay dials under vfkit: constant, since the port space is per VM (#405).
pub(crate) const EGRESS_VSOCK_PORT: u32 = 5001;
/// How long the proxy has to print `READY` (decision 2).
pub(crate) const READY_DEADLINE: Duration = Duration::from_secs(5);
/// Ports tried before the launch fails: the vsock port space is shared by every VM on the host.
const PORT_ATTEMPTS: usize = 8;
/// The lowest port a launch picks (above the well-known and registered ranges).
const PORT_MIN: u32 = 49152;
/// The highest vsock port a launch picks (`2^31 - 1`).
const PORT_MAX: u32 = 0x7FFF_FFFF;
/// Bytes of proxy stderr kept for a start-failure diagnostic.
const STDERR_CAP: usize = 16 * 1024;
/// The text a failed bind prints; the proxy writes the OS error verbatim.
const ADDR_IN_USE: &str = "Address already in use";
/// How long to wait for a proxy that closed stdout to be reaped, and for its stderr to reach EOF.
const REAP_GRACE: Duration = Duration::from_secs(1);
/// After SIGTERM, per lease: the proxy releases each lease with one broker call of up to [`BROKER_CALL_DEADLINE`], and
/// a stop that lands during the start-up fetch can cost a second call per lease (the fetch is not raced against it).
const STOP_GRACE_PER_LEASE: Duration = Duration::from_secs(2 * BROKER_CALL_DEADLINE.as_secs());
/// Slack on top of the per-lease stop grace, for the proxy's own shutdown.
const STOP_GRACE_MARGIN: Duration = Duration::from_secs(10);
/// How often a stopping proxy is checked for exit.
const STOP_POLL: Duration = Duration::from_millis(20);
/// The root-store variables a credentialed proxy keeps (see [`EgressLaunch::root_store_env`]).
const ROOT_STORE_VARS: [&str; 2] = ["SSL_CERT_FILE", "SSL_CERT_DIR"];

/// How the proxy listens for the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProxyListen {
    /// A random host vsock port (retried when taken), serving only the guest that claimed `cid` (qemu).
    Vsock {
        /// The CID this attempt claimed for the guest: the only peer the proxy serves.
        cid: u32,
    },
    /// A unix socket vfkit dials for each guest connection. It lives in the 0700 private staging base, so only this
    /// VM's vfkit can reach it.
    Unix {
        /// The socket path, short enough for `sun_path`.
        socket: PathBuf,
    },
}

/// What the backend needs to start the proxy for one launch attempt.
#[derive(Debug, Clone)]
pub(crate) struct EgressLaunch<'a> {
    /// The allow-list the proxy enforces.
    pub(crate) policy: &'a AllowList,
    /// How the proxy listens.
    pub(crate) listen: ProxyListen,
    /// The image's `sandy-agent`, which runs the relay in the guest.
    pub(crate) relay_program: &'a Path,
    /// The proxy binary.
    pub(crate) bin: PathBuf,
    /// How long the proxy has to print `READY`.
    pub(crate) ready_deadline: Duration,
    /// Host-side transparent LLM proxy routes (INV-1, INV-5).
    pub(crate) llm_routes: Vec<sandy_egress_proxy::LlmRoute>,
    /// Socket for LLM proxy under Unix listen mode.
    pub(crate) llm_socket: Option<PathBuf>,
    /// A `delivery = proxy` run's credentials: the proxy leases them before `READY` (INV-1, INV-4).
    pub(crate) credentials: Option<ProxyCredentials>,
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` from this process, passed to a credentialed proxy only: its upstream client
    /// loads the native root store, which a cleared environment would otherwise hide on a host with no `/etc/ssl`.
    pub(crate) root_store_env: Vec<(&'static str, OsString)>,
    /// How long a stopped credentialed proxy has to release its leases after SIGTERM before SIGKILL.
    pub(crate) stop_grace: Duration,
}

/// What the forge route needs: broker target, repository targets, and narrowed permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeProxyTarget {
    /// The broker target the forge lease is minted for.
    pub target: String,
    /// `<owner>/<repo>` of each repository the forge route serves; one owner.
    pub repos: Vec<String>,
    /// GitHub App permissions the lease is narrowed to; sent as given, never left out (the proxy's write gate is
    /// `contents = write`, and a lease with no narrowing could be broader than the gate).
    pub permissions: BTreeMap<String, String>,
}

/// A credential-broker route configuration for an LLM endpoint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BrokerCredentialRoute {
    /// Route path prefix (e.g. `"/anthropic"`).
    pub prefix: String,
    /// Credential source type expected by the broker (e.g. `"kv"`, `"kv-pool"`, `"openrouter"`).
    pub source: String,
    /// Target identifier passed to the broker (e.g. `"api.anthropic.com"`, `"llm.apps.int.kauki.xyz"`).
    pub target: String,
}

/// A `delivery = proxy` run's credentials as the proxy's stdin envelope names them: paths and names, never a value
/// (INV-1, INV-2). The proxy reads the key file once by path and holds the lease in memory it zeroizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    /// Broker base URL (`https`).
    pub broker_url: String,
    /// PEM file of one or more CA certificates that alone are trusted for the broker (`SANDY_CRED_CA`).
    pub ca_path: PathBuf,
    /// Host runner client certificate PEM (`SANDY_CRED_CERT`).
    pub client_cert_path: PathBuf,
    /// Host runner client key PEM (`SANDY_CRED_KEY`), `0600`, read once by the proxy.
    pub client_key_path: PathBuf,
    /// The run the lease belongs to, forwarded to the broker for audit.
    pub run_id: String,
    /// The identity profile, forwarded to the broker for audit only.
    pub profile: Option<String>,
    /// Optional GitHub forge route target and narrowing.
    pub forge: Option<ForgeProxyTarget>,
    /// Sourced LLM routes whose credentials come from the broker.
    pub llm_routes: Vec<BrokerCredentialRoute>,
    /// Longest the proxy holds the lease, in seconds; `None` for a run that may be attached (unlimited while
    /// attached), where the proxy's parent-death exit guards an orphan instead.
    pub max_run_secs: Option<u64>,
}

impl ProxyCredentials {
    /// Number of leases the proxy fetches before `READY`: 1 for forge (if present) + 1 per broker LLM route.
    #[must_use]
    pub fn lease_count(&self) -> u32 {
        self.forge.is_some() as u32 + self.llm_routes.len() as u32
    }

    /// The `credentials` and optional `forge` objects of the proxy's stdin envelope.
    #[must_use]
    pub fn envelope(&self) -> (serde_json::Value, Option<serde_json::Value>) {
        let mut routes = Vec::new();
        let mut forge_json = None;
        if let Some(forge) = &self.forge {
            let repositories: Vec<&str> = forge
                .repos
                .iter()
                .map(|repo| repo.rsplit_once('/').map_or(repo.as_str(), |(_, name)| name))
                .collect();
            routes.push(serde_json::json!({
                "prefix": FORGE_PREFIX,
                "source": "github",
                "target": forge.target,
                "scope": {"repositories": repositories, "permissions": forge.permissions},
            }));
            forge_json = Some(serde_json::json!({ "targets": forge.repos }));
        }
        for llm_route in &self.llm_routes {
            routes.push(serde_json::json!({
                "prefix": llm_route.prefix,
                "source": llm_route.source,
                "target": llm_route.target,
            }));
        }
        let mut credentials = serde_json::json!({
            "broker_url": self.broker_url,
            "ca_path": self.ca_path,
            "client_cert_path": self.client_cert_path,
            "client_key_path": self.client_key_path,
            "run_id": self.run_id,
            "profile": self.profile,
            "routes": routes,
        });
        if let (Some(secs), Some(object)) = (self.max_run_secs, credentials.as_object_mut()) {
            object.insert("max_run_secs".to_owned(), secs.into());
        }
        (credentials, forge_json)
    }
}

impl<'a> EgressLaunch<'a> {
    /// A vsock launch (qemu) with the production binary resolution and the 5 s `READY` deadline.
    pub(crate) fn new(policy: &'a AllowList, cid: u32, relay_program: &'a Path) -> Self {
        Self::with_listen(policy, ProxyListen::Vsock { cid }, relay_program)
    }

    /// A unix-socket launch (vfkit) with the production binary resolution and the 5 s `READY` deadline.
    pub(crate) fn new_unix(policy: &'a AllowList, socket: PathBuf, relay_program: &'a Path) -> Self {
        Self::with_listen(policy, ProxyListen::Unix { socket }, relay_program)
    }

    fn with_listen(policy: &'a AllowList, listen: ProxyListen, relay_program: &'a Path) -> Self {
        let bin = std::env::var_os(PROXY_BIN_ENV).map_or_else(|| PathBuf::from(PROXY_BIN_DEFAULT), PathBuf::from);
        Self {
            policy,
            listen,
            relay_program,
            bin,
            ready_deadline: READY_DEADLINE,
            llm_routes: Vec::new(),
            llm_socket: None,
            credentials: None,
            root_store_env: Vec::new(),
            stop_grace: Duration::ZERO,
        }
    }

    /// Give the proxy a `delivery = proxy` run's credentials. The proxy then serves the plain-HTTP listener even with
    /// no LLM route (the forge route lives there), gets the host's root-store variables, more time to reach `READY`
    /// (one broker call per lease) and a SIGTERM with time to release its leases when it is stopped.
    pub(crate) fn with_credentials(mut self, credentials: ProxyCredentials) -> Self {
        self.root_store_env = ROOT_STORE_VARS
            .into_iter()
            .filter_map(|name| std::env::var_os(name).map(|value| (name, value)))
            .collect();
        self.stop_grace = STOP_GRACE_PER_LEASE * credentials.lease_count() + STOP_GRACE_MARGIN;
        self.credentials = Some(credentials);
        self
    }

    /// The whole wait for `READY`: [`Self::ready_deadline`], plus one broker call per lease the proxy fetches first.
    fn ready_wait(&self) -> Duration {
        match &self.credentials {
            Some(creds) => self.ready_deadline + BROKER_CALL_DEADLINE * creds.lease_count(),
            None => self.ready_deadline,
        }
    }

    /// Whether the proxy serves the plain-HTTP listener: for LLM routes, or for the forge route of a credentialed run.
    fn serves_http(&self) -> bool {
        !self.llm_routes.is_empty() || self.credentials.is_some()
    }

    /// The `<owner>/<repo>` targets the guest relay rewrites to the forge route.
    pub(crate) fn forge_targets(&self) -> &[String] {
        self.credentials
            .as_ref()
            .and_then(|c| c.forge.as_ref())
            .map_or(&[], |f| f.repos.as_slice())
    }

    /// Configure host-side LLM routes for the proxy.
    pub(crate) fn with_llm_routes(
        mut self,
        routes: impl IntoIterator<Item = impl Into<sandy_egress_proxy::LlmRoute>>,
    ) -> Self {
        self.llm_routes = routes.into_iter().map(Into::into).collect();
        self
    }

    /// Configure explicit LLM Unix socket path for vfkit.
    pub(crate) fn with_llm_socket(mut self, socket: PathBuf) -> Self {
        self.llm_socket = Some(socket);
        self
    }

    /// The proxy's unix socket, when it listens on one.
    pub(crate) fn unix_socket(&self) -> Option<&Path> {
        match &self.listen {
            ProxyListen::Unix { socket } => Some(socket),
            ProxyListen::Vsock { .. } => None,
        }
    }

    /// The proxy's LLM unix socket, when it listens on one and LLM routes are configured.
    pub(crate) fn llm_socket(&self) -> Option<&Path> {
        self.llm_socket.as_deref()
    }

    /// Start the proxy for this attempt.
    ///
    /// # Errors
    /// [`BackendError::Spawn`] (band 3) when the proxy does not reach `READY`.
    #[cfg(test)]
    pub(crate) fn start(&self) -> Result<ProxyHandle, BackendError> {
        self.start_recorded(&mut |_| Ok(()))
    }

    /// [`start`](Self::start), reporting the proxy's pid to `on_spawn` as soon as it spawns, before the wait for
    /// `READY`. A box record that is written only after the wait would miss the proxy when the host is killed during
    /// it (#666).
    ///
    /// # Errors
    /// As [`start`](Self::start).
    pub(crate) fn start_recorded(
        &self,
        on_spawn: &mut dyn FnMut(u32) -> std::io::Result<()>,
    ) -> Result<ProxyHandle, BackendError> {
        ProxyHandle::start(self, on_spawn)
    }
}

/// A running proxy. Dropping it kills the process, so no path leaks one.
#[derive(Debug)]
pub(crate) struct ProxyHandle {
    child: Child,
    port: u32,
    llm_port: Option<u32>,
    /// For a credentialed proxy: how long it has after SIGTERM to release its leases. `None` kills at once.
    stop_grace: Option<Duration>,
}

/// Why one start attempt failed.
enum StartFailure {
    /// The vsock port is taken; retry another.
    AddrInUse(String),
    /// Anything else; do not retry.
    Other(String),
}

impl ProxyHandle {
    /// The proxy's process id.
    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The vsock port the guest relay dials: the random host port (qemu) or [`EGRESS_VSOCK_PORT`] (vfkit).
    pub(crate) fn port(&self) -> u32 {
        self.port
    }

    /// The vsock port the guest relay dials for LLM proxy requests, if configured.
    pub(crate) fn llm_port(&self) -> Option<u32> {
        self.llm_port
    }

    /// `Some(code)` when the proxy has already exited (`code` is `None` for a signal). Call it BEFORE
    /// [`kill`](Self::kill), so the backend's own kill is never read as a proxy death.
    pub(crate) fn exited(&mut self) -> Option<Option<i32>> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code()),
            Ok(None) | Err(_) => None,
        }
    }

    /// Stop the proxy and reap it. Best effort: it may already be gone. A credentialed proxy first gets SIGTERM and
    /// its stop grace to release its leases (its SIGTERM handler sends the `DELETE`s); one still running after that,
    /// and a proxy with no credentials, gets SIGKILL.
    pub(crate) fn kill(&mut self) {
        if let Some(grace) = self.stop_grace.take()
            && matches!(self.child.try_wait(), Ok(None))
            && rustix::process::kill_process(
                rustix::process::Pid::from_child(&self.child),
                rustix::process::Signal::TERM,
            )
            .is_ok()
        {
            let deadline = Instant::now() + grace;
            while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(STOP_POLL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn start(
        launch: &EgressLaunch<'_>,
        on_spawn: &mut dyn FnMut(u32) -> std::io::Result<()>,
    ) -> Result<Self, BackendError> {
        let envelope = match &launch.credentials {
            // INV-7: with neither, the bare allow-list, as before.
            None if launch.llm_routes.is_empty() => serde_json::to_value(launch.policy),
            None => Ok(serde_json::json!({
                "allow": launch.policy,
                "llm_routes": launch.llm_routes,
            })),
            Some(credentials) => {
                let (credentials_val, forge_val) = credentials.envelope();
                let mut map = serde_json::Map::new();
                map.insert(
                    "allow".to_owned(),
                    serde_json::to_value(launch.policy).map_err(|e| BackendError::Spawn(e.to_string()))?,
                );
                map.insert(
                    "llm_routes".to_owned(),
                    serde_json::to_value(&launch.llm_routes).map_err(|e| BackendError::Spawn(e.to_string()))?,
                );
                map.insert("credentials".to_owned(), credentials_val);
                if let Some(forge) = forge_val {
                    map.insert("forge".to_owned(), forge);
                }
                Ok(serde_json::Value::Object(map))
            }
        };
        let policy = envelope
            .and_then(|envelope| serde_json::to_vec(&envelope))
            .map_err(|err| BackendError::Spawn(format!("egress proxy did not start: encode policy: {err}")))?;
        let cid = match &launch.listen {
            ProxyListen::Vsock { cid } => *cid,
            // A bind failure on the unix socket is not a port clash: no retry.
            ProxyListen::Unix { socket } => {
                let mut args = vec!["--unix".to_owned(), socket.to_string_lossy().into_owned()];
                let llm_port = if launch.serves_http() {
                    let llm_sock = launch.llm_socket.clone().unwrap_or_else(|| {
                        let mut s = socket.clone();
                        s.set_extension("llm.sock");
                        s
                    });
                    args.push("--llm-unix".to_owned());
                    args.push(llm_sock.to_string_lossy().into_owned());
                    Some(LLM_VSOCK_PORT)
                } else {
                    None
                };
                return match start_once(launch, &args, EGRESS_VSOCK_PORT, llm_port, &policy, on_spawn) {
                    Ok(handle) => Ok(handle),
                    Err(StartFailure::AddrInUse(why) | StartFailure::Other(why)) => {
                        Err(BackendError::Spawn(format!("egress proxy did not start: {why}")))
                    }
                };
            }
        };
        let mut last = String::new();
        for attempt in 1..=PORT_ATTEMPTS {
            let port = random_proxy_port();
            let mut args = vec![
                "--vsock-port".to_owned(),
                port.to_string(),
                "--peer-cid".to_owned(),
                cid.to_string(),
            ];
            let llm_port = if launch.serves_http() {
                let mut lp = random_proxy_port();
                while lp == port {
                    lp = random_proxy_port();
                }
                args.push("--llm-vsock-port".to_owned());
                args.push(lp.to_string());
                Some(lp)
            } else {
                None
            };
            match start_once(launch, &args, port, llm_port, &policy, on_spawn) {
                Ok(handle) => return Ok(handle),
                Err(StartFailure::AddrInUse(why)) => {
                    tracing::debug!(attempt, port, "egress proxy port in use; retrying");
                    last = why;
                }
                Err(StartFailure::Other(why)) => {
                    return Err(BackendError::Spawn(format!("egress proxy did not start: {why}")));
                }
            }
        }
        Err(BackendError::Spawn(format!(
            "egress proxy did not start: no free vsock port after {PORT_ATTEMPTS} attempts: {last}"
        )))
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A random vsock port in `49152..=2^31-1`.
fn random_proxy_port() -> u32 {
    #[allow(clippy::cast_possible_truncation, reason = "any 32 random bits will do")]
    let bits = Uuid::new_v4().as_u128() as u32;
    PORT_MIN + bits % (PORT_MAX - PORT_MIN + 1)
}

/// The vsock port the guest relay dials for LLM proxy under vfkit.
pub(crate) const LLM_VSOCK_PORT: u32 = 5002;

/// A target for wrapping a guest command in the egress relay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayTarget<'a> {
    pub(crate) program: &'a Path,
    pub(crate) port: u32,
    pub(crate) llm_port: Option<u32>,
    /// `<owner>/<repo>` of each repository the guest's git reaches through the forge route.
    pub(crate) forge_targets: &'a [String],
}

impl<'a> From<(&'a Path, u32)> for RelayTarget<'a> {
    fn from((program, port): (&'a Path, u32)) -> Self {
        Self {
            program,
            port,
            llm_port: None,
            forge_targets: &[],
        }
    }
}

impl<'a> From<(&'a Path, u32, Option<u32>)> for RelayTarget<'a> {
    fn from((program, port, llm_port): (&'a Path, u32, Option<u32>)) -> Self {
        Self {
            program,
            port,
            llm_port,
            forge_targets: &[],
        }
    }
}

impl<'a> RelayTarget<'a> {
    /// The relay for `launch`'s running `proxy`: its ports, and the forge targets of a credentialed run.
    pub(crate) fn for_proxy(launch: &'a EgressLaunch<'_>, proxy: &ProxyHandle) -> Self {
        Self {
            program: launch.relay_program,
            port: proxy.port(),
            llm_port: proxy.llm_port(),
            forge_targets: launch.forge_targets(),
        }
    }
}

/// The guest command in proxy mode: the relay wrapper around `rest` (the job, or the agent-mode
/// invocation).
pub(crate) fn egress_relay_argv(target: &RelayTarget<'_>, rest: &[String]) -> Vec<String> {
    let mut argv = vec![
        target.program.to_string_lossy().into_owned(),
        "egress-relay".to_owned(),
        "--vsock-port".to_owned(),
        target.port.to_string(),
    ];
    if let Some(lp) = target.llm_port {
        argv.push("--llm-vsock-port".to_owned());
        argv.push(lp.to_string());
        // The relay refuses a forge target without the LLM listener, and the proxy serves the route only there.
        for repo in target.forge_targets {
            argv.push("--forge-target".to_owned());
            argv.push(repo.clone());
        }
    }
    argv.push("--".to_owned());
    argv.extend(rest.iter().cloned());
    argv
}

/// The guest command in ACP mode: `sandy-agent acp-bridge --vsock-listen <port> -- <rest>`.
pub(crate) fn acp_bridge_argv(program: &Path, port: u32, rest: &[String]) -> Vec<String> {
    let mut argv = vec![
        program.to_string_lossy().into_owned(),
        "acp-bridge".to_owned(),
        "--vsock-listen".to_owned(),
        port.to_string(),
        "--".to_owned(),
    ];
    argv.extend(rest.iter().cloned());
    argv
}

/// The guest command in memory-relay mode: `sandy-agent memory-relay --vsock-port <port> -- <rest>`.
pub(crate) fn memory_relay_argv(program: &Path, port: u32, rest: &[String]) -> Vec<String> {
    let mut argv = vec![
        program.to_string_lossy().into_owned(),
        "memory-relay".to_owned(),
        "--vsock-port".to_owned(),
        port.to_string(),
        "--".to_owned(),
    ];
    argv.extend(rest.iter().cloned());
    argv
}

/// The guest command: the job, optionally behind `acp-bridge`, optionally behind the sandbox agent
/// in agent mode, optionally behind `memory-relay` so `127.0.0.1:5005` is bound before the job
/// starts, and behind the egress relay in proxy mode (outermost, so the relay's proxy and LLM
/// base-URL variables reach the agent, ACP bridge, and harness).
pub(crate) fn console_command<'a>(
    job: &[String],
    env: &[(String, String)],
    agent: Option<&Path>,
    relay: Option<RelayTarget<'a>>,
    acp: Option<(&Path, u32)>,
    memory: Option<(&Path, u32)>,
) -> Vec<String> {
    let job_or_acp = match acp {
        Some((program, port)) => acp_bridge_argv(program, port, job),
        None => job.to_vec(),
    };
    let with_agent = match agent {
        Some(program) => agent_command_argv(program, AGENT_VSOCK_PORT, &job_or_acp, env),
        None => job_or_acp,
    };
    let with_memory = match memory {
        Some((program, port)) => memory_relay_argv(program, port, &with_agent),
        None => with_agent,
    };
    match relay {
        Some(target) => egress_relay_argv(&target, &with_memory),
        None => with_memory,
    }
}

/// Spawn the proxy with `args` (the `--vsock-port`/`--peer-cid` or `--unix` listen flags), report `port` as the
/// relay's port, and wait for `READY`.
fn start_once(
    launch: &EgressLaunch<'_>,
    args: &[String],
    port: u32,
    llm_port: Option<u32>,
    policy: &[u8],
    on_spawn: &mut dyn FnMut(u32) -> std::io::Result<()>,
) -> Result<ProxyHandle, StartFailure> {
    let mut command = Command::new(&launch.bin);
    // Sanitized environment: PATH only, never the forge token or any other secret.
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    if launch.credentials.is_some() {
        command.envs(launch.root_store_env.iter().map(|(name, value)| (name, value)));
    }
    let child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| StartFailure::Other(format!("spawn `{}`: {err}", launch.bin.display())))?;
    // Reported before the wait for READY below: a kill during it must still leave a record of the proxy.
    // A credentialed proxy may hold leases from its start-up fetch on, so every stop below gets the grace too.
    let stop_grace = launch.credentials.as_ref().map(|_| launch.stop_grace);
    let mut handle = ProxyHandle {
        child,
        port,
        llm_port,
        stop_grace,
    };
    // A record that cannot take the proxy stops it (the handle kills on drop) and fails the start (#676).
    if let Err(err) = on_spawn(handle.child.id()) {
        return Err(StartFailure::Other(crate::orphans::unrecorded_message(&err)));
    }

    // The policy goes on stdin, then stdin closes (the thread owns it and drops it): the proxy waits
    // for EOF. The write runs on a thread so the READY deadline bounds a proxy that never reads it:
    // a policy bigger than the pipe buffer would otherwise block `write_all` here for good. Killing
    // the proxy closes the pipe and ends the thread.
    if let Some(mut stdin) = handle.child.stdin.take() {
        let policy = policy.to_vec();
        std::thread::spawn(move || {
            if let Err(err) = stdin.write_all(&policy) {
                // A proxy that died at once surfaces below with its own stderr.
                tracing::debug!(%err, "write egress policy to proxy stdin");
            }
        });
    }

    let stderr = Arc::new(Mutex::new(Vec::new()));
    let (stderr_done, stderr_eof) = mpsc::channel();
    if let Some(pipe) = handle.child.stderr.take() {
        let sink = Arc::clone(&stderr);
        std::thread::spawn(move || {
            drain_stderr(pipe, &sink);
            let _ = stderr_done.send(());
        });
    }
    let (line_tx, line_rx) = mpsc::channel();
    if let Some(pipe) = handle.child.stdout.take() {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut line = String::new();
            let first = reader.read_line(&mut line).map(|n| (n > 0).then_some(line));
            let _ = line_tx.send(first);
            // Keep draining so the proxy never blocks or takes SIGPIPE on a later write.
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        });
    }

    let tail = || {
        let _ = stderr_eof.recv_timeout(REAP_GRACE);
        let buf = stderr.lock().map(|b| b.clone()).unwrap_or_default();
        String::from_utf8_lossy(&buf).trim().to_owned()
    };
    let ready_wait = launch.ready_wait();
    match line_rx.recv_timeout(ready_wait) {
        Ok(Ok(Some(line))) if line.trim() == "READY" => Ok(handle),
        Ok(Ok(Some(line))) => {
            handle.kill();
            Err(StartFailure::Other(format!(
                "expected READY, got `{}`; stderr: {}",
                line.trim(),
                tail()
            )))
        }
        Ok(Ok(None) | Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            // Stdout closed with no READY: the proxy exited (or closed its stdout).
            let status = wait_briefly(&mut handle.child);
            let why = tail();
            handle.kill();
            if why.contains(ADDR_IN_USE) {
                Err(StartFailure::AddrInUse(why))
            } else {
                Err(StartFailure::Other(format!(
                    "exited ({status}) before READY; stderr: {why}"
                )))
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            handle.kill();
            Err(StartFailure::Other(format!(
                "no READY within {ready_wait:?}; stderr: {}",
                tail()
            )))
        }
    }
}

/// Wait up to [`REAP_GRACE`] for `child` to exit; describe its status.
fn wait_briefly(child: &mut Child) -> String {
    let deadline = std::time::Instant::now() + REAP_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return status
                    .code()
                    .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit status {c}"));
            }
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => return "still running".to_owned(),
            Err(err) => return format!("wait failed: {err}"),
        }
    }
}

/// Read `pipe` to EOF, logging each line at debug level and keeping the last [`STDERR_CAP`] bytes in
/// `sink`. Draining also stops a chatty proxy from blocking on a full pipe.
fn drain_stderr(pipe: impl Read, sink: &Mutex<Vec<u8>>) {
    let mut reader = BufReader::new(pipe);
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
        tracing::debug!(target: "sandy_egress_proxy", "{}", String::from_utf8_lossy(&line).trim_end());
        if let Ok(mut buf) = sink.lock() {
            buf.extend_from_slice(&line);
            if buf.len() > STDERR_CAP {
                let excess = buf.len() - STDERR_CAP;
                buf.drain(..excess);
            }
        }
        line.clear();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use anyhow::Context;
    use sandy_api::egress::EgressRule;

    use super::*;

    /// How long a stub that prints READY at once may take to start (#624). Generous on purpose: the wait ends the
    /// moment READY arrives, so it costs nothing on a quiet host and keeps a loaded one from failing the test.
    pub(crate) const PROXY_STARTS: Duration = Duration::from_secs(30);

    /// The READY deadline of a stub that never prints READY (#624). The stub writes its pid file as its first act, and
    /// the test reads it after the start fails, so the deadline must outlast a loaded host's shell start-up: at 300 ms
    /// the proxy was killed before the pid file existed and the read failed with ENOENT.
    pub(crate) const NEVER_READY: Duration = Duration::from_secs(3);

    /// Write an executable `/bin/sh` stub into `dir`.
    pub(crate) fn stub(dir: &Path, name: &str, body: &str) -> anyhow::Result<PathBuf> {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).context("write stub")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).context("chmod stub")?;
        Ok(path)
    }

    /// #666: the proxy's pid is reported as soon as it spawns, before the wait for `READY`, so a kill during that wait
    /// still leaves a record of it. The stub marks the moment it is about to print `READY`.
    #[test]
    fn the_proxy_is_reported_when_it_spawns_before_it_is_ready() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let about_to_be_ready = dir.path().join("about-to-be-ready");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat >/dev/null; sleep 0.4; : > {}; echo READY; exec sleep 30",
                about_to_be_ready.display()
            ),
        )?;
        let allow = policy();
        let launch = launch(&allow, bin, PROXY_STARTS);
        let mut reported = Vec::new();
        let mut ready_was_near = true;

        let handle = launch
            .start_recorded(&mut |pid| {
                reported.push(pid);
                ready_was_near = about_to_be_ready.exists();
                Ok(())
            })
            .context("start")?;

        assert_eq!(reported, vec![handle.pid()], "one report, with the proxy's pid");
        assert!(!ready_was_near, "the report came before the proxy was ready");
        Ok(())
    }

    /// Whether process `pid` is gone within two seconds (it may be a moment from reaped).
    pub(crate) fn gone_within_two_seconds(pid: u32) -> bool {
        let Some(pid) = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw) else {
            return true;
        };
        for _ in 0..40 {
            if rustix::process::test_kill_process(pid).is_err() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// #676: a proxy the box record cannot take is stopped and fails the start. Left running, it would outlive a
    /// killed host with nothing naming it.
    #[test]
    fn a_proxy_that_cannot_be_recorded_is_stopped_and_fails_the_start() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = stub(dir.path(), "proxy", "cat >/dev/null; echo READY; exec sleep 30")?;
        let allow = policy();
        let launch = launch(&allow, bin, PROXY_STARTS);
        let mut reported = None;

        let result = launch.start_recorded(&mut |pid| {
            reported = Some(pid);
            Err(std::io::Error::other("disk full"))
        });

        let err = result
            .err()
            .context("a proxy that cannot be recorded must fail the start")?;
        assert!(err.to_string().contains("disk full"), "{err}");
        let pid = reported.context("the proxy was reported")?;
        assert!(gone_within_two_seconds(pid), "proxy {pid} must be stopped");
        Ok(())
    }

    fn policy() -> AllowList {
        AllowList {
            rules: vec![EgressRule {
                host: "github.com".to_owned(),
                port: 443,
            }],
        }
    }

    pub(crate) fn launch<'a>(policy: &'a AllowList, bin: PathBuf, deadline: Duration) -> EgressLaunch<'a> {
        EgressLaunch {
            policy,
            listen: ProxyListen::Vsock { cid: 42 },
            relay_program: Path::new("/nix/store/x-sandy-agent/bin/sandy-agent"),
            bin,
            ready_deadline: deadline,
            llm_routes: Vec::new(),
            llm_socket: None,
            credentials: None,
            root_store_env: Vec::new(),
            stop_grace: Duration::ZERO,
        }
    }

    /// Key bytes no other code path produces: finding them anywhere the proxy can be seen means the key leaked.
    const KEY_CANARY: &str = "KEY-CANARY-3b9e";

    /// Credentials whose key file in `dir` holds [`KEY_CANARY`], and whose certificate and CA files hold canaries too.
    pub(crate) fn credentials(dir: &Path) -> anyhow::Result<ProxyCredentials> {
        let write = |name: &str, body: &str| -> anyhow::Result<PathBuf> {
            let path = dir.join(name);
            std::fs::write(&path, body).with_context(|| format!("write {name}"))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).context("chmod")?;
            Ok(path)
        };
        Ok(ProxyCredentials {
            broker_url: "https://broker.example:8443".to_owned(),
            ca_path: write("ca.pem", "CA-CANARY")?,
            client_cert_path: write("cert.pem", "CERT-CANARY")?,
            client_key_path: write("key.pem", KEY_CANARY)?,
            run_id: "job-1".to_owned(),
            profile: Some("dev".to_owned()),
            forge: Some(ForgeProxyTarget {
                target: "github-main".to_owned(),
                repos: vec!["acme/widget".to_owned(), "acme/gadget".to_owned()],
                permissions: [("contents", "read"), ("metadata", "read")]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            }),
            llm_routes: Vec::new(),
            max_run_secs: None,
        })
    }

    /// Block 7: a credentialed proxy gets the `credentials` and `forge` envelope with paths only, listens for the forge
    /// route with no LLM route, and keeps the host's root-store variable. No key, certificate or token bytes reach its
    /// stdin, argv or environment (INV-1, INV-2); the envelope parses with the proxy's own types.
    #[test]
    fn a_credentialed_proxy_gets_paths_only_and_the_forge_route() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let seen = dir.path().join("seen");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat > {seen}.stdin; echo \"$@\" > {seen}.args; env | sort > {seen}.env; echo READY; exec sleep 30",
                seen = seen.display()
            ),
        )?;
        let allow = policy();
        let creds = credentials(dir.path())?;
        let mut launch = launch(&allow, bin, PROXY_STARTS).with_credentials(creds.clone());
        launch.root_store_env = vec![("SSL_CERT_FILE", OsString::from("/etc/ssl/certs/ca-bundle.crt"))];
        let mut handle = launch.start()?;
        let llm_port = handle
            .llm_port()
            .context("the forge route needs the plain-HTTP listener")?;
        handle.kill();

        let stdin = std::fs::read_to_string(dir.path().join("seen.stdin"))?;
        let args = std::fs::read_to_string(dir.path().join("seen.args"))?;
        let env = std::fs::read_to_string(dir.path().join("seen.env"))?;
        for (what, text) in [("stdin", &stdin), ("argv", &args), ("environment", &env)] {
            for canary in [KEY_CANARY, "CERT-CANARY", "CA-CANARY"] {
                anyhow::ensure!(!text.contains(canary), "{canary} reached the proxy's {what}");
            }
        }
        // Positive control: the scan finds a canary where one is.
        anyhow::ensure!(std::fs::read_to_string(&creds.client_key_path)?.contains(KEY_CANARY));

        let envelope: serde_json::Value = serde_json::from_str(&stdin).context("envelope json")?;
        assert_eq!(serde_json::from_value::<AllowList>(envelope["allow"].clone())?, allow);
        let config: sandy_egress_proxy::credential::CredentialsConfig =
            serde_json::from_value(envelope["credentials"].clone()).context("the proxy's credentials type")?;
        config.validate().context("the proxy's envelope rules")?;
        assert_eq!(config.client_key_path, creds.client_key_path);
        assert_eq!(config.run_id, "job-1");
        assert_eq!(config.profile.as_deref(), Some("dev"));
        assert_eq!(config.max_run_secs, None, "a run that may be attached gets no ceiling");
        let [route] = config.routes.as_slice() else {
            anyhow::bail!("one forge route, got {:?}", config.routes);
        };
        assert_eq!(route.prefix, "/forge");
        assert_eq!(route.target, "github-main");
        assert_eq!(
            route.scope.repositories.as_deref(),
            Some(&["widget".to_owned(), "gadget".to_owned()][..])
        );
        assert_eq!(
            route.scope.permissions.as_ref().map(|p| p.get("contents").cloned()),
            Some(Some("read".to_owned())),
            "permissions are always sent"
        );
        let forge: sandy_egress_proxy::forge::ForgeConfig =
            serde_json::from_value(envelope["forge"].clone()).context("the proxy's forge type")?;
        let scope = sandy_egress_proxy::forge::ForgeScope::new(&forge, &route.scope).context("forge scope")?;
        assert!(!scope.write());

        assert!(
            args.contains(&format!("--llm-vsock-port {llm_port}")),
            "listener flag: {args}"
        );
        assert!(
            env.lines().any(|l| l == "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"),
            "root store: {env}"
        );
        Ok(())
    }

    /// INV-7: a proxy with no credentials keeps the environment it had: PATH only, never the root-store variables.
    #[test]
    fn a_proxy_without_credentials_gets_no_root_store_variables() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let seen = dir.path().join("seen.env");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat >/dev/null; env | sort > {}; echo READY; exec sleep 30",
                seen.display()
            ),
        )?;
        let allow = policy();
        let mut launch = launch(&allow, bin, PROXY_STARTS);
        launch.root_store_env = vec![("SSL_CERT_FILE", OsString::from("/etc/ssl/certs/ca-bundle.crt"))];
        let mut handle = launch.start()?;
        assert_eq!(handle.llm_port(), None);
        handle.kill();
        let env = std::fs::read_to_string(&seen)?;
        assert!(!env.contains("SSL_CERT_FILE"), "{env}");
        Ok(())
    }

    /// #954: the proxy fetches its lease before `READY`, and one broker call may take 10 s, longer than the 5 s
    /// `READY` deadline. A broker that answers after 6 s must not fail the start.
    #[test]
    fn a_credentialed_proxy_slower_than_the_plain_ready_deadline_still_starts() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = stub(
            dir.path(),
            "proxy",
            "cat >/dev/null; sleep 6; echo READY; exec sleep 30",
        )?;
        let allow = policy();
        let launch = launch(&allow, bin, READY_DEADLINE).with_credentials(credentials(dir.path())?);
        let mut handle = launch
            .start()
            .context("a 6 s fetch is inside the credentialed READY wait")?;
        handle.kill();
        Ok(())
    }

    /// The marker a stub writes from its SIGTERM trap once it has "released" its leases.
    fn releasing_stub(dir: &Path, marker: &Path) -> anyhow::Result<PathBuf> {
        // A trap runs between commands, so the wait is many short sleeps, not one long one.
        stub(
            dir,
            "proxy",
            &format!(
                "trap 'sleep 0.5; : > {}; exit 0' TERM; cat >/dev/null; echo READY; while :; do sleep 0.05; done",
                marker.display()
            ),
        )
    }

    /// #954 (Block 4 review): stopping a credentialed proxy sends SIGTERM and waits for it, so its lease release runs
    /// before the kill. This drives the backend's own stop, not a signal sent by the test.
    #[test]
    fn stopping_a_credentialed_proxy_lets_it_release_before_it_is_killed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let released = dir.path().join("released");
        let bin = releasing_stub(dir.path(), &released)?;
        let allow = policy();
        let launch = launch(&allow, bin, PROXY_STARTS).with_credentials(credentials(dir.path())?);
        let handle = launch.start()?;
        drop(handle);
        assert!(released.exists(), "the proxy's SIGTERM handler ran to the end");
        Ok(())
    }

    /// A credentialed proxy that ignores SIGTERM is killed once the grace ends: a stop is bounded.
    #[test]
    fn a_credentialed_proxy_that_ignores_sigterm_is_killed_after_the_grace() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = stub(
            dir.path(),
            "proxy",
            "trap '' TERM; cat >/dev/null; echo READY; exec sleep 30",
        )?;
        let allow = policy();
        let mut launch = launch(&allow, bin, PROXY_STARTS).with_credentials(credentials(dir.path())?);
        launch.stop_grace = Duration::from_millis(500);
        let mut handle = launch.start()?;
        let pid = handle.pid();
        let started = Instant::now();
        handle.kill();
        assert!(started.elapsed() >= Duration::from_millis(500), "the grace was given");
        assert!(gone_within_two_seconds(pid), "proxy {pid} must be killed");
        Ok(())
    }

    /// INV-7: a proxy with no credentials holds no lease and is killed at once, as before.
    #[test]
    fn a_proxy_without_credentials_is_killed_without_a_grace() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let released = dir.path().join("released");
        let bin = releasing_stub(dir.path(), &released)?;
        let allow = policy();
        let handle = launch(&allow, bin, PROXY_STARTS).start()?;
        drop(handle);
        assert!(!released.exists(), "no SIGTERM for a proxy without credentials");
        Ok(())
    }

    /// The default stop grace covers the release of every lease, twice, plus a margin: 30 s for the forge lease.
    #[test]
    fn the_stop_grace_covers_two_broker_calls_per_lease_and_a_margin() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let allow = policy();
        let launch =
            launch(&allow, PathBuf::from("/bin/true"), READY_DEADLINE).with_credentials(credentials(dir.path())?);
        assert_eq!(launch.stop_grace, Duration::from_secs(30));
        assert_eq!(launch.ready_wait(), Duration::from_secs(15));
        Ok(())
    }

    /// Block 5's relay rewrites git to the forge route only for the targets it is given.
    #[test]
    fn the_relay_gets_a_forge_target_flag_per_repository() {
        let targets = ["acme/widget".to_owned(), "acme/gadget".to_owned()];
        let relay = RelayTarget {
            program: Path::new("/p/sandy-agent"),
            port: 50000,
            llm_port: Some(5002),
            forge_targets: &targets,
        };
        assert_eq!(
            console_command(&["true".to_owned()], &[], None, Some(relay), None, None),
            [
                "/p/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "50000",
                "--llm-vsock-port",
                "5002",
                "--forge-target",
                "acme/widget",
                "--forge-target",
                "acme/gadget",
                "--",
                "true"
            ]
        );
    }

    fn alive(pid: &str) -> bool {
        Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[test]
    fn the_proxy_port_stays_in_the_dynamic_range() {
        for _ in 0..10_000 {
            let port = random_proxy_port();
            assert!((PORT_MIN..=PORT_MAX).contains(&port), "port {port}");
        }
    }

    #[test]
    fn the_relay_wraps_the_rest_as_one_flat_argv() {
        let rest = ["sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()];
        assert_eq!(
            egress_relay_argv(&(Path::new("/p/sandy-agent"), 50000).into(), &rest),
            [
                "/p/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "50000",
                "--",
                "sh",
                "-c",
                "echo hi"
            ]
        );
        assert_eq!(
            egress_relay_argv(&(Path::new("/p/sandy-agent"), 50000, Some(5002)).into(), &rest),
            [
                "/p/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "50000",
                "--llm-vsock-port",
                "5002",
                "--",
                "sh",
                "-c",
                "echo hi"
            ]
        );
    }

    #[test]
    fn console_command_should_nest_egress_relay_around_acp_bridge() {
        let program = Path::new("/p/sandy-agent");
        let job = ["claude-agent-acp".to_owned(), "--stdio".to_owned()];
        let relay = Some((program, 5001, Some(5002)).into());
        let cmd = console_command(&job, &[], None, relay, Some((program, 5003)), None);
        assert_eq!(
            cmd,
            [
                "/p/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "5001",
                "--llm-vsock-port",
                "5002",
                "--",
                "/p/sandy-agent",
                "acp-bridge",
                "--vsock-listen",
                "5003",
                "--",
                "claude-agent-acp",
                "--stdio"
            ]
        );
    }

    /// The proxy gets the policy as JSON on stdin, `--vsock-port`/`--peer-cid` on argv, and an
    /// environment holding PATH only.
    #[test]
    fn the_proxy_gets_the_policy_on_stdin_and_a_sanitized_environment() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let seen = dir.path().join("seen");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat > {seen}.stdin; echo \"$@\" > {seen}.args; env | sort > {seen}.env; echo READY; exec sleep 30",
                seen = seen.display()
            ),
        )?;
        let allow = policy();
        let mut handle = launch(&allow, bin, PROXY_STARTS).start()?;
        let port = handle.port();
        assert_eq!(handle.exited(), None, "a live proxy has not exited");
        handle.kill();
        let stdin = std::fs::read_to_string(dir.path().join("seen.stdin"))?;
        assert_eq!(serde_json::from_str::<AllowList>(&stdin).context("policy json")?, allow);
        let args = std::fs::read_to_string(dir.path().join("seen.args"))?;
        assert_eq!(args.trim(), format!("--vsock-port {port} --peer-cid 42"));
        let env = std::fs::read_to_string(dir.path().join("seen.env"))?;
        for line in env.lines() {
            let name = line.split('=').next().unwrap_or_default();
            assert!(
                matches!(name, "PATH" | "PWD" | "SHLVL" | "_" | "OLDPWD"),
                "unexpected variable in the proxy environment: {line}"
            );
        }
        Ok(())
    }

    /// The `READY` deadline bounds the WHOLE start, including the policy write: a proxy that never
    /// reads stdin, given a policy bigger than the pipe buffer, must fail as "no READY", not block
    /// the launch thread in `write_all` forever (decisions 2 and 3).
    #[test]
    fn a_proxy_that_never_reads_stdin_is_still_bounded_by_the_ready_deadline() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let pidfile = dir.path().join("pid");
        // Never reads stdin and never prints READY.
        let bin = stub(
            dir.path(),
            "proxy",
            &format!("echo $$ > {}; exec sleep 30", pidfile.display()),
        )?;
        // ~450 KiB of JSON, several times a 64 KiB pipe buffer.
        let huge: &'static AllowList = Box::leak(Box::new(AllowList {
            rules: (0..4000)
                .map(|i| EgressRule {
                    host: format!("{i:0>100}.example"),
                    port: 443,
                })
                .collect(),
        }));
        let launch = launch(huge, bin, NEVER_READY);
        // Run the start on its own thread so a regression fails this test instead of hanging it.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(launch.start().err());
        });
        let err = rx
            .recv_timeout(Duration::from_secs(20))
            .context("start() blocked past the READY deadline: the policy write is not bounded")?;
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(
            message.starts_with("egress proxy did not start: no READY within"),
            "{message}"
        );
        let pid = std::fs::read_to_string(&pidfile)?;
        assert!(!alive(pid.trim()), "the stuck proxy must be killed");
        Ok(())
    }

    #[test]
    fn no_ready_in_time_is_a_spawn_error_and_the_proxy_is_killed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let pidfile = dir.path().join("pid");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!("echo $$ > {}; cat >/dev/null; exec sleep 30", pidfile.display()),
        )?;
        let allow = policy();
        let started = std::time::Instant::now();
        let err = launch(&allow, bin, NEVER_READY).start().err();
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(
            message.starts_with("egress proxy did not start: no READY within"),
            "{message}"
        );
        let pid = std::fs::read_to_string(&pidfile)?;
        assert!(!alive(pid.trim()), "the stuck proxy must be killed");
        Ok(())
    }

    #[test]
    fn a_malformed_policy_exit_is_a_spawn_error_with_the_proxy_stderr() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = stub(dir.path(), "proxy", "cat >/dev/null; echo 'bad policy' >&2; exit 2")?;
        let allow = policy();
        let err = launch(&allow, bin, PROXY_STARTS).start().err();
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(message.contains("exit status 2"), "{message}");
        assert!(message.contains("bad policy"), "{message}");
        Ok(())
    }

    #[test]
    fn a_missing_binary_is_a_spawn_error() -> anyhow::Result<()> {
        let allow = policy();
        let err = launch(&allow, PathBuf::from("/nonexistent/sandy-egress-proxy"), READY_DEADLINE)
            .start()
            .err();
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(message.starts_with("egress proxy did not start: spawn"), "{message}");
        Ok(())
    }

    /// EADDRINUSE retries with a new port: the stub refuses the first two ports, then serves.
    #[test]
    fn a_taken_port_is_retried_with_a_new_one() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let count = dir.path().join("count");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat >/dev/null; echo x >> {c}; if [ $(wc -l < {c}) -le 2 ]; then echo 'Address already in use (os \
                 error 98)' >&2; exit 2; fi; echo READY; exec sleep 30",
                c = count.display()
            ),
        )?;
        let allow = policy();
        let mut handle = launch(&allow, bin, PROXY_STARTS).start()?;
        handle.kill();
        assert_eq!(std::fs::read_to_string(&count)?.lines().count(), 3);
        Ok(())
    }

    #[test]
    fn eight_taken_ports_give_up() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let count = dir.path().join("count");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat >/dev/null; echo x >> {}; echo 'Address already in use' >&2; exit 2",
                count.display()
            ),
        )?;
        let allow = policy();
        let err = launch(&allow, bin, PROXY_STARTS).start().err();
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(message.contains("no free vsock port after 8 attempts"), "{message}");
        assert_eq!(std::fs::read_to_string(&count)?.lines().count(), PORT_ATTEMPTS);
        Ok(())
    }

    /// #405: the vfkit variant listens on a unix socket, has no CID or vsock port, and reports the constant
    /// relay port.
    #[test]
    fn a_unix_proxy_gets_the_socket_flag_only_and_reports_the_constant_port() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let seen = dir.path().join("seen");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat > {seen}.stdin; echo \"$@\" > {seen}.args; echo READY; exec sleep 30",
                seen = seen.display()
            ),
        )?;
        let allow = policy();
        let socket = dir.path().join("eg-0123456789ab.sock");
        let mut launch = launch(&allow, bin, PROXY_STARTS);
        launch.listen = ProxyListen::Unix { socket: socket.clone() };
        assert_eq!(launch.unix_socket(), Some(socket.as_path()));
        let mut handle = launch.start()?;
        assert_eq!(handle.port(), EGRESS_VSOCK_PORT);
        assert_eq!(handle.port(), 5001);
        handle.kill();
        let args = std::fs::read_to_string(dir.path().join("seen.args"))?;
        assert_eq!(args.trim(), format!("--unix {}", socket.display()));
        let stdin = std::fs::read_to_string(dir.path().join("seen.stdin"))?;
        assert_eq!(serde_json::from_str::<AllowList>(&stdin).context("policy json")?, allow);
        Ok(())
    }

    /// #405: a bind failure on the unix socket is not retried like a vsock port clash, even when its
    /// stderr says "Address already in use" (a stale socket file prints it too).
    #[test]
    fn a_unix_bind_failure_is_not_retried() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let count = dir.path().join("count");
        let bin = stub(
            dir.path(),
            "proxy",
            &format!(
                "cat >/dev/null; echo x >> {}; echo 'bind /x.sock: Address already in use' >&2; exit 2",
                count.display()
            ),
        )?;
        let allow = policy();
        let mut launch = launch(&allow, bin, PROXY_STARTS);
        launch.listen = ProxyListen::Unix {
            socket: dir.path().join("eg.sock"),
        };
        let err = launch.start().err();
        let Some(BackendError::Spawn(message)) = err else {
            anyhow::bail!("expected Spawn, got {err:?}");
        };
        assert!(message.starts_with("egress proxy did not start:"), "{message}");
        assert!(message.contains("Address already in use"), "{message}");
        assert_eq!(std::fs::read_to_string(&count)?.lines().count(), 1, "one attempt only");
        Ok(())
    }

    /// #404: the console command in console-only proxy mode is the relay wrapper around the job.
    #[test]
    fn the_console_command_wraps_a_console_only_job_in_the_relay() {
        let job = [
            "sh".to_string(),
            "-c".to_string(),
            "curl https://github.com".to_string(),
        ];
        let program = Path::new("/nix/store/a-sandy-agent/bin/sandy-agent");
        assert_eq!(
            console_command(&job, &[], None, Some((program, 50123).into()), None, None),
            [
                "/nix/store/a-sandy-agent/bin/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "50123",
                "--",
                "sh",
                "-c",
                "curl https://github.com"
            ]
        );
    }

    /// #404: in agent mode the relay is outermost and the agent invocation is its `<rest>`.
    #[test]
    fn the_console_command_wraps_the_agent_invocation_in_the_relay() {
        let job = ["sh".to_string(), "-c".to_string(), "env".to_string()];
        let program = Path::new("/nix/store/a-sandy-agent/bin/sandy-agent");
        assert_eq!(
            console_command(&job, &[], Some(program), Some((program, 50123).into()), None, None),
            [
                "/nix/store/a-sandy-agent/bin/sandy-agent",
                "egress-relay",
                "--vsock-port",
                "50123",
                "--",
                "/nix/store/a-sandy-agent/bin/sandy-agent",
                "--vsock-listen",
                "5000",
                "--",
                "sh",
                "-c",
                "env"
            ]
        );
        let env = [("SANDY_HISTORY_LINES".to_string(), "250".to_string())];
        assert_eq!(
            console_command(&job, &env, Some(program), None, None, None)[..2],
            ["env", "SANDY_HISTORY_LINES=250"],
            "the job env reaches the agent through the console command"
        );
        assert_eq!(
            console_command(&job, &[], None, None, None, None),
            job,
            "no agent, no proxy: the job unchanged"
        );
        assert_eq!(
            console_command(&job, &[], Some(program), None, None, Some((program, 5005))),
            [
                "/nix/store/a-sandy-agent/bin/sandy-agent",
                "memory-relay",
                "--vsock-port",
                "5005",
                "--",
                "/nix/store/a-sandy-agent/bin/sandy-agent",
                "--vsock-listen",
                "5000",
                "--",
                "sh",
                "-c",
                "env"
            ],
            "memory-relay wraps the guest agent and job so 127.0.0.1:5005 is ready before boot"
        );
    }

    #[test]
    fn an_exited_proxy_reports_its_status_and_a_live_one_does_not() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let bin = stub(dir.path(), "proxy", "cat >/dev/null; echo READY; exit 3")?;
        let allow = policy();
        let mut handle = launch(&allow, bin, PROXY_STARTS).start()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = handle.exited() {
                break status;
            }
            anyhow::ensure!(std::time::Instant::now() < deadline, "proxy never exited");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status, Some(3));
        Ok(())
    }

    #[test]
    fn proxy_credentials_should_emit_broker_llm_routes_and_omit_forge_when_none() -> anyhow::Result<()> {
        let creds = ProxyCredentials {
            broker_url: "https://broker.example:8443".to_owned(),
            ca_path: PathBuf::from("/ca.pem"),
            client_cert_path: PathBuf::from("/cert.pem"),
            client_key_path: PathBuf::from("/key.pem"),
            run_id: "run-42".to_owned(),
            profile: Some("claude".to_owned()),
            forge: None,
            llm_routes: vec![
                BrokerCredentialRoute {
                    prefix: "/anthropic".to_owned(),
                    source: "kv-pool".to_owned(),
                    target: "api.anthropic.com".to_owned(),
                },
                BrokerCredentialRoute {
                    prefix: "/openai".to_owned(),
                    source: "kv".to_owned(),
                    target: "llm.apps.int.kauki.xyz".to_owned(),
                },
            ],
            max_run_secs: Some(3600),
        };

        assert_eq!(creds.lease_count(), 2);

        let (credentials_val, forge_val) = creds.envelope();
        assert!(
            forge_val.is_none(),
            "forge must be None when no forge target is configured"
        );

        let routes = credentials_val["routes"].as_array().expect("routes must be an array");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["prefix"], "/anthropic");
        assert_eq!(routes[0]["source"], "kv-pool");
        assert_eq!(routes[0]["target"], "api.anthropic.com");
        assert_eq!(routes[1]["prefix"], "/openai");
        assert_eq!(routes[1]["source"], "kv");
        assert_eq!(routes[1]["target"], "llm.apps.int.kauki.xyz");
        assert_eq!(credentials_val["max_run_secs"], 3600);

        let allow = policy();
        let bin = PathBuf::from("/bin/true");
        let launch = launch(&allow, bin, PROXY_STARTS).with_credentials(creds);
        assert_eq!(launch.forge_targets(), &[] as &[String]);
        assert_eq!(launch.ready_wait(), PROXY_STARTS + BROKER_CALL_DEADLINE * 2);
        assert_eq!(launch.stop_grace, STOP_GRACE_PER_LEASE * 2 + STOP_GRACE_MARGIN);

        Ok(())
    }

    #[test]
    fn proxy_credentials_should_combine_forge_and_llm_routes_and_scale_lease_count() -> anyhow::Result<()> {
        let creds = ProxyCredentials {
            broker_url: "https://broker.example:8443".to_owned(),
            ca_path: PathBuf::from("/ca.pem"),
            client_cert_path: PathBuf::from("/cert.pem"),
            client_key_path: PathBuf::from("/key.pem"),
            run_id: "run-99".to_owned(),
            profile: Some("dev".to_owned()),
            forge: Some(ForgeProxyTarget {
                target: "github-main".to_owned(),
                repos: vec!["org/repo".to_owned()],
                permissions: [("contents".to_owned(), "write".to_owned())].into(),
            }),
            llm_routes: vec![BrokerCredentialRoute {
                prefix: "/anthropic".to_owned(),
                source: "kv-pool".to_owned(),
                target: "api.anthropic.com".to_owned(),
            }],
            max_run_secs: None,
        };

        assert_eq!(creds.lease_count(), 2);

        let (credentials_val, forge_val) = creds.envelope();
        let forge = forge_val.expect("forge must be present when forge target is configured");
        assert_eq!(forge["targets"], serde_json::json!(["org/repo"]));

        let routes = credentials_val["routes"].as_array().expect("routes array");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["prefix"], "/forge");
        assert_eq!(routes[1]["prefix"], "/anthropic");

        let allow = policy();
        let bin = PathBuf::from("/bin/true");
        let launch = launch(&allow, bin, PROXY_STARTS).with_credentials(creds);
        assert_eq!(launch.forge_targets(), &["org/repo".to_owned()]);
        assert_eq!(launch.ready_wait(), PROXY_STARTS + BROKER_CALL_DEADLINE * 2);

        Ok(())
    }
}
