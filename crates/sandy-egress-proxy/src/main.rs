//! `sandy-egress-proxy`: one unprivileged proxy per VM launch.
//!
//! Reads the policy as JSON on stdin, binds, writes `READY`, then serves
//! CONNECT and/or transparent LLM requests until killed. See `docs/decisions/egress-proxy.md`.

mod conn;

use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use futures_util::FutureExt;
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_api::egress::AllowList;
use sandy_broker_client::BrokerClient;
use sandy_egress_proxy::{
    Policy,
    credential::{self, CredentialSource, CredentialsConfig, Ended, SystemClock, normalize_prefix},
    forge::{self, FORGE_PREFIX, ForgeConfig, ForgeProxy, ForgeScope},
    llm::{BoxedBody, LlmProxy, LlmRoute},
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    signal::unix::SignalKind,
    sync::Semaphore,
};

/// Concurrent connections per run; one over is closed at accept.
const MAX_CONNECTIONS: usize = 256;

/// A listener target for CONNECT or LLM proxy streams.
#[derive(Debug, Clone)]
enum Listen {
    /// Unix domain socket.
    Unix(PathBuf),
    /// Linux vsock port and authorized peer CID.
    #[cfg(target_os = "linux")]
    Vsock {
        /// Vsock port to listen on.
        port: u32,
        /// Authorized peer CID.
        peer_cid: u32,
    },
}

/// Parsed CLI configuration.
#[derive(Debug, Clone)]
struct CliConfig {
    connect_listen: Option<Listen>,
    llm_listen: Option<Listen>,
    allow_insecure_test: bool,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<CliConfig, String> {
    let mut connect_unix = None;
    let mut connect_port = None;
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables, unused_assignments))]
    let mut peer_cid = None;
    let mut llm_unix = None;
    let mut llm_port = None;
    let mut allow_insecure_test = false;

    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--unix" => connect_unix = Some(PathBuf::from(value("--unix")?)),
            "--vsock-port" => {
                connect_port = Some(
                    value("--vsock-port")?
                        .parse::<u32>()
                        .map_err(|e| format!("--vsock-port: {e}"))?,
                );
            }
            "--peer-cid" => {
                peer_cid = Some(
                    value("--peer-cid")?
                        .parse::<u32>()
                        .map_err(|e| format!("--peer-cid: {e}"))?,
                );
            }
            "--llm-unix" => llm_unix = Some(PathBuf::from(value("--llm-unix")?)),
            "--llm-vsock-port" => {
                llm_port = Some(
                    value("--llm-vsock-port")?
                        .parse::<u32>()
                        .map_err(|e| format!("--llm-vsock-port: {e}"))?,
                );
            }
            "--allow-insecure-test" => allow_insecure_test = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let connect_listen = match (connect_unix, connect_port) {
        (Some(path), None) => Some(Listen::Unix(path)),
        #[cfg(target_os = "linux")]
        (None, Some(port)) => {
            let cid = peer_cid.ok_or_else(|| "--vsock-port requires --peer-cid".to_string())?;
            Some(Listen::Vsock { port, peer_cid: cid })
        }
        (None, None) => None,
        _ => return Err("cannot specify both --unix and --vsock-port for CONNECT proxy".into()),
    };

    let llm_listen = match (llm_unix, llm_port) {
        (Some(path), None) => Some(Listen::Unix(path)),
        #[cfg(target_os = "linux")]
        (None, Some(port)) => {
            let cid = peer_cid.ok_or_else(|| "--llm-vsock-port requires --peer-cid".to_string())?;
            Some(Listen::Vsock { port, peer_cid: cid })
        }
        (None, None) => None,
        _ => return Err("cannot specify both --llm-unix and --llm-vsock-port for LLM proxy".into()),
    };

    if connect_listen.is_none() && llm_listen.is_none() {
        return Err(
            "usage: sandy-egress-proxy [--unix <path> | --vsock-port <P>] [--llm-unix <path> | --llm-vsock-port <P>] \
             [--peer-cid <CID>] [--allow-insecure-test]"
                .into(),
        );
    }

    #[cfg(not(target_os = "linux"))]
    let _ = peer_cid;

    Ok(CliConfig {
        connect_listen,
        llm_listen,
        allow_insecure_test,
    })
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawPolicyInput {
    EnvelopeWithLlm {
        #[serde(default)]
        allow: Option<AllowList>,
        llm_routes: Vec<LlmRoute>,
    },
    EnvelopeWithAllow {
        allow: AllowList,
        #[serde(default)]
        llm_routes: Vec<LlmRoute>,
    },
    Bare(AllowList),
    Empty {},
}

/// The parsed stdin policy.
#[derive(Debug)]
struct ParsedPolicy {
    policy: Policy,
    llm_routes: Vec<LlmRoute>,
    credentials: Option<CredentialsConfig>,
    forge: Option<ForgeConfig>,
}

fn parse_policy_json(json: &str) -> Result<ParsedPolicy, String> {
    let mut value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("policy is not valid JSON: {e}"))?;
    // `credentials` and `llm_routes` are parsed on their own and strictly: the untagged envelope
    // below reads any object it cannot match as `Empty {}`, which would start the proxy with no
    // credentials, no routes and no allow-list instead of refusing the envelope. serde's message
    // can quote a value, so only the field name is reported.
    let object = value.as_object_mut();
    let (raw_credentials, raw_routes, raw_forge) = match object {
        Some(o) => (o.remove("credentials"), o.remove("llm_routes"), o.remove("forge")),
        None => (None, None, None),
    };
    let forge: Option<ForgeConfig> = match raw_forge {
        Some(raw) => {
            Some(serde_json::from_value(raw).map_err(|_| "policy forge: needs targets, nothing unknown".to_string())?)
        }
        None => None,
    };
    let credentials = match raw_credentials {
        Some(raw) => {
            let config: CredentialsConfig = serde_json::from_value(raw)
                .map_err(|_| "policy credentials: not a valid credentials envelope".to_string())?;
            config.validate().map_err(|e| format!("policy credentials: {e}"))?;
            Some(config)
        }
        None => None,
    };
    let strict_routes: Option<Vec<LlmRoute>> = match raw_routes {
        Some(raw) => {
            let routes = serde_json::from_value(raw).map_err(|_| {
                "policy llm_routes: each route needs prefix, upstream, auth_header and exactly one of secret_file and \
                 source"
                    .to_string()
            })?;
            // Put an empty list back so the envelope variant chosen below is the same as before.
            if let Some(o) = value.as_object_mut() {
                o.insert("llm_routes".into(), serde_json::Value::Array(Vec::new()));
            }
            Some(routes)
        }
        None => None,
    };
    let input: RawPolicyInput = serde_json::from_value(value).map_err(|e| format!("policy is not valid JSON: {e}"))?;
    let (allow_list, enum_routes) = match input {
        RawPolicyInput::EnvelopeWithLlm { allow, llm_routes } => (allow.unwrap_or_default(), llm_routes),
        RawPolicyInput::EnvelopeWithAllow { allow, llm_routes } => (allow, llm_routes),
        RawPolicyInput::Bare(allow) => (allow, Vec::new()),
        RawPolicyInput::Empty {} => (AllowList::default(), Vec::new()),
    };
    let llm_routes = strict_routes.unwrap_or(enum_routes);
    check_credential_pairing(&llm_routes, credentials.as_ref(), forge.is_some())?;
    if let (Some(forge_config), Some(envelope)) = (&forge, &credentials) {
        // Checked before any lease is minted. Pairing guarantees the forge lease exists.
        let lease = envelope
            .routes
            .iter()
            .find(|r| normalize_prefix(&r.prefix) == FORGE_PREFIX)
            .ok_or_else(|| "policy credentials: no /forge route".to_string())?;
        ForgeScope::new(forge_config, &lease.scope).map_err(|e| format!("policy forge: {e}"))?;
    }
    let policy = Policy::from_allow_list(&allow_list).map_err(|e| e.to_string())?;
    Ok(ParsedPolicy {
        policy,
        llm_routes,
        credentials,
        forge,
    })
}

/// Every broker-sourced LLM route, and the forge route when there is one, has exactly one
/// credentials route with its prefix, and every credentials route serves one: no route without a
/// lease, no lease without a route. With a forge route, no LLM route may sit under `/forge`.
fn check_credential_pairing(
    llm_routes: &[LlmRoute],
    credentials: Option<&CredentialsConfig>,
    forge: bool,
) -> Result<(), String> {
    if forge && llm_routes.iter().any(|r| forge::claims(normalize_prefix(r.prefix()))) {
        return Err("policy llm_routes: no llm route may use the /forge prefix of the forge route".into());
    }
    let sourced: BTreeSet<&str> = llm_routes
        .iter()
        .filter(|r| matches!(r, LlmRoute::Source(_)))
        .map(|r| normalize_prefix(r.prefix()))
        .chain(forge.then_some(FORGE_PREFIX))
        .collect();
    let leased: BTreeSet<&str> = credentials
        .map(|c| c.routes.iter().map(|r| normalize_prefix(&r.prefix)).collect())
        .unwrap_or_default();
    if sourced != leased {
        return Err(
            "policy credentials: every llm route with source broker, and the forge route, needs exactly one \
             credentials route with its prefix, and the reverse"
                .into(),
        );
    }
    Ok(())
}

/// Read the whole policy from stdin, then drop it (closing stdin).
fn read_policy() -> Result<ParsedPolicy, String> {
    let mut json = String::new();
    std::io::stdin()
        .read_to_string(&mut json)
        .map_err(|e| format!("reading policy: {e}"))?;
    parse_policy_json(&json)
}

fn ready() -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(b"READY\n")?;
    out.flush()
}

/// Serve one accepted stream unless the run is at its connection cap.
fn spawn_conn<S>(stream: S, policy: &Arc<Policy>, slots: &Arc<Semaphore>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
        tracing::warn!("connection cap reached; closing at accept");
        return;
    };
    let policy = Arc::clone(policy);
    tokio::spawn(async move {
        conn::handle(stream, policy).await;
        drop(permit);
    });
}

/// The plain-HTTP routes on the LLM listener: the LLM proxy, and `/forge` when the run has one.
struct HttpRoutes {
    llm: LlmProxy,
    forge: Option<ForgeProxy>,
}

impl HttpRoutes {
    async fn handle_request(&self, req: hyper::Request<hyper::body::Incoming>) -> hyper::Response<BoxedBody> {
        // Without a forge config, `/forge` stays the LLM proxy's, as before (INV-7).
        match &self.forge {
            Some(forge) if forge::claims(req.uri().path()) => forge.handle_request(req).await,
            _ => self.llm.handle_request(req).await,
        }
    }
}

/// Serve one accepted LLM HTTP stream.
fn spawn_llm_conn<S>(stream: S, proxy: &Arc<HttpRoutes>, slots: &Arc<Semaphore>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
        tracing::warn!("connection cap reached; closing at accept");
        return;
    };
    let proxy = Arc::clone(proxy);
    tokio::spawn(async move {
        let io = TokioIo::new(stream);
        let service = service_fn(move |req| {
            let proxy = Arc::clone(&proxy);
            async move { Ok::<_, std::convert::Infallible>(proxy.handle_request(req).await) }
        });
        if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
            tracing::debug!("LLM proxy connection closed: {err}");
        }
        drop(permit);
    });
}

/// A failed `accept` (`EMFILE`, `ECONNABORTED`, ...) is not a listener failure:
/// dying would drop every open tunnel. Log, back off, and keep serving.
async fn accept_failed(e: &std::io::Error) {
    tracing::warn!("accept failed: {e}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

enum BoundListener {
    Unix(tokio::net::UnixListener),
    #[cfg(target_os = "linux")]
    Vsock {
        listener: tokio_vsock::VsockListener,
        peer_cid: u32,
    },
}

impl BoundListener {
    fn bind(listen: &Listen) -> Result<Self, String> {
        match listen {
            Listen::Unix(path) => {
                let listener =
                    tokio::net::UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
                Ok(Self::Unix(listener))
            }
            #[cfg(target_os = "linux")]
            Listen::Vsock { port, peer_cid } => {
                let addr = tokio_vsock::VsockAddr::new(tokio_vsock::VMADDR_CID_ANY, *port);
                let listener =
                    tokio_vsock::VsockListener::bind(addr).map_err(|e| format!("bind vsock port {port}: {e}"))?;
                Ok(Self::Vsock {
                    listener,
                    peer_cid: *peer_cid,
                })
            }
        }
    }
}

async fn serve_connect(listener: BoundListener, policy: Arc<Policy>, slots: Arc<Semaphore>) {
    match listener {
        BoundListener::Unix(listener) => loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    accept_failed(&e).await;
                    continue;
                }
            };
            spawn_conn(stream, &policy, &slots);
        },
        #[cfg(target_os = "linux")]
        BoundListener::Vsock { listener, peer_cid } => loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    accept_failed(&e).await;
                    continue;
                }
            };
            if peer.cid() != peer_cid {
                tracing::warn!(cid = peer.cid(), "refused a vsock peer with the wrong CID");
                continue;
            }
            spawn_conn(stream, &policy, &slots);
        },
    }
}

async fn serve_llm(listener: BoundListener, proxy: Arc<HttpRoutes>, slots: Arc<Semaphore>) {
    match listener {
        BoundListener::Unix(listener) => loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    accept_failed(&e).await;
                    continue;
                }
            };
            spawn_llm_conn(stream, &proxy, &slots);
        },
        #[cfg(target_os = "linux")]
        BoundListener::Vsock { listener, peer_cid } => loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    accept_failed(&e).await;
                    continue;
                }
            };
            if peer.cid() != peer_cid {
                tracing::warn!(cid = peer.cid(), "refused a vsock peer with the wrong CID");
                continue;
            }
            spawn_llm_conn(stream, &proxy, &slots);
        },
    }
}

async fn serve_listeners(
    bound_connect: Option<BoundListener>,
    bound_llm: Option<BoundListener>,
    policy: Policy,
    llm_proxy: Option<Arc<HttpRoutes>>,
) -> Result<(), String> {
    let policy = Arc::new(policy);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    match (bound_connect, bound_llm) {
        (Some(c), Some(l)) => {
            let llm = llm_proxy.ok_or_else(|| "LLM proxy listener bound without proxy".to_string())?;
            tokio::select! {
                () = serve_connect(c, policy, Arc::clone(&slots)) => {},
                () = serve_llm(l, llm, Arc::clone(&slots)) => {},
            }
        }
        (Some(c), None) => {
            serve_connect(c, policy, slots).await;
        }
        (None, Some(l)) => {
            let llm = llm_proxy.ok_or_else(|| "LLM proxy listener bound without proxy".to_string())?;
            serve_llm(l, llm, slots).await;
        }
        (None, None) => {}
    }

    Ok(())
}

/// How often a credentialed proxy checks that the process that launched it is still there.
const PARENT_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// Resolves once the proxy's parent is gone: `getppid()` no longer names the process that
/// launched it, because the parent exited and the proxy was reparented.
///
/// Polled rather than `PR_SET_PDEATHSIG`: that is Linux-only, and it fires when the spawning
/// *thread* exits, which would release a live run's credentials. Polling works the same on macOS.
async fn parent_gone(launcher: Option<rustix::process::Pid>) {
    let mut ticks = tokio::time::interval(PARENT_POLL);
    loop {
        ticks.tick().await;
        if rustix::process::getppid() != launcher {
            return;
        }
    }
}

/// The pending stop: [`stop_signal`] over handlers installed before the fetch.
type StopSignal = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// Install the stop handlers. Done before the fetch, so a stop during it does not kill the proxy
/// with leases minted and unreleased.
fn install_stop_signal() -> Result<StopSignal, String> {
    let signal = |kind| tokio::signal::unix::signal(kind).map_err(|e| format!("installing signal handler: {e}"));
    Ok(Box::pin(stop_signal(
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
        signal(SignalKind::hangup())?,
    )))
}

/// Resolves on the first SIGTERM, SIGINT or SIGHUP: the backend's stop at run end or after a
/// failed hypervisor launch.
async fn stop_signal(
    mut term: tokio::signal::unix::Signal,
    mut int: tokio::signal::unix::Signal,
    mut hup: tokio::signal::unix::Signal,
) {
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
        _ = hup.recv() => {},
    }
}

async fn serve(
    config: CliConfig,
    policy: Policy,
    llm_proxy: Option<Arc<HttpRoutes>>,
    credentials: Option<(Arc<CredentialSource<BrokerClient>>, StopSignal)>,
    launcher: Option<rustix::process::Pid>,
) -> Result<(), String> {
    let bound_connect = match &config.connect_listen {
        Some(listen) => Some(BoundListener::bind(listen)?),
        None => None,
    };

    let bound_llm = match &config.llm_listen {
        Some(listen) => Some(BoundListener::bind(listen)?),
        None => None,
    };

    let Some((source, mut stop)) = credentials else {
        // Both listeners (if configured) are bound; write READY
        ready().map_err(|e| format!("writing READY: {e}"))?;
        return serve_listeners(bound_connect, bound_llm, policy, llm_proxy).await;
    };

    // A stop that arrived during the fetch: release and exit without READY.
    if (&mut stop).now_or_never().is_some() {
        return Ok(());
    }
    /// Why the credentialed run stopped.
    enum Stop {
        Signal,
        ParentGone,
    }
    let stop = async move {
        tokio::select! {
            () = stop => Stop::Signal,
            // An orphan (the backend's SIGKILL took the parent, or it died): release and exit.
            () = parent_gone(launcher) => Stop::ParentGone,
        }
    };
    // Its own task, so a panic in a refresh is seen here (fail closed) and not a process abort.
    let mut refresh = tokio::spawn(credential::run_until(Arc::clone(&source), stop));

    ready().map_err(|e| format!("writing READY: {e}"))?;

    let outcome = tokio::select! {
        joined = &mut refresh => match joined {
            Ok(Ended::Stopped(Stop::Signal)) => Ok(()),
            Ok(Ended::Stopped(Stop::ParentGone)) => Err("parent process exited; credentials released".to_string()),
            Ok(Ended::RunCeiling) => Err(format!(
                "run ceiling of {} s reached (credentials.max_run_secs); credentials released",
                source.max_run_secs().unwrap_or_default()
            )),
            // Revocation can no longer be seen once the timer stops: fail closed.
            Err(e) => Err(format!("credential refresh failed: {e}")),
        },
        served = serve_listeners(bound_connect, bound_llm, policy, llm_proxy) => served,
    };
    // `run_until` released on its own paths; this covers a panic and the listeners ending.
    // Polling a finished `JoinHandle` again would panic: cancel and reap it only while it runs.
    if !refresh.is_finished() {
        refresh.abort();
        let _ = refresh.await;
    }
    source.release_all().await;
    outcome
}

/// Parse, fetch credentials, build the LLM proxy and serve. Credentials are released on every
/// path out of here once fetched.
async fn run() -> Result<(), String> {
    // Read first, so a parent that dies during start-up is still noticed.
    let launcher = rustix::process::getppid();
    let config = parse_args(std::env::args().skip(1))?;
    let ParsedPolicy {
        policy,
        llm_routes,
        credentials,
        forge,
    } = read_policy()?;

    // Fetched before any listener binds and before READY: a failure exits with no READY (INV-4).
    // Only a credentialed proxy handles stop signals; others keep the default action (INV-7).
    let (source, stop) = match &credentials {
        Some(envelope) => {
            let stop = install_stop_signal()?;
            let client = BrokerClient::new(&envelope.client_config()).map_err(|e| format!("broker client: {e}"))?;
            let source = CredentialSource::fetch_with_policy(
                client,
                Arc::new(SystemClock::new()),
                envelope,
                Some(Arc::new(policy.clone())),
            )
            .await
            .map_err(|e| format!("fetching credentials: {e}"))?;
            (Some(Arc::new(source)), Some(stop))
        }
        None => (None, None),
    };

    let served = async {
        let forge = match (&forge, &credentials, &source) {
            (Some(forge_config), Some(envelope), Some(source)) => {
                if config.llm_listen.is_none() {
                    return Err("forge needs --llm-unix or --llm-vsock-port".to_string());
                }
                // Pairing was checked at parse time: the forge lease exists.
                let lease = envelope
                    .routes
                    .iter()
                    .find(|r| normalize_prefix(&r.prefix) == FORGE_PREFIX)
                    .ok_or_else(|| "policy credentials: no /forge route".to_string())?;
                let proxy = ForgeProxy::new(
                    forge_config,
                    &lease.scope,
                    source.credentials(),
                    config.allow_insecure_test,
                )
                .map_err(|e| format!("initializing forge route: {e}"))?;
                Some(proxy)
            }
            (Some(_), ..) => return Err("forge needs a credentials envelope".to_string()),
            (None, ..) => None,
        };
        let llm_proxy = if !llm_routes.is_empty() || config.llm_listen.is_some() {
            let proxy = LlmProxy::with_credentials(
                &llm_routes,
                source.as_ref().map(|s| s.credentials()),
                config.allow_insecure_test,
            )
            .map_err(|e| format!("initializing LLM proxy: {e}"))?;
            Some(Arc::new(HttpRoutes { llm: proxy, forge }))
        } else {
            None
        };
        let credentialed = source.clone().zip(stop);
        serve(config, policy, llm_proxy, credentialed, launcher).await
    }
    .await;

    if let Some(source) = &source {
        source.release_all().await;
    }
    served
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let result = run().await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_allow_list() {
        let json = r#"{"rules": [{"host": "example.com", "port": 443}]}"#;
        let ParsedPolicy {
            policy,
            llm_routes: routes,
            ..
        } = parse_policy_json(json).expect("valid bare policy");
        assert!(routes.is_empty());
        assert_ne!(policy, Policy::default());
    }

    #[test]
    fn parses_envelope_with_allow_and_llm_routes() {
        let json = r#"{
            "allow": {"rules": [{"host": "example.com", "port": 443}]},
            "llm_routes": [
                {
                    "prefix": "/anthropic",
                    "upstream": "https://api.anthropic.com",
                    "auth_header": "x-api-key",
                    "secret_file": "/tmp/test-secret"
                }
            ]
        }"#;
        let ParsedPolicy {
            policy,
            llm_routes: routes,
            ..
        } = parse_policy_json(json).expect("valid envelope policy");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix(), "/anthropic");
        assert_ne!(policy, Policy::default());
    }

    #[test]
    fn parses_envelope_with_only_llm_routes() {
        let json = r#"{
            "llm_routes": [
                {
                    "prefix": "/openai",
                    "upstream": "https://api.openai.com",
                    "auth_header": "authorization-bearer",
                    "secret_file": "/tmp/test-secret"
                }
            ]
        }"#;
        let ParsedPolicy {
            policy,
            llm_routes: routes,
            ..
        } = parse_policy_json(json).expect("valid envelope policy");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix(), "/openai");
        assert_eq!(policy, Policy::default());
    }

    fn credentials_json(routes: &str) -> String {
        format!(
            r#"{{
                "broker_url": "https://broker.example:8443",
                "ca_path": "/etc/sandy/broker-ca.pem",
                "client_cert_path": "/etc/sandy/runner.crt",
                "client_key_path": "/etc/sandy/runner.key",
                "run_id": "run-1",
                "profile": "dev",
                "routes": {routes}
            }}"#
        )
    }

    const SOURCE_ROUTE: &str = r#"{"prefix": "/anthropic", "upstream": "https://api.anthropic.com", "auth_header": "x-api-key", "source": "broker"}"#;

    #[test]
    fn parses_a_credentials_envelope_paired_with_a_source_route() -> anyhow::Result<()> {
        let json = format!(
            r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {}}}"#,
            credentials_json(r#"[{"prefix": "/anthropic", "source": "kv", "target": "anthropic-key"}]"#)
        );
        let parsed = parse_policy_json(&json).map_err(anyhow::Error::msg)?;
        let creds = parsed
            .credentials
            .ok_or_else(|| anyhow::anyhow!("credentials parsed"))?;
        assert_eq!(creds.run_id, "run-1");
        assert_eq!(creds.routes[0].target, "anthropic-key");
        assert!(matches!(parsed.llm_routes[0], LlmRoute::Source(_)));
        Ok(())
    }

    /// #1014: a source route's model allow-list survives the envelope the backend writes (an empty list means any
    /// model, so a dropped field would fail open).
    #[test]
    fn policy_should_keep_source_route_models_through_the_envelope() -> anyhow::Result<()> {
        let route = LlmRoute::Source(sandy_egress_proxy::LlmSourceRoute {
            prefix: "/openrouter/api".to_owned(),
            upstream: "https://openrouter.ai/api".to_owned(),
            auth_header: sandy_egress_proxy::LlmAuthHeader::AuthorizationBearer,
            source: sandy_egress_proxy::RouteSource::Broker,
            models: vec!["m/allowed".to_owned()],
        });
        // The same encoding the VM backend writes to the proxy's stdin.
        let routes = serde_json::to_string(&[&route])?;
        let json = format!(
            r#"{{"llm_routes": {routes}, "credentials": {}}}"#,
            credentials_json(r#"[{"prefix": "/openrouter/api", "source": "openrouter", "target": "openrouter.ai"}]"#)
        );
        let parsed = parse_policy_json(&json).map_err(anyhow::Error::msg)?;
        assert_eq!(parsed.llm_routes, vec![route]);
        Ok(())
    }

    const FORGE_LEASE: &str = r#"[{"prefix": "/forge", "source": "github", "target": "api.github.com", "scope": {"repositories": ["widget"], "permissions": {"contents": "write"}}}]"#;

    #[test]
    fn parses_a_forge_route_paired_with_its_lease() -> anyhow::Result<()> {
        let json = format!(
            r#"{{"forge": {{"targets": ["acme/widget"]}}, "credentials": {}}}"#,
            credentials_json(FORGE_LEASE)
        );
        let parsed = parse_policy_json(&json).map_err(anyhow::Error::msg)?;
        let forge = parsed.forge.ok_or_else(|| anyhow::anyhow!("forge parsed"))?;
        assert_eq!(forge.targets, vec!["acme/widget".to_string()]);
        assert!(parsed.credentials.is_some_and(|c| c.routes[0].scope.grants_write()));
        assert!(parsed.llm_routes.is_empty());
        Ok(())
    }

    #[rstest::rstest]
    #[case::absent("", None)]
    #[case::set(r#", "max_run_secs": 7200"#, Some(7200))]
    fn parses_an_optional_max_run_secs(#[case] field: &str, #[case] expected: Option<u64>) -> anyhow::Result<()> {
        let creds = credentials_json(&format!(
            r#"[{{"prefix": "/anthropic", "source": "kv", "target": "t"}}]{field}"#
        ));
        let json = format!(r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {creds}}}"#);
        let parsed = parse_policy_json(&json).map_err(anyhow::Error::msg)?;
        let creds = parsed
            .credentials
            .ok_or_else(|| anyhow::anyhow!("credentials parsed"))?;
        assert_eq!(creds.max_run_secs, expected);
        Ok(())
    }

    #[rstest::rstest]
    #[case::unknown_credentials_field(
        format!(r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {{"token": "x"}}}}"#)
    )]
    #[case::credentials_not_an_object(format!(r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": 7}}"#))]
    #[case::source_route_without_credentials(format!(r#"{{"llm_routes": [{SOURCE_ROUTE}]}}"#))]
    #[case::credentials_route_without_source_route(format!(
        r#"{{"credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/anthropic", "source": "kv", "target": "t"}]"#)
    ))]
    #[case::prefix_mismatch(format!(
        r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/openai", "source": "kv", "target": "t"}]"#)
    ))]
    #[case::max_run_secs_not_a_number(format!(
        r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/anthropic", "source": "kv", "target": "t"}], "max_run_secs": "12h""#)
    ))]
    #[case::max_run_secs_zero(format!(
        r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/anthropic", "source": "kv", "target": "t"}], "max_run_secs": 0"#)
    ))]
    #[case::empty_credentials_routes(format!(
        r#"{{"llm_routes": [{SOURCE_ROUTE}], "credentials": {}}}"#,
        credentials_json("[]")
    ))]
    #[case::route_with_both(
        r#"{"allow": {"rules": []}, "llm_routes": [{"prefix": "/a", "upstream": "https://a", "auth_header": "x-api-key", "secret_file": "/k", "source": "broker"}]}"#.to_string()
    )]
    #[case::route_with_neither(
        r#"{"llm_routes": [{"prefix": "/a", "upstream": "https://a", "auth_header": "x-api-key"}]}"#.to_string()
    )]
    #[case::route_with_unknown_source(
        r#"{"allow": {"rules": [{"host": "example.com", "port": 443}]}, "llm_routes": [{"prefix": "/a", "upstream": "https://a", "auth_header": "x-api-key", "source": "vault"}]}"#.to_string()
    )]
    #[case::llm_routes_not_a_list(r#"{"llm_routes": {"prefix": "/a"}}"#.to_string())]
    #[case::forge_without_lease(format!(
        r#"{{"llm_routes": [{SOURCE_ROUTE}], "forge": {{"targets": ["acme/widget"]}}, "credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/anthropic", "source": "kv", "target": "t"}]"#)
    ))]
    #[case::forge_lease_without_forge(format!(
        r#"{{"credentials": {}}}"#,
        credentials_json(FORGE_LEASE)
    ))]
    #[case::forge_without_credentials(r#"{"forge": {"targets": ["acme/widget"]}}"#.to_string())]
    #[case::forge_unknown_key(format!(
        r#"{{"forge": {{"targets": ["acme/widget"], "write": true}}, "credentials": {}}}"#,
        credentials_json(FORGE_LEASE)
    ))]
    #[case::forge_target_not_leased(format!(
        r#"{{"forge": {{"targets": ["acme/gadget"]}}, "credentials": {}}}"#,
        credentials_json(FORGE_LEASE)
    ))]
    #[case::forge_scope_unknown_key(format!(
        r#"{{"forge": {{"targets": ["acme/widget"]}}, "credentials": {}}}"#,
        credentials_json(r#"[{"prefix": "/forge", "source": "github", "target": "api.github.com", "scope": {"repositories": ["widget"], "write": true}}]"#)
    ))]
    #[case::llm_route_under_forge(format!(
        r#"{{"llm_routes": [{{"prefix": "/forge/x", "upstream": "https://a", "auth_header": "x-api-key", "secret_file": "/k"}}], "forge": {{"targets": ["acme/widget"]}}, "credentials": {}}}"#,
        credentials_json(FORGE_LEASE)
    ))]
    fn refuses_a_malformed_or_unpaired_credentials_envelope(#[case] json: String) {
        assert!(parse_policy_json(&json).is_err(), "{json}");
    }
}
