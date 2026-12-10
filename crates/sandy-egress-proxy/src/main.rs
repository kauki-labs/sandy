//! `sandy-egress-proxy`: one unprivileged proxy per VM launch.
//!
//! Reads the policy as JSON on stdin, binds, writes `READY`, then serves
//! CONNECT and/or transparent LLM requests until killed. See `docs/decisions/egress-proxy.md`.

mod conn;

use std::{
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sandy_api::egress::AllowList;
use sandy_egress_proxy::{
    Policy,
    llm::{LlmProxy, LlmRouteConfig},
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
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
        llm_routes: Vec<LlmRouteConfig>,
    },
    EnvelopeWithAllow {
        allow: AllowList,
        #[serde(default)]
        llm_routes: Vec<LlmRouteConfig>,
    },
    Bare(AllowList),
    Empty {},
}

fn parse_policy_json(json: &str) -> Result<(Policy, Vec<LlmRouteConfig>), String> {
    let input: RawPolicyInput = serde_json::from_str(json).map_err(|e| format!("policy is not valid JSON: {e}"))?;
    let (allow_list, llm_routes) = match input {
        RawPolicyInput::EnvelopeWithLlm { allow, llm_routes } => (allow.unwrap_or_default(), llm_routes),
        RawPolicyInput::EnvelopeWithAllow { allow, llm_routes } => (allow, llm_routes),
        RawPolicyInput::Bare(allow) => (allow, Vec::new()),
        RawPolicyInput::Empty {} => (AllowList::default(), Vec::new()),
    };
    let policy = Policy::from_allow_list(&allow_list).map_err(|e| e.to_string())?;
    Ok((policy, llm_routes))
}

/// Read the whole policy from stdin, then drop it (closing stdin).
fn read_policy() -> Result<(Policy, Vec<LlmRouteConfig>), String> {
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

/// Serve one accepted LLM HTTP stream.
fn spawn_llm_conn<S>(stream: S, proxy: &Arc<LlmProxy>, slots: &Arc<Semaphore>)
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

async fn serve_llm(listener: BoundListener, proxy: Arc<LlmProxy>, slots: Arc<Semaphore>) {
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

async fn serve(config: CliConfig, policy: Policy, llm_proxy: Option<Arc<LlmProxy>>) -> Result<(), String> {
    let bound_connect = match &config.connect_listen {
        Some(listen) => Some(BoundListener::bind(listen)?),
        None => None,
    };

    let bound_llm = match &config.llm_listen {
        Some(listen) => Some(BoundListener::bind(listen)?),
        None => None,
    };

    // Both listeners (if configured) are bound; write READY
    ready().map_err(|e| format!("writing READY: {e}"))?;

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

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let result = async {
        let config = parse_args(std::env::args().skip(1))?;
        let (policy, llm_routes) = read_policy()?;

        let llm_proxy = if !llm_routes.is_empty() || config.llm_listen.is_some() {
            let proxy = LlmProxy::new(&llm_routes, config.allow_insecure_test)
                .map_err(|e| format!("initializing LLM proxy: {e}"))?;
            Some(Arc::new(proxy))
        } else {
            None
        };

        serve(config, policy, llm_proxy).await
    }
    .await;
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
        let (policy, routes) = parse_policy_json(json).expect("valid bare policy");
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
        let (policy, routes) = parse_policy_json(json).expect("valid envelope policy");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "/anthropic");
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
        let (policy, routes) = parse_policy_json(json).expect("valid envelope policy");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, "/openai");
        assert_eq!(policy, Policy::default());
    }
}
