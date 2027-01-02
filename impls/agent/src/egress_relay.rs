//! `sandy-agent egress-relay --vsock-port <P> -- <rest>` (#402): the guest side
//! of the egress proxy (`docs/decisions/egress-proxy.md` decision 1).
//!
//! The guest has no NIC, so a client needs a local endpoint to reach the host
//! proxy. The relay binds `127.0.0.1:3128` before it starts `<rest>`, so no job
//! process can start before the listener exists. For each accepted connection it
//! opens one stream to the host and copies bytes both ways until either side
//! closes. It never parses HTTP: the host proxy is the only enforcement point, so
//! a root job that kills the relay or dials the host directly meets the same checks.
//!
//! With `--llm-vsock-port`, `127.0.0.1:3129` relays to the host's plain-HTTP routes: the LLM base
//! URLs, and `/forge` for each `--forge-target`, which git reaches through `GIT_CONFIG_*`
//! `insteadOf` entries ([`forge_git_env`]). No credential enters the guest (INV-1).
//!
//! `<rest>` runs as the relay's child with the proxy variables added, and the
//! relay exits with the child's status (`128 + signal` for a signal death), so the
//! console protocol's `exit=<n>` is unchanged.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the relay runs only in a Linux guest; tests drive the seam")
)]

use std::{
    ffi::OsString,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::ExitStatus,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
};

/// Where the relay listens, and what the proxy variables name.
pub const PROXY_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128);

/// Where the relay listens for transparent plaintext LLM proxy requests.
pub const LLM_PROXY_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3129);

/// The vsock CID of the host proxy's side of the stream.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "vsock is Linux-only; tests drive the seam")
)]
const HOST_CID: u32 = 2;

/// How the relay opens one stream to the host proxy. A seam so a test can
/// substitute a unix socket for vsock, which exists only in a Linux guest.
pub trait Connector: Send + Sync + 'static {
    /// One stream to the host proxy.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Open a new stream to the host proxy.
    fn connect(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// The vsock connector: the host (CID 2) at the proxy's port.
#[cfg(target_os = "linux")]
pub struct VsockConnector {
    /// The host proxy's vsock port.
    pub port: u32,
}

#[cfg(target_os = "linux")]
impl Connector for VsockConnector {
    type Stream = tokio_vsock::VsockStream;

    async fn connect(&self) -> io::Result<Self::Stream> {
        tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(HOST_CID, self.port)).await
    }
}

const USAGE: &str = "usage: sandy-agent egress-relay --vsock-port PORT [--llm-vsock-port PORT [--forge-target \
                     OWNER/REPO]...] -- <rest> [args...]";

/// Parsed arguments for `egress-relay`.
#[derive(Debug, PartialEq, Eq)]
pub struct RelayArgs {
    /// Host vsock port for CONNECT egress proxy.
    pub vsock_port: u32,
    /// Host vsock port for transparent LLM egress proxy, if configured.
    pub llm_vsock_port: Option<u32>,
    /// `owner/repo` of each repository git reaches through the proxy's `/forge` route.
    pub forge_targets: Vec<String>,
    /// Command to spawn.
    pub command: Vec<OsString>,
}

/// Parse `--vsock-port PORT [--llm-vsock-port PORT [--forge-target OWNER/REPO]...] -- <rest> [args...]`
/// (the arguments after `egress-relay`).
pub fn parse_args(args: &[OsString]) -> Result<RelayArgs, String> {
    let mut vsock_port = None;
    let mut llm_vsock_port = None;
    let mut forge_targets = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].to_str().ok_or(USAGE)?;
        if arg == "--" {
            i += 1;
            break;
        }
        match arg {
            "--vsock-port" => {
                i += 1;
                if i >= args.len() {
                    return Err(USAGE.to_string());
                }
                let p = args[i]
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&p| p != u32::MAX)
                    .ok_or_else(|| format!("--vsock-port needs a port number below {}; {USAGE}", u32::MAX))?;
                vsock_port = Some(p);
            }
            "--llm-vsock-port" => {
                i += 1;
                if i >= args.len() {
                    return Err(USAGE.to_string());
                }
                let p = args[i]
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&p| p != u32::MAX)
                    .ok_or_else(|| format!("--llm-vsock-port needs a port number below {}; {USAGE}", u32::MAX))?;
                llm_vsock_port = Some(p);
            }
            "--forge-target" => {
                i += 1;
                let target = args
                    .get(i)
                    .and_then(|a| a.to_str())
                    .filter(|t| valid_forge_target(t))
                    .ok_or_else(|| format!("--forge-target needs OWNER/REPO; {USAGE}"))?;
                forge_targets.push(target.to_string());
            }
            _ => return Err(USAGE.to_string()),
        }
        i += 1;
    }

    let vsock_port = vsock_port.ok_or(USAGE)?;
    if !forge_targets.is_empty() && llm_vsock_port.is_none() {
        return Err(format!("--forge-target needs --llm-vsock-port; {USAGE}"));
    }
    let command = args[i..].to_vec();
    if command.is_empty() {
        return Err(USAGE.to_string());
    }

    Ok(RelayArgs {
        vsock_port,
        llm_vsock_port,
        forge_targets,
        command,
    })
}

/// `owner/repo` with GitHub's name characters: nothing that could break a git config key or
/// widen the `insteadOf` prefix. The host proxy enforces the real scope.
fn valid_forge_target(target: &str) -> bool {
    let Some((owner, repo)) = target.split_once('/') else {
        return false;
    };
    // The proxy's rules: owner at most 39 of `A-Za-z0-9-`; repo at most 100 of `A-Za-z0-9._-`, a
    // leading dot allowed (`.github`) but not `.` or `..`; no `.git` suffix (the rewrite adds none,
    // and git appends its own).
    let name = |s: &str, max: usize, extra: &[u8]| {
        (1..=max).contains(&s.len())
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || extra.contains(&b))
    };
    name(owner, 39, &[])
        && name(repo, 100, b"._")
        && repo != "."
        && repo != ".."
        && !repo.to_ascii_lowercase().ends_with(".git")
}

/// The pinned forge origin the guest's git rewrites to the proxy's `/forge/git` route.
pub const FORGE_ORIGIN: &str = "https://github.com";

/// The `GIT_CONFIG_*` variables that point git at the relay's `/forge/git` route for each target:
/// `url.http://{addr}/forge/git/<owner>/<repo>.insteadOf = https://github.com/<owner>/<repo>`, one
/// entry per target, so only the run's repositories are rewritten. Entries are appended after
/// `existing_count` (the job's own `GIT_CONFIG_COUNT`), so its own entries keep working. No
/// credential: the proxy injects it (INV-1).
///
/// # Errors
/// An `existing_count` that is not a number: git would refuse it anyway.
pub fn forge_git_env(
    addr: SocketAddr,
    targets: &[String],
    existing_count: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    // git reads an empty count as zero.
    let start: usize = match existing_count.map(str::trim) {
        Some("") | None => 0,
        Some(raw) => raw
            .parse()
            .map_err(|_| "GIT_CONFIG_COUNT in the environment is not a number".to_string())?,
    };
    let mut vars = Vec::with_capacity(targets.len() * 2 + 1);
    for (n, target) in (start..).zip(targets) {
        vars.push((
            format!("GIT_CONFIG_KEY_{n}"),
            format!("url.http://{addr}/forge/git/{target}.insteadOf"),
        ));
        vars.push((format!("GIT_CONFIG_VALUE_{n}"), format!("{FORGE_ORIGIN}/{target}")));
    }
    vars.push(("GIT_CONFIG_COUNT".to_string(), (start + targets.len()).to_string()));
    Ok(vars)
}

/// The variables a client needs to use the relay. Both cases are set because curl
/// honours only the lowercase `http_proxy`. `ALL_PROXY` is not set. `NO_PROXY`
/// keeps loopback traffic inside the guest.
#[must_use]
pub fn proxy_env(addr: SocketAddr) -> [(&'static str, String); 6] {
    let url = format!("http://{addr}");
    let no_proxy = "localhost,127.0.0.1,::1".to_string();
    [
        ("HTTPS_PROXY", url.clone()),
        ("https_proxy", url.clone()),
        ("HTTP_PROXY", url.clone()),
        ("http_proxy", url),
        ("NO_PROXY", no_proxy.clone()),
        ("no_proxy", no_proxy),
    ]
}

/// Non-secret placeholder API key exposed to guest harnesses when the host transparent LLM
/// proxy injects the real upstream key.
pub const LLM_PROXY_PLACEHOLDER_KEY: &str = "sandy-proxy-placeholder";

/// The variables a guest harness needs to route LLM API calls through the local transparent
/// LLM relay (`127.0.0.1:3129`) without holding any real provider API keys (INV-1, INV-5).
///
/// Base URLs are always pointed at `http://{addr}/<prefix>`. Placeholder keys are included only
/// for key names not already present in `existing_keys` so SDKs that check for a non-empty env var
/// proceed to the local proxy, which strips guest auth headers and injects the real host key.
#[must_use]
pub fn llm_proxy_env(addr: SocketAddr, existing_keys: impl Fn(&str) -> bool) -> Vec<(&'static str, String)> {
    let mut vars = vec![
        ("ANTHROPIC_BASE_URL", format!("http://{addr}/anthropic")),
        ("OPENAI_BASE_URL", format!("http://{addr}/openai/v1")),
        ("GEMINI_API_BASE", format!("http://{addr}/gemini")),
        ("GOOGLE_GEMINI_BASE_URL", format!("http://{addr}/gemini")),
        ("OPENROUTER_BASE_URL", format!("http://{addr}/openrouter/api/v1")),
    ];
    // Use `ANTHROPIC_AUTH_TOKEN` rather than `ANTHROPIC_API_KEY` for the Anthropic placeholder:
    // headless Claude Code (`claude-agent-acp`) rejects an unapproved `ANTHROPIC_API_KEY`
    // ("Not logged in"), while `ANTHROPIC_AUTH_TOKEN` routes through `ANTHROPIC_BASE_URL` as a
    // Bearer header that `sandy-egress-proxy` replaces with the real host credential. Official
    // Anthropic SDKs accept `ANTHROPIC_AUTH_TOKEN` too. Skip injecting if either variable is
    // already present so an explicit caller choice never creates a dual-auth conflict.
    if !existing_keys("ANTHROPIC_AUTH_TOKEN") && !existing_keys("ANTHROPIC_API_KEY") {
        vars.push(("ANTHROPIC_AUTH_TOKEN", LLM_PROXY_PLACEHOLDER_KEY.to_string()));
    }
    for key in ["OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"] {
        if !existing_keys(key) {
            vars.push((key, LLM_PROXY_PLACEHOLDER_KEY.to_string()));
        }
    }
    vars
}

/// The `egress-relay` entry point: bind, start `<rest>`, relay until it exits, and
/// exit with its status. A usage or bind failure aborts like any agent-internal
/// failure, so the backend reports an infra fault, never a job exit code.
#[cfg(target_os = "linux")]
pub fn cli(args: &[OsString]) -> std::process::ExitCode {
    let parsed = parse_args(args).unwrap_or_else(|usage| crate::fail(&usage));
    // Bound here, before the runtime starts the child: no job process can run first.
    let std_listener = std::net::TcpListener::bind(PROXY_ADDR)
        .and_then(|l| l.set_nonblocking(true).map(|()| l))
        .unwrap_or_else(|e| crate::fail(&format!("binding {PROXY_ADDR} for the egress relay: {e}")));
    let std_llm_listener = if parsed.llm_vsock_port.is_some() {
        Some(
            std::net::TcpListener::bind(LLM_PROXY_ADDR)
                .and_then(|l| l.set_nonblocking(true).map(|()| l))
                .unwrap_or_else(|e| crate::fail(&format!("binding {LLM_PROXY_ADDR} for the LLM relay: {e}"))),
        )
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| crate::fail(&format!("starting the runtime: {e}")));
    let result = runtime.block_on(async {
        let listener = TcpListener::from_std(std_listener)?;
        let llm_listener = match std_llm_listener {
            Some(l) => Some(TcpListener::from_std(l)?),
            None => None,
        };
        run_with_llm(
            listener,
            Arc::new(VsockConnector {
                port: parsed.vsock_port,
            }),
            llm_listener,
            parsed.llm_vsock_port.map(|port| Arc::new(VsockConnector { port })),
            &parsed.forge_targets,
            &parsed.command,
        )
        .await
    });
    match result {
        Ok(status) => std::process::ExitCode::from(crate::exit_code(status)),
        Err(e) => crate::fail(&format!("running the egress relay's command: {e}")),
    }
}

/// vsock exists only inside a Linux guest.
#[cfg(not(target_os = "linux"))]
pub fn cli(args: &[OsString]) -> std::process::ExitCode {
    let parsed = parse_args(args).unwrap_or_else(|usage| crate::fail(&usage));
    crate::fail(&format!(
        "--vsock-port {}: vsock is only available inside a Linux guest",
        parsed.vsock_port
    ))
}

/// Accept connections on `listener` and relay each to a fresh stream from
/// `connector`. Runs until its task is dropped.
pub async fn serve<C: Connector>(listener: TcpListener, connector: Arc<C>) {
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                tokio::spawn(relay_one(client, Arc::clone(&connector)));
            }
            Err(e) => {
                // EMFILE and friends are not a listener failure: stop serving and every
                // tunnel dies with it. Log, back off, and keep going.
                eprintln!("sandy-agent: egress-relay accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Relay one client. An upstream connect failure closes this connection only.
async fn relay_one<C: Connector>(mut client: TcpStream, connector: Arc<C>) {
    let mut upstream = match connector.connect().await {
        Ok(upstream) => upstream,
        Err(e) => {
            eprintln!("sandy-agent: egress-relay cannot reach the host proxy: {e}");
            return;
        }
    };
    // Copies both ways, and half-closes the far side when one side reaches EOF.
    if let Err(e) = copy_bidirectional(&mut client, &mut upstream).await {
        eprintln!("sandy-agent: egress-relay connection ended: {e}");
    }
}

/// Start `rest` as a child with the proxy variables, serve `listener` while it
/// runs, and return its status. `listener` is already bound, so the child can
/// connect to it as its first action.
///
/// # Errors
/// An I/O error starting or waiting for the child.
#[allow(dead_code)]
pub async fn run<C: Connector>(listener: TcpListener, connector: Arc<C>, rest: &[OsString]) -> io::Result<ExitStatus> {
    run_with_llm::<C, C>(listener, connector, None, None, &[], rest).await
}

/// Start `rest` as a child with the proxy variables, serve `listener` and optional
/// `llm_listener` while it runs, and return child status. With an `llm_listener`, the child also
/// gets the [`forge_git_env`] variables for `forge_targets`.
///
/// # Errors
/// An I/O error starting or waiting for the child, or a job `GIT_CONFIG_COUNT` that is not a
/// number when there are forge targets.
pub async fn run_with_llm<C1: Connector, C2: Connector>(
    listener: TcpListener,
    connector: Arc<C1>,
    llm_listener: Option<TcpListener>,
    llm_connector: Option<Arc<C2>>,
    forge_targets: &[String],
    rest: &[OsString],
) -> io::Result<ExitStatus> {
    let (program, args) = rest
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty command"))?;
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    for (name, value) in proxy_env(listener.local_addr()?) {
        command.env(name, value);
    }
    if let Some(ref llm_l) = llm_listener {
        for (name, value) in llm_proxy_env(llm_l.local_addr()?, |k| std::env::var_os(k).is_some()) {
            command.env(name, value);
        }
        let existing = std::env::var("GIT_CONFIG_COUNT").ok();
        let forge = forge_git_env(llm_l.local_addr()?, forge_targets, existing.as_deref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        for (name, value) in forge {
            command.env(name, value);
        }
    }
    let mut child = command.spawn()?;
    let server = tokio::spawn(serve(listener, connector));
    let llm_server = if let (Some(llm_l), Some(llm_c)) = (llm_listener, llm_connector) {
        Some(tokio::spawn(serve(llm_l, llm_c)))
    } else {
        None
    };
    let status = child.wait().await;
    server.abort();
    if let Some(s) = llm_server {
        s.abort();
    }
    status
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::process::ExitStatusExt,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use anyhow::Context;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
    };

    use super::*;

    /// Connects to a unix socket in place of the host's vsock.
    struct UnixConnector(std::path::PathBuf);

    impl Connector for UnixConnector {
        type Stream = UnixStream;

        async fn connect(&self) -> io::Result<UnixStream> {
            UnixStream::connect(&self.0).await
        }
    }

    /// Fails the first `failures` connects, then behaves like [`UnixConnector`].
    struct FlakyConnector {
        inner: UnixConnector,
        failures: usize,
        calls: AtomicUsize,
    }

    impl Connector for FlakyConnector {
        type Stream = UnixStream;

        async fn connect(&self) -> io::Result<UnixStream> {
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.failures {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "scripted failure"));
            }
            self.inner.connect().await
        }
    }

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    async fn loopback() -> anyhow::Result<TcpListener> {
        TcpListener::bind("127.0.0.1:0").await.context("bind a test relay port")
    }

    #[test]
    fn the_args_parse_into_a_port_and_the_rest() {
        assert_eq!(
            parse_args(&args(&["--vsock-port", "5001", "--", "sh", "-c", "true"])),
            Ok(RelayArgs {
                vsock_port: 5001,
                llm_vsock_port: None,
                forge_targets: Vec::new(),
                command: args(&["sh", "-c", "true"]),
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "--vsock-port",
                "5001",
                "--llm-vsock-port",
                "5002",
                "--",
                "sh",
                "-c",
                "true"
            ])),
            Ok(RelayArgs {
                vsock_port: 5001,
                llm_vsock_port: Some(5002),
                forge_targets: Vec::new(),
                command: args(&["sh", "-c", "true"]),
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "--vsock-port",
                "5001",
                "--llm-vsock-port",
                "5002",
                "--forge-target",
                "acme/widget",
                "--forge-target",
                "acme/my.repo_2",
                "--",
                "sh",
            ])),
            Ok(RelayArgs {
                vsock_port: 5001,
                llm_vsock_port: Some(5002),
                forge_targets: vec!["acme/widget".into(), "acme/my.repo_2".into()],
                command: args(&["sh"]),
            })
        );
    }

    #[test]
    fn a_bad_forge_target_or_one_without_the_llm_relay_is_refused() {
        let with = |target: &str| {
            parse_args(&args(&[
                "--vsock-port",
                "5001",
                "--llm-vsock-port",
                "5002",
                "--forge-target",
                target,
                "--",
                "sh",
            ]))
        };
        for bad in [
            "acme",
            "acme/",
            "/widget",
            "acme/widget/extra",
            "acme/..",
            "../widget",
            "acme/.",
            ".acme/widget",
            "-acme/widget",
            "acme/wid get",
            "acme/widget\nx",
            "acme/widget.insteadOf=x",
            "ac.me/widget",
            "acme/widget.git",
            "acme/widget.GIT",
            format!("{}/widget", "a".repeat(40)).as_str(),
            format!("acme/{}", "r".repeat(101)).as_str(),
        ] {
            assert!(with(bad).is_err(), "{bad:?} must be refused");
        }
        // The proxy accepts a leading dot in a repository name (`.github`).
        assert!(with("acme/.github").is_ok());
        assert!(
            parse_args(&args(&[
                "--vsock-port",
                "5001",
                "--forge-target",
                "acme/widget",
                "--",
                "sh"
            ]))
            .is_err(),
            "a forge target needs the LLM relay"
        );
        assert!(
            parse_args(&args(&[
                "--vsock-port",
                "5001",
                "--llm-vsock-port",
                "5002",
                "--forge-target"
            ]))
            .is_err()
        );
    }

    #[test]
    fn forge_git_env_rewrites_each_target_to_the_forge_route() -> Result<(), String> {
        let targets = vec!["acme/widget".to_string(), "acme/gadget".to_string()];
        let vars = forge_git_env(LLM_PROXY_ADDR, &targets, None)?;
        let expected: Vec<(String, String)> = [
            (
                "GIT_CONFIG_KEY_0",
                "url.http://127.0.0.1:3129/forge/git/acme/widget.insteadOf",
            ),
            ("GIT_CONFIG_VALUE_0", "https://github.com/acme/widget"),
            (
                "GIT_CONFIG_KEY_1",
                "url.http://127.0.0.1:3129/forge/git/acme/gadget.insteadOf",
            ),
            ("GIT_CONFIG_VALUE_1", "https://github.com/acme/gadget"),
            ("GIT_CONFIG_COUNT", "2"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(vars, expected);
        assert!(
            forge_git_env(LLM_PROXY_ADDR, &[], Some("3"))?.is_empty(),
            "no targets, no variables"
        );
        Ok(())
    }

    #[test]
    fn forge_git_env_appends_after_the_jobs_own_entries() -> Result<(), String> {
        let vars = forge_git_env(LLM_PROXY_ADDR, &["acme/widget".to_string()], Some("3"))?;
        let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            vec!["GIT_CONFIG_KEY_3", "GIT_CONFIG_VALUE_3", "GIT_CONFIG_COUNT"]
        );
        assert_eq!(vars[2].1, "4");
        assert!(forge_git_env(LLM_PROXY_ADDR, &["acme/widget".to_string()], Some("x")).is_err());
        // git reads an empty count as zero.
        let empty = forge_git_env(LLM_PROXY_ADDR, &["acme/widget".to_string()], Some(""))?;
        assert_eq!(empty[0].0, "GIT_CONFIG_KEY_0");
        assert_eq!(empty[2], ("GIT_CONFIG_COUNT".to_string(), "1".to_string()));
        Ok(())
    }

    #[test]
    fn malformed_args_are_refused() {
        for bad in [
            &[][..],
            &["--vsock-port"],
            &["--vsock-port", "x", "--", "sh"],
            &["--vsock-port", "4294967295", "--", "sh"],
            &["--vsock-port", "5001"],
            &["--vsock-port", "5001", "--"],
            &["--vsock-port", "5001", "sh"],
            &["--vsock-listen", "5001", "--", "sh"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?} must be refused");
        }
    }

    /// The six variables with their exact values, and no `ALL_PROXY`.
    #[test]
    fn the_proxy_variables_carry_the_exact_values() {
        let env = proxy_env(PROXY_ADDR);
        let url = "http://127.0.0.1:3128";
        let no_proxy = "localhost,127.0.0.1,::1";
        assert_eq!(
            env.iter().map(|(n, v)| (*n, v.as_str())).collect::<Vec<_>>(),
            vec![
                ("HTTPS_PROXY", url),
                ("https_proxy", url),
                ("HTTP_PROXY", url),
                ("http_proxy", url),
                ("NO_PROXY", no_proxy),
                ("no_proxy", no_proxy),
            ]
        );
        assert!(env.iter().all(|(n, _)| !n.eq_ignore_ascii_case("ALL_PROXY")));
    }

    /// The child sees those variables in its real environment, and the relay adds no `ALL_PROXY`.
    #[tokio::test]
    async fn the_child_environment_carries_the_proxy_variables() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("env.txt");
        let listener = loopback().await?;
        let url = format!("http://{}", listener.local_addr()?);
        let connector = Arc::new(UnixConnector(dir.path().join("unused.sock")));
        let script = format!("env > {}", out.display());
        let status = run(listener, connector, &args(&["sh", "-c", &script])).await?;
        anyhow::ensure!(status.success(), "child failed: {status:?}");
        let env = std::fs::read_to_string(&out)?;
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            assert!(env.contains(&format!("{name}={url}\n")), "{name} missing from:\n{env}");
        }
        for name in ["NO_PROXY", "no_proxy"] {
            assert!(
                env.contains(&format!("{name}=localhost,127.0.0.1,::1\n")),
                "{name} missing from:\n{env}"
            );
        }
        // The relay never adds `ALL_PROXY`: the child has it only if this process did.
        assert_eq!(
            env.lines().any(|l| l.starts_with("ALL_PROXY=")),
            std::env::var_os("ALL_PROXY").is_some()
        );
        Ok(())
    }

    /// The listener exists before the child starts: connecting is the child's first action.
    #[tokio::test]
    async fn the_listener_is_bound_before_the_child_starts() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let listener = loopback().await?;
        let port = listener.local_addr()?.port();
        let connector = Arc::new(UnixConnector(dir.path().join("unused.sock")));
        let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
        let status = run(listener, connector, &args(&["bash", "-c", &script])).await?;
        assert!(status.success(), "the child could not connect first thing: {status:?}");
        Ok(())
    }

    /// Bytes reach the upstream unchanged and the reply comes back, across a half-close:
    /// the upstream sees EOF only because the client's `shutdown` was forwarded.
    #[tokio::test]
    async fn bytes_cross_both_ways_including_a_half_close() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("upstream.sock");
        let upstream = UnixListener::bind(&sock)?;
        let upstream_task = tokio::spawn(async move {
            let (mut s, _) = upstream.accept().await?;
            let mut got = Vec::new();
            s.read_to_end(&mut got).await?; // returns only once the client's half-close arrives
            s.write_all(&got.iter().rev().copied().collect::<Vec<u8>>()).await?;
            s.shutdown().await?;
            io::Result::Ok(got)
        });

        let listener = loopback().await?;
        let addr = listener.local_addr()?;
        let relay = tokio::spawn(run(
            listener,
            Arc::new(UnixConnector(sock)),
            args(&["sleep", "30"]).leak(),
        ));

        let mut client = TcpStream::connect(addr).await?;
        let payload: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        client.write_all(&payload).await?;
        client.shutdown().await?;
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await?;

        assert_eq!(
            upstream_task.await??,
            payload,
            "the upstream must see the bytes unchanged"
        );
        assert_eq!(reply, payload.iter().rev().copied().collect::<Vec<u8>>());
        relay.abort();
        Ok(())
    }

    /// The relay's status is the child's: 0, a nonzero code, and a signal death.
    #[tokio::test]
    async fn the_relay_status_is_the_childs() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for (script, expected) in [("exit 0", 0u8), ("exit 7", 7), ("kill -9 $$", 137)] {
            let connector = Arc::new(UnixConnector(dir.path().join("unused.sock")));
            let status = run(loopback().await?, connector, &args(&["sh", "-c", script])).await?;
            assert_eq!(crate::exit_code(status), expected, "{script}");
        }
        let signalled = run(
            loopback().await?,
            Arc::new(UnixConnector(dir.path().join("unused.sock"))),
            &args(&["sh", "-c", "kill -9 $$"]),
        )
        .await?;
        assert_eq!(signalled.signal(), Some(9));
        Ok(())
    }

    /// An upstream connect failure closes that one client and the relay keeps serving.
    #[tokio::test]
    async fn an_upstream_connect_failure_closes_only_that_client() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("upstream.sock");
        let upstream = UnixListener::bind(&sock)?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got).await;
                let _ = s.write_all(b"served").await;
            }
        });
        let connector = Arc::new(FlakyConnector {
            inner: UnixConnector(sock),
            failures: 1,
            calls: AtomicUsize::new(0),
        });
        let listener = loopback().await?;
        let addr = listener.local_addr()?;
        let relay = tokio::spawn(run(listener, connector, args(&["sleep", "30"]).leak()));

        // The first client's upstream connect fails: it is closed with no data.
        let mut first = TcpStream::connect(addr).await?;
        let mut sink = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), first.read_to_end(&mut sink))
            .await
            .context("the failed client was not closed")??;
        assert!(sink.is_empty());

        // The relay is still serving: the second client goes through.
        let mut second = TcpStream::connect(addr).await?;
        second.shutdown().await?;
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut reply))
            .await
            .context("the second client got no reply")??;
        assert_eq!(reply, b"served");
        relay.abort();
        Ok(())
    }

    /// When both CONNECT and LLM relays are started, both listeners relay data concurrently.
    #[tokio::test]
    async fn both_connect_and_llm_listeners_relay_concurrently() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let connect_sock = dir.path().join("connect.sock");
        let llm_sock = dir.path().join("llm.sock");

        let connect_upstream = UnixListener::bind(&connect_sock)?;
        tokio::spawn(async move {
            let (mut s, _) = connect_upstream.accept().await.unwrap();
            let mut buf = [0u8; 7];
            let _ = s.read_exact(&mut buf).await;
            let _ = s.write_all(b"connect-ok").await;
        });

        let llm_upstream = UnixListener::bind(&llm_sock)?;
        tokio::spawn(async move {
            let (mut s, _) = llm_upstream.accept().await.unwrap();
            let mut buf = [0u8; 3];
            let _ = s.read_exact(&mut buf).await;
            let _ = s.write_all(b"llm-ok").await;
        });

        let connect_listener = loopback().await?;
        let connect_addr = connect_listener.local_addr()?;
        let llm_listener = loopback().await?;
        let llm_addr = llm_listener.local_addr()?;

        let relay_task = tokio::spawn(run_with_llm(
            connect_listener,
            Arc::new(UnixConnector(connect_sock)),
            Some(llm_listener),
            Some(Arc::new(UnixConnector(llm_sock))),
            &[],
            args(&["sleep", "30"]).leak(),
        ));

        let mut c_client = TcpStream::connect(connect_addr).await?;
        c_client.write_all(b"connect").await?;
        let mut c_reply = [0u8; 10];
        c_client.read_exact(&mut c_reply).await?;
        assert_eq!(&c_reply, b"connect-ok");

        let mut l_client = TcpStream::connect(llm_addr).await?;
        l_client.write_all(b"llm").await?;
        let mut l_reply = [0u8; 6];
        l_client.read_exact(&mut l_reply).await?;
        assert_eq!(&l_reply, b"llm-ok");

        relay_task.abort();
        Ok(())
    }

    #[test]
    fn llm_proxy_env_should_export_all_base_urls_and_placeholders_when_unset() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3129);
        let vars = llm_proxy_env(addr, |_| false);
        assert!(vars.contains(&("ANTHROPIC_BASE_URL", "http://127.0.0.1:3129/anthropic".to_string())));
        assert!(vars.contains(&("OPENAI_BASE_URL", "http://127.0.0.1:3129/openai/v1".to_string())));
        assert!(vars.contains(&("GEMINI_API_BASE", "http://127.0.0.1:3129/gemini".to_string())));
        assert!(vars.contains(&("GOOGLE_GEMINI_BASE_URL", "http://127.0.0.1:3129/gemini".to_string())));
        assert!(vars.contains(&(
            "OPENROUTER_BASE_URL",
            "http://127.0.0.1:3129/openrouter/api/v1".to_string()
        )));
        assert!(vars.contains(&("ANTHROPIC_AUTH_TOKEN", LLM_PROXY_PLACEHOLDER_KEY.to_string())));
        assert!(
            !vars.iter().any(|(k, _)| *k == "ANTHROPIC_API_KEY"),
            "ANTHROPIC_API_KEY placeholder breaks headless Claude Code approval checks; use ANTHROPIC_AUTH_TOKEN"
        );
        assert!(vars.contains(&("OPENAI_API_KEY", LLM_PROXY_PLACEHOLDER_KEY.to_string())));
        assert!(vars.contains(&("GEMINI_API_KEY", LLM_PROXY_PLACEHOLDER_KEY.to_string())));
        assert!(vars.contains(&("OPENROUTER_API_KEY", LLM_PROXY_PLACEHOLDER_KEY.to_string())));

        let existing_api_key = llm_proxy_env(addr, |k| k == "ANTHROPIC_API_KEY");
        assert!(
            !existing_api_key
                .iter()
                .any(|(k, _)| *k == "ANTHROPIC_API_KEY" || *k == "ANTHROPIC_AUTH_TOKEN"),
            "explicit ANTHROPIC_API_KEY must not be overwritten or paired with ANTHROPIC_AUTH_TOKEN"
        );
        assert!(existing_api_key.iter().any(|(k, _)| *k == "OPENAI_API_KEY"));

        let existing_auth_token = llm_proxy_env(addr, |k| k == "ANTHROPIC_AUTH_TOKEN");
        assert!(
            !existing_auth_token
                .iter()
                .any(|(k, _)| *k == "ANTHROPIC_API_KEY" || *k == "ANTHROPIC_AUTH_TOKEN"),
            "explicit ANTHROPIC_AUTH_TOKEN must not be overwritten"
        );
    }

    #[tokio::test]
    async fn run_with_llm_should_export_llm_base_urls_to_child_only_when_llm_listener_is_present() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let out_with = dir.path().join("with-llm.env");
        let out_without = dir.path().join("without-llm.env");
        let connect_sock = dir.path().join("connect.sock");
        let llm_sock = dir.path().join("llm.sock");

        let connect_listener = loopback().await?;
        let llm_listener = loopback().await?;
        let llm_addr = llm_listener.local_addr()?;
        let status = run_with_llm(
            connect_listener,
            Arc::new(UnixConnector(connect_sock.clone())),
            Some(llm_listener),
            Some(Arc::new(UnixConnector(llm_sock))),
            &["acme/widget".to_string()],
            &args(&["sh", "-c", &format!("env > {}", out_with.display())]),
        )
        .await?;
        assert!(status.success());
        let with_env = std::fs::read_to_string(&out_with)?;
        if std::env::var_os("GIT_CONFIG_COUNT").is_none() {
            for line in [
                format!("GIT_CONFIG_KEY_0=url.http://{llm_addr}/forge/git/acme/widget.insteadOf\n"),
                "GIT_CONFIG_VALUE_0=https://github.com/acme/widget\n".to_string(),
                "GIT_CONFIG_COUNT=1\n".to_string(),
            ] {
                assert!(with_env.contains(&line), "{line:?} missing from:\n{with_env}");
            }
        }
        // INV-1: git reaches the forge with no credential of its own.
        let lower = with_env.to_ascii_lowercase();
        assert!(
            !lower.contains("extraheader") && !lower.contains("x-access-token"),
            "{with_env}"
        );
        assert!(
            with_env.contains(&format!("ANTHROPIC_BASE_URL=http://{llm_addr}/anthropic")),
            "{with_env}"
        );
        if std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_none() && std::env::var_os("ANTHROPIC_API_KEY").is_none() {
            assert!(
                with_env.contains(&format!("ANTHROPIC_AUTH_TOKEN={LLM_PROXY_PLACEHOLDER_KEY}\n")),
                "{with_env}"
            );
            assert!(
                !with_env.contains(&format!("ANTHROPIC_API_KEY={LLM_PROXY_PLACEHOLDER_KEY}\n")),
                "{with_env}"
            );
        }
        assert!(
            with_env.contains(&format!("OPENAI_BASE_URL=http://{llm_addr}/openai/v1")),
            "{with_env}"
        );

        let connect_listener2 = loopback().await?;
        let status2 = run_with_llm::<UnixConnector, UnixConnector>(
            connect_listener2,
            Arc::new(UnixConnector(connect_sock)),
            None,
            None,
            &["acme/widget".to_string()],
            &args(&[
                "sh",
                "-c",
                &format!("env -u ANTHROPIC_BASE_URL > /dev/null; env > {}", out_without.display()),
            ]),
        )
        .await?;
        assert!(status2.success());
        let without_env = std::fs::read_to_string(&out_without)?;
        assert!(
            !without_env.contains(&format!("http://{llm_addr}/anthropic")),
            "{without_env}"
        );
        assert!(
            !without_env.contains("/forge/git/"),
            "no LLM relay, no forge rewrite:\n{without_env}"
        );
        Ok(())
    }
}
