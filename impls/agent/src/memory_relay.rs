//! `sandy-agent memory-relay`: guest-to-host vsock relay for Memory Seam v2 MCP.
//!
//! Listens on a guest loopback TCP address (default `127.0.0.1:5005`) and, for each connection,
//! dials the host over dedicated vsock port 5005 (`HOST_CID = 2`).
//! Enforces:
//! - Dedicated vsock port `:5005` (separate from comms `:5004`, ACP `:5003`, LLM `:5002`, egress `:5001`).
//! - Only dials `HOST_CID = 2` on Linux vsock.
//! - Bounded concurrency: maximum 16 concurrent forwarded streams via semaphore.
//! - Idle timeout: 60 seconds per stream.
//! - Zero secret logging: never logs HTTP headers or request/response payloads (INV-7).

use std::{
    ffi::OsString,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::TcpListener,
    sync::Semaphore,
    time::{Instant, timeout},
};

/// Dedicated vsock port for Memory Seam v2 MCP.
pub const MEMORY_VSOCK_PORT: u32 = 5005;

/// Default listen address in the guest.
pub const DEFAULT_LISTEN_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), MEMORY_VSOCK_PORT as u16);

/// Maximum concurrent streams forwarded through the relay.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Idle timeout per stream.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The vsock CID of the host.
#[cfg(target_os = "linux")]
const HOST_CID: u32 = 2;

const USAGE: &str =
    "usage: sandy-agent memory-relay [--listen IP:PORT] [--vsock-port PORT] [--unix-target PATH] [-- <cmd> [args...]]";

/// Arguments for `memory-relay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRelayArgs {
    /// Address to bind and listen on (defaults to `127.0.0.1:5005`).
    pub listen_addr: SocketAddr,
    /// Host vsock port to dial (defaults to `5005`).
    pub vsock_port: u32,
    /// Optional Unix domain socket path target (for non-Linux tests without vsock).
    pub unix_target: Option<PathBuf>,
    /// Optional child command (`-- <cmd> [args...]`) to supervise while the relay is listening.
    pub command: Vec<OsString>,
}

impl Default for MemoryRelayArgs {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR,
            vsock_port: MEMORY_VSOCK_PORT,
            unix_target: None,
            command: Vec::new(),
        }
    }
}

/// Parse command line arguments for `memory-relay`.
pub fn parse_args(args: &[OsString]) -> Result<MemoryRelayArgs, String> {
    let mut parsed = MemoryRelayArgs::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].to_str().ok_or(USAGE)?;
        if arg == "--" {
            let cmd = args[i + 1..].to_vec();
            if cmd.is_empty() {
                return Err(USAGE.to_string());
            }
            parsed.command = cmd;
            break;
        }
        match arg {
            "--listen" => {
                i += 1;
                if i >= args.len() {
                    return Err(USAGE.to_string());
                }
                let addr = args[i]
                    .to_str()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .ok_or_else(|| format!("--listen needs a valid IP:PORT; {USAGE}"))?;
                parsed.listen_addr = addr;
            }
            "--vsock-port" => {
                i += 1;
                if i >= args.len() {
                    return Err(USAGE.to_string());
                }
                let port = args[i]
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&p| p != u32::MAX)
                    .ok_or_else(|| format!("--vsock-port needs a valid port; {USAGE}"))?;
                parsed.vsock_port = port;
            }
            "--unix-target" => {
                i += 1;
                if i >= args.len() {
                    return Err(USAGE.to_string());
                }
                parsed.unix_target = Some(PathBuf::from(&args[i]));
            }
            _ => return Err(USAGE.to_string()),
        }
        i += 1;
    }

    Ok(parsed)
}

/// Dialer trait for establishing connections to the host.
pub trait HostDialer: Send + Sync + 'static {
    /// The stream type produced by this dialer.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    /// Dial the host and return the connected stream.
    fn dial(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Linux vsock dialer dialing `HOST_CID:port`.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub struct VsockHostDialer {
    /// Host vsock port to dial.
    pub port: u32,
}

#[cfg(target_os = "linux")]
impl HostDialer for VsockHostDialer {
    type Stream = tokio_vsock::VsockStream;

    async fn dial(&self) -> io::Result<Self::Stream> {
        tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(HOST_CID, self.port)).await
    }
}

/// Unix socket dialer for test harnesses or off-Linux environments.
#[derive(Clone)]
pub struct UnixHostDialer {
    /// Path to Unix domain socket to dial.
    pub path: PathBuf,
}

impl HostDialer for UnixHostDialer {
    type Stream = tokio::net::UnixStream;

    async fn dial(&self) -> io::Result<Self::Stream> {
        tokio::net::UnixStream::connect(&self.path).await
    }
}

/// Run the memory-relay server on the listener forwarding via `dialer`.
pub async fn serve<D: HostDialer>(listener: TcpListener, dialer: D) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
    let dialer = Arc::new(dialer);

    loop {
        let (client_stream, _peer_addr) = listener.accept().await?;

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!(
                    "sandy-agent memory-relay: hit concurrent stream limit ({MAX_CONCURRENT_STREAMS}); rejecting \
                     connection"
                );
                drop(client_stream);
                continue;
            }
        };

        let dialer = dialer.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match dialer.dial().await {
                Ok(host_stream) => {
                    pump_relay(client_stream, host_stream, IDLE_TIMEOUT).await;
                }
                Err(err) => {
                    eprintln!("sandy-agent memory-relay: failed to dial host for memory stream: {err}");
                }
            }
        });
    }
}

/// Bidirectional copy between client and host stream with idle timeout.
/// Activity in either direction resets the shared idle timeout.
/// Zero header or payload logging (INV-7).
pub async fn pump_relay<A, B>(mut a: A, mut b: B, idle_timeout: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (a_read, a_write) = split(&mut a);
    let (b_read, b_write) = split(&mut b);

    let _ = tokio::try_join!(
        pump_half(a_read, b_write, start, &last, idle_timeout),
        pump_half(b_read, a_write, start, &last, idle_timeout)
    );
}

async fn pump_half<R, W>(
    mut reader: R,
    mut writer: W,
    start: Instant,
    last: &AtomicU64,
    idle_timeout: Duration,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    let mut buf = [0u8; 8192];
    loop {
        match timeout(idle_timeout, reader.read(&mut buf)).await {
            Ok(Ok(0)) => {
                return writer.shutdown().await;
            }
            Ok(Ok(n)) => {
                timeout(idle_timeout, writer.write_all(&buf[..n]))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write stalled"))??;
                writer.flush().await?;
                last.store(elapsed_ms(start), Ordering::Relaxed);
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                if elapsed_ms(start).saturating_sub(last.load(Ordering::Relaxed)) >= idle_ms {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "memory stream idle timeout"));
                }
            }
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Run `memory-relay` on a pre-bound `listener`, supervise `command`, and stop the relay once the
/// child exits.
///
/// The caller binds `listener` before invoking this function so `127.0.0.1:5005` is already
/// accepting connections before the child process spawns.
pub async fn run_with_command<D: HostDialer>(
    listener: TcpListener,
    dialer: D,
    command: &[OsString],
) -> io::Result<std::process::ExitStatus> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "memory-relay child command is empty"))?;

    let relay_task = tokio::spawn(async move {
        let _ = serve(listener, dialer).await;
    });

    let mut child = tokio::process::Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .spawn()?;
    let status = child.wait().await;
    relay_task.abort();
    status
}

/// CLI entrypoint for `sandy-agent memory-relay`.
pub fn cli(args: &[OsString]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("sandy-agent: {err}");
            return ExitCode::from(2);
        }
    };

    // Bind synchronously before starting the runtime or spawning any child command so the guest
    // loopback listener is guaranteed ready before the job runs.
    let std_listener =
        match std::net::TcpListener::bind(parsed.listen_addr).and_then(|l| l.set_nonblocking(true).map(|()| l)) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("sandy-agent memory-relay: bind {}: {err}", parsed.listen_addr);
                return ExitCode::from(1);
            }
        };

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("sandy-agent memory-relay: runtime init: {err}");
            return ExitCode::from(1);
        }
    };

    runtime.block_on(async move {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("sandy-agent memory-relay: adopt listener {}: {err}", parsed.listen_addr);
                return ExitCode::from(1);
            }
        };

        if let Some(unix_path) = parsed.unix_target {
            let dialer = UnixHostDialer { path: unix_path };
            if parsed.command.is_empty() {
                if let Err(err) = serve(listener, dialer).await {
                    eprintln!("sandy-agent memory-relay: server error: {err}");
                    return ExitCode::from(1);
                }
                ExitCode::SUCCESS
            } else {
                match run_with_command(listener, dialer, &parsed.command).await {
                    Ok(status) => ExitCode::from(crate::exit_code(status)),
                    Err(err) => {
                        eprintln!("sandy-agent memory-relay: run child command: {err}");
                        ExitCode::from(1)
                    }
                }
            }
        } else {
            #[cfg(target_os = "linux")]
            {
                let dialer = VsockHostDialer {
                    port: parsed.vsock_port,
                };
                if parsed.command.is_empty() {
                    if let Err(err) = serve(listener, dialer).await {
                        eprintln!("sandy-agent memory-relay: server error: {err}");
                        return ExitCode::from(1);
                    }
                    ExitCode::SUCCESS
                } else {
                    match run_with_command(listener, dialer, &parsed.command).await {
                        Ok(status) => ExitCode::from(crate::exit_code(status)),
                        Err(err) => {
                            eprintln!("sandy-agent memory-relay: run child command: {err}");
                            ExitCode::from(1)
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("sandy-agent memory-relay: vsock dialer only available on Linux (or supply --unix-target)");
                ExitCode::from(1)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use tokio::net::TcpStream;

    use super::*;

    #[test]
    fn memory_relay_should_use_default_port_5005() -> anyhow::Result<()> {
        let parsed = parse_args(&[]).map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(parsed.listen_addr, DEFAULT_LISTEN_ADDR);
        assert_eq!(parsed.vsock_port, MEMORY_VSOCK_PORT);
        assert_eq!(parsed.vsock_port, 5005);
        assert_eq!(parsed.unix_target, None);
        Ok(())
    }

    #[test]
    fn memory_relay_should_parse_custom_args() -> anyhow::Result<()> {
        let args: Vec<OsString> = vec![
            "--listen".into(),
            "127.0.0.1:8085".into(),
            "--vsock-port".into(),
            "5005".into(),
            "--unix-target".into(),
            "/tmp/memory.sock".into(),
        ];
        let parsed = parse_args(&args).map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(parsed.listen_addr, "127.0.0.1:8085".parse::<SocketAddr>()?);
        assert_eq!(parsed.vsock_port, 5005);
        assert_eq!(parsed.unix_target, Some(PathBuf::from("/tmp/memory.sock")));
        Ok(())
    }

    #[tokio::test]
    async fn memory_relay_should_forward_mcp_http_post_with_bearer_token() -> anyhow::Result<()> {
        let temp = tempfile::tempdir().context("tempdir")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let host_sock = temp.path().join("memory-host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host_sock)?;

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = host_listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert!(req.contains("Authorization: Bearer ms2_test_token_999\r\n"));
            assert!(req.ends_with("\r\n\r\n{\"method\":\"tools/list\"}"));

            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"result\":[]}")
                .await
                .expect("write");
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp_listener.local_addr()?;

        let dialer = UnixHostDialer {
            path: host_sock.clone(),
        };
        tokio::spawn(async move {
            let _ = serve(tcp_listener, dialer).await;
        });

        let mut client = TcpStream::connect(tcp_addr).await?;
        let request = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nAuthorization: Bearer \
                       ms2_test_token_999\r\nContent-Length: 23\r\n\r\n{\"method\":\"tools/list\"}";
        client.write_all(request.as_bytes()).await?;

        let mut resp = vec![0u8; 1024];
        let n = client.read(&mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("{\"result\":[]}"));
        server_task.await?;
        Ok(())
    }

    #[tokio::test]
    async fn memory_relay_should_cap_concurrent_streams_at_16() -> anyhow::Result<()> {
        let temp = tempfile::tempdir().context("tempdir")?;
        let host_sock = temp.path().join("memory-host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host_sock)?;

        tokio::spawn(async move {
            let mut streams = Vec::new();
            while let Ok((stream, _)) = host_listener.accept().await {
                streams.push(stream);
            }
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp_listener.local_addr()?;

        let dialer = UnixHostDialer { path: host_sock };
        tokio::spawn(async move {
            let _ = serve(tcp_listener, dialer).await;
        });

        let mut clients = Vec::new();
        for _ in 0..MAX_CONCURRENT_STREAMS {
            clients.push(TcpStream::connect(tcp_addr).await?);
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut overflow = TcpStream::connect(tcp_addr).await?;
        let mut buf = [0u8; 1];
        let n = overflow.read(&mut buf).await?;
        assert_eq!(n, 0, "17th stream beyond concurrency limit must close immediately");
        Ok(())
    }

    #[tokio::test]
    async fn memory_relay_should_wrap_child_command_with_listener_ready() -> anyhow::Result<()> {
        let parsed = parse_args(&[
            "--vsock-port".into(),
            "5005".into(),
            "--".into(),
            "sh".into(),
            "-c".into(),
            "exit 7".into(),
        ])
        .map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(parsed.vsock_port, 5005);
        assert_eq!(
            parsed.command,
            vec![OsString::from("sh"), OsString::from("-c"), OsString::from("exit 7")]
        );

        let temp = tempfile::tempdir().context("tempdir")?;
        let host_sock = temp.path().join("memory-wrap.sock");
        let _host_listener = tokio::net::UnixListener::bind(&host_sock)?;
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let status = run_with_command(tcp_listener, UnixHostDialer { path: host_sock }, &parsed.command).await?;
        assert_eq!(status.code(), Some(7));
        Ok(())
    }
}
