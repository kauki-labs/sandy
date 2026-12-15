//! `sandy-agent comms-relay`: guest-to-host vsock relay for comms-mcp.
//!
//! Listens on a guest TCP address (default `127.0.0.1:5004`) and, for each connection,
//! dials the host over dedicated vsock port 5004 (`HOST_CID = 2`).
//! Enforces:
//! - Dedicated vsock port `:5004` (separate from ACP `:5003`, egress `:5001`, etc.).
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

/// Dedicated vsock port for comms-mcp.
pub const COMMS_VSOCK_PORT: u32 = 5004;

/// Default listen address in the guest.
pub const DEFAULT_LISTEN_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), COMMS_VSOCK_PORT as u16);

/// Maximum concurrent streams forwarded through the relay.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Idle timeout per stream.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The vsock CID of the host.
#[cfg(target_os = "linux")]
const HOST_CID: u32 = 2;

const USAGE: &str = "usage: sandy-agent comms-relay [--listen IP:PORT] [--vsock-port PORT] [--unix-target PATH]";

/// Arguments for `comms-relay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommsRelayArgs {
    /// Address to bind and listen on (defaults to 127.0.0.1:5004).
    pub listen_addr: SocketAddr,
    /// Host vsock port to dial (defaults to 5004).
    pub vsock_port: u32,
    /// Optional Unix domain socket path target (for non-Linux tests without vsock).
    pub unix_target: Option<PathBuf>,
}

impl Default for CommsRelayArgs {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR,
            vsock_port: COMMS_VSOCK_PORT,
            unix_target: None,
        }
    }
}

/// Parse command line arguments for `comms-relay`.
pub fn parse_args(args: &[OsString]) -> Result<CommsRelayArgs, String> {
    let mut parsed = CommsRelayArgs::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].to_str().ok_or(USAGE)?;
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

/// Linux vsock dialer dialing HOST_CID:port.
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

/// Run the comms-relay server on the listener forwarding via `dialer`.
pub async fn serve<D: HostDialer>(listener: TcpListener, dialer: D) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
    let dialer = Arc::new(dialer);

    loop {
        let (client_stream, _peer_addr) = listener.accept().await?;

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!(
                    "sandy-agent comms-relay: hit concurrent stream limit ({MAX_CONCURRENT_STREAMS}); rejecting \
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
                    eprintln!("sandy-agent comms-relay: failed to dial host for comms stream: {err}");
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
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "comms stream idle timeout"));
                }
            }
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// CLI entrypoint for `sandy-agent comms-relay`.
pub fn cli(args: &[OsString]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("sandy-agent: {err}");
            return ExitCode::from(2);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("sandy-agent comms-relay: runtime init: {err}");
            return ExitCode::from(1);
        }
    };

    runtime.block_on(async move {
        let listener = match TcpListener::bind(parsed.listen_addr).await {
            Ok(l) => l,
            Err(err) => {
                eprintln!("sandy-agent comms-relay: bind {}: {err}", parsed.listen_addr);
                return ExitCode::from(1);
            }
        };

        if let Some(unix_path) = parsed.unix_target {
            let dialer = UnixHostDialer { path: unix_path };
            if let Err(err) = serve(listener, dialer).await {
                eprintln!("sandy-agent comms-relay: server error: {err}");
                return ExitCode::from(1);
            }
        } else {
            #[cfg(target_os = "linux")]
            {
                let dialer = VsockHostDialer {
                    port: parsed.vsock_port,
                };
                if let Err(err) = serve(listener, dialer).await {
                    eprintln!("sandy-agent comms-relay: server error: {err}");
                    return ExitCode::from(1);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("sandy-agent comms-relay: vsock dialer only available on Linux (or supply --unix-target)");
                return ExitCode::from(1);
            }
        }

        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    #[test]
    fn parse_default_args() {
        let parsed = parse_args(&[]).unwrap();
        assert_eq!(parsed.listen_addr, DEFAULT_LISTEN_ADDR);
        assert_eq!(parsed.vsock_port, COMMS_VSOCK_PORT);
        assert_eq!(parsed.unix_target, None);
    }

    #[test]
    fn parse_custom_args() {
        let args: Vec<OsString> = vec![
            "--listen".into(),
            "127.0.0.1:8080".into(),
            "--vsock-port".into(),
            "5004".into(),
            "--unix-target".into(),
            "/tmp/test.sock".into(),
        ];
        let parsed = parse_args(&args).unwrap();
        assert_eq!(parsed.listen_addr, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed.vsock_port, 5004);
        assert_eq!(parsed.unix_target, Some(PathBuf::from("/tmp/test.sock")));
    }

    #[tokio::test]
    async fn comms_relay_bidirectional_roundtrip() {
        let temp = tempfile::tempdir().unwrap();
        let host_sock = temp.path().join("host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host_sock).unwrap();

        // Echo server simulating host comms-mcp
        tokio::spawn(async move {
            let (mut stream, _) = host_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            // Echo back
            stream.write_all(&buf[..n]).await.unwrap();
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let dialer = UnixHostDialer {
            path: host_sock.clone(),
        };

        tokio::spawn(async move {
            let _ = serve(tcp_listener, dialer).await;
        });

        let mut client = TcpStream::connect(tcp_addr).await.unwrap();
        client.write_all(b"PING").await.unwrap();

        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"PING");
    }

    #[tokio::test]
    async fn comms_relay_roundtrip_http_post_mcp_with_auth_header() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let host_sock = temp.path().join("host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host_sock).unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = host_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert!(req.contains("Authorization: Bearer mcp-secret-token-12345\r\n"));
            assert!(req.ends_with("\r\n\r\n{\"method\":\"ping\"}"));

            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"result\":\"pong\"}")
                .await
                .unwrap();
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let dialer = UnixHostDialer {
            path: host_sock.clone(),
        };

        tokio::spawn(async move {
            let _ = serve(tcp_listener, dialer).await;
        });

        let mut client = TcpStream::connect(tcp_addr).await.unwrap();
        let request = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer \
                       mcp-secret-token-12345\r\nContent-Length: 17\r\n\r\n{\"method\":\"ping\"}";
        client.write_all(request.as_bytes()).await.unwrap();

        let mut resp = vec![0u8; 1024];
        let n = client.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("{\"result\":\"pong\"}"));
    }

    #[tokio::test]
    async fn comms_relay_concurrency_bounded_to_16() {
        let temp = tempfile::tempdir().unwrap();
        let host_sock = temp.path().join("host.sock");
        let host_listener = tokio::net::UnixListener::bind(&host_sock).unwrap();

        // Host server that holds streams open
        tokio::spawn(async move {
            let mut streams = Vec::new();
            while let Ok((stream, _)) = host_listener.accept().await {
                streams.push(stream);
            }
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let dialer = UnixHostDialer {
            path: host_sock.clone(),
        };

        tokio::spawn(async move {
            let _ = serve(tcp_listener, dialer).await;
        });

        let mut clients = Vec::new();
        for _ in 0..16 {
            let c = TcpStream::connect(tcp_addr).await.unwrap();
            clients.push(c);
        }

        // Give server time to acquire permits
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 17th connection: server should drop it immediately
        let mut overflow = TcpStream::connect(tcp_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = overflow.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "excess connection beyond 16 was closed by relay");
    }

    #[tokio::test]
    async fn comms_relay_unidirectional_traffic_does_not_timeout_while_active() {
        let (mut client_stream, host_stream) = tokio::io::duplex(1024);
        let (mut server_stream, relay_stream) = tokio::io::duplex(1024);

        // Idle timeout is 100ms.
        let idle_timeout = Duration::from_millis(100);
        let relay_task = tokio::spawn(pump_relay(host_stream, relay_stream, idle_timeout));

        let client_task = tokio::spawn(async move {
            // Client sends chunk 1 at 0ms
            client_stream.write_all(b"chunk1").await.unwrap();
            client_stream.flush().await.unwrap();

            // Client waits 60ms, sends chunk 2 at 60ms (server never sends data back!)
            tokio::time::sleep(Duration::from_millis(60)).await;
            client_stream.write_all(b"chunk2").await.unwrap();
            client_stream.flush().await.unwrap();

            // Client waits 60ms, sends chunk 3 at 120ms (total 120ms > 100ms idle_timeout)
            tokio::time::sleep(Duration::from_millis(60)).await;
            client_stream.write_all(b"chunk3").await.unwrap();
            client_stream.flush().await.unwrap();

            // Close write half
            client_stream.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok(n) = server_stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }

        client_task.await.unwrap();
        relay_task.await.unwrap();
        assert_eq!(&received, b"chunk1chunk2chunk3");
    }
}
