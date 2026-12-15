//! Host-side comms-mcp guest-to-host vsock relay guard for VM backends (`QemuBackend` and `VfkitBackend`).
//!
//! Exposes a host UDS (`comms_socket`) to the guest over dedicated vsock port 5004.
//! Enforces:
//! - Dedicated vsock port `:5004` (separate from ACP `:5003`, egress `:5001`, LLM `:5002`, agent `:5000`).
//! - Host-side peer CID check: accepts only connections from the configured guest VM CID.
//! - Bounded concurrency: maximum 16 concurrent forwarded streams via semaphore.
//! - Idle timeout: 60 seconds per stream.
//! - Zero secret logging: never logs HTTP headers or body payloads (INV-7).
//! - Caller UDS safety: never deletes or unlinks the caller's target UDS or its parent directory on VM drop.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::Duration,
};

use sandy::BackendError;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::{Semaphore, oneshot},
    time::{Instant, timeout},
};

/// Dedicated vsock port for comms-mcp guest-to-host tunnel.
pub const COMMS_VSOCK_PORT: u32 = 5004;

/// Maximum concurrent streams forwarded through the comms relay at once.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Idle timeout per forwarded stream (60 seconds).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Manages the host-side comms relay listener thread and resources.
///
/// Shuts down cleanly on drop, aborting ongoing relay tasks and unlinking any
/// intermediate staging socket without touching the caller's target socket or directory.
#[derive(Debug)]
pub struct CommsRelayGuard {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    cleanup_socket: Option<PathBuf>,
}

impl CommsRelayGuard {
    /// Start a Unix listener relay at `listen_socket` forwarding to `target_socket`.
    ///
    /// Used by macOS `VfkitBackend` (where vfkit connects to `listen_socket` on behalf of guest vsock :5004).
    /// Returns once `listen_socket` is bound and ready to accept connections.
    pub fn start_unix(target_socket: PathBuf, listen_socket: PathBuf) -> Result<Self, BackendError> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let thread_target = target_socket.clone();
        let thread_listen = listen_socket.clone();
        let cleanup_socket = Some(listen_socket);

        let thread = std::thread::Builder::new()
            .name("sandy-comms-relay".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("start comms relay runtime: {err}")));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let listener = match tokio::net::UnixListener::bind(&thread_listen) {
                        Ok(l) => {
                            let _ = ready_tx.send(Ok(()));
                            l
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(format!(
                                "bind comms listener {}: {err}",
                                thread_listen.display()
                            )));
                            return;
                        }
                    };

                    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => break,
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((stream, _)) => {
                                        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                                            tracing::warn!("comms relay reached max concurrent streams ({MAX_CONCURRENT_STREAMS}); dropping connection");
                                            drop(stream);
                                            continue;
                                        };
                                        let target = thread_target.clone();
                                        tokio::spawn(async move {
                                            relay_one(stream, target, IDLE_TIMEOUT).await;
                                            drop(permit);
                                        });
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "comms unix listener accept error");
                                        tokio::time::sleep(Duration::from_millis(100)).await;
                                    }
                                }
                            }
                        }
                    }
                });
            })
            .map_err(|err| BackendError::Spawn(format!("spawn comms relay thread: {err}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shutdown: Some(shutdown_tx),
                thread: Some(thread),
                cleanup_socket,
            }),
            Ok(Err(msg)) => {
                let _ = thread.join();
                Err(BackendError::Spawn(msg))
            }
            Err(_) => {
                let _ = thread.join();
                Err(BackendError::Spawn(
                    "comms relay thread exited before reporting readiness".to_string(),
                ))
            }
        }
    }

    /// Start a vsock listener relay on Linux host port 5004, accepting only from `guest_cid`.
    ///
    /// Used by Linux `QemuBackend` with vhost-vsock.
    #[cfg(target_os = "linux")]
    pub fn start_vsock(target_socket: PathBuf, guest_cid: u32) -> Result<Self, BackendError> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let thread_target = target_socket;

        let thread = std::thread::Builder::new()
            .name("sandy-comms-vsock".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("start comms vsock runtime: {err}")));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let addr = tokio_vsock::VsockAddr::new(tokio_vsock::VMADDR_CID_ANY, COMMS_VSOCK_PORT);
                    let listener = match tokio_vsock::VsockListener::bind(addr) {
                        Ok(l) => {
                            let _ = ready_tx.send(Ok(()));
                            l
                        }
                        Err(err) => {
                            let _ =
                                ready_tx.send(Err(format!("bind comms vsock listener port {COMMS_VSOCK_PORT}: {err}")));
                            return;
                        }
                    };

                    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => break,
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((stream, peer_addr)) => {
                                        let _ = dispatch_stream(
                                            stream,
                                            peer_addr.cid(),
                                            guest_cid,
                                            thread_target.clone(),
                                            Arc::clone(&semaphore),
                                        )
                                        .await;
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "comms vsock listener accept error");
                                        tokio::time::sleep(Duration::from_millis(100)).await;
                                    }
                                }
                            }
                        }
                    }
                });
            })
            .map_err(|err| BackendError::Spawn(format!("spawn comms vsock thread: {err}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shutdown: Some(shutdown_tx),
                thread: Some(thread),
                cleanup_socket: None,
            }),
            Ok(Err(msg)) => {
                let _ = thread.join();
                Err(BackendError::Spawn(msg))
            }
            Err(_) => {
                let _ = thread.join();
                Err(BackendError::Spawn(
                    "comms vsock thread exited before reporting readiness".to_string(),
                ))
            }
        }
    }

    /// On non-Linux hosts, QEMU vsock is unsupported.
    #[cfg(not(target_os = "linux"))]
    pub fn start_vsock(_target_socket: PathBuf, _guest_cid: u32) -> Result<Self, BackendError> {
        Err(BackendError::Spawn(
            "qemu comms relay needs a Linux host: the host reaches guest comms over AF_VSOCK (vhost-vsock)".to_string(),
        ))
    }
}

impl Drop for CommsRelayGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(ref sock) = self.cleanup_socket {
            let _ = std::fs::remove_file(sock);
        }
    }
}

/// Outcome of validating and dispatching an incoming comms stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum DispatchOutcome {
    Dispatched,
    UnauthorizedCid { peer: u32, expected: u32 },
    ConcurrencyExceeded,
}

/// Dispatches an incoming stream if peer CID is authorized and concurrency is within limits.
/// Drops unauthorized or excess streams fail-closed (INV-8).
#[allow(dead_code)]
pub async fn dispatch_stream<S>(
    stream: S,
    peer_cid: u32,
    expected_cid: u32,
    target_socket: PathBuf,
    semaphore: Arc<Semaphore>,
) -> DispatchOutcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if peer_cid != expected_cid {
        tracing::warn!(
            peer_cid = peer_cid,
            expected_cid = expected_cid,
            "comms vsock rejected peer from unauthorized CID"
        );
        drop(stream);
        return DispatchOutcome::UnauthorizedCid {
            peer: peer_cid,
            expected: expected_cid,
        };
    }
    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
        tracing::warn!("comms relay reached max concurrent streams ({MAX_CONCURRENT_STREAMS}); dropping connection");
        drop(stream);
        return DispatchOutcome::ConcurrencyExceeded;
    };
    tokio::spawn(async move {
        relay_one(stream, target_socket, IDLE_TIMEOUT).await;
        drop(permit);
    });
    DispatchOutcome::Dispatched
}

/// Forwards an accepted stream to the target Unix socket bidirectionally.
async fn relay_one<S>(stream: S, target_socket: PathBuf, idle: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = match tokio::net::UnixStream::connect(&target_socket).await {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(target = %target_socket.display(), error = %err, "failed to dial comms target socket");
            return;
        }
    };
    match copy_until_idle(stream, target, idle).await {
        Err(err) if err.kind() != std::io::ErrorKind::ConnectionReset => {
            tracing::debug!(error = %err, "comms stream relay ended");
        }
        _ => {}
    }
}

/// Copy both directions until EOF or idle timeout.
async fn copy_until_idle<A, B>(a: A, b: B, idle: Duration) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (a_read, a_write) = split(a);
    let (b_read, b_write) = split(b);
    tokio::try_join!(
        pump(a_read, b_write, start, &last, idle),
        pump(b_read, a_write, start, &last, idle)
    )
    .map(|_| ())
}

/// One direction of [`copy_until_idle`].
async fn pump<R, W>(mut from: R, mut to: W, start: Instant, last: &AtomicU64, idle: Duration) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match timeout(idle, from.read(&mut buf)).await {
            Ok(Ok(0)) => return to.shutdown().await,
            Ok(Ok(n)) => {
                timeout(idle, to.write_all(&buf[..n]))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write stalled"))??;
                last.store(elapsed_ms(start), Ordering::Relaxed);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                if elapsed_ms(start).saturating_sub(last.load(Ordering::Relaxed)) >= idle_ms {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connection idle"));
                }
            }
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn comms_relay_unix_forwards_cleanly_and_does_not_delete_target_socket_or_dir() -> anyhow::Result<()> {
        let caller_dir = tempfile::tempdir()?;
        std::fs::set_permissions(caller_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let target_sock_path = caller_dir.path().join("target.sock");

        // Mock target server
        let target_listener = tokio::net::UnixListener::bind(&target_sock_path)?;
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert!(req.contains("Authorization: Bearer test-secret-token\r\n"));
            assert!(req.ends_with("\r\n\r\nhello"));
            // Echo response
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let relay_dir = tempfile::tempdir()?;
        let listen_sock_path = relay_dir.path().join("listen.sock");

        let guard = CommsRelayGuard::start_unix(target_sock_path.clone(), listen_sock_path.clone())?;
        assert!(listen_sock_path.exists());

        // Connect client to listen socket and send HTTP POST with Authorization header
        let mut client = tokio::net::UnixStream::connect(&listen_sock_path).await?;
        client
            .write_all(
                b"POST /mcp HTTP/1.1\r\nAuthorization: Bearer test-secret-token\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await?;

        let mut resp = vec![0u8; 1024];
        let n = client.read(&mut resp).await?;
        assert!(resp[..n].starts_with(b"HTTP/1.1 200 OK"));
        server_task.await?;

        drop(guard);
        // Staged listen socket is unlinked
        assert!(!listen_sock_path.exists(), "staged listen socket must be unlinked");
        // Target socket and directory are untouched!
        assert!(
            target_sock_path.exists(),
            "target socket must NOT be deleted by guard drop"
        );
        assert!(
            caller_dir.path().exists(),
            "caller dir must NOT be deleted by guard drop"
        );

        Ok(())
    }

    #[tokio::test]
    async fn comms_relay_concurrency_bounded_at_16() -> anyhow::Result<()> {
        let caller_dir = tempfile::tempdir()?;
        let target_sock_path = caller_dir.path().join("target.sock");

        let target_listener = tokio::net::UnixListener::bind(&target_sock_path)?;
        // Hold connections open in target listener
        let _server_task = tokio::spawn(async move {
            let mut streams = Vec::new();
            while let Ok((stream, _)) = target_listener.accept().await {
                streams.push(stream);
            }
        });

        let relay_dir = tempfile::tempdir()?;
        let listen_sock_path = relay_dir.path().join("listen.sock");

        let _guard = CommsRelayGuard::start_unix(target_sock_path, listen_sock_path.clone())?;

        // Launch 32 client connections
        let mut clients = Vec::new();
        for _ in 0..32 {
            if let Ok(client) = tokio::net::UnixStream::connect(&listen_sock_path).await {
                clients.push(client);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Give server time to register connections
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Verify excess connections are rejected / closed
        let mut closed_count = 0;
        let mut open_count = 0;
        for client in clients {
            let mut buf = [0u8; 1];
            match client.try_read(&mut buf) {
                Ok(0) => closed_count += 1,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => open_count += 1,
                _ => {}
            }
        }

        assert!(
            open_count <= MAX_CONCURRENT_STREAMS,
            "open connections ({open_count}) must be <= {MAX_CONCURRENT_STREAMS}"
        );
        assert!(closed_count >= 16, "at least 16 connections must have been closed");
        Ok(())
    }

    #[tokio::test]
    async fn comms_relay_rejects_unauthorized_cid() -> anyhow::Result<()> {
        let caller_dir = tempfile::tempdir()?;
        std::fs::set_permissions(caller_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let target_sock_path = caller_dir.path().join("target.sock");

        let target_listener = tokio::net::UnixListener::bind(&target_sock_path)?;
        let connections_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conn_counter = Arc::clone(&connections_received);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = target_listener.accept().await {
                conn_counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"OK").await;
            }
        });

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
        let expected_guest_cid = 42;

        // 1. Adversarial: connection from wrong CID (999 != 42)
        let (mut evil_client, evil_relay) = tokio::io::duplex(1024);
        let outcome = dispatch_stream(
            evil_relay,
            999,
            expected_guest_cid,
            target_sock_path.clone(),
            Arc::clone(&semaphore),
        )
        .await;

        assert_eq!(
            outcome,
            DispatchOutcome::UnauthorizedCid {
                peer: 999,
                expected: expected_guest_cid,
            }
        );

        // Evil client stream must be closed (read returns 0 bytes EOF)
        let mut buf = [0u8; 10];
        let n = evil_client.read(&mut buf).await?;
        assert_eq!(n, 0, "unauthorized CID stream must be dropped immediately (EOF)");

        // Target server must have received 0 connections from evil CID
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(connections_received.load(Ordering::SeqCst), 0);

        // 2. Positive: connection from authorized CID (42 == 42)
        let (mut good_client, good_relay) = tokio::io::duplex(1024);
        let outcome = dispatch_stream(
            good_relay,
            expected_guest_cid,
            expected_guest_cid,
            target_sock_path.clone(),
            Arc::clone(&semaphore),
        )
        .await;

        assert_eq!(outcome, DispatchOutcome::Dispatched);

        // Good client receives the response from target server
        let n = good_client.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"OK");
        assert_eq!(connections_received.load(Ordering::SeqCst), 1);

        Ok(())
    }
}
