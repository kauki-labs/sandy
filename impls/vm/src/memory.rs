//! Host-side Memory Seam v2 guest-to-host vsock relay guard for VM backends (`QemuBackend` and `VfkitBackend`).
//!
//! Exposes a host UDS (`memory_socket`) to the guest over dedicated vsock port 5005.
//! Enforces:
//! - Dedicated vsock port `:5005` (separate from comms `:5004`, ACP `:5003`, LLM `:5002`, egress `:5001`, agent
//!   `:5000`).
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

/// Dedicated vsock port for Memory Seam v2 guest-to-host tunnel.
pub const MEMORY_VSOCK_PORT: u32 = 5005;

/// Maximum concurrent streams forwarded through the memory relay at once.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Idle timeout per forwarded stream (60 seconds).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Manages the host-side memory relay listener thread and resources.
///
/// Shuts down cleanly on drop, aborting ongoing relay tasks and unlinking any
/// intermediate staging socket without touching the caller's target socket or directory.
#[derive(Debug)]
pub struct MemoryRelayGuard {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    cleanup_socket: Option<PathBuf>,
}

impl MemoryRelayGuard {
    /// Start a Unix listener relay at `listen_socket` forwarding to `target_socket`.
    ///
    /// Used by macOS `VfkitBackend` (where vfkit connects to `listen_socket` on behalf of guest vsock `:5005`).
    /// Returns once `listen_socket` is bound and ready to accept connections.
    pub fn start_unix(target_socket: PathBuf, listen_socket: PathBuf) -> Result<Self, BackendError> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let thread_target = target_socket;
        let thread_listen = listen_socket.clone();
        let cleanup_socket = Some(listen_socket);

        let thread = std::thread::Builder::new()
            .name("sandy-memory-relay".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("start memory relay runtime: {err}")));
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
                                "bind memory listener {}: {err}",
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
                                            tracing::warn!("memory relay reached max concurrent streams ({MAX_CONCURRENT_STREAMS}); dropping connection");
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
                                        tracing::warn!(error = %err, "memory unix listener accept error");
                                        tokio::time::sleep(Duration::from_millis(100)).await;
                                    }
                                }
                            }
                        }
                    }
                });
            })
            .map_err(|err| BackendError::Spawn(format!("spawn memory relay thread: {err}")))?;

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
                    "memory relay thread exited before reporting readiness".to_string(),
                ))
            }
        }
    }

    /// Start a vsock listener relay on Linux host port 5005, accepting only from `guest_cid`.
    ///
    /// Used by Linux `QemuBackend` with vhost-vsock.
    #[cfg(target_os = "linux")]
    pub fn start_vsock(target_socket: PathBuf, guest_cid: u32) -> Result<Self, BackendError> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let thread_target = target_socket;

        let thread = std::thread::Builder::new()
            .name("sandy-memory-vsock".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("start memory vsock runtime: {err}")));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let addr = tokio_vsock::VsockAddr::new(tokio_vsock::VMADDR_CID_ANY, MEMORY_VSOCK_PORT);
                    let listener = match tokio_vsock::VsockListener::bind(addr) {
                        Ok(l) => {
                            let _ = ready_tx.send(Ok(()));
                            l
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(format!(
                                "bind memory vsock listener port {MEMORY_VSOCK_PORT}: {err}"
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
                                        tracing::warn!(error = %err, "memory vsock listener accept error");
                                        tokio::time::sleep(Duration::from_millis(100)).await;
                                    }
                                }
                            }
                        }
                    }
                });
            })
            .map_err(|err| BackendError::Spawn(format!("spawn memory vsock thread: {err}")))?;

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
                    "memory vsock thread exited before reporting readiness".to_string(),
                ))
            }
        }
    }

    /// On non-Linux hosts, QEMU vsock is unsupported.
    #[cfg(not(target_os = "linux"))]
    pub fn start_vsock(_target_socket: PathBuf, _guest_cid: u32) -> Result<Self, BackendError> {
        Err(BackendError::Spawn(
            "qemu memory relay needs a Linux host: the host reaches guest memory over AF_VSOCK (vhost-vsock)"
                .to_string(),
        ))
    }
}

impl Drop for MemoryRelayGuard {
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

/// Outcome of validating and dispatching an incoming memory stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum DispatchOutcome {
    /// Stream passed peer CID and concurrency checks and was forwarded.
    Dispatched,
    /// Stream arrived from a CID other than the expected guest CID and was dropped.
    UnauthorizedCid {
        /// Peer CID seen on the socket.
        peer: u32,
        /// Guest CID authorized for this VM instance.
        expected: u32,
    },
    /// Stream exceeded the concurrent stream cap and was dropped.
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
            "memory vsock rejected peer from unauthorized CID"
        );
        drop(stream);
        return DispatchOutcome::UnauthorizedCid {
            peer: peer_cid,
            expected: expected_cid,
        };
    }
    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
        tracing::warn!("memory relay reached max concurrent streams ({MAX_CONCURRENT_STREAMS}); dropping connection");
        drop(stream);
        return DispatchOutcome::ConcurrencyExceeded;
    };
    tokio::spawn(async move {
        relay_one(stream, target_socket, IDLE_TIMEOUT).await;
        drop(permit);
    });
    DispatchOutcome::Dispatched
}

async fn relay_one<S>(stream: S, target_socket: PathBuf, idle: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = match tokio::net::UnixStream::connect(&target_socket).await {
        Ok(t) => t,
        Err(err) => {
            tracing::warn!(target = %target_socket.display(), error = %err, "failed to dial memory target socket");
            return;
        }
    };
    match copy_until_idle(stream, target, idle).await {
        Err(err) if err.kind() != std::io::ErrorKind::ConnectionReset => {
            tracing::debug!(error = %err, "memory stream relay ended");
        }
        _ => {}
    }
}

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
    async fn memory_relay_unix_should_forward_and_preserve_target_socket() -> anyhow::Result<()> {
        let caller_dir = tempfile::tempdir()?;
        std::fs::set_permissions(caller_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let target_sock_path = caller_dir.path().join("memory-target.sock");

        let target_listener = tokio::net::UnixListener::bind(&target_sock_path)?;
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /mcp HTTP/1.1\r\n"));
            assert!(req.contains("Authorization: Bearer ms2_run_secret\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("write");
        });

        let relay_dir = tempfile::tempdir()?;
        let listen_sock_path = relay_dir.path().join("memory-listen.sock");

        let guard = MemoryRelayGuard::start_unix(target_sock_path.clone(), listen_sock_path.clone())?;
        assert!(listen_sock_path.exists());

        let mut client = tokio::net::UnixStream::connect(&listen_sock_path).await?;
        client
            .write_all(b"POST /mcp HTTP/1.1\r\nAuthorization: Bearer ms2_run_secret\r\nContent-Length: 2\r\n\r\nhi")
            .await?;

        let mut resp = vec![0u8; 1024];
        let n = client.read(&mut resp).await?;
        assert!(resp[..n].starts_with(b"HTTP/1.1 200 OK"));
        server_task.await?;

        drop(guard);
        assert!(!listen_sock_path.exists(), "staged listen socket must be unlinked");
        assert!(target_sock_path.exists(), "caller target socket must not be deleted");
        assert!(caller_dir.path().exists(), "caller dir must not be deleted");
        Ok(())
    }

    #[tokio::test]
    async fn memory_relay_should_reject_unauthorized_cid() -> anyhow::Result<()> {
        let caller_dir = tempfile::tempdir()?;
        std::fs::set_permissions(caller_dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let target_sock_path = caller_dir.path().join("memory-target.sock");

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
        let expected_guest_cid = 77;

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

        let mut buf = [0u8; 8];
        assert_eq!(evil_client.read(&mut buf).await?, 0);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(connections_received.load(Ordering::SeqCst), 0);

        let (mut good_client, good_relay) = tokio::io::duplex(1024);
        let outcome = dispatch_stream(
            good_relay,
            expected_guest_cid,
            expected_guest_cid,
            target_sock_path,
            semaphore,
        )
        .await;
        assert_eq!(outcome, DispatchOutcome::Dispatched);
        let n = good_client.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"OK");
        assert_eq!(connections_received.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
