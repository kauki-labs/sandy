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

#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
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

/// Maximum concurrent streams forwarded through the memory relay per VM instance.
pub const MAX_CONCURRENT_STREAMS: usize = 16;

/// Idle timeout per forwarded stream (60 seconds).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct RouteEntry {
    target: PathBuf,
    semaphore: Arc<Semaphore>,
}

/// Per-run CID-to-target routing table shared by the host-wide Linux vsock `:5005` listener.
///
/// Linux exposes one host-wide vsock port namespace, so concurrent QEMU runs share a single
/// listener bound to `VMADDR_CID_ANY:5005` and register their own guest CID here while active.
#[derive(Debug, Default)]
pub struct VsockRouteTable {
    routes: Mutex<HashMap<u32, RouteEntry>>,
}

#[allow(dead_code)]
impl VsockRouteTable {
    /// Create an empty routing table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
        }
    }

    /// Register `guest_cid -> target_socket` with an isolated per-VM concurrency semaphore.
    ///
    /// # Errors
    /// Returns [`BackendError::Spawn`] if `guest_cid` is already registered.
    pub fn register(&self, guest_cid: u32, target_socket: PathBuf) -> Result<(), BackendError> {
        let mut guard = self.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.contains_key(&guest_cid) {
            return Err(BackendError::Spawn(format!(
                "memory vsock CID {guest_cid} is already registered"
            )));
        }
        guard.insert(
            guest_cid,
            RouteEntry {
                target: target_socket,
                semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS)),
            },
        );
        Ok(())
    }

    /// Unregister `guest_cid` and return the number of remaining active registrations.
    pub fn unregister(&self, guest_cid: u32) -> usize {
        let mut guard = self.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&guest_cid);
        guard.len()
    }

    /// Look up the target UDS and concurrency semaphore for `peer_cid`.
    #[must_use]
    pub fn lookup(&self, peer_cid: u32) -> Option<(PathBuf, Arc<Semaphore>)> {
        let guard = self.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&peer_cid)
            .map(|entry| (entry.target.clone(), Arc::clone(&entry.semaphore)))
    }
}

#[cfg(target_os = "linux")]
struct SharedVsockHost {
    table: Arc<VsockRouteTable>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
static SHARED_VSOCK: OnceLock<Mutex<Option<SharedVsockHost>>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn shared_vsock_slot() -> &'static Mutex<Option<SharedVsockHost>> {
    SHARED_VSOCK.get_or_init(|| Mutex::new(None))
}

#[cfg(target_os = "linux")]
fn spawn_shared_vsock_host() -> Result<SharedVsockHost, BackendError> {
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let table = Arc::new(VsockRouteTable::new());
    let thread_table = Arc::clone(&table);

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

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, peer_addr)) => {
                                    let _ = dispatch_routed_stream(stream, peer_addr.cid(), &thread_table).await;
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
        Ok(Ok(())) => Ok(SharedVsockHost {
            table,
            shutdown: Some(shutdown_tx),
            thread: Some(thread),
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

/// Manages the host-side memory relay listener thread or shared vsock CID registration.
///
/// Shuts down or unregisters cleanly on drop and unlinks any intermediate staging socket without
/// touching the caller's target socket or directory.
#[derive(Debug)]
pub struct MemoryRelayGuard {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    cleanup_socket: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    registered_cid: Option<u32>,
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
                #[cfg(target_os = "linux")]
                registered_cid: None,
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

    /// Register `guest_cid -> target_socket` on the shared Linux host vsock `:5005` listener.
    ///
    /// Lazily binds the host-wide `VMADDR_CID_ANY:5005` listener on the first active QEMU run and
    /// tears it down when the last active guard drops, so concurrent memory-enabled QEMU runs share
    /// port 5005 without `EADDRINUSE` while preserving per-CID authorization.
    #[cfg(target_os = "linux")]
    pub fn start_vsock(target_socket: PathBuf, guest_cid: u32) -> Result<Self, BackendError> {
        let mut slot = shared_vsock_slot()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let started_new = slot.is_none();
        let host = match slot.as_ref() {
            Some(existing) => existing,
            None => slot.insert(spawn_shared_vsock_host()?),
        };
        let reg_res = host.table.register(guest_cid, target_socket);
        if let Err(err) = reg_res {
            if started_new && let Some(mut host) = slot.take() {
                drop(slot);
                if let Some(tx) = host.shutdown.take() {
                    let _ = tx.send(());
                }
                if let Some(t) = host.thread.take() {
                    let _ = t.join();
                }
            }
            return Err(err);
        }
        Ok(Self {
            shutdown: None,
            thread: None,
            cleanup_socket: None,
            registered_cid: Some(guest_cid),
        })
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
        #[cfg(target_os = "linux")]
        if let Some(cid) = self.registered_cid.take() {
            // Keep shutdown + join inside the slot lock (the listener thread never acquires
            // SHARED_VSOCK, so this cannot deadlock) so a concurrent `start_vsock` waits until
            // the old `:5005` listener closes before re-binding.
            let mut slot = shared_vsock_slot()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(host) = slot.as_ref()
                && host.table.unregister(cid) == 0
                && let Some(mut host) = slot.take()
            {
                if let Some(tx) = host.shutdown.take() {
                    let _ = tx.send(());
                }
                if let Some(thread) = host.thread.take() {
                    let _ = thread.join();
                }
            }
        }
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
        /// Guest CID authorized for this VM instance (`0` when unregistered in shared route table).
        expected: u32,
    },
    /// Stream exceeded the concurrent stream cap and was dropped.
    ConcurrencyExceeded,
}

/// Dispatches an incoming stream using the shared [`VsockRouteTable`].
///
/// Drops streams from unregistered CIDs or CIDs exceeding their concurrency cap fail-closed (INV-8).
#[allow(dead_code)]
pub async fn dispatch_routed_stream<S>(stream: S, peer_cid: u32, table: &VsockRouteTable) -> DispatchOutcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some((target_socket, semaphore)) = table.lookup(peer_cid) else {
        tracing::warn!(peer_cid = peer_cid, "memory vsock rejected peer from unregistered CID");
        drop(stream);
        return DispatchOutcome::UnauthorizedCid {
            peer: peer_cid,
            expected: 0,
        };
    };
    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
        tracing::warn!(
            peer_cid = peer_cid,
            "memory relay reached max concurrent streams ({MAX_CONCURRENT_STREAMS}); dropping connection"
        );
        drop(stream);
        return DispatchOutcome::ConcurrencyExceeded;
    };
    tokio::spawn(async move {
        relay_one(stream, target_socket, IDLE_TIMEOUT).await;
        drop(permit);
    });
    DispatchOutcome::Dispatched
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

    #[tokio::test]
    async fn memory_relay_route_table_should_share_listener_across_cids_fail_closed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock_a = dir.path().join("mem-a.sock");
        let sock_b = dir.path().join("mem-b.sock");

        let listener_a = tokio::net::UnixListener::bind(&sock_a)?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener_a.accept().await {
                let _ = s.write_all(b"VM-A").await;
            }
        });
        let listener_b = tokio::net::UnixListener::bind(&sock_b)?;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener_b.accept().await {
                let _ = s.write_all(b"VM-B").await;
            }
        });

        let table = VsockRouteTable::new();
        table.register(101, sock_a.clone())?;
        table.register(102, sock_b)?;
        // Duplicate CID registration must fail closed.
        assert!(table.register(101, sock_a).is_err());

        // Unregistered CID must be rejected fail-closed.
        let (mut evil_client, evil_relay) = tokio::io::duplex(256);
        assert_eq!(
            dispatch_routed_stream(evil_relay, 999, &table).await,
            DispatchOutcome::UnauthorizedCid { peer: 999, expected: 0 }
        );
        let mut buf = [0u8; 8];
        assert_eq!(evil_client.read(&mut buf).await?, 0);

        // Concurrent CIDs route independently to their own target UDS.
        let (mut client_a, relay_a) = tokio::io::duplex(256);
        let (mut client_b, relay_b) = tokio::io::duplex(256);
        assert_eq!(
            dispatch_routed_stream(relay_a, 101, &table).await,
            DispatchOutcome::Dispatched
        );
        assert_eq!(
            dispatch_routed_stream(relay_b, 102, &table).await,
            DispatchOutcome::Dispatched
        );
        let na = client_a.read(&mut buf).await?;
        assert_eq!(&buf[..na], b"VM-A");
        let nb = client_b.read(&mut buf).await?;
        assert_eq!(&buf[..nb], b"VM-B");

        // Unregistering CID 101 revokes only CID 101 while CID 102 keeps working.
        assert_eq!(table.unregister(101), 1);
        let (mut after_a, relay_after_a) = tokio::io::duplex(256);
        assert_eq!(
            dispatch_routed_stream(relay_after_a, 101, &table).await,
            DispatchOutcome::UnauthorizedCid { peer: 101, expected: 0 }
        );
        assert_eq!(after_a.read(&mut buf).await?, 0);
        assert_eq!(table.unregister(102), 0);
        Ok(())
    }
}
