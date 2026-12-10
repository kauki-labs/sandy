//! Host-side ACP bridge lifecycle guard for VM backends (`QemuBackend` and `VfkitBackend`).
//!
//! Spawns a dedicated single-thread tokio runtime for [`sandy_conn::AcpHostBridge`], wrapping
//! the hypervisor dialer (`VsockDialer` on QEMU, `UnixDialer` on vfkit) with bounded startup
//! retry so a host client connecting right after VM boot does not race guest `acp-bridge` startup.

use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use sandy::BackendError;
use sandy_conn::{AcpHostBridge, bridge::Dialer};

/// Maximum time the host bridge retries dialing the guest `acp-bridge` listener while it starts up.
const DIAL_RETRY_WINDOW: Duration = Duration::from_secs(30);

/// Interval between dial retries while the guest is booting or execing `acp-bridge`.
const DIAL_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Retries an inner [`Dialer`] over a bounded window while `stop` is unset.
struct RetryingDialer<D> {
    inner: D,
    stop: Arc<AtomicBool>,
    window: Duration,
}

impl<D: Dialer> Dialer for RetryingDialer<D> {
    type Stream = D::Stream;

    async fn dial(&self) -> io::Result<Self::Stream> {
        let deadline = Instant::now() + self.window;
        loop {
            match self.inner.dial().await {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if self.stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(DIAL_RETRY_INTERVAL).await;
                }
            }
        }
    }
}

/// Owns a running [`AcpHostBridge`] on a background thread and shuts it down cleanly on drop.
#[derive(Debug)]
pub(crate) struct AcpBridgeGuard {
    stop: Arc<AtomicBool>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl AcpBridgeGuard {
    /// Bind an [`AcpHostBridge`] at `socket_path` dialing `dialer` with startup retry.
    ///
    /// Returns synchronously once the `0700` parent directory check and `bind()` succeed or fail.
    ///
    /// # Errors
    /// [`BackendError::Spawn`] if the runtime cannot start, parent directory validation fails, or binding fails.
    pub(crate) fn start<D>(socket_path: PathBuf, dialer: D) -> Result<Self, BackendError>
    where
        D: Dialer + Send + Sync + 'static,
    {
        Self::start_with_window(socket_path, dialer, DIAL_RETRY_WINDOW)
    }

    fn start_with_window<D>(socket_path: PathBuf, dialer: D, window: Duration) -> Result<Self, BackendError>
    where
        D: Dialer + Send + Sync + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_dialer = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::Builder::new()
            .name("sandy-acp-bridge".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("start acp bridge runtime: {err}")));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let retrying = RetryingDialer {
                        inner: dialer,
                        stop: stop_dialer,
                        window,
                    };
                    match AcpHostBridge::bind(&socket_path, retrying) {
                        Ok(bridge) => {
                            let _ = ready_tx.send(Ok(()));
                            let _ = shutdown_rx.await;
                            bridge.stop().await;
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(format!("bind acp bridge {}: {err}", socket_path.display())));
                        }
                    }
                });
            })
            .map_err(|err| BackendError::Spawn(format!("spawn acp bridge thread: {err}")))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                stop,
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
                    "acp bridge thread exited before reporting readiness".to_string(),
                ))
            }
        }
    }
}

impl Drop for AcpBridgeGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixStream},
        sync::atomic::AtomicUsize,
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct DelayedEchoDialer {
        fail_first: usize,
        attempts: Arc<AtomicUsize>,
    }

    impl Dialer for DelayedEchoDialer {
        type Stream = tokio::io::DuplexStream;

        async fn dial(&self) -> io::Result<Self::Stream> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "booting"));
            }
            let (host, mut guest) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(read) = guest.read(&mut buf).await {
                    if read == 0 || guest.write_all(&buf[..read]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(host)
        }
    }

    #[test]
    fn acp_bridge_guard_should_retry_until_guest_answers_and_unlink_on_drop() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let sock = dir.path().join("acp.sock");
        let attempts = Arc::new(AtomicUsize::new(0));
        let guard = AcpBridgeGuard::start_with_window(
            sock.clone(),
            DelayedEchoDialer {
                fail_first: 2,
                attempts: Arc::clone(&attempts),
            },
            Duration::from_secs(5),
        )?;
        assert!(sock.exists());

        let mut client = UnixStream::connect(&sock)?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.write_all(b"acp-hello")?;
        let mut buf = [0u8; 9];
        client.read_exact(&mut buf)?;
        assert_eq!(&buf, b"acp-hello");
        assert!(attempts.load(Ordering::SeqCst) >= 3);

        drop(client);
        drop(guard);
        assert!(!sock.exists(), "socket must be unlinked on drop");
        Ok(())
    }

    #[test]
    fn acp_bridge_guard_should_refuse_group_readable_parent_dir() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
        let sock = dir.path().join("acp.sock");
        let res = AcpBridgeGuard::start_with_window(
            sock,
            DelayedEchoDialer {
                fail_first: 0,
                attempts: Arc::new(AtomicUsize::new(0)),
            },
            Duration::from_secs(1),
        );
        assert!(res.is_err(), "0755 parent directory must be refused fail-closed");
        Ok(())
    }
}
