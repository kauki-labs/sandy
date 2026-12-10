//! The host UDS bridge for ACP stream (#590 / ACP Minimal Stack Block 3).
//!
//! Exposes a `0700`-directory-checked host Unix domain socket that splices to
//! the guest's `sandy-agent acp-bridge` endpoint over a [`Dialer`].
//!
//! Enforces:
//! - Parent directory ownership and `0700` (no group or world permissions) via [`sandy_fsutil::OwnedDir`].
//! - Single active host client: accepts at most one concurrent client. A second concurrent client is refused and closed
//!   immediately without disrupting the active session.
//! - Clean teardown on drop or explicit shutdown, unlinking the socket file.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::{
    net::UnixListener,
    sync::{Mutex, oneshot},
    task::JoinHandle,
};

use crate::bridge::Dialer;

/// Failures that can occur when binding or running an [`AcpHostBridge`].
#[derive(Debug, thiserror::Error)]
pub enum AcpBridgeError {
    /// The parent directory check failed.
    #[error("parent directory validation failed: {0}")]
    ParentDir(#[from] sandy_fsutil::FsError),
    /// An I/O error occurred.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Socket path has no parent directory.
    #[error("socket path has no parent directory: {0}")]
    NoParent(PathBuf),
}

/// A running host UDS bridge for ACP streams.
///
/// Unlinks the bound socket file on drop.
#[must_use = "dropping the bridge closes it and unlinks the socket"]
#[derive(Debug)]
pub struct AcpHostBridge {
    socket_path: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl AcpHostBridge {
    /// Binds a single-client host UDS bridge at `socket_path`, validating that its parent
    /// directory is owned by the current user and not group- or world-accessible (`0700`).
    ///
    /// # Errors
    /// Returns [`AcpBridgeError::ParentDir`] if the parent directory does not exist or fails
    /// ownership/permission checks, or [`AcpBridgeError::Io`] if binding the socket fails.
    pub fn bind<D>(socket_path: impl Into<PathBuf>, dialer: D) -> Result<Self, AcpBridgeError>
    where
        D: Dialer + Send + Sync + 'static,
    {
        let socket_path = socket_path.into();
        let parent = socket_path
            .parent()
            .ok_or_else(|| AcpBridgeError::NoParent(socket_path.clone()))?;

        // Verify parent directory with sandy-fsutil (O_NOFOLLOW | O_DIRECTORY | owner check)
        // and enforce strict 0700 (no group/other read, write, or execute bits) so no other local
        // user can traverse the directory and connect to the ACP socket.
        let _dir_guard = sandy_fsutil::OwnedDir::open(parent)?;
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_fd = rustix::fs::open(
                parent,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map(std::fs::File::from)
            .map_err(|e| AcpBridgeError::Io(e.into()))?;
            let mode = parent_fd.metadata()?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(AcpBridgeError::ParentDir(sandy_fsutil::FsError::Unsafe {
                    path: parent.to_path_buf(),
                    reason: format!("ACP socket parent dir must be 0700 (got {mode:#o})"),
                }));
            }
        }

        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let (stop_tx, mut stop_rx) = oneshot::channel();

        let dialer = Arc::new(dialer);
        let active_lock = Arc::new(Mutex::new(()));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        break;
                    }
                    accept_res = listener.accept() => {
                        let (mut client_stream, _) = match accept_res {
                            Ok(conn) => conn,
                            Err(e) => {
                                tracing::debug!("acp host bridge accept error: {e}");
                                continue;
                            }
                        };

                        // Enforce single active client
                        match active_lock.clone().try_lock_owned() {
                            Ok(guard) => {
                                let d = Arc::clone(&dialer);
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    match d.dial().await {
                                        Ok(mut guest_stream) => {
                                            let _ = tokio::io::copy_bidirectional(
                                                &mut client_stream,
                                                &mut guest_stream,
                                            )
                                            .await;
                                        }
                                        Err(e) => {
                                            tracing::warn!("acp host bridge failed to dial guest: {e}");
                                        }
                                    }
                                });
                            }
                            Err(_) => {
                                // 2nd concurrent client refused immediately
                                tracing::warn!("acp host bridge refused second concurrent client");
                                drop(client_stream);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            stop: Some(stop_tx),
            task: Some(task),
        })
    }

    /// The path of the bound Unix domain socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stop the bridge, closing connections and removing the socket file.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for AcpHostBridge {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    use super::*;

    struct MockDialer {
        active_dials: Arc<AtomicUsize>,
    }

    impl Dialer for MockDialer {
        type Stream = tokio::io::DuplexStream;

        fn dial(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let (client_side, guest_side) = tokio::io::duplex(4096);
            let active = Arc::clone(&self.active_dials);
            active.fetch_add(1, Ordering::SeqCst);

            tokio::spawn(async move {
                let mut stream = guest_side;
                let mut buf = [0u8; 128];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let resp = format!("echo:{}", std::str::from_utf8(&buf[..n]).unwrap_or(""));
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });

            async move { Ok(client_side) }
        }
    }

    #[tokio::test]
    async fn host_bridge_positive_single_client_and_clean_teardown() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        // Ensure 0700 permissions
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;

        let sock_path = temp_dir.path().join("acp-host.sock");
        let active_dials = Arc::new(AtomicUsize::new(0));
        let dialer = MockDialer {
            active_dials: Arc::clone(&active_dials),
        };

        let bridge = AcpHostBridge::bind(&sock_path, dialer)?;
        assert!(sock_path.exists(), "socket must exist after bind");

        // Connect client
        let mut client = UnixStream::connect(&sock_path).await?;
        client.write_all(b"hello acp\n").await?;

        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"echo:hello acp\n");

        drop(client);
        // Wait briefly for guest task to complete
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Stop bridge
        bridge.stop().await;
        assert!(!sock_path.exists(), "socket file must be removed after stop");

        Ok(())
    }

    #[tokio::test]
    async fn host_bridge_refuses_unsafe_directory_permissions() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        // Set 0777 (world writable)
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o777))?;

        let sock_path = temp_dir.path().join("acp-host.sock");
        let active_dials = Arc::new(AtomicUsize::new(0));
        let dialer = MockDialer { active_dials };

        let result = AcpHostBridge::bind(&sock_path, dialer);
        assert!(result.is_err(), "binding in 0777 directory must be refused");

        Ok(())
    }

    #[tokio::test]
    async fn host_bridge_refuses_second_concurrent_client() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;

        let sock_path = temp_dir.path().join("acp-host.sock");
        let active_dials = Arc::new(AtomicUsize::new(0));
        let dialer = MockDialer {
            active_dials: Arc::clone(&active_dials),
        };

        let bridge = AcpHostBridge::bind(&sock_path, dialer)?;

        // First client connects and remains active
        let mut client1 = UnixStream::connect(&sock_path).await?;
        client1.write_all(b"ping\n").await?;
        let mut buf1 = [0u8; 64];
        let n1 = client1.read(&mut buf1).await?;
        assert_eq!(&buf1[..n1], b"echo:ping\n");

        // Second concurrent client connects
        let mut client2 = UnixStream::connect(&sock_path).await?;
        // Client2 must be closed immediately (read returns EOF 0 bytes)
        let mut buf2 = [0u8; 64];
        let n2 = client2.read(&mut buf2).await?;
        assert_eq!(n2, 0, "second concurrent client must be closed immediately");

        // Client1 still works
        client1.write_all(b"ping2\n").await?;
        let n1_2 = client1.read(&mut buf1).await?;
        assert_eq!(&buf1[..n1_2], b"echo:ping2\n");

        drop(client1);
        bridge.stop().await;

        Ok(())
    }
}
