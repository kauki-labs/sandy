//! ACP host bridge wiring for guest environments (ACP Minimal Stack Block 3).
//!
//! Provides [`AcpEndpoint`], binding a single-client [`AcpHostBridge`] inside
//! a `0700`-checked private directory.

use std::path::{Path, PathBuf};

use sandy_conn::{AcpBridgeError, AcpHostBridge, bridge::Dialer};

/// An ACP bridge endpoint bound for an environment in a `0700` private directory.
#[must_use = "dropping the endpoint closes the bridge and unlinks the socket"]
#[derive(Debug)]
pub struct AcpEndpoint {
    bridge: AcpHostBridge,
    socket_path: PathBuf,
}

impl AcpEndpoint {
    /// Binds an ACP host bridge in `dir` (which must be `0700` owned by current user) at `dir.join(socket_name)`.
    ///
    /// # Errors
    /// Returns [`AcpBridgeError`] if directory checks or socket binding fail.
    pub fn bind<D>(dir: &Path, socket_name: &str, dialer: D) -> Result<Self, AcpBridgeError>
    where
        D: Dialer + Send + Sync + 'static,
    {
        let socket_path = dir.join(socket_name);
        let bridge = AcpHostBridge::bind(&socket_path, dialer)?;
        Ok(Self { bridge, socket_path })
    }

    /// The path of the bound Unix domain socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stop the bridge and clean up the socket file.
    pub async fn stop(self) {
        self.bridge.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        io,
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct EchoDialer {
        active: Arc<AtomicUsize>,
    }

    impl Dialer for EchoDialer {
        type Stream = tokio::io::DuplexStream;

        fn dial(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send {
            let (client_side, guest_side) = tokio::io::duplex(1024);
            let active = Arc::clone(&self.active);
            active.fetch_add(1, Ordering::SeqCst);

            tokio::spawn(async move {
                let mut stream = guest_side;
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });

            async move { Ok(client_side) }
        }
    }

    #[tokio::test]
    async fn acp_endpoint_in_environment_dir() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700))?;

        let active = Arc::new(AtomicUsize::new(0));
        let dialer = EchoDialer { active };

        let endpoint = AcpEndpoint::bind(temp_dir.path(), "acp.sock", dialer)?;
        assert!(endpoint.socket_path().exists());

        let mut client = tokio::net::UnixStream::connect(endpoint.socket_path()).await?;
        client.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");

        drop(client);
        endpoint.stop().await;
        assert!(!temp_dir.path().join("acp.sock").exists());

        Ok(())
    }
}
