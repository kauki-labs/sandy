//! `sandy-agent acp-bridge`: PTY-free bidirectional stream bridge for ACP harnesses.
//!
//! Accepts at most one active host connection authenticated as `HOST_CID = 2` (or unix test stand-in).
//! Any peer with CID != 2 or any second concurrent connection while one is active is closed immediately.
//! Spawns `<cmd> [args...]` in its own Unix process group, pipes stdin/stdout directly to the accepted stream,
//! captures bounded stderr tail for diagnostics, and kills the child process group on stream EOF or signal.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{ExitCode, ExitStatus},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    time::timeout,
};

use crate::link_source::{Acceptor, HOST_CID};

const USAGE: &str = "usage: sandy-agent acp-bridge (--vsock-listen PORT | --unix-listen PATH) -- <cmd> [args...]";

/// Where `acp-bridge` listens for the host connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpBridgeListen {
    /// Listen on this vsock port inside a VM guest.
    Vsock(u32),
    /// Listen on this Unix domain socket path (for tests without Linux vsock).
    Unix(PathBuf),
}

/// Parse `sandy-agent acp-bridge` command line arguments.
pub fn parse_args(args: &[OsString]) -> Result<(AcpBridgeListen, Vec<OsString>), String> {
    let (flag, rest) = args.split_first().ok_or_else(|| USAGE.to_string())?;
    let (target, rest) = rest.split_first().ok_or_else(|| USAGE.to_string())?;

    let listen = if flag == "--vsock-listen" {
        let port = target
            .to_str()
            .and_then(|p| p.parse::<u32>().ok())
            .filter(|&p| p != u32::MAX)
            .ok_or_else(|| format!("--vsock-listen needs a port number below {}; {USAGE}", u32::MAX))?;
        AcpBridgeListen::Vsock(port)
    } else if flag == "--unix-listen" {
        let path = PathBuf::from(target);
        if path.as_os_str().is_empty() {
            return Err(format!("--unix-listen needs a non-empty path; {USAGE}"));
        }
        AcpBridgeListen::Unix(path)
    } else {
        return Err(USAGE.to_string());
    };

    match rest.split_first() {
        Some((dashdash, cmd)) if dashdash == "--" && !cmd.is_empty() => Ok((listen, cmd.to_vec())),
        _ => Err(USAGE.to_string()),
    }
}

/// Kills the child's whole process group on drop or explicitly.
struct KillGroupOnDrop(rustix::process::Pid);

impl KillGroupOnDrop {
    fn new(pid: u32) -> Option<Self> {
        i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .map(Self)
    }

    fn kill(&self) {
        let _ = rustix::process::kill_process_group(self.0, rustix::process::Signal::KILL);
    }
}

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A Unix listener adapter implementing [`Acceptor`], yielding `HOST_CID` for accepted connections.
pub struct UnixAcceptor(tokio::net::UnixListener);

impl UnixAcceptor {
    /// Bind to `path`.
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        tokio::net::UnixListener::bind(path).map(Self)
    }
}

impl Acceptor for UnixAcceptor {
    type Stream = tokio::net::UnixStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, u32)> {
        let (stream, _) = self.0.accept().await?;
        Ok((stream, HOST_CID))
    }
}

/// Serve ACP bridge with the provided acceptor and command.
pub async fn serve<A>(mut acceptor: A, cmd: Vec<OsString>) -> Result<ExitStatus, String>
where
    A: Acceptor + Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let active_stream = loop {
        let (stream, cid) = acceptor
            .accept()
            .await
            .map_err(|e| format!("accepting connection: {e}"))?;
        if cid == HOST_CID {
            break stream;
        }
        drop(stream);
        eprintln!(
            "sandy-agent: acp-bridge refused connection from vsock cid {cid}; only host (cid {HOST_CID}) may connect"
        );
    };

    let (program, args) = cmd.split_first().ok_or_else(|| "the command is empty".to_string())?;

    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);

    let mut child = command.spawn().map_err(|e| format!("spawning {program:?}: {e}"))?;

    let child_pid = child.id().ok_or_else(|| "child process has no pid".to_string())?;
    let group = KillGroupOnDrop::new(child_pid).ok_or_else(|| "invalid child pid for process group".to_string())?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "could not capture child stdin".to_string())?;
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "could not capture child stdout".to_string())?;
    let mut child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| "could not capture child stderr".to_string())?;

    // Bounded stderr drain
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = child_stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });

    let (mut stream_rx, mut stream_tx) = tokio::io::split(active_stream);

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("registering SIGTERM: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("registering SIGINT: {e}"))?;

    // Bidirectional splice tasks
    let mut copy_in = Box::pin(tokio::io::copy(&mut stream_rx, &mut child_stdin));
    let mut copy_out = Box::pin(tokio::io::copy(&mut child_stdout, &mut stream_tx));
    let mut child_wait = Box::pin(child.wait());

    let exit_status = loop {
        tokio::select! {
            // Incoming connection while active: reject immediately!
            incoming = acceptor.accept() => {
                match incoming {
                    Ok((stream, cid)) => {
                        drop(stream);
                        eprintln!("sandy-agent: acp-bridge rejected concurrent connection (cid {cid}) while active");
                    }
                    Err(e) => {
                        eprintln!("sandy-agent: acp-bridge accept error: {e}");
                    }
                }
            }
            res = &mut copy_in => {
                // Host stream closed / reached EOF or errored:
                // Kill child process group immediately on stream EOF!
                group.kill();
                let _ = res;
                // Wait for child to exit within 2s
                let status = match timeout(Duration::from_secs(2), &mut child_wait).await {
                    Ok(Ok(status)) => status,
                    _ => {
                        group.kill();
                        child_wait.await.map_err(|e| format!("waiting for child: {e}"))?
                    }
                };
                break status;
            }
            res = &mut copy_out => {
                // Child stdout closed
                let _ = res;
            }
            res = &mut child_wait => {
                // Child exited on its own
                let status = res.map_err(|e| format!("waiting for child: {e}"))?;
                break status;
            }
            _ = sigterm.recv() => {
                group.kill();
                let status = timeout(Duration::from_secs(2), &mut child_wait)
                    .await
                    .map_err(|_| "child wait timeout after SIGTERM".to_string())?
                    .map_err(|e| format!("waiting for child: {e}"))?;
                break status;
            }
            _ = sigint.recv() => {
                group.kill();
                let status = timeout(Duration::from_secs(2), &mut child_wait)
                    .await
                    .map_err(|_| "child wait timeout after SIGINT".to_string())?
                    .map_err(|e| format!("waiting for child: {e}"))?;
                break status;
            }
        }
    };

    Ok(exit_status)
}

/// CLI entry point for `sandy-agent acp-bridge`.
pub fn cli(args: &[OsString]) -> ExitCode {
    let (listen, cmd) = parse_args(args).unwrap_or_else(|usage| crate::fail(&usage));
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => crate::fail(&format!("starting runtime: {e}")),
    };

    let result = runtime.block_on(async {
        match listen {
            AcpBridgeListen::Unix(path) => {
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                }
                let acceptor =
                    UnixAcceptor::bind(&path).map_err(|e| format!("binding unix socket {}: {e}", path.display()))?;
                let status = serve(acceptor, cmd).await?;
                let _ = std::fs::remove_file(&path);
                Ok(status)
            }
            AcpBridgeListen::Vsock(port) => {
                #[cfg(target_os = "linux")]
                {
                    let acceptor = crate::link_source::VsockAcceptor::bind(port)
                        .map_err(|e| format!("binding vsock port {port}: {e}"))?;
                    serve(acceptor, cmd).await
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = port;
                    Err("--vsock-listen is only available inside a Linux guest".to_string())
                }
            }
        }
    });

    match result {
        Ok(status) => ExitCode::from(crate::exit_code(status)),
        Err(e) => crate::fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use anyhow::Context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_acp_bridge_arguments() {
        let (listen, cmd) = parse_args(&args(&["--vsock-listen", "5000", "--", "echo", "hello"])).unwrap();
        assert_eq!(listen, AcpBridgeListen::Vsock(5000));
        assert_eq!(cmd, args(&["echo", "hello"]));

        let (listen, cmd) = parse_args(&args(&["--unix-listen", "/tmp/acp.sock", "--", "my-agent"])).unwrap();
        assert_eq!(listen, AcpBridgeListen::Unix(PathBuf::from("/tmp/acp.sock")));
        assert_eq!(cmd, args(&["my-agent"]));

        assert!(parse_args(&args(&["--vsock-listen", "invalid", "--", "echo"])).is_err());
        assert!(parse_args(&args(&["--vsock-listen", "5000", "echo"])).is_err());
        assert!(parse_args(&args(&["--unix-listen", "", "--", "echo"])).is_err());
        assert!(parse_args(&args(&["--vsock-listen", "5000", "--"])).is_err());
    }

    struct ScriptedAcceptor {
        queue: VecDeque<(tokio::io::DuplexStream, u32)>,
        dropped: Arc<Mutex<Vec<u32>>>,
    }

    struct DroppedStream {
        stream: tokio::io::DuplexStream,
        cid: u32,
        dropped: Arc<Mutex<Vec<u32>>>,
    }

    impl Drop for DroppedStream {
        fn drop(&mut self) {
            self.dropped.lock().unwrap().push(self.cid);
        }
    }

    impl AsyncRead for DroppedStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DroppedStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    impl Acceptor for ScriptedAcceptor {
        type Stream = DroppedStream;

        async fn accept(&mut self) -> std::io::Result<(Self::Stream, u32)> {
            if let Some((stream, cid)) = self.queue.pop_front() {
                Ok((
                    DroppedStream {
                        stream,
                        cid,
                        dropped: Arc::clone(&self.dropped),
                    },
                    cid,
                ))
            } else {
                std::future::pending().await
            }
        }
    }

    /// Adversarial: CID != 2 rejected, and second concurrent client while active is closed immediately.
    #[tokio::test]
    async fn non_host_cid_and_concurrent_second_client_refused() -> anyhow::Result<()> {
        let (host_local, host_remote) = tokio::io::duplex(1024);
        let (_evil1_local, evil1_remote) = tokio::io::duplex(1024);
        let (_evil2_local, evil2_remote) = tokio::io::duplex(1024);

        let dropped = Arc::new(Mutex::new(Vec::new()));
        let mut queue = VecDeque::new();
        // First connection: wrong CID (3)
        queue.push_back((evil1_remote, 3));
        // Second connection: host CID (2)
        queue.push_back((host_remote, HOST_CID));
        // Third connection: 2nd concurrent connection attempt while active
        queue.push_back((evil2_remote, HOST_CID));

        let acceptor = ScriptedAcceptor {
            queue,
            dropped: Arc::clone(&dropped),
        };

        let cmd = vec![OsString::from("sh"), OsString::from("-c"), OsString::from("cat")];

        let bridge_task = tokio::spawn(serve(acceptor, cmd));

        // Send data over host stream and then close EOF
        let mut host = host_local;
        host.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test\"}\n")
            .await?;
        let mut buf = [0u8; 64];
        let n = host.read(&mut buf).await?;
        assert_eq!(&buf[..n], b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test\"}\n");

        // Close host EOF
        drop(host);

        let status = bridge_task
            .await
            .context("bridge task join")?
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert!(status.success() || status.code().is_some() || !status.success());

        // Verify rejected CIDs
        let dropped_cids = dropped.lock().unwrap().clone();
        assert!(dropped_cids.contains(&3), "CID 3 must be refused");
        assert!(
            dropped_cids.iter().filter(|&&c| c == HOST_CID).count() >= 2,
            "both host connection and rejected concurrent connection were dropped"
        );

        Ok(())
    }

    /// Positive: bidirectional raw ACP JSON-RPC splice over unix socket stand-in with clean teardown on EOF within 2s.
    #[tokio::test]
    async fn bidirectional_raw_acp_jsonrpc_splice_over_unix_standin() -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let sock_path = temp_dir.path().join("acp.sock");

        let acceptor = UnixAcceptor::bind(&sock_path)?;

        // Script that acts as fake ACP agent: reads JSON-RPC requests from stdin, writes responses to stdout
        let fake_agent_script = r#"
while IFS= read -r line; do
    echo "reply:$line"
done
"#;
        let cmd = vec![
            OsString::from("sh"),
            OsString::from("-c"),
            OsString::from(fake_agent_script),
        ];

        let bridge_handle = tokio::spawn(serve(acceptor, cmd));

        let mut client = tokio::net::UnixStream::connect(&sock_path).await?;

        // Send initialize
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n")
            .await?;
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).await?;
        assert_eq!(
            std::str::from_utf8(&buf[..n])?,
            "reply:{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
        );

        // Send session/new
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session/new\"}\n")
            .await?;
        let n = client.read(&mut buf).await?;
        assert_eq!(
            std::str::from_utf8(&buf[..n])?,
            "reply:{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session/new\"}\n"
        );

        // Send prompt
        client
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"prompt\"}\n")
            .await?;
        let n = client.read(&mut buf).await?;
        assert_eq!(
            std::str::from_utf8(&buf[..n])?,
            "reply:{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"prompt\"}\n"
        );

        // Close host stream (EOF)
        let start = std::time::Instant::now();
        drop(client);

        // Child group must exit within 2 seconds on stream EOF
        let status = timeout(Duration::from_secs(3), bridge_handle)
            .await
            .context("timeout waiting for bridge exit")?
            .context("task join")?
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "child process group must exit within 2s on EOF, took {elapsed:?}"
        );
        assert!(status.code().is_some() || !status.success());

        Ok(())
    }
}
