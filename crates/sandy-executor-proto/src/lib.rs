//! The orchestrator<->host-executor contract (#263, epic #205 M2): capability-
//! declaring registration (kubelet-style) plus the dispatch RPC, as
//! `HostExecutorMessage`/`OrchestratorMessage` protobuf messages over one
//! persistent, bidirectional connection per host-executor.
//!
//! Rides [`sandy_control_proto::write_frame`]/[`sandy_control_proto::read_frame`]
//! directly — the same length-prefixed framing as the control RPC, just a
//! different message shape, since this is a management channel (the
//! orchestrator pushes `Dispatch` down the connection a host-executor opened
//! with `Register`) rather than the control RPC's pure request/response.
//!
//! ```
//! use sandy_executor_proto::{HostExecutorMessage, host_executor_message};
//!
//! let message = HostExecutorMessage {
//!     op: Some(host_executor_message::Op::Register(Default::default())),
//! };
//! assert!(message.op.is_some());
//! ```

mod data_link;
pub use data_link::{DataLinkViolation, MAX_TRANSFER_BYTES, MAX_TRANSFER_ENTRIES, MAX_TRANSFER_REASON_BYTES};

/// Generated protobuf types for `package sandy.executor.v1`.
pub mod v1 {
    // prost-generated code is not hand-maintained: it carries no doc comments
    // and is not written to the workspace clippy standard. Scope the allows
    // here so the rest of the crate keeps `missing_docs`/clippy denials.
    #![allow(missing_docs, clippy::all, clippy::pedantic)]
    include!(concat!(env!("OUT_DIR"), "/sandy.executor.v1.rs"));
}

/// Re-exported so a caller bounding generic code against these message types
/// (e.g. a connection handler generic over `M: prost::Message`, mirroring
/// `sandy_control_proto::write_frame`/`read_frame`) doesn't need its own
/// direct `prost` dependency just for that bound.
pub use prost::Message;
pub use v1::{
    Arch, AttachStateChanged, Cancel, Capabilities, ContentDigests, CredentialSpec, DataLinkMessage, Dispatch,
    EgressPolicy, EgressReport, EgressRule, EgressState, FileDigest, HostExecutorMessage, Input, InputChunk, InputEnd,
    IsolationClass, JobResult, LlmTarget, MemoryBankMount, MemorySpec, OrchestratorMessage, Output, OutputChunk,
    OutputEnd, ProxyCredentialSpec, Register, RegisterRefused, Registered, RunDigests, SandboxKind, SecretRef,
    SkipReason, SkippedEntry, TransferError, data_link_message, host_executor_message, orchestrator_message,
};

/// The most file bytes one `InputChunk` or `OutputChunk` may carry (sandyd.md
/// §22). A chunk is never split across frames, so this stays well under
/// `sandy_control_proto::MAX_FRAME_LEN` (1 MiB), leaving room for the frame's
/// other fields.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;

/// The longest chunk `name` a data-link peer may send, in bytes (`PATH_MAX`).
pub const MAX_CHUNK_NAME_BYTES: usize = 4096;

/// A chunk carries a job's file content. Its `Debug` prints the length only,
/// so a log line can neither leak the content nor flood.
impl std::fmt::Debug for InputChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputChunk")
            .field("name", &self.name)
            .field("offset", &self.offset)
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .finish()
    }
}

/// See the `InputChunk` impl: length only.
impl std::fmt::Debug for OutputChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputChunk")
            .field("name", &self.name)
            .field("output_index", &self.output_index)
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .finish()
    }
}

/// `Dispatch.link_token` and `data_link_token` are bearer secrets (INV-1): a holder can authenticate the remote
/// agent-link or data-link stream as that run's forwarder. `build.rs` skips
/// prost's derived `Debug` for this message; this redacts the token the same
/// way `sandy_control_proto::AttachResponse` redacts its cap.
impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatch")
            .field("job_id", &self.job_id)
            .field("manifest", &format_args!("<{} bytes>", self.manifest.len()))
            .field("manifest_encoding", &self.manifest_encoding)
            .field("backend", &self.backend)
            .field(
                "link_token",
                &format_args!("<redacted {} bytes>", self.link_token.len()),
            )
            .field(
                "data_link_token",
                &format_args!("<redacted {} bytes>", self.data_link_token.len()),
            )
            .field("forward_back", &self.forward_back)
            .field("required_isolation_class", &self.required_isolation_class)
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .field(
                "secrets",
                &format_args!("<{} secret name(s), paths redacted>", self.secrets.len()),
            )
            .field("credential_spec", &self.credential_spec)
            .field("comms_socket", &self.comms_socket)
            .field("memory_socket", &self.memory_socket)
            .field("memory_spec", &self.memory_spec)
            .field("proxy_credentials", &self.proxy_credentials)
            .finish()
    }
}

/// A [`decode_remote_link_prefix`] failure: the bytes read so far do not (or
/// cannot yet) form a complete, valid prefix.
#[derive(Debug, thiserror::Error)]
pub enum RemoteLinkPrefixError {
    /// The stream ended before a complete prefix arrived.
    #[error("the stream closed before a full run-id+token prefix arrived")]
    Truncated,
    /// The run id's declared length exceeds what this decoder will attempt
    /// to read — a defensive bound against a hostile or corrupted peer
    /// claiming an enormous length and forcing an unbounded allocation,
    /// mirroring `sandy-control-proto`'s own `MAX_FRAME`-style guard.
    #[error("run id length {0} exceeds the maximum of {MAX_JOB_ID_LEN}")]
    JobIdTooLong(u32),
    /// The run id's bytes were not valid UTF-8.
    #[error("run id is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
}

/// The largest run id [`decode_remote_link_prefix`] will read, in bytes. Job
/// ids are short, human-assigned identifiers; this bound exists only to stop
/// a corrupt or hostile length prefix from forcing a large allocation before
/// any authentication has happened.
pub const MAX_JOB_ID_LEN: u32 = 4096;

/// The length, in bytes, of the per-run link token
/// [`encode_remote_link_prefix`]/[`decode_remote_link_prefix`] carry raw,
/// with no length prefix of their own — mirrors `sandyd::link_auth::LINK_TOKEN_LEN`,
/// duplicated here (not imported) so this crate has no dependency on
/// `sandyd`; the two constants name the same fixed-size secret and must stay
/// in sync if either changes.
pub const REMOTE_LINK_TOKEN_LEN: usize = 32;

/// An [`encode_remote_link_prefix`] failure: `job_id` cannot be encoded as a
/// prefix [`decode_remote_link_prefix`] would accept back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeRemoteLinkPrefixError {
    /// `job_id` exceeds [`MAX_JOB_ID_LEN`] — encoding it anyway would produce
    /// a prefix [`decode_remote_link_prefix`] is guaranteed to refuse on the
    /// other end, so this is refused at the source instead.
    #[error("job_id is {0} bytes, exceeding the maximum of {MAX_JOB_ID_LEN}")]
    JobIdTooLong(usize),
}

/// Encode the run-id + link-token prefix [`forward_agent_link`] (sandy-fabric-local)
/// writes before any agent-link frame, and [`decode_remote_link_prefix`]
/// reads on the orchestrator's mesh-accept loop (decision 6, #279) — the one
/// shared definition of this wire seam, so the two ends can never drift
/// independently of each other.
///
/// On the wire: a big-endian `u32` byte-length of `job_id`, then `job_id`'s
/// UTF-8 bytes, then `link_token`'s raw bytes with no length prefix of their
/// own (both sides already agree on [`REMOTE_LINK_TOKEN_LEN`]). Matches
/// `sandy_control_proto`'s own length-prefix framing style. `link_token` is a
/// fixed-size array, not a slice: the wire format carries no length prefix
/// for it, so a caller holding a variable-length `Vec<u8>` (e.g. a `Dispatch`
/// read off the wire) must convert it to `[u8; REMOTE_LINK_TOKEN_LEN]` first
/// and refuse the dispatch on a length mismatch — the type makes a
/// wrong-length token impossible to encode by construction, rather than a
/// runtime check that could be skipped.
///
/// # Errors
/// [`EncodeRemoteLinkPrefixError::JobIdTooLong`] if `job_id` exceeds
/// [`MAX_JOB_ID_LEN`] — matches what [`decode_remote_link_prefix`] would
/// refuse on the other end, so encoding never produces a prefix the decoder
/// is guaranteed to reject.
///
/// [`forward_agent_link`]: https://docs.rs/sandy-fabric-local
pub fn encode_remote_link_prefix(
    job_id: &str,
    link_token: &[u8; REMOTE_LINK_TOKEN_LEN],
) -> Result<Vec<u8>, EncodeRemoteLinkPrefixError> {
    let job_id_bytes = job_id.as_bytes();
    let len = u32::try_from(job_id_bytes.len())
        .ok()
        .filter(|&len| len <= MAX_JOB_ID_LEN)
        .ok_or(EncodeRemoteLinkPrefixError::JobIdTooLong(job_id_bytes.len()))?;
    let mut prefix = Vec::with_capacity(4 + job_id_bytes.len() + link_token.len());
    prefix.extend_from_slice(&len.to_be_bytes());
    prefix.extend_from_slice(job_id_bytes);
    prefix.extend_from_slice(link_token);
    Ok(prefix)
}

/// Read one run-id + link-token prefix from `r`, the exact inverse of
/// [`encode_remote_link_prefix`]. Reads exactly the run id's declared length
/// plus [`REMOTE_LINK_TOKEN_LEN`] more bytes for the token — nothing past
/// the prefix itself; the caller's next read picks up the agent-link frames
/// that follow.
///
/// # Errors
/// [`RemoteLinkPrefixError::Truncated`] if the stream ends before a full
/// prefix arrives; [`RemoteLinkPrefixError::JobIdTooLong`] if the declared
/// run-id length exceeds [`MAX_JOB_ID_LEN`]; [`RemoteLinkPrefixError::InvalidUtf8`]
/// if the run-id bytes are not valid UTF-8. An I/O failure reading `r` is
/// wrapped as [`RemoteLinkPrefixError::Truncated`] (the actual error reason
/// is not disclosed before authentication has happened — same
/// zero-bytes-on-refusal discipline as decision 6's other refusals).
pub async fn decode_remote_link_prefix(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<(String, [u8; REMOTE_LINK_TOKEN_LEN]), RemoteLinkPrefixError> {
    use tokio::io::AsyncReadExt;

    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|_| RemoteLinkPrefixError::Truncated)?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_JOB_ID_LEN {
        return Err(RemoteLinkPrefixError::JobIdTooLong(len));
    }

    let mut job_id_buf = vec![0u8; len as usize];
    r.read_exact(&mut job_id_buf)
        .await
        .map_err(|_| RemoteLinkPrefixError::Truncated)?;
    let job_id = std::str::from_utf8(&job_id_buf)?.to_owned();

    let mut token = [0u8; REMOTE_LINK_TOKEN_LEN];
    r.read_exact(&mut token)
        .await
        .map_err(|_| RemoteLinkPrefixError::Truncated)?;

    Ok((job_id, token))
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use sandy_control_proto::{read_frame, write_frame};
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// Adversarial (credential leak, INV-1): `Dispatch`'s `Debug` must never
    /// print the raw link-token bytes. Mirrors
    /// `sandy_control_proto::AttachResponse`'s own redaction test.
    #[test]
    fn dispatch_debug_redacts_the_link_token() {
        let marker = b"sandy-link-token-leak-marker-7e2b";
        let dispatch = Dispatch {
            digests: false,
            job_id: "job-1".to_owned(),
            manifest: b"m".to_vec(),
            manifest_encoding: "test/v1".to_owned(),
            backend: SandboxKind::Process.into(),
            link_token: marker.to_vec(),
            forward_back: "100.64.0.1:9000".to_owned(),
            required_isolation_class: IsolationClass::Trusted.into(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            secrets: Vec::new(),
            data_link_token: Vec::new(),
            egress: None,
            acp: false,
            acp_socket: None,
            proxy_credentials: None,
            credential_spec: None,
            comms_socket: None,
            memory_socket: None,
            memory_spec: None,
        };
        let rendered = format!("{dispatch:?}");

        // Check both leak shapes: prost's default-derived Debug on a bearer
        // credential would print the bytes either as decoded text (unlikely
        // to render by chance here, but cheap to also guard) or as its
        // numeric byte array (the actual shape a plain `Vec<u8>` Debug
        // prints) — a marker-text-only check would miss the real leak shape.
        assert!(
            !rendered.contains(std::str::from_utf8(marker).unwrap()),
            "the token's decoded text leaked into Debug output: {rendered}"
        );
        let numeric_repr = format!("{:?}", marker.to_vec());
        assert!(
            !rendered.contains(&numeric_repr),
            "the token's raw bytes leaked into Debug output: {rendered}"
        );
        assert!(
            rendered.contains("redacted"),
            "expected an explicit redaction marker, got: {rendered}"
        );
    }

    #[tokio::test]
    async fn a_register_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = HostExecutorMessage {
            op: Some(host_executor_message::Op::Register(Register {
                host_id: "remote-host".to_owned(),
                capabilities: Some(Capabilities {
                    path_root: false,
                    digests: false,
                    supported_sandbox_kinds: vec![SandboxKind::Process.into()],
                    arch: Arch::X8664.into(),
                    attestation: false,
                    supported_isolation_classes: vec![IsolationClass::Trusted.into()],
                    shares_submitter_filesystem: false,
                    transfer: false,
                    egress_proxy: false,
                    acp_bridge: false,
                    broker_credential_mint: false,
                    proxy_credentials: false,
                }),
            })),
        };
        write_frame(&mut write_side, &message).await?;

        let decoded: HostExecutorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        Ok(())
    }

    #[tokio::test]
    async fn a_job_result_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = HostExecutorMessage {
            op: Some(host_executor_message::Op::Result(JobResult {
                digests: None,
                job_id: "job-1".to_owned(),
                booted: true,
                exit_code: Some(0),
                timed_out: false,
                transport_error: None,
                console: "hi\n".to_owned(),
                outputs_follow: false,
                egress: None,
            })),
        };
        write_frame(&mut write_side, &message).await?;

        let decoded: HostExecutorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        // The optional fields must round-trip as genuinely absent, not as a
        // zero/empty default a reader could mistake for "exit 0" or "":
        // `exit_code = None` is "never produced an exit," distinct from
        // `Some(0)`, and the orchestrator classifies the two differently.
        match decoded.op {
            Some(host_executor_message::Op::Result(result)) => {
                assert_eq!(result.exit_code, Some(0));
                assert_eq!(result.transport_error, None);
            }
            other => anyhow::bail!("expected a JobResult, got {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_orchestrator_can_push_dispatch_after_registered() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        write_frame(
            &mut write_side,
            &OrchestratorMessage {
                op: Some(orchestrator_message::Op::Registered(Registered {
                    host_id: "remote-host".to_owned(),
                })),
            },
        )
        .await?;
        write_frame(
            &mut write_side,
            &OrchestratorMessage {
                op: Some(orchestrator_message::Op::Dispatch(Dispatch {
                    digests: false,
                    job_id: "job-1".to_owned(),
                    manifest: b"m".to_vec(),
                    manifest_encoding: "test/v1".to_owned(),
                    backend: SandboxKind::Process.into(),
                    link_token: vec![0u8; 32],
                    forward_back: "100.64.0.1:9000".to_owned(),
                    required_isolation_class: IsolationClass::Trusted.into(),
                    inputs: Vec::new(),
                    outputs: Vec::new(),
                    secrets: Vec::new(),
                    data_link_token: Vec::new(),
                    egress: None,
                    acp: false,
                    acp_socket: None,
                    proxy_credentials: None,
                    credential_spec: None,
                    comms_socket: None,
                    memory_socket: None,
                    memory_spec: None,
                })),
            },
        )
        .await?;

        let first: OrchestratorMessage = read_frame(&mut read_side).await?.context("frame 1")?;
        let second: OrchestratorMessage = read_frame(&mut read_side).await?.context("frame 2")?;
        assert!(matches!(first.op, Some(orchestrator_message::Op::Registered(_))));
        assert!(matches!(second.op, Some(orchestrator_message::Op::Dispatch(_))));
        Ok(())
    }

    #[tokio::test]
    async fn a_dispatch_carrying_comms_socket_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let msg = OrchestratorMessage {
            op: Some(orchestrator_message::Op::Dispatch(Dispatch {
                digests: false,
                job_id: "job-comms".to_owned(),
                manifest: b"m".to_vec(),
                manifest_encoding: "test/v1".to_owned(),
                backend: SandboxKind::Vm.into(),
                link_token: vec![0u8; 32],
                forward_back: "100.64.0.1:9000".to_owned(),
                required_isolation_class: IsolationClass::Trusted.into(),
                inputs: Vec::new(),
                outputs: Vec::new(),
                secrets: Vec::new(),
                data_link_token: Vec::new(),
                egress: None,
                acp: false,
                acp_socket: None,
                proxy_credentials: None,
                credential_spec: None,
                comms_socket: Some("/run/sandy/comms/cm-123.sock".to_owned()),
                memory_socket: None,
                memory_spec: None,
            })),
        };
        write_frame(&mut write_side, &msg).await?;
        let decoded: OrchestratorMessage = read_frame(&mut read_side).await?.context("read frame")?;
        match decoded.op {
            Some(orchestrator_message::Op::Dispatch(d)) => {
                assert_eq!(d.comms_socket.as_deref(), Some("/run/sandy/comms/cm-123.sock"));
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn dispatch_with_memory_spec_and_socket_should_round_trip() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let msg = OrchestratorMessage {
            op: Some(orchestrator_message::Op::Dispatch(Dispatch {
                job_id: "job-mem".to_owned(),
                manifest: b"m".to_vec(),
                manifest_encoding: "flake/v1".to_owned(),
                backend: SandboxKind::Vm.into(),
                link_token: vec![0u8; 32],
                forward_back: "100.64.0.1:9000".to_owned(),
                required_isolation_class: IsolationClass::Untrusted.into(),
                memory_socket: Some("/run/sandy/memory/mm-123.sock".to_owned()),
                memory_spec: Some(MemorySpec {
                    mounts: vec![
                        MemoryBankMount {
                            bank: "org/curated".to_owned(),
                            mode: "ro".to_owned(),
                        },
                        MemoryBankMount {
                            bank: "sandbox/run-1".to_owned(),
                            mode: "rw".to_owned(),
                        },
                    ],
                    ttl_slack_secs: 60,
                }),
                ..Dispatch::default()
            })),
        };
        write_frame(&mut write_side, &msg).await?;
        let decoded: OrchestratorMessage = read_frame(&mut read_side).await?.context("read frame")?;
        match decoded.op {
            Some(orchestrator_message::Op::Dispatch(d)) => {
                assert_eq!(d.memory_socket.as_deref(), Some("/run/sandy/memory/mm-123.sock"));
                let spec = d.memory_spec.context("memory_spec")?;
                assert_eq!(spec.ttl_slack_secs, 60);
                assert_eq!(spec.mounts.len(), 2);
                assert_eq!(spec.mounts[0].bank, "org/curated");
                assert_eq!(spec.mounts[0].mode, "ro");
                assert_eq!(spec.mounts[1].bank, "sandbox/run-1");
                assert_eq!(spec.mounts[1].mode, "rw");
            }
            other => anyhow::bail!("expected Dispatch, got {other:?}"),
        }
        Ok(())
    }

    /// The load-bearing property: encode on one side, decode on the other,
    /// over a real async stream — not just checking the encoded bytes'
    /// shape. This is the one test that would catch the two ends drifting if
    /// either is ever edited without the other.
    #[tokio::test]
    async fn the_prefix_round_trips_through_a_real_stream() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(256);
        let token = [0x5A_u8; REMOTE_LINK_TOKEN_LEN];

        let prefix = encode_remote_link_prefix("job-42", &token).context("encode")?;
        write_side.write_all(&prefix).await?;

        let (job_id, decoded_token) = decode_remote_link_prefix(&mut read_side).await.context("decode")?;
        assert_eq!(job_id, "job-42");
        assert_eq!(decoded_token, token);
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_job_id_round_trips_too() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(256);
        let token = [0u8; REMOTE_LINK_TOKEN_LEN];

        let prefix = encode_remote_link_prefix("", &token).context("encode")?;
        write_side.write_all(&prefix).await?;

        let (job_id, decoded_token) = decode_remote_link_prefix(&mut read_side).await.context("decode")?;
        assert_eq!(job_id, "");
        assert_eq!(decoded_token, token);
        Ok(())
    }

    /// Adversarial: a declared run-id length far larger than any real run id
    /// must be refused before the decoder ever allocates or reads that many
    /// bytes — a hostile or corrupted peer naming a multi-gigabyte length
    /// must not be able to force a large allocation pre-authentication.
    #[tokio::test]
    async fn an_oversized_declared_length_is_refused_before_reading_it() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(256);
        write_side.write_all(&(MAX_JOB_ID_LEN + 1).to_be_bytes()).await?;

        let err = decode_remote_link_prefix(&mut read_side)
            .await
            .expect_err("an oversized length must be refused");
        assert!(matches!(err, RemoteLinkPrefixError::JobIdTooLong(len) if len == MAX_JOB_ID_LEN + 1));
        Ok(())
    }

    /// Adversarial: a stream that closes mid-prefix (before the job id, or
    /// before the token) must be a named, honest error — never a hang, and
    /// never a partially-decoded value treated as valid.
    #[tokio::test]
    async fn a_stream_closed_mid_prefix_is_truncated_not_a_hang() -> anyhow::Result<()> {
        let (write_side, mut read_side) = tokio::io::duplex(256);
        drop(write_side); // closed before even the length prefix arrives

        let err = decode_remote_link_prefix(&mut read_side)
            .await
            .expect_err("a stream closed before any bytes must be Truncated");
        assert!(matches!(err, RemoteLinkPrefixError::Truncated));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_utf8_in_the_job_id_is_refused() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(256);
        let invalid_utf8 = [0xFF_u8, 0xFE];
        write_side.write_all(&(invalid_utf8.len() as u32).to_be_bytes()).await?;
        write_side.write_all(&invalid_utf8).await?;
        write_side.write_all(&[0u8; REMOTE_LINK_TOKEN_LEN]).await?;

        let err = decode_remote_link_prefix(&mut read_side)
            .await
            .expect_err("invalid UTF-8 in the job id must be refused");
        assert!(matches!(err, RemoteLinkPrefixError::InvalidUtf8(_)));
        Ok(())
    }

    /// #482, sandyd.md §22: a host-executor that never declared `transfer`
    /// (every one deployed before this field) must decode as `false`, never
    /// as a host that accepts streamed data.
    #[test]
    fn a_capabilities_message_without_transfer_decodes_as_no_transfer() -> anyhow::Result<()> {
        assert!(!Capabilities::default().transfer);
        let old_wire = Capabilities {
            shares_submitter_filesystem: true,
            ..Capabilities::default()
        }
        .encode_to_vec();
        let decoded = Capabilities::decode(old_wire.as_slice()).context("decode")?;
        assert!(!decoded.transfer);
        Ok(())
    }

    #[tokio::test]
    async fn a_register_declaring_transfer_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = HostExecutorMessage {
            op: Some(host_executor_message::Op::Register(Register {
                host_id: "remote-host".to_owned(),
                capabilities: Some(Capabilities {
                    transfer: true,
                    ..Capabilities::default()
                }),
            })),
        };
        write_frame(&mut write_side, &message).await?;
        let decoded: HostExecutorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        Ok(())
    }

    #[test]
    fn a_capabilities_message_without_acp_bridge_decodes_as_no_acp_bridge() -> anyhow::Result<()> {
        assert!(!Capabilities::default().acp_bridge);
        let old_wire = Capabilities {
            shares_submitter_filesystem: true,
            ..Capabilities::default()
        }
        .encode_to_vec();
        let decoded = Capabilities::decode(old_wire.as_slice()).context("decode")?;
        assert!(!decoded.acp_bridge);
        Ok(())
    }

    #[tokio::test]
    async fn a_register_declaring_acp_bridge_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = HostExecutorMessage {
            op: Some(host_executor_message::Op::Register(Register {
                host_id: "remote-host".to_owned(),
                capabilities: Some(Capabilities {
                    acp_bridge: true,
                    ..Capabilities::default()
                }),
            })),
        };
        write_frame(&mut write_side, &message).await?;
        let decoded: HostExecutorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        Ok(())
    }

    #[test]
    fn a_capabilities_message_without_broker_credential_mint_decodes_as_no_mint() -> anyhow::Result<()> {
        assert!(!Capabilities::default().broker_credential_mint);
        let old_wire = Capabilities {
            shares_submitter_filesystem: true,
            ..Capabilities::default()
        }
        .encode_to_vec();
        let decoded = Capabilities::decode(old_wire.as_slice()).context("decode")?;
        assert!(!decoded.broker_credential_mint);
        Ok(())
    }

    #[tokio::test]
    async fn a_register_declaring_broker_credential_mint_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = HostExecutorMessage {
            op: Some(host_executor_message::Op::Register(Register {
                host_id: "remote-host".to_owned(),
                capabilities: Some(Capabilities {
                    broker_credential_mint: true,
                    proxy_credentials: false,
                    ..Capabilities::default()
                }),
            })),
        };
        write_frame(&mut write_side, &message).await?;
        let decoded: HostExecutorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        let Some(host_executor_message::Op::Register(reg)) = decoded.op else {
            anyhow::bail!("not a register op");
        };
        assert!(reg.capabilities.context("capabilities")?.broker_credential_mint);
        Ok(())
    }

    #[tokio::test]
    async fn a_dispatch_carrying_credential_spec_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let message = OrchestratorMessage {
            op: Some(orchestrator_message::Op::Dispatch(Dispatch {
                job_id: "job-cred-1".to_owned(),
                manifest: b"[\"git\",\"clone\"]".to_vec(),
                manifest_encoding: "argv/v1".to_owned(),
                backend: SandboxKind::Process.into(),
                link_token: vec![1u8; 32],
                forward_back: "127.0.0.1:9000".to_owned(),
                required_isolation_class: IsolationClass::Trusted.into(),
                credential_spec: Some(CredentialSpec {
                    target: "api.github.com".to_owned(),
                    capabilities: vec!["read-code".to_owned(), "write-code".to_owned()],
                    repos: vec!["sandy".to_owned()],
                }),
                ..Dispatch::default()
            })),
        };
        write_frame(&mut write_side, &message).await?;
        let decoded: OrchestratorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        let Some(orchestrator_message::Op::Dispatch(dispatch)) = decoded.op else {
            anyhow::bail!("not a dispatch op");
        };
        let spec = dispatch.credential_spec.context("credential_spec")?;
        assert_eq!(spec.target, "api.github.com");
        assert_eq!(spec.capabilities, vec!["read-code", "write-code"]);
        assert_eq!(spec.repos, vec!["sandy"]);
        Ok(())
    }

    /// Block 7: a `delivery = proxy` dispatch's spec crosses the wire with its explicit permissions and profile.
    #[tokio::test]
    async fn a_dispatch_carrying_proxy_credentials_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        let spec = ProxyCredentialSpec {
            target: "github-main".to_owned(),
            repos: vec!["acme/widget".to_owned()],
            permissions: [("contents", "write"), ("metadata", "read")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            profile: "dev".to_owned(),
            llm_targets: vec![LlmTarget {
                provider: "openrouter".to_owned(),
                models: vec!["m".to_owned()],
            }],
        };
        let message = OrchestratorMessage {
            op: Some(orchestrator_message::Op::Dispatch(Dispatch {
                job_id: "job-proxy-1".to_owned(),
                backend: SandboxKind::Vm.into(),
                egress: Some(EgressPolicy { rules: Vec::new() }),
                proxy_credentials: Some(spec.clone()),
                ..Dispatch::default()
            })),
        };
        write_frame(&mut write_side, &message).await?;
        let decoded: OrchestratorMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        let Some(orchestrator_message::Op::Dispatch(dispatch)) = decoded.op else {
            anyhow::bail!("not a dispatch op");
        };
        assert_eq!(dispatch.proxy_credentials, Some(spec));
        assert_eq!(dispatch.credential_spec, None);
        Ok(())
    }

    /// Every data-link message survives the frame codec with its fields, and
    /// the five variants stay distinct on the wire.
    #[tokio::test]
    async fn every_data_link_message_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let messages = [
            data_link_message::Op::InputChunk(InputChunk {
                name: "data.csv".to_owned(),
                offset: 262_144,
                bytes: vec![1, 2, 3],
            }),
            data_link_message::Op::InputEnd(InputEnd {}),
            data_link_message::Op::OutputChunk(OutputChunk {
                name: "out/result.bin".to_owned(),
                bytes: vec![4, 5],
                output_index: 2,
            }),
            data_link_message::Op::OutputEnd(OutputEnd {}),
            data_link_message::Op::TransferError(TransferError {
                reason: "input exceeds the transfer cap".to_owned(),
            }),
        ];
        for op in messages {
            let (mut write_side, mut read_side) = tokio::io::duplex(4096);
            let message = DataLinkMessage { op: Some(op) };
            write_frame(&mut write_side, &message).await?;
            let decoded: DataLinkMessage = read_frame(&mut read_side)
                .await?
                .context("expected a frame, got a clean close")?;
            assert_eq!(decoded, message);
        }
        Ok(())
    }

    /// §22: a chunk of exactly `MAX_CHUNK_BYTES` with a maximal-length name and
    /// offset must still fit one frame, because a chunk is never split.
    #[tokio::test]
    async fn a_maximal_input_chunk_fits_one_frame() -> anyhow::Result<()> {
        assert_eq!(MAX_CHUNK_BYTES, 256 * 1024);
        let message = DataLinkMessage {
            op: Some(data_link_message::Op::InputChunk(InputChunk {
                name: "n".repeat(MAX_CHUNK_NAME_BYTES),
                offset: u64::MAX,
                bytes: vec![0xAB; MAX_CHUNK_BYTES],
            })),
        };
        let (mut write_side, mut read_side) = tokio::io::duplex(2 * MAX_CHUNK_BYTES);
        write_frame(&mut write_side, &message).await?;
        let decoded: DataLinkMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, message);
        Ok(())
    }

    /// `output_index` says which declared output a file belongs to: the same relative name can be covered by a named
    /// output and a catch-all, or by two outputs with different destinations, so the name alone is ambiguous.
    #[tokio::test]
    async fn an_output_chunk_carries_the_index_of_its_output() -> anyhow::Result<()> {
        let message = DataLinkMessage {
            op: Some(data_link_message::Op::OutputChunk(OutputChunk {
                name: "n/x".to_owned(),
                bytes: vec![1],
                output_index: 7,
            })),
        };
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        write_frame(&mut write_side, &message).await?;
        let decoded: DataLinkMessage = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        let Some(data_link_message::Op::OutputChunk(chunk)) = decoded.op else {
            anyhow::bail!("not an output chunk");
        };
        assert_eq!(chunk.output_index, 7);
        Ok(())
    }

    /// A chunk from a sender that predates the field decodes as output 0 and keeps its name and bytes.
    #[test]
    fn an_output_chunk_without_an_index_decodes_as_output_zero() -> anyhow::Result<()> {
        use prost::Message;

        // field 1 (name) "a", field 2 (bytes) empty: the pre-index shape.
        let chunk = OutputChunk::decode(&[0x0a, 0x01, b'a', 0x12, 0x00][..]).context("decode")?;
        assert_eq!((chunk.name.as_str(), chunk.output_index), ("a", 0));
        Ok(())
    }

    /// The index is not secret and helps a log line: `Debug` prints it next to the length.
    #[test]
    fn output_chunk_debug_prints_the_index() {
        let rendered = format!(
            "{:?}",
            OutputChunk {
                name: "a".to_owned(),
                bytes: vec![0; 3],
                output_index: 5,
            }
        );
        assert!(rendered.contains("output_index: 5"), "no index in: {rendered}");
    }

    /// Adversarial: a chunk's `Debug` must not print the file bytes, whether
    /// as text or as a number list.
    #[test]
    fn chunk_debug_prints_the_length_not_the_content() {
        let marker = b"job-file-content-marker-91c4";
        let input = format!(
            "{:?}",
            InputChunk {
                name: "a".to_owned(),
                offset: 0,
                bytes: marker.to_vec(),
            }
        );
        let output = format!(
            "{:?}",
            OutputChunk {
                name: "a".to_owned(),
                bytes: marker.to_vec(),
                output_index: 0,
            }
        );
        // Logs print the enclosing message, so cover that path too.
        let wrapped = format!(
            "{:?}",
            DataLinkMessage {
                op: Some(data_link_message::Op::InputChunk(InputChunk {
                    name: "a".to_owned(),
                    offset: 0,
                    bytes: marker.to_vec(),
                })),
            }
        );
        for rendered in [input, output, wrapped] {
            assert!(!rendered.contains("job-file-content-marker"), "text leaked: {rendered}");
            assert!(
                !rendered.contains(&format!("{:?}", marker.to_vec())),
                "bytes leaked: {rendered}"
            );
            assert!(rendered.contains("28 bytes"), "no length in: {rendered}");
        }
    }

    /// A message with no `op` set is not a valid data-link message: the codec
    /// decodes it, so the consumer must be able to tell it apart from a real one.
    #[test]
    fn an_empty_data_link_message_carries_no_op() -> anyhow::Result<()> {
        let decoded = DataLinkMessage::decode([].as_slice()).context("decode")?;
        assert!(decoded.op.is_none());
        Ok(())
    }

    /// The data-link token is a second bearer secret (INV-1, #482): `Debug` prints its length only.
    #[test]
    fn dispatch_debug_redacts_the_data_link_token() -> anyhow::Result<()> {
        use anyhow::Context;
        let marker = b"sandy-data-link-token-leak-marker";
        let dispatch = Dispatch {
            job_id: "job-1".to_owned(),
            data_link_token: marker.to_vec(),
            ..Dispatch::default()
        };
        let rendered = format!("{dispatch:?}");
        let text = std::str::from_utf8(marker).context("the marker is UTF-8")?;
        assert!(!rendered.contains(text), "{rendered}");
        assert!(
            !rendered.contains(&format!("{:?}", marker.to_vec())),
            "the numeric byte array leaked: {rendered}"
        );
        assert!(rendered.contains("data_link_token"), "{rendered}");
        Ok(())
    }

    /// A Dispatch or JobResult from a sender that predates the data link decodes as "no data link, no outputs
    /// coming", so the new fields change nothing for an old peer.
    #[test]
    fn a_message_from_before_the_data_link_decodes_with_the_new_fields_unset() -> anyhow::Result<()> {
        // Field 1, a string `j`: the only field an old minimal message needs to be a valid proto3 message.
        let old = [0x0a, 0x01, b'j'];
        let dispatch = Dispatch::decode(old.as_slice())?;
        assert!(dispatch.data_link_token.is_empty());
        let result = JobResult::decode(old.as_slice())?;
        assert!(!result.outputs_follow);
        Ok(())
    }

    #[test]
    fn the_data_link_token_and_the_outputs_marker_survive_the_codec() -> anyhow::Result<()> {
        let dispatch = Dispatch {
            job_id: "job-1".to_owned(),
            link_token: vec![1u8; 32],
            data_link_token: vec![2u8; 32],
            ..Dispatch::default()
        };
        let back = Dispatch::decode(dispatch.encode_to_vec().as_slice())?;
        assert_eq!(back.data_link_token, vec![2u8; 32]);
        assert_eq!(
            back.link_token,
            vec![1u8; 32],
            "the agent-link token is a separate field"
        );

        let result = JobResult {
            job_id: "job-1".to_owned(),
            outputs_follow: true,
            ..JobResult::default()
        };
        assert!(JobResult::decode(result.encode_to_vec().as_slice())?.outputs_follow);
        Ok(())
    }
}
