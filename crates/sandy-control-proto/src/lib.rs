//! sandyd's control-plane RPC surface (epic #205, B0 #211): the
//! `ControlRequest`/`ControlResponse` protobuf messages for Submit, Cancel,
//! Attach, Status, and List, plus the length-prefixed framing they ride over a
//! stream (UDS today; vsock, then TCP/QUIC-over-mesh, land over the same
//! framing per the epic's one-stream-abstraction decision, B6).
//!
//! Pure request/response, never streaming: job output, telemetry, and
//! escalation ride the fabric's `Channel`/`ChannelBackend` (the data/event
//! plane), not this RPC. `Attach` hands back a channel identity and cap; the
//! caller subscribes on the data plane itself.
//!
//! ```
//! use sandy_control_proto::{ControlRequest, control_request};
//!
//! let request = ControlRequest {
//!     request_id: 1,
//!     op: Some(control_request::Op::List(Default::default())),
//! };
//! assert_eq!(request.request_id, 1);
//! ```

/// Generated protobuf types for `package sandy.control.v1`.
pub mod v1 {
    // prost-generated code is not hand-maintained: it carries no doc comments and
    // is not written to the workspace clippy standard. Scope the allows here so
    // the rest of the crate keeps `missing_docs`/clippy denials.
    #![allow(missing_docs, clippy::all, clippy::pedantic)]
    include!(concat!(env!("OUT_DIR"), "/sandy.control.v1.rs"));
}

pub use v1::{
    AttachRequest, AttachResponse, CancelRequest, CancelResponse, ControlError, ControlRequest, ControlResponse,
    EgressPolicy, EgressRule, HostSummary, Input, IsolationClass, JobStatus, JobSummary, ListHostsRequest,
    ListHostsResponse, ListRequest, ListResponse, LlmTarget, Output, PruneRequest, PruneResponse, SecretRef,
    StatusRequest, StatusResponse, SubmitRequest, SubmitResponse, control_request, control_response,
};

pub mod client;

/// `AttachResponse.cap` is a bearer credential (an encoded, attenuated
/// channel-join `Cap`): a holder can present it as that scope, so it must
/// never print in the clear. `build.rs` skips prost's derived `Debug` for this
/// message; this redacts the cap the same way `sandy_fabric::capauth::Cap`
/// redacts its own proof.
impl std::fmt::Debug for AttachResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachResponse")
            .field("channel_id", &self.channel_id)
            .field("cap", &format_args!("<redacted {} bytes>", self.cap.len()))
            .finish()
    }
}

/// `SubmitResponse.attach_token` is a durable bearer credential (#327): a
/// holder can present it on a later `Attach` as the submitter. Same
/// redaction discipline as `AttachResponse.cap`.
impl std::fmt::Debug for SubmitResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmitResponse")
            .field("job_id", &self.job_id)
            .field(
                "attach_token",
                &format_args!("<redacted {} bytes>", self.attach_token.len()),
            )
            .finish()
    }
}

/// Redacting `Debug` for [`CancelRequest`] (#540): its `attach_token` is a bearer credential, so Debug
/// reports only whether one was presented and its length.
impl std::fmt::Debug for CancelRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelRequest")
            .field("job_id", &self.job_id)
            .field(
                "attach_token",
                &format_args!(
                    "<{}>",
                    self.attach_token
                        .as_ref()
                        .map_or_else(|| "absent".to_string(), |t| format!("redacted {} bytes", t.len()))
                ),
            )
            .finish()
    }
}

/// The peer name of the read-only cap `Attach` mints for `AttachRequest.collector` (#643).
pub const COLLECTOR_PEER: &str = "collector";

/// `AttachRequest.attach_token`, when present, is the same bearer credential
/// presented back. Redacted for the same reason.
impl std::fmt::Debug for AttachRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachRequest")
            .field("job_id", &self.job_id)
            .field(
                "attach_token",
                &format_args!(
                    "<{}>",
                    self.attach_token
                        .as_ref()
                        .map_or_else(|| "absent".to_string(), |t| format!("redacted {} bytes", t.len()))
                ),
            )
            .finish()
    }
}

/// The largest frame this codec accepts, guarding against a hostile or broken
/// peer claiming an unbounded length prefix. Generous for a control message
/// (job manifests are small compared to job output, which never rides this
/// RPC at all).
pub const MAX_FRAME_LEN: u32 = 1 << 20;

/// The largest `SubmitRequest.manifest` `sandyd` accepts (CF-M-1). Separate
/// from [`MAX_FRAME_LEN`] — the frame limit guards the transport against an
/// unbounded length prefix; this guards against a manifest that fits inside a
/// single frame but is still pointlessly large for what a manifest actually
/// holds (an entrypoint and a short list of requested caps).
pub const MAX_MANIFEST_LEN: u32 = 64 * 1024;

/// A framing failure reading or writing a length-prefixed message.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The encoded message is larger than [`MAX_FRAME_LEN`] (or does not fit a
    /// `u32` length prefix at all).
    #[error("message of {0} bytes exceeds the {MAX_FRAME_LEN}-byte frame limit")]
    TooLarge(usize),
    /// The frame's bytes are not a valid message of the expected type.
    #[error("malformed frame: {0}")]
    Decode(#[from] prost::DecodeError),
    /// The underlying stream faulted.
    #[error("frame I/O: {0}")]
    Io(#[source] std::io::Error),
}

/// Write `message` as one length-prefixed frame: a big-endian `u32` byte
/// length, then the encoded message.
///
/// # Errors
/// [`FrameError::TooLarge`] if the encoded message exceeds [`MAX_FRAME_LEN`];
/// [`FrameError::Io`] if the write cannot be completed.
pub async fn write_frame<M: prost::Message>(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    message: &M,
) -> Result<(), FrameError> {
    use tokio::io::AsyncWriteExt;

    // Check the length BEFORE encoding: encode_to_vec allocates the full
    // encoded message up front, so an oversized message would otherwise
    // spike memory before TooLarge ever gets a chance to reject it.
    let encoded_len = message.encoded_len();
    let len = u32::try_from(encoded_len).map_err(|_| FrameError::TooLarge(encoded_len))?;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(encoded_len));
    }
    let bytes = message.encode_to_vec();
    writer.write_u32(len).await.map_err(FrameError::Io)?;
    writer.write_all(&bytes).await.map_err(FrameError::Io)?;
    writer.flush().await.map_err(FrameError::Io)
}

/// Read one length-prefixed frame and decode it as `M`.
///
/// Returns `Ok(None)` only on a clean close BEFORE any byte of a new frame
/// arrives — the ordinary "no more frames, the peer hung up" case. A peer that
/// closes mid-length-prefix (one to three bytes in) is a fault, not a clean
/// close, and is distinguished by reading the prefix's first byte on its own:
/// its absence is `Ok(None)`, but once a frame has started, every subsequent
/// EOF is `FrameError::Io`. A length prefix over [`MAX_FRAME_LEN`], or bytes
/// that decode as something other than `M`, are also errors: a frame that
/// announces itself and then fails to parse as the expected type is never
/// silently skipped.
///
/// # Errors
/// [`FrameError::Io`] if the stream faults once a frame has started (including
/// a truncated length prefix or payload); [`FrameError::TooLarge`] if the
/// announced length exceeds [`MAX_FRAME_LEN`]; [`FrameError::Decode`] if the
/// frame's bytes are not a valid `M`.
pub async fn read_frame<M: prost::Message + Default>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Option<M>, FrameError> {
    use tokio::io::AsyncReadExt;

    // The length prefix's first byte is read alone so a close before ANY
    // frame starts (Ok(None)) is distinguishable from a close partway through
    // the prefix (an error, not a silently-tolerated "no frame").
    let first = match reader.read_u8().await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(FrameError::Io(e)),
    };
    let mut len_bytes = [0_u8; 4];
    len_bytes[0] = first;
    reader.read_exact(&mut len_bytes[1..]).await.map_err(FrameError::Io)?;
    let len = u32::from_be_bytes(len_bytes);

    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len as usize));
    }
    let mut buf = vec![0_u8; len as usize];
    reader.read_exact(&mut buf).await.map_err(FrameError::Io)?;
    Ok(Some(M::decode(buf.as_slice())?))
}

/// `sandyd`'s attach data-plane listener (#327) binds a UDS socket next to
/// the control socket at this fixed name, so both the daemon and its CLI
/// client derive the same path from whatever control-socket path is in
/// effect (`$SANDY_SOCK`, or the default runtime dir) without a second env
/// var. Kept here, not duplicated, since both sides already depend on this
/// crate for the control-socket conventions.
pub const ATTACH_SOCKET_NAME: &str = "sandyd-attach.sock";

/// The longest valid `SubmitRequest.client_id`, in bytes (#888).
pub const MAX_CLIENT_ID_BYTES: usize = 128;

/// Why `id` is not a valid `SubmitRequest.client_id` (#888), or `None` when it is: not empty, at most
/// [`MAX_CLIENT_ID_BYTES`] bytes, no control character (NUL, newline and tab included). `sandyd` refuses a Submit with
/// a bad id and the broker refuses a clients file with one, so both use this one check.
#[must_use]
pub fn client_id_problem(id: &str) -> Option<&'static str> {
    if id.is_empty() {
        Some("is empty")
    } else if id.len() > MAX_CLIENT_ID_BYTES {
        Some("is longer than 128 bytes")
    } else if id.chars().any(char::is_control) {
        Some("has a control character")
    } else {
        None
    }
}

/// The attach data-plane socket path alongside `control_socket` (#327): same
/// directory, fixed sibling name ([`ATTACH_SOCKET_NAME`]).
#[must_use]
pub fn attach_socket_path(control_socket: &std::path::Path) -> std::path::PathBuf {
    control_socket.with_file_name(ATTACH_SOCKET_NAME)
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use super::*;

    fn sample_request(id: u64) -> ControlRequest {
        ControlRequest {
            request_id: id,
            op: Some(control_request::Op::Status(StatusRequest {
                job_id: "job-1".to_owned(),
            })),
        }
    }

    /// Adversarial (credential leak): `AttachResponse`'s `Debug` must never
    /// print the raw cap bytes — it's a bearer credential a holder can present
    /// as that scope. Mirrors `sandy_fabric::capauth::Cap`'s own redaction
    /// test.
    #[test]
    fn attach_response_debug_redacts_the_cap() {
        let marker = "sandy-cap-leak-marker-9f3c1a";
        let cap = marker.as_bytes().to_vec();
        let response = AttachResponse {
            channel_id: "orchestrator".to_owned(),
            cap: cap.clone(),
        };
        let rendered = format!("{response:?}");

        // Check both leak shapes: prost's default-derived Debug on a bearer
        // credential would print the bytes either as the decoded UTF-8 text
        // (unlikely to render by chance, but cheap to also guard) or as its
        // numeric byte array (`[115, 97, 110, ...]`, the actual shape a plain
        // `#[derive(Debug)]` on `Vec<u8>` prints) — a marker-text-only check
        // would miss the real leak shape entirely.
        assert!(
            !rendered.contains(marker),
            "the cap's decoded text leaked into Debug output: {rendered}"
        );
        let numeric_repr = format!("{cap:?}");
        assert!(
            !rendered.contains(&numeric_repr),
            "the cap's raw bytes leaked into Debug output: {rendered}"
        );
        assert!(
            rendered.contains("redacted"),
            "expected an explicit redaction marker, got: {rendered}"
        );
    }

    /// Adversarial (#327): `SubmitResponse`'s new durable `attach_token` must
    /// never print in the clear either — the same bearer-credential leak
    /// `attach_response_debug_redacts_the_cap` guards against.
    #[test]
    fn submit_response_debug_redacts_the_attach_token() {
        let marker = "sandy-attach-token-leak-marker-7c21";
        let token = marker.as_bytes().to_vec();
        let response = SubmitResponse {
            job_id: "job-a".to_owned(),
            attach_token: token.clone(),
            acp_socket: None,
        };
        let rendered = format!("{response:?}");

        assert!(
            !rendered.contains(marker),
            "the token's text leaked into Debug output: {rendered}"
        );
        let numeric_repr = format!("{token:?}");
        assert!(
            !rendered.contains(&numeric_repr),
            "the token's raw bytes leaked into Debug output: {rendered}"
        );
        assert!(rendered.contains("redacted"), "got: {rendered}");
        assert!(rendered.contains("job-a"), "job_id must still be visible: {rendered}");
    }

    /// Adversarial (#327): `AttachRequest`'s presented `attach_token`, when
    /// present, must never print in the clear; when absent, Debug must say
    /// so plainly rather than rendering an empty byte dump.
    /// #540: a `Cancel` carries the job's attach token too, so its Debug must redact it like `AttachRequest`'s.
    #[test]
    fn cancel_request_debug_redacts_a_presented_token_and_names_an_absent_one() {
        let marker = "sandy-cancel-token-leak-marker-5c2e";
        let with_token = CancelRequest {
            job_id: "job-a".to_owned(),
            attach_token: Some(marker.as_bytes().to_vec()),
        };
        let rendered = format!("{with_token:?}");
        assert!(
            !rendered.contains(marker),
            "the token leaked into Debug output: {rendered}"
        );
        let numeric_repr = format!("{:?}", marker.as_bytes());
        assert!(
            !rendered.contains(&numeric_repr),
            "the token's raw bytes leaked into Debug output: {rendered}"
        );
        assert!(rendered.contains("redacted"), "got: {rendered}");
        let nested = format!(
            "{:?}",
            ControlRequest {
                request_id: 1,
                op: Some(control_request::Op::Cancel(with_token)),
            }
        );
        assert!(
            !nested.contains(marker),
            "the token leaked through ControlRequest: {nested}"
        );
        let absent = format!(
            "{:?}",
            CancelRequest {
                job_id: "job-b".to_owned(),
                attach_token: None
            }
        );
        assert!(absent.contains("absent"), "got: {absent}");
    }

    #[test]
    fn attach_request_debug_redacts_a_presented_token_and_names_an_absent_one() {
        let marker = "sandy-attach-token-leak-marker-91af";
        let with_token = AttachRequest {
            job_id: "job-a".to_owned(),
            attach_token: Some(marker.as_bytes().to_vec()),
            collector: false,
        };
        let rendered = format!("{with_token:?}");
        assert!(
            !rendered.contains(marker),
            "the token leaked into Debug output: {rendered}"
        );
        assert!(rendered.contains("redacted"), "got: {rendered}");

        let without_token = AttachRequest {
            job_id: "job-a".to_owned(),
            attach_token: None,
            collector: false,
        };
        let rendered = format!("{without_token:?}");
        assert!(
            rendered.contains("absent"),
            "an absent token must render plainly, not as an empty redacted dump: {rendered}"
        );
    }

    #[tokio::test]
    async fn a_request_round_trips_through_the_frame_codec() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        write_frame(&mut write_side, &sample_request(7)).await?;

        let decoded: ControlRequest = read_frame(&mut read_side)
            .await?
            .context("expected a frame, got a clean close")?;
        assert_eq!(decoded, sample_request(7));
        Ok(())
    }

    #[tokio::test]
    async fn multiple_frames_are_read_in_order() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        write_frame(&mut write_side, &sample_request(1)).await?;
        write_frame(&mut write_side, &sample_request(2)).await?;

        let first: ControlRequest = read_frame(&mut read_side).await?.context("frame 1")?;
        let second: ControlRequest = read_frame(&mut read_side).await?.context("frame 2")?;
        assert_eq!(first.request_id, 1);
        assert_eq!(second.request_id, 2);
        Ok(())
    }

    /// Adversarial: a clean close before any frame is a `None`, not an error —
    /// the ordinary "peer hung up between requests" case a server loop ends on.
    #[tokio::test]
    async fn a_clean_close_before_any_frame_is_none_not_an_error() -> anyhow::Result<()> {
        let (write_side, mut read_side) = tokio::io::duplex(4096);
        drop(write_side);

        let frame = read_frame::<ControlRequest>(&mut read_side).await?;
        assert!(frame.is_none(), "expected a clean close, got {frame:?}");
        Ok(())
    }

    /// Adversarial: a close PARTWAY through the length prefix (1-3 bytes in)
    /// must not be conflated with a clean close before any frame starts — it's
    /// a truncated frame, an error, not `Ok(None)`.
    #[tokio::test]
    async fn a_close_partway_through_the_length_prefix_is_an_error() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        use tokio::io::AsyncWriteExt;
        write_side.write_all(&[0, 1]).await?; // 2 of 4 length-prefix bytes
        drop(write_side);

        let result = read_frame::<ControlRequest>(&mut read_side).await;
        assert!(
            matches!(result, Err(FrameError::Io(_))),
            "a partial length prefix must be an error, not a clean close: got {result:?}"
        );
        Ok(())
    }

    /// Adversarial: a length prefix with no payload behind it (truncated
    /// mid-frame) is an error, never silently decoded as a default message.
    #[tokio::test]
    async fn a_truncated_frame_is_rejected_not_defaulted() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        use tokio::io::AsyncWriteExt;
        write_side.write_u32(100).await?; // announces 100 bytes
        write_side.write_all(b"short").await?; // far fewer than announced
        drop(write_side); // close so read_exact fails instead of hanging

        let result = read_frame::<ControlRequest>(&mut read_side).await;
        assert!(matches!(result, Err(FrameError::Io(_))), "got {result:?}");
        Ok(())
    }

    /// Adversarial: an announced length over the frame cap is refused before
    /// ever allocating or reading that many bytes.
    #[tokio::test]
    async fn an_oversized_frame_is_refused() -> anyhow::Result<()> {
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        use tokio::io::AsyncWriteExt;
        write_side.write_u32(MAX_FRAME_LEN + 1).await?;

        let result = read_frame::<ControlRequest>(&mut read_side).await;
        assert!(matches!(result, Err(FrameError::TooLarge(_))), "got {result:?}");
        Ok(())
    }

    /// Adversarial: a frame whose field 1 has an INCOMPATIBLE wire type for the
    /// type it's read back as fails to decode rather than silently producing a
    /// default-valued value. Not a general "any wrong message type is rejected"
    /// claim: some message pairs share a wire-compatible shape (e.g. two
    /// messages both consisting of an empty oneof) and would decode as each
    /// other without erroring. This test picks a pair that is NOT compatible.
    #[tokio::test]
    async fn a_field_with_an_incompatible_wire_type_fails_to_decode() -> anyhow::Result<()> {
        // A valid SubmitResponse, read back as a ControlRequest: field 1 (string,
        // wire type 2/length-delimited) vs ControlRequest's field 1 (uint64,
        // wire type 0/varint) is a genuine wire-type mismatch.
        let (mut write_side, mut read_side) = tokio::io::duplex(4096);
        write_frame(
            &mut write_side,
            &SubmitResponse {
                job_id: "not-a-control-request".to_owned(),
                attach_token: Vec::new(),
                acp_socket: None,
            },
        )
        .await?;

        let result = read_frame::<ControlRequest>(&mut read_side).await;
        assert!(matches!(result, Err(FrameError::Decode(_))), "got {result:?}");
        Ok(())
    }

    /// The attach data-plane socket (#327) sits next to the control socket,
    /// same directory, fixed sibling name — both daemon and CLI derive it
    /// the same way from whatever control-socket path is in effect.
    #[test]
    fn attach_socket_path_is_a_sibling_of_the_control_socket() {
        let control = std::path::Path::new("/run/sandy/sandyd.sock");
        assert_eq!(
            attach_socket_path(control),
            std::path::Path::new("/run/sandy/sandyd-attach.sock")
        );
    }
}
