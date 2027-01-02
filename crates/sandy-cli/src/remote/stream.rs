//! The job output stream: NDJSON over a response body that stays open as long as the job does.
//!
//! Memory is bounded: a line longer than [`MAX_LINE`] is refused while it is still being read, and a finished line is
//! handed out before the next one is read, so a fast broker cannot make the client buffer more than one line.

use base64::Engine as _;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use serde_json::Value;

use super::client::RemoteError;

/// The longest stream line taken. The broker reads data-plane frames of up to 1 MiB; base64 of that plus the JSON
/// wrapper is about 1.4 MiB.
pub const MAX_LINE: usize = 2 * 1024 * 1024;

/// The longest exit reason shown. The broker's own are short fixed texts.
const MAX_REASON: usize = 120;

/// The body of an open stream, read one line at a time.
pub struct Lines {
    body: Incoming,
    buf: Vec<u8>,
    /// Bytes of `buf` already searched for a newline.
    scanned: usize,
}

impl Lines {
    pub(super) fn new(body: Incoming) -> Self {
        Self {
            body,
            buf: Vec::new(),
            scanned: 0,
        }
    }

    /// The next line without its newline, or `None` when the broker ended the body cleanly between lines.
    ///
    /// # Errors
    /// [`RemoteError::Stream`] for a line over [`MAX_LINE`] or a body that ends inside a line,
    /// [`RemoteError::Http`] when the connection fails.
    pub async fn next_line(&mut self) -> Result<Option<Vec<u8>>, RemoteError> {
        loop {
            if let Some(at) = self.buf[self.scanned..].iter().position(|b| *b == b'\n') {
                let end = self.scanned + at;
                if end > MAX_LINE {
                    return Err(RemoteError::Stream("a line is longer than the limit"));
                }
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                line.pop();
                self.scanned = 0;
                return Ok(Some(line));
            }
            self.scanned = self.buf.len();
            if self.buf.len() > MAX_LINE {
                return Err(RemoteError::Stream("a line is longer than the limit"));
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
                Some(Err(_)) => return Err(RemoteError::Http("stream body")),
                None if self.buf.is_empty() => return Ok(None),
                None => return Err(RemoteError::Stream("the body ended inside a line")),
            }
        }
    }
}

/// One line of the stream, decoded.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A chunk of the job's stdout and stderr, merged. May split a UTF-8 sequence.
    Output(Vec<u8>),
    /// The last line: why the stream ended, shown through [`safe_reason`].
    Exit(String),
}

/// Decode one stream line. A line of a type this client does not know is skipped (`None`), so a newer broker can add
/// one.
///
/// # Errors
/// [`RemoteError::Stream`] for a line that is not JSON, or an `output` or `exit` line without a valid payload.
pub fn parse_line(line: &[u8]) -> Result<Option<Event>, RemoteError> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(line).map_err(|_| RemoteError::Stream("a line is not JSON"))?;
    match value["type"].as_str() {
        Some("output") => {
            let data = value["data"]
                .as_str()
                .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
                .ok_or(RemoteError::Stream("an output line has no valid data"))?;
            Ok(Some(Event::Output(data)))
        }
        Some("exit") => {
            let reason = value["reason"]
                .as_str()
                .ok_or(RemoteError::Stream("an exit line has no reason"))?;
            Ok(Some(Event::Exit(reason.to_owned())))
        }
        _ => Ok(None),
    }
}

/// An exit reason that is safe to print: printable ASCII only, bounded, the rest replaced.
#[must_use]
pub fn safe_reason(reason: &str) -> String {
    reason
        .chars()
        .take(MAX_REASON)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

/// Whether an exit reason means the output is incomplete or the stream failed: `fault:*`, or a job that ended while
/// output was still arriving (`job_terminal_truncated:*`).
#[must_use]
pub fn is_fault(reason: &str) -> bool {
    reason.starts_with("fault:") || reason.starts_with("job_terminal_truncated:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_output_line_is_decoded_and_an_unknown_type_is_skipped() -> Result<(), RemoteError> {
        assert_eq!(
            parse_line(br#"{"type":"output","data":"aGVsbG8K"}"#)?,
            Some(Event::Output(b"hello\n".to_vec()))
        );
        assert_eq!(
            parse_line(br#"{"type":"exit","reason":"closed"}"#)?,
            Some(Event::Exit("closed".to_owned()))
        );
        assert_eq!(parse_line(br#"{"type":"heartbeat"}"#)?, None);
        assert_eq!(parse_line(b"")?, None);
        assert_eq!(parse_line(b"\r")?, None);
        Ok(())
    }

    #[test]
    fn a_malformed_line_is_an_error() {
        for line in [
            &b"not json"[..],
            br#"{"type":"output"}"#,
            br#"{"type":"output","data":"!!"}"#,
            br#"{"type":"output","data":7}"#,
            br#"{"type":"exit"}"#,
        ] {
            assert!(parse_line(line).is_err(), "{}", String::from_utf8_lossy(line));
        }
    }

    #[test]
    fn a_reason_is_printable_ascii_and_bounded() {
        assert_eq!(safe_reason("fault:data plane error"), "fault:data plane error");
        assert_eq!(safe_reason("a\u{1b}[31mb\u{7}é"), "a?[31mb??");
        assert_eq!(safe_reason(&"x".repeat(500)).len(), MAX_REASON);
    }

    #[test]
    fn only_a_fault_or_a_truncated_end_is_a_fault() {
        assert!(is_fault("fault:status unavailable"));
        assert!(is_fault("job_terminal_truncated:JOB_STATUS_FAILED"));
        assert!(!is_fault("closed"));
        assert!(!is_fault("job_terminal:JOB_STATUS_SUCCEEDED"));
    }
}
