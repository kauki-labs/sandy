//! The HTTP client over the mutual-TLS stream: one connection per request, JSON in and out.
//!
//! Every broker route is a [`RemoteClient::request`] away. The job routes the CLI has a command for are wrapped here
//! ([`RemoteClient::submit_job`], [`RemoteClient::job_status`], [`RemoteClient::list_jobs`],
//! [`RemoteClient::cancel_job`], [`RemoteClient::attach_job`] and [`RemoteClient::open_stream`]).

use std::time::Duration;

use base64::Engine as _;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    Method, Request, Response,
    body::{Bytes, Incoming},
    header,
};
use hyper_util::rt::TokioIo;
use sandy::ProcessExit;
use sandy_conn::TlsIdentity;
use sandy_control_proto::{IsolationClass, SubmitRequest};
use serde_json::{Value, json};

use super::{RemoteConfig, identity, stream::Lines};

/// The longest response body read: a job record is small.
const MAX_RESPONSE: usize = 1024 * 1024;
/// A request, handshake included, gets this long.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A broker response that carried a status line and a JSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body, or `Null` when empty. Text that is not JSON is `Value::String`.
    pub body: Value,
}

/// Why a remote call failed. Display text never holds certificate or key bytes.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    /// The identity could not be loaded.
    #[error(transparent)]
    Identity(#[from] identity::IdentityError),
    /// The broker address did not resolve or nothing answered there.
    #[error("cannot reach the broker at {0}")]
    Unreachable(String),
    /// The TLS handshake failed, for example a fingerprint that does not match the pin.
    #[error("TLS to the broker failed: {0}")]
    Tls(String),
    /// The HTTP exchange failed after the handshake.
    #[error("the broker exchange failed: {0}")]
    Http(&'static str),
    /// The request took too long.
    #[error("the broker did not answer within {0:?}")]
    TimedOut(Duration),
    /// The broker refused the request.
    #[error(
        "the broker answered {status}{}{}",
        .code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default(),
        refusal_note(*.status)
    )]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The broker's machine-readable `code`, when it sent one.
        code: Option<String>,
    },
    /// The broker's answer is not the documented shape.
    #[error("the broker's answer is not the expected shape")]
    Shape,
    /// The request asks for something the broker API has no field for.
    #[error("{0} is not available over a remote broker")]
    Unsupported(&'static str),
    /// A job id that is not a plain token.
    #[error("not a job id")]
    BadJobId,
    /// The job's output stream broke the documented framing. The text is fixed, never the broker's.
    #[error("the job stream failed: {0}")]
    Stream(&'static str),
}

/// What a refusal usually means, so the message helps without the broker's own free text (which is not shown). The
/// broker answers `403 forbidden` alike for a profile the client may not use, an isolation class above its limit and
/// a host path outside its roots, so the note names all three.
fn refusal_note(status: u16) -> &'static str {
    match status {
        401 => ": the client certificate was not accepted or has expired",
        403 => {
            ": this client may not do that; check the profile, the isolation class, and that every host path lies \
             under one of the client's broker-side roots"
        }
        404 => ": no such job for this client (it may belong to another client, or the broker may have restarted)",
        _ => "",
    }
}

/// A client bound to one broker and one identity.
pub struct RemoteClient {
    config: RemoteConfig,
    identity: TlsIdentity,
}

impl RemoteClient {
    /// Load the identity (this runs the identity command, if that is the source).
    ///
    /// # Errors
    /// [`RemoteError::Identity`].
    pub async fn open(config: &RemoteConfig, limits: identity::Limits) -> Result<Self, RemoteError> {
        let identity = identity::load(&config.identity, limits, time::OffsetDateTime::now_utc()).await?;
        Ok(Self {
            config: config.clone(),
            identity,
        })
    }

    /// One request on a fresh connection.
    ///
    /// # Errors
    /// [`RemoteError`] for a failure to connect, handshake (including a wrong pin), exchange or time out. An HTTP
    /// error status is a [`Reply`], not an error.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Reply, RemoteError> {
        tokio::time::timeout(REQUEST_TIMEOUT, self.exchange(method, path, body))
            .await
            .map_err(|_| RemoteError::TimedOut(REQUEST_TIMEOUT))?
    }

    async fn exchange(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Reply, RemoteError> {
        let response = self.send(method, path, body).await?;
        let status = response.status().as_u16();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| RemoteError::Http("response body"))?
            .to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Ok(Reply { status, body })
    }

    /// Connect, handshake and send one request; the response head is back, its body is not read yet.
    async fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Response<Incoming>, RemoteError> {
        let url = &self.config.url;
        let target = url.authority();
        let mut last = None;
        let addrs = tokio::net::lookup_host((url.host.as_str(), url.port))
            .await
            .map_err(|_| RemoteError::Unreachable(target.clone()))?;
        let mut conn = None;
        for addr in addrs {
            match sandy_conn::connect_tls(addr, &self.identity, self.config.fingerprint, None).await {
                Ok(c) => {
                    conn = Some(c);
                    break;
                }
                Err(e) => {
                    // A pin mismatch on one address must not be masked by a refused connection on the next.
                    if !matches!(last, Some(sandy_conn::ConnError::Tls(_))) {
                        last = Some(e);
                    }
                }
            }
        }
        let conn = match (conn, last) {
            (Some(c), _) => c,
            (None, Some(sandy_conn::ConnError::Tls(msg))) => return Err(RemoteError::Tls(msg)),
            (None, _) => return Err(RemoteError::Unreachable(target)),
        };

        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(conn))
            .await
            .map_err(|_| RemoteError::Http("handshake"))?;
        tokio::spawn(connection);
        let payload = body.map(Value::to_string).unwrap_or_default();
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, target)
            .header(header::CONNECTION, "close");
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(Full::new(Bytes::from(payload)))
            .map_err(|_| RemoteError::Http("request"))?;
        sender
            .send_request(request)
            .await
            .map_err(|_| RemoteError::Http("send"))
    }

    /// `POST /v1/jobs`. Returns the new job's id.
    ///
    /// # Errors
    /// [`RemoteError::Refused`] for any status but `202`, [`RemoteError::Shape`] if the answer has no job id.
    pub async fn submit_job(&self, body: &Value) -> Result<String, RemoteError> {
        let reply = self.request(Method::POST, "/v1/jobs", Some(body)).await?;
        let reply = refuse_unless(reply, &[202])?;
        // The id is printed to a terminal: an answer that is not a plain token is refused, not echoed.
        reply.body["job_id"]
            .as_str()
            .filter(|id| is_token(id))
            .map(str::to_owned)
            .ok_or(RemoteError::Shape)
    }

    /// `GET /v1/jobs/{id}`: the job record (`job_id`, `state`, and when present `exit_code` and `console_tail`).
    ///
    /// # Errors
    /// [`RemoteError::BadJobId`] for an id that is not a plain token, [`RemoteError::Refused`] for any status but
    /// `200`.
    pub async fn job_status(&self, job_id: &str) -> Result<Value, RemoteError> {
        if !is_token(job_id) {
            return Err(RemoteError::BadJobId);
        }
        let reply = self.request(Method::GET, &format!("/v1/jobs/{job_id}"), None).await?;
        Ok(refuse_unless(reply, &[200])?.body)
    }

    /// `GET /v1/jobs`: the caller's own jobs, as `{"jobs": [...]}`.
    ///
    /// # Errors
    /// [`RemoteError::Refused`] for any status but `200`.
    pub async fn list_jobs(&self) -> Result<Value, RemoteError> {
        let reply = self.request(Method::GET, "/v1/jobs", None).await?;
        Ok(refuse_unless(reply, &[200])?.body)
    }

    /// `POST /v1/jobs/{id}/cancel`. The broker holds the attach token, so none is sent.
    ///
    /// # Errors
    /// [`RemoteError::BadJobId`] for an id that is not a plain token, [`RemoteError::Refused`] for any status but
    /// `200`.
    pub async fn cancel_job(&self, job_id: &str) -> Result<(), RemoteError> {
        if !is_token(job_id) {
            return Err(RemoteError::BadJobId);
        }
        let reply = self
            .request(Method::POST, &format!("/v1/jobs/{job_id}/cancel"), None)
            .await?;
        refuse_unless(reply, &[200]).map(drop)
    }

    /// `POST /v1/jobs/{id}/attach`: the single-use path of the job's output stream.
    ///
    /// The path is checked to be exactly `/v1/jobs/{id}/stream/{ticket}` for this job and a plain-token ticket, so
    /// a hostile answer cannot make the client request another route, host or query.
    ///
    /// # Errors
    /// [`RemoteError::BadJobId`], [`RemoteError::Refused`] for any status but `200`, [`RemoteError::Shape`] for a
    /// stream location that is not the expected path.
    pub async fn attach_job(&self, job_id: &str) -> Result<String, RemoteError> {
        if !is_token(job_id) {
            return Err(RemoteError::BadJobId);
        }
        let reply = self
            .request(Method::POST, &format!("/v1/jobs/{job_id}/attach"), None)
            .await?;
        let reply = refuse_unless(reply, &[200])?;
        let prefix = format!("/v1/jobs/{job_id}/stream/");
        reply.body["stream_url"]
            .as_str()
            .filter(|url| url.strip_prefix(&prefix).is_some_and(is_token))
            .map(str::to_owned)
            .ok_or(RemoteError::Shape)
    }

    /// `GET` a stream path from [`RemoteClient::attach_job`]: the response head is awaited under the request timeout,
    /// the body is then read line by line for as long as the broker keeps it open.
    ///
    /// # Errors
    /// [`RemoteError`] for a failure before the body starts; [`RemoteError::Refused`] for any status but `200`.
    pub async fn open_stream(&self, path: &str) -> Result<Lines, RemoteError> {
        let response = tokio::time::timeout(REQUEST_TIMEOUT, self.send(Method::GET, path, None))
            .await
            .map_err(|_| RemoteError::TimedOut(REQUEST_TIMEOUT))??;
        let status = response.status().as_u16();
        if status != 200 {
            let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let body = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            return Err(refusal(&Reply { status, body }));
        }
        Ok(Lines::new(response.into_body()))
    }
}

/// A job id or error code as the broker issues them: short, ASCII letters, digits, `-`, `_` and `.`.
pub(super) fn is_token(s: &str) -> bool {
    // An alphanumeric first byte keeps `.` and `..` out of the path.
    s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn refuse_unless(reply: Reply, ok: &[u16]) -> Result<Reply, RemoteError> {
    if ok.contains(&reply.status) {
        return Ok(reply);
    }
    Err(refusal(&reply))
}

/// The refusal a non-success reply is. The broker's free text is not kept; only a plain-token `code` is.
fn refusal(reply: &Reply) -> RemoteError {
    RemoteError::Refused {
        status: reply.status,
        code: reply.body["code"].as_str().filter(|c| is_token(c)).map(str::to_owned),
    }
}

/// The broker's `POST /v1/jobs` body for the fields of a control-protocol submit. Fields the broker has no field for
/// are refused rather than dropped.
///
/// # Errors
/// [`RemoteError::Unsupported`] naming the flag, or [`RemoteError::Shape`] for an isolation class or port out of range.
pub fn job_body(request: &SubmitRequest) -> Result<Value, RemoteError> {
    if request.credential.is_some() || !request.cred_capabilities.is_empty() {
        return Err(RemoteError::Unsupported("--credential"));
    }
    if request.digests {
        return Err(RemoteError::Unsupported("--digests"));
    }
    if !request.submitter_caps.is_empty() {
        return Err(RemoteError::Unsupported("--cap-file"));
    }
    let class = match IsolationClass::try_from(request.required_isolation_class) {
        Ok(IsolationClass::Trusted) => "trusted",
        Ok(IsolationClass::Untrusted) => "untrusted",
        _ => return Err(RemoteError::Shape),
    };
    let mut body = json!({
        "manifest": base64::engine::general_purpose::STANDARD.encode(&request.manifest),
        "manifest_encoding": request.manifest_encoding,
        "required_isolation_class": class,
        "inputs": request.inputs.iter().map(|i| json!({"host": i.host, "name": i.name, "guest_path": i.guest_path})).collect::<Vec<_>>(),
        "outputs": request.outputs.iter().map(|o| json!({"name": o.name, "dest": o.dest})).collect::<Vec<_>>(),
        "secrets": request.secrets.iter().map(|s| json!({"name": s.name, "host_path": s.host_path})).collect::<Vec<_>>(),
        "acp": request.acp,
    });
    if let Some(profile) = &request.profile {
        body["profile"] = json!(profile);
    }
    if let Some(egress) = &request.egress {
        let rules: Result<Vec<Value>, RemoteError> = egress
            .rules
            .iter()
            .map(|r| Ok(json!({"host": r.host, "port": u16::try_from(r.port).map_err(|_| RemoteError::Shape)?})))
            .collect();
        body["egress"] = json!(rules?);
    }
    Ok(body)
}

/// The process exit band of a failed remote call.
///
/// INV-11: band 3 is the only retryable band. A 4xx refusal repeats unchanged (bad request, authentication, a
/// forbidden profile), so it is band 2; 408 and 429 ask for a retry, and 5xx and transport failures are band 3.
pub(super) fn exit_band(e: &RemoteError) -> ProcessExit {
    match e {
        RemoteError::Refused { status: 400..=499, .. }
            if !matches!(e, RemoteError::Refused { status: 408 | 429, .. }) =>
        {
            ProcessExit::InvalidPlan
        }
        // A bad id or an unsupported flag is the caller's input and repeats unchanged.
        RemoteError::BadJobId | RemoteError::Unsupported(_) => ProcessExit::InvalidPlan,
        _ => ProcessExit::InfraFault,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(status: u16) -> RemoteError {
        RemoteError::Refused { status, code: None }
    }

    /// INV-11: band 3 is the only retryable band, so a refusal that repeating cannot change is not band 3.
    #[test]
    fn a_permanent_refusal_is_not_retryable() {
        for status in [400, 401, 403, 404, 409, 422] {
            assert_eq!(exit_band(&refused(status)), ProcessExit::InvalidPlan, "{status}");
        }
    }

    #[test]
    fn a_transient_failure_is_an_infra_fault() {
        for status in [408, 429, 500, 502, 503] {
            assert_eq!(exit_band(&refused(status)), ProcessExit::InfraFault, "{status}");
        }
        assert_eq!(
            exit_band(&RemoteError::Unreachable("h:1".to_owned())),
            ProcessExit::InfraFault
        );
        assert_eq!(exit_band(&RemoteError::Http("eof")), ProcessExit::InfraFault);
    }
}
