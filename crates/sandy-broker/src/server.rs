//! Request routing and the job handlers.

use std::{path::PathBuf, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE},
};
use sandy_control_proto::{
    CancelRequest, EgressPolicy, EgressRule, Input, IsolationClass as WireClass, JobStatus, ListRequest, Output,
    SecretRef, StatusRequest, SubmitRequest, client, control_request, control_response,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixStream;

use crate::{
    Client, IsolationClass, attach, auth::resolve, body::Body, environments, output, output::Outputs, owners::Owners,
    paths::root_for,
};

const MAX_BODY: usize = 1024 * 1024;
/// Matches `sandy_api::egress::MAX_EGRESS_RULES` so oversized policies return `400 invalid_request` rather than `503`.
const MAX_EGRESS_RULES: usize = 256;
/// Matches `sandy_api::egress::MAX_EGRESS_HOST_LEN` (measured after stripping one trailing dot).
const MAX_EGRESS_HOST_LEN: usize = 253;

/// How a connection was authenticated, which decides how a request's client is found (decision 10).
#[derive(Clone, Copy)]
pub(crate) enum Peer {
    /// Plaintext on loopback: the client is the one whose token the request's `Authorization: Bearer` carries.
    Bearer,
    /// Mutual TLS: the client is the one the verified certificate's fingerprint is pinned to. The `Authorization`
    /// header is never read.
    Cert(sandy_conn::Fingerprint),
    /// Mutual TLS with a certificate from the client CA (decision 11): the client whose `uri` equals the leaf's one
    /// operator URI SAN, found once at the handshake, while `not_after` (the leaf's, unix seconds) has not passed.
    Operator {
        /// The index of the client in the clients list.
        client: usize,
        /// The leaf's `notAfter`.
        not_after: u64,
    },
    /// Mutual TLS with a certificate that maps to no client (a pinned leaf that carries an operator URI, decision 11):
    /// every request is `unauthenticated`.
    Refused,
}

pub(crate) struct State {
    pub(crate) control_socket: PathBuf,
    /// Every client's pinned certificates. Empty in bearer mode.
    pub(crate) pins: crate::auth::Pins,
    /// Operator records by URI (decision 11). Empty without a client CA.
    pub(crate) operators: Arc<crate::auth::Operators>,
    /// Whether a client CA is configured (decision 11).
    pub(crate) client_ca: bool,
    pub(crate) rpc_deadline: std::time::Duration,
    pub(crate) clients: Vec<Client>,
    pub(crate) owners: Owners,
    pub(crate) tickets: attach::Tickets,
    /// Each accepted job's collected output.
    pub(crate) outputs: Arc<Outputs>,
    /// How long one write to a stalled attach client may block.
    pub(crate) send_timeout: std::time::Duration,
    /// Wait between a collector's attach tries. At least 10 s in production: sandyd mints a
    /// collector cap deterministically per second, so two caps for one job minted in the same
    /// second share a membership, and a retry must not share one with a half-successful try.
    pub(crate) join_backoff: std::time::Duration,
    /// Serializes one client's environment creates, so a quota check and its create are one step.
    pub(crate) env_create: std::collections::HashMap<String, tokio::sync::Mutex<()>>,
}

/// A typed API error (the contract's `Error` schema).
pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
}

const UNAUTHENTICATED: ApiError = ApiError {
    status: StatusCode::UNAUTHORIZED,
    code: "unauthenticated",
    message: "missing, unknown or expired credential",
};
pub(crate) const NOT_FOUND: ApiError = ApiError {
    status: StatusCode::NOT_FOUND,
    code: "not_found",
    message: "no such resource",
};
pub(crate) const FORBIDDEN: ApiError = ApiError {
    status: StatusCode::FORBIDDEN,
    code: "forbidden",
    message: "the request exceeds what this client may do",
};
pub(crate) const INVALID: ApiError = ApiError {
    status: StatusCode::BAD_REQUEST,
    code: "invalid_request",
    message: "the request body is not valid",
};
const UNSUPPORTED: ApiError = ApiError {
    status: StatusCode::NOT_IMPLEMENTED,
    code: "unsupported",
    message: "not supported by this broker yet",
};
pub(crate) const UNAVAILABLE: ApiError = ApiError {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "unavailable",
    message: "sandyd refused or could not be reached",
};

fn respond(status: StatusCode, body: &Value) -> Response<Body> {
    let mut response = Response::new(Body::Full(Full::new(Bytes::from(body.to_string()))));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

pub(crate) fn error(e: &ApiError) -> Response<Body> {
    respond(e.status, &json!({"code": e.code, "message": e.message}))
}

pub(crate) fn busy() -> Response<Body> {
    error(&ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "unavailable",
        message: "too many requests in flight",
    })
}

pub(crate) fn internal_error() -> Response<Body> {
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"code": "unavailable", "message": "internal error"}),
    )
}

pub(crate) async fn handle(state: Arc<State>, req: Request<Incoming>, peer: Peer) -> Response<Body> {
    let authorization = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    let Some(client) = resolve(
        &state.clients,
        &state.pins,
        peer,
        authorization,
        crate::auth::now_unix(),
    ) else {
        return error(&UNAUTHENTICATED);
    };
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let result = match (&method, segments.as_slice()) {
        (&Method::POST, ["v1", "jobs"]) => submit(&state, client, req).await,
        (&Method::GET, ["v1", "jobs"]) => list(&state, client).await,
        (&Method::GET, ["v1", "jobs", id]) => get(&state, client, id).await,
        (&Method::GET, ["v1", "jobs", id, "output"]) => output::get(&state, client, id, req.uri().query()),
        (&Method::POST, ["v1", "jobs", id, "cancel"]) => cancel(&state, client, id).await,
        (&Method::POST, ["v1", "environments"]) => environments::spawn(&state, client, req).await,
        (&Method::GET, ["v1", "environments"]) => environments::list(&state, client, req.uri().query()).await,
        (&Method::GET, ["v1", "environments", id]) => environments::get(&state, client, id).await,
        (&Method::DELETE, ["v1", "environments", id]) => environments::act(&state, client, id, "delete").await,
        (&Method::POST, ["v1", "environments", id, action @ ("cancel" | "stop" | "resume")]) => {
            environments::act(&state, client, id, action).await
        }
        (&Method::POST, ["v1", "jobs", id, "attach"]) => attach::issue(&state, client, id).await,
        (&Method::GET, ["v1", "jobs", id, "stream", ticket]) => {
            return attach::stream(Arc::clone(&state), client, id, ticket, peer).await;
        }
        (&Method::POST, ["v1", "tasks", "end"]) => environments::end_task(&state, client, req).await,
        (&Method::POST, ["v1", "environments", _, "link"]) => Err(UNSUPPORTED),
        _ => Err(NOT_FOUND),
    };
    let output_route = matches!(segments.as_slice(), ["v1", "jobs", _, "output"]);
    match result {
        Ok((status, body)) => {
            let mut response = respond(status, &body);
            if output_route {
                // Job output must not sit in a shared or persistent cache.
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, hyper::header::HeaderValue::from_static("no-store"));
            }
            response
        }
        Err(e) => error(&e),
    }
}

pub(crate) type Reply = Result<(StatusCode, Value), ApiError>;

/// The request body, at most [`MAX_BODY`] bytes.
pub(crate) async fn read_body(req: Request<Incoming>) -> Result<Bytes, ApiError> {
    Ok(Limited::new(req.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|_| INVALID)?
        .to_bytes())
}

/// One control-RPC call over a fresh UDS connection. Any transport fault or
/// `ControlError` becomes `unavailable`: sandyd's own message is not relayed.
pub(crate) async fn rpc(state: &State, op: control_request::Op) -> Result<control_response::Result, ApiError> {
    tokio::time::timeout(state.rpc_deadline, rpc_inner(state, op))
        .await
        .unwrap_or_else(|_| {
            tracing::warn!("control call timed out");
            Err(UNAVAILABLE)
        })
}

async fn rpc_inner(state: &State, op: control_request::Op) -> Result<control_response::Result, ApiError> {
    let mut stream = UnixStream::connect(&state.control_socket).await.map_err(|e| {
        tracing::warn!(error = %e, "cannot reach sandyd");
        UNAVAILABLE
    })?;
    let response = client::call(&mut stream, 1, op).await.map_err(|e| {
        tracing::warn!(error = %e, "control call failed");
        UNAVAILABLE
    })?;
    match response.result {
        Some(control_response::Result::Error(e)) => {
            tracing::warn!(message = %e.message, "sandyd refused a control request");
            Err(UNAVAILABLE)
        }
        Some(result) => Ok(result),
        None => Err(UNAVAILABLE),
    }
}

fn state_name(status: i32) -> &'static str {
    match JobStatus::try_from(status) {
        Ok(JobStatus::Pending) => "pending",
        Ok(JobStatus::Running) => "running",
        Ok(JobStatus::Succeeded) => "succeeded",
        Ok(JobStatus::Failed) => "failed",
        Ok(JobStatus::Cancelled) => "cancelled",
        _ => "failed",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitJob {
    manifest: String,
    manifest_encoding: String,
    required_isolation_class: IsolationClass,
    #[serde(default)]
    inputs: Vec<InputBody>,
    #[serde(default)]
    outputs: Vec<OutputBody>,
    #[serde(default)]
    secrets: Vec<SecretBody>,
    #[serde(default)]
    acp: bool,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    egress: Option<Vec<EgressRuleBody>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressRuleBody {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputBody {
    host: String,
    name: String,
    guest_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputBody {
    name: Option<String>,
    dest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretBody {
    name: String,
    host_path: String,
}

async fn submit(state: &Arc<State>, client: &Client, req: Request<Incoming>) -> Reply {
    let bytes = Limited::new(req.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|_| INVALID)?
        .to_bytes();
    let body: SubmitJob = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    let manifest = STANDARD.decode(&body.manifest).map_err(|_| INVALID)?;
    if body.required_isolation_class > client.max_isolation_class {
        return Err(FORBIDDEN);
    }
    if let Some(ref profile) = body.profile
        && !client.profiles.contains(profile)
    {
        return Err(FORBIDDEN);
    }
    let egress = match body.egress {
        Some(rules) => {
            if rules.len() > MAX_EGRESS_RULES {
                return Err(INVALID);
            }
            let mut proto_rules = Vec::with_capacity(rules.len());
            for rule in rules {
                let host_len = rule.host.strip_suffix('.').unwrap_or(&rule.host).len();
                if host_len == 0
                    || host_len > MAX_EGRESS_HOST_LEN
                    || rule
                        .host
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    || rule.port == 0
                {
                    return Err(INVALID);
                }
                proto_rules.push(EgressRule {
                    host: rule.host,
                    port: u32::from(rule.port),
                });
            }
            Some(EgressPolicy { rules: proto_rules })
        }
        None => None,
    };
    // Every path must lie beneath one of the client's roots. The configured, canonical root goes to sandyd with the
    // path rewritten onto it (#618), never the client's own spelling: sandyd follows the root and then opens the path
    // beneath it without following a link, so neither a parent directory swapped after this check nor an alias the
    // client retargets can redirect the open.
    let root_of = |path: &str| {
        root_for(path, &client.roots)
            // The wire carries text. Startup refuses a root that is not UTF-8, so this never fails for a canonical
            // root; a lossy conversion would name a different directory than the one authorised.
            .and_then(|rooted| Some((rooted.root.to_str()?.to_owned(), rooted.path.to_str()?.to_owned())))
            .ok_or(FORBIDDEN)
    };
    let class = match body.required_isolation_class {
        IsolationClass::Trusted => WireClass::Trusted,
        IsolationClass::Untrusted => WireClass::Untrusted,
    };
    let submit = SubmitRequest {
        // The authenticated client, from its bearer token: the body has no such field, so a client cannot name another
        // one (#888). `sandyd` honours it on the broker socket and writes `broker:<id>` into the receipt.
        client_id: Some(client.id.clone()),
        digests: false,
        manifest,
        manifest_encoding: body.manifest_encoding,
        submitter_caps: Vec::new(),
        required_isolation_class: class.into(),
        inputs: body
            .inputs
            .into_iter()
            .map(|i| {
                let (root, host) = root_of(&i.host)?;
                Ok(Input {
                    root: Some(root),
                    host,
                    name: i.name,
                    guest_path: i.guest_path,
                })
            })
            .collect::<Result<_, ApiError>>()?,
        outputs: body
            .outputs
            .into_iter()
            .map(|o| {
                let (root, dest) = root_of(&o.dest)?;
                Ok(Output {
                    root: Some(root),
                    name: o.name,
                    dest,
                })
            })
            .collect::<Result<_, ApiError>>()?,
        secrets: body
            .secrets
            .into_iter()
            .map(|s| {
                let (root, host_path) = root_of(&s.host_path)?;
                Ok(SecretRef {
                    root: Some(root),
                    name: s.name,
                    host_path,
                })
            })
            .collect::<Result<_, ApiError>>()?,
        credential: None,
        cred_capabilities: Vec::new(),
        egress,
        acp: body.acp,
        profile: body.profile,
        // Not on the HTTP API yet (#1014): a broker client's job takes its profile's LLM targets as they are.
        llm_targets: Vec::new(),
    };
    let control_response::Result::Submit(done) = rpc(state, control_request::Op::Submit(submit)).await? else {
        return Err(UNAVAILABLE);
    };
    if let Err(e) = state.owners.insert(&done.job_id, &client.id, &done.attach_token) {
        // Without the token the job could never be cancelled through this API,
        // so cancel it now and report the fault.
        tracing::error!(error = %e, job_id = %done.job_id, "cannot record job owner; cancelling the job");
        let cancel = CancelRequest {
            job_id: done.job_id.clone(),
            attach_token: Some(done.attach_token.clone()),
        };
        match rpc(state, control_request::Op::Cancel(cancel)).await {
            Ok(control_response::Result::Cancel(_)) => {
                tracing::info!(job_id = %done.job_id, "cancelled the job that has no recorded owner");
            }
            other => tracing::error!(
                job_id = %done.job_id,
                cancelled = other.is_ok(),
                "the job has no recorded owner and was NOT cancelled; it runs until its deadline"
            ),
        }
        return Err(UNAVAILABLE);
    }
    state.outputs.register(&done.job_id, &client.id);
    state.outputs.track(tokio::spawn(output::collect(
        Arc::clone(state),
        done.job_id.clone(),
        done.attach_token.clone(),
        client.id.clone(),
    )));
    Ok((StatusCode::ACCEPTED, json!({"job_id": done.job_id, "state": "pending"})))
}

async fn list(state: &State, client: &Client) -> Reply {
    let control_response::Result::List(all) = rpc(state, control_request::Op::List(ListRequest {})).await? else {
        return Err(UNAVAILABLE);
    };
    let jobs: Vec<Value> = all
        .jobs
        .into_iter()
        .filter(|j| state.owners.owns(&j.job_id, &client.id))
        .map(|j| json!({"job_id": j.job_id, "state": state_name(j.status)}))
        .collect();
    Ok((StatusCode::OK, json!({"jobs": jobs})))
}

pub(crate) async fn status_of(state: &State, id: &str) -> Result<Value, ApiError> {
    let op = control_request::Op::Status(StatusRequest { job_id: id.to_owned() });
    let control_response::Result::Status(s) = rpc(state, op).await? else {
        return Err(UNAVAILABLE);
    };
    let mut body = json!({"job_id": s.job_id, "state": state_name(s.status)});
    if let Some(code) = s.exit_code {
        body["exit_code"] = json!(code);
    }
    if !s.console_tail.is_empty() {
        body["console_tail"] = json!(s.console_tail);
    }
    Ok(body)
}

async fn get(state: &State, client: &Client, id: &str) -> Reply {
    if !state.owners.owns(id, &client.id) {
        return Err(NOT_FOUND);
    }
    Ok((StatusCode::OK, status_of(state, id).await?))
}

async fn cancel(state: &State, client: &Client, id: &str) -> Reply {
    let token = state.owners.token_for(id, &client.id).ok_or(NOT_FOUND)?;
    let op = control_request::Op::Cancel(CancelRequest {
        job_id: id.to_owned(),
        attach_token: Some(token),
    });
    rpc(state, op).await?;
    // sandyd applied the cancel. Report that, whatever the status read says.
    Ok((StatusCode::OK, json!({"job_id": id, "state": "cancelled"})))
}
