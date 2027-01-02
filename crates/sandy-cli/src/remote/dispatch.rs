//! Run one control operation over the broker and print its result like the local path does.
//!
//! Each job verb maps onto one broker route (see the README's route table). Exit bands match the local path
//! (INV-11): a refusal the caller can only fix is `2`, a broker or transport fault is `3`, and a waited job exits by
//! its state. An interrupt (SIGINT, SIGTERM) is handled per verb: before a job exists it ends the command, during
//! `submit --wait` it cancels the job, during `wait` it stops the wait, during `attach` it drops the stream. A second
//! signal while the submit or cancel request is in flight exits at once (`130`/`143`) instead of waiting it out.

use std::{future::Future, time::Duration};

use sandy::ProcessExit;
use sandy_control_proto::{SubmitRequest, control_request};
use tokio::{
    io::AsyncWriteExt as _,
    signal::unix::{Signal, SignalKind, signal},
};

use super::{
    RemoteConfig,
    client::{RemoteClient, RemoteError, exit_band, is_token, job_body},
    identity, jobs,
    stream::{self, Event},
};
use crate::{
    output::{
        AttachEvent, CancelledJob, JobStatusReport, JobSummaries, OutputFormat, SubmittedJob, emit, emit_stream_to,
    },
    wait::{CANCEL_SETTLE, WAIT_POLL, is_terminal, report_and_band, wait_until_terminal},
};

/// SIGINT and SIGTERM, installed before any request so a signal that lands early is held, not fatal.
struct Signals {
    int: Signal,
    term: Signal,
    /// A signal taken while a call that must finish was running; [`Signals::next`] hands it out first.
    held: Option<i32>,
    /// How many signals have arrived.
    count: usize,
}

impl Signals {
    fn install() -> std::io::Result<Self> {
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            held: None,
            count: 0,
        })
    }

    /// The process exit code of the next signal: `130` for SIGINT, `143` for SIGTERM.
    async fn next(&mut self) -> i32 {
        match self.held.take() {
            Some(code) => code,
            None => self.recv().await,
        }
    }

    async fn recv(&mut self) -> i32 {
        let code = tokio::select! {
            _ = self.int.recv() => 130,
            _ = self.term.recv() => 143,
        };
        self.count += 1;
        code
    }
}

/// Await `work`, which must finish because a job may depend on it. The first signal is held for [`Signals::next`]; a
/// second one (or any signal after an earlier one was taken) ends the command at once with `note` and its code, so a
/// stalled request cannot pin the process for the request timeout.
async fn held<T>(work: impl Future<Output = T>, signals: &mut Signals, note: &str) -> Result<T, i32> {
    let mut work = std::pin::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return Ok(done),
            code = signals.recv() => {
                if signals.count < 2 {
                    signals.held = Some(code);
                } else {
                    let again = if code == 130 { "interrupted again" } else { "terminated again" };
                    eprintln!("sandy: {again}; {note}");
                    return Err(code);
                }
            }
        }
    }
}

fn fail(e: &RemoteError) -> i32 {
    eprintln!("sandy: {e}");
    exit_band(e).code()
}

/// Await `work`, but give up with the signal's exit code if one arrives first. An `Err` carries the exit code to use.
async fn guarded<T>(work: impl Future<Output = Result<T, RemoteError>>, signals: &mut Signals) -> Result<T, i32> {
    tokio::select! {
        done = work => done.map_err(|e| fail(&e)),
        code = signals.next() => {
            eprintln!("sandy: {}", if code == 130 { "interrupted" } else { "terminated" });
            Err(code)
        }
    }
}

/// A refused command: nothing is sent.
fn refuse(message: &str) -> i32 {
    eprintln!("sandy: {message}");
    ProcessExit::InvalidPlan.code()
}

fn printed(result: Result<(), i32>) -> i32 {
    result.map_or_else(|code| code, |()| ProcessExit::Succeeded.code())
}

async fn open(config: &RemoteConfig) -> Result<RemoteClient, RemoteError> {
    RemoteClient::open(config, identity::Limits::default()).await
}

/// `wait` is the bound of a waiting verb (`daemon wait`, `daemon submit --wait`, `run`), `None` for the others.
/// Returns the process exit code.
pub async fn dispatch(
    config: &RemoteConfig,
    op: control_request::Op,
    output: OutputFormat,
    wait: Option<Duration>,
) -> i32 {
    let mut signals = match Signals::install() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sandy: could not install the interrupt handlers: {e}");
            return ProcessExit::InfraFault.code();
        }
    };
    let signals = &mut signals;
    match op {
        control_request::Op::Submit(request) => submit(config, &request, output, wait, signals).await,
        control_request::Op::Status(r) => status(config, &r.job_id, output, wait, signals).await,
        control_request::Op::Cancel(r) => cancel(config, &r.job_id, output, signals).await,
        control_request::Op::Attach(r) => attach(config, &r.job_id, output, signals).await,
        control_request::Op::List(_) => list(config, output, signals).await,
        control_request::Op::Prune(_) => {
            refuse("gc and daemon prune have no broker route: the broker cannot delete job records")
        }
        _ => refuse("this command is not available over --broker"),
    }
}

async fn submit(
    config: &RemoteConfig,
    request: &SubmitRequest,
    output: OutputFormat,
    wait: Option<Duration>,
    signals: &mut Signals,
) -> i32 {
    let body = match job_body(request) {
        Ok(body) => body,
        Err(e @ (RemoteError::Unsupported(_) | RemoteError::Shape)) => return refuse(&e.to_string()),
        Err(e) => return fail(&e),
    };
    let client = match guarded(open(config), signals).await {
        Ok(client) => client,
        Err(code) => return code,
    };
    let Some(bound) = wait else {
        return match guarded(client.submit_job(&body), signals).await {
            Ok(job_id) => printed(emit(
                &SubmittedJob {
                    job_id,
                    acp_socket: None,
                },
                output,
            )),
            Err(code) => code,
        };
    };
    // A job the broker accepts must not be orphaned by an interrupt: the request is bounded by its own timeout, a
    // signal that lands meanwhile is held, and the wait below sees it and cancels the new job.
    let note = "the job may already exist on the broker; its job id is not known until the reply";
    match held(client.submit_job(&body), signals, note).await {
        Ok(Ok(job_id)) => follow(&client, &job_id, bound, true, output, signals).await,
        Ok(Err(e)) => fail(&e),
        Err(code) => code,
    }
}

async fn fetch_status(client: &RemoteClient, job_id: &str) -> Result<sandy_control_proto::StatusResponse, RemoteError> {
    let status = jobs::status_response(&client.job_status(job_id).await?)?;
    // A reply about another job is a broker fault, not this job's state.
    if status.job_id == job_id {
        Ok(status)
    } else {
        Err(RemoteError::Shape)
    }
}

async fn status(
    config: &RemoteConfig,
    job_id: &str,
    output: OutputFormat,
    wait: Option<Duration>,
    signals: &mut Signals,
) -> i32 {
    if !is_token(job_id) {
        return fail(&RemoteError::BadJobId);
    }
    // An interrupt before the wait starts stops it with exit 1, as during the wait.
    let stopped = |code: i32| {
        if wait.is_some() && matches!(code, 130 | 143) {
            ProcessExit::TaskFailure.code()
        } else {
            code
        }
    };
    let client = match guarded(open(config), signals).await {
        Ok(client) => client,
        Err(code) => return stopped(code),
    };
    let first = match guarded(fetch_status(&client, job_id), signals).await {
        Ok(status) => status,
        Err(code) => return stopped(code),
    };
    match wait {
        // `daemon wait` on a job already over reports it; an unknown job was refused above (band 2).
        Some(_) if is_terminal(&first) => report_and_band(&first, output),
        Some(bound) => follow(&client, job_id, bound, false, output, signals).await,
        None => match JobStatusReport::from_response(&first) {
            Ok(report) => printed(emit(&report, output)),
            Err(e) => {
                eprintln!("sandy: {e}");
                ProcessExit::InfraFault.code()
            }
        },
    }
}

/// Poll `job_id` to a terminal state within `bound` and report it. With `cancel` set (a job this command submitted) an
/// interrupt cancels the job and waits a short while for it to end; without it the interrupt stops the wait and the
/// job keeps running (exit `1`, as the local `daemon wait`).
async fn follow(
    client: &RemoteClient,
    job_id: &str,
    bound: Duration,
    cancel: bool,
    output: OutputFormat,
    signals: &mut Signals,
) -> i32 {
    let fetch = || async move { fetch_status(client, job_id).await.map_err(|e| e.to_string()) };
    let mut waiting = Box::pin(wait_until_terminal(fetch, WAIT_POLL, bound));
    let interrupted = tokio::select! {
        done = &mut waiting => Err(done),
        _ = signals.next() => Ok(()),
    };
    drop(waiting);
    let done = match interrupted {
        Err(done) => done,
        Ok(()) if !cancel => {
            eprintln!("sandy: interrupted; the job was not submitted by this command and keeps running");
            return ProcessExit::TaskFailure.code();
        }
        Ok(()) => {
            eprintln!("sandy: interrupted; cancelling job {job_id}");
            let note = format!("job {job_id} may still be running");
            match held(client.cancel_job(job_id), signals, &note).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("sandy: the cancel call failed: {e}"),
                Err(code) => return code,
            }
            match held(wait_until_terminal(fetch, WAIT_POLL, CANCEL_SETTLE), signals, &note).await {
                Ok(done) => done,
                Err(code) => return code,
            }
        }
    };
    match done {
        Ok(status) => report_and_band(&status, output),
        Err(e) => {
            eprintln!("sandy: {e}");
            ProcessExit::InfraFault.code()
        }
    }
}

async fn cancel(config: &RemoteConfig, job_id: &str, output: OutputFormat, signals: &mut Signals) -> i32 {
    if !is_token(job_id) {
        return fail(&RemoteError::BadJobId);
    }
    let client = match guarded(open(config), signals).await {
        Ok(client) => client,
        Err(code) => return code,
    };
    match guarded(client.cancel_job(job_id), signals).await {
        Ok(()) => printed(emit(&CancelledJob::new(job_id), output)),
        Err(code) => code,
    }
}

async fn list(config: &RemoteConfig, output: OutputFormat, signals: &mut Signals) -> i32 {
    let client = match guarded(open(config), signals).await {
        Ok(client) => client,
        Err(code) => return code,
    };
    let listed = async { jobs::list_response(&client.list_jobs().await?) };
    match guarded(listed, signals).await {
        Ok(jobs) => printed(emit(&JobSummaries::from(&jobs), output)),
        Err(code) => code,
    }
}

/// What `attach` writes to stdout.
enum Out<'a> {
    /// A chunk of the job's output.
    Bytes(&'a [u8]),
    /// The end of the stream; only `-o json` shows it on stdout.
    Exit(&'a str),
}

/// Write one stream event to stdout: the raw bytes (plain) or one NDJSON line (`-o json`), flushed at once.
async fn write_out(stdout: &mut tokio::io::Stdout, out: Out<'_>, json: bool) -> std::io::Result<()> {
    let mut buf = Vec::new();
    match (out, json) {
        (Out::Bytes(bytes), false) => buf.extend_from_slice(bytes),
        (Out::Bytes(bytes), true) => {
            emit_stream_to([AttachEvent::output(bytes)], OutputFormat::Json, &mut buf)
                .map_err(std::io::Error::other)?;
        }
        (Out::Exit(reason), true) => {
            let event = AttachEvent::Exit {
                reason: reason.to_owned(),
            };
            emit_stream_to([event], OutputFormat::Json, &mut buf).map_err(std::io::Error::other)?;
        }
        (Out::Exit(_), false) => {}
    }
    stdout.write_all(&buf).await?;
    stdout.flush().await
}

/// `attach`: open the job's stream (attach route, then stream route) and copy its output to stdout as it arrives.
/// Read-only: the stream takes no input, and the broker keeps the attach cap to itself.
async fn attach(config: &RemoteConfig, job_id: &str, output: OutputFormat, signals: &mut Signals) -> i32 {
    if !is_token(job_id) {
        return fail(&RemoteError::BadJobId);
    }
    let client = match guarded(open(config), signals).await {
        Ok(client) => client,
        Err(code) => return code,
    };
    let path = match guarded(client.attach_job(job_id), signals).await {
        Ok(path) => path,
        Err(code) => return code,
    };
    let mut lines = match guarded(client.open_stream(&path), signals).await {
        Ok(lines) => lines,
        Err(code) => return code,
    };
    let json = output == OutputFormat::Json;
    let mut stdout = tokio::io::stdout();
    // A failure after the stream began ends it, as the local `-o json` attach does: a fault line, then the band.
    macro_rules! stream_fault {
        ($message:expr) => {{
            let message: String = $message;
            eprintln!("sandy: {message}");
            let _ = write_out(&mut stdout, Out::Exit(&format!("fault:{message}")), json).await;
            return ProcessExit::InfraFault.code();
        }};
    }
    loop {
        let next = tokio::select! {
            next = lines.next_line() => next,
            code = signals.next() => {
                // A disconnect does not affect the job.
                eprintln!("sandy: detached; the job keeps running");
                return code;
            }
        };
        let line = match next {
            Ok(Some(line)) => line,
            Ok(None) => {
                stream_fault!("the job stream ended without an exit line; the output may be incomplete".to_owned())
            }
            Err(e) => stream_fault!(e.to_string()),
        };
        match stream::parse_line(&line) {
            Ok(Some(Event::Output(bytes))) => {
                if write_out(&mut stdout, Out::Bytes(&bytes), json).await.is_err() {
                    eprintln!("sandy: could not write the job output to stdout");
                    return ProcessExit::InfraFault.code();
                }
            }
            Ok(Some(Event::Exit(reason))) => {
                let shown = stream::safe_reason(&reason);
                let fault = stream::is_fault(&reason);
                let _ = write_out(&mut stdout, Out::Exit(&shown), json).await;
                if fault || !json {
                    eprintln!("sandy: stream ended: {shown}");
                }
                return if fault {
                    ProcessExit::InfraFault.code()
                } else {
                    ProcessExit::Succeeded.code()
                };
            }
            Ok(None) => {}
            Err(e) => stream_fault!(e.to_string()),
        }
    }
}
