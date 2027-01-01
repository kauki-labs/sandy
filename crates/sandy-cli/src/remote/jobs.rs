//! The broker's job records as the control protocol's own types, so the printers, the wait loop and the exit bands are
//! the ones the local socket path uses.
//!
//! The conversion is strict: a state that is not one of the five documented names, an exit code outside `i32` or a job
//! id that is not a plain token is a broker fault ([`RemoteError::Shape`]), never passed on to the terminal.

use sandy_control_proto::{JobStatus, JobSummary, ListResponse, StatusResponse};
use serde_json::Value;

use super::client::{RemoteError, is_token};

fn state(v: &Value) -> Result<JobStatus, RemoteError> {
    match v.as_str() {
        Some("pending") => Ok(JobStatus::Pending),
        Some("running") => Ok(JobStatus::Running),
        Some("succeeded") => Ok(JobStatus::Succeeded),
        Some("failed") => Ok(JobStatus::Failed),
        Some("cancelled") => Ok(JobStatus::Cancelled),
        _ => Err(RemoteError::Shape),
    }
}

fn job_id(v: &Value) -> Result<String, RemoteError> {
    v.as_str()
        .filter(|id| is_token(id))
        .map(str::to_owned)
        .ok_or(RemoteError::Shape)
}

/// A `GET /v1/jobs/{id}` body as a status reply. The broker sends no result envelope and no ACP socket, so neither is
/// set: a failed job exits `1` over a broker (the envelope's `retryable` flag, which gives a local exit `3`, is not
/// available).
///
/// # Errors
/// [`RemoteError::Shape`].
pub fn status_response(body: &Value) -> Result<StatusResponse, RemoteError> {
    let exit_code = match &body["exit_code"] {
        Value::Null => None,
        code => Some(
            code.as_i64()
                .and_then(|c| i32::try_from(c).ok())
                .ok_or(RemoteError::Shape)?,
        ),
    };
    let console_tail = match &body["console_tail"] {
        Value::Null => String::new(),
        tail => tail.as_str().ok_or(RemoteError::Shape)?.to_owned(),
    };
    Ok(StatusResponse {
        job_id: job_id(&body["job_id"])?,
        status: state(&body["state"])?.into(),
        exit_code,
        console_tail,
        result_envelope: None,
        acp_socket: None,
    })
}

/// A `GET /v1/jobs` body as a list reply.
///
/// # Errors
/// [`RemoteError::Shape`].
pub fn list_response(body: &Value) -> Result<ListResponse, RemoteError> {
    let jobs = body["jobs"]
        .as_array()
        .ok_or(RemoteError::Shape)?
        .iter()
        .map(|job| {
            Ok(JobSummary {
                job_id: job_id(&job["job_id"])?,
                status: state(&job["state"])?.into(),
            })
        })
        .collect::<Result<_, RemoteError>>()?;
    Ok(ListResponse { jobs })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn every_documented_state_maps_and_nothing_else_does() -> Result<(), RemoteError> {
        for (name, want) in [
            ("pending", JobStatus::Pending),
            ("running", JobStatus::Running),
            ("succeeded", JobStatus::Succeeded),
            ("failed", JobStatus::Failed),
            ("cancelled", JobStatus::Cancelled),
        ] {
            let got = status_response(&json!({"job_id": "job-1", "state": name}))?;
            assert_eq!(got.status(), want, "{name}");
        }
        for bad in [json!("exploded"), json!("JOB_STATUS_RUNNING"), json!(3), Value::Null] {
            assert!(
                status_response(&json!({"job_id": "job-1", "state": bad})).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_exit_code_and_tail_are_carried_and_checked() -> Result<(), RemoteError> {
        let got = status_response(&json!({"job_id": "j", "state": "failed", "exit_code": 7, "console_tail": "t"}))?;
        assert_eq!((got.exit_code, got.console_tail.as_str()), (Some(7), "t"));
        assert!(got.result_envelope.is_none());
        let negative = status_response(&json!({"job_id": "j", "state": "failed", "exit_code": -1}))?;
        assert_eq!(negative.exit_code, Some(-1));
        for bad in [json!("7"), json!(1.5), json!(i64::from(i32::MAX) + 1), json!(true)] {
            assert!(
                status_response(&json!({"job_id": "j", "state": "failed", "exit_code": bad})).is_err(),
                "{bad}"
            );
        }
        assert!(status_response(&json!({"job_id": "j", "state": "failed", "console_tail": 3})).is_err());
        Ok(())
    }

    #[test]
    fn a_job_id_that_is_not_a_plain_token_is_refused() {
        for id in ["", "..", "a/b", "a\u{1b}[31m", &"a".repeat(129)] {
            assert!(
                status_response(&json!({"job_id": id, "state": "running"})).is_err(),
                "{id:?}"
            );
            assert!(
                list_response(&json!({"jobs": [{"job_id": id, "state": "running"}]})).is_err(),
                "{id:?}"
            );
        }
    }

    #[test]
    fn a_list_maps_each_job_and_an_empty_one_is_empty() -> Result<(), RemoteError> {
        let got =
            list_response(&json!({"jobs": [{"job_id": "a", "state": "running"}, {"job_id": "b", "state": "failed"}]}))?;
        assert_eq!(got.jobs.len(), 2);
        assert_eq!(got.jobs[1].status(), JobStatus::Failed);
        assert!(list_response(&json!({"jobs": []}))?.jobs.is_empty());
        assert!(list_response(&json!({})).is_err());
        assert!(list_response(&json!({"jobs": {}})).is_err());
        Ok(())
    }
}
