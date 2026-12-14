//! The job state store (#212, B1): a `jobs` table in `rusqlite` (vendored
//! SQLite, docs/decisions/sandyd.md §4), holding only what this skeleton
//! needs — a job's id, lifecycle status, and the manifest bytes it was
//! submitted with. No dispatch: nothing here provisions a sandbox, mints a
//! cap, or wires a channel — B2 (`sandy-orchestrator`) replaces these stub
//! transitions with real dispatch once it lands.
//!
//! Synchronous by design (`rusqlite` has no async API): every call blocks on
//! the single connection behind a mutex. Callers on an async runtime must
//! wrap calls in `tokio::task::spawn_blocking` — this module does not do that
//! itself, so it stays usable from a plain synchronous test too.

use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use rusqlite::Connection;
use sandy_control_proto::JobStatus;

/// A job store failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The underlying SQLite connection faulted.
    #[error("job store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored `status` value isn't one of [`JobStatus::as_str_name`]'s
    /// strings — a row this store itself wrote should never hold anything
    /// else. Surfaced as an error, not guessed at or defaulted, so a corrupt
    /// row fails the one read that touches it instead of silently reporting
    /// a wrong status or panicking every caller that lists jobs.
    #[error("job store: job {job_id:?} has an unrecognised stored status {raw:?}")]
    CorruptStatus {
        /// The job whose row is corrupt.
        job_id: String,
        /// The unrecognised stored value.
        raw: String,
    },
    /// A stored result envelope does not decode: a row this store wrote should never hold one. Fails the one read
    /// that touches it, never silently reports no envelope.
    #[error("job store: job {job_id:?} has an unreadable stored result envelope: {reason}")]
    CorruptEnvelope {
        /// The job whose row is corrupt.
        job_id: String,
        /// Why it does not decode.
        reason: String,
    },
    /// Could not chmod the store file (CF-M-7).
    #[error("job store: {0}")]
    Io(#[from] std::io::Error),
}

/// The outcome of a [`JobStore::cancel`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The job was `Pending` or `Running` and is now `Cancelled`.
    Cancelled,
    /// No job has this id.
    NotFound,
    /// The job exists but already reached a terminal status
    /// (`Succeeded`/`Failed`/`Cancelled`); cancelling it again is refused,
    /// not silently accepted as a no-op success.
    AlreadyTerminal(JobStatus),
}

/// What a lifecycle transition ([`JobStore::mark_running`]/`JobStore::finish_with`)
/// did to a job row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The row moved to the requested state.
    Applied,
    /// No job has this id.
    NotFound,
    /// The job was not in a state this transition applies from, so it was
    /// refused, not applied — a late result never clobbers an already-terminal
    /// row (a cancelled job stays cancelled; a job that already reported a
    /// result keeps it). Carries the status the row actually held.
    Refused(JobStatus),
}

/// The outcome of a [`JobStore::insert_pending`] call (CF-M-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The row was inserted.
    Inserted,
    /// The `jobs` table already holds `max` rows (see
    /// [`JobStore::with_max_rows`]); the insert was refused rather than
    /// growing the table further. Counts every row regardless of status —
    /// terminal jobs are not pruned by this store, so once the cap is hit it
    /// stays hit until an operator clears old rows some other way.
    CapExceeded {
        /// The configured cap that would have been exceeded.
        max: usize,
    },
}

/// One submitted job's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSummary {
    /// The job's id.
    pub job_id: String,
    /// Its current lifecycle status.
    pub status: JobStatus,
}

/// What revoking a job's credential after a crash needs (#830): which trust root minted it, the provider's handle for
/// it, when it expires, and where its token is staged. Never the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    /// The trust root the credential was minted from.
    pub trust_root: String,
    /// The provider's id for the credential (a [`sandy::CredentialHandle`]'s `id`).
    pub handle_id: String,
    /// When the token expires, in whole seconds since the Unix epoch.
    pub expires_at_unix: u64,
    /// The staged token file; its directory is the job's private `cred-*` dir.
    pub token_path: std::path::PathBuf,
}

impl CredentialRecord {
    fn to_json(&self) -> String {
        serde_json::json!({
            "trust_root": self.trust_root,
            "handle_id": self.handle_id,
            "expires_at_unix": self.expires_at_unix,
            "token_path": self.token_path.to_string_lossy(),
        })
        .to_string()
    }

    fn from_json(raw: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).ok()?;
        Some(Self {
            trust_root: value.get("trust_root")?.as_str()?.to_owned(),
            handle_id: value.get("handle_id")?.as_str()?.to_owned(),
            expires_at_unix: value.get("expires_at_unix")?.as_u64()?,
            token_path: value.get("token_path")?.as_str()?.into(),
        })
    }
}

/// A job's status plus the terminal detail a finished run reported back
/// (#292): the guest exit code it classified the status from, and a bounded
/// tail of the job's own console output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobDetail {
    /// Its current lifecycle status.
    pub status: JobStatus,
    /// The guest exit code a terminal run reported, if it produced one. `None`
    /// while non-terminal, or for a terminal state with no exit (infra fault,
    /// timeout, cancel).
    pub exit_code: Option<i32>,
    /// A bounded tail of the job's own stdout/stderr, empty until a run
    /// reports one back.
    pub console: String,
    /// Host ACP Unix domain socket path exposed for this job, if opted in.
    pub acp_socket: Option<String>,
}

/// The `jobs` table behind a single `rusqlite` connection.
pub struct JobStore {
    conn: Mutex<Connection>,
    /// CF-M-2: the row cap `insert_pending` enforces. `None` (the default) is
    /// uncapped — today's unchanged behavior.
    max_rows: Option<usize>,
}

/// Tighten `path` (an existing store file) and any journal/WAL sidecar SQLite
/// may have left next to it (`-journal`, `-wal`, `-shm`) to `0600`. Pulled out
/// of [`JobStore::open`] so the sidecar-tightening step is testable on its
/// own, without going through `Connection::open`: SQLite itself deletes a
/// stale rollback-journal sidecar as part of opening the main file, so a test
/// that asserts on the sidecar's permissions *after* a full `open()` can't
/// observe this step — the sidecar may simply be gone by then.
fn tighten_existing_file_and_sidecars(path: &Path) -> Result<(), StoreError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar = Path::new(&sidecar);
        if sidecar.exists() {
            std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

/// Open the SQLite file at `path` as a private store: a brand-new file is
/// created at `0600` atomically, an existing file and any journal/WAL sidecar
/// are tightened to `0600` before anything reopens or migrates them (CF-M-7).
/// Shared by every sandyd store so they all get the same floor.
pub(crate) fn open_private_connection(path: &Path) -> Result<Connection, StoreError> {
    // A brand-new file is created at 0600 ourselves, atomically, so it's
    // never briefly wide-open between SQLite's own create (whatever the
    // umask leaves it) and a chmod. `AlreadyExists` means a prior run
    // already owns the file (or a journal/WAL sidecar it left behind,
    // possibly pre-dating this fix, or created under a looser umask):
    // tighten the file and every sidecar SQLite may have left before
    // anything reopens or migrates them.
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => tighten_existing_file_and_sidecars(path)?,
        Err(e) => return Err(e.into()),
    }
    Ok(Connection::open(path)?)
}

impl JobStore {
    /// Open (creating if needed) the job store at `path`, tighten it (and any
    /// journal/WAL sidecar) to `0600` (CF-M-7), then ensure its schema exists
    /// — the same floor the control socket already gets (`main.rs`'s
    /// `bind_unix_listener`), since this file holds the same job manifests
    /// and results that socket carries.
    ///
    /// Tightening happens *before* `Connection::open`/schema migration, not
    /// after: a migration (`ensure_column`'s `ALTER TABLE`) is a write
    /// transaction, and SQLite creates its journal/WAL sidecar inheriting
    /// whatever permissions the main file already has at that moment —
    /// chmod'ing only afterward would let a migration against a pre-existing,
    /// loosely-permissioned file leave a sidecar at the loose mode too.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the file cannot be opened or the schema
    /// cannot be created; [`StoreError::Io`] if the permissions cannot be
    /// set.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = open_private_connection(path)?;
        Self::from_connection(conn)
    }

    /// An in-memory store, for tests: no file, gone when the store is dropped.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the schema cannot be created.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    pub(crate) fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        // Wait briefly instead of failing at once when `sandyd cancel` and a starting daemon open the
        // same file together (#545).
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS jobs (
                job_id             TEXT PRIMARY KEY,
                status             TEXT NOT NULL,
                manifest           BLOB NOT NULL,
                manifest_encoding  TEXT NOT NULL,
                created_at         INTEGER NOT NULL,
                updated_at         INTEGER NOT NULL
            )",
            (),
        )?;
        // Add the terminal-result columns (#292) to a table created before
        // they existed. `CREATE TABLE IF NOT EXISTS` above never alters an
        // existing table, so a `jobs` table from an earlier sandyd would
        // otherwise lack these and every `finish`/`detail` query would fail;
        // add each only if absent (SQLite has no `ADD COLUMN IF NOT EXISTS`).
        ensure_column(&conn, "exit_code", "ALTER TABLE jobs ADD COLUMN exit_code INTEGER")?;
        ensure_column(
            &conn,
            "console",
            "ALTER TABLE jobs ADD COLUMN console TEXT NOT NULL DEFAULT ''",
        )?;
        // The durable attach credential (#327): NULL for a job submitted
        // before this record existed, or one `set_attach_token` was never
        // called for (a narrow crash window right after `insert_pending`) —
        // never a fabricated or default token. For `Attach`, both degrade to
        // the existing per-connection `session_matches` gate for that one
        // job. For `Cancel` (#540, decision 23), there is no such fallback:
        // a NULL token makes that job uncancellable via this RPC, tracked
        // in #545.
        ensure_column(&conn, "attach_token", "ALTER TABLE jobs ADD COLUMN attach_token BLOB")?;
        // The durable archived transcript (#340 item 4): NULL until
        // `set_archive` is called, which happens only once the agent's own
        // one-shot `ARCHIVE_TRANSCRIPT` post is actually observed — never
        // backfilled or guessed at for a job submitted before this column
        // existed.
        ensure_column(&conn, "archive", "ALTER TABLE jobs ADD COLUMN archive BLOB")?;
        // The terminal result envelope (A2 of #483), as the envelope's own JSON: written in the same statement as the
        // terminal status, so a terminal row never lacks one unless it was recorded before this column existed
        // (NULL, read as no envelope, never fabricated).
        ensure_column(&conn, "envelope", "ALTER TABLE jobs ADD COLUMN envelope TEXT")?;
        // The revocation record of the job's daemon-minted credential (#830), as JSON: NULL for a job with none, and
        // again once its revoke succeeded. Never the token.
        ensure_column(&conn, "credential", "ALTER TABLE jobs ADD COLUMN credential TEXT")?;
        // The API client the broker submitted the job for (#888): NULL for a job submitted by any other caller, and for
        // a row from before this column existed. The store writes it into the receipt of every terminal envelope.
        ensure_column(&conn, "client_id", "ALTER TABLE jobs ADD COLUMN client_id TEXT")?;
        // Host ACP Unix domain socket path (#ACP bridge): NULL for a job without ACP bridge opted in.
        ensure_column(&conn, "acp_socket", "ALTER TABLE jobs ADD COLUMN acp_socket TEXT")?;
        Ok(Self {
            conn: Mutex::new(conn),
            max_rows: None,
        })
    }

    /// Cap the `jobs` table at `max_rows` total rows (CF-M-2): once reached,
    /// `insert_pending` refuses further inserts instead of growing it
    /// unbounded off operator-controlled Submit traffic. `None` is uncapped.
    #[must_use]
    pub fn with_max_rows(mut self, max_rows: Option<usize>) -> Self {
        self.max_rows = max_rows;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Insert a fresh `Pending` job row for `job_id`, unless the table is
    /// already at its configured row cap ([`JobStore::with_max_rows`]).
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if `job_id` already exists, or a read/write
    /// faults.
    pub fn insert_pending(
        &self,
        job_id: &str,
        manifest: &[u8],
        manifest_encoding: &str,
    ) -> Result<InsertOutcome, StoreError> {
        self.insert_pending_for(job_id, manifest, manifest_encoding, None, None)
    }

    /// [`JobStore::insert_pending`] for a job the broker submitted for an API client (#888): the client id is written
    /// by the INSERT itself, so a crash or a fault after it can never leave a job that names the uid.
    ///
    /// # Errors
    /// As [`JobStore::insert_pending`].
    pub fn insert_pending_for(
        &self,
        job_id: &str,
        manifest: &[u8],
        manifest_encoding: &str,
        client_id: Option<&str>,
        acp_socket: Option<&str>,
    ) -> Result<InsertOutcome, StoreError> {
        let conn = self.lock();
        // CF-M-2: counted under the same lock the insert itself takes, so a
        // concurrent insert can never slip the table past the cap between
        // the count and the write.
        if let Some(max) = self.max_rows {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM jobs", (), |row| row.get(0))?;
            if count as usize >= max {
                return Ok(InsertOutcome::CapExceeded { max });
            }
        }
        let now = now_unix();
        conn.execute(
            "INSERT INTO jobs (job_id, status, manifest, manifest_encoding, created_at, updated_at, client_id, \
             acp_socket)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7)",
            (
                job_id,
                status_name(JobStatus::Pending),
                manifest,
                manifest_encoding,
                now,
                client_id,
                acp_socket,
            ),
        )?;
        Ok(InsertOutcome::Inserted)
    }

    /// Record the API client the broker submitted `job_id` for (#888), on an existing row. Production writes the id in
    /// the INSERT ([`JobStore::insert_pending_for`]); this is for tests that need to set or change it afterwards.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the write faults.
    #[cfg(test)]
    pub(crate) fn set_client_id(&self, job_id: &str, client_id: &str) -> Result<(), StoreError> {
        self.lock()
            .execute("UPDATE jobs SET client_id = ?1 WHERE job_id = ?2", (client_id, job_id))?;
        Ok(())
    }

    /// The API client the broker submitted `job_id` for (#888), or `None` for an unknown job, a job with no client id,
    /// and a row from before the column existed.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read faults.
    pub fn client_id(&self, job_id: &str) -> Result<Option<String>, StoreError> {
        read_client_id(&self.lock(), job_id)
    }

    /// Record `token` as `job_id`'s durable attach credential (#327): a
    /// bearer value a LATER `Attach` call can present to prove "I'm the one
    /// who submitted this job" even from a fresh connection — unlike CF-H-1's
    /// `session`, which is scoped to one connection and so never recognizes a
    /// separate `sandy daemon attach` invocation as the same submitter.
    /// Called once, right after a successful [`JobStore::insert_pending`] for
    /// the same `job_id` — a separate call rather than folding into the
    /// insert itself, so this store's existing callers/tests are unaffected.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the write fails.
    pub fn set_attach_token(&self, job_id: &str, token: &[u8]) -> Result<(), StoreError> {
        self.lock()
            .execute("UPDATE jobs SET attach_token = ?1 WHERE job_id = ?2", (token, job_id))?;
        Ok(())
    }

    /// `job_id`'s durable attach token (#327), if one was recorded. `None`
    /// for an unknown job id, one submitted before this record existed, or
    /// one [`JobStore::set_attach_token`] was never called for.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn attach_token(&self, job_id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self
            .lock()
            .query_row("SELECT attach_token FROM jobs WHERE job_id = ?1", [job_id], |row| {
                row.get::<_, Option<Vec<u8>>>(0)
            }) {
            Ok(token) => Ok(token),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Persist `job_id`'s archived transcript (#340 item 4), overwriting
    /// whatever was there before. Not status-gated like `JobStore::finish_with`:
    /// the agent's one-shot archive post can arrive before OR after the
    /// terminal status update reaches this store (they travel over
    /// independent paths — the channel vs. `host_conn`'s own result
    /// reporting), so refusing one order would just as easily drop the other.
    /// A no-op (not an error) if `job_id` has no row.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the write fails.
    pub fn set_archive(&self, job_id: &str, archive: &[u8]) -> Result<(), StoreError> {
        self.lock()
            .execute("UPDATE jobs SET archive = ?1 WHERE job_id = ?2", (archive, job_id))?;
        Ok(())
    }

    /// `job_id`'s archived transcript (#340 item 4), if one was ever
    /// persisted. `None` for an unknown job id, one submitted before this
    /// column existed, or one whose agent never posted an archive (or did,
    /// but [`crate::dispatch::persist_archive_when_posted`] hadn't yet
    /// observed it, or gave up after its own wait bound).
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn archive(&self, job_id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self
            .lock()
            .query_row("SELECT archive FROM jobs WHERE job_id = ?1", [job_id], |row| {
                row.get::<_, Option<Vec<u8>>>(0)
            }) {
            Ok(archive) => Ok(archive),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The status of `job_id`, or `None` if no such job exists.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails; [`StoreError::CorruptStatus`]
    /// if the stored status string is not a recognised [`JobStatus`].
    pub fn status(&self, job_id: &str) -> Result<Option<JobStatus>, StoreError> {
        query_status(&self.lock(), job_id)
    }

    /// Mark `job_id` `Cancelled` if it is `Pending` or `Running`.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or write fails;
    /// [`StoreError::CorruptStatus`] if the stored status string is not a
    /// recognised [`JobStatus`].
    pub fn cancel(&self, job_id: &str) -> Result<CancelOutcome, StoreError> {
        let conn = self.lock();
        let current = query_status(&conn, job_id)?;

        let Some(status) = current else {
            return Ok(CancelOutcome::NotFound);
        };
        if !matches!(status, JobStatus::Pending | JobStatus::Running) {
            return Ok(CancelOutcome::AlreadyTerminal(status));
        }
        // The cancelled envelope goes in the same statement, so a cancelled row never lacks one (A2 of #483).
        let envelope = serde_json::to_string(&crate::envelope::cancelled(job_id)).ok();
        conn.execute(
            "UPDATE jobs SET status = ?1, envelope = ?2, updated_at = ?3 WHERE job_id = ?4",
            (status_name(JobStatus::Cancelled), envelope, now_unix(), job_id),
        )?;
        Ok(CancelOutcome::Cancelled)
    }

    /// Move `job_id` from `Pending` to `Running` — the dispatch actually
    /// reached its host (#292). Refused (not applied) from any other state, so
    /// a late or duplicate mark never pulls a terminal or cancelled job back
    /// to `Running`.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or write fails;
    /// [`StoreError::CorruptStatus`] if the stored status string is not a
    /// recognised [`JobStatus`].
    pub fn mark_running(&self, job_id: &str) -> Result<Transition, StoreError> {
        let conn = self.lock();
        let Some(current) = query_status(&conn, job_id)? else {
            return Ok(Transition::NotFound);
        };
        if current != JobStatus::Pending {
            return Ok(Transition::Refused(current));
        }
        conn.execute(
            "UPDATE jobs SET status = ?1, updated_at = ?2 WHERE job_id = ?3",
            (status_name(JobStatus::Running), now_unix(), job_id),
        )?;
        Ok(Transition::Applied)
    }

    /// Record a terminal result for `job_id` with no result envelope (the daemon's own terminal paths use
    /// `finish_with` and record one): its final `status`, the guest
    /// `exit_code` (if any), and a bounded `console` tail (#292). Applies only
    /// from `Pending` or `Running`; refused from any terminal state, so a
    /// result arriving after a cancel (decision 12: a cancel cannot retract an
    /// already-dispatched job) never overwrites `Cancelled`, and a second
    /// result never overwrites the first.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or write fails;
    /// [`StoreError::CorruptStatus`] if the stored status string is not a
    /// recognised [`JobStatus`].
    pub fn finish(
        &self,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
        console: &str,
    ) -> Result<Transition, StoreError> {
        self.finish_with(job_id, status, exit_code, console, None)
    }

    /// `finish` that also stores the terminal result `envelope` (A2 of #483) in the same statement, so the
    /// status and its envelope never disagree after a crash.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or write fails.
    pub fn finish_with(
        &self,
        job_id: &str,
        status: JobStatus,
        exit_code: Option<i32>,
        console: &str,
        envelope: Option<&sandy::ResultEnvelope>,
    ) -> Result<Transition, StoreError> {
        let conn = self.lock();
        let Some(current) = query_status(&conn, job_id)? else {
            return Ok(Transition::NotFound);
        };
        if !matches!(current, JobStatus::Pending | JobStatus::Running) {
            return Ok(Transition::Refused(current));
        }
        // An envelope that does not serialize must not strand the job `Running`: record the terminal status without it
        // and say so, rather than refuse the transition. The client the broker submitted for is named in its receipt
        // (#888).
        let client_id = read_client_id(&conn, job_id)?;
        let envelope_json = envelope.and_then(|envelope| {
            let mut envelope = envelope.clone();
            name_client(&mut envelope, client_id.as_deref());
            serde_json::to_string(&envelope)
                .inspect_err(|e| tracing::warn!(job_id, error = %e, "could not serialize the job's result envelope"))
                .ok()
        });
        conn.execute(
            "UPDATE jobs SET status = ?1, exit_code = ?2, console = ?3, envelope = ?4, updated_at = ?5 WHERE job_id = \
             ?6",
            (
                status_name(status),
                exit_code,
                console,
                envelope_json,
                now_unix(),
                job_id,
            ),
        )?;
        Ok(Transition::Applied)
    }

    /// `job_id`'s status plus any terminal detail (exit code, console tail, acp socket), or
    /// `None` if no such job exists.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails; [`StoreError::CorruptStatus`]
    /// if the stored status string is not a recognised [`JobStatus`].
    pub fn detail(&self, job_id: &str) -> Result<Option<JobDetail>, StoreError> {
        let conn = self.lock();
        match conn.query_row(
            "SELECT status, exit_code, console, acp_socket FROM jobs WHERE job_id = ?1",
            [job_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<i32>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        ) {
            Ok((raw_status, exit_code, console, acp_socket)) => Ok(Some(JobDetail {
                status: parse_status(job_id, &raw_status)?,
                exit_code,
                console,
                acp_socket,
            })),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Record the host ACP socket path allocated for `job_id`.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the update fails.
    pub fn set_acp_socket(&self, job_id: &str, socket: &str) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE jobs SET acp_socket = ?1, updated_at = ?2 WHERE job_id = ?3",
            (socket, now_unix(), job_id),
        )?;
        Ok(())
    }

    /// Read the host ACP socket path for `job_id`, or `None` if no job exists or no socket was allocated.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the query fails.
    pub fn acp_socket(&self, job_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock();
        match conn.query_row("SELECT acp_socket FROM jobs WHERE job_id = ?1", [job_id], |row| {
            row.get::<_, Option<String>>(0)
        }) {
            Ok(socket) => Ok(socket),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Host ACP socket paths of jobs that are currently active (Pending or Running).
    pub fn active_acp_sockets(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT acp_socket FROM jobs WHERE acp_socket IS NOT NULL AND status IN (?1, ?2)")?;
        let rows = stmt.query_map(
            (status_name(JobStatus::Pending), status_name(JobStatus::Running)),
            |row| row.get::<_, String>(0),
        )?;
        let mut sockets = Vec::new();
        for socket in rows {
            sockets.push(socket?);
        }
        Ok(sockets)
    }

    /// The terminal result envelope the daemon recorded for `job_id` (A2 of #483), or `None` while the job is not
    /// terminal, when no such job exists, or for a job recorded before envelopes were stored.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn envelope(&self, job_id: &str) -> Result<Option<sandy::ResultEnvelope>, StoreError> {
        self.envelope_json(job_id)?
            .map(|json| {
                serde_json::from_str(&json).map_err(|e| StoreError::CorruptEnvelope {
                    job_id: job_id.to_owned(),
                    reason: e.to_string(),
                })
            })
            .transpose()
    }

    /// The stored envelope's JSON as written, for a reply that forwards it without decoding and re-encoding it.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn envelope_json(&self, job_id: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock();
        match conn.query_row("SELECT envelope FROM jobs WHERE job_id = ?1", [job_id], |row| {
            row.get::<_, Option<String>>(0)
        }) {
            Ok(json) => Ok(json),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Every job's id and current status, in no particular guaranteed order
    /// beyond SQLite's own default row order.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn list(&self) -> Result<Vec<JobSummary>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT job_id, status FROM jobs")?;
        let rows = stmt.query_map((), |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut summaries = Vec::new();
        for row in rows {
            let (job_id, raw_status) = row?;
            let status = parse_status(&job_id, &raw_status)?;
            summaries.push(JobSummary { job_id, status });
        }
        Ok(summaries)
    }

    /// Delete the terminal rows except the `keep_last` newest, and return the deleted ids (A4 of #483, the `sandy gc`
    /// policy). A `Pending` or `Running` row is never deleted and does not count toward `keep_last`. Newest is by
    /// creation time, then by insertion order, since `created_at` is whole seconds.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or a delete fails; nothing is deleted then.
    pub fn prune_terminal(&self, keep_last: usize) -> Result<Vec<String>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let evicted: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT job_id FROM jobs WHERE status IN (?1, ?2, ?3) ORDER BY created_at DESC, rowid DESC LIMIT -1 \
                 OFFSET ?4",
            )?;
            let offset = i64::try_from(keep_last).unwrap_or(i64::MAX);
            stmt.query_map(
                (
                    status_name(JobStatus::Succeeded),
                    status_name(JobStatus::Failed),
                    status_name(JobStatus::Cancelled),
                    offset,
                ),
                |row| row.get(0),
            )?
            .collect::<Result<_, _>>()?
        };
        for id in &evicted {
            tx.execute("DELETE FROM jobs WHERE job_id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(evicted)
    }

    /// Move every `Pending` and `Running` row to `Failed` with an infra-fault envelope naming `reason`, and return
    /// their ids (#830, restart recovery). A job still open when the daemon starts has no connection that can deliver
    /// its result, so it can never end by itself. Terminal rows are not touched, and the console and exit code a row
    /// recorded stay. One transaction: after it no row is left open, and a second call finds nothing.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read or a write fails; no row changes then.
    pub fn recover_unfinished(&self, reason: &str) -> Result<Vec<String>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let open: Vec<String> = {
            let mut stmt = tx.prepare("SELECT job_id FROM jobs WHERE status IN (?1, ?2)")?;
            stmt.query_map(
                (status_name(JobStatus::Pending), status_name(JobStatus::Running)),
                |row| row.get(0),
            )?
            .collect::<Result<_, _>>()?
        };
        let now = now_unix();
        for id in &open {
            // The same envelope the daemon writes for any infrastructure failure; no host is named, since none is
            // known after a restart. A failed serialization still ends the row, as `finish_with` does.
            let mut fault = crate::envelope::infra_fault(id, reason, None);
            name_client(&mut fault, read_client_id(&tx, id)?.as_deref());
            let envelope = serde_json::to_string(&fault)
                .inspect_err(|e| tracing::warn!(job_id = %id, error = %e, "could not serialize the recovery envelope"))
                .ok();
            tx.execute(
                "UPDATE jobs SET status = ?1, envelope = ?2, updated_at = ?3 WHERE job_id = ?4",
                (status_name(JobStatus::Failed), envelope, now, id),
            )?;
        }
        tx.commit()?;
        Ok(open)
    }

    /// Record `record` as the revocation state of `job_id`'s credential (#830), replacing any earlier one.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the write fails.
    pub fn set_credential(&self, job_id: &str, record: &CredentialRecord) -> Result<(), StoreError> {
        self.lock().execute(
            "UPDATE jobs SET credential = ?1 WHERE job_id = ?2",
            (record.to_json(), job_id),
        )?;
        Ok(())
    }

    /// Forget `job_id`'s credential record: its credential is revoked, or has expired. Idempotent.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the write fails.
    pub fn clear_credential(&self, job_id: &str) -> Result<(), StoreError> {
        self.lock()
            .execute("UPDATE jobs SET credential = NULL WHERE job_id = ?1", [job_id])?;
        Ok(())
    }

    /// Every job's credential record that is still set, with its job id. A row whose record does not decode is
    /// logged and left out (and stays in the column, for an operator to read).
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn credential_records(&self) -> Result<Vec<(String, CredentialRecord)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT job_id, credential FROM jobs WHERE credential IS NOT NULL")?;
        let rows = stmt.query_map((), |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut records = Vec::new();
        for row in rows {
            let (job_id, raw) = row?;
            match CredentialRecord::from_json(&raw) {
                Some(record) => records.push((job_id, record)),
                None => tracing::warn!(job_id, "a job's credential record does not decode; leaving it in place"),
            }
        }
        Ok(records)
    }

    /// `job_id`'s credential record, if one is set.
    ///
    /// # Errors
    /// [`StoreError::Sqlite`] if the read fails.
    pub fn credential_record(&self, job_id: &str) -> Result<Option<CredentialRecord>, StoreError> {
        Ok(self
            .credential_records()?
            .into_iter()
            .find_map(|(id, record)| (id == job_id).then_some(record)))
    }
}

/// `SELECT status FROM jobs WHERE job_id = ?1`, parsed, or `None` if no such
/// row exists. Shared by [`JobStore::status`] and [`JobStore::cancel`] so the
/// not-found/corrupt-row handling lives in one place.
fn query_status(conn: &Connection, job_id: &str) -> Result<Option<JobStatus>, StoreError> {
    match conn.query_row("SELECT status FROM jobs WHERE job_id = ?1", [job_id], |row| {
        row.get::<_, String>(0)
    }) {
        Ok(raw) => Ok(Some(parse_status(job_id, &raw)?)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The stable, stored name for `status` — `JobStatus::as_str_name()`, the same
/// mapping `control.proto` already generates, so the stored value and the
/// wire value never drift into two separate vocabularies.
fn status_name(status: JobStatus) -> &'static str {
    status.as_str_name()
}

/// Parse a stored status string back to a [`JobStatus`].
///
/// # Errors
/// [`StoreError::CorruptStatus`] if `raw` is not one of
/// [`JobStatus::as_str_name`]'s values.
fn parse_status(job_id: &str, raw: &str) -> Result<JobStatus, StoreError> {
    JobStatus::from_str_name(raw).ok_or_else(|| StoreError::CorruptStatus {
        job_id: job_id.to_owned(),
        raw: raw.to_owned(),
    })
}

/// The API client the broker submitted `job_id` for, read on an open connection (#888).
fn read_client_id(conn: &Connection, job_id: &str) -> Result<Option<String>, StoreError> {
    match conn.query_row("SELECT client_id FROM jobs WHERE job_id = ?1", [job_id], |row| {
        row.get::<_, Option<String>>(0)
    }) {
        Ok(client_id) => Ok(client_id),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Name the broker's client in `envelope`'s receipt (#888): `who.identity` becomes `broker:<client_id>`. The broker
/// asserts the id and nothing verifies it, so `authenticated` is forced to false, whatever it was: a verified cap
/// (#413) must not make the broker's claim look verified. With no client id the receipt is unchanged.
fn name_client(envelope: &mut sandy::ResultEnvelope, client_id: Option<&str>) {
    if let (Some(client_id), Some(receipt)) = (client_id, envelope.receipt.as_mut()) {
        receipt.host_observed.who.identity = format!("broker:{client_id}");
        receipt.host_observed.who.authenticated = false;
    }
}

/// Run `add_column_sql` only if `column` is not already on the `jobs` table —
/// an idempotent `ADD COLUMN IF NOT EXISTS`, which SQLite itself lacks. Reads
/// `PRAGMA table_info` rather than matching on the "duplicate column" error
/// string, so it stays correct regardless of SQLite's error wording.
fn ensure_column(conn: &Connection, column: &str, add_column_sql: &str) -> Result<(), StoreError> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('jobs') WHERE name = ?1")?;
    let present = stmt.exists([column])?;
    if !present {
        conn.execute(add_column_sql, ())?;
    }
    Ok(())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_submitted_job_is_pending_and_listed() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"manifest-bytes", "test/v1")?;

        assert_eq!(store.status("job-1")?, Some(JobStatus::Pending));
        assert_eq!(
            store.list()?,
            vec![JobSummary {
                job_id: "job-1".to_owned(),
                status: JobStatus::Pending,
            }]
        );
        Ok(())
    }

    /// A4 of #483: prune deletes the oldest terminal rows past `keep_last`, in every terminal status, and returns the
    /// ids it deleted. Pending and Running rows survive and do not count toward `keep_last`.
    #[test]
    fn prune_keeps_the_newest_terminal_rows_and_every_live_one() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        for (id, end) in [
            ("old-ok", Some(JobStatus::Succeeded)),
            ("old-failed", Some(JobStatus::Failed)),
            ("running", None),
            ("mid-cancelled", Some(JobStatus::Cancelled)),
            ("new-ok", Some(JobStatus::Succeeded)),
            ("pending", Some(JobStatus::Pending)),
        ] {
            store.insert_pending(id, b"m", "argv/v1")?;
            match end {
                None => {
                    store.mark_running(id)?;
                }
                Some(JobStatus::Pending) => {}
                Some(status) => {
                    store.finish(id, status, Some(0), "")?;
                }
            }
        }

        let mut evicted = store.prune_terminal(2)?;
        evicted.sort();

        assert_eq!(evicted, ["old-failed", "old-ok"]);
        let mut left: Vec<String> = store.list()?.into_iter().map(|s| s.job_id).collect();
        left.sort();
        assert_eq!(left, ["mid-cancelled", "new-ok", "pending", "running"]);
        Ok(())
    }

    /// `keep_last = 0` deletes every terminal row and still spares the live ones; a second prune finds nothing.
    #[test]
    fn prune_with_zero_deletes_all_terminal_rows_and_is_idempotent() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("done", b"m", "argv/v1")?;
        store.finish("done", JobStatus::Failed, Some(1), "")?;
        store.insert_pending("live", b"m", "argv/v1")?;
        store.mark_running("live")?;

        assert_eq!(store.prune_terminal(0)?, ["done"]);
        assert_eq!(store.prune_terminal(0)?, Vec::<String>::new());
        assert_eq!(store.status("live")?, Some(JobStatus::Running));
        assert_eq!(store.status("done")?, None);
        Ok(())
    }

    /// `keep_last` at or above the number of terminal rows deletes nothing.
    #[test]
    fn prune_with_a_large_keep_last_deletes_nothing() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("done", b"m", "argv/v1")?;
        store.finish("done", JobStatus::Succeeded, Some(0), "")?;

        assert_eq!(store.prune_terminal(1)?, Vec::<String>::new());
        assert_eq!(store.prune_terminal(usize::MAX)?, Vec::<String>::new());
        assert_eq!(store.status("done")?, Some(JobStatus::Succeeded));
        Ok(())
    }

    #[test]
    fn status_of_an_unknown_job_is_none_not_an_error() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.status("does-not-exist")?, None);
        Ok(())
    }

    /// Positive (#327): a token set after insert round-trips back for the
    /// same job id.
    #[test]
    fn an_attach_token_round_trips() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"manifest-bytes", "test/v1")?;
        store.set_attach_token("job-1", b"a-token-worth-of-bytes")?;

        assert_eq!(store.attach_token("job-1")?, Some(b"a-token-worth-of-bytes".to_vec()));
        Ok(())
    }

    /// Adversarial (#327): a job that was never given a token (the narrow
    /// crash window between `insert_pending` and `set_attach_token`, or a row
    /// from before this column existed) reads back `None`, never a
    /// fabricated or empty-but-present token.
    #[test]
    fn a_job_with_no_attach_token_set_reads_back_none() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"manifest-bytes", "test/v1")?;
        assert_eq!(store.attach_token("job-1")?, None);
        Ok(())
    }

    /// Adversarial (#327): an unknown job id reads back `None`, not an error
    /// — mirrors `status_of_an_unknown_job_is_none_not_an_error`.
    #[test]
    fn attach_token_of_an_unknown_job_is_none_not_an_error() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.attach_token("does-not-exist")?, None);
        Ok(())
    }

    /// Positive (#340 item 4): an archive set after insert round-trips back
    /// for the same job id.
    #[test]
    fn an_archive_round_trips() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"manifest-bytes", "test/v1")?;
        store.set_archive("job-1", b"the whole transcript")?;

        assert_eq!(store.archive("job-1")?, Some(b"the whole transcript".to_vec()));
        Ok(())
    }

    /// Adversarial (#340 item 4): a job with no archive ever set (nobody
    /// posted one, or a row from before this column existed) reads back
    /// `None`, never a fabricated or empty-but-present value.
    #[test]
    fn a_job_with_no_archive_set_reads_back_none() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"manifest-bytes", "test/v1")?;
        assert_eq!(store.archive("job-1")?, None);
        Ok(())
    }

    /// Adversarial (#340 item 4): an unknown job id reads back `None`, not an
    /// error.
    #[test]
    fn archive_of_an_unknown_job_is_none_not_an_error() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.archive("does-not-exist")?, None);
        Ok(())
    }

    /// The actual durability claim (#340 item 4): an archive set before the
    /// store is dropped and reopened from the same file is still there —
    /// proving it survives a sandyd restart, not just the lifetime of one
    /// `JobStore` value (`open_in_memory`'s own round trip above cannot tell
    /// those apart).
    #[test]
    fn an_archive_survives_closing_and_reopening_the_store_file() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("sandyd.db");
        {
            let store = JobStore::open(&db_path)?;
            store.insert_pending("job-1", b"m", "test/v1")?;
            store.set_archive("job-1", b"the whole transcript")?;
        }
        let reopened = JobStore::open(&db_path)?;
        assert_eq!(reopened.archive("job-1")?, Some(b"the whole transcript".to_vec()));
        Ok(())
    }

    #[test]
    fn cancelling_a_pending_job_marks_it_cancelled() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "test/v1")?;

        assert_eq!(store.cancel("job-1")?, CancelOutcome::Cancelled);
        assert_eq!(store.status("job-1")?, Some(JobStatus::Cancelled));
        Ok(())
    }

    /// Adversarial: cancelling an unknown job id is refused, not silently
    /// treated as already-cancelled.
    #[test]
    fn cancelling_an_unknown_job_is_not_found() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.cancel("ghost")?, CancelOutcome::NotFound);
        Ok(())
    }

    /// Adversarial: cancelling an already-terminal job is refused, not
    /// silently accepted as a no-op — the caller learns the real status it
    /// collided with.
    #[test]
    fn cancelling_an_already_cancelled_job_is_refused() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "test/v1")?;
        store.cancel("job-1")?;

        assert_eq!(
            store.cancel("job-1")?,
            CancelOutcome::AlreadyTerminal(JobStatus::Cancelled)
        );
        Ok(())
    }

    /// Adversarial: two jobs submitted with the same id must not silently
    /// collide (the second overwriting or merging into the first's row) —
    /// the id is the primary key, so a duplicate insert is a hard error the
    /// caller must handle, never silent data loss.
    #[test]
    fn inserting_a_duplicate_job_id_is_rejected() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"first", "test/v1")?;
        let result = store.insert_pending("job-1", b"second", "test/v1");
        assert!(result.is_err(), "a duplicate job_id must not silently succeed");
        Ok(())
    }

    /// A dispatched job advances Pending -> Running, then records a terminal
    /// result with its real exit code and console tail (#292) — the whole
    /// PENDING -> RUNNING -> SUCCEEDED path a completed remote run drives.
    #[test]
    fn a_job_advances_pending_running_then_records_its_result() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;

        assert_eq!(store.mark_running("job-1")?, Transition::Applied);
        assert_eq!(store.status("job-1")?, Some(JobStatus::Running));

        assert_eq!(
            store.finish("job-1", JobStatus::Succeeded, Some(0), "hi\n")?,
            Transition::Applied
        );
        assert_eq!(
            store.detail("job-1")?,
            Some(JobDetail {
                status: JobStatus::Succeeded,
                exit_code: Some(0),
                console: "hi\n".to_owned(),
                acp_socket: None,
            })
        );
        Ok(())
    }

    /// #830: recovery fails every open row with a retryable infra-fault envelope, leaves a terminal row as it was
    /// (status, envelope, console), keeps the console an open row had recorded, and a second run changes nothing.
    #[test]
    fn recovery_fails_open_rows_with_a_retryable_envelope_and_spares_terminal_ones() -> anyhow::Result<()> {
        use anyhow::Context;
        let store = JobStore::open_in_memory()?;
        store.insert_pending("pending", b"m", "argv/v1")?;
        store.insert_pending("running", b"m", "argv/v1")?;
        store.mark_running("running")?;
        store.insert_pending("done", b"m", "argv/v1")?;
        store.finish("done", JobStatus::Succeeded, Some(0), "ok\n")?;
        let done_before = store.envelope_json("done")?;

        let mut recovered = store.recover_unfinished("sandyd restarted while the job was running")?;
        recovered.sort();

        assert_eq!(recovered, ["pending", "running"]);
        for id in ["pending", "running"] {
            assert_eq!(store.status(id)?, Some(JobStatus::Failed), "{id}");
            let envelope = store
                .envelope(id)?
                .with_context(|| format!("{id} must carry an envelope"))?;
            assert_eq!(envelope.status, sandy::Status::Failed, "{id}");
            assert!(envelope.retryable, "{id}: an infra fault is retryable");
            assert_eq!(envelope.job_id, id);
            assert!(
                envelope.message.contains("sandyd restarted"),
                "{id}: {:?}",
                envelope.message
            );
        }
        assert_eq!(store.status("done")?, Some(JobStatus::Succeeded));
        assert_eq!(store.envelope_json("done")?, done_before, "a terminal row is untouched");
        assert_eq!(store.detail("done")?.map(|d| d.console), Some("ok\n".to_owned()));

        assert_eq!(store.recover_unfinished("again")?, Vec::<String>::new());
        let message = store.envelope("running")?.map(|e| e.message).unwrap_or_default();
        assert!(
            message.contains("sandyd restarted"),
            "a second run must not rewrite: {message:?}"
        );
        Ok(())
    }

    /// An empty store recovers nothing and does not fail.
    #[test]
    fn recovery_of_an_empty_store_is_a_no_op() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.recover_unfinished("x")?, Vec::<String>::new());
        Ok(())
    }

    /// A2 (#483, sandy-5e on #828): a cancelled job records the cancelled envelope in the cancel's own statement, from
    /// `Pending` and from `Running`, so no terminal row lacks one. The direct `kill` writes the same shape.
    #[test]
    fn a_cancelled_job_records_a_cancelled_envelope() -> anyhow::Result<()> {
        use anyhow::Context;
        for running in [false, true] {
            let store = JobStore::open_in_memory()?;
            store.insert_pending("job-1", b"m", "test/v1")?;
            if running {
                store.mark_running("job-1")?;
            }
            assert_eq!(store.cancel("job-1")?, CancelOutcome::Cancelled);
            let envelope = store
                .envelope("job-1")?
                .with_context(|| format!("running={running}: a cancelled job must carry an envelope"))?;
            assert_eq!(envelope.status, sandy::Status::Cancelled, "running={running}");
            assert!(!envelope.retryable, "a cancel is not retried by the platform");
            assert_eq!(envelope.job_id, "job-1");
            assert_eq!(envelope.exit_code, None);
        }
        Ok(())
    }

    /// A non-zero exit is still recorded faithfully — the raw code is kept
    /// even when the orchestrator classifies the band as Failed.
    #[test]
    fn finish_records_a_non_zero_exit_code() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.mark_running("job-1")?;

        store.finish("job-1", JobStatus::Failed, Some(3), "boom\n")?;
        let detail = store.detail("job-1")?.expect("job-1 exists");
        assert_eq!(detail.status, JobStatus::Failed);
        assert_eq!(detail.exit_code, Some(3));
        Ok(())
    }

    /// Adversarial (decision 12): a result arriving after a cancel must not
    /// overwrite `Cancelled` — the cancel is the terminal truth, the stale
    /// run's late result is refused, not applied.
    #[test]
    fn a_result_after_cancel_is_refused_not_applied() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.cancel("job-1")?;

        assert_eq!(
            store.finish("job-1", JobStatus::Succeeded, Some(0), "hi\n")?,
            Transition::Refused(JobStatus::Cancelled)
        );
        assert_eq!(store.status("job-1")?, Some(JobStatus::Cancelled));
        Ok(())
    }

    /// Adversarial: a second result never overwrites the first terminal one.
    #[test]
    fn a_second_result_is_refused() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.mark_running("job-1")?;
        store.finish("job-1", JobStatus::Succeeded, Some(0), "first")?;

        assert_eq!(
            store.finish("job-1", JobStatus::Failed, Some(1), "second")?,
            Transition::Refused(JobStatus::Succeeded)
        );
        let detail = store.detail("job-1")?.expect("job-1 exists");
        assert_eq!(detail.exit_code, Some(0));
        assert_eq!(detail.console, "first");
        Ok(())
    }

    /// `mark_running`/`finish` on an unknown job report `NotFound`, never a
    /// silent success.
    #[test]
    fn transitions_on_an_unknown_job_are_not_found() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        assert_eq!(store.mark_running("ghost")?, Transition::NotFound);
        assert_eq!(
            store.finish("ghost", JobStatus::Succeeded, Some(0), "")?,
            Transition::NotFound
        );
        Ok(())
    }

    /// `mark_running` is refused once a job is no longer Pending, so a late or
    /// duplicate dispatch mark can't drag a terminal job back to Running.
    #[test]
    fn mark_running_is_refused_once_terminal() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.mark_running("job-1")?;
        store.finish("job-1", JobStatus::Succeeded, Some(0), "")?;

        assert_eq!(store.mark_running("job-1")?, Transition::Refused(JobStatus::Succeeded));
        Ok(())
    }

    /// Migration (#292): a `jobs` table created before the result columns
    /// existed gets them added, so `finish`/`detail` work against a store
    /// opened on an older on-disk schema instead of failing on a missing
    /// column.
    #[test]
    fn an_old_schema_without_result_columns_is_migrated() -> Result<(), StoreError> {
        let conn = Connection::open_in_memory()?;
        // The exact pre-#292 schema: no exit_code, no console.
        conn.execute(
            "CREATE TABLE jobs (
                job_id             TEXT PRIMARY KEY,
                status             TEXT NOT NULL,
                manifest           BLOB NOT NULL,
                manifest_encoding  TEXT NOT NULL,
                created_at         INTEGER NOT NULL,
                updated_at         INTEGER NOT NULL
            )",
            (),
        )?;
        conn.execute(
            "INSERT INTO jobs VALUES ('job-1', 'JOB_STATUS_PENDING', X'6d', 'argv/v1', 0, 0)",
            (),
        )?;

        let store = JobStore::from_connection(conn)?;
        store.mark_running("job-1")?;
        assert_eq!(
            store.finish("job-1", JobStatus::Succeeded, Some(0), "hi\n")?,
            Transition::Applied
        );
        assert_eq!(
            store.detail("job-1")?,
            Some(JobDetail {
                status: JobStatus::Succeeded,
                exit_code: Some(0),
                console: "hi\n".to_owned(),
                acp_socket: None,
            })
        );
        Ok(())
    }

    /// #888: the API client the broker submitted for round-trips on its job row, and a row with none (also one from
    /// before the column existed) has none.
    #[test]
    fn a_client_id_round_trips_and_an_old_row_has_none() -> Result<(), StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute(
            "CREATE TABLE jobs (
                job_id             TEXT PRIMARY KEY,
                status             TEXT NOT NULL,
                manifest           BLOB NOT NULL,
                manifest_encoding  TEXT NOT NULL,
                created_at         INTEGER NOT NULL,
                updated_at         INTEGER NOT NULL
            )",
            (),
        )?;
        conn.execute(
            "INSERT INTO jobs VALUES ('job-1', 'JOB_STATUS_PENDING', X'6d', 'argv/v1', 0, 0)",
            (),
        )?;
        let store = JobStore::from_connection(conn)?;

        assert_eq!(store.client_id("job-1")?, None, "a row from before the column");
        store.set_client_id("job-1", "alice")?;
        assert_eq!(store.client_id("job-1")?.as_deref(), Some("alice"));
        assert_eq!(store.client_id("ghost")?, None);
        Ok(())
    }

    /// The `who.identity` of the receipt in `job_id`'s stored envelope.
    fn receipt_identity(store: &JobStore, job_id: &str) -> Result<Option<String>, StoreError> {
        Ok(store
            .envelope(job_id)?
            .and_then(|envelope| envelope.receipt)
            .map(|receipt| receipt.host_observed.who.identity))
    }

    /// #888: naming the broker's client never marks the receipt authenticated, whatever it said before: nothing
    /// verifies the id (#413), so the claim in the spec holds even once a verified cap sets `authenticated` elsewhere.
    #[test]
    fn naming_a_client_forces_the_receipt_to_unauthenticated() -> Result<(), StoreError> {
        let mut envelope = crate::envelope::infra_fault("job-1", "reason", None);
        let receipt = envelope.receipt.as_mut().expect("an infra fault carries a receipt");
        receipt.host_observed.who.authenticated = true;

        name_client(&mut envelope, Some("alice"));

        let who = envelope.receipt.expect("the receipt").host_observed.who;
        assert_eq!(who.identity, "broker:alice");
        assert!(!who.authenticated, "an id the broker asserts is not verified");
        Ok(())
    }

    /// #888: a cancelled job's envelope has no receipt (no backend run was observed), so there is nothing to name a
    /// client in. The client id stays on the row.
    #[test]
    fn a_cancelled_job_has_no_receipt_and_keeps_its_client_id() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.set_client_id("job-1", "alice")?;

        store.cancel("job-1")?;

        assert_eq!(receipt_identity(&store, "job-1")?, None);
        assert_eq!(store.client_id("job-1")?.as_deref(), Some("alice"));
        Ok(())
    }

    /// #888: a job a restarted daemon found open and failed (recovery) names its client in the receipt too.
    #[test]
    fn a_recovered_job_names_its_client_in_the_receipt() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "argv/v1")?;
        store.mark_running("job-1")?;
        store.set_client_id("job-1", "alice")?;

        let recovered = store.recover_unfinished("the daemon restarted")?;

        assert_eq!(recovered, ["job-1"]);
        assert_eq!(receipt_identity(&store, "job-1")?.as_deref(), Some("broker:alice"));
        Ok(())
    }

    /// CF-M-2: an uncapped store (the default) accepts inserts past what
    /// would be a cap elsewhere — proves `max_rows: None` really means
    /// unbounded, not "zero by accident".
    #[test]
    fn an_uncapped_store_accepts_inserts_with_no_limit() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        for i in 0..5 {
            assert_eq!(
                store.insert_pending(&format!("job-{i}"), b"m", "test/v1")?,
                InsertOutcome::Inserted
            );
        }
        Ok(())
    }

    /// CF-M-2: the cap boundary is exact — the (cap)th insert succeeds, the
    /// (cap+1)th is refused by name, not a silent drop or a panic.
    #[test]
    fn insert_pending_refuses_once_the_row_cap_is_reached() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?.with_max_rows(Some(2));

        assert_eq!(store.insert_pending("job-1", b"m", "test/v1")?, InsertOutcome::Inserted);
        assert_eq!(store.insert_pending("job-2", b"m", "test/v1")?, InsertOutcome::Inserted);
        assert_eq!(
            store.insert_pending("job-3", b"m", "test/v1")?,
            InsertOutcome::CapExceeded { max: 2 }
        );
        // The refused row must not have been written.
        assert_eq!(store.status("job-3")?, None);
        Ok(())
    }

    /// CF-M-7: a freshly created store file is `0600`, not left at whatever
    /// the process umask would otherwise give it — the same floor the
    /// control socket already gets.
    #[test]
    fn a_fresh_store_file_is_chmod_0600() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("sandyd.db");
        let _store = JobStore::open(&db_path)?;

        let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:o}");
        Ok(())
    }

    /// CF-M-7: a store file left loose by an older `sandyd` (or an operator's
    /// `cp`) is tightened to `0600` on open, not merely checked — re-opening
    /// an existing file must not skip the chmod just because the file was
    /// already there.
    #[test]
    fn a_pre_existing_loosely_permissioned_store_file_is_tightened_on_open() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("sandyd.db");
        // Create the file ahead of time at a loose mode, simulating a pre-CF-M-7
        // on-disk file.
        std::fs::File::create(&db_path)?.set_permissions(std::fs::Permissions::from_mode(0o644))?;

        let _store = JobStore::open(&db_path)?;

        let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:o}");
        Ok(())
    }

    /// CF-M-7 follow-up: a journal/WAL sidecar SQLite left behind by a prior
    /// run (pre-dating this fix, or created under a looser umask) is
    /// tightened too, not just the main file — a sidecar SQLite reuses rather
    /// than recreates would otherwise keep its old, wider permissions
    /// forever. Exercises `tighten_existing_file_and_sidecars` directly
    /// rather than through `JobStore::open`: SQLite deletes a stale
    /// rollback-journal sidecar as part of its own opening logic, so the file
    /// may no longer exist by the time a full `open()` call returns.
    #[test]
    fn a_pre_existing_sidecar_is_tightened() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("sandyd.db");
        std::fs::File::create(&db_path)?.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        let journal_path = tmp.path().join("sandyd.db-journal");
        std::fs::File::create(&journal_path)?.set_permissions(std::fs::Permissions::from_mode(0o644))?;

        tighten_existing_file_and_sidecars(&db_path)?;

        let db_mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "main file got {db_mode:o}");
        let journal_mode = std::fs::metadata(&journal_path)?.permissions().mode() & 0o777;
        assert_eq!(journal_mode, 0o600, "sidecar got {journal_mode:o}");
        Ok(())
    }

    /// A sidecar that doesn't exist is skipped, not an error — the common
    /// case, since most opens find no leftover journal/WAL file at all.
    #[test]
    fn tightening_with_no_sidecar_present_is_not_an_error() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("sandyd.db");
        std::fs::File::create(&db_path)?.set_permissions(std::fs::Permissions::from_mode(0o644))?;

        tighten_existing_file_and_sidecars(&db_path)?;

        let db_mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "main file got {db_mode:o}");
        Ok(())
    }

    /// Adversarial: a row this store never wrote (a corrupt or hand-edited
    /// status string) must fail `status`/`list` with a named error, never
    /// panic the connection task or silently report a plausible-looking
    /// status.
    #[test]
    fn a_corrupt_stored_status_is_a_named_error_not_a_panic() -> Result<(), StoreError> {
        let store = JobStore::open_in_memory()?;
        store.insert_pending("job-1", b"m", "test/v1")?;
        store.lock().execute(
            "UPDATE jobs SET status = 'NOT_A_REAL_STATUS' WHERE job_id = 'job-1'",
            (),
        )?;

        let err = store.status("job-1").expect_err("a corrupt status must be refused");
        assert!(matches!(err, StoreError::CorruptStatus { .. }), "got {err:?}");

        let err = store.list().expect_err("list must also refuse a corrupt row");
        assert!(matches!(err, StoreError::CorruptStatus { .. }), "got {err:?}");
        Ok(())
    }
}
