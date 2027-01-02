//! Scenario scheduling, verdicts, timings, child-process supervision and the exit code.
//!
//! Children run in their own process group, so a terminal interrupt reaches only this binary; it forwards exactly one
//! SIGTERM to each live child. One signal matters: `sandy daemon submit --wait` cancels its job on the first signal
//! and exits at once on a second one, which would orphan the job. A second interrupt here removes the shared identity
//! directory and exits without waiting for the children.

use std::{
    collections::BTreeMap,
    io::{self, Read as _, Write as _},
    os::unix::process::CommandExt as _,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use crate::Scenario;

/// What one scenario concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every check of the scenario held.
    Pass(String),
    /// At least one check failed.
    Fail(String),
    /// Nothing failed, but a check could not run, so the property is not shown.
    Skip(String),
}

impl Verdict {
    fn word(&self) -> &'static str {
        match self {
            Self::Pass(_) => "PASS",
            Self::Fail(_) => "FAIL",
            Self::Skip(_) => "SKIP",
        }
    }

    fn detail(&self) -> &str {
        match self {
            Self::Pass(d) | Self::Fail(d) | Self::Skip(d) => d,
        }
    }

    /// Combine sub-checks: any failure fails, else any skip skips, else pass. Details keep their order.
    pub(crate) fn combine(parts: Vec<(&str, Self)>) -> Self {
        let text = |filter: fn(&Self) -> bool| {
            parts
                .iter()
                .filter(|(_, v)| filter(v))
                .map(|(name, v)| format!("{name}: {}", v.detail()))
                .collect::<Vec<_>>()
                .join("; ")
        };
        if parts.iter().any(|(_, v)| matches!(v, Self::Fail(_))) {
            Self::Fail(text(|v| !matches!(v, Self::Pass(_))))
        } else if parts.iter().any(|(_, v)| matches!(v, Self::Skip(_))) {
            Self::Skip(text(|_| true))
        } else {
            Self::Pass(text(|_| true))
        }
    }
}

/// One scenario's verdict and how long it took.
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    pub(crate) scenario: Scenario,
    pub(crate) verdict: Verdict,
    pub(crate) elapsed: Duration,
}

impl Outcome {
    pub(crate) fn line(&self) -> String {
        format!(
            "{} {} ({:.1} s): {}",
            self.verdict.word(),
            self.scenario.name(),
            self.elapsed.as_secs_f64(),
            self.verdict.detail()
        )
    }
}

/// `0` every selected scenario passed, `1` one failed, `4` none failed but one was skipped, `130` interrupted. Not `3`:
/// that is the CLI's retryable band, and a skip must not be retried as a transient fault.
pub(crate) fn exit_code(outcomes: &[Outcome], interrupted: bool) -> u8 {
    if interrupted {
        130
    } else if outcomes.iter().any(|o| matches!(o.verdict, Verdict::Fail(_))) {
        1
    } else if outcomes.iter().any(|o| matches!(o.verdict, Verdict::Skip(_))) {
        4
    } else {
        0
    }
}

/// Run `scenarios` with at most `limit` at a time, printing each result line as it lands. Results come back in the
/// order given.
pub(crate) fn run_concurrent(
    scenarios: &[Scenario],
    limit: usize,
    run: &(dyn Fn(Scenario) -> Verdict + Sync),
) -> Vec<Outcome> {
    let permits = Semaphore::new(limit.max(1));
    std::thread::scope(|scope| {
        let handles: Vec<_> = scenarios
            .iter()
            .map(|&scenario| {
                let permits = &permits;
                scope.spawn(move || {
                    let _permit = permits.acquire();
                    let started = Instant::now();
                    let verdict = run(scenario);
                    let outcome = Outcome {
                        scenario,
                        verdict,
                        elapsed: started.elapsed(),
                    };
                    // Best effort: a closed stdout must not turn a finished scenario into a panic.
                    let _ = writeln!(io::stdout(), "{}", outcome.line());
                    outcome
                })
            })
            .collect();
        handles
            .into_iter()
            .zip(scenarios)
            .map(|(h, &scenario)| {
                h.join().unwrap_or_else(|_| Outcome {
                    scenario,
                    verdict: Verdict::Fail("the scenario thread panicked".to_owned()),
                    elapsed: Duration::ZERO,
                })
            })
            .collect()
    })
}

struct Semaphore {
    free: Mutex<usize>,
    ready: Condvar,
}

struct Permit<'a>(&'a Semaphore);

impl Semaphore {
    fn new(n: usize) -> Self {
        Self {
            free: Mutex::new(n),
            ready: Condvar::new(),
        }
    }

    fn acquire(&self) -> Permit<'_> {
        let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        while *free == 0 {
            free = self.ready.wait(free).unwrap_or_else(PoisonError::into_inner);
        }
        *free -= 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.0.ready.notify_one();
    }
}

/// Tracks live children so an interrupt can end them, and the identity directory so a second interrupt can remove it.
#[derive(Default)]
pub(crate) struct Supervisor {
    /// Live children: whether each is cleanup (spared by the interrupt) and whether its whole process group is
    /// signalled.
    pids: Mutex<BTreeMap<u32, (AfterInterrupt, Target)>>,
    interrupted: AtomicBool,
    identity_dir: Mutex<Option<PathBuf>>,
}

/// Whether a command may start after an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AfterInterrupt {
    /// A scenario step: refused once interrupted.
    Refuse,
    /// Cleanup (the restore hook): runs regardless.
    Run,
}

/// What an interrupt signals for a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The child alone, once: `sandy daemon submit --wait` cancels its job on one signal and exits at once on a second.
    Process,
    /// The child's whole process group (hooks, the identity command and the PKI probe: wrapper scripts whose children
    /// must not outlive them). A second interrupt kills the group.
    Group,
}

fn group_of(pid: u32) -> Option<rustix::process::Pid> {
    rustix::process::Pid::from_raw(pid.cast_signed())
}

/// End what is left of a finished child's process group: SIGTERM, up to 5 s to go, then SIGKILL. A hook's leftover
/// child (an `ssh` that edits the broker record, say) must not act after the hook has returned.
pub(crate) fn reap_group(pid: u32) {
    let Some(group) = group_of(pid) else { return };
    if rustix::process::test_kill_process_group(group).is_err() {
        return;
    }
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if rustix::process::test_kill_process_group(group).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
}

impl Supervisor {
    /// True while any tracked child runs.
    #[cfg(test)]
    pub(crate) fn has_children(&self) -> bool {
        !self.pids.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }

    /// The registered identity directory.
    #[cfg(test)]
    pub(crate) fn identity_dir(&self) -> Option<PathBuf> {
        self.identity_dir.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::SeqCst)
    }

    /// Remember the shared identity directory for the second-interrupt path.
    pub(crate) fn set_identity_dir(&self, dir: Option<PathBuf>) {
        *self.identity_dir.lock().unwrap_or_else(PoisonError::into_inner) = dir;
    }

    /// First interrupt: SIGTERM every live scenario child once; cleanup children (the restore hook) are spared. Later
    /// ones: remove the identity directory and exit.
    pub(crate) fn on_signal(&self, code: i32) {
        self.on_signal_to(code, &mut io::stderr());
    }

    /// [`Self::on_signal`] with its messages to `out`. Children are signalled first and the writes are best effort: a
    /// closed terminal must not stop the cancellation (`eprintln!` panics on a failed write).
    pub(crate) fn on_signal_to(&self, code: i32, out: &mut dyn io::Write) {
        if self.interrupted.swap(true, Ordering::SeqCst) {
            if let Some(dir) = self.identity_dir.lock().unwrap_or_else(PoisonError::into_inner).take() {
                let _ = std::fs::remove_dir_all(dir);
            }
            for (pid, _) in self
                .pids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter(|(_, (_, target))| *target == Target::Group)
            {
                if let Some(group) = group_of(*pid) {
                    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                }
            }
            let _ = writeln!(
                out,
                "live_proxy_credential: second interrupt; exiting without waiting for the jobs to cancel (if \
                 revocation was running, run SANDY_LIVE_RESTORE_CMD by hand)"
            );
            std::process::exit(code);
        }
        let pids = self.pids.lock().unwrap_or_else(PoisonError::into_inner);
        for (pid, (_, target)) in pids.iter().filter(|(_, (when, _))| *when == AfterInterrupt::Refuse) {
            if *target == Target::Group {
                if let Some(group) = group_of(*pid) {
                    let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
                }
            } else if let Some(pid) = rustix::process::Pid::from_raw(pid.cast_signed()) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
        }
        drop(pids);
        let _ = writeln!(out, "live_proxy_credential: interrupted; cancelling the running jobs");
    }

    /// Start `command` in its own process group, registered for the interrupt.
    pub(crate) fn spawn(&self, command: &mut Command, when: AfterInterrupt, target: Target) -> io::Result<Child> {
        let mut pids = self.pids.lock().unwrap_or_else(PoisonError::into_inner);
        if when == AfterInterrupt::Refuse && self.interrupted() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
        }
        let child = command.process_group(0).spawn()?;
        pids.insert(child.id(), (when, target));
        Ok(child)
    }

    pub(crate) fn release(&self, pid: u32) {
        self.pids.lock().unwrap_or_else(PoisonError::into_inner).remove(&pid);
    }

    /// Run `command` to completion and collect its stdout; its stderr goes to the terminal (a login prompt).
    /// `None` when it did not exit within `timeout`. Whatever is left of its process group is ended once it exits or
    /// times out, before the output is collected, so a helper holding stdout cannot block the wait.
    pub(crate) fn output_to_terminal(&self, command: &mut Command, timeout: Duration) -> io::Result<Option<Output>> {
        let mut child = self.spawn(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit()),
            AfterInterrupt::Refuse,
            Target::Group,
        )?;
        let pid = child.id();
        let mut stdout = child.stdout.take();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(s) = stdout.as_mut() {
                let _ = s.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(Some(status)),
                Ok(None) if Instant::now() >= deadline => break Ok(None),
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => break Err(e),
            }
        };
        reap_group(pid);
        if matches!(status, Ok(None)) {
            let _ = child.wait();
        }
        self.release(pid);
        let stdout = rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
        status.map(|s| {
            s.map(|status| Output {
                status,
                stdout,
                stderr: Vec::new(),
            })
        })
    }

    /// Run `command` to completion and collect its output.
    pub(crate) fn output(&self, command: &mut Command) -> io::Result<Output> {
        let child = self.spawn(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            AfterInterrupt::Refuse,
            Target::Process,
        )?;
        let pid = child.id();
        let out = child.wait_with_output();
        self.release(pid);
        out
    }

    /// Run a hook with its output discarded, killing its process group after `timeout`. `None` is a timeout. An
    /// interrupt signals the whole group, and whatever is left of the group when the hook exits is ended before this
    /// returns, so nothing the hook started acts after the restore begins.
    pub(crate) fn status_within(
        &self,
        command: &mut Command,
        timeout: Duration,
        when: AfterInterrupt,
    ) -> io::Result<Option<ExitStatus>> {
        let mut child = self.spawn(
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()),
            when,
            Target::Group,
        )?;
        let pid = child.id();
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(Some(status)),
                Ok(None) if Instant::now() >= deadline => {
                    if let Some(group) = rustix::process::Pid::from_raw(pid.cast_signed()) {
                        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                    }
                    let _ = child.wait();
                    break Ok(None);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => break Err(e),
            }
        };
        reap_group(pid);
        self.release(pid);
        status
    }
}

/// Forward SIGINT, SIGTERM, SIGHUP and SIGQUIT to `supervisor` from a background thread, so a closed terminal also
/// cancels the jobs, runs the restore hook and removes the identity directory.
pub(crate) fn watch_signals(supervisor: Arc<Supervisor>) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
    let (ready_tx, ready_rx) = mpsc::channel();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut int), Ok(mut term), Ok(mut hup), Ok(mut quit)) = (
                signal(SignalKind::interrupt()),
                signal(SignalKind::terminate()),
                signal(SignalKind::hangup()),
                signal(SignalKind::quit()),
            ) else {
                let _ = ready_tx.send(false);
                return;
            };
            let _ = ready_tx.send(true);
            loop {
                let code = tokio::select! {
                    _ = int.recv() => 130,
                    _ = term.recv() => 143,
                    _ = hup.recv() => 129,
                    _ = quit.recv() => 131,
                };
                supervisor.on_signal(code);
            }
        });
    });
    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(true) => Ok(()),
        _ => Err(io::Error::other("could not install the signal handlers")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    fn outcome(verdict: Verdict) -> Outcome {
        Outcome {
            scenario: Scenario::Refusal,
            verdict,
            elapsed: Duration::from_millis(1500),
        }
    }

    #[test]
    fn the_exit_code_is_zero_only_when_every_scenario_passed() {
        let pass = || outcome(Verdict::Pass("ok".into()));
        let skip = || outcome(Verdict::Skip("no hooks".into()));
        let fail = || outcome(Verdict::Fail("bad".into()));
        assert_eq!(exit_code(&[pass(), pass()], false), 0);
        assert_eq!(exit_code(&[pass(), skip()], false), 4, "a skip is not a pass");
        assert_eq!(exit_code(&[skip(), fail()], false), 1);
        assert_eq!(exit_code(&[pass()], true), 130);
    }

    #[test]
    fn a_result_line_names_the_verdict_the_scenario_and_the_time() {
        assert_eq!(
            outcome(Verdict::Skip("needs hooks".into())).line(),
            "SKIP refusal (1.5 s): needs hooks"
        );
    }

    #[test]
    fn combined_sub_checks_fail_on_any_failure_and_skip_on_any_skip() {
        let p = || Verdict::Pass("p".into());
        let s = || Verdict::Skip("s".into());
        let f = || Verdict::Fail("f".into());
        assert_eq!(
            Verdict::combine(vec![("a", p()), ("b", p())]),
            Verdict::Pass("a: p; b: p".into())
        );
        assert_eq!(
            Verdict::combine(vec![("a", p()), ("b", s())]),
            Verdict::Skip("a: p; b: s".into())
        );
        assert_eq!(
            Verdict::combine(vec![("a", p()), ("b", s()), ("c", f())]),
            Verdict::Fail("b: s; c: f".into())
        );
    }

    #[test]
    fn independent_scenarios_overlap_up_to_the_limit_and_keep_their_order() {
        let live = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let scenarios = [
            Scenario::CloneLlm,
            Scenario::Refusal,
            Scenario::GuestHunt,
            Scenario::Bypass,
        ];
        let run = |s: Scenario| {
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            live.fetch_sub(1, Ordering::SeqCst);
            Verdict::Pass(s.name().to_owned())
        };
        let started = Instant::now();
        let out = run_concurrent(&scenarios, 2, &run);
        assert_eq!(peak.load(Ordering::SeqCst), 2, "the limit holds and scenarios overlap");
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "{:?}",
            started.elapsed()
        );
        let order: Vec<_> = out.iter().map(|o| o.scenario).collect();
        assert_eq!(order, scenarios);
        assert!(out.iter().all(|o| o.elapsed >= Duration::from_millis(200)));
    }

    #[test]
    fn an_interrupt_terminates_live_children_and_refuses_new_steps_but_not_cleanup() {
        let sup = Arc::new(Supervisor::default());
        let worker = {
            let sup = Arc::clone(&sup);
            std::thread::spawn(move || sup.output(Command::new("sh").args(["-c", "sleep 30"])))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while sup.pids.lock().expect("pids").is_empty() {
            assert!(Instant::now() < deadline, "the child never registered");
            std::thread::sleep(Duration::from_millis(10));
        }
        sup.on_signal(130);
        let out = worker.join().expect("join").expect("output");
        assert!(!out.status.success(), "the child was terminated");
        assert!(sup.pids.lock().expect("pids").is_empty());
        let refused = sup
            .output(&mut Command::new("true"))
            .expect_err("refused after the interrupt");
        assert_eq!(refused.kind(), io::ErrorKind::Interrupted);
        let cleanup = sup
            .status_within(&mut Command::new("true"), Duration::from_secs(5), AfterInterrupt::Run)
            .expect("cleanup runs");
        assert!(cleanup.is_some_and(|s| s.success()));
    }

    #[test]
    fn an_interrupt_spares_a_running_cleanup_command() {
        let sup = Arc::new(Supervisor::default());
        let worker = {
            let sup = Arc::clone(&sup);
            std::thread::spawn(move || {
                sup.status_within(
                    Command::new("sh").args(["-c", "sleep 1"]),
                    Duration::from_secs(10),
                    AfterInterrupt::Run,
                )
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while sup.pids.lock().expect("pids").is_empty() {
            assert!(Instant::now() < deadline, "the child never registered");
            std::thread::sleep(Duration::from_millis(10));
        }
        sup.on_signal(130);
        let status = worker.join().expect("join").expect("spawn");
        assert!(
            status.is_some_and(|s| s.success()),
            "the restore hook was terminated: {status:?}"
        );
    }

    #[test]
    fn a_hook_that_leaves_a_child_behind_has_its_whole_group_ended_before_returning() {
        let dir = tempfile::tempdir().expect("dir");
        let mark = dir.path().join("late");
        let sup = Supervisor::default();
        let script = format!("(sleep 1; touch '{}') & exit 0", mark.display());
        let status = sup
            .status_within(
                Command::new("sh").args(["-c", &script]),
                Duration::from_secs(10),
                AfterInterrupt::Run,
            )
            .expect("spawn");
        assert!(status.is_some_and(|s| s.success()));
        std::thread::sleep(Duration::from_millis(1500));
        assert!(
            !mark.exists(),
            "a child of the hook outlived it and acted after it returned"
        );
    }

    #[test]
    fn a_command_over_its_time_limit_is_killed_and_reported_as_a_timeout() {
        let sup = Supervisor::default();
        let started = Instant::now();
        let status = sup
            .status_within(
                Command::new("sh").args(["-c", "sleep 30"]),
                Duration::from_millis(300),
                AfterInterrupt::Refuse,
            )
            .expect("spawn");
        assert_eq!(status, None);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn an_interrupt_still_signals_the_children_when_the_message_cannot_be_written() {
        struct Broken;
        impl io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
        let sup = Arc::new(Supervisor::default());
        let worker = {
            let sup = Arc::clone(&sup);
            std::thread::spawn(move || sup.output(Command::new("sh").args(["-c", "sleep 30"])))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sup.has_children() {
            assert!(Instant::now() < deadline, "the child never registered");
            std::thread::sleep(Duration::from_millis(10));
        }
        sup.on_signal_to(130, &mut Broken);
        let out = worker.join().expect("join").expect("output");
        assert!(!out.status.success(), "the child was terminated");
    }

    #[test]
    fn a_probe_whose_child_keeps_stdout_open_returns_once_the_probe_exits() {
        let sup = Supervisor::default();
        let started = Instant::now();
        let out = sup
            .output_to_terminal(
                Command::new("sh").args(["-c", "echo runner=403; sleep 30 & exit 0"]),
                Duration::from_secs(20),
            )
            .expect("spawn")
            .expect("finished");
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "runner=403");
        let started = Instant::now();
        let hung = sup
            .output_to_terminal(Command::new("sh").args(["-c", "sleep 30"]), Duration::from_millis(300))
            .expect("spawn");
        assert!(hung.is_none(), "a hanging probe is a timeout");
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}
