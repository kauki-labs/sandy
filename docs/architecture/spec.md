# sandy architecture: detailed spec (level 2)

Per subsystem: its **purpose**, the **decisions** that shape it (with the rationale
and invariant each turns on), and its **KPI**, the tests that prove it, split into
integration (tier-2, CI) and end-to-end (tier-3, live). Read
[`overview.md`](overview.md) first for the pipeline and the seam map. The
**decisions** below are stated tersely; the full record per category (context,
consequences, the alternative set aside) is in [`../decisions/`](../decisions).
The live **KPIs** are consolidated as an acceptance matrix in [`kpi.md`](kpi.md).

Invariants referenced here: **INV-1** secrets never reach argv/env/the store
([attacker model](#attacker-model)); **INV-3** liveness only through
`VirtualizationBackend::boxes`, never a direct registry read ([attacker
model](#attacker-model)); **INV-6** a `Running` record is written before the
backend runs and a terminal record always carries the envelope; **INV-7**
fail-closed (a mint or egress-apply failure is an infra fault, never a degraded
run) ([attacker model](#attacker-model)); **INV-8** the `Outcome` wire record is
pinned `snake_case`; **INV-11** `status` ⇔ `retryable` ⇔ process exit band never
disagree; **INV-S9** a live scenario is never counted green from a fake.

---

## Attacker model

The security invariants above assume a hostile job inside the sandbox. The
[Agent Compute Engine design](https://cloud.google.com/blog/topics/ai-infrastructure/agent-compute-engine-deep-dive)
(accessed 2026-10-24) states the same baseline: assume the attacker controls
everything inside the sandbox, and leave nothing useful there to find.

**Actors.**

| Actor                                     | Defended by                                                                                                        |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| hostile job in the guest                  | covered in depth below                                                                                             |
| sibling job on the same executor host     | `sandyd.md` decision 6 (per-run link token)                                                                        |
| a mesh peer that isn't the right executor | `sandyd.md` decisions 6, 12                                                                                        |
| over-reaching submitter                   | `sandyd.md` decision 11 (submitter caps)                                                                           |
| another local user on the controller      | staging-base and trust-root checks (#138, `credential-seam.md` decision 4); `sandyd.md` decision 24 (UDS peer uid) |

**Isolation class.** The hostile-job model applies to the VM backends,
`QemuBackend` and `VfkitBackend`: a hostile job runs inside their strong
boundary. The process backend is trusted-only and never admits an untrusted
job, with any containment, on any host (`process-containment.md` decision 6,
#150), so a hostile job on the process backend is outside this model by
policy, not by luck.

**The hostile job, in depth.** A compromised guest can run arbitrary code as
root inside the guest, read anything mounted or exported into the job (inputs,
the secret share, its own outputs), and reach anything the egress allow-list
permits.

The design still guarantees, even from inside a compromised guest:

- no trust-root key and no channel signing key ever reach the guest
  (`credential-seam.md` decisions 2 and 4);
- no agent capability token in the job's environment;
- on qemu, input and secret shares stay read-only enforced host-side by
  `--readonly` on `virtiofsd`: a guest-root remount-rw still gets `EROFS` on
  write;
- on qemu, the qemu process runs under seccomp (`-sandbox on`, `qemu_args`), so a device-bug escape does not get
  the sandy user's full syscall surface (#392). Each `virtiofsd` runs under its default seccomp filter in the host's
  namespaces (`--sandbox=none`; namespace mode does not start under the executor unit, `guest-shares.md` decision 3,
  #523). Resource limits (cgroup) are not yet enforced;
- **no guest NIC (#483).** qemu passes `-nic none` and `vfkit_args` (`impls/vm/src/vfkit.rs`) emits no
  `virtio-net` device, so a guest has no network path except the per-run egress proxy over vsock. This holds on
  both hypervisors.

It does not guarantee:

- **vfkit's RO shares are guest-cooperative, not host-enforced.** vfkit's
  virtio-fs device has no read-only option, so RO rests on the guest's own
  `ro` mount; a guest-root remount-rw can defeat it (`guest-shares.md`
  decision 2). Each share is a single per-run dir wiped at teardown, so the
  damage is confined to that run's own staging, not a host escape.
- **token exfiltration, bounded by revocation, not TTL.** The minted forge
  token is staged on the secret share and exported in-guest as
  `$GITHUB_TOKEN` (`credential-seam.md` decisions 2-3); egress has to allow
  the forge for git to work. A hostile job can read and exfiltrate the
  token. The copy stays usable only until the controller revokes it: at the
  next refresh (which supersedes and revokes the stale token,
  `credential-seam.md` decision 3) or at job teardown at the latest
  (`credential-seam.md` decision 1's revoke-on-every-path), whichever comes
  first, not its full native TTL. The token is also narrowly scoped.
  Recorded as an interim risk in `credential-seam.md`.
- **guest-to-host traffic on Linux.** The egress ruleset filters the forward
  chain only (`egress.md` decision 1); traffic the guest sends to the host
  itself is not filtered. #376 tracks closing this.

---

## 1. Run plane (`VirtualizationBackend`)

**Purpose.** Launch the guest natively and drive it to a physical `Outcome`
(`booted`, `guest_exit`, `transport_error`, `timed_out`, `console`).

**Decisions.**

- **One seam, two native backends.** `QemuBackend` (Linux/KVM, serial on `ttyS0`)
  and `VfkitBackend` (macOS/Virtualization.framework, console on `hvc0`) implement
  `VirtualizationBackend`. No external VM library; the argv assembly is a pure function so the
  whole topology→argv mapping is unit-testable without spawning.
- **Topology from Nix, not hard-coded.** The VM shape (kernel, initrd, store,
  cpu/mem, shares, hypervisor) is a typed `Topology` read from a guest flake attr
  via `nix eval --json`; Nix still builds the artifacts.
- **Console protocol.** The driver waits for the `SANDY-READY` marker, injects a
  base64-wrapped command bracketed by per-run `<<SANDY-<uuid>-START/END>>`
  sentinels, captures the region between them, and parses a trailing `exit=<n>`. A
  garbled `exit=` is a protocol error, never a defaulted 0.
- **macOS needs a linux-builder.** vfkit requires a matching-arch guest, so an
  aarch64-darwin host builds its aarch64-linux guest on a remote `aarch64-linux`
  builder; `sandy doctor` refuses and names the fix when nix or the builder is
  missing.
- **A live control handle, not a timeout fixed at the start (#340).**
  `RunSpec.control: &RunControl` carries a cancellation flag and a mutable
  deadline (`None` = suspended, no deadline enforced) that something outside
  the run — `daemon cancel`, sandyd's M2 attach-state signaling
  (`docs/decisions/sandyd.md` decision 14's amendment) — can flip or move
  while the job is still running, instead of a `u32` seconds value baked
  into one `Instant` computed once at the start. `ProcessBackend`'s poll
  loop reads it live each tick; so does the VM console driver (#185, decision
  14's amendment): `run_console`'s per-phase (boot/command) budget stays
  authoritative for a run nothing ever touches, but the moment something
  moves the control's deadline away from the value it carried when the run
  started, the live value takes over — and `is_cancelled()` always ends the
  run immediately, in either phase.
- **A short poll quantum, not a read bound to the whole budget (#185).** The
  console socket/PTY read timeout is a fixed ~250ms poll quantum
  (`console::POLL_QUANTUM`), reported to the driver as `ReadEvent::Idle`
  (distinct from `ReadEvent::Closed`, real EOF) rather than the old `Ok(0)`
  that conflated the two. This is what lets `run_console` re-check the live
  `RunControl` on every tick instead of blocking for the whole run on one
  read call.

**KPI.**

- Integration: `qemu_args` / `vfkit_args` argv assembly and the console protocol
  (sentinel framing, `parse_exit`) as unit tests; `console::tests` drives `run_console` against a scripted
  `Transport` and a real `RunControl` over genuine elapsed time (suspend/cancel/
  idle-vs-closed, #185).
- End-to-end: K1-K3 (`live_boot.rs`) were removed with the direct path in #483. Not yet
  re-proven through the daemon (#858).

---

## 2. Guest shares (`GuestShareTransport`)

**Purpose.** Present host directories to the guest as virtio-fs mounts, the same
`fsType = "virtiofs"` on both backends, for inputs (RO), outputs (RW), and the
secret share (RO).

```mermaid
flowchart LR
  subgraph host["host (per run)"]
    in["inputs dir (copied)"]
    out["outputs dir (empty)"]
    sec["secret dir (0600 files)"]
  end
  in -->|ShareSpec ro| T
  out -->|ShareSpec rw| T
  sec -->|ShareSpec ro| T
  T{"GuestShareTransport"}
  T -->|qemu| vd["virtiofsd + vhost-user-fs-pci<br/>--readonly enforces RO"]
  T -->|vfkit| vf["--device virtio-fs<br/>guest mount enforces RO"]
  vd --> G
  vf --> G
  subgraph G["guest"]
    gi["/run/sandy/inputs/NAME (ro)"]
    go["/run/sandy/outputs (rw)"]
    gs["/run/sandy/secrets (ro)"]
  end
  go -.->|teardown| collect["collect_outputs → DEST + envelope.outputs"]
```

**Decisions.**

- **virtio-fs everywhere, one guest config.** The guest statically mounts fixed
  tags (`sandy-inputs`, `sandy-outputs`, `sandy-secrets`) with `nofail`. qemu serves
  them with a `virtiofsd` daemon per share + a `vhost-user-fs-pci` device (9p was
  the original bug: the guest mounted virtiofs, qemu emitted `-virtfs`, the tag
  never resolved); vfkit serves virtio-fs natively.
- **Read-only at the host boundary (INV-1).** On qemu `--readonly` is passed to
  `virtiofsd`, so a guest-root remount-rw still cannot write the host dir; vfkit
  relies on the guest mount's `ro` (its virtio-fs device rejects a `,ro` arg). A
  write to an input fails `EROFS`.
- **Inputs copied, outputs collected.** Inputs are copied under their name into one
  fixed-tag share (fine for typical inputs; a no-copy/arbitrary-path variant is
  deferred, #82). Outputs are a writable share collected to the host dest at
  teardown and listed in `envelope.outputs`. Collection **skips symlinks** (a job
  dropping `out/x → /etc/shadow` neither leaks bytes nor plants a host-escaping
  link) and caps bytes/entries.
- **Fixed tags, not pooled.** A single fixed tag per channel lets the guest mount
  statically; it is what made the pooled-`sandy<N>` dynamic-mount model unnecessary.
- **Host staging base validated before use (CWE-732).** All three backends derive
  their per-run dirs from one host staging base
  (`temp_dir()/sandy`); `ensure_sandy_staging_base` creates it `0700`, or, if it
  already exists, opens it with `O_NOFOLLOW` and rejects it unless it is owned by
  the current uid with no group/world write bit. A bad base fails closed, never
  gets chmod'd/chowned back into shape.
- **A caller's `secret_dir` is re-checked by fingerprint, not trusted by path
  (CWE-367, #323).** `RunSpec::secret_dir` carries `(path, DirFingerprint)`, the
  `(dev, ino)` the caller validated before building the spec; `plan_shares`
  reopens it with `OwnedDir::open_matching`, refusing a same-uid, same-mode
  directory swapped in at that path since. See decision 13 in
  `docs/decisions/guest-shares.md`. This protects the staging reopen only: the
  later transport resolves `ShareSpec.host_dir` by path, so a path replacement
  after `plan_shares` returns remains a transport-level limitation.

**KPI.**

- Integration: `sandy-backend/tests/shares.rs`, a staged input/output reaches the
  real `qemu_args`/`vfkit_args` with the right tag and RO/RW flag (`--readonly` vs
  not), a missing host input fails closed, named + catch-all collection, the
  symlink-escape is skipped, and only the outputs share is writable.
- End-to-end: K4-K7 (input readable, write → `EROFS`, outputs collected, secret share
  read-only) were proven by `live_inputs.rs`, `live_outputs.rs` and `live_boot.rs`, removed
  in #483. Not yet re-proven through the daemon (#858).
- Unit: `sandy-backend/src/staging.rs`, a world-writable or symlinked base is
  rejected, an owner/mode mismatch is rejected, a clean self-owned base validates;
  `sandy/src/shares.rs::a_secret_dir_swapped_after_validation_is_never_staged_into`
  (adversarial, #323); `sandy-fsutil/src/secret.rs`'s
  `open_matching_refuses_a_same_uid_mode_substitute_swapped_in_at_the_path`.

---

## 3. Secret channel

**Purpose.** Deliver a named secret to the job as `$NAME` without it ever touching
argv, env, or the Nix store.

**Decisions.**

- **On-disk channel only (INV-1).** Each secret is staged to a `0600` file (atomic
  temp→fsync→rename) in a `0700` dir shared read-only at `sandy-secrets`; the guest
  login shell exports each file as its `$NAME`. A world/group-readable source is
  rejected, not staged. `validate_no_secret_leak` rejects a secret whose name is
  also set as a plain env var.
- **Caller-owned dir for refresh.** `RunSpec.secret_dir` lets the credential bracket
  stage into a dir it keeps rewriting mid-run (the share is the live virtiofs dir,
  so a rewrite is seen in-guest), the refresh re-delivery hook.

**KPI.**

- Integration: `stage/secrets.rs` unit tests (perms, atomic rename, wipe,
  world-readable rejection); `validate_no_secret_leak` tests.
- End-to-end: K8 (`live_boot.rs`) was removed in #483. Not yet re-proven through the daemon (#858).

---

## 4. Credential seam (`CredentialProvider`)

**Purpose.** Mint a short-lived, least-privilege forge token for a job, deliver it
in-guest, and revoke it at teardown. Jobs get no mid-run refresh (#483).

```mermaid
sequenceDiagram
  participant S as sandyd
  participant P as CredentialProvider
  participant B as VirtualizationBackend
  participant G as guest
  S->>P: mint(scope, ttl)
  P-->>S: Minted(token, expiry, handle)
  S->>S: stage token 0600 in cred_dir (secret_dir)
  S->>B: run (plan + secret_dir)
  B->>G: boot, then token exported as $GITHUB_TOKEN
  S->>P: revoke(lease) at teardown
```

**Decisions.**

- **Mint → stage → revoke bracket, fail-closed (INV-7).** sandyd mints through
  `CredentialBracket` before boot; a mint failure returns an infra fault with **no boot**. The
  lease is revoked on every path.
- **Trust root, not a shared server.** The provider is a GitHub App whose private
  key stays on the controller (`sandy cred github register/import/verify/deregister`);
  each job mints an installation token scoped to its repos/capabilities. The minted
  token is a secret, delivered over the secret channel (§3).
- **No mid-run refresh (#483).** The direct path's refresh thread (margin/tick, re-mint
  and rewrite of the live secret file) was removed with it. A job's token is minted once
  at Submit and lives for its TTL; the guest never sees the value on argv/console. The
  record of why it was built stays in `docs/decisions/credential-seam.md`.
- **Terminal record written once, after redaction (#322).** The Journal and its
  deferred terminal write were removed in #483. sandyd's `JobStore` row is the one
  terminal record; the bracket revokes on every terminal path before the envelope is stored.
- **`gc` sweeps a leaked `cred-*`/`verify-*` staging dir (#195).** The drop guard
  that removes `cred_dir`/the verify probe's temp dir runs on every normal exit
  and on panic, but not on SIGKILL or a crash before it runs; the sandyd prune
  behind `sandy gc` sweeps any such dir under the sandy staging base whose mtime is at
  least `MAX_TTL_SECS` old. The sweep is best-effort: a staging base that can't be
  validated or listed is logged and skipped, never blocking the prune's record
  eviction. Every GitHub API call (mint, revoke, uninstall, the permissions read)
  runs under a single wall-clock deadline, `CALL_DEADLINE = MAX_TTL_SECS / 2`,
  covering the whole call including whatever retries octocrab makes internally.
  The refresh-loop heartbeat of `cred_dir`'s mtime and `safe_heartbeat_tick` went
  with the refresh loop (#483). See decision 6 for the residual gap this doesn't close.
- **`cred_dir` is bound by fingerprint through mint and every refresh (CWE-367,
  #323).** A caller that stages a credential captures `cred_dir`'s `(dev, ino)` from the
  `OwnedDir` `private_staging_dir` returns before reducing it to a path.
  `mint_lease_checked` (and `refresh_once_checked`, kept in `cred.rs`) reopen `cred_dir` with
  `OwnedDir::open_matching` against that fingerprint instead of `mint_lease`'s/
  `refresh_once`'s plain owner/mode reopen, so a same-uid, same-mode directory
  swapped in at `cred_dir`'s path between validation and the mint is refused rather than silently receiving the token. See
  decision 13 in `docs/decisions/guest-shares.md`.
- **`delivery = proxy`: the host egress proxy holds the credential (Blocks 3 to 7, #949).** An identity profile with
  `delivery = proxy` stages nothing. The host proxy holds the host's mTLS runner certificate, mints one broker lease per
  credentialed route before it writes `READY` (a fetch failure means no `READY` and no hypervisor launch), and injects
  the token on plain-HTTP base-URL routes the guest chose (`/forge`, `/llm`). The CONNECT path never terminates TLS and
  no guest CA exists. A profile that does not opt in keeps the staged path above unchanged (INV-7). Broker side:
  [`../decisions/credential-broker.md`](../decisions/credential-broker.md).
  - **Lease lifecycle.** The lease scope is `{repositories, permissions}` (bare repository names, permission map). Every
    300 s the proxy revalidates each lease (`GET /v1/leases/{id}`, no upstream call). A `403` drops the credential at
    once and its routes answer `503`. A `404` or `410` drops it and re-mints on the same tick. A broker error keeps the
    credential only until its own expiry. A lease with under 600 s left is replaced by a mint with `supersedes`, and the
    broker releases the old one. Leases are requested for 3600 s and an answered expiry is capped to that. The proxy
    releases every lease (`DELETE`) on exit, best effort: if the broker rejects or does not answer the `DELETE`, the
    proxy logs the error (no lease id) and drops the lease entry anyway. It exits when its parent dies. `max_run_secs` is never set by sandyd:
    an attached run has no deadline, so the lease is bounded by the parent exit and the backend stop.
  - **No lease id in logs.** Log lines carry the route prefix and source, never a lease id, token, key or certificate.
  - **Write access** is derived from the lease scope, `scope.permissions.contents == "write"`, not from a separate
    envelope flag. No permissions, or `contents` absent or `read`, means read-only.
  - **Placement.** sandyd places the run only on a host that declares `egress_proxy`, `broker_credential_mint` and
    `proxy_credentials`. A host declares `proxy_credentials` only with a valid broker configuration, a `SANDY_CRED_CA`
    that names a readable PEM file of one or more valid certificates (the only roots the proxy trusts for the broker; a
    bundle is fine, the broker's root may sit anywhere in it, and an empty file or any malformed entry fails closed)
    and the egress proxy on a VM job. With no such host the
    Submit is refused.
  - **Refusals.** A Submit whose profile has `delivery = proxy` and that names `credential` or `secrets` is refused,
    since those are the channels that stage a credential into the guest.
  - **Known gaps.** An LLM-key lease needs a profile field that does not exist yet, so only the forge lease is wired
    from a profile. `pull_requests: write` is granted to the lease but the `/forge` write gate opens only on
    `contents: write`. A sibling repository under an `insteadOf` prefix the run holds no lease for fails closed (#980).
- **The daemon path reuses one bracket (#481).** `sandy::CredentialBracket` is the mint,
  renew and revoke lifecycle around one staged credential, with every provider call
  bounded. sandyd mints through it for a job that names `credential`, local dispatch only,
  and revokes on every terminal path; it does not refresh mid-run, since the host-executor
  copies the token at staging. See `docs/decisions/sandyd.md` decision 37.

**KPI.**

- Daemon path: kpi.md's KCRED1-KCRED7 (`crates/sandyd/src/credential.rs` and
  `crates/sandy/src/cred_bracket.rs` tests).
- Integration: `cred.rs` unit tests (`mint_lease` clamps TTL, stages 0600, revoke
  bracket, `should_refresh`);
  `mint_lease_checked_refuses_a_dir_swapped_in_after_validation` (adversarial,
  #323);
  `sandy-fsutil`'s `sweep_stale_staging_dirs` tests (sweeps a stale dir, keeps a
  fresh one, ignores an unrelated prefix, continues past an injected removal
  failure deterministically via `sweep_stale_staging_dirs_with`, supplemented
  by a real-filesystem-permission variant);
  `output.rs`'s `gc_json_keeps_swept_staging_dirs_out_of_evicted` /
  `gc_plain_text_evicted_count_excludes_swept_staging_dirs`; `cred_github.rs`'s
  `revoke_times_out_on_a_stalled_server` (drives the real adapter's `revoke`
  against a local listener that accepts and never responds, proving the call
  errors out at `call_deadline` rather than hanging). The supervisor tests (mint
  fails closed, deferred terminal write, `gc` of a stale `cred_dir`, heartbeat)
  were removed in #483 with the direct path.
- End-to-end: K10 and K14's credential scenario (`live_cred.rs`) were removed in #483
  and are not yet re-proven through the daemon (#858); K11 (`live_refresh.rs`) is
  retired. Adapter-live (real App): `cred_e2e.rs` /
  `sandy/tests/cred_github_live.rs`, operator-gated.

---

## 5. Egress

**Purpose.** Give the guest one network path, a per-run host proxy that applies an allow-list, and no other.

**Decisions.**

- **No guest NIC (#483).** qemu always passes `-nic none` (without it qemu adds a user-mode NAT NIC), and
  `vfkit_args` emits no `virtio-net` device. The guest reaches the host only over virtio-fs and vsock. The opt-in
  NIC profile (`SANDY_NETWORK=nic`, `SANDY_TAP`, #602) and the tap and nftables boundary of #29 are removed
  ([`../decisions/egress-proxy.md`](../decisions/egress-proxy.md) decision 7). A routable guest is the backlog item #677.
- **The egress proxy is the boundary (#360).** `sandy-agent egress-relay` serves `127.0.0.1:3128` in the guest and
  sets `HTTP(S)_PROXY` for the job. Each CONNECT crosses vsock to a per-run host proxy that the backend owns beside
  `virtiofsd`. The proxy matches the target name or IP and port against the allow-list before any resolution,
  resolves names host-side, refuses loopback and host-local addresses, and refuses private addresses the allow-list
  does not name. A proxy that fails to start or dies mid-run is band 3. Full record:
  [`../decisions/egress-proxy.md`](../decisions/egress-proxy.md); live KPIs:
  [`kpi.md#planned-egress-proxy`](kpi.md#planned-egress-proxy).
- **Host-destined traffic (#376).** With no NIC there is no IP path from the guest to the host. The qemu leg still
  reaches host `AF_VSOCK` listeners (see the adversarial pass in the decision record).
- **A process job has no boundary.** A dispatch that carries an egress policy to a process job is refused
  (`EgressPolicyUnsupported`), never run unfiltered (A1, #483).
- **Credential routes on the proxy (`delivery = proxy`).** Beside CONNECT the proxy serves plain-HTTP base-URL routes on
  `127.0.0.1:3129` in the guest (relayed over vsock) and adds the credential on the host side. `/forge` rules: git
  `info/refs?service=git-upload-pack` and `git-upload-pack` always; the `git-receive-pack` pair only when the lease has
  `contents: write`; REST (`/forge/api/repos/<owner>/<repo>/...`, only for the run's targets) `GET` and `HEAD` always, and
  `POST`, `PUT`, `PATCH`, `DELETE` only with write, other methods `405`. GraphQL and any other path `403`. An absolute
  URI, a non-loopback `Host` or a path trick (backslash, empty or dot segments, an encoded `.`, `/`, `\`, `%` or control byte) is `400`. The upstreams are pinned
  (`github.com`, `api.github.com`); a redirect answers `502` and is never followed; the guest's `Authorization`,
  `Proxy-Authorization`, `Cookie` and `Host` are stripped. Lease lifecycle: section 4.
- **Egress policy for a profile run.** A profile's `egress_preset` (registry file `SANDY_EGRESS_PRESETS`) supplies the
  allow-list; a Submit may only narrow it, and a rule outside the preset is refused. This holds for any profile that
  names a preset, staged or `delivery = proxy`. For a `delivery = proxy` run, when neither a preset nor the Submit
  supplies an allow-list the run gets deny-all egress, so the proxy that holds the lease always runs. A job with no
  profile, or a profile with no `egress_preset`, keeps the free-form `--allow`.
- **Teardown order.** The backend stops the hypervisor first, then the proxy. A credentialed proxy gets SIGTERM and a
  bounded grace (two broker calls per lease plus a margin; 30 s for the one forge lease) to `DELETE` its leases, then
  SIGKILL. A proxy with no credentials is killed at once.
- **Superseded:** the guest-scoped nftables forward ruleset, its `input` chain (#376) and the macOS no-op
  (`egress.md` decisions 1, 1a and 2). `to_nftables`, `plan_egress` and `validate_egress_hosts` remain as
  unreferenced library functions; no production applier is left.

**KPI.**

- Integration: `qemu_args_never_emit_a_nic` and `vfkit_args_never_emit_a_nic` (NN1 in `kpi.md`); the `egress` unit
  tests for the remaining host-wide translation, apply-failure-fails-closed (over `FakeApplier`). The fake-backed
  `cli_jobs` egress and warning tests were removed in #483 with the direct path.
- End-to-end: K13 (`live_egress.rs`, real nftables around a boot) is retired (#483): the guest NIC profile is
  removed and `--allow` through the egress proxy (KP rows, not yet re-proven through the daemon, #858) is the only
  network path.

---

## 6. Result envelope + classification

**Purpose.** Turn a physical `Outcome` into the locked `ResultEnvelope` and a
process exit band that agree (INV-11).

```mermaid
flowchart TD
  o["Outcome"] --> q0{"booted &amp;&amp; no transport_error?"}
  q0 -- no --> b3["Band 3, infra fault, retryable (INV-7)"]
  q0 -- yes --> q1{"timed_out?"}
  q1 -- yes --> b1t["Band 1, task fault"]
  q1 -- no --> q2{"guest_exit"}
  q2 -- "Some(0) + outputs Complete" --> b0["Band 0, succeeded"]
  q2 -- "Some(0) + required missing" --> b1m["Band 1, task fault"]
  q2 -- "Some(nonzero)" --> b1["Band 1, task fault"]
  q2 -- "None" --> b3
  plan["invalid plan (pre-boot)"] --> b2["Band 2, invalid plan, no record, no boot"]
```

**Decisions.**

- **Locked envelope.** `status` / `retryable` / `exit_code` are authoritative and
  cross-checked (INV-11): band 3 (infra) is the only retryable band; an invalid
  plan is band 2 with no job record and no boot (the silent-run guard).
- **A dead egress proxy is band 3 (#360).** A backend that finds the run's egress
  proxy exited before it killed it returns `BackendError::EgressProxyDied { status,
booted, guest_exit }`. It is band 3 and retryable whatever the guest exit, so a guest that
  exited 0 without its network never reads as `succeeded`; the envelope message
  names the proxy's exit status and the guest exit. A backend with no proxy support
  refuses a `RunSpec` that carries an egress policy before boot (band 3, no boot).
  Design: [`../decisions/egress-proxy.md`](../decisions/egress-proxy.md) decision 3.
- **Outputs populated.** After a successful run the executor lists each declared
  output's collected files as `OutputRef`s (`<name>/<rel>` named, `<rel>`
  catch-all), independent of the host dest. Provenance (`Provenance.template_store_path`)
  remains a placeholder.
- **Two renderings.** `-o plain` (default, human, lists outputs) and `-o json` (the
  full serialized envelope) stay in lock-step through the `format_*` helpers.
- **Non-fatal faults surface as `warnings`.** A fault that must not fail an
  otherwise-successful run (e.g. a credential revoke failing at teardown, L-12)
  is named in `warnings: Vec<String>`. The field was introduced in schema `2`;
  the current envelope is schema `4` (below), and old records still deserialize
  (`#[serde(default)]`) — never just a log line.
- **Envelope receipts v1 (#361).** `ResultEnvelope.receipt: Option<AuditReceipt>`
  (schema `3`, `None` on a pre-`3` record) is audit lineage split by who
  observed each field — an auditor never takes the guest's claim as a host
  fact, following from the attacker model (`#357`, [above](#attacker-model)).
  Distinct from the existing `ResultEnvelope.receipts: Vec<Receipt>` (side-effect
  receipts, e.g. a GitHub PR); the names are intentionally close, the types are not.
  `None` on an invalid-plan run (no `Running` record was ever written) and on
  `kill`'s synthetic cancellation (no backend run to observe).
  - `host_observed` (the guest cannot influence these): `who` (the submitter
    cap's verified `scope.peer` with `authenticated: true`, the local uid
    with `authenticated: false`, or, for a job the broker submitted for an API
    client, `broker:<client_id>` with `authenticated: false` (the broker asserts
    the id and nothing verifies it, #888, `sandyd.md` decision 39) — today never
    verified: no run path yet derives a verified submitter cap, tracked in
    #413); `what`
    (job id, template ref, and `Option`s for a resolved store path and a
    manifest digest — both `None` today, honestly, rather than an empty-string
    placeholder: no run path threads a resolved store path or a manifest
    object this far yet); `where` (the backend kind — `"qemu"`/`"vfkit"`
    derived from `SandboxKind` + the run's `EgressOs`, `"process"` for the
    process backend — plus `Option`s for a dispatching executor's host id/mesh
    IP, `None` until sandyd dispatch-core exists); `credential` (provider,
    `Scope`, mint/refresh/revoke timestamps, and whether revoke succeeded —
    never the token, `None` for a non-credentialed run); `egress` (`enforced`/
    `unenforced` plus a reason when unenforced, read from the SAME
    `EgressOutcome` that already drives the enforce/revert bracket above — not
    a second copy of the logic, and shared with #358's warning; the allow-list
    actually applied, `None` when nothing was; `attempts`, reserved and empty
    until #375); `timing` (boot start, an `Option` job-start that is `None`
    today since no backend reports that moment, and teardown).
  - `guest_reported` (a hostile guest can shape these): the exit code
    (mirroring `ResultEnvelope.exit_code`) and collected output names/sizes.
  - Content digests (#373, schema `4`, opt-in via `--digests`): the
    backend hashes each staged input (`host_observed.input_digests`, computed on
    the staged copy before boot) and each collected output
    (`guest_reported.outputs[].sha256`, hashed in the same pass as the copy),
    one sha256 per regular file at its logical path. A symlink or special file
    is recorded as skipped (`guest_reported.skipped_outputs`, reason `symlink` or
    `non_regular`), not omitted. Off, no digest key is serialized and nothing is
    hashed. The collection ceiling stays a hard error, so no entry is dropped
    under it. The staging dirs are wiped at teardown, so the backend reports the
    digests through `Outcome.digests`.
  - Out of v1, tracked: signing (#374), filling `egress.attempts` from the #360
    proxy (#375).

**KPI.**

- Integration: `result.rs` `classify_outcome` tests (all bands incl. timeout +
  required-missing) and the schema-bump regressions
  (`an_old_schema_v1_record_with_no_warnings_key_deserializes_to_empty`,
  `an_old_schema_v2_record_with_no_receipt_key_deserializes_to_none`) and
  `envelope_wire_keys_are_snake_case` (asserts the receipt's nested `where`
  wire key, never `location`) and the digest regressions
  (`an_old_schema_v3_receipt_with_no_digest_keys_deserializes_to_none`,
  `a_receipt_without_digests_serializes_no_digest_keys`,
  `digests_on_hashes_each_collected_file_by_logical_path`,
  `digests_the_staged_copy_with_known_vectors`);
  `output.rs` format tests (default plain, both formats carry outputs and
  `both_formats_carry_warnings`).
- The fake-backed supervisor tests (`cli_jobs` band tests, the receipt and egress-receipt
  tests, console redaction, revoke-failure warning) were removed in #483 with the direct
  path. `classify_outcome` stays unit-tested in `result.rs`. Re-proving the bands, receipt
  and redaction through sandyd and the executor is #858.
- End-to-end: the live tests that asserted the envelope (`live_e2e.rs`, K9, K14) were
  removed in #483, not yet re-proven through the daemon (#858). The receipt is not
  yet asserted on a real boot (`kpi.md`'s "Not yet a KPI").
- **Signing receipts relayed from remote executors (decision 6, #374).**
  Design-only (`docs/decisions/result-classification.md` decision 6): a
  per-executor Ed25519 signature plus a `sandyd` countersignature, answering
  #374's key/format/countersign questions with an adversarial pass.
  Implementation is `#472`, blocked by `#413` (no relay path exists to sign
  until a dispatched job's receipt is persisted at all). Stays out of
  `kpi.md`'s live matrix until #472 lands and is asserted on a real boot.

---

## 7. Journal (removed in #483)

The Journal (`$SANDY_HOME/jobs/*.json`, the flock files, `reconcile_job`, the
`JobRecord` schema) was deleted with the direct execution path in #483. sandyd's
`JobStore` (sqlite) is the only job record: its row is written `Pending` before
dispatch (INV-6) and terminal with the envelope, and `sandy ls/status/wait/kill/gc`
are control-RPC calls to it (the CLI no longer reconciles anything). The history of why the Journal was built is in
[`../decisions/journal.md`](../decisions/journal.md), now superseded.

**KPI.**

- Daemon path: sandyd's `store.rs` tests and `crates/sandy-cli/tests/daemon_verbs.rs`
  (the verbs over a scripted daemon), `daemon_e2e.rs` (over a real `sandyd`).
- End-to-end: K3 (`live_boot.rs::cli_lifecycle_over_a_real_job`) was removed in #483,
  not yet re-proven through the daemon (#858).

---

## 8. MCP frontend (`sandy-mcp`)

**Decisions** ([`sandyd.md`](../decisions/sandyd.md) decision 25, #585):

- MCP is a thin layer over the broker API, never over the control RPC. A test fails the build if `sandy-mcp` reaches `sandy-control-proto`. Invariant: layering of decision 7.
- One tool call makes one API request: no retry, no redirect, no state.
- No tool argument or result carries a secret. A guard refuses secret-named fields and token-shaped values in arguments and withholds a result or error that holds one. Invariant: O8 of #585.
- The client accepts a loopback `http` broker URL only, since it has no TLS backend.
- One conformance script (`tests/conformance/script.json`) runs against two targets: the in-memory fake broker (tier-2) and the real `sandyd` + `sandy-broker` + qemu guest (tier-3, `live_broker.rs`, feature `live`). The live target needs `SANDY_LIVE=1` on a Linux/KVM host (3 of 3 runs passed on a Linux/KVM build host on 2026-11-10). It names `skip_tools` for what its stack cannot serve (the job steps, which need a job host, and `link_environment`), runs the credential bracket through the stub trust root (#733, cargo feature `stub-trust-root`), and its service answers a bare HTTP status line because the host's readiness probe is HTTP-only (#732). A target overrides `fixtures` only (profiles, manifest, Ready timing, `skip_tools`) and reads no broker state. The live target uses the generic base guest, so sandy core holds no code or image specific to one service.

**KPI:** rows KMCP1 to KMCP9 in [`kpi.md`](kpi.md).

## 9. Environments (`EnvironmentStore`)

**Decisions** ([`sandyd.md`](../decisions/sandyd.md) decision 26, #587):

- An environment outlives any boot, so its state lives in a `sandyd` SQLite table beside `jobs`, not in the per-job record. Invariant: INV-6 (nothing launches before a record exists).
- The store only records state and refuses illegal moves (`Provisioning`, `Ready`, `Stopped`, `Failed`, `Deleted`). A driver turns a move into a VM action. Resume re-enters `Provisioning`, so Ready always means a probe passed.
- `request_id` lives as long as the row, deleted rows included: a retry returns the same environment, never a new one.
- A level-triggered `EnvironmentDriver` converges the boxes an `EnvironmentBackend` runs to the rows: launch, probe to `Ready`, fail on a failed probe or a timeout, and kill any box that no live row names. It is also the restart reconciler (decision 28).
- An opt-in, trusted-only process backend (`SANDY_ENV_BACKEND=process-insecure`, decision 29) runs the service as a host process group with a cleared environment and no isolation. A failed group kill keeps the entry so a later kill retries.
- An idle-stop lease (decision 30) stops a `Ready` environment with no owner-visible use or backend-reported connection (#645) for `SANDY_ENV_IDLE_TIMEOUT_SECS`; off by default. `vm-qemu` refuses the setting (decision 34) until the bridge reports connections.
- The VM backend (decision 31) holds one agent-mode `VirtualizationBackend::run` per environment. `SANDY_ENV_BACKEND=vm-qemu` (decision 34, Linux only) wires it into `sandyd` with an agent-link relay and a loopback bridge that makes the environment Ready. A Ready VM environment cannot be linked yet: pairing in VM mode has no owner (#590).
- `SANDY_ENV_BACKEND=vm-vfkit` (decision 35, macOS only) composes the same backend over `VfkitBackend::with_service_socket`: one hashed socket path per environment under the private staging base, and the bridge starts when the agent link comes up. Both backends sweep orphaned VMs once at construction.
- Mesh join (decision 36, proposed, #671) is an alternative to the host bridge. `sandy-environment::mesh` sequences setup and teardown over generic seams: the caller picks the name, the key is minted just before boot, `.ready` is written last, a failed step expires the key (a failed expiry is carried, not reported burned), teardown stops the VM and expires the key before the node delete and a failed node delete keeps the record, and no key text reaches an error or log. Nothing is specific to one service; deployment routes plug in through `GuestHooks`. Sequencer only; nothing is wired into `sandyd`.

**KPI:** rows KENV1 to KENV26 in [`kpi.md`](kpi.md).

## Testing: integration vs end-to-end

The two tiers are deliberately separate, and a subsystem's KPI names tests from each.

### Integration tests (tier-2, CI)

No hypervisor; run on every PR via `nix build .#checks.<sys>.test` and measured by
the `coverage` check. They prove **wiring and classification**: the pure argv
assemblers, the staging/collection functions, the egress ruleset generation, the
credential mint/stage/revoke bracket, and sandyd and the executor over `FakeBackend`.
A live scenario is **never** counted green from a fake (INV-S9), `FakeBackend`
proves the plumbing, not the boot.

- Location: in-crate `#[cfg(test)]` units, plus `sandy-cli/tests/daemon_verbs.rs`,
  `sandy-backend/tests/shares.rs`, `sandy-cli/src/output.rs` tests.
- Run: `nix develop -c cargo nextest run` (or `nix flake check -L` for the full gate).

### End-to-end tests (tier-3, live)

A real guest boots. Behind the `live` cargo feature (off by default, so CI and
`nix flake check` never run them) and refusing off-matrix rather than skip-greening
(INV-S9). They prove the system **behaves**: the full workflows end to end.

| Test file                                                                          | Proves (KPI)                                                                                    |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `live_boot.rs`, `live_inputs.rs`, `live_outputs.rs`, `live_e2e.rs`, `live_cred.rs` | removed in #483 with the direct path (K1-K10, K14); not yet re-proven through the daemon (#858) |
| `live_daemon_pipeline.rs`                                                          | K1-K3, K9 and K14 without a credential, through `sandyd` and `sandy-host-executor` (qemu, #858) |
| `live_refresh.rs`, `live_egress.rs`                                                | removed in #483; K11 (mid-run refresh) and K13 (nftables NIC allow-list) retired                |
| `cred_e2e.rs`, `sandy/tests/cred_github_live.rs`                                   | the real GitHub App adapter (operator-gated)                                                    |

Run on a host with a hypervisor, e.g. on Apple silicon:

```sh
nix shell nixpkgs#vfkit -c \
  env SANDY_LIVE=1 cargo nextest run -p sandy-cli --features live
```

The real-App adapter tests need a registered trust root
(`SANDY_CRED_LIVE_TRUST_ROOT`) and are operator-gated.

## Test discipline: functional red before green

A compile-red → green transition proves nothing on its own: a test that only
fails because the API doesn't exist yet (a compile error, or a stub panicking
on `unimplemented!()`) hasn't exercised any behavior, so making it pass by
filling in the implementation never demonstrated the test would catch a
regression.

- **Compile-red is a valid _first_ red for an absent boundary.** A test against
  a function, trait, or wire type that doesn't exist yet fails to build, or
  builds and panics on `unimplemented!()`. That's the correct starting point
  when the contract itself hasn't landed.
- **Once the signature exists, red must become functional before green.**
  Iterate the test against a stub or a deliberately wrong implementation until
  it fails for a real reason — an assertion comparing actual behavior, not a
  missing symbol or a panic from an empty body. Only then make it pass.
- **ATDD outer loop, TDD inner loop.** An acceptance test starts red-for-
  absent-contract (the seam isn't built yet), then functional-red at the
  contract boundary once it is. Each slice inside that loop gets its own
  functional-red before its own green.
- **Record the functional red.** A comment, or a mutation/stub note, in the
  test (or its commit) states what it failed on before passing, so a reviewer
  — human or bot — can tell a real regression test from one that went straight
  from "doesn't compile" to "passes."

**Example (#272).** `live_m2_cross_machine.rs` scaffolded its two tests as
deliberately `unimplemented!()`-bodied, since `sandy-executor-proto` (#263)
hadn't landed yet when it was written — that panic was the valid first red for
a contract that didn't exist. Once the crate landed and the bodies got filled
in for real, the discipline required one more step before green: each test had
to first fail on its own assertion (the cross-machine peer-message exchange
didn't happen, or happened wrong) against a stub or partial implementation,
proving the test would actually catch that failure — not jump straight from
`unimplemented!()` to a passing run.
