# Proxy credential injection: spec

Source decision: [`../../decisions/operator-egress-policy-and-telemetry.md`](../../decisions/operator-egress-policy-and-telemetry.md)
(accepted 2026-12-19). Requirements: [`proxy-credential-injection-proposal.md`](proxy-credential-injection-proposal.md) §3.
Invariants every block inherits: [`invariants.md`](invariants.md).

## Design amendments

Grounded deviations from the decision note, found while verifying the code. They supersede the note.

- **A1. Revalidate, do not re-mint, every 300 s.** The note says the proxy "re-asks the broker" every 300 s. A re-mint
  every 300 s creates a GitHub installation token per call. The broker therefore gets `GET /v1/leases/{id}`, which
  re-runs policy, lockout and revoked checks with no upstream call. The proxy re-mints only when the lease has under
  600 s left (Block 2, REQ-5).
- **A2. A shared client crate, not a second copy.** Sandy already has a live mode B client, `crates/sandy/src/cred_broker.rs`
  (`BrokerCredentialProvider`, over mTLS with `POST`/`DELETE /v1/leases`). The proxy must not depend on the whole `sandy`
  crate. Block 3 extracts a `sandy-broker-client` crate that both use.
- **A3. LLM keys come from broker sources that exist.** The broker has `github`, `kv` and `openrouter` sources and no llm-gateway
  source, and infra's gateway has only static requestors. The first slice delivers provider keys through `kv` or
  `openrouter` and leaves the gateway to a later package (owner answer, 2026-12-19).
- **A4. Presets apply where a profile is named.** Identity profiles exist for environments today. Job submit has no profile
  field and no submitter class (owner answer: do not add one here). Profile-less jobs keep free-form `--allow`. Whether
  `SubmitRequest` gains a `profile` field is open item OI-2.
- **A5. Policy stays `(spiffe_id, target)`.** "A host certificate may request any profile" holds because a profile resolves
  to a `target` plus narrowing in `sandyd`, and the broker rule is per host per target (owner answer). The broker gets
  run id and profile as audit and lease-record fields only. The lockout stays per runner (D10).

## Block index

| #   | Block                                                                    | Runs on           | Depends on | Write-set                                                                                                                                                                                                                          | Satisfies                  |
| --- | ------------------------------------------------------------------------ | ----------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| 0   | Broker Rust tests gated in CI                                            | credential-broker | -          | broker:.github/workflows/pr.yaml, broker:flake.nix                                                                                                                                                                                 | REQ-6                      |
| 1   | Broker lease request carries run id, profile, traceparent                | credential-broker | 0          | broker:crates/broker/src/server.rs, broker:crates/broker/src/audit.rs                                                                                                                                                              | REQ-6                      |
| 2   | Broker revalidate endpoint, supersede, per-runner lockout                | credential-broker | 1          | broker:crates/broker/src/server.rs, broker:crates/broker/src/source.rs, broker:crates/broker/src/openbao/lease_store.rs, broker:crates/broker/src/revalidate.rs                                                                    | REQ-5, REQ-6               |
| 3   | Shared broker client crate                                               | sandy             | -          | sandy:crates/sandy-broker-client/, sandy:crates/sandy/src/cred_broker.rs                                                                                                                                                           | REQ-2                      |
| 4   | Proxy credential source                                                  | sandy             | 3          | sandy:crates/sandy-egress-proxy/src/credential.rs, sandy:crates/sandy-egress-proxy/src/llm.rs, sandy:crates/sandy-egress-proxy/src/main.rs, sandy:crates/sandy-egress-proxy/src/lib.rs, sandy:crates/sandy-egress-proxy/Cargo.toml | REQ-1, REQ-2, REQ-4, REQ-5 |
| 5   | Proxy forge route and guest git exports                                  | sandy             | 4          | sandy:crates/sandy-egress-proxy/src/forge.rs, sandy:impls/agent/src/egress_relay.rs                                                                                                                                                | REQ-3                      |
| 6   | Profile fields and egress preset registry                                | sandy             | -          | sandy:crates/sandy/src/identity_profile.rs, sandy:crates/sandy/src/egress_preset.rs, sandy:crates/sandyd/src/submit_egress.rs                                                                                                      | REQ-7, REQ-8               |
| 7   | Daemon and executor wiring, opt-in per profile                           | sandy             | 5, 6       | sandy:impls/vm/src/egress_proxy.rs, sandy:crates/sandyd/src/operator_values.rs, sandy:crates/sandy-host-executor/src/dispatch.rs, sandy:crates/sandyd/src/credential.rs                                                            | REQ-1, REQ-2, REQ-8, REQ-9 |
| 8   | Infra: broker enabled, sandy host policy, provider key sources, diagrams | infra             | 1, 2       | infra:k8s/apps/credential-broker/values.yaml, infra:tf/eu-sk-ba5/20-apps-openbao-config/credential-broker.tf, infra:README.md                                                                                                      | REQ-2, REQ-11              |
| 9   | Sandy docs reconciliation                                                | sandy             | 7          | sandy:docs/decisions/credential-broker.md, sandy:docs/architecture/spec.md, sandy:docs/decisions/egress-proxy.md                                                                                                                   | REQ-11                     |
| 10  | Infra: OTLP sandyd producer (gated on pipeline applied)                  | infra             | -          | infra:k8s/apps/telemetry/values.yaml                                                                                                                                                                                               | REQ-10                     |
| 11  | sandyd run span, capped events, OTLP export                              | sandy             | 7, 10      | sandy:crates/sandyd/src/telemetry.rs                                                                                                                                                                                               | REQ-10                     |
| 12  | Live end-to-end acceptance                                               | sandy             | 2, 7, 8    | sandy:crates/sandy-cli/src/bin/live_proxy_credential.rs                                                                                                                                                                            | REQ-1, REQ-5               |

Write-sets are disjoint within each wave. `Cargo.lock` and generated files are excluded from write-sets and merge serially
(see `agent-methodology.md`). Capability gate: Block 11 starts only when the infra OTLP pipeline is applied (Block 10 is the
producer entry, not the pipeline).

Where two blocks cannot be made disjoint, order them with a `Depends on` edge, or declare the same `Coordination channel:` line in
both blocks (a marker only; the executor runs the channel). Blocks 1 and 2 share the broker's `server.rs` seam and are ordered by an edge.

**Destination:** issues · from the stated default (`references/work-packages.md`)

## Decomposition depth

**Dialed rung:** modules · **Scope:** sandy, credential-broker, infra
· **Given by:** the user, via invocation arg `--depth` and the scope question (2026-12-19)

## Acceptance by rung

| Rung       | Acceptance criteria (ATDD)                                                                                                                                                                                                                                                           |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| interfaces | The broker lease API v2 (request fields, `GET /v1/leases/{id}`, `supersedes`), the proxy stdin envelope, the `/forge` route contract, the preset registry file format and the profile fields are each specified below, and a contract test per interface passes against a fake peer. |
| modules    | Each block's verification and adversarial tests pass, and the live acceptance (Block 12) shows a profile-delivered run with no credential in the guest or on the host filesystem, a revoked runner failing within one refresh, and a preset refusing a new host.                     |

## Interface contracts

**Broker lease API v2** (Blocks 1, 2; additive to today's `POST /v1/leases`, `DELETE /v1/leases/{id}`):

- `POST /v1/leases` body gains `run_id` (1 to 64 chars of `A-Za-z0-9_-`), `profile` (the profile-name grammar of
  `identity-profiles.md`, or empty) and `supersedes` (a lease id owned by the same `spiffe_id` and profile). Header
  `traceparent` (W3C) is accepted next to `x-trace-id`. A body without the new fields behaves as today.
- The broker mints the new lease first, then releases the superseded one. A failed upstream release of the old lease
  locks the runner. The lockout key is `sha256(spiffe_id)`, as today, whatever the profile. A SPIFFE id that contains a NUL byte is refused.
- `GET /v1/leases/{id}` returns `200 {"lease_id","expires_at","state":"active"}` after re-running policy for
  `(spiffe_id, target)`, the lockout check and the revoked check. It makes no upstream call. `403 {"reason":"runner-locked|policy-denied"}`,
  `404` for an unknown lease or one owned by another identity, `410` for revoked or expired.
- Audit events add `run_id`, `profile` and the `traceparent` trace id. Never a token, key or certificate.

**Proxy stdin envelope** (Blocks 4, 7; extends today's `{"allow","llm_routes"}`): adds
`"credentials": {"broker_url","ca_path","client_cert_path","client_key_path","run_id","profile","routes":[{"prefix","source","target","scope"}]}`.
Paths, never values. The proxy reads the key file once and zeroizes the bytes. A malformed envelope exits without `READY`.

**Forge route** (Block 5): the guest sets `url.http://127.0.0.1:3129/forge/git/.insteadOf https://github.com/` scoped per target
through `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, `GIT_CONFIG_VALUE_n`. The proxy maps `/forge/git/<owner>/<repo>[.git]/...` (suffix optional) to
`https://github.com/<owner>/<repo>[.git]/...`, keeping the suffix as sent and `/forge/api/...` to `https://api.github.com/...`. Allowed: for git,
`GET info/refs?service=git-upload-pack`, `POST git-upload-pack`, and the `receive-pack` pair only when the scope has
`write`. For REST, `/repos/<owner>/<repo>/...` of a target in the run's scope, with an explicit method allow-list: `GET` and `HEAD` always; `POST`, `PUT`, `PATCH` and `DELETE` only when the scope has `write`. Other methods answer `405`. `/graphql` and every other path answer `403`.

**Preset registry** (Block 6): `SANDY_EGRESS_PRESETS` names a JSON file `{"presets":[{"name","allow":["host:port",...]}]}`,
loaded at daemon start with the same file rules as `SANDY_PROFILES` (regular file, at most 1 MiB, daemon user, `0600`, not a
symlink). A profile gains `egress_preset` (optional) and `delivery` (`staged` default, or `proxy`).

## Block 0: Broker Rust tests gated in CI

**Purpose.** The broker's Rust tests (about 4.2k lines in `crates/broker/tests/`) run in no CI step, and `buildRustPackage`
sets `doCheck = false`. Every later broker block needs a gate that fails on regression.
**Architecture.** Add a `cargo nextest` (or `cargo test`) step to the flake checks and to `pr.yaml`, run through the Nix dev shell.
**Interfaces.** Input: the existing test suite · Output: a CI job that fails on a failing broker test · Config surface: none.
**Satisfies:** REQ-6.
**Blocked by:** none
**Blocks:** 1

Verification (positive) tests:

| Test                      | Setup / Inject                          | Expected result                             |
| ------------------------- | --------------------------------------- | ------------------------------------------- |
| Existing suite runs in CI | Open a PR touching nothing in `crates/` | The new job runs the whole suite and passes |

Adversarial (negative) tests:

| Test                       | Setup / Inject                                | Expected result                                                              |
| -------------------------- | --------------------------------------------- | ---------------------------------------------------------------------------- |
| A broken test fails the PR | Push a commit that makes one broker test fail | The CI job is red and the PR cannot merge (assert the failure is observable) |

## Block 1: Broker lease request carries run id, profile, traceparent

**Purpose.** The broker can attribute every lease to a run and a profile and join its audit to sandy's span.
**Architecture.** Extend the request struct in `server.rs`, validate the new fields, read `traceparent`, extend `AuditEvent` in `audit.rs`.
**Interfaces.** Input: `POST /v1/leases` with `run_id`, `profile`, `traceparent` · Output: a lease and an audit line carrying them · Config surface: none.
**Satisfies:** REQ-6.
**Blocked by:** 0
**Blocks:** 2, 8

Verification (positive) tests:

| Test            | Setup / Inject                                              | Expected result                                                                   |
| --------------- | ----------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Fields recorded | Mint with `run_id=r1`, `profile=dev`, a valid `traceparent` | The audit line holds all three and the trace id equals the `traceparent` trace id |
| Legacy request  | Mint with none of the new fields                            | Succeeds as today, audit fields absent                                            |

Adversarial (negative) tests:

| Test                 | Setup / Inject                                                        | Expected result                                                        |
| -------------------- | --------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Hostile field values | `run_id` with newline, `profile` of 65 chars, malformed `traceparent` | `400`, nothing in the audit sink, no log line carries the raw value    |
| Secret in audit      | Mint a lease and scan the audit file                                  | No token, key or certificate bytes appear (assert the scan finds none) |

## Block 2: Broker revalidate endpoint, supersede, per-runner lockout

**Purpose.** The hinge: the broker can say "this runner may still hold this lease" without an upstream call, and a superseding
refresh releases the old lease.
**Architecture.** A `revalidate` module re-runs `decide()` and checks the lockout and revoked flags from the lease record.
`supersedes` is handled in the mint path after the new lease exists. The lockout key stays
`sha256(spiffe_id)`. `profile` and `run_id` go to the audit line and the lease record only, so locks written
before this change keep working with no migration. The broker refuses a SPIFFE id that contains a NUL byte (fail closed).
**Interfaces.** Input: `GET /v1/leases/{id}`, `POST` with `supersedes` · Output: status codes of the contract above · Config surface: none.
**Satisfies:** REQ-5, REQ-6.
**Blocked by:** 1
**Blocks:** 8, 12

Verification (positive) tests:

| Test                        | Setup / Inject                           | Expected result                                                                                             |
| --------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Revalidate without upstream | Active lease, fake upstream counts calls | `200`, upstream call count unchanged                                                                        |
| Supersede releases old      | Mint, then mint with `supersedes`        | Old lease revoked upstream once, new lease active                                                           |
| Lockout isolation           | Fail a release under profile A           | Profile B and the empty profile for the same runner get `403 runner-locked`; a different runner still mints |

Adversarial (negative) tests:

| Test                         | Setup / Inject                                        | Expected result                                                          |
| ---------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------ |
| Policy removed after mint    | Delete the rule, then revalidate                      | `403 policy-denied` on the next call                                     |
| Foreign lease                | Revalidate or supersede another identity's lease      | `404`, no state change                                                   |
| Supersede with wrong profile | `supersedes` names a lease of another profile         | `400`, old lease untouched                                               |
| Failed old release           | Fake upstream refuses the revoke                      | The runner is locked, new lease still returned, alert counter increments |
| NUL byte in SPIFFE id        | Lease request with a SPIFFE id that holds `0x00`      | Refused, no lockout key derived, no state change                         |
| Legacy lock still blocks     | Seed `lockouts/<sha256(spiffe_id)>` before the change | The runner gets `403 runner-locked` under any profile, with no migration |

## Block 3: Shared broker client crate

**Purpose.** One mTLS broker client for sandyd's staged path and the proxy's fetch path (design amendment A2).
**Architecture.** Move the HTTP, mTLS and lease types out of `cred_broker.rs` into `crates/sandy-broker-client`, add
`revalidate` and `supersedes`, and keep `BrokerCredentialProvider` as a thin wrapper over it. The client takes certificate and
key paths, reads the key once and keeps it in `Zeroizing` memory.
**Interfaces.** Input: broker URL, CA, certificate and key paths, lease request · Output: lease with a `Zeroizing` token, revalidate result · Config surface: none new.
**Satisfies:** REQ-2.
**Blocked by:** none
**Blocks:** 4

Verification (positive) tests:

| Test                       | Setup / Inject                                          | Expected result                    |
| -------------------------- | ------------------------------------------------------- | ---------------------------------- |
| Existing adapter unchanged | Run the current `cred_broker` tests against the wrapper | All pass without edits             |
| Mint, revalidate, release  | Fake broker over mTLS                                   | Each call returns the typed result |

Adversarial (negative) tests:

| Test                     | Setup / Inject                                 | Expected result                                        |
| ------------------------ | ---------------------------------------------- | ------------------------------------------------------ |
| Wrong client certificate | Fake broker rejects the handshake              | Typed error, no retry loop, no token in the error text |
| Debug output             | `format!("{:?}")` on a lease and on the client | Token and key bytes never print (assert redaction)     |

## Block 4: Proxy credential source

**Purpose.** The egress proxy fetches, holds, refreshes and drops credentials (REQ-1, 2, 4, 5).
**Architecture.** A `credential` module owns a map `route prefix -> lease`, built before `READY`. A fetch failure exits without
`READY`, so the backend never launches the hypervisor. A timer revalidates every 300 s. A refusal drops the credential at once
(routes then answer `503`). A broker error keeps the credential until its own expiry, then drops it. With under 600 s left it
mints a superseding lease. On every terminal path (run end, hypervisor launch failure, proxy shutdown signal) the proxy releases each lease it still holds with `DELETE /v1/leases/{id}`, best effort, then zeroizes. `llm.rs` route config gains a `source` variant beside `secret_file`. The proxy environment stays
`env_clear()` plus `PATH`.
**Interfaces.** Input: the stdin `credentials` envelope · Output: a header value per request for a route, or a refusal · Config surface: refresh 300 s and early re-mint 600 s as constants.
**Satisfies:** REQ-1, REQ-2, REQ-4, REQ-5.
**Blocked by:** 3
**Blocks:** 5

Verification (positive) tests:

| Test               | Setup / Inject          | Expected result                                        |
| ------------------ | ----------------------- | ------------------------------------------------------ |
| Fetch before READY | Fake broker             | `READY` appears only after the first lease arrives     |
| Refresh cadence    | Fake clock, 300 s steps | One revalidate per step, zero mints until 600 s remain |
| Early re-mint      | Lease with 500 s left   | A superseding mint, then use of the new token          |

Adversarial (negative) tests:

| Test                 | Setup / Inject                                                              | Expected result                                                                     |
| -------------------- | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| Broker down at start | Fake broker refuses connections                                             | Proxy exits without `READY`, hypervisor never launched                              |
| Revoked mid-run      | Revalidate returns `403`                                                    | Credential dropped, next request `503`, never forwarded with the stale token        |
| Broker error mid-run | Revalidate returns `500`                                                    | Credential kept until expiry, then dropped                                          |
| Secret exposure      | Run the proxy, scan its environment, argv, log output and the run directory | No token and no key bytes anywhere (assert the scan finds none)                     |
| Guest auth header    | Guest sends `Authorization: Bearer forged`                                  | Stripped, never reaches the upstream                                                |
| Lease release        | Run ends, hypervisor launch fails, proxy gets a stop signal                 | Fake broker sees `DELETE /v1/leases/{id}` for each held lease, then no bytes remain |

## Block 5: Proxy forge route and guest git exports

**Purpose.** `git` and REST access to the run's repositories with no credential in the guest.
**Architecture.** `forge.rs` implements the route contract above on the existing listener. The relay in `egress_relay.rs`
exports the `GIT_CONFIG_*` variables beside the LLM base URLs. The upstream is pinned, redirects are refused, request and
response bodies are never logged.
**Interfaces.** Input: guest HTTP on `127.0.0.1:3129/forge/...` · Output: forwarded request with injected `Authorization` · Config surface: the run's target list and `write` flag from the envelope.
**Satisfies:** REQ-3.
**Blocked by:** 4
**Blocks:** 7

Verification (positive) tests:

| Test                  | Setup / Inject                                              | Expected result                                 |
| --------------------- | ----------------------------------------------------------- | ----------------------------------------------- |
| Clone                 | Guest `git clone` of an in-scope repo against a fake GitHub | Succeeds, fake sees an injected `Authorization` |
| Clone without `.git`  | `git clone https://github.com/<owner>/<repo>` in scope      | Succeeds, proxy keeps the suffix as sent        |
| Push with write scope | `git push` with `write=true`                                | Reaches `receive-pack`                          |

Adversarial (negative) tests:

| Test                           | Setup / Inject                                                                          | Expected result                   |
| ------------------------------ | --------------------------------------------------------------------------------------- | --------------------------------- |
| Other repository               | Clone `other/repo`                                                                      | `403`, upstream receives nothing  |
| GraphQL                        | `POST /forge/api/graphql`                                                               | `403`                             |
| Push without write             | `git push` with `write=false`                                                           | `403` on `receive-pack`           |
| REST write without write scope | `PUT` and `DELETE` on `/forge/api/repos/<owner>/<repo>/...` with `write=false`          | `405`, upstream receives nothing  |
| Path tricks                    | `..`, encoded slashes, double slashes, absolute-form URIs, a `Host` other than loopback | `400` or `403`, nothing forwarded |
| Redirect                       | Fake upstream answers `302`                                                             | Not followed, `502` to the guest  |

## Block 6: Profile fields and egress preset registry

**Purpose.** Operator-owned egress policy for profile runs (decision 2 of the note).
**Architecture.** `egress_preset.rs` loads and validates the registry. `identity_profile.rs` gains `egress_preset` and `delivery`.
`submit_egress.rs` computes the effective allow-list: the preset, narrowed by the request if it names a subset. A host
outside the preset is refused as invalid before any row is written, and the reply names the setting, not the value.
**Interfaces.** Input: `SANDY_EGRESS_PRESETS`, `SANDY_PROFILES`, a create or submit request · Output: an effective allow-list or a refusal · Config surface: two env vars, two profile fields.
**Satisfies:** REQ-7, REQ-8.
**Blocked by:** none
**Blocks:** 7

Verification (positive) tests:

| Test             | Setup / Inject                                       | Expected result                  |
| ---------------- | ---------------------------------------------------- | -------------------------------- |
| Preset applies   | Profile with `egress_preset=forge`, no request allow | Effective list equals the preset |
| Narrowing        | Request names a subset                               | Effective list is the subset     |
| Profile-less job | Job without a profile and a free-form `--allow`      | Unchanged behavior               |

Adversarial (negative) tests:

| Test                           | Setup / Inject                                                                    | Expected result                                                       |
| ------------------------------ | --------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Host outside the preset        | Request adds `evil.example:443`                                                   | Refused before any row, reply holds no host value                     |
| Bad registry file              | Wrong mode, symlink, over 1 MiB, unknown field, unknown preset named by a profile | Daemon refuses to start, error names the rule and path, never a value |
| Duplicate or malformed entries | `host:0`, IP literal in a wrong form, 257 entries                                 | Registry load fails with the offending preset name                    |

## Block 7: Daemon and executor wiring, opt-in per profile

**Purpose.** A profile with `delivery = proxy` runs with no staged credential and with the proxy holding the lease.
**Architecture.** `dispatch.rs` and `impls/vm/src/egress_proxy.rs` add the `credentials` envelope for `delivery = proxy` profiles,
resolve profile to target and scope in `sandyd`, and skip staging. A failed launch after `READY` stops the proxy so the release in Block 4 runs. `operator_values.rs` keeps the key-file path for profiles
that do not opt in (REQ-8) and shares one route table with `llm.rs`. The certificate and key paths come from
`SANDY_CRED_CERT` and `SANDY_CRED_KEY`, as today, and are passed by path.
**Interfaces.** Input: profile with `delivery = proxy` · Output: a proxy launched with credentials, no `/run/sandy/secrets` entry · Config surface: `delivery` profile field.
**Satisfies:** REQ-1, REQ-2, REQ-8, REQ-9.
**Blocked by:** 5, 6
**Blocks:** 9, 11, 12

Verification (positive) tests:

| Test                     | Setup / Inject                                         | Expected result                                                   |
| ------------------------ | ------------------------------------------------------ | ----------------------------------------------------------------- |
| Proxy delivery           | Fake backend and fake broker, profile `delivery=proxy` | No secret staged, proxy envelope carries paths only, run succeeds |
| Staged profile unchanged | Profile with default `delivery`                        | Same staged token and key-file behavior as before the change      |

Adversarial (negative) tests:

| Test                    | Setup / Inject                                 | Expected result                                              |
| ----------------------- | ---------------------------------------------- | ------------------------------------------------------------ |
| Broker refuses at start | Fake broker returns `403`                      | No hypervisor launch, run classified as infra fault (band 3) |
| CONNECT path            | Probe the CONNECT listener for TLS termination | None: opaque copy only (the no-interception rule holds)      |
| Guest share scan        | Inspect the guest secret share and environment | No token, key or certificate bytes                           |

## Block 8: Infra: broker enabled, sandy host policy, provider key sources, diagrams

**Purpose.** The broker runs and accepts the sandy host certificate with the rules the design needs.
**Architecture.** Set `replicas`, `clientCaPem`, `github.appId` and `installationId` in `values.yaml`, add a policy rule per
sandy host per target in the broker policy JSON, add `openrouter` and `kv` source entries for provider keys under
`broker/data/sources/*`, and update the README mermaid diagrams and tables in the same change. The operator applies with a TTY
(`nix run .#tf`); the unit prepares a plan and never applies.
**Interfaces.** Input: operator values (App id, installation id) · Output: a reachable broker at `.247:8443` with the rules · Config surface: `values.yaml`, `credential-broker.tf`.
**Satisfies:** REQ-2, REQ-11.
**Blocked by:** 1, 2
**Blocks:** 12

Verification (positive) tests:

| Test          | Setup / Inject                                          | Expected result                                               |
| ------------- | ------------------------------------------------------- | ------------------------------------------------------------- |
| Plan is clean | `nix run .#tf -- eu-sk-ba5/20-apps-openbao-config plan` | Only the intended adds, no destroys                           |
| Docs match    | Run the infra diagram check                             | README diagrams and tables list the broker policy and sources |

Adversarial (negative) tests:

| Test                     | Setup / Inject                                   | Expected result                   |
| ------------------------ | ------------------------------------------------ | --------------------------------- |
| Unknown host certificate | Handshake with a certificate outside `runner/*`  | Rejected                          |
| Secret in state          | Grep tofu state and plan output for key material | None (assert the grep finds none) |

## Block 9: Sandy docs reconciliation

**Purpose.** The docs say what the code does (REQ-11).
**Architecture.** Fix `credential-broker.md` ("Nothing here is built" is stale: the adapter and the broker lease API exist),
update `architecture/spec.md` sections 4 and 5, and mark superseded text in `egress-proxy.md` decision 4. Run
`scripts/validate_docs.py .`.
**Interfaces.** Input: the merged blocks 3 to 7 · Output: updated docs · Config surface: none.
**Satisfies:** REQ-11.
**Blocked by:** 7
**Blocks:** none

Verification (positive) tests:

| Test             | Setup / Inject                       | Expected result |
| ---------------- | ------------------------------------ | --------------- |
| Validator passes | `python3 scripts/validate_docs.py .` | Exit 0          |

Adversarial (negative) tests:

| Test              | Setup / Inject                                                              | Expected result                              |
| ----------------- | --------------------------------------------------------------------------- | -------------------------------------------- |
| Stale claim sweep | Grep the docs for "Nothing here is built" and "no service" about the broker | No match remains (assert the sweep is empty) |

## Block 10: Infra: OTLP sandyd producer (gated on pipeline applied)

**Purpose.** sandyd has a producer identity at the OTLP edge.
**Architecture.** Add a `sandbox-sandyd` producer entry and token in `k8s/apps/telemetry/values.yaml`, following the existing
per-producer loopback receiver pattern. Capability gate: the OTLP pipeline (all decisions proposed today) must be applied
first.
**Interfaces.** Input: the applied pipeline · Output: a token and receiver for the producer · Config surface: `values.yaml`.
**Satisfies:** REQ-10.
**Blocked by:** none
**Blocks:** 11

Verification (positive) tests:

| Test          | Setup / Inject                           | Expected result                                   |
| ------------- | ---------------------------------------- | ------------------------------------------------- |
| Span accepted | Post a test span with the producer token | Accepted, stamped `kauki.producer=sandbox-sandyd` |

Adversarial (negative) tests:

| Test                  | Setup / Inject                     | Expected result                                          |
| --------------------- | ---------------------------------- | -------------------------------------------------------- |
| Forged producer stamp | Post with another producer's token | Stamped with the token's producer, never the claimed one |
| Oversize body         | Post over 1 MiB                    | Rejected, collector unaffected                           |

## Block 11: sandyd run span, capped events, OTLP export

**Purpose.** Operator-visible egress and route outcomes (decision 3 of the note).
**Architecture.** `telemetry.rs` adds an `opentelemetry` dependency, one span per run, events for egress verdict counts, up to
64 distinct denied targets (then an overflow counter), per-route status counts, and one event per broker fetch, refresh or supersede with its outcome (`granted`, `refused`, `error`; no credential value, no lease id). A run with a denial or a refused or
failed route call sets error status. The proxy adds `traceparent` to each broker call. Export is best effort.
**Interfaces.** Input: egress receipt, route counters · Output: OTLP spans · Config surface: OTLP endpoint and token path.
**Satisfies:** REQ-10.
**Blocked by:** 7, 10
**Blocks:** none

Verification (positive) tests:

| Test                   | Setup / Inject                              | Expected result                                                     |
| ---------------------- | ------------------------------------------- | ------------------------------------------------------------------- |
| Denied target recorded | One denied CONNECT                          | One span event with the target and the verdict                      |
| Error status           | Refused route call                          | Span status is error                                                |
| Broker outcome events  | Fetch granted, refresh refused, fetch error | One event each with the outcome and no credential value or lease id |

Adversarial (negative) tests:

| Test              | Setup / Inject                                                       | Expected result                             |
| ----------------- | -------------------------------------------------------------------- | ------------------------------------------- |
| Cardinality flood | Guest requests 10,000 distinct denied names                          | At most 64 events plus one overflow counter |
| Malformed target  | CONNECT to bytes outside the host grammar                            | Counted, never recorded as bytes            |
| Secret leak       | Scan exported attributes for token, capability or certificate values | None                                        |
| Collector down    | Export endpoint unreachable                                          | Run outcome and exit band unchanged         |

## Block 12: Live end-to-end acceptance

**Purpose.** Prove the acceptance criteria on the real stack (the broker, the proxy, a microVM), never from a fake (INV-S9).
**Architecture.** A `live_*` binary in `sandy-cli`, run by the operator against a broker with a test App installation.
**Interfaces.** Input: a running broker, a built guest image · Output: pass or fail per scenario · Config surface: the live-test environment variables.
**Satisfies:** REQ-1, REQ-5.
**Blocked by:** 2, 7, 8
**Blocks:** none

Verification (positive) tests:

| Test               | Setup / Inject                      | Expected result                              |
| ------------------ | ----------------------------------- | -------------------------------------------- |
| Clone and LLM call | Profile run with `delivery=proxy`   | Both succeed, guest holds no credential      |
| Preset refusal     | Run tries a host outside the preset | Refused at the proxy, visible in the receipt |

Adversarial (negative) tests:

| Test                           | Setup / Inject                                                          | Expected result                                           |
| ------------------------------ | ----------------------------------------------------------------------- | --------------------------------------------------------- |
| Revocation                     | Remove the broker rule mid-run                                          | The next request after at most one refresh interval fails |
| Guest hunt                     | A job greps its filesystem, environment, shares and vsock for the token | Nothing found                                             |
| Stolen host certificate window | Revoke the runner at the broker, retry with the certificate             | Refused (policy), not just after expiry                   |

## Escalation appendix

Never hand-build a pipeline. Off-the-shelf options, each matched to a different shortfall:

| Tool                                                           | License                  | Adds                                       | Cost           | Reach for it when                    |
| -------------------------------------------------------------- | ------------------------ | ------------------------------------------ | -------------- | ------------------------------------ |
| `rustls` client certificate support (already in the workspace) | MIT or Apache-2.0 or ISC | mTLS client                                | none new       | Block 3 needs no other TLS stack     |
| `zeroize` (already in `llm.rs`)                                | MIT or Apache-2.0        | memory wipe on drop                        | none new       | any block holding token or key bytes |
| `opentelemetry` and `opentelemetry-otlp` crates                | Apache-2.0               | spans and OTLP export                      | new dependency | Block 11                             |
| `proptest` (already in the egress-proxy crate)                 | MIT or Apache-2.0        | property tests for path and header parsing | none new       | Block 5 path grammar                 |

## Acceptance criteria

The end-to-end gate, run by Block 12 on the real stack:

1. A `delivery = proxy` profile run clones an in-scope repository and makes an LLM call, and a scan of the guest filesystem,
   environment, shares and vsock endpoints, and of the host process arguments, environment and run directory, finds no token or key bytes.
2. Removing the broker rule for the host makes the next credentialed request fail within one refresh interval (300 s plus the
   request time), and the credential leaves proxy memory (no further upstream call carries it).
3. A request for a host outside the profile's preset is refused and appears in the run's egress receipt.
4. A profile without `delivery = proxy` behaves exactly as before the change.
5. **Hinge measurement.** Twelve revalidations per hour per run produce zero upstream calls and at most one upstream mint per
   token lifetime. Pass: the fake and the live upstream counters show it (Block 2 test and Block 12).
