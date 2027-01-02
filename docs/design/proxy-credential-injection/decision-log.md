# Decision log: Proxy credential injection

The anti-re-litigation record. Each decision uses MADR fields (see `references/methodology.md`).

## Verified facts

| Fact                                                             | How verified                               | Consequence                            |
| ---------------------------------------------------------------- | ------------------------------------------ | -------------------------------------- |
| Sandy's proxy already injects LLM keys from host files           | `llm.rs:368-486`                           | D1 extends an existing mechanism       |
| A mode B broker client exists in sandy                           | `cred_broker.rs:354`                       | D4 extracts it instead of rewriting    |
| Broker policy is `(spiffe_id, target)` with no profile dimension | `policy.rs:5-13,105`                       | D5 keeps policy and adds audit fields  |
| Broker lockout is per identity                                   | `lease_store.rs:30-35`                     | D10 keeps the lockout key (D6 dropped) |
| The broker has no no-upstream revalidate call                    | `server.rs:436-440`                        | D3 adds one, it is the hinge           |
| llm-gateway requestors are static                                | `external-secret.yaml:19-20`               | D7 defers gateway issuance             |
| Job submit has no submitter class                                | `environment_store.rs:147`, `audit.rs:179` | D8 gates presets by profile only       |
| Sandy has no OpenTelemetry dependency                            | no `opentelemetry` in any `Cargo.toml`     | D9 adds one, last wave                 |
| Broker Rust tests run in no CI step                              | `flake.nix:46`, `pr.yaml`                  | D2 gates them first                    |

## Decisions

### D1: The proxy fetches credentials from the broker and injects them

- **Status:** Accepted (owner, 2026-12-19, in the note)
- **Why:** removes credentials from the guest and from host disk, keeps the broker as the policy point, needs no TLS interception.
- **Grounding:** `operator-egress-policy-and-telemetry.md` decision 1; `llm.rs` precedent.
- **Confirmation:** Block 12 guest hunt and Block 4 secret-exposure scan fail if a credential reaches the guest or disk.

### D2: Gate the broker's Rust tests before changing the broker

- **Status:** Proposed
- **Why:** the broker has about 4.2k lines of tests that run nowhere in CI, so a contract change would have no gate.
- **Grounding:** `flake.nix:46` (`doCheck = false`), `pr.yaml` steps.
- **Confirmation:** a failing broker test turns the CI job red (Block 0 adversarial test).

### D3: Revalidate without minting; re-mint only below 600 s

- **Status:** Proposed
- **Why:** a 300 s re-mint creates a GitHub installation token per call and a lease per call. Revalidation re-runs policy, lockout and revoked checks only.
- **Grounding:** the lease record has `revoked` and `expires_at`; `decide()` is a pure policy call.
- **Confirmation:** Block 2 "revalidate without upstream" test and acceptance criterion 5.

### D4: One shared broker client crate

- **Status:** Proposed
- **Why:** the proxy must not depend on the whole `sandy` crate, and a second client would drift.
- **Grounding:** `cred_broker.rs` is self-contained mTLS plus lease types.
- **Confirmation:** the existing `cred_broker` tests pass unchanged against the wrapper (Block 3).

### D5: Policy stays `(spiffe_id, target)`; run id and profile are audit fields

- **Status:** Accepted (owner: the host certificate may request any profile, 2026-12-19)
- **Why:** a profile resolves to a target and narrowing in sandyd, and the broker already narrows per source. No profile policy dimension is needed for any-profile access.
- **Grounding:** `policy.rs`, `validate_narrowing`.
- **Confirmation:** Block 1 tests: no policy change, fields recorded in audit.

### D6: Lockout key is `(spiffe_id, profile)`, empty profile equals the legacy key

- **Status:** Superseded 2026-12-30 by the owner (see D10)
- **Why:** one failed release on a host certificate must not stop every run on the host (note, follow-ups).
- **Grounding:** `lease_store.rs:30-35`.
- **Confirmation:** Block 2 "lockout isolation" test.

### D7: First slice delivers LLM keys through broker `kv` or `openrouter` sources, not llm-gateway

- **Status:** Accepted (owner, 2026-12-19)
- **Why:** the gateway has static requestors and no broker source exists for it. Doing both would add the largest, least certain unit.
- **Grounding:** `external-secret.yaml`, broker source list.
- **Confirmation:** Block 12 LLM call passes with a broker-issued provider key and no key file on the host.

### D8: Presets apply where a profile is named; profile-less jobs keep free-form `--allow`

- **Status:** Accepted (owner, 2026-12-19)
- **Why:** no submitter class exists on jobs and adding one is a wire change outside this package.
- **Grounding:** `environment_store.rs:147`, `audit.rs:179`.
- **Confirmation:** Block 6 "profile-less job unchanged" test.

### D9: Telemetry is the last wave, gated on the infra OTLP pipeline being applied

- **Status:** Accepted (owner, 2026-12-19)
- **Why:** the pipeline is proposed, sandy has no exporter, and the rest of the package does not need it.
- **Grounding:** `docs/design/otlp-tempo/README.md` ("NOT an applied change").
- **Confirmation:** Block 11 does not start before Block 10 and the observed gate.

### D10: Lockout is per runner, profile is audit only

- **Status:** Accepted (owner, 2026-12-30). Supersedes D6.
- **Why:** the caller asserts the profile and policy does not include it (A5: one certificate may request any profile). A per-profile lock could be dodged by changing the string. The lockout key stays `sha256(spiffe_id)`. `profile` and `run_id` go to the audit line and the lease record only. Locks written before the change keep working with no migration. A SPIFFE id that contains a NUL byte is refused by the broker (fail closed).
- **Grounding:** `lease_store.rs:30-35`, amendment A5.
- **Confirmation:** Block 2 tests: "lockout isolation" (a lock under profile A refuses profile B and the empty profile, a different runner is unaffected), "NUL byte in SPIFFE id", "legacy lock still blocks".

### D11: LLM targets ride the proxy credential spec, granted by the identity profile

- **Status:** Proposed (#1014, pending owner review on the PR).
- **Why:** after #1012 a flake job with no declarative agent profile had no LLM route: the host-file loader was its only source. The `delivery = proxy` identity profile gains `llm_targets` (a provider and a model allow-list), sandyd copies them into `ProxyCredentialSpec.llm_targets`, and the executor turns each into a broker-sourced route through the same table the agent profile's `broker_targets` use (D7 sources: `kv`, `kv-pool`, `openrouter`). A Submit (`--llm-target`) may only narrow the grant. Providers are a closed set, never a host, so a job cannot aim a broker key at an upstream it picks. The proxy enforces the model list on the request body's single `model` field and refuses anything it cannot read. No target means no route: the host-file loader is not a fallback.
- **Grounding:** `crates/sandyd/src/credential.rs` (`proxy_credential_spec`), `crates/sandy-host-executor/src/dispatch.rs` (`resolve_llm_routes_and_credentials`), `crates/sandy-egress-proxy/src/llm.rs` (`checked_body`, `no_route_reason`).
- **Confirmation:** the executor test that fails if a valid `0600` key under `SANDY_OPERATOR_SECRETS_DIR` yields a route, the proxy allow-list tests, and the live `clone-llm` step once infra grants the runner the provider target.

## Considered and set aside

Do not re-propose without new information.

| Option                                                                        | Why set aside                                                                                |
| ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Guest holds a per-run certificate and capability (broker mode A to the guest) | A hostile job steals both; needs a per-run issuance path that does not exist                 |
| The broker or llm-gateway forwards guest traffic and injects                  | A second hop, L7 policy away from the plain request, gateway cannot issue per-run identities |
| TLS interception or a guest CA                                                | Owner ruling: forbids interception; a guest-chosen plain-HTTP base URL needs none            |
| Mesh-identity authentication instead of mTLS                                  | Drops the per-fetch policy and revocation path the broker designs                            |
| Re-mint every 300 s                                                           | One upstream token and lease per call, rate-limit exposure                                   |
| Per-run host certificate                                                      | The owner ruling (any profile per host certificate) makes it an issuance call for no gain    |
| Interactive approvals, learn mode, escalation command                         | Netflix measured approval fatigue and ambiguity; presets are operator-owned                  |
| `submitter_class` on jobs now                                                 | A wire change outside this package; revisit with the sandy-broker HTTP tier                  |

## Open items

| Item                                                                                                              | Concrete close condition                                                                                       |
| ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| OI-1: broker not live (`replicas: 0`, operator values unset)                                                      | Operator sets `clientCaPem`, `appId`, `installationId` and applies the plan from Block 8                       |
| OI-2: `SubmitRequest.profile` on jobs                                                                             | Owner decides yes or no; a yes adds a block to this package                                                    |
| OI-3: proxy reads the runner key file                                                                             | Block 4 reads it once as the daemon user, `0600`, never from the environment; owner confirms the process model |
| OI-4: llm-gateway requestor-key issuance                                                                          | A separate package is filed when the gateway leaves "proposed"                                                 |
| OI-5: infra OTLP pipeline applied                                                                                 | `https://otlp.apps.int.kauki.xyz/v1/traces` accepts a test span with a producer token                          |
| OI-6: refresh constants 300 s and 600 s                                                                           | Block 12 measures token mint counts and revocation latency; constants confirmed or changed                     |
| OI-7: infra `apps-oci-sandyd-acp` invariant INV-5 says the executor holds its key and runs the credential bracket | Updated in Block 8's infra change when the key moves to the proxy process                                      |
