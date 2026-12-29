# Proxy credential injection: proposal

## 1. Purpose and non-goals

Remove every upstream credential from the guest and from the sandy host's disk. The egress proxy fetches short-lived
credentials from the credential-broker with the host's mTLS runner certificate, holds them in memory, and injects them into
plain-HTTP base-URL routes before forwarding to pinned HTTPS upstreams. The broker revalidates the runner on a short cycle, so a
revoked runner loses access within one cycle. The same package adds operator-owned egress presets and run telemetry (accepted
decisions 2 and 3 of the note).

This is explicitly NOT: (1) TLS interception or a guest CA, the CONNECT path stays opaque; (2) llm-gateway requestor-key
issuance, which is a later package; (3) a change to job submitter classes or to the sandy-broker HTTP tier.

## 2. Where this plugs in today

On `main`: sandy stages a mode B broker token into the guest as a `0600` file (`cred_broker.rs`, `mint_lease`). The proxy injects
LLM keys read from host files (`SANDY_OPERATOR_SECRETS_DIR`, `llm.rs`). The guest has no NIC and reaches the host through
the CONNECT proxy and the LLM relay (`egress_relay.rs`). The broker is implemented for mode B and is not deployed
(`replicas: 0`). llm-gateway and the OTLP pipeline are proposed in infra. Details: `research-notes.md`.

## 3. Requirements (fixed constraints)

- REQ-1: For a profile with `delivery = proxy`, the guest SHALL NOT hold, receive or be able to read any upstream credential, key or client certificate. (MUST NOT)
- REQ-2: When a proxy-delivered run starts, the proxy SHALL fetch a credential from the broker with the host runner certificate before it writes `READY`, and a failed fetch SHALL stop the run before the hypervisor launches. (MUST)
- REQ-3: The proxy SHALL strip guest `Authorization` and `Host` headers, inject the credential, forward only to the route's pinned HTTPS upstream, refuse redirects, and for `/forge` allow only methods and paths of the run's targets with GraphQL denied. (MUST)
- REQ-4: The proxy SHALL keep credentials in memory it zeroizes and MUST NOT write them to disk, argv, environment, logs, spans or the guest share. The runner key stays in its existing `0600` daemon-user file; the proxy reads it once by path, keeps it only in memory it zeroizes and never writes or copies it. (MUST, MUST NOT)
- REQ-5: Every 300 s the proxy SHALL revalidate each lease with the broker. A refusal SHALL drop the credential at once. A broker error SHALL keep it until its own expiry. When under 600 s remain the proxy SHALL mint a superseding lease and the broker SHALL release the old one. Revalidation SHALL make no upstream call. (MUST)
- REQ-6: The broker SHALL accept `run_id`, `profile` and `traceparent` on lease requests, record them in its audit, and key its revoke-failed lockout by `spiffe_id` alone (per runner, `profile` is audit only). (MUST)
- REQ-7: When a profile names an egress preset, the run's allow-list SHALL be that preset, a request MAY narrow it, and a request naming a host outside it SHALL be refused before any row is written. (MUST)
- REQ-8: A profile that does not opt in to `delivery = proxy` SHALL behave exactly as before. (MUST)
- REQ-9: The CONNECT path SHALL NOT terminate TLS and no guest CA SHALL be added. (MUST NOT)
- REQ-10: sandyd SHALL emit one span per run with at most 64 distinct denied targets, route status counts and no secret material, and a failed export SHALL NOT change the run outcome. (MUST)
- REQ-11: Docs and diagrams SHALL describe the system as built, in the same change as the code. (MUST)

## 4. Design

Three structurally distinct candidates, differing on where the credential lives and who injects it:

- **A. Proxy fetches and injects (chosen).** The proxy holds the host certificate, fetches a lease from the broker, and injects.
  Credential location: proxy memory on the host. Injector: the host proxy. Broker role: custodian and policy point.
- **B. Guest holds a per-run certificate and capability, the broker proxies (broker mode A).** Credential location: guest.
  Injector: the broker. A hostile job steals the certificate and capability. Needs a per-run certificate issuance path that
  does not exist.
- **C. The middle forwards.** The proxy forwards guest requests to the broker or llm-gateway, which inject. Credential location:
  the middle only. Cost: a second hop for every request, L7 policy moves away from the plain request, and the llm-gateway
  cannot issue per-run identities today.

Screened against the structural red flags (information leakage across modules, pass-through layers, shallow modules): A keeps
credential handling in one deep module (`credential.rs`) behind a small interface and reuses `llm.rs`'s injection.

The chosen design as a chain, each step a consequence of the one before:

1. The guest must hold nothing (REQ-1), so every credentialed call goes through a host component.
2. The host component already exists for LLM keys, so the proxy is the injector, and plain-HTTP base URLs avoid TLS interception (REQ-9).
3. The proxy must not write credentials to disk (REQ-4), so it fetches leases at start and holds them in memory.
4. Fetching at start means a broker failure must stop the run before launch (REQ-2), and the proxy's `READY` line already gates launch.
5. A revoked runner must lose access soon (REQ-5), so the proxy revalidates on a cycle and drops on refusal.
6. A cycle of 300 s must not mint upstream tokens, so the broker gets a no-upstream revalidate endpoint (hinge).
7. The broker needs the run and profile to audit and to lock out per profile (REQ-6).
8. Operators need a bounded allow-list per profile (REQ-7) and visibility of what jobs tried (REQ-10).

**Considered and set aside:** broker mode A for the guest (candidate B) is the broker's own long-term design and stays valid for
runners that are not sandy hosts. It is set aside for sandy because it leaves a stealable credential in the guest.

## 5. Data model / history

- Lease: `lease_id`, `spiffe_id`, `target`, `source`, `expires_at`, plus the new `run_id` and `profile` (broker KV, existing record extended).
- Lockout: `lockouts/<sha256(spiffe_id)>`, unchanged. `profile` and `run_id` are audit and lease-record fields only.
- Profile (sandy registry): existing fields plus `egress_preset` and `delivery`. Preset registry: names and `host:port` lists, no values.
- Proxy in-memory state: `route prefix -> lease` with expiry, zeroized on drop. Nothing persists.

## 6. Technology & licensing

| Technology                        | Role                                    | License                  | Status                            |
| --------------------------------- | --------------------------------------- | ------------------------ | --------------------------------- |
| rustls (workspace)                | mTLS client in the shared broker client | Apache-2.0 or MIT or ISC | in use                            |
| zeroize (workspace)               | memory wipe                             | Apache-2.0 or MIT        | in use                            |
| hyper 1 (workspace)               | proxy HTTP                              | MIT                      | in use                            |
| proptest (egress-proxy tests)     | path and header grammar properties      | MIT or Apache-2.0        | in use                            |
| opentelemetry, opentelemetry-otlp | spans and export                        | Apache-2.0               | new, Block 11                     |
| OpenBao (apps)                    | broker KV, Transit, PKI                 | MPL-2.0                  | deployed, broker unit not applied |
| agentgateway                      | llm-gateway, out of this slice          | Apache-2.0               | proposed in infra                 |

## 7. Risks & technical debt

- A compromised proxy exposes the run's in-memory credentials and the host runner certificate. Bounded by the 1 h certificate,
  broker revocation and per-runner policy. Same hardening as the CONNECT proxy (INV-2, INV-5).
- The proxy parses guest-controlled HTTP on more routes. Mitigated by fixed destinations, a path grammar with property tests, and no body logging.
- A broker outage ends credentialed calls after the credential's own expiry and refuses new runs. Accepted: a run without
  credentials cannot do its job.
- Debt taken knowingly: the key-file path stays for profiles that do not opt in (REQ-8), so two LLM route tables share code
  until a later package removes the old path. The broker's `traceparent` support runs beside `x-trace-id`.
- The broker Rust tests had no CI gate. Block 0 pays that debt first.

## 8. Open items and follow-up

- Sizing/validation the pilot must produce: the refresh constants (300 s, 600 s) against real GitHub token mint behaviour (OI-6);
  the broker's revalidate cost under many runs.
- Out of scope but committed later, gated: llm-gateway requestor-key issuance (needs a broker source and a gateway binding
  mechanism); a `profile` field on job submit (OI-2); removing the key-file LLM path once every host opts in.

## 9. Rollout

1. Broker CI gate and contract (Blocks 0 to 2), gate: broker suite green in CI, revalidate test passes.
2. Sandy client crate, proxy credential source, forge route, presets (Blocks 3 to 7), gate: each block's tests and a fake-broker run.
3. Infra enablement and docs (Blocks 8, 9), gate: operator applies the plan, validators pass.
4. Live acceptance (Block 12), gate: the five acceptance criteria on the pilot host.
5. Telemetry (Blocks 10, 11), gate: the infra OTLP pipeline is applied.
6. Per-profile opt-in: switch profiles to `delivery = proxy` one at a time, gate: Block 12 scenarios per profile.

## 10. Validation pass (self-adversarial)

What did this design change open up?

- **The proxy now holds the runner key and live credentials.** Bounded as in section 7. Fixed by INV-2 and the secret scans in every block.
- **A stale credential after revocation.** The window is at most one revalidation interval plus request time. Fixed by REQ-5; the measured bound is acceptance criterion 2.
- **Revalidation as a denial-of-service lever.** A hostile job cannot trigger it; the proxy owns the timer. A flood of runs multiplies broker load. Tracked as OI-6 (measure) and bounded by the interval.
- **Lease churn leaving unreleased tokens.** A failed old-lease release locks the runner (REQ-6), so churn cannot grow silently. Tested in Block 2.
- **Profile names as an injection vector in audit.** Validated by grammar at the broker (Block 1).
- **Preset drift.** A wrong preset widens every run that uses it. Accepted: one reviewed file, changes through a PR.
- **Stale docs claiming the broker is unbuilt** would send later agents to rebuild it. Block 9 fixes them.

## 11. Unresolved questions

- OI-2: does `SubmitRequest` gain a `profile` field? Decided by the owner before any job-path presets.
- OI-4: when does llm-gateway issuance get its own package? Decided by the owner.
- OI-6: are 300 s and 600 s right? Decided by the Block 12 measurement.

## Sources

1. https://netflixtechblog.com/isolating-observing-and-controlling-ai-agents-c8f6e4c505e7: the Netflix design the proxy-injection idea follows (read 2026-12-19).
2. `research-notes.md` and the repo paths it cites: the grounding for every "today" claim.
3. https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app: not fetched this session, used only for the one-hour token lifetime.
