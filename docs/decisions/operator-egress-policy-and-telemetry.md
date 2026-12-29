---
title: "Decisions: operator-owned egress policy and fleet telemetry"
status: accepted
project: sandy
updated: 2026-12-19
---

# Decisions: operator-owned egress policy and fleet telemetry

Three changes taken from Netflix's agent-sandbox write-up and fitted to sandy, credential-broker and infra. Source:
[Isolating, observing and controlling AI agents](https://netflixtechblog.com/isolating-observing-and-controlling-ai-agents-c8f6e4c505e7)
(Netflix Technology Blog, Dec 2026; read 2026-12-19; summary in the operator's library). Nothing here is built. The owner
ratified all three decisions on 2026-12-19 in a chat session (not yet a recorded comment on an issue; link one when it
exists). Defaults for the points the owner left open are in section "Defaults chosen".

## Context

Netflix runs agents in OS-level sandboxes (bubblewrap, seatbelt) with three properties: a unique agent identity, fleetwide
activity data, and fleetwide enforceable policy. Its lessons that apply here:

- A proxy attached identity to outgoing calls, so the sandbox held no valid credential.
- Policy written by each workload owner failed twice. Learn mode with per-access approvals produced an ever-growing
  allowlist, because people approved to get unblocked. Command-level "zones" were as ambiguous as network rules, and agents
  used the escalation command inconsistently.
- Policy ownership then moved to the platform, based on centrally collected activity.

Sandy's starting point: a NIC-less guest, a per-run CONNECT filter ([`egress-proxy.md`](egress-proxy.md)), and a
credential seam that already plans a broker exit ([`credential-broker.md`](credential-broker.md)).

Sandy also already keeps LLM API keys out of the guest. `sandy-egress-proxy` (`src/llm.rs`, #934, #937) serves a
plain-HTTP base-URL endpoint to the guest, strips guest auth headers, adds a host secret file and forwards to a pinned
HTTPS upstream. No decision record covers it (grep of `docs/decisions/` found none;
`infra/docs/design/acp-minimal-stack-ops.md` describes it). It is the Netflix pattern for one credential class and it does
not intercept TLS, because the guest chooses a plain-HTTP base URL. `credential-broker.md` rules out an equivalent "host
relay that takes plain HTTP from the guest" for forge tokens, so the two positions differ without a recorded reason.

## 1. The guest holds nothing, the proxy fetches and injects, the broker decides

**Context.** An earlier draft had the guest hold a per-run client certificate and capability. A later draft had the proxy
forward to the middle, which injected. The operator's direction is to remove as much as possible from the host and the
guest, and to keep the mTLS runner identity (`credential-broker` decision `mtls-runner-identity`), because it lets the
broker decide whether an entity may still act. The shape below follows that: the egress proxy owns the certificate, uses
it to fetch credentials from the broker, and injects them into the communication.

**Decision.**

- **Guest.** No credential of any kind. It sends plain HTTP to local base URLs served by the host proxy (`/forge`, `/llm`).
  `git` uses `url.<base>.insteadOf`, scoped to the run's repositories. No guest certificate, no staged token, no `gh` shim.
- **Egress proxy** (`sandy-egress-proxy`, one per run). It holds the sandy host's runner certificate (the existing 1 h
  ECDSA SPIFFE `runner/<id>` certificate, `acp-minimal-stack-ops.md`) and is the only process on the host that does.
  - It presents the certificate to the broker and asks for a credential for this run's profile, action and target
    (the broker's modes A and B, `delivery-modes.md`; the proxy takes the leased-copy form, mode B).
  - It holds the credential in memory only: never on disk, never in argv or environment, never in a guest share. Memory is
    zeroized on drop, as `llm.rs` already does with `Zeroizing`.
  - It strips the guest's auth headers, adds the credential, and forwards to a pinned HTTPS upstream (api.github.com,
    github.com git, the LLM provider or the llm-gateway). Because the guest chose a plain-HTTP base URL, the proxy sees the
    request without TLS interception, a guest CA or any change to the CONNECT path.
  - Seeing the plain request also lets the proxy enforce method and path rules for the run's repositories and refuse the
    rest (for GitHub: REST and git smart HTTP, GraphQL denied as the broker denies it). The L7 policy this note earlier
    called infeasible comes free on this path.
  - Staleness is bounded by the credential lifetime and a short refresh interval. The proxy re-asks the broker at that
    interval (proposed: shorter than the GitHub token's one hour, with the interval an open point), and a refusal drops the
    credential from memory at once, so the next request fails closed. This is where "the entity is no longer allowed" takes
    effect.
- **Broker.** The custodian and the policy point. It holds the GitHub App key in OpenBao transit and the provider keys,
  decides on every fetch whether this runner identity may still do this, mints or leases the narrowest credential, records
  the lease, revokes it at release or expiry, and audits. It serves the proxy only. A runner holds nothing it can reuse.
- **Host.** No key files (`SANDY_OPERATOR_SECRETS_DIR` and its injection in `llm.rs` go away once the broker serves LLM
  keys), no staged forge token, no certificate in `sandyd`. `sandyd` starts the proxy and hands it the run's identity and
  profile. The runner certificate moves from `sandyd` to the proxy process.

**Consequences.**

- A hostile job can use the run's routes for what the profile allows until the run ends or the broker refuses a refresh. It
  can read no credential, because none exists in the guest and none is reachable from it.
- A compromised proxy holds the run's in-memory credentials and the runner certificate. This is the exposure that remains on
  the host. It is smaller than today (staged token files, key files, a certificate in `sandyd`) and bounded by 1 h
  certificate life, revocation at the broker and per-runner policy. The proxy therefore needs the same hardening as the
  CONNECT proxy: unprivileged, `forbid(unsafe_code)`, a sanitized environment and no payload logging.
- The proxy parses guest-controlled HTTP on two routes. Each is a fixed forwarder: pinned upstream, path-prefix and method
  allow-list, no redirects, header strip, no body logging.
- Staged forge tokens and the lease copy in the guest go away for every profile that uses the broker. The local App-key
  trust root stays as the opt-in path for a user with no broker.
- A broker outage refuses new runs. In-flight credentialed calls keep their credential until its own expiry, then fail closed.
  The CONNECT path is unaffected.

**Set aside.** TLS interception of guest traffic and a guest CA. A per-run certificate in the guest: a credential the job
can steal. The broker or llm-gateway forwarding the traffic itself (the shape of the previous draft): it keeps the proxy
free of credentials but adds a hop and moves L7 policy away from the plain request. Mesh-identity authentication in place
of mTLS: it would drop the per-fetch policy and revocation path the broker designs.

**Follow-ups in other repos.**

- `credential-broker.md` answer 3 and `egress-proxy.md` decision 4 are reworded in this change: the rule forbids TLS
  interception and a guest CA, not a host proxy injecting into a guest-chosen plain-HTTP base URL.
- Broker repo: a mode B fetch for a run and profile, authenticated by the host's runner certificate, which may request any
  profile. The run id and profile ride in the request body. The broker accepts a `traceparent` header.
- infra: the llm-gateway acts as the `/llm` upstream. The broker issues a gateway requestor key for the profile (mode B).
  Today the gateway routes by client key, so only the issuing path is new.
- Revoke-failed lockout (`credential-broker.md` section 5): the lock is per runner (`sha256(spiffe_id)`); the profile is
  caller-asserted and goes to audit only (owner, 2026-12-30).

## 2. Operator-owned egress presets, no approvals

**Context.** Today the submitter writes the allow-list. `sandy daemon submit --allow HOST:PORT` (repeatable) sends
`SubmitRequest.egress` (`sandyd.md` decision A1). sandyd and the executor check only the rule shape and bounds (256 rules,
host at most 253 bytes) and that the host declared `egress_proxy`. Any submitter can name any host. Submitter classes
(trusted or untrusted, from the broker's client record) exist only for environments (#641). The Netflix experience says the
submitter must not be the author or the approver.

**Decision.**

- The operator writes named egress presets in a registry file, loaded the same way as `SANDY_PROFILES`
  ([`identity-profiles.md`](../design/credential-seam/identity-profiles.md): regular file, daemon user, `0600`, not a
  symlink, read at start, names and host rules only). A preset is a list of `host:port` and `ip/cidr:port` entries in the
  grammar the proxy already enforces.
- An identity profile gains an `egress_preset` name. The run's effective allow-list is the preset. A request may name a
  subset to narrow it. A request that names a host outside the preset is refused as invalid before any row is written, and
  the reply names the setting, not the value.
- Free-form `--allow` stays only for the trusted submitter class (the class sandyd already reads from the broker's client
  record for environments, #641). An untrusted submitter may name a preset or a subset of one, never a new host. Jobs
  submitted without a profile keep free-form `--allow` (D8: job submit has no submitter class, and adding one is a wire change outside this package).
- Ship a few operator-owned presets (forge, crates.io, the nix cache) instead of one list per job.
- No learn mode. No interactive approval. No escalation command. A denied host changes only when the operator edits the
  preset, using the data from decision 3.

**Consequences.** The allow-list cannot grow by a click during a run. A job that needs a new host gets `403` from the proxy and the target appears in the telemetry. The job may handle the
`403` and still succeed, so the result envelope (INV-11) does not signal a denied host; operators read the telemetry. The operator decides once, for every run that uses
the preset. The cost is a daemon restart per change, as with profiles today.

**Set aside.** Per-run approval through the CLI, Slack or the XMPP channel: Netflix measured it as approval fatigue.
Presets learned from observation: weeks of data still left legitimate exceptions, and a learned list copies a hostile
run's traffic into policy.

## 3. Fleet telemetry for egress and credential events

**Context.** The proxy already logs each grammar-valid CONNECT target and verdict to stderr at debug level, and sandyd
builds an egress receipt. Infra already has a proposed traces pipeline
([`otlp-tempo-pipeline`](../../../../infra/docs/decisions/otlp-tempo-pipeline.md)) that accepts spans from
`tag:sandbox-host` producers through per-producer tokens and a `kauki.producer` stamp. Nothing joins the two, and
nothing records credential events across runs. Without that data the operator edits presets (decision 2) blind.

**Decision.**

- sandyd emits one span per run and adds events to it: the egress verdict counts, each distinct denied target, and, from
  the host proxy, one count per route (`/forge`, `/llm`) by upstream status class, and the broker's answers to fetch and refresh
  (granted, refused, error). The broker emits its own audit and spans, tied to this span by `traceparent`.
  Events carry the profile name and the verdict. They never carry a token, a capability, a certificate or a path beyond
  the route prefix.
- A denied target is recorded only after it passes the host grammar, as the proxy does today. A malformed target is a
  count, never bytes. Distinct denied targets are capped per run (proposed: 64); the rest add to one overflow counter.
  Without the cap, a hostile job controls the cardinality of the data.
- A run with any denied egress or any refused or failed route call sets the span status to error. The pipeline's tail sampling
  keeps 100% of errors and 10% of the rest, so the events that matter survive.
- The host proxy adds a W3C `traceparent` for the run span to each broker fetch, so the broker's own audit and sandy's span
  correlate. The broker's audit stays in the broker. The broker must accept the header.
- sandyd exports over the existing OTLP edge endpoint with its own per-producer token. An unreachable collector never
  fails a run. Export is best effort and the receipt stays the local record.
- No headers, no bodies, no tunnel payload, no URLs beyond `host:port`.

**Consequences.** One place shows which hosts jobs tried and failed to reach, and which mints failed. The operator can
turn that into preset edits. The pipeline is traces only. Counts per day and per host need either span-derived metrics
(set aside in the Tempo decision) or a query over traces, which is enough for one operator.

**Set aside.** A custom collector or protobuf control plane: one operator does not need it. Logs-based collection: Loki is
out of scope in the Tempo decision.

## Test gates

Positive and adversarial tests, per decision. Each is a function that exists before the code that makes it pass.

| Decision | Positive                                                                                                                                                                                                                                    | Adversarial                                                                                                                                                                                                                                                                                                                                    |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1        | A run's `git` clone and an LLM call succeed with no credential in the guest or on the host filesystem. Revoking the runner at the broker fails the next request after at most one refresh interval, and the credential leaves proxy memory. | A guest request to a path or method outside the profile's rules, a redirect, or a request for another repository: refused. A guest-supplied `Authorization` header never reaches the upstream. The credential never appears in argv, the environment, a file, a log line or a guest share. The guest holds no token, key or certificate bytes. |
| 2        | Run with a preset reaches an entry and nothing else. A request subset narrows it.                                                                                                                                                           | Request names a host outside the preset: refused before any row. Preset file with a wrong mode, a symlink or an unknown field: daemon refuses to start.                                                                                                                                                                                        |
| 3        | A denied CONNECT appears once as a span event with its verdict. A mint failure sets error status.                                                                                                                                           | A guest requests 10,000 distinct denied names: at most 64 events plus one overflow count. A malformed target appears only as a count. A token value never appears in any exported field. A dead collector does not change the run's outcome.                                                                                                   |

## Adversarial pass

| Attack                                                                                            | Result                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hostile job looks for a credential to steal.                                                      | Mitigated. The guest holds none. It can only call its own run's routes.                                                                                                                                                                                     |
| Hostile job crafts requests to the host proxy (path tricks, header injection, request smuggling). | Mitigated by fixed upstreams, path and method rules, stripping guest headers, and the proxy adding the credential itself. Accepted residual risk: a parser bug in the proxy, which would expose the run's in-memory credentials and the runner certificate. |
| Host runner certificate or in-memory credential theft.                                            | Accepted, bounded: 1 h certificate, revocable at the broker, per-runner policy, no disk copy.                                                                                                                                                               |
| Revoked runner keeps working.                                                                     | Bounded by the refresh interval, then the proxy drops the credential.                                                                                                                                                                                       |
| A bug in a preset (too broad) grants every run that uses it.                                      | Accepted residual risk. One reviewed file replaces many unreviewed per-run lists. Preset changes go through a PR.                                                                                                                                           |
| Hostile job floods the telemetry with crafted hostnames (injection or cardinality).               | Mitigated by the grammar check, the per-run cap and the pipeline's scrub step.                                                                                                                                                                              |
| Telemetry holds a map of what jobs tried.                                                         | Accepted. It holds host names and counts only, in the operator's own pipeline.                                                                                                                                                                              |
| A trusted submitter passes a wide `--allow`.                                                      | Accepted. The class already carries the operator's trust (#641). Denied and allowed targets still reach the telemetry.                                                                                                                                      |

## Defaults chosen

The owner ruled that the host certificate may request any profile and asked for reasonable defaults on the rest.
Change a default with a new decision, not by editing this one.

| Point                  | Default                                                                                                                                                                                            | Reason                                                                                                                                                                                                                                                             |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Runner certificate     | One per host, held only by the egress proxy process.                                                                                                                                               | The owner's ruling that the certificate may request any profile makes a per-run certificate add an issuance call for no gain. The 1 h life and broker revocation bound theft.                                                                                      |
| Credential refresh     | Every 300 s. A refusal drops the credential from memory at once. A broker error keeps it until its own expiry, never past it, then fails closed.                                                   | Revocation takes effect within 5 min of a successful broker revalidation; during a broker outage a credential lives until its own expiry. A short broker blip does not fail running jobs, and a down broker still ends credentialed calls within the token's life. |
| Jobs without a profile | Keep free-form `--allow`, as today. Presets apply to jobs that name a profile (D8).                                                                                                                | Job submit has no submitter class (`environment_store.rs:147`, `audit.rs:179`); adding one is a wire change outside this package.                                                                                                                                  |
| Presets shipped        | `forge` (`github.com:443`, `api.github.com:443`), `crates` (`index.crates.io:443`, `static.crates.io:443`), `nix-cache` (`cache.nixos.org:443`). Operator reviews the host lists before first use. | Covers the clone, build and fetch paths sandy runs today. Credentialed forge and LLM traffic uses the proxy routes, not these entries.                                                                                                                             |
| Preset reload          | At daemon start, as profiles.                                                                                                                                                                      | One mechanism, no new reload path.                                                                                                                                                                                                                                 |
| Telemetry span cap     | 64 distinct denied targets per run, then one overflow counter. Denied targets and route counts only, no daily aggregates.                                                                          | Aggregates are a query over traces for one operator.                                                                                                                                                                                                               |
| LLM upstream           | The llm-gateway through a broker-issued requestor key. A host with no gateway uses the pinned provider route with a broker-issued provider key.                                                    | The gateway already holds per-requestor policy and spend.                                                                                                                                                                                                          |

## Not taken from Netflix

Zones and a `sandbox escalate` command, learn mode, a custom control plane, and L7 (method, path) policy in the egress
proxy. L7 needs TLS interception, which the owner ruled out. The broker's mode A scopes by method and path where it is the
endpoint.
