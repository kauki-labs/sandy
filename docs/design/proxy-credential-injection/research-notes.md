# Proxy credential injection: research notes (ground truth)

Written first. The factual floor everything else stands on. Research, don't recall.

## Sources consulted

Date: 2026-12-19. The code graph (codebase-memory-mcp) and direct reads, by three read-only research passes, one per repo.

- Sandy: `crates/sandy-egress-proxy/` (`src/llm.rs`, `src/main.rs`, `src/lib.rs`, `tests/`), `impls/agent/src/egress_relay.rs`, `impls/vm/src/egress_proxy.rs`, `impls/vm/src/vfkit.rs`, `crates/sandy/src/cred_broker.rs`, `crates/sandy/src/identity_profile.rs`, `crates/sandy/src/trust_root.rs`, `crates/sandy-api/src/cred.rs`, `crates/sandyd/src/credential.rs`, `crates/sandyd/src/operator_values.rs`, `crates/sandy-fabric/src/telemetry.rs`, `docs/decisions/` and `docs/design/credential-seam/`.
- Credential-broker: `crates/broker/src/` (`server.rs`, `policy.rs`, `lease_store.rs`, `source.rs`, `audit.rs`, `sources/`), `docs/design/credential-broker/`, `flake.nix`, `.github/workflows/pr.yaml`.
- Infra: `docs/decisions/llm-gateway.md`, `docs/design/llm-gateway.md`, `docs/design/acp-minimal-stack-ops.md`, `docs/design/otlp-tempo/README.md`, `k8s/apps/agentgateway/`, `k8s/apps/credential-broker/values.yaml`, `k8s/apps/telemetry/values.yaml`, `tf/eu-sk-ba5/20-apps-openbao-config/` and `tf/eu-sk-ba5/12-mesh-acl/`.
- The source article: Netflix Technology Blog, "Isolating, observing and controlling AI agents" (Dec 2026), read 2026-12-19.

## Current architecture (grounded in the repo)

**Sandy egress path.**

- `sandy-egress-proxy` holds a pure CONNECT core and an LLM reverse proxy. Its public API is `src/lib.rs:6-21`. `LlmProxy` loads each secret file once (`llm.rs:208`, `:283`, no refresh), requires an https upstream, disables redirects, refuses absolute URIs and any `Host` other than loopback, strips guest auth and `host` headers and injects `x-api-key`, `Authorization` or `x-goog-api-key` (`llm.rs:368-486`). There is no per-route method allow-list beyond `validate_path_safety` (`llm.rs:337`).
- The backend spawns one proxy per launch (`impls/vm/src/egress_proxy.rs`). The policy goes as JSON on stdin, either the bare allow-list or `{"allow","llm_routes"}` (`:210-220`). The environment is `env_clear()` plus `PATH` (`:394-397`). The proxy prints `READY` once bound (`main.rs:174`). Ports: `EGRESS_VSOCK_PORT=5001`, `LLM_VSOCK_PORT=5002` (`impls/vm/src/vfkit.rs:77`).
- The guest relay (`impls/agent/src/egress_relay.rs`) serves CONNECT on `127.0.0.1:3128` and the LLM route on `127.0.0.1:3129`, exports `HTTPS_PROXY`, `ANTHROPIC_BASE_URL=http://127.0.0.1:3129/anthropic` and `OPENAI_BASE_URL`, and a placeholder key `sandy-proxy-placeholder` (`:36`, `:39`, `:149`, `:160`, `:171-172`).
- LLM routes are built in two places: `crates/sandyd/src/operator_values.rs:15-80` and `crates/sandy-egress-proxy/src/llm.rs:35,98-135`.

**Sandy credential seam.**

- `CredentialProvider` (`crates/sandy-api/src/cred.rs:145`) has `mint`, `revoke`, `refresh`. Staging to a `0600` file is `mint_lease` (`crates/sandy/src/cred.rs:57-119`). Trust-root kinds are `Github` and `Gitlab` (`trust_root.rs:173-174`).
- A live mode B broker adapter exists: `crates/sandy/src/cred_broker.rs:354`, over mTLS with `POST /v1/leases` and `DELETE /v1/leases/{id}`, wired in `crates/sandyd/src/credential.rs:59-99` and configured by `SANDY_CRED_BROKER_URL`, `SANDY_CRED_CERT`, `SANDY_CRED_KEY`, `SANDY_CRED_CA`. Its client key is read from a file (`cred_broker.rs:8-9`).
- `IdentityProfile` has `name`, `credential`, `scope`, `service_secrets` (`crates/sandy/src/identity_profile.rs:81-86`). `SANDY_PROFILES` is read at start.
- `submitter_class` exists only for environments (`environment_store.rs:147`, `environment_driver.rs:346`). The job audit entry hardcodes `"trusted"` (`audit.rs:179`). There is no job-level class.
- No `opentelemetry` dependency exists in any `Cargo.toml`; only `tracing`. `TelemetrySink` mentions OTLP in a doc comment only (`crates/sandy-fabric/src/telemetry.rs`). `EgressReceipt.attempts` is reserved and always empty (#375).

**Credential-broker.**

- Code exists: `crates/broker/` (about 7.6k lines with tests): the mTLS lease API, OpenBao Transit GitHub, KV and OpenRouter sources, k8s auth renewal and a Helm chart. Only mode B is implemented, as `POST /v1/leases` and `DELETE /v1/leases/{id}` (`server.rs:436-440`). `docs/overview.md` ("design only") is stale.
- Policy rule `{spiffe_id, target, source, scope, max_ttl_secs}`, exact match on `(spiffe_id, target)` (`policy.rs:5-13`, `:105`). The request body is `{target, ttl_secs?, scope|scope_narrow?}` (`server.rs:144-149`) and carries no run id, profile or action.
- Lease record fields `lease_id, spiffe_id, target, source, upstream_handle, expires_at, revocable, revoked` in OpenBao KV (`source.rs:106`, `lease_store.rs:38`). A release that fails upstream writes `lockouts/<sha256(spiffe_id)>` (`lease_store.rs:30-35,95`) and answers `502 revoke-failed`; a locked runner gets `403 runner-locked` (`server.rs:166-185`, `:372-387`). Lockout is per identity.
- Identity: exactly one SAN URI with the prefix `spiffe://kauki.xyz/runner/` (`server.rs:36,84-108`). No CRL, so revocation relies on short TTL and the lockout.
- Audit: `AuditEvent` with `trace_id` from header `x-trace-id` only (`audit.rs:19-31`, `server.rs:424-428`), JSONL, mint fails closed if audit fails. No `traceparent`, no OTLP.
- Sources: `github`, `kv` (static, not revocable), `openrouter`. No Anthropic and no llm-gateway source.
- CI runs `scripts/validate_docs.py` and `nix run .#tests` (pytest on `tests/`). The Rust tests in `crates/broker/tests/` run in no step; `doCheck = false` (`flake.nix:46`).

**Infra.**

- llm-gateway: status proposed. Auth is a static client key per requestor (`hopr`, `bp`) in OpenBao `llm-gateway/clients`, synced by ExternalSecret (`k8s/apps/agentgateway/external-secret.yaml:19-20`). Provider keys are commented out. No runtime way to create a requestor key. Ingress `llm.apps.int.kauki.xyz` on `websecure,sandboxsecure` (`.244`).
- Broker deployment: provisioned as code, not live. `replicas: 0` until `clientCaPem`, `github.appId`, `installationId` are set; LB `192.168.1.247:8443` with its own TLS (`k8s/apps/credential-broker/values.yaml:7-21`). Role `runner-spiffe`: client EKU, URI SAN `spiffe://kauki.xyz/runner/*`, TTL 3600, `no_store=true` (`pki.tf:94-118`). Policy exists for `runner/ws01-pilot` only.
- OTLP/Tempo: every decision `Proposed`. Producers `sandbox-hopr`, `sandbox-bp`, `mesh-admin`, `agentgateway`; per-producer bearer tokens (`k8s/apps/telemetry/values.yaml:176-205`).
- Mesh ACL: `tag:sandbox-host` reaches `.244:443`, `.241:5223`, `.247:8443` (broker) and `.248:7443/7444` (sandyd) (`tf/eu-sk-ba5/12-mesh-acl/terragrunt.hcl:36-43`).

## Verified fact vs domain knowledge

| Claim                                                               | Verified fact / domain knowledge           | How checked (URL / repo path)                                            |
| ------------------------------------------------------------------- | ------------------------------------------ | ------------------------------------------------------------------------ |
| Sandy already injects LLM keys in the proxy                         | Verified                                   | `crates/sandy-egress-proxy/src/llm.rs:368-486`                           |
| A mode B broker client exists in sandy                              | Verified                                   | `crates/sandy/src/cred_broker.rs:354`                                    |
| The broker has only mode B in code                                  | Verified                                   | `crates/broker/src/server.rs:436-440`                                    |
| Broker policy has no profile or action dimension                    | Verified                                   | `crates/broker/src/policy.rs:5-13,105`                                   |
| Broker lockout is per identity                                      | Verified                                   | `crates/broker/src/lease_store.rs:30-35`                                 |
| The broker cannot revalidate without minting today                  | Verified (no such endpoint)                | `server.rs:436-440`                                                      |
| llm-gateway requestors are static                                   | Verified                                   | `k8s/apps/agentgateway/external-secret.yaml:19-20`                       |
| Job submit has no submitter class                                   | Verified                                   | `environment_store.rs:147`, `audit.rs:179`                               |
| Sandy has no OpenTelemetry dependency                               | Verified                                   | no `opentelemetry` in any `Cargo.toml`                                   |
| GitHub installation tokens live one hour                            | Domain knowledge, not fetched this session | see Sources, item 2                                                      |
| `GIT_CONFIG_COUNT` and `GIT_CONFIG_KEY_n` set config without a file | Domain knowledge, not fetched this session | see Sources, item 3                                                      |
| PKI revocation is by short TTL only                                 | Verified                                   | `tf/.../pki.tf:15`, broker verifier built without a CRL (`server.rs:60`) |

## Greenfield vs existing

- Extension: the LLM route proxy (`llm.rs`), the broker mode B API and its sandy client, the identity profile registry, the
  egress receipt and the broker's audit sink.
- Genuinely new: the proxy-side credential source with refresh and drop, the `/forge` route, the revalidate and supersede
  endpoints, per-profile lockout, the egress preset registry, the sandyd run span and OTLP export, and a sandyd producer entry.

## Implications for the proposal

- Reuse and extract the broker client (design amendment A2) instead of writing a second one.
- A 300 s refresh must not mint. The broker needs a revalidate endpoint (amendment A1).
- The first slice cannot use llm-gateway for `/llm`. Provider keys come from the broker's `kv` or `openrouter` sources (A3).
- Presets reach environments through profiles. Jobs without a profile keep free-form `--allow` (A4).
- The broker's Rust tests need a CI gate before any broker change is trusted (Block 0).
- Docs that say the broker or the seam adapter is unbuilt are stale and must be reconciled in the same effort (Block 9).

## Sources

1. https://netflixtechblog.com/isolating-observing-and-controlling-ai-agents-c8f6e4c505e7 (read 2026-12-19, saved with a summary in the operator's library)
2. https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app (not fetched this session; used only for the one-hour token lifetime, to be confirmed before Block 4 constants are final)
3. https://git-scm.com/docs/git-config#ENVIRONMENT (not fetched this session; used only for `GIT_CONFIG_COUNT`, to be confirmed in Block 5)
4. Local repositories at the paths above, read 2026-12-19.
