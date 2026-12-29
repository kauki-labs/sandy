# Test methodology: Proxy credential injection

- **Two classes per block:** verification (did we build the thing) and adversarial (does it
  survive the world). Every case that can fail in two directions gets both signs. The spec's per-block tables are the contract.
- **Assert the bad behaviour explicitly.** A refused request, a dropped credential or a locked runner must
  produce an observable signal: a status code, a counter, an audit line. Name the fault-injection point for each.
- **Secret scans are tests.** Every block that touches a credential ends with a scan for token, key and certificate bytes over
  the environment, argv, logs, run directory, guest share and exported spans. The scan must fail the test when it finds one,
  and a positive control (a planted canary value) proves the scanner can find one.
- **Capability checks:** present-in-image (static scan) vs active-at-runtime (queried live). Never infer state from an absent signal.
  Block 11 starts only when "the OTLP pipeline is applied" is observed, not assumed.
- **Fakes and live.** Blocks 0 to 11 use fakes (fake broker over mTLS, fake GitHub, fake clock, `FakeBackend`). Only Block 12 may
  count as live proof (sandy INV-S9: a live scenario is never counted green from a fake).
- **Fault-injection catalogue:**

| Block | Inject                                                       | Must observe                                                                  |
| ----- | ------------------------------------------------------------ | ----------------------------------------------------------------------------- |
| 0     | A failing broker test                                        | CI job red                                                                    |
| 1     | Hostile `run_id`, `profile`, `traceparent`                   | `400`, no raw value in logs or audit                                          |
| 2     | Policy rule removed, failed old-lease release, foreign lease | `403`, lockout for the runner under any profile, a NUL-byte id refused, `404` |
| 3     | Handshake rejection, `Debug` print                           | Typed error, redacted output                                                  |
| 4     | Broker down at start, `403` mid-run, `500` mid-run           | No `READY`, credential dropped, kept until expiry                             |
| 5     | Other repo, GraphQL, path tricks, redirect                   | `403` or `400`, upstream untouched, redirect not followed                     |
| 6     | Host outside preset, bad registry file                       | Refusal before any row, daemon start refused                                  |
| 7     | Broker refusal at start, CONNECT TLS probe                   | Infra fault band 3, no TLS termination                                        |
| 8     | Unknown host certificate, key material in state              | Handshake rejected, grep empty                                                |
| 9     | Stale-claim sweep                                            | No stale text                                                                 |
| 10    | Forged producer stamp, oversize body                         | Token's own stamp, rejected                                                   |
| 11    | 10,000 distinct denied names, collector down                 | 64 events plus overflow, outcome unchanged                                    |
| 12    | Revocation mid-run, guest hunt, revoked runner retry         | Request fails within one refresh, nothing found, refused                      |

## Acceptance gate

Block 12 passes all five criteria in the spec's "Acceptance criteria". The hinge (criterion 5) passes when twelve revalidations
per hour per run produce zero upstream calls and at most one upstream mint per token lifetime, read from the upstream's own
counters. Criterion 2's bound is 300 s plus request time; a measurement above that fails the gate and reopens OI-6.

**Eval baseline (before dispatch).** There is no model in this pipeline, so the baseline is the existing suites: sandy
`cargo nextest run -p sandy-egress-proxy` and the full workspace, the broker's Rust tests (gated by Block 0), and infra
`nix flake check`. Each block records the suite's passing test identifiers before it starts. Every recorded identifier must still pass, or be listed as removed with a stated reason; a block that fails this is not GREEN. The
full-pipeline regression check is Block 12.
