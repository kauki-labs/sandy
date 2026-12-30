---
title: "Decisions: credential broker"
status: accepted
project: sandy
updated: 2026-12-30
---

# Decisions: credential broker

How sandy's credential seam uses the `credential-broker` (#707, from #372 item 1). This record replaces the earlier
proposal of a sandy-owned injector. Sandy never terminates TLS for guest traffic: not in the egress proxy, and not in a
separate component.

**Status: partly built.** The broker is a running service with a lease API, and sandy is a client of it in two
places: the staged-token adapter (`BrokerCredentialProvider`, mode B) and the host egress proxy (`delivery = proxy`,
see "Built: the proxy lease path" below). Mode A with a per-run guest certificate (section 3) was not built and is
superseded by the proxy path. The owner's answers below reached the first session through a peer relay (sandy-63,
2026-11-11), not through a pinned or recorded owner comment.

## Context

Phase 1 stages the forge token as a `0600` file on the secret share ([`credential-seam.md`](credential-seam.md)
decision 2, [`sandyd.md`](sandyd.md) decisions 37 and 38). A hostile job can read it and send it out. Revoke and the
one-hour lifetime bound the damage; they do not prevent the leak.

The owner's answers on #749:

1. Minting is not sandy's job in the end. A separate repo, `kauki-labs/credential-broker`, stores secrets and holds the
   GitHub App keys. It has three delivery modes: A, a proxied call; B, a leased copy; C, an OIDC identity token.
2. One injector or one per run: moot, there is no injector.
3. A component that terminates TLS and reads guest plaintext is not acceptable. Redesign without it.
   _Clarified 2026-12-19 by the owner ([`operator-egress-policy-and-telemetry.md`](operator-egress-policy-and-telemetry.md)):_
   the rule forbids TLS interception and a guest CA. A host proxy that serves a guest-chosen plain-HTTP base URL and
   injects a credential into that request is allowed.
4. The first cut follows from what the broker offers.

## What the broker is today

From its README, `docs/overview.md`, `docs/decisions/`, `docs/design/credential-broker/` and `crates/broker/src/server.rs` (design read 2026-11-11, lease API re-read 2026-12-30):

- Status: a service with an mTLS lease API (below). Its sources are `github`, `kv` and `openrouter`; there is no
  llm-gateway source. The repo also holds an interim operator-side token minter for the `external` App
  (`scripts/github-app-token`) and acceptance tests.
- A runner authenticates with an mTLS client certificate from an OpenBao PKI engine, short TTL (decision
  `mtls-runner-identity`). The broker explicitly names a sandy microVM as a runner type.
- The App key sits in OpenBao transit, non-exportable. A runner never holds it.
- The broker's policy maps `{identity, action, target}` to a credential type, a mode and the narrowest scope.
- Mode A: the runner holds a capability bound to its identity, action, target and expiry. A per-job proxy forwards the
  call with the broker-held token. REST uses a method and path allow-list. Git uses smart HTTP, and a push is allowed
  only to the ref in the capability. GraphQL is denied. The upstream token never reaches the runner.
- Mode B: a lease. The runner gets a credential, the broker records a lease, revokes it at release or expiry, and probes
  for a 401. A failed revoke marks the runner revoke-failed and denies it new leases (REQ-7).
- Mode C is a seam only.

## Built: the proxy lease path

The lease API, as the broker serves it over mTLS (the runner's identity is the SPIFFE id in its client certificate):

- `POST /v1/leases` takes the target, the narrowing (`repositories`, `permissions`) and a lifetime, plus `run_id`
  (1 to 64 chars of `A-Za-z0-9_-`), `profile` (the profile-name grammar, or empty), `supersedes` (a lease id owned by the
  same SPIFFE id and profile) and a W3C `traceparent` header. A body without the new fields behaves as before.
  `run_id`, `profile` and the trace id go to the audit line and the lease record only.
- With `supersedes` the broker mints the new lease first, then releases the old one. The claim on the old lease is
  atomic: a second superseding mint for the same lease while one is in flight gets `409 supersede-in-progress`. That
  code is in the broker source (`server.rs`) but not in its docs. A gone old lease answers `410 superseded-lease-gone`.
  A failed upstream release of the old lease locks the runner.
- `GET /v1/leases/{id}` revalidates: it re-runs the policy for `(spiffe_id, target)`, the lockout and the revoked check,
  and makes no upstream call. `200` (active), `403` with `runner-locked` or `policy-denied`, `404` for an unknown lease or
  another identity's, `410` for revoked or expired.
- `DELETE /v1/leases/{id}` releases. A failed release marks the runner locked.
- The lockout is per runner, keyed by `sha256(spiffe_id)` whatever the profile, so a failed release under one profile
  denies every profile of that host. This is the "per runner" answer to the open point in section 5.

The adapter: `crates/sandy-broker-client` is the one mTLS client (mint, revalidate, release, `supersedes`). The
`BrokerCredentialProvider` (mode B, staged token) wraps it. The host egress proxy (`sandy-egress-proxy`) uses it for a
profile with `delivery = proxy`: the proxy, not the guest and not sandyd, holds the host runner certificate, mints one
lease per credentialed route, and injects the token on the plain-HTTP `/forge` base-URL route. The TLS path is
untouched (no interception, no guest CA). Details and the route rules: [`../architecture/spec.md`](../architecture/spec.md)
sections 4 and 5, and [`operator-egress-policy-and-telemetry.md`](operator-egress-policy-and-telemetry.md) decision 1.

Gaps that stay open:

- A lease for an LLM provider key needs a profile field that does not exist yet. Only the forge lease is wired from a
  profile today; the proxy's LLM route can take a lease but no profile asks for one.
- A profile's `pull_requests: write` is requested from the broker, but the `/forge` write gate opens only on
  `contents: write`.
- A sibling repository reached under an `insteadOf` prefix the run has no lease for fails closed (sandy#980).

## 1. Sandy is a client of the broker, not a holder of the App key

**Decision (recommended).** A new `CredentialProvider` implementation, `BrokerCredentialProvider`, in `sandy`. The
seam already has the right three verbs: `mint` is a lease request, `revoke` is a release, `refresh` is a renewal. The
trust-root registry (#592) gets a second kind, `broker`, beside the local GitHub App kind. A profile names a trust
root as today; the registry holds the broker address and the runner identity, never a key.

- The local App-key trust root stays. It is the path for a user with no broker, and phase 1 stays the path on the
  process backend, which has no secret channel for anything else.
- With a `broker` trust root the App key is not in sandy at all. That answers the earlier question of who mints: the
  broker, behind `sandyd`'s request.
- `sandyd` is a broker runner. It holds a short-lived client certificate and asks for a lease per run. The
  certificate's private key stays in `sandyd`, never in a guest.
- The bracket is unchanged: mint, stage, revoke, fail closed. A broker that is down or denies at mint refuses the run
  (decision 37). A revoke that fails is logged and reported as today.

## 2. First cut: mode B, a leased copy

The broker's mode B for a GitHub installation token fits the existing path and needs no guest change.

- `sandyd` leases the token, stages it as today, and releases the lease at teardown. The broker's ledger and probe
  replace sandy's own best-effort revoke.
- Renewal for an environment (decision 38) is a new mint with a new lease id, since a GitHub token cannot be extended.
  The order of decision 38 holds: stage the new token, then release the old lease, so the renewal carries both lease
  ids. A failed renewal keeps the old token and does not release it.
- Cost: the token is in the guest again. A hostile job can still send it out until it expires or the broker revokes it.
  #745 (the vfkit guest can overwrite its staged token, which weakens the redactor) is unchanged for this mode. The
  gain is real but narrow: the App key is out of sandy, the lease is scoped to the run's repositories, and revocation
  has a probe.

## 3. Later: mode A, the guest never holds the upstream credential

This is the mode that closes the exfiltration. It works without any sandy component reading guest traffic.

- **Path.** The guest tool talks to the broker's proxy directly. Traffic leaves through the guest relay and the egress
  proxy as a CONNECT to the broker host on 443, and TLS runs from the guest to the broker. The egress proxy stays a
  CONNECT filter ([`egress-proxy.md`](egress-proxy.md) decision 4 stands). The broker host joins the run's egress
  allow-list. The proxy's address filter refuses private ranges, CGNAT `100.64/10` and loopback unless the allow-list
  names the IP; a broker on a tailnet or private network therefore needs an `ip:443` entry, and a public hostname does
  not.
- **Guest tooling.** The guest holds a capability and the broker base URL, not a token. Each client is its own slice and
  its own live row: a client that cannot take a base URL gets no credential. It does not fall back to anything weaker.
  - `git`: pointed at the broker with `url.<base>.insteadOf`, set through `GIT_CONFIG_COUNT` environment variables and
    scoped to the run's target repositories, not to all of `https://github.com/`. A broad rewrite would send public
    clones, flake inputs and cargo git dependencies to the broker, which denies by default. `git` can present the
    client certificate itself (`http.<url>.sslCert` and `sslKey`). So `github.com` stays reachable for other traffic
    only if the run's allow-list names it.
  - `gh`: the broker denies GraphQL (broker block 5), and `gh pr create`, `gh pr view` and `gh pr list` use GraphQL.
    Only REST-based commands (`gh api` and a few others) can pass. As far as I know `gh` has no client-certificate
    option, so the `gh` wrapper needs a guest-local shim that adds the certificate, which is a new guest component.
    The `gh` slice must name the commands that survive and fail its live row on the rest. A later broker decision
    about GraphQL would change this.
- **Guest identity.** The broker binds a capability to a client certificate. A microVM guest has none of its own. The
  recommended shape is a per-run certificate issued for the run and revoked at its end, which the guest holds. A guest
  can then use its capability and certificate for one action on one target until expiry; it cannot use the broker for
  anything else, and it holds no repository-wide token. This leaves a credential in the guest, a narrower one. The broker
  already treats a sandy microVM as a runner (`mtls-runner-identity`, and its acceptance 2 has the runner hold the mode
  A capability), so the question for the broker is one: who is the runner identity, and how does a guest get its
  certificate. Issuance needs a constraint: block 2 maps any subject that matches the allowed pattern to a policy, so a
  stolen `sandyd` that may issue any subject in the pattern chooses its own policy. Either the broker issues the child
  certificate after its own policy check, or the pattern is pinned to a `sandyd`-bound prefix. Needs an answer from the
  broker repo before this slice.
- **Set aside.** A TLS-intercepting proxy mode, ruled out earlier. A host relay that takes plain HTTP from the guest and
  adds the mTLS to the broker was set aside here at first; the owner's clarification of answer 3 (2026-12-19) allows a
  host proxy on a guest-chosen base URL, and
  [`operator-egress-policy-and-telemetry.md`](operator-egress-policy-and-telemetry.md) decision 1 supersedes this section
  for the guest-credential question: the proxy fetches from the broker with the host certificate and injects.
- **Compatibility.** Mode A is an opt-in per profile and per client. The staged token and the refresh of decision 38
  are not removed for anyone: a profile that does not opt in keeps mode B or the local trust root, and a service that
  reads the staged file at use time keeps working. A profile that opts in loses the staged file, so every client it
  runs must be one of the converted clients above. `gh` needs a credential configured before most commands run, which
  the wrapper and its shim supply.
- Not built as written. The per-run guest certificate and capability were replaced by the proxy lease path above, where
  the guest holds no credential at all. Broker mode A is still a broker feature; sandy does not use it.

## 4. Capability table

| Holder                 | Mode B                                      | Mode A                                           |
| ---------------------- | ------------------------------------------- | ------------------------------------------------ |
| Broker                 | App key (OpenBao), the lease ledger         | App key, per-job proxy, the installation token   |
| `sandyd`               | Its runner certificate, the leased token    | Its runner certificate, a per-run cert request   |
| Guest                  | The leased token, scoped to the run's repos | A capability and a per-run cert, one action each |
| Egress proxy           | Nothing, CONNECT filter                     | Nothing, CONNECT filter                          |
| Anything else in sandy | Nothing                                     | Nothing                                          |

No sandy component holds the App key under a `broker` trust root, and none reads guest TLS plaintext. The broker
reads a request only because the guest addressed it as the endpoint.

## 5. Failure and the revoke granularity

- **Broker unreachable or denying at mint:** the run is refused, no partial state (decision 37).
- **Renewal fails:** as decision 38. The old token stays until it expires; the credential path fails then.
- **Release fails:** the broker marks the runner revoke-failed and denies it new leases, retries, and alerts (REQ-7).
  If `sandyd` is one runner, a single failed release stops every run on the host, so the identity must not be per host.
  A per-run identity is already ending when its release fails, so the lockout protects nothing there; per runner is the
  rule: the profile is caller-asserted, so a per-profile lock could be dodged. This is an open point for the broker, owner decision 3 below.
- **Lease record lost:** the token still expires by its own lifetime; the broker reports an orphan.
- **`sandyd` crashes:** a lease ends at its TTL, and the broker's explicit revoke of the runner certificate revokes the
  runner's leases (broker acceptance 4 and 5). Nothing in the broker spec revokes on certificate expiry. A GitHub
  installation token lives about an hour in any case, which is the hard bound.

## Adversarial pass

| Attack                                                       | Answer                                                                                                    |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| Hostile job reads the leased token (mode B)                  | Succeeds. Bounded by the lease scope, the lifetime and the broker's revoke. Not closed in this mode       |
| Hostile job replays a capability on another repo or ref (A)  | The broker refuses: the capability is bound to action, target, identity and expiry (broker REQ-8)         |
| Hostile job uses its per-run cert for another action (A)     | Refused by policy: deny by default, narrowest scope                                                       |
| Guest supplies its own `Authorization` toward the broker     | The broker strips it and uses its own token (broker block 5)                                              |
| Guest floods the broker                                      | The broker throttles per runner; the egress proxy's own caps apply to the CONNECT                         |
| One run's failed release locks out every run                 | Per-run or per-profile runner identity; open point                                                        |
| Broker compromise                                            | It holds the App keys of every installation it serves. Its custody is the broker's own decision record    |
| The broker is down                                           | Runs with a `broker` trust root refuse to start. The local trust root still works                         |
| `sandyd` runner certificate is stolen                        | The thief can lease for the policy's repositories until the certificate expires; short TTL, broker revoke |
| A later non-GitHub upstream echoes the request in a response | Not a sandy matter in this shape; the broker's per-upstream proxy checks it                               |

## Work, in order

1. Ask the broker repo for a lease API (mint, renew, release, revoke-all) and typed errors. Done: the lease API above
   exists (mint, revalidate, supersede, release). The contract must also fix the request shape: a sandy profile carries
   repositories and permission sets, and the broker policy speaks `{identity, action, target}`. State the mapping and
   who narrows.
2. `BrokerCredentialProvider` against a fake broker (tier 2), the `broker` trust-root kind, and the registry entry.
3. A live row against a real broker once one exists.
4. The redactor: under mode B the staged file is read as today. Under mode A there are two secrets, the capability and
   the per-run client key. `sandyd` holds a copy of each in memory, and the redactor, the shred and `gc` paths and the
   live byte scan cover both. That touches `cred_bracket.rs`. #745 closes for mode A only after that lands.
5. Mode A, one client at a time: `git`, then the `gh` wrapper. The live row proves the tool works with no token in the
   environment or on the share, and scans the share and the console for the capability and the per-run client key.

## Consequences

- INV-1 gets no new exception. No sandy process reads guest plaintext.
- #706 and #708 do not wait on this. Decision 38's option C (`sandyd.md`) is now mode A of the broker, not a sandy
  component.
- Cross-repo, for the broker to amend (not edited here): its spec's escalation appendix and its proposal name a
  TLS-terminating egress proxy (sandy #372) as a fallback. The owner ruled that out.

## Owner decisions needed

1. **Record the answers.** The four above reached me by relay. Post them as a recorded comment on #749 (or the pinned
   decisions comment) so the record can cite them.
2. **First cut.** Recommended: mode B through `BrokerCredentialProvider`, then mode A per client.
3. **Runner granularity and identity.** Recommended: one broker runner identity per profile, so a failed release
   cannot freeze the host. Together with decision 4 this is one question for the broker: who is the runner identity,
   and how does a guest get its certificate. It needs a broker answer.
4. **A per-run client certificate in the guest** for mode A. Recommended, because the capability is bound to a
   certificate. It leaves a narrow credential in the guest. The alternative is a plaintext host relay, which answer 3
   forbids.
