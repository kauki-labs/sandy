---
title: "Decisions: broker API tier"
status: proposed
project: sandy
updated: 2026-11-03
---

# Decisions: broker API tier

The HTTP tier in front of sandyd (`sandy-broker`, #591). `sandyd.md` decision 7 puts every
non-CLI client behind it, and decision 25 makes `sandy-mcp` its first caller. The wire
contract is [`../api/broker.openapi.yaml`](../api/broker.openapi.yaml). This record covers the
job and environment endpoints (sections 1 to 6). Attach and link are deferred (section 5).

All decisions here are **proposed**. Items marked _owner_ touch security or the public API
and need ratification on #591.

## 1. A separate process that speaks the control RPC over UDS

**Context.** `sandyd.md` decision 24: one sandyd per submitter user, and UDS peers must share
the daemon's uid. A broker that serves HTTP clients is a UDS peer of sandyd.

**Decision.**

- `sandy-broker` is its own binary and crate. It depends on `sandy-control-proto` for the
  frame codec and never on `sandyd`. It runs as the daemon's user and opens one UDS
  connection per control RPC, each with a 30 s deadline. Submit, list and get make one RPC.
  Cancel makes one. A submit makes a second RPC only when the owner-table save fails and the
  job is cancelled.
- The HTTP server is `hyper` 1 with hand-routed paths. The lockfile already holds it through
  `reqwest`. No web framework is added.

**Consequence.** sandyd sees one submitter, the broker's uid. Per-client identity does not
cross the UDS, so **every per-client check (list, get, cancel) happens in the broker**.
Receipts' `who` (#413) records the broker, not the HTTP client, until #566 settles
multi-tenancy.

**Alternative set aside.** A listener inside sandyd: it would put HTTP parsing, client
auth, and the token store inside the process that holds submitter caps.

## 2. Client identity: a static token file, loopback only (_owner_)

**Decision.**

- The broker reads a clients file (0600, refused otherwise): per client an `id`, the
  SHA-256 of its bearer token, a `max_isolation_class`, and `roots` (see 4). It never stores
  or logs a token.
- A request without a valid `Authorization: Bearer` gets `unauthenticated`. Tokens compare in
  constant time.
- The bearer path binds loopback only. A non-loopback address is refused at startup unless the broker
  runs in mTLS mode (decision 10, #887), where there is no bearer.

**Alternative set aside.** Deciding mTLS client auth in the first slice: a security-model choice that
belonged to the owner. The owner ratified this file and pulled mTLS forward (#607, 2026-11-14); decision 10 is that
slice. `sandy-mcp` accepts only loopback `http` today and keeps the bearer path.

## 3. Job ownership and the attach token stay in the broker

**Decision.**

- `Submit` returns the attach token. The broker stores `job_id -> (client id, token)` in a
  0600 file written with `sandy-fsutil`. It survives a broker restart. No response body, error,
  or log line carries the token.
- `get`, `cancel` and list act only on the caller's own jobs. A job of another client and an
  unknown job both return `not_found`, so a caller cannot probe ids (`sandyd.md` decision 23).
  Cancel presents the stored token to sandyd.
- A job with no stored token (a restart that lost the file) is uncancellable through the API,
  as in decision 23. The operator path `sandyd cancel` still works.
- One broker per state directory: the broker holds an exclusive lock on `owners.lock` for as
  long as any handler holds the table, so a second instance cannot clobber it.
- **Residual: a crash, or a reply timeout, between sandyd accepting `Submit` and the table write**
  leaves a job with no owner. On a timeout the broker never learns the job id, so it cannot
  cancel it. `SubmitRequest` has no correlation key and `ListResponse` carries no token,
  so a restarted broker can neither link nor cancel it. Closing it needs a control-RPC
  change (a client-chosen key echoed durably, and a recoverable cancel authority). The
  operator path `sandyd cancel` still works. Tracked in #621.

## 4. Host paths in a submit body fail closed (_owner_)

**Context.** `SubmitJob.inputs[].host`, `outputs[].dest` and `secrets[].host_path` name host
paths that sandyd reads or writes as its user. Over HTTP that lets any client make the daemon
touch any path of that user: a confused deputy.

**Decision.** The broker refuses a path outside the client's configured `roots`: it must be
absolute, contain no `..`, and reach its target through no symlink below the root (a dangling
link and a link that stays inside the root are refused too). A client with no `roots` may not
send inputs, outputs, or secrets. A request for an isolation class above the client's
`max_isolation_class` is `forbidden`. `required_isolation_class` has no default: a missing
field is `invalid_request`, as in the contract.

The broker also refuses a clients list with a duplicate id, a duplicate token hash, an empty
id, or a hash that is not 64 lowercase hex digits. It caps open connections, times out slow
request headers, and runs each request on its own task, so a client that hangs up mid-submit
cannot leave a job without an owner.

**Consequence.** The contract is unchanged on the wire. These are new refusals, so `sandy-mcp`
tests keep passing.

**Root sent to sandyd (#618).** The broker also sends the root that contains each path in the optional `root` of the
control `Submit` input, output and secret messages, and rewrites the path onto it. The root is the operator's
configured root in canonical form, resolved once at startup (a root that cannot be resolved, or whose real name is not valid UTF-8, refuses startup naming it: the wire carries text, and a lossy conversion would name another directory), never a spelling the client chose: `sandyd` follows the root, so a client that named its path through a symlink it
controls would otherwise make that alias the root and retarget it after the check. When several of the client's roots
contain the path, the nearest wins. The path a client sees back (an output destination in the result envelope) is the
canonical one. The HTTP contract does not change. `root` is not a boundary on the local control RPC: only the broker
sets it, per client, and a caller of the control socket can send any root. `sandyd` opens a rooted input or output beneath that root without following a link when the host has `transfer`, because it
carries them over the data link. The executor opens every other rooted path the same way (`sandy::stage`): each rooted
secret, and rooted inputs and outputs on a host with no `transfer`. Only a host that opens a rooted path itself needs
`path_root`, because an older executor would drop the field. So a rooted secret, or a rooted input or output on a host
with no `transfer`, is placed only on a host that declared it, and with no such host the submit is refused naming the
capability. A host with `transfer` and no `path_root` still takes rooted inputs and outputs when no secret is rooted.

**Residual risk (_owner_).** The broker's own check is a point in time. It is closed for the paths the broker sends
(#618): `sandyd` and the executor open each beneath the client's canonical root without following a link, so a parent
directory swapped after the check is refused. What remains is a client that can write inside its own root and so
changes what its paths name there, and a hard link planted inside the root (guest-shares decision 14). A client must
still be trusted with the files under its roots, and a path sent through the local control RPC has no root.

## 5. Deferred in this slice

- `attach` is no longer deferred: decision 7 bridges it (#616).
- Output retention across a broker restart, and in sandyd, is not built: decision 8 keeps output in broker memory only.
- `link` returns `unsupported` until T3 offers an external link interface (#585 open point 1).
- Rate limiting, quotas, and the audit trail are #596.
- `SubmitJob` has no `request_id`. Job idempotency is a contract change and is not made here.

## 6. Environment endpoints map onto sandyd's typed environment RPC (#587 A2)

**Decision.**

- Spawn, get, stop, resume, cancel and delete each make one control RPC with the typed
  messages. The broker never forwards client JSON bytes: sandyd compares the create spec
  byte for byte, so the broker builds the message.
- sandyd keys idempotency over all callers. The broker sends `idempotency_key` as a 16-digit
  hash of the client id, a dot, and the client's `request_id` (at most 111 characters of
  letters, digits, `-`, `_`, `.`). Two clients never collide, and one cannot learn another's
  environment through a repeated key.
- The owner table records the environment and the request id per client. Another client's
  environment, and an unknown one, both give `not_found` on every route, and list shows only
  the caller's.
- Per-client quota: `max_environments` in the clients file (default 4) counts the client's
  non-terminal environments. A replay of a request id the client already used skips the check only while sandyd still
  holds that environment: the broker asks sandyd (`GetEnvironment`), and if retention has
  collected it (`NOT_FOUND`) the replay would create a new environment, so both checks run.
  The sweep can also collect the row between that lookup and the create. When a replay
  that skipped the checks gets back an id other than the recorded one, the broker runs both
  checks then; over quota, it deletes the new environment, does not record it, and answers
  `quota_exceeded`. A replay that returns the recorded id, even a deleted one inside the
  window, is never checked.
  Creates of one client run one at a time, so the check and the create cannot race, and one
  client cannot hold up another.
- sandyd's `EnvironmentError` codes map to fixed messages: `NOT_FOUND` 404 `not_found`,
  `REQUEST_ID_CONFLICT` 409, `QUOTA_EXCEEDED` 429, `UNSUPPORTED_FOR_LIFETIME` 409,
  `INVALID_STATE` 409 and `INVALID_ARGUMENT` 400 as `invalid_request`. sandyd's own text is
  not relayed.
- A create whose owner save fails answers `unavailable`. The client's retry replays the create,
  gets the same environment, and records it, so no orphan outlives a retry.
- A client may hold `max_environments` non-terminal environments (default 4) and may ever
  create `max_environment_records` (default 64). sandyd keeps a deleted row for replay, so without
  the second limit one client could create and delete many rows. sandyd now collects deleted rows
  after a retention window and counts only rows that are not deleted against its cap (#633,
  sandyd decision 27), so the record cap is a per-client bound, not the only defence.
- List and the quota check read sandyd's list page by page (500 rows a page, following
  `next_page_token`) and filter to the caller's rows. The broker reads at most 10000 rows for one
  request; a daemon holding more answers `unavailable` and logs it, never a truncated list or
  quota count. The broker's own list is not paged: a client sees only its own rows, which
  `max_environment_records` bounds.
- A create that sandyd answers with an environment another client already owns is refused
  (`TakenOver`), and two clients whose ids share a 16-digit hash prefix are refused at startup.
- `failure.reason` is neither relayed nor logged by the broker: it is sandyd's text and may name
  a path or a credential once the launch driver writes it, and sandyd's store holds it for the
  operator. `failure.step` is relayed only if it is a plain name (at most 64 characters of
  letters, digits, `-`, `_`, `.`), else as `unknown`.
- `connection.url` is relayed only while the state is `ready`. A stopped, failed or deleted
  environment has no reachable service, and a URL sandyd still holds for it could outlive the
  delete.
- A client may name only the profiles in its `profiles` list (`forbidden` otherwise). An empty
  list allows none. sandyd owns whether a profile exists (#592); the broker owns who may use it.
- `ttl_secs` is bounded by sandyd (1 to 604800). Any client may still ask for a `persistent`
  lifetime: a per-client lifetime policy is an owner decision (#607).
- An owner file in the earlier job-only shape fails the load.
- `steps` is provisional: sandyd sends none until the launch driver (#587 slice C), and each
  name maps to status `pending` until slice C pins the format.

**Residual.** A create whose reply times out and is never retried leaves an environment with
no owner, which the broker cannot list. sandyd's own row cap and the profile checks still apply
to it. Closing it is the correlation work in #621. A create whose owner save fails answers
`unavailable`; a retry that arrives when the client is at its quota gets `quota_exceeded`
and does not replay, because the broker has no record of the request. The broker does not
record the request before the create: a refused request that was then corrected would skip the
quota check, and a client could exceed the quota by one environment per distinct key.

## 7. Attach is a ticket plus a bearer-gated NDJSON stream (#616)

**Decision.**

- `POST /v1/jobs/{id}/attach` (bearer) mints a random 256-bit single-use ticket for the caller's
  own live job and answers `{"stream_url": "/v1/jobs/{id}/stream/{ticket}", "expires_in_s": 30}`.
  `stream_url` is a relative path: the client resolves it against the API URL it already uses.
  A foreign or unknown job is `not_found`; a finished job is `unavailable`. This call does no
  attach RPC and no join.
- Tickets live in broker memory only, never on disk, and expire after 30 seconds. A client holds
  at most 4 tickets plus open streams, and the broker at most 32. Over a cap answers
  `quota_exceeded` (429). No new public error code.
- `GET /v1/jobs/{id}/stream/{ticket}` needs the bearer too, so a leaked URL alone gives
  nothing. An unknown, expired, malformed, other-client or other-job ticket gives one identical
  `not_found`; a mismatched presenter does not spend the ticket. A valid ticket is removed
  before anything else, so it works once.
- The broker then makes the attach RPC with the stored attach token, connects to sandyd's attach
  socket and sends `Join` with the cap. `Refused`, a timeout (10 s) or any fault gives a fixed
  `unavailable`; sandyd's text is not relayed.
- The response is `200`, `application/x-ndjson`, `Cache-Control: no-store`, chunked. Each
  delivered stdout or stderr chunk is `{"type":"output","data":"<base64>"}` (bytes opaque,
  streams merged). The last line is `{"type":"exit","reason":...}` with `closed`,
  `job_terminal:<JOB_STATUS_*>`, `job_terminal_truncated:<JOB_STATUS_*>` or a fixed `fault:` text (`fault:data plane error`, `fault:status unavailable` after 5 failed status polls in a row, `fault:credential expired` when an mTLS client's pin passes `not_after`). The shape follows the CLI's
  `daemon attach -o json` (#513) minus its `attached` line, which carries the cap.
- The token and the cap never appear in a response, header, URL or log line (a test scans the
  captured logs). The broker never logs the stream URL or a ticket.
- The stream is read-only. The broker never writes to the data-plane connection and never
  closes its write half: a client EOF makes sandyd's relay leave. Archive frames are dropped.
- sandyd replays the channel from sequence 0 on every join. A second stream for the same job
  sees the output again. Accepted.
- The broker polls job status about once a second, the first poll one period after the join (the
  replay is already flowing). On a terminal status it keeps forwarding until the data plane has
  been quiet for 500 ms, then sends `exit` `job_terminal:<STATUS>`. If frames still arrive 30
  seconds after the job ended, it sends `job_terminal_truncated:<STATUS>`: the output is
  incomplete and the client can open a new stream to replay it. An unknown job status reads as
  `JOB_STATUS_FAILED`, as the status route does.
- Every write to the client waits at most 30 seconds. A client that stops reading loses its
  stream and frees its slot; the data-plane buffer is two frames. If the HTTP client goes away,
  the broker drops the data-plane connection at once, even while a status call is outstanding,
  and sends nothing. The job is untouched.
- The stream's producer task has its own cap: the handler slot is free once the response head
  is out, so the ticket and stream caps above bound the producers.

**Side effect.** An open broker stream is an attach to sandyd. On a remote host that keeps the
job attached and lifts the unlimited-while-attached policy (#340, `sandyd.md` decision 14) for as
long as the stream is open, up to the client's four. Closing the stream restores it.

## 8. Output is read by offset from a broker-held buffer (#643)

**Context.** sandyd keeps no job output. Output reaches the broker only on the attach socket, and
attach ends when the job does. A polling client needs one request per call and needs output after exit. The owner chose a broker
route over a stream reader.

**Decision.**

- When the broker accepts a submit it starts one collector task for that job. The collector
  makes the attach RPC and joins the attach socket like a stream does (decision 7), polls job
  status once a second, and after a terminal status drains until the plane is quiet for 500 ms
  (30 s at most). It appends each stdout or stderr chunk to the job's buffer.
- The collector attaches with `collector: true` and the attach token (`sandyd.md` decision 32).
  sandyd mints a read-only cap under its own peer name for it. That cap is a membership of its
  own: a submitter attach mints the shared `operator` membership with one cursor, and a
  collector on it would take messages from a client's stream. A collector join is not counted
  as an attach and sends no `AttachStateChanged`.
- At most 16 collectors per client and 64 in all (`Tuning`). sandyd's accept loop serves 256
  attach connections, so unbounded collectors could starve every other attach. A job past the
  bound is accepted at once and its collector waits for a slot. sandyd replays the channel from
  the start on join, so a late collector still gets all of the output while the channel is
  retained. If the channel is gone by then the buffer ends with a fault.
- Buffer bounds: 1 MiB per job, the oldest bytes dropped. The 16 MiB total is split evenly over
  the configured clients. A client over its share loses its own oldest finished job first, then
  its growing job drops its oldest bytes. One client's output never evicts another's. Offsets stay
  absolute across drops.
- `GET /v1/jobs/{id}/output?offset=N&limit=M` (bearer) answers `data` (base64), `offset`,
  `next_offset`, `dropped`, `done`, and, when done, `state` and `fault`. `limit` defaults to
  64 KiB and clamps to 1..256 KiB. Another client's job and an unknown job give one identical
  `not_found`. An offset past the end, a repeated or unknown query key, or a non-integer value
  gives `invalid_request`.
- A finished job's buffer is readable for 15 minutes after collection ends
  (`SANDY_BROKER_OUTPUT_RETENTION_SECS`, whole seconds, 1 to 7 days; a larger value stops
  the broker at start), then `not_found`. Expired buffers are swept on the next submit or read.
  After the job ends the collector keeps draining until the data plane is quiet for 500 ms, and
  for 30 s at most, so `done` can lag the exit by that long.
- Dropping the broker aborts every collector task, which closes their attach connections.
- A collector that cannot attach (five tries), loses the data plane, or loses the status path
  ends the buffer with a fixed `fault` text. Output may be missing; the route says so instead of
  reporting a clean `done`. The texts: `collector could not start`, `collector could not attach`,
  `job ended before the collector attached`, `data plane error`, `data plane closed` (EOF: sandyd
  closes a collector only on a delivery fault), `status unavailable`, and `output still arriving
when collection stopped` (frames still flowed 30 s after the job ended). Join retries are 10 s
  apart, and a failed join is retried the full five times even after the job ended, since sandyd
  keeps the channel for a while. `done` with a `fault` means collection stopped, not that the
  job finished; the job status route gives the lifecycle. Output responses carry `Cache-Control:
no-store`. A `limit` below 1 is raised to 1.
- Nothing is written to disk. A broker restart loses every buffer: the route answers
  `not_found` for jobs submitted before it, for good, and finds jobs submitted after it at once. The OpenAPI text says this.

**MCP.** `sandy-mcp` has no output tool and no attach tool (#643). The attach tool returned a relative stream URL an
agent cannot open, and raw job output returned through a tool would bypass the secret guard (O8). An agent reads output
through `GET /v1/jobs/{id}/output`. Owner decision, 2026-11-14; `sandyd.md` decision 25 stays.

**Set aside.** Persisting output to disk, and retention in sandyd. Both are separate work.

## 9. The broker names the client in the job receipt (#888)

**Decision.** `sandyd` records one submitter, the broker's uid, so the broker passes the client id of the bearer token
that made the request in `SubmitRequest.client_id`. The receipt's `who.identity` is then `broker:<client_id>`
(`authenticated: false`, as nothing verifies the id until #413). A client cannot name another client: the submit body has
no such field, and the id comes from the authenticated client only. The broker connects to `sandyd`'s broker socket
(`SANDYD_BROKER_SOCK`), the only socket on which `sandyd` honours the field (`sandyd.md` decision 39). The broker
derives the attach socket as a sibling of the control path, so the broker socket sits in the directory of the main
socket (`sandyd` refuses to start otherwise). The broker refuses a clients file whose id is empty, longer than 128 bytes or holds a control character. The HTTP contract does not
change.

## 10. Remote callers over mutual TLS: pinned client certificates (#887)

**Context.** The broker listens on loopback and authenticates a bearer token (decisions 1 and 2). The owner ratified that
model on #607 and pulled forward remote callers with mTLS. The mesh already has the TLS stack and the trust model
(`sandyd.md` decision 20: pinned per-peer keys, no CA, client auth mandatory), and the broker already depends on
`sandy-conn`. Nothing new is added to the crypto dependencies.

**Decision.**

- **One broker is in one mode.** With no `--tls-identity-dir` the broker is as before: plaintext, bearer, loopback only.
  With `--tls-identity-dir` it is mTLS only: the listener accepts nothing but mutual TLS, on any address, and there is
  no bearer path. A bearer token is never accepted over a non-loopback listener, because there is no non-loopback
  listener without mTLS.
- **A non-loopback bind is accepted only in mTLS mode.** Without it the broker refuses to start, as today
  (`BrokerError::NonLoopback`, whose text now says why).
- **The listener is `sandy_conn::listen_tls`.** Same stack as the mesh: rustls with the `ring` provider, the library's
  safe defaults (TLS 1.2 and 1.3, AEAD suites only), client authentication mandatory (an anonymous peer fails the
  handshake), no CA and no chain validation. The handshake runs in the connection's own task under a 10 s timeout, so
  one slow peer never delays the next accept.
- **The broker's own identity** is `TlsIdentity::load_or_generate(dir)`: a self-signed certificate persisted in
  `--tls-identity-dir` (the key file `0600`), so its fingerprint is stable across restarts. The broker prints the fingerprint
  on stdout at start (`broker mTLS fingerprint: <hex>`), not only in the log, because the default log filter shows errors
  only; a caller pins it. The identity is separate from `sandyd`'s mesh identity.
- **The identity directory is checked before the key is read or written** (the broker's own check; `sandy-conn` is not
  changed, because the mesh uses the same loader and a stricter loader there would change mesh behaviour). The broker
  creates the directory `0700`, owned by its user. It refuses to start when the directory is a symlink, is owned by another
  user or is writable by group or world, and when `identity.key.der` exists and is not a regular file (a symlink, even a
  dangling one, is refused: the loader would write through it), is owned by another user, or is readable by group or world.
  The certificate is public and its mode is not checked. Operator requirement: the directory `0700` and the key `0600`,
  both owned by the broker's user. Residual: a process running as the broker's own user can still replace the key.
- **Clients are pinned by certificate fingerprint.** The clients file gives each client a `certs` list of
  `{"sha256": "<64 hex>", "not_after": <unix seconds, optional>}`. The fingerprint is the SHA-256 of the end-entity
  certificate's DER bytes, as `sandy-conn` computes it. A caller presents a certificate; the broker compares its
  fingerprint to the pins. Rotation lists the old and the new pin together, then drops the old one.
- **The client id derives from the verified certificate, and from nothing else.** The accepted connection carries its
  verified fingerprint (`PeerAddr::TcpTls`). Each request resolves the client by exact equality of that fingerprint with a
  pin. The `Authorization` header is not read on an mTLS connection, so a caller holding a certificate for A and a token
  for B is A.
- **Everything after authentication is unchanged.** The resolved `Client` carries the same `roots`,
  `max_isolation_class`, environment limits and profiles, so the path checks (decision 4), the isolation check, the
  environment policies, job ownership (decision 3) and the receipt's `broker:<client_id>` (`sandyd.md` decision 39) apply
  as for a bearer client. `sandyd`'s broker socket stays the only place a client id is honoured, and `sandyd` is not
  told how the broker authenticated the caller.
- **A failed handshake is refused with a typed reason.** No HTTP exchange exists before a handshake, so the refusal is
  the TLS alert and a closed connection, not an HTTP status. The broker logs the typed `sandy_conn::ConnError`
  kind (`tls`, `handshake_timeout` or `io`) at `warn`, with the peer address and never any certificate or key bytes (the
  line shows with `RUST_LOG=warn`; the default filter shows errors only). Startup problems
  are typed `BrokerError`s: `NonLoopback`, and `Tls` for an unsafe, unreadable or corrupt identity or no usable pin.
- **Startup validation, all fail-closed.** In mTLS mode every client needs at least one pin, no client may hold a bearer
  token (a dead credential is refused, not kept), and a fingerprint is valid only as exactly 64 ASCII hex digits.
  A fingerprint listed for two clients is refused: one certificate is one client. In bearer mode a client with `certs`
  is refused, so an operator is never left believing mTLS applies. Every error names the client id.

**Adversarial review** (each row is a test or a property of the stack).

| Attack                                                                 | Why it fails                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A certificate for client A makes requests as client B                  | The id is a pure function of the fingerprint; the body and headers carry no id; a fingerprint belongs to one client.                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| A certificate whose subject, SAN or serial resembles a pinned one      | Only the SHA-256 of the whole certificate is compared, by equality. No subject, SAN, prefix or substring is read.                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| A self-signed or CA-signed certificate that is not pinned              | The handshake fails (`client certificate fingerprint is not in the pinned allowlist`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| No client certificate                                                  | The handshake fails with a `certificate required` alert: client auth is mandatory, not optional (`a_client_presenting_no_certificate_is_refused_at_the_handshake` fails if the verifier is made optional).                                                                                                                                                                                                                                                                                                                                                                                      |
| Plaintext HTTP to the TLS port, or TLS to a plaintext broker           | The handshake fails (typed `Tls`), or in bearer mode the TLS bytes are a malformed HTTP request.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| A bearer token sent over mTLS, or with a certificate of another client | The header is not read.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| A revoked certificate                                                  | Remove its pin and restart the broker. There is no hot reload: the file is read once, like the token hashes today.                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| An expired certificate                                                 | The certificate's own validity period is not checked (decision 20: the certificate only carries a key). The pin's `not_after` is the expiry. A pin already past it at start is left out of the handshake allowlist, so its holder is refused at the handshake. The allowlist is fixed at start, so a pin that expires later still completes the handshake; each request re-checks it and answers `unauthenticated`, so a request made after the deadline is refused, a new request on an existing connection included. An attach stream admitted before the deadline is not cut (the next row). |
| A request or stream that outlives its certificate's pin                | A request: the same per-request `not_after` check. An attach stream already admitted: re-checked every second, and ended with `exit` `fault:credential expired` once the pin is past `not_after` (#904).                                                                                                                                                                                                                                                                                                                                                                                        |
| A system clock that cannot be read                                     | Clock failure refuses every pin, with or without a `not_after`: the clock read is explicit (`None`, not a sentinel timestamp), the handshake list is empty so a broker does not start in mTLS mode, and a running broker answers every certificate request `401`. Time-based checks cannot be trusted on a broken clock. A bearer token does not use the clock.                                                                                                                                                                                                                                 |
| A fingerprint that is a prefix, one digit off, or not hex              | Lookup is exact equality of the whole 32-byte value. A pin parses only as exactly 64 `[0-9a-fA-F]` digits: a prefix, a truncation, a sign (`+0` x 32) or a space is refused at start (`only_an_exact_fingerprint_maps_to_a_client`).                                                                                                                                                                                                                                                                                                                                                            |
| A key or directory another user can write, or a symlinked key          | Refused at start by the identity-directory check (above); nothing is written through a symlink.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| A downgrade or a weak suite                                            | rustls offers no suite below TLS 1.2 AEAD.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| A timing difference between pins                                       | The fingerprint is public: it is a hash of a public certificate, so no secret is compared. The bearer path keeps its constant-time compare.                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

**Residual.**

- An unauthenticated peer can open connections and hold up to 128 slots for the handshake timeout (the connection cap
  is taken before the handshake). Firewall the port to the callers' addresses. A per-address limit is not built.
- A revocation needs a restart, and a restart ends every connection, the attach streams and the collectors in flight.
- **An admitted attach stream is cut when its pin expires** (#904). `server::handle` authenticates a request once, so the
  stream loop re-checks the connection's pin every second (`PIN_CHECK`). Once the pin is past `not_after`, or the clock
  cannot be read, the stream ends with the `exit` line `fault:credential expired`. The one-second check is not a hard
  bound: it cannot run while a send to a slow reader waits (up to the send timeout, 30 s) or while a hung status poll
  waits (up to the RPC deadline, 30 s). The loop's `select!` is not biased, so when a frame and the pin tick are both
  ready it picks at random, and a slow reader can cost several sends in a row. The delay is therefore about a minute for
  one blocked send plus one hung poll, and has no fixed bound while a slow reader keeps frames arriving (#911 tightens
  this). A stream whose job has already ended is draining and no longer checks the pin: it ends with
  `job_terminal:<STATUS>` or `job_terminal_truncated:<STATUS>`, not `fault:credential expired`, and drains for at most
  30 s. Read that exit as the normal drain end, not as a failure of expiry enforcement. A
  pin with no `not_after` is never cut by this check while the clock can be read; when it cannot, every pin is refused and
  the stream ends like any other. A bearer stream is never cut by this check. A stream also ends when the job ends, the
  client disconnects or stops reading (the send timeout), the data plane fails (`fault:data plane error`), status polling
  fails five times in a row (`fault:status unavailable`), or the broker restarts. Revoking a pin that has no `not_after`
  still needs a restart.
- Each refused handshake is one log line, so a scanner can fill the log of a broker exposed to the internet: firewall the
  port and rotate the log.
- A compromised caller key is a compromised client: nothing binds a key to an address.
- The identity check covers the directory and the key, not the directory's ancestors. A rename race on an ancestor needs a
  parent that is writable by another user without the sticky bit. Keep the identity directory under a parent only the
  broker's user can write.
- An upgrade from a broker that created the directory under a loose umask (0775, key 0644) is refused at startup. The error
  names the path and the `chmod`; the runbook has an upgrade note. The fingerprint does not change.
- `sandy-mcp` keeps the bearer path on loopback. A remote caller uses its own mTLS HTTP client.

**Set aside.** A CA bundle with subject-to-client mapping (superseded for remote operators by decision 11; a second trust model, chain and revocation rules to get right,
and a name-matching rule that is easy to make substring-shaped). Accepting both bearer and mTLS on one broker (two
credentials per client, and a mixed listener that makes "no bearer over plaintext on a non-loopback bind" harder to
state). Reading the client id from the certificate's subject. Hot reload, CRL and OCSP (a restart-based revocation is
the smaller step; reload is its own change).

## 11. Remote operators over mutual TLS: the apps PKI and an exact operator SAN (#995)

**Context.** The `sandy` CLI reaches `sandyd` only through the local control socket. Remote mode (epic #949, Block 12)
lets the CLI call a hosted broker's `/v1/*` routes over mTLS. The callers are operators whose certificates come from the
internal apps PKI, the same CA that signs the runners' certificates. A valid chain to that CA proves who issued the
certificate, not that its holder may submit jobs: a runner's certificate chains to it too. Decision 10 set aside a CA
bundle with subject-to-client mapping; for remote operators that reasoning is replaced here. Pinned self-signed
certificates (decision 10) stay valid and keep their rules.

**Decision.**

- **The broker can trust a CA.** A configurable CA file (PEM) is the trust anchor for client certificates. It may hold
  two roots, so a CA rotation runs both until the old one's leaves have expired. With no CA file the broker behaves as
  in decision 10. The CA file and the pins can be set together, but a client record is authenticated one way: by `certs`
  pins (decision 10) or by an operator `uri` (below), never both. A presented certificate whose fingerprint is pinned
  is the pin path; if its leaf also carries an operator URI, the request is refused, so a pin and a URI can never
  select two records.
- **The chain proves the issuer only.** The certificate must chain to a configured root, be within its validity window
  and be usable for TLS client auth. The chain alone grants nothing.
- **Exactly one URI SAN with the operator prefix.** The leaf must carry exactly one URI SAN that starts with
  `spiffe://kauki.xyz/operator/`. Zero such SANs, or two or more, refuse the certificate. Other SAN types and URI SANs
  with other prefixes are ignored for matching and never widen it (a certificate that also carries a runner URI SAN
  next to an operator one has one operator SAN and maps as that operator, so the issuer must not issue such a mix).
- **The whole URI maps by exact equality to a client record.** The clients file lists the URI on the record (`uri`
  next to `certs`). The record carries the same `roots`, `max_isolation_class`, environment limits and profiles as any
  client, so path checks (decision 4), the isolation check, job ownership (decision 3) and the receipt's
  `broker:<client_id>` apply unchanged. No prefix, suffix, substring, glob, case folding or subject read decides the
  mapping. An operator URI with no record is refused, so a valid apps-PKI certificate is not enough.
- **`notAfter` bounds requests and streams.** The leaf's `notAfter` is the credential's deadline. Each request re-checks
  it, and an admitted attach stream is cut at it with `exit` `fault:credential expired`, as decision 10 does for a pin's
  `not_after` (#904). The same clock rule holds: a clock that cannot be read refuses the certificate.
- **Revocation is short TTL.** Operator certificates are short-lived (issued per session by the identity command).
  Revoking an operator is removing the record and restarting, or waiting for expiry. No CRL, OCSP or hot reload.
- **Client side.** The CLI obtains its certificate from an identity command that lives in infra. Sandy holds no OIDC or
  secret-store code and never prints or logs key bytes. The broker's own certificate stays pinned by fingerprint for now.
- **Startup validation, fail-closed.** A URI on a record must start with the operator prefix and appear on one record
  only. A CA file that is unreadable, empty or holds no certificate is refused. A record with a URI and no CA file is
  refused, so an operator is never left believing a chain is checked. The decision 10 rule "every client needs at
  least one pin" becomes: every client needs at least one pin or one URI, and not both. Decision 10's other startup
  rules (no bearer token in mTLS mode, exact 64-hex fingerprints, a fingerprint on one client only) are unchanged.
- **Issuer constraint.** The mapping trusts the PKI not to sign an `operator/` URI for anyone but that operator. Only
  the operator identity flow may issue it, bound to the authenticated operator. Runner and every other role are issued
  their own URI prefix only, never an `operator/` one. The broker cannot check this: it is a requirement on the issuer.

**Adversarial review.**

| Attack                                                       | Why it fails                                                                                                                                                               |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A runner certificate from the same CA submits jobs           | Its URI SAN is a runner URI, not under the operator prefix: no operator SAN, refused. A valid chain alone grants nothing.                                                  |
| A certificate from a foreign CA with an operator URI         | It does not chain to a configured root: the handshake fails.                                                                                                               |
| An expired operator certificate                              | The handshake fails, or (window opened before expiry) each request and each admitted stream re-checks `notAfter` and ends `unauthenticated` or `fault:credential expired`. |
| A SAN that contains or extends an operator URI               | The URI must start with the prefix and then equal a record's URI as a whole. `.../operator/alice-evil` and `x.../operator/alice` do not equal `.../operator/alice`.        |
| A certificate with no URI SAN (subject only or DNS SAN)      | No operator SAN: refused. The subject is never read.                                                                                                                       |
| Two operator URI SANs on one certificate                     | Exactly one is required: refused, so no ambiguity picks a record.                                                                                                          |
| A runner role is issued a certificate with an operator URI   | Not stopped by the broker: the issuer constraint above is the control. Only the operator identity flow signs `operator/` URIs; audit issuance for that prefix.             |
| A pinned certificate whose leaf carries another record's URI | Refused: a pinned fingerprint with an operator URI is never accepted, so pin and URI cannot pick different records.                                                        |
| A stolen operator key                                        | Bounded by the short TTL; removing the record and restarting ends it at once. Nothing binds a key to an address (decision 10 residual).                                    |

**Set aside.** Matching by prefix or glob (a second name rule to get wrong). CRL, OCSP and hot reload (the short TTL is
the smaller step). Moving OIDC or secret-store code into sandy (it lives in the identity command in infra). Replacing
the pinned broker certificate with a CA-signed one (a later change).

## Consequences

- Every broker refusal is typed (`unauthenticated`, `forbidden`, `not_found`,
  `invalid_request`, `request_id_conflict`, `quota_exceeded`, `unsupported_for_lifetime`,
  `unsupported`, `unavailable`), so `sandy-mcp` passes them through unchanged. sandyd's own
  refusal text is never relayed: a `ControlError` becomes `unavailable`, an `EnvironmentError`
  code gets a fixed message.
- A broker restart keeps job ownership, so the owner can still cancel. It loses retained output (decision 8).
- The owner table is rewritten whole on each submit and each environment create, and never pruned. Pruning waits for #596.
- A caller on another machine reaches the broker only in mTLS mode (decisions 10 and 11).
- sandyd cannot tell two HTTP clients apart. The broker is the only per-client boundary.

## Acceptance

Tier-2 tests run the broker against an in-process sandyd. See
[`../architecture/kpi.md`](../architecture/kpi.md) for the live rows.
