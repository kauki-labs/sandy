# sandy

[![PR](https://github.com/kauki-labs/sandy/actions/workflows/pr.yaml/badge.svg)](https://github.com/kauki-labs/sandy/actions/workflows/pr.yaml)
[![crates.io](https://img.shields.io/crates/v/sandy-lib.svg)](https://crates.io/crates/sandy-lib)
[![docs.rs](https://img.shields.io/docsrs/sandy-lib.svg)](https://docs.rs/sandy-lib)
[![codecov](https://codecov.io/gh/kauki-labs/sandy/branch/main/graph/badge.svg)](https://codecov.io/gh/kauki-labs/sandy)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Rust edition 2024](https://img.shields.io/badge/rust-edition%202024-orange.svg)](rust-toolchain.toml)

[![codecov](https://codecov.io/gh/kauki-labs/sandy/graphs/tree.svg?token=A9TAJHW2FH)](https://codecov.io/gh/kauki-labs/sandy)

`sandy` runs a job in an ephemeral NixOS microVM and returns a locked result
envelope. One `VirtualizationBackend` seam launches the guest (qemu on Linux, vfkit on
macOS); inputs, outputs, secrets, and a scoped forge credential travel in over
virtio-fs shares; an egress allow-list wraps the boot.

A job boots a real microVM and runs end to end on both backends, verified by
host-gated live tests on Linux/KVM and Apple-silicon hosts.

## Architecture

One `sandy run` is a straight-line pipeline. Every hard boundary in it — a
backend, a transport, a credential provider, an egress applier — is a seam: a
trait with one implementation per target, shown below as the boundary around
the step it owns.

```mermaid
flowchart TD
  cli["sandy run TEMPLATE<br/>--input / --out / --secret / --credential / --allow"]
  cli --> plan["Submit to sandyd<br/>(manifest: inputs, outputs, secrets, allow, grants)"]
  plan --> validate{"validate plan<br/>(no secret leak, egress hosts)"}
  validate -- invalid --> band2["band 2: invalid plan<br/>no stored record, no backend run"]
  validate -- valid --> sup["sandyd dispatch to an executor<br/>Pending JobStore row before boot (INV-6)"]
  sup --> credq{"--credential?"}

  subgraph cred_seam["CredentialProvider seam"]
    mint["mint → stage token 0600<br/>(revoke at teardown)"]
  end
  credq -- yes --> mint
  credq -- no --> eg

  subgraph egress_seam["EgressApplier seam"]
    eg["allow-list bracket<br/>plan + enforce around the boot"]
  end
  mint --> eg

  subgraph share_seam["GuestShareTransport seam"]
    stage["stage inputs/outputs/secrets"]
  end
  eg --> stage

  subgraph vm_seam["VirtualizationBackend seam"]
    boot["boot guest + console protocol<br/>(qemu on Linux, vfkit on macOS)"]
  end
  stage --> boot

  boot --> guest[("microVM<br/>/run/sandy/{inputs,outputs,secrets}")]
  guest --> collect["collect_outputs → host dests"]
  collect --> classify["classify_outcome → status + exit band (INV-11)"]
  classify --> env["ResultEnvelope"]
  env --> store[("sandyd JobStore: terminal record")]
  env --> render["-o plain (default) | -o json"]
```

Each seam's concrete implementations (`QemuBackend`/`VfkitBackend`,
`VirtiofsdTransport`/`VirtioFsTransport`, `GithubAdapter`), the full subsystem design, and the live acceptance matrix
are in [`docs/architecture/`](docs/architecture/overview.md).

## Usage

```sh
sandy doctor                       # verify host prerequisites, sandyd and an executor
sandy run <template> [flags] -- <cmd...>
```

`sandy run` submits the job to `sandyd` and waits for it, so it needs a running `sandyd`
(socket `$SANDY_SOCK`) and a `sandy-host-executor` that can boot a VM: two processes, see
[Running `sandyd` across multiple hosts](#running-sandyd-across-multiple-hosts) (one
machine works too). A VM job is untrusted: only a hypervisor boundary may run it.

`<template>` is `topologies.<system>.<hypervisor>` of sandy's bundled guest flake, or
`REF#topologies.<system>.<hypervisor>` for your own flake `REF`. The executor picks
its own system and hypervisor. It evaluates the topology but does not build it: on a
cold executor build the guest runner of the topology you submit first (for sandy's
own: `nix build ./nix/guest#packages.<system>.guest-runner`, qemu; `guest-runner-vfkit`
on macOS). The job command runs inside the guest; its exit code
and the guest console come back in the result envelope. Flags (repeatable where it
makes sense):

| Flag                                       | Effect                                                                                                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--input HOST:NAME`                        | mount the host file/dir read-only at `/run/sandy/inputs/NAME` (write → `EROFS`)                                                                                                      |
| `--out DEST` / `--out NAME:DEST`           | collect everything under `/run/sandy/outputs` (or just `/run/sandy/outputs/NAME`) to the host `DEST` at teardown                                                                     |
| `--secret NAME=@PATH`                      | inject the file's bytes as `$NAME` in-guest (never on argv/env)                                                                                                                      |
| `--env KEY=VALUE`                          | set an environment variable in-guest                                                                                                                                                 |
| `--credential <name>`                      | mint a scoped token from a `sandy cred github` trust root, inject it as `$GITHUB_TOKEN`, revoke at teardown                                                                          |
| `--profile NAME`                           | identity profile `sandyd` resolves (`SANDY_PROFILES`): applies its egress preset; the credential rides by proxy only if the profile sets `delivery = "proxy"`. Not `--agent-profile` |
| `--allow HOST:PORT`                        | egress allow-list entry (enforced on Linux; macOS has no guest NIC, so nothing to filter)                                                                                            |
| `--cpu N` / `--mem MiB` / `--timeout SECS` | resource knobs                                                                                                                                                                       |
| `-o plain` (default) / `-o json`           | human summary, or the full structured envelope for agents                                                                                                                            |

```sh
# read an input, write a collected output, with a scoped GitHub token
sandy run topologies.aarch64-linux.vfkit \
  --input ./data:data --out result:./out --credential sandy-runner \
  -- sh -c 'process /run/sandy/inputs/data > /run/sandy/outputs/result/report'
```

```sh
sandy ls                       # list every job sandyd knows
sandy status <job-id>          # print one job's current state
sandy wait <job-id>            # block until terminal, then print it; exit by band
sandy kill <job-id>            # cancel a job and tear its box down
sandy gc [--keep-last N]       # delete terminal jobs, keep the newest N (default 20)
```

Credential trust roots are managed with
`sandy cred github register | import | verify | deregister` (see
[`docs/providers/github`](docs/providers/github/README.md)).

```sh
sandy daemon submit <manifest|-> --manifest-encoding <ENCODING> --isolation-class <trusted|untrusted>
sandy daemon status|attach|cancel <job-id>
sandy daemon list
```

`sandy daemon` makes the same control-RPC calls as the verbs above and adds
`submit` without `--wait`, `attach`, and the manifest and isolation-class flags
(see [`docs/decisions/sandyd.md`](docs/decisions/sandyd.md)).

#### Remote mode (`--broker`)

`sandy daemon submit` can reach a hosted broker's `/v1/*` API over mutual TLS
instead of the local socket ([`docs/decisions/broker-api.md`](docs/decisions/broker-api.md), decisions 10 and 11).
Every job verb that has a broker route goes over it (table below); every other command refuses the remote flags rather
than fall back to the local socket. Without any remote flag or variable the local socket is used exactly as before, and
remote flags together with `$SANDY_SOCK` are refused.

| Flag                       | Env                        | Effect                                                                                                                                                                                                                                                                           |
| -------------------------- | -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--broker URL`             | `SANDY_BROKER_URL`         | the broker, `https://host[:port]`; userinfo, a path, a query and any other scheme are refused                                                                                                                                                                                    |
| `--broker-fingerprint HEX` | `SANDY_BROKER_FINGERPRINT` | SHA-256 of the broker's certificate, 64 hex characters; required, a wrong pin fails the handshake                                                                                                                                                                                |
| `--identity-cmd CMD`       | none                       | run `CMD` (split like a shell, run without one) and read `{"cert": PEM chain, "key": PEM, "not_after": RFC 3339}` from stdout; the key stays in memory; an expired `not_after` or certificate, 5 min runtime or 64 KiB output is an error; processes it leaves behind are killed |
| `--identity-dir DIR`       | `SANDY_IDENTITY_DIR`       | read `cert.pem` (chain, leaf first) and `key.pem` from `DIR`; a symlinked file, or a key that is not yours or is group or world accessible, is refused                                                                                                                           |

`--input`, `--out` and `--secret` paths name files on the broker's host, under the roots your broker record allows, not files on this machine.

Give exactly one of `--identity-cmd` and `--identity-dir`. Errors name the failure class and never print certificate
or key bytes.

##### Routes

Every broker route that has a command on the local socket too:

| Command                       | Broker route                                                          | Over a broker                                                                                                                                                                                       |
| ----------------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `daemon submit`               | `POST /v1/jobs`                                                       | prints the job id                                                                                                                                                                                   |
| `daemon submit --wait`, `run` | `POST /v1/jobs`, then `GET /v1/jobs/{id}` every 0.5 s                 | exits by the job's state; Ctrl-C or SIGTERM cancels the job (`POST .../cancel`), then reports it                                                                                                    |
| `status`, `daemon status`     | `GET /v1/jobs/{id}`                                                   | prints state, exit code and (`-o json`) console tail                                                                                                                                                |
| `wait`, `daemon wait`         | `GET /v1/jobs/{id}` until terminal                                    | Ctrl-C stops the wait only, exit 1                                                                                                                                                                  |
| `ls`, `daemon list`           | `GET /v1/jobs`                                                        | only this client's jobs                                                                                                                                                                             |
| `kill`, `daemon cancel`       | `POST /v1/jobs/{id}/cancel`                                           | the broker holds the attach token, so none is read or needed                                                                                                                                        |
| `daemon attach`               | `POST /v1/jobs/{id}/attach`, then `GET /v1/jobs/{id}/stream/{ticket}` | copies the job's output to stdout as it arrives; `-o json` is NDJSON (`output`, then `exit`); Ctrl-C drops the stream and leaves the job running (exit 130); a `fault:` end or a cut stream exits 3 |

Exit bands match the local path: a refusal the caller can only fix (`401`, `403`, `404`, any other 4xx but `408` and
`429`, a bad job id, an unsupported flag) is `2`; a broker or transport fault, a malformed answer, a timeout and a cut
stream is `3`; a waited job exits `0` succeeded and `1` failed or cancelled.

Remote submit:

- The manifest travels base64 in the body. `--input`, `--out` and `--secret` host paths must be absolute with no `..`;
  they are checked here and resolved by the broker against your broker-side roots, and nothing is uploaded. A path
  outside the roots gets `403`, which the broker also uses for a profile or isolation class your record does not allow;
  the message names all three causes.
- A flake reference (`--flake`, or a template) is sent as typed and resolved by the executor on its own host. A path
  reference such as `./x` or `.` names the executor's filesystem, not this machine's directory, and is not uploaded.
- `--credential`, `--cred-capability`, `--digests` and `--cap-file` have no field in the broker API and are refused.

Known limits:

- Environments (`POST/GET /v1/environments`, `GET/DELETE /v1/environments/{id}`, `.../cancel`, `.../stop`, `.../resume`,
  `.../link`), `POST /v1/tasks/end` and `GET /v1/jobs/{id}/output` have no `sandy` command on the local socket either,
  so none was added; use the HTTP API directly.
- `gc` and `daemon prune` have no broker route and are refused.
- The broker sends no result envelope, so a failed job over `--wait` exits `1` (the local path can exit `3` for a
  retryable failure) and `-o json` shows `"result": null`.
- `attach` is read-only: no stdin, no terminal mode, no cap, no `attached` JSON line and no transcript archive.
- Plain `attach` writes the job's raw output bytes to your terminal, as the local `attach` does (stripping escape
  codes would break colour). A job's own escape sequences therefore reach your terminal: attach only to jobs you
  trust, or use `-o json`, which carries the bytes base64-encoded.
- The attach stream has no idle timeout: the broker sends only `output` and `exit` lines, no keepalive, so a quiet job
  is indistinguishable from a stalled connection. Ctrl-C drops the stream.
- A second Ctrl-C (or SIGTERM) while the submit request of `submit --wait`, or the cancel request after a first
  signal, is in flight exits at once (130 or 143) instead of waiting out the 60 s request timeout. The job may
  already exist or still be running; for `submit --wait` its id is unknown until the reply.
- A job the broker no longer knows (older than its restart) is `404`. A short-lived identity certificate that expires
  during a long wait ends the wait with exit 3 (a poll error is a fault, as locally).

### Running `sandyd` across multiple hosts

`sandyd` can dispatch a job to a remote `sandy-host-executor` over a mesh
(WireGuard/Tailscale) instead of running everything locally. The orchestrator
runs anywhere (macOS or Linux); the executor is NixOS-specific (its
trusted-process sandbox is `bwrap` + `systemd-run --user`). All of `sandyd`'s
config is environment variables, no CLI flags:

```mermaid
flowchart LR
  subgraph orch["Orchestrator host"]
    cli["sandy daemon submit/attach"] -->|UDS, SANDY_SOCK| sandyd["sandyd<br/>JobStore + HostRegistry"]
  end
  subgraph mesh["Mesh (WireGuard/Tailscale)"]
    direction LR
    chan1["SANDY_MESH_LISTEN<br/>dispatch + registration"]
    chan2["SANDY_MESH_AGENT_LINK_LISTEN<br/>job agent link"]
  end
  subgraph exec["Executor host (allowlisted, NixOS)"]
    hostexec["sandy-host-executor"] --> agent["sandy-agent<br/>(SANDY_AGENT_PATH)"]
    agent --> job(("job process"))
  end
  hostexec -.->|Register| chan1
  sandyd -->|Dispatch: argv/v1 manifest| chan1
  chan1 --> hostexec
  agent -->|authenticated link| chan2
  chan2 --> sandyd
```

Full operational detail (placement, the isolation-class re-check, the attach
relay, transcript archival) is the control-plane diagram in
[`docs/architecture/overview.md`](docs/architecture/overview.md#the-control-plane-sandyd-the-host-executor-interactive-attach).

```sh
# orchestrator host
SANDY_SOCK=/tmp/sandyd.sock \
SANDY_MESH_LISTEN=<orchestrator-ip>:4000 SANDY_MESH_ALLOWLIST=<executor-ip> \
SANDY_MESH_AGENT_LINK_LISTEN=<orchestrator-ip>:4001 \
sandyd

# executor host — SANDY_AGENT_PATH must resolve outside /tmp (the trusted-
# process backend's bwrap sandbox replaces /tmp with an empty tmpfs)
SANDY_AGENT_PATH="$(nix build .#sandy-agent --no-link --print-out-paths)/bin/sandy-agent" \
SANDY_HOST_EXECUTOR_ORCHESTRATOR=<orchestrator-ip>:4000 \
SANDY_HOST_EXECUTOR_ID=<any-name> \
sandy-host-executor

# from the orchestrator host: submit an argv/v1 manifest (a JSON array of argv), then attach
SANDY_SOCK=/tmp/sandyd.sock sandy daemon submit manifest.json --manifest-encoding argv/v1 --isolation-class trusted -o json
SANDY_SOCK=/tmp/sandyd.sock sandy daemon attach <job-id>
```

`--flake` submissions dispatch as a VM job instead (sandbox kind `Vm`, #332),
which needs both `SANDY_MESH_AGENT_LINK_LISTEN` configured and a registered
host that declares VM capability — `sandyd` refuses the submission when
either is missing. The same `sandy-host-executor` also registers `Vm` when
its own VM probes succeed (e.g. KVM present), so whether it can run
`--flake` jobs depends on that probe, not on which dispatch path you use;
this `argv/v1` path exercises the trusted-process executor specifically.
Full walkthrough, the allowlist/bind-address constraints, and the
`SANDY_AGENT_PATH` gotcha above:
[`docs/design/host-executor/spec.md`](docs/design/host-executor/spec.md#manual-cross-machine-smoke-test).

## Deploying `sandyd` on Kubernetes (Helm)

A first-party Helm chart for running `sandyd` + `sandy-broker` on Kubernetes (`PodSecurityAdmission: restricted`) is published dynamically via GitHub Pages at [`https://kauki-labs.github.io/sandy/charts/`](https://kauki-labs.github.io/sandy/charts/).

```sh
helm repo add sandy https://kauki-labs.github.io/sandy/charts
helm repo update
helm install sandyd sandy/sandyd -n sandyd --create-namespace -f values.yaml
```

Full values reference, Argo CD example, and security invariants: [`charts/sandyd/README.md`](charts/sandyd/README.md).

## Development

Build, test, and contribution workflow are in [`AGENTS.md`](AGENTS.md) — the
canonical source Claude Code and GitHub Copilot both read natively. Full
architecture, design decisions, and subsystem specs are under
[`docs/`](docs/overview.md).

### direnv (optional)

With [direnv](https://direnv.net/) installed, `direnv allow` in the repo root
loads the Nix dev shell and pre-commit hooks automatically on `cd`, so you
don't need to run `nix develop` by hand each time. Without it, use `nix
develop` directly as shown in [`AGENTS.md`'s Setup](AGENTS.md#setup).

## License

Sandy is dual-licensed:

- **Open source:** [GNU AGPL-3.0-only](LICENSE). Free to use, modify, and distribute under the AGPL's terms, including its network-use copyleft (a service built on Sandy must offer its complete corresponding source).
- **Commercial:** a separate commercial license is available for use that cannot meet the AGPL's obligations, such as proprietary or closed-source products and services. See [COMMERCIAL.md](COMMERCIAL.md).

Contributions are accepted under the Contributor License Agreement in [CONTRIBUTING.md](CONTRIBUTING.md), which lets the project offer the commercial license above.
