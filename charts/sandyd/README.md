# `sandyd` Helm Chart

Helm chart for running the `sandyd` remote-executor control plane and its pinned-mTLS `sandy-broker` API sidecar on Kubernetes (`PodSecurityAdmission: restricted`).

- **Chart repository:** `https://kauki-labs.github.io/sandy/charts`
- **Repository index:** [`index.yaml`](index.yaml)
- **Project overview:** [`sandy` README](../../README.md)

## Architecture

`sandyd` runs as a single-replica `StatefulSet` backed by a persistent volume (`2Gi` by default) so the SQLite job store, audit log, mesh TLS identity, broker TLS identity, and broker state survive pod restarts.

```mermaid
flowchart LR
  subgraph clients["Clients and Executors"]
    exec["sandy-host-executor<br/>(mesh mTLS, decision 20)"]
    agent["sandy-agent<br/>(job agent-link)"]
    brokerClient["xmpp-agent / CLI<br/>(pinned client cert mTLS)"]
  end

  subgraph pod["StatefulSet sandyd-0 (UID 65532, PSA restricted)"]
    init["initContainer: stage-broker-clients<br/>0400 clients.json + 0600/0700 PVC perms"]
    sandyd["sandyd<br/>:7443 mesh, :7444 agent-link"]
    broker["sandy-broker<br/>:8443 HTTPS mTLS"]
    pvc[("PVC /var/lib/sandyd<br/>sandyd.db, audit.jsonl, mesh-tls, broker-tls")]
    run[("emptyDir /run/sandyd<br/>sandyd.sock, broker.sock, clients.json")]
  end

  exec -->|TCP :7443| sandyd
  agent -->|TCP :7444| sandyd
  brokerClient -->|HTTPS mTLS :8443| broker
  broker -->|UDS broker.sock| sandyd
  init -.-> run
  init -.-> pvc
  sandyd --- pvc
  broker --- pvc
```

## Prerequisites

- Kubernetes 1.28+ with a `StorageClass` supporting `ReadWriteOnce`.
- A `sandyd` OCI image pinned by immutable `@sha256:...` digest (mutable tags are rejected at template render time).
- A mesh executor key fingerprint (`sandy mesh key generate` / `sandy mesh key fingerprint`) formatted as `<ip>=<64-hex-sha256>`.
- A client TLS certificate SHA-256 fingerprint for every `sandy-broker` caller.

## Quick Start

Add the Helm repository and install the chart:

```sh
helm repo add sandy https://kauki-labs.github.io/sandy/charts
helm repo update

helm install sandyd sandy/sandyd \
  --namespace sandyd \
  --create-namespace \
  -f values.yaml
```

Minimal `values.yaml`:

```yaml
image:
  repository: registry.example.com/sandyd
  digest: "sha256:<64-hex-digest>"

service:
  type: LoadBalancer
  loadBalancerIP: ""

sandyd:
  meshAllowlist: "100.64.0.10=<64-hex-executor-fingerprint>"

broker:
  listen: "0.0.0.0:8443"
  tls:
    enabled: true
  clients:
    - id: "example-client"
      certs:
        - sha256: "<64-hex-client-cert-fingerprint>"
      max_isolation_class: "untrusted"
      roots: []
```

## Argo CD Multi-Source Example

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: apps-sandyd
  namespace: argocd
spec:
  project: apps
  sources:
    - repoURL: https://kauki-labs.github.io/sandy/charts
      chart: sandyd
      targetRevision: 0.1.2
      helm:
        valueFiles:
          - $values/k8s/apps/sandyd/values.yaml
    - repoURL: git@github.com:example/infra.git
      targetRevision: main
      ref: values
  destination:
    name: apps
    namespace: sandyd
  syncPolicy:
    managedNamespaceMetadata:
      labels:
        pod-security.kubernetes.io/enforce: restricted
        pod-security.kubernetes.io/enforce-version: latest
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
      - ServerSideApply=true
```

## Values Reference

| Key                          | Type   | Default                                                  | Description                                                                                                                                                                                                                                           |
| ---------------------------- | ------ | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `image.repository`           | string | `""` (**required**)                                      | Container image repository containing `sandyd` and `sandy-broker`.                                                                                                                                                                                    |
| `image.digest`               | string | `""` (**required**)                                      | Immutable image digest (`^sha256:[0-9a-f]{64}$`). Mutable tags are refused.                                                                                                                                                                           |
| `initImage`                  | string | `docker.io/library/busybox:1.37.0-musl@sha256:ab3c17...` | Digest-pinned init image used by `stage-broker-clients`.                                                                                                                                                                                              |
| `service.type`               | string | `"LoadBalancer"`                                         | Kubernetes Service type (`LoadBalancer`, `ClusterIP`, or `NodePort`).                                                                                                                                                                                 |
| `service.loadBalancerIP`     | string | `""`                                                     | Optional static `LoadBalancer` IP (`kube-vip.io/loadbalancerIPs` annotation when non-empty).                                                                                                                                                          |
| `sandyd.meshPort`            | int    | `7443`                                                   | Mesh dispatch and executor registration port.                                                                                                                                                                                                         |
| `sandyd.agentLinkPort`       | int    | `7444`                                                   | Job agent-link port.                                                                                                                                                                                                                                  |
| `sandyd.agentLinkAdvertise`  | string | `""`                                                     | Optional `ip:port` (`SANDY_MESH_AGENT_LINK_ADVERTISE`) remote executors dial back to when behind a LoadBalancer/NAT.                                                                                                                                  |
| `sandyd.meshAllowlist`       | string | `""` (**required**)                                      | Comma-separated `ip=<64-hex-fingerprint>` entries for `SANDY_MESH_ALLOWLIST` (decision 20).                                                                                                                                                           |
| `sandyd.egressPresets`       | list   | `[]`                                                     | Egress preset registry (`SANDY_EGRESS_PRESETS`): `{name, allow: [host:port]}` entries. Staged at `0400` in `/run/sandyd`.                                                                                                                             |
| `sandyd.profiles`            | list   | `[]`                                                     | Identity profile registry (`SANDY_PROFILES`), names only. A profile's `egress_preset` must exist in `sandyd.egressPresets`.                                                                                                                           |
| `sandyd.resources`           | object | `cpu: 50m`, `mem: 64Mi/256Mi`                            | Resource requests and limits for the `sandyd` container.                                                                                                                                                                                              |
| `broker.listen`              | string | `"0.0.0.0:8443"`                                         | Bind address for `sandy-broker`. Non-loopback addresses require TLS + pinned client certs.                                                                                                                                                            |
| `broker.port`                | int    | `8443`                                                   | Container and Service port exposed for `sandy-broker`.                                                                                                                                                                                                |
| `broker.outputRetentionSecs` | int    | `3600`                                                   | `SANDY_BROKER_OUTPUT_RETENTION_SECS` retention window.                                                                                                                                                                                                |
| `broker.tls.enabled`         | bool   | `true`                                                   | Enable mTLS on `sandy-broker` (mandatory for non-loopback `broker.listen`).                                                                                                                                                                           |
| `broker.tls.identityDir`     | string | `"/var/lib/sandyd/broker-tls"`                           | Directory on PVC storing the broker's persistent mTLS identity (`0700`/`0600`).                                                                                                                                                                       |
| `broker.clients`             | list   | placeholder `example-client`                             | Structured client allowlist rendered into `clients.json`. A client has `certs` or, with `broker.clientCa`, an operator `uri` (`spiffe://kauki.xyz/operator/<name>`, no `id`), never both. `max_isolation_class` accepts `"untrusted"` or `"trusted"`. |
| `broker.clientsJson`         | string | unset                                                    | Raw JSON string override for `clients.json` (alternative to `broker.clients`).                                                                                                                                                                        |
| `broker.clientCa.configMap`  | string | `""`                                                     | Existing ConfigMap holding the operator CA PEM. Mounted read-only and passed as `--client-ca`. Exclusive with `secret`.                                                                                                                               |
| `broker.clientCa.secret`     | string | `""`                                                     | Existing Secret holding the operator CA PEM (public certificates only). Exclusive with `configMap`.                                                                                                                                                   |
| `broker.clientCa.key`        | string | `"ca.pem"`                                               | File name of the PEM bundle inside the ConfigMap or Secret.                                                                                                                                                                                           |
| `broker.resources`           | object | `cpu: 25m`, `mem: 32Mi/128Mi`                            | Resource requests and limits for the `sandy-broker` sidecar.                                                                                                                                                                                          |
| `persistence.storageClass`   | string | `""`                                                     | Optional `StorageClass` for the `data` volumeClaimTemplate (empty uses cluster default).                                                                                                                                                              |
| `persistence.size`           | string | `"2Gi"`                                                  | Persistent volume size for `/var/lib/sandyd`.                                                                                                                                                                                                         |
| `limitRange.enabled`         | bool   | `true`                                                   | Render a namespace `LimitRange`.                                                                                                                                                                                                                      |
| `limitRange.name`            | string | `"default-limits"`                                       | `LimitRange` object name.                                                                                                                                                                                                                             |
| `limitRange.limits`          | list   | `25m/32Mi` req, `128Mi` def, `512Mi` max                 | Container default requests, limits, and max memory.                                                                                                                                                                                                   |
| `resourceQuota.enabled`      | bool   | `true`                                                   | Render a namespace `ResourceQuota`.                                                                                                                                                                                                                   |
| `resourceQuota.name`         | string | `"namespace-quota"`                                      | `ResourceQuota` object name.                                                                                                                                                                                                                          |
| `resourceQuota.hard`         | object | `512Mi` req, `1Gi` lim, `3` pods                         | Hard namespace quota caps.                                                                                                                                                                                                                            |
| `serviceAccount.create`      | bool   | `true`                                                   | Create a dedicated `ServiceAccount` (`automountServiceAccountToken: false`).                                                                                                                                                                          |
| `serviceAccount.name`        | string | `"sandyd"`                                               | `ServiceAccount` name.                                                                                                                                                                                                                                |
| `nameOverride`               | string | `""`                                                     | Override chart name.                                                                                                                                                                                                                                  |
| `fullnameOverride`           | string | `"sandyd"`                                               | Override full resource name prefix.                                                                                                                                                                                                                   |

## Egress Presets and Identity Profiles

Both registries are off by default; with neither set the rendered manifests are unchanged. Setting either renders a `<fullname>-registries` ConfigMap, copies the files to `/run/sandyd` at `0400` in the init container (sandyd rejects symlinked or group-readable registry files), sets the matching env var, and restarts the pod when the content changes (sandyd reads them once at start).

```yaml
sandyd:
  egressPresets:
    - name: forge
      allow: ["github.com:443", "api.github.com:443"]
  profiles:
    - name: dev
      credential: github-main
      targets: ["owner/repo"]
      capabilities: ["read_code"]
      delivery: proxy
      egress_preset: forge
```

`helm template` fails when a profile names an `egress_preset` that `sandyd.egressPresets` does not hold, which is also a start-up failure in sandyd. sandyd additionally exits 1 at start when a stored environment uses a profile with an `egress_preset` or `delivery: proxy`; the chart cannot check that, so delete those environments or change the profile first. See [identity profiles](../../docs/design/credential-seam/identity-profiles.md).

## Security Model and Invariants

- **Pod Security Admission (`restricted`):** Runs as non-root UID/GID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `enableServiceLinks: false`.
- **Immutable digests only:** Helm templates fail if `image.digest` does not match `^sha256:[0-9a-f]{64}$` or if `initImage` lacks an `@sha256:...` digest.
- **No bearer tokens on non-loopback broker:** Helm templates refuse `token_sha256` entries and require pinned client certificate SHA-256 fingerprints (`certs[].sha256`) whenever `broker.listen` is non-loopback.
- **Operator clients over a CA:** With `broker.clientCa` set, a client record may carry an operator `uri` instead of `certs`. Templates fail when a `uri` record has no CA, carries `certs` too, lacks the `spiffe://kauki.xyz/operator/` prefix or names a different `id`, and when a record has neither `certs` nor `uri`. The CA is read at broker start, so restart the pod after rotating it. Unset renders exactly as before.
- **Strict file permissions on PVC and ConfigMap:** Kubernetes mounts ConfigMap files with `0440` under `fsGroup`, while `sandy-broker` rejects `mode & 0077 != 0`. The `stage-broker-clients` init container copies `clients.json` into `/run/sandyd/clients.json` at `0400` and tightens existing `/var/lib/sandyd` state dirs (`0700`, no setgid) and files (`0600`). The pod sets `fsGroupChangePolicy: OnRootMismatch` so kubelet does not re-widen PVC permissions on restart.

## Upgrading from an Unready Pod

Kubernetes `StatefulSet` (`OrderedReady` + `RollingUpdate`) will not evict an unready `sandyd-0` pod to apply a newer revision. If an earlier broken revision left `sandyd-0` in `CrashLoopBackOff`, delete the pod once after updating the chart so the controller recreates it on the new revision:

```sh
kubectl -n sandyd delete pod sandyd-0
kubectl -n sandyd rollout status sts/sandyd --timeout=120s
```
