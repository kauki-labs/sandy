#!/usr/bin/env bash
# Render tests for charts/sandyd egress presets and identity profiles (#985) and the operator client CA (#1003).
# Usage: scripts/ci/test-sandyd-chart.sh [path/to/baseline-default-render.yaml]
# With a baseline file, also asserts the default render is byte-identical to it.
set -euo pipefail

CHART="${CHART:-charts/sandyd}"
DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"
ALLOW="127.0.0.1=0000000000000000000000000000000000000000000000000000000000000000"
fail=0

render() {
  helm template sandyd "$CHART" \
    --set image.repository=registry.example.com/sandyd \
    --set image.digest="${DIGEST}" \
    --set sandyd.meshAllowlist="${ALLOW}" "$@"
}
ok() { echo "ok: $1"; }
bad() {
  echo "FAIL: $1" >&2
  fail=1
}
has() { grep -q -- "$2" <<<"$1"; }

PRESETS='sandyd.egressPresets[0].name=forge,sandyd.egressPresets[0].allow={github.com:443,api.github.com:443}'
PROFILES='sandyd.profiles[0].name=dev,sandyd.profiles[0].credential=github-main,sandyd.profiles[0].targets={owner/repo},sandyd.profiles[0].capabilities={read_code},sandyd.profiles[0].delivery=proxy,sandyd.profiles[0].egress_preset=forge'

# Defaults render no registry and, when given, match the baseline.
out="$(render)"
if has "$out" SANDY_EGRESS_PRESETS || has "$out" SANDY_PROFILES || has "$out" "registries"; then
  bad "default render mentions a registry"
else ok "default render has no registry"; fi
if [ "${1:-}" ]; then
  # The chart version is in a label, so a version bump alone is not a difference.
  strip_chart_label() { grep -v 'helm.sh/chart:'; }
  if diff <(printf '%s\n' "$out" | strip_chart_label) <(strip_chart_label <"$1") >/dev/null; then
    ok "default render identical to baseline"
  else bad "default render differs from baseline"; fi
fi

# Presets only.
out="$(render --set "$PRESETS")"
has "$out" 'name: SANDY_EGRESS_PRESETS' && has "$out" 'presets.json' && ! has "$out" 'name: SANDY_PROFILES' &&
  ok "presets only" || bad "presets only"
has "$out" 'checksum/registries' && ok "presets checksum annotation" || bad "presets checksum annotation"

# Profiles only (no preset reference).
out="$(render --set 'sandyd.profiles[0].name=dev,sandyd.profiles[0].credential=c,sandyd.profiles[0].targets={o/r},sandyd.profiles[0].capabilities={read_code}')"
has "$out" 'name: SANDY_PROFILES' && has "$out" 'profiles.json' && ! has "$out" 'name: SANDY_EGRESS_PRESETS' &&
  ok "profiles only" || bad "profiles only"

# Both, with the profile naming the preset.
out="$(render --set "$PRESETS" --set "$PROFILES")"
has "$out" 'name: SANDY_PROFILES' && has "$out" 'name: SANDY_EGRESS_PRESETS' && has "$out" '"egress_preset":"forge"' &&
  ok "both" || bad "both"
# Staged at 0400 where sandyd can read it: not the symlinked ConfigMap path.
has "$out" 'value: "/run/sandyd/profiles.json"' && has "$out" 'value: "/run/sandyd/presets.json"' &&
  has "$out" 'chmod 0400 /run/sandyd/profiles.json' && ok "staged under /run/sandyd at 0400" || bad "staging"

reject() { # description, helm args...
  local what="$1"; shift
  if render "$@" >/dev/null 2>&1; then bad "accepted: $what"; else ok "rejected: $what"; fi
}
reject "profile naming an unknown preset" --set "$PRESETS" \
  --set 'sandyd.profiles[0].name=dev,sandyd.profiles[0].egress_preset=nope'
reject "profile naming a preset with no presets" --set 'sandyd.profiles[0].name=dev,sandyd.profiles[0].egress_preset=forge'
reject "preset with empty allow" --set 'sandyd.egressPresets[0].name=forge'
reject "preset without name" --set 'sandyd.egressPresets[0].allow={a:1}'
reject "duplicate preset names" --set "$PRESETS" --set 'sandyd.egressPresets[1].name=forge,sandyd.egressPresets[1].allow={a:1}'
reject "profile without name" --set 'sandyd.profiles[0].credential=c'
reject "duplicate profile names" --set 'sandyd.profiles[0].name=dev,sandyd.profiles[1].name=dev'
reject "presets not a list" --set-string 'sandyd.egressPresets=x'
reject "profiles not a list" --set-string 'sandyd.profiles=x'

json() { printf 'broker.clientsJson=%s' "${1//,/\\,}"; }
# Operator client CA and uri records (#1003, broker decision 11).
OP='spiffe://kauki.xyz/operator/alice'
CA_CM='broker.clientCa.configMap=operator-ca'
URI_CLIENT="broker.clients[0].uri=${OP},broker.clients[0].max_isolation_class=untrusted"
out="$(render)"
if has "$out" '--client-ca' || has "$out" 'operator-ca'; then
  bad "default render mentions a client CA"
else ok "default render has no client CA"; fi

out="$(render --set "$CA_CM" --set "$URI_CLIENT")"
has "$out" '"--client-ca=/etc/sandy-broker-ca/ca.pem"' && ok "configMap CA passes --client-ca" || bad "configMap CA passes --client-ca"
has "$out" 'name: "operator-ca"' && has "$out" 'mountPath: /etc/sandy-broker-ca' && ok "configMap CA mounted" || bad "configMap CA mounted"
has "$out" '"uri":"spiffe://kauki.xyz/operator/alice"' && ! has "$out" '"certs"' && ok "uri record rendered, no certs" || bad "uri record rendered"
out="$(render --set broker.clientCa.secret=operator-ca-secret --set broker.clientCa.key=bundle.pem --set "$URI_CLIENT")"
has "$out" '"--client-ca=/etc/sandy-broker-ca/bundle.pem"' && has "$out" 'secretName: "operator-ca-secret"' && ok "secret CA with custom key" || bad "secret CA with custom key"
# A CA beside a pinned-cert client is allowed (decision 11: the CA and the pins can be set together).
out="$(render --set "$CA_CM")"
has "$out" '--client-ca=' && ok "CA beside pinned clients" || bad "CA beside pinned clients"
# A uri and a certs record side by side, as raw JSON.
out="$(render --set "$CA_CM" --set-string "$(json '[{"uri":"spiffe://kauki.xyz/operator/alice","max_isolation_class":"untrusted"},{"id":"pin","certs":[{"sha256":"aa"}]}]')")"
has "$out" 'operator/alice' && ok "clientsJson uri beside certs client" || bad "clientsJson uri beside certs client"

reject "uri and certs on one record" --set "$CA_CM" --set "$URI_CLIENT" \
  --set 'broker.clients[0].certs[0].sha256=0000000000000000000000000000000000000000000000000000000000000000'
reject "uri without a client CA" --set "$URI_CLIENT"
reject "client with neither uri nor certs" --set "$CA_CM" --set 'broker.clients[0].id=x'
reject "uri with a foreign prefix" --set "$CA_CM" --set 'broker.clients[0].uri=spiffe://kauki.xyz/runner/alice'
reject "uri with an id other than the uri" --set "$CA_CM" --set "$URI_CLIENT" --set 'broker.clients[0].id=alice'
reject "uri with a bearer token" --set "$CA_CM" --set "$URI_CLIENT" --set 'broker.clients[0].token_sha256=abc'
reject "client CA without TLS" --set "$CA_CM" --set broker.tls.enabled=false --set broker.listen=127.0.0.1:8443
reject "client CA from a configMap and a secret" --set "$CA_CM" --set broker.clientCa.secret=s
reject "client CA key that is a path" --set "$CA_CM" --set broker.clientCa.key=../x
reject "uri in clientsJson with neither CA nor certs" --set-string "$(json '[{"uri":"spiffe://kauki.xyz/operator/alice"}]')"
reject "clientsJson client with uri and certs" --set "$CA_CM" --set-string "$(json '[{"uri":"spiffe://kauki.xyz/operator/alice","certs":[{"sha256":"aa"}]}]')"
reject "empty clientsJson array" --set-string "$(json '[]')"
reject "clientsJson that is not an array" --set-string "$(json '{"uri":"spiffe://kauki.xyz/operator/alice"}')"

exit "$fail"
