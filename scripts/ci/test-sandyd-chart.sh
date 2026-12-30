#!/usr/bin/env bash
# Render tests for charts/sandyd egress presets and identity profiles (#985).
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
  if diff <(printf '%s\n' "$out") "$1" >/dev/null; then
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

exit "$fail"
