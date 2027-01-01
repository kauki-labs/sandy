{{/*
Expand the name of the chart.
*/}}
{{- define "sandyd.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "sandyd.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "sandyd.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "sandyd.labels" -}}
helm.sh/chart: {{ include "sandyd.chart" . }}
{{ include "sandyd.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "sandyd.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sandyd.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "sandyd.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "sandyd.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Validate sandyd.egressPresets and sandyd.profiles (#985). Mirrors the start-up failures sandyd would hit: a profile
naming a preset the registry lacks exits 1. Renders nothing.
*/}}
{{- define "sandyd.registryCheck" -}}
{{- $presets := .Values.sandyd.egressPresets | default list -}}
{{- $profiles := .Values.sandyd.profiles | default list -}}
{{- if not (kindIs "slice" $presets) -}}
{{- fail "sandyd.egressPresets must be a list of {name, allow} entries" -}}
{{- end -}}
{{- if not (kindIs "slice" $profiles) -}}
{{- fail "sandyd.profiles must be a list of identity profile entries" -}}
{{- end -}}
{{- $known := dict -}}
{{- range $i, $p := $presets -}}
  {{- if not (and (kindIs "map" $p) $p.name (kindIs "string" $p.name)) -}}
    {{- fail (printf "sandyd.egressPresets[%d] needs a string name" $i) -}}
  {{- end -}}
  {{- if not (and (kindIs "slice" $p.allow) $p.allow) -}}
    {{- fail (printf "sandyd.egressPresets[%d] needs a non-empty allow list" $i) -}}
  {{- end -}}
  {{- if hasKey $known $p.name -}}
    {{- fail (printf "sandyd.egressPresets[%d] repeats a preset name" $i) -}}
  {{- end -}}
  {{- $_ := set $known $p.name true -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $i, $p := $profiles -}}
  {{- if not (and (kindIs "map" $p) $p.name (kindIs "string" $p.name)) -}}
    {{- fail (printf "sandyd.profiles[%d] needs a string name" $i) -}}
  {{- end -}}
  {{- if hasKey $seen $p.name -}}
    {{- fail (printf "sandyd.profiles[%d] repeats a profile name" $i) -}}
  {{- end -}}
  {{- $_ := set $seen $p.name true -}}
  {{- if and $p.egress_preset (not (hasKey $known $p.egress_preset)) -}}
    {{- fail (printf "sandyd.profiles[%d] names an egress_preset that sandyd.egressPresets does not hold (sandyd would refuse to start)" $i) -}}
  {{- end -}}
{{- end -}}
{{- end }}

{{/*
True (non-empty) when a client CA is configured (decision 11).
*/}}
{{- define "sandyd.clientCaEnabled" -}}
{{- $ca := .Values.broker.clientCa | default dict -}}
{{- if or $ca.configMap $ca.secret -}}true{{- end -}}
{{- end }}

{{/*
Validate broker.clientCa and operator `uri` client records against the rules sandy-broker enforces at start
(decision 11): a CA needs mTLS, a uri record needs a CA and mTLS, a record has certs or a uri and never both, a uri
starts with the operator prefix and is the record's id. Renders nothing.
*/}}
{{- define "sandyd.clientCaCheck" -}}
{{- $ca := .Values.broker.clientCa | default dict -}}
{{- $hasCa := include "sandyd.clientCaEnabled" . -}}
{{- $tls := and .Values.broker.tls .Values.broker.tls.enabled -}}
{{- if and $ca.configMap $ca.secret -}}
  {{- fail "broker.clientCa.configMap and broker.clientCa.secret are mutually exclusive" -}}
{{- end -}}
{{- if $hasCa -}}
  {{- if not $tls -}}
    {{- fail "broker.clientCa needs broker.tls.enabled (sandy-broker --client-ca requires --tls-identity-dir)" -}}
  {{- end -}}
  {{- if not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]*$" ($ca.key | default "ca.pem")) -}}
    {{- fail "broker.clientCa.key must be a plain file name (letters, digits, . _ -)" -}}
  {{- end -}}
{{- end -}}
{{- $clients := list -}}
{{- if .Values.broker.clientsJson -}}
  {{- $clients = fromJsonArray .Values.broker.clientsJson -}}
{{- else if kindIs "slice" .Values.broker.clients -}}
  {{- $clients = .Values.broker.clients -}}
{{- else if kindIs "map" .Values.broker.clients -}}
  {{- range $k, $v := .Values.broker.clients -}}
    {{- $clients = append $clients $v -}}
  {{- end -}}
{{- end -}}
{{- range $clients -}}
  {{- if and (kindIs "map" .) .uri -}}
    {{- if not $hasCa -}}
      {{- fail (printf "broker client uri %q needs broker.clientCa (sandy-broker refuses a uri record without --client-ca)" .uri) -}}
    {{- end -}}
    {{- if .certs -}}
      {{- fail (printf "broker client uri %q: a client is authenticated by certs or by uri, not both" .uri) -}}
    {{- end -}}
    {{- if .token_sha256 -}}
      {{- fail (printf "broker client uri %q must not contain a bearer token (token_sha256)" .uri) -}}
    {{- end -}}
    {{- if not (and (hasPrefix "spiffe://kauki.xyz/operator/" .uri) (gt (len .uri) (len "spiffe://kauki.xyz/operator/"))) -}}
      {{- fail (printf "broker client uri %q must start with spiffe://kauki.xyz/operator/ and name an operator" .uri) -}}
    {{- end -}}
    {{- if and .id (ne .id .uri) -}}
      {{- fail (printf "broker client uri %q: an operator's id is its uri; remove id %q" .uri .id) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end }}
