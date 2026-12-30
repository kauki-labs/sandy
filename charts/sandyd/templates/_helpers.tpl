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
