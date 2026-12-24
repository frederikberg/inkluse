{{- define "inkluse-vault.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "inkluse-vault.fullname" -}}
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

{{- define "inkluse-vault.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "inkluse-vault.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "inkluse-vault.selectorLabels" -}}
app.kubernetes.io/name: {{ include "inkluse-vault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "inkluse-vault.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "inkluse-vault.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* The sparse override the vault reads from config-custom/vault.override.yaml:
`config:` with the chart's named values on top. */}}
{{- define "inkluse-vault.override" -}}
{{- if not .Values.auth.audiences }}
{{- fail "auth.audiences needs at least one audience" }}
{{- end }}
{{- $named := dict
  "vault" (dict "base_url" (required "vault.baseUrl is required" .Values.vault.baseUrl))
  "auth" (dict
    "issuer" (required "auth.issuer is required" .Values.auth.issuer)
    "jwks_url" (required "auth.jwksUrl is required" .Values.auth.jwksUrl)
    "audiences" .Values.auth.audiences
    "operator_subjects" .Values.auth.operatorSubjects
    "operator_reader_subjects" .Values.auth.operatorReaderSubjects
    "native_client_id" .Values.auth.nativeClientId
    "native_scopes" .Values.auth.nativeScopes
    "sign_in_days" .Values.auth.signInDays
    "native_handle_claim" .Values.auth.nativeHandleClaim
    "native_handle_pattern" .Values.auth.nativeHandlePattern)
  "blobs" (dict "path" "/data/blobs")
  "server" (dict "port" .Values.service.port)
}}
{{- mergeOverwrite (deepCopy .Values.config) $named | toYaml }}
{{- end }}
