
{{/*
Expand the name of the chart.
*/}}
{{- define "privadoid-issuer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "privadoid-issuer.fullname" -}}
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
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "privadoid-issuer.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "privadoid-issuer.labels" -}}
helm.sh/chart: {{ include "privadoid-issuer.chart" . }}
{{ include "privadoid-issuer.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "privadoid-issuer.selectorLabels" -}}
app.kubernetes.io/name: {{ .Release.Name }}
{{- end }}


{{/*
Define a static label 
*/}}
{{- define "privadoid-issuer.staticLabel" -}}
app: {{ .Values.apiIssuerNode.service.labels.app }}
{{- end }}



{{/*
Define api server url
*/}}
{{- define "helpers.api-server-url" -}}
https://{{ .Values.global.apidomain }}
{{- end }}

{{/*
Define block explorer
*/}}
{{- define "helpers.issuer-block-explorer" -}}
{{- if eq .Values.mainnet true }}
{{ .Values.uiIssuerNode.configMap.issuerUiBlockExplorerUrlMain }}
{{- else }}
{{ .Values.uiIssuerNode.configMap.issuerUiBlockExplorerUrlAmoy }}
{{- end }}
{{- end }}

{{/*
Define an env var
*/}}
{{- define "helpers.issuer-db-url" -}}
ISSUER_DATABASE_URL
{{- end }}

{{/*
Define an env var
*/}}
{{- define "helpers.issuer-key-store-addr" -}}
ISSUER_KEY_STORE_ADDRESS
{{- end }}

{{/*
Define custom service selectorLabels for apiIssuerNode
*/}}
{{- define "privadoid-issuer.apiIssuerNode.Labels" -}}
app: {{ .Values.apiIssuerNode.service.selector }}
{{- end }}

{{/*
Define custom deployment labels fors apiIssuerNode
*/}}
{{- define "privadoid-issuer.apiIssuerNode.deploymentLabels" -}}
app: {{ .Values.apiIssuerNode.deployment.labels.app }}
{{- end }}

{{/*
Define custom service selectorLabels for apiUiIssuerNode
*/}}
{{- define "privadoid-issuer.apiUiIssuerNode.Labels" -}}
app: {{ .Values.apiUiIssuerNode.service.selector }}
{{- end }}

{{/*
Define custom deployment selectorLabels for apiUiIssuerNode
*/}}
{{- define "privadoid-issuer.apiUiIssuerNode.deploymentLabels" -}}
app: {{ .Values.apiUiIssuerNode.deployment.labels.app }}
{{- end }}


{{/*
Define custom deployment selectorLabels for notifications
*/}}
{{- define "privadoid-issuer.notificationsIssuerNode.Labels" -}}
app: {{ .Values.notificationsIssuerNode.deployment.name }}
{{- end }}

{{/*
Define custom deployment label for notifications
*/}}
{{- define "privadoid-issuer.notificationsIssuerNode.deploymentLabels" -}}
app: {{ .Values.notificationsIssuerNode.deployment.labels.app }}
{{- end }}

{{/*
Define custom deployment selectorLabels for pending-publisher
*/}}
{{- define "privadoid-issuer.pendingPublisherIssuerNode.Labels" -}}
app: {{ .Values.pendingPublisherIssuerNode.deployment.name }}
{{- end }}

{{/*
Define custom deployment label for pending-publisher
*/}}
{{- define "privadoid-issuer.pendingPublisherIssuerNode.deploymentLabels" -}}
app: {{ .Values.pendingPublisherIssuerNode.deployment.labels.app }}
{{- end }}


{{/*
Define custom service selectorLabels for UiIssuerNode
*/}}
{{- define "privadoid-issuer.uiIssuerNode.Labels" -}}
app: {{ .Values.uiIssuerNode.service.selector }}
{{- end }}

{{/*
Define custom deployment selectorLabels for UiIssuerNode
*/}}
{{- define "privadoid-issuer.uiIssuerNode.deploymentLabels" -}}
app: {{ .Values.uiIssuerNode.deployment.labels.app }}
{{- end }}


{{- define "helpers.serviceAccountName" -}}
{{- printf "%s-%s%s" .Release.Name .Release.Namespace "-service-account" -}}
{{- end -}}

{{/*
Service account of the backend pods. Separate from helpers.serviceAccountName,
which the vault/postgres/redis subcharts use.
*/}}
{{- define "privadoid-issuer.backendServiceAccountName" -}}
{{- default .Release.Name .Values.serviceAccount.name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Pod spec fields that run a backend pod as the chart service account.
Renders nothing unless serviceAccount.create is true.
*/}}
{{- define "privadoid-issuer.backendServiceAccount" -}}
{{- if .Values.serviceAccount.create -}}
serviceAccountName: {{ include "privadoid-issuer.backendServiceAccountName" . }}
automountServiceAccountToken: true
{{- end -}}
{{- end }}

{{/*
Parse a boolean value the way Go strconv.ParseBool does, so the chart checks
match what the issuer node reads. Pass (dict "name" <value path> "value" <value>).
Renders "true" or "false"; an empty value is "false".
*/}}
{{- define "privadoid-issuer.parseBool" -}}
{{- $v := toString (.value | default "") -}}
{{- if has $v (list "1" "t" "T" "true" "TRUE" "True") -}}
true
{{- else if has $v (list "" "0" "f" "F" "false" "FALSE" "False") -}}
false
{{- else -}}
{{- fail (printf "%s must be a boolean, got %q" .name $v) -}}
{{- end -}}
{{- end }}

{{- define "privadoid-issuer.api.fullname" -}}
{{- printf "%s-api" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.api.svc" -}}
{{- printf "%s-api-svc" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.api-configmap.fullname" -}}
{{- printf "%s-api-configmap" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.notifications.fullname" -}}
{{- printf "%s-notifications" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.pending-publisher.fullname" -}}
{{- printf "%s-pending-publisher" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.ui.fullname" -}}
{{- printf "%s-ui" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.ui.svc" -}}
{{- printf "%s-ui-svc" .Release.Name }}
{{- end }}

{{- define "privadoid-issuer.ui-configmap.fullname" -}}
{{- printf "%s-ui-configmap" .Release.Name }}
{{- end }}

{{/*
The Secret that holds the API login (ISSUER_API_AUTH_USER, ISSUER_API_AUTH_PASSWORD,
ISSUER_API_AUTH_JWT_SECRET): apiIssuerNode.auth.existingSecret if set, else the
one this chart renders from the apiIssuerNode.configMap.issuerApiAuth* values.
*/}}
{{- define "privadoid-issuer.api-auth-secret.name" -}}
{{- .Values.apiIssuerNode.auth.existingSecret | default (printf "%s-api-auth" .Release.Name) }}
{{- end }}
