{{/* RELEASE, or RELEASE-NAME if the release is called something else. */}}
{{- define "binnacle.fullname" -}}
{{- if contains .Values.name .Release.Name -}}
{{- .Release.Name | trunc 53 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Values.name | trunc 53 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Never change these two: a DaemonSet's selector is fixed. */}}
{{- define "binnacle.selectorLabels" -}}
app.kubernetes.io/name: {{ .Values.name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "binnacle.labels" -}}
{{ include "binnacle.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "binnacle.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "binnacle.seedConfigMap" -}}
{{- .Values.seed.existingConfigMap | default (printf "%s-seed" (include "binnacle.fullname" .)) -}}
{{- end -}}

{{/* With the namespace, so that two releases on a node never share a directory. */}}
{{- define "binnacle.hostPath" -}}
{{- .Values.state.hostPath | default (printf "/var/lib/%s/%s/%s" .Values.name .Release.Namespace (include "binnacle.fullname" .)) -}}
{{- end -}}
