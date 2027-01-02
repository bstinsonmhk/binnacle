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

{{/*
IPv6 needs several values that agree. MetalLB and Kubernetes accept most wrong
combinations, and then an address is announced that nobody answers.
*/}}
{{- define "binnacle.checkFamilies" -}}
{{- $policy := .Values.service.ipFamilyPolicy -}}
{{- $dual := has $policy (list "PreferDualStack" "RequireDualStack") -}}
{{- $families := .Values.service.ipFamilies -}}
{{- $given := list -}}
{{- range compact (splitList "," .Values.service.address) -}}
{{- $given = append $given (ternary "IPv6" "IPv4" (contains ":" .)) -}}
{{- end -}}
{{- if and (eq (len $given) 2) (ne (len (uniq $given)) 2) -}}
{{- fail (printf "service.address has two %s addresses. Two addresses have to be one IPv4 and one IPv6." (first $given)) -}}
{{- end -}}
{{- if and (eq (len $given) 2) (not $dual) -}}
{{- fail "service.address has an IPv4 and an IPv6 address, so service.ipFamilyPolicy has to be RequireDualStack or PreferDualStack." -}}
{{- end -}}
{{- if and (eq (len $given) 1) (eq $policy "RequireDualStack") -}}
{{- fail "service.ipFamilyPolicy is RequireDualStack, so service.address needs an IPv4 and an IPv6 address, separated by a comma. MetalLB refuses a single one." -}}
{{- end -}}
{{- if and (gt (len $families) 1) (not $dual) -}}
{{- fail "service.ipFamilies has two families, so service.ipFamilyPolicy has to be RequireDualStack or PreferDualStack." -}}
{{- end -}}
{{- if $families -}}
{{- range $given -}}
{{- if not (has . $families) -}}
{{- fail (printf "service.address has an %s address, but service.ipFamilies does not have %s." . .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (ne .Values.listenAddress "[::]") (or $dual (has "IPv6" $given) (has "IPv6" $families)) -}}
{{- fail (printf "The Service is set to use IPv6, but Binnacle listens on %s, which is IPv4 only. Set listenAddress to \"[::]\"." .Values.listenAddress) -}}
{{- end -}}
{{- end -}}
