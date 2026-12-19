{{- define "runner.name" -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "runner.labels" -}}
app.kubernetes.io/name: holdfast-runner
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "runner.selector" -}}
app.kubernetes.io/name: holdfast-runner
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "runner.probeImage" -}}{{ .Values.twinBuilder.probeImage | default (printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion)) }}{{- end -}}
