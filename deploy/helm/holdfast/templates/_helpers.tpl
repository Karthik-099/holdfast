{{- define "holdfast.name" -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{- end }}

{{- /* generated values survive upgrades: reuse what the cluster already holds */ -}}
{{- define "holdfast.generated" -}}
{{- $name := printf "%s-generated" (include "holdfast.name" .) -}}
{{- $old := (lookup "v1" "Secret" .Release.Namespace $name).data | default dict -}}
{{- $enc := get $old "HOLDFAST_ENCRYPTION_KEY" | default (randAscii 32 | b64enc | b64enc) -}}
{{- $su := get $old "POSTGRES_PASSWORD" | default (randAlphaNum 32 | b64enc) -}}
{{- $app := get $old "HF_APP_PASSWORD" | default (randAlphaNum 32 | b64enc) -}}
{{- dict "name" $name "enc" $enc "su" $su "app" $app | toJson -}}
{{- end }}

{{- define "holdfast.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}{{ .Values.serviceAccount.name | default (include "holdfast.name" .) }}{{- else -}}{{ .Values.serviceAccount.name | default "default" }}{{- end -}}
{{- end }}
