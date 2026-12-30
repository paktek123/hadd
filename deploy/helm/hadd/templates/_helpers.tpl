{{/*
Copyright hadd contributors 2026
SPDX-License-Identifier: MIT
*/}}

{{- define "hadd.fullname" -}}
{{- if contains "hadd" .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-hadd" .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "hadd.selector" -}}
app.kubernetes.io/name: hadd
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "hadd.image" -}}
{{- printf "%s:%s" .Values.image.repository (required "image.tag is required. No hadd image is published yet: build one and set image.repository and image.tag." .Values.image.tag) -}}
{{- end -}}

{{- define "hadd.controllerConfig" -}}
controller {
  name        = "kubernetes-controller"
  description = "hadd controller (Helm)"

  database {
    url = "file:///run/hadd/database/url"
  }

  # The name the worker uses to reach the controller.
  public_cluster_addr = "{{ include "hadd.fullname" . }}-cluster"
}

listener "tcp" {
  address       = "0.0.0.0:9200"
  purpose       = "api"
  tls_cert_file = "/run/hadd/tls/tls.crt"
  tls_key_file  = "/run/hadd/tls/tls.key"
}

listener "tcp" {
  address = "0.0.0.0:9201"
  purpose = "cluster"
}

# Health checks, reachable only from inside the pod.
listener "tcp" {
  address     = "127.0.0.1:9203"
  purpose     = "ops"
  tls_disable = true
}
{{- end -}}

{{- define "hadd.workerConfig" -}}
worker {
  name              = "kubernetes-worker"
  description       = "hadd worker (Helm)"
  public_addr       = "env://HADD_WORKER_PUBLIC_ADDR"
  initial_upstreams = ["{{ include "hadd.fullname" . }}-cluster:9201"]
}

listener "tcp" {
  address = "0.0.0.0:9202"
  purpose = "proxy"
}

listener "tcp" {
  address     = "127.0.0.1:9203"
  purpose     = "ops"
  tls_disable = true
}
{{- end -}}

{{/* Settings shared by every pod. */}}
{{- define "hadd.podSettings" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  seccompProfile:
    type: RuntimeDefault
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
hadd locks its memory so that keys are not written to swap. The binary takes
IPC_LOCK from its file capabilities, so privilege escalation cannot be turned
off here.
*/}}
{{- define "hadd.containerSecurity" -}}
securityContext:
  capabilities:
    drop: ["ALL"]
    add: ["IPC_LOCK"]
env:
  - name: SKIP_CHOWN
    value: "true"
  - name: SKIP_SETCAP
    value: "true"
{{- end -}}
