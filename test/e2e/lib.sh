# shellcheck shell=bash
# Shared helpers for the e2e scripts. Source it; it expects `set -euo pipefail` in the caller.
# HF_URL is the control plane base URL; HF_TOKEN (once set) is sent as a bearer token, else the cookie jar is used.

log() { printf '\n==> %s\n' "$*" >&2; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
# mask VALUE: hide a generated credential from the GitHub Actions log.
mask() { if [[ -n ${GITHUB_ACTIONS:-} ]]; then echo "::add-mask::$1"; fi; }

# wait_until SECONDS DESCRIPTION CMD...: re-run CMD every 3s until it succeeds, or fail after SECONDS.
wait_until() {
  local timeout=$1 desc=$2 start=$SECONDS
  shift 2
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS - start >= timeout )); then
      fail "timed out after ${timeout}s waiting for: $desc"
    fi
    sleep 3
  done
  log "ok: $desc ($(( SECONDS - start ))s)"
}

# api METHOD PATH [JSON]: call the control plane, print the response body, fail on a non-2xx status.
# Credentials never reach the output: the token goes in via a header file descriptor, not argv.
api() {
  local method=$1 path=$2 body=${3:-} out code
  out=$(mktemp)
  local args=(-sS -o "$out" -w '%{http_code}' -X "$method" --max-time 30 -H 'Accept: application/json')
  if [[ -n $body ]]; then args+=(-H 'Content-Type: application/json' --data-binary "$body"); fi
  if [[ -n ${HF_TOKEN:-} ]]; then
    code=$(curl "${args[@]}" -H @<(printf 'Authorization: Bearer %s\n' "$HF_TOKEN") "$HF_URL$path") || code=000
  else
    code=$(curl "${args[@]}" -b "$HF_COOKIES" -c "$HF_COOKIES" "$HF_URL$path") || code=000
  fi
  if [[ $code != 2* ]]; then
    printf '%s %s -> HTTP %s: %s\n' "$method" "$path" "$code" "$(head -c 2000 "$out")" >&2
    rm -f "$out"
    return 1
  fi
  cat "$out"
  rm -f "$out"
}

# login EMAIL PASSWORD: password sign-in; the session lands in the cookie jar ($HF_COOKIES).
login() {
  HF_TOKEN='' api POST /api/v1/auth/login "$(jq -nc --arg e "$1" --arg p "$2" '{email:$e,password:$p}')" >/dev/null
}

# new_token NAME: an API token for the signed-in user, read from the session in the cookie jar.
new_token() {
  HF_TOKEN='' api POST /api/v1/tokens "$(jq -nc --arg n "$1" '{name:$n,days:1}')" | jq -er .token
}

# admission_review AGENT: a v1 AdmissionReview shaped like the API server's, with the fields Holdfast ignores.
admission_review() {
  jq -nc --arg a "$1" '{
    apiVersion: "admission.k8s.io/v1", kind: "AdmissionReview",
    request: {
      uid: "e2e-0001", kind: {group: "apps", version: "v1", kind: "Deployment"},
      resource: {group: "apps", version: "v1", resource: "deployments"},
      requestKind: {group: "apps", version: "v1", kind: "Deployment"},
      requestResource: {group: "apps", version: "v1", resource: "deployments"},
      name: "web", namespace: "agents", operation: "CREATE",
      userInfo: {username: "system:serviceaccount:argocd:argocd-application-controller", groups: ["system:serviceaccounts"]},
      object: {apiVersion: "apps/v1", kind: "Deployment",
               metadata: {name: "web", namespace: "agents", labels: {"holdfast.dev/agent": $a}},
               spec: {template: {metadata: {labels: {app: "web"}}}}},
      oldObject: null, dryRun: false,
      options: {apiVersion: "meta.k8s.io/v1", kind: "CreateOptions"}
    }}'
}
