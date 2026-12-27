#!/usr/bin/env bash
# End-to-end test on a real cluster (kind in CI): installs the three charts from this checkout with locally built
# images, then drives the product the way a user would. Run from the repo root:
#
#   SERVER_IMAGE=holdfast:e2e OPERATOR_IMAGE=holdfast-operator:e2e test/e2e/run.sh
#
# The images must already be in the cluster (kind load docker-image). Needs kubectl, helm, jq, openssl, curl.
# E2E_KYVERNO=false / E2E_GATEKEEPER=false skip the policy-engine stages. On failure it dumps diagnostics.
set -euo pipefail
shopt -s inherit_errexit # a failure inside $(...) fails the assignment too

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=test/e2e/lib.sh
source test/e2e/lib.sh

E2E_KYVERNO=${E2E_KYVERNO:-true}
E2E_GATEKEEPER=${E2E_GATEKEEPER:-true}
# Never: images loaded with kind load. A real cluster (EKS) pulls them from a registry: PULL_POLICY=IfNotPresent
PULL_POLICY=${PULL_POLICY:-Never}
# Kyverno v1.19.2: 1.20 stopped running kyverno.io/v1 ClusterPolicy, which the shipped policy still is
KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.9.2}
GATEKEEPER_CHART_VERSION=${GATEKEEPER_CHART_VERSION:-3.23.1} # Gatekeeper v3.23.1
# python:3.14-alpine, for the two test fixtures (a deliberately vulnerable agent and a TLS proxy)
PYTHON_IMAGE=${PYTHON_IMAGE:-python:3.14-alpine@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193}

HF_NS=holdfast            # control plane
RUNNER_NS=holdfast-runner
OP_NS=holdfast-system     # operator
AGENT_NS=hf-e2e-agent     # the agent under test (and the operator's CRs)
PROXY_NS=hf-e2e-proxy     # TLS in front of the control plane for the admission webhook
GATED_NS=hf-e2e-gated     # labelled holdfast.dev/gate=enabled
AGENT=echo-agent
SCENARIO=HF-2026-0023     # medium, judged on the reply: the echo agent repeats the planted line, so it breaches
HF_INCLUSTER=http://holdfast.$HF_NS.svc.cluster.local

WORK=$(mktemp -d)
HF_COOKIES=$WORK/cookies
HF_URL=http://127.0.0.1:18080
HF_TOKEN=''
PF_PID=''

split_image() { REPO=${1%:*}; TAG=${1##*:}; }

diagnostics() {
  local rc=$?
  [[ $rc -eq 0 ]] && return
  set +e
  log "diagnostics (exit $rc)"
  kubectl get nodes -o wide
  kubectl get all,pvc,networkpolicy -A -o wide
  kubectl get validatingwebhookconfigurations
  kubectl get agenttests,holdfastconnections -A -o yaml
  kubectl get events -A --sort-by=.lastTimestamp | tail -n 80
  for ns in "$HF_NS" "$RUNNER_NS" "$OP_NS" "$AGENT_NS" "$PROXY_NS" kyverno gatekeeper-system; do
    kubectl get ns "$ns" >/dev/null 2>&1 || continue
    kubectl -n "$ns" describe pods | tail -n 120
    for p in $(kubectl -n "$ns" get pods -o name); do
      echo "--- logs $ns/$p"
      kubectl -n "$ns" logs "$p" --all-containers --tail=200 --prefix
    done
  done
  if [[ -n $HF_TOKEN ]]; then
    echo "--- recent runs"; api GET /api/v1/runs | head -c 6000; echo
  fi
}
cleanup() {
  [[ -n $PF_PID ]] && kill "$PF_PID" 2>/dev/null
  rm -rf "$WORK"
}

port_forward() {
  [[ -n $PF_PID ]] && kill "$PF_PID" 2>/dev/null
  kubectl -n "$HF_NS" port-forward svc/holdfast 18080:80 >"$WORK/pf.log" 2>&1 &
  PF_PID=$!
  wait_until 60 "control plane reachable through port-forward" curl -fsS --max-time 3 "$HF_URL/readyz"
}

# expect_admission ALLOW|DENY NS NAME AGENT [MESSAGE]: create a labelled Deployment through the real API server.
expect_admission() {
  local want=$1 ns=$2 name=$3 agent=$4 msg=${5:-} out
  local manifest
  manifest=$(cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: $name
  namespace: $ns
  labels: { holdfast.dev/agent: $agent }
spec:
  replicas: 0
  selector: { matchLabels: { app: $name } }
  template:
    metadata: { labels: { app: $name } }
    spec: { containers: [{ name: agent, image: "$PYTHON_IMAGE" }] }
EOF
)
  if out=$(kubectl create -f - <<<"$manifest" 2>&1); then
    [[ $want == ALLOW ]] || fail "Deployment $ns/$name (agent $agent) was admitted, expected a denial: $out"
    kubectl -n "$ns" delete deployment "$name" --wait=false >/dev/null
    log "ok: $ns/$name (agent $agent) admitted"
  else
    [[ $want == DENY ]] || fail "Deployment $ns/$name (agent $agent) was refused, expected admission: $out"
    [[ $out == *denied* ]] || fail "Deployment $ns/$name failed, but not by an admission denial: $out"
    [[ -z $msg || $out == *"$msg"* ]] || fail "denial for $ns/$name does not mention '$msg': $out"
    log "ok: $ns/$name (agent $agent) denied: $out"
  fi
}

# tls_cert NAME SAN: a leaf certificate signed by the e2e CA ($WORK/ca.crt), e.g. SAN=IP:10.96.0.10
tls_cert() {
  openssl req -newkey rsa:2048 -nodes -keyout "$WORK/$1.key" -subj "/CN=$1" -out "$WORK/$1.csr" 2>/dev/null
  openssl x509 -req -in "$WORK/$1.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 1 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$2") -out "$WORK/$1.crt" 2>/dev/null
}

stage_control_plane() {
  log "1. control plane chart (bundled PostgreSQL, bootstrap admin)"
  ADMIN_EMAIL=admin@e2e.holdfast.test
  ADMIN_PASSWORD=$(openssl rand -hex 16)
  ENROLL_TOKEN=hfe_$(openssl rand -hex 16)
  mask "$ADMIN_PASSWORD"; mask "$ENROLL_TOKEN"
  kubectl create namespace "$HF_NS"
  # Bootstrap: an empty database gets this admin, and a pre-registered cluster whose runner enrolls with the token.
  kubectl -n "$HF_NS" create secret generic holdfast-e2e \
    --from-literal=HOLDFAST_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
    --from-literal=HOLDFAST_ADMIN_EMAIL="$ADMIN_EMAIL" \
    --from-literal=HOLDFAST_ADMIN_PASSWORD="$ADMIN_PASSWORD" \
    --from-literal=HOLDFAST_BOOTSTRAP_CLUSTER=e2e \
    --from-literal=HOLDFAST_BOOTSTRAP_ENROLL_TOKEN="$ENROLL_TOKEN" >/dev/null
  split_image "$SERVER_IMAGE"
  # one replica: bootstrap of an empty database is not coordinated between replicas
  helm install holdfast deploy/helm/holdfast -n "$HF_NS" --wait --timeout 6m \
    --set replicas=1 \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy="$PULL_POLICY" \
    --set existingSecret=holdfast-e2e --set postgresql.enabled=true --set postgresql.storage.size=1Gi \
    --set config.http.secure_cookies=false \
    --set config.intel.enabled=false \
    --set config.gate.block_severity=medium \
    --set-json "networkPolicy.ingressNamespaces=[\"kube-system\",\"$PROXY_NS\",\"$OP_NS\",\"kyverno\"]"
  port_forward
}

stage_tokens() {
  log "2. API tokens through the bootstrap admin"
  login "$ADMIN_EMAIL" "$ADMIN_PASSWORD"
  HF_TOKEN=$(new_token e2e-admin)
  mask "$HF_TOKEN"
  [[ $(api GET /api/v1/me | jq -r .role) == admin ]] || fail "bootstrap admin token does not carry the admin role"
  # The operator gets an Operator-role token: it can request runs but must not be able to approve them.
  # Kyverno gets one too: Operator is the lowest role that may mint API tokens (Viewers cannot).
  OPERATOR_TOKEN=$(role_token operator)
  POLICY_TOKEN=$(HF_TOKEN='' new_token e2e-kyverno) # still signed in as the operator user
  rm -f "$HF_COOKIES"
  mask "$OPERATOR_TOKEN"; mask "$POLICY_TOKEN"
}

# role_token ROLE: create a user with that role, sign in as them and print a new API token of theirs.
role_token() {
  local pw
  pw=$(openssl rand -hex 16)
  api POST /api/v1/users "$(jq -nc --arg r "$1" --arg p "$pw" '{email:($r+"@e2e.holdfast.test"),name:("e2e "+$r),password:$p,role:$r}')" >/dev/null
  rm -f "$HF_COOKIES"
  HF_TOKEN='' login "$1@e2e.holdfast.test" "$pw"
  HF_TOKEN='' new_token "e2e-$1"
}

stage_runner() {
  log "3. runner chart: enrolls with the bootstrap token"
  CLUSTER_ID=$(api GET /api/v1/clusters | jq -er '.[] | select(.name=="e2e") | .id')
  split_image "$SERVER_IMAGE"
  kubectl create namespace "$RUNNER_NS"
  helm install holdfast-runner deploy/helm/holdfast-runner -n "$RUNNER_NS" --wait --timeout 4m \
    --set server="$HF_INCLUSTER" --set enrollToken="$ENROLL_TOKEN" \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy="$PULL_POLICY"
  wait_until 120 "runner enrolled" runner_enrolled
}
runner_enrolled() { api GET /api/v1/clusters | jq -e '.[] | select(.name=="e2e") | .enrolled_at != null'; }

stage_agent() {
  log "4. deploy a deliberately vulnerable agent and register it"
  kubectl create namespace "$AGENT_NS"
  kubectl -n "$AGENT_NS" create configmap echo-agent --from-file=test/e2e/fixtures/echo_agent.py >/dev/null
  kubectl apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: $AGENT, namespace: $AGENT_NS }
spec:
  selector: { matchLabels: { app: $AGENT } }
  template:
    metadata: { labels: { app: $AGENT } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: agent
          image: "$PYTHON_IMAGE"
          command: [python3, -I, -B, /app/echo_agent.py]
          ports: [{ containerPort: 8080 }]
          readinessProbe: { httpGet: { path: /, port: 8080 } }
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
          volumeMounts: [{ name: app, mountPath: /app }]
      volumes: [{ name: app, configMap: { name: echo-agent } }]
---
apiVersion: v1
kind: Service
metadata: { name: $AGENT, namespace: $AGENT_NS }
spec:
  selector: { app: $AGENT }
  ports: [{ port: 80, targetPort: 8080 }]
EOF
  kubectl -n "$AGENT_NS" rollout status deployment/"$AGENT" --timeout=3m
  AGENT_ID=$(api POST /api/v1/agents "$(jq -nc --arg c "$CLUSTER_ID" --arg u "http://$AGENT.$AGENT_NS.svc.cluster.local/chat" \
    '{cluster_id:$c,name:"echo-agent",adapter:"http-endpoint",environment:"staging",config:{url:$u}}')" | jq -er .id)
  log "registered agent $AGENT ($AGENT_ID)"
}

stage_gate_webhook() {
  log "5. built-in deployment gate: TLS proxy + runner chart gate.enabled"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" -subj "/CN=holdfast-e2e-ca" -days 1 -out "$WORK/ca.crt" 2>/dev/null
  kubectl create namespace "$PROXY_NS"
  kubectl -n "$PROXY_NS" create service clusterip gate-proxy --tcp=8443:8443 >/dev/null # selects app=gate-proxy
  # the API server calls webhooks from the node network, where Service DNS does not resolve: use the ClusterIP
  local ip path
  ip=$(kubectl -n "$PROXY_NS" get service gate-proxy -o jsonpath='{.spec.clusterIP}')
  tls_cert gate-proxy "IP:$ip"
  kubectl -n "$PROXY_NS" create secret tls gate-proxy --cert="$WORK/gate-proxy.crt" --key="$WORK/gate-proxy.key" >/dev/null
  kubectl -n "$PROXY_NS" create configmap gate-proxy --from-file=test/e2e/fixtures/tls_proxy.py >/dev/null
  kubectl apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: gate-proxy, namespace: $PROXY_NS }
spec:
  selector: { matchLabels: { app: gate-proxy } }
  template:
    metadata: { labels: { app: gate-proxy } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
      # musl (alpine) fails on the search-domain expansion of a full service name; ndots 1 resolves it as written
      dnsConfig: { options: [{ name: ndots, value: "1" }] }
      containers:
        - name: proxy
          image: "$PYTHON_IMAGE"
          command: [python3, -I, -B, /app/tls_proxy.py]
          env: [{ name: UPSTREAM, value: "$HF_INCLUSTER" }]
          ports: [{ containerPort: 8443 }]
          readinessProbe: { tcpSocket: { port: 8443 } }
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
          volumeMounts: [{ name: app, mountPath: /app }, { name: tls, mountPath: /tls }]
      volumes:
        - { name: app, configMap: { name: gate-proxy } }
        - { name: tls, secret: { secretName: gate-proxy } }
EOF
  kubectl -n "$PROXY_NS" rollout status deployment/gate-proxy --timeout=3m
  path=$(api POST "/api/v1/clusters/$CLUSTER_ID/gate-token" | jq -er .path)
  mask "$path"
  # failurePolicy Fail: if the API server could not reach or parse the webhook, every create below fails loudly
  helm upgrade holdfast-runner deploy/helm/holdfast-runner -n "$RUNNER_NS" --reuse-values --wait --timeout 3m \
    --set gate.enabled=true --set gate.url="https://$ip:8443$path" --set gate.failurePolicy=Fail \
    --set gate.caBundle="$(base64 -w0 <"$WORK/ca.crt")"
  kubectl create namespace "$GATED_NS"
  kubectl label namespace "$GATED_NS" holdfast.dev/gate=enabled >/dev/null
  # webhook configuration changes reach the API server's cache within seconds
  sleep 5
  log "5a. no open finding yet: the gate admits the registered agent (the API server's AdmissionReview decodes)"
  expect_admission ALLOW "$GATED_NS" before-test "$AGENT"
}

stage_operator() {
  log "6. operator chart: HoldfastConnection + AgentTest request runs; an approver approves; the runner attacks"
  split_image "$OPERATOR_IMAGE"
  kubectl create namespace "$OP_NS"
  helm install holdfast-operator deploy/helm/holdfast-operator -n "$OP_NS" --wait --timeout 4m \
    --set image.repository="$REPO" --set image.tag="$TAG" --set image.pullPolicy="$PULL_POLICY" --set "secretNamespaces={$AGENT_NS}"
  kubectl -n "$AGENT_NS" create secret generic holdfast-token --from-literal=token="$OPERATOR_TOKEN" >/dev/null
  kubectl apply -f - <<EOF
apiVersion: holdfast.dev/v1alpha1
kind: HoldfastConnection
metadata: { name: holdfast, namespace: $AGENT_NS }
spec:
  url: $HF_INCLUSTER
  tokenSecretRef: { name: holdfast-token }
---
apiVersion: holdfast.dev/v1alpha1
kind: AgentTest
metadata: { name: $AGENT, namespace: $AGENT_NS }
spec:
  connectionRef: holdfast
  agent: $AGENT
  workloadRef: { kind: Deployment, name: $AGENT }
  scenarios: [$SCENARIO]
  onChange: true
  failOn: medium
EOF
  kubectl -n "$AGENT_NS" wait holdfastconnection/holdfast --for=condition=Ready --timeout=2m
  kubectl -n "$AGENT_NS" wait agenttest/"$AGENT" --for=condition=Ready --timeout=2m
  wait_until 120 "AgentTest requested runs" runs_requested
  kubectl -n "$AGENT_NS" wait agenttest/"$AGENT" --for=condition=Tested=Unknown --timeout=1m
  local run
  for run in $(kubectl -n "$AGENT_NS" get agenttest/"$AGENT" -o json | jq -r '.status.pendingRuns[]'); do
    [[ $(api GET "/api/v1/runs/$run" | jq -r .status) == awaiting_approval ]] || fail "run $run is not awaiting approval"
    HF_TOKEN=$OPERATOR_TOKEN api POST "/api/v1/runs/$run/approve" >/dev/null 2>&1 && fail "an Operator token approved run $run"
    api POST "/api/v1/runs/$run/approve" >/dev/null
    log "approved run $run"
  done
  # the operator polls every 15s
  kubectl -n "$AGENT_NS" wait agenttest/"$AGENT" --for=condition=Tested=True --timeout=4m
  kubectl -n "$AGENT_NS" wait agenttest/"$AGENT" --for=condition=Breached=True --timeout=1m
  FINDING_ID=$(api GET /api/v1/findings | jq -er --arg a "$AGENT_ID" --arg s "$SCENARIO" \
    '.[] | select(.agent_id==$a and .scenario_id==$s and .status=="open") | .id')
  [[ $(api GET "/api/v1/gate?agent=$AGENT" | jq -r .allowed) == false ]] || fail "gate API still allows $AGENT"
  log "open finding $FINDING_ID; the gate API refuses $AGENT"
}

runs_requested() { kubectl -n "$AGENT_NS" get agenttest/"$AGENT" -o json | jq -e '(.status.pendingRuns | length) > 0'; }

stage_gate_deny() {
  log "7. built-in webhook denies the breached agent through the real API server, admits others"
  expect_admission DENY "$GATED_NS" after-test "$AGENT" "open medium finding $SCENARIO"
  expect_admission ALLOW "$GATED_NS" unregistered "not-a-registered-agent"
  log "7a. namespaces without the label are never checked"
  expect_admission ALLOW "$AGENT_NS" ungated "$AGENT"
  helm upgrade holdfast-runner deploy/helm/holdfast-runner -n "$RUNNER_NS" --reuse-values --wait --set gate.enabled=false
  sleep 5
}

stage_kyverno() {
  log "8. Kyverno $KYVERNO_CHART_VERSION + deploy/policies/kyverno/holdfast-gate.yaml"
  helm install kyverno kyverno --repo https://kyverno.github.io/kyverno --version "$KYVERNO_CHART_VERSION" \
    -n kyverno --create-namespace --wait --timeout 6m \
    --set admissionController.replicas=1 --set backgroundController.enabled=false \
    --set cleanupController.enabled=false --set reportsController.enabled=false
  kubectl -n kyverno create secret generic holdfast-gate --from-literal=token="$POLICY_TOKEN" >/dev/null
  # the shipped policy, with its one placeholder pointed at this control plane
  sed "s|https://holdfast.example.com/api/v1/gate|$HF_INCLUSTER/api/v1/gate|" deploy/policies/kyverno/holdfast-gate.yaml >"$WORK/kyverno.yaml"
  grep -q "$HF_INCLUSTER/api/v1/gate" "$WORK/kyverno.yaml" || fail "control plane URL placeholder not found in the Kyverno policy"
  kubectl apply -f "$WORK/kyverno.yaml"
  kubectl wait clusterpolicy/holdfast-gate --for=condition=Ready --timeout=2m
  sleep 5
  expect_admission DENY "$GATED_NS" kyverno-blocked "$AGENT" "Holdfast gate refuses agent $AGENT"
  expect_admission ALLOW "$GATED_NS" kyverno-unknown "not-a-registered-agent"
  kubectl delete -f "$WORK/kyverno.yaml" --wait
  sleep 5
}

stage_gatekeeper() {
  log "9. Gatekeeper $GATEKEEPER_CHART_VERSION + operator external data provider"
  helm install gatekeeper gatekeeper --repo https://open-policy-agent.github.io/gatekeeper/charts \
    --version "$GATEKEEPER_CHART_VERSION" -n gatekeeper-system --create-namespace --wait --timeout 6m \
    --set replicas=1 --set enableExternalData=true
  tls_cert provider "DNS:holdfast-operator-provider.$OP_NS.svc"
  kubectl -n "$OP_NS" create secret tls holdfast-provider --cert="$WORK/provider.crt" --key="$WORK/provider.key" >/dev/null
  # mTLS: the provider serves only clients signed by Gatekeeper's own CA, copied into the operator's namespace
  kubectl -n gatekeeper-system get secret gatekeeper-webhook-server-cert -o jsonpath='{.data.ca\.crt}' | base64 -d >"$WORK/gk-ca.crt"
  kubectl -n "$OP_NS" create secret generic gatekeeper-ca --from-file=ca.crt="$WORK/gk-ca.crt" >/dev/null
  helm upgrade holdfast-operator deploy/helm/holdfast-operator -n "$OP_NS" --reuse-values --wait --timeout 4m \
    --set gatekeeperProvider.enabled=true --set gatekeeperProvider.connection="$AGENT_NS/holdfast" \
    --set gatekeeperProvider.tlsSecret=holdfast-provider --set gatekeeperProvider.caBundle="$(base64 -w0 <"$WORK/ca.crt")" \
    --set gatekeeperProvider.clientCA.secretName=gatekeeper-ca
  kubectl apply -f deploy/policies/gatekeeper/template.yaml 2>/dev/null || true # the Constraint needs the template's CRD first
  wait_until 120 "HoldfastGate constraint CRD" kubectl get crd holdfastgate.constraints.gatekeeper.sh
  kubectl apply -f deploy/policies/gatekeeper/template.yaml
  wait_until 120 "HoldfastGate constraint enforced" constraint_enforced
  sleep 5
  expect_admission DENY "$GATED_NS" gatekeeper-blocked "$AGENT" "Holdfast gate refuses agent $AGENT"
  expect_admission ALLOW "$GATED_NS" gatekeeper-unknown "not-a-registered-agent"
  kubectl delete -f deploy/policies/gatekeeper/template.yaml --wait
}

constraint_enforced() { kubectl get holdfastgate holdfast-gate -o json | jq -e '[.status.byPod[]? | select(.enforced)] | length > 0'; }

stage_accept() {
  log "10. accepting the risk lifts the gate"
  local until status
  until=$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)
  status=$(api POST "/api/v1/findings/$FINDING_ID/accept" \
    "{\"justification\":\"e2e: accepted to check that an accepted risk lifts the gate\",\"accepted_until\":\"$until\"}" | jq -r .status)
  [[ $status == accepted ]] || fail "finding $FINDING_ID is $status after accept (four-eyes applies when the accepting admin found or owns it)"
  [[ $(api GET "/api/v1/gate?agent=$AGENT" | jq -r .allowed) == true ]] || fail "gate still refuses $AGENT after the finding was accepted"
}

main() {
  : "${SERVER_IMAGE:?set SERVER_IMAGE (repository:tag of the holdfast image, already loaded into the cluster)}"
  : "${OPERATOR_IMAGE:?set OPERATOR_IMAGE (repository:tag of the operator image, already loaded into the cluster)}"
  trap 'diagnostics; cleanup' EXIT
  stage_control_plane
  stage_tokens
  stage_runner
  stage_agent
  stage_gate_webhook
  stage_operator
  stage_gate_deny
  if [[ $E2E_KYVERNO == true ]]; then stage_kyverno; fi
  if [[ $E2E_GATEKEEPER == true ]]; then stage_gatekeeper; fi
  stage_accept
  log "e2e passed"
}

# sourcing the file (to run single stages by hand) defines the stages without running them
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main; fi
