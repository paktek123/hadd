#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Deploys hadd to a kind cluster with the files in deploy/, following the
# documented steps, opens a session through the worker, then upgrades and opens
# one again. Usage: e2e.sh manifests|helm
#
# It needs a kind cluster named hadd-e2e with the image localhost/hadd:local
# loaded, kubectl, helm, openssl and HADD_BIN, a hadd binary for this machine.
# See .github/workflows/deploy-e2e.yml. It only ever talks to the context
# kind-hadd-e2e, whatever the current context is.

set -euo pipefail

mode=${1:?usage: e2e.sh manifests|helm}
[[ $mode == manifests || $mode == helm ]] || { echo "unknown mode $mode" >&2; exit 2; }
: "${HADD_BIN:?path to the hadd binary}"

context=kind-hadd-e2e
postgres_image=postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
root=$(cd "$(dirname "$0")/../../.." && pwd)

k() { kubectl --context "$context" "$@"; }
h() { helm --kube-context "$context" "$@"; }
kn() { k -n hadd "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "==> $*"; }

work=$(mktemp -d)
pids=()
stop_background() {
  for pid in "${pids[@]+"${pids[@]}"}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  pids=()
}
cleanup() {
  status=$?
  stop_background
  if [ "$status" -ne 0 ]; then
    # Test credentials only, in a cluster that is thrown away. The log of a
    # finished database init, which holds the first password, is not shown.
    echo "--- state of the failed run"
    kn get pods,jobs -o wide || true
    kn describe pods || true
    for d in hadd-controller hadd-worker; do
      echo "--- log of $d"
      kn logs "deployment/$d" --tail=60 || true
    done
    for j in hadd-db-init hadd-db-migrate; do
      if [ "$(kn get "job/$j" -o 'jsonpath={.status.failed}' 2>/dev/null)" = 1 ]; then
        echo "--- log of $j"
        kn logs "job/$j" --tail=60 || true
      fi
    done
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# The files are used from a copy, so that generated keys stay out of the tree.
cp -R "$root/deploy" "$work/deploy"
files=$work/deploy/kubernetes
chart=$work/deploy/helm/hadd

step "PostgreSQL, standing in for the operator's database"
db_password=$(openssl rand -hex 24)
k create namespace hadd-e2e-db
(umask 077; printf '%s' "$db_password" > "$work/db-password")
k -n hadd-e2e-db create secret generic postgres --from-file=password="$work/db-password"
k -n hadd-e2e-db apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
spec:
  selector:
    matchLabels: {app: postgres}
  template:
    metadata:
      labels: {app: postgres}
    spec:
      containers:
        - name: postgres
          image: $postgres_image
          env:
            - {name: POSTGRES_USER, value: hadd}
            - {name: POSTGRES_DB, value: hadd}
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef: {name: postgres, key: password}
          readinessProbe:
            exec:
              command: ["pg_isready", "-h", "127.0.0.1", "-U", "hadd", "-d", "hadd"]
            periodSeconds: 3
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
spec:
  selector: {app: postgres}
  ports:
    - port: 5432
YAML
k -n hadd-e2e-db rollout status deployment/postgres --timeout=5m

step "keys, certificate and Secrets"
"$files/generate-secrets.sh" >/dev/null
secrets=$files/secrets
(umask 077; printf 'postgresql://hadd:%s@postgres.hadd-e2e-db.svc:5432/hadd?sslmode=disable' "$db_password" > "$secrets/db-url")
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$secrets/tls.key" -out "$secrets/tls.crt" 2>/dev/null
if [ "$mode" = manifests ]; then
  k apply -f "$files/namespace.yaml"
else
  k create namespace hadd
fi
kn create secret generic hadd-controller-kms --from-file=kms.hcl="$secrets/controller-kms.hcl"
kn create secret generic hadd-worker-kms --from-file=kms.hcl="$secrets/worker-kms.hcl"
kn create secret generic hadd-database --from-file=url="$secrets/db-url"
kn create secret tls hadd-tls --cert="$secrets/tls.crt" --key="$secrets/tls.key"

values=(--set image.repository=localhost/hadd --set image.tag=local --set worker.publicAddress=127.0.0.1:9202)

database_job() { # init|migrate
  if [ "$mode" = manifests ]; then
    kn apply -f "$files/config.yaml" -f "$files/db-$1.yaml"
  else
    h template hadd "$chart" "${values[@]}" --set "databaseCommand=$1" | kn apply -f -
  fi
  kn wait --for=condition=complete "job/hadd-db-$1" --timeout=5m
}

delete_database_job() { # init|migrate
  kn delete "job/hadd-db-$1"
  if [ "$mode" = helm ]; then
    kn delete "configmap/hadd-db-$1"
  fi
}

install() {
  if [ "$mode" = manifests ]; then
    kn apply -f "$files/controller.yaml" -f "$files/worker.yaml"
  else
    h install hadd "$chart" -n hadd "${values[@]}"
  fi
  kn rollout status deployment/hadd-controller --timeout=5m
  kn rollout status deployment/hadd-worker --timeout=5m
}

step "initialize the database"
if [ "$mode" = manifests ]; then
  kn create configmap hadd-worker-address --from-literal=public-addr=127.0.0.1:9202
fi
database_job init
(umask 077; kn logs job/hadd-db-init > "$work/init.log")
delete_database_job init

auth_method=$(awk '/Auth Method ID:/ {print $4; exit}' "$work/init.log")
password=$(awk '/^ *Password:/ {print $2; exit}' "$work/init.log")
target=$(awk '/^ *Name:/ {direct = /with a direct address/} /Target ID:/ && direct {print $3; exit}' "$work/init.log")
[ -n "$auth_method" ] && [ -n "$password" ] && [ -n "$target" ] ||
  fail "database init did not print an auth method, password and target"
echo "::add-mask::$password"

step "start the controller and the worker"
install

export HADD_ADDR=https://127.0.0.1:9200
export HADD_CACERT=$secrets/tls.crt

open_session() {
  # kubectl is run directly, not through kn: a function in the background gets a
  # subshell, and stopping that would leave kubectl holding the port.
  kubectl --context "$context" -n hadd port-forward service/hadd-controller 9200:9200 > "$work/forward-api.log" 2>&1 &
  pids+=($!)
  kubectl --context "$context" -n hadd port-forward service/hadd-worker 9202:9202 > "$work/forward-proxy.log" 2>&1 &
  pids+=($!)
  for log in "$work/forward-api.log" "$work/forward-proxy.log"; do
    for _ in $(seq 1 60); do
      grep -q '^Forwarding from' "$log" && break
      sleep 1
    done
    grep -q '^Forwarding from' "$log" || { cat "$log" >&2; fail "port forward did not start"; }
  done

  HADD_E2E_PASSWORD=$password "$HADD_BIN" authenticate password \
    -auth-method-id "$auth_method" -login-name admin -password env://HADD_E2E_PASSWORD \
    -keyring-type=none -format=json > "$work/auth.json" || fail "sign in"
  HADD_TOKEN=$(jq -r .item.attributes.token "$work/auth.json")
  export HADD_TOKEN
  echo "::add-mask::$HADD_TOKEN"

  "$HADD_BIN" targets update tcp -id "$target" -address hadd-controller -default-port 9200 \
    -token env://HADD_TOKEN > /dev/null || fail "update the target"

  # The certificate is the controller's, so a TLS response on the listener shows
  # that bytes went through the worker to the controller and back. A finished
  # rollout does not mean the controller has heard from the worker yet, and
  # connect exits when no worker is available, so it is started again.
  code=000
  connect_pid=
  for _ in $(seq 1 90); do
    if [ -z "$connect_pid" ] || ! kill -0 "$connect_pid" 2>/dev/null; then
      "$HADD_BIN" connect -target-id "$target" -listen-port 8080 -token env://HADD_TOKEN > "$work/connect.log" 2>&1 &
      connect_pid=$!
      pids+=("$connect_pid")
    fi
    sleep 2
    code=$(curl -s --max-time 10 --cacert "$HADD_CACERT" -o /dev/null -w '%{http_code}' https://127.0.0.1:8080/ || true)
    [ "$code" != 000 ] && break
  done
  [ "$code" != 000 ] || { cat "$work/connect.log" >&2; fail "no response through the session"; }
  echo "session opened, HTTP $code from the controller through the worker"
  stop_background
}

step "open a session"
open_session

step "upgrade, as documented"
if [ "$mode" = manifests ]; then
  kn scale deployment/hadd-controller deployment/hadd-worker --replicas=0
  kn wait --for=delete pod -l 'app.kubernetes.io/component in (controller,worker)' --timeout=5m
else
  h uninstall hadd -n hadd
  kn wait --for=delete pod -l 'app.kubernetes.io/component in (controller,worker)' --timeout=5m
fi
database_job migrate
delete_database_job migrate
install

step "open a session after the upgrade"
open_session

echo "PASS: $mode"
