#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# End to end test of a kubernetes target against a real API server: a hadd dev
# controller and worker, a brokered service account token, and kubectl run by
# "hadd connect kube".
#
# It needs a cluster that the current kubectl context administers (CI uses
# kind, see .github/workflows/kubernetes-e2e.yml), kubectl, jq, a PostgreSQL
# installation for initdb, and HADD_BIN, a built hadd binary. It creates the
# namespace hadd-e2e in the cluster. Run it only against a throwaway cluster.

set -euo pipefail

: "${HADD_BIN:?path to the hadd binary}"
PG_BIN=${PG_BIN:-$(pg_config --bindir)}
PG_PORT=${PG_PORT:-55499}
API_PORT=${API_PORT:-9299}

work=$(mktemp -d)
dev_pid=""
cleanup() {
  status=$?
  if [ -n "$dev_pid" ]; then
    kill "$dev_pid" 2>/dev/null || true
    wait "$dev_pid" 2>/dev/null || true
  fi
  "$PG_BIN/pg_ctl" -D "$work/pg" -m immediate stop >/dev/null 2>&1 || true
  if [ "$status" -ne 0 ] && [ -f "$work/dev.log" ]; then
    echo "--- last lines of hadd dev"
    tail -40 "$work/dev.log"
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

ns=hadd-e2e
context=$(kubectl config current-context)
cluster=$(kubectl config view -o "jsonpath={.contexts[?(@.name=='$context')].context.cluster}")
server=$(kubectl config view -o "jsonpath={.clusters[?(@.name=='$cluster')].cluster.server}")
hostport=${server#https://}
api_host=${hostport%:*}
api_port=${hostport##*:}
server_name=${KUBE_TLS_SERVER_NAME:-localhost}
kubectl config view --raw --flatten --minify \
  -o "jsonpath={.clusters[0].cluster.certificate-authority-data}" | base64 --decode > "$work/ca.pem"

# A pod to list, and an identity that may only view this namespace.
kubectl create namespace "$ns"
# A pod is refused until the namespace has its default service account.
for _ in $(seq 1 60); do
  if kubectl -n "$ns" get serviceaccount default >/dev/null 2>&1; then break; fi
  sleep 1
done
kubectl -n "$ns" run probe --image=registry.k8s.io/pause:3.10 --restart=Never
kubectl -n "$ns" create serviceaccount viewer
kubectl -n "$ns" create rolebinding viewer --clusterrole=view --serviceaccount="$ns:viewer"
(umask 077; kubectl -n "$ns" create token viewer --duration=1h | jq -R '{token: .}' > "$work/token.json")
token=$(jq -r .token "$work/token.json")

"$PG_BIN/initdb" -D "$work/pg" -U hadd --auth=trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$work/pg" -l "$work/pg.log" -w \
  -o "-p $PG_PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=" start >/dev/null
"$PG_BIN/createdb" -h 127.0.0.1 -p "$PG_PORT" -U hadd hadd

# A password for this throwaway dev server.
HADD_DEV_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export HADD_DEV_PASSWORD
export HADD_ADDR="http://127.0.0.1:$API_PORT"
# No background cache process outlives the test.
export HADD_SKIP_CACHE_DAEMON=1
"$HADD_BIN" dev -database-url="postgres://hadd@127.0.0.1:$PG_PORT/hadd?sslmode=disable" \
  -api-listen-address="127.0.0.1:$API_PORT" -skip-plugins > "$work/dev.log" 2>&1 &
dev_pid=$!

login() {
  HADD_PASSWORD=$HADD_DEV_PASSWORD "$HADD_BIN" authenticate password \
    -auth-method-id=ampw_1234567890 -login-name=admin -password=env://HADD_PASSWORD \
    -keyring-type=none -format=json 2>/dev/null | jq -re .item.attributes.token
}
for _ in $(seq 1 90); do
  kill -0 "$dev_pid" 2>/dev/null || fail "hadd dev stopped"
  if HADD_TOKEN=$(login); then break; fi
  sleep 1
done
[ -n "${HADD_TOKEN:-}" ] || fail "could not authenticate"
export HADD_TOKEN

hadd() { "$HADD_BIN" "$@" -token=env://HADD_TOKEN -keyring-type=none; }

# Logging in does not mean that the worker has reported yet, and no session can
# be authorized until it has.
worker_ready() {
  hadd workers list -format=json 2>/dev/null |
    jq -e 'any(.items[]?; .last_status_time != null)' >/dev/null
}
for _ in $(seq 1 90); do
  kill -0 "$dev_pid" 2>/dev/null || fail "hadd dev stopped"
  if worker_ready; then break; fi
  sleep 1
done
worker_ready || fail "no worker reported to the controller"
id_of() { jq -re .item.id; }

store=$(hadd credential-stores create static -scope-id=p_1234567890 -format=json | id_of)
credential=$(hadd credentials create json -credential-store-id="$store" \
  -object="file://$work/token.json" -format=json | id_of)
rm "$work/token.json"

new_target() { # name, TLS server name
  local id
  id=$(hadd targets create kubernetes -scope-id=p_1234567890 -name="$1" \
    -address="$api_host" -default-port="$api_port" \
    -kube-ca-certificate="file://$work/ca.pem" -kube-tls-server-name="$2" -format=json | id_of)
  hadd targets add-credential-sources -id="$id" -brokered-credential-source="$credential" >/dev/null
  echo "$id"
}
target=$(new_target kind "$server_name")
wrong_name=$(new_target kind-wrong-name wrong.invalid)

# Records how the kubeconfig was written, then runs the real kubectl.
cat > "$work/kubectl" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
ls -l "$KUBECONFIG" | cut -c1-10 > "$SEEN/file-mode"
ls -ld "$(dirname "$KUBECONFIG")" | cut -c1-10 > "$SEEN/dir-mode"
printf '%s' "$KUBECONFIG" > "$SEEN/path"
exec kubectl "$@"
WRAPPER
chmod +x "$work/kubectl"
mkdir "$work/seen" "$work/tmp" "$work/home"

# HOME and TMPDIR are empty, so kubectl has no other credential and every file
# the client writes can be searched afterwards.
connect() { # target, kubectl arguments
  local id=$1
  shift
  env -u KUBECONFIG HOME="$work/home" TMPDIR="$work/tmp" SEEN="$work/seen" PATH="$PATH" \
    "$HADD_BIN" connect kube -target-id="$id" -token=env://HADD_TOKEN -keyring-type=none \
    -exec="$work/kubectl" -- "$@"
}

echo "--- get pods through a session"
out=$(connect "$target" -n "$ns" get pods -o name)
[ "$out" = "pod/probe" ] || fail "unexpected pods: $out"

[ "$(cat "$work/seen/file-mode")" = "-rw-------" ] || fail "kubeconfig mode $(cat "$work/seen/file-mode")"
[ "$(cat "$work/seen/dir-mode")" = "drwx------" ] || fail "kubeconfig directory mode $(cat "$work/seen/dir-mode")"
[ ! -e "$(cat "$work/seen/path")" ] || fail "kubeconfig was not removed"
if grep -rqF -- "$token" "$work/tmp" "$work/home"; then fail "the token is left in a file"; fi

echo "--- the session acts as the brokered service account"
if connect "$target" -n "$ns" get secrets >/dev/null 2>"$work/err"; then fail "secrets were readable"; fi
grep -q "system:serviceaccount:$ns:viewer" "$work/err" || fail "unexpected error: $(cat "$work/err")"

echo "--- a certificate that does not match the stored server name is refused"
if connect "$wrong_name" -n "$ns" get pods >/dev/null 2>"$work/err"; then fail "wrong server name accepted"; fi
grep -q "certificate" "$work/err" || fail "unexpected error: $(cat "$work/err")"

echo "PASS"
