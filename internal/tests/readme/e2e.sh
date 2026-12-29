#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# End to end test of what README.md says is different from Boundary CE, run as
# the documentation shows against a hadd controller and worker.
#
# Everything is local and throwaway: a PostgreSQL cluster made with initdb, the
# stand-in services of services.py, and an empty HOME. No cloud account, chat
# service or keyring is used. Outbound proxies of the controller point at a
# closed port, so the cloud host plugins cannot reach their providers.
#
# Needs: HADD_BIN (a built hadd), PostgreSQL (initdb, pg_ctl, createdb, psql),
# jq, python3, openssl, kubectl (no cluster) and go.
# Optional: PG_BIN, REPO_DIR (the source HADD_BIN was built from), PORT_BASE.
# Optional, for the policies of docs/policy-engine.md on a real OPA: OPA_BIN,
# and PDP_ADDR, an address of this host that the controller agrees to dial (by
# default it refuses loopback and private ones). Also needs curl, and Linux, where the
# controller reads SSL_CERT_FILE.
#
# Each feature is listed as PASS, FAIL, SKIP (not run) or KNOWN, the last for an
# open bug. The script exits 1 if any feature fails.

set -euo pipefail

: "${HADD_BIN:?path to the hadd binary}"
here=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=${REPO_DIR:-$(cd "$here/../../.." && pwd)}
PG_BIN=${PG_BIN:-$(pg_config --bindir)}
base=${PORT_BASE:-55600}
pg_port=$base api_port=$((base + 1)) cluster_port=$((base + 2)) proxy_port=$((base + 3))
tcp_port=$((base + 4)) kube_port=$((base + 5)) event_port=$((base + 6)) syslog_port=$((base + 7))
ops_port=$((base + 8)) pdp_port=$((base + 9))

# Nothing of the caller's hadd or Boundary setup is read.
for name in $(compgen -e); do
  case $name in HADD_BIN) ;; HADD_* | BOUNDARY_* | *_proxy | *_PROXY | KUBECONFIG) unset "$name" ;; esac
done

# PostgreSQL does not start on macOS without a locale.
export LC_ALL=${LC_ALL:-C}

work=$(mktemp -d)
server_pid="" services_pid="" opa_pid="" finished=""
stop_server() {
  [ -n "$server_pid" ] || return 0
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
}
cleanup() {
  status=$?
  stop_server
  if [ -n "$opa_pid" ]; then kill "$opa_pid" 2>/dev/null || true; fi
  # A client cache that outlived its feature.
  for pid_file in "$work"/*/.hadd/cache.pid; do
    if [ -f "$pid_file" ]; then kill "$(cat "$pid_file")" 2>/dev/null || true; fi
  done
  if [ -n "$services_pid" ]; then
    kill "$services_pid" 2>/dev/null || true
    wait "$services_pid" 2>/dev/null || true
  fi
  "$PG_BIN/pg_ctl" -D "$work/pg" -m immediate stop >/dev/null 2>&1 || true
  if [ "$status" -ne 0 ] && [ -f "$work/pg.log" ] && [ ! -f "$work/server.log" ]; then
    tail -20 "$work/pg.log"
  fi
  if [ "$status" -ne 0 ] && [ -f "$work/server.log" ]; then
    echo "--- last lines of hadd server"
    tail -30 "$work/server.log" | cut -c1-400
  fi
  rm -rf "$work"
  # An early exit must not pass: macOS bash 3.2 can leave the status at 0 here.
  if [ -z "$finished" ] && [ "$status" -eq 0 ]; then
    echo "the test stopped early" >&2
    exit 1
  fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
results=""
failed=0
# Runs one feature in its own shell, so that the first failing command ends it.
feature() { # function, description
  local status
  # E2E_ONLY, a pattern over function names, runs just those while working on one.
  [[ $1 =~ ${E2E_ONLY:-.} ]] || return 0
  echo "=== $2"
  set +e
  (
    set -Eeuo pipefail
    trap 'echo "failed at line $LINENO: $BASH_COMMAND" >&2' ERR
    "$1"
  )
  status=$?
  set -e
  if [ "$status" -eq 0 ]; then
    results+="PASS  $2"$'\n'
  else
    results+="FAIL  $2"$'\n'
    failed=1
  fi
}

skipped() { # description, reason
  results+="SKIP  $1 ($2)"$'\n'
}

# A feature that fails because of an open bug. Its checks stay as the README
# has it; the failure is listed, and does not fail the run.
known_failure() { # function, description, issue
  local before=$failed
  feature "$1" "$2"
  results=${results//"FAIL  $2"/"KNOWN $2 ($3)"}
  results=${results//"PASS  $2"/"PASS  $2 ($3 looks fixed: make this a normal check)"}
  failed=$before
}

# refused PATTERN command...: the command fails and says PATTERN.
refused() {
  local pattern=$1 out
  shift
  if out=$(trap - ERR; "$@" 2>&1); then fail "not refused, expected: $pattern"; fi
  # Error messages are wrapped over lines.
  grep -qiF -- "$pattern" <<<"$(tr -s '[:space:]' ' ' <<<"$out")" || fail "expected '$pattern', got: $out"
}

export HOME="$work/home"
mkdir -p "$HOME" "$work/bin"
export HADD_SKIP_CACHE_DAEMON=1
export HADD_KEYRING_TYPE=none
export HADD_ADDR="http://127.0.0.1:$api_port"
hadd() { "$HADD_BIN" "$@"; }
id_of() { # prints the id of a created item, or the answer that had none
  local out
  out=$(cat)
  jq -re .item.id <<<"$out" 2>/dev/null || { echo "no id in: $out" >&2; return 1; }
}

# --- certificates and stand-in services

ssl_dir="$work/services"
mkdir "$ssl_dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=hadd-e2e-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
  -keyout "$ssl_dir/ca.key" -out "$ssl_dir/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=kube.test \
  -keyout "$ssl_dir/server.key" -out "$ssl_dir/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:kube.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$ssl_dir/ext"
openssl x509 -req -in "$ssl_dir/server.csr" -CA "$ssl_dir/ca.pem" -CAkey "$ssl_dir/ca.key" \
  -CAcreateserial -days 2 -extfile "$ssl_dir/ext" -out "$ssl_dir/server.pem" 2>/dev/null
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$ssl_dir/token"
touch "$ssl_dir/http.log" "$ssl_dir/syslog.log"
python3 "$here/services.py" "$ssl_dir" "$tcp_port" "$kube_port" "$event_port" "$syslog_port" \
  > "$work/services.log" 2>&1 &
services_pid=$!

# --- PostgreSQL

"$PG_BIN/initdb" -D "$work/pg" -U hadd --auth=trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$work/pg" -l "$work/pg.log" -w \
  -o "-p $pg_port -c listen_addresses=127.0.0.1 -c unix_socket_directories=" start >/dev/null
pg=(-h 127.0.0.1 -p "$pg_port" -U hadd)
"$PG_BIN/createdb" "${pg[@]}" hadd
"$PG_BIN/createdb" "${pg[@]}" ce
db_url() { echo "postgres://hadd@127.0.0.1:$pg_port/$1?sslmode=disable"; }
sql() { "$PG_BIN/psql" "${pg[@]}" -d "$1" -Atc "$2"; }

# --- configuration

new_key() { openssl rand -base64 32; }
root_key=$(new_key) worker_key=$(new_key) recovery_key=$(new_key)
kms_block() { # purpose, key
  printf 'kms "aead" {\n  purpose = "%s"\n  aead_type = "aes-gcm"\n  key = "%s"\n  key_id = "e2e_%s"\n}\n' "$1" "$2" "$1"
}
base_config() { # database name
  cat <<EOF
disable_mlock = true
controller {
  name = "e2e-controller"
  database {
    url = "$(db_url "$1")"
  }
}
listener "tcp" {
  purpose = "api"
  address = "127.0.0.1:$api_port"
  tls_disable = true
}
listener "tcp" {
  purpose = "cluster"
  address = "127.0.0.1:$cluster_port"
}
listener "tcp" {
  purpose = "ops"
  address = "127.0.0.1:$ops_port"
  tls_disable = true
}
EOF
  kms_block root "$root_key"
  kms_block worker-auth "$worker_key"
  kms_block recovery "$recovery_key"
}
worker_config() {
  cat <<EOF
worker {
  name = "e2e-worker"
  public_addr = "127.0.0.1:$proxy_port"
  initial_upstreams = ["127.0.0.1:$cluster_port"]
}
listener "tcp" {
  purpose = "proxy"
  address = "127.0.0.1:$proxy_port"
  tls_disable = true
}
EOF
}
ev="https://127.0.0.1:$event_port"
# The access request, notifier and event sink settings of docs/. The notifier
# destination is loopback, which the guarded dialer refuses: nothing is sent.
features_config() {
  cat <<EOF
access_requests {
  enabled = true
  max_ttl = "8h"
}
notifier "ops-webhook" {
  type = "webhook"
  url = "$ev/hook"
  secret = "env://NOTIFY_SECRET"
}
events {
  audit_enabled = true
  sink {
    name = "stderr"
    event_types = ["error", "system"]
    format = "cloudevents-json"
    type = "stderr"
  }
  sink {
    name = "splunk"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "http"
    http {
      url = "$ev/services/collector"
      token = "env://SINK_TOKEN"
      format = "hec"
      ca_file = "file://$ssl_dir/ca.pem"
      allow_private_cidrs = ["127.0.0.0/8"]
    }
  }
  sink {
    name = "webhook"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "http"
    http {
      url = "$ev/ingest"
      token = "env://SINK_TOKEN"
      format = "json"
      ca_file = "file://$ssl_dir/ca.pem"
      allow_private_cidrs = ["127.0.0.0/8"]
    }
  }
  sink {
    name = "otel"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "otlp"
    otlp {
      url = "$ev"
      headers = { "Authorization" = "env://SINK_TOKEN" }
      ca_file = "file://$ssl_dir/ca.pem"
      allow_private_cidrs = ["127.0.0.0/8"]
    }
  }
  sink {
    name = "syslog"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "syslog"
    syslog {
      network = "tcp"
      address = "127.0.0.1:$syslog_port"
      insecure_plaintext = true
      allow_private_cidrs = ["127.0.0.0/8"]
    }
  }
}
EOF
}
NOTIFY_SECRET=$(new_key) SINK_TOKEN=$(new_key)
export NOTIFY_SECRET SINK_TOKEN

start_server() { # config file
  HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost \
    "$HADD_BIN" server -config="$1" >> "$work/server.log" 2>&1 &
  server_pid=$!
  for _ in $(seq 1 90); do
    kill -0 "$server_pid" 2>/dev/null || fail "hadd server stopped"
    if login_admin 2>/dev/null; then return 0; fi
    sleep 1
  done
  fail "could not authenticate"
}
login() { # login name, password variable
  "$HADD_BIN" authenticate password -auth-method-id="$auth_method" -login-name="$1" \
    -password="env://$2" -format=json | jq -re .item.attributes.token
}
login_admin() {
  local token
  token=$(login "$admin_login" ADMIN_PASSWORD) || return 1
  export HADD_TOKEN=$token
}
wait_for_worker() {
  for _ in $(seq 1 90); do
    if hadd workers list -format=json 2>/dev/null |
      jq -e 'any(.items[]?; .last_status_time != null)' >/dev/null; then return 0; fi
    sleep 1
  done
  fail "no worker reported to the controller"
}

{ base_config hadd; worker_config; features_config; } > "$work/server.hcl"
base_config ce > "$work/ce.hcl"
hadd database init -config="$work/server.hcl" -format=json > "$work/init.json" 2>"$work/init.err" ||
  { cat "$work/init.err"; fail "hadd database init"; }
auth_method=$(jq -re '.auth_method.auth_method_id' "$work/init.json")
admin_login=$(jq -re '.auth_method.login_name' "$work/init.json")
admin_user=$(jq -re '.auth_method.user_id' "$work/init.json")
ADMIN_PASSWORD=$(jq -re '.auth_method.password' "$work/init.json")
export ADMIN_PASSWORD
rm "$work/init.json"
start_server "$work/server.hcl"
wait_for_worker

# --- fixtures shared by the features

org=$(hadd scopes create -scope-id=global -name=e2e-org -format=json | id_of)
project=$(hadd scopes create -scope-id="$org" -name=e2e-project -format=json | id_of)
store=$(hadd credential-stores create static -scope-id="$project" -format=json | id_of)
printf 'e2e-db-password-%s' "$$" > "$work/dbpass"
login_credential=$(hadd credentials create username-password -credential-store-id="$store" \
  -username=report -password="file://$work/dbpass" -format=json | id_of)
jq -R '{token: .}' "$ssl_dir/token" > "$work/kube-token.json"
kube_credential=$(hadd credentials create json -credential-store-id="$store" \
  -object="file://$work/kube-token.json" -format=json | id_of)

tcp_target() { # type, name
  hadd targets create "$1" -scope-id="$project" -name="$2" -address=127.0.0.1 \
    -default-port="$tcp_port" -format=json | id_of
}
target=$(tcp_target tcp shared-tcp)

cat > "$work/client.py" <<'EOF'
import socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20) as s:
    print(s.makefile().readline().strip())
EOF
# Connects through a session and reads the greeting of the server behind it.
greeting() { # connect arguments
  hadd connect "$@" -exec=python3 -- "$work/client.py" '{{boundary.port}}'
}

# --- features

names_environment() {
  local out
  hadd version >/dev/null
  [ "$(basename "$HADD_BIN")" = hadd ] || fail "the binary is not named hadd"
  # The warning is for a setup that has not moved: only the old name is set.
  out=$(env -u HADD_ADDR BOUNDARY_ADDR=http://127.0.0.1:1 "$HADD_BIN" version 2>&1)
  grep -qF "BOUNDARY_ADDR is set but no longer read. Use HADD_ADDR." <<<"$out" || fail "no warning: $out"
  # The old name is not used: without HADD_ADDR the old one reaches nothing.
  (
    unset HADD_ADDR
    if env BOUNDARY_ADDR="http://127.0.0.1:$api_port" "$HADD_BIN" scopes list >/dev/null 2>&1; then
      fail "BOUNDARY_ADDR was read"
    fi
  )
}

# Starts the client cache with an empty HOME and waits until it is up. It is
# stopped when the calling shell ends.
start_cache() {
  export HOME="$work/$1"
  mkdir -p "$HOME"
  unset HADD_SKIP_CACHE_DAEMON
  hadd cache start -background >/dev/null
  trap 'hadd cache stop >/dev/null 2>&1 || true' EXIT
  for _ in $(seq 1 60); do
    # "cache stop" does nothing to a daemon that is still starting.
    if hadd cache status >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "the client cache did not start"
}
names_cache_directory() {
  start_cache cache-home
  [ -f "$HOME/.hadd/cache.pid" ] || fail "no pid file in ~/.hadd"
  [ -f "$HOME/.hadd/cache.log" ] || fail "no log in ~/.hadd"
}
names_cache_database() {
  start_cache cache-db-home
  [ -f "$HOME/.hadd/cache.db" ] || fail "no cache.db in ~/.hadd"
  [ ! -e "$HOME/.boundary" ] || fail "~/.boundary was created"
}

database_schema_table() {
  [ "$(sql hadd "select to_regclass('public.hadd_schema_version') is not null")" = t ] ||
    fail "no hadd_schema_version"
  [ "$(sql hadd "select to_regclass('public.boundary_schema_version') is null")" = t ] ||
    fail "boundary_schema_version exists"
}

database_from_boundary_ce() {
  # A database as Boundary CE leaves it: the same tables under its own name for
  # the version table.
  hadd database init -config="$work/ce.hcl" -skip-auth-method-creation >/dev/null
  sql ce "alter table hadd_schema_version rename to boundary_schema_version" >/dev/null
  refused "not been initialized" "$HADD_BIN" database migrate -config="$work/ce.hcl"
}

go_module_paths() {
  [ "$(cd "$REPO_DIR" && GOWORK=off go list -m)" = github.com/paktek123/hadd ] || fail "main module"
  [ "$(cd "$REPO_DIR/api" && GOWORK=off go list -m)" = github.com/paktek123/hadd/api ] || fail "api module"
  [ "$(cd "$REPO_DIR/sdk" && GOWORK=off go list -m)" = github.com/hashicorp/boundary/sdk ] || fail "sdk module"
}

brokered_session() { # type
  local id out
  id=$(tcp_target "$1" "relay-$1")
  hadd targets add-credential-sources -id="$id" -brokered-credential-source="$login_credential" >/dev/null
  out=$(hadd targets authorize-session -id="$id" -format=json)
  jq -e '.item.credentials[0].secret.decoded.username == "report"' <<<"$out" >/dev/null ||
    fail "no brokered credential"
  out=$(greeting -target-id="$id")
  grep -q hadd-e2e-hello <<<"$out" || fail "no traffic through the session: $out"
}
targets_tcp() { brokered_session tcp; }
targets_ssh() {
  brokered_session ssh
  local id
  id=$(tcp_target ssh no-injection)
  if hadd targets add-credential-sources -id="$id" \
    -injected-application-credential-source="$login_credential" >/dev/null 2>&1; then
    fail "an injected credential was accepted"
  fi
}
targets_rdp() { brokered_session rdp; }

# docs/kubernetes-targets.md, with a stand-in for the API server.
targets_kubernetes() {
  local id wrong out
  kube_target() { # name, TLS server name
    local id
    id=$(hadd targets create kubernetes -scope-id "$project" -name "$1" -address 127.0.0.1 \
      -default-port "$kube_port" -kube-ca-certificate "file://$ssl_dir/ca.pem" \
      -kube-tls-server-name "$2" -format=json | id_of)
    hadd targets add-credential-sources -id "$id" -brokered-credential-source "$kube_credential" >/dev/null
    echo "$id"
  }
  id=$(kube_target prod-cluster kube.test)
  out=$(hadd connect kube -target-id "$id" -- get --raw /healthz)
  [ "$out" = ok ] || fail "unexpected answer: $out"
  wrong=$(kube_target wrong-name wrong.test)
  refused certificate "$HADD_BIN" connect kube -target-id "$wrong" -- get --raw /healthz
}

# docs/target-aliases.md
target_aliases() {
  local alias other out
  alias=$(hadd aliases create target -value prod-db -destination-id "$target" -name prod-db -format=json | id_of)
  hadd aliases create target -value spare >/dev/null
  hadd aliases list >/dev/null
  hadd aliases read -id "$alias" >/dev/null
  [ "$(hadd targets read prod-db -format=json | id_of)" = "$target" ] || fail "alias read another target"
  hadd targets update tcp prod-db -description "primary database" >/dev/null
  hadd targets authorize-session prod-db >/dev/null
  out=$(greeting prod-db)
  grep -q hadd-e2e-hello <<<"$out" || fail "connect by alias: $out"
  other=$(tcp_target tcp alias-replacement)
  hadd aliases update target -id "$alias" -destination-id "$other" >/dev/null
  [ "$(hadd targets read prod-db -format=json | id_of)" = "$other" ] || fail "alias did not move"
  hadd aliases update target -id "$alias" -destination-id null >/dev/null
  refused "Resource not found" "$HADD_BIN" targets read prod-db
  refused "contains invalid characters" "$HADD_BIN" aliases create target -value prod_db
  refused "must be unique" "$HADD_BIN" aliases create target -value spare
  hadd aliases delete -id "$alias" >/dev/null
}

# docs/access-requests.md
access_requests() {
  local wanted account dana role request out
  export DANA_PASSWORD
  DANA_PASSWORD=$(new_key)
  account=$(hadd accounts create password -auth-method-id="$auth_method" -login-name=dana \
    -password=env://DANA_PASSWORD -format=json | id_of)
  dana=$(hadd users create -scope-id=global -name=dana -format=json | id_of)
  hadd users add-accounts -id="$dana" -account="$account" >/dev/null
  wanted=$(tcp_target tcp incident-db)
  hadd aliases create target -value incident-db -destination-id "$wanted" >/dev/null

  role=$(hadd roles create -scope-id="$project" -name=requester -format=json | id_of)
  hadd roles add-principals -id="$role" -principal="$dana" >/dev/null
  hadd roles add-grants -id="$role" -grant='ids=*;type=access-request;actions=create,read,list,cancel' >/dev/null
  role=$(hadd roles create -scope-id="$project" -name=approver -format=json | id_of)
  hadd roles add-principals -id="$role" -principal="$admin_user" >/dev/null
  hadd roles add-grants -id="$role" \
    -grant='ids=*;type=access-request;actions=read,list,approve,deny,revoke' \
    -grant="ids=$wanted;type=target;actions=authorize-session" >/dev/null

  # For the refusal of an organization scope the caller needs a grant there.
  role=$(hadd roles create -scope-id="$org" -name=org-requester -format=json | id_of)
  hadd roles add-principals -id="$role" -principal="$dana" >/dev/null
  hadd roles add-grants -id="$role" -grant='ids=*;type=access-request;actions=create' >/dev/null

  local requester
  requester=$(login dana DANA_PASSWORD)
  as_dana() { env HADD_TOKEN="$requester" "$HADD_BIN" "$@"; }
  denied() { if as_dana targets authorize-session -id "$wanted" >/dev/null 2>&1; then fail "$1"; fi; }
  denied "authorized before any request"

  # -target takes an alias; the requester needs to be able to read the target,
  # so this one names the id.
  request=$(as_dana access-requests create -scope-id "$project" -target "$wanted" \
    -duration-seconds 1h -justification 'incident 42' -format json | id_of)
  as_dana access-requests read -id "$request" >/dev/null
  hadd access-requests list -scope-id "$project" -format json |
    jq -e --arg id "$request" 'any(.items[]; .id == $id)' >/dev/null || fail "not listed"
  hadd access-requests list -scope-id global -recursive -filter '"/item/state" == "pending"' >/dev/null
  refused forbidden env HADD_TOKEN="$requester" "$HADD_BIN" access-requests approve -id "$request"
  out=$(hadd access-requests approve -id "$request" -duration-seconds 30m -format json)
  jq -e '.item.state == "approved" and .item.expiration_time != null' <<<"$out" >/dev/null || fail "approve: $out"
  as_dana targets authorize-session -id "$wanted" >/dev/null
  out=$(hadd access-requests revoke -id "$request" -format json)
  jq -e '.item.state == "revoked"' <<<"$out" >/dev/null || fail "revoke: $out"
  denied "authorized after revoke"

  request=$(as_dana access-requests create -scope-id "$project" \
    -grant "ids=$wanted;type=target;actions=authorize-session" \
    -duration-seconds 2h -justification 'change window' -format json | id_of)
  as_dana access-requests cancel -id "$request" >/dev/null
  refused "invalid request" "$HADD_BIN" access-requests approve -id "$request"
  request=$(as_dana access-requests create -scope-id "$project" \
    -grant "ids=$wanted;type=target;actions=authorize-session" \
    -duration-seconds 3600 -justification 'deny me' -format json | id_of)
  refused "version conflict" "$HADD_BIN" access-requests approve -id "$request" -version 9
  hadd access-requests deny -id "$request" >/dev/null
  refused "scope_id must be a project scope" env HADD_TOKEN="$requester" "$HADD_BIN" access-requests create \
    -scope-id "$org" -grant "ids=$wanted;type=target;actions=authorize-session" \
    -duration-seconds 1h -justification 'incident 42'
  refused "must be exactly authorize-session" env HADD_TOKEN="$requester" "$HADD_BIN" access-requests create -scope-id "$project" \
    -grant "ids=$wanted;type=target;actions=authorize-session,read" -duration-seconds 1h -justification x
}

# docs/runbooks.md
runbooks() {
  local id sha=0123456789abcdef0123456789abcdef01234567 out role
  # Runbooks are opt-in: a wildcard type grant never covers them.
  role=$(hadd roles create -scope-id="$project" -name=runbook-editor -format=json | id_of)
  hadd roles add-principals -id="$role" -principal="$admin_user" >/dev/null
  hadd roles add-grants -id "$role" \
    -grant 'type=runbook;actions=create,list' \
    -grant 'ids=*;type=runbook;actions=read,update,delete' >/dev/null
  id=$(hadd runbooks create -scope-id "$project" -name restart-service \
    -description "Restart the example service" -interpreter sh \
    -commit-sha "$sha" -script-path scripts/restart.sh -format json | id_of)
  hadd runbooks read -id "$id" >/dev/null
  hadd runbooks list -scope-id "$project" >/dev/null
  hadd runbooks list -scope-id "$project" -filter '"/item/name" == "restart-service"' -format json |
    jq -e '.items | length == 1' >/dev/null || fail "filter"
  hadd runbooks update -id "$id" -version 1 -commit-sha 89abcdef0123456789abcdef0123456789abcdef >/dev/null
  hadd runbooks update -id "$id" -version 2 -script-path scripts/restart-v2.sh >/dev/null
  out=$(hadd runbooks update -id "$id" -version 3 -name restart-api \
    -description "Restart the example API" -format json)
  jq -e '.item.version == 4' <<<"$out" >/dev/null || fail "version: $out"
  refused conflict "$HADD_BIN" runbooks update -id "$id" -version 1 -script-path scripts/x.sh
  refused "full-length lowercase hex commit SHA" "$HADD_BIN" runbooks create -scope-id "$project" \
    -name short -interpreter sh -commit-sha main -script-path scripts/x.sh
  refused "version is required" "$HADD_BIN" runbooks update -id "$id" -script-path scripts/x.sh
  refused "flag provided but not defined: -recursive" "$HADD_BIN" runbooks list -scope-id "$project" -recursive
  hadd runbooks delete -id "$id" >/dev/null
  refused forbidden "$HADD_BIN" runbooks read -id "$id"
}

# The host catalog documents. The providers cannot be reached, so only what the
# controller does itself is checked.
catalog_crud() { # catalog id, host set arguments
  local catalog=$1 set
  shift
  hadd host-catalogs list -scope-id "$project" >/dev/null
  hadd host-catalogs read -id "$catalog" >/dev/null
  set=$(hadd host-sets create plugin -host-catalog-id "$catalog" "$@" -format=json | id_of)
  hadd host-sets list -host-catalog-id "$catalog" >/dev/null
  hadd host-sets read -id "$set" >/dev/null
  hadd hosts list -host-catalog-id "$catalog" >/dev/null
  hadd host-sets delete -id "$set" >/dev/null
  hadd host-catalogs delete -id "$catalog" >/dev/null
}
host_catalog_oci() {
  local catalog
  openssl genrsa 2048 2>/dev/null > "$work/oci.pem"
  jq -n --rawfile key "$work/oci.pem" '{tenancy: "ocid1.tenancy.oc1..aaaaexample",
    user: "ocid1.user.oc1..aaaaexample",
    fingerprint: "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
    private_key: $key}' > "$work/oci-secrets.json"
  catalog=$(hadd host-catalogs create plugin -scope-id "$project" -plugin-name oci -name oci-apps \
    -attr region=eu-frankfurt-1 -attr compartment_id=ocid1.compartment.oc1..aaaaexample \
    -secrets "file://$work/oci-secrets.json" -format=json | id_of)
  hadd host-catalogs update plugin -id "$catalog" -attr region=uk-london-1 >/dev/null
  hadd host-catalogs update plugin -id "$catalog" -secrets "file://$work/oci-secrets.json" >/dev/null
  refused "unknown attribute" "$HADD_BIN" host-catalogs update plugin -id "$catalog" -attr nope=1
  catalog_crud "$catalog" -name databases -attr freeform_tags=role=db
}
host_catalog_alicloud() {
  local catalog
  export ALICLOUD_ACCESS_KEY_ID=example-id ALICLOUD_ACCESS_KEY_SECRET=example-secret
  catalog=$(hadd host-catalogs create plugin -scope-id "$project" -plugin-name alicloud -name ali-apps \
    -attr region=cn-hangzhou -string-secret access_key_id=env://ALICLOUD_ACCESS_KEY_ID \
    -string-secret access_key_secret=env://ALICLOUD_ACCESS_KEY_SECRET -format=json | id_of)
  refused "a valid region is required" "$HADD_BIN" host-catalogs create plugin -scope-id "$project" \
    -plugin-name alicloud -string-secret access_key_id=env://ALICLOUD_ACCESS_KEY_ID \
    -string-secret access_key_secret=env://ALICLOUD_ACCESS_KEY_SECRET
  catalog_crud "$catalog" -name prod-web -attributes '{"tags":["tier=web","env=prod"]}'
}
host_catalog_awsrds() {
  local catalog
  catalog=$(hadd host-catalogs create plugin -scope-id "$project" -plugin-name awsrds \
    -attr region=eu-west-1 -attr role_arn=arn:aws:iam::123456789012:role/rds-list -format=json | id_of)
  catalog_crud "$catalog" -name postgres -attr engines=postgres
}

# docs/connect-clickhouse.md and docs/connect-mssql.md. The client is a stand-in
# that records how it was run.
database_client() { # subcommand, client name, password variable, expected arguments, style message
  local id out
  id=$(tcp_target tcp "db-$1")
  hadd targets add-credential-sources -id="$id" -brokered-credential-source="$login_credential" >/dev/null
  cat > "$work/bin/$2" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*"
[ "\$$3" = "\$(cat "$work/dbpass")" ] && echo password-in-environment
EOF
  chmod +x "$work/bin/$2"
  out=$(PATH="$work/bin:$PATH" hadd connect "$1" -target-id "$id" -dbname app)
  grep -qE -- "$4" <<<"$out" || fail "unexpected arguments: $out"
  grep -q password-in-environment <<<"$out" || fail "password not passed: $out"
  out=$(hadd connect "$1" -target-id "$id" -exec "$work/bin/$2" -- --help)
  grep -q -- --help <<<"$out" || fail "client options were dropped: $out"
  refused "$5" "$HADD_BIN" connect "$1" -target-id "$id" -style other -exec "$2"
}
connect_clickhouse() {
  database_client clickhouse clickhouse-client CLICKHOUSE_PASSWORD \
    '^--host 127\.0\.0\.1 --port [0-9]+ --database app --user report' "unsupported ClickHouse style: other"
}
connect_mssql() {
  database_client mssql sqlcmd SQLCMDPASSWORD \
    '^-S tcp:127\.0\.0\.1,[0-9]+ -d app -U report' "unsupported SQL Server style: other"
}

# A server given this stanza does not start, and says why.
config_refused() { # message, stanza
  { base_config hadd; printf '%s\n' "$2"; } > "$work/bad.hcl"
  "$HADD_BIN" server -config="$work/bad.hcl" > "$work/bad.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 30); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid"
    fail "the server started with: $2"
  fi
  grep -qF -- "$1" "$work/bad.log" || fail "expected '$1', got: $(head -c 600 "$work/bad.log")"
}

notifications() {
  local enabled='access_requests {
  enabled = true
  max_ttl = "1h"
}'
  config_refused 'unknown or unsupported keys [skip_verify]' "$enabled"'
notifier "ops-slack" {
  type = "slack"
  url = "https://hooks.example.com/x"
  secret = "env://NOTIFY_SECRET"
  skip_verify = true
}'
  config_refused 'events must not be empty' "$enabled"'
notifier "bad" {
  type = "slack"
  url = "https://hooks.example.com/x"
  secret = "env://NOTIFY_SECRET"
  events = []
}'
  config_refused 'requires an enabled access_requests stanza' 'notifier "bad" {
  type = "slack"
  url = "https://hooks.example.com/x"
  secret = "env://NOTIFY_SECRET"
}'
}

event_sinks() {
  # Every command above was audited. Delivery is batched.
  local want
  for want in '^/services/collector Splunk ' '^/ingest Bearer ' '^/v1/logs '; do
    for _ in $(seq 1 30); do grep -aqE "$want" "$ssl_dir/http.log" && break; sleep 1; done
    grep -aqE "$want" "$ssl_dir/http.log" || fail "nothing received for $want"
  done
  for _ in $(seq 1 30); do [ -s "$ssl_dir/syslog.log" ] && break; sleep 1; done
  grep -aq audit "$ssl_dir/syslog.log" || fail "nothing received by syslog"
  config_refused 'http url must use https' 'events {
  sink {
    name = "bad"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "http"
    http {
      url = "http://events.example.com/ingest"
      token = "env://SINK_TOKEN"
      format = "json"
    }
  }
}'
}

# docs/policy-engine.md. The policy service is on loopback, which the controller
# by default refuses to dial, so every decision must be a denial.
policy_engine() {
  config_refused 'too many policy_engine blocks' 'policy_engine {
  authorizer_id = "a"
  url = "https://pdp.example.com/v1/authorize"
  secret = "env://SINK_TOKEN"
}
policy_engine {
  authorizer_id = "b"
  url = "https://pdp.example.com/v1/authorize"
  secret = "env://SINK_TOKEN"
}'
  { base_config hadd; worker_config; features_config; cat <<EOF; } > "$work/policy.hcl"
policy_engine {
  authorizer_id = "opa"
  url = "$ev/v1/authorize"
  secret = "env://SINK_TOKEN"
}
EOF
  trap stop_server EXIT
  start_server "$work/policy.hcl"
  wait_for_worker
  if hadd targets authorize-session -id "$target" >/dev/null 2>&1; then
    fail "authorized although the policy service cannot be asked"
  fi
  for _ in $(seq 1 30); do grep -aq 'authorize-session/deny/' "$ssl_dir/http.log" && break; sleep 1; done
  grep -aq 'authorize-session/deny/' "$ssl_dir/http.log" || fail "no audit event for the denial"
}

# The policies of docs/policy-engine.md on a real OPA, started as the page says.
# The blocks are read from the page and its example ids replaced.
documented_policy() { # name
  awk -v marker="<!-- policy: $1 -->" \
    '$0 == marker { seen = 1; next } seen && /^```rego$/ { code = 1; next } code && /^```$/ { exit } code' \
    "$REPO_DIR/docs/policy-engine.md"
}
stop_opa() {
  [ -n "$opa_pid" ] || return 0
  kill "$opa_pid" 2>/dev/null || true
  wait "$opa_pid" 2>/dev/null || true
  opa_pid=""
}
use_policy() { # name, sed expression
  stop_opa
  local pdp_host=$PDP_ADDR
  if [[ $PDP_ADDR == *:* ]]; then pdp_host="[$PDP_ADDR]"; fi
  documented_policy "$1" | sed -e "$2" > "$work/policy.rego"
  grep -q '^package hadd.authz$' "$work/policy.rego" || fail "no policy '$1' in docs/policy-engine.md"
  PDP_SECRET=$SINK_TOKEN "$OPA_BIN" run --server --skip-version-check --addr "$pdp_host:$pdp_port" \
    --tls-cert-file "$ssl_dir/pdp.pem" --tls-private-key-file "$ssl_dir/pdp.key" \
    --authentication=token --authorization=basic \
    "$work/system.rego" "$work/policy.rego" > "$work/opa.log" 2>&1 &
  opa_pid=$!
  for _ in $(seq 1 30); do
    kill -0 "$opa_pid" 2>/dev/null || fail "opa stopped: $(tail -5 "$work/opa.log")"
    if curl -s -o /dev/null --cacert "$ssl_dir/ca.pem" "https://$pdp_host:$pdp_port/"; then return 0; fi
    sleep 1
  done
  fail "opa did not answer"
}
audited() { # decision/reason: how many of them the collectors received
  { grep -ao "authorize-session/$1" "$ssl_dir/http.log" || true; } | wc -l | tr -d ' '
}
decision() { # allow/allow, deny/deny or deny/error
  local before
  before=$(audited "$1")
  if [ "$1" = allow/allow ]; then
    hadd targets authorize-session -id "$target" >/dev/null || fail "not allowed by the policy"
  else
    refused "Forbidden" "$HADD_BIN" targets authorize-session -id "$target"
  fi
  for _ in $(seq 1 30); do
    [ "$(audited "$1")" -gt "$before" ] && return 0
    sleep 1
  done
  fail "no audit event authorize-session/$1"
}
policy_engine_opa() {
  local group role
  local pdp_host=$PDP_ADDR
  if [[ $PDP_ADDR == *:* ]]; then pdp_host="[$PDP_ADDR]"; fi
  printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$PDP_ADDR" > "$ssl_dir/pdp.ext"
  openssl req -newkey rsa:2048 -nodes -subj /CN=opa.test \
    -keyout "$ssl_dir/pdp.key" -out "$ssl_dir/pdp.csr" 2>/dev/null
  openssl x509 -req -in "$ssl_dir/pdp.csr" -CA "$ssl_dir/ca.pem" -CAkey "$ssl_dir/ca.key" \
    -CAcreateserial -days 2 -extfile "$ssl_dir/pdp.ext" -out "$ssl_dir/pdp.pem" 2>/dev/null
  cat > "$work/system.rego" <<'REGO'
package system.authz

default allow := false

allow if input.identity == opa.runtime().env.PDP_SECRET
REGO
  { base_config hadd; worker_config; features_config; cat <<HCL; } > "$work/opa.hcl"
policy_engine {
  authorizer_id = "opa"
  url = "https://$pdp_host:$pdp_port/v0/data/hadd/authz"
  secret = "env://SINK_TOKEN"
}
HCL
  trap 'stop_opa; stop_server' EXIT
  SSL_CERT_FILE="$ssl_dir/ca.pem" start_server "$work/opa.hcl"
  wait_for_worker

  group=$(hadd groups create -scope-id=global -name=e2e-policy -format=json | id_of)
  use_policy group "s/g_1234567890/$group/"
  decision deny/deny
  hadd groups add-members -id="$group" -member="$admin_user" >/dev/null
  decision allow/allow

  # Opening hours that hold now, then ones that never do.
  use_policy hours 's/^opens := 8$/opens := 0/; s/^closes := 18$/closes := 24/; s/"Friday"}/"Friday", "Saturday", "Sunday"}/'
  decision allow/allow
  use_policy hours 's/^closes := 18$/closes := 0/'
  decision deny/deny

  role=$(hadd roles create -scope-id="$project" -name=e2e-on-call -format=json | id_of)
  use_policy production "s/p_1234567890/$project/; s/r_1234567890/$role/"
  decision deny/deny
  hadd roles add-principals -id="$role" -principal="$admin_user" >/dev/null
  decision allow/allow

  use_policy network 's/^$//'
  decision deny/deny
  use_policy network 's|203.0.113.0/24|127.0.0.0/8|'
  decision allow/allow

  use_policy freeze 's/^$//'
  decision allow/allow
  use_policy freeze "s/set()/{\"$org\"}/"
  decision deny/deny
  use_policy freeze "s/u_1234567890/$admin_user/"
  decision deny/deny

  # The engine cannot be reached: fail closed.
  stop_opa
  decision deny/error
}

feature names_environment "Names: hadd binary, HADD_ variables, warning for BOUNDARY_"
feature names_cache_directory "Names: client cache pid file and log are in ~/.hadd"
feature names_cache_database "Names: client cache database is in ~/.hadd"
feature database_schema_table "Database: version table is hadd_schema_version"
feature database_from_boundary_ce "Database: a Boundary CE database is not recognized"
feature go_module_paths "Go module paths"
feature targets_tcp "Targets: tcp with a brokered credential"
feature targets_ssh "Targets: ssh relayed as TCP, brokered only"
feature targets_rdp "Targets: rdp relayed as TCP, brokered"
feature targets_kubernetes "Targets: kubernetes (stand-in API server)"
feature target_aliases "Target aliases"
feature access_requests "Just-in-time access requests"
feature runbooks "Runbooks"
feature host_catalog_oci "OCI host catalogs (no sync)"
feature host_catalog_alicloud "Alibaba Cloud host catalogs (no sync)"
feature host_catalog_awsrds "AWS RDS host catalogs (no sync)"
feature connect_clickhouse "Connect to ClickHouse (stand-in client)"
feature connect_mssql "Connect to SQL Server (stand-in client)"
feature notifications "Notifications: configuration checks (no delivery)"
feature event_sinks "SIEM event sinks: http, hec, otlp, syslog"
# Last: it replaces the server. Stopped here, by the shell that started it.
stop_server
feature policy_engine "External policy engine: fails closed"
opa_feature="External policy engine: the documented policies on a real OPA"
if [ -n "${OPA_BIN:-}" ] && [ -n "${PDP_ADDR:-}" ]; then
  stop_server
  feature policy_engine_opa "$opa_feature"
else
  skipped "$opa_feature" "OPA_BIN and PDP_ADDR are not set"
fi

echo
echo "=== Results"
printf '%s' "$results"
finished=1
exit "$failed"
