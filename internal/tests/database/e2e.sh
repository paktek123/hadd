#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Connects the real psql, mysql and redis-cli clients to real servers
# through sessions of postgres, mysql and redis targets, as docs/database-targets.md
# shows. The worker signs in with an injected password the client never has.
#
# The database servers run in Docker containers with a throwaway CA. The hadd
# controller, its own PostgreSQL (initdb) and a controller-led worker run on the
# host. Nothing but the container images is fetched and no secret is used.
#
# Needs: HADD_BIN (a built hadd), PostgreSQL (initdb, pg_ctl, createdb, psql),
# mysql, docker, jq and openssl.
# Optional: PG_BIN, PORT_BASE, POSTGRES_IMAGE, MYSQL_IMAGE.
# E2E_LOCAL_POSTGRES=1 is for working on this script without Docker: the target
# PostgreSQL is then a second initdb cluster, and MySQL is not tested.

set -euo pipefail

: "${HADD_BIN:?path to the hadd binary}"
PG_BIN=${PG_BIN:-$(pg_config --bindir)}
POSTGRES_IMAGE=${POSTGRES_IMAGE:-postgres:17}
MYSQL_IMAGE=${MYSQL_IMAGE:-mysql:8.4}
local_pg=${E2E_LOCAL_POSTGRES:-}
base=${PORT_BASE:-55800}
pg_port=$base api_port=$((base + 1)) cluster_port=$((base + 2)) proxy_port=$((base + 3))
ops_port=$((base + 4)) target_pg_port=$((base + 5)) target_mysql_port=$((base + 6))
worker_ops_port=$((base + 7)) target_redis_port=$((base + 9))
REDIS_IMAGE=${REDIS_IMAGE:-redis:7.4}

# Nothing of the caller's hadd, Boundary or database client setup is read.
for name in $(compgen -e); do
  case $name in
    HADD_BIN | PG_BIN) ;;
    HADD_* | BOUNDARY_* | PG[A-Z]* | MYSQL_[A-Z]* | *_proxy | *_PROXY)
      [ "$name" = MYSQL_IMAGE ] || unset "$name"
      ;;
  esac
done

# PostgreSQL does not start on macOS without a locale.
export LC_ALL=${LC_ALL:-C}

work=$(mktemp -d)
chmod 755 "$work"
server_pid="" worker_pid="" finished="" containers=()
cleanup() {
  status=$?
  for pid in "$worker_pid" "$server_pid"; do
    [ -n "$pid" ] || continue
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    for log in server worker; do
      [ -f "$work/$log.log" ] || continue
      echo "--- last lines of hadd $log"
      tail -30 "$work/$log.log" | cut -c1-600
    done
    for name in ${containers[@]+"${containers[@]}"}; do
      echo "--- last lines of $name"
      docker logs --tail 30 "$name" 2>&1 | cut -c1-400 || true
    done
  fi
  for name in ${containers[@]+"${containers[@]}"}; do
    docker rm -f -v "$name" >/dev/null 2>&1 || true
  done
  "$PG_BIN/pg_ctl" -D "$work/pg" -m immediate stop >/dev/null 2>&1 || true
  if [ -n "$local_pg" ]; then
    "$PG_BIN/pg_ctl" -D "$work/target-pg" -m immediate stop >/dev/null 2>&1 || true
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
new_secret() { openssl rand -hex 24; }
hadd() { "$HADD_BIN" "$@"; }
id_of() { # prints the id of a created item, or the answer that had none
  local out
  out=$(cat)
  jq -re .item.id <<<"$out" 2>/dev/null || { echo "no id in: $out" >&2; return 1; }
}

caller_home=$HOME
export HOME="$work/home"
mkdir -p "$HOME"
export HADD_SKIP_CACHE_DAEMON=1
export HADD_KEYRING_TYPE=none
export HADD_ADDR="http://127.0.0.1:$api_port"

# --- a CA and one server certificate for db.test, for both database servers

certs="$work/certs"
mkdir "$certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=hadd-db-e2e-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
  -keyout "$certs/ca.key" -out "$certs/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=db.test \
  -keyout "$certs/server.key" -out "$certs/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:db.test\nextendedKeyUsage=serverAuth\n' > "$certs/ext"
openssl x509 -req -in "$certs/server.csr" -CA "$certs/ca.pem" -CAkey "$certs/ca.key" \
  -CAcreateserial -days 2 -extfile "$certs/ext" -out "$certs/server.pem" 2>/dev/null
rm "$certs/ca.key"
# The server processes in the containers run as other users. The key is made
# for this run and deleted with it.
chmod 755 "$certs"
chmod 644 "$certs"/*

# --- the database servers the sessions reach

db_password=$(new_secret)
if [ -n "$local_pg" ]; then
  printf '%s' "$db_password" > "$work/pwfile"
  "$PG_BIN/initdb" -D "$work/target-pg" -U app --pwfile="$work/pwfile" \
    --auth=scram-sha-256 -E UTF8 --locale=C >/dev/null
  cp "$certs/server.pem" "$certs/server.key" "$work/target-pg/"
  chmod 600 "$work/target-pg/server.key"
  "$PG_BIN/pg_ctl" -D "$work/target-pg" -l "$work/target-pg.log" -w -o "-p $target_pg_port \
    -c listen_addresses=127.0.0.1 -c unix_socket_directories= -c password_encryption=scram-sha-256 \
    -c ssl=on -c ssl_cert_file=server.pem -c ssl_key_file=server.key" start >/dev/null
  PGPASSWORD=$db_password "$PG_BIN/createdb" -h 127.0.0.1 -p "$target_pg_port" -U app app
else
  command -v mysql >/dev/null || fail "no mysql client"
  # Runs once, before the server's real start: turns TLS on with the key owned
  # by the server's user, as PostgreSQL requires.
  cat > "$work/tls.sh" <<'INIT'
cp /certs/server.pem /certs/server.key "$PGDATA/"
chmod 600 "$PGDATA/server.key"
printf "ssl = on\nssl_cert_file = 'server.pem'\nssl_key_file = 'server.key'\n" >> "$PGDATA/postgresql.conf"
INIT
  chmod 644 "$work/tls.sh"
  containers+=("hadd-e2e-postgres-$$")
  POSTGRES_PASSWORD=$db_password docker run -d --name "hadd-e2e-postgres-$$" \
    -p "127.0.0.1:$target_pg_port:5432" -e POSTGRES_PASSWORD -e POSTGRES_USER=app -e POSTGRES_DB=app \
    -v "$certs:/certs:ro" -v "$work/tls.sh:/docker-entrypoint-initdb.d/tls.sh:ro" \
    "$POSTGRES_IMAGE" >/dev/null
  containers+=("hadd-e2e-mysql-$$")
  MYSQL_PASSWORD=$db_password MYSQL_ROOT_PASSWORD=$(new_secret) docker run -d --name "hadd-e2e-mysql-$$" \
    -p "127.0.0.1:$target_mysql_port:3306" -e MYSQL_ROOT_PASSWORD -e MYSQL_PASSWORD \
    -e MYSQL_USER=app -e MYSQL_DATABASE=app -v "$certs:/certs:ro" \
    "$MYSQL_IMAGE" --ssl-ca=/certs/ca.pem --ssl-cert=/certs/server.pem --ssl-key=/certs/server.key \
    --require-secure-transport=ON >/dev/null
fi

# Waits for a server to answer a signed-in query over TLS.
wait_for() { # name, command...
  local name=$1
  shift
  for _ in $(seq 1 120); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  "$@" || true
  fail "$name did not start"
}
wait_for PostgreSQL env PGPASSWORD="$db_password" "$PG_BIN/psql" \
  "host=db.test hostaddr=127.0.0.1 port=$target_pg_port user=app dbname=app sslmode=verify-full sslrootcert=$certs/ca.pem" \
  -Atc "select 1"
if [ -z "$local_pg" ]; then
  # Over TCP: the server of the image's setup phase does not listen on it.
  wait_for MySQL docker exec -e MYSQL_PWD="$db_password" "hadd-e2e-mysql-$$" \
    mysql -h 127.0.0.1 --protocol=TCP --ssl-mode=REQUIRED -u app -D app -e "select 1"
fi

# --- hadd: its database, a controller and a controller-led worker

"$PG_BIN/initdb" -D "$work/pg" -U hadd --auth=trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$work/pg" -l "$work/pg.log" -w \
  -o "-p $pg_port -c listen_addresses=127.0.0.1 -c unix_socket_directories=" start >/dev/null
"$PG_BIN/createdb" -h 127.0.0.1 -p "$pg_port" -U hadd hadd

kms_block() { # purpose
  printf 'kms "aead" {\n  purpose = "%s"\n  aead_type = "aes-gcm"\n  key = "%s"\n  key_id = "e2e_%s"\n}\n' \
    "$1" "$(openssl rand -base64 32)" "$1"
}
{
  cat <<EOF
disable_mlock = true
controller {
  name = "e2e-controller"
  database {
    url = "postgres://hadd@127.0.0.1:$pg_port/hadd?sslmode=disable"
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
  cat <<EOF
guardrail_rules {
  required_for = "all-targets"
  rule "no-drop-table" {
    match   = "regexp"
    pattern = "(?i)drop[[:space:]]+table"
    action  = "deny"
    message = "Dropping tables is not allowed."
    applies_to { all_targets = true }
  }
  rule "review-delete" {
    match   = "regexp"
    pattern = "(?i)delete[[:space:]]+from"
    action  = "require_review"
    applies_to { all_targets = true }
  }
}
EOF
  kms_block root
  kms_block worker-auth
  kms_block recovery
} > "$work/server.hcl"

hadd database init -config="$work/server.hcl" -format=json > "$work/init.json" 2>"$work/init.err" ||
  { cat "$work/init.err"; fail "hadd database init"; }
auth_method=$(jq -re '.auth_method.auth_method_id' "$work/init.json")
admin_login=$(jq -re '.auth_method.login_name' "$work/init.json")
ADMIN_PASSWORD=$(jq -re '.auth_method.password' "$work/init.json")
export ADMIN_PASSWORD
rm "$work/init.json"

"$HADD_BIN" server -config="$work/server.hcl" > "$work/server.log" 2>&1 &
server_pid=$!
login() {
  "$HADD_BIN" authenticate password -auth-method-id="$auth_method" -login-name="$admin_login" \
    -password=env://ADMIN_PASSWORD -format=json 2>/dev/null | jq -re .item.attributes.token
}
token=""
for _ in $(seq 1 90); do
  kill -0 "$server_pid" 2>/dev/null || fail "hadd server stopped"
  if token=$(login); then break; fi
  sleep 1
done
[ -n "$token" ] || fail "could not authenticate"
export HADD_TOKEN=$token

# A worker registered with a KMS cannot read an injected credential.
activation=$(hadd workers create controller-led -format=json |
  jq -re .item.controller_generated_activation_token)
mkdir "$work/audit"
cat > "$work/worker.hcl" <<EOF
disable_mlock = true
worker {
  auth_storage_path = "$work/worker-auth"
  controller_generated_activation_token = "$activation"
  public_addr = "127.0.0.1:$proxy_port"
  initial_upstreams = ["127.0.0.1:$cluster_port"]
}
listener "tcp" {
  purpose = "proxy"
  address = "127.0.0.1:$proxy_port"
  tls_disable = true
}
listener "tcp" {
  purpose = "ops"
  address = "127.0.0.1:$worker_ops_port"
  tls_disable = true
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
    name = "audit"
    event_types = ["audit"]
    format = "cloudevents-json"
    type = "file"
    file {
      path = "$work/audit"
      file_name = "audit.log"
    }
  }
}
EOF
"$HADD_BIN" server -config="$work/worker.hcl" > "$work/worker.log" 2>&1 &
worker_pid=$!
for i in $(seq 1 90); do
  kill -0 "$worker_pid" 2>/dev/null || fail "hadd worker stopped"
  if hadd workers list -format=json |
    jq -e 'any(.items[]?; .last_status_time != null)' >/dev/null; then break; fi
  [ "$i" -lt 90 ] || fail "no worker reported to the controller"
  sleep 1
done

# --- targets, as docs/database-targets.md creates them

org=$(hadd scopes create -scope-id=global -name=e2e-org -format=json | id_of)
project=$(hadd scopes create -scope-id="$org" -name=e2e-project -format=json | id_of)
store=$(hadd credential-stores create static -scope-id="$project" -format=json | id_of)
credential() { # name, password
  DB_PASSWORD=$2 hadd credentials create username-password -credential-store-id="$store" \
    -name="$1" -username=app -password=env://DB_PASSWORD -format=json | id_of
}
right=$(credential right "$db_password")
wrong_password=$(new_secret)
wrong=$(credential wrong "$wrong_password")

target() { # type, name, port, server name, credential
  local id
  id=$(hadd targets create "$1" -scope-id="$project" -name="$2" -address=127.0.0.1 \
    -default-port="$3" -upstream-ca-certificate="file://$certs/ca.pem" \
    -upstream-tls-server-name="$4" -format=json | id_of)
  hadd targets add-credential-sources -id="$id" \
    -injected-application-credential-source="$5" >/dev/null
  echo "$id"
}

# Stored guardrail rules need a grant that names their type.
user=$("$HADD_BIN" users list -scope-id=global -format=json |
  jq -re --arg login "$admin_login" '.items[] | select(.login_name == $login) | .id')
role=$(hadd roles create -scope-id="$project" -name=guardrail-editors -format=json | id_of)
hadd roles add-principals -id="$role" -principal="$user" >/dev/null
hadd roles add-grants -id="$role" -grant='type=guardrail-rule;actions=create' >/dev/null

# A second user decides the reviews: nobody may decide their own.
APPROVER_PASSWORD=$(new_secret)
export APPROVER_PASSWORD
account=$(hadd accounts create password -auth-method-id="$auth_method" -login-name=approver \
  -password=env://APPROVER_PASSWORD -format=json | id_of)
approver=$(hadd users create -scope-id=global -name=approver -format=json | id_of)
hadd users add-accounts -id="$approver" -account="$account" >/dev/null
reviewers=$(hadd roles create -scope-id="$project" -name=reviewers -format=json | id_of)
hadd roles add-principals -id="$reviewers" -principal="$approver" >/dev/null
hadd roles add-grants -id="$reviewers" -grant='type=guardrail-review;actions=list' \
  -grant='ids=*;type=guardrail-review;actions=read,approve,deny' >/dev/null
approver_token=$("$HADD_BIN" authenticate password -auth-method-id="$auth_method" -login-name=approver \
  -password=env://APPROVER_PASSWORD -format=json 2>/dev/null | jq -re .item.attributes.token)

# The clients run with no password, no password file and an empty HOME.
psql_in_session() { # target id, statement
  hadd connect -target-id="$1" -exec="$PG_BIN/psql" -- -w -X -At -v ON_ERROR_STOP=1 \
    "host={{boundary.ip}} port={{boundary.port}} sslmode=disable dbname=app user=nobody" -c "$2" 2>&1
}
mysql_in_session() { # target id, statement
  hadd connect -target-id="$1" -exec=mysql -- --no-defaults --protocol=TCP -h '{{boundary.ip}}' \
    -P '{{boundary.port}}' --ssl-mode=DISABLED -u nobody -D app -N -B -e "$2" 2>&1
}

check() { # type, client function, port, query naming the signed-in user, expected answer
  local type=$1 client=$2 port=$3 query=$4 want=$5 id out bad
  id=$(target "$type" "$type-db" "$port" db.test "$right")

  # The server sees the injected user over TLS, not the name the client sent.
  out=$($client "$id" "$query") || fail "$type: the session query failed: $out"
  grep -qxF -- "$want" <<<"$out" || fail "$type: expected '$want', got: $out"
  echo "PASS  $type: signed in with the injected credential over TLS"

  # Data goes both ways, and the statement text stays out of the audit log.
  out=$($client "$id" "create table canary_table (v text); insert into canary_table values ('canary-row-value'); select v from canary_table") ||
    fail "$type: the statements failed: $out"
  grep -qxF canary-row-value <<<"$out" || fail "$type: no row came back: $out"
  grep -q '"statement_verb"' "$work/audit/audit.log" || fail "$type: no statement was audited"
  grep -q "\"$type\"" "$work/audit/audit.log" || fail "$type: no audit event names the protocol"
  if grep -q canary "$work/audit/audit.log"; then fail "$type: statement text is in the audit log"; fi
  echo "PASS  $type: statements run and are audited without their text"

  # A guardrail rule stops the statement before the server.
  if out=$($client "$id" "DROP TABLE canary_table"); then fail "$type: a blocked statement ran: $out"; fi
  grep -qF "Dropping tables is not allowed." <<<"$out" || fail "$type: the client was not told why: $out"
  out=$($client "$id" "select v from canary_table") || fail "$type: the table is gone: $out"
  grep -qxF canary-row-value <<<"$out" || fail "$type: the table lost its row: $out"
  grep -q 'no-drop-table' "$work/audit/audit.log" || fail "$type: the block was not audited"
  if grep -q canary "$work/audit/audit.log" "$work/worker.log"; then fail "$type: statement text is in a log"; fi
  echo "PASS  $type: a guardrail rule blocks a statement"

  # And so does one stored through the API, without a restart.
  rule=$(hadd guardrail-rules create -scope-id="$project" -target-id="$id" -action=deny \
    -match-kind=regexp -pattern='(?i)truncate' -message="Truncating is not allowed." -enabled=true -format=json | id_of)
  if out=$($client "$id" "TRUNCATE TABLE canary_table"); then fail "$type: a statement a stored rule names ran: $out"; fi
  grep -qF "Truncating is not allowed." <<<"$out" || fail "$type: the client was not told why: $out"
  out=$($client "$id" "select v from canary_table") || fail "$type: the query failed: $out"
  grep -qxF canary-row-value <<<"$out" || fail "$type: the table lost its row: $out"
  grep -q "$rule" "$work/audit/audit.log" || fail "$type: the block of the stored rule was not audited"
  echo "PASS  $type: a stored guardrail rule blocks a statement"

  # A statement that needs a review is held until another user approves it.
  local review
  if out=$($client "$id" "delete from canary_table"); then fail "$type: a statement that needs a review ran: $out"; fi
  grep -qF "needs a review" <<<"$out" || fail "$type: the client was not told about the review: $out"
  out=$($client "$id" "select v from canary_table") || fail "$type: the query failed: $out"
  grep -qxF canary-row-value <<<"$out" || fail "$type: a held statement ran: $out"
  review=$(HADD_TOKEN=$approver_token hadd guardrail-reviews list -scope-id="$project" -format=json |
    jq -re --arg target "$id" '[.items[] | select(.target_id == $target)][0].id') ||
    fail "$type: no review is waiting"
  HADD_TOKEN=$approver_token hadd guardrail-reviews approve -id="$review" >/dev/null ||
    fail "$type: the review could not be approved"
  out=$($client "$id" "delete from canary_table") || fail "$type: an approved statement was refused: $out"
  out=$($client "$id" "select count(*) from canary_table") || fail "$type: the query failed: $out"
  grep -qxF 0 <<<"$out" || fail "$type: the approved statement did not run: $out"
  if out=$($client "$id" "delete from canary_table"); then fail "$type: an approval was used twice: $out"; fi
  grep -qF "needs a review" <<<"$out" || fail "$type: the second use failed for another reason: $out"
  echo "PASS  $type: a statement that needs a review runs once after another user approves it"

  bad=$(target "$type" "$type-wrong-password" "$port" db.test "$wrong")
  if out=$($client "$bad" "select 'reached'"); then fail "$type: a wrong password was accepted: $out"; fi
  if grep -qx reached <<<"$out"; then fail "$type: the statement ran with a wrong password"; fi
  echo "PASS  $type: a wrong injected password is refused"

  bad=$(target "$type" "$type-wrong-name" "$port" other.test "$right")
  if out=$($client "$bad" "select 'reached'"); then fail "$type: a wrong server name was accepted: $out"; fi
  if grep -qx reached <<<"$out"; then fail "$type: the statement ran without a verified server"; fi
  echo "PASS  $type: a server certificate for another name is refused"
}

check postgres psql_in_session "$target_pg_port" \
  "select current_user || ':' || ssl::text from pg_stat_ssl where pid = pg_backend_pid()" app:true
if [ -z "$local_pg" ]; then
  check mysql mysql_in_session "$target_mysql_port" \
    "select concat(substring_index(current_user(), '@', 1), ':', if(variable_value = '', 'false', 'true')) from performance_schema.session_status where variable_name = 'Ssl_cipher'" app:true
else
  echo "SKIP  mysql (E2E_LOCAL_POSTGRES)"
fi

for password in "$db_password" "$wrong_password"; do
  if grep -qF -- "$password" "$work/audit/audit.log" "$work/server.log" "$work/worker.log"; then
    fail "a database password is in a log"
  fi
done
# Redis: the session is driven by redis-cli of the server's image, which the
# runner does not have. It is told no password and sends no AUTH.
if [ -z "$local_pg" ]; then
  redis_password=$(new_secret)
  printf 'user default off\nuser app on >%s ~* &* +@all\n' "$redis_password" > "$certs/users.acl"
  chmod 644 "$certs/users.acl"
  containers+=("hadd-e2e-redis-target-$$")
  docker run -d --name "hadd-e2e-redis-target-$$" -p "127.0.0.1:$target_redis_port:6379" -v "$certs:/certs:ro" \
    "$REDIS_IMAGE" redis-server --port 0 --tls-port 6379 --tls-auth-clients no --aclfile /certs/users.acl \
    --tls-cert-file /certs/server.pem --tls-key-file /certs/server.key --tls-ca-cert-file /certs/ca.pem >/dev/null
  wait_for Redis docker exec -e REDISCLI_AUTH="$redis_password" "hadd-e2e-redis-target-$$" \
    redis-cli -e --tls --cacert /certs/ca.pem --user app ping

  mkdir "$work/bin"
  printf '#!/bin/sh\nexec docker run --rm --network host %s redis-cli "$@"\n' "$REDIS_IMAGE" > "$work/bin/redis-cli"
  chmod 755 "$work/bin/redis-cli"
  redis_credential=$(credential redis "$redis_password")
  redis_target=$(target redis redis-db "$target_redis_port" db.test "$redis_credential")
  redis_in_session() { PATH="$work/bin:$PATH" hadd connect redis -target-id="$redis_target" -- "$@" 2>&1; }

  # The redis relay applies no rule, so the guardrail rule above, which is for
  # all targets, must close the target rather than be skipped.
  out=$(redis_in_session ACL WHOAMI) || true
  if grep -qxF app <<<"$out"; then fail "redis: a session with a guardrail rule reached the server: $out"; fi
  echo "PASS  redis: a target that a guardrail rule applies to is refused"

  # The other checks need a controller without the rule.
  sed '/^guardrail_rules {/,/^}/d' "$work/server.hcl" > "$work/server-without-rules.hcl"
  kill "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  "$HADD_BIN" server -config="$work/server-without-rules.hcl" >> "$work/server.log" 2>&1 &
  server_pid=$!
  for i in $(seq 1 90); do
    kill -0 "$server_pid" 2>/dev/null || fail "hadd server stopped"
    out=$(redis_in_session ACL WHOAMI) && grep -qxF app <<<"$out" && break
    [ "$i" -lt 90 ] || fail "redis: the session command failed: $out"
    sleep 1
  done
  grep -qxF app <<<"$out" || fail "redis: expected the injected user, got: $out"
  echo "PASS  redis: signed in with the injected credential over TLS"
  out=$(redis_in_session SET canary-key canary-row-value) || fail "redis: SET failed: $out"
  out=$(redis_in_session GET canary-key) || fail "redis: GET failed: $out"
  grep -qxF canary-row-value <<<"$out" || fail "redis: no value came back: $out"
  grep -q '"redis"' "$work/audit/audit.log" || fail "redis: no audit event names the protocol"
  if grep -q canary "$work/audit/audit.log"; then fail "redis: a key or value is in the audit log"; fi
  echo "PASS  redis: commands run and are audited without their arguments"
  out=$(redis_in_session CONFIG GET requirepass) || true
  grep -q "hadd does not allow this command" <<<"$out" || fail "redis: CONFIG was not refused: $out"
  echo "PASS  redis: an administrative command is refused"
  if grep -qF -- "$redis_password" "$work/audit/audit.log" "$work/server.log" "$work/worker.log"; then
    fail "the Redis password is in a log"
  fi
fi

echo "PASS  no database password is in the audit log or the hadd output"
if [ -z "$local_pg" ]; then
  # With the caller's HOME, so that go uses its own module cache.
  HOME=$caller_home "$(dirname "$0")/redis_e2e.sh"
fi
finished=1
