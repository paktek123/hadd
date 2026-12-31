#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Runs the worker's Redis relay against a real Redis server over TLS, with a
# throwaway CA and password. Everything is local to the runner.
#
# Needs: docker, openssl and go. Optional: PORT_BASE, REDIS_IMAGE.

set -euo pipefail

REDIS_IMAGE=${REDIS_IMAGE:-redis:7.4}
port=$((${PORT_BASE:-55800} + 8))
name="hadd-e2e-redis-$$"
work=$(mktemp -d)
cleanup() {
  status=$?
  [ "$status" -eq 0 ] || docker logs --tail 30 "$name" 2>&1 | cut -c1-400 || true
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=hadd-redis-e2e-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=db.test \
  -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:db.test\nextendedKeyUsage=serverAuth\n' > "$work/ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 2 -extfile "$work/ext" -out "$work/server.pem" 2>/dev/null
rm "$work/ca.key"

password=$(openssl rand -hex 24)
printf 'user default off\nuser app on >%s ~* &* +@all\n' "$password" > "$work/users.acl"
# The server in the container runs as another user.
chmod 755 "$work"
chmod 644 "$work"/*

docker run -d --name "$name" -p "127.0.0.1:$port:6379" -v "$work:/certs:ro" "$REDIS_IMAGE" \
  redis-server --port 0 --tls-port 6379 --tls-auth-clients no --aclfile /certs/users.acl \
  --tls-cert-file /certs/server.pem --tls-key-file /certs/server.key --tls-ca-cert-file /certs/ca.pem >/dev/null

ping() {
  docker exec -e REDISCLI_AUTH="$password" "$name" \
    redis-cli --tls --cacert /certs/ca.pem --user app ping 2>/dev/null | grep -qx PONG
}
for i in $(seq 1 60); do
  if ping; then break; fi
  [ "$i" -lt 60 ] || { echo "FAIL: Redis did not start" >&2; exit 1; }
  sleep 1
done

out=$(HADD_TEST_REDIS_ADDR="127.0.0.1:$port" HADD_TEST_REDIS_CA="$work/ca.pem" \
  HADD_TEST_REDIS_USER=app HADD_TEST_REDIS_PASSWORD="$password" \
  go test -count=1 -v -run '^TestRealServer$' ./internal/daemon/worker/proxy/redis/relay) ||
  { echo "$out"; echo "FAIL: the Redis relay against a real server" >&2; exit 1; }
grep -q -- '--- PASS: TestRealServer' <<<"$out" || { echo "$out"; echo "FAIL: the test did not run" >&2; exit 1; }
echo "PASS  redis: the relay signs in over TLS and relays commands"
