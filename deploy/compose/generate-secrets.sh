#!/bin/sh
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Creates the secrets compose.yaml needs, in ./secrets, with new random values.
# It never replaces an existing secrets directory: losing the root key makes the
# database unreadable.

set -eu

dir="$(cd "$(dirname "$0")" && pwd)/secrets"

if [ -e "$dir" ]; then
  echo "$dir already exists. Nothing was changed." >&2
  exit 1
fi

command -v openssl >/dev/null 2>&1 || {
  echo "openssl is required" >&2
  exit 1
}

tmp="$dir.tmp.$$"
trap 'rm -rf "$tmp"' EXIT
mkdir -m 700 "$tmp"

new_key() {
  openssl rand -base64 32
}

db_password="$(openssl rand -hex 32)"
root_key="$(new_key)"
worker_auth_key="$(new_key)"

printf '%s' "$db_password" >"$tmp/db-password"
printf 'postgresql://hadd:%s@postgres:5432/hadd?sslmode=disable' "$db_password" >"$tmp/db-url"

kms_block() {
  printf 'kms "aead" {\n  purpose   = "%s"\n  aead_type = "aes-gcm"\n  key       = "%s"\n  key_id    = "global_%s"\n}\n' "$1" "$2" "$1"
}

{
  kms_block root "$root_key"
  kms_block worker-auth "$worker_auth_key"
} >"$tmp/controller-kms.hcl"
kms_block worker-auth "$worker_auth_key" >"$tmp/worker-kms.hcl"

# A self-signed certificate for trying hadd on this host. Replace tls.crt and
# tls.key with your own certificate before other machines connect.
openssl req -x509 -newkey rsa:2048 -nodes \
  -days 365 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$tmp/tls.key" -out "$tmp/tls.crt" 2>/dev/null

# The containers run as other users, so the files must be readable by them. The
# directory's mode keeps other users on this host out.
chmod 644 "$tmp"/*
mv "$tmp" "$dir"
trap - EXIT

echo "Created $dir. Back up controller-kms.hcl: without its root key the database cannot be read."
