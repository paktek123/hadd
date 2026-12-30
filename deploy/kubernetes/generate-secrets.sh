#!/bin/sh
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Writes new hadd keys to ./secrets as two configuration files, to load into
# Kubernetes Secrets. It does not contact a cluster. It never replaces an
# existing secrets directory: losing the root key makes the database unreadable.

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

umask 077
tmp="$dir.tmp.$$"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp"

kms_block() {
  printf 'kms "aead" {\n  purpose   = "%s"\n  aead_type = "aes-gcm"\n  key       = "%s"\n  key_id    = "global_%s"\n}\n' "$1" "$2" "$1"
}

root_key="$(openssl rand -base64 32)"
worker_auth_key="$(openssl rand -base64 32)"

{
  kms_block root "$root_key"
  kms_block worker-auth "$worker_auth_key"
} >"$tmp/controller-kms.hcl"
kms_block worker-auth "$worker_auth_key" >"$tmp/worker-kms.hcl"

mv "$tmp" "$dir"
trap - EXIT

echo "Created $dir. Back up controller-kms.hcl: without its root key the database cannot be read."
