#!/bin/sh
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Sets the Helm chart's version and appVersion to version/VERSION. Run it in a
# release pull request. See docs/release-process.md.

set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
chart="$root/deploy/helm/hadd/Chart.yaml"
version="$(tr -d '[:space:]' <"$root/version/VERSION")"

printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || {
  echo "version/VERSION must be MAJOR.MINOR.PATCH, got: '$version'" >&2
  exit 1
}

for field in version appVersion; do
  [ "$(grep -c "^$field:" "$chart")" = 1 ] || {
    echo "$chart must have one $field line" >&2
    exit 1
  }
done

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
sed -e "s/^version:.*/version: $version/" -e "s/^appVersion:.*/appVersion: \"$version\"/" "$chart" >"$tmp"
cat "$tmp" >"$chart"

echo "deploy/helm/hadd/Chart.yaml is at $version"
