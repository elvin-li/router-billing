#!/bin/bash
# check.sh [dir]: the full CI-equivalent check for one checkout.
# Lanes run it through the slot limiter:  "$FLEET_DIR/slot" "$FLEET_DIR/check.sh"
# The merge gate runs it on the rebased branch before fast-forwarding main.
set -uo pipefail
. "/Users/elvin/Developer/路由器计费/.agents/fleet/env.sh"
cd "${1:-.}" || exit 2
name="$(basename "$PWD")"
fail() { echo "CHECK FAIL ($name): $*"; exit 1; }
start=$(date +%s)

echo "== gofmt"
out=$(git ls-files -z '*.go' | xargs -0 gofmt -l)
[ -z "$out" ] || fail "gofmt needed: $out"

echo "== go mod tidy drift"
tmp=$(mktemp -d)
cp go.mod go.sum "$tmp"/
go mod tidy >/dev/null 2>&1
if ! cmp -s go.mod "$tmp/go.mod" || ! cmp -s go.sum "$tmp/go.sum"; then
  cp "$tmp"/go.mod "$tmp"/go.sum .
  rm -rf "$tmp"
  fail "go mod tidy would change go.mod/go.sum"
fi
rm -rf "$tmp"

echo "== go vet"
go vet ./... || fail "go vet"

echo "== go build (static)"
CGO_ENABLED=0 go build -o /dev/null ./cmd/router-billing || fail "go build"

echo "== go test -race"
# -timeout=30m: the shared Mac is often overloaded; CI keeps go test's 10m default.
CGO_ENABLED=1 go test -race -count=1 -timeout=30m ./... 2>&1 | grep -v -E '^ld: warning: |^# router-billing/.*\.test$'
[ "${PIPESTATUS[0]}" -eq 0 ] || fail "go test -race"

echo "== golangci-lint"
GOLANGCI_LINT_CACHE="/tmp/fleet-golangci-cache/$name" golangci-lint run --timeout=15m ./... || fail "golangci-lint"

echo "CHECK PASS ($name) in $(( $(date +%s) - start ))s"
