#!/usr/bin/env bash
# Static checks and unit tests (no root needed).
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted=$(gofmt -l cmd internal test tools 2>/dev/null || true)
if [ -n "$unformatted" ]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi

SC="${STATICCHECK:-$HOME/go/bin/staticcheck}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pids=()
names=()
run_bg() {
  local name="$1"
  shift
  names+=("$name")
  "$@" >"$tmp/$name.out" 2>&1 &
  pids+=($!)
}

run_bg "vet-default"       go vet ./...
run_bg "vet-crashtest"     go vet -tags crashtest ./...
run_bg "vet-harness"       go vet -tags harness ./...
run_bg "redactgen"         go run ./tools/redactgen -check
run_bg "sc-default"        "$SC" ./...
run_bg "sc-harness"        "$SC" -tags harness ./...
run_bg "sc-crashtest"      "$SC" -tags crashtest ./...

failed=0
for i in "${!pids[@]}"; do
  if ! wait "${pids[$i]}"; then
    echo "=== FAILED: ${names[$i]} ==="
    cat "$tmp/${names[$i]}.out"
    failed=1
  fi
done
if [ "$failed" -ne 0 ]; then
  exit 1
fi

# Longest-job-first package scheduling: start test/e2e and other heavy packages
# at t=0 so they overlap with the rest of the repository instead of tail-stalling.
mod=$(go list -m)
heavy=(
  "$mod/test/e2e"
  "$mod/cmd/airctl"
  "$mod/internal/control/app/backup"
  "$mod/internal/control/adapter/sqlite"
  "$mod/internal/archtest"
)
mapfile -t rest < <(go list ./... | grep -v -F -x -f <(printf '%s\n' "${heavy[@]}"))
go test -race -count=1 "${heavy[@]}" "${rest[@]}"
