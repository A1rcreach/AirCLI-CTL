#!/usr/bin/env bash
# Fast local checks: gofmt + L1 architecture guards + L2 unit tests (excludes ./test/e2e).
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted=$(gofmt -l cmd internal test tools 2>/dev/null || true)
if [ -n "$unformatted" ]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi

pkgs=$(go list ./... | grep -v '/test/e2e$')
# shellcheck disable=SC2086
go test -race -count=1 $pkgs
