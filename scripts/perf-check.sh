#!/usr/bin/env bash
# Nightly performance regression capture & benchstat comparison helper.
#
# Policy (see docs/perf/baseline.json):
#   - Compare two consecutive nightly runs against the recorded baseline using
#     golang.org/x/perf/cmd/benchstat.
#   - Flag regression when two consecutive runs exceed:
#       * time (sec/op):   +15%
#       * allocs/op:       +10%
#
# Usage:
#   ./scripts/perf-check.sh [out_file] [baseline_txt]
set -euo pipefail

OUT="${1:-/tmp/airctl-bench-current.txt}"
BASE="${2:-}"
COUNT="${BENCH_COUNT:-5}"

echo "[perf-check] running 7-category benchmark suite (count=${COUNT}) -> ${OUT}"
{
  go test -run='^$' -bench='^(BenchmarkACBK|BenchmarkBIP39|BenchmarkLargeManifest)' -benchtime=500ms -count="${COUNT}" ./internal/control/adapter/backupfmt
  go test -run='^$' -bench='^BenchmarkArgon2idWrapPassphrase$' -benchtime=3x -count="${COUNT}" ./internal/control/adapter/backupfmt
  go test -run='^$' -bench=. -benchtime=500ms -count="${COUNT}"     ./internal/control/app/telemetry     ./internal/control/adapter/sqlite     ./internal/control/app/authz     ./internal/control/app/notify
} | tee "${OUT}"

if [[ -n "${BASE}" && -f "${BASE}" ]]; then
  if command -v benchstat >/dev/null 2>&1; then
    echo "[perf-check] benchstat comparison (${BASE} vs ${OUT}):"
    benchstat "${BASE}" "${OUT}"
  else
    echo "[perf-check] benchstat not installed; install with: go install golang.org/x/perf/cmd/benchstat@latest"
  fi
fi
