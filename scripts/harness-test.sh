#!/usr/bin/env bash
# Builds the harness-tagged tests and runs them inside test/harness (real
# systemd in private namespaces). Needs passwordless sudo. KEEP=1 leaves
# the harness running afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=$PWD/.harness-bin
mkdir -p "$BIN"
H=test/harness/harness.sh
pkgs=$(grep -rl --include='*_test.go' '^//go:build harness' internal test 2>/dev/null | xargs -r -n1 dirname | sort -u | sed 's|^|./|')
# Release binaries the acceptance suite installs: base, upgrade, crashtest.
CGO_ENABLED=0 go build -ldflags "-X main.version=1.0.0" -o "$BIN/airctl" ./cmd/airctl
CGO_ENABLED=0 go build -ldflags "-X main.version=1.1.0" -o "$BIN/airctl-next" ./cmd/airctl
CGO_ENABLED=0 go build -tags crashtest -ldflags "-X main.version=1.0.0-crash" -o "$BIN/airctl-crash" ./cmd/airctl
# The gateway program the acceptance config names (gateway.program), and
# the one an upgrade replaces it with.
CGO_ENABLED=0 go build -ldflags "-X main.version=1.0.0" -o "$BIN/airctl-fakecaddy" ./internal/testkit/fakecaddy/cmd/airctl-fakecaddy
CGO_ENABLED=0 go build -ldflags "-X main.version=1.1.0" -o "$BIN/airctl-fakecaddy-next" ./internal/testkit/fakecaddy/cmd/airctl-fakecaddy
# The Docker engine stand-in docker.service runs (runtimes.docker.socket).
CGO_ENABLED=0 go build -o "$BIN/airctl-fakedocker" ./internal/testkit/fakedocker/cmd/airctl-fakedocker
# The Kubernetes API stand-in airctl-fakekube.service runs (runtimes.kube.kubeconfig).
CGO_ENABLED=0 go build -o "$BIN/airctl-fakekube" ./internal/testkit/fakekube/cmd/airctl-fakekube
trap '[ "${KEEP:-}" = 1 ] || $H down' EXIT
$H down >/dev/null 2>&1 || true
$H up >/dev/null
rc=0
for p in $pkgs; do
  n=$(basename "$p")
  go test -c -race -tags harness -o "$BIN/$n.test" "$p"
  echo "== $p"
  if ! $H exec "$BIN/$n.test" -test.count=1 -test.v -test.run "${RUN:-.}" "$@"; then rc=1; fi
done
exit $rc
