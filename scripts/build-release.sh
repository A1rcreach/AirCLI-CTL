#!/usr/bin/env bash
# Builds the release artifact: one static binary with the version baked in,
# plus its sha256. Usage: scripts/build-release.sh VERSION [OUTDIR]
# Install / upgrade on a host:   sudo ./airctl-VERSION-linux-amd64 admin install
# Roll back to the previous one: sudo airctl admin rollback
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:?usage: build-release.sh VERSION [OUTDIR]}
OUT=${2:-release-artifacts}
case "$VERSION" in *[!A-Za-z0-9.+-]*|""|[.-]*) echo "bad version $VERSION" >&2; exit 2;; esac
mkdir -p "$OUT"
BIN="$OUT/airctl-$VERSION-linux-amd64"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=true \
  -ldflags "-s -w -X main.version=$VERSION" -o "$BIN" ./cmd/airctl
(cd "$OUT" && sha256sum "$(basename "$BIN")" > "$(basename "$BIN").sha256")
if ldd "$BIN" >/dev/null 2>&1; then echo "error: $BIN is not static" >&2; exit 1; fi
cat "$BIN.sha256"
