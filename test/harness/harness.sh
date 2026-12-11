#!/usr/bin/env bash
# Real-systemd test harness: boots systemd as PID 1 of private PID/mount/
# net/uts/ipc/cgroup namespaces inside its own cgroup. The root filesystem
# is an overlay with a tmpfs upper layer (see inner.sh), so the host is
# never written; only the repository is visible, read-only.
#
#   harness.sh up            boot (idempotent); prints the namespace PID
#   harness.sh exec CMD...   run CMD as root inside
#   harness.sh down          kill the namespace and remove its cgroup
set -euo pipefail

HDIR=${HARNESS_DIR:-/tmp/airctl-harness}
CG=/sys/fs/cgroup/airctl-harness
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)

pid() { cat "$HDIR/pid" 2>/dev/null || true; }

alive() {
  local p; p=$(pid)
  [ -n "$p" ] && sudo -n kill -0 "$p" 2>/dev/null
}

inside() {
  local p; p=$(pid)
  sudo -n nsenter -t "$p" -a env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 "$@"
}

up() {
  if alive; then pid; return; fi
  mkdir -p "$HDIR"
  sudo -n mkdir -p "$CG"
  # The launcher moves itself into the harness cgroup, then unshares.
  sudo -n bash -c '
    echo $$ > '"$CG"'/cgroup.procs
    exec env AIRCTL_HARNESS_REPO='"$REPO"' unshare --pid --fork --mount --net --uts --ipc --cgroup --propagation private \
      bash '"$HERE"'/inner.sh' >"$HDIR/console.log" 2>&1 &
  local i p=""
  for i in $(seq 1 300); do
    p=$(sudo -n bash -c 'for q in $(find '"$CG"' -name cgroup.procs -exec cat {} +); do if [ "$(cat /proc/$q/comm 2>/dev/null)" = systemd ]; then echo $q; break; fi; done' || true)
    [ -n "$p" ] && break
    sleep 0.1
  done
  [ -n "$p" ] || { echo "harness: systemd did not start" >&2; cat "$HDIR/console.log" >&2; exit 1; }
  echo "$p" > "$HDIR/pid"
  # Wait for the system manager to finish booting.
  for i in $(seq 1 300); do
    st=$(inside /usr/bin/busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SystemState 2>/dev/null || true)
    case "$st" in *running*|*degraded*) break;; esac
    sleep 0.2
  done
  echo "$p"
}

down() {
  if [ -d "$CG" ]; then
    # cgroup.kill SIGKILLs every process in the subtree (systemd included).
    sudo -n bash -c 'echo 1 > '"$CG"'/cgroup.kill' 2>/dev/null || true
    for i in $(seq 1 100); do
      grep -q '^populated 0' "$CG/cgroup.events" 2>/dev/null && break
      sleep 0.1
    done
    # remove nested cgroups created by systemd, deepest first
    sudo -n find "$CG" -mindepth 1 -depth -type d -exec rmdir {} \; 2>/dev/null || true
    sudo -n rmdir "$CG" 2>/dev/null || { echo "harness: could not remove $CG" >&2; return 1; }
  fi
  rm -f "$HDIR/pid"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  exec) shift; inside "$@" ;;
  pid) pid ;;
  *) echo "usage: $0 up|down|exec CMD...|pid" >&2; exit 2 ;;
esac
