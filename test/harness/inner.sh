#!/usr/bin/env bash
# Runs as PID 1 of the new namespaces (see harness.sh), prepares an
# isolated filesystem view and execs systemd.
set -euo pipefail
mount --make-rprivate /
mount -t proc proc /proc
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t tmpfs -o mode=755 tmpfs /run
mkdir -p /run/lock
mount -t tmpfs -o mode=1777 tmpfs /tmp
mount -t tmpfs -o mode=1777 tmpfs /var/tmp
for d in /var/lib/systemd /var/log/journal /home /srv /var/lib/airctl /root; do
  mkdir -p "$d" 2>/dev/null || true
  mount -t tmpfs -o mode=755 tmpfs "$d"
done
chmod 700 /root
# /etc and /usr/local: writable overlays whose upper layers live in tmpfs.
mkdir -p /run/ov
mount -t tmpfs tmpfs /run/ov
for d in etc usr/local var/lib/dpkg var/cache/apt; do
  n=${d//\//_}
  mkdir -p /run/ov/$n/up /run/ov/$n/work
  mount -t overlay overlay -o lowerdir=/$d,upperdir=/run/ov/$n/up,workdir=/run/ov/$n/work /$d
done
hostname airctl-test
ip link set lo up || true
# Units that make no sense in the harness.
for u in getty@.service console-getty.service serial-getty@.service systemd-networkd.service \
         systemd-resolved.service systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer \
         ssh.service ssh.socket cron.service e2scrub_reap.service systemd-logind.service; do
  ln -sf /dev/null /etc/systemd/system/$u
done
# Sockets are created inside the namespace; mark the container.
export container=airctl-test
exec /lib/systemd/systemd --system --unit=multi-user.target
