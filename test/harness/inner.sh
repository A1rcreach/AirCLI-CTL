#!/usr/bin/env bash
# Runs as PID 1 of the new namespaces (see harness.sh). The whole root
# filesystem becomes an overlay whose upper layer is a tmpfs, so nothing a
# test writes anywhere (/etc, /usr, /aircreach, /var/lib/systemd, ...)
# reaches the host. Only the repository is visible, read-only, for the test
# binaries. Then systemd is exec'd as PID 1.
set -euo pipefail
REPO=${AIRCTL_HARNESS_REPO:?}
mount --make-rprivate /
S=/mnt  # existing mount point; the tmpfs hides it only inside the namespace
mount -t tmpfs -o mode=755 tmpfs "$S"
mkdir -p "$S"/up "$S"/work "$S"/m
mount -t overlay overlay -o lowerdir=/,upperdir="$S"/up,workdir="$S"/work "$S"/m
M=$S/m
mount --rbind /dev "$M"/dev
mount --rbind /sys "$M"/sys
mkdir -p "$M$REPO"
mount --bind "$REPO" "$M$REPO"
mount -o remount,bind,ro "$M$REPO"
mkdir -p "$M"/.oldroot
cd "$M"
pivot_root . .oldroot
cd /
mount -t proc proc /proc
umount -l /.oldroot
rmdir /.oldroot
umount /sys/fs/cgroup 2>/dev/null || true
mount -t cgroup2 cgroup2 /sys/fs/cgroup
for d in /run /tmp /var/tmp; do
  mount -t tmpfs -o mode=1777 tmpfs "$d"
done
chmod 755 /run
mkdir -p /run/lock
# Fresh, empty machine state for systemd.
rm -rf /var/lib/systemd /var/log/journal
mkdir -p /var/lib/systemd /var/log/journal
hostname airctl-test
ip link set lo up || true
# Units that make no sense in the harness.
for u in getty@.service console-getty.service serial-getty@.service systemd-networkd.service \
         systemd-resolved.service systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer \
         ssh.service ssh.socket cron.service e2scrub_reap.service systemd-logind.service; do
  ln -sf /dev/null /etc/systemd/system/$u
done
# Like a booted host: mounts made in a unit's helper namespace (such as
# /run/credentials/<unit> for LoadCredentialEncrypted=) must propagate
# back. Peers stay inside this namespace; the host was cut off above.
mount --make-rshared /
export container=airctl-test
exec /lib/systemd/systemd --system --unit=multi-user.target
