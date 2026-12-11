#!/bin/sh
# 在私有挂载命名空间里以 root 跑 root_namespace.py；宿主上只临时建一个
# 空的 /aircreach 挂载点（原本不存在时），结束后删掉。
set -eu
here=$(cd "$(dirname "$0")" && pwd)
created=0
if [ ! -e /aircreach ]; then sudo -n mkdir /aircreach; created=1; fi
rc=0
sudo -n unshare --mount --propagation private /usr/bin/python3 -B "$here/root_namespace.py" || rc=$?
if [ "$created" = 1 ]; then sudo -n rmdir /aircreach; fi
exit $rc
