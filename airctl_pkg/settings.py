"""公共配置项：全项目唯一事实来源。

原来这些值散在各模块里（权限位、路径、白名单、清单头），改一处漏一处。
现在全部抽到这里，各层只读这里，不许各自再写一份。
"""
from pathlib import Path

# ---- 目录权限 ----
DIR_MODE_SHARED = 0o2770   # 普通目录：root 所有、ops 组可写、setgid（新建文件自动归 ops 组）
DIR_MODE_SYSTEM = 0o2750   # 系统级目录：root 所有、ops 组只读、setgid
FILE_MODE_MANIFEST = 0o660  # 清单文件：root:ops 可读写

# ---- 落在 /aircreach 外面的两处（生命周期内管理，见 lifecycle.py）----
SUDOERS_PATH = Path("/etc/sudoers.d/ops-airctl")
SYMLINK_DIR = Path("/usr/local/bin")

# ---- 顶层骨架目录：init 时创建 ----
TOP_LEVEL_DIRS = {
    "server": DIR_MODE_SHARED,
    "container": DIR_MODE_SHARED,
    "workspace": DIR_MODE_SHARED,
    "backups": DIR_MODE_SHARED,
    "inventory": DIR_MODE_SHARED,
    "private": DIR_MODE_SHARED,
    ".system": DIR_MODE_SYSTEM,
    ".system/env": DIR_MODE_SYSTEM,
}

# ---- 审计白名单：系统自带的，不算我们装的 ----
SYSTEM_UNIT_PREFIXES = ("dbus-", "iptables", "ip6tables", "iscsi",
                        "snap.", "syslog", "vmtoolsd", "systemd-",
                        "serial-getty", "getty", "rc-local")
OPT_WHITELIST = ("inventory", "containerd", "unified-monitoring-agent")

# ---- 清单文件头 ----
MANIFEST_HEADER = "# 经 airctl 安装的记录, 别手改, 用 airctl 装/卸来维护"
