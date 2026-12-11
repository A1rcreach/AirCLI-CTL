"""broker 的部署产物（纯渲染，供 init/uninstall 与测试使用）。

权限模型只剩两条系统规则：
1. sudoers：任何本地用户都能以 ops 身份运行固定入口（不给 root），并对
   这个入口开 closefrom_override，让客户端把已认证的 broker 连接作为
   fd 3 带过 sudo（`sudo -C 4`）。没有任何 `ops ALL=(root)` 规则。
2. systemd socket 激活的 broker：/run/airctl/broker.sock（0666，谁都能
   连——身份由内核 SO_PEERCRED 给出，授权在 broker 内做），每个连接
   起一个 root 进程 `airctl _broker`。
"""
import os

from ..domain.validation import validate_user_name
from .client import SOCKET_PATH

SOCKET_UNIT = "airctl-broker.socket"
SERVICE_UNIT = "airctl-broker@.service"
PTRACE_SCOPE_PATH = "/proc/sys/kernel/yama/ptrace_scope"


def render_sudoers(user, entry):
    user = validate_user_name(user)
    entry = str(entry)
    if not entry.startswith("/") or any(c.isspace() or c in ",:=\\" for c in entry):
        raise ValueError(f"sudoers 入口路径不安全：{entry!r}")
    return (
        "# 由 airctl init 生成。唯一规则：谁都能以 "
        f"{user} 身份运行固定入口；没有任何到 root 的规则。\n"
        "# closefrom_override 只为让客户端把已认证的 broker 连接（fd 3）\n"
        "# 带过 sudo；broker 只认内核给的 SO_PEERCRED 身份。\n"
        f"Defaults!{entry} closefrom_override\n"
        f"ALL ALL=({user}) NOPASSWD: {entry}\n"
    )


def render_socket_unit():
    return (
        "[Unit]\n"
        "Description=AirCLI privileged broker socket\n\n"
        "[Socket]\n"
        f"ListenStream={SOCKET_PATH}\n"
        "Accept=yes\n"
        "SocketUser=root\n"
        "SocketGroup=root\n"
        "SocketMode=0666\n"
        "DirectoryMode=0755\n"
        "MaxConnections=64\n"
        "MaxConnectionsPerSource=16\n\n"
        "[Install]\n"
        "WantedBy=sockets.target\n"
    )


PYTHON = "/usr/bin/python3"


def render_service_unit(entry, python=PYTHON):
    """-I：忽略 PYTHON* 环境变量与用户 site，不把当前目录放进 sys.path；
    -B：root 进程不往控制目录写 .pyc。"""
    for path in (entry, python):
        if not str(path).startswith("/") or any(c in str(path) for c in " \t\n%$\\\"'"):
            raise ValueError(f"broker unit 路径不安全：{path!r}")
    return (
        "[Unit]\n"
        "Description=AirCLI privileged broker (per connection)\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={python} -I -B {entry} _broker\n"
        "StandardInput=socket\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
        "User=root\n"
        "UMask=0077\n"
        "RuntimeMaxSec=600\n"
        "CoreDumpFilter=0\n"
        "LimitCORE=0\n"
    )


def assert_control_plane_sealed(entry, state_dir, python=PYTHON):
    """broker 以 root 执行 entry、读写 state_dir：两者以及解释器都必须
    不可被非 root 替换（见 safefs.assert_sealed_chain）。"""
    from . import safefs
    for path in (python, entry, state_dir):
        safefs.assert_sealed_chain(os.path.realpath(path) if path == python else path)


def ptrace_scope(path=PTRACE_SCOPE_PATH):
    """yama ptrace_scope；读不到返回 None（无 yama）。"""
    try:
        with open(path, encoding="ascii") as stream:
            return int(stream.read().strip())
    except (OSError, ValueError):
        return None


def seed_groups(candidates, *, getgrnam, protected):
    """从清单登记的组里挑出可交给 broker 管理的组：真实存在、gid≥1000、
    不是特权组、不是 ops 组。清单 ops 可写，所以这里只“收窄”，绝不放宽。"""
    seeded = []
    for name in candidates:
        try:
            entry = getgrnam(name)
        except KeyError:
            continue
        if entry.gr_gid < 1000 or name in protected:
            continue
        seeded.append(name)
    return sorted(set(seeded))
