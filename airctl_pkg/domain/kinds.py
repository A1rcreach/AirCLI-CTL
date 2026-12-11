"""类别声明仅描述归属位置；服务目录由配方探测和用户确认决定。"""
from dataclasses import dataclass

from .errors import PermissionBoundaryError, ValidationError
from .validation import validate_instance_name


@dataclass(frozen=True)
class KindSpec:
    dir: str
    sudo: bool
    desc: str
    # 目录属主与权限位：默认 root 所有、2770（与原有 server/container/
    # workspace 一致）；system/env 用 2750；agents 例外，见下。
    owner: str = "root"
    dir_mode: int = 0o2770
    # 是否可登记 ExecStart 并走 systemd 管理：只有 server 与 agents。
    # 1panel 等 system 类软件由各自程序自己建 unit，不走 airctl。
    systemd: bool = False


KINDS = {
    "server": KindSpec("server", False, "宿主机服务（以配置的管理用户运行）", systemd=True),
    "container": KindSpec("container", False, "容器服务目录（compose 文件手写、手动启动）"),
    "env": KindSpec(".system/env", True, "系统级运行环境", dir_mode=0o2750),
    "system": KindSpec(".system", True, "系统级软件", dir_mode=0o2750),
    "workspace": KindSpec("workspace", False, "工作项目"),
    "agents": KindSpec("agents", False, "智能体工具（普通服务器目录，ops 所有、0755，不带 setgid）",
                       owner="ops", dir_mode=0o755, systemd=True),
}


def supports_systemd(kind):
    """该类别是否可登记 ExecStart 并走 systemd 管理。"""
    if kind not in KINDS:
        raise ValidationError(f"未知类别：{kind}")
    return KINDS[kind].systemd


def requires_sudo(kind):
    """该类别是否必须在提权上下文（root）中安装。"""
    if kind not in KINDS:
        raise ValidationError(f"未知类别：{kind}")
    return KINDS[kind].sudo


def require_sudo_context(kind, *, is_root):
    """system/env 类安装必须走 sudo 提权路径；非提权上下文直接拒绝。

    is_root 由调用方传入（platform.privileges.is_root()），domain 层
    本身不读进程身份，保持无副作用。
    """
    if requires_sudo(kind) and not is_root:
        raise PermissionBoundaryError(
            f"{kind} 类安装必须以 root 运行（system/env 在 .system 下面，"
            "只有 sudo 能改）；请使用 sudo 重新运行。"
        )


def target_dir(ctx, kind, name):
    if kind not in KINDS:
        raise ValidationError(f"未知类别：{kind}")
    name = validate_instance_name(name)
    return ctx.root / KINDS[kind].dir / name
