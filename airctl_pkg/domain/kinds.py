"""类别声明仅描述归属位置；服务目录由配方探测和用户确认决定。"""
from dataclasses import dataclass

from .errors import ValidationError
from .validation import validate_instance_name


@dataclass(frozen=True)
class KindSpec:
    dir: str
    sudo: bool
    desc: str


KINDS = {
    "server": KindSpec("server", False, "宿主机服务（以配置的管理用户运行）"),
    "container": KindSpec("container", False, "Compose 容器（本轮不作为重点）"),
    "env": KindSpec(".system/env", True, "系统级运行环境"),
    "system": KindSpec(".system", True, "系统级软件"),
    "workspace": KindSpec("workspace", False, "工作项目"),
}


def target_dir(ctx, kind, name):
    if kind not in KINDS:
        raise ValidationError(f"未知类别：{kind}")
    name = validate_instance_name(name)
    return ctx.root / KINDS[kind].dir / name
