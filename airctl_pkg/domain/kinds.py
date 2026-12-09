"""类别声明：每个类别是一条声明，不是代码分支。
加新类别 = 在这里加一行，不用改安装逻辑。"""
from dataclasses import dataclass


@dataclass(frozen=True)
class KindSpec:
    dir: str            # 在根目录下的位置
    subdirs: tuple      # 每个实例默认要的子目录
    sudo: bool          # 是否系统级（要提权）
    desc: str


KINDS = {
    "server": KindSpec("server", ("app", "data", "logs"), False,
                       "宿主机服务 (ops 权限跑), 如 komari-agent"),
    "container": KindSpec("container", ("data", "logs"), False,
                          "Docker 容器, 每个一个文件夹, 内含 compose 文件"),
    "env": KindSpec(".system/env", (), True,
                    "运行环境, 如 nvm / python / git"),
    "system": KindSpec(".system", ("app", "data", "logs"), True,
                       "系统级服务 (须 root), 如 1panel"),
    "workspace": KindSpec("workspace", ("data",), False,
                          "工作项目, 如 telegram-bot"),
}


def target_dir(ctx, kind, name):
    return ctx.root / KINDS[kind].dir / name
