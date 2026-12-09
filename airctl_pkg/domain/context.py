"""上下文：一次运行的全部输入。入口（cli）构造一次，之后以参数传递。"""
from dataclasses import dataclass
from pathlib import Path

from ..platform import config as config_mod


@dataclass(frozen=True)
class Context:
    root: Path          # /aircreach
    user: str           # ops
    group: str          # ops
    command_name: str   # airctl（可配置）
    pkg_dir: Path       # 程序所在目录（.system/airctl）

    @property
    def inventory(self):
        return self.root / "inventory"

    @property
    def manifest_path(self):
        return self.inventory / "installs.yaml"

    def entry_path(self):
        return self.pkg_dir / "airctl"

    @classmethod
    def from_pkg_dir(cls, pkg_dir):
        cfg = config_mod.load_config(pkg_dir)
        return cls(root=Path(cfg["root"]), user=cfg["user"], group=cfg["group"],
                   command_name=cfg["command_name"], pkg_dir=Path(pkg_dir))
