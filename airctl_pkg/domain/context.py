"""一次运行的全部输入；配置只在入口读取一次。"""
from dataclasses import dataclass
from pathlib import Path

from .. import settings
from .errors import ValidationError
from ..platform import config as config_mod
from .validation import validate_command_name, validate_root, validate_user_name


@dataclass(frozen=True)
class Context:
    root: Path
    user: str
    group: str
    command_name: str
    pkg_dir: Path

    def __post_init__(self):
        object.__setattr__(self, "root", validate_root(self.root))
        object.__setattr__(self, "user", validate_user_name(self.user))
        object.__setattr__(self, "group", validate_user_name(self.group, "组名"))
        if self.user == "root" or self.group == "root":
            raise ValidationError("AirCLI 管理用户和组不能是 root。")
        object.__setattr__(self, "command_name", validate_command_name(self.command_name))
        object.__setattr__(self, "pkg_dir", Path(self.pkg_dir).resolve())

    @property
    def inventory(self):
        return self.root / "inventory"

    @property
    def manifest_path(self):
        return self.inventory / settings.MANIFEST_NAME

    @property
    def identity_path(self):
        return self.inventory / settings.IDENTITY_NAME

    def entry_path(self):
        return self.pkg_dir / "airctl"

    @classmethod
    def from_pkg_dir(cls, pkg_dir):
        pkg_dir = Path(pkg_dir).resolve()
        cfg = config_mod.load_config(pkg_dir)
        return cls(root=Path(cfg["root"]), user=cfg["user"], group=cfg["group"],
                   command_name=cfg["command_name"], pkg_dir=pkg_dir)
