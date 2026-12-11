"""一次运行的全部输入；配置只在入口读取一次。

纯 frozen dataclass（L2）：只校验字段，不读文件。读 config.yaml
是 L1（platform/config.py）的事，构造 Context 是 L3 入口
（services/bootstrap.py::build_context）的事；本模块不 import
platform（设计 §9.4 第 4 条）。
"""
from dataclasses import dataclass
from pathlib import Path

from .. import settings
from .errors import ValidationError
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
    def from_dict(cls, values, pkg_dir):
        """由已读出的配置值构造 Context（配置本身由调用方读出）。

        from_pkg_dir 已搬到 services/bootstrap.py::build_context：
        读 config.yaml 文件是 L1 的事，Context 不直接读文件。
        """
        values = dict(values or {})
        return cls(root=Path(values["root"]), user=values["user"],
                   group=values["group"],
                   command_name=values["command_name"],
                   pkg_dir=Path(pkg_dir).resolve())
