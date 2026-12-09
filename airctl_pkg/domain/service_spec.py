"""服务规格与探测：不假设 app/config/data/logs 等固定子目录。"""
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ProbeError, ValidationError
from .validation import validate_argv, validate_instance_name, validate_relative_path, validate_user_name

ENVIRONMENT_PATH_KEYS = frozenset({
    "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "XDG_DATA_HOME", "XDG_STATE_HOME",
})


def validate_environment_paths(value):
    if not isinstance(value, dict):
        raise ValidationError("environment_paths 必须是环境变量到相对路径的对象。")
    result = {}
    for key, path in value.items():
        if not isinstance(key, str) or key not in ENVIRONMENT_PATH_KEYS:
            raise ValidationError(f"不支持的 environment_paths 变量：{key!r}")
        result[key] = validate_relative_path(path, allow_dot=True)
    return result


@dataclass(frozen=True)
class DirectoryNeed:
    path: str
    purpose: str = ""

    def __post_init__(self):
        object.__setattr__(self, "path", validate_relative_path(self.path))
        if any(ch in self.purpose for ch in "\x00\r\n"):
            raise ValidationError("目录用途说明含控制字符。")


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    target: str
    user: str
    group: str
    directories: tuple[DirectoryNeed, ...] = ()
    exec_start: tuple[str, ...] = ()
    working_directory: str = "."
    environment_paths: dict = None

    def __post_init__(self):
        object.__setattr__(self, "name", validate_instance_name(self.name))
        object.__setattr__(self, "user", validate_user_name(self.user))
        object.__setattr__(self, "group", validate_user_name(self.group, "组名"))
        object.__setattr__(self, "working_directory",
                           validate_relative_path(self.working_directory, allow_dot=True))
        object.__setattr__(self, "environment_paths", validate_environment_paths(
            {} if self.environment_paths is None else self.environment_paths))
        object.__setattr__(self, "directories", tuple(
            item if isinstance(item, DirectoryNeed) else DirectoryNeed(**item)
            for item in self.directories
        ))
        if self.exec_start:
            object.__setattr__(self, "exec_start", validate_argv(self.exec_start))
        else:
            object.__setattr__(self, "exec_start", ())
        if any(ch in str(self.target) for ch in "\x00\r\n"):
            raise ValidationError("服务目标路径无效。")

    @property
    def unit_name(self):
        return f"airctl-{self.name}.service"

    def as_dict(self):
        return {
            "name": self.name,
            "target": str(self.target),
            "user": self.user,
            "group": self.group,
            "directories": [{"path": item.path, "purpose": item.purpose}
                            for item in self.directories],
            "exec_start": list(self.exec_start),
            "working_directory": self.working_directory,
            "environment_paths": dict(self.environment_paths),
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("服务规格必须是对象。")
        return cls(
            name=data.get("name", ""), target=data.get("target", ""),
            user=data.get("user", ""), group=data.get("group", ""),
            directories=tuple(data.get("directories", ())),
            exec_start=tuple(data.get("exec_start", ())),
            working_directory=data.get("working_directory", "."),
            environment_paths=data.get("environment_paths", {}),
        )


@dataclass(frozen=True)
class ProbeResult:
    source: str
    recipe_found: bool
    required_directories: tuple[DirectoryNeed, ...]
    candidate_directories: tuple[str, ...]
    executable_candidates: tuple[str, ...]
    exec_start: tuple[str, ...]
    working_directory: str
    environment_paths: dict = field(default_factory=dict)


def _inspect_source(source):
    source = Path(source)
    if source.is_symlink() or not source.exists() or not source.is_dir():
        raise ProbeError(f"探测源必须是存在且非符号链接的目录：{source}")
    dirs, executables = [], []
    for base, subdirs, files in os.walk(source, followlinks=False):
        depth = len(Path(base).relative_to(source).parts)
        if depth >= 3:
            subdirs[:] = []
        else:
            subdirs[:] = sorted(d for d in subdirs
                                if d not in {".git", ".venv", "node_modules", "__pycache__"}
                                and not (Path(base) / d).is_symlink())
        for dirname in subdirs:
            relative = (Path(base) / dirname).relative_to(source).as_posix()
            dirs.append(relative)
        for filename in files:
            item = Path(base) / filename
            if item.is_symlink():
                continue
            try:
                if stat.S_ISREG(item.stat().st_mode) and os.access(item, os.X_OK):
                    executables.append(item.relative_to(source).as_posix())
            except OSError:
                continue
    return tuple(sorted(set(dirs))), tuple(sorted(set(executables)))


def probe_service(source, recipe_path=None):
    """静态扫描现有目录并读取可选 JSON 配方；不执行脚本/程序，扫描项仅是候选。"""
    source = Path(source).expanduser().absolute()
    candidates, executables = _inspect_source(source)
    recipe = Path(recipe_path) if recipe_path else source / "airctl-service.json"
    if recipe.is_symlink():
        raise ProbeError(f"服务配方不能是符号链接：{recipe}")
    found = recipe.exists()
    needs, command, working, environment_paths = (), (), ".", {}
    if found:
        if recipe.is_symlink() or not recipe.is_file():
            raise ProbeError(f"服务配方必须是普通文件：{recipe}")
        try:
            data = json.loads(recipe.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProbeError(f"无法解析服务配方 {recipe}: {exc}") from exc
        if not isinstance(data, dict):
            raise ProbeError("服务配方顶层必须是 JSON 对象。")
        raw_needs = data.get("directories", [])
        if not isinstance(raw_needs, list):
            raise ProbeError("配方 directories 必须是数组。")
        try:
            needs = tuple(DirectoryNeed(path=item) if isinstance(item, str)
                          else DirectoryNeed(**item) for item in raw_needs)
            command = validate_argv(data.get("exec_start", ())) if data.get("exec_start") else ()
            working = validate_relative_path(data.get("working_directory", "."), allow_dot=True)
            environment_paths = validate_environment_paths(data.get("environment_paths", {}))
        except (TypeError, ValidationError) as exc:
            raise ProbeError(f"服务配方字段无效：{exc}") from exc
    return ProbeResult(str(source), found, needs, candidates, executables,
                       tuple(command), working, environment_paths)
