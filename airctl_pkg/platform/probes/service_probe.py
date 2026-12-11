"""服务静态候选探测（L1 probe）：扫描已有源目录、读可选 JSON 配方。

由 domain/service_spec.py 搬来（设计 §9.4 第 3 条）：探测读文件系统，
领域层不碰 I/O。只做静态扫描，不执行脚本/程序，扫描项仅是候选。
"""
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ...domain.errors import ProbeError, ValidationError
from ...domain.service_spec import (
    DirectoryNeed, validate_environment_paths)
from ...domain.validation import validate_argv, validate_relative_path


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
    # Phase 7：配方可声明 auth_check（安装前认证检查 argv）与
    # worker_dir（每记录可配，默认 /aircreach/workspace）。
    auth_check: tuple[str, ...] = ()
    worker_dir: str = ""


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
    recipe_auth_check, recipe_worker_dir = (), ""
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
            if data.get("auth_check"):
                recipe_auth_check = tuple(validate_argv(data["auth_check"]))
            if data.get("worker_dir"):
                from ...domain.service import validate_worker_dir
                recipe_worker_dir = validate_worker_dir(data["worker_dir"])
        except (TypeError, ValidationError) as exc:
            raise ProbeError(f"服务配方字段无效：{exc}") from exc
    return ProbeResult(str(source), found, needs, candidates, executables,
                       tuple(command), working, environment_paths,
                       recipe_auth_check, recipe_worker_dir)
