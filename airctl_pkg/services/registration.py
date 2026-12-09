"""服务配置用例：探测/用户配置 → 确认 → 创建 → systemd adapter → 登记。"""

from ..domain import kinds, manifest
from ..domain.errors import StorageError, ValidationError
from ..domain.service_spec import (DirectoryNeed, ServiceSpec, probe_service,
                                   validate_environment_paths)
from ..domain.validation import validate_instance_name, validate_relative_path
from ..platform import fs, systemd
from . import scaffolder


def discover(ctx, name, *, kind="server", source=None, recipe=None, directories=None,
             exec_start=None, working_directory=None, environment_paths=None):
    name = validate_instance_name(name)
    if kind not in kinds.KINDS or kind == "container":
        raise ValidationError(f"普通服务目录不支持类别：{kind}")
    target = kinds.target_dir(ctx, kind, name)
    safe_target = fs.safe_path(ctx.root, target)
    if safe_target.exists() or safe_target.is_symlink():
        raise StorageError(f"服务目标已经存在，拒绝覆盖：{safe_target}")
    existing = [item for item in manifest.load_manifest(ctx) if item.name == name]
    if existing:
        raise StorageError(f"服务 {name!r} 已在清单登记。")
    probe = None
    if source:
        probe = probe_service(source, recipe)
    elif recipe:
        raise ValidationError("指定配方时必须同时指定 --source 作为探测上下文。")
    found_needs = list(probe.required_directories) if probe else []
    if directories is None:
        selected = found_needs
    else:
        selected = [DirectoryNeed(validate_relative_path(item)) for item in directories]
    # 配方的 required list 是依据，不会被静默丢弃；用户要删减时须显式在交互层确认。
    selected_paths = {item.path for item in selected}
    for need in found_needs:
        if need.path not in selected_paths:
            selected.append(need)
            selected_paths.add(need.path)
    command = tuple(exec_start or (probe.exec_start if probe else ()))
    working = working_directory or (probe.working_directory if probe else ".")
    configured_paths = dict(probe.environment_paths if probe else {})
    if environment_paths is not None:
        configured_paths.update(validate_environment_paths(environment_paths))
    # The runtime always gets private HOME and TMPDIR defaults at the service root.
    final_environment_paths = validate_environment_paths(
        {"HOME": ".", "TMPDIR": ".", **configured_paths})
    directory_purposes = {
        "HOME": "服务 HOME 环境目录", "TMPDIR": "服务临时文件环境目录",
        "XDG_CONFIG_HOME": "XDG 配置环境目录", "XDG_CACHE_HOME": "XDG 缓存环境目录",
        "XDG_DATA_HOME": "XDG 数据环境目录", "XDG_STATE_HOME": "XDG 状态环境目录",
    }
    for variable, path in final_environment_paths.items():
        if path != "." and path not in {item.path for item in selected}:
            selected.append(DirectoryNeed(path, directory_purposes[variable]))
    if kind != "server" and command:
        raise ValidationError("ExecStart/systemd 当前只支持 server 类别；其他类别仅准备并登记目录。")
    if kind == "server" and command and working != "." and working not in {item.path for item in selected}:
        selected.append(DirectoryNeed(working, "systemd 工作目录"))
        selected_paths.add(working)
    spec = ServiceSpec(name=name, target=str(target), user=ctx.user, group=ctx.group,
                       directories=tuple(selected), exec_start=command,
                       working_directory=working,
                       environment_paths=final_environment_paths)
    return {"kind": kind, "target": target, "probe": probe, "spec": spec,
            "environment_paths": dict(spec.environment_paths)}


def apply(ctx, plan):
    kind = plan["kind"]
    if kind not in kinds.KINDS or kind == "container":
        raise ValidationError(f"普通服务目录不支持类别：{kind}")
    spec = plan["spec"]
    # Revalidate at execution time to catch a path changed after the prompt.
    target = fs.safe_path(ctx.root, kinds.target_dir(ctx, kind, spec.name))
    if fs.safe_path(ctx.root, spec.target) != target:
        raise ValidationError("确认计划中的目标路径与类别声明不一致。")
    if target.exists() or target.is_symlink():
        raise StorageError(f"确认后目标发生变化或已被创建：{target}")
    created = scaffolder.create_skeleton(ctx, kind, spec.name, spec.directories)
    unit = ""
    if spec.exec_start:
        if kind != "server":
            raise ValidationError("ExecStart/systemd 当前只支持 server 类别。")
        result = systemd.SystemdAdapter(ctx).install(spec)
        unit = result.get("unit", spec.unit_name)
    manifest.record(ctx, spec.name, kind, "service", created,
                    directories=[{"path": item.path, "purpose": item.purpose}
                                 for item in spec.directories],
                    exec_start=list(spec.exec_start),
                    working_directory=spec.working_directory,
                    user=spec.user,
                    group=spec.group,
                    environment_paths=dict(spec.environment_paths),
                    service_unit=unit,
                    status="active" if unit else "prepared",
                    note="由配方探测和用户确认配置；未假设固定子目录")
    return {"target": created, "unit": unit, "spec": spec}
