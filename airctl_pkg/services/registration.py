"""服务配置用例（L3，Phase 7）：探测/用户配置 → 确认 → 创建 → 登记。

Phase 7：apply 先过 auth-gate 再建骨架（失败时连目录都不建），再
登记，最后经 ServiceManager.install 安装 unit（install 内会再过一次
gate 做安装时复核——规格可能在确认后变过，复核是安全网，不是重复）。
worker-dir 与 auth_check 是 ServiceSpec / 清单记录的字段（Q6），
不再是全局硬编码。
"""
import hashlib
from pathlib import Path as _Path

from ..domain import kinds
from ..platform import manifest_store as manifest
from ..domain import service as service_domain
from ..domain.errors import StorageError, ValidationError
from ..domain.service_spec import (DirectoryNeed, ServiceSpec,
                                   validate_environment_paths)
from ..domain.validation import validate_instance_name, validate_relative_path
from ..platform import fs
from ..platform.probes.service_probe import probe_service
from . import scaffolder, service_auth, service_manager


def discover(ctx, name, *, kind="server", source=None, recipe=None, directories=None,
             exec_start=None, working_directory=None, environment_paths=None,
             auth_check=None, worker_dir=None):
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
    # auth_check：显式参数优先，否则取配方；worker-dir：显式参数优先，
    # 否则取配方，否则取默认值（Q6，每记录可配）。worker-dir 写进
    # exec_start 的 --worker-dir（已含则替换值，未含则追加，纯函数）。
    spec_auth_check = tuple(auth_check or (probe.auth_check if probe else ()) or ())
    spec_worker_dir = worker_dir or (probe.worker_dir if probe else "") or service_domain.DEFAULT_WORKER_DIR
    if command:
        command = service_domain.apply_worker_dir_to_argv(command, spec_worker_dir)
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
    if not kinds.supports_systemd(kind) and command:
        raise ValidationError("ExecStart/systemd 当前只支持 server/agents 类别；其他类别仅准备并登记目录。")
    if kinds.supports_systemd(kind) and command and working != "." and working not in {item.path for item in selected}:
        selected.append(DirectoryNeed(working, "systemd 工作目录"))
        selected_paths.add(working)
    spec = ServiceSpec(name=name, target=str(target), user=ctx.user, group=ctx.group,
                       directories=tuple(selected), exec_start=command,
                       working_directory=working,
                       environment_paths=final_environment_paths,
                       auth_check=spec_auth_check,
                       worker_dir=spec_worker_dir)
    return {"kind": kind, "target": target, "probe": probe, "spec": spec,
            "environment_paths": dict(spec.environment_paths)}


def apply(ctx, plan):
    kind = plan["kind"]
    if kind not in kinds.KINDS or kind == "container":
        raise ValidationError(f"普通服务目录不支持类别：{kind}")
    spec = plan["spec"]
    # 执行时归一化：worker-dir 写进 exec_start 的 --worker-dir（已含
    # 则替换值，未含则追加；幂等）。discover 已做过一次；交互式向导
    # 后改 exec_start 时这里补上，保证不变量与构建路径无关。
    if spec.exec_start:
        from dataclasses import replace as _replace
        spec = _replace(
            spec,
            exec_start=service_domain.apply_worker_dir_to_argv(
                tuple(spec.exec_start), spec.worker_dir))
        plan = dict(plan, spec=spec)
    # Revalidate at execution time to catch a path changed after the prompt.
    target = fs.safe_path(ctx.root, kinds.target_dir(ctx, kind, spec.name))
    if fs.safe_path(ctx.root, spec.target) != target:
        raise ValidationError("确认计划中的目标路径与类别声明不一致。")
    if target.exists() or target.is_symlink():
        raise StorageError(f"确认后目标发生变化或已被创建：{target}")
    # auth-gate（Phase 7 缺口修复）：建骨架之前先过认证检查——失败时
    # 连目录都不建，更不写 unit。install 里还会再过一次（安装时复核）。
    if spec.exec_start:
        if not kinds.supports_systemd(kind):
            raise ValidationError("ExecStart/systemd 当前只支持 server/agents 类别。")
        service_auth.check_service_auth(spec.auth_check, spec.name)
    created = scaffolder.create_skeleton(ctx, kind, spec.name, spec.directories)
    manifest.record(ctx, spec.name, kind, "service", created,
                    directories=[{"path": item.path, "purpose": item.purpose}
                                 for item in spec.directories],
                    exec_start=list(spec.exec_start),
                    working_directory=spec.working_directory,
                    user=spec.user,
                    group=spec.group,
                    environment_paths=dict(spec.environment_paths),
                    service_unit="",
                    unit_origin="",
                    unit_hash="",
                    health={},
                    auth_check=list(spec.auth_check),
                    worker_dir=spec.worker_dir,
                    environment=dict(spec.environment),
                    status="prepared",
                    note="由配方探测和用户确认配置；未假设固定子目录")
    unit = ""
    unit_hash = ""
    if spec.exec_start:
        # 经 ServiceManager.install 安装（它先过 gate、再调后端、核对
        # live active、写清单）；失败时记录保持 prepared，可重试 install。
        result = service_manager.ServiceManager(ctx).install(spec.name)
        unit = result.get("unit", spec.unit_name)
        unit_hash = result.get("unit_hash", "")
        if not unit_hash:
            try:
                unit_hash = hashlib.sha256(
                    (_Path("/etc/systemd/system") / unit).read_bytes()).hexdigest()
            except OSError:
                unit_hash = ""
    return {"target": created, "unit": unit, "spec": spec}


def list_kinds():
    """L4（向导）列类别用：[(类别, 说明)]。L4 不直接读 domain/kinds。"""
    return [(key, spec.desc) for key, spec in kinds.KINDS.items()]


def supports_systemd(kind):
    """某类别是否支持 systemd（L4 向导/CLI 的展示判断）。"""
    return kind in kinds.KINDS and kinds.supports_systemd(kind)


def requires_sudo_context(kind):
    """`airctl add/install --kind <kind>` 是否必须在提权上下文（root）
    中执行——只回答“该类别要不要 sudo”，不做权限检查（L4 的
    _needs_sudo_context 在分发前调这里，决定要不要先降到 ops；
    真正的“现在是不是 root”检查在 enforce_sudo_context 里）。
    """
    if kind not in kinds.KINDS:
        raise ValidationError(f"未知类别：{kind}")
    return kinds.KINDS[kind].sudo


def enforce_sudo_context(kind):
    """system/env 类安装必须在 root 下执行：现在不是 root 就拒绝。

    L4（向导）在问完用户之前调这里——早拒绝，不要等用户答完所有
    问题、确认之后才在建目录时失败。
    """
    if kind not in kinds.KINDS:
        raise ValidationError(f"未知类别：{kind}")
    from ..platform import privileges
    kinds.require_sudo_context(kind, is_root=privileges.is_root())
