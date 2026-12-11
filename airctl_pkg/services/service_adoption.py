"""收编迁移用例（L3，Phase 7，Q4）：把清单登记的外部 unit 显式收编为托管。

不是静默改标志位。流程（komari-agent 的设计实例，见设计 §9.7.8）：

1. 读 live unit 文件（只读，内存里解析 ExecStart/User/Group/
   WorkingDirectory/Restart/Environment），核对 live 状态（收编前）。
2. 核对清单 exec_start 是 live argv 的非秘密前缀——清单与 live
   对不上就拒绝（清单漂移了，先人工核对，不猜）。
3. 备份旧 unit 文件并删除它（后端 remove_external：stop/disable/
   unlink/daemon-reload，备份到 backups/<时间>-systemd-adopt-<name>/）。
4. 用 live argv（完整，含秘密参数，只在内存里）经 systemd 插件
   重新渲染 airctl-<name>.service 并启用启动，核对 live active。
5. 更新清单：service_unit → airctl-<name>.service，
   unit_origin external→managed，unit_hash → 新文件 hash，
   restart → live 值，environment → live Environment，
   exec_start_has_secret → live argv 是否含秘密参数。
   清单 exec_start 本身不动（仍是非秘密前缀）；秘密参数只活在
   unit 文件里，永不写进清单、日志、事件或文档。
6. 发 systemd.unit_removed / systemd.unit_installed 两个事件
   （payload 只含 unit 名与状态，不含 argv）。

重启是预期的：旧 unit 停掉、新 unit 启动，MainPID 一定会变，
调用方须把这个变化报告给用户。

1panel 永远不走这里（它要一直留在 external）；本函数只收编
清单里 service_unit 是非 airctl-* 外部 unit 的记录。
"""
import hashlib
from datetime import datetime
from pathlib import Path

from ..domain import kinds
from ..domain import service as service_domain
from ..domain import systemd_units as units_domain
from ..domain.errors import (ServiceManagerError, StorageError,
                             ValidationError)
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..events.services import emitter as events_emitter
from ..platform import manifest_store as manifest
from ..plugins import default_lifecycle_backend

_SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")


def _emit(ctx, kind, unit, active_state=None):
    payload = {"unit": unit}
    if active_state is not None:
        payload["active_state"] = active_state
    events_emitter.emit(ctx, source="systemd", kind=kind, severity="info",
                        subject=unit, payload=payload)


def adopt_external_unit(ctx, name, backend=None, yes=False):
    """把一个外部 unit 收编为 airctl 托管 unit。返回迁移结果 dict。

    yes=False 时只说明将要发生的事并拒绝执行——收编会停掉旧服务、
    删掉旧 unit 文件，必须由调用方（CLI --yes）显式确认。

    Phase 16 R-08：包进 @transactional——第 4 步安装失败、第 5 步
    清单保存失败、或新 unit 未进 active 时，补偿动作倒序回滚：先
    删新装的托管 unit（若已装），再把旧 unit 从备份恢复回去（含
    收编前是 active 时重新 enable --now），回到收编前的状态，不
    留“旧 unit 已删、新 unit 没起来”的一半状态。
    """
    from .transaction import transactional

    @transactional("service.adopt")
    def _adopt():
        return _adopt_inner(ctx, name, backend=backend, yes=yes)

    return _adopt()


def _adopt_inner(ctx, name, backend=None, yes=False):
    from .transaction import current_transaction
    # Phase 16 R-11：入口先跑校验链 `service.adopt`（服务名，纯校验）。
    from ..domain.validation_chain import run_chain
    run_chain("service.adopt", {"name": name})
    name = validate_instance_name(name)
    record = next((item for item in manifest.load_manifest(ctx)
                   if item.name == name), None)
    if record is None:
        raise StorageError(f"没有登记的服务：{name}")
    if not kinds.supports_systemd(record.kind):
        raise StorageError(f"没有登记的 systemd 服务：{name}")
    old_unit = record.service_unit
    if not old_unit:
        raise StorageError(f"服务 {name} 没有登记 systemd unit，无可收编。")
    if old_unit.startswith("airctl-"):
        raise StorageError(f"服务 {name} 的 unit {old_unit} 已是托管 unit，无需收编。")
    if not record.exec_start:
        raise StorageError(
            f"服务 {name} 清单里没有 ExecStart，无法核对 live unit，拒绝收编。")
    backend = backend or default_lifecycle_backend(ctx)
    for method in ("read_unit", "show_unit", "remove_external",
                   "restore_external", "install", "remove", "status"):
        if not callable(getattr(backend, method, None)):
            raise ServiceManagerError(
                f"生命周期后端缺少收编需要的方法：{method}")
    if not yes:
        raise ServiceManagerError(
            f"收编 {name} 将停掉并删除外部 unit {old_unit}，再用 live "
            "ExecStart 重新渲染为 airctl 托管 unit（服务会重启，"
            "MainPID 会变）。请确认后用 --yes 重新执行。")
    # 1) 读 live unit（内存里解析）+ 收编前 live 状态。
    before = backend.show_unit(old_unit)
    raw = backend.read_unit(old_unit)
    parsed = units_domain.parse_unit_service_section(raw.get("content", ""))
    live_argv = parsed.get("exec_start") or ()
    if not live_argv:
        raise ServiceManagerError(
            f"live unit {old_unit} 里没有 ExecStart，拒绝收编。")
    has_secret = units_domain.exec_start_has_secret(live_argv)
    # 2) 核对清单 exec_start 是 live argv 的非秘密前缀。
    prefix = tuple(record.exec_start)
    if tuple(live_argv[:len(prefix)]) != prefix:
        raise ServiceManagerError(
            f"清单 exec_start 与 live unit {old_unit} 的 ExecStart 对不上"
            "（清单已漂移），拒绝收编；请先人工核对再决定。")
    live_user = parsed.get("user") or record.user or ctx.user
    live_group = parsed.get("group") or record.group or ctx.group
    live_restart = parsed.get("restart") or record.restart or "on-failure"
    live_environment = dict(parsed.get("environment") or {})
    working = parsed.get("working_directory") or "."
    target = Path(record.target)
    if working == str(target):
        working_rel = "."
    elif working.startswith(str(target) + "/"):
        working_rel = working[len(str(target)) + 1:]
    else:
        raise ServiceManagerError(
            f"live unit {old_unit} 的 WorkingDirectory {working} 不在"
            f"服务目标 {target} 之下，拒绝收编。")
    spec = ServiceSpec(
        name=record.name, target=record.target,
        user=live_user, group=live_group,
        directories=tuple(record.directories), exec_start=live_argv,
        working_directory=working_rel,
        environment_paths={**({"HOME": ".", "TMPDIR": "."}),
                           **(record.environment_paths or {})},
        restart=live_restart,
        auth_check=tuple(getattr(record, "auth_check", []) or ()),
        worker_dir=service_domain.effective_worker_dir(record),
        environment=live_environment,
    )
    # 3) 备份并删除旧 unit（后端 root 侧再校验一次：清单登记 + 文件在）。
    backup_name = (datetime.now().strftime("%Y-%m-%d-%H%M%S")
                   + f"-systemd-adopt-{name}")
    backend.remove_external(old_unit, backup_name)
    _emit(ctx, "systemd.unit_removed", old_unit,
          before.get("ActiveState"))
    # 补偿：后续任一步失败，把旧 unit 从备份恢复回去（收编前是
    # active 时重新 enable --now）。先登记，再装新 unit。
    tx = current_transaction()
    was_active = before.get("ActiveState") == "active"
    if tx is not None:
        def _undo_remove():
            backend.restore_external(old_unit, backup_name, start=was_active)
            _emit(ctx, "systemd.unit_restored", old_unit,
                  "active" if was_active else "inactive")

        tx.compensate(_undo_remove, "从备份恢复旧 unit")
    # 4) 重新渲染托管 unit 并启用启动（插件内已核对 live active）。
    try:
        result = backend.install(spec)
    except Exception as exc:
        raise ServiceManagerError(
            f"收编 {name}：新 unit 安装失败：{exc}。已触发回滚——旧 unit "
            f"{old_unit} 将从备份 {backup_name} 恢复。") from exc
    new_unit = result.get("unit", spec.unit_name)
    # 补偿：新 unit 已装，后续步骤（状态核对、清单保存）失败时删掉它。
    if tx is not None:
        tx.compensate(lambda: backend.remove(name), "删除新装的托管 unit")
    after = backend.status(name)
    if after.get("ActiveState") != "active":
        raise ServiceManagerError(
            f"收编 {name}：新 unit {new_unit} 已安装但未进入 active"
            f"（{after.get('ActiveState')}/{after.get('SubState')}）。"
            "已触发回滚——新 unit 将删除，旧 unit 将从备份恢复。")
    # 5) 更新清单（exec_start 不动——仍是非秘密前缀；秘密只活在 unit 里）。
    new_hash = ""
    try:
        new_hash = hashlib.sha256(
            (_SYSTEMD_UNIT_DIR / new_unit).read_bytes()).hexdigest()
    except OSError:
        new_hash = ""
    records = manifest.load_manifest(ctx)
    for item in records:
        if item.name == name:
            item.service_unit = new_unit
            item.unit_origin = "managed"
            item.unit_hash = new_hash
            item.restart = live_restart
            item.environment = dict(live_environment)
            item.exec_start_has_secret = has_secret
            item.status = "active"
            old_path = str(_SYSTEMD_UNIT_DIR / old_unit)
            new_path = str(_SYSTEMD_UNIT_DIR / new_unit)
            item.paths = [new_path if p == old_path else p
                          for p in (item.paths or [])]
            if new_path not in item.paths:
                item.paths.append(new_path)
    manifest.save_manifest(ctx, records)
    _emit(ctx, "systemd.unit_installed", new_unit,
          after.get("ActiveState"))
    return {
        "name": name,
        "old_unit": old_unit,
        "new_unit": new_unit,
        "backup": backup_name,
        "before": {"active_state": before.get("ActiveState"),
                   "main_pid": before.get("MainPID"),
                   "n_restarts": before.get("NRestarts")},
        "after": {"active_state": after.get("ActiveState"),
                  "main_pid": after.get("MainPID"),
                  "n_restarts": after.get("NRestarts")},
        "restart": live_restart,
        "exec_start_has_secret": has_secret,
        "environment": dict(live_environment),
        "unit_hash": new_hash,
    }
