"""per-service 沙箱例外（L3，Phase 23）：给一个已登记服务授
NoNewPrivileges=no 例外，并把它的 unit 重渲染为 NoNewPrivileges=no。

背景（Phase 22 的证伪）：Phase 22 把 komari-agent 改成 ubuntu 后
宣称终端里能 sudo 切用户，但 unit 模板自 Phase 7 起硬编码
NoNewPrivileges=yes，agent 进程 NoNewPrivs: 1，实测 sudo 在 NNP
下失败（"no new privileges" flag is set）。所以终端 sudo 必须
先把这一项放开——只放开这一项，其余沙箱行不动。

不是静默改标志位。流程（komari-agent 是第一个实例）：

1. 纯校验链 `service.set_no_new_privileges`（服务名、原因）；
   再验上下文：服务实际运行用户不是 root（root 跑的服务一律
   拒绝放开 NNP）、例外不重复（已有例外时拒绝——改原因请先
   清除再设置）。
2. 读 live unit（只读，内存里解析 ExecStart），核对清单 exec_start
   是 live argv 的非秘密前缀——清单与 live 对不上就拒绝（清单漂
   移了，先人工核对，不猜）。这一步与收编、set-run-as 共用同一条规则。
3. 用 live argv（完整，含秘密参数，只在内存里）+ 沙箱例外经
   systemd 插件重渲染 unit（插件在特权侧再验一遍例外），
   daemon-reload + enable --now，核对 live active。渲染用的
   spec（render_spec，exec_start 是完整 live argv）只进插件，
   永不进清单；清单用的 spec（manifest_spec）是旧 spec 只换
   sandbox，exec_start 写为 live argv 的非秘密前缀
   （exec_start_public_prefix；与原有前缀一致时不变，原有
   前缀更短时补全到秘密旗标之前，原有前缀含秘密时修复）。
   注意：渲染 spec 必须原样带上已有的 run_as 例外（komari-agent
   是 ubuntu），否则 broker 的运行身份检查会拒绝——身份例外与
   沙箱例外是两个独立的批准，互不覆盖。
4. 重启服务（新 NoNewPrivileges 只在新进程上生效），核对 active
   与 MainPID 变化；再更新清单（manifest_spec + unit_hash +
   状态 active + exec_start_has_secret 按 live argv 重算），
   发 service.sandbox_nnp_set 事件。
5. 清单保存失败或重启失败时，@transactional 的补偿把旧沙箱的
   渲染 spec（完整 live argv，只在内存里）重新装回去并重启，
   不留“unit 已放开 NNP、清单还是默认”的一半状态——补偿绝不
   能用清单前缀 spec 重装（前缀里没有秘密参数，装出来的 unit
   会丢 -t，agent 连不上）；旧 unit 内容只活在内存里。

`--clear` 是反向操作：清除例外、把 NoNewPrivileges 恢复为 yes，
同样重渲染 + 重启 + 更新清单，原因必填（为什么清除）。

未装 unit 的服务：只写清单里的例外（下次 install 时生效），
不渲染、不重启——安装时 install 会按 spec 里的例外放行。

审计：命令本身进 AUDITED_COMMANDS（service.sandbox_nnp_set，
主体是服务名），审计接线只在 CLI 边界；本模块不直接写审计记录。
秘密（live ExecStart 里的 -t 参数）只在内存里，永不进清单、
日志、事件或文档。
"""
import pwd
from dataclasses import replace as _replace_spec
from pathlib import Path

from ..domain import kinds
from ..domain import service as service_domain
from ..domain import systemd_units as units_domain
from ..domain.errors import (ConfirmationError, ServiceManagerError,
                             StorageError, ValidationError)
from ..domain.service_spec import SandboxOverride, ServiceSpec
from ..domain.validation import validate_instance_name
from ..domain.validation_chain import run_chain
from ..events.services import emitter as events_emitter
from ..platform import manifest_store as manifest
from ..plugins import default_lifecycle_backend

# live Environment 里由 environment_paths 派生的键：重渲染时由
# render_unit 按 environment_paths 重新算，不进 spec.environment
#（否则 unit 里会出现两行 Environment=HOME）。
_DERIVED_ENV_KEYS = ("HOME", "TMPDIR")


def _invoker(ctx):
    """原始调用方：broker 按 SO_PEERCRED 认定的账户名（只作清单注释；
    权威批准记录在 broker 状态里）。"""
    from ..broker import client as broker_client
    caller = broker_client.request(ctx, "broker.whoami", {})["caller"]
    return caller.get("user") or f"uid{caller.get('uid')}"


def _resolve_non_root_user(user):
    """服务实际运行用户真实存在且不是 root（L3 侧校验；特权侧
    install 还会再验一道）。"""
    try:
        account = pwd.getpwnam(user)
    except KeyError as exc:
        raise ValidationError(f"服务运行用户不存在：{user}") from exc
    if account.pw_uid == 0:
        raise ValidationError(
            "拒绝给 root 运行的服务放开 NoNewPrivileges。")


def _filtered_live_environment(parsed):
    """live Environment 去掉派生键（HOME/TMPDIR/XDG_*），只剩
    服务自己的额外变量（如 komari-agent 的 GODEBUG）。"""
    result = {}
    for name, value in (parsed.get("environment") or {}).items():
        if name in _DERIVED_ENV_KEYS or name.startswith("XDG_"):
            continue
        result[name] = value
    return result


def _emit(ctx, kind, unit, payload):
    events_emitter.emit(ctx, source="systemd", kind=kind, severity="info",
                        subject=unit, payload=payload)


def _unit_hash(backend, unit_name):
    return backend.unit_hash(unit_name)


def _apply_approval(backend, name, clear, reason):
    """沙箱是否放开只看 broker 状态里的批准记录（仅管理员可写）。"""
    if clear:
        backend.revoke_sandbox(name)
    else:
        backend.approve_sandbox(name, reason)


def set_service_no_new_privileges(ctx, name, off=False, clear=False,
                                   reason="", backend=None, yes=False):
    """给服务授（或清除）NoNewPrivileges=no 沙箱例外。返回操作结果 dict。

    off=True 表示授例外（渲染 NoNewPrivileges=no）；clear=True 表示
    清除例外（恢复默认 yes）。两者必须恰好选其一。
    yes=False 时只说明将要发生的事并拒绝执行——重渲染会重启
    服务，MainPID 会变，必须由调用方（CLI --yes）显式确认。
    """
    from .transaction import transactional

    @transactional("service.set-no-new-privileges")
    def _run():
        return _set_nnp_inner(ctx, name, off=off, clear=clear,
                              reason=reason, backend=backend, yes=yes)

    return _run()


def _set_nnp_inner(ctx, name, off=False, clear=False, reason="",
                   backend=None, yes=False):
    from .transaction import current_transaction
    if bool(off) == bool(clear):
        raise ValidationError(
            "set-no-new-privileges 必须恰好选 --no 或 --clear 其一。")
    run_chain("service.set_no_new_privileges",
              {"name": name, "reason": reason or ""})
    name = validate_instance_name(name)
    record = next((item for item in manifest.load_manifest(ctx)
                   if item.name == name), None)
    if record is None:
        raise StorageError(f"没有登记的服务：{name}")
    if not kinds.supports_systemd(record.kind):
        raise StorageError(f"没有登记的 systemd 服务：{name}")
    old_spec = record.spec
    # 服务实际运行用户：清单 user 为空时安装会补管理用户/组。
    effective_user = old_spec.user or ctx.user
    _resolve_non_root_user(effective_user)
    if clear:
        if old_spec.sandbox is None:
            raise StorageError(f"服务 {name} 没有沙箱例外，无可清除。")
    else:
        if old_spec.sandbox is not None:
            raise ValidationError(
                f"服务 {name} 已有 NoNewPrivileges=no 例外，"
                "如需改原因请先清除再设置。")
    exception = None if clear else SandboxOverride(
        no_new_privileges=False, reason=reason, approved_by=_invoker(ctx))
    unit = record.service_unit
    installed = bool(unit) and unit.startswith("airctl-")
    if unit and not installed:
        raise StorageError(
            f"服务 {name} 的 unit {unit} 是外部 unit，airctl 只观测、"
            "不接管（不改它的沙箱）。")
    if not yes:
        verb = "清除例外、恢复 NoNewPrivileges=yes" if clear else \
            "放开 NoNewPrivileges（渲染为 no）"
        scope = ("、重渲染 unit 并重启服务" if installed
                 else "（服务未装 unit，只写清单，下次 install 时生效）")
        raise ConfirmationError(
            f"服务 {name} 将{verb}{scope}，MainPID 会变。"
            "请确认后用 --yes 重新执行。",
            safe_detail="请确认后用 --yes 重新执行。")
    if not installed:
        # 未装 unit：批准记录写进 broker，清单里的例外只是说明；
        # 下次 install 时 broker 按批准记录渲染。
        _apply_approval(backend or default_lifecycle_backend(ctx), name,
                        clear, reason)
        new_spec = _replace_spec(old_spec, sandbox=exception)
        records = manifest.load_manifest(ctx)
        for item in records:
            if item.name == name:
                item.spec = new_spec
        manifest.save_manifest(ctx, records)
        _emit(ctx, "service.sandbox_nnp_set", unit or f"airctl-{name}.service",
              {"service": name, "no_new_privileges": "yes" if clear else "no",
               "reason": reason, "applied": "manifest-only"})
        return {"name": name, "unit": unit or f"airctl-{name}.service",
                "applied": "manifest-only",
                "sandbox": None if exception is None
                else exception.as_dict(),
                "before": {"no_new_privileges":
                           "no" if old_spec.sandbox is not None else "yes"},
                "after": {"no_new_privileges": "yes" if clear else "no"}}
    backend = backend or default_lifecycle_backend(ctx)
    for method in ("read_unit", "show_unit", "install", "restart",
                   "status", "unit_hash", "approve_sandbox", "revoke_sandbox"):
        if not callable(getattr(backend, method, None)):
            raise ServiceManagerError(
                f"生命周期后端缺少重渲染需要的方法：{method}")
    before = backend.status(name)
    raw = backend.read_unit(unit)
    parsed = units_domain.parse_unit_service_section(raw.get("content", ""))
    live_argv = parsed.get("exec_start") or ()
    if not live_argv:
        raise ServiceManagerError(
            f"live unit {unit} 里没有 ExecStart，拒绝重渲染。")
    prefix = tuple(record.exec_start)
    if tuple(live_argv[:len(prefix)]) != prefix:
        raise ServiceManagerError(
            f"清单 exec_start 与 live unit {unit} 的 ExecStart 对不上"
            "（清单已漂移），拒绝重渲染；请先人工核对再决定。")
    target = Path(record.target)
    working = parsed.get("working_directory") or "."
    if working == str(target):
        working_rel = "."
    elif working.startswith(str(target) + "/"):
        working_rel = working[len(str(target)) + 1:]
    else:
        raise ServiceManagerError(
            f"live unit {unit} 的 WorkingDirectory {working} 不在"
            f"服务目标 {target} 之下，拒绝重渲染。")
    new_spec = ServiceSpec(
        name=record.name, target=record.target,
        user=old_spec.user, group=old_spec.group,
        directories=tuple(record.directories), exec_start=live_argv,
        working_directory=working_rel,
        environment_paths={**({"HOME": ".", "TMPDIR": "."}),
                           **(record.environment_paths or {})},
        restart=parsed.get("restart") or record.restart or "on-failure",
        auth_check=tuple(getattr(record, "auth_check", []) or ()),
        worker_dir=service_domain.effective_worker_dir(record),
        environment=_filtered_live_environment(parsed),
        ports=tuple(record.ports or ()),
        paths=tuple(record.paths or ()),
        containers=tuple(record.containers or ()),
        # 身份例外原样带上：komari-agent 是 ubuntu，没有 run_as
        # 时 broker 的运行身份检查会拒绝重渲染。
        run_as=old_spec.run_as,
        sandbox=exception,
    )
    # 清单用的 spec：只换 sandbox，exec_start 写为 live argv
    # 的非秘密前缀——渲染 spec（完整 argv，含秘密）永不进清单。
    public_prefix = units_domain.exec_start_public_prefix(live_argv)
    manifest_spec = _replace_spec(
        old_spec, sandbox=exception, exec_start=public_prefix,
        environment=_filtered_live_environment(parsed))
    has_secret = units_domain.exec_start_has_secret(live_argv)
    # 3) 先改 broker 里的批准记录，再重渲染 unit（broker 按记录渲染
    # NoNewPrivileges；失败时 broker 回滚 unit 文件，清单还没动）。
    old_reason = old_spec.sandbox.reason if old_spec.sandbox else reason
    _apply_approval(backend, name, clear, reason)
    try:
        result = backend.install(new_spec)
    except Exception as exc:
        raise ServiceManagerError(
            f"服务 {name}：重渲染 unit 失败：{exc}") from exc
    new_unit = result.get("unit", new_spec.unit_name)
    # 补偿：unit 已换沙箱，后续步骤（重启、清单保存）失败时把
    # 旧沙箱的渲染 spec（完整 live argv，只在内存里）装回去并
    # 重启，不留一半状态。绝不能用清单前缀 spec 补偿——前缀里
    # 没有秘密参数，装出来的 unit 会丢 -t，agent 连不上。
    tx = current_transaction()
    if tx is not None:
        old_render_spec = _replace_spec(new_spec, sandbox=None)

        def _undo_install():
            _apply_approval(backend, name, not clear, old_reason)
            backend.install(old_render_spec)
            backend.restart(name)

        tx.compensate(_undo_install, "恢复旧沙箱的 unit")
    # 4) 重启（新 NoNewPrivileges 只在新进程上生效），核对 active 与 MainPID 变化。
    from .service_manager import ServiceManager
    manager = ServiceManager(ctx, adapter=backend)
    restarted = manager.restart(name)
    after = backend.status(name)
    if after.get("ActiveState") != "active":
        raise ServiceManagerError(
            f"服务 {name}：重渲染后重启未进入 active"
            f"（{after.get('ActiveState')}/{after.get('SubState')}）。")
    if after.get("MainPID") and before.get("MainPID") and \
            after.get("MainPID") == before.get("MainPID"):
        raise ServiceManagerError(
            f"服务 {name}：重启后 MainPID 未变（仍是 "
            f"{before.get('MainPID')}），新沙箱未生效。")
    # 5) 更新清单（manifest_spec：sandbox 已换，exec_start
    # 仍是非秘密前缀；秘密只活在 unit 里）。
    records = manifest.load_manifest(ctx)
    for item in records:
        if item.name == name:
            item.spec = manifest_spec
            item.unit_hash = _unit_hash(backend, new_unit)
            item.environment = dict(manifest_spec.environment)
            item.exec_start_has_secret = has_secret
            item.status = "active"
    manifest.save_manifest(ctx, records)
    _emit(ctx, "service.sandbox_nnp_set", new_unit,
          {"service": name,
           "no_new_privileges": "yes" if clear else "no",
           "reason": reason, "applied": "re-rendered"})
    return {
        "name": name,
        "unit": new_unit,
        "applied": "re-rendered",
        "sandbox": None if exception is None else exception.as_dict(),
        "before": {"no_new_privileges":
                   "no" if old_spec.sandbox is not None else "yes",
                   "main_pid": before.get("MainPID"),
                   "active_state": before.get("ActiveState")},
        "after": {"no_new_privileges": "yes" if clear else "no",
                  "main_pid": after.get("MainPID"),
                  "active_state": after.get("ActiveState")},
        "restart": restarted,
        "unit_hash": _unit_hash(backend, new_unit),
    }
