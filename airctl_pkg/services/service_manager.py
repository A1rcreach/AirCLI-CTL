"""服务层统一接入面（L3，Phase 7）；生命周期执行只走 LifecycleBackend SPI。

Phase 3（设计 docs/ARCHITECTURE-ssh-systemd.md §4）：
- install 前过认证前置检查（auth_check，见 services/service_auth.py，
  唯一实现；registration.apply 也调它）；
  启用后核对 live 状态再写清单，失败回滚 unit 并恢复清单。
- start/stop/restart 前后都核对 live 状态，清单 status 只在核对后更新。
- remove 保留服务记录（只清 service_unit/unit_origin/unit_hash，
  状态回 installed），不删记录——旧行为删整条记录是错的。
- 外部 unit（service_unit 不是 airctl-*，如 1panel-core.service）
  一律拒绝生命周期操作：只观测，不接管。
- restart_loop：累计 NRestarts >= 5 是后备判定；journal 可用时以
  10 分钟窗口内启动次数 >= 5 为准（暂定阈值，设计 Q7 未决）。

Phase 7（设计 §9）：ServiceManager 只依赖 LifecycleBackend（构造注入，
默认 systemd 插件）；状态转移先过 domain/service.py 的状态机；
exec_start 含已脱敏秘密的记录（exec_start_has_secret）拒绝从清单
直接 install——清单里没有秘密，从清单重建会丢秘密，须走收编迁移。
"""
import time

from ..domain import kinds
from ..platform import manifest_store as manifest
from ..domain import service as service_domain
from ..domain import systemd_units as units_domain
from ..domain.errors import ServiceManagerError, StorageError
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..events.services import emitter as events_emitter
from ..plugins import default_lifecycle_backend
from . import service_auth
from .transaction import current_transaction, transactional

_MANAGED_PREFIX = "airctl-"
_VERIFY_POLLS = 5
_VERIFY_INTERVAL_S = 2


def backend_unit_hash(backend, unit):
    """unit 文件 sha256：后端可选能力（systemd 后端经 broker 读，含秘密的
    unit 是 0600，ops 自己读不到）；没有该能力的后端记空串。"""
    unit_hash = getattr(backend, "unit_hash", None)
    value = unit_hash(unit) if callable(unit_hash) else ""
    return value if isinstance(value, str) else ""


class ServiceManager:
    """Service 核心的生命周期入口：只依赖 LifecycleBackend SPI。

    adapter（后端）由构造注入；缺省时取默认的 systemd 插件。
    测试注入 fake backend，不必碰 systemctl。
    """

    def __init__(self, ctx, adapter=None):
        self.ctx = ctx
        self.adapter = adapter or default_lifecycle_backend(ctx)
        if not service_domain.is_lifecycle_backend(self.adapter):
            raise ServiceManagerError("生命周期后端必须实现 LifecycleBackend。")

    # -- 记录与守卫 -------------------------------------------------
    def _record(self, name):
        name = validate_instance_name(name)
        record = next((item for item in manifest.load_manifest(self.ctx)
                       if item.name == name), None)
        if record is None:
            raise StorageError(f"没有登记的服务：{name}")
        return record

    def _registered(self, name):
        """已登记、可走 systemd 生命周期的托管服务记录。

        拒绝：未登记、类别不支持 systemd、service_unit 为空（未安装）、
        service_unit 不是 airctl-*（外部 unit，只观测，不接管）。
        """
        record = self._record(name)
        if not kinds.supports_systemd(record.kind):
            raise StorageError(f"没有登记的 systemd 服务：{name}")
        if not record.service_unit:
            raise StorageError(f"服务 {name} 尚未配置 ExecStart/systemd unit。")
        if not record.service_unit.startswith(_MANAGED_PREFIX):
            raise StorageError(
                f"服务 {name} 的 unit {record.service_unit} 是外部 unit，"
                "airctl 只观测、不接管（不启停、不删除）。")
        return record

    def _unit_file_hash(self, unit):
        return backend_unit_hash(self.adapter, unit)

    def _unit_hash(self, name):
        return self._unit_file_hash(f"airctl-{name}.service")

    def _live(self, name):
        return self.adapter.status(name)

    def _verify_active(self, name, want_active=True):
        """轮询 live 状态；返回 (ok, 最后一次 status dict)。"""
        last = {}
        for _ in range(_VERIFY_POLLS):
            try:
                last = self._live(name)
            except Exception:
                last = {}
            active = last.get("ActiveState") == "active"
            if active == want_active:
                return True, last
            time.sleep(_VERIFY_INTERVAL_S)
        return False, last

    def _save(self, records):
        try:
            manifest.save_manifest(self.ctx, records)
        except Exception as exc:
            raise StorageError(f"清单写入失败：{exc}") from exc

    def _set_status(self, record, status):
        records = manifest.load_manifest(self.ctx)
        for item in records:
            if item.name == record.name:
                item.status = status
        self._save(records)

    def _emit_lifecycle(self, record, kind, active_state=None):
        """生命周期写操作成功后记一笔事件（Phase 6，附加通知）。

        emit 永不抛异常、事件记不上不影响业务返回值；直接调用
        仍是命令本身的执行路径，事件不替代返回值。
        """
        payload = {"service": record.name, "unit": record.service_unit}
        if active_state is not None:
            payload["active_state"] = active_state
        events_emitter.emit(self.ctx, source="systemd", kind=kind,
                            severity="info", subject=record.service_unit,
                            payload=payload)

    # -- 认证前置检查（设计 §4.4a，唯一实现在 services/service_auth） --
    def _check_auth(self, record):
        service_auth.check_service_auth(
            getattr(record, "auth_check", []), record.name)

    # -- 生命周期 ---------------------------------------------------
    @transactional("service.install")
    def install(self, name, plan_only=False):
        """显式从清单中的已确认规格安装并启动 unit；迁移本身不会调用此方法。

        Phase 10 R-04：校验通过后生成带 hash 的 plan 并打印；--plan
        （plan_only）时只打印 plan 就返回，不跑认证检查、不装 unit、
        不写清单；正常执行时在调 adapter 安装前重算 live 摘要，
        plan 过期就拒绝。

        Phase 16 R-08：包进 @transactional——adapter 安装成功后，
        verify 失败或清单保存失败时补偿动作删掉刚装的 unit，不留
        “unit 已装、清单没记”的一半状态（替代以前的手写回滚）。

        Phase 16 R-11：入口先跑校验链 `service.install`（服务名，
        纯校验），再碰清单。
        """
        from ..domain.validation_chain import run_chain
        run_chain("service.install", {"name": name})
        record = self._record(name)
        if not kinds.supports_systemd(record.kind):
            raise StorageError(f"没有登记的 systemd 服务：{name}")
        if record.service_unit:
            raise StorageError(f"服务 {name} 已登记 systemd unit：{record.service_unit}")
        service_domain.validate_transition(record.status, "install")
        if not record.exec_start:
            raise ServiceManagerError(f"服务 {name} 未登记 ExecStart，无法安装 systemd unit。")
        if getattr(record, "exec_start_has_secret", False):
            # 清单里没有秘密：这条记录的 live ExecStart 含已脱敏的秘密参数
            # （如收编的 komari-agent 的 -t 参数），从清单重建会丢秘密、装出一个无法认证的 unit。须走 `service adopt` 从 live unit
            # 重新收编，或手工处理秘密，不静默装一个坏 unit。
            raise ServiceManagerError(
                f"服务 {name} 的 ExecStart 含清单外的秘密参数（已脱敏），"
                "不能从清单直接安装；请用 `airctl service adopt "
                f"{name}` 从 live unit 重新收编。")
        from . import planner
        plan = planner.build_service_install_plan(self.ctx, name, self._unit_file_hash)
        planner.print_plan(plan)
        if plan_only:
            return plan.as_dict()
        self._check_auth(record)
        environment_paths = {"HOME": ".", "TMPDIR": ".", **(record.environment_paths or {})}
        spec = ServiceSpec(
            name=record.name, target=record.target,
            user=record.user or self.ctx.user, group=record.group or self.ctx.group,
            directories=tuple(record.directories), exec_start=tuple(record.exec_start),
            working_directory=record.working_directory,
            environment_paths=environment_paths,
            restart=getattr(record, "restart", "on-failure") or "on-failure",
            auth_check=tuple(getattr(record, "auth_check", []) or ()),
            worker_dir=service_domain.effective_worker_dir(record),
            environment=dict(getattr(record, "environment", {}) or {}),
            # Phase 22：清单里已有的运行身份例外原样带进规格；没有
            # 例外时 run_as=None，安装仍按管理用户/组走默认规则。
            run_as=getattr(record.spec, "run_as", None),
            # Phase 23：清单里已有的沙箱例外原样带进规格；没有例外
            # 时 sandbox=None，重装仍按默认 NoNewPrivileges=yes 渲染，
            # 不会悄悄丢掉已批准的例外。
            sandbox=getattr(record.spec, "sandbox", None),
        )
        # apply 前的 TOCTOU 检查：plan 生成后记录或磁盘 unit 变了就拒绝。
        _live_hash, _before = planner.service_install_live_hash(self.ctx, name, self._unit_file_hash)
        planner.check_plan_fresh(plan, _live_hash)
        result = self.adapter.install(spec)
        # 补偿：unit 已装，后续步骤（verify、清单保存）失败时删掉它。
        tx = current_transaction()
        if tx is not None:
            tx.compensate(lambda: self.adapter.remove(name),
                          "删除新装的 unit")
        ok, live = self._verify_active(name, want_active=True)
        if not ok:
            raise ServiceManagerError(
                f"服务 {name} 安装后未进入 active 状态"
                f"（{live.get('ActiveState')}/{live.get('SubState')}），"
                "已触发回滚删除 unit，清单未变。")
        records = manifest.load_manifest(self.ctx)
        for item in records:
            if item.name == name:
                item.service_unit = result.get("unit", spec.unit_name)
                item.unit_origin = "managed"
                item.unit_hash = self._unit_hash(name)
                item.health = {"type": "process"}
                item.status = "active"
                item.user, item.group = spec.user, spec.group
                item.environment_paths = dict(spec.environment_paths)
                item.environment = dict(spec.environment)
        # 清单保存失败：异常直接抛，@transactional 的补偿删掉刚装的
        # unit（以前是手写回滚；回滚本身失败时报 TransactionRollbackError）。
        manifest.save_manifest(self.ctx, records)
        self._emit_lifecycle(record, "systemd.unit_installed",
                             live.get("ActiveState"))
        return {**result, "active_state": live.get("ActiveState"),
                "unit_hash": self._unit_hash(name)}

    def start(self, name, mode="replace"):
        record = self._registered(name)
        service_domain.validate_transition(record.status, "start")
        mode = service_domain.validate_job_mode(mode)
        result = self.adapter.start(record.name, mode=mode)
        ok, live = self._verify_active(record.name, want_active=True)
        if not ok:
            raise ServiceManagerError(
                f"服务 {name} 启动后未进入 active 状态"
                f"（{live.get('ActiveState')}/{live.get('SubState')}）。")
        self._set_status(record, "active")
        self._emit_lifecycle(record, "systemd.unit_started",
                             live.get("ActiveState"))
        return {**result, "active_state": live.get("ActiveState")}

    def stop(self, name, mode="replace"):
        record = self._registered(name)
        service_domain.validate_transition(record.status, "stop")
        mode = service_domain.validate_job_mode(mode)
        result = self.adapter.stop(record.name, mode=mode)
        ok, live = self._verify_active(record.name, want_active=False)
        if not ok:
            raise ServiceManagerError(
                f"服务 {name} 停止后仍在 {live.get('ActiveState')}"
                f"/{live.get('SubState')}。")
        self._set_status(record, "stopped")
        self._emit_lifecycle(record, "systemd.unit_stopped",
                             live.get("ActiveState"))
        return {**result, "active_state": live.get("ActiveState")}

    def restart(self, name, mode="replace"):
        record = self._registered(name)
        service_domain.validate_transition(record.status, "restart")
        mode = service_domain.validate_job_mode(mode)
        result = self.adapter.restart(record.name, mode=mode)
        ok, live = self._verify_active(record.name, want_active=True)
        if not ok:
            raise ServiceManagerError(
                f"服务 {name} 重启后未进入 active 状态"
                f"（{live.get('ActiveState')}/{live.get('SubState')}）。")
        self._set_status(record, "active")
        self._emit_lifecycle(record, "systemd.unit_restarted",
                             live.get("ActiveState"))
        return {**result, "active_state": live.get("ActiveState")}

    def disable(self, name):
        """只禁用自启，不停服务。"""
        record = self._registered(name)
        service_domain.validate_transition(record.status, "disable")
        result = self.adapter.disable(record.name)
        self._emit_lifecycle(record, "systemd.unit_disabled")
        return result

    def status(self, name):
        record = self._registered(name)
        live = self._live(record.name)
        try:
            n_restarts = int(live.get("NRestarts", "0") or 0)
        except ValueError:
            n_restarts = 0
        loop = units_domain.is_restart_loop(n_restarts)
        window_count = None
        if n_restarts >= 1:
            # journal 可用时以 10 分钟窗口为准（暂定阈值，Q7 未决）；
            # 读不到 journal 时退回累计值判定。
            try:
                journal = self.adapter.logs(record.name, lines=200,
                                            since="10 minutes ago")
                window_count = units_domain.count_started_in_window(
                    journal.get("lines", ""))
                loop = window_count >= units_domain.RESTART_LOOP_WINDOW_THRESHOLD
            except Exception:
                pass
        return {**live, "n_restarts": n_restarts, "restart_loop": loop,
                "restart_loop_window_starts": window_count,
                "restart_loop_threshold": units_domain.RESTART_LOOP_THRESHOLD,
                "restart_loop_window_minutes": units_domain.RESTART_LOOP_WINDOW_MINUTES,
                "restart_loop_provisional": True}

    def logs(self, name, lines=50):
        record = self._registered(name)
        return self.adapter.logs(record.name, lines=lines)

    def remove(self, name):
        """停止并移除 unit；服务记录保留，状态回 installed。"""
        record = self._registered(name)
        service_domain.validate_transition(record.status, "remove")
        result = self.adapter.remove(record.name)
        records = manifest.load_manifest(self.ctx)
        for item in records:
            if item.name == name:
                item.service_unit = ""
                item.unit_origin = ""
                item.unit_hash = ""
                item.health = {}
                item.status = "installed"
        self._save(records)
        self._emit_lifecycle(record, "systemd.unit_removed")
        return {**result, "record_kept": True}
