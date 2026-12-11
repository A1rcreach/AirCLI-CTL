"""观测数据模型与纯函数 diff；不碰 I/O，不 import platform。

期望状态（清单）与实际状态（probe 结果）在这里对账，输出 drift。
"""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .known_services import known_system_service

# 不属于服务的已知基础设施目录：airctl 自己的控制面和 env 工具链目录。
# 它们出现在 .system/ 的扫描里，但不是服务，不产生 drift。
KNOWN_INFRA_DIRS = (".system/airctl", ".system/env")


@dataclass
class ServiceState:
    name: str
    kind: str
    target: str
    status: str = "installed"  # 清单登记状态
    dirs: list = field(default_factory=list)
    ports_declared: list = field(default_factory=list)
    ports_live: list = field(default_factory=list)
    pid: int | None = None
    unit_state: str = "未配置"  # 没有配 unit 的记录就是"未配置"，不是"未确定"
    container_state: str = "未确定"
    last_seen: str = ""
    # Phase 22：per-service 运行身份例外（只记例外用户；空表示
    # 以管理用户/组运行）。进 observed.json 快照，与清单一致。
    run_as: str = ""
    # Phase 23：per-service 沙箱例外（只记 NoNewPrivileges 的值；
    # 空表示默认 yes，"no" 表示有例外）。进 observed.json 快照，
    # 与清单一致。
    no_new_privileges: str = ""


@dataclass(frozen=True)
class Listener:
    port: int
    address: str
    process: str | None = None
    pid: int | None = None
    service: str | None = None


@dataclass(frozen=True)
class DriftItem:
    kind: str  # unregistered_dir | missing_dir | port_mismatch
               # | unknown_listener | unattributed_listener
               # | undeclared_port | unregistered_container
               # | ssh_perms | unregistered_key | missing_key
               # | unregistered_unit | unregistered_external_unit
               # | missing_unit | unit_changed | unit_not_loaded
               # | unit_inactive | restart_loop | sshd_config_changed
    severity: str  # info | warn | error
    service: str | None
    detail: str


@dataclass(frozen=True)
class SystemService:
    """已认出的系统自带服务监听：只说明，不算 drift。

    进程名和端口必须同时对上已知系统服务表（见 known_services）。
    """
    port: int
    address: str
    process: str
    description: str


def container_record(name, records):
    """容器名对应哪个清单记录：只认显式登记的 containers 字段。

    旧的按 compose 项目名前缀推断（`gateway-*` 归到 gateway）已删掉：
    推断解释不了 mcs-frontend/mcs-backend 这种名字，也会把同名项目下
    不属于该记录的容器归进来。status 和 audit 共用这一处，不许各写一套。
    """
    for record in records:
        if name in (record.containers or []):
            return record
    return None


def diff_directories(root, records, scanned):
    """对照清单 target 与扫描到的目录。

    scanned 是 fs_probe.scan_service_dirs 的 (kind, name, path) 列表。
    只对根目录下的 target 查缺失——target 在根外的记录（如系统工具）
    不参与此项对照。
    """
    root = Path(root)
    targets = {item.target for item in records}
    drift = []
    scanned_paths = set()
    for _kind, _name, path in scanned:
        scanned_paths.add(path)
        try:
            rel = Path(path).relative_to(root).as_posix()
        except ValueError:
            continue
        if rel in KNOWN_INFRA_DIRS:
            continue
        if path not in targets:
            drift.append(DriftItem("unregistered_dir", "warn", None,
                                   f"目录 {path} 未在清单登记。"))
    for record in records:
        target = Path(record.target)
        try:
            target.relative_to(root)
        except ValueError:
            continue  # target 在根外（如系统工具），不查缺失
        if record.target and record.target not in scanned_paths:
            drift.append(DriftItem("missing_dir", "error", record.name,
                                   f"清单登记的目录缺失：{record.target}。"))
    return drift


def attribute_listener(listener, records, containers, unit_pids):
    """单个监听端口归属哪个服务，返回 (服务名或 None, 归属方式)。

    优先级：unit 主进程号 → 容器主进程号（host 网络容器）→
    docker-proxy 端口在某容器的 published 端口里 → 端口在某记录
    的申报 ports 里。归属方式决定 diff 时要不要报 undeclared_port：
    经容器 published 端口对上的，端口由容器自己声明，不算未申报。
    """
    if listener.pid is not None:
        for unit, pid in unit_pids.items():
            if pid is not None and pid == listener.pid:
                for record in records:
                    if record.service_unit == unit:
                        return record.name, "unit_pid"
        for container in containers:
            if container.pid is not None and container.pid == listener.pid:
                record = container_record(container.name, records)
                if record is not None:
                    return record.name, "container_pid"
    if listener.process == "docker-proxy":
        for container in containers:
            if listener.port in container.published_ports:
                record = container_record(container.name, records)
                if record is not None:
                    return record.name, "container_port"
    for record in records:
        if str(listener.port) in [str(p) for p in record.ports]:
            return record.name, "declared_port"
    return None, None


def attribute_listeners(listeners, records, containers, unit_pids):
    """整批监听端口归属，返回 [(listener, 服务名或 None, 归属方式)]。

    先对每个端口跑 attribute_listener，再做第二遍：同一进程（进程名 +
    PID 都相同）监听的多个端口属于同一个服务——例如 Caddy 的 :320
    靠申报端口归属到 gateway，它的 admin 口 :2019 靠同一进程跟过去，
    不需要 docker 也能归属。第二遍只补归属，不推翻第一遍的结果。
    """
    attributed = [(listener,
                   *attribute_listener(listener, records, containers, unit_pids))
                  for listener in listeners]
    by_process = {}
    for listener, service, via in attributed:
        if service is not None and listener.pid is not None:
            by_process.setdefault((listener.process, listener.pid), service)
    result = []
    for listener, service, via in attributed:
        if service is None and listener.pid is not None:
            inherited = by_process.get((listener.process, listener.pid))
            if inherited is not None:
                result.append((listener, inherited, "same_process"))
                continue
        result.append((listener, service, via))
    return result


def diff_ports(records, listeners, containers, unit_pids, docker_available=True):
    """对照申报端口与实测监听。

    docker_available 为 False（当前用户无 Docker 权限）时，docker-proxy
    的监听端口无法确认归属：报 info 级 unattributed_listener，不叫
    unknown_listener，也不报 warn——"看不见"和"确实没人认领"是两回事。
    去重按 (地址, 端口)：同一端口不同地址是两个监听，都要列出来。
    """
    drift = []
    by_name = {record.name: record for record in records}
    attributed = attribute_listeners(listeners, records, containers, unit_pids)
    for record in records:
        live_ports = {listener.port for listener, service, _via in attributed
                      if service == record.name}
        for port in record_ports(record):
            if port not in live_ports:
                drift.append(DriftItem(
                    "port_mismatch", "warn", record.name,
                    f"申报端口 {port} 未在监听（服务可能未运行）。"))
    seen_unknown = set()
    seen_unattributed = set()
    seen_undeclared = set()
    for listener, service, via in attributed:
        if service is None:
            description = known_system_service(listener.process, listener.port)
            if description is not None:
                continue  # 已认出的系统自带服务：只说明，不算 drift
            key = (listener.address, listener.port)
            if not docker_available and listener.process == "docker-proxy":
                if key not in seen_unattributed:
                    seen_unattributed.add(key)
                    drift.append(DriftItem(
                        "unattributed_listener", "info", None,
                        f"端口 {listener.port}（{listener.address}）正在监听，"
                        f"进程为 docker-proxy；当前用户无 Docker 访问权限，"
                        f"无法确认归属。"))
            elif key not in seen_unknown:
                seen_unknown.add(key)
                drift.append(DriftItem(
                    "unknown_listener", "info", None,
                    f"端口 {listener.port}（{listener.address}）正在监听，"
                    f"未对应任何已登记服务"
                    f"（进程：{listener.process or '未知'}）。"))
        elif via in ("unit_pid", "container_pid", "same_process"):
            declared = set(record_ports(by_name[service]))
            key = (service, listener.address, listener.port)
            if listener.port not in declared and key not in seen_undeclared:
                seen_undeclared.add(key)
                drift.append(DriftItem(
                    "undeclared_port", "info", service,
                    f"端口 {listener.port} 属于 {service}，但未在清单申报。"))
    return drift


def collect_system_services(listeners, records, containers, unit_pids):
    """从未归属到清单服务的监听里，认出系统自带服务。

    只收 (进程名, 端口) 同时对上已知系统服务表的监听；认不出的
    不收进这里，继续由 diff_ports 报 unknown_listener。去重按
    (地址, 端口)：同一服务多个监听地址各列一条。
    """
    attributed = attribute_listeners(listeners, records, containers, unit_pids)
    found = []
    seen = set()
    for listener, service, _via in attributed:
        if service is not None:
            continue
        description = known_system_service(listener.process, listener.port)
        if description is None:
            continue
        key = (listener.address, listener.port)
        if key in seen:
            continue
        seen.add(key)
        found.append(SystemService(port=listener.port, address=listener.address,
                                   process=listener.process,
                                   description=description))
    return found


def record_ports(record):
    ports = []
    for port in record.ports:
        try:
            ports.append(int(port))
        except (TypeError, ValueError):
            continue
    return ports


def diff_containers(records, containers):
    """对照 docker 容器与清单。归属只认 containers 字段（见 container_record）。"""
    drift = []
    for container in containers:
        if container_record(container.name, records) is None:
            drift.append(DriftItem(
                "unregistered_container", "warn", None,
                f"容器 {container.name}（{container.image}）未在清单登记。"))
    return drift


def diff_spec_generation(records):
    """Phase 16 R-06：spec 改了、观测还没处理到的 drift。

    generation != observed_generation 的记录各报一条 spec_not_applied
    （warn）。纯函数：只读 generation，不改任何东西；observed_generation
    的推进由 observer 在确认“除此之外无其他 drift”后经 save_status 写。
    """
    drift = []
    for record in records:
        generation = getattr(record, "generation", 1)
        observed = getattr(record, "observed_generation", 0)
        if generation != observed:
            drift.append(DriftItem(
                "spec_not_applied", "warn", record.name,
                f"服务 {record.name} 的 spec 已改到 generation "
                f"{generation}，观测只处理到 {observed}（期望尚未生效）。"))
    return drift


def build_service_states(records, listeners, containers, unit_states,
                         docker_status="available"):
    """给每个清单记录拼实时状态。

    docker_status：available（docker 可用）| permission（当前用户无
    Docker 权限）| missing（docker 命令不可用）。docker 被跳过时容器
    状态写"未检查（无 Docker 权限）"或"未检查（docker 不可用）"，不要
    写"未配置"——没配和没查是两回事；docker 可用但没对上容器时写"未确定"。
    dirs 合并时保序去重：target 和 paths 里的同一条目录只出现一次。
    """
    states = []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    unit_pids = {unit: state.pid for unit, state in unit_states.items()}
    attributed = attribute_listeners(listeners, records, containers, unit_pids)
    for record in records:
        live_ports = sorted({listener.port for listener, service, _via in attributed
                             if service == record.name})
        pid = None
        unit_state = "未配置"
        if record.service_unit and record.service_unit in unit_states:
            unit_state = unit_states[record.service_unit].active_state
            pid = unit_states[record.service_unit].pid
        if docker_status == "permission":
            container_state = "未检查（无 Docker 权限）"
        elif docker_status == "missing":
            container_state = "未检查（docker 不可用）"
        else:
            container_state = "未确定"
            for container in containers:
                if container.name in (record.containers or []):
                    container_state = "running" if container.running else "exited"
                    if pid is None:
                        pid = container.pid
        dirs = []
        for path in [record.target] + list(record.paths) + [
                d.path if hasattr(d, "path") else d.get("path", "")
                for d in record.directories]:
            if path and path not in dirs:
                dirs.append(path)
        # Phase 22：运行身份例外只从清单 spec 里读（观测不猜身份）；
        # 老记录/测试替身没有 spec 段时按无例外处理。
        run_as = ""
        spec = getattr(record, "spec", None)
        exc = getattr(spec, "run_as", None) if spec is not None else None
        if exc is not None:
            run_as = getattr(exc, "user", "") or ""
        # Phase 23：沙箱例外同样只从清单 spec 里读；无例外时为空
        # （默认 NoNewPrivileges=yes），有例外时记 "no"。
        no_new_privileges = ""
        sandbox = getattr(spec, "sandbox", None) \
            if spec is not None else None
        if sandbox is not None and sandbox.no_new_privileges is False:
            no_new_privileges = "no"
        states.append(ServiceState(
            name=record.name, kind=record.kind, target=record.target,
            status=record.status, dirs=dirs,
            ports_declared=[str(p) for p in record.ports],
            ports_live=live_ports, pid=pid, unit_state=unit_state,
            container_state=container_state, last_seen=now,
            run_as=run_as, no_new_privileges=no_new_privileges))
    return states


def build_snapshot(states, listeners, drift, degraded, version=1,
                   system_services=(), ssh=None, units=None, events=None,
                   privileged_reads=(), audit=None):
    """生成快照 dict（可直接写 observed.json）。

    ssh/units 是 Phase 1 新增的段（见 docs/ARCHITECTURE-ssh-systemd.md
    §5.4）：ssh 只存指纹不存公钥全文，units 只存 unit 名与状态，
    不存 ExecStart 全文。旧调用不传这两个参数时取空默认值。
    events 是 Phase 6 新增的派生摘要段（见设计 §8）：只含日志条数
    与待处理告警数，不替代 drift——status / audit 的直接探测路径
    仍是权威读路径，快照里的 events 段只是给上层（服务/前端）用的
    派生视图。
    privileged_reads 是 Phase 14 新增的段：本轮观测经特权通道
    （_privileged helper，白名单只读动作）读过的全局资源，每项
    {action, resource, outcome}——提权使用情况的记录，见设计 §14。
    读探针不进审计日志（Phase 9 的读不审规则），每轮观测的提权
    就记在这里，不逐条记、不淹没日志。
    audit 是 Phase 13 新增的缺口摘要段（见设计 §13）：日志内缺口
    事件数 + 落点文件里的双失败数 + 各自最后一次的时间与原因；
    log_readable=False 表示读不到日志、计数未知（不编零）。
    """
    return {
        "version": version,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "services": [asdict(state) for state in states],
        "listeners": [asdict(listener) for listener in listeners],
        "drift": [asdict(item) for item in drift],
        "system_services": [asdict(item) for item in system_services],
        "degraded": list(degraded),
        "ssh": ssh if ssh is not None else {"users": [], "sshd": None},
        "units": list(units) if units is not None else [],
        "events": events if events is not None else {
            "schema_version": 1, "log_events": 0, "open_alerts": 0,
            "alerts": []},
        "privileged_reads": [dict(item) for item in privileged_reads],
        "audit": audit if audit is not None else {
            "gap_events": 0, "gap_event_last_at": None,
            "gap_event_last_reason": None, "unrecorded_gaps": 0,
            "unrecorded_last_at": None, "unrecorded_last_reason": None,
            "total_gaps": 0, "log_readable": True},
    }
