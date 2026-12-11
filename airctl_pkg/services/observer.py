"""唯一编排点：跑 probes → join 清单 → 生成快照 + drift 报告。

只读：不安装、不改配置、不启停服务。快照写入失败只记一条
降级说明，不让整个 status 命令失败。
"""
import json

from .. import settings
from ..platform import manifest_store as manifest_mod
from ..domain import observed
from ..events.services import emitter as events_emitter
from ..events.services import event_projection as event_projection
from ..log.infrastructure.unified_log import (
    UnifiedLog,
    log_path_for,
    read_unrecorded_gaps,
)
from ..platform import fs
from ..platform.probes import docker_probe, fs_probe, net_probe, systemd_probe
from . import ssh_discovery, systemd_discovery


def collect_status(ctx):
    """跑一遍观测，返回快照 dict（见 observed.build_snapshot）。"""
    records = manifest_mod.load_manifest(ctx)
    scanned = fs_probe.scan_service_dirs(ctx.root)
    net = net_probe.collect(ctx)
    docker = docker_probe.collect(ctx)
    unit_states = {}
    for record in records:
        if record.service_unit:
            unit_states[record.service_unit] = systemd_probe.unit_state(
                record.service_unit)
    unit_pids = {unit: state.pid for unit, state in unit_states.items()}
    listeners = []
    for item, service, _via in observed.attribute_listeners(
            net.listeners, records, docker.containers, unit_pids):
        listeners.append(observed.Listener(port=item.port, address=item.address,
                                           process=item.process, pid=item.pid,
                                           service=service))
    states = observed.build_service_states(records, listeners,
                                           docker.containers, unit_states,
                                           docker_status=docker.reason)
    drift = []
    drift.extend(observed.diff_directories(ctx.root, records, scanned))
    drift.extend(observed.diff_ports(records, listeners, docker.containers,
                                    unit_pids,
                                    docker_available=docker.available))
    drift.extend(observed.diff_containers(records, docker.containers))
    # Phase 16 R-06：spec 改了、观测还没处理到的 drift。先算 drift，
    # 再推进 observed_generation——本次快照仍报告 spec_not_applied，
    # 下一次观测时它消失。
    drift.extend(observed.diff_spec_generation(records))
    system_services = observed.collect_system_services(
        listeners, records, docker.containers, unit_pids)
    degraded = []
    if not net.complete and net.note:
        degraded.append(net.note)
    if not docker.available and docker.note:
        degraded.append(docker.note)
    # Phase 1：SSH 与 systemd 只读发现。两个模块互不调用，只在这里
    # 由 observer 编排、把结果拼进同一份快照。任一模块失败只记降级
    # 说明，不让整个 status 失败（发现失败 ≠ 服务有问题）。
    try:
        ssh_snapshot, ssh_drift, ssh_degraded = ssh_discovery.discover(ctx)
        drift.extend(ssh_drift)
        degraded.extend(ssh_degraded)
    except Exception as exc:
        ssh_snapshot = {"users": [], "sshd": None, "complete": False,
                        "drift": []}
        degraded.append(f"SSH 发现失败（{exc}），SSH 部分已跳过。")
    try:
        units_snapshot, unit_drift, unit_degraded = \
            systemd_discovery.discover(ctx, records)
        drift.extend(unit_drift)
        degraded.extend(unit_degraded)
    except Exception as exc:
        units_snapshot = []
        degraded.append(f"systemd unit 发现失败（{exc}），unit 部分已跳过。")
    # Phase 6：drift 变化才发事件（新出现 / 已消失），已存在的 drift
    # 不重复发。事件是附加的通知：status / audit 的直接探测结果
    # 本身不变，仍是权威读路径；事件日志只给告警投影与上层消费。
    # 同步失败只记降级说明，不让整个 status 失败。
    events_summary = {"schema_version": settings.EVENT_SCHEMA_VERSION,
                      "log_events": 0, "open_alerts": 0, "alerts": []}
    log_events = []
    try:
        events_emitter.sync_drift_events(ctx, drift)
        log_events, log_corrupt = events_emitter.list_events(ctx)
        events_summary = event_projection.events_summary(log_events)
    except Exception as exc:
        log_corrupt = 0
        degraded.append(f"事件日志同步失败（{exc}），告警投影可能不完整。")
    # Phase 13：审计缺口摘要进快照（observed.json 的 audit 段）。
    # 只读统一日志里的缺口事件 + 落点文件，不 import 审计包（Phase 9
    # 非侵入扫描禁 services/* import audit）；读不到时不编零，
    # 记 log_readable=False 并降级说明。Phase 19：确认记录也只读
    # 统一日志里的审计投影（动作名与 audit_service.GAP_ACK_ACTION
    # 同值，此处复述），已确认的缺口进 acknowledged 明细。
    try:
        unrecorded, _gap_corrupt = read_unrecorded_gaps(log_path_for(ctx))
        ack_entries, _ack_corrupt = UnifiedLog(log_path_for(ctx)).query(
            entry_kind="audit", action="audit.gap_acknowledge")
        acknowledgements = [{
            "gap_ref": entry.subject,
            "gap_at": (entry.after or {}).get("gap_at"),
            "acknowledged_at": entry.timestamp,
            "acknowledged_by": entry.invoked_by or entry.actor,
            "reason": entry.reason} for entry in ack_entries]
        audit_summary = event_projection.audit_gap_summary(
            log_events, unrecorded, corrupt=log_corrupt,
            acknowledgements=acknowledgements)
    except Exception as exc:
        audit_summary = {"gap_events": 0, "gap_event_last_at": None,
                         "gap_event_last_reason": None,
                         "unrecorded_gaps": 0, "unrecorded_last_at": None,
                         "unrecorded_last_reason": None, "total_gaps": 0,
                         "acknowledged_gaps": 0, "unacknowledged_gaps": 0,
                         "acknowledged": [], "unacknowledged": [],
                         "log_readable": False}
        degraded.append(f"审计缺口读取失败（{exc}），缺口数未知。")
    # Phase 14：提权使用情况的记录——读探针不进审计日志（Phase 9
    # 的读不审规则），每轮观测经特权通道读过的全局资源只记在快照
    # 的 privileged_reads 里（一次观测记一次，不逐条记），status
    # 打出来。特权写操作仍按写命令逐条进审计（command_span）。
    privileged_reads = []
    if net.via_privileged:
        privileged_reads.append({"action": "net.listen",
                                 "resource": "listening sockets",
                                 "outcome": "ok"})
    if docker.via_privileged:
        privileged_reads.append({"action": "docker.list_containers",
                                 "resource": "docker",
                                 "outcome": "ok"})
    # Phase 16 R-06：observed_generation 推进（observer 只写 status 段）。
    # 规则：某记录 generation 落后、且除 spec_not_applied 外没有其他
    # drift（目录/端口/容器/unit 都对得上），说明期望已生效，把
    # observed_generation 写到 generation。写失败只记降级说明，不让
    # 整个 status 失败；写的是 status 段，spec 段 md5 不变。
    try:
        _sync_observed_generation(ctx, records, drift)
    except Exception as exc:
        degraded.append(f"observed_generation 推进失败（{exc}），下次观测重试。")
    return observed.build_snapshot(states, listeners, drift, degraded,
                                   version=settings.OBSERVED_VERSION,
                                   system_services=system_services,
                                   ssh=ssh_snapshot, units=units_snapshot,
                                   events=events_summary,
                                   privileged_reads=privileged_reads,
                                   audit=audit_summary)


def _sync_observed_generation(ctx, records, drift):
    """Phase 16 R-06：把已生效的 spec 的 observed_generation 追上 generation。

    只对“除 spec_not_applied 外没有其他 drift”的记录写——目录/端口/
    容器/unit 任一处对不上，都说明期望还没完全生效，不推进。
    只写 status 段（save_status），spec 段不动。
    """
    other_drift = {item.service for item in drift
                   if item.kind != "spec_not_applied"}
    for record in records:
        generation = getattr(record, "generation", 1)
        observed = getattr(record, "observed_generation", 0)
        if generation == observed:
            continue
        if record.name in other_drift:
            continue
        manifest_mod.save_status(
            ctx, record.name, {"observed_generation": generation})


def write_snapshot(ctx, snapshot):
    """快照覆盖写到 inventory/observed.json，返回路径。

    Phase 10 R-02：与清单写共用同一把 manifest_lock——快照与清单
    是同一轮观测的一对写，串行化后不会出现“快照已更新、清单还在
    旧状态”的交叉窗口。
    """
    from ..platform import locking
    path = ctx.inventory / settings.OBSERVED_NAME
    with locking.manifest_lock(ctx):
        fs.atomic_write(path, json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
                        root=ctx.root, mode=settings.FILE_MODE_SHARED)
    return path
