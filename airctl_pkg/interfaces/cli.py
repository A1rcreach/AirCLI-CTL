"""唯一命令行入口（L4，Phase 7）：参数解析、上下文构造与用例分发。

只调 L3 用例（services/*）与 L1 特权分发入口（_privileged 内部
命令）；不直接读 domain/*（设计 §9.4 第 7 条）。ssh 命令经
UserService，list 经 listing，add 经 wizard + registration，
migrate 的归档规格恢复经 storage。

Phase 9：审计接线只活在 main() 的分发处（装记录器 + 用
command_span 包住写命令），见 audit/boundary.py；业务函数体
里没有任何审计代码（tests/test_phase9_audit.py 用源码扫描守住）。
"""
import argparse
import json
import shlex
import sys
import unicodedata
from pathlib import Path

from ..services import audit_service as audit_mod
from ..services import bootstrap as bootstrap_mod
from ..services import listing as listing_mod
from ..domain.errors import AirctlError, CommandError, ValidationError
from ..platform import privileges
from ..platform import privileged_ops
from ..services import installer as installer_mod
from ..services import lifecycle, service_manager, storage
from ..services import registration as registration_mod
from ..services import service_adoption as adoption_mod
from ..services import user as user_mod
from . import wizard


def cmd_status(ctx):
    from ..services import observer as observer_mod
    from ..services import ssh_discovery as ssh_disc
    snapshot = observer_mod.collect_status(ctx)
    try:
        snapshot_path = observer_mod.write_snapshot(ctx, snapshot)
    except Exception as exc:
        print(f"注：快照写入失败（{exc}），仅显示实时结果。")
        snapshot_path = None
    print("== 状态：清单登记与实时运行态对照 ==")
    for service in snapshot["services"]:
        declared = ", ".join(service["ports_declared"]) or "无"
        live = ", ".join(str(port) for port in service["ports_live"]) or "无"
        print(f"- {service['name']} ({service['kind']}, {service['status']})"
              f" -> {service['target']}")
        print(f"  申报端口：{declared}；实测端口：{live}；"
              f"unit：{service['unit_state']}；容器：{service['container_state']}")
        # Phase 22：运行身份例外要看得见，不静默。
        if service.get("run_as"):
            print(f"  运行身份：{service['run_as']}（例外，见清单 run_as）")
        # Phase 23：沙箱例外要看得见，不静默。
        if service.get("no_new_privileges"):
            print(f"  NoNewPrivileges：{service['no_new_privileges']}"
                  "（例外，见清单 sandbox）")
    ssh = snapshot.get("ssh") or {}
    print("== SSH ==")
    for line in ssh_disc.ssh_summary(ssh):
        print(f"  {line}")
    if not ssh.get("users"):
        print("  未读到 SSH 用户（见降级说明）。")
    units = snapshot.get("units") or []
    probed = [u for u in units if u.get("probed")]
    print(f"== systemd unit（{len(probed)} 个已查状态，"
          f"{len(units) - len(probed)} 个系统 unit 只列名）==")
    for unit in probed:
        origin = {"managed": "托管", "external": "外部",
                  "system": "系统"}.get(unit["origin"], unit["origin"])
        reload_note = "，需 daemon-reload" if unit.get("need_daemon_reload") else ""
        service = f"（{unit['service']}）" if unit.get("service") else ""
        print(f"  - {unit['unit']}（{origin}{service}）："
              f"{unit['load_state']}/{unit['active_state']}"
              f"{'/' + unit['sub_state'] if unit.get('sub_state') else ''}"
              f"{reload_note}")
    if not probed:
        print("  未查到 unit 状态（见降级说明）。")
    privileged_reads = snapshot.get("privileged_reads") or []
    if privileged_reads:
        print("== 特权读取（只读，经 _privileged helper，白名单动作）==")
        for item in privileged_reads:
            print(f"  - {item['action']}（{item['resource']}）：{item['outcome']}")
    drift = snapshot["drift"]
    if drift:
        print(f"== 差异（{len(drift)} 项）==")
        for item in drift:
            print(f"  ! [{item['severity']}] {item['kind']}: {item['detail']}")
    else:
        print("== 差异：无 ==")
    # Phase 13：审计缺口是警告段（只在有缺口时出现）：总数 + 最后
    # 一次缺口的时间与原因（日志内缺口事件与未能入链的缺口分开
    # 列）；缺口不影响业务操作本身，处理见 verify 与 health。
    audit = snapshot.get("audit") or {}
    if audit.get("total_gaps"):
        print(f"== 审计缺口（{audit['total_gaps']} 条，"
              f"已确认 {audit.get('acknowledged_gaps', 0)} 条，"
              f"未确认 {audit.get('unacknowledged_gaps', audit['total_gaps'])} 条）==")
        print(f"  ! 日志内缺口事件：{audit.get('gap_events', 0)} 条"
              + (f"，最后一次 {audit['gap_event_last_at']}："
                 f"{audit.get('gap_event_last_reason') or ''}"
                 if audit.get("gap_event_last_at") else ""))
        if audit.get("unrecorded_gaps"):
            print(f"  ! 未能入链的缺口：{audit['unrecorded_gaps']} 条"
                  f"（见 inventory/audit-gaps.jsonl）"
                  + (f"，最后一次 {audit['unrecorded_last_at']}："
                     f"{audit.get('unrecorded_last_reason') or ''}"
                     if audit.get("unrecorded_last_at") else ""))
        print("  缺口只说明审计记录丢了，业务操作本身已完成；"
              "详见 `airctl audit-log verify` 与 `airctl health`。")
    system_services = snapshot.get("system_services", [])
    if system_services:
        print(f"== 系统服务（{len(system_services)} 个，已认出，不算差异）==")
        for item in system_services:
            print(f"  - 端口 {item['port']}（{item['address']}）："
                  f"{item['process']}——{item['description']}")
    else:
        print("== 系统服务：无 ==")
    if snapshot["degraded"]:
        print("== 降级说明 ==")
        for note in snapshot["degraded"]:
            print(f"  ! {note}")
    if snapshot_path is not None:
        print(f"快照已写入：{snapshot_path}")
    return 0


def cmd_health(ctx):
    """Phase 13（精修 R-10 第一步）：机器可读的健康聚合（JSON）。

    只读，不写日志、不进审计。stdout 只有 JSON（供脚本解析）；
    总体 DOWN 时返回 1（链断 / 清单读不出），DEGRADED（有缺口 /
    锁模式不对）与 UP 都返回 0——DEGRADED 是报告，不是命令失败。

    Phase 16 R-10：薄壳——只调 api.health 并打印 JSON。
    """
    from ..interfaces import api as api_mod
    from ..services.health import health_status_is_down
    report = api_mod.health(ctx)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if health_status_is_down(report) else 0


def cmd_audit(ctx):
    print("== 审计：检查 AirCLI 登记与宿主机状态 ==")
    if not audit_mod.docker_available(ctx):
        print("注：当前用户没有 Docker 访问权限，容器检查已跳过。")
    problems = audit_mod.scan_strays(ctx)
    if not problems:
        print("审计通过：未发现未登记的 AirCLI unit 或明显异常路径。")
    else:
        print(f"发现 {len(problems)} 个问题：")
        for problem in problems:
            print(f"  ! {problem}")
    # Phase 6：事件投影是审计的补充视图，不是替代——直接检查
    # （scan_strays）仍是权威；这里只读事件日志，失败也不影响审计结果。
    try:
        from ..events.services import emitter as events_emitter
        from ..events.services import event_projection as projection
        events, corrupt = events_emitter.list_events(ctx)
        alerts = projection.rebuild_alerts(events)
        open_alerts = [a for a in alerts if a.status == "active"]
        print(f"== 事件（日志 {len(events)} 条"
              + (f"，{corrupt} 行损坏已跳过" if corrupt else "")
              + f"，待处理告警 {len(open_alerts)} 个）==")
        if not open_alerts:
            print("  无待处理告警。")
        for alert in open_alerts:
            print(f"  ! [{alert.severity}] {alert.kind} {alert.subject}："
                  f"×{alert.count}，{alert.first_seen} ~ {alert.last_seen}")
    except Exception as exc:
        print(f"注：事件投影读取失败（{exc}），审计的直接检查结果不受影响。")
    # Phase 11 R-05：统一日志摘要（只读，不改日志；读失败也不影响审计结果）。
    try:
        from ..audit.services import audit_service as audit_recorder
        result = audit_recorder.verify_log(ctx)
        chain = "通过" if result["ok"] else "未通过"
        print(f"== 统一日志（{result['count']} 条记录，hash 链{chain}"
              + (f"，{result['corrupt']} 行损坏已跳过" if result["corrupt"] else "")
              + "）==")
        if not result["ok"]:
            for error in result["errors"][:5]:
                print(f"  ! seq {error['seq']}：{error['problem']}")
    except Exception as exc:
        print(f"注：统一日志读取失败（{exc}），审计的直接检查结果不受影响。")
    return 0


def cmd_audit_log_list(ctx, args):
    """Phase 9 只读：列出审计记录（只审写操作与拒绝，不含读操作）。

    Phase 11 R-05：审计记录是统一日志上的投影，读统一日志、只取
    entry_kind="audit" 的条目。
    """
    from ..audit.services import audit_service as audit_recorder
    since = _parse_since(args.since) if getattr(args, "since", None) else None
    if getattr(args, "since", None) and since is None:
        return 1
    until = _parse_since(args.until) if getattr(args, "until", None) else None
    if getattr(args, "until", None) and until is None:
        return 1
    records, corrupt = audit_recorder.list_records(
        ctx, actor=args.actor, action=args.action, subject=args.subject,
        since=since, until=until, limit=args.limit)
    from ..log.infrastructure.unified_log import log_path_for
    if not records and not log_path_for(ctx).exists():
        print("暂无审计记录：统一日志不存在（尚未有写操作）。")
        return 0
    print(f"== 审计记录（{len(records)} 条"
          + (f"，{corrupt} 行损坏已跳过" if corrupt else "") + "）==")
    for record in records:
        print(f"- #{record.seq} {record.timestamp} [{record.outcome}] "
              f"{record.action} {record.subject or '—'}"
              f"（{record.id[:12]}，{record.actor}@{record.host or '?'}，"
              + (f"调用方 {record.invoked_by}，" if record.invoked_by else "")
              + f"来源 {record.source}）"
              + (f"：{record.reason}" if record.reason else ""))
    return 0


def cmd_audit_log_show(ctx, args):
    """Phase 9 只读：按 id（全长或 ≥8 字符前缀）显示一条审计记录的完整 JSON。

    迁移进来的记录额外带 origin（source="merged"、原文件、原 seq、
    原 record_hash），由统一日志条目直接带出——AuditRecord 本身
    不存迁移标记，投影不改模型。
    """
    from ..audit.services import audit_service as audit_recorder
    from ..log.infrastructure.unified_log import (
        UnifiedLog, log_path_for)
    record = audit_recorder.find_record(ctx, args.record_id)
    if record is None:
        print(f"未找到审计记录：{args.record_id}（id 不存在、前缀太短或命中多条）。")
        return 1
    data = record.to_dict()
    entry = UnifiedLog(log_path_for(ctx)).find_by_id(args.record_id)
    if entry is not None and entry.origin:
        data["origin"] = entry.origin
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_audit_log_verify(ctx):
    """Phase 9 只读：校验统一日志的 hash 链 + 计数 + 缺口事件数。

    Phase 11 R-05：校验对象是整条统一日志（审计 + 事件同一条链），
    不是只含审计记录的旧文件。链断 / 有损坏行时返回 1（供脚本判断）；
    只读，不改日志。
    """
    from ..audit.services import audit_service as audit_recorder
    from ..log.infrastructure.unified_log import log_path_for
    result = audit_recorder.verify_log(ctx)
    summary = audit_recorder.gap_summary(ctx)
    print(f"== 统一日志完整性（{log_path_for(ctx)}）==")
    print(f"记录数：{result['count']} 条"
          + (f"（seq {result['first_seq']} ~ {result['last_seq']}）"
             if result["count"] else ""))
    print(f"Hash 链：{'通过' if result['ok'] else '未通过'}")
    if result["corrupt"]:
        print(f"损坏行：{result['corrupt']} 行已跳过（日志本身未改写）。")
    # Phase 13：缺口可见（不只计数）：日志内缺口事件数 + 最后一次
    # 的时间与原因 + 未能入链的缺口数。缺口本身不改 verify 的退出
    # 码（链断 / 损坏行才返回 1）；缺口是警告，处理见设计文档 §13。
    if not summary["log_readable"]:
        print("审计缺口事件：统一日志不可读，未知。")
    else:
        print(f"审计缺口事件（airctl.audit_gap）：{summary['gap_events']} 条")
        if summary["gap_event_last_at"]:
            print(f"  最后一次缺口：{summary['gap_event_last_at']}："
                  f"{summary['gap_event_last_reason'] or ''}")
        if summary["unrecorded_gaps"]:
            print(f"  ! 未能入链的缺口：{summary['unrecorded_gaps']} 条"
                  "（见 inventory/audit-gaps.jsonl）")
            if summary["unrecorded_last_at"]:
                print(f"    最后一次：{summary['unrecorded_last_at']}："
                      f"{summary['unrecorded_last_reason'] or ''}")
        # Phase 19：总数永远是总数——verify 永不谎称“0 缺口”。
        # 已确认与未确认分开列：已确认的缺口事件仍在链上，只是
        # 不再算未处理问题（见 ADR-011）。
        print(f"审计缺口总数：{summary['total_gaps']} 条"
              f"（已确认 {summary['acknowledged_gaps']} 条，"
              f"未确认 {summary['unacknowledged_gaps']} 条）")
        for item in summary["acknowledged"]:
            print(f"  已确认：{item['ref']}（缺口于 {item['gap_at']}，"
                  f"{item.get('gap_action') or ''}）由 "
                  f"{item['acknowledged_by']} 于 "
                  f"{item['acknowledged_at']} 确认：{item['reason']}")
        for item in summary["unacknowledged"]:
            print(f"  ! 未确认：{item['ref']}（{item['at']}，"
                  f"{item.get('action') or ''}）：{item.get('reason') or ''}")
        if summary["total_gaps"]:
            print("  缺口只说明审计记录丢了，业务操作本身已完成；"
                  "未确认的缺口见 `airctl health`，确认见 "
                  "`airctl audit-log acknowledge --help`。")
    if result["errors"]:
        print(f"链错误（{len(result['errors'])} 项）：")
        for error in result["errors"]:
            print(f"  ! seq {error['seq']}（{error['id'][:12]}）："
                  f"{error['problem']}")
        return 1
    if result["corrupt"]:
        return 1
    return 0


def cmd_audit_log_backfill(ctx, args):
    """Phase 9：把统一日志里未入审计的写操作事件补记成审计记录。

    Phase 11 R-05：回填不再读另一份事件文件——事件与审计已在同一条
    日志里；回填只做“事件投影里有、审计投影里没有”的补记（例如审计
    订阅失败漏记的那几条），可重复跑（已入链的按 source_event_id 去重）。
    不编造时间戳与 actor（见设计 §10.5）。
    """
    from ..audit.services import audit_service as audit_recorder
    recorder = audit_recorder.AuditRecorder(ctx)
    result = recorder.backfill(dry_run=bool(getattr(args, "dry_run", False)))
    mode = "试跑（未写入）" if getattr(args, "dry_run", False) else "回填"
    print(f"== 审计回填（{mode}）==")
    print(f"统一日志：{result['scanned']} 条事件，"
          f"其中写操作 {result['scanned'] - result['not_write_events']} 条")
    print(f"已入链（跳过）：{result['already_recorded']} 条；"
          f"本次新增：{result['added']} 条")
    if result["first_event"]:
        print(f"事件窗口：{result['first_event']} ~ {result['last_event']}")
    if result["marker_written"]:
        print("已写回填标记（audit.backfill）：覆盖窗口与未单独记录的"
              " Phase 1-7 历史见设计文档 §10.5。")
    if recorder.gap_count():
        print(f"注：回填中 {recorder.gap_count()} 次审计写失败已计为缺口。")
    for line in recorder.gap_warnings():
        print(line, file=sys.stderr)
    return 0


def cmd_audit_log_acknowledge(ctx, args):
    """Phase 19：确认一条审计缺口（写操作，见 ADR-011）。

    只追加一条 audit.gap_acknowledge 审计记录，不删、不改、不重写
    缺口事件。reason 必填（argparse 也强制）；--gap 接受缺口事件
    id（全长或 ≥8 字符前缀）、seq:<n> 或缺口时间戳。未知缺口、已
    确认过的缺口、空 reason 都大声失败（返回 1），不静默通过。
    不带 --yes 时先打印缺口详情与原因、等操作员确认（[y/N]）。

    本命令不在 AUDITED_COMMANDS 表里——与 backfill 同理：它自己
    就是审计写操作，确认记录由它直接追加；进了表会被 command_span
    再补记一条重复的 audit.gap_acknowledge。
    """
    from ..audit.services import audit_service as audit_recorder
    from ..domain.errors import ValidationError
    recorder = audit_recorder.AuditRecorder(ctx)
    try:
        gap = audit_recorder.resolve_gap(ctx, args.gap)
    except ValidationError as exc:
        print(f"确认失败：{exc}")
        return 1
    if not (args.reason or "").strip():
        print("确认失败：确认缺口必须给 --reason（确认原因不能为空）。")
        return 1
    print(f"== 确认审计缺口（{gap['ref']}）==")
    print(f"  缺口时间：{gap['at']}")
    print(f"  缺口动作：{gap['action'] or '—'}")
    print(f"  缺口原因：{gap['reason'] or '—'}")
    print(f"  确认原因：{args.reason}")
    print("  确认只追加一条确认记录，不删除、不改写缺口事件；"
          "确认后健康检查不再把它算作未处理缺口。")
    if not getattr(args, "yes", False):
        if input("确认要确认此缺口吗？[y/N] ").strip().lower() \
                not in ("y", "yes"):
            print("已取消。")
            return 1
    try:
        record = audit_recorder.acknowledge_gap(
            ctx, recorder, args.gap, args.reason)
    except ValidationError as exc:
        print(f"确认失败：{exc}")
        return 1
    print(f"已确认：确认记录 #{record.seq}（{record.id[:12]}，"
          f"{record.timestamp}，actor={record.actor}"
          + (f"，调用方 {record.invoked_by}" if record.invoked_by else "")
          + "）。")
    summary = audit_recorder.gap_summary(ctx)
    print(f"缺口总数仍为 {summary['total_gaps']} 条"
          f"（已确认 {summary['acknowledged_gaps']} 条，"
          f"未确认 {summary['unacknowledged_gaps']} 条）；"
          "缺口事件仍在统一日志里。")
    for line in recorder.gap_warnings():
        print(line, file=sys.stderr)
    return 0


def _parse_since(value):
    """--since 解析：ISO 时间，或相对时长（10m / 6h / 7d，相对现在）。"""
    from datetime import datetime, timedelta, timezone
    if value is None:
        return None
    text = value.strip()
    if text and text[-1] in ("m", "h", "d") and text[:-1].isdigit():
        amount = int(text[:-1])
        delta = {"m": timedelta(minutes=amount),
                 "h": timedelta(hours=amount),
                 "d": timedelta(days=amount)}[text[-1]]
        return datetime.now(timezone.utc) - delta
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        print(f"时间格式无法解析：{value}（用 ISO 时间或 10m / 6h / 7d）。")
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def cmd_events_list(ctx, args):
    """Phase 6 只读：列出统一日志里的事件（不过滤即全部，默认近 50 条）。

    Phase 11 R-05：事件是统一日志上的投影，读统一日志、只取
    entry_kind="event" 的条目。

    Phase 16 R-10：薄壳——参数解析（--since 字符串）留在这里，
    查询与过滤在 interfaces/api.events_list 里；打印只读 api 的
    返回值，不自己再查一次。
    """
    from ..interfaces import api as api_mod
    since = _parse_since(args.since) if getattr(args, "since", None) else None
    if getattr(args, "since", None) and since is None:
        return 1
    result = api_mod.events_list(
        ctx, kind=args.kind, severity=args.severity, since=since,
        subject=args.subject, limit=args.limit)
    events, corrupt = result["events"], result["corrupt"]
    from ..log.infrastructure.unified_log import log_path_for
    if not events and not log_path_for(ctx).exists():
        print("暂无事件：统一日志不存在（尚未有写操作或 status 发现 drift）。")
        return 0
    print(f"== 事件（{len(events)} 条"
          + (f"，{corrupt} 行损坏已跳过" if corrupt else "") + "）==")
    for event in events:
        print(f"- {event.timestamp} [{event.severity}] {event.kind} "
              f"{event.subject or '—'}（{event.id[:12]}，{event.source}/"
              f"{event.actor}）")
    return 0


def cmd_events_show(ctx, args):
    """Phase 6 只读：按 id（全长或 ≥8 字符前缀）显示一条事件的完整 JSON。

    迁移进来的事件额外带 origin（source="merged"、原文件、原行号），
    由统一日志条目直接带出。
    """
    from ..events.services import emitter as events_emitter
    from ..log.infrastructure.unified_log import (
        UnifiedLog, log_path_for)
    events, _corrupt = events_emitter.list_events(ctx)
    if len(args.event_id) < 8:
        event = None
    else:
        matches = [e for e in events if e.id.startswith(args.event_id)]
        event = matches[0] if len(matches) == 1 else None
    if event is None:
        print(f"未找到事件：{args.event_id}（id 不存在、前缀太短或命中多条）。")
        return 1
    data = event.to_dict()
    entry = UnifiedLog(log_path_for(ctx)).find_by_id(args.event_id)
    if entry is not None and entry.origin:
        data["origin"] = entry.origin
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_alerts_list(ctx, args):
    """Phase 6 只读：从事件日志重算的去重告警（投影，可重算，不删事件）。"""
    from ..events.services import emitter as events_emitter
    from ..events.services import event_projection as projection
    events, corrupt = events_emitter.list_events(ctx)
    alerts = projection.rebuild_alerts(events)
    wanted = args.status or "active"
    if wanted != "all":
        alerts = [a for a in alerts if a.status == wanted]
    print(f"== 告警（{len(alerts)} 条，状态：{wanted}"
          + (f"，{corrupt} 行损坏已跳过" if corrupt else "") + "）==")
    if not alerts:
        print("  无告警。")
    for alert in alerts:
        print(f"- [{alert.severity}] {alert.kind} {alert.subject or '—'}："
              f"×{alert.count}，首次 {alert.first_seen}，最近 "
              f"{alert.last_seen}，状态 {alert.status}"
              + (f"，{alert.resolved_reason}" if alert.resolved_reason else "")
              + (f"；{alert.detail}" if alert.detail else ""))
    return 0


def cmd_ssh_list(ctx):
    """Phase 2：列出登录用户与密钥指纹，并对照清单登记状态。

    只显示指纹、注释、状态，不打印公钥全文。
    Phase 16 R-10：薄壳——只调 api.ssh_list 并打印。
    """
    from ..interfaces import api as api_mod
    for line in api_mod.ssh_list(ctx):
        print(line)
    return 0


def cmd_ssh_add(ctx, args):
    # Phase 12：UserService.add_key 不收 ctx（ctx 在 self.ctx 里）；
    # 这里多传一个 ctx 会让 purpose 顶掉 name 形参再与 name= 关键字
    # 冲突（TypeError），`ssh add` 经 CLI 一直不可用。
    user_mod.UserService(ctx).add_key(args.user, args.key,
                                      args.purpose or "",
                                      name=args.name, yes=args.yes,
                                      plan_only=getattr(args, "plan", False),
                                      confirm_root=args.confirm_root)
    return 0


def cmd_ssh_verify(ctx, args):
    return user_mod.UserService(ctx).verify_user(args.user)


def cmd_ssh_adopt_all_users(ctx):
    """全用户模型认领：把已有 ssh 段升级到每用户都有记录 + 策略。

    只写清单，不改任何 authorized_keys 文件、不改 sshd 配置。
    """
    _section, changed = user_mod.UserService(ctx).adopt_all_users()
    if not changed:
        print("清单 ssh 段已是全用户模型，无改动。")
        return 0
    print("已升级到全用户模型：")
    for item in changed:
        print(f"  - {item}")
    return 0


def cmd_ssh_set_status(ctx, args, status):
    user_mod.UserService(ctx).set_key_status(
        args.fingerprint, status, yes=args.yes,
        confirm_root=args.confirm_root)
    return 0


def cmd_ssh_rotate(ctx, args):
    user_mod.UserService(ctx).rotate_key(
        args.user, args.old, args.new, args.purpose or "", yes=args.yes,
        confirm_root=args.confirm_root)
    return 0


def cmd_ssh_config(ctx):
    """Phase 4：sshd 生效配置 + 与清单快照的 drift 对照。"""
    return user_mod.UserService(ctx).show_config()


def cmd_ssh_config_set(ctx, args):
    user_mod.UserService(ctx).set_config(args.setting, args.value,
                                         yes=args.yes,
                                         plan_only=getattr(args, "plan", False))
    return 0


def cmd_ssh_config_test(ctx):
    return user_mod.UserService(ctx).test_config()


def cmd_ssh_export(ctx, args):
    from ..services import ssh_migration as migration_mod
    migration_mod.export_ssh(ctx, fmt=args.format, user=args.user)
    return 0


def cmd_ssh_migrate(ctx, args):
    from ..services import ssh_migration as migration_mod
    migration_mod.migrate(ctx, args.user, args.target_home, yes=args.yes)
    return 0


# ---------------------------------------------------------------------------
# Phase 17：通用用户管理与用户组（L4 命令）+ bot 薄别名。
#
# user 命令是通用入口：任何登录用户都能建/删/禁/启/轮换，任何用户
# 都能分组。bot 命令只是薄别名：每个 handler 都是几行，只调
# UserService 的通用方法（create_user / create_group /
# add_group_member / add_key / generate_keypair / set_user_shell /
# delete_user / rotate_user_key / list_users / show_user），不含
# 任何 bot 逻辑——"bot" 只出现在命令名、组名 bots、purpose
# bot:<name> 与 policy 文本这几个数据值里。
# ---------------------------------------------------------------------------

_BOT_POLICY = "bot 用户：仅密钥登录，无 sudo、无 docker，仅限自家目录。"
_BOT_GROUP = "bots"


def _user_service(ctx):
    return user_mod.UserService(ctx)


def _attach_first_key(service, name, generate_key, pubkey, purpose, yes):
    """给新建用户挂第一把密钥：--generate-key 现场生成，或 --pubkey 装入。"""
    from ..services import ssh_keys as ssh_keys_mod
    if generate_key:
        backup = ssh_keys_mod.backup_name(f"keygen-{name}")
        generated = service.generate_keypair(
            name, backup, comment=f"{name}@aircreach")
        print(f"已生成密钥：指纹 {generated['fingerprint']}，"
              f"私钥 staging 在 {generated['path']}。")
        print("取走私钥后，用 `airctl user key-cleanup "
              f"--name {name} --backup-name {backup}` 删除服务器副本。")
        service.add_key(name, generated["public_key"], purpose, yes=yes)
    else:
        service.add_key(name, pubkey, purpose, yes=yes)
    return 0


def cmd_user_add(ctx, args):
    if args.generate_key and args.pubkey:
        print("airctl: --generate-key 与 --pubkey 二选一。")
        return 2
    service = _user_service(ctx)
    if args.group:
        # --group 须已存在：建组是显式操作（user group create），
        # add 不静默建组。
        groups = service.load_user_groups()
        if groups.find_group(args.group) is None:
            print(f"airctl: 用户组 {args.group} 不存在，先用 "
                  f"`airctl user group create --name {args.group}` 创建。")
            return 2
    service.create_user(args.name, shell=args.shell,
                        policy=args.policy or None, yes=args.yes)
    if args.group:
        service.add_group_member(args.group, args.name, yes=args.yes)
    if args.generate_key or args.pubkey:
        _attach_first_key(service, args.name, args.generate_key,
                          args.pubkey, args.purpose or "", args.yes)
    return 0


def cmd_user_list(ctx, args):
    for line in _user_service(ctx).list_users(group=args.group):
        print(line)
    return 0


def cmd_user_show(ctx, args):
    print(json.dumps(_user_service(ctx).show_user(args.name),
                     ensure_ascii=False, indent=2))
    return 0


def cmd_user_set_shell(ctx, args, shell):
    _user_service(ctx).set_user_shell(args.name, shell, yes=args.yes)
    return 0


def cmd_user_remove(ctx, args):
    _user_service(ctx).delete_user(args.name, yes=args.yes)
    return 0


def cmd_user_rotate(ctx, args):
    if args.generate_key and args.new:
        print("airctl: --generate-key 与 --new 二选一。")
        return 2
    _user_service(ctx).rotate_user_key(
        args.name, old_fingerprint=args.old, new_key_line=args.new,
        generate_key=args.generate_key, purpose=args.purpose or "",
        yes=args.yes)
    return 0


def cmd_user_key_cleanup(ctx, args):
    _user_service(ctx).cleanup_staged_key(args.name, args.backup_name,
                                          yes=args.yes)
    return 0


def cmd_user_grant_sudo(ctx, args):
    _user_service(ctx).grant_sudo(args.name, yes=args.yes,
                                  confirm_sudo=args.confirm_sudo)
    return 0


def cmd_user_revoke_sudo(ctx, args):
    _user_service(ctx).revoke_sudo(args.name, yes=args.yes)
    return 0


def cmd_user_group_create(ctx, args):
    _user_service(ctx).create_group(args.name, note=args.note or "",
                                    yes=args.yes)
    return 0


def cmd_user_group_list(ctx):
    for line in _user_service(ctx).list_groups():
        print(line)
    return 0


def cmd_user_group_show(ctx, args):
    print(json.dumps(_user_service(ctx).show_group(args.name),
                     ensure_ascii=False, indent=2))
    return 0


def cmd_user_group_add_member(ctx, args):
    _user_service(ctx).add_group_member(args.group, args.user, yes=args.yes)
    return 0


def cmd_user_group_remove_member(ctx, args):
    _user_service(ctx).remove_group_member(args.group, args.user,
                                           yes=args.yes)
    return 0


def cmd_user_group_delete(ctx, args):
    _user_service(ctx).delete_group(args.name, yes=args.yes)
    return 0


def cmd_bot_add(ctx, args):
    """bot add：薄别名——建 bots 组（没有就建）→ 建用户 → 进组 → 挂密钥。"""
    if args.generate_key and args.pubkey:
        print("airctl: --generate-key 与 --pubkey 二选一。")
        return 2
    service = _user_service(ctx)
    groups = service.load_user_groups()
    if groups.find_group(_BOT_GROUP) is None:
        service.create_group(_BOT_GROUP, note="bot 用户组：Grok / Cue "
                             "等 bot 用户。", yes=args.yes)
    service.create_user(args.name, policy=_BOT_POLICY, yes=args.yes)
    service.add_group_member(_BOT_GROUP, args.name, yes=args.yes)
    if args.generate_key or args.pubkey:
        _attach_first_key(service, args.name, args.generate_key,
                          args.pubkey, f"bot:{args.name}", args.yes)
    return 0


def cmd_bot_list(ctx):
    for line in _user_service(ctx).list_users(group=_BOT_GROUP):
        print(line)
    return 0


def cmd_bot_show(ctx, args):
    print(json.dumps(_user_service(ctx).show_user(args.name),
                     ensure_ascii=False, indent=2))
    return 0


def cmd_bot_set_shell(ctx, args, shell):
    _user_service(ctx).set_user_shell(args.name, shell, yes=args.yes)
    return 0


def cmd_bot_remove(ctx, args):
    _user_service(ctx).delete_user(args.name, yes=args.yes)
    return 0


def cmd_bot_rotate(ctx, args):
    if args.generate_key and args.new:
        print("airctl: --generate-key 与 --new 二选一。")
        return 2
    _user_service(ctx).rotate_user_key(
        args.name, old_fingerprint=args.old, new_key_line=args.new,
        generate_key=args.generate_key, purpose=f"bot:{args.name}",
        yes=args.yes)
    return 0


def cmd_bot_key_cleanup(ctx, args):
    _user_service(ctx).cleanup_staged_key(args.name, args.backup_name,
                                          yes=args.yes)
    return 0


def _print_units(units):
    probed = [u for u in units if u.get("probed")]
    listed_only = [u for u in units if not u.get("probed")]
    for unit in probed:
        origin = {"managed": "托管", "external": "外部",
                  "system": "系统"}.get(unit["origin"], unit["origin"])
        reload_note = "，需 daemon-reload" if unit.get("need_daemon_reload") else ""
        service = f"（{unit['service']}）" if unit.get("service") else ""
        print(f"- {unit['unit']}（{origin}{service}）："
              f"{unit['load_state']}/{unit['active_state']}"
              f"{'/' + unit['sub_state'] if unit.get('sub_state') else ''}"
              f"；重启 {unit.get('n_restarts', 0)} 次{reload_note}")
    if listed_only:
        print(f"其余 {len(listed_only)} 个系统 unit 只列名，未逐个查状态：")
        print("  " + ", ".join(u["unit"] for u in listed_only))


def cmd_service_list(ctx):
    """Phase 1 只读：列出全部 unit 及其三分类与状态。"""
    from ..services import systemd_discovery as units_disc
    records = listing_mod.records(ctx)
    units, drift, degraded = units_disc.discover(ctx, records)
    print("== systemd unit（托管 / 外部 / 系统）==")
    _print_units(units)
    if drift:
        print(f"== unit 差异（{len(drift)} 项）==")
        for item in drift:
            print(f"  ! [{item.severity}] {item.kind}: {item.detail}")
    for note in degraded:
        print(f"注：{note}")
    return 0


def cmd_systemd_discover(ctx):
    """Phase 1 只读：扫描全部 unit 文件并三分类，不改清单。"""
    from ..services import systemd_discovery as units_disc
    records = listing_mod.records(ctx)
    units, drift, degraded = units_disc.discover(ctx, records)
    print("== systemd 发现：全部 unit 文件的三分类（只读，不改清单）==")
    _print_units(units)
    if drift:
        print(f"== unit 差异（{len(drift)} 项）==")
        for item in drift:
            print(f"  ! [{item.severity}] {item.kind}: {item.detail}")
    for note in degraded:
        print(f"注：{note}")
    return 0


def cmd_list(ctx):
    # Phase 16 R-10：薄壳——只调 api.list_services 并打印。
    from ..interfaces import api as api_mod
    for line in api_mod.list_services(ctx):
        print(line)
    return 0


def cmd_config(ctx):
    # Phase 16 R-10：薄壳——只调 api.info 并打印。
    from ..interfaces import api as api_mod
    info = api_mod.info(ctx)
    print("当前配置（控制程序目录中的 config.yaml 是唯一来源）：")
    print(f"  command_name: {info['command_name']}")
    print(f"  root: {info['root']}")
    print(f"  user: {info['user']}")
    print(f"  group: {info['group']}")
    if info["identity"] is not None:
        print("  identity: " + info["identity"])
    return 0


def cmd_install(ctx, args):
    installer = installer_mod.create_installer(args.type, kind=args.kind)
    return installer.install(ctx, args.name, package=args.name, url=args.url,
                             yes=args.yes)


def cmd_service(ctx, args):
    if args.action == "adopt":
        result = adoption_mod.adopt_external_unit(
            ctx, args.name, yes=getattr(args, "yes", False))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.action == "set-run-as":
        from ..services import service_run_as as run_as_mod
        result = run_as_mod.set_service_run_as(
            ctx, args.name, user=getattr(args, "user", None),
            group=getattr(args, "group", None),
            reason=getattr(args, "reason", "") or "",
            clear=getattr(args, "clear", False),
            yes=getattr(args, "yes", False))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.action == "set-no-new-privileges":
        from ..services import service_sandbox as sandbox_mod
        result = sandbox_mod.set_service_no_new_privileges(
            ctx, args.name, off=getattr(args, "no", False),
            clear=getattr(args, "clear", False),
            reason=getattr(args, "reason", "") or "",
            yes=getattr(args, "yes", False))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    manager = service_manager.ServiceManager(ctx)
    if args.action == "list":
        return cmd_service_list(ctx)
    if args.action == "logs":
        result = manager.logs(args.name, lines=getattr(args, "lines", 50) or 50)
        print(result.get("lines", ""))
        return 0
    if args.action == "install":
        # Phase 10 R-04：--plan 只打印计划、不安装；否则走 plan→
        # 确认→验新鲜度→执行的同一流程（plan 打印在 install 内部）。
        result = manager.install(args.name,
                                 plan_only=getattr(args, "plan", False))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.action in ("start", "stop", "restart"):
        # Phase 16 R-12：--mode replace|fail（systemd job-mode），
        # 默认 replace；job 结果（done/failed/timeout）随结果 JSON 报出。
        result = getattr(manager, args.action)(
            args.name, mode=getattr(args, "mode", "replace") or "replace")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    result = getattr(manager, args.action)(args.name)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_reconcile(ctx, args):
    """Phase 10 R-03：调和器 dry-run（默认）或 --apply（尚未实现，拒绝）。"""
    from ..services import reconciler as reconciler_mod
    reconciler_mod.reconcile(ctx, dry_run=not getattr(args, "apply", False),
                             apply=getattr(args, "apply", False))
    return 0


def cmd_plan(ctx, args):
    """Phase 10 R-04：`airctl plan <写命令…>` 等价于给该写命令加 --plan。

    只做参数转发：把剩余参数原样交给一次新的 main() 调用，并在末尾
    补一个 --plan；真正的 plan 生成与打印在各写命令内部。plan 不是
    一个独立的执行路径，只是一种调用方式。
    """
    rest = list(getattr(args, "rest", []) or [])
    if not rest:
        print("用法：airctl plan <写命令…>，例如：")
        print("  airctl plan ssh add --user ubuntu --key '<公钥行>'")
        print("  airctl plan ssh config set ClientAliveInterval 0")
        print("  airctl plan service install <服务名>")
        print("只支持上面三个写命令的 plan；plan 只打印、不执行、不改任何东西。")
        return 0
    if "--plan" not in rest:
        rest = rest + ["--plan"]
    return main(rest)


def _terminal_safe(value, limit=240):
    text = "".join(ch if not unicodedata.category(ch).startswith("C") else "?"
                   for ch in str(value))
    return text[:limit]


def cmd_backup(ctx, args):
    result = storage.backup_service(ctx, args.name)
    consistency = result["consistency"]
    print("注意：备份不会自动停止服务；这是在线文件级副本，不是应用一致性快照。")
    if consistency.get("may_be_inconsistent"):
        print("若服务正在写入，文件之间的状态可能不一致；需要一致性时请先自行协调服务写入。")
    print("归档包含服务目录、登记元数据及可用的已确认服务规格。")
    print(f"备份完成：{result['path']}")
    return 0


def cmd_migrate(ctx, args):
    # 目录和归档都先静态解读，再确认；执行时会复核 payload、配方和元数据。
    source = Path(args.source).expanduser().absolute()
    inspection = storage.inspect_migration_source(source, args.recipe)
    probe = inspection.probe
    target = storage.migration_target_dir(ctx, args.kind, args.name)
    print("注意：迁移不会自动停止源服务；若源服务仍在写入，文件级复制可能不一致。")
    print("探测仅为静态候选扫描，不执行安装脚本或启动程序来追踪路径。")
    print(f"迁移源：{source}")
    print(f"源配方：{'已发现' if probe.recipe_found else '未发现'}")
    print("静态候选目录：" + (", ".join(probe.candidate_directories) or "无"))
    if inspection.consistency:
        print("归档一致性：不是快照；备份未停止服务，源数据可能不一致。")

    archived_spec = None
    metadata = inspection.metadata
    if metadata:
        registration = metadata.get("registration", {})
        print("归档元数据：已校验")
        # Phase 16 R-06：登记快照是新格式，状态在 status 段的 state。
        reg_status = (registration.get("status") or {}).get("state", "?")
        print("  原登记：" + _terminal_safe(registration.get("name", "?"))
              + " / " + _terminal_safe(registration.get("kind") or "?")
              + " / " + _terminal_safe(reg_status))
        if metadata.get("service_spec"):
            archived_spec = storage.archived_spec_for_restore(
                ctx, inspection, args.kind, args.name)
            if archived_spec is not None:
                print("  已确认规格目录：" + (
                    ", ".join(_terminal_safe(item.path) for item in archived_spec.directories) or "无"))
                print("  规格工作目录：" + _terminal_safe(archived_spec.working_directory))
                print("  规格 ExecStart：" + _terminal_safe(shlex.join(archived_spec.exec_start))
                      if archived_spec.exec_start else "  规格 ExecStart：未配置")
                print("  规格环境路径：" + ", ".join(
                    f"{key}={_terminal_safe(value)}"
                    for key, value in archived_spec.environment_paths.items()))
        else:
            print("  归档没有完整的 server ServiceSpec；将仅使用源配方/静态探测结果。")
    else:
        print("归档登记元数据：无（旧版归档或目录源）。")

    restore_spec = archived_spec
    if restore_spec is not None:
        print("归档 ServiceSpec 将在确认后恢复到新登记（身份按当前配置重绑定）；不会创建或启动 systemd unit。")
    elif metadata and metadata.get("service_spec"):
        print("目标类别与归档服务类别不符；不会恢复归档 ServiceSpec。")

    needs = storage.migration_directory_needs(inspection, args.kind)
    print("确认后将确保的目录：" + (", ".join(_terminal_safe(item.path) for item in needs) or "无"))
    if probe.exec_start:
        print("源配方 ExecStart argv：" + _terminal_safe(shlex.join(probe.exec_start)))
        print(f"源配方工作目录：{_terminal_safe(probe.working_directory)}")
    if probe.environment_paths:
        print("源配方环境路径：" + ", ".join(
            f"{key}={_terminal_safe(value)}" for key, value in probe.environment_paths.items()))
    print(f"将迁移 {source} -> {target}")
    if not args.yes and input("确认复制目录并按以上摘要登记规格？[y/N] ").strip().lower() not in ("y", "yes"):
        print("已取消。")
        return 1
    result = storage.migrate_service(ctx, source, args.name, args.kind,
                                    recipe=args.recipe, confirmed_probe=inspection)
    probe = result["probe"]
    systemd_kind = storage.migration_supports_systemd(args.kind)
    if restore_spec:
        directories = needs
        exec_start = list(restore_spec.exec_start)
        working_directory = restore_spec.working_directory
        environment_paths = dict(restore_spec.environment_paths)
        run_user, run_group = restore_spec.user, restore_spec.group
    else:
        directories = needs
        exec_start = list(probe.exec_start) if systemd_kind else []
        working_directory = probe.working_directory if systemd_kind else "."
        environment_paths = ({"HOME": ".", "TMPDIR": ".", **probe.environment_paths}
                             if systemd_kind else dict(probe.environment_paths))
        run_user, run_group = (ctx.user, ctx.group) if systemd_kind else ("", "")
    storage.record_migrated_service(
        ctx, args.name, args.kind, result["target"], directories,
        exec_start, working_directory, run_user, run_group,
        environment_paths,
        note=f"迁移自 {result['source']}；未自动启动服务")
    print(f"迁移完成：{result['target']}；已写入确认规格；未停止源服务、未创建或启动 systemd unit。")
    if systemd_kind and exec_start:
        print(f"如需之后显式安装、启用并启动：{ctx.command_name} service install {_terminal_safe(args.name)}")
    return 0


def _build_parser(ctx):
    parser = argparse.ArgumentParser(prog=ctx.command_name,
                                     description="安全整理 AirCLI 服务目录、备份和迁移")
    sub = parser.add_subparsers(dest="cmd", required=True)

    init = sub.add_parser("init", help="初始化根目录、管理账户与受保护控制面")
    init.add_argument("--root", default=str(ctx.root))
    init.add_argument("--user", default=ctx.user)
    init.add_argument("--group", default=ctx.group)
    init.add_argument("--command-name", default=ctx.command_name)
    init.set_defaults(fn=lambda a: lifecycle.do_init(ctx, Path(a.root), user=a.user,
                                                     group=a.group, command_name=a.command_name))

    uninstall = sub.add_parser("uninstall", help="卸载 AirCLI 控制面，不删除服务数据")
    uninstall.add_argument("--yes", action="store_true")
    uninstall.set_defaults(fn=lambda a: lifecycle.do_uninstall(ctx, yes=a.yes))

    add = sub.add_parser("add", help="静态候选探测配方并配置普通服务目录")
    add.add_argument("--kind", choices=["server", "container", "workspace", "agents", "system", "env"])
    add.add_argument("--name")
    add.add_argument("--source", help="已有软件目录，仅用于静态候选探测；不执行安装脚本")
    add.add_argument("--recipe", help="服务 JSON 配方路径；默认探测 source/airctl-service.json")
    add.add_argument("--directories", help="确认要创建的服务内目录，逗号分隔")
    add.add_argument("--exec-start", help="ExecStart argv；用引号分隔参数，不经 shell 执行")
    add.add_argument("--auth-check", help="安装前认证检查 argv；用引号分隔参数，不经 shell 执行（失败则拒绝安装）")
    add.add_argument("--worker-dir", help="每记录的 worker-dir（默认 /aircreach/workspace）")
    add.add_argument("--working-directory", help="服务根目录内相对工作目录")
    add.add_argument("--environment-path", action="append", metavar="KEY=PATH",
                     help="配置服务环境路径（可重复），如 HOME=. 或 TMPDIR=runtime")
    add.add_argument("--yes", action="store_true")
    add.set_defaults(fn=lambda a: wizard.add(ctx, a))

    install = sub.add_parser("install", help="安装单个 apt 包或下载一个 binary 文件")
    install.add_argument("--type", choices=["apt", "binary"], required=True)
    install.add_argument("--name", required=True)
    install.add_argument("--kind", choices=["server", "workspace", "agents", "system", "env"], default="server")
    install.add_argument("--url", help="binary 的 HTTPS 来源")
    install.add_argument("--yes", action="store_true")
    install.set_defaults(fn=lambda a: cmd_install(ctx, a))

    service = sub.add_parser("service", help="通过 systemd adapter 管理已登记服务")
    service_sub = service.add_subparsers(dest="action", required=True)
    service_help = {
        "install": "从已登记规格显式安装、启用并启动服务",
        "start": "启动已登记服务",
        "stop": "停止已登记服务",
        "restart": "重启已登记服务",
        "status": "显示已登记服务状态（含重启次数与 restart_loop 判定）",
        "remove": "停止并移除已登记 unit（服务记录保留）",
        "disable": "只禁用自启，不停服务",
        "logs": "读取 unit 日志（脱敏后输出）",
        "list": "列出全部 unit 及其三分类与状态",
        "adopt": "显式收编一个外部 unit 为托管（备份旧 unit、按 live ExecStart 重渲染）",
        "set-run-as": "给服务授/清除 per-service 运行身份例外（重渲染 unit 并重启）",
        "set-no-new-privileges": "给服务授/清除 NoNewPrivileges=no 沙箱例外（重渲染 unit 并重启）",
    }
    for action in ("install", "start", "stop", "restart", "status", "remove",
                   "disable", "logs", "list", "adopt", "set-run-as",
                   "set-no-new-privileges"):
        command = service_sub.add_parser(action, help=service_help[action])
        command.add_argument("name", nargs="?" if action == "list" else None)
        if action == "install":
            # Phase 10 R-04：--plan 只生成并打印计划、不安装。
            command.add_argument("--plan", action="store_true",
                                 help="只生成并打印安装计划，不安装")
        if action == "logs":
            command.add_argument("-n", "--lines", type=int, default=50,
                                 help="日志行数（1..200）")
        if action in ("start", "stop", "restart"):
            # Phase 16 R-12：systemd job-mode（replace 默认 / fail）。
            command.add_argument("--mode", choices=["replace", "fail"],
                                 default="replace",
                                 help="job 模式：replace（默认，替换已有同名 job）"
                                      "或 fail（有冲突 job 时直接失败）")
        if action == "adopt":
            command.add_argument(
                "--yes", action="store_true",
                help="确认收编（会停掉旧服务、删除旧 unit 文件、重启为新 unit）")
        if action == "set-run-as":
            command.add_argument(
                "--user", default=None,
                help="例外运行用户（须已存在、非 root）")
            command.add_argument(
                "--group", default=None,
                help="例外运行组（须已存在、非 root 组）")
            command.add_argument(
                "--reason", default="",
                help="例外原因（必填，单行≤500 字，记进清单与审计）")
            command.add_argument(
                "--clear", action="store_true",
                help="清除例外、恢复为管理用户/组（不用给 --user/--group）")
            command.add_argument(
                "--yes", action="store_true",
                help="确认执行（会重渲染 unit 并重启服务，MainPID 会变）")
        if action == "set-no-new-privileges":
            command.add_argument(
                "--no", action="store_true",
                help="授例外：渲染 NoNewPrivileges=no")
            command.add_argument(
                "--reason", default="",
                help="例外原因（必填，单行≤500 字，记进清单与审计）")
            command.add_argument(
                "--clear", action="store_true",
                help="清除例外、恢复 NoNewPrivileges=yes（不用给 --no）")
            command.add_argument(
                "--yes", action="store_true",
                help="确认执行（会重渲染 unit 并重启服务，MainPID 会变）")
        command.set_defaults(fn=lambda a: cmd_service(ctx, a))

    backup = sub.add_parser("backup", help="在线备份已登记服务（不停止服务，可能不一致）")
    backup.add_argument("--name", required=True)
    backup.set_defaults(fn=lambda a: cmd_backup(ctx, a))

    migrate = sub.add_parser("migrate", help="静态检查并迁移目录或 AirCLI 归档；不停止/启动服务")
    migrate.add_argument("--source", required=True)
    migrate.add_argument("--name", required=True)
    migrate.add_argument("--kind", choices=["server", "workspace", "agents", "system", "env"], default="server")
    migrate.add_argument("--recipe")
    migrate.add_argument("--yes", action="store_true")
    migrate.set_defaults(fn=lambda a: cmd_migrate(ctx, a))

    audit = sub.add_parser("audit", help="检查未登记的 AirCLI systemd unit")
    audit.set_defaults(fn=lambda a: cmd_audit(ctx))
    # Phase 9 只读：审计日志查询（hash 链校验、回填）。`audit` 命令
    # 本身的含义不变（stray/drift 直接检查），新查询走 audit-log。
    # Phase 11 R-05：audit-log 读的是统一日志上的审计投影。
    # Phase 19：audit-log 多一个写子命令 acknowledge（确认缺口），
    # 其余子命令仍是只读。
    audit_log = sub.add_parser(
        "audit-log", help="统一日志上的审计投影：查询写操作记录（hash 链校验）"
                         "；acknowledge 确认缺口")
    audit_log_sub = audit_log.add_subparsers(dest="audit_log_action",
                                             required=True)
    audit_log_list = audit_log_sub.add_parser(
        "list", help="列出审计记录（可按 actor / 动作 / 主体 / 时间过滤）")
    audit_log_list.add_argument("--actor", default=None, help="操作者，如 ops")
    audit_log_list.add_argument("--action", default=None,
                                help="审计动作，如 ssh.key_add")
    audit_log_list.add_argument("--subject", default=None,
                                help="主体（用户名/指纹/unit 名）")
    audit_log_list.add_argument("--since", default=None,
                                help="起始时间：ISO 时间，或相对时长如 10m / 6h / 7d")
    audit_log_list.add_argument("--until", default=None,
                                help="结束时间：ISO 时间，或相对时长如 10m / 6h / 7d")
    audit_log_list.add_argument("--limit", type=int, default=50,
                                help="最多显示条数（默认 50）")
    audit_log_list.set_defaults(fn=lambda a: cmd_audit_log_list(ctx, a))
    audit_log_show = audit_log_sub.add_parser(
        "show", help="按 id 显示一条审计记录的完整 JSON")
    audit_log_show.add_argument("record_id", help="审计记录 id（全长或 ≥8 字符前缀）")
    audit_log_show.set_defaults(fn=lambda a: cmd_audit_log_show(ctx, a))
    audit_log_verify = audit_log_sub.add_parser(
        "verify", help="校验统一日志的 hash 链 + 计数（只读，不改日志）")
    audit_log_verify.set_defaults(fn=lambda a: cmd_audit_log_verify(ctx))
    audit_log_backfill = audit_log_sub.add_parser(
        "backfill", help="把统一日志里未入审计的写操作事件补记成审计记录")
    audit_log_backfill.add_argument("--dry-run", action="store_true",
                                    help="只计数，不写入")
    audit_log_backfill.set_defaults(fn=lambda a: cmd_audit_log_backfill(ctx, a))
    # Phase 19：确认一条审计缺口（写操作）。只追加一条确认记录，
    # 不删、不改缺口事件；reason 必填；已确认过的缺口明确拒绝。
    audit_log_acknowledge = audit_log_sub.add_parser(
        "acknowledge", help="确认一条审计缺口：追加确认记录，不改写缺口事件")
    audit_log_acknowledge.add_argument(
        "--gap", required=True,
        help="缺口引用：缺口事件 id（全长或 ≥8 字符前缀）、seq:<n>，"
             "或缺口时间戳（落点缺口用其 at 时间）")
    audit_log_acknowledge.add_argument(
        "--reason", required=True, help="确认原因（必填，如实说明缺口为何无法补记）")
    audit_log_acknowledge.add_argument(
        "--yes", action="store_true", help="跳过确认提示")
    audit_log_acknowledge.set_defaults(
        fn=lambda a: cmd_audit_log_acknowledge(ctx, a))
    status = sub.add_parser("status", help="实时状态：登记服务、监听端口与差异对照")
    status.set_defaults(fn=lambda a: cmd_status(ctx))
    health = sub.add_parser(
        "health", help="机器可读的健康聚合（JSON）：统一日志、审计缺口、锁文件、清单")
    health.set_defaults(fn=lambda a: cmd_health(ctx))

    # Phase 6 只读：事件日志与告警投影（不删事件、不改状态）。
    # Phase 11 R-05：事件是统一日志上的投影。
    events_cmd = sub.add_parser("events", help="统一日志上的事件投影：只读查询已发生的事件")
    events_sub = events_cmd.add_subparsers(dest="events_action", required=True)
    events_list = events_sub.add_parser("list", help="列出事件（可按 kind / 严重度 / 时间过滤）")
    events_list.add_argument("--kind", default=None, help="事件 kind，如 ssh.key_added")
    events_list.add_argument("--severity", choices=["info", "warn", "critical"],
                             default=None, help="严重度")
    events_list.add_argument("--since", default=None,
                             help="起始时间：ISO 时间，或相对时长如 10m / 6h / 7d")
    events_list.add_argument("--subject", default=None, help="事件主体（指纹/unit 名/服务名）")
    events_list.add_argument("--limit", type=int, default=50, help="最多显示条数（默认 50）")
    events_list.set_defaults(fn=lambda a: cmd_events_list(ctx, a))
    events_show = events_sub.add_parser("show", help="按 id 显示一条事件的完整 JSON")
    events_show.add_argument("event_id", help="事件 id（全长或 ≥8 字符前缀）")
    events_show.set_defaults(fn=lambda a: cmd_events_show(ctx, a))
    alerts_cmd = sub.add_parser("alerts", help="告警投影：从事件日志重算的去重告警")
    alerts_sub = alerts_cmd.add_subparsers(dest="alerts_action", required=True)
    alerts_list = alerts_sub.add_parser("list", help="列出去重后的告警（次数、首末时间、状态）")
    alerts_list.add_argument("--status", choices=["active", "resolved", "all"],
                             default="active", help="只看某状态的告警（默认 active）")
    alerts_list.set_defaults(fn=lambda a: cmd_alerts_list(ctx, a))

    # Phase 1 只读命令：SSH 与 systemd 发现（不写文件、不改配置）。
    ssh = sub.add_parser("ssh", help="SSH 密钥生命周期：发现、登记、验证、禁用、吊销、轮换")
    ssh_sub = ssh.add_subparsers(dest="ssh_action", required=True)
    ssh_list = ssh_sub.add_parser("list", help="列出登录用户与密钥指纹，并对照清单登记状态")
    ssh_list.set_defaults(fn=lambda a: cmd_ssh_list(ctx))
    ssh_adopt = ssh_sub.add_parser(
        "adopt-all-users",
        help="把已有 ssh 段升级到全用户模型（每用户都有记录 + 策略；只写清单）")
    ssh_adopt.set_defaults(fn=lambda a: cmd_ssh_adopt_all_users(ctx))
    ssh_config = ssh_sub.add_parser("config", help="sshd 生效配置")
    ssh_config_sub = ssh_config.add_subparsers(dest="ssh_config_action",
                                               required=True)
    ssh_config_show = ssh_config_sub.add_parser("show", help="显示生效配置")
    ssh_config_show.set_defaults(fn=lambda a: cmd_ssh_config(ctx))
    # Phase 4 写操作：单次只改一个托管设置；--yes 只跳过确认，不跳过
    # 安全检查（禁区拒绝、sshd -t、reload、sshd -T 再校验）。
    ssh_config_set = ssh_config_sub.add_parser(
        "set", help="设置一个托管的 sshd 值（写 99-airctl.conf，reload 校验）")
    ssh_config_set.add_argument("setting", help="设置名，如 ClientAliveInterval")
    ssh_config_set.add_argument("value", help="值，如 0")
    ssh_config_set.add_argument("--yes", action="store_true")
    # Phase 10 R-04：--plan 只生成并打印计划、不写 drop-in。
    ssh_config_set.add_argument("--plan", action="store_true",
                                help="只生成并打印计划，不执行")
    ssh_config_set.set_defaults(fn=lambda a: cmd_ssh_config_set(ctx, a))
    ssh_config_test = ssh_config_sub.add_parser(
        "test", help="只读：sshd -t 校验 + sshd -T 生效的托管值")
    ssh_config_test.set_defaults(fn=lambda a: cmd_ssh_config_test(ctx))
    # Phase 4 迁移：导出清单里的 active 托管密钥（私钥永不迁移），
    # script 形态是可直接拷到目标服务器上跑的重放脚本；migrate 是
    # 在本机对暂存家目录跑同一份脚本（验证用，不写真实用户家目录）。
    ssh_export = ssh_sub.add_parser(
        "export", help="导出 active 托管密钥（json 默认，或可重放的 script）")
    ssh_export.add_argument("--format", choices=["json", "script"],
                            default="json")
    ssh_export.add_argument("--user", default=None,
                            help="script 导出时指定用户（默认取唯一的托管用户）")
    ssh_export.set_defaults(fn=lambda a: cmd_ssh_export(ctx, a))
    ssh_migrate = ssh_sub.add_parser(
        "migrate", help="在本机对暂存家目录重放迁移（验证用，不写真实家目录）")
    ssh_migrate.add_argument("--user", required=True)
    ssh_migrate.add_argument("--target-home", required=True,
                             help="暂存家目录（/home、/root 之外）")
    ssh_migrate.add_argument("--yes", action="store_true")
    ssh_migrate.set_defaults(fn=lambda a: cmd_ssh_migrate(ctx, a))
    # Phase 2 写操作：每次写之前先打印计划，--yes 跳过确认但不跳过
    # 安全检查（最后-key 保护、格式校验、live 未登记 key 守卫）。
    ssh_add = ssh_sub.add_parser("add", help="给托管用户添加一把公钥")
    ssh_add.add_argument("--user", required=True)
    ssh_add.add_argument("--key", required=True,
                         help="公钥行全文（`类型 base64 [注释]`）")
    ssh_add.add_argument("--purpose", default="")
    ssh_add.add_argument("--name", default=None)
    ssh_add.add_argument("--yes", action="store_true")
    # Phase 16 R-09：给 root 加 key 须显式确认（RBAC 断言；非 root 无效）。
    ssh_add.add_argument("--confirm-root", action="store_true",
                         help="给 root 加密钥时的显式确认（非 root 用户无效）")
    # Phase 10 R-04：--plan 只生成并打印计划、不写 authorized_keys。
    ssh_add.add_argument("--plan", action="store_true",
                         help="只生成并打印计划，不执行")
    ssh_add.set_defaults(fn=lambda a: cmd_ssh_add(ctx, a))
    ssh_verify = ssh_sub.add_parser(
        "verify", help="校验某用户的 live 指纹与清单是否一致（不做实际登录测试）")
    ssh_verify.add_argument("user")
    ssh_verify.set_defaults(fn=lambda a: cmd_ssh_verify(ctx, a))
    for _action, _status, _help in (
            ("disable", "disabled", "禁用一把密钥（行首加 #，原文保留，可恢复）"),
            ("enable", "active", "启用一把已禁用的密钥"),
            ("revoke", "revoked", "吊销一把密钥（从文件移除，清单记录保留）")):
        _cmd = ssh_sub.add_parser(_action, help=_help)
        _cmd.add_argument("fingerprint", help="密钥指纹（SHA256:...）")
        _cmd.add_argument("--yes", action="store_true")
        # root 的吊销/禁用另须 --confirm-root（最严规则，见设计 §3.6）。
        _cmd.add_argument("--confirm-root", action="store_true",
                          help="root 密钥操作时的显式确认（非 root 用户无效）")
        _cmd.set_defaults(fn=lambda a, _s=_status: cmd_ssh_set_status(ctx, a, _s))
    ssh_rotate = ssh_sub.add_parser(
        "rotate", help="轮换：先加新密钥并验证，再吊销旧密钥")
    ssh_rotate.add_argument("--user", required=True)
    ssh_rotate.add_argument("--old", required=True, help="旧密钥指纹")
    ssh_rotate.add_argument("--new", required=True, help="新公钥行全文")
    ssh_rotate.add_argument("--purpose", default="")
    ssh_rotate.add_argument("--yes", action="store_true")
    ssh_rotate.add_argument("--confirm-root", action="store_true",
                            help="root 轮换时吊销旧密钥的显式确认")
    ssh_rotate.set_defaults(fn=lambda a: cmd_ssh_rotate(ctx, a))

    # Phase 17：通用用户管理与用户组（User 模块的命令）+ bot 薄别名。
    # user 命令是通用入口；bot 命令只是拼通用操作的别名，不含逻辑。
    user_cmd = sub.add_parser("user", help="通用用户管理：建/删/禁/启用户与用户组")
    user_sub = user_cmd.add_subparsers(dest="user_action", required=True)
    user_add = user_sub.add_parser("add", help="创建一个普通登录用户（无密码、无附加组）")
    user_add.add_argument("--name", required=True)
    user_add.add_argument("--shell", choices=["/bin/bash", "/usr/sbin/nologin"],
                          default="/bin/bash")
    user_add.add_argument("--group", default=None,
                          help="加进已存在的用户组（组须先创建）")
    user_add.add_argument("--policy", default=None,
                          help="策略备注（缺省为通用文本）")
    user_add.add_argument("--purpose", default="", help="第一把密钥的用途")
    user_add.add_argument("--pubkey", default=None, help="第一把密钥的公钥行全文")
    user_add.add_argument("--generate-key", action="store_true",
                          help="现场生成一对 Ed25519 密钥")
    user_add.add_argument("--yes", action="store_true")
    user_add.set_defaults(fn=lambda a: cmd_user_add(ctx, a))
    user_list = user_sub.add_parser("list", help="列出登录用户（可按组过滤）")
    user_list.add_argument("--group", default=None)
    user_list.set_defaults(fn=lambda a: cmd_user_list(ctx, a))
    user_show = user_sub.add_parser("show", help="看一个用户的清单记录、所在组与 live 密钥指纹")
    user_show.add_argument("name")
    user_show.set_defaults(fn=lambda a: cmd_user_show(ctx, a))
    for _action, _shell, _help in (
            ("disable", "/usr/sbin/nologin", "禁用用户（shell → nologin，不让登录）"),
            ("enable", "/bin/bash", "启用用户（shell → /bin/bash）")):
        _cmd = user_sub.add_parser(_action, help=_help)
        _cmd.add_argument("name")
        _cmd.add_argument("--yes", action="store_true")
        _cmd.set_defaults(fn=lambda a, _s=_shell: cmd_user_set_shell(ctx, a, _s))
    user_remove = user_sub.add_parser("remove", help="删除用户及其家目录（须全是 airctl 创建的密钥）")
    user_remove.add_argument("name")
    user_remove.add_argument("--yes", action="store_true")
    user_remove.set_defaults(fn=lambda a: cmd_user_remove(ctx, a))
    user_rotate = user_sub.add_parser("rotate", help="轮换用户的密钥")
    user_rotate.add_argument("name")
    user_rotate.add_argument("--old", default=None,
                             help="旧密钥指纹（缺省为唯一一把 active 的 airctl 密钥）")
    user_rotate.add_argument("--new", default=None, help="新公钥行全文")
    user_rotate.add_argument("--generate-key", action="store_true",
                             help="现场生成一对 Ed25519 密钥")
    user_rotate.add_argument("--purpose", default="")
    user_rotate.add_argument("--yes", action="store_true")
    user_rotate.set_defaults(fn=lambda a: cmd_user_rotate(ctx, a))
    user_key_cleanup = user_sub.add_parser("key-cleanup", help="删除 staging 私钥的服务器副本（取走之后）")
    user_key_cleanup.add_argument("--name", required=True)
    user_key_cleanup.add_argument("--backup-name", required=True)
    user_key_cleanup.add_argument("--yes", action="store_true")
    user_key_cleanup.set_defaults(fn=lambda a: cmd_user_key_cleanup(ctx, a))
    user_grant_sudo = user_sub.add_parser(
        "grant-sudo", help="给用户 ubuntu 同款免密 sudo（须 --confirm-sudo）")
    user_grant_sudo.add_argument("name")
    user_grant_sudo.add_argument("--confirm-sudo", action="store_true",
                                 help="显式确认：这是 root 等价授权")
    user_grant_sudo.add_argument("--yes", action="store_true")
    user_grant_sudo.set_defaults(fn=lambda a: cmd_user_grant_sudo(ctx, a))
    user_revoke_sudo = user_sub.add_parser(
        "revoke-sudo", help="收回用户的免密 sudo（移出 sudo 组 + 删 sudoers 文件）")
    user_revoke_sudo.add_argument("name")
    user_revoke_sudo.add_argument("--yes", action="store_true")
    user_revoke_sudo.set_defaults(fn=lambda a: cmd_user_revoke_sudo(ctx, a))
    user_group = user_sub.add_parser("group", help="用户组：通用分组（真实 Linux 组 + 清单记录）")
    user_group_sub = user_group.add_subparsers(dest="user_group_action",
                                               required=True)
    user_group_create = user_group_sub.add_parser("create", help="创建一个用户组")
    user_group_create.add_argument("--name", required=True)
    user_group_create.add_argument("--note", default="")
    user_group_create.add_argument("--yes", action="store_true")
    user_group_create.set_defaults(fn=lambda a: cmd_user_group_create(ctx, a))
    user_group_list = user_group_sub.add_parser("list", help="列出全部用户组")
    user_group_list.set_defaults(fn=lambda a: cmd_user_group_list(ctx))
    user_group_show = user_group_sub.add_parser("show", help="看一个组的清单记录与 live 成员对照")
    user_group_show.add_argument("name")
    user_group_show.set_defaults(fn=lambda a: cmd_user_group_show(ctx, a))
    user_group_add = user_group_sub.add_parser("add-member", help="把用户加进组")
    user_group_add.add_argument("--group", required=True)
    user_group_add.add_argument("--user", required=True)
    user_group_add.add_argument("--yes", action="store_true")
    user_group_add.set_defaults(fn=lambda a: cmd_user_group_add_member(ctx, a))
    user_group_remove = user_group_sub.add_parser("remove-member", help="把用户移出组")
    user_group_remove.add_argument("--group", required=True)
    user_group_remove.add_argument("--user", required=True)
    user_group_remove.add_argument("--yes", action="store_true")
    user_group_remove.set_defaults(fn=lambda a: cmd_user_group_remove_member(ctx, a))
    user_group_delete = user_group_sub.add_parser("delete", help="删除一个空用户组")
    user_group_delete.add_argument("--name", required=True)
    user_group_delete.add_argument("--yes", action="store_true")
    user_group_delete.set_defaults(fn=lambda a: cmd_user_group_delete(ctx, a))

    bot_cmd = sub.add_parser("bot", help="bot 用户薄别名：等价于 user/group 通用操作（bots 组）")
    bot_sub = bot_cmd.add_subparsers(dest="bot_action", required=True)
    bot_add = bot_sub.add_parser("add", help="创建一个 bot 用户（进 bots 组，挂第一把密钥）")
    bot_add.add_argument("--name", required=True)
    bot_add.add_argument("--pubkey", default=None)
    bot_add.add_argument("--generate-key", action="store_true")
    bot_add.add_argument("--yes", action="store_true")
    bot_add.set_defaults(fn=lambda a: cmd_bot_add(ctx, a))
    bot_list = bot_sub.add_parser("list", help="列出 bots 组的成员")
    bot_list.set_defaults(fn=lambda a: cmd_bot_list(ctx))
    bot_show = bot_sub.add_parser("show", help="看一个 bot 用户")
    bot_show.add_argument("name")
    bot_show.set_defaults(fn=lambda a: cmd_bot_show(ctx, a))
    for _action, _shell, _help in (
            ("disable", "/usr/sbin/nologin", "禁用 bot 用户"),
            ("enable", "/bin/bash", "启用 bot 用户")):
        _cmd = bot_sub.add_parser(_action, help=_help)
        _cmd.add_argument("name")
        _cmd.add_argument("--yes", action="store_true")
        _cmd.set_defaults(fn=lambda a, _s=_shell: cmd_bot_set_shell(ctx, a, _s))
    bot_remove = bot_sub.add_parser("remove", help="删除 bot 用户及其家目录")
    bot_remove.add_argument("name")
    bot_remove.add_argument("--yes", action="store_true")
    bot_remove.set_defaults(fn=lambda a: cmd_bot_remove(ctx, a))
    bot_rotate = bot_sub.add_parser("rotate", help="轮换 bot 用户的密钥")
    bot_rotate.add_argument("name")
    bot_rotate.add_argument("--old", default=None)
    bot_rotate.add_argument("--new", default=None)
    bot_rotate.add_argument("--generate-key", action="store_true")
    bot_rotate.add_argument("--yes", action="store_true")
    bot_rotate.set_defaults(fn=lambda a: cmd_bot_rotate(ctx, a))
    bot_key_cleanup = bot_sub.add_parser("key-cleanup", help="删除 staging 私钥的服务器副本（取走之后）")
    bot_key_cleanup.add_argument("--name", required=True)
    bot_key_cleanup.add_argument("--backup-name", required=True)
    bot_key_cleanup.add_argument("--yes", action="store_true")
    bot_key_cleanup.set_defaults(fn=lambda a: cmd_bot_key_cleanup(ctx, a))

    service_list = sub.add_parser("service-list",
                                  help="列出全部 systemd unit 及其三分类与状态")
    service_list.set_defaults(fn=lambda a: cmd_service_list(ctx))
    systemd_cmd = sub.add_parser("systemd",
                                 help="systemd 只读发现：扫描 unit 并三分类")
    systemd_sub = systemd_cmd.add_subparsers(dest="systemd_action",
                                             required=True)
    systemd_discover = systemd_sub.add_parser(
        "discover", help="只读扫描全部 unit 文件并分类，不改清单")
    systemd_discover.set_defaults(fn=lambda a: cmd_systemd_discover(ctx))
    listing = sub.add_parser("list", help="列出已登记服务和目录")
    listing.set_defaults(fn=lambda a: cmd_list(ctx))
    # Phase 10 R-03：调和器，默认 dry-run（只打印动作集，不改任何东西）；
    # --apply 明确拒绝（执行模式尚未实现）。
    reconcile_cmd = sub.add_parser(
        "reconcile",
        help="调和器：期望（清单）vs 实际（live 探测）→ 最小动作集（默认 dry-run）")
    reconcile_cmd.add_argument("--dry-run", action="store_true",
                               help="只打印动作集，不执行（默认行为）")
    reconcile_cmd.add_argument("--apply", action="store_true",
                               help="执行动作集（尚未实现：会明确拒绝）")
    reconcile_cmd.set_defaults(fn=lambda a: cmd_reconcile(ctx, a))
    # Phase 10 R-04：plan 是调用方式，不是独立执行路径。
    plan_cmd = sub.add_parser(
        "plan", help="只生成并打印写命令的计划，不执行：airctl plan ssh add …")
    plan_cmd.add_argument("rest", nargs=argparse.REMAINDER,
                          help="要生成计划的写命令及其参数")
    plan_cmd.set_defaults(fn=lambda a: cmd_plan(ctx, a))
    config = sub.add_parser("config", help="显示唯一配置来源与系统身份记录")
    config.set_defaults(fn=lambda a: cmd_config(ctx))

    internal = sub.add_parser("_privileged", help=argparse.SUPPRESS)
    internal.set_defaults(internal=True)
    return parser


def _needs_sudo_context(args):
    """本次 add/install 是否必须在提权上下文（root）中执行。

    system/env 类安装必须走 sudo 提权路径：如果像普通安装那样先降到 ops，
    后面的 KindSpec.sudo 检查一定拒绝。非提权上下文由安装器/向导的检查
    明确报错（请使用 sudo），而不是静默降级。
    """
    if args.cmd == "install":
        # apt 本来就不经过降级（只通过受限 helper 提权单个 apt 命令），保持原行为。
        if args.type == "apt":
            return True
        return registration_mod.requires_sudo_context(args.kind)
    if args.cmd == "add":
        kind = getattr(args, "kind", None)
        return kind is not None and registration_mod.requires_sudo_context(kind)
    return False


def _is_ops_execution_exception(args):
    """本次调用是否不走默认的 ops 内部执行（Phase 18 例外表）。

    例外只有三类：init / uninstall（必须以 root 跑，建管理用户、
    控制面与 sudoers 规则，自身调 require_root）；_needs_sudo_context()
    的命令（system/env add/install、apt install，走 root 提权路径）。
    其余一切命令——含读命令（status / ssh list / health / plan /
    audit-log / events）——默认内部以 ops 执行。_privileged 内部
    入口不在这里判断：main() 在它之前就已分流。
    """
    if args.cmd in {"init", "uninstall"}:
        return True
    return _needs_sudo_context(args)


def main(argv=None):
    pkg_dir = Path(__file__).resolve().parents[2]
    try:
        ctx = bootstrap_mod.build_context(pkg_dir)
        parser = _build_parser(ctx)
        supplied = list(sys.argv[1:] if argv is None else argv)
        args = parser.parse_args(supplied)
        if getattr(args, "internal", False):
            privileges.require_root()
            try:
                request = json.load(sys.stdin)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValidationError(f"特权请求不是有效 JSON：{exc}") from exc
            print(json.dumps(privileged_ops.dispatch(ctx, request), ensure_ascii=False))
            return 0
        # Phase 18：调用身份开放、内部执行默认 ops。身份切换在审计
        # 记录器安装之前做：重执行（sudo -u ops）的父进程直接以子
        # 进程的退出码退出（SystemExit），不进 command_span、不写
        # 审计记录——子进程（ops）自己装记录器、自己记；否则父进程
        # 会在 span 里把一次成功的重执行记成 failure（SystemExit）。
        # 切换失败（PermissionBoundaryError，如入口缺失、管理用户
        # 未初始化）是分发前失败，与 argparse 用法错误同类，不进审计。
        # 只在真实 CLI 入口（argv 未提供、取 sys.argv）时切换：
        # 编程式 main(argv) 调用在进程内跑，调用方自负身份责任——
        # 单进程测试套件以 root 跑，进程内降级会永久改变测试进程
        # 的身份；真实入口的进程切换身份才是安全的。
        if argv is None and not _is_ops_execution_exception(args):
            privileges.ensure_ops_context(ctx, supplied)
        # Phase 9：审计接线只活在这里（L4 边界），不在业务函数里。
        # 记录器装不上（审计日志不可写等）时返回 None，命令照常跑；
        # command_span 只包 AUDITED_COMMANDS 表里的写命令，读命令
        # 直接跑；span 包住分发，不只包 args.fn。见 audit/boundary.py
        # 与设计 §10.6。身份切换（Phase 18）在上面已做完，不在 span
        # 里：切换拒绝是分发前失败，不进审计（见上）。
        # Phase 10 R-04：--plan 只生成计划、不写任何东西，不是写命令，
        # 不进审计日志（否则一条没加 key 的 ssh add 会被记成
        # ssh.key_add success）。plan 判据只读 argparse 结果，不改
        # audit 包本身。
        recorder = None
        audit_action = None
        audit_recorder_mod = None
        plan_only_run = bool(getattr(args, "plan", False))
        if not plan_only_run:
            try:
                from ..audit import boundary as audit_boundary
                from ..audit.services import audit_service as audit_recorder
                audit_recorder_mod = audit_recorder
                audit_action = audit_boundary.audit_action_for_args(args)
                recorder = audit_recorder.install_recorder(ctx)
            except Exception:
                recorder, audit_action = None, None

        def _dispatch():
            return args.fn(args)

        def _run():
            if audit_action is not None and recorder is not None:
                with recorder.command_span(
                        audit_action.action, audit_action.subject,
                        audit_action.subject_type):
                    return _dispatch()
            return _dispatch()

        # Phase 13（CLI 输出契约，见设计文档 §13）：stdout 是机器可
        # 读的结果，stderr 是警告 / 错误，退出码是业务结果。审计写
        # 失败不改变退出码，但必须可见：命令结束时（成功与拒绝都
        # 一样）把本进程攒下的缺口警告行打到 stderr，一条缺口一行；
        # 被审计的写命令跑时记录器根本没装上，也发一条 AIR-AUDIT-002。
        # finally 里不再 import（import 失败会盖掉原结果）：警告格
        # 式函数从上面已抓到的模块引用取，抓不到时用字面量兜底。
        try:
            return _run()
        finally:
            if recorder is not None:
                for line in recorder.gap_warnings():
                    print(line, file=sys.stderr)
            elif audit_action is not None:
                print(audit_recorder_mod
                      .format_recorder_unavailable_warning()
                      if audit_recorder_mod is not None else
                      "[AIR-AUDIT-002] 审计记录器未能启动，"
                      "本次写操作将无审计记录；操作本身已完成。",
                      file=sys.stderr)
    except AirctlError as exc:
        # Never print arbitrary exception text here: existing call sites may embed
        # paths, command arguments, or subprocess output in it.
        # safe_detail 是抛错处显式填的安全细节（如锁定文件名），可打印。
        print(f"airctl: [{exc.code}] {exc.safe_message}", file=sys.stderr)
        if getattr(exc, "safe_detail", ""):
            print(f"  详情：{exc.safe_detail}", file=sys.stderr)
        if isinstance(exc, CommandError):
            rc = exc.context.get("returncode")
            if rc is not None:
                print(f"  退出码：{rc}", file=sys.stderr)
            failure = exc.context.get("failure")
            if failure in {"timeout", "spawn", "nonzero_exit"}:
                print(f"  失败类别：{failure}", file=sys.stderr)
            timeout = exc.context.get("timeout_seconds")
            if isinstance(timeout, (int, float)):
                print(f"  超时秒数：{timeout:g}", file=sys.stderr)
            err_no = exc.context.get("errno")
            if isinstance(err_no, int):
                print(f"  系统错误号：{err_no}", file=sys.stderr)
        return 2
    except OSError:
        print("airctl: [AIR-SYS-001] 文件系统或系统调用失败。", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("airctl: [AIR-INTERRUPT-001] 用户中断。", file=sys.stderr)
        return 130
    except Exception:
        print("airctl: [AIR-INTERNAL-001] 内部错误。", file=sys.stderr)
        return 2
