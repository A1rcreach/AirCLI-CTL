"""事件发布入口：写命令与观测的事件出口（只追加，不改业务返回值）。

用法分两类（见设计文档 §8.1 决策规则）：
- 写命令（ssh key 生命周期、sshd config set、service 生命周期）：
  命令成功后调 emit() 记一笔“发生了什么”。emit 永不抛异常——
  事件记不上不该让一次成功的写操作失败；失败时只返回 None，
  调用方原样返回业务结果。直接调用仍是命令本身的执行路径，
  事件只是附加的通知，不替代返回值。
- 观测（observer.collect_status）：调 sync_drift_events()，只对
  “新出现 / 已消失”的 drift 发事件（变化才通知），已存在的
  drift 不重复发；状态与审计的直接探测路径保持权威，不被事件替代。

本模块只依赖事件包自身 + 统一日志包（airctl_pkg.log）+ settings，
不 import 任何业务模块。事件是统一日志上的一个投影：emit 把 Event
转成 LogEntry（entry_kind="event"）追加进统一日志，list_events 把
统一日志里的 event 条目投影回 Event。
"""
from ...domain.errors import ValidationError
from ...log.domain.log_entry import LogEntry
from ...log.infrastructure.unified_log import UnifiedLog, log_path_for
from ..domain.events import Event, new_event
from ..infrastructure.event_bus import EventBus
from . import event_projection as projection

_BUS = EventBus()


def default_bus():
    """进程内默认总线（订阅告警/审计投影等消费者的接入口）。"""
    return _BUS


def _log_for(ctx):
    return UnifiedLog(log_path_for(ctx))


def entry_from_event(event):
    """Event → 未入链的 LogEntry（entry_kind="event"）。"""
    return LogEntry.from_record("event", event.to_dict())


def event_from_entry(entry):
    """统一日志条目 → Event（只认 entry_kind="event" 的条目）。"""
    if entry.entry_kind != "event":
        raise ValidationError("只有事件条目才能投影成 Event。")
    return Event.from_dict(entry.event_dict())


def emit(ctx, source, kind, severity="info", actor=None, subject="",
         payload=None, correlation_id="", timestamp=None):
    """构造事件 → 发到进程内总线 → 追加进统一日志。

    永不抛异常：总线订阅者失败不影响发布者；日志写失败时返回
    None（调用方不应因此失败）。成功返回 Event。
    """
    try:
        event = new_event(source=source, kind=kind, severity=severity,
                          actor=actor or ctx.user, subject=subject,
                          payload=payload, correlation_id=correlation_id,
                          timestamp=timestamp)
    except Exception:
        return None
    try:
        _BUS.publish(event)
    except Exception:
        pass
    try:
        _log_for(ctx).append(entry_from_event(event))
    except Exception:
        return None
    return event


def list_events(ctx):
    """读统一日志里的全部事件条目并投影回 Event，返回 (events,
    corrupt_lines)。审计条目不在这里出现；损坏行只计数。"""
    entries, corrupt = _log_for(ctx).read_all()
    events = []
    for entry in entries:
        if entry.entry_kind != "event":
            continue
        try:
            events.append(event_from_entry(entry))
        except (ValidationError, ValueError):
            corrupt += 1
    events.sort(key=lambda e: e.timestamp)
    return events, corrupt


def sync_drift_events(ctx, drift_items):
    """把当前 drift 列表与日志里未解除的 drift 对账，只发变化事件。

    返回 {"emitted": 新 drift 事件数, "resolved": 解除事件数}。
    日志读失败时返回零、不发任何事件（避免读不到旧状态就重复发）。
    drift_items 是 DriftItem 或同形 dict（见 projection）。
    """
    try:
        events, _corrupt = list_events(ctx)
        open_items = projection.open_drift_fingerprints(events)
    except Exception:
        return {"emitted": 0, "resolved": 0}
    current = {}
    for item in drift_items or []:
        source, kind, severity, subject, payload = \
            projection.drift_to_event_fields(item)
        current[payload["drift_fingerprint"]] = (source, kind, severity,
                                                 subject, payload)
    emitted = 0
    for fingerprint, (source, kind, severity, subject, payload) in current.items():
        if fingerprint in open_items:
            continue
        event = emit(ctx, source=source, kind=kind, severity=severity,
                     actor="system", subject=subject, payload=payload)
        if event is not None:
            emitted += 1
    resolved = 0
    for fingerprint, (kind, subject) in open_items.items():
        if fingerprint in current:
            continue
        event = emit(ctx, source=projection.source_for_event_kind(kind),
                     kind=kind + ".resolved", severity="info",
                     actor="system", subject=subject,
                     payload={"drift_kind": kind,
                              "drift_fingerprint": fingerprint,
                              "resolved": True})
        if event is not None:
            resolved += 1
    return {"emitted": emitted, "resolved": resolved}
