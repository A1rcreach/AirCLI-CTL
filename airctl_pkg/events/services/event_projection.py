"""事件投影：从事件日志派生告警与快照摘要（Event Sourcing 的读侧）。

CQRS / Command-Query Separation：写侧只追加事件，读侧（这里）
只读日志、从不写日志。告警与快照摘要都是派生状态——删掉投影
重算即可恢复，不丢事实；事件日志才是事实来源。

告警规则（Prometheus Alertmanager 的分组/去重思想的单节点版，
只取了 grouping + dedup；silence 与 routing 是将来扩展，不在本期）：
- 只有 ALERT_RULES 里的 kind 才产生告警：restart_loop、
  unit_changed、sshd_config_changed、unregistered_key、
  airctl.audit_gap（Phase 13：审计缺口本身就是告警）。
- 去重：同一 (kind, subject) 在去重窗口内只产生一条告警，重复
  事件只让 count++、last_seen 后移；窗口外的新事件开一条新告警，
  旧告警标记为 resolved（原因：去重窗口已过，视为新事件）。
- 解除：`<kind>.resolved` 事件把对应的待处理告警标为 resolved。
- restart_loop 计数规则（Q7 暂定值：10 分钟 5 次）：除了 drift
  派生的 systemd.restart_loop 事件，也直接数
  systemd.unit_restarted 事件——同一 subject 在 10 分钟窗口内
  满 5 次即产生一条 restart_loop 告警。

drift → event 映射：status / audit 的直接探测路径保持权威（见
设计文档 §8.1 决策规则），这里只规定“如果把一条 drift 变成事件，
它叫什么、主体是谁”，不替代直接探测。
"""
import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from ... import settings
from ...domain import systemd_units as units_domain
from ..domain.events import EVENT_SCHEMA_VERSION, drift_severity_to_event

# drift kind → 事件 kind。未列出的 drift kind 回退为 service.<kind>。
DRIFT_TO_EVENT_KIND = {
    "unregistered_key": "ssh.unregistered_key",
    "missing_key": "ssh.missing_key",
    "key_changed": "ssh.key_changed",
    "ssh_perms": "ssh.ssh_perms",
    "sshd_config_changed": "ssh.sshd_config_changed",
    "unregistered_unit": "systemd.unregistered_unit",
    "unregistered_external_unit": "systemd.unregistered_external_unit",
    "missing_unit": "systemd.missing_unit",
    "unit_changed": "systemd.unit_changed",
    "unit_not_loaded": "systemd.unit_not_loaded",
    "unit_inactive": "systemd.unit_inactive",
    "restart_loop": "systemd.restart_loop",
    "unregistered_dir": "service.unregistered_dir",
    "missing_dir": "service.missing_dir",
    "port_mismatch": "service.port_mismatch",
    "unknown_listener": "service.unknown_listener",
    "unattributed_listener": "service.unattributed_listener",
    "undeclared_port": "service.undeclared_port",
    "unregistered_container": "service.unregistered_container",
}

# 产生告警的事件 kind → 告警严重度下限。其他 kind 只进日志，不告警。
ALERT_RULES = {
    "systemd.restart_loop": "critical",
    "systemd.unit_changed": "warn",
    "ssh.sshd_config_changed": "warn",
    "ssh.unregistered_key": "warn",
    # Phase 13：审计缺口（airctl.audit_gap）本身就是告警，与其它
    # drift 同一套去重/解除规则走 rebuild_alerts；告警是统一日志
    # 上的投影，不在审计包里另写告警逻辑（告警消费日志，不写日志）。
    # 缺口事件进不了日志时（双失败）没有事件可投影，告警发不出——
    # 那条路走 stderr 警告 + 落点文件（见设计文档 §13 的失败矩阵）。
    "airctl.audit_gap": "warn",
}

# 去重窗口：同一 (kind, subject) 在此窗口内只算一条告警。
ALERT_DEDUP_WINDOW_SECONDS = settings.EVENT_DEDUP_WINDOW_SECONDS

# restart_loop 计数规则：Q7 暂定值，10 分钟内 5 次（与
# domain/systemd_units 的常量同一来源，只改那两处）。
RESTART_LOOP_WINDOW = timedelta(
    minutes=units_domain.RESTART_LOOP_WINDOW_MINUTES)
RESTART_LOOP_THRESHOLD = units_domain.RESTART_LOOP_WINDOW_THRESHOLD

_UNIT_RE = re.compile(r"([A-Za-z0-9_@.\-]+\.(?:service|socket|timer))")
_SEVERITY_ORDER = {"info": 0, "warn": 1, "critical": 2}


def event_kind_for_drift(drift_kind):
    """drift kind → 事件 kind；未登记的 drift kind 回退为 service.<kind>。"""
    return DRIFT_TO_EVENT_KIND.get(drift_kind, f"service.{drift_kind}")


def source_for_event_kind(event_kind):
    return event_kind.split(".", 1)[0]


def subject_for_drift(drift_kind, service, detail):
    """drift 的主体：指纹优先（ssh 类），其次 unit 名，最后服务名。

    detail 是自由文本，所以按固定形态提取：SHA256 指纹、*.service；
    都没有就用 drift 的 service 字段；再没有就是空字符串。
    """
    from ..domain.events import fingerprint_in_text
    fingerprint = fingerprint_in_text(detail or "")
    if fingerprint:
        return fingerprint
    match = _UNIT_RE.search(detail or "")
    if match:
        return match.group(1)
    return service or ""


def drift_fingerprint(drift_kind, subject, detail):
    """一条 drift 的稳定指纹：kind + subject + detail 的 sha256。

    observer 用它判断“这条 drift 是新出现的、还是一直存在的”——
    只有新出现的才发事件（Kubernetes informers 的 watch + resync
    思想：resync 全量读，变化才通知），避免每次 status 都重复发事件。
    """
    blob = f"{drift_kind}\n{subject}\n{detail or ''}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def drift_to_event_fields(item):
    """DriftItem（或同形 dict）→ (source, kind, severity, subject,
    payload)。item 用 getattr 读，不 import observed，保持解耦。"""
    if isinstance(item, dict):
        kind = item.get("kind", "")
        severity = item.get("severity", "warn")
        service = item.get("service") or ""
        detail = item.get("detail", "")
    else:
        kind = getattr(item, "kind", "")
        severity = getattr(item, "severity", "warn")
        service = getattr(item, "service", "") or ""
        detail = getattr(item, "detail", "")
    event_kind = event_kind_for_drift(kind)
    subject = subject_for_drift(kind, service, detail)
    payload = {
        "drift_kind": kind,
        "drift_fingerprint": drift_fingerprint(kind, subject, detail),
        "detail": detail,
        "service": service,
    }
    return (source_for_event_kind(event_kind), event_kind,
            drift_severity_to_event(severity), subject, payload)


def _parse_ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _max_severity(first, second):
    return (first if _SEVERITY_ORDER.get(first, 0) >= _SEVERITY_ORDER.get(second, 0)
            else second)


@dataclass
class Alert:
    """一条去重后的告警（派生状态，可从日志重算）。

    status：active（待处理）/ resolved（已解除）。count 是合并的
    事件数；first_seen / last_seen 是窗口内的首末时间。
    """
    kind: str
    subject: str
    severity: str = "warn"
    count: int = 1
    first_seen: str = ""
    last_seen: str = ""
    status: str = "active"
    last_event_id: str = ""
    detail: str = ""
    resolved_reason: str = ""

    def as_dict(self):
        return asdict(self)


def evaluate_restart_loop(events):
    """数 systemd.unit_restarted 事件：同一 subject 在 10 分钟窗口
    内满 5 次即返回 {subject: (count, first_seen, last_seen)}。

    这是 restart_loop 的事件计数版判定（Q7 暂定阈值），与 probe
    的 journal/NRestarts 判定互补：probe 看 live 状态，这里看事件
    历史。没有 unit_restarted 事件时返回空——不编造告警。
    """
    by_subject = {}
    for event in events:
        if event.kind != "systemd.unit_restarted":
            continue
        by_subject.setdefault(event.subject or "", []).append(event)
    result = {}
    for subject, items in by_subject.items():
        stamps = sorted(_parse_ts(e.timestamp) for e in items)
        for index, start in enumerate(stamps):
            window = [t for t in stamps[index:]
                      if t - start <= RESTART_LOOP_WINDOW]
            if len(window) >= RESTART_LOOP_THRESHOLD:
                result[subject] = (len(window),
                                   window[0].isoformat(timespec="seconds"),
                                   window[-1].isoformat(timespec="seconds"))
                break
    return result


def rebuild_alerts(events, now=None):
    """从事件列表重算全部告警（纯函数，读侧唯一的规则实现）。

    顺序：按 timestamp 正序重放；ALERT_RULES 外的 kind 跳过；
    `<kind>.resolved` 解除对应告警；去重窗口内重复合并（count++），
    窗口外重复开新告警（旧的标 resolved）；最后把
    evaluate_restart_loop 的计数结果并进来（已有同 subject 的
    restart_loop 告警时只抬高 count，不另开一条）。
    """
    now = now or datetime.now(timezone.utc)
    alerts = []
    active = {}  # (kind, subject) -> Alert
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.kind.endswith(".resolved"):
            base = event.kind[: -len(".resolved")]
            key = (base, event.subject)
            alert = active.pop(key, None)
            if alert is not None:
                alert.status = "resolved"
                alert.resolved_reason = "已解除（收到 resolved 事件）。"
                alert.last_seen = event.timestamp
            continue
        if event.kind not in ALERT_RULES:
            continue
        key = (event.kind, event.subject)
        floor = ALERT_RULES[event.kind]
        severity = _max_severity(event.severity, floor)
        alert = active.get(key)
        if alert is not None:
            first = _parse_ts(alert.first_seen)
            if (_parse_ts(event.timestamp) - first).total_seconds() \
                    <= ALERT_DEDUP_WINDOW_SECONDS:
                alert.count += 1
                alert.last_seen = event.timestamp
                alert.last_event_id = event.id
                alert.detail = event.payload.get("detail", alert.detail)
                alert.severity = _max_severity(alert.severity, severity)
                continue
            alert.status = "resolved"
            alert.resolved_reason = "去重窗口已过，视为新事件。"
            active.pop(key, None)
        alert = Alert(kind=event.kind, subject=event.subject,
                      severity=severity, count=1,
                      first_seen=event.timestamp, last_seen=event.timestamp,
                      status="active", last_event_id=event.id,
                      detail=event.payload.get("detail", ""))
        alerts.append(alert)
        active[key] = alert
    for subject, (count, first, last) in evaluate_restart_loop(events).items():
        key = ("systemd.restart_loop", subject)
        alert = active.get(key)
        if alert is not None:
            if count > alert.count:
                alert.count = count
            alert.last_seen = max(alert.last_seen, last)
            alert.detail = (f"unit {subject} 在 10 分钟内重启 {count} 次"
                            "（事件计数，暂定阈值 5 次，见设计 Q7）。")
            continue
        if any(a.kind == "systemd.restart_loop" and a.subject == subject
               for a in alerts):
            continue
        alert = Alert(kind="systemd.restart_loop", subject=subject,
                      severity="critical", count=count, first_seen=first,
                      last_seen=last, status="active",
                      detail=f"unit {subject} 在 10 分钟内重启 {count} 次"
                             "（事件计数，暂定阈值 5 次，见设计 Q7）。")
        alerts.append(alert)
        active[key] = alert
    return alerts


def open_drift_fingerprints(events):
    """从日志重算当前未解除的 drift 指纹：{fingerprint: (kind, subject)}。

    drift 事件带 payload.drift_fingerprint；同 kind 的 .resolved
    事件把它移出。observer 用它做变化检测（新 drift 才发事件）。
    """
    open_items = {}
    for event in sorted(events, key=lambda e: e.timestamp):
        fingerprint = event.payload.get("drift_fingerprint")
        if not fingerprint:
            continue
        if event.kind.endswith(".resolved"):
            open_items.pop(fingerprint, None)
        else:
            open_items[fingerprint] = (event.kind, event.subject)
    return open_items


def audit_gap_summary(events, unrecorded_gaps, corrupt=0,
                        acknowledgements=None):
    """审计缺口摘要（纯函数，Phase 13）：日志内缺口事件 + 落点文件。

    events：统一日志里的事件条目（已投影回 Event）；unrecorded_gaps：
    落点文件（audit-gaps.jsonl）里的记录（每条 {at, action, reason}）。
    两边不重叠：缺口事件写进日志了的只计 gap_events，双失败才进落
    点，所以 total_gaps = gap_events + unrecorded_gaps。last_* 取各
    自最后一条（按 timestamp / at 排序后的末尾）。corrupt > 0（读日志
    时有损坏行 / 文件不可读）时 log_readable=False：计数可能不全，
    不知道就是不知道，不编一个零。

    Phase 19（缺口确认）：acknowledgements 是已确认记录的派生列表，
    每条 {gap_ref, gap_at, acknowledged_at, acknowledged_by,
    reason}，gap_ref 是缺口的规范引用——日志内缺口取其事件 id，
    未能入链的缺口取 "unrecorded:<at>"。确认过的缺口仍计入
    total_gaps（事实没变），但单列 acknowledged_gaps /
    unacknowledged_gaps：只有未确认的缺口才说明“还有没处理的问题”。
    acknowledged / unacknowledged 两张明细表按缺口时间升序。
    确认记录本身不删、不改任何缺口事件（见 ADR-011）。
    """
    gaps = [e for e in (events or []) if e.kind == "airctl.audit_gap"]
    gaps.sort(key=lambda e: e.timestamp)
    unrecorded = sorted(unrecorded_gaps or [],
                        key=lambda r: str(r.get("at", "")))
    last_gap = gaps[-1] if gaps else None
    last_unrecorded = unrecorded[-1] if unrecorded else None
    acks = {}
    for ack in (acknowledgements or []):
        ref = (ack or {}).get("gap_ref")
        if ref and ref not in acks:
            acks[ref] = ack
    acknowledged = []
    unacknowledged = []
    for event in gaps:
        ref = event.id
        ack = acks.get(ref)
        if ack is not None:
            acknowledged.append({
                "ref": ref, "gap_at": event.timestamp,
                "gap_action": (event.payload or {}).get("action", ""),
                "gap_reason": (event.payload or {}).get("reason", ""),
                "acknowledged_at": ack.get("acknowledged_at"),
                "acknowledged_by": ack.get("acknowledged_by", ""),
                "reason": ack.get("reason", "")})
        else:
            unacknowledged.append({
                "ref": ref, "at": event.timestamp,
                "action": (event.payload or {}).get("action", ""),
                "reason": (event.payload or {}).get("reason", "")})
    for record in unrecorded:
        ref = "unrecorded:%s" % record.get("at", "")
        ack = acks.get(ref)
        if ack is not None:
            acknowledged.append({
                "ref": ref, "gap_at": record.get("at"),
                "gap_action": record.get("action", ""),
                "gap_reason": record.get("reason", ""),
                "acknowledged_at": ack.get("acknowledged_at"),
                "acknowledged_by": ack.get("acknowledged_by", ""),
                "reason": ack.get("reason", "")})
        else:
            unacknowledged.append({
                "ref": ref, "at": record.get("at"),
                "action": record.get("action", ""),
                "reason": record.get("reason", "")})
    # 确认记录引用的缺口若已不在上面两张表里（缺口事件被删只在链
    # 损坏时发生，那时 log_readable 已是 False），仍列在已确认里、
    # 不隐藏：确认是事实，缺口是事实，两边都不能静默丢。
    known_refs = {item["ref"] for item in acknowledged + unacknowledged}
    for ref, ack in acks.items():
        if ref not in known_refs:
            acknowledged.append({
                "ref": ref, "gap_at": ack.get("gap_at"),
                "gap_action": ack.get("gap_action", ""),
                "gap_reason": ack.get("gap_reason", ""),
                "acknowledged_at": ack.get("acknowledged_at"),
                "acknowledged_by": ack.get("acknowledged_by", ""),
                "reason": ack.get("reason", "")})
    acknowledged.sort(key=lambda item: str(item.get("gap_at") or ""))
    unacknowledged.sort(key=lambda item: str(item.get("at") or ""))
    return {
        "gap_events": len(gaps),
        "gap_event_last_at": last_gap.timestamp if last_gap else None,
        "gap_event_last_reason": (
            (last_gap.payload or {}).get("reason") if last_gap else None),
        "unrecorded_gaps": len(unrecorded),
        "unrecorded_last_at": (
            last_unrecorded.get("at") if last_unrecorded else None),
        "unrecorded_last_reason": (
            last_unrecorded.get("reason") if last_unrecorded else None),
        "total_gaps": len(gaps) + len(unrecorded),
        "acknowledged_gaps": len(acknowledged),
        "unacknowledged_gaps": len(unacknowledged),
        "acknowledged": acknowledged,
        "unacknowledged": unacknowledged,
        "log_readable": corrupt == 0,
    }


def events_summary(events):
    """快照里 events 段的派生摘要：日志条数 + 待处理告警数。"""
    alerts = rebuild_alerts(events)
    return {
        "schema_version": EVENT_SCHEMA_VERSION,
        "log_events": len(events),
        "open_alerts": sum(1 for a in alerts if a.status == "active"),
        "alerts": [a.as_dict() for a in alerts if a.status == "active"],
    }
