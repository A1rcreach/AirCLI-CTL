"""审计记录器（L3 应用服务）：事件订阅者 + 边界包装器 + 回填。

本模块是审计唯一的写入方。写入分三路，全部 best-effort（写不上
只计数、不让业务操作失败）：

1. 事件订阅（主路）：业务代码发布领域事件（Phase 6 总线），本
   模块订阅后把写操作事件变成审计记录。业务代码不知道审计存在。
2. 边界包装器（补路）：写命令的拒绝 / 失败没有事件，由 CLI 边界
   的 command_span 在命令出口处补记；成功且已有事件的命令不重复
   记（covered 集合去重）。包装器只活在 CLI 的 main() 里，不进
   业务函数体。
3. 回填：把统一日志里已有的写操作事件一次性变成审计记录
   （source=backfill），不编造时间戳与 actor。

审计缺口（audit gap，Phase 13 产品级可见性，见设计文档 §13）：
审计写失败时记 gaps + 1，并向事件总线发一条 airctl.audit_gap
事件（统一日志是另一条写入路径——事件条目与审计条目同链但不同
kind，审计写失败通常不影响事件条目写入）。订阅者收到 audit_gap
事件时直接忽略（不在 AUDITED_EVENT_KINDS 里），不会递归。
写失败不再只计数：每次缺口攒一条结构化 stderr 警告
（[AIR-AUDIT-001]，见 format_gap_warning），由 CLI 在命令结束时
统一打印，不改变业务命令的退出码；缺口事件也失败时（双失败）
再记 gap_event_failures + 1，并把缺口追加进落点文件
（inventory/audit-gaps.jsonl，不走日志、不走锁）。缺口摘要的
唯一规范读口是本模块的 gap_summary()（日志内缺口事件 + 落点
文件），status / verify / health 都读它。

Phase 11 R-05：审计记录是统一日志（airctl_pkg.log）上的一个投影
（entry_kind="audit"）。本模块只依赖事件包、统一日志包、settings、
domain.errors 与本包的 domain；不 import 任何业务模块（services/*
的业务逻辑、platform/*、plugins/*、interfaces/*）。
"""
import re
import socket
import threading
from contextlib import contextmanager
from dataclasses import replace as _dataclass_replace
from datetime import datetime, timezone

from ... import settings
from ...domain.errors import AirctlError, ValidationError
from ...events.services import emitter as events_emitter
from ...events.services import event_projection as projection
from ...log.domain.log_entry import LogEntry
from ...log.infrastructure.unified_log import (
    UnifiedLog,
    append_unrecorded_gap,
    log_path_for,
    read_unrecorded_gaps,
)
from ..domain.audit_record import AuditRecord, new_audit_record

# 事件 kind → 审计动作。只列写操作事件：drift / 观测事件不是“谁
# 做了什么”，不进审计（读操作也不进，见设计 §10.3）。
EVENT_KIND_TO_ACTION = {
    "ssh.key_added": "ssh.key_add",
    "ssh.key_disabled": "ssh.key_disable",
    "ssh.key_enabled": "ssh.key_enable",
    "ssh.key_revoked": "ssh.key_revoke",
    "ssh.key_rotated": "ssh.key_rotate",
    "ssh.sshd_config_changed": "ssh.sshd_config_set",
    "systemd.unit_installed": "systemd.unit_install",
    "systemd.unit_started": "systemd.unit_start",
    "systemd.unit_stopped": "systemd.unit_stop",
    "systemd.unit_restarted": "systemd.unit_restart",
    "systemd.unit_removed": "systemd.unit_remove",
    "systemd.unit_disabled": "systemd.unit_disable",
}
AUDITED_EVENT_KINDS = frozenset(EVENT_KIND_TO_ACTION)

# 审计缺口事件（写进统一日志，不进审计投影；订阅者会忽略它）。
AUDIT_GAP_EVENT_KIND = "airctl.audit_gap"

# Phase 13 结构化警告码（CLI 输出契约的一部分，见设计文档 §13）：
# AIR-AUDIT-001：一次审计写失败（缺口事件成功与否都发这一条，
# 双失败时原因里追加说明）；AIR-AUDIT-002：记录器本身没装上，
# 本次写命令全程无审计（只在被审计的写命令上发）。
AUDIT_WARNING_CODE = "AIR-AUDIT-001"
RECORDER_UNAVAILABLE_CODE = "AIR-AUDIT-002"

# 原因脱敏：审计失败原因来自异常文本，可能含路径与参数；key=value
# 形的秘密（token / password / secret / api key 等）一律脱敏后再
# 进警告行与缺口事件 payload。200 字符截断 + 去换行，保证警告是
# 一行、可直接打印。
_SECRET_KV_RE = re.compile(
    r"(?i)(token|password|passwd|secret|api[-_]?key|private[-_]?key"
    r"|bearer)\s*=\s*[^\s,;]+")


def _sanitize_reason(reason):
    # 失败原因 -> 可公开的一行文本：脱敏 + 去换行 + 截断 200 字符。
    text = str(reason or "").replace("\r", " ").replace("\n", " ").strip()
    text = _SECRET_KV_RE.sub(r"\1=[已脱敏]", text)
    return text[:200]


def format_gap_warning(reason, gap_event_failed=False):
    # 一条缺口警告行（Phase 13，CLI 输出契约的一部分）。
    # 固定格式，一行，稳定错误码 AIR-AUDIT-001，可读原因，不带堆
    # 栈、不带秘密（reason 先过 _sanitize_reason）。双失败时原因后
    # 追加一句，说明缺口事件也没进日志、已记入落点文件。
    detail = _sanitize_reason(reason)
    if gap_event_failed:
        detail = (f"{detail}；缺口事件也未能写入，"
                  f"已记入 {settings.AUDIT_GAPS_NAME}")
    return (f"[{AUDIT_WARNING_CODE}] 审计记录未能写入（{detail}），"
            "操作本身已完成；缺口已计数。")


def format_recorder_unavailable_warning():
    # 记录器没装上时的一行警告（AIR-AUDIT-002，见 main() 的接线）。
    return (f"[{RECORDER_UNAVAILABLE_CODE}] 审计记录器未能启动，"
            "本次写操作将无审计记录；操作本身已完成。")


def gap_summary(ctx):
    # 审计缺口摘要（Phase 13，唯一规范读口）。
    # 日志内缺口事件数（airctl.audit_gap）+ 落点文件里的双失败数，
    # 两边不重叠，total_gaps 是两者之和。日志读失败时返回
    # log_readable=False、计数为零——不知道就是不知道，不编一个零
    # （调用方据此降级说明）。落点文件读失败时只按 0 计（落点本身
    # 是 best-effort 的最后落点，读不到时日志内的缺口事件仍在）。
    # Phase 19：摘要里再带确认情况（acknowledged / unacknowledged
    # 明细与计数），读口仍是这一个——status / verify / health 都
    # 经这里读，不各写一套。
    try:
        events, corrupt = events_emitter.list_events(ctx)
    except Exception:
        return {"gap_events": 0, "gap_event_last_at": None,
                "gap_event_last_reason": None, "unrecorded_gaps": 0,
                "unrecorded_last_at": None, "unrecorded_last_reason": None,
                "total_gaps": 0, "acknowledged_gaps": 0,
                "unacknowledged_gaps": 0, "acknowledged": [],
                "unacknowledged": [], "log_readable": False}
    try:
        unrecorded, _corrupt = read_unrecorded_gaps(log_path_for(ctx))
    except Exception:
        unrecorded = []
    try:
        acknowledgements = list_acknowledgements(ctx)
    except Exception:
        acknowledgements = []
    return projection.audit_gap_summary(events, unrecorded,
                                        corrupt=corrupt,
                                        acknowledgements=acknowledgements)


# Phase 19（缺口确认，见 ADR-011）：确认是一条新的审计记录，不
# 是对缺口的修改。缺口事件永远留在日志里；确认记录只说“某人某时
# 因为某原因确认了这个缺口”，让健康检查不再把它当作未处理问题。
GAP_ACK_ACTION = "audit.gap_acknowledge"


def list_acknowledgements(ctx):
    """读统一日志里的全部确认记录（audit.gap_acknowledge 审计条目）。

    返回每条确认的派生 dict：{gap_ref, gap_at, gap_action,
    gap_reason, acknowledged_at, acknowledged_by, acknowledged_actor,
    reason, ack_record_id, ack_seq}。确认记录的 subject 就是缺口的
    规范引用（gap_ref），after 里是确认时快照的缺口详情。只读，
    不写日志。"""
    records, _corrupt = list_records(ctx, action=GAP_ACK_ACTION)
    acknowledgements = []
    for record in records:
        after = record.after or {}
        acknowledgements.append({
            "gap_ref": record.subject,
            "gap_at": after.get("gap_at"),
            "gap_action": after.get("gap_action", ""),
            "gap_reason": after.get("gap_reason", ""),
            "acknowledged_at": record.timestamp,
            "acknowledged_by": record.invoked_by or record.actor,
            "acknowledged_actor": record.actor,
            "reason": record.reason,
            "ack_record_id": record.id,
            "ack_seq": record.seq})
    acknowledgements.sort(key=lambda item: str(item["acknowledged_at"]))
    return acknowledgements


def resolve_gap(ctx, reference):
    """把用户给的缺口引用解析成一条缺口（读操作，不写日志）。

    引用形式（按此顺序试，命中即停）：
    1. 缺口事件 id：全长，或 ≥8 字符的唯一前缀；
    2. `seq:<n>`：统一日志里的 seq（如 seq:57）；
    3. ISO 时间戳：缺口事件的 timestamp，或落点缺口的 at。
    返回 {kind, ref, id, seq, at, action, reason}：kind 是
    "event"（日志内缺口事件）或 "unrecorded"（落点缺口）；ref 是
    规范引用（日志内缺口取事件 id，落点缺口取 "unrecorded:<at>"）。
    解析不到、或前缀命中多条时报 ValidationError（大声失败，
    不猜一个）。"""
    reference = (reference or "").strip()
    if not reference:
        raise ValidationError("缺口引用不能为空。")
    try:
        events, _corrupt = events_emitter.list_events(ctx)
    except Exception as exc:
        raise ValidationError(f"统一日志不可读，无法解析缺口引用：{exc}") from exc
    gaps = [e for e in events if e.kind == AUDIT_GAP_EVENT_KIND]
    try:
        unrecorded, _uc = read_unrecorded_gaps(log_path_for(ctx))
    except Exception:
        unrecorded = []
    # 1. 事件 id（全长或 ≥8 字符前缀，必须唯一命中）。
    if len(reference) >= 8:
        hits = [e for e in gaps if e.id == reference
                or e.id.startswith(reference)]
        if len(hits) == 1:
            event = hits[0]
            return {"kind": "event", "ref": event.id, "id": event.id,
                    "seq": None, "at": event.timestamp,
                    "action": (event.payload or {}).get("action", ""),
                    "reason": (event.payload or {}).get("reason", "")}
        if len(hits) > 1:
            raise ValidationError(
                f"缺口引用 {reference!r} 命中 {len(hits)} 条缺口事件，"
                "请用完整 id。")
    # 2. seq:<n>（统一日志 seq；事件条目的 seq 须读原始条目）。
    if reference.startswith("seq:"):
        wanted = reference[4:].strip()
        if not wanted.isdigit():
            raise ValidationError(f"缺口引用 {reference!r} 的 seq 不是数字。")
        log = UnifiedLog(log_path_for(ctx))
        entries, _corrupt = log.read_all()
        for entry in entries:
            if entry.seq == int(wanted) and entry.kind == AUDIT_GAP_EVENT_KIND:
                return {"kind": "event", "ref": entry.id, "id": entry.id,
                        "seq": entry.seq, "at": entry.timestamp,
                        "action": (entry.payload or {}).get("action", ""),
                        "reason": (entry.payload or {}).get("reason", "")}
        raise ValidationError(f"未知缺口：seq {wanted} 不是一条缺口事件。")
    # 3. ISO 时间戳：缺口事件 timestamp，或落点缺口 at。
    for event in gaps:
        if event.timestamp == reference:
            return {"kind": "event", "ref": event.id, "id": event.id,
                    "seq": None, "at": event.timestamp,
                    "action": (event.payload or {}).get("action", ""),
                    "reason": (event.payload or {}).get("reason", "")}
    for record in unrecorded:
        if str(record.get("at", "")) == reference:
            return {"kind": "unrecorded",
                    "ref": "unrecorded:%s" % record.get("at", ""),
                    "id": None, "seq": None, "at": record.get("at"),
                    "action": record.get("action", ""),
                    "reason": record.get("reason", "")}
    raise ValidationError(
        f"未知缺口：{reference!r} 不是任何缺口事件的 id / seq / 时间戳，"
        "也不是落点缺口的时间（见 `airctl audit-log verify`）。")


def acknowledge_gap(ctx, recorder, gap_ref, reason):
    """确认一条审计缺口（Phase 19，ADR-011）。

    只做一件事：把一条 audit.gap_acknowledge 审计记录追加进统一
    日志的 hash 链（actor=ops，invoked_by=原始调用方，subject=缺
    口规范引用，reason=确认原因，after=缺口快照）。缺口事件本身
    不删、不改、不重写；确认记录是新的事实，不是缺口的替代品。

    reason 必填（空 / 全空白即报 ValidationError）。未知缺口报
    ValidationError。已确认过的缺口明确拒绝（不是静默 no-op：
    操作员以为确认成功、实际什么都没发生，比报错更危险），错误里
    带首次确认的时间与确认人。确认记录写不进日志时先按 Phase 13
    计一次缺口（这是真实的审计写失败），再把失败抛给调用方——
    确认没写进去，就不能谎称已确认。
    返回新确认记录的 AuditRecord。
    """
    reason = _sanitize_reason(reason)
    if not reason:
        raise ValidationError("确认缺口必须给 reason（确认原因不能为空）。")
    gap = resolve_gap(ctx, gap_ref)
    for ack in list_acknowledgements(ctx):
        if ack["gap_ref"] == gap["ref"]:
            raise ValidationError(
                f"缺口 {gap['ref']} 已于 {ack['acknowledged_at']} 由 "
                f"{ack['acknowledged_by']} 确认（原因：{ack['reason']}），"
                "不重复确认。")
    record = new_audit_record(
        action=GAP_ACK_ACTION, subject=gap["ref"], subject_type="system",
        outcome="success", reason=reason, source="cli",
        actor=getattr(ctx, "user", "system"),
        invoked_by=getattr(recorder, "invoked_by", ""),
        host=_hostname(), timestamp=_now_iso(),
        after={"gap_at": gap["at"], "gap_action": gap["action"],
               "gap_reason": gap["reason"],
               "gap_kind": gap["kind"],
               "note": "确认不删除、不改写、不重建缺口事件；缺口事件仍在"
                       "统一日志里，见 verify 的已确认明细。"})
    try:
        recorder.log.append(entry_from_record(record))
    except Exception as exc:
        recorder._gap(GAP_ACK_ACTION, f"确认记录写入失败：{exc}")
        raise ValidationError(
            f"确认记录未能写入统一日志：{exc}（已记为新缺口）。") from exc
    # 返回链上实际的记录：append 时才填 seq / prev_hash / record_hash，
    # 调用方打印的 seq 必须是链上序号，不是构造时的 0。
    entry = recorder.log.find_by_id(record.id)
    if entry is not None:
        record = _dataclass_replace(
            record, seq=entry.seq, prev_hash=entry.prev_hash,
            record_hash=entry.entry_hash)
    return record

# 动作 → 主体类别。ssh key 类事件的 subject 是指纹；sshd 配置
# 事件的 subject 是 "sshd"；systemd 事件的 subject 是 unit 名。
_ACTION_SUBJECT_TYPE = {
    "ssh.key_add": "key",
    "ssh.key_disable": "key",
    "ssh.key_enable": "key",
    "ssh.key_revoke": "key",
    "ssh.key_rotate": "key",
    "ssh.sshd_config_set": "config",
    "systemd.unit_install": "unit",
    "systemd.unit_start": "unit",
    "systemd.unit_stop": "unit",
    "systemd.unit_restart": "unit",
    "systemd.unit_remove": "unit",
    "systemd.unit_disable": "unit",
}

_INSTALLED = {}  # id(bus) -> (token, recorder)：同一总线只留一个订阅


def _hostname():
    try:
        return socket.gethostname()
    except Exception:
        return ""


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def invoked_by_from_environment(environ=None):
    """原始调用方（Phase 18，invoked_by 注释的唯一来源）。

    优先级：SUDO_USER（sudo 重执行时由 sudo 填成原始调用方；
    root 直接跑时若经 sudo 吊起也是调用方）→ 当前有效用户名 →
    "unknown"。环境变量可伪造，所以 invoked_by 只进审计记录做
    注释，永不参与任何权限判断（RBAC 的 actor 另从特权 helper
    进程的环境取，不走这条路）。
    """
    import os
    import pwd

    env = os.environ if environ is None else environ
    sudo_user = (env.get("SUDO_USER") or "").strip()
    if sudo_user:
        return sudo_user
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except Exception:
        return "unknown"


def entry_from_record(record):
    """AuditRecord → 未入链的 LogEntry（entry_kind="audit"）。"""
    return LogEntry.from_record("audit", record.to_dict())


def record_from_entry(entry):
    """统一日志条目 → AuditRecord（只认 entry_kind="audit" 的条目）。"""
    if entry.entry_kind != "audit":
        raise ValidationError("只有审计条目才能投影成 AuditRecord。")
    return AuditRecord.from_dict(entry.audit_dict())


def list_records(ctx, actor=None, action=None, subject=None, since=None,
                 until=None, limit=None):
    """读统一日志里的审计投影（只读）。返回 (records, corrupt_lines)。"""
    log = UnifiedLog(log_path_for(ctx))
    entries, corrupt = log.query(
        entry_kind="audit", action=action, actor=actor, subject=subject,
        since=since, until=until, limit=limit)
    records = []
    for entry in entries:
        try:
            records.append(record_from_entry(entry))
        except (ValidationError, ValueError):
            corrupt += 1
    return records, corrupt


def find_record(ctx, record_id):
    """按 id 或 id 前缀找一条审计记录；前缀至少 8 字符，且必须唯一命中。"""
    log = UnifiedLog(log_path_for(ctx))
    entry = log.find_by_id(record_id)
    if entry is None or entry.entry_kind != "audit":
        return None
    try:
        return record_from_entry(entry)
    except (ValidationError, ValueError):
        return None


def verify_log(ctx):
    """校验统一日志的 hash 链与计数（审计投影的完整性即整条链的完整性）。
    返回 dict：ok / count / corrupt / errors / first_seq / last_seq。"""
    return UnifiedLog(log_path_for(ctx)).verify()


def record_from_event(event, host=None):
    """把一条写操作事件变成未入链的审计记录（纯转换，不写日志）。

    before/after 只取事件 payload 里的公开数据：sshd 配置变更
    拆成 before/after（旧值/新值），其余事件的 payload 全进 after。
    事件只在写操作成功后发布，所以 outcome 一律 success。
    """
    action = EVENT_KIND_TO_ACTION[event.kind]
    before, after = {}, dict(event.payload or {})
    if event.kind == "ssh.sshd_config_changed":
        setting = (event.payload or {}).get("setting", "")
        before = {"setting": setting,
                  "value": (event.payload or {}).get("old_value")}
        after = {"setting": setting,
                 "value": (event.payload or {}).get("new_value")}
    return new_audit_record(
        action=action, subject=event.subject,
        subject_type=_ACTION_SUBJECT_TYPE.get(action, ""),
        outcome="success", source="event", actor=event.actor or "system",
        source_event_id=event.id, correlation_id=event.correlation_id,
        host=host if host is not None else _hostname(),
        before=before, after=after, timestamp=event.timestamp)


class AuditRecorder:
    """审计的唯一写入方：订阅事件、包装命令边界、回填历史。

    ctx：一次运行的 Context（定统一日志路径与 gap 事件的 actor）。
    bus：事件总线（默认 Phase 6 的进程内总线；测试可注入 fake）。
    """

    def __init__(self, ctx, bus=None):
        self.ctx = ctx
        self.log = UnifiedLog(log_path_for(ctx))
        self.bus = bus if bus is not None else events_emitter.default_bus()
        # Phase 18：invoked_by 在构造时取一次（本进程的环境在那时
        # 还反映原始调用方：SUDO_USER 或当前用户）。身份切换（root
        # 降级到 ops）发生在记录器安装之后，不改变已取到的值；重执行
        # 的子进程会重新构造记录器，sudo 已把 SUDO_USER 填成调用方。
        self.invoked_by = invoked_by_from_environment()
        self.gaps = 0
        self.gap_event_failures = 0
        self.last_gap = None
        self._warnings = []
        self._seen_event_ids = set()
        self._covered_actions = set()
        self._lock = threading.Lock()
        self._token = None

    # -- 订阅 --------------------------------------------------------
    def install(self):
        """订阅总线（先读一次统一日志，把已入链的事件 id 记下来做
        去重——同一事件重放不重复记）。同一总线重复安装时，先卸掉
        旧订阅再装新的（CLI 进程只装一次；测试里多次调 main() 时
        不会留下指向上一个临时 ctx 的订阅）。"""
        self._load_seen()
        with self._lock:
            old = _INSTALLED.pop(id(self.bus), None)
            if old is not None:
                try:
                    self.bus.unsubscribe(old[0])
                except Exception:
                    pass
            self._token = self.bus.subscribe(self._on_event)
            _INSTALLED[id(self.bus)] = (self._token, self)
        return self

    def uninstall(self):
        with self._lock:
            if self._token is not None:
                try:
                    self.bus.unsubscribe(self._token)
                except Exception:
                    pass
                self._token = None
            if _INSTALLED.get(id(self.bus), (None, None))[1] is self:
                _INSTALLED.pop(id(self.bus), None)

    def _load_seen(self):
        """读一次统一日志，记下已入链的 source_event_id（去重用）。
        读失败时 seen 为空——最坏是多记一条，不丢业务操作。"""
        try:
            records, _ = list_records(self.ctx)
            self._seen_event_ids = {r.source_event_id for r in records
                                    if r.source_event_id}
        except Exception:
            self._seen_event_ids = set()

    def _on_event(self, event):
        """总线订阅回调：只收写操作事件，去重后入链。永不抛异常
        （总线本身也会捕获订阅者异常，这里再守一层）。"""
        try:
            if event.kind not in AUDITED_EVENT_KINDS:
                return
            if event.id in self._seen_event_ids:
                return
            record = record_from_event(event)
            # Phase 18：事件派生的记录也盖上 invoked_by（事件本身
            # 没有这个字段；记录器构造时已取好，不编造）。
            if self.invoked_by:
                record = _dataclass_replace(record,
                                            invoked_by=self.invoked_by)
            self.log.append(entry_from_record(record))
            self._seen_event_ids.add(event.id)
            self._covered_actions.add(EVENT_KIND_TO_ACTION[event.kind])
        except Exception as exc:
            self._gap(EVENT_KIND_TO_ACTION.get(event.kind, "audit.record"),
                      f"事件转审计记录失败：{exc}")

    # -- 缺口 --------------------------------------------------------
    def _gap(self, action, reason):
        # 审计写失败：计数 + 缺口事件 + 结构化警告（Phase 13）。
        # 永不抛异常。缺口事件是第二条写入路径（同一条统一日志）：
        # 它写进去了，缺口在日志里可见（status / verify / health /
        # alert 都读它）；它也失败了，才是双失败——再记
        # gap_event_failures + 1，并把缺口追加进落点文件
        # （audit-gaps.jsonl，不走日志、不走锁）。两种情况都攒一条
        # stderr 警告行（见 gap_warnings），由 CLI 在命令结束时统一
        # 打印；警告不改变业务命令的退出码。reason 先脱敏再用。
        reason = _sanitize_reason(reason)
        at = _now_iso()
        with self._lock:
            self.gaps += 1
            gap_event_ok = False
            try:
                event = events_emitter.emit(
                    self.ctx, source="airctl", kind=AUDIT_GAP_EVENT_KIND,
                    severity="warn",
                    actor=getattr(self.ctx, "user", "system"),
                    subject="audit",
                    payload={"action": action, "reason": reason})
                gap_event_ok = event is not None
            except Exception:
                gap_event_ok = False
            if not gap_event_ok:
                self.gap_event_failures += 1
                append_unrecorded_gap(self.log.path, {
                    "at": at, "action": action, "reason": reason,
                    "gap_event_failed": True})
            self.last_gap = {"action": action, "reason": reason, "at": at,
                             "gap_event_failed": not gap_event_ok}
            self._warnings.append(format_gap_warning(
                reason, gap_event_failed=not gap_event_ok))

    def gap_count(self):
        """本进程内累计的审计缺口数（写失败次数）。"""
        return self.gaps

    def gap_event_failure_count(self):
        """本进程内双失败次数：缺口事件也没能写入统一日志。"""
        return self.gap_event_failures

    def gap_warnings(self):
        """本进程内攒下的缺口警告行（Phase 13）：每条缺口一行，
        格式见 format_gap_warning；CLI 在命令结束时打到 stderr。"""
        with self._lock:
            return list(self._warnings)

    # -- 边界包装器 --------------------------------------------------
    @contextmanager
    def command_span(self, action, subject="", subject_type=""):
        """CLI 边界的命令包装器（context manager 形态的 @Around）。

        用法只在 CLI 的 main() 里：`with recorder.command_span(...)`
        包住一次命令分发。成功且已有事件的命令不重复记（事件订阅
        已记过，covered 里有）；成功但无事件的命令（add / install
        这类尚未发事件的写操作）在这里补记 success；拒绝 / 失败
        的命令在这里记 refused / failure。包装器永不改变原函数的
        返回值与异常：异常原样重抛，审计写失败只计 gap。

        拒绝的 reason 带 safe_detail：拒绝原因里能安全公开的细节
        （如锁定文件名）由 AirctlError.safe_detail 携带，与通用
        safe_message 分开——message 可能含路径与参数，不直接进审计。

        SystemExit 不记：它是进程级控制流，不是命令的成功/拒绝/
        失败——最典型的是身份切换的重执行（Phase 18：父进程以子
        进程的退出码退出，子进程自己记；父进程再记一条 success
        或 failure 都是重复/错误的）。SystemExit 原样重抛。
        """
        outcome, reason = "success", ""
        skip_record = False
        try:
            yield
        except SystemExit:
            # 重执行 / 正常退出信号：不记审计记录，原样重抛。
            skip_record = True
            raise
        except AirctlError as exc:
            outcome = "refused"
            reason = f"[{exc.code}] {exc.safe_message}"
            if getattr(exc, "safe_detail", ""):
                reason += f"；{exc.safe_detail}"
            raise
        except BaseException as exc:  # noqa: BLE001 — 失败也要记，再原样重抛
            outcome, reason = "failure", type(exc).__name__
            raise
        finally:
            if not skip_record and action not in self._covered_actions:
                try:
                    self.log.append(entry_from_record(new_audit_record(
                        action=action, subject=subject,
                        subject_type=subject_type, outcome=outcome,
                        reason=reason, source="cli",
                        actor=getattr(self.ctx, "user", "system"),
                        invoked_by=self.invoked_by,
                        host=_hostname(), timestamp=_now_iso())))
                except Exception as exc:
                    self._gap(action, f"边界审计记录失败：{exc}")

    # -- 回填 --------------------------------------------------------
    def backfill(self, dry_run=False):
        """从统一日志回填写操作事件（只读统一日志里的事件投影）。

        只回填 AUDITED_EVENT_KINDS 里的事件；已入链的跳过（按
        source_event_id 去重，可重复跑）。回填记录 source=backfill、
        时间戳与 actor 取自事件原文，不编造。最后写一条
        audit.backfill 标记，说明覆盖窗口与“Phase 1–7 的逐条历史
        未单独记录”的边界。dry_run 只计数、不写。
        返回 {"scanned", "added", "already_recorded",
        "not_write_events", "first_event", "last_event",
        "marker_written"}。
        """
        self._load_seen()
        try:
            events, _corrupt = events_emitter.list_events(self.ctx)
        except Exception:
            return {"scanned": 0, "added": 0, "skipped": 0,
                    "first_event": None, "last_event": None,
                    "marker_written": False}
        scanned = len(events)
        audited = [e for e in events if e.kind in AUDITED_EVENT_KINDS]
        already = [e for e in audited if e.id in self._seen_event_ids]
        candidates = [e for e in audited if e.id not in self._seen_event_ids]
        added = 0
        if not dry_run:
            for event in candidates:
                try:
                    record = record_from_event(event)
                    record = _dataclass_replace(record, source="backfill")
                    self.log.append(entry_from_record(record))
                    self._seen_event_ids.add(event.id)
                    added += 1
                except Exception as exc:
                    self._gap(EVENT_KIND_TO_ACTION.get(event.kind,
                                                       "audit.backfill"),
                              f"回填失败：{exc}")
        else:
            added = len(candidates)
        marker_written = False
        if candidates and not dry_run:
            try:
                self.log.append(entry_from_record(new_audit_record(
                    action="audit.backfill", subject="audit.jsonl",
                    subject_type="system", outcome="success",
                    source="backfill", actor="system",
                    host=_hostname(), timestamp=_now_iso(),
                    after={
                        "events_scanned": scanned,
                        "records_added": added,
                        "first_event": events[0].timestamp if events else None,
                        "last_event": events[-1].timestamp if events else None,
                        "note": "只回填统一日志里的写操作事件；"
                                "Phase 1-7（2026-12-10）的逐条操作历史"
                                "没有可验证的时间戳与 actor，未单独"
                                "编造记录，见设计文档 §10.5",
                    })))
                marker_written = True
            except Exception as exc:
                self._gap("audit.backfill", f"回填标记失败：{exc}")
        return {"scanned": scanned,
                "added": added,
                "already_recorded": len(already),
                "not_write_events": scanned - len(audited),
                "first_event": events[0].timestamp if events else None,
                "last_event": events[-1].timestamp if events else None,
                "marker_written": marker_written}


def install_recorder(ctx, bus=None):
    """给一次 CLI 运行装好审计记录器（订阅 + 去重预热）。

    失败时返回 None——审计装不上不影响命令本身（best-effort）；
    调用方（CLI main）据此决定是否包 command_span。
    """
    try:
        return AuditRecorder(ctx, bus=bus).install()
    except Exception:
        return None
