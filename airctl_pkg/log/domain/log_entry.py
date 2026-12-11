"""统一日志条目：LogEntry（Phase 11 R-05，不可变事实，一行一个）。

设计依据（见 docs/ARCHITECTURE-ssh-systemd.md §12）：
- 精修文档 R-05（行 14）：审计日志与事件日志合并为同一条 hash 链
  日志；审计、告警、事件是它上面的三个投影。两条事实来源就是没有
  事实来源——单写路径才是可信的（auditd / CloudTrail 的教训）。
- Hash 链（Phase 9 审计链的推广）：每条记录含前一条的 hash
  （prev_hash），自身 hash（entry_hash）覆盖除自身外的全部字段；
  改任何一条都会断掉它自己与之后所有记录的链，verify 能定位到 seq。
- 扁平并集 schema：事件字段与审计字段同处一层，互斥——事件条目只填
  事件字段（kind / severity / payload），审计条目只填审计字段
  （action / subject_type / outcome / reason / source_event_id /
  before / after），另一侧留空字符串 / 空对象。投影时按
  entry_kind 取对应字段，不猜。
- 秘密不进日志：与事件、审计模型同一条规则——构造时校验，payload /
  before / after / reason 里含密码、token、私钥类字段名或值形态即拒绝。
  只记指纹、unit 名、服务名、设置名与新旧值，不记密钥材料。
  （规则在三个模型里各复述一份，test_phase9_audit.py 断言三者拒绝
  同一批样本；规则变了三处要一起改。）
- 迁移标记：`origin` 只在迁移产生的条目里非空——
  `{"source": "merged", "file": "events.jsonl"|"audit.jsonl",
  "index": <原文件行号>, "seq": <原审计 seq，仅审计条目>,
  "record_hash": <原审计 record_hash，仅审计条目>}`；
  正常追加的条目 `origin` 为 `{}`。原 seq 只活在 origin 里，统一
  seq 由追加时按链尾重排。

本模块是纯域模型：不碰 I/O、不读时间（时间戳由调用方传入）、
不 import 事件/审计包。seq / prev_hash / entry_hash 由
infrastructure/unified_log.py 在追加时填（它才知道链尾）。
"""
import hashlib
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ... import settings
from ...domain.errors import ValidationError

LOG_SCHEMA_VERSION = settings.LOG_SCHEMA_VERSION

ENTRY_KINDS = ("event", "audit")
EVENT_SOURCES = ("ssh", "systemd", "service", "airctl")
AUDIT_SOURCES = ("event", "cli", "backfill")
SEVERITIES = ("info", "warn", "critical")
OUTCOMES = ("success", "failure", "refused")
# Phase 18 补 "group"：与 audit/domain/audit_record.py 的
# SUBJECT_TYPES 同步（Phase 17 的用户组写命令审成 "group"，本表
# 漏了它，组命令的审计记录全部因校验失败而丢）。
SUBJECT_TYPES = ("user", "key", "unit", "service", "config", "system",
                 "group", "")

_KIND_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

# 与 events/domain/events.py、audit/domain/audit_record.py 同一条
# 秘密规则（本包不 import 那两个模块，故此处复述——规则变了三处要一起改）。
_SECRET_KEY_NAMES = {
    "password", "passwd", "pwd", "token", "api_key", "apikey",
    "secret", "private_key", "privatekey", "authorization", "bearer",
    "client_secret", "access_token", "refresh_token",
}
_SECRET_VALUE_RES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(token|api[_-]?key|password|secret)\s*=\s*\S+"),
)

#: 创世条目的 prev_hash：链上第一条没有前一条，用全零占位。
GENESIS_PREV_HASH = "0" * 64


def _check_no_secrets(value, where="log"):
    """递归检查值里不含秘密；含则报 ValidationError。"""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in _SECRET_KEY_NAMES:
                raise ValidationError(
                    f"统一日志 {where} 含敏感字段名 {key!r}：秘密不进日志。")
            _check_no_secrets(item, where)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_no_secrets(item, where)
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_RES:
            if pattern.search(value):
                raise ValidationError(
                    f"统一日志 {where} 含疑似秘密内容：秘密不进日志。")


def _parse_timestamp(value, entry_kind):
    """日志时间戳：UTC ISO；只有审计条目才允许 "unknown"。

    迁移时原审计记录若无可验证的时间戳，宁可写 unknown 也不编造一个
    （Phase 9 回填的同一规则，见审计模型）。
    """
    if value == "unknown":
        if entry_kind == "audit":
            return
        raise ValidationError(
            "统一日志 timestamp 只有审计条目才能写 unknown。")
    if not isinstance(value, str) or not value:
        raise ValidationError("统一日志 timestamp 必须是 ISO 8601 字符串。")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"统一日志 timestamp 解析失败：{value}") from exc
    if parsed.tzinfo is None:
        raise ValidationError("统一日志 timestamp 必须带时区（UTC）。")


def canonical_json(data):
    """条目的规范序列化：排序 key、紧凑分隔，供 hash 用。"""
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def compute_entry_hash(entry_dict):
    """算一条条目的 entry_hash：覆盖除 entry_hash 外的全部字段。

    唯一的例外是 invoked_by（Phase 18）：它是调用方自述的注释
    （SUDO_USER 可伪造，审计只拿它做注释、永不参与权限判断），
    不是防篡改的事实，所以不进 hash。这样旧记录（写时还没有该
    字段）与新记录用同一规则校验，链不断；其余字段（actor /
    action / subject / outcome / before / after 等）照常全覆盖，
    改任一字段 hash 就变。
    """
    data = {k: v for k, v in entry_dict.items()
            if k not in ("entry_hash", "invoked_by")}
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def verify_chain(entries):
    """校验一条按文件顺序的统一日志链。

    检查四件事：seq 从 1 开始连续；prev_hash 链上前一条的
    entry_hash（第一条接 GENESIS_PREV_HASH）；每条 entry_hash
    与内容相符；id 不重复。返回 (ok, errors)，errors 是
    [{"seq":..., "id":..., "problem":...}]，按 seq 升序。
    """
    errors = []
    seen_ids = set()
    expected_seq = 1
    prev_hash = GENESIS_PREV_HASH
    for entry in entries:
        seq = entry.seq
        if seq != expected_seq:
            errors.append({"seq": seq, "id": entry.id,
                           "problem": f"seq 不连续：期望 {expected_seq}，"
                                      f"实际 {seq}（可能有记录被删）"})
            expected_seq = seq
        expected_seq += 1
        if entry.id in seen_ids:
            errors.append({"seq": seq, "id": entry.id,
                           "problem": "id 重复"})
        seen_ids.add(entry.id)
        if entry.prev_hash != prev_hash:
            errors.append({"seq": seq, "id": entry.id,
                           "problem": "prev_hash 与前一条记录的 hash 对不上"
                                      "（链在此断开）"})
        if entry.entry_hash != compute_entry_hash(entry.to_dict()):
            errors.append({"seq": seq, "id": entry.id,
                           "problem": "entry_hash 与记录内容对不上"
                                      "（内容被改过）"})
        prev_hash = entry.entry_hash
    return (not errors), errors


@dataclass(frozen=True)
class LogEntry:
    """一条统一日志事实。frozen：条目不可变，只追加、不改写。

    seq / prev_hash / entry_hash 由 UnifiedLog.append 在追加时填
    （构造时留 0 / "" / "" 表示“未入链”）；其余字段构造时即定。
    id：uuid4 hex（迁移时取原记录的 id）；timestamp：UTC ISO
    （原审计记录未知时写 "unknown"，仅审计条目）；
    entry_kind：event（事件投影）/ audit（审计投影）；
    actor：触发方用户名（ops/ubuntu/system/unknown），永不是秘密；
    source：事件条目是产生事件的模块（ssh/systemd/service/airctl），
    审计条目是记录来源（event/cli/backfill）；
    correlation_id：把一次命令与它的事件串起来的关联 id；
    host：记录产生的主机名（事件条目为空，事件模型本来就没有 host）；
    kind / severity / payload：只事件条目填；
    action / subject_type / outcome / reason / source_event_id /
    before / after：只审计条目填；
    invoked_by：只审计条目填（Phase 18：原始调用方注释，
    事件条目不带）；
    origin：迁移标记（见模块 docstring），正常追加为空对象。
    """
    id: str
    timestamp: str
    entry_kind: str
    actor: str
    source: str
    correlation_id: str = ""
    host: str = ""
    invoked_by: str = ""
    kind: str = ""
    severity: str = ""
    subject: str = ""
    payload: dict = field(default_factory=dict)
    action: str = ""
    subject_type: str = ""
    outcome: str = ""
    reason: str = ""
    source_event_id: str = ""
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)
    origin: dict = field(default_factory=dict)
    seq: int = 0
    prev_hash: str = ""
    entry_hash: str = ""
    schema_version: int = LOG_SCHEMA_VERSION

    def __post_init__(self):
        if not isinstance(self.id, str) or not self.id:
            raise ValidationError("日志条目 id 不能为空。")
        if self.entry_kind not in ENTRY_KINDS:
            raise ValidationError(
                f"日志 entry_kind 非法：{self.entry_kind!r}。")
        _parse_timestamp(self.timestamp, self.entry_kind)
        if not isinstance(self.actor, str) or not self.actor:
            raise ValidationError("日志条目 actor 不能为空。")
        if self.entry_kind == "event":
            if self.source not in EVENT_SOURCES:
                raise ValidationError(
                    f"事件条目 source 非法：{self.source!r}。")
            if not _KIND_RE.match(self.kind or ""):
                raise ValidationError(
                    f"事件条目 kind 非法：{self.kind!r}（应为小写点分形式）。")
            if not self.kind.startswith(self.source + "."):
                raise ValidationError(
                    f"事件条目 kind {self.kind!r} 与 source "
                    f"{self.source!r} 不一致：kind 必须以 source 开头。")
            if self.severity not in SEVERITIES:
                raise ValidationError(
                    f"事件条目 severity 非法：{self.severity!r}。")
            if self.action or self.outcome or self.reason \
                    or self.source_event_id or self.before or self.after:
                raise ValidationError(
                    "事件条目不能带审计字段（action/outcome/reason/"
                    "source_event_id/before/after）。")
            if self.subject_type:
                raise ValidationError("事件条目不能带 subject_type。")
            if self.invoked_by:
                raise ValidationError("事件条目不能带 invoked_by"
                                      "（它是审计条目的注释字段）。")
        else:
            if self.source not in AUDIT_SOURCES:
                raise ValidationError(
                    f"审计条目 source 非法：{self.source!r}。")
            if not _ACTION_RE.match(self.action or ""):
                raise ValidationError(
                    f"审计条目 action 非法：{self.action!r}（应为小写点分形式）。")
            if self.subject_type not in SUBJECT_TYPES:
                raise ValidationError(
                    f"审计条目 subject_type 非法：{self.subject_type!r}。")
            if self.outcome not in OUTCOMES:
                raise ValidationError(
                    f"审计条目 outcome 非法：{self.outcome!r}。")
            if self.kind or self.severity or self.payload:
                raise ValidationError(
                    "审计条目不能带事件字段（kind/severity/payload）。")
        if not isinstance(self.payload, dict) \
                or not isinstance(self.before, dict) \
                or not isinstance(self.after, dict) \
                or not isinstance(self.origin, dict):
            raise ValidationError(
                "日志 payload / before / after / origin 必须是对象。")
        if not isinstance(self.seq, int) or self.seq < 0:
            raise ValidationError("日志 seq 必须是不小于 0 的整数。")
        if self.prev_hash and not _HASH_RE.match(self.prev_hash):
            raise ValidationError("日志 prev_hash 必须是 64 位十六进制。")
        if self.entry_hash and not _HASH_RE.match(self.entry_hash):
            raise ValidationError("日志 entry_hash 必须是 64 位十六进制。")
        _check_no_secrets(self.payload, "payload")
        _check_no_secrets(self.before, "before")
        _check_no_secrets(self.after, "after")
        _check_no_secrets(self.reason, "reason")
        _check_no_secrets(self.subject, "subject")
        _check_no_secrets(self.invoked_by, "invoked_by")
        try:
            json.dumps(self.payload, ensure_ascii=False)
            json.dumps(self.before, ensure_ascii=False)
            json.dumps(self.after, ensure_ascii=False)
            json.dumps(self.origin, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                "日志 payload / before / after / origin 必须可 JSON 序列化。") from exc

    def to_dict(self):
        data = asdict(self)
        data["schema_version"] = LOG_SCHEMA_VERSION
        return data

    def to_json(self):
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data):
        """从日志行恢复条目。schema_version 不是当前版本直接拒绝——
        不做格式兼容、不做静默转换。"""
        if not isinstance(data, dict):
            raise ValidationError("日志条目必须是对象。")
        if data.get("schema_version") != LOG_SCHEMA_VERSION:
            raise ValidationError(
                f"统一日志 schema_version 不受支持：{data.get('schema_version')!r}"
                f"（当前唯一版本 {LOG_SCHEMA_VERSION}）。")
        known = set(cls.__dataclass_fields__)
        try:
            return cls(**{k: v for k, v in data.items() if k in known})
        except TypeError as exc:
            # 旧格式行（如迁移前的审计记录）缺 entry_kind 等新字段时
            # 大声报错为 ValidationError，而不是裸 TypeError 冒到 CLI。
            raise ValidationError(f"日志条目字段缺失或非法：{exc}。") from exc

    @classmethod
    def from_json(cls, line):
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValidationError(f"统一日志行不是有效 JSON：{exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_record(cls, entry_kind, data, origin=None):
        """由一条事件 dict（Event.to_dict）或审计 dict
        （AuditRecord.to_dict）建未入链的条目。

        只收 dict、不 import 事件/审计包：字段映射在这里，校验由
        本构造器与投影侧的 Event / AuditRecord 构造器各做一遍。
        origin：迁移标记（迁移时传，正常追加不传）。
        """
        if entry_kind == "event":
            return cls(
                id=data["id"], timestamp=data["timestamp"],
                entry_kind="event", actor=data.get("actor") or "system",
                source=data["source"],
                correlation_id=data.get("correlation_id", ""),
                kind=data["kind"], severity=data.get("severity", "info"),
                subject=data.get("subject", ""),
                payload=dict(data.get("payload") or {}),
                origin=dict(origin or {}))
        if entry_kind == "audit":
            return cls(
                id=data["id"], timestamp=data["timestamp"],
                entry_kind="audit", actor=data.get("actor") or "system",
                source=data["source"],
                correlation_id=data.get("correlation_id", ""),
                host=data.get("host", ""),
                invoked_by=data.get("invoked_by", ""),
                subject=data.get("subject", ""),
                action=data["action"],
                subject_type=data.get("subject_type", ""),
                outcome=data.get("outcome", "success"),
                reason=data.get("reason", ""),
                source_event_id=data.get("source_event_id", ""),
                before=dict(data.get("before") or {}),
                after=dict(data.get("after") or {}),
                origin=dict(origin or {}))
        raise ValidationError(f"日志 entry_kind 非法：{entry_kind!r}。")

    def event_dict(self):
        """投影成 Event.from_dict 可读的 dict（事件字段 + 事件版本号）。"""
        return {
            "id": self.id, "timestamp": self.timestamp,
            "source": self.source, "kind": self.kind,
            "severity": self.severity, "actor": self.actor,
            "subject": self.subject, "payload": dict(self.payload),
            "correlation_id": self.correlation_id,
            "schema_version": settings.EVENT_SCHEMA_VERSION,
        }

    def audit_dict(self):
        """投影成 AuditRecord.from_dict 可读的 dict（审计字段 + 审计版本号）。

        record_hash 取本条目的 entry_hash：同一条链、同一个 hash，
        两个名字只是两个投影的叫法。
        """
        return {
            "id": self.id, "timestamp": self.timestamp,
            "actor": self.actor, "action": self.action,
            "subject": self.subject, "subject_type": self.subject_type,
            "outcome": self.outcome, "reason": self.reason,
            "source": self.source, "source_event_id": self.source_event_id,
            "correlation_id": self.correlation_id, "host": self.host,
            "invoked_by": self.invoked_by,
            "before": dict(self.before), "after": dict(self.after),
            "seq": self.seq, "prev_hash": self.prev_hash,
            "record_hash": self.entry_hash,
            "schema_version": settings.AUDIT_SCHEMA_VERSION,
        }


def new_log_entry(entry_kind, source, timestamp=None, actor="system",
                  correlation_id="", **fields):
    """构造一条未入链的日志条目：id 由本函数生成，seq / prev_hash /
    entry_hash 由 UnifiedLog.append 在追加时填，调用方不自造。
    fields：事件条目传 kind/severity/subject/payload；审计条目传
    action/subject/subject_type/outcome/reason/source_event_id/host/
    invoked_by/before/after。"""
    from datetime import datetime as _dt
    from datetime import timezone as _tz
    return LogEntry(
        id=uuid.uuid4().hex,
        timestamp=timestamp or _dt.now(_tz.utc).isoformat(timespec="seconds"),
        entry_kind=entry_kind, actor=actor, source=source,
        correlation_id=correlation_id or uuid.uuid4().hex,
        **fields)
