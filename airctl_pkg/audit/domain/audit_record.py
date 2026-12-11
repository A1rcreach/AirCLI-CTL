"""审计记录域模型：AuditRecord（不可变事实，一行一个）。

设计依据（见 docs/ARCHITECTURE-ssh-systemd.md §10）：
- Linux auditd / Kubernetes audit / AWS CloudTrail：审计是“谁在
  什么时候从哪里对什么做了什么、结果如何”的耐久记录，与告警
  分离——告警是实时判断，审计是事后可查的事实。
- Hash 链（CloudTrail 的日志文件完整性校验、区块链式账本的单节
  点版）：Phase 11 起链本身由统一日志（airctl_pkg.log）持有——
  每条记录含前一条记录的 hash（prev_hash），自身 hash
  （record_hash，即统一日志的 entry_hash）覆盖除自身外的全部字段；
  改任何一条记录都会断掉它自己与之后所有记录的链，verify 能定位
  到 seq。本模块不再自带 hash 纯函数（见 airctl_pkg.log.domain）。
- 秘密不进审计：与事件模型同一条规则——构造时校验，before /
  after / reason 里含密码、token、私钥类字段名或值形态即拒绝。
  只记指纹、unit 名、服务名、设置名与新旧值，不记密钥材料。

本模块是纯域模型：不碰 I/O、不读时间（时间戳由调用方传入）、
不 import 任何业务模块。seq / prev_hash / record_hash 由统一日志
在追加时填（它才知道链尾），本模型只做投影时的校验与呈现。
"""
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime

from ... import settings
from ...domain.errors import ValidationError

AUDIT_SCHEMA_VERSION = settings.AUDIT_SCHEMA_VERSION

# 审计动作名：与事件 kind 同形（小写点分），如 ssh.key_add。
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

OUTCOMES = ("success", "failure", "refused")
SOURCES = ("event", "cli", "backfill")
# Phase 18 补：Phase 17 的用户组写命令审成 subject_type "group"
#（audit/boundary.py），但本表漏了它，组命令的审计记录全部因
#校验失败而丢（只剩一条 AIR-AUDIT-001 缺口）。"group" 与本表
#其余类型平行（统一日志的 SUBJECT_TYPES 同步加）。
SUBJECT_TYPES = ("user", "key", "unit", "service", "config", "system",
                 "group", "")

# 与 events/domain/events.py 同一条秘密规则（审计包不 import
# 事件包的私有 helper，故此处复述——规则变了两处要一起改，
# test_phase9_audit.py 会断言两者拒绝同一批样本）。
_SECRET_KEY_NAMES = {
    "password", "passwd", "pwd", "token", "api_key", "apikey",
    "secret", "private_key", "privatekey", "authorization", "bearer",
    "client_secret", "access_token", "refresh_token",
}
_SECRET_VALUE_RES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(token|api[_-]?key|password|secret)\s*=\s*\S+"),
)

#: 创世记录的 prev_hash：链上第一条记录没有前一条，用全零占位。
#: 与统一日志的 GENESIS_PREV_HASH 同值（同一条链）。
GENESIS_PREV_HASH = "0" * 64


def _check_no_secrets(value, where="audit"):
    """递归检查值里不含秘密；含则报 ValidationError。"""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in _SECRET_KEY_NAMES:
                raise ValidationError(
                    f"审计 {where} 含敏感字段名 {key!r}：秘密不进审计日志。")
            _check_no_secrets(item, where)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_no_secrets(item, where)
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_RES:
            if pattern.search(value):
                raise ValidationError(
                    f"审计 {where} 含疑似秘密内容：秘密不进审计日志。")


def _parse_timestamp(value, source):
    """审计时间戳：UTC ISO；只有 source=backfill 才允许 "unknown"。

    回填的记录若无可验证的时间戳，宁可写 unknown 也不编造一个。
    """
    if value == "unknown":
        if source == "backfill":
            return
        raise ValidationError(
            "审计 timestamp 只有回填记录（source=backfill）才能写 unknown。")
    if not isinstance(value, str) or not value:
        raise ValidationError("审计 timestamp 必须是 ISO 8601 字符串。")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"审计 timestamp 解析失败：{value}") from exc
    if parsed.tzinfo is None:
        raise ValidationError("审计 timestamp 必须带时区（UTC）。")


def canonical_json(data):
    """记录的规范序列化：排序 key、紧凑分隔，供 hash 用。

    保留给调用方做内容比对；链 hash 本身由统一日志算
    （airctl_pkg.log.domain.compute_entry_hash）。
    """
    return json.dumps(data, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


@dataclass(frozen=True)
class AuditRecord:
    """一条审计事实。frozen：审计记录不可变，只追加、不改写。

    seq / prev_hash / record_hash 由统一日志追加时填
    （构造时留 0 / "" / "" 表示“未入链”）；其余字段构造时即定。
    id：uuid4 hex；timestamp：UTC ISO（回填未知时写 "unknown"）；
    actor：触发方用户名（ops/ubuntu/system/unknown），永不是秘密；
    invoked_by：原始调用方（Phase 18：谁吊起了这次 ctl，如 ubuntu /
    grok；仅注释——取自 SUDO_USER 或当前用户名，环境变量可伪造，
    永不参与任何权限判断；回填的旧记录没有它，留空，不编造）；
    action：审计动作，如 ssh.key_add；subject：动作主体（用户名 /
    指纹 / unit 名 / 服务名，永不放秘密）；subject_type：主体类别；
    outcome：success / failure / refused；reason：失败/拒绝的原因；
    source：event（事件订阅）/ cli（边界包装器）/ backfill（回填）；
    source_event_id：由哪条事件派生（cli 记录为空）；
    correlation_id：把一次命令与它的事件串起来的关联 id；
    host：记录产生的主机名；before / after：操作前后的公开摘要
    （hash、计数、新旧值——不是文件全文）。
    """
    id: str
    timestamp: str
    actor: str
    action: str
    subject: str = ""
    subject_type: str = ""
    outcome: str = "success"
    reason: str = ""
    source: str = "event"
    source_event_id: str = ""
    correlation_id: str = ""
    host: str = ""
    invoked_by: str = ""
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)
    seq: int = 0
    prev_hash: str = ""
    record_hash: str = ""
    schema_version: int = AUDIT_SCHEMA_VERSION

    def __post_init__(self):
        if not isinstance(self.id, str) or not self.id:
            raise ValidationError("审计记录 id 不能为空。")
        _parse_timestamp(self.timestamp, self.source)
        if not isinstance(self.actor, str) or not self.actor:
            raise ValidationError("审计记录 actor 不能为空。")
        if not isinstance(self.invoked_by, str):
            raise ValidationError("审计记录 invoked_by 必须是字符串。")
        _check_no_secrets(self.invoked_by, "invoked_by")
        if not _ACTION_RE.match(self.action or ""):
            raise ValidationError(
                f"审计 action 非法：{self.action!r}（应为小写点分形式，"
                "如 ssh.key_add）。")
        if self.subject_type not in SUBJECT_TYPES:
            raise ValidationError(
                f"审计 subject_type 非法：{self.subject_type!r}。")
        if self.outcome not in OUTCOMES:
            raise ValidationError(
                f"审计 outcome 非法：{self.outcome!r}。")
        if self.source not in SOURCES:
            raise ValidationError(
                f"审计 source 非法：{self.source!r}。")
        if not isinstance(self.before, dict) or not isinstance(self.after, dict):
            raise ValidationError("审计 before / after 必须是对象。")
        if not isinstance(self.seq, int) or self.seq < 0:
            raise ValidationError("审计 seq 必须是不小于 0 的整数。")
        if self.prev_hash and not _HASH_RE.match(self.prev_hash):
            raise ValidationError("审计 prev_hash 必须是 64 位十六进制。")
        if self.record_hash and not _HASH_RE.match(self.record_hash):
            raise ValidationError("审计 record_hash 必须是 64 位十六进制。")
        _check_no_secrets(self.before, "before")
        _check_no_secrets(self.after, "after")
        _check_no_secrets(self.reason, "reason")
        _check_no_secrets(self.subject, "subject")
        try:
            json.dumps(self.before, ensure_ascii=False)
            json.dumps(self.after, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                "审计 before / after 必须可 JSON 序列化。") from exc

    def to_dict(self):
        data = asdict(self)
        data["schema_version"] = AUDIT_SCHEMA_VERSION
        return data

    def to_json(self):
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data):
        """从日志行恢复审计记录。schema_version 不是当前版本直接拒绝——
        不做格式兼容、不做静默转换。"""
        if not isinstance(data, dict):
            raise ValidationError("审计记录必须是对象。")
        if data.get("schema_version") != AUDIT_SCHEMA_VERSION:
            raise ValidationError(
                f"审计 schema_version 不受支持：{data.get('schema_version')!r}"
                f"（当前唯一版本 {AUDIT_SCHEMA_VERSION}）。")
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def from_json(cls, line):
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValidationError(f"审计日志行不是有效 JSON：{exc}") from exc
        return cls.from_dict(data)


def new_audit_record(action, subject="", subject_type="", outcome="success",
                     reason="", source="event", actor="system",
                     source_event_id="", correlation_id="", host="",
                     before=None, after=None, timestamp=None,
                     invoked_by=""):
    """构造一条未入链的审计记录：id 由本函数生成，seq / prev_hash /
    record_hash 由统一日志追加时填，调用方不自造。"""
    from datetime import datetime as _dt
    from datetime import timezone as _tz
    return AuditRecord(
        id=uuid.uuid4().hex,
        timestamp=timestamp or _dt.now(_tz.utc).isoformat(timespec="seconds"),
        actor=actor, action=action, subject=subject,
        subject_type=subject_type, outcome=outcome, reason=reason,
        source=source, source_event_id=source_event_id,
        correlation_id=correlation_id or uuid.uuid4().hex,
        host=host, before=dict(before or {}), after=dict(after or {}),
        invoked_by=invoked_by,
    )
