"""事件域模型：Event（事件溯源的最小事实单位）。

设计依据（见 docs/ARCHITECTURE-ssh-systemd.md §8）：
- Event Sourcing（Greg Young / Martin Fowler）：append-only 事件日志
  是事实来源，告警与快照都是从日志派生的投影（projection），快照
  本身不是来源；旧 drift 记录与新事件模型不一致时，从 live 状态
  重新派生，不做格式兼容（开发阶段，无兼容层）。
- 事件是“已经发生的事”，payload 只放公开的结构化小数据：指纹、
  unit 名、服务名、设置名——私钥、密码、token、公钥全文一律不进
  事件（构造时校验，见 _SECRET_*）。

本模块是纯域模型：不碰 I/O、不 import 任何业务模块（ssh /
systemd / service），事件包与业务模块之间没有 import 边。
"""
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from ... import settings
from ...domain.errors import ValidationError

# 事件日志的唯一当前 schema 版本。版本写进每一条事件记录里（不是
# 兼容层——只有一个当前 schema；读到其他版本直接拒绝，不做转换）。
EVENT_SCHEMA_VERSION = settings.EVENT_SCHEMA_VERSION

SOURCES = ("ssh", "systemd", "service", "airctl")
SEVERITIES = ("info", "warn", "critical")

# drift 严重度（info/warn/error）→ 事件严重度。error 对应 critical，
# 因为 drift 的 error 都是“必须处理”的级别。
DRIFT_SEVERITY_TO_EVENT = {"info": "info", "warn": "warn", "error": "critical"}

_KIND_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
_FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/=]+")

# 密钥类字段名（大小写不敏感）：payload 里出现即拒绝，宁可让调用方
# 改字段名，也不在事件里留一个放秘密的口子。
_SECRET_KEY_NAMES = {
    "password", "passwd", "pwd", "token", "api_key", "apikey",
    "secret", "private_key", "privatekey", "authorization", "bearer",
    "client_secret", "access_token", "refresh_token",
}
# 值里的秘密形态：PEM 私钥头、key=value 形的赋值。
_SECRET_VALUE_RES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(token|api[_-]?key|password|secret)\s*=\s*\S+"),
)


def _check_no_secrets(payload, where="payload"):
    """递归检查 payload 不含秘密；含则报 ValidationError。"""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in _SECRET_KEY_NAMES:
                raise ValidationError(
                    f"事件 {where} 含敏感字段名 {key!r}：秘密不进事件日志。")
            _check_no_secrets(value, where)
    elif isinstance(payload, (list, tuple)):
        for value in payload:
            _check_no_secrets(value, where)
    elif isinstance(payload, str):
        for pattern in _SECRET_VALUE_RES:
            if pattern.search(payload):
                raise ValidationError(
                    f"事件 {where} 含疑似秘密内容：秘密不进事件日志。")


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_timestamp(value):
    if not isinstance(value, str) or not value:
        raise ValidationError("事件 timestamp 必须是 ISO 8601 字符串。")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"事件 timestamp 解析失败：{value}") from exc
    if parsed.tzinfo is None:
        raise ValidationError("事件 timestamp 必须带时区（UTC）。")
    return parsed


@dataclass(frozen=True)
class Event:
    """一条已发生的事实。frozen：事件不可变，只追加、不改写。

    id：uuid4 hex；timestamp：UTC ISO；source：产生事件的模块
    （ssh/systemd/service/airctl）；kind：`<source>.<发生了什么>`，
    如 ssh.key_added；severity：info/warn/critical；actor：触发方
    （ops/user/system）；subject：事件主体（指纹/unit 名/服务名，
    永不放秘密）；payload：小而结构化的公开数据；correlation_id：
    把一次命令 → 它的事件 → 它的结果串起来的关联 id。
    """
    id: str
    timestamp: str
    source: str
    kind: str
    severity: str = "info"
    actor: str = "system"
    subject: str = ""
    payload: dict = field(default_factory=dict)
    correlation_id: str = ""
    schema_version: int = EVENT_SCHEMA_VERSION

    def __post_init__(self):
        if not isinstance(self.id, str) or not self.id:
            raise ValidationError("事件 id 不能为空。")
        _parse_timestamp(self.timestamp)
        if self.source not in SOURCES:
            raise ValidationError(
                f"事件 source 非法：{self.source!r}（应为 {SOURCES} 之一）。")
        if not _KIND_RE.match(self.kind or ""):
            raise ValidationError(
                f"事件 kind 非法：{self.kind!r}（应为小写点分形式，"
                "如 ssh.key_added）。")
        if not self.kind.startswith(self.source + "."):
            raise ValidationError(
                f"事件 kind {self.kind!r} 与 source {self.source!r} 不一致："
                "kind 必须以 source 开头。")
        if self.severity not in SEVERITIES:
            raise ValidationError(
                f"事件 severity 非法：{self.severity!r}。")
        if not isinstance(self.payload, dict):
            raise ValidationError("事件 payload 必须是对象。")
        _check_no_secrets(self.payload)
        try:
            json.dumps(self.payload, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValidationError("事件 payload 必须可 JSON 序列化。") from exc

    def to_dict(self):
        data = asdict(self)
        data["schema_version"] = EVENT_SCHEMA_VERSION
        return data

    def to_json(self):
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data):
        """从日志行恢复事件。schema_version 不是当前版本直接拒绝——
        不做格式兼容、不做静默转换；旧记录要读，先从 live 状态重派生。"""
        if not isinstance(data, dict):
            raise ValidationError("事件记录必须是对象。")
        if data.get("schema_version") != EVENT_SCHEMA_VERSION:
            raise ValidationError(
                f"事件 schema_version 不受支持：{data.get('schema_version')!r}"
                f"（当前唯一版本 {EVENT_SCHEMA_VERSION}）。")
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def from_json(cls, line):
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValidationError(f"事件日志行不是有效 JSON：{exc}") from exc
        return cls.from_dict(data)


def new_event(source, kind, severity="info", actor="system", subject="",
              payload=None, correlation_id="", timestamp=None):
    """构造一条新事件：id 与时间由本函数生成，调用方不自造。"""
    return Event(
        id=uuid.uuid4().hex,
        timestamp=timestamp or _now_iso(),
        source=source,
        kind=kind,
        severity=severity,
        actor=actor,
        subject=subject,
        payload=dict(payload or {}),
        correlation_id=correlation_id or uuid.uuid4().hex,
    )


def drift_severity_to_event(severity):
    """drift 严重度 → 事件严重度；未知值默认 warn，不静默当 info。"""
    return DRIFT_SEVERITY_TO_EVENT.get(severity, "warn")


def fingerprint_in_text(text):
    """从自由文本里提取第一个 SHA256 指纹（drift detail 常用）；没有返回 ''。"""
    match = _FINGERPRINT_RE.search(text or "")
    return match.group(0) if match else ""
