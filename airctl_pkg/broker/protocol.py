"""broker 线协议（client 与 server 共用；纯逻辑）。

一帧一行 JSON（UTF-8，`\n` 结尾），单帧上限 MAX_FRAME 字节。
请求：{"v": 1, "id": int, "action": str, "payload": {...}}
响应：{"v": 1, "id": int, "ok": true, "result": ...}
      {"v": 1, "id": int, "ok": false, "error": {"type", "code", "message"}}
"""
import json

from ..domain import errors as errors_mod
from ..domain.errors import AirctlError, CommandError, ValidationError

VERSION = 1
MAX_FRAME = 4 * 1024 * 1024


class PrivilegedOperationError(AirctlError):
    code = "AIR-PRIV-001"
    safe_message = "特权操作失败。"


def encode(obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) + 1 > MAX_FRAME:
        raise ValidationError("broker 帧超过上限。")
    return data + b"\n"


def decode(line):
    if len(line) > MAX_FRAME:
        raise ValidationError("broker 帧超过上限。")
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"broker 帧不是有效 JSON：{exc}") from exc
    if not isinstance(obj, dict):
        raise ValidationError("broker 帧必须是对象。")
    return obj


def parse_request(obj):
    if set(obj) != {"v", "id", "action", "payload"} or obj["v"] != VERSION:
        raise ValidationError("broker 请求格式或版本无效。")
    if isinstance(obj["id"], bool) or not isinstance(obj["id"], int):
        raise ValidationError("broker 请求 id 无效。")
    if not isinstance(obj["action"], str) or len(obj["action"]) > 64:
        raise ValidationError("broker 请求 action 无效。")
    if not isinstance(obj["payload"], dict):
        raise ValidationError("broker 请求 payload 必须是对象。")
    return obj["id"], obj["action"], obj["payload"]


def ok_response(request_id, result):
    return {"v": VERSION, "id": request_id, "ok": True, "result": result}


def error_response(request_id, exc):
    if isinstance(exc, AirctlError):
        error = {"type": _wire_type(exc), "code": exc.code,
                 "message": exc.message, "safe_detail": exc.safe_detail,
                 "context": _safe_context(exc.context)}
    else:
        error = {"type": "PrivilegedOperationError",
                 "code": PrivilegedOperationError.code,
                 "message": "broker 内部错误。", "safe_detail": "",
                 "context": {}}
    return {"v": VERSION, "id": request_id, "ok": False, "error": error}


def _wire_type(exc):
    """线上只传 domain.errors 里的公开类名（子类按 MRO 取最近的公开父类），
    客户端才能还原成同类异常。"""
    for cls in type(exc).__mro__:
        if getattr(errors_mod, cls.__name__, None) is cls:
            return cls.__name__
    return "PrivilegedOperationError"


def _safe_context(context):
    out = {}
    for key, value in (context or {}).items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[str(key)] = value
    return out


def raise_from_error(error):
    """在 client 侧把错误帧还原成同类异常（只认 domain.errors 里的类）。"""
    name = error.get("type") if isinstance(error, dict) else None
    message = (error or {}).get("message") or "特权操作失败。"
    context = (error or {}).get("context") or {}
    detail = (error or {}).get("safe_detail") or ""
    cls = getattr(errors_mod, name, None) if isinstance(name, str) else None
    if cls is CommandError:
        raise CommandError((), context.get("returncode", 1), "", message,
                           context=context)
    if isinstance(cls, type) and issubclass(cls, AirctlError):
        raise cls(message, context=context, safe_detail=detail)
    raise PrivilegedOperationError(message, context=context, safe_detail=detail)
