"""broker 审计链（broker 内部，L1）。

每个请求（允许或拒绝）一条 JSONL 记录，写在 root 独占状态目录里
（普通用户与 ops 都不可写，也不可读）。调用方字段直接取自内核的
SO_PEERCRED，不取任何环境变量或 payload。每条记录带 prev_hash 与
record_hash（sha256，规范化 JSON），截断、改写、插入都能被 verify
发现；整文件替换需要 root，这在信任模型之内。
"""
import hashlib
import json
import os
import time

from ..domain.errors import ValidationError

AUDIT_NAME = "audit.jsonl"
GENESIS = "0" * 64


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def request_digest(action, payload):
    return hashlib.sha256(canonical({"action": action,
                                     "payload": payload})).hexdigest()


def _last_record(directory):
    try:
        fd = directory.open_file(AUDIT_NAME)
    except FileNotFoundError:
        return None
    try:
        size = os.fstat(fd).st_size
        start = max(0, size - 65536)
        os.lseek(fd, start, os.SEEK_SET)
        tail = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            tail += chunk
    finally:
        os.close(fd)
    lines = [line for line in tail.splitlines() if line.strip()]
    if not lines:
        return None
    return json.loads(lines[-1].decode("utf-8"))


def append(store, *, caller, action, digest, decision, outcome,
           error_code=""):
    """追加一条记录；返回记录。store 是 StateStore。"""
    with store.locked() as directory:
        last = _last_record(directory)
        record = {
            "seq": (last["seq"] + 1) if last else 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "caller": {"uid": caller.uid, "pid": caller.pid,
                       "user": caller.user},
            "action": action,
            "request_sha256": digest,
            "decision": {"allowed": decision.allowed, "role": decision.role,
                         "reason": decision.reason},
            "outcome": outcome,
            "error_code": error_code,
            "prev_hash": last["record_hash"] if last else GENESIS,
        }
        record["record_hash"] = hashlib.sha256(canonical(record)).hexdigest()
        line = canonical(record) + b"\n"
        fd = os.open(AUDIT_NAME, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=directory.fd)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return record


def verify(lines):
    """校验整条链；返回记录数。断链/改写抛 ValidationError。"""
    prev = GENESIS
    count = 0
    for number, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        record = json.loads(raw)
        claimed = record.pop("record_hash", None)
        if record.get("prev_hash") != prev:
            raise ValidationError(f"审计链在第 {number} 行断开（prev_hash 不符）。")
        if hashlib.sha256(canonical(record)).hexdigest() != claimed:
            raise ValidationError(f"审计链第 {number} 行内容被改写。")
        if record.get("seq") != count + 1:
            raise ValidationError(f"审计链第 {number} 行序号不连续。")
        prev = claimed
        count += 1
    return count
