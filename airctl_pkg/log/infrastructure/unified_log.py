"""统一日志：append-only JSONL 存储（Phase 11 R-05，审计 + 事件的唯一事实来源）。

类比：
- AWS CloudTrail / Linux auditd：审计日志是独立的、只追加的事实
  记录，与产生它的业务操作分离；查询与完整性校验是派生操作。
- Event Sourcing 的事件日志（Phase 6）：同一思想用在事件上——
  文件本身就是存储，不另建数据库。R-05 把这两条日志合成一条：
  每条记录带 seq + prev_hash + entry_hash 的 hash 链，审计、告警、
  事件是它上面的三个投影。

规则（硬规则，见设计文档 §12）：
- 只追加：追加写一行 → flush → fsync，永不原地改写、永不删除
  单行；每行一条日志条目，每行自带 schema_version。
- 入链：append 时按链尾定 seq（上一条 +1）与 prev_hash，再算
  entry_hash；链尾若损坏（最后一行解析失败），拒绝追加——日志坏了
  不能静默续写，须人工核查（verify 会报告）。
- 追加持锁：append 的“读链尾 → 定 seq → 写”是读-改-写，整个过程
  包在清单写锁里（platform/locking.file_lock，锁文件与清单写锁是
  同一个 inventory/installs.json.lock，不另起一把）；两个进程并发
  追加不会算出同一个 seq。读不加锁（append-only，读到写一半的尾行
  只计 corrupt，不改日志）。
- 轮换只按大小改名（audit-YYYYMMDDTHHMMSS.jsonl），不改内容；
  读的时候把轮换文件（按名排序）+ 当前文件拼起来读；读的顺序
  就是链的顺序，read_all 不按时间戳重排（verify 依赖文件顺序）。
- 读到损坏行跳过并计数，绝不静默改写或“修复”日志。
- 没有删除日志条目的命令（连 verify 失败也不删）。
"""
import json
import os
import re
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from ... import settings
from ...domain.errors import ValidationError
from ...platform import locking as locking_mod
from ..domain.log_entry import (
    GENESIS_PREV_HASH,
    LogEntry,
    compute_entry_hash,
    verify_chain,
)

_ROTATED_RE = re.compile(r"^audit-(\d{8}T\d{6})(?:-(\d+))?\.jsonl$")


def _rotated_sort_key(path):
    """轮换文件的 chronological 排序键：(时间戳, 序号)。

    同一秒内多次轮换时：先产生无后缀文件，再产生 -2、-3……，
    所以无后缀算序号 1、-2 算 2。直接按文件名排序会把无后缀
    文件（'-' < '.'，即 -2 排在 .jsonl 前面）排错。
    """
    match = _ROTATED_RE.match(path.name)
    if match is None:
        return (path.name, 0)
    return (match.group(1), int(match.group(2) or 1))


def _manifest_lock_path(log_path):
    """统一日志追加用的锁文件：与清单写锁是同一把。

    必须等于 platform/locking.lock_path_for(ctx)
    （inventory/installs.json.lock）；日志文件与清单同目录，所以
    由日志路径的父目录 + 清单名推出来，不另起一把锁。
    """
    lock_name = Path(settings.MANIFEST_NAME).with_suffix(".json.lock").name
    return Path(log_path).parent / lock_name


class UnifiedLog:
    """inventory/audit.jsonl 的 append-only 读写器。

    path：日志文件路径；max_bytes：轮换阈值（默认 settings 5 MiB）；
    lock_timeout：追加拿锁的超时秒数（默认 settings 10s）。
    """

    def __init__(self, path, max_bytes=None, lock_timeout=None):
        self.path = Path(path)
        self.max_bytes = (settings.LOG_MAX_BYTES if max_bytes is None
                          else max_bytes)
        if self.max_bytes <= 0:
            raise ValidationError("统一日志轮换阈值必须大于 0。")
        self.lock_timeout = lock_timeout
        self.lock_path = _manifest_lock_path(self.path)

    # -- 写 ----------------------------------------------------------
    def append(self, entry):
        """把一条条目接入 hash 链并追加写入。返回入链后的条目。

        seq / prev_hash 按链尾定，entry_hash 覆盖除自身外的全部
        字段。链尾损坏时拒绝追加（不静默续写不断的链）。读链尾 +
        写行全程持清单写锁（与清单写同一把），并发追加不重 seq。
        """
        if not isinstance(entry, LogEntry):
            raise ValidationError("只能把 LogEntry 追加进统一日志。")
        if entry.seq != 0 or entry.prev_hash or entry.entry_hash:
            raise ValidationError("已入链的日志条目不能再次追加。")
        with locking_mod.file_lock(self.lock_path,
                                   timeout=self.lock_timeout):
            tail = self.tail_entry()
            seq = 1 if tail is None else tail.seq + 1
            prev_hash = GENESIS_PREV_HASH if tail is None \
                else tail.entry_hash
            chained = replace(entry, seq=seq, prev_hash=prev_hash)
            chained = replace(
                chained,
                entry_hash=compute_entry_hash(chained.to_dict()))
            line = chained.to_json() + "\n"
            encoded = line.encode("utf-8")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and (
                    self.path.stat().st_size + len(encoded) > self.max_bytes):
                self.rotate()
            with open(self.path, "a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        return chained

    def rotate(self):
        """按大小轮换：当前文件改名（带 UTC 时间戳），不改内容。

        文件不存在或为空时不轮换；同秒内重复轮换加 -N 后缀。
        返回轮换后的文件名，None 表示未轮换。
        """
        if not self.path.exists() or self.path.stat().st_size == 0:
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        target = self.path.with_name(f"audit-{stamp}.jsonl")
        suffix = 1
        while target.exists():
            suffix += 1
            target = self.path.with_name(f"audit-{stamp}-{suffix}.jsonl")
        os.replace(self.path, target)
        return target.name

    # -- 读 ----------------------------------------------------------
    def files(self):
        """按时间顺序返回全部日志文件：轮换文件（按名排序）+ 当前文件。"""
        rotated = sorted(
            (p for p in self.path.parent.glob("audit-*.jsonl")
             if _ROTATED_RE.match(p.name)),
            key=_rotated_sort_key) if self.path.parent.exists() else []
        current = [self.path] if self.path.exists() else []
        return rotated + current

    def read_all(self):
        """读全部日志条目（轮换 + 当前），按文件顺序返回。

        返回 (entries, corrupt_lines)：损坏行跳过并计数；顺序是
        文件顺序（即 hash 链顺序），不按时间戳重排。
        """
        entries = []
        corrupt = 0
        for path in self.files():
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                corrupt += 1
                continue
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    entries.append(LogEntry.from_json(line))
                except (ValidationError, ValueError):
                    corrupt += 1
        return entries, corrupt

    def tail_entry(self):
        """链尾条目（最后一个文件的最后一行）：append 定 seq 用。

        链尾行损坏时报 ValidationError（拒绝在断链上续写）；日志
        为空时返回 None。
        """
        for path in reversed(self.files()):
            try:
                lines = [ln for ln in path.read_text(
                    encoding="utf-8").splitlines() if ln.strip()]
            except OSError:
                continue
            if not lines:
                continue
            try:
                return LogEntry.from_json(lines[-1])
            except (ValidationError, ValueError) as exc:
                raise ValidationError(
                    f"统一日志链尾损坏（{path.name} 最后一行无法解析），"
                    "拒绝追加：请先用 audit-log verify 核查、人工处理。") from exc
        return None

    def query(self, entry_kind=None, kind=None, action=None, severity=None,
              actor=None, subject=None, correlation_id=None, since=None,
              until=None, limit=None):
        """按条件过滤日志条目。since/until 接受 ISO 时间字符串或
        datetime；limit 为 None 表示不限（取最后 limit 条，按时间
        升序返回）。返回 (entries, corrupt_lines)。"""
        entries, corrupt = self.read_all()

        def _to_dt(value):
            if isinstance(value, str):
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            else:
                parsed = value
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed

        def _ts(entry):
            if entry.timestamp == "unknown":
                return None
            return _to_dt(entry.timestamp)

        if entry_kind is not None:
            entries = [e for e in entries if e.entry_kind == entry_kind]
        if kind is not None:
            entries = [e for e in entries if e.kind == kind]
        if action is not None:
            entries = [e for e in entries if e.action == action]
        if severity is not None:
            entries = [e for e in entries if e.severity == severity]
        if actor is not None:
            entries = [e for e in entries if e.actor == actor]
        if subject is not None:
            entries = [e for e in entries if e.subject == subject]
        if correlation_id is not None:
            entries = [e for e in entries
                       if e.correlation_id == correlation_id]
        if since is not None:
            since_dt = _to_dt(since)
            entries = [e for e in entries
                       if _ts(e) is not None and _ts(e) >= since_dt]
        if until is not None:
            until_dt = _to_dt(until)
            entries = [e for e in entries
                       if _ts(e) is not None and _ts(e) <= until_dt]
        entries.sort(key=lambda e: (e.timestamp, e.seq))
        if limit is not None:
            entries = entries[-limit:] if limit > 0 else []
        return entries, corrupt

    def count(self):
        entries, _ = self.read_all()
        return len(entries)

    def find_by_id(self, entry_id):
        """按 id 或 id 前缀查找；前缀至少 8 字符，且必须唯一命中。"""
        entries, _ = self.read_all()
        if len(entry_id) < 8:
            return None
        matches = [e for e in entries if e.id.startswith(entry_id)]
        return matches[0] if len(matches) == 1 else None

    def verify(self):
        """校验 hash 链与计数。返回 dict：ok / count / corrupt /
        errors（[{seq, id, problem}]）/ first_seq / last_seq。"""
        entries, corrupt = self.read_all()
        ok, errors = verify_chain(entries)
        return {
            "ok": ok and corrupt == 0,
            "count": len(entries),
            "corrupt": corrupt,
            "errors": errors,
            "first_seq": entries[0].seq if entries else None,
            "last_seq": entries[-1].seq if entries else None,
        }


def log_path_for(ctx):
    """统一日志在清单同目录：inventory/audit.jsonl。"""
    return ctx.inventory / settings.LOG_NAME


# -- 未能入链的缺口落点（Phase 13）--------------------------------------
# inventory/audit-gaps.jsonl 是统一日志的伴生文件：审计写失败、且
# 缺口事件也未能写入同一条日志时（同一把锁 / 同一个坏链尾 / 同一
# 个不可写目录），缺口记在这里，一行一个 JSON 对象，不走 hash 链、
# 不走清单写锁（锁本身可能就是坏掉的那一环）。它是“日志坏了时”
# 的最后落点，不是第二条审计日志：只记“丢了什么”，不记业务内容。
# 写它的是审计包（AuditRecorder._gap 的双失败分支），读它的是一
# 切观测方（status / verify / health 经这里读，不 import 审计包——
# Phase 9 的非侵入扫描只允许 audit/、interfaces/cli.py 与
# log/services/migration.py 接线审计，services/* 读缺口只能走这里）。
# 读到损坏行跳过并计数；文件不存在时返回空，不报错。

def unrecorded_gaps_path(log_path):
    """缺口落点路径：与统一日志同目录的 audit-gaps.jsonl。"""
    return Path(log_path).parent / settings.AUDIT_GAPS_NAME


def append_unrecorded_gap(log_path, record):
    """把一个未能入链的缺口追加进落点文件（O_APPEND + fsync）。

    record 是 dict（at / action / reason / gap_event_failed）。
    返回 True 表示已落盘；任何 OSError 都返回 False，不抛异常——
    调用方（_gap）已经在处理一次写失败，落点再失败只能认（见设
    计文档 §13 的失败矩阵：那时只剩当次进程的 stderr 警告）。
    """
    try:
        path = unrecorded_gaps_path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        with open(path, "ab") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        return True
    except OSError:
        return False


def read_unrecorded_gaps(log_path):
    """读落点文件里的全部缺口，返回 (records, corrupt_lines)。

    每行一个 dict；损坏行跳过并计数，不改文件。文件不存在返回
    ([], 0)。
    """
    path = unrecorded_gaps_path(log_path)
    if not path.exists():
        return [], 0
    records, corrupt = [], 0
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return [], 1
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            corrupt += 1
            continue
        if not isinstance(record, dict):
            corrupt += 1
            continue
        records.append(record)
    return records, corrupt
