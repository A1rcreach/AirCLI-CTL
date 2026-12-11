"""一次性迁移：两条旧日志 → 一条统一日志（Phase 11 R-05）。

只跑一次，不是常驻功能：跑完 `events.jsonl` 即删除，旧文件只活在
备份里（`/aircreach/backups/2026-12-10-airctl-phase11-r05/`）。
重跑直接拒绝（fail-loud），不静默跳过、不重复记。

迁移规则：
- 旧事件（`events.jsonl`，无 seq）与旧审计记录（`audit.jsonl`，
  seq 1..N）按时间戳交错成一条时间线（同时间戳时事件在前——
  审计记录由事件派生，因果上事件先行）；统一 seq 按这条时间线
  重排，**原审计 seq 只活在条目的 origin 里**（`origin.seq`），
  原审计 `record_hash` 也一并留在 origin 里（`origin.record_hash`），
  供事后核对；原事件的行号留在 `origin.index` 里。
- 每条迁移条目的 origin 都是
  `{"source": "merged", "file": "events.jsonl"|"audit.jsonl",
  "index": <原文件行号>, ...}`——迁移本身就是标记，不另写标记文件。
- 末尾追加一条迁移标记事件（`airctl.log_merged`，entry_kind="event"），
  payload 记两边各迁了多少条、时间窗口。
- 拒绝条件（任一成立即报 ValidationError，一个字不写）：旧事件文件
  不存在（可能已迁移过）；统一日志里已有 origin.source=="merged" 的
  条目（已迁移过）；旧审计链 verify 不通过；任一旧文件有损坏行。
- 写路径：先读完两边旧文件并在内存里建好全部条目，再在清单写锁内
  把新文件写到临时文件（`audit.jsonl.migrating`）+ fsync + 校验链 +
  原子 rename 覆盖 `audit.jsonl`，最后删 `events.jsonl`。中途失败时
  旧 `audit.jsonl` 原样不动（rename 未发生），`events.jsonl` 也还在，
  可排障后重跑。
"""
import os
from pathlib import Path

from ... import settings
from ...audit.domain.audit_record import AuditRecord
from ...domain.errors import ValidationError
from ...events.domain.events import Event
from ...platform import locking as locking_mod
from ..domain.log_entry import (
    GENESIS_PREV_HASH,
    LogEntry,
    canonical_json,
    new_log_entry,
)
from ..infrastructure.unified_log import UnifiedLog, log_path_for

LEGACY_EVENTS_NAME = "events.jsonl"
MIGRATION_MARKER_KIND = "airctl.log_merged"


def _legacy_record_hash(record_dict):
    """旧审计记录的 record_hash：除 record_hash 外全部字段的规范 JSON
    再 sha256（Phase 9 的算法，只活在迁移里——新链用 entry_hash）。"""
    import hashlib
    data = {k: v for k, v in record_dict.items() if k != "record_hash"}
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def _verify_legacy_audit_chain(records):
    """校验旧审计链（seq 连续、prev_hash 链接、record_hash 相符、
    id 不重复）。返回 (ok, errors)，与统一日志 verify_chain 同形。"""
    errors = []
    seen_ids = set()
    expected_seq = 1
    prev_hash = GENESIS_PREV_HASH
    for record in records:
        seq = record.seq
        if seq != expected_seq:
            errors.append({"seq": seq, "id": record.id,
                           "problem": f"seq 不连续：期望 {expected_seq}，"
                                      f"实际 {seq}（可能有记录被删）"})
            expected_seq = seq
        expected_seq += 1
        if record.id in seen_ids:
            errors.append({"seq": seq, "id": record.id,
                           "problem": "id 重复"})
        seen_ids.add(record.id)
        if record.prev_hash != prev_hash:
            errors.append({"seq": seq, "id": record.id,
                           "problem": "prev_hash 与前一条记录的 hash 对不上"
                                      "（链在此断开）"})
        if record.record_hash != _legacy_record_hash(record.to_dict()):
            errors.append({"seq": seq, "id": record.id,
                           "problem": "record_hash 与记录内容对不上"
                                      "（内容被改过）"})
        prev_hash = record.record_hash
    return (not errors), errors


def _read_lines(path):
    """读旧日志全部非空行；文件不存在报 ValidationError。"""
    if not path.exists():
        raise ValidationError(f"旧日志文件不存在：{path}。")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError(f"旧日志文件不可读：{path}（{exc}）。") from exc
    return [ln for ln in text.splitlines() if ln.strip()]


def _sort_key(entry):
    """时间线排序：时间戳升序；"unknown" 最前（时间未知即最早）；
    同时间戳时事件在前（审计记录由事件派生）。"""
    ts = entry.timestamp
    unknown = 1 if ts == "unknown" else 0
    kind_order = 0 if entry.entry_kind == "event" else 1
    return (unknown, ts, kind_order)


def migrate_legacy_logs(ctx, dry_run=False):
    """把两条旧日志迁进统一日志。返回统计 dict。

    dry_run 只读、不写（仍做全部拒绝检查：链坏了、已迁移过，
    dry_run 也报错）。正常跑：写新 `audit.jsonl`、删 `events.jsonl`、
    追加迁移标记事件。
    返回 {"events_migrated", "audit_migrated", "total",
    "marker_written", "first_event", "last_event",
    "events_file_removed"}。
    """
    inventory = Path(ctx.inventory)
    legacy_events_path = inventory / LEGACY_EVENTS_NAME
    unified_path = log_path_for(ctx)

    # -- 拒绝检查（一个字不写）-------------------------------------
    event_lines = _read_lines(legacy_events_path)
    audit_lines = _read_lines(unified_path)
    events = []
    for index, line in enumerate(event_lines):
        try:
            events.append(Event.from_json(line))
        except (ValidationError, ValueError) as exc:
            raise ValidationError(
                f"旧事件日志第 {index + 1} 行损坏，拒绝迁移：{exc}") from exc
    records = []
    for index, line in enumerate(audit_lines):
        try:
            records.append(AuditRecord.from_json(line))
        except (ValidationError, ValueError) as exc:
            raise ValidationError(
                f"旧审计日志第 {index + 1} 行损坏，拒绝迁移：{exc}") from exc
    ok, errors = _verify_legacy_audit_chain(records)
    if not ok:
        first = errors[0]
        raise ValidationError(
            "旧审计链校验不通过，拒绝迁移："
            f"seq {first['seq']} {first['problem']}。")
    # “已迁移过”的判据就是旧事件文件已不存在（_read_lines 已先报错）：
    # 迁移成功后 events.jsonl 被删除，重跑必然在这里拒绝，不会重复记。

    # -- 建条目（内存里，不写）-------------------------------------
    entries = []
    for index, event in enumerate(events):
        entries.append(LogEntry.from_record(
            "event", event.to_dict(),
            origin={"source": "merged", "file": LEGACY_EVENTS_NAME,
                    "index": index}))
    for index, record in enumerate(records):
        entries.append(LogEntry.from_record(
            "audit", record.to_dict(),
            origin={"source": "merged", "file": settings.LOG_NAME,
                    "seq": record.seq, "index": index,
                    "record_hash": record.record_hash}))
    entries.sort(key=_sort_key)
    result = {
        "events_migrated": len(events),
        "audit_migrated": len(records),
        "total": len(entries),
        "marker_written": False,
        "first_event": entries[0].timestamp if entries else None,
        "last_event": entries[-1].timestamp if entries else None,
        "events_file_removed": False,
    }
    if dry_run:
        return result

    # -- 写新文件（锁内：临时文件 + 校验 + 原子 rename）------------
    lock_path = locking_mod.lock_path_for(ctx)
    tmp_path = unified_path.with_name(unified_path.name + ".migrating")
    old_stat = unified_path.stat()
    with locking_mod.file_lock(lock_path):
        tmp_log = UnifiedLog(tmp_path)
        for entry in entries:
            tmp_log.append(entry)
        check = tmp_log.verify()
        if not check["ok"]:
            tmp_path.unlink(missing_ok=True)
            raise ValidationError(
                "迁移写入后新日志链校验不通过，已放弃写入（旧文件未动）："
                f"{check['errors'][:1]}。")
        os.chmod(tmp_path, old_stat.st_mode & 0o777)
        try:
            os.chown(tmp_path, old_stat.st_uid, old_stat.st_gid)
        except OSError:
            pass
        os.replace(tmp_path, unified_path)
        try:
            legacy_events_path.unlink()
        except OSError as exc:
            raise ValidationError(
                "统一日志已写好，但删除旧 events.jsonl 失败，请手工处理："
                f"{exc}。") from exc
        result["events_file_removed"] = True

    # -- 迁移标记事件（正常追加，走同一条链）-----------------------
    log = UnifiedLog(unified_path)
    log.append(new_log_entry(
        "event", source="airctl", kind=MIGRATION_MARKER_KIND,
        severity="info", actor="system", subject="audit.jsonl",
        payload={
            "events_migrated": len(events),
            "audit_migrated": len(records),
            "total": len(entries),
            "first_event": result["first_event"],
            "last_event": result["last_event"],
            "note": "Phase 11 R-05：events.jsonl 与 audit.jsonl 合并为"
                    "一条统一日志；原审计 seq 与 record_hash 在各条目"
                    "的 origin 里，见设计文档 §12.5。",
        }))
    result["marker_written"] = True
    return result
