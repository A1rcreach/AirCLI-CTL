"""Phase 11 R-05：审计与事件合并为一条 hash 链日志的测试。

覆盖（纯函数 + 临时目录，不需 root、不联网）：
- 统一日志 hash 链完整性与篡改定位（事件 + 审计混合链）；
- 迁移保全全部记录（计数 + 内容逐字段比对，拒绝记录 #4 不丢失）；
- 迁移标记（origin.source="merged"、原 seq、原 record_hash）与
  迁移标记事件、迁移拒绝条件（已迁移过、旧链断、损坏行）；
- 三个投影（审计查询、事件查询、告警）读同一条日志，结果一致；
- best-effort：审计/事件写失败不让业务操作失败；
- 并发追加不重 seq（清单写锁复用）与锁超时。

Fixture 指纹均为测试用假指纹，不含真实密钥材料。
"""
import argparse
import fcntl
import hashlib
import io
import json
import multiprocessing
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit.domain.audit_record import (  # noqa: E402
    new_audit_record,
)
from airctl_pkg.audit.services import audit_service as audit_mod  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ManifestError, ValidationError  # noqa: E402
from airctl_pkg.events.domain.events import new_event  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.events.services import event_projection as proj  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.domain.log_entry import (  # noqa: E402
    GENESIS_PREV_HASH,
    LogEntry,
    canonical_json,
)
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)
from airctl_pkg.log.services import migration as migration_mod  # noqa: E402
from airctl_pkg.platform import locking  # noqa: E402

FAKE_FP = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _ts(minutes_ago=0):
    return (datetime.now(timezone.utc)
            - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")


def _legacy_record_hash(record_dict):
    """旧审计链 hash（测试内独立实现，不复用迁移模块的函数——
    否则 fixture 与被测代码共用同一份算法，测不出算法错）。"""
    data = {k: v for k, v in record_dict.items() if k != "record_hash"}
    return hashlib.sha256(
        canonical_json(data).encode("utf-8")).hexdigest()


def _legacy_audit_lines(records):
    """把未入链的 AuditRecord 串成一条有效的旧审计链（seq/prev_hash/
    record_hash 由测试自己算），返回 JSON 行。"""
    lines = []
    prev = GENESIS_PREV_HASH
    for index, record in enumerate(records):
        data = record.to_dict()
        data["seq"] = index + 1
        data["prev_hash"] = prev
        data["record_hash"] = _legacy_record_hash(data)
        lines.append(json.dumps(data, ensure_ascii=False))
        prev = data["record_hash"]
    return lines


def _seed_legacy_files(ctx, events=None, records=None):
    """在临时 ctx 里写两条旧日志（events.jsonl + audit.jsonl），
    返回 (events, records)。默认 3 事件 + 2 审计记录（含一条拒绝）。"""
    if events is None:
        events = [
            new_event(source="ssh", kind="ssh.key_added", actor="ops",
                      subject=FAKE_FP, payload={"user": "ubuntu"},
                      timestamp=_ts(60)),
            new_event(source="service",
                      kind="service.unregistered_dir", actor="system",
                      subject="probe", payload={"detail": "d"},
                      timestamp=_ts(30)),
            new_event(source="systemd", kind="systemd.unit_installed",
                      actor="ops", subject="airctl-x.service",
                      payload={"unit": "airctl-x.service"},
                      timestamp=_ts(5)),
        ]
    if records is None:
        records = [
            new_audit_record(
                action="ssh.key_add", subject=FAKE_FP, subject_type="key",
                outcome="success", source="event", actor="ops",
                source_event_id=events[0].id,
                correlation_id=events[0].correlation_id,
                host="test-host", timestamp=events[0].timestamp,
                after={"user": "ubuntu"}),
            new_audit_record(
                action="ssh.sshd_config_set",
                subject="PasswordAuthentication", subject_type="config",
                outcome="refused", reason="[AIR-INPUT-001] 输入无效。",
                source="cli", actor="ops", host="test-host",
                timestamp=_ts(2)),
        ]
    (ctx.inventory / "events.jsonl").write_text(
        "\n".join(e.to_json() for e in events) + "\n", encoding="utf-8")
    (ctx.inventory / "audit.jsonl").write_text(
        "\n".join(_legacy_audit_lines(records)) + "\n", encoding="utf-8")
    return events, records


class TestUnifiedLogChainMixed(unittest.TestCase):
    """混合链：事件 + 审计同一条链，篡改任一条都定位到 seq。"""

    def test_mixed_chain_verifies_and_tamper_points_at_seq(self):
        ctx = _make_ctx()
        log = UnifiedLog(unified_log_path_for(ctx))
        recorder = audit_mod.AuditRecorder(ctx).install()
        event = events_emitter.emit(ctx, source="ssh", kind="ssh.key_added",
                                    subject=FAKE_FP,
                                    payload={"user": "ubuntu"})
        self.assertIsNotNone(event)
        with recorder.command_span("ssh.key_add", FAKE_FP, "key"):
            pass  # 已有事件的命令不重复记；只为覆盖 span 路径
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        result = log.verify()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)  # 1 事件 + 1 审计
        # 篡改事件条目：verify 失败，定位到该条目的 seq。
        path = unified_log_path_for(ctx)
        lines = path.read_text(encoding="utf-8").splitlines()
        parsed = [json.loads(ln) for ln in lines]
        event_index = next(
            i for i, data in enumerate(parsed)
            if data.get("entry_kind") == "event")
        event_seq = parsed[event_index]["seq"]
        tampered = dict(parsed[event_index])
        tampered["payload"] = {"user": "mallory"}
        lines[event_index] = json.dumps(tampered, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = log.verify()
        self.assertFalse(result["ok"])
        bad_seqs = {e["seq"] for e in result["errors"]}
        self.assertIn(event_seq, bad_seqs)
        self.assertTrue(any("entry_hash" in e["problem"]
                            for e in result["errors"]
                            if e["seq"] == event_seq))
        recorder.uninstall()

    def test_log_entry_rejects_mixed_fields(self):
        # 事件条目不能带审计字段，审计条目不能带事件字段。
        with self.assertRaises(ValidationError):
            LogEntry(id="x" * 32, timestamp=_ts(), entry_kind="event",
                     actor="ops", source="ssh", kind="ssh.key_added",
                     severity="info", action="ssh.key_add")
        with self.assertRaises(ValidationError):
            LogEntry(id="x" * 32, timestamp=_ts(), entry_kind="audit",
                     actor="ops", source="cli", action="ssh.key_add",
                     outcome="success", kind="ssh.key_added")

    def test_legacy_format_line_counts_as_corrupt_not_crash(self):
        # 旧审计格式行（无 entry_kind）直接进统一日志时，verify 计
        # 损坏行而不崩溃——回归：迁移前 audit-log verify 曾冒
        # TypeError 到 CLI 变成 [AIR-INTERNAL-001]。
        ctx = _make_ctx()
        log = UnifiedLog(unified_log_path_for(ctx))
        log.append(events_emitter.entry_from_event(
            new_event(source="ssh", kind="ssh.key_added")))
        legacy = {"seq": 99, "action": "ssh.key_add", "subject": FAKE_FP,
                  "subject_type": "key", "outcome": "success",
                  "source": "cli", "actor": "ops",
                  "timestamp": _ts(), "schema_version": 1}
        with open(unified_log_path_for(ctx), "a", encoding="utf-8") as stream:
            stream.write(json.dumps(legacy, ensure_ascii=False) + "\n")
        result = log.verify()
        self.assertFalse(result["ok"])
        self.assertEqual(result["corrupt"], 1)
        self.assertEqual(result["count"], 1)

    def test_unified_log_lock_path_is_manifest_lock(self):
        ctx = _make_ctx()
        log = UnifiedLog(unified_log_path_for(ctx))
        self.assertEqual(log.lock_path, locking.lock_path_for(ctx))

    def test_append_under_held_lock_times_out(self):
        ctx = _make_ctx()
        log = UnifiedLog(unified_log_path_for(ctx), lock_timeout=0.3)
        lock_path = locking.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o660)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ManifestError) as caught:
                log.append(events_emitter.entry_from_event(
                    new_event(source="ssh", kind="ssh.key_added")))
            self.assertIn("另一进程正在写", str(caught.exception))
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _append_worker(root_str, worker_id, count):
    """子进程：反复追加事件条目（并发追加的串行化证明）。"""
    from pathlib import Path as _Path
    from airctl_pkg.domain.context import Context as _Context
    from airctl_pkg.events.domain.events import new_event as _new_event
    from airctl_pkg.events.services import emitter as _emitter
    ctx = _Context(root=_Path(root_str), user="ops", group="ops",
                   command_name="airctl", pkg_dir=_Path(root_str).parent)
    for i in range(count):
        event = _emitter.emit(
            ctx, source="ssh", kind="ssh.key_added",
            subject=f"fp-{worker_id}-{i}", payload={"user": "ubuntu"})
        assert event is not None, f"worker {worker_id} emit {i} failed"


class TestUnifiedLogConcurrency(unittest.TestCase):
    def test_concurrent_appends_get_unique_continuous_seqs(self):
        ctx = _make_ctx()
        workers, per_worker = 4, 25
        procs = [multiprocessing.Process(
            target=_append_worker,
            args=(str(ctx.root), w, per_worker)) for w in range(workers)]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=120)
            self.assertEqual(proc.exitcode, 0)
        log = UnifiedLog(unified_log_path_for(ctx))
        result = log.verify()
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["count"], workers * per_worker)
        self.assertEqual((result["first_seq"], result["last_seq"]),
                         (1, workers * per_worker))


class TestMigration(unittest.TestCase):
    def test_migration_preserves_all_records_and_refusal(self):
        ctx = _make_ctx()
        events, records = _seed_legacy_files(ctx)
        old_hashes = {}
        for line in (ctx.inventory / "audit.jsonl").read_text(
                encoding="utf-8").splitlines():
            data = json.loads(line)
            old_hashes[data["seq"]] = data["record_hash"]
        result = migration_mod.migrate_legacy_logs(ctx)
        self.assertEqual(result["events_migrated"], 3)
        self.assertEqual(result["audit_migrated"], 2)
        self.assertEqual(result["total"], 5)
        self.assertTrue(result["marker_written"])
        self.assertTrue(result["events_file_removed"])
        self.assertFalse((ctx.inventory / "events.jsonl").exists())
        log = UnifiedLog(unified_log_path_for(ctx))
        check = log.verify()
        self.assertTrue(check["ok"], check["errors"])
        self.assertEqual(check["count"], 6)  # 5 条迁移 + 1 条标记
        entries, corrupt = log.read_all()
        self.assertEqual(corrupt, 0)
        # 审计投影：2 条，原内容逐字段一致，拒绝记录不丢失。
        audit_entries = [e for e in entries if e.entry_kind == "audit"]
        self.assertEqual(len(audit_entries), 2)
        migrated = [audit_mod.record_from_entry(e) for e in audit_entries]
        refused = [r for r in migrated if r.outcome == "refused"]
        self.assertEqual(len(refused), 1)
        rec = refused[0]
        self.assertEqual(rec.action, "ssh.sshd_config_set")
        self.assertEqual(rec.subject, "PasswordAuthentication")
        self.assertEqual(rec.reason, "[AIR-INPUT-001] 输入无效。")
        self.assertEqual(rec.actor, "ops")
        self.assertEqual(rec.source, "cli")
        # origin：原 seq 与原 record_hash 都在。
        self.assertEqual(audit_entries[0].origin["source"], "merged")
        self.assertEqual(audit_entries[0].origin["file"], "audit.jsonl")
        self.assertEqual(audit_entries[0].origin["seq"], 1)
        self.assertEqual(audit_entries[0].origin["record_hash"],
                         old_hashes[1])
        self.assertEqual(audit_entries[1].origin["seq"], 2)
        self.assertEqual(audit_entries[1].origin["record_hash"],
                         old_hashes[2])
        # 事件投影：3 条原事件 + 1 条迁移标记，id 与原事件一致。
        event_entries = [e for e in entries if e.entry_kind == "event"]
        self.assertEqual(len(event_entries), 4)
        self.assertEqual({e.id for e in event_entries[:3]},
                         {ev.id for ev in events})
        self.assertEqual(event_entries[0].origin["source"], "merged")
        self.assertEqual(event_entries[0].origin["file"], "events.jsonl")
        self.assertEqual(event_entries[0].origin["index"], 0)
        marker = event_entries[-1]
        self.assertEqual(marker.kind, "airctl.log_merged")
        self.assertEqual(marker.payload["events_migrated"], 3)
        self.assertEqual(marker.payload["audit_migrated"], 2)
        # 统一 seq 连续 1..6，时间线升序。
        self.assertEqual([e.seq for e in entries], [1, 2, 3, 4, 5, 6])
        stamps = [e.timestamp for e in entries]
        self.assertEqual(stamps, sorted(stamps))

    def test_migration_dry_run_writes_nothing(self):
        ctx = _make_ctx()
        _seed_legacy_files(ctx)
        before_events = (ctx.inventory / "events.jsonl").read_bytes()
        before_audit = (ctx.inventory / "audit.jsonl").read_bytes()
        result = migration_mod.migrate_legacy_logs(ctx, dry_run=True)
        self.assertEqual((result["events_migrated"],
                          result["audit_migrated"]), (3, 2))
        self.assertFalse(result["marker_written"])
        self.assertFalse(result["events_file_removed"])
        self.assertEqual((ctx.inventory / "events.jsonl").read_bytes(),
                         before_events)
        self.assertEqual((ctx.inventory / "audit.jsonl").read_bytes(),
                         before_audit)

    def test_migration_refuses_second_run(self):
        ctx = _make_ctx()
        _seed_legacy_files(ctx)
        migration_mod.migrate_legacy_logs(ctx)
        with self.assertRaises(ValidationError):
            migration_mod.migrate_legacy_logs(ctx)

    def test_migration_refuses_broken_audit_chain(self):
        ctx = _make_ctx()
        events, records = _seed_legacy_files(ctx)
        lines = (ctx.inventory / "audit.jsonl").read_text(
            encoding="utf-8").splitlines()
        bad = json.loads(lines[0])
        bad["action"] = "ssh.key_revoke"  # 改内容，不断行格式、断 hash 链
        lines[0] = json.dumps(bad, ensure_ascii=False)
        (ctx.inventory / "audit.jsonl").write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(ValidationError):
            migration_mod.migrate_legacy_logs(ctx)
        # 拒绝迁移后旧文件原样不动。
        self.assertTrue((ctx.inventory / "events.jsonl").exists())

    def test_migration_refuses_corrupt_event_line(self):
        ctx = _make_ctx()
        _seed_legacy_files(ctx)
        with open(ctx.inventory / "events.jsonl", "a",
                  encoding="utf-8") as stream:
            stream.write("this is not json\n")
        with self.assertRaises(ValidationError):
            migration_mod.migrate_legacy_logs(ctx)


class TestProjectionsOnMergedLog(unittest.TestCase):
    """三个投影读同一条日志，结果一致。"""

    def _merged_ctx(self):
        ctx = _make_ctx()
        _seed_legacy_files(ctx)
        migration_mod.migrate_legacy_logs(ctx)
        return ctx

    def test_audit_events_alerts_projections_agree(self):
        ctx = self._merged_ctx()
        records, corrupt = audit_mod.list_records(ctx)
        self.assertEqual(corrupt, 0)
        self.assertEqual(len(records), 2)
        events, corrupt = events_emitter.list_events(ctx)
        self.assertEqual(corrupt, 0)
        # 3 条原事件 + 1 条迁移标记事件。
        self.assertEqual(len(events), 4)
        self.assertEqual({e.kind for e in events},
                         {"ssh.key_added", "service.unregistered_dir",
                          "systemd.unit_installed", "airctl.log_merged"})
        # 告警投影：迁移进来的 drift 事件仍能重算告警。
        alerts = proj.rebuild_alerts(events)
        self.assertEqual(len(alerts), 0)  # 无 ALERT_RULES 内的 kind
        # CLI 三个只读命令读同一条日志。
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_audit_log_verify(ctx), 0)
        self.assertIn("通过", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                cli_mod.cmd_events_list(
                    ctx, argparse.Namespace(
                        kind=None, severity=None, since=None, subject=None,
                        limit=50)), 0)
        self.assertIn("ssh.key_added", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                cli_mod.cmd_audit_log_list(
                    ctx, argparse.Namespace(
                        actor=None, action=None, subject=None, since=None,
                        until=None, limit=50)), 0)
        self.assertIn("ssh.sshd_config_set", out.getvalue())
        self.assertIn("refused", out.getvalue())

    def test_show_commands_surface_migration_origin(self):
        ctx = self._merged_ctx()
        records, _ = audit_mod.list_records(ctx)
        refused = next(r for r in records if r.outcome == "refused")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_audit_log_show(
                ctx, argparse.Namespace(record_id=refused.id)), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["origin"]["source"], "merged")
        self.assertEqual(data["origin"]["file"], "audit.jsonl")
        self.assertEqual(data["origin"]["seq"], 2)  # fixture 中拒绝记录原 seq
        self.assertIn("record_hash", data["origin"])
        events, _ = events_emitter.list_events(ctx)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_events_show(
                ctx, argparse.Namespace(event_id=events[0].id)), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["origin"]["source"], "merged")
        self.assertEqual(data["origin"]["file"], "events.jsonl")
        self.assertEqual(data["origin"]["index"], 0)

    def test_alert_projection_from_unified_log_event(self):
        ctx = _make_ctx()
        events_emitter.emit(ctx, source="systemd",
                            kind="systemd.unit_changed",
                            severity="warn", subject="x.service",
                            payload={"detail": "changed"})
        events, _ = events_emitter.list_events(ctx)
        alerts = proj.rebuild_alerts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "systemd.unit_changed")
        self.assertEqual(alerts[0].status, "active")


class TestBestEffortEmit(unittest.TestCase):
    """写不上日志时业务操作不失败（best-effort 的核心断言）。"""

    def test_emit_returns_none_when_log_unwritable(self):
        ctx = _make_ctx()
        (ctx.inventory / "audit.jsonl").mkdir()  # 日志路径被目录挡住
        event = events_emitter.emit(ctx, source="ssh", kind="ssh.key_added",
                                    subject=FAKE_FP)
        self.assertIsNone(event)

    def test_command_span_still_succeeds_when_log_unwritable(self):
        ctx = _make_ctx()
        (ctx.inventory / "audit.jsonl").mkdir()
        recorder = audit_mod.AuditRecorder(ctx)
        sentinel = object()
        with recorder.command_span("service.register", "x", "service"):
            result = sentinel
        self.assertIs(result, sentinel)
        self.assertGreaterEqual(recorder.gap_count(), 1)
        recorder.uninstall()


if __name__ == "__main__":
    unittest.main()
