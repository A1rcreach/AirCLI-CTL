"""Phase 9：审计模块的单元测试（纯函数 + 临时目录，不需 root、不联网）。

Phase 11 R-05：审计记录是统一日志（airctl_pkg.log）上的投影——
本文件的链/日志/订阅/回填/CLI 测试全部走 UnifiedLog
（inventory/audit.jsonl），不再有独立的 AuditLog / EventLog。
覆盖：
- 审计记录模型与秘密拒绝、统一日志 hash 链（篡改定位、删记录的
  seq 缺口、损坏行计数）、append-only 日志与轮换、查询过滤；
- 事件订阅（只收写操作事件、去重、drift/读事件不进审计）与
  best-effort（审计写失败只计 gap、不让业务操作失败；
  command_span 不改变原函数的返回值与异常）；
- 回填（只回填写操作事件、可重复跑、不编造时间戳/actor）；
- CLI 只读命令（audit-log list/show/verify/backfill）与
  audit 命令含义不变；
- 代码非侵入（源码扫描）：domain/* 与 services/* 的业务文件
  不 import 审计包；审计包不 import 业务模块（只允许 events、
  log、settings、domain.errors 与本包内 import）。

Fixture 指纹均为测试用假指纹，不含真实密钥材料。
"""
import argparse
import ast
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit import boundary as audit_boundary  # noqa: E402
from airctl_pkg.audit.domain.audit_record import (  # noqa: E402
    AuditRecord,
    new_audit_record,
)
from airctl_pkg.audit.services import audit_service as audit_mod  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402
from airctl_pkg.events.domain.events import new_event  # noqa: E402
from airctl_pkg.events.infrastructure import event_bus as bus_mod  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.domain.log_entry import (  # noqa: E402
    GENESIS_PREV_HASH,
    LogEntry,
    compute_entry_hash,
    verify_chain,
)
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)

FAKE_FP = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
FAKE_FP2 = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _ts(minutes_ago=0):
    return (datetime.now(timezone.utc)
            - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")


def _event(kind, subject="", severity="info", actor="ops", minutes_ago=0,
           payload=None):
    return new_event(source=kind.split(".", 1)[0], kind=kind,
                     severity=severity, actor=actor, subject=subject,
                     payload=payload or {}, timestamp=_ts(minutes_ago))


def _record(action="ssh.key_add", **over):
    kw = {"action": action, "subject": FAKE_FP, "subject_type": "key",
          "actor": "ops", "host": "test-host", "timestamp": _ts()}
    kw.update(over)
    return new_audit_record(**kw)


class TestAuditRecordModel(unittest.TestCase):
    def test_round_trip_and_schema_version(self):
        record = _record(after={"user": "ubuntu", "key_name": "probe"})
        data = record.to_dict()
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(AuditRecord.from_dict(data), record)
        self.assertEqual(AuditRecord.from_json(record.to_json()), record)

    def test_bad_action_outcome_source_rejected(self):
        with self.assertRaises(ValidationError):
            _record(action="Bad Action!")
        with self.assertRaises(ValidationError):
            _record(outcome="ok")
        with self.assertRaises(ValidationError):
            _record(source="human")

    def test_secret_rejected_in_before_after_reason_subject(self):
        with self.assertRaises(ValidationError):
            _record(after={"token": "abc"})
        with self.assertRaises(ValidationError):
            _record(before={"api_key": "abc"})
        with self.assertRaises(ValidationError):
            _record(reason="token=abc123")
        with self.assertRaises(ValidationError):
            _record(after={"note": "-----BEGIN RSA PRIVATE KEY-----"})

    def test_secret_rule_matches_event_rule(self):
        # 审计、事件与统一日志的秘密规则须对同一批样本给出同一结论
        # （三处复述，规则变了要一起改；这里断言审计侧与统一日志侧，
        # 事件侧见 Phase 6 测试）。
        for bad in ({"password": "x"}, {"secret": "x"},
                    {"private_key": "x"}):
            with self.assertRaises(ValidationError, msg=str(bad)):
                _record(after=bad)
            with self.assertRaises(ValidationError, msg=str(bad)):
                base = _record().to_dict()
                base["after"] = bad
                LogEntry.from_record("audit", base)

    def test_unknown_timestamp_only_for_backfill(self):
        rec = _record(source="backfill", timestamp="unknown")
        self.assertEqual(rec.timestamp, "unknown")
        with self.assertRaises(ValidationError):
            _record(source="event", timestamp="unknown")
        with self.assertRaises(ValidationError):
            _record(source="cli", timestamp="unknown")
        with self.assertRaises(ValidationError):
            _record(timestamp="2026-12-10 10:00:00")  # 无时区

    def test_hash_covers_all_fields_except_itself(self):
        # 链 hash 由统一日志算（entry_hash）；改任一字段 hash 就变。
        entry = audit_mod.entry_from_record(_record())
        h1 = compute_entry_hash(entry.to_dict())
        changed = audit_mod.entry_from_record(_record(subject=FAKE_FP2))
        h2 = compute_entry_hash(changed.to_dict())
        self.assertNotEqual(h1, h2)
        self.assertEqual(len(h1), 64)


class TestUnifiedLogChain(unittest.TestCase):
    """统一日志的 hash 链（Phase 11 R-05：审计投影走同一条链）。"""

    def _log(self, max_bytes=None):
        ctx = _make_ctx()
        return ctx, UnifiedLog(unified_log_path_for(ctx),
                               max_bytes=max_bytes)

    @staticmethod
    def _append(log, record):
        return log.append(audit_mod.entry_from_record(record))

    @staticmethod
    def _records(log):
        entries, corrupt = log.query(entry_kind="audit")
        return [audit_mod.record_from_entry(e) for e in entries], corrupt

    def test_append_chains_seq_and_prev_hash(self):
        _ctx, log = self._log()
        first = self._append(log, _record())
        second = self._append(log, _record(action="ssh.key_revoke"))
        self.assertEqual(first.seq, 1)
        self.assertEqual(first.prev_hash, GENESIS_PREV_HASH)
        self.assertEqual(second.seq, 2)
        self.assertEqual(second.prev_hash, first.entry_hash)
        self.assertEqual(second.entry_hash,
                         compute_entry_hash(second.to_dict()))

    def test_verify_ok_on_clean_log(self):
        _ctx, log = self._log()
        for _i in range(3):
            self._append(log, _record())
        result = log.verify()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 3)
        self.assertEqual((result["first_seq"], result["last_seq"]), (1, 3))
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["corrupt"], 0)

    def test_verify_detects_tamper_and_points_at_seq(self):
        ctx, log = self._log()
        self._append(log, _record())
        self._append(log, _record(action="ssh.key_revoke"))
        self._append(log, _record(action="ssh.key_add", subject=FAKE_FP2))
        path = unified_log_path_for(ctx)
        lines = path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[1])
        tampered["action"] = "ssh.key_add"  # 改中间一条的内容
        lines[1] = json.dumps(tampered, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = log.verify()
        self.assertFalse(result["ok"])
        bad_seqs = {e["seq"] for e in result["errors"]}
        self.assertIn(2, bad_seqs)  # 篡改点本身被定位
        self.assertTrue(any("entry_hash" in e["problem"]
                            for e in result["errors"] if e["seq"] == 2))

    def test_verify_detects_deleted_record_as_seq_gap(self):
        ctx, log = self._log()
        for _i in range(3):
            self._append(log, _record())
        path = unified_log_path_for(ctx)
        lines = path.read_text(encoding="utf-8").splitlines()
        del lines[1]  # 删掉中间一条（seq 2）
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = log.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("seq 不连续" in e["problem"]
                            for e in result["errors"]))

    def test_corrupt_line_counted_not_rewritten(self):
        ctx, log = self._log()
        self._append(log, _record())
        self._append(log, _record(action="ssh.key_revoke"))
        path = unified_log_path_for(ctx)
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("this is not json\n")
        records, corrupt = self._records(log)
        self.assertEqual(corrupt, 1)
        self.assertEqual(len(records), 2)
        # 损坏行仍在文件里（没被“修复”掉），verify 因此不通过。
        self.assertFalse(log.verify()["ok"])
        self.assertIn("this is not json",
                      path.read_text(encoding="utf-8"))

    def test_append_refuses_on_corrupt_tail(self):
        ctx, log = self._log()
        self._append(log, _record())
        path = unified_log_path_for(ctx)
        with open(path, "a", encoding="utf-8") as stream:
            stream.write("{bad json\n")
        with self.assertRaises(ValidationError):
            self._append(log, _record(action="ssh.key_revoke"))

    def test_rotation_keeps_chain_across_files(self):
        ctx, log = self._log(max_bytes=400)
        for _i in range(5):
            self._append(log, _record())
        self.assertTrue(
            list((ctx.inventory).glob("audit-*.jsonl")),
            "超过阈值应产生轮换文件")
        records, corrupt = self._records(log)
        self.assertEqual(len(records), 5)
        self.assertEqual(corrupt, 0)
        self.assertTrue(log.verify()["ok"])
        entries, _ = log.read_all()
        ok, errors = verify_chain(entries)
        self.assertTrue(ok, errors)

    def test_query_filters(self):
        _ctx, log = self._log()
        self._append(log, _record(action="ssh.key_add", actor="ops",
                                  timestamp=_ts(60)))
        self._append(log, _record(action="ssh.key_revoke", actor="ubuntu",
                                  subject=FAKE_FP2, timestamp=_ts(30)))
        self._append(log, _record(action="systemd.unit_start", subject="svc",
                                  subject_type="unit", timestamp=_ts(5)))

        def _query(**kw):
            entries, _ = log.query(entry_kind="audit", **kw)
            return [audit_mod.record_from_entry(e) for e in entries]

        recs = _query(actor="ubuntu")
        self.assertEqual([r.action for r in recs], ["ssh.key_revoke"])
        recs = _query(action="ssh.key_add")
        self.assertEqual(len(recs), 1)
        recs = _query(subject=FAKE_FP2)
        self.assertEqual(len(recs), 1)
        recs = _query(since=_ts(40))
        self.assertEqual(len(recs), 2)
        recs = _query(until=_ts(40))
        self.assertEqual(len(recs), 1)
        recs = _query(limit=1)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].action, "systemd.unit_start")

    def test_find_by_id_prefix(self):
        _ctx, log = self._log()
        saved = self._append(log, _record())
        self.assertEqual(log.find_by_id(saved.id).seq, 1)
        self.assertEqual(log.find_by_id(saved.id[:8]).seq, 1)
        self.assertIsNone(log.find_by_id(saved.id[:7]))
        self.assertIsNone(log.find_by_id("0" * 32))


class TestAuditSubscriber(unittest.TestCase):
    def _recorder(self):
        ctx = _make_ctx()
        bus = bus_mod.EventBus()
        recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        return ctx, bus, recorder

    def test_write_event_becomes_audit_record(self):
        ctx, bus, recorder = self._recorder()
        bus.publish(_event("ssh.key_added", subject=FAKE_FP,
                           payload={"user": "ubuntu", "key_name": "probe"}))
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec.action, "ssh.key_add")
        self.assertEqual(rec.subject, FAKE_FP)
        self.assertEqual(rec.subject_type, "key")
        self.assertEqual(rec.outcome, "success")
        self.assertEqual(rec.source, "event")
        self.assertEqual(rec.actor, "ops")
        self.assertEqual(rec.after["key_name"], "probe")
        self.assertTrue(recorder.log.verify()["ok"])
        recorder.uninstall()

    def test_drift_and_read_events_do_not_enter_audit(self):
        ctx, bus, recorder = self._recorder()
        for kind in ("service.unregistered_dir", "ssh.unregistered_key",
                     "systemd.unit_changed", "airctl.audit_gap"):
            bus.publish(_event(kind, subject="x"))
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records, [])
        self.assertEqual(recorder.gap_count(), 0)
        recorder.uninstall()

    def test_duplicate_event_not_recorded_twice(self):
        ctx, bus, recorder = self._recorder()
        event = _event("ssh.key_added", subject=FAKE_FP)
        bus.publish(event)
        bus.publish(event)  # 同一事件重放
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        recorder.uninstall()

    def test_sshd_config_event_splits_before_after(self):
        ctx, bus, recorder = self._recorder()
        bus.publish(_event(
            "ssh.sshd_config_changed", subject="sshd", severity="warn",
            payload={"setting": "ClientAliveInterval",
                     "old_value": "300", "new_value": "0"}))
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records[0].action, "ssh.sshd_config_set")
        self.assertEqual(records[0].before["value"], "300")
        self.assertEqual(records[0].after["value"], "0")
        self.assertEqual(records[0].subject_type, "config")
        recorder.uninstall()

    def test_audit_write_failure_counts_gap_not_raise(self):
        # 审计日志父目录被一个文件挡住（写不上）：订阅回调不抛异常，
        # 业务发布照常完成，gap 被计数。
        ctx = _make_ctx()
        # 把 audit.jsonl 变成目录，制造写失败。
        (ctx.inventory / "audit.jsonl").mkdir()
        bus = bus_mod.EventBus()
        recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        event = _event("ssh.key_added", subject=FAKE_FP)
        delivered, failed = bus.publish(event)
        self.assertEqual((delivered, failed), (1, 0))
        self.assertGreaterEqual(recorder.gap_count(), 1)
        recorder.uninstall()

    def test_gap_event_itself_is_ignored_no_recursion(self):
        ctx, bus, recorder = self._recorder()
        bus.publish(_event("airctl.audit_gap", subject="audit",
                           payload={"action": "ssh.key_add",
                                    "reason": "boom"}))
        self.assertEqual(recorder.log.count(), 0)
        self.assertEqual(recorder.gap_count(), 0)
        recorder.uninstall()


class TestCommandSpan(unittest.TestCase):
    def _recorder(self):
        ctx = _make_ctx()
        bus = bus_mod.EventBus()
        return ctx, bus, audit_mod.AuditRecorder(ctx, bus=bus).install()
    def test_success_without_event_gets_cli_record(self):
        ctx, bus, recorder = self._recorder()
        sentinel = object()
        with recorder.command_span("service.register", "probe-svc",
                                   "service"):
            result = sentinel
        self.assertIs(result, sentinel)
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].action, "service.register")
        self.assertEqual(records[0].outcome, "success")
        self.assertEqual(records[0].source, "cli")
        recorder.uninstall()

    def test_success_with_event_is_not_recorded_twice(self):
        ctx, bus, recorder = self._recorder()
        with recorder.command_span("ssh.key_add", "ubuntu", "user"):
            bus.publish(_event("ssh.key_added", subject=FAKE_FP,
                               payload={"user": "ubuntu"}))
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].source, "event")
        recorder.uninstall()

    def test_refusal_recorded_and_original_error_rethrown(self):
        ctx, bus, recorder = self._recorder()
        with self.assertRaises(ValidationError) as caught:
            with recorder.command_span("ssh.key_add", "ubuntu", "user"):
                raise ValidationError("拒绝测试")
        self.assertEqual(caught.exception.code, "AIR-INPUT-001")
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].outcome, "refused")
        self.assertIn("AIR-INPUT-001", records[0].reason)
        recorder.uninstall()

    def test_refusal_reason_carries_safe_detail(self):
        # Phase 11：拒绝的 reason 带 safe_detail（如锁定文件名），
        # 通用 safe_message 与安全细节分开进审计。
        ctx, bus, recorder = self._recorder()
        with self.assertRaises(ValidationError):
            with recorder.command_span(
                    "ssh.sshd_config_set", "PasswordAuthentication",
                    "config"):
                raise ValidationError(
                    "拒绝写入：PasswordAuthentication 已被更早的 drop-in "
                    "60-cloudimg-settings.conf 锁定为 no。",
                    safe_detail="锁定文件：60-cloudimg-settings.conf"
                                "（PasswordAuthentication=no）。")
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].outcome, "refused")
        self.assertIn("AIR-INPUT-001", records[0].reason)
        self.assertIn("60-cloudimg-settings.conf", records[0].reason)
        recorder.uninstall()

    def test_failure_recorded_and_original_exception_rethrown(self):
        ctx, bus, recorder = self._recorder()
        with self.assertRaises(ValueError):
            with recorder.command_span("service.register", "x", "service"):
                raise ValueError("boom")
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records[0].outcome, "failure")
        self.assertEqual(records[0].reason, "ValueError")
        recorder.uninstall()

    def test_span_with_broken_log_does_not_fail_business_op(self):
        # 审计日志写不上（目录被文件挡住）：命令的返回值与异常都不变，
        # 只计 gap。—— best-effort 的核心断言。
        ctx = _make_ctx()
        blocker = ctx.inventory / "audit.jsonl"
        blocker.mkdir()
        bus = bus_mod.EventBus()
        recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        sentinel = object()
        with recorder.command_span("service.register", "x", "service"):
            result = sentinel
        self.assertIs(result, sentinel)
        self.assertGreaterEqual(recorder.gap_count(), 1)
        with self.assertRaises(ValidationError):
            with recorder.command_span("ssh.key_add", "ubuntu", "user"):
                raise ValidationError("拒绝测试")
        recorder.uninstall()


class TestBackfill(unittest.TestCase):
    def _ctx_with_events(self, kinds):
        ctx = _make_ctx()
        for kind in kinds:
            events_emitter.emit(ctx, source=kind.split(".", 1)[0],
                                kind=kind, subject=FAKE_FP,
                                payload={"user": "ubuntu"})
        return ctx

    def test_backfill_only_write_events_and_idempotent(self):
        ctx = self._ctx_with_events([
            "ssh.key_added", "service.unregistered_dir",
            "systemd.unit_installed", "ssh.unregistered_key",
            "systemd.unit_removed"])
        recorder = audit_mod.AuditRecorder(ctx)
        first = recorder.backfill()
        self.assertEqual(first["scanned"], 5)
        self.assertEqual(first["added"], 3)
        self.assertEqual(first["not_write_events"], 2)
        self.assertTrue(first["marker_written"])
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 4)  # 3 条回填 + 1 条标记
        self.assertTrue(all(r.source == "backfill" for r in records))
        self.assertEqual(records[0].action, "ssh.key_add")
        second = recorder.backfill()
        self.assertEqual(second["added"], 0)
        self.assertEqual(second["already_recorded"], 3)
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 4)  # 重跑不重复写
        self.assertTrue(recorder.log.verify()["ok"])

    def test_backfill_dry_run_writes_nothing(self):
        ctx = self._ctx_with_events(["ssh.key_added"])
        recorder = audit_mod.AuditRecorder(ctx)
        result = recorder.backfill(dry_run=True)
        self.assertEqual(result["added"], 1)
        self.assertFalse(result["marker_written"])
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records, [])  # 试跑不写审计记录（事件条目本身在日志里）

    def test_backfill_never_invents_actor_or_timestamp(self):
        ctx = self._ctx_with_events(["ssh.key_added"])
        recorder = audit_mod.AuditRecorder(ctx)
        recorder.backfill()
        records, _ = audit_mod.list_records(ctx)
        rec = records[0]
        # 时间戳与 actor 取自事件原文，不是回填时现编的。
        self.assertNotEqual(rec.timestamp, "unknown")
        self.assertEqual(rec.actor, "ops")


class TestBoundaryTable(unittest.TestCase):
    def _args(self, **kw):
        args = argparse.Namespace(cmd=None)
        for key, value in kw.items():
            setattr(args, key, value)
        return args

    def test_write_commands_mapped(self):
        cases = [
            ({"cmd": "ssh", "ssh_action": "add", "user": "ubuntu"},
             "ssh.key_add", "ubuntu"),
            ({"cmd": "ssh", "ssh_action": "revoke",
              "fingerprint": FAKE_FP}, "ssh.key_revoke", FAKE_FP),
            ({"cmd": "ssh", "ssh_action": "config",
              "ssh_config_action": "set", "setting": "Port"},
             "ssh.sshd_config_set", "Port"),
            ({"cmd": "service", "action": "install", "name": "cursor"},
             "systemd.unit_install", "cursor"),
            ({"cmd": "service", "action": "adopt", "name": "komari-agent"},
             "systemd.unit_adopt", "komari-agent"),
            ({"cmd": "add", "name": "probe"}, "service.register", "probe"),
            ({"cmd": "install", "name": "pkg"},
             "service.install_package", "pkg"),
        ]
        for kwargs, action, subject in cases:
            found = audit_boundary.audit_action_for_args(self._args(**kwargs))
            self.assertIsNotNone(found, kwargs)
            self.assertEqual(found.action, action)
            self.assertEqual(found.subject, subject)

    def test_read_commands_not_mapped(self):
        cases = [
            {"cmd": "status"},
            {"cmd": "list"},
            {"cmd": "audit"},
            {"cmd": "audit-log", "audit_log_action": "list"},
            {"cmd": "events", "events_action": "list"},
            {"cmd": "alerts", "alerts_action": "list"},
            {"cmd": "ssh", "ssh_action": "list"},
            {"cmd": "ssh", "ssh_action": "config",
             "ssh_config_action": "show"},
            {"cmd": "service", "action": "list"},
            {"cmd": "service", "action": "status", "name": "cursor"},
            {"cmd": "service", "action": "logs", "name": "cursor"},
            {"cmd": "_broker"},
        ]
        for kwargs in cases:
            self.assertIsNone(
                audit_boundary.audit_action_for_args(self._args(**kwargs)),
                kwargs)


class TestAuditCli(unittest.TestCase):
    def _ctx_with_records(self):
        ctx = _make_ctx()
        log = UnifiedLog(unified_log_path_for(ctx))
        log.append(audit_mod.entry_from_record(
            _record(action="ssh.key_add", timestamp=_ts(30))))
        log.append(audit_mod.entry_from_record(
            _record(action="ssh.key_revoke", subject=FAKE_FP2,
                    timestamp=_ts(5))))
        return ctx, log

    def _args(self, **kw):
        args = argparse.Namespace(
            actor=None, action=None, subject=None, since=None, until=None,
            limit=50, record_id=None, dry_run=False)
        for key, value in kw.items():
            setattr(args, key, value)
        return args

    def test_audit_log_list_and_filters(self):
        ctx, log = self._ctx_with_records()
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_list(ctx, self._args())
        self.assertEqual(rc, 0)
        self.assertIn("ssh.key_add", out.getvalue())
        self.assertIn("ssh.key_revoke", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_list(
                ctx, self._args(action="ssh.key_revoke"))
        self.assertEqual(rc, 0)
        self.assertNotIn("ssh.key_add", out.getvalue())
        self.assertIn("ssh.key_revoke", out.getvalue())

    def test_audit_log_show(self):
        ctx, log = self._ctx_with_records()
        saved = log.read_all()[0][0]
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_show(
                ctx, self._args(record_id=saved.id[:12]))
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["id"], saved.id)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_show(
                ctx, self._args(record_id="0" * 32))
        self.assertEqual(rc, 1)

    def test_audit_log_verify_ok_and_tampered(self):
        ctx, log = self._ctx_with_records()
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_verify(ctx)
        self.assertEqual(rc, 0)
        self.assertIn("通过", out.getvalue())
        path = unified_log_path_for(ctx)
        lines = path.read_text(encoding="utf-8").splitlines()
        bad = json.loads(lines[0])
        bad["outcome"] = "refused"
        lines[0] = json.dumps(bad, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_verify(ctx)
        self.assertEqual(rc, 1)
        self.assertIn("未通过", out.getvalue())

    def test_audit_log_backfill_cli(self):
        ctx = _make_ctx()
        events_emitter.emit(ctx, source="ssh", kind="ssh.key_added",
                            subject=FAKE_FP)
        events_emitter.emit(ctx, source="service",
                            kind="service.unregistered_dir")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_backfill(ctx, self._args())
        self.assertEqual(rc, 0)
        self.assertIn("本次新增：1 条", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_backfill(
                ctx, self._args(dry_run=True))
        self.assertEqual(rc, 0)
        self.assertIn("本次新增：0 条", out.getvalue())

    def test_cmd_audit_still_means_stray_check(self):
        # `airctl audit` 的含义不变：仍先跑 scan_strays；统一日志
        # 摘要只是末尾多的一节（日志不存在时也不报错）。
        ctx = _make_ctx()
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit(ctx)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("审计：检查", text)
        self.assertIn("统一日志", text)


class TestCodeNonInvasive(unittest.TestCase):
    """代码非侵入的源码扫描守卫（Phase 9 的硬边界，Phase 11 扩展）。

    - 业务文件（domain/*、services/* 的业务逻辑、plugins/*、
      platform/*）不得 import 审计包；
    - 审计包不得 import 业务模块（只允许 events、log、settings、
      domain.errors 与本包内 import；log 是统一日志基础设施，
      不是业务模块）。
    """

    _ROOT = Path(__file__).resolve().parent.parent / "airctl_pkg"

    def _package_of(self, path):
        """文件所属的包（如 airctl_pkg.audit.services）。"""
        rel = path.relative_to(self._ROOT).with_suffix("")
        parts = list(rel.parts[:-1])
        return "airctl_pkg" + ("." + ".".join(parts) if parts else "")

    def _imports(self, path):
        """返回文件 import 的绝对模块名集合（相对 import 已解析）。"""
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = set()
        package = self._package_of(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0:
                    if node.module:
                        found.add(node.module)
                    continue
                # level N：从当前包向上 N-1 层，再接 module。
                base = package.split(".")
                up = node.level - 1
                base = base[:len(base) - up] if up else base
                if node.module:
                    found.add(".".join(base + [node.module]))
                else:
                    for alias in node.names:
                        found.add(".".join(base + [alias.name]))
        return found

    def _audit_imported(self, path):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for name in node.names:
                    if "audit" in name.name and "audit_service" not in name.name:
                        return True
                    if name.name.startswith("airctl_pkg.audit"):
                        return True
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.startswith("airctl_pkg.audit") or module == "audit":
                    return True
                if node.level and "audit" in module:
                    return True
        return False

    def test_business_files_do_not_import_audit_package(self):
        # 注意：services/audit_service.py 是 Phase 1 的 stray/drift
        # 直接检查（名字里的 audit 与新审计包无关），它本身也不得
        # import airctl_pkg.audit；domain/audit.py 同理（纯函数）。
        offenders = []
        for sub in ("domain", "services", "plugins", "platform"):
            for path in sorted((self._ROOT / sub).rglob("*.py")):
                if self._audit_imported(path):
                    offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_business_logic_has_no_audit_calls(self):
        # ssh_keys / service_manager / sshd_config / adoption /
        # registration / installer / user：不得出现对审计包的调用。
        for name in ("services/ssh_keys.py", "services/service_manager.py",
                     "services/sshd_config.py",
                     "services/service_adoption.py",
                     "services/registration.py", "services/installer.py",
                     "services/user.py"):
            path = self._ROOT / name
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == "audit":
                    self.fail(f"{name} 含 audit 属性调用")
                if isinstance(node, ast.Name) and node.id in {
                        "AuditRecorder", "AuditRecord", "AuditLog"}:
                    self.fail(f"{name} 含审计包名字 {node.id}")

    def test_audit_package_does_not_import_business_modules(self):
        allowed_prefixes = (
            "airctl_pkg.audit", "airctl_pkg.events", "airctl_pkg.log",
            "airctl_pkg.settings", "airctl_pkg.domain.errors",
        )
        offenders = []
        for path in sorted((self._ROOT / "audit").rglob("*.py")):
            for name in self._imports(path):
                if name.startswith("airctl_pkg.") and not any(
                        name.startswith(p) for p in allowed_prefixes):
                    offenders.append(f"{path}: {name}")
        self.assertEqual(offenders, [])

    def test_only_boundary_wires_audit(self):
        # 审计接线只允许在三处：audit 包自身、interfaces/cli.py
        #（main 的分发 + audit-log 只读命令 + audit 摘要），以及
        # log/services/migration.py（一次性迁移，只读旧审计记录；
        # 不是业务接线，迁移跑完即废弃）。
        offenders = []
        for path in sorted(self._ROOT.rglob("*.py")):
            rel = str(path.relative_to(self._ROOT))
            if rel.startswith("audit/") or rel == "interfaces/cli.py":
                continue
            if rel == "log/services/migration.py":
                continue
            if rel.startswith("broker/"):
                # broker 自己的哈希链审计（root 独占状态目录），与业务
                # 审计包无关；这里只防业务模块直接接 airctl_pkg.audit。
                continue
            if self._audit_imported(path):
                offenders.append(rel)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
