"""Phase 19：审计缺口确认（gap acknowledgement）回归测试。

覆盖（纯函数 + 临时目录，不需 root、不联网）：
- 确认 happy path：确认记录进统一日志 hash 链（action
  audit.gap_acknowledge，actor=ops，reason=确认原因，after 带缺口
  快照），缺口事件本身仍在链上（没删、没改），链校验通过。
- 确认引用：事件 id 全长 / ≥8 前缀 / seq:<n> / 时间戳都能解析；
  未知引用大声失败；落点缺口（audit-gaps.jsonl）按 at 时间确认。
- reason 必填：空 / 全空白都失败（服务层 + CLI 参数层）。
- 重复确认明确拒绝（不是静默 no-op），日志里仍只有一条确认记录。
- 健康跃迁：有未确认缺口 → DEGRADED；确认后 → UP；verify 仍
  报总数（永不谎称“0 缺口”），已确认/未确认分开列。
- last_audit_append：缺口全确认后仍记“追加失败于 …（缺口已确认）”
  ——确认不改写历史；它不拉低总体（UP 不受影响）。
- 非侵入：services/*（health.py、observer.py）仍不 import 审计包。

确认语义见 ADR-011：确认是新追加的审计记录，不是缺口的修改；
缺口事件永远留在统一日志里。
"""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit.services import audit_service as audit_mod  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.events.services import event_projection as projection  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.infrastructure import unified_log as log_mod  # noqa: E402
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)
from airctl_pkg.services import health as health_mod  # noqa: E402

REASON = "缺口记录丢失：subject_type 'group' 未登记，Phase 18 已修复，无法重建。"


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _recorder(ctx):
    return audit_mod.AuditRecorder(ctx)


def _seed_gap_event(ctx, timestamp="2026-12-11T06:26:31+00:00"):
    event = events_emitter.emit(
        ctx, source="airctl", kind=audit_mod.AUDIT_GAP_EVENT_KIND,
        severity="warn", actor="ops", subject="audit",
        payload={"action": "user.group_create",
                 "reason": "边界审计记录失败：审计 subject_type 非法：'group'。"},
        timestamp=timestamp)
    assert event is not None, "缺口事件写不进日志"
    return event


class TestAcknowledgeHappyPath(unittest.TestCase):
    def test_ack_appends_record_and_gap_event_stays(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        recorder = _recorder(ctx)
        record = audit_mod.acknowledge_gap(ctx, recorder, gap.id, REASON)
        self.assertEqual(record.action, audit_mod.GAP_ACK_ACTION)
        self.assertEqual(record.subject, gap.id)
        self.assertEqual(record.subject_type, "system")
        self.assertEqual(record.outcome, "success")
        self.assertEqual(record.source, "cli")
        self.assertEqual(record.actor, "ops")
        self.assertEqual(record.reason, REASON)
        self.assertEqual(record.after["gap_at"], gap.timestamp)
        self.assertEqual(record.after["gap_action"], "user.group_create")
        # 返回的是链上实际的记录：seq 是追加后的链上序号，不是 0。
        self.assertEqual(record.seq, 2)
        self.assertTrue(record.record_hash)
        # 缺口事件本身仍在链上（没删、没改），确认记录也在链上。
        events, _ = events_emitter.list_events(ctx)
        self.assertEqual(
            [e.id for e in events if e.kind == "airctl.audit_gap"],
            [gap.id])
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(
            [r.action for r in records], [audit_mod.GAP_ACK_ACTION])
        # 链完整：确认是追加，不是改写。
        result = audit_mod.verify_log(ctx)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["corrupt"], 0)

    def test_ack_record_is_verifiable_by_show(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        record = audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        found = audit_mod.find_record(ctx, record.id)
        self.assertIsNotNone(found)
        self.assertEqual(found.action, audit_mod.GAP_ACK_ACTION)
        self.assertEqual(found.reason, REASON)

    def test_summary_counts_total_acknowledged_unacknowledged(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        summary = audit_mod.gap_summary(ctx)
        self.assertEqual(summary["total_gaps"], 1)
        self.assertEqual(summary["acknowledged_gaps"], 0)
        self.assertEqual(summary["unacknowledged_gaps"], 1)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        summary = audit_mod.gap_summary(ctx)
        self.assertEqual(summary["total_gaps"], 1)
        self.assertEqual(summary["acknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged_gaps"], 0)
        self.assertEqual(len(summary["acknowledged"]), 1)
        self.assertEqual(summary["acknowledged"][0]["ref"], gap.id)
        self.assertEqual(summary["acknowledged"][0]["reason"], REASON)
        self.assertEqual(summary["unacknowledged"], [])

    def test_ack_two_gaps_one_left_unacknowledged(self):
        ctx = _make_ctx()
        first = _seed_gap_event(ctx, "2026-12-11T06:26:31+00:00")
        second = _seed_gap_event(ctx, "2026-12-11T06:30:00+00:00")
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), first.id, REASON)
        summary = audit_mod.gap_summary(ctx)
        self.assertEqual(summary["total_gaps"], 2)
        self.assertEqual(summary["acknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged"][0]["ref"], second.id)


class TestGapReferenceResolution(unittest.TestCase):
    def test_resolve_by_id_prefix_seq_and_timestamp(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        by_prefix = audit_mod.resolve_gap(ctx, gap.id[:12])
        self.assertEqual(by_prefix["ref"], gap.id)
        by_ts = audit_mod.resolve_gap(ctx, gap.timestamp)
        self.assertEqual(by_ts["ref"], gap.id)
        log = UnifiedLog(unified_log_path_for(ctx))
        entries, _ = log.read_all()
        seq = [e.seq for e in entries
               if e.kind == "airctl.audit_gap"][0]
        by_seq = audit_mod.resolve_gap(ctx, f"seq:{seq}")
        self.assertEqual(by_seq["ref"], gap.id)
        self.assertEqual(by_seq["seq"], seq)

    def test_resolve_unknown_gap_fails_loudly(self):
        ctx = _make_ctx()
        _seed_gap_event(ctx)
        for bad in ("deadbeef00000000", "seq:99",
                    "2026-01-01T00:00:00+00:00", "seq:not-a-number"):
            with self.assertRaises(ValidationError, msg=bad):
                audit_mod.resolve_gap(ctx, bad)
        with self.assertRaises(ValidationError):
            audit_mod.resolve_gap(ctx, "")

    def test_ack_unknown_gap_fails_and_writes_nothing(self):
        ctx = _make_ctx()
        _seed_gap_event(ctx)
        with self.assertRaises(ValidationError):
            audit_mod.acknowledge_gap(
                ctx, _recorder(ctx), "deadbeef00000000", REASON)
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records, [])

    def test_ack_unrecorded_gap_by_timestamp(self):
        ctx = _make_ctx()
        log_path = unified_log_path_for(ctx)
        log_mod.append_unrecorded_gap(log_path, {
            "at": "2026-12-11T05:03:00+00:00", "action": "ssh.key_add",
            "reason": "缺口事件也未能写入", "gap_event_failed": True})
        record = audit_mod.acknowledge_gap(
            ctx, _recorder(ctx), "2026-12-11T05:03:00+00:00", REASON)
        self.assertEqual(record.subject,
                         "unrecorded:2026-12-11T05:03:00+00:00")
        summary = audit_mod.gap_summary(ctx)
        self.assertEqual(summary["total_gaps"], 1)
        self.assertEqual(summary["acknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged_gaps"], 0)


class TestAcknowledgeFailures(unittest.TestCase):
    def test_ack_without_reason_fails(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        for bad_reason in ("", "   "):
            with self.assertRaises(ValidationError, msg=repr(bad_reason)):
                audit_mod.acknowledge_gap(
                    ctx, _recorder(ctx), gap.id, bad_reason)
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records, [])

    def test_double_ack_is_explicit_refusal_not_noop(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        with self.assertRaises(ValidationError) as caught:
            audit_mod.acknowledge_gap(
                ctx, _recorder(ctx), gap.id, "换一个原因再确认一次")
        self.assertIn("已于", str(caught.exception))
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].reason, REASON)

    def test_double_ack_by_other_reference_forms_also_refused(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        with self.assertRaises(ValidationError):
            audit_mod.acknowledge_gap(
                ctx, _recorder(ctx), gap.timestamp, REASON)


class TestHealthTransitions(unittest.TestCase):
    def _healthy_ctx(self):
        ctx = _make_ctx()
        (ctx.inventory / "installs.json").write_text(
            json.dumps({"services": []}), encoding="utf-8")
        return ctx

    def test_health_degraded_before_ack_up_after_ack(self):
        ctx = self._healthy_ctx()
        gap = _seed_gap_event(ctx)
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "DEGRADED")
        self.assertEqual(report["checks"]["audit_gaps"]["status"], "degraded")
        self.assertEqual(
            report["checks"]["audit_gaps"]["data"]["unacknowledged_gaps"], 1)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "UP")
        self.assertEqual(report["checks"]["audit_gaps"]["status"], "ok")
        self.assertEqual(
            report["checks"]["audit_gaps"]["data"]["total_gaps"], 1)
        self.assertEqual(
            report["checks"]["audit_gaps"]["data"]["acknowledged_gaps"], 1)
        self.assertEqual(
            report["checks"]["audit_gaps"]["data"]["unacknowledged_gaps"], 0)
        # 确认不改写历史：最近一次追加仍是失败，但注明已确认，且
        # 它不拉低总体（UP 不受影响）。
        last = report["checks"]["last_audit_append"]
        self.assertEqual(last["status"], "failed")
        self.assertIn("已确认", last["detail"])
        json.dumps(report, ensure_ascii=False)

    def test_health_stays_degraded_with_one_gap_left(self):
        ctx = self._healthy_ctx()
        first = _seed_gap_event(ctx, "2026-12-11T06:26:31+00:00")
        _seed_gap_event(ctx, "2026-12-11T06:30:00+00:00")
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), first.id, REASON)
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "DEGRADED")
        self.assertEqual(
            report["checks"]["audit_gaps"]["data"]["unacknowledged_gaps"], 1)


class TestVerifyOutput(unittest.TestCase):
    def test_verify_never_claims_zero_gaps(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_audit_log_verify(ctx), 0)
        text = out.getvalue()
        self.assertIn("审计缺口总数：1 条（已确认 0 条，未确认 1 条）", text)
        self.assertIn("未确认", text)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_audit_log_verify(ctx), 0)
        text = out.getvalue()
        self.assertIn("审计缺口总数：1 条（已确认 1 条，未确认 0 条）", text)
        self.assertIn("已确认", text)
        self.assertIn(gap.id, text)
        self.assertIn(REASON, text)
        self.assertNotIn("0 缺口", text)
        self.assertNotIn("无审计缺口", text)

    def test_verify_chain_still_passes_after_ack(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        result = audit_mod.verify_log(ctx)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 2)


class TestCliAcknowledge(unittest.TestCase):
    def _run_main(self, ctx, argv):
        with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                               return_value=ctx):
            return cli_mod.main(argv)

    def test_cli_acknowledge_with_yes(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        out = io.StringIO()
        with redirect_stdout(out):
            code = self._run_main(ctx, ["audit-log", "acknowledge",
                                        "--gap", gap.id[:12],
                                        "--reason", REASON, "--yes"])
        self.assertEqual(code, 0)
        self.assertIn("已确认", out.getvalue())
        summary = audit_mod.gap_summary(ctx)
        self.assertEqual(summary["acknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged_gaps"], 0)

    def test_cli_acknowledge_unknown_gap_returns_1(self):
        ctx = _make_ctx()
        _seed_gap_event(ctx)
        out = io.StringIO()
        with redirect_stdout(out):
            code = self._run_main(ctx, ["audit-log", "acknowledge",
                                        "--gap", "deadbeef00000000",
                                        "--reason", REASON, "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("确认失败", out.getvalue())

    def test_cli_acknowledge_double_ack_returns_1(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        audit_mod.acknowledge_gap(ctx, _recorder(ctx), gap.id, REASON)
        out = io.StringIO()
        with redirect_stdout(out):
            code = self._run_main(ctx, ["audit-log", "acknowledge",
                                        "--gap", gap.id,
                                        "--reason", "再确认一次", "--yes"])
        self.assertEqual(code, 1)
        self.assertIn("已于", out.getvalue())

    def test_cli_acknowledge_without_reason_is_argparse_error(self):
        ctx = _make_ctx()
        _seed_gap_event(ctx)
        with self.assertRaises(SystemExit) as caught:
            self._run_main(ctx, ["audit-log", "acknowledge",
                                 "--gap", "93050052b6254348", "--yes"])
        self.assertEqual(caught.exception.code, 2)

    def test_cli_acknowledge_interactive_cancel_writes_nothing(self):
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        out = io.StringIO()
        with mock.patch("builtins.input", return_value="n"), \
                redirect_stdout(out):
            code = self._run_main(ctx, ["audit-log", "acknowledge",
                                        "--gap", gap.id,
                                        "--reason", REASON])
        self.assertEqual(code, 1)
        self.assertIn("已取消", out.getvalue())
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(records, [])

    def test_cli_acknowledge_is_not_double_audited(self):
        # 确认命令自己写一条确认记录；command_span 不应再补一条。
        ctx = _make_ctx()
        gap = _seed_gap_event(ctx)
        with redirect_stdout(io.StringIO()):
            code = self._run_main(ctx, ["audit-log", "acknowledge",
                                        "--gap", gap.id,
                                        "--reason", REASON, "--yes"])
        self.assertEqual(code, 0)
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].action, audit_mod.GAP_ACK_ACTION)


class TestProjectionAckAwareness(unittest.TestCase):
    def test_projection_splits_acknowledged_unacknowledged(self):
        ctx = _make_ctx()
        first = _seed_gap_event(ctx, "2026-12-11T06:26:31+00:00")
        second = _seed_gap_event(ctx, "2026-12-11T06:30:00+00:00")
        events, _ = events_emitter.list_events(ctx)
        summary = projection.audit_gap_summary(
            events, [], corrupt=0, acknowledgements=[{
                "gap_ref": first.id, "gap_at": first.timestamp,
                "acknowledged_at": "2026-12-11T07:00:00+00:00",
                "acknowledged_by": "ubuntu", "reason": REASON}])
        self.assertEqual(summary["total_gaps"], 2)
        self.assertEqual(summary["acknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged_gaps"], 1)
        self.assertEqual(summary["unacknowledged"][0]["ref"], second.id)


class TestNonInvasive(unittest.TestCase):
    def test_services_still_do_not_import_audit(self):
        # Phase 9 / 13 的非侵入规则：health.py、observer.py 只读
        # 统一日志，不 import 审计包。
        import ast
        for rel in ("airctl_pkg/services/health.py",
                    "airctl_pkg/services/observer.py"):
            path = Path(__file__).resolve().parent.parent / rel
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        imported.add(node.module)
            self.assertFalse(
                any(name.startswith("airctl_pkg.audit")
                    or name.startswith("..audit")
                    or name == "audit" for name in imported),
                f"{rel} 不应 import 审计包：{sorted(imported)}")


if __name__ == "__main__":
    unittest.main()
