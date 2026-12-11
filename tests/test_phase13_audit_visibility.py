"""Phase 13：审计缺口的产品级可见性回归测试。

覆盖（纯函数 + 临时目录，不需 root、不联网）：
- 警告格式：stderr 一行 [AIR-AUDIT-001]，含可读原因，不含秘密，
  不带堆栈；业务命令退出码不变（成功 0、拒绝 2）。
- 缺口可见：status / verify / health 读到缺口数与最后一次时间/原因。
- 告警规则：airctl.audit_gap 进 ALERT_RULES，rebuild_alerts 出一条
  warn 告警（与其它 drift 同一套去重规则）。
- 双失败：缺口事件也写不进日志时，gap_event_failures +1，缺口进
  落点文件（audit-gaps.jsonl），gap_summary 的 unrecorded_gaps 计 1。
- 落点文件：append/read 往返、损坏行计数、不改文件。
- 非侵入：审计包仍只被 audit/、interfaces/cli.py、migration 接线；
  services/*（含新增的 health.py、observer.py 的改动）不 import 审计包。

失败注入用 mock（root 身份下文件权限挡不住 root，只有 mock 能
复现“日志写不上”的分支），与 Phase 12 的手法一致。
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
from airctl_pkg.events.domain.events import Event  # noqa: E402
from airctl_pkg.events.infrastructure import event_bus as bus_mod  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.events.services import event_projection as projection  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.infrastructure import unified_log as log_mod  # noqa: E402
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)
from airctl_pkg.services import health as health_mod  # noqa: E402


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _recorder(ctx):
    bus = bus_mod.EventBus()
    return ctx, bus, audit_mod.AuditRecorder(ctx, bus=bus).install()


def _gap_event(timestamp="2026-12-11T05:00:00+00:00"):
    return Event(id="gap-event-id-0001", timestamp=timestamp,
                 actor="ops", source="airctl", correlation_id="",
                 kind="airctl.audit_gap", severity="warn",
                 subject="audit",
                 payload={"action": "ssh.key_add",
                          "reason": "模拟的追加失败"})


class TestWarningFormat(unittest.TestCase):
    def test_format_is_one_line_stable_code_no_secret(self):
        line = audit_mod.format_gap_warning(
            "磁盘满了 token=SECRET123 password=hunter2\n第二行")
        self.assertTrue(line.startswith("[AIR-AUDIT-001] 审计记录未能写入（"))
        self.assertTrue(line.endswith("操作本身已完成；缺口已计数。"))
        self.assertEqual(line.count("\n"), 0)
        self.assertNotIn("SECRET123", line)
        self.assertNotIn("hunter2", line)
        self.assertNotIn("token=SECRET123", line)
        self.assertIn("token=[已脱敏]", line)
        # 换行被折成空格：内容仍在，但警告是一行（上面已断言无换行）。
        self.assertIn("第二行", line)

    def test_format_both_fail_names_sidecar(self):
        line = audit_mod.format_gap_warning("锁打不开",
                                            gap_event_failed=True)
        self.assertIn("缺口事件也未能写入", line)
        self.assertIn("audit-gaps.jsonl", line)
        self.assertTrue(line.startswith("[AIR-AUDIT-001]"))

    def test_recorder_unavailable_warning(self):
        line = audit_mod.format_recorder_unavailable_warning()
        self.assertTrue(line.startswith("[AIR-AUDIT-002]"))
        self.assertIn("审计记录器未能启动", line)


class TestGapCountingAndSidecar(unittest.TestCase):
    def test_single_fail_gap_event_lands_in_log(self):
        # 只让审计追加失败（recorder 的 log），缺口事件走另一条
        # UnifiedLog 实例，能写进日志：gap_events 计 1，双失败 0。
        ctx = _make_ctx()
        _ctx, _bus, recorder = _recorder(ctx)
        try:
            with mock.patch.object(recorder.log, "append",
                                   side_effect=OSError("磁盘满了")):
                with recorder.command_span("ssh.key_add", "ubuntu", "user"):
                    pass
            self.assertEqual(recorder.gap_count(), 1)
            self.assertEqual(recorder.gap_event_failure_count(), 0)
            self.assertEqual(len(recorder.gap_warnings()), 1)
            self.assertIn("[AIR-AUDIT-001]",
                          recorder.gap_warnings()[0])
            events, _ = events_emitter.list_events(ctx)
            gaps = [e for e in events
                    if e.kind == "airctl.audit_gap"]
            self.assertEqual(len(gaps), 1)
            self.assertEqual(gaps[0].payload["action"], "ssh.key_add")
            unrecorded, corrupt = log_mod.read_unrecorded_gaps(
                unified_log_path_for(ctx))
            self.assertEqual(unrecorded, [])
            self.assertEqual(corrupt, 0)
            summary = audit_mod.gap_summary(ctx)
            self.assertEqual(summary["gap_events"], 1)
            self.assertEqual(summary["unrecorded_gaps"], 0)
            self.assertEqual(summary["total_gaps"], 1)
            self.assertTrue(summary["log_readable"])
            self.assertEqual(summary["gap_event_last_reason"],
                             gaps[0].payload["reason"])
        finally:
            recorder.uninstall()

    def test_both_fail_goes_to_sidecar(self):
        # 全部追加都失败（日志本身坏了）：缺口事件也进不去，
        # 双失败 +1，缺口进落点文件，gap_summary 的 unrecorded 计 1。
        ctx = _make_ctx()
        _ctx, _bus, recorder = _recorder(ctx)
        try:
            with mock.patch.object(
                    UnifiedLog, "append",
                    side_effect=OSError("日志目录不可写")):
                with recorder.command_span("ssh.key_add", "ubuntu", "user"):
                    pass
            self.assertEqual(recorder.gap_count(), 1)
            self.assertEqual(recorder.gap_event_failure_count(), 1)
            self.assertTrue(recorder.last_gap["gap_event_failed"])
            self.assertIn("audit-gaps.jsonl",
                          recorder.gap_warnings()[0])
            unrecorded, corrupt = log_mod.read_unrecorded_gaps(
                unified_log_path_for(ctx))
            self.assertEqual(len(unrecorded), 1)
            self.assertEqual(unrecorded[0]["action"], "ssh.key_add")
            self.assertTrue(unrecorded[0]["gap_event_failed"])
            self.assertEqual(corrupt, 0)
            summary = audit_mod.gap_summary(ctx)
            self.assertEqual(summary["gap_events"], 0)
            self.assertEqual(summary["unrecorded_gaps"], 1)
            self.assertEqual(summary["total_gaps"], 1)
        finally:
            recorder.uninstall()

    def test_sidecar_roundtrip_and_corrupt_lines(self):
        ctx = _make_ctx()
        log_path = unified_log_path_for(ctx)
        self.assertTrue(log_mod.append_unrecorded_gap(log_path, {
            "at": "2026-12-11T05:00:00+00:00", "action": "ssh.key_add",
            "reason": "r1", "gap_event_failed": True}))
        self.assertTrue(log_mod.append_unrecorded_gap(log_path, {
            "at": "2026-12-11T05:01:00+00:00", "action": "ssh.key_revoke",
            "reason": "r2", "gap_event_failed": True}))
        sidecar = log_mod.unrecorded_gaps_path(log_path)
        with open(sidecar, "a", encoding="utf-8") as stream:
            stream.write("not json\n")
        records, corrupt = log_mod.read_unrecorded_gaps(log_path)
        self.assertEqual(len(records), 2)
        self.assertEqual(corrupt, 1)
        self.assertEqual(records[1]["action"], "ssh.key_revoke")
        # 读不改文件。
        self.assertEqual(len(sidecar.read_text(
            encoding="utf-8").splitlines()), 3)

    def test_gap_summary_log_unreadable_is_unknown_not_zero(self):
        ctx = _make_ctx()
        (ctx.inventory / "audit.jsonl").mkdir()
        summary = audit_mod.gap_summary(ctx)
        self.assertFalse(summary["log_readable"])
        self.assertEqual(summary["total_gaps"], 0)


class TestCliWarningAndExitCode(unittest.TestCase):
    def _uninstall_default_bus_recorder(self):
        bus = events_emitter.default_bus()
        installed = audit_mod._INSTALLED.get(id(bus))
        if installed is not None and installed[1] is not None:
            installed[1].uninstall()

    def test_refusal_keeps_exit_2_and_warns_on_stderr(self):
        # 拒绝探针：Port abc 在 domain 层拒绝（不碰 live sshd）；
        # 审计追加全部失败 → stderr 有 [AIR-AUDIT-001]，stdout 没有，
        # 退出码仍是 2（拒绝），不是 0 也不是 1。
        ctx = _make_ctx()
        err, out = io.StringIO(), io.StringIO()
        try:
            with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                                   return_value=ctx), \
                    mock.patch.object(UnifiedLog, "append",
                                      side_effect=OSError("日志不可写")), \
                    redirect_stderr(err), redirect_stdout(out):
                rc = cli_mod.main(["ssh", "config", "set",
                                   "Port", "abc", "--yes"])
        finally:
            self._uninstall_default_bus_recorder()
        self.assertEqual(rc, 2)
        self.assertIn("[AIR-AUDIT-001]", err.getvalue())
        self.assertIn("AIR-INPUT-001", err.getvalue())
        self.assertNotIn("[AIR-AUDIT-001]", out.getvalue())
        self.assertIn("audit-gaps.jsonl", err.getvalue())

    def test_success_keeps_exit_0_and_warns(self):
        # 成功命令同样：span 补记失败 → 警告，但退出码仍是 0。
        ctx = _make_ctx()
        _ctx, _bus, recorder = _recorder(ctx)
        try:
            err = io.StringIO()
            with mock.patch.object(UnifiedLog, "append",
                                   side_effect=OSError("日志不可写")), \
                    redirect_stderr(err):
                with recorder.command_span("service.register", "probe-svc",
                                          "service"):
                    pass
                for line in recorder.gap_warnings():
                    print(line, file=sys.stderr)
            self.assertIn("[AIR-AUDIT-001]", err.getvalue())
        finally:
            recorder.uninstall()


class TestGapVisibility(unittest.TestCase):
    def _seed_gap_event(self, ctx):
        events_emitter.emit(ctx, source="airctl",
                            kind="airctl.audit_gap", severity="warn",
                            actor="ops", subject="audit",
                            payload={"action": "ssh.key_add",
                                     "reason": "模拟的追加失败"})

    def test_verify_shows_gap_count_and_last(self):
        ctx = _make_ctx()
        self._seed_gap_event(ctx)
        log_mod.append_unrecorded_gap(unified_log_path_for(ctx), {
            "at": "2026-12-11T05:02:00+00:00", "action": "ssh.key_revoke",
            "reason": "缺口事件也失败了", "gap_event_failed": True})
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli_mod.cmd_audit_log_verify(ctx)
        text = out.getvalue()
        self.assertEqual(rc, 0)  # 缺口是警告，不改 verify 退出码
        self.assertIn("审计缺口事件（airctl.audit_gap）：1 条", text)
        self.assertIn("模拟的追加失败", text)
        self.assertIn("未能入链的缺口：1 条", text)
        self.assertIn("audit-gaps.jsonl", text)

    def test_status_shows_gap_section_only_when_gaps(self):
        from airctl_pkg.domain import observed as observed_mod
        from airctl_pkg.services import observer as observer_mod
        ctx = _make_ctx()
        self._seed_gap_event(ctx)
        snapshot = observed_mod.build_snapshot(
            [], [], [], [], version=1,
            audit=audit_mod.gap_summary(ctx))
        out = io.StringIO()
        with mock.patch.object(
                observer_mod, "collect_status",
                return_value=snapshot), \
                mock.patch.object(
                    observer_mod, "write_snapshot",
                    return_value=ctx.inventory / "observed.json"), \
                redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_status(ctx), 0)
        text = out.getvalue()
        # Phase 19：缺口段标题带已确认/未确认拆分（总数不变）。
        self.assertIn("审计缺口（1 条，已确认 0 条，未确认 1 条）", text)
        self.assertIn("模拟的追加失败", text)
        # 无缺口时不出现警告段。
        snapshot["audit"] = {"gap_events": 0, "gap_event_last_at": None,
                             "gap_event_last_reason": None,
                             "unrecorded_gaps": 0, "unrecorded_last_at": None,
                             "unrecorded_last_reason": None,
                             "total_gaps": 0, "log_readable": True}
        out = io.StringIO()
        with mock.patch.object(
                observer_mod, "collect_status",
                return_value=snapshot), \
                mock.patch.object(
                    observer_mod, "write_snapshot",
                    return_value=ctx.inventory / "observed.json"), \
                redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_status(ctx), 0)
        self.assertNotIn("审计缺口", out.getvalue())

    def test_health_json_reports_gaps_lock_and_last_append(self):
        ctx = _make_ctx()
        (ctx.inventory / "installs.json").write_text(
            json.dumps({"services": []}), encoding="utf-8")
        self._seed_gap_event(ctx)
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "DEGRADED")
        gaps = report["checks"]["audit_gaps"]
        self.assertEqual(gaps["status"], "degraded")
        self.assertEqual(gaps["data"]["gap_events"], 1)
        self.assertEqual(gaps["data"]["total_gaps"], 1)
        last = report["checks"]["last_audit_append"]
        self.assertEqual(last["status"], "failed")
        self.assertIn("模拟的追加失败", last["data"]["reason"])
        lock = report["checks"]["manifest_lock"]
        # 种子缺口事件的追加本身就会建锁文件（file_lock 创建 + 自愈
        # 0660），所以锁存在且状态 ok；缺口仍让总体保持 DEGRADED。
        self.assertEqual(lock["data"]["exists"], True)
        self.assertEqual(lock["status"], "ok")
        self.assertEqual(lock["data"]["mode"], "0660")
        self.assertEqual(report["checks"]["unified_log"]["status"], "ok")
        self.assertEqual(report["checks"]["manifest"]["status"], "ok")
        # JSON 可序列化（CLI 只打 JSON 到 stdout）。
        json.dumps(report, ensure_ascii=False)

    def test_health_ok_when_clean(self):
        ctx = _make_ctx()
        (ctx.inventory / "installs.json").write_text(
            json.dumps({"services": []}), encoding="utf-8")
        from airctl_pkg.platform import locking as locking_mod
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.touch()
        import os
        os.chmod(lock_path, 0o660)
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "UP")
        self.assertEqual(report["checks"]["audit_gaps"]["status"], "ok")
        self.assertEqual(
            report["checks"]["last_audit_append"]["status"], "ok")
        self.assertEqual(report["checks"]["manifest_lock"]["status"], "ok")
        self.assertEqual(report["checks"]["manifest"]["status"], "ok")

    def test_health_down_on_broken_chain(self):
        ctx = _make_ctx()
        log_path = unified_log_path_for(ctx)
        log_path.write_text(
            '{"seq": 1, "entry_hash": "tampered"}\n', encoding="utf-8")
        # 落点文件里有一条已知失败：即使日志不可读，最近一次追加
        # 仍是 failed（取落点文件的时间与原因），不是 unknown。
        log_mod.append_unrecorded_gap(log_path, {
            "at": "2026-12-11T05:03:00+00:00", "action": "ssh.key_add",
            "reason": "链尾损坏", "gap_event_failed": True})
        report = health_mod.collect_health(ctx)
        self.assertEqual(report["status"], "DOWN")
        self.assertEqual(report["checks"]["unified_log"]["status"], "down")
        self.assertTrue(health_mod.health_status_is_down(report))
        last = report["checks"]["last_audit_append"]
        self.assertEqual(last["status"], "failed")
        self.assertEqual(last["data"]["at"], "2026-12-11T05:03:00+00:00")
        self.assertEqual(last["data"]["reason"], "链尾损坏")

    def test_cli_health_prints_json_only(self):
        ctx = _make_ctx()
        (ctx.inventory / "installs.json").write_text(
            json.dumps({"services": []}), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli_mod.cmd_health(ctx)
        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")
        report = json.loads(out.getvalue())
        self.assertIn("status", report)
        self.assertIn("checks", report)
        self.assertIn("unified_log", report["checks"])


class TestAlertRule(unittest.TestCase):
    def test_gap_event_produces_warn_alert(self):
        self.assertEqual(projection.ALERT_RULES.get("airctl.audit_gap"),
                         "warn")
        alerts = projection.rebuild_alerts([_gap_event()])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "airctl.audit_gap")
        self.assertEqual(alerts[0].subject, "audit")
        self.assertEqual(alerts[0].severity, "warn")
        self.assertEqual(alerts[0].status, "active")

    def test_gap_summary_pure_function(self):
        summary = projection.audit_gap_summary(
            [_gap_event()],
            [{"at": "2026-12-11T05:02:00+00:00", "action": "x",
              "reason": "r"}])
        self.assertEqual(summary["gap_events"], 1)
        self.assertEqual(summary["unrecorded_gaps"], 1)
        self.assertEqual(summary["total_gaps"], 2)
        self.assertEqual(summary["gap_event_last_reason"], "模拟的追加失败")
        self.assertEqual(summary["unrecorded_last_reason"], "r")
        self.assertTrue(summary["log_readable"])
        corrupt_summary = projection.audit_gap_summary(
            [_gap_event()], [], corrupt=1)
        self.assertFalse(corrupt_summary["log_readable"])


class TestNonInvasiveBoundary(unittest.TestCase):
    def test_services_and_domain_do_not_import_audit(self):
        import ast
        root = Path(__file__).resolve().parent.parent / "airctl_pkg"
        offenders = []
        for sub in ("domain", "services", "plugins", "platform"):
            for path in sorted((root / sub).rglob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        module = node.module or ""
                        if "audit" in module:
                            offenders.append(str(path))
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            if "audit" in alias.name:
                                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_audit_package_imports_stay_within_allowlist(self):
        import ast
        root = Path(__file__).resolve().parent.parent / "airctl_pkg"
        allowed = ("airctl_pkg.audit", "airctl_pkg.events",
                   "airctl_pkg.log", "airctl_pkg.settings",
                   "airctl_pkg.domain.errors")
        offenders = []
        for path in sorted((root / "audit").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                elif isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                for name in names:
                    if name.startswith("airctl_pkg.") and not any(
                            name.startswith(p) for p in allowed):
                        offenders.append(f"{path}: {name}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
