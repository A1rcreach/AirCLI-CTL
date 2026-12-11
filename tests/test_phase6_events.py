"""Phase 6：事件驱动基础框架的单元测试（纯函数 + 临时目录，不需 root、不联网）。

覆盖：事件模型与秘密拒绝、总线 pub-sub、append-only 日志与轮换、
告警去重与 restart_loop 计数规则、drift→event 映射、变化才发事件
的同步、CLI 只读命令。事件包与业务模块的解耦用源码扫描断言：
airctl_pkg/events/** 不得 import services（除自身）、platform、
interfaces 的任何模块。

Fixture 密钥指纹均为测试用假指纹，不含真实密钥材料。
"""
import argparse
import ast
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402
from airctl_pkg.domain.observed import DriftItem  # noqa: E402
from airctl_pkg.events.domain import events as event_domain  # noqa: E402
from airctl_pkg.events.domain.events import Event, new_event  # noqa: E402
from airctl_pkg.events.infrastructure import event_bus as bus_mod  # noqa: E402
from airctl_pkg.events.services import emitter as emitter_mod  # noqa: E402
from airctl_pkg.events.services import event_projection as proj  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)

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


def _event(kind, subject="", severity="info", minutes_ago=0, payload=None,
           event_id=None):
    event = new_event(source=kind.split(".", 1)[0], kind=kind,
                      severity=severity, actor="ops", subject=subject,
                      payload=payload or {},
                      timestamp=_ts(minutes_ago))
    if event_id is not None:
        object.__setattr__(event, "id", event_id)
    return event


class TestEventModel(unittest.TestCase):
    def test_round_trip_and_schema_version(self):
        event = _event("ssh.key_added", subject=FAKE_FP, severity="info",
                       payload={"user": "ubuntu", "key_name": "test"})
        data = event.to_dict()
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(Event.from_dict(data), event)
        self.assertEqual(Event.from_json(event.to_json()), event)

    def test_bad_kind_and_severity_rejected(self):
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="bad kind!", severity="info")
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="ssh.key_added", severity="error")
        with self.assertRaises(ValidationError):
            # kind 必须以 source 开头。
            new_event(source="ssh", kind="systemd.unit_changed")

    def test_secret_payload_rejected(self):
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="ssh.key_added",
                      payload={"token": "abc123"})
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="ssh.key_added",
                      payload={"note": "-----BEGIN PRIVATE KEY-----"})
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="ssh.key_added",
                      payload={"note": "see token=abc123 here"})
        with self.assertRaises(ValidationError):
            new_event(source="ssh", kind="ssh.key_added",
                      payload={"password": "hunter2"})

    def test_unknown_schema_version_rejected_not_coerced(self):
        event = _event("ssh.key_added")
        data = event.to_dict()
        data["schema_version"] = 99
        with self.assertRaises(ValidationError):
            Event.from_dict(data)

    def test_new_event_generates_id_and_timestamp(self):
        event = new_event(source="systemd", kind="systemd.unit_changed")
        self.assertTrue(event.id)
        self.assertTrue(event.timestamp.endswith("+00:00"))
        self.assertTrue(event.correlation_id)


class TestEventBus(unittest.TestCase):
    def test_subscribe_publish_unsubscribe(self):
        bus = bus_mod.EventBus()
        seen = []
        token_all = bus.subscribe(lambda e: seen.append(("all", e.kind)))
        token_one = bus.subscribe(lambda e: seen.append(("one", e.kind)),
                                  kind="ssh.key_added")
        bus.publish(_event("ssh.key_added"))
        bus.publish(_event("systemd.unit_changed"))
        self.assertEqual(seen, [("all", "ssh.key_added"),
                                ("one", "ssh.key_added"),
                                ("all", "systemd.unit_changed")])
        self.assertTrue(bus.unsubscribe(token_one))
        self.assertFalse(bus.unsubscribe(token_one))
        self.assertEqual(bus.subscriber_count(), 1)
        seen.clear()
        bus.publish(_event("ssh.key_added"))
        self.assertEqual(seen, [("all", "ssh.key_added")])
        self.assertTrue(bus.unsubscribe(token_all))
        self.assertEqual(bus.subscriber_count(), 0)

    def test_failing_subscriber_does_not_break_others(self):
        bus = bus_mod.EventBus()

        def _boom(_event):
            raise RuntimeError("boom")

        seen = []
        bus.subscribe(_boom)
        bus.subscribe(lambda e: seen.append(e.kind))
        delivered, failed = bus.publish(_event("ssh.key_added"))
        self.assertEqual((delivered, failed), (1, 1))
        self.assertEqual(seen, ["ssh.key_added"])


class TestEventLog(unittest.TestCase):
    """事件在统一日志里的读写（Phase 11 R-05：事件是统一日志上的投影）。

    直接写 UnifiedLog 的是 emitter；这里用 entry_from_event /
    event_from_entry 走同一条转换，断言投影与旧 EventLog 相同的
    行为：只追加、查询过滤、轮换、损坏行计数、id 前缀查找。
    """

    def _log(self, max_bytes=None):
        ctx = _make_ctx()
        path = unified_log_path_for(ctx)
        return ctx, UnifiedLog(path, max_bytes=max_bytes)

    @staticmethod
    def _events(log):
        entries, corrupt = log.query(entry_kind="event")
        return [emitter_mod.event_from_entry(e) for e in entries], corrupt

    def test_append_read_round_trip_and_no_rewrite(self):
        ctx, log = self._log()
        first = _event("ssh.key_added", subject=FAKE_FP)
        log.append(emitter_mod.entry_from_event(first))
        before = log.path.read_bytes()
        second = _event("ssh.key_revoked", subject=FAKE_FP)
        log.append(emitter_mod.entry_from_event(second))
        after = log.path.read_bytes()
        # 只追加：之前的内容是新文件内容的前缀，一字节未改。
        self.assertTrue(after.startswith(before))
        events, corrupt = self._events(log)
        self.assertEqual(corrupt, 0)
        self.assertEqual([e.id for e in events], [first.id, second.id])
        self.assertEqual(log.count(), 2)

    def test_query_filters(self):
        _ctx, log = self._log()
        log.append(emitter_mod.entry_from_event(
            _event("ssh.key_added", subject=FAKE_FP, minutes_ago=90)))
        log.append(emitter_mod.entry_from_event(
            _event("ssh.key_added", subject="other", minutes_ago=10,
                   severity="warn")))
        log.append(emitter_mod.entry_from_event(
            _event("systemd.unit_changed", subject="x.service",
                   minutes_ago=5)))

        def _query(**kw):
            entries, _ = log.query(entry_kind="event", **kw)
            return [emitter_mod.event_from_entry(e) for e in entries]

        events = _query(kind="ssh.key_added")
        self.assertEqual(len(events), 2)
        events = _query(severity="warn")
        self.assertEqual(len(events), 1)
        events = _query(subject=FAKE_FP)
        self.assertEqual(len(events), 1)
        since = (datetime.now(timezone.utc)
                 - timedelta(minutes=30)).isoformat(timespec="seconds")
        events = _query(since=since)
        self.assertEqual(len(events), 2)
        events = _query(limit=1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "systemd.unit_changed")

    def test_rotation_by_size_keeps_old_events_readable(self):
        _ctx, log = self._log(max_bytes=300)
        ids = []
        for index in range(6):
            event = _event("ssh.key_added", subject=f"fp-{index}")
            log.append(emitter_mod.entry_from_event(event))
            ids.append(event.id)
        rotated = sorted(log.path.parent.glob("audit-*.jsonl"))
        self.assertTrue(rotated, "超过阈值应产生轮换文件")
        events, corrupt = self._events(log)
        self.assertEqual(corrupt, 0)
        self.assertEqual([e.id for e in events], ids)

    def test_corrupt_line_skipped_never_rewritten(self):
        _ctx, log = self._log()
        log.append(emitter_mod.entry_from_event(_event("ssh.key_added")))
        log.append(emitter_mod.entry_from_event(_event("ssh.key_revoked")))
        with open(log.path, "a", encoding="utf-8") as stream:
            stream.write("this is not json\n")
            stream.write('{"schema_version": 99, "id": "x"}\n')
        events, corrupt = self._events(log)
        self.assertEqual(len(events), 2)
        self.assertEqual(corrupt, 2)
        # 损坏行仍在文件里（没被“修复”掉），verify 因此不通过。
        self.assertFalse(log.verify()["ok"])
        # 链尾损坏时追加被拒绝（hash 链的规则，旧 EventLog 没有链、
        # 追加不查尾；见 TestUnifiedLogChain.test_append_refuses_on_corrupt_tail）。
        with self.assertRaises(ValidationError):
            log.append(emitter_mod.entry_from_event(
                _event("ssh.key_added")))

    def test_find_by_id_prefix(self):
        _ctx, log = self._log()
        event = _event("ssh.key_added")
        log.append(emitter_mod.entry_from_event(event))
        found = log.find_by_id(event.id)
        self.assertEqual(emitter_mod.event_from_entry(found).id, event.id)
        self.assertEqual(
            emitter_mod.event_from_entry(log.find_by_id(event.id[:12])).id,
            event.id)
        self.assertIsNone(log.find_by_id("short"))
        self.assertIsNone(log.find_by_id("0" * 32))


class TestDriftMapping(unittest.TestCase):
    def test_all_known_drift_kinds_map(self):
        expected = {
            "unregistered_key": "ssh.unregistered_key",
            "missing_key": "ssh.missing_key",
            "sshd_config_changed": "ssh.sshd_config_changed",
            "unregistered_unit": "systemd.unregistered_unit",
            "unit_changed": "systemd.unit_changed",
            "unit_inactive": "systemd.unit_inactive",
            "restart_loop": "systemd.restart_loop",
            "unregistered_dir": "service.unregistered_dir",
            "missing_dir": "service.missing_dir",
            "port_mismatch": "service.port_mismatch",
            "unknown_listener": "service.unknown_listener",
            "undeclared_port": "service.undeclared_port",
            "unregistered_container": "service.unregistered_container",
        }
        for drift_kind, event_kind in expected.items():
            self.assertEqual(proj.event_kind_for_drift(drift_kind),
                             event_kind)
        self.assertEqual(proj.event_kind_for_drift("something_new"),
                         "service.something_new")

    def test_subject_extraction(self):
        item = DriftItem("unregistered_key", "warn", "ubuntu",
                         f"用户 ubuntu 的 authorized_keys 里有一把清单没有的密钥 "
                         f"（指纹 {FAKE_FP}）。")
        _s, _k, _sev, subject, _p = proj.drift_to_event_fields(item)
        self.assertEqual(subject, FAKE_FP)
        unit_item = DriftItem("unit_changed", "warn", "cursor",
                              "unit airctl-cursor.service 的文件在磁盘上改过、"
                              "尚未 daemon-reload（NeedDaemonReload=yes）。")
        _s, _k, _sev, subject, _p = proj.drift_to_event_fields(unit_item)
        self.assertEqual(subject, "airctl-cursor.service")

    def test_drift_fingerprint_stable_and_severity_map(self):
        item = DriftItem("restart_loop", "error", "cursor",
                         "unit airctl-cursor.service 已重启 5 次。")
        first = proj.drift_fingerprint("restart_loop",
                                       "airctl-cursor.service", item.detail)
        second = proj.drift_fingerprint("restart_loop",
                                        "airctl-cursor.service", item.detail)
        self.assertEqual(first, second)
        self.assertEqual(event_domain.drift_severity_to_event("error"),
                         "critical")
        self.assertEqual(event_domain.drift_severity_to_event("warn"),
                         "warn")
        self.assertEqual(event_domain.drift_severity_to_event("info"),
                         "info")

    def test_open_drift_fingerprints_add_and_resolve(self):
        item = DriftItem("unregistered_key", "warn", "ubuntu",
                         f"指纹 {FAKE_FP} 未登记。")
        _s, kind, _sev, subject, payload = proj.drift_to_event_fields(item)
        fingerprint = payload["drift_fingerprint"]
        open_event = _event(kind, subject=subject, payload=payload)
        self.assertEqual(proj.open_drift_fingerprints([open_event]),
                         {fingerprint: (kind, subject)})
        resolved = _event(kind + ".resolved", subject=subject,
                          payload={"drift_fingerprint": fingerprint})
        self.assertEqual(
            proj.open_drift_fingerprints([open_event, resolved]), {})


class TestAlertProjection(unittest.TestCase):
    def test_dedup_same_kind_subject_counts_up(self):
        events = [_event("ssh.unregistered_key", subject=FAKE_FP,
                         minutes_ago=60, payload={"detail": "d1"}),
                  _event("ssh.unregistered_key", subject=FAKE_FP,
                         minutes_ago=30, payload={"detail": "d2"}),
                  _event("ssh.unregistered_key", subject=FAKE_FP,
                         minutes_ago=5, payload={"detail": "d3"})]
        alerts = proj.rebuild_alerts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].count, 3)
        self.assertEqual(alerts[0].status, "active")
        self.assertEqual(alerts[0].severity, "warn")

    def test_non_alert_kinds_do_not_alert(self):
        events = [_event("ssh.key_added", subject=FAKE_FP),
                  _event("service.unregistered_dir", subject="")]
        self.assertEqual(proj.rebuild_alerts(events), [])

    def test_resolved_event_closes_alert_and_reopen_creates_new(self):
        first = _event("systemd.unit_changed", subject="x.service",
                       minutes_ago=60, payload={"detail": "changed"})
        resolved = _event("systemd.unit_changed.resolved",
                          subject="x.service", minutes_ago=30,
                          payload={"drift_fingerprint": "abc"})
        second = _event("systemd.unit_changed", subject="x.service",
                        minutes_ago=5, payload={"detail": "changed again"})
        alerts = proj.rebuild_alerts([first, resolved, second])
        self.assertEqual(len(alerts), 2)
        self.assertEqual([a.status for a in alerts],
                         ["resolved", "active"])
        self.assertEqual(alerts[0].count, 1)
        self.assertEqual(alerts[1].count, 1)

    def test_dedup_window_elapsed_opens_new_incident(self):
        old = _event("ssh.unregistered_key", subject=FAKE_FP,
                     minutes_ago=60 * 25, payload={"detail": "d1"})
        new = _event("ssh.unregistered_key", subject=FAKE_FP,
                     minutes_ago=5, payload={"detail": "d1"})
        alerts = proj.rebuild_alerts([old, new])
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].status, "resolved")
        self.assertEqual(alerts[1].status, "active")

    def test_restart_loop_count_rule(self):
        events = [_event("systemd.unit_restarted", subject="x.service",
                         minutes_ago=9 - i) for i in range(5)]
        alerts = proj.rebuild_alerts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "systemd.restart_loop")
        self.assertEqual(alerts[0].severity, "critical")
        self.assertEqual(alerts[0].count, 5)
        few = [_event("systemd.unit_restarted", subject="x.service",
                      minutes_ago=9 - i) for i in range(4)]
        self.assertEqual(proj.rebuild_alerts(few), [])
        # 不同 subject 各算各的；窗口外的重启不计入。
        spread = [_event("systemd.unit_restarted", subject="y.service",
                         minutes_ago=30 - i * 10) for i in range(5)]
        self.assertEqual(proj.rebuild_alerts(spread), [])

    def test_restart_loop_drift_event_alerts_directly(self):
        events = [_event("systemd.restart_loop", subject="x.service",
                         severity="critical", minutes_ago=5,
                         payload={"detail": "已重启 5 次"})]
        alerts = proj.rebuild_alerts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "critical")


class TestEmitterSync(unittest.TestCase):
    def _drift(self):
        return [
            DriftItem("unregistered_key", "warn", "ubuntu",
                      f"用户 ubuntu 的 authorized_keys 里有一把清单没有的密钥 "
                      f"（指纹 {FAKE_FP}）。"),
            DriftItem("unit_changed", "warn", "cursor",
                      "unit airctl-cursor.service 的文件在磁盘上改过、"
                      "尚未 daemon-reload（NeedDaemonReload=yes）。"),
        ]

    def test_sync_emits_only_changes(self):
        ctx = _make_ctx()
        drift = self._drift()
        first = emitter_mod.sync_drift_events(ctx, drift)
        self.assertEqual(first, {"emitted": 2, "resolved": 0})
        second = emitter_mod.sync_drift_events(ctx, drift)
        self.assertEqual(second, {"emitted": 0, "resolved": 0})
        events, _ = emitter_mod.list_events(ctx)
        self.assertEqual(len(events), 2)
        self.assertEqual({e.kind for e in events},
                         {"ssh.unregistered_key", "systemd.unit_changed"})

    def test_sync_emits_resolved_when_drift_gone(self):
        ctx = _make_ctx()
        drift = self._drift()
        emitter_mod.sync_drift_events(ctx, drift)
        result = emitter_mod.sync_drift_events(ctx, drift[:1])
        self.assertEqual(result, {"emitted": 0, "resolved": 1})
        events, _ = emitter_mod.list_events(ctx)
        self.assertEqual(len(events), 3)
        self.assertEqual(events[-1].kind, "systemd.unit_changed.resolved")
        open_items = proj.open_drift_fingerprints(events)
        self.assertEqual(len(open_items), 1)
        kind, subject = next(iter(open_items.values()))
        self.assertEqual(kind, "ssh.unregistered_key")
        self.assertEqual(subject, FAKE_FP)
        summary = proj.events_summary(events)
        self.assertEqual(summary["log_events"], 3)
        self.assertEqual(summary["open_alerts"], 1)

    def test_emit_never_raises_on_bad_context(self):
        self.assertIsNone(emitter_mod.emit(None, source="ssh",
                                           kind="ssh.key_added"))


class TestCliEvents(unittest.TestCase):
    def test_events_list_show_and_alerts_list(self):
        ctx = _make_ctx()
        first = emitter_mod.emit(ctx, source="ssh", kind="ssh.key_added",
                                 subject=FAKE_FP,
                                 payload={"user": "ubuntu"})
        emitter_mod.emit(ctx, source="ssh", kind="ssh.unregistered_key",
                         severity="warn", subject=FAKE_FP,
                         payload={"detail": "未登记的密钥"})
        out = io.StringIO()
        args = argparse.Namespace(kind=None, severity=None, since=None,
                                  subject=None, limit=50)
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_events_list(ctx, args), 0)
        self.assertIn("ssh.key_added", out.getvalue())
        self.assertIn("ssh.unregistered_key", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                cli_mod.cmd_events_show(
                    ctx, argparse.Namespace(event_id=first.id[:12])), 0)
        self.assertIn(first.id, out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                cli_mod.cmd_alerts_list(
                    ctx, argparse.Namespace(status="active")), 0)
        text = out.getvalue()
        self.assertIn("ssh.unregistered_key", text)
        self.assertIn("×1", text)
        self.assertIn("active", text)

    def test_events_list_empty_and_bad_since(self):
        ctx = _make_ctx()
        out = io.StringIO()
        args = argparse.Namespace(kind=None, severity=None, since=None,
                                  subject=None, limit=50)
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_events_list(ctx, args), 0)
        self.assertIn("暂无事件", out.getvalue())
        out = io.StringIO()
        args = argparse.Namespace(kind=None, severity=None, since="not-a-time",
                                  subject=None, limit=50)
        with redirect_stdout(out):
            self.assertEqual(cli_mod.cmd_events_list(ctx, args), 1)

    def test_parse_since(self):
        parsed = cli_mod._parse_since("6h")
        self.assertIsNotNone(parsed)
        delta = datetime.now(timezone.utc) - parsed
        self.assertTrue(timedelta(hours=5, minutes=59) < delta
                        < timedelta(hours=6, minutes=1))
        self.assertIsNone(cli_mod._parse_since("bogus"))


class TestEventsPackageDecoupling(unittest.TestCase):
    def test_events_package_imports_no_business_module(self):
        """事件包不得 import 业务模块：解耦是硬规则，用源码扫描守住。

        允许：settings、domain（共享模型层）、stdlib、事件包自身。
        禁止：services（除 events 自身）、platform、interfaces、
        以及 ssh_keys / service_manager / observer 等业务模块名。
        """
        base = Path(__file__).resolve().parent.parent / "airctl_pkg" / "events"
        forbidden = ("services.ssh_keys", "services.service_manager",
                     "services.observer", "services.ssh_discovery",
                     "services.systemd_discovery", "services.sshd_config",
                     "services.ssh_migration", "services.storage",
                     "services.installer", "services.lifecycle",
                     "platform.", "interfaces.", "privileged_ops",
                     "import ssh_keys", "import service_manager")
        for path in sorted(base.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text)
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.add(node.module or "")
            for name in imported:
                self.assertFalse(
                    name.startswith("airctl_pkg.services.")
                    and "events" not in name,
                    f"{path}: 事件包 import 了业务模块 {name}")
                self.assertFalse(
                    name.startswith("airctl_pkg.platform")
                    or name.startswith("airctl_pkg.interfaces"),
                    f"{path}: 事件包 import 了 {name}")
            for needle in forbidden:
                self.assertNotIn(needle, text, f"{path}: 含禁用引用 {needle}")


if __name__ == "__main__":
    unittest.main()
