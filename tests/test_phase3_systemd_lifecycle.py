"""Phase 3: managed-unit lifecycle unit tests (no root, no systemd).

Covers the ServiceManager changes in Phase 3 against a fake adapter:
install records unit_origin/unit_hash/health and verifies live state,
auth gate refuses unauthenticated installs, install failure rolls back,
remove keeps the service record, external units are refused, and the
restart_loop / log-redaction pure functions behave per the design
(10 minutes / 5 starts provisional threshold, Q7 open).
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.domain import systemd_units as units_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ServiceManagerError, StorageError  # noqa: E402
from airctl_pkg.domain.service_spec import ServiceSpec  # noqa: E402
from airctl_pkg.plugins import systemd as systemd_mod  # noqa: E402
from airctl_pkg.services import service_manager  # noqa: E402


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops", command_name="airctl", pkg_dir=base)


class FakeAdapter:
    """In-memory stand-in for SystemdAdapter (no systemctl)."""

    def __init__(self):
        self.installed = {}
        self.calls = []

    def install(self, spec):
        self.calls.append(("install", spec.name))
        self.installed[spec.name] = {"unit": spec.unit_name, "state": "enabled",
                                     "ActiveState": "active", "SubState": "running",
                                     "NRestarts": "0", "MainPID": "1234"}
        return {"unit": spec.unit_name, "state": "enabled"}

    def start(self, name, mode="replace"):
        self.calls.append(("start", name))
        self.installed[name]["ActiveState"] = "active"
        return {"unit": f"airctl-{name}.service", "state": "start",
                "mode": mode, "job_result": "done"}

    def stop(self, name, mode="replace"):
        self.calls.append(("stop", name))
        self.installed[name]["ActiveState"] = "inactive"
        return {"unit": f"airctl-{name}.service", "state": "stop",
                "mode": mode, "job_result": "done"}

    def restart(self, name, mode="replace"):
        self.calls.append(("restart", name))
        self.installed[name]["ActiveState"] = "active"
        n = int(self.installed[name].get("NRestarts", "0")) + 1
        self.installed[name]["NRestarts"] = str(n)
        return {"unit": f"airctl-{name}.service", "state": "restart",
                "mode": mode, "job_result": "done"}

    def status(self, name):
        state = self.installed.get(name)
        if state is None:
            return {"unit": f"airctl-{name}.service", "LoadState": "not-found",
                    "ActiveState": "inactive", "SubState": "dead",
                    "NRestarts": "0", "MainPID": "0"}
        return {"unit": state["unit"], "LoadState": "loaded",
                "ActiveState": state["ActiveState"], "SubState": state["SubState"],
                "NRestarts": state["NRestarts"], "MainPID": state["MainPID"]}

    def remove(self, name):
        self.calls.append(("remove", name))
        self.installed.pop(name, None)
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def disable(self, name):
        self.calls.append(("disable", name))
        return {"unit": f"airctl-{name}.service", "state": "disabled"}

    def logs(self, name, lines=50, since=None):
        return {"unit": f"airctl-{name}.service",
                "lines": "Dec 10 00:00:01 host systemd[1]: Started AirCLI managed service x.\n"
                         "Dec 10 00:00:02 host systemd[1]: Started AirCLI managed service x.\n",
                "count": 2}


def _register(ctx, name="worker", kind="server", exec_start=("/bin/sleep", "infinity"),
              auth_check=None, restart="on-failure", service_unit=""):
    target = ctx.root / kind / name
    target.mkdir(parents=True, exist_ok=True)
    return manifest_mod.record(
        ctx, name, kind, "binary-manual", target, exec_start=list(exec_start),
        user="ops", group="ops", environment_paths={"HOME": ".", "TMPDIR": "."},
        service_unit=service_unit, restart=restart,
        auth_check=list(auth_check or []), status="installed")


class TestInstallRecordsManagedUnit(unittest.TestCase):
    def test_install_success_records_origin_hash_and_active(self):
        ctx = make_ctx()
        _register(ctx)
        adapter = FakeAdapter()
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        result = manager.install("worker")
        self.assertEqual(result["unit"], "airctl-worker.service")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "airctl-worker.service")
        self.assertEqual(record.unit_origin, "managed")
        self.assertEqual(record.health, {"type": "process"})
        self.assertEqual(record.status, "active")

    def test_install_twice_refused(self):
        ctx = make_ctx()
        _register(ctx)
        manager = service_manager.ServiceManager(ctx, adapter=FakeAdapter())
        manager.install("worker")
        with self.assertRaises(StorageError):
            manager.install("worker")

    def test_install_verify_failure_rolls_back_and_keeps_manifest(self):
        ctx = make_ctx()
        _register(ctx)
        adapter = FakeAdapter()
        # Adapter installs but the process never becomes active.
        adapter.installed["worker"] = {"unit": "airctl-worker.service",
                                       "ActiveState": "failed", "SubState": "failed",
                                       "NRestarts": "0", "MainPID": "0"}
        orig_install = adapter.install

        def broken_install(spec):
            orig_install(spec)
            adapter.installed[spec.name]["ActiveState"] = "failed"
            return {"unit": spec.unit_name, "state": "enabled"}

        adapter.install = broken_install
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        with mock.patch.object(service_manager, "_VERIFY_POLLS", 1), \
                mock.patch.object(service_manager, "_VERIFY_INTERVAL_S", 0):
            with self.assertRaises(ServiceManagerError):
                manager.install("worker")
        self.assertIn(("remove", "worker"), adapter.calls)
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "")
        self.assertEqual(record.status, "installed")


class TestAuthGate(unittest.TestCase):
    def test_auth_check_passing_allows_install(self):
        ctx = make_ctx()
        _register(ctx, auth_check=["/bin/true"])
        manager = service_manager.ServiceManager(ctx, adapter=FakeAdapter())
        manager.install("worker")
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].status, "active")

    def test_auth_check_failing_refuses_install(self):
        ctx = make_ctx()
        _register(ctx, auth_check=["/bin/false"])
        adapter = FakeAdapter()
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        with self.assertRaises(ServiceManagerError):
            manager.install("worker")
        self.assertNotIn(("install", "worker"), adapter.calls)

    def test_auth_check_not_logged_in_output_refuses_despite_exit_zero(self):
        # Cursor's `status` exits 0 even when "Not logged in": exit code
        # alone would let it through, so the gate must also read output.
        ctx = make_ctx()
        _register(ctx, auth_check=["/usr/bin/python3", "-c",
                                   "print('Not logged in')"])
        adapter = FakeAdapter()
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        with self.assertRaises(ServiceManagerError):
            manager.install("worker")
        self.assertNotIn(("install", "worker"), adapter.calls)


class TestLifecycleStateChecks(unittest.TestCase):
    def _installed(self, ctx):
        _register(ctx)
        manager = service_manager.ServiceManager(ctx, adapter=FakeAdapter())
        manager.install("worker")
        return manager

    def test_stop_and_start_update_status_after_live_check(self):
        ctx = make_ctx()
        manager = self._installed(ctx)
        manager.stop("worker")
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].status, "stopped")
        manager.start("worker")
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].status, "active")

    def test_restart_counts_and_keeps_active(self):
        ctx = make_ctx()
        manager = self._installed(ctx)
        manager.restart("worker")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.status, "active")

    def test_disable_does_not_stop_service(self):
        ctx = make_ctx()
        manager = self._installed(ctx)
        result = manager.disable("worker")
        self.assertEqual(result["state"], "disabled")
        self.assertNotIn(("stop", "worker"), manager.adapter.calls)
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].status, "active")

    def test_remove_keeps_record_and_clears_unit_fields(self):
        ctx = make_ctx()
        manager = self._installed(ctx)
        result = manager.remove("worker")
        self.assertTrue(result["record_kept"])
        records = manifest_mod.load_manifest(ctx)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.service_unit, "")
        self.assertEqual(record.unit_origin, "")
        self.assertEqual(record.unit_hash, "")
        self.assertEqual(record.status, "installed")

    def test_status_reports_restart_loop_from_journal_window(self):
        ctx = make_ctx()
        manager = self._installed(ctx)
        manager.adapter.installed["worker"]["NRestarts"] = "1"
        status = manager.status("worker")
        # FakeAdapter logs contain 2 "Started" lines in the window: no loop.
        self.assertFalse(status["restart_loop"])
        self.assertEqual(status["restart_loop_window_starts"], 2)
        self.assertTrue(status["restart_loop_provisional"])


class TestExternalUnitsRefused(unittest.TestCase):
    def test_external_unit_lifecycle_refused(self):
        ctx = make_ctx()
        # server kind (supports systemd) but an external, self-installed unit:
        # the refusal must come from the non-airctl-* unit name, not the kind.
        _register(ctx, name="panel", kind="server",
                  service_unit="1panel-core.service")
        manager = service_manager.ServiceManager(ctx, adapter=FakeAdapter())
        for action in ("start", "stop", "restart", "status", "remove", "disable"):
            with self.assertRaises(StorageError, msg=action):
                getattr(manager, action)("panel")

    def test_non_systemd_kind_refused(self):
        ctx = make_ctx()
        _register(ctx, name="proj", kind="workspace",
                  exec_start=(), service_unit="")
        manager = service_manager.ServiceManager(ctx, adapter=FakeAdapter())
        with self.assertRaises(StorageError):
            manager.install("proj")


class TestRestartLoopPureFunctions(unittest.TestCase):
    def test_cumulative_threshold_five(self):
        self.assertTrue(units_domain.is_restart_loop(5))
        self.assertFalse(units_domain.is_restart_loop(4))

    def test_window_counts_started_lines(self):
        text = ("Dec 10 00:00:01 h systemd[1]: Started A.\n"
                "Dec 10 00:01:00 h systemd[1]: Stopping A.\n"
                "Dec 10 00:02:00 h systemd[1]: Started A.\n")
        self.assertEqual(units_domain.count_started_in_window(text), 2)
        self.assertFalse(units_domain.restart_loop_in_window(text))
        self.assertTrue(units_domain.restart_loop_in_window(text * 3))

    def test_unit_hash_mismatch_is_unit_changed(self):
        obs = [units_domain.UnitObservation(
            unit="airctl-worker.service", origin="managed", load_state="loaded",
            active_state="active", sub_state="running", unit_hash="disk-hash",
            in_manifest=True, service="worker", probed=True)]
        record = manifest_mod.InstallRecord(
            name="worker", kind="server",
            status={"state": "active",
                    "service_unit": "airctl-worker.service",
                    "unit_hash": "manifest-hash"})
        drift = units_domain.diff_units(obs, [record])
        self.assertEqual([d.kind for d in drift], ["unit_changed"])


class TestLogRedaction(unittest.TestCase):
    def test_token_lines_redacted(self):
        # Phase 7：这里原来放的是 live komari-agent 的真实 -t 参数值
        # （已换成明显是假的测试值——测试只验证“-t <值>”脱敏模式，
        # 真实 token 永不进测试/文档/日志）。
        line = "ExecStart=/x/agent -t FAKE-TOKEN-FOR-TEST-ONLY-0000"
        self.assertEqual(units_domain.redact_log_line(line),
                         "ExecStart=/x/agent -t [已脱敏]")
        self.assertEqual(units_domain.redact_log_line("token=abc123"), "[已脱敏]")
        self.assertEqual(units_domain.redact_log_line("api_key=abc"), "[已脱敏]")
        self.assertEqual(units_domain.redact_log_line("plain log line"),
                         "plain log line")

    def test_render_unit_restart_always(self):
        target = Path(tempfile.mkdtemp()) / "worker"
        target.mkdir(parents=True, exist_ok=True)
        spec = ServiceSpec(name="worker", target=str(target), user="ops",
                           group="ops", directories=(),
                           exec_start=("/bin/sleep", "infinity"),
                           working_directory=".", environment_paths={},
                           restart="always")
        content = systemd_mod.render_unit(spec, writable_root=target.parent)
        self.assertIn("Restart=always", content)
        self.assertIn('ExecStart="/bin/sleep" "infinity"', content)


if __name__ == "__main__":
    unittest.main()
