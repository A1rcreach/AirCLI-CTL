"""Phase 10 P0 精修测试（R-02 / R-03 / R-04）。

R-01 的测试在 tests/test_observe.py（TestAuditUnifiedAttribution +
TestLiveStateIsolation）。R-05 已延期（见设计文档），本文件不含它。
"""
import fcntl
import hashlib
import multiprocessing
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg import settings  # noqa: E402
from airctl_pkg.domain import manifest as manifest_domain  # noqa: E402
from airctl_pkg.domain import plan as plan_domain  # noqa: E402
from airctl_pkg.domain import reconcile as reconcile_domain  # noqa: E402
from airctl_pkg.domain import user as user_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    ManifestError, PlanStaleError, ServiceManagerError)
from airctl_pkg.platform import locking, manifest_store  # noqa: E402
from airctl_pkg.services import planner, reconciler, ssh_keys, sshd_config  # noqa: E402
from airctl_pkg.services.service_manager import ServiceManager  # noqa: E402

FIXTURE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qD"
               "heyAmzLI8//NpmOsx3IN airctl-phase2-fixture")
FIXTURE_FP = "SHA256:hTaY1xjst1xtaH5AyjVsVzjOoreXOh9diz8xL219/U8"


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _manifest_md5(ctx):
    return hashlib.md5(ctx.manifest_path.read_bytes()).hexdigest()


class FakeSshPlugin:
    """只读 fake：list/read 返回固定值，write 会被记录下来。"""

    def __init__(self, effective=None):
        self.effective = effective or {"clientaliveinterval": "0"}
        self.written_keys = []
        self.written_sshd = []

    def list_credentials(self, ctx, user):
        return []

    def read_key_lines(self, ctx, user):
        return []

    def write_key_lines(self, ctx, user, lines, backup_name):
        self.written_keys.append((user, lines))
        return {"fingerprints": []}

    def read_sshd(self, ctx):
        return {"config_valid": True, "config_hash": "abc",
                "config_sources": [],
                "effective": dict(self.effective),
                "managed": dict(self.effective)}

    def read_drop_in(self, ctx):
        return {"settings": {}}

    def read_pins(self, ctx):
        return {"pins": []}

    def write_sshd_settings(self, ctx, values, backup_name):
        self.written_sshd.append((values, backup_name))
        return {"managed": dict(values), "config_valid": True,
                "config_hash": "abc", "config_sources": []}


def _seed_ssh_section(ctx):
    section = user_domain.UserSection(users=[user_domain.UserRecord(
        name="ubuntu", uid=1001, home="/home/ubuntu", shell="/bin/bash",
        managed=True, login_allowed=True, keys=[], key_count=0)])
    manifest_store.save_ssh_section(ctx, section.as_dict())
    return section


def _seed_service(ctx, name="demo-svc"):
    record = manifest_domain.InstallRecord(
        name=name, kind="server", type="binary-manual",
        spec={"target": str(ctx.root / "server" / name),
              "exec_start": ["/bin/true"]},
        status={"state": "installed"})
    manifest_store.save_manifest(ctx, [record])
    return record


# -- R-02：清单写锁 ---------------------------------------------------

class TestManifestLock(unittest.TestCase):
    def test_nested_lock_does_not_self_deadlock(self):
        ctx = make_ctx()
        _seed_service(ctx)
        with locking.manifest_lock(ctx):
            with locking.manifest_lock(ctx):
                manifest_store.save_manifest(
                    ctx, manifest_store.load_manifest(ctx))
        self.assertEqual(len(manifest_store.load_manifest(ctx)), 1)

    def test_lock_holder_info_written_while_held(self):
        ctx = make_ctx()
        with locking.manifest_lock(ctx):
            holder = locking.lock_holder(ctx)
        self.assertIsNotNone(holder)
        self.assertEqual(holder["pid"], os.getpid())
        self.assertIn("started_at", holder)
        self.assertIsInstance(holder["argv"], list)

    def test_lock_timeout_reports_other_writer(self):
        ctx = make_ctx()
        _seed_service(ctx)
        lock_path = locking.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o660)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            old = settings.MANIFEST_LOCK_TIMEOUT_S
            settings.MANIFEST_LOCK_TIMEOUT_S = 0.3
            try:
                with self.assertRaises(ManifestError) as caught:
                    manifest_store.save_manifest(
                        ctx, manifest_store.load_manifest(ctx))
                self.assertIn("另一进程正在写", str(caught.exception))
            finally:
                settings.MANIFEST_LOCK_TIMEOUT_S = old
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _record_worker(root_str, worker_id, count):
    """子进程：反复 record 不同名服务（并发写清单的串行化证明）。"""
    from pathlib import Path as _Path
    from airctl_pkg.domain.context import Context as _Context
    from airctl_pkg.platform import manifest_store as _store
    ctx = _Context(root=_Path(root_str), user="ops", group="ops",
                   command_name="airctl", pkg_dir=_Path(root_str).parent)
    for i in range(count):
        _store.record(ctx, f"w{worker_id}-{i}", "server", "binary-manual",
                      str(_Path(root_str) / "server" / f"w{worker_id}-{i}"))


class TestManifestLockConcurrency(unittest.TestCase):
    def test_concurrent_writes_do_not_lose_updates(self):
        ctx = make_ctx()
        workers, per_worker = 6, 20
        procs = [multiprocessing.Process(
            target=_record_worker,
            args=(str(ctx.root), w, per_worker)) for w in range(workers)]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=60)
            self.assertEqual(proc.exitcode, 0)
        names = {r.name for r in manifest_store.load_manifest(ctx)}
        expected = {f"w{w}-{i}" for w in range(workers)
                    for i in range(per_worker)}
        self.assertEqual(names, expected)


# -- R-03：调和器 ------------------------------------------------------

class TestReconcileDomain(unittest.TestCase):
    def _record(self, name="svc", origin="managed", unit="airctl-svc.service",
                unit_hash="h1", status="active"):
        return manifest_domain.InstallRecord(
            name=name, kind="server", type="binary-manual",
            spec={"target": "/srv", "exec_start": ["/bin/true"]},
            status={"state": status, "service_unit": unit,
                    "unit_origin": origin, "unit_hash": unit_hash})

    def test_in_sync_produces_no_actions(self):
        result = reconcile_domain.compute_actions(
            [self._record()],
            {"airctl-svc.service": {"load_state": "loaded",
                                    "active_state": "active",
                                    "unit_hash": "h1"}})
        self.assertEqual(result.actions, [])
        self.assertEqual(result.in_sync, ["svc"])

    def test_missing_unit_needs_install(self):
        result = reconcile_domain.compute_actions([self._record()], {})
        self.assertEqual([a.kind for a in result.actions], ["install_unit"])

    def test_inactive_unit_needs_start(self):
        result = reconcile_domain.compute_actions(
            [self._record()],
            {"airctl-svc.service": {"load_state": "loaded",
                                    "active_state": "inactive",
                                    "unit_hash": "h1"}})
        self.assertEqual([a.kind for a in result.actions], ["start_unit"])

    def test_changed_unit_file_needs_rerender(self):
        result = reconcile_domain.compute_actions(
            [self._record()],
            {"airctl-svc.service": {"load_state": "loaded",
                                    "active_state": "active",
                                    "unit_hash": "different"}})
        self.assertEqual([a.kind for a in result.actions], ["rerender_unit"])

    def test_external_and_unregistered_are_never_actions(self):
        records = [self._record("ext", origin="external",
                                unit="1panel-core.service", unit_hash=""),
                   self._record("nounit", origin="", unit="")]
        result = reconcile_domain.compute_actions(records, {})
        self.assertEqual(result.actions, [])
        self.assertEqual(len(result.skipped), 2)

    def test_retry_queue_backoff_and_dedup(self):
        queue = reconcile_domain.RetryQueue(base_seconds=5, cap_seconds=30,
                                            max_attempts=3)
        action = reconcile_domain.ReconcileAction(
            "start_unit", "svc", "airctl-svc.service", "x")
        self.assertEqual(queue.delay_for(0), 5)
        self.assertEqual(queue.delay_for(1), 10)
        self.assertEqual(queue.delay_for(10), 30)
        queue.enqueue(action, attempts=1)
        queue.enqueue(action, attempts=1)
        self.assertEqual(len(queue), 1)
        self.assertEqual(queue.next_delay(action), 10)
        self.assertFalse(queue.drop_after_max_attempts(action))
        queue.enqueue(action, attempts=3)
        self.assertTrue(queue.drop_after_max_attempts(action))


class TestReconcilerDryRun(unittest.TestCase):
    def test_dry_run_prints_actions_and_changes_nothing(self):
        ctx = make_ctx()
        record = manifest_domain.InstallRecord(
            name="demo-svc", kind="server", type="binary-manual",
            spec={"target": str(ctx.root / "server" / "demo-svc"),
                  "exec_start": ["/bin/true"]},
            status={"state": "installed",
                    "service_unit": "airctl-demo-svc.service",
                    "unit_origin": "managed", "unit_hash": ""})
        manifest_store.save_manifest(ctx, [record])
        before = _manifest_md5(ctx)
        with mock.patch.object(
                reconciler.systemd_probe, "unit_state") as mock_state:
            mock_state.return_value = mock.Mock(
                load_state="loaded", active_state="inactive")
            with mock.patch.object(reconciler, "_disk_unit_hash",
                                  return_value=""):
                result = reconciler.reconcile(ctx, dry_run=True)
        self.assertEqual([a.kind for a in result.actions], ["start_unit"])
        self.assertEqual(_manifest_md5(ctx), before)

    def test_apply_mode_is_refused(self):
        ctx = make_ctx()
        _seed_service(ctx, "demo-svc")
        with self.assertRaises(ServiceManagerError) as caught:
            reconciler.reconcile(ctx, apply=True)
        self.assertIn("尚未实现", str(caught.exception))


# -- R-04：plan/apply --------------------------------------------------

class TestPlanModel(unittest.TestCase):
    def _plan(self):
        return plan_domain.Plan(
            kind="sshd-config-set", subject="sshd:clientaliveinterval",
            steps=[plan_domain.PlanStep("write_drop_in",
                                        "clientaliveinterval",
                                        {"value": "300"})],
            before={"effective_value": "0"},
            after={"effective_value": "300"},
            rollback=[], live_hash="live1",
            created_at="2026-12-11T00:00:00+00:00").seal()

    def test_seal_verify_roundtrip(self):
        plan = self._plan()
        plan.verify_hash()
        plan.verify_live("live1")
        back = plan_domain.plan_from_dict(plan.as_dict())
        self.assertEqual(back.hash, plan.hash)

    def test_tampered_plan_is_refused(self):
        plan = self._plan()
        plan.after["effective_value"] = "999"
        with self.assertRaises(PlanStaleError):
            plan.verify_hash()
        with self.assertRaises(PlanStaleError):
            plan_domain.plan_from_dict(plan.as_dict())

    def test_moved_live_state_is_refused(self):
        plan = self._plan()
        with self.assertRaises(PlanStaleError) as caught:
            plan.verify_live("live2")
        self.assertIn("已过期", str(caught.exception))

    def test_noop_plan_has_empty_steps(self):
        plan = planner.build_noop_plan("sshd-config-set", "sshd:x",
                                       {"changed": False})
        self.assertEqual(plan.steps, [])
        self.assertEqual(plan.before, plan.after)
        plan.verify_hash()


class TestPlannerWiring(unittest.TestCase):
    def test_ssh_add_plan_only_writes_nothing(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx)
        plugin = FakeSshPlugin()
        before = _manifest_md5(ctx)
        result = ssh_keys.add_key(ctx, "ubuntu", FIXTURE_KEY, "test",
                                  yes=True, plugin=plugin, plan_only=True)
        self.assertEqual(result["kind"], "ssh-add")
        self.assertIn(FIXTURE_FP, result["subject"])
        plan_domain.plan_from_dict(result)  # hash 必须能验过
        self.assertEqual(plugin.written_keys, [])
        self.assertEqual(_manifest_md5(ctx), before)

    def test_sshd_set_plan_only_writes_nothing(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx)
        plugin = FakeSshPlugin()
        before = _manifest_md5(ctx)
        result = sshd_config.set_config(ctx, "ClientAliveInterval", "300",
                                        yes=True, plugin=plugin,
                                        plan_only=True)
        self.assertEqual(result["kind"], "sshd-config-set")
        self.assertEqual(result["after"]["effective_value"], "300")
        plan_domain.plan_from_dict(result)
        self.assertEqual(plugin.written_sshd, [])
        self.assertEqual(_manifest_md5(ctx), before)

    def test_service_install_plan_stale_after_manifest_change(self):
        ctx = make_ctx()
        _seed_service(ctx, "demo-svc")
        no_unit = lambda unit: ""  # noqa: E731 - 尚未安装 unit
        plan = planner.build_service_install_plan(ctx, "demo-svc", no_unit)
        plan.verify_hash()
        self.assertEqual(plan.kind, "service-install")
        # 改清单后 live 摘要变了，旧 plan 必须被拒绝。
        records = manifest_store.load_manifest(ctx)
        records[0].status = "stopped"
        manifest_store.save_manifest(ctx, records)
        live_hash, _before = planner.service_install_live_hash(
            ctx, "demo-svc", no_unit)
        with self.assertRaises(PlanStaleError):
            planner.check_plan_fresh(plan, live_hash)

    def test_service_install_plan_only_via_manager(self):
        ctx = make_ctx()
        _seed_service(ctx, "demo-svc")

        class FakeBackend:
            def __init__(self):
                self.installed = []

            def install(self, spec):
                self.installed.append(spec.name)
                return {"unit": "airctl-demo-svc.service"}

            def start(self, name, mode="replace"):
                return {"mode": mode, "job_result": "done"}

            def stop(self, name, mode="replace"):
                return {"mode": mode, "job_result": "done"}

            def restart(self, name, mode="replace"):
                return {"mode": mode, "job_result": "done"}

            def status(self, name):
                return {}

            def disable(self, name):
                return {}

            def remove(self, name):
                return {}

            def logs(self, name, lines=50, since=None):
                return {"lines": ""}

        manager = ServiceManager(ctx, adapter=FakeBackend())
        before = _manifest_md5(ctx)
        result = manager.install("demo-svc", plan_only=True)
        self.assertEqual(result["kind"], "service-install")
        plan_domain.plan_from_dict(result)
        self.assertEqual(manager.adapter.installed, [])
        self.assertEqual(_manifest_md5(ctx), before)


if __name__ == "__main__":
    unittest.main()
