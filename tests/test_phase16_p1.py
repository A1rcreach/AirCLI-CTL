"""Phase 16（精修 P1，R-06..R-12）测试。

R-06 spec/status 分离 + generation；R-07 契约测试 + 架构测试；
R-08 事务边界；R-09 最小 RBAC；R-10 api 驱动端口；R-11 校验链；
R-12 渲染后校验 + job 模式。
"""
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from airctl_pkg.domain import manifest as manifest_domain
from airctl_pkg.domain import observed as observed_domain
from airctl_pkg.domain.context import Context
from airctl_pkg.domain.errors import ManifestError, ValidationError
from airctl_pkg.platform import manifest_store


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _seed(ctx, name="demo-svc", **overrides):
    spec = {"target": str(ctx.root / "server" / name),
            "exec_start": ["/bin/true"]}
    spec.update(overrides.pop("spec", {}))
    status = {"state": "installed"}
    status.update(overrides.pop("status", {}))
    record = manifest_domain.InstallRecord(
        name=name, kind="server", type="binary-manual",
        spec=spec, status=status)
    manifest_store.save_manifest(ctx, [record])
    return record


def _read_raw(ctx):
    return json.loads(ctx.manifest_path.read_text(encoding="utf-8"))


def _spec_md5(ctx, name="demo-svc"):
    raw = _read_raw(ctx)
    entry = next(e for e in raw["services"] if e["name"] == name)
    blob = json.dumps(entry["spec"], ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# -- R-06：spec/status 分离 + generation -------------------------------

class TestR06SpecStatusSplit(unittest.TestCase):
    def test_old_flat_record_errors_loudly(self):
        ctx = make_ctx()
        ctx.inventory.mkdir(parents=True, exist_ok=True)
        flat = {"version": 1, "services": [{
            "name": "old", "kind": "server", "type": "binary",
            "installed_at": "2026-12-09T00:00:00+00:00",
            "target": "/srv", "exec_start": ["/bin/true"],
            "status": "installed"}]}
        ctx.manifest_path.write_text(json.dumps(flat), encoding="utf-8")
        with self.assertRaises(ManifestError) as caught:
            manifest_store.load_manifest(ctx)
        self.assertIn("spec/status", str(caught.exception))

    def test_unknown_keys_error_loudly(self):
        ctx = make_ctx()
        record = _seed(ctx)
        raw = _read_raw(ctx)
        raw["services"][0]["bogus"] = 1
        ctx.manifest_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(ManifestError):
            manifest_store.load_manifest(ctx)
        raw = _read_raw(ctx)
        raw["services"][0].pop("bogus")
        raw["services"][0]["spec"]["bogus"] = 1
        ctx.manifest_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(ManifestError):
            manifest_store.load_manifest(ctx)
        raw = _read_raw(ctx)
        raw["services"][0]["spec"].pop("bogus")
        raw["services"][0]["status"]["bogus"] = 1
        ctx.manifest_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(ManifestError):
            manifest_store.load_manifest(ctx)

    def test_save_spec_bumps_generation_only_on_change(self):
        ctx = make_ctx()
        record = _seed(ctx)
        self.assertEqual(record.generation, 1)
        self.assertEqual(record.observed_generation, 0)
        spec = record.spec.as_dict()
        generation = manifest_store.save_spec(ctx, "demo-svc", spec)
        self.assertEqual(generation, 1)
        spec["restart"] = "always"
        generation = manifest_store.save_spec(ctx, "demo-svc", spec)
        self.assertEqual(generation, 2)
        reloaded = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(reloaded.generation, 2)
        self.assertEqual(reloaded.observed_generation, 0)
        self.assertEqual(reloaded.restart, "always")

    def test_save_status_refuses_spec_fields_and_generation(self):
        ctx = make_ctx()
        _seed(ctx)
        with self.assertRaises(ManifestError) as caught:
            manifest_store.save_status(ctx, "demo-svc",
                                       {"exec_start": ["/bin/false"]})
        self.assertIn("spec", str(caught.exception))
        with self.assertRaises(ManifestError):
            manifest_store.save_status(ctx, "demo-svc", {"generation": 99})
        result = manifest_store.save_status(
            ctx, "demo-svc", {"observed_generation": 1})
        self.assertEqual(result["observed_generation"], 1)
        self.assertEqual(result["generation"], 1)

    def test_status_only_write_leaves_spec_md5_unchanged(self):
        ctx = make_ctx()
        _seed(ctx)
        before = _spec_md5(ctx)
        manifest_store.save_status(ctx, "demo-svc",
                                   {"observed_generation": 1,
                                    "service_unit": "airctl-demo-svc.service"})
        self.assertEqual(_spec_md5(ctx), before)
        reloaded = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(reloaded.service_unit, "airctl-demo-svc.service")
        self.assertEqual(reloaded.generation, 1)

    def test_save_manifest_bumps_generation_on_spec_change(self):
        ctx = make_ctx()
        record = _seed(ctx)
        record.restart = "always"
        manifest_store.save_manifest(ctx, [record])
        reloaded = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(reloaded.generation, 2)
        self.assertEqual(reloaded.restart, "always")
        # 只改 status 不加 generation。
        reloaded.status = "active"
        manifest_store.save_manifest(ctx, [reloaded])
        again = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(again.generation, 2)
        self.assertEqual(again.status, "active")

    def test_spec_not_applied_drift_and_observer_sync(self):
        ctx = make_ctx()
        record = _seed(ctx)
        drift = observed_domain.diff_spec_generation([record])
        self.assertEqual([d.kind for d in drift], ["spec_not_applied"])
        self.assertEqual(drift[0].service, "demo-svc")
        # 观测确认无其他 drift 后推进 observed_generation。
        from airctl_pkg.services import observer as observer_mod
        observer_mod._sync_observed_generation(ctx, [record], drift)
        reloaded = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(reloaded.observed_generation, 1)
        self.assertEqual(
            observed_domain.diff_spec_generation([reloaded]), [])
        # 有其他 drift 时不推进。
        record2 = _seed(ctx, name="other-svc")
        other = observed_domain.DriftItem("missing_dir", "error",
                                          "other-svc", "目录缺失")
        observer_mod._sync_observed_generation(
            ctx, [record2], drift + [other])
        still = [r for r in manifest_store.load_manifest(ctx)
                 if r.name == "other-svc"][0]
        self.assertEqual(still.observed_generation, 0)


# -- R-12：渲染后校验 + job 模式 ---------------------------------------

class TestR12RenderVerifyAndJobMode(unittest.TestCase):
    def test_verify_unit_text_accepts_rendered_unit(self):
        from airctl_pkg.domain.service_spec import ServiceSpec
        from airctl_pkg.plugins.systemd import render_unit, verify_unit_text
        base = Path(tempfile.mkdtemp())
        target = base / "server" / "demo"
        target.mkdir(parents=True)
        spec = ServiceSpec(name="demo", target=str(target), user="root",
                           group="root",
                           exec_start=("/bin/sleep", "infinity"))
        text = render_unit(spec)
        self.assertIsNone(verify_unit_text(text))

    def test_verify_unit_text_rejects_quoted_working_directory(self):
        from airctl_pkg.domain.errors import ServiceManagerError
        from airctl_pkg.plugins.systemd import verify_unit_text
        bad = ('[Unit]\nDescription=x\nAfter=network.target\n\n'
               '[Service]\nType=simple\nUser=root\nGroup=root\n'
               'WorkingDirectory="/tmp/x"\nExecStart=/bin/true\n'
               'Restart=on-failure\n\n[Install]\n'
               'WantedBy=multi-user.target\n')
        with self.assertRaises(ServiceManagerError) as caught:
            verify_unit_text(bad)
        self.assertIn("校验未通过", str(caught.exception))

    def test_verify_unit_text_rejects_missing_binary(self):
        from airctl_pkg.domain.errors import ServiceManagerError
        from airctl_pkg.plugins.systemd import verify_unit_text
        bad = ('[Unit]\nDescription=x\nAfter=network.target\n\n'
               '[Service]\nType=simple\nUser=root\nGroup=root\n'
               'WorkingDirectory=/tmp\nExecStart=/nonexistent/binary\n'
               'Restart=on-failure\n\n[Install]\n'
               'WantedBy=multi-user.target\n')
        with self.assertRaises(ServiceManagerError):
            verify_unit_text(bad)

    def test_verify_unit_text_rejects_empty(self):
        from airctl_pkg.domain.errors import ValidationError
        from airctl_pkg.plugins.systemd import verify_unit_text
        with self.assertRaises(ValidationError):
            verify_unit_text("")

    def test_validate_job_mode(self):
        from airctl_pkg.domain.service import validate_job_mode
        self.assertEqual(validate_job_mode("replace"), "replace")
        self.assertEqual(validate_job_mode("fail"), "fail")
        with self.assertRaises(ValidationError):
            validate_job_mode("bogus")
        with self.assertRaises(ValidationError):
            validate_job_mode("")

    def test_manager_start_stop_restart_report_mode_and_job_result(self):
        from airctl_pkg.services import service_manager as manager_mod
        ctx = make_ctx()
        _seed(ctx, name="demo-svc", status={"state": "installed",
                                            "service_unit": "airctl-demo-svc.service",
                                            "unit_origin": "managed"})

        class FakeBackend:
            def __init__(self):
                self.active = False

            def install(self, spec):
                return {"unit": spec.unit_name, "state": "enabled"}

            def start(self, name, mode="replace"):
                self.active = True
                return {"unit": f"airctl-{name}.service", "state": "start",
                        "mode": mode, "job_result": "done"}

            def stop(self, name, mode="replace"):
                self.active = False
                return {"unit": f"airctl-{name}.service", "state": "stop",
                        "mode": mode, "job_result": "done"}

            def restart(self, name, mode="replace"):
                self.active = True
                return {"unit": f"airctl-{name}.service", "state": "restart",
                        "mode": mode, "job_result": "done"}

            def status(self, name):
                return {"unit": f"airctl-{name}.service",
                        "LoadState": "loaded",
                        "ActiveState": "active" if self.active else "inactive",
                        "SubState": "running" if self.active else "dead",
                        "NRestarts": "0", "MainPID": "1"}

            def disable(self, name):
                return {"unit": f"airctl-{name}.service", "state": "disabled"}

            def remove(self, name):
                return {"unit": f"airctl-{name}.service", "state": "removed"}

            def logs(self, name, lines=50, since=None):
                return {"unit": f"airctl-{name}.service", "lines": "",
                        "count": 0}

        manager = manager_mod.ServiceManager(ctx, adapter=FakeBackend())
        started = manager.start("demo-svc", mode="fail")
        self.assertEqual(started["mode"], "fail")
        self.assertEqual(started["job_result"], "done")
        self.assertEqual(started["active_state"], "active")
        restarted = manager.restart("demo-svc", mode="replace")
        self.assertEqual(restarted["mode"], "replace")
        self.assertEqual(restarted["job_result"], "done")
        stopped = manager.stop("demo-svc", mode="fail")
        self.assertEqual(stopped["mode"], "fail")
        self.assertEqual(stopped["job_result"], "done")
        with self.assertRaises(ValidationError):
            manager.start("demo-svc", mode="bogus")


# -- R-08：事务边界 -----------------------------------------------------

from airctl_pkg.domain import ssh as ssh_domain
from airctl_pkg.domain import user as user_domain
from airctl_pkg.domain.errors import ServiceManagerError, StorageError
from airctl_pkg.domain.user import AuthCredential
from airctl_pkg.services import service_adoption, service_manager, sshd_config
from airctl_pkg.services import ssh_keys
from airctl_pkg.services.transaction import (
    Transaction, TransactionRollbackError, current_transaction,
    transactional)

_R08_OLD_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOKljA6/L2GJ5vCx4nmKDEG2v7"
                "TEAyEFqGmOGKa6Jw2R muse-aircreach-ubuntu")
_R08_OLD_FP = "SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg"
_R08_NEW_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qD"
                "heyAmzLI8//NpmOsx3IN airctl-phase2-fixture")
_R08_NEW_FP = "SHA256:hTaY1xjst1xtaH5AyjVsVzjOoreXOh9diz8xL219/U8"


class TestR08Transaction(unittest.TestCase):
    def test_commit_discards_compensations(self):
        ran = []

        @transactional("t.commit")
        def _work():
            tx = current_transaction()
            self.assertIsNotNone(tx)
            tx.compensate(lambda: ran.append("undo"), "undo")

        _work()
        self.assertEqual(ran, [])
        self.assertIsNone(current_transaction())

    def test_failure_runs_compensations_in_reverse(self):
        ran = []

        @transactional("t.reverse")
        def _work():
            tx = current_transaction()
            tx.compensate(lambda: ran.append("first"), "first")
            tx.compensate(lambda: ran.append("second"), "second")
            raise ValueError("boom")

        with self.assertRaises(ValueError):
            _work()
        self.assertEqual(ran, ["second", "first"])

    def test_nested_required_joins_outer(self):
        ran = []

        @transactional("t.inner")
        def _inner():
            current_transaction().compensate(
                lambda: ran.append("inner"), "inner")

        @transactional("t.outer")
        def _outer():
            _inner()  # 加入外层，不另开；成功时不提交外层的补偿
            current_transaction().compensate(
                lambda: ran.append("outer"), "outer")
            raise ValueError("outer boom")

        with self.assertRaises(ValueError):
            _outer()
        self.assertEqual(ran, ["outer", "inner"])

    def test_requires_new_is_independent(self):
        ran = []

        @transactional("t.inner-new", requires_new=True)
        def _inner():
            current_transaction().compensate(
                lambda: ran.append("inner"), "inner")
            raise ValueError("inner boom")

        @transactional("t.outer-new")
        def _outer():
            current_transaction().compensate(
                lambda: ran.append("outer"), "outer")
            with self.assertRaises(ValueError):
                _inner()
            # 内层已独立回滚；外层继续成功提交，外层补偿不执行。

        _outer()
        self.assertEqual(ran, ["inner"])

    def test_compensation_failure_reports_both_errors(self):
        ran = []

        @transactional("t.bad-comp")
        def _work():
            tx = current_transaction()
            tx.compensate(lambda: ran.append("ok"), "ok")
            tx.compensate(lambda: (_ for _ in ()).throw(
                RuntimeError("compensation broken")), "broken")
            raise ValueError("original")

        with self.assertRaises(TransactionRollbackError) as caught:
            _work()
        self.assertEqual(ran, ["ok"])  # 其余补偿照常执行
        self.assertIsInstance(caught.exception.original, ValueError)
        self.assertIsInstance(caught.exception.__cause__, ValueError)
        self.assertEqual(len(caught.exception.compensation_errors), 1)
        self.assertIn("broken", str(caught.exception))
        self.assertIn("original", str(caught.exception))


class _FakeAuthPluginForRotate:
    """R-08 轮换回滚替身：内存 authorized_keys 行 + 第 N 次写失败。"""

    def __init__(self, fail_on_write=None):
        self.lines = {"ubuntu": [_R08_OLD_KEY]}
        self.writes = 0
        self.fail_on_write = fail_on_write

    def list_credentials(self, ctx, user):
        out = []
        for line in self.lines.get(user, []):
            if line.startswith("#"):
                continue
            parsed = ssh_domain.parse_authorized_keys_key(line)
            out.append(AuthCredential(
                fingerprint=parsed["fingerprint"],
                type=parsed["type"], comment=parsed["comment"],
                status="active"))
        return out

    def read_key_lines(self, ctx, user):
        return list(self.lines.get(user, []))

    def write_key_lines(self, ctx, user, lines, backup_name,
                        confirm_root=False):
        self.writes += 1
        if self.fail_on_write is not None \
                and self.writes == self.fail_on_write:
            raise ServiceManagerError("模拟写 authorized_keys 失败")
        self.lines[user] = list(lines)
        active = []
        for line in lines:
            if line.startswith("#"):
                continue
            active.append(
                ssh_domain.parse_authorized_keys_key(line)["fingerprint"])
        return {"fingerprints": active}


def _seed_ubuntu_old_key(ctx):
    section = user_domain.UserSection(users=[
        user_domain.UserRecord(
            name="ubuntu", uid=1001, home="/home/ubuntu",
            shell="/bin/bash", managed=True, login_allowed=True,
            policy="", keys=[ssh_domain.SshKeyRecord(
                name="muse-aircreach-ubuntu", fingerprint=_R08_OLD_FP,
                type="ssh-ed25519", comment="muse-aircreach-ubuntu",
                public_key=_R08_OLD_KEY,
                added_at="2026-12-10T00:00:00+00:00",
                added_by="airctl", purpose="Muse 直连 SSH",
                status="active")],
            key_count=1),
    ], sshd={})
    manifest_store.save_ssh_section(ctx, section.as_dict())


class TestR08RotateRollback(unittest.TestCase):
    def test_rotate_happy_path(self):
        ctx = make_ctx()
        _seed_ubuntu_old_key(ctx)
        plugin = _FakeAuthPluginForRotate()
        with redirect_stdout(io.StringIO()):
            result = ssh_keys.rotate_key(
                ctx, "ubuntu", _R08_OLD_FP, _R08_NEW_KEY, "test",
                yes=True, plugin=plugin)
        self.assertEqual(result, {"old": _R08_OLD_FP, "new": _R08_NEW_FP})
        self.assertEqual(plugin.lines["ubuntu"], [_R08_NEW_KEY])
        section = ssh_keys.load_ssh_section(ctx)
        keys = {k.fingerprint: k.status
                for k in section.find_user("ubuntu").keys}
        self.assertEqual(keys, {_R08_OLD_FP: "revoked",
                                _R08_NEW_FP: "active"})

    def test_rotate_revokes_new_key_when_revoking_old_fails(self):
        ctx = make_ctx()
        _seed_ubuntu_old_key(ctx)
        # 第 1 次写 = 加新 key（成功）；第 2 次写 = 吊销旧 key（失败）。
        plugin = _FakeAuthPluginForRotate(fail_on_write=2)
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(ServiceManagerError):
                ssh_keys.rotate_key(
                    ctx, "ubuntu", _R08_OLD_FP, _R08_NEW_KEY, "test",
                    yes=True, plugin=plugin)
        # 回滚：新 key 已从 live 文件吊销（revoke = 移除行），旧 key 还在。
        self.assertEqual(plugin.lines["ubuntu"], [_R08_OLD_KEY])
        section = ssh_keys.load_ssh_section(ctx)
        keys = {k.fingerprint: k.status
                for k in section.find_user("ubuntu").keys}
        self.assertEqual(keys, {_R08_OLD_FP: "active",
                                _R08_NEW_FP: "revoked"})


class _FakeAdoptBackend:
    """R-08 收编回滚替身：live unit 含秘密参数；install 可注入失败。"""

    LIVE_UNIT = ("[Service]\n"
                 "ExecStart=/aircreach/server/komari-agent/app/agent "
                 "-e http://127.0.0.1:25774 -t FAKE-TOKEN-FOR-TEST-ONLY\n"
                 "WorkingDirectory=/aircreach/server/komari-agent\n"
                 'Environment="GODEBUG=disablethp=1"\n'
                 "Restart=always\nUser=ops\n")

    def __init__(self, ctx, fail_install=False):
        self.ctx = ctx
        self.fail_install = fail_install
        self.removed = []
        self.restored = []
        self.calls = []

    def show_unit(self, unit):
        return {"unit": unit, "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running",
                "MainPID": "19836", "NRestarts": "0"}

    def read_unit(self, unit):
        # 只有 WorkingDirectory 取测试 ctx 的真实目标目录（与清单
        # target 一致）；ExecStart 保持 /aircreach 绝对路径，与清单
        # exec_start 前缀核对一致（test_phase7 的 FakeAdoptionBackend
        # 同款做法——全串 replace 会把 ExecStart 也改掉导致前缀对不上）。
        working = str(self.ctx.root / "server" / "komari-agent")
        return {"unit": unit,
                "content": self.LIVE_UNIT.replace(
                    "WorkingDirectory=/aircreach/server/komari-agent",
                    f"WorkingDirectory={working}")}

    def remove_external(self, unit, backup_name):
        self.removed.append((unit, backup_name))
        return {"unit": unit, "state": "removed", "backup": backup_name}

    def restore_external(self, unit, backup_name, start=False):
        self.restored.append((unit, backup_name, start))
        return {"unit": unit, "state": "restored", "started": start,
                "already_restored": False}

    def install(self, spec):
        self.calls.append(("install", spec.name))
        if self.fail_install:
            raise ServiceManagerError("模拟安装新 unit 失败")
        return {"unit": spec.unit_name, "state": "enabled"}

    def remove(self, name):
        self.calls.append(("remove", name))
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def status(self, name):
        return {"unit": f"airctl-{name}.service", "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running",
                "NRestarts": "0", "MainPID": "1234"}


def _komari_ctx():
    ctx = make_ctx()
    target = ctx.root / "server" / "komari-agent"
    target.mkdir(parents=True, exist_ok=True)
    manifest_store.record(
        ctx, "komari-agent", "server", "server", target,
        exec_start=["/aircreach/server/komari-agent/app/agent",
                    "-e", "http://127.0.0.1:25774"],
        user="ops", group="ops",
        service_unit="komari-agent.service", unit_origin="external",
        unit_hash="oldhash", restart="on-failure", status="installed",
        paths=["/etc/systemd/system/komari-agent.service"])
    return ctx


class TestR08AdoptRollback(unittest.TestCase):
    def test_install_failure_restores_old_unit(self):
        ctx = _komari_ctx()
        backend = _FakeAdoptBackend(ctx, fail_install=True)
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(ServiceManagerError) as caught:
                service_adoption.adopt_external_unit(
                    ctx, "komari-agent", backend=backend, yes=True)
        self.assertIn("回滚", str(caught.exception))
        # 旧 unit 已删（1 次），又从备份恢复（收编前 active → 重新启动）。
        self.assertEqual(len(backend.removed), 1)
        self.assertEqual(backend.restored,
                         [("komari-agent.service",
                           backend.removed[0][1], True)])
        # 新 unit 没装上（install 尝试过但失败），所以没有 remove 补偿；
        # 清单仍是收编前的外部 unit。
        self.assertEqual(backend.calls, [("install", "komari-agent")])
        self.assertNotIn(("remove", "komari-agent"), backend.calls)
        record = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "komari-agent.service")
        self.assertEqual(record.unit_origin, "external")

    def test_manifest_save_failure_removes_new_unit_and_restores_old(self):
        ctx = _komari_ctx()
        backend = _FakeAdoptBackend(ctx)
        real_save = manifest_store.save_manifest

        def _failing_save(ctx_arg, records):
            raise StorageError("模拟清单保存失败")

        with mock.patch.object(
                service_adoption.manifest, "save_manifest",
                side_effect=_failing_save):
            with redirect_stdout(io.StringIO()):
                with self.assertRaises(StorageError):
                    service_adoption.adopt_external_unit(
                        ctx, "komari-agent", backend=backend, yes=True)
        # 补偿倒序：先删新装的托管 unit，再恢复旧 unit。
        self.assertIn(("remove", "komari-agent"), backend.calls)
        self.assertEqual(len(backend.restored), 1)
        self.assertEqual(backend.restored[0][0], "komari-agent.service")
        self.assertTrue(backend.restored[0][2])


class _FakeServiceAdapter:
    """R-08 install 回滚替身：install 成功，status 可注入不 active。"""

    def __init__(self, stay_inactive=False):
        self.installed = {}
        self.removed = []
        self.stay_inactive = stay_inactive

    def install(self, spec):
        self.installed[spec.name] = spec
        return {"unit": spec.unit_name, "state": "enabled"}

    def status(self, name):
        if name in self.installed and not self.stay_inactive:
            return {"unit": f"airctl-{name}.service", "LoadState": "loaded",
                    "ActiveState": "active", "SubState": "running",
                    "NRestarts": "0", "MainPID": "1234"}
        return {"unit": f"airctl-{name}.service", "LoadState": "loaded",
                "ActiveState": "inactive", "SubState": "dead",
                "NRestarts": "0", "MainPID": "0"}

    def remove(self, name):
        self.removed.append(name)
        self.installed.pop(name, None)
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def start(self, name, mode="replace"):
        return {"unit": f"airctl-{name}.service", "state": "start",
                "mode": mode, "job_result": "done"}

    def stop(self, name, mode="replace"):
        return {"unit": f"airctl-{name}.service", "state": "stop",
                "mode": mode, "job_result": "done"}

    def restart(self, name, mode="replace"):
        return {"unit": f"airctl-{name}.service", "state": "restart",
                "mode": mode, "job_result": "done"}

    def disable(self, name):
        return {"unit": f"airctl-{name}.service", "state": "disabled"}

    def logs(self, name, lines=50, since=None):
        return {"unit": f"airctl-{name}.service", "lines": "", "count": 0}


class TestR08InstallRollback(unittest.TestCase):
    def _register(self, ctx):
        target = ctx.root / "server" / "worker"
        target.mkdir(parents=True, exist_ok=True)
        manifest_store.record(
            ctx, "worker", "server", "binary-manual", target,
            exec_start=["/bin/sleep", "infinity"],
            user="ops", group="ops",
            environment_paths={"HOME": ".", "TMPDIR": "."})

    def test_verify_failure_removes_new_unit(self):
        ctx = make_ctx()
        self._register(ctx)
        adapter = _FakeServiceAdapter(stay_inactive=True)
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        with mock.patch.object(service_manager, "_VERIFY_POLLS", 1), \
                mock.patch.object(service_manager, "_VERIFY_INTERVAL_S", 0), \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(ServiceManagerError) as caught:
                manager.install("worker")
        self.assertIn("回滚", str(caught.exception))
        self.assertEqual(adapter.removed, ["worker"])
        record = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "")
        self.assertEqual(record.status, "installed")

    def test_manifest_save_failure_removes_new_unit(self):
        ctx = make_ctx()
        self._register(ctx)
        adapter = _FakeServiceAdapter()
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        with mock.patch.object(
                service_manager.manifest, "save_manifest",
                side_effect=StorageError("模拟清单保存失败")), \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(StorageError):
                manager.install("worker")
        self.assertEqual(adapter.removed, ["worker"])
        record = manifest_store.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "")


class _FakeSshdPlugin:
    """R-08 sshd set 回滚替身：drop-in 写成功，记录每一次写。"""

    def __init__(self):
        self.settings = {}
        self.writes = []

    def read_sshd(self, ctx):
        return {"config_valid": True, "config_hash": "abc",
                "config_sources": [],
                "effective": {"maxauthtries": "6"},
                "managed": {"maxauthtries": "6"}}

    def read_drop_in(self, ctx):
        return {"settings": dict(self.settings)}

    def read_pins(self, ctx):
        return {"pins": []}

    def write_sshd_settings(self, ctx, settings, backup_name):
        self.writes.append(dict(settings))
        for key, value in settings.items():
            if value is None:
                self.settings.pop(key, None)
            else:
                self.settings[key] = value
        return {"managed": dict(self.settings),
                "settings": dict(self.settings)}


class TestR08SshdSetRollback(unittest.TestCase):
    def test_manifest_save_failure_rolls_back_drop_in(self):
        ctx = make_ctx()
        plugin = _FakeSshdPlugin()
        with mock.patch.object(
                sshd_config, "_update_manifest_sshd_snapshot",
                side_effect=StorageError("模拟清单保存失败")), \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(StorageError):
                sshd_config.set_config(ctx, "maxauthtries", "3", yes=True,
                                       plugin=plugin)
        # 第 1 次写 = 新值；第 2 次写 = 补偿，把该项从 drop-in 删掉。
        self.assertEqual(plugin.writes,
                         [{"maxauthtries": "3"}, {"maxauthtries": None}])
        self.assertEqual(plugin.settings, {})


# -- R-09：最小 RBAC ----------------------------------------------------

from airctl_pkg.domain import rbac as rbac_domain
from airctl_pkg.domain.errors import PermissionBoundaryError
from airctl_pkg.platform import privileged_ops


class TestR09RbacPure(unittest.TestCase):
    def test_system_root_write_still_needs_assertion(self):
        allowed, reason = rbac_domain.authorize(
            "system", "ssh.authorized_keys", "root",
            {"confirm_root": False})
        # system 也要过 REQUIRE：写 root 密钥缺断言照样拒绝。
        self.assertFalse(allowed)
        allowed, _ = rbac_domain.authorize(
            "system", "ssh.authorized_keys", "root",
            {"confirm_root": True})
        self.assertTrue(allowed)
        allowed, _ = rbac_domain.authorize("system", "systemd", "*", {})
        self.assertTrue(allowed)

    def test_ops_allowed_non_root_write(self):
        allowed, reason = rbac_domain.authorize(
            "ops", "ssh.authorized_keys", "ubuntu", {})
        self.assertTrue(allowed)
        self.assertEqual(reason, "")

    def test_ops_root_write_needs_confirm_root(self):
        allowed, reason = rbac_domain.authorize(
            "ops", "ssh.authorized_keys", "root", {})
        self.assertFalse(allowed)
        self.assertIn("confirm_root", reason)
        allowed, _ = rbac_domain.authorize(
            "ops", "ssh.authorized_keys", "root",
            {"confirm_root": True})
        self.assertTrue(allowed)
        # 断言是 False 与没带一样，都算缺。
        allowed, _ = rbac_domain.authorize(
            "ops", "ssh.authorized_keys", "root",
            {"confirm_root": False})
        self.assertFalse(allowed)

    def test_unknown_actor_denied_by_default(self):
        allowed, reason = rbac_domain.authorize(
            "nobody", "ssh.authorized_keys", "ubuntu", {})
        self.assertFalse(allowed)
        self.assertIn("默认拒绝", reason)
        allowed, _ = rbac_domain.authorize("", "sshd.test", "*", {})
        self.assertFalse(allowed)

    def test_subject_for(self):
        self.assertIsNone(rbac_domain.subject_for(
            "ssh.authorized_keys", {"keys": []}))
        self.assertIsNone(rbac_domain.subject_for(
            "ssh.authorized_keys", {"user": ""}))
        self.assertEqual(rbac_domain.subject_for(
            "ssh.authorized_keys", {"user": "root"}), "root")
        self.assertEqual(rbac_domain.subject_for("systemd", {}), "*")

    def test_actor_from_environment(self):
        self.assertEqual(rbac_domain.actor_from_environment({}), "system")
        self.assertEqual(
            rbac_domain.actor_from_environment({"SUDO_USER": "ops"}),
            "ops")


_R09_TEST_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKh7vzVoEwMQdD3NwgWkZXxquOcEe8WZsFkQIES5GfNM "
                 "phase8-test-only")
_R09_TEST_FP = "SHA256:lTSIgJFQPsVR8PwwzlYliMiNXZUumVkAfPbm1/14ILQ"


class TestR09DispatchRbac(unittest.TestCase):
    def _dispatch(self, ctx, action, payload, sudo_user=None):
        env = {"SUDO_USER": sudo_user} if sudo_user is not None else {}
        with mock.patch.dict(os.environ, env, clear=False):
            if sudo_user is None:
                # actor=system：确保环境里没有 SUDO_USER。
                os.environ.pop("SUDO_USER", None)
                return privileged_ops.dispatch_in_process(
                    ctx, {"action": action, "payload": payload})
            return privileged_ops.dispatch_in_process(
                ctx, {"action": action, "payload": payload})

    def test_ops_root_write_refused_before_admission(self):
        ctx = make_ctx()
        # payload 故意写错（空 keys + 非法 backup_name）：RBAC 拒绝
        # 必须是 PermissionBoundaryError，而不是 admission 的
        # ValidationError——证明拒绝发生在 admission 之前。
        with self.assertRaises(PermissionBoundaryError) as caught:
            self._dispatch(ctx, "ssh.authorized_keys",
                           {"user": "root", "keys": [],
                            "backup_name": "bad-name",
                            "root": str(ctx.root)},
                           sudo_user="ops")
        self.assertIn("RBAC", str(caught.exception))
        self.assertIn("confirm_root", str(caught.exception))

    def test_ops_root_write_with_assertion_reaches_admission(self):
        ctx = make_ctx()
        # 带上断言后 RBAC 放行，admission 接手并拒绝非法 payload。
        with self.assertRaises(ValidationError):
            self._dispatch(ctx, "ssh.authorized_keys",
                           {"user": "root", "keys": [],
                            "backup_name": "bad-name",
                            "root": str(ctx.root),
                            "confirm_root": True},
                           sudo_user="ops")

    def test_ops_non_root_write_reaches_admission(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            self._dispatch(ctx, "ssh.authorized_keys",
                           {"user": "ubuntu", "keys": [],
                            "backup_name": "bad-name",
                            "root": str(ctx.root)},
                           sudo_user="ops")

    def test_unknown_actor_refused_before_admission(self):
        ctx = make_ctx()
        with self.assertRaises(PermissionBoundaryError) as caught:
            self._dispatch(ctx, "ssh.authorized_keys",
                           {"user": "ubuntu", "keys": [],
                            "backup_name": "bad-name",
                            "root": str(ctx.root)},
                           sudo_user="nobody")
        self.assertIn("RBAC", str(caught.exception))

    def test_system_root_write_without_assertion_refused(self):
        ctx = make_ctx()
        with self.assertRaises(PermissionBoundaryError):
            self._dispatch(ctx, "ssh.authorized_keys",
                           {"user": "root", "keys": [_R09_TEST_KEY],
                            "backup_name":
                                "2026-12-11-000000-ssh-keys-rbac-test",
                            "root": str(ctx.root)},
                           sudo_user=None)

    def test_system_root_write_with_assertion_succeeds(self):
        ctx = make_ctx()
        home = Path(tempfile.mkdtemp()).absolute() / "home" / "root"
        home.mkdir(parents=True)
        import grp as _grp
        fake_group = _grp.struct_group(("ops", "x", os.getegid(), []))
        patches = (
            mock.patch.object(privileged_ops.os, "geteuid",
                              return_value=0),
            mock.patch.object(privileged_ops.os, "chown",
                              return_value=None),
            mock.patch.object(_grp, "getgrnam", return_value=fake_group),
            mock.patch.object(privileged_ops, "_ssh_managed_home",
                              return_value=("root", home)),
        )
        for patcher in patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in patches])
        result = self._dispatch(
            ctx, "ssh.authorized_keys",
            {"user": "root", "keys": [_R09_TEST_KEY],
             "backup_name": "2026-12-11-000000-ssh-keys-rbac-test",
             "root": str(ctx.root), "confirm_root": True},
            sudo_user=None)
        self.assertEqual(result["fingerprints"], [_R09_TEST_FP])
        key_file = home / ".ssh" / "authorized_keys"
        self.assertEqual(key_file.read_text(encoding="utf-8").strip(),
                         _R09_TEST_KEY)


# -- R-10：api 驱动端口，CLI 与 api 结果一致 --------------------------

from types import SimpleNamespace

from airctl_pkg.events.services import emitter as events_emitter
from airctl_pkg.interfaces import api as api_mod
from airctl_pkg.interfaces import cli as cli_mod
from airctl_pkg.services.health import health_status_is_down


class TestR10CliApiAgreement(unittest.TestCase):
    def _run(self, fn, ctx, args=None):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = fn(ctx) if args is None else fn(ctx, args)
        return code, buf.getvalue()

    def test_health_agrees(self):
        ctx = make_ctx()
        report = api_mod.health(ctx)
        code, out = self._run(cli_mod.cmd_health, ctx)
        self.assertEqual(json.loads(out), report)
        self.assertEqual(code, 1 if health_status_is_down(report) else 0)

    def test_info_agrees(self):
        ctx = make_ctx()
        info = api_mod.info(ctx)
        self.assertEqual(info["root"], str(ctx.root))
        self.assertEqual(info["user"], "ops")
        self.assertIsNone(info["identity"])
        _code, out = self._run(cli_mod.cmd_config, ctx)
        self.assertIn(f"root: {info['root']}", out)
        self.assertIn(f"user: {info['user']}", out)
        self.assertIn(f"command_name: {info['command_name']}", out)
        self.assertNotIn("identity:", out)

    def test_list_agrees(self):
        ctx = make_ctx()
        _seed(ctx)
        lines = api_mod.list_services(ctx)
        _code, out = self._run(cli_mod.cmd_list, ctx)
        self.assertEqual(out, "".join(line + "\n" for line in lines))
        self.assertIn("demo-svc", out)

    @unittest.skipUnless(os.geteuid() == 0,
                         "特权 dispatch 测试只在 root 下跑："
                         "ssh_list 经真实特权 helper 读 key，"
                         "临时 ctx 的 root 与 helper 配置根不一致时"
                         " helper 按 Phase 8 信任边界拒绝，"
                         "ops 下无法跑（生产上 ops 调的是 /aircreach）")
    def test_ssh_list_agrees(self):
        ctx = make_ctx()
        _seed_ubuntu_old_key(ctx)
        lines = api_mod.ssh_list(ctx)
        _code, out = self._run(cli_mod.cmd_ssh_list, ctx)
        self.assertEqual(out, "".join(line + "\n" for line in lines))
        # 本机 passwd 里没有 ubuntu，live 发现只列出 root——断言
        # 只做“CLI 与 api 输出同一份”，不强求清单里的 ubuntu 出现。
        self.assertIn("== SSH", out)

    def test_events_list_agrees(self):
        ctx = make_ctx()
        (ctx.root / "inventory").mkdir(parents=True, exist_ok=True)
        with redirect_stdout(io.StringIO()):
            events_emitter.emit(ctx, source="airctl", kind="airctl.alpha",
                                severity="info", subject="s1", payload={})
            events_emitter.emit(ctx, source="airctl", kind="airctl.beta",
                                severity="warn", subject="s2", payload={})
        result = api_mod.events_list(ctx, kind="airctl.alpha")
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0].kind, "airctl.alpha")
        args = SimpleNamespace(kind="airctl.alpha", severity=None,
                               since=None, subject=None, limit=None)
        code, out = self._run(cli_mod.cmd_events_list, ctx, args)
        self.assertEqual(code, 0)
        self.assertIn("airctl.alpha", out)
        self.assertNotIn("airctl.beta", out)
        self.assertIn("1 条", out)
        # 不过滤时两条都在，CLI 与 api 的条数一致。
        all_result = api_mod.events_list(ctx)
        args_all = SimpleNamespace(kind=None, severity=None, since=None,
                                   subject=None, limit=None)
        _code, out_all = self._run(cli_mod.cmd_events_list, ctx, args_all)
        self.assertEqual(len(all_result["events"]), 2)
        self.assertIn("2 条", out_all)

    def test_events_list_empty_agrees(self):
        ctx = make_ctx()
        result = api_mod.events_list(ctx)
        self.assertEqual(result["events"], [])
        args = SimpleNamespace(kind=None, severity=None, since=None,
                               subject=None, limit=None)
        code, out = self._run(cli_mod.cmd_events_list, ctx, args)
        self.assertEqual(code, 0)
        self.assertIn("暂无事件", out)

    def test_events_list_bad_since_rejected_by_cli(self):
        ctx = make_ctx()
        args = SimpleNamespace(kind=None, severity=None,
                               since="not-a-time", subject=None, limit=None)
        code, _out = self._run(cli_mod.cmd_events_list, ctx, args)
        self.assertEqual(code, 1)


# -- R-11：校验链，L3 与 helper 同一校验器、同一条错误 ---------------

from airctl_pkg.domain.validation_chain import (
    ChainValidationError, run_chain)


class TestR11ChainBasics(unittest.TestCase):
    def test_unknown_chain_errors(self):
        with self.assertRaises(ValidationError) as caught:
            run_chain("no.such.chain", {})
        self.assertIn("未知校验链", str(caught.exception))

    def test_chain_returns_cleaned_values(self):
        result = run_chain("sshd.config_set",
                           {"setting": "ClientAliveInterval", "value": "0"})
        self.assertEqual(result["sshd_setting"],
                         ("clientaliveinterval", "0"))

    def test_first_failure_stops_chain(self):
        with self.assertRaises(ChainValidationError) as caught:
            run_chain("ssh.add_key",
                      {"user": "bad name!", "key_line": "not-a-key"})
        # 顺序执行：user_name 在 public_key_line 之前，先报它。
        self.assertEqual(caught.exception.validator, "user_name")
        self.assertIn("用户名格式无效", caught.exception.reason)
        self.assertTrue(caught.exception.fix)

    def test_chain_error_is_validation_error(self):
        with self.assertRaises(ValidationError):
            run_chain("service.install", {"name": "bad name!"})


class TestR11ChainParity(unittest.TestCase):
    """同一条非法输入，L3 与特权 helper 被拒的 validator 与
    reason 完全一致（同一个校验步骤、同一条错误原文）。"""

    def _helper(self, ctx, action, payload):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SUDO_USER", None)
            return privileged_ops.dispatch_in_process(
                ctx, {"action": action, "payload": payload})

    def test_sshd_setting_parity(self):
        ctx = make_ctx()
        with self.assertRaises(ChainValidationError) as l3:
            sshd_config.set_config(ctx, "BogusSetting", "1", yes=True,
                                   plugin=_FakeSshdPlugin())
        with self.assertRaises(ChainValidationError) as helper:
            self._helper(ctx, "sshd.config",
                         {"settings": {"BogusSetting": "1"},
                          "backup_name":
                              "2026-12-11-000000-ssh-keys-r11-test",
                          "root": str(ctx.root)})
        self.assertEqual(l3.exception.validator, "sshd_setting")
        self.assertEqual(helper.exception.validator, "sshd_setting")
        self.assertEqual(l3.exception.reason, helper.exception.reason)
        self.assertIn("不在 airctl 托管设置列表里",
                      l3.exception.reason)

    def test_forbidden_sshd_setting_parity(self):
        ctx = make_ctx()
        with self.assertRaises(ChainValidationError) as l3:
            sshd_config.set_config(ctx, "AuthorizedKeysFile", "/tmp/x",
                                   yes=True, plugin=_FakeSshdPlugin())
        with self.assertRaises(ChainValidationError) as helper:
            self._helper(ctx, "sshd.config",
                         {"settings": {"AuthorizedKeysFile": "/tmp/x"},
                          "backup_name":
                              "2026-12-11-000000-ssh-keys-r11-test",
                          "root": str(ctx.root)})
        self.assertEqual(l3.exception.validator, "sshd_setting")
        self.assertEqual(helper.exception.validator, "sshd_setting")
        self.assertEqual(l3.exception.reason, helper.exception.reason)
        self.assertIn("禁区设置", l3.exception.reason)

    def test_user_name_parity(self):
        ctx = make_ctx()
        with self.assertRaises(ChainValidationError) as l3:
            ssh_keys.add_key(ctx, "bad name!", _R08_NEW_KEY, "test",
                             yes=True, plugin=_FakeAuthPluginForRotate())
        with self.assertRaises(ChainValidationError) as helper:
            self._helper(ctx, "ssh.authorized_keys",
                         {"user": "bad name!", "keys": [_R08_NEW_KEY],
                          "backup_name":
                              "2026-12-11-000000-ssh-keys-r11-test",
                          "root": str(ctx.root)})
        self.assertEqual(l3.exception.validator, "user_name")
        self.assertEqual(helper.exception.validator, "user_name")
        self.assertEqual(l3.exception.reason, helper.exception.reason)

    def test_key_line_parity(self):
        # 行校验的步骤名因上下文而异（add 只接受裸行，helper 接受
        # 禁用/options 行），但底层解析是同一个 parse_public_key_line，
        # reason 逐字相同。
        ctx = make_ctx()
        _seed_ubuntu_old_key(ctx)
        with self.assertRaises(ChainValidationError) as l3:
            ssh_keys.add_key(ctx, "ubuntu", "not-a-key", "test",
                             yes=True, plugin=_FakeAuthPluginForRotate())
        with self.assertRaises(ChainValidationError) as helper:
            self._helper(ctx, "ssh.authorized_keys",
                         {"user": "ubuntu", "keys": ["not-a-key"],
                          "backup_name":
                              "2026-12-11-000000-ssh-keys-r11-test",
                          "root": str(ctx.root)})
        self.assertEqual(l3.exception.validator, "public_key_line")
        self.assertEqual(helper.exception.validator,
                         "authorized_keys_lines")
        self.assertEqual(l3.exception.reason, helper.exception.reason)
        self.assertIn("公钥行格式应为", l3.exception.reason)

    def test_backup_name_parity_via_helper(self):
        ctx = make_ctx()
        with self.assertRaises(ChainValidationError) as caught:
            self._helper(ctx, "sshd.config",
                         {"settings": {"MaxAuthTries": "3"},
                          "backup_name": "bad-name",
                          "root": str(ctx.root)})
        self.assertEqual(caught.exception.validator, "backup_name")


if __name__ == "__main__":
    unittest.main()
