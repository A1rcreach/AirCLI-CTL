"""Phase 7：分层产品重构（设计 docs/ARCHITECTURE-ssh-systemd.md §9）。

按层组织：L2（领域/SPI）→ L1（插件）→ L3（用例）→ L4（界面）。
每层的用例只测本层的东西：L2 用纯函数与 fake 实现，不碰操作系统、
不调特权 helper、不跑 systemctl。
"""
import unittest

from airctl_pkg.domain import service as service_domain
from airctl_pkg.domain import ssh as ssh_domain
from airctl_pkg.domain import user as user_domain


class TestUserCoreModel(unittest.TestCase):
    """L2：User 核心模型（domain/user.py）——策略表与记录。"""

    def test_user_policy_table(self):
        self.assertEqual(user_domain.user_policy("ubuntu")[0], True)
        self.assertEqual(user_domain.user_policy("ops")[0], False)
        self.assertEqual(user_domain.user_policy("opc")[0], True)
        self.assertEqual(user_domain.user_policy("root")[0], True)
        allowed, policy = user_domain.user_policy("someone-new")
        self.assertTrue(allowed)
        self.assertIn("待用户确认", policy)

    def test_user_record_round_trip_keeps_json_shape(self):
        record = user_domain.UserRecord(
            name="ubuntu", uid=1001, home="/home/ubuntu", shell="/bin/bash",
            managed=True, login_allowed=True, policy="登录用户",
            keys=[], key_count=0, note="")
        data = record.as_dict()
        self.assertEqual(data["name"], "ubuntu")
        self.assertEqual(data["auth_methods"], ["ssh"])
        restored = user_domain.UserRecord.from_dict(data)
        self.assertEqual(restored.name, "ubuntu")
        self.assertEqual(restored.auth_methods, ["ssh"])

    def test_user_record_from_dict_without_auth_methods_defaults_to_ssh(self):
        raw = {"name": "ops", "uid": 1002, "home": "/aircreach",
               "shell": "/bin/bash", "managed": True,
               "login_allowed": False, "policy": "不登录", "keys": [],
               "key_count": 0, "note": ""}
        record = user_domain.UserRecord.from_dict(raw)
        self.assertEqual(record.auth_methods, ["ssh"])

    def test_user_section_round_trip(self):
        section = user_domain.UserSection(users=[
            user_domain.UserRecord(name="ubuntu", uid=1001,
                                   home="/home/ubuntu", managed=True)],
            sshd={"port": 22})
        back = user_domain.UserSection.from_dict(section.as_dict())
        self.assertEqual(back.find_user("ubuntu").uid, 1001)
        self.assertEqual(back.sshd["port"], 22)
        self.assertIsNone(user_domain.UserSection.from_dict(None).find_user("x"))


class TestAuthPluginSPI(unittest.TestCase):
    """L2：AuthPlugin SPI——接口定义与注册表。"""

    def test_auth_plugin_is_a_protocol(self):
        self.assertTrue(isinstance(user_domain.AuthPlugin, type))

    def test_register_and_get_fake_plugin(self):
        class FakePlugin:
            name = "fake-test"

            def list_credentials(self, ctx, user):
                return []

            def read_key_lines(self, ctx, user):
                return []

            def write_key_lines(self, ctx, user, lines, backup_name):
                return {}

            def read_sshd(self, ctx):
                return {}

            def read_drop_in(self, ctx):
                return {}

            def read_pins(self, ctx):
                return {"pins": []}

            def write_sshd_settings(self, ctx, settings, backup_name):
                return {}

        user_domain.register_auth_plugin(FakePlugin())
        self.assertIs(user_domain.get_auth_plugin("fake-test").name,
                      "fake-test")
        self.assertIn("fake-test", user_domain.list_auth_plugins())

    def test_get_unregistered_plugin_refuses(self):
        with self.assertRaises(Exception):
            user_domain.get_auth_plugin("no-such-plugin")

    def test_auth_credential_origin_is_added_by(self):
        cred = user_domain.AuthCredential(
            fingerprint="SHA256:" + "A" * 43, added_by="airctl")
        self.assertEqual(cred.origin, "airctl")
        self.assertEqual(cred.status, "active")


class TestLifecycleBackendSPI(unittest.TestCase):
    """L2：LifecycleBackend SPI 与生命周期状态机。"""

    def test_lifecycle_backend_is_a_protocol(self):
        self.assertTrue(isinstance(service_domain.LifecycleBackend, type))

    def test_register_and_get_fake_backend(self):
        class FakeBackend:
            def install(self, spec):
                return {}

            def start(self, name, mode="replace"):
                return {}

            def stop(self, name, mode="replace"):
                return {}

            def restart(self, name, mode="replace"):
                return {}

            def status(self, name):
                return {}

            def disable(self, name):
                return {}

            def remove(self, name):
                return {}

            def logs(self, name, lines=50, since=None):
                return {}

        service_domain.register_lifecycle_backend("fake-test", FakeBackend())
        backend = service_domain.get_lifecycle_backend("fake-test")
        self.assertIsInstance(backend, service_domain.LifecycleBackend)
        self.assertIn("fake-test", service_domain.list_lifecycle_backends())

    def test_get_unregistered_backend_refuses(self):
        with self.assertRaises(Exception):
            service_domain.get_lifecycle_backend("no-such-backend")

    def test_lifecycle_transitions(self):
        self.assertTrue(service_domain.can_transition("installed", "start"))
        self.assertTrue(service_domain.can_transition("active", "stop"))
        self.assertTrue(service_domain.can_transition("active", "restart"))
        self.assertTrue(service_domain.can_transition("prepared", "install"))
        self.assertFalse(service_domain.can_transition("installed", "stop"))
        self.assertFalse(service_domain.can_transition("prepared", "start"))
        self.assertFalse(service_domain.can_transition("active", "install"))

    def test_validate_transition_rejects_illegal(self):
        with self.assertRaises(Exception):
            service_domain.validate_transition("installed", "stop")
        with self.assertRaises(Exception):
            service_domain.validate_transition("active", "explode")
        service_domain.validate_transition("stopped", "start")


class TestWorkerDirRules(unittest.TestCase):
    """L2：Q6 worker-dir 纯函数（domain/service.py）。"""

    def test_default_worker_dir(self):
        self.assertEqual(service_domain.DEFAULT_WORKER_DIR,
                         "/aircreach/workspace")

    def test_effective_worker_dir_prefers_record_value(self):
        class Record:
            worker_dir = "/srv/work"

        self.assertEqual(service_domain.effective_worker_dir(Record()),
                         "/srv/work")

    def test_effective_worker_dir_falls_back_to_default(self):
        class Record:
            worker_dir = ""

        self.assertEqual(service_domain.effective_worker_dir(Record()),
                         "/aircreach/workspace")
        self.assertEqual(service_domain.effective_worker_dir(""),
                         "/aircreach/workspace")
        self.assertEqual(service_domain.effective_worker_dir("/x/y"), "/x/y")

    def test_apply_worker_dir_replaces_existing_flag(self):
        argv = ("/bin/worker", "start", "--worker-dir", "/old",
                "--wait")
        self.assertEqual(
            service_domain.apply_worker_dir_to_argv(argv, "/new/dir"),
            ("/bin/worker", "start", "--worker-dir", "/new/dir", "--wait"))

    def test_apply_worker_dir_appends_when_missing(self):
        argv = ("/bin/worker", "start", "--wait")
        self.assertEqual(
            service_domain.apply_worker_dir_to_argv(argv, "/aircreach/workspace"),
            ("/bin/worker", "start", "--wait", "--worker-dir",
             "/aircreach/workspace"))

    def test_apply_worker_dir_empty_argv_stays_empty(self):
        self.assertEqual(
            service_domain.apply_worker_dir_to_argv((), "/aircreach/workspace"),
            ())

    def test_apply_worker_dir_rejects_relative(self):
        with self.assertRaises(Exception):
            service_domain.apply_worker_dir_to_argv(
                ("/bin/worker",), "relative/path")
        with self.assertRaises(Exception):
            service_domain.apply_worker_dir_to_argv(
                ("/bin/worker", "--worker-dir"), "/x")


class TestSshdPinDetection(unittest.TestCase):
    """L2：Q5 改前锁定检测纯函数（domain/ssh.py）。"""

    def test_parse_pinned_only_takes_managed_first_wins(self):
        text = (
            "# comment\n"
            "PasswordAuthentication no\n"
            "Port 2222\n"
            "PasswordAuthentication yes\n"
            "SomeOtherSetting whatever\n"
            "Banner /etc/issue\n")
        pinned = ssh_domain.parse_sshd_conf_pinned(text)
        self.assertEqual(pinned["passwordauthentication"], "no")
        self.assertEqual(pinned["port"], "2222")
        self.assertNotIn("someothersetting", pinned)
        self.assertNotIn("banner", pinned)

    def test_find_pinning_file_names_earlier_file(self):
        pins = [
            {"file": "60-cloudimg-settings.conf",
             "settings": {"passwordauthentication": "no"}},
            {"file": "99-airctl.conf",
             "settings": {"passwordauthentication": "yes"}},
        ]
        found = ssh_domain.find_pinning_file(
            pins, "PasswordAuthentication", "yes")
        self.assertEqual(found, ("60-cloudimg-settings.conf", "no"))

    def test_find_pinning_file_ignores_same_value_and_own_drop_in(self):
        pins = [
            {"file": "60-cloudimg-settings.conf",
             "settings": {"passwordauthentication": "yes"}},
            {"file": "99-airctl.conf",
             "settings": {"passwordauthentication": "no"}},
        ]
        self.assertIsNone(ssh_domain.find_pinning_file(
            pins, "PasswordAuthentication", "yes"))
        self.assertIsNone(ssh_domain.find_pinning_file(
            pins, "ClientAliveInterval", "0"))


class TestKeyInfoDisplay(unittest.TestCase):
    """L2：Q3 密钥信息纯函数（domain/ssh.py）。"""

    def _key(self, **overrides):
        data = {
            "name": "k", "fingerprint": "SHA256:" + "B" * 43,
            "type": "ssh-ed25519", "comment": "k", "public_key": "",
            "options": "", "added_at": "2026-12-10T12:00:00+00:00",
            "added_by": "airctl", "purpose": "", "status": "active",
            "expires_at": None, "last_seen_at": None,
            "last_seen_from": None,
        }
        data.update(overrides)
        return data

    def test_key_info_shows_added_at_origin_status(self):
        info = ssh_domain.key_info_display(self._key())
        self.assertEqual(info["added_at"], "2026-12-10T12:00:00+00:00")
        self.assertEqual(info["origin"], "airctl")
        self.assertEqual(info["status"], "active")

    def test_key_info_last_seen_unknown_when_not_verbose(self):
        info = ssh_domain.key_info_display(self._key(), loglevel="INFO")
        self.assertIn("unknown", info["last_seen"])
        self.assertIn("VERBOSE", info["last_seen"])

    def test_key_info_last_seen_shown_when_recorded(self):
        info = ssh_domain.key_info_display(self._key(
            last_seen_at="2026-12-10T13:00:00+00:00",
            last_seen_from="198.19.0.1"), loglevel="INFO")
        self.assertIn("2026-12-10T13:00:00+00:00", info["last_seen"])
        self.assertIn("198.19.0.1", info["last_seen"])


if __name__ == "__main__":
    unittest.main()


class TestSshAuthPlugin(unittest.TestCase):
    """L1：SSH 认证插件——唯一拼 ssh.*/sshd.* 特权请求的地方。"""

    def setUp(self):
        from unittest import mock
        self.mock = mock
        from airctl_pkg.plugins.ssh import SshAuthPlugin
        self.plugin = SshAuthPlugin()

    def test_plugin_name_and_interface(self):
        self.assertEqual(self.plugin.name, "ssh")
        self.assertIsInstance(self.plugin, user_domain.AuthPlugin)

    def test_list_credentials_calls_read_keys_only(self):
        ctx = object()
        with self.mock.patch(
                "airctl_pkg.plugins.ssh.privileges.request_privileged",
                return_value={"keys": [
                    {"fingerprint": "SHA256:" + "C" * 43,
                     "type": "ssh-ed25519", "comment": "k"}]}) as req:
            creds = self.plugin.list_credentials(ctx, "ubuntu")
        req.assert_called_once_with(ctx, "ssh.read_keys", {"user": "ubuntu"})
        self.assertEqual(len(creds), 1)
        self.assertEqual(creds[0].fingerprint, "SHA256:" + "C" * 43)
        self.assertEqual(creds[0].status, "active")

    def test_write_key_lines_passes_exact_payload(self):
        ctx = object()
        with self.mock.patch(
                "airctl_pkg.plugins.ssh.privileges.request_privileged",
                return_value={"fingerprints": []}) as req:
            self.plugin.write_key_lines(ctx, "ubuntu", ["k1"],
                                        "2026-12-10-000000-ssh-keys-add")
        req.assert_called_once_with(
            ctx, "ssh.authorized_keys",
            {"user": "ubuntu", "keys": ["k1"],
             "backup_name": "2026-12-10-000000-ssh-keys-add",
             "confirm_root": False})

    def test_read_pins_calls_sshd_pins(self):
        ctx = object()
        with self.mock.patch(
                "airctl_pkg.plugins.ssh.privileges.request_privileged",
                return_value={"pins": []}) as req:
            result = self.plugin.read_pins(ctx)
        req.assert_called_once_with(ctx, "sshd.pins", {})
        self.assertEqual(result, {"pins": []})


class TestSystemdBackendPlugin(unittest.TestCase):
    """L1：systemd 后端插件——实现 LifecycleBackend，旧路径已断。"""

    def test_backend_implements_spi(self):
        from airctl_pkg.plugins.systemd import SystemdBackend
        backend = SystemdBackend.__new__(SystemdBackend)
        self.assertIsInstance(backend, service_domain.LifecycleBackend)

    def test_old_platform_systemd_path_is_gone(self):
        import importlib
        with self.assertRaises(ImportError):
            importlib.import_module("airctl_pkg.platform.systemd")

    def test_remove_external_rejects_managed_and_bad_names(self):
        from airctl_pkg.plugins.systemd import SystemdBackend
        backend = SystemdBackend.__new__(SystemdBackend)
        with self.assertRaises(Exception):
            backend.remove_external("airctl-cursor.service", "x")
        with self.assertRaises(Exception):
            backend.remove_external("../evil.service", "x")
        with self.assertRaises(Exception):
            backend.remove_external("komari-agent.service", "")

    def test_render_unit_unchanged_after_move(self):
        from airctl_pkg.domain.service_spec import ServiceSpec
        from airctl_pkg.plugins import systemd as systemd_plugin
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "svc"
            target.mkdir()
            spec = ServiceSpec(name="svc", target=str(target), user="ops",
                               group="ops",
                               exec_start=("/bin/true",))
            text = systemd_plugin.render_unit(spec)
        self.assertIn("ExecStart=", text)
        self.assertIn("Restart=on-failure", text)


class TestPrivilegedPinsAction(unittest.TestCase):
    """L1：特权 sshd.pins——payload 校验（root 侧 happy path 走 live 验证）。"""

    def _ctx(self):
        base = Path(tempfile.mkdtemp()).absolute()
        root = base / "aircreach"
        root.mkdir(parents=True, exist_ok=True)
        return Context(root=root, user="ops", group="ops",
                       command_name="airctl", pkg_dir=base)

    def test_sshd_pins_rejects_payload(self):
        from unittest import mock
        from airctl_pkg.platform import privileged_ops
        ctx = self._ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0):
            with self.assertRaises(Exception):
                privileged_ops.dispatch(
                    ctx, {"action": "sshd.pins",
                          "payload": {"x": 1, "root": str(ctx.root)}})

    def test_systemd_action_allows_remove_external_keys(self):
        # 只测 allowlist 放行到 dispatch_as_root（root 侧再校验）：
        # 用非法 unit 名让 root 侧拒绝，证明请求已透过 allowlist。
        # 内层请求同样带显式 root（Phase 8），root 校验先通过才到 unit 校验。
        from unittest import mock
        from airctl_pkg.platform import privileged_ops
        ctx = self._ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0):
            with self.assertRaises(Exception) as caught:
                privileged_ops.dispatch(ctx, {"action": "systemd", "payload": {
                    "action": "remove_external", "unit": "not a unit",
                    "backup_name": "2026-12-10-000000-systemd-adopt-x",
                    "root": str(ctx.root)}})
            self.assertNotIn("未知字段", str(caught.exception))
            self.assertIn("unit 名无效", str(caught.exception))


# ---------------------------------------------------------------------------
# L3：用例层——auth-gate、收编、Q5、Q6、Q3、UserService、ServiceManager
# ---------------------------------------------------------------------------
import tempfile
from pathlib import Path
from unittest import mock

from airctl_pkg.domain import systemd_units as units_domain
from airctl_pkg.domain.service_spec import ServiceSpec
from airctl_pkg.domain.errors import ServiceManagerError, ValidationError
from airctl_pkg.domain.context import Context
from airctl_pkg.platform import manifest_store as manifest_mod
from airctl_pkg.services import (registration, service_adoption,
                                 service_auth, service_manager, sshd_config,
                                 ssh_keys, user as user_service_mod)
from airctl_pkg.plugins import systemd as systemd_plugin


def _make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


class FakeLifecycleBackend:
    """L3 测试替身：记录调用，不碰 systemctl。"""

    def __init__(self):
        self.calls = []
        self.installed = {}

    def install(self, spec):
        self.calls.append(("install", spec.name))
        self.installed[spec.name] = spec
        return {"unit": spec.unit_name, "state": "enabled"}

    def start(self, name, mode="replace"):
        self.calls.append(("start", name))
        return {"unit": f"airctl-{name}.service", "state": "start",
                "mode": mode, "job_result": "done"}

    def stop(self, name, mode="replace"):
        self.calls.append(("stop", name))
        return {"unit": f"airctl-{name}.service", "state": "stop",
                "mode": mode, "job_result": "done"}

    def restart(self, name, mode="replace"):
        self.calls.append(("restart", name))
        return {"unit": f"airctl-{name}.service", "state": "restart",
                "mode": mode, "job_result": "done"}

    def status(self, name):
        self.calls.append(("status", name))
        return {"unit": f"airctl-{name}.service", "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running",
                "NRestarts": "0", "MainPID": "1234"}

    def disable(self, name):
        self.calls.append(("disable", name))
        return {"unit": f"airctl-{name}.service", "state": "disabled"}

    def remove(self, name):
        self.calls.append(("remove", name))
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def logs(self, name, lines=50, since=None):
        self.calls.append(("logs", name))
        return {"unit": f"airctl-{name}.service", "lines": "", "count": 0}


class TestAuthGateInAddPath(unittest.TestCase):
    """L3：auth-gate 在 `airctl add` 路径（Phase 7 缺口修复）。"""

    def test_apply_refuses_failing_auth_check_before_any_write(self):
        ctx = _make_ctx()
        plan = registration.discover(
            ctx, "worker", kind="server",
            exec_start=("/bin/sleep", "infinity"),
            auth_check=("/bin/false",))
        with self.assertRaises(ServiceManagerError):
            registration.apply(ctx, plan)
        # 骨架目录都没建、清单里没有这条记录。
        self.assertFalse((ctx.root / "server" / "worker").exists())
        self.assertEqual(manifest_mod.load_manifest(ctx), [])

    def test_apply_with_passing_auth_check_reaches_install(self):
        import grp
        import os
        from airctl_pkg.platform import privileged_ops as privileged_ops_mod
        from airctl_pkg.platform import privileges as privileges_mod
        ctx = _make_ctx()
        plan = registration.discover(
            ctx, "worker", kind="server",
            exec_start=("/bin/sleep", "infinity"),
            auth_check=("/bin/true",))
        backend = FakeLifecycleBackend()
        # 沙箱里没有 ops 组：让组名解析走当前组（与 test_domain 同款做法）。
        fake_group = grp.struct_group(("ops", "x", os.getegid(), []))
        patcher = mock.patch.object(grp, "getgrnam",
                                    return_value=fake_group)
        patcher.start()
        self.addCleanup(patcher.stop)
        manager = service_manager.ServiceManager(ctx, adapter=backend)
        # Phase 8：不再把骨架创建桩掉。非 root 下 create_skeleton 走
        # 特权 helper；这里把“特权传输”换成测试专用 in-process 入口
        # （同一份 helper 代码、临时配置根、不走 sudo）：骨架真实建在
        # 临时 ctx 内，不再建到真实 /aircreach/server 下（设计 §9.8
        # 第 5 条的缺口就此关闭）。生产上这条路由是 sudo + _privileged，
        # 协议本身（客户端带 root、root 侧校验）由 test_phase8 覆盖。
        def _in_process_transport(call_ctx, action, payload):
            request = {"action": action,
                       "payload": {**payload, "root": str(call_ctx.root)}}
            return privileged_ops_mod.dispatch_in_process(call_ctx, request)

        with mock.patch.object(privileges_mod, "request_privileged",
                               side_effect=_in_process_transport):
            # install 内部用 backend.status 做 active 核对；fake 已返回 active。
            with mock.patch.object(service_manager, "ServiceManager",
                                   return_value=manager):
                result = registration.apply(ctx, plan)
        self.assertEqual(result["unit"], "airctl-worker.service")
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].status, "active")
        # 骨架真实建在临时根内，且真实树上没有多出 server/worker。
        self.assertTrue((ctx.root / "server" / "worker").is_dir())
        self.assertFalse(Path("/aircreach/server/worker").exists())

    def test_service_auth_rejects_not_logged_in_output(self):
        with self.assertRaises(ServiceManagerError):
            service_auth.check_service_auth(
                ("/bin/echo", "Not logged in"), "worker")


class TestServiceManagerGuards(unittest.TestCase):
    """L3：ServiceManager 的状态机守卫与秘密守卫。"""

    def _record(self, ctx, name="worker", status="prepared",
                exec_start=("/bin/sleep", "infinity"), secret=False,
                service_unit=""):
        target = ctx.root / "server" / name
        target.mkdir(parents=True, exist_ok=True)
        manifest_mod.record(ctx, name, "server", "service", target,
                            exec_start=list(exec_start), user="ops",
                            group="ops", exec_start_has_secret=secret,
                            service_unit=service_unit,
                            status=status)
        return target

    def test_install_refuses_record_with_secret_argv(self):
        ctx = _make_ctx()
        self._record(ctx, secret=True)
        manager = service_manager.ServiceManager(
            ctx, adapter=FakeLifecycleBackend())
        with self.assertRaises(ServiceManagerError) as caught:
            manager.install("worker")
        self.assertIn("adopt", str(caught.exception))

    def test_illegal_transition_refused(self):
        ctx = _make_ctx()
        self._record(ctx, status="prepared",
                     service_unit="airctl-worker.service")
        manager = service_manager.ServiceManager(
            ctx, adapter=FakeLifecycleBackend())
        with self.assertRaises(ValidationError):
            manager.start("worker")

    def test_install_persists_environment(self):
        ctx = _make_ctx()
        self._record(ctx)
        records = manifest_mod.load_manifest(ctx)
        records[0].environment = {"GODEBUG": "disablethp=1"}
        manifest_mod.save_manifest(ctx, records)
        backend = FakeLifecycleBackend()
        manager = service_manager.ServiceManager(ctx, adapter=backend)
        manager.install("worker")
        spec = backend.installed["worker"]
        self.assertEqual(spec.environment, {"GODEBUG": "disablethp=1"})
        self.assertEqual(manifest_mod.load_manifest(ctx)[0].environment,
                         {"GODEBUG": "disablethp=1"})


class TestEnvironmentRender(unittest.TestCase):
    """L3/L1：ServiceSpec.environment 渲染与秘密键名拒绝。"""

    def test_render_unit_emits_environment_lines(self):
        target = Path(tempfile.mkdtemp()) / "worker"
        target.mkdir(parents=True, exist_ok=True)
        spec = ServiceSpec(name="worker", target=str(target), user="ops",
                           group="ops", directories=(),
                           exec_start=("/bin/sleep", "infinity"),
                           working_directory=".",
                           environment_paths={},
                           environment={"GODEBUG": "disablethp=1"})
        text = systemd_plugin.render_unit(spec)
        self.assertIn('Environment=GODEBUG="disablethp=1"', text)

    def test_environment_rejects_secret_like_keys(self):
        with self.assertRaises(ValidationError):
            ServiceSpec(name="worker", target="/tmp/x", user="ops",
                        group="ops", directories=(),
                        exec_start=("/bin/sleep", "infinity"),
                        working_directory=".",
                        environment_paths={},
                        environment={"API_TOKEN": "xxx"})


class TestUnitParsingForAdoption(unittest.TestCase):
    """L2/L3：收编用的 unit 解析与秘密启发式。"""

    def test_parse_unit_service_section(self):
        text = ("[Unit]\nDescription=x\n\n[Service]\n"
                "ExecStart=/x/agent -e http://127.0.0.1:25774 -t SECRET\n"
                "WorkingDirectory=/x\nUser=ops\nRestart=always\n"
                'Environment="GODEBUG=disablethp=1"\n'
                "[Install]\nWantedBy=multi-user.target\n")
        parsed = units_domain.parse_unit_service_section(text)
        self.assertEqual(parsed["exec_start"],
                         ("/x/agent", "-e", "http://127.0.0.1:25774",
                          "-t", "SECRET"))
        self.assertEqual(parsed["user"], "ops")
        self.assertEqual(parsed["restart"], "always")
        self.assertEqual(parsed["environment"],
                         {"GODEBUG": "disablethp=1"})

    def test_exec_start_has_secret_flags(self):
        self.assertTrue(units_domain.exec_start_has_secret(
            ("/x/agent", "-t", "abc")))
        self.assertTrue(units_domain.exec_start_has_secret(
            ("/x/agent", "--token=abc")))
        self.assertFalse(units_domain.exec_start_has_secret(
            ("/x/agent", "-e", "http://127.0.0.1:25774")))


class FakeAdoptionBackend(FakeLifecycleBackend):
    """收编 staging 替身：live unit 含 -t 秘密参数（假值）。

    WorkingDirectory 取测试 ctx 的真实目标目录（与清单 target 一致，
    与生产环境 komari-agent 的 /aircreach/server/komari-agent 同理）。
    """

    def __init__(self, ctx=None):
        super().__init__()
        self.removed = []
        self.restored = []
        self.ctx = ctx

    @property
    def live_unit(self):
        working = (str(self.ctx.root / "server" / "komari-agent")
                   if self.ctx is not None
                   else "/aircreach/server/komari-agent")
        return ("[Service]\n"
                "ExecStart=/aircreach/server/komari-agent/app/agent "
                "-e http://127.0.0.1:25774 -t FAKE-TOKEN-FOR-TEST-ONLY\n"
                f"WorkingDirectory={working}\n"
                'Environment="GODEBUG=disablethp=1"\n'
                "Restart=always\nUser=ops\n")

    def show_unit(self, unit):
        return {"unit": unit, "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running",
                "MainPID": "19836", "NRestarts": "0"}

    def read_unit(self, unit):
        return {"unit": unit, "content": self.live_unit}

    def remove_external(self, unit, backup_name):
        self.removed.append((unit, backup_name))
        return {"unit": unit, "state": "removed", "backup": backup_name}

    def restore_external(self, unit, backup_name, start=False):
        self.restored.append((unit, backup_name, start))
        return {"unit": unit, "state": "restored", "started": start,
                "already_restored": False}


class TestAdoptionMigration(unittest.TestCase):
    """L3：收编迁移（staging，fake 后端 + 临时清单）。"""

    def _komari_ctx(self):
        ctx = _make_ctx()
        target = ctx.root / "server" / "komari-agent"
        target.mkdir(parents=True, exist_ok=True)
        manifest_mod.record(
            ctx, "komari-agent", "server", "server", target,
            exec_start=["/aircreach/server/komari-agent/app/agent",
                        "-e", "http://127.0.0.1:25774"],
            user="ops", group="ops",
            service_unit="komari-agent.service", unit_origin="external",
            unit_hash="oldhash", restart="on-failure", status="installed",
            paths=["/etc/systemd/system/komari-agent.service"])
        return ctx

    def test_adopt_requires_yes(self):
        ctx = self._komari_ctx()
        with self.assertRaises(ServiceManagerError) as caught:
            service_adoption.adopt_external_unit(
                ctx, "komari-agent", backend=FakeAdoptionBackend(ctx))
        self.assertIn("--yes", str(caught.exception))
        self.assertEqual(
            manifest_mod.load_manifest(ctx)[0].unit_origin, "external")

    def test_adopt_migrates_external_to_managed(self):
        ctx = self._komari_ctx()
        backend = FakeAdoptionBackend(ctx)
        result = service_adoption.adopt_external_unit(
            ctx, "komari-agent", backend=backend, yes=True)
        self.assertEqual(result["old_unit"], "komari-agent.service")
        self.assertEqual(result["new_unit"], "airctl-komari-agent.service")
        self.assertEqual(result["before"]["main_pid"], "19836")
        self.assertEqual(result["after"]["active_state"], "active")
        self.assertTrue(result["exec_start_has_secret"])
        self.assertEqual(result["restart"], "always")
        self.assertEqual(result["environment"],
                         {"GODEBUG": "disablethp=1"})
        # 备份名符合特权侧的 adopt 命名规则。
        self.assertRegex(result["backup"],
                         r"^\d{4}-\d{2}-\d{2}-\d{6}-systemd-adopt-komari-agent$")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "airctl-komari-agent.service")
        self.assertEqual(record.unit_origin, "managed")
        self.assertEqual(record.restart, "always")
        self.assertEqual(record.environment, {"GODEBUG": "disablethp=1"})
        self.assertTrue(record.exec_start_has_secret)
        self.assertEqual(record.status, "active")
        # 清单 exec_start 仍是非秘密前缀，秘密没进清单。
        self.assertNotIn("-t", record.exec_start)
        self.assertIn("/etc/systemd/system/airctl-komari-agent.service",
                      record.paths)

    def test_adopt_refuses_when_manifest_drifted_from_live(self):
        ctx = self._komari_ctx()
        records = manifest_mod.load_manifest(ctx)
        records[0].exec_start = ["/other/agent", "-e", "http://x"]
        manifest_mod.save_manifest(ctx, records)
        with self.assertRaises(ServiceManagerError) as caught:
            service_adoption.adopt_external_unit(
                ctx, "komari-agent", backend=FakeAdoptionBackend(ctx),
                yes=True)
        self.assertIn("对不上", str(caught.exception))

    def test_adopt_refuses_already_managed(self):
        ctx = self._komari_ctx()
        records = manifest_mod.load_manifest(ctx)
        records[0].service_unit = "airctl-komari-agent.service"
        manifest_mod.save_manifest(ctx, records)
        from airctl_pkg.domain.errors import StorageError
        with self.assertRaises(StorageError):
            service_adoption.adopt_external_unit(
                ctx, "komari-agent", backend=FakeAdoptionBackend(ctx),
                yes=True)


class FakeSshPlugin:
    """Q5 / Q3 / UserService 测试替身。"""

    def __init__(self, pins=None, loglevel="INFO"):
        self.pins = pins or []
        self.loglevel = loglevel
        self.written = []

    def list_credentials(self, ctx, user):
        return []

    def read_key_lines(self, ctx, user):
        return []

    def write_key_lines(self, ctx, user, lines, backup_name,
                        confirm_root=False):
        self.written.append((user, lines))
        return {"fingerprints": []}

    def read_sshd(self, ctx):
        return {"config_valid": True, "config_hash": "abc",
                "config_sources": [],
                "effective": {"passwordauthentication": "no",
                              "loglevel": self.loglevel},
                "managed": {"passwordauthentication": "no"}}

    def read_drop_in(self, ctx):
        return {"settings": {}}

    def read_pins(self, ctx):
        return {"pins": self.pins}

    def write_sshd_settings(self, ctx, settings, backup_name):
        self.written.append((settings, backup_name))
        return {"managed": dict(settings), "config_valid": True,
                "config_hash": "abc", "config_sources": []}


class TestQ5PreChangeDetection(unittest.TestCase):
    """L3：Q5——`ssh config set` 写前查更早 drop-in 的锁定。"""

    def _ctx_with_section(self):
        ctx = _make_ctx()
        section = user_service_mod.user_domain.UserSection(users=[], sshd={})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        return ctx

    def test_set_refused_when_pinned_to_other_value(self):
        ctx = self._ctx_with_section()
        plugin = FakeSshPlugin(pins=[{
            "file": "60-cloudimg-settings.conf",
            "settings": {"passwordauthentication": "no"}}])
        with self.assertRaises(ValidationError) as caught:
            sshd_config.set_config(ctx, "PasswordAuthentication", "yes",
                                   yes=True, plugin=plugin)
        self.assertIn("60-cloudimg-settings.conf", str(caught.exception))
        self.assertEqual(plugin.written, [])

    def test_set_skipped_when_pinned_to_same_value(self):
        ctx = self._ctx_with_section()
        plugin = FakeSshPlugin(pins=[{
            "file": "60-cloudimg-settings.conf",
            "settings": {"passwordauthentication": "no"}}])
        result = sshd_config.set_config(ctx, "PasswordAuthentication", "no",
                                        yes=True, plugin=plugin)
        self.assertEqual(result["changed"], False)
        self.assertEqual(plugin.written, [])


class TestQ6WorkerDirPerRecord(unittest.TestCase):
    """L3：Q6——worker-dir 是每记录字段，不是全局硬编码。"""

    def test_discover_applies_worker_dir_to_exec_start(self):
        ctx = _make_ctx()
        plan = registration.discover(
            ctx, "worker", kind="agents",
            exec_start=("/aircreach/agents/cursor/cursor", "status"),
            worker_dir="/aircreach/workspace/custom")
        self.assertEqual(plan["spec"].worker_dir,
                         "/aircreach/workspace/custom")
        self.assertIn("--worker-dir", plan["spec"].exec_start)
        self.assertIn("/aircreach/workspace/custom",
                      plan["spec"].exec_start)

    def test_record_worker_dir_round_trip_and_default(self):
        ctx = _make_ctx()
        target = ctx.root / "agents" / "cursor"
        target.mkdir(parents=True, exist_ok=True)
        manifest_mod.record(ctx, "cursor", "agents", "service", target,
                            exec_start=["/aircreach/agents/cursor/cursor",
                                        "status"],
                            worker_dir="/aircreach/workspace",
                            status="installed")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.worker_dir, "/aircreach/workspace")
        self.assertEqual(service_domain.effective_worker_dir(record),
                         "/aircreach/workspace")
        # 未显式设置的记录生效值回落到默认值。
        record.worker_dir = ""
        self.assertEqual(service_domain.effective_worker_dir(record),
                         service_domain.DEFAULT_WORKER_DIR)


class TestQ3KeyInfoInList(unittest.TestCase):
    """L3：Q3——`ssh list` 每把 key 标出 added_at / origin / last_seen。"""

    def test_list_shows_key_info_and_unknown_last_seen(self):
        ctx = _make_ctx()
        key = ssh_domain.SshKeyRecord(
            name="muse-aircreach-ubuntu",
            fingerprint="SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg",
            type="ssh-ed25519", comment="muse-aircreach-ubuntu",
            public_key=("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOKljA6/L2GJ5vCx4nmKDEG2v7"
                        "TEAyEFqGmOGKa6Jw2R muse-aircreach-ubuntu"),
            added_at="2026-12-09T05:00:00+00:00",
            added_by="user-paste", purpose="Muse 直连 SSH",
            status="active")
        section = user_service_mod.user_domain.UserSection(users=[
            user_service_mod.user_domain.UserRecord(
                name="ubuntu", uid=1001, home="/home/ubuntu",
                shell="/bin/bash", managed=True, login_allowed=True,
                policy="登录用户", keys=[key], key_count=1, note="")],
            sshd={"port": 22})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        snapshot = {
            "users": [{"name": "ubuntu", "uid": 1001,
                       "home": "/home/ubuntu", "shell": "/bin/bash",
                       "managed": True, "authorized_keys_exists": True,
                       "key_count": 1, "note": "",
                       "keys": [{"fingerprint": key.fingerprint,
                                 "type": "ssh-ed25519",
                                 "comment": "muse-aircreach-ubuntu"}]}],
            "sshd": {"port": 22, "loglevel": "INFO"}, "complete": True,
            "drift": []}
        with mock.patch.object(ssh_keys.ssh_discovery, "discover",
                               return_value=(snapshot, [], [])):
            lines = ssh_keys.list_ssh(ctx)
        text = "\n".join(lines)
        self.assertIn("added_at=2026-12-09T05:00:00+00:00", text)
        self.assertIn("origin=user-paste", text)
        self.assertIn("status=active", text)
        # LogLevel 不是 VERBOSE：last_seen 如实报 unknown 并说明原因，不编造。
        self.assertIn("unknown（sshd LogLevel 不是 VERBOSE）", text)


class TestUserServiceFacade(unittest.TestCase):
    """L3：UserService 门面——经 fake 插件，不碰特权 helper。"""

    def test_policy_and_list_through_fake_plugin(self):
        ctx = _make_ctx()
        service = user_service_mod.UserService(
            ctx, plugin=FakeSshPlugin())
        allowed, _policy = service.policy("ubuntu")
        self.assertTrue(allowed)
        allowed, _policy = service.policy("ops")
        self.assertFalse(allowed)

    def test_set_config_through_facade_uses_plugin(self):
        ctx = _make_ctx()
        section = user_service_mod.user_domain.UserSection(users=[], sshd={})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        plugin = FakeSshPlugin()
        service = user_service_mod.UserService(ctx, plugin=plugin)
        service.set_config("ClientAliveInterval", "0", yes=True)
        self.assertTrue(plugin.written)


class TestShowUnitClientValidation(unittest.TestCase):
    """L1：show_unit 客户端校验（非法 unit 名直接拒绝）。"""

    def test_show_unit_rejects_bad_name(self):
        ctx = _make_ctx()
        backend = systemd_plugin.SystemdBackend(ctx)
        with self.assertRaises(ValidationError):
            backend.show_unit("not a unit")
        with self.assertRaises(ValidationError):
            backend.remove_external("airctl-x.service", "2026-12-10-000000-systemd-adopt-x")
