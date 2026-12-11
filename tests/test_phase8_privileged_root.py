"""Phase 8：特权 helper 信任边界——显式 root（设计 docs/ARCHITECTURE-ssh-systemd.md §9.9）。

根治 §9.8 第 5 条的缺口：特权请求以前不带根目录，helper 永远按
隐式真实根（/aircreach）解析相对路径——调用方以为在临时根上操作，
root 侧却写到了真实树（confused deputy）。现在每个特权请求 payload
必须显式带 `root`，root 侧在任何写操作之前校验它（绝对路径、真实
目录、无符号链接组件、等于 helper 自身配置的根），缺失/不一致一律
拒绝，不静默默认；旧请求（不带 root）直接断掉，不留兼容。

本文件只测特权边界本身；生产调用链（sudo + _privileged）由 live
验证覆盖。测试用的临时根在 /tmp 下新建，写操作只落在其内；涉及
系统路径（/etc/ssh、/home、/etc/systemd/system）的动作只做到“root
校验 + 备份路径解析”为止，系统路径本身用桩代替，不碰真实文件。
"""
import grp
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError, UnsafePathError, ValidationError,
)
from airctl_pkg.platform import fs as fs_mod  # noqa: E402
from airctl_pkg.platform import privileged_ops  # noqa: E402
from airctl_pkg.platform import privileges  # noqa: E402

# 仅用于测试的公钥行（私钥已删）：ssh-keygen 现场生成的测试 key，
# 指纹 SHA256:lTSIgJFQPsVR8PwwzlYliMiNXZUumVkAfPbm1/14ILQ。
_TEST_KEY_LINE = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKh7vzVoEwMQdD3NwgWkZXxquOcEe8WZsFkQIES5GfNM "
    "phase8-test-only"
)
_TEST_FINGERPRINT = "SHA256:lTSIgJFQPsVR8PwwzlYliMiNXZUumVkAfPbm1/14ILQ"

# 全部特权 action（privileged_ops.dispatch 的 allowlist）。
_ALL_ACTIONS = (
    "fs.ensure_dirs", "fs.normalize_tree", "systemd", "apt.install",
    "net.listen", "ssh.read_keys", "ssh.read_authorized_keys",
    "ssh.authorized_keys", "sshd.test", "sshd.read_config", "sshd.pins",
    "sshd.reload", "sshd.config",
    "docker.list_containers", "docker.inspect_container",
)

# 真实树上特权动作可能落笔的位置：拒绝类测试前后快照比对用。
_REAL_TREE_WATCH = (Path("/aircreach/backups"), Path("/aircreach/server"))


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _snapshot_watch():
    return {path: sorted(os.listdir(path)) if path.is_dir() else None
            for path in _REAL_TREE_WATCH}


def _other_root():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "other-root"
    root.mkdir(parents=True, exist_ok=True)
    return root


class TestValidatePrivilegedRoot(unittest.TestCase):
    """validate_privileged_root：每条校验规则各一例。"""

    def test_missing_root_rejected(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            privileged_ops.validate_privileged_root(None, ctx.root)

    def test_non_string_root_rejected(self):
        ctx = make_ctx()
        for bad in (123, 4.5, ["x"], ctx.root):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                privileged_ops.validate_privileged_root(bad, ctx.root)

    def test_relative_root_rejected(self):
        ctx = make_ctx()
        for bad in ("aircreach", "server/worker", "./aircreach", ""):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                privileged_ops.validate_privileged_root(bad, ctx.root)

    def test_control_characters_rejected(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            privileged_ops.validate_privileged_root(
                str(ctx.root) + "\n", ctx.root)

    def test_symlink_root_rejected(self):
        base = Path(tempfile.mkdtemp()).absolute()
        real = base / "real"
        real.mkdir()
        link = base / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(UnsafePathError):
            privileged_ops.validate_privileged_root(str(link), real)

    def test_symlink_component_rejected(self):
        base = Path(tempfile.mkdtemp()).absolute()
        real = base / "real"
        (real / "sub").mkdir(parents=True)
        link = base / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(UnsafePathError):
            privileged_ops.validate_privileged_root(
                str(link / "sub"), real / "sub")

    def test_non_directory_root_rejected(self):
        base = Path(tempfile.mkdtemp()).absolute()
        target = base / "not-a-dir"
        target.write_text("x", encoding="utf-8")
        with self.assertRaises(ValidationError):
            privileged_ops.validate_privileged_root(str(target), target)

    def test_nonexistent_root_rejected(self):
        ctx = make_ctx()
        missing = ctx.root / "does-not-exist"
        with self.assertRaises(ValidationError):
            privileged_ops.validate_privileged_root(str(missing), ctx.root)

    def test_mismatched_root_rejected(self):
        ctx = make_ctx()
        other = _other_root()
        with self.assertRaises(PermissionBoundaryError):
            privileged_ops.validate_privileged_root(str(other), ctx.root)

    def test_correct_root_accepted(self):
        ctx = make_ctx()
        self.assertEqual(
            privileged_ops.validate_privileged_root(str(ctx.root), ctx.root),
            ctx.root)

    def test_correct_root_with_trailing_slash_or_dot_accepted(self):
        ctx = make_ctx()
        for variant in (str(ctx.root) + "/", str(ctx.root / ".")):
            with self.subTest(variant=variant):
                self.assertEqual(
                    privileged_ops.validate_privileged_root(variant, ctx.root),
                    ctx.root)

    def test_symlinked_expected_root_fails_closed(self):
        base = Path(tempfile.mkdtemp()).absolute()
        real = base / "real"
        real.mkdir()
        link = base / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(UnsafePathError):
            privileged_ops.validate_privileged_root(str(link), link)


class TestDispatchRootBoundary(unittest.TestCase):
    """dispatch：每个 action 在 root 校验之前不做任何事。

    缺 root 与 root 不一致的请求必须在分发前被拒绝，且真实树与
    临时根里都不产生新文件（快照比对）。
    """

    def _dispatch(self, ctx, request):
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0):
            return privileged_ops.dispatch(ctx, request)

    def test_every_action_rejects_missing_root(self):
        ctx = make_ctx()
        before = _snapshot_watch()
        for action in _ALL_ACTIONS:
            with self.subTest(action=action), \
                    self.assertRaises(ValidationError):
                self._dispatch(ctx, {"action": action, "payload": {}})
        self.assertEqual(before, _snapshot_watch())
        self.assertEqual(os.listdir(ctx.root), [])

    def test_every_action_rejects_mismatched_root(self):
        ctx = make_ctx()
        other = _other_root()
        before = _snapshot_watch()
        for action in _ALL_ACTIONS:
            with self.subTest(action=action), \
                    self.assertRaises(PermissionBoundaryError):
                self._dispatch(ctx, {"action": action,
                                     "payload": {"root": str(other)}})
        self.assertEqual(before, _snapshot_watch())
        self.assertEqual(os.listdir(ctx.root), [])
        self.assertEqual(os.listdir(other), [])

    def test_extra_field_still_rejected_with_valid_root(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            self._dispatch(ctx, {"action": "fs.ensure_dirs", "payload": {
                "paths": [], "group": "ops", "root": str(ctx.root),
                "extra": 1}})

    def test_dispatch_still_requires_root_euid(self):
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid",
                               return_value=1000):
            with self.assertRaises(PermissionBoundaryError):
                privileged_ops.dispatch(
                    ctx, {"action": "net.listen",
                          "payload": {"root": str(ctx.root)}})


class TestInProcessIsolation(unittest.TestCase):
    """dispatch_in_process：同一份 helper 代码、临时配置根、不走 sudo，
    写操作只落在临时根内。"""

    def _fake_group_patches(self):
        fake_group = grp.struct_group(("ops", "x", os.getegid(), []))
        return (
            mock.patch.object(privileged_ops.os, "geteuid", return_value=0),
            mock.patch.object(privileged_ops.os, "chown", return_value=None),
            mock.patch.object(grp, "getgrnam", return_value=fake_group),
        )

    def test_ensure_dirs_writes_only_inside_temp_root(self):
        ctx = make_ctx()
        before = _snapshot_watch()
        patches = self._fake_group_patches()
        for patcher in patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in patches])
        result = privileged_ops.dispatch_in_process(
            ctx, {"action": "fs.ensure_dirs", "payload": {
                "paths": [".system/env/nvm", "server/demo"], "group": "ops",
                "root": str(ctx.root)}})
        self.assertEqual(
            result["created"],
            [str(ctx.root / ".system/env/nvm"), str(ctx.root / "server/demo")])
        self.assertTrue((ctx.root / "server/demo").is_dir())
        self.assertEqual((ctx.root / ".system").stat().st_mode & 0o7777, 0o2750)
        self.assertEqual(before, _snapshot_watch())
        self.assertFalse(Path("/aircreach/server/worker").exists())

    def test_normalize_tree_writes_only_inside_temp_root(self):
        ctx = make_ctx()
        stage = ctx.root / "server" / (".airctl-migrate-" + "a" * 32)
        stage.mkdir(parents=True)
        (stage / "data").write_text("payload", encoding="utf-8")
        before = _snapshot_watch()
        patches = self._fake_group_patches()
        for patcher in patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in patches])
        result = privileged_ops.dispatch_in_process(
            ctx, {"action": "fs.normalize_tree", "payload": {
                "path": "server/" + stage.name, "group": "ops",
                "root": str(ctx.root)}})
        self.assertEqual(result["path"], str(stage))
        self.assertEqual(stage.stat().st_mode & 0o7777, 0o2770)
        self.assertEqual((stage / "data").read_text(encoding="utf-8"),
                         "payload")
        self.assertEqual(before, _snapshot_watch())

    def test_authorized_keys_backup_resolves_under_validated_root(self):
        # 备份目录是 ssh.authorized_keys 唯一落在数据根内的路径：它
        # 必须随校验过的 root 走。家目录用桩指到临时目录（真实家目录
        # 不碰）；ssh-keygen 是真实跑的，写完后重读指纹对照。
        ctx = make_ctx()
        home = Path(tempfile.mkdtemp()).absolute() / "home" / "ubuntu"
        home.mkdir(parents=True)
        before = _snapshot_watch()
        patches = self._fake_group_patches()
        for patcher in patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in patches])
        backup_name = "2026-12-10-000000-ssh-keys-phase8-test"
        with mock.patch.object(
                privileged_ops, "_ssh_managed_home",
                return_value=("ubuntu", home)):
            result = privileged_ops.dispatch_in_process(
                ctx, {"action": "ssh.authorized_keys", "payload": {
                    "user": "ubuntu", "keys": [_TEST_KEY_LINE],
                    "backup_name": backup_name, "root": str(ctx.root)}})
        self.assertEqual(result["fingerprints"], [_TEST_FINGERPRINT])
        self.assertEqual(result["key_count"], 1)
        backup_dir = ctx.root / "backups" / backup_name
        self.assertTrue(backup_dir.is_dir())
        self.assertEqual(result["backup_path"], "")
        key_file = home / ".ssh" / "authorized_keys"
        self.assertEqual(key_file.read_text(encoding="utf-8").strip(),
                         _TEST_KEY_LINE)
        self.assertEqual(before, _snapshot_watch())

    def test_sshd_config_backup_resolves_under_validated_root(self):
        # drop-in 写与 reload 触及 /etc 与 systemctl，用桩代替；断言
        # 的是：备份目录落在校验过的 root 下，且真实 drop-in 文件
        # md5 在调用前后不变（只读，不写）。
        import hashlib
        from airctl_pkg.domain import ssh as ssh_domain
        ctx = make_ctx()
        drop_in = Path(ssh_domain.SSHD_DROP_IN_PATH)
        before_md5 = (hashlib.sha256(drop_in.read_bytes()).hexdigest()
                      if drop_in.is_file() else None)
        before = _snapshot_watch()
        recorded = {}
        patches = self._fake_group_patches()
        for patcher in patches:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in patches])
        backup_name = "2026-12-10-000000-ssh-keys-phase8-test"

        def _fake_write(path, merged):
            recorded["drop_in"] = str(path)
            recorded["merged"] = dict(merged)

        def _fake_effective():
            return dict(recorded["merged"])

        def _fake_snapshot():
            return {"config_valid": True,
                    "effective": dict(recorded["merged"]), "managed": {},
                    "config_hash": "phase8-test", "config_sources": []}

        with mock.patch.object(privileged_ops, "_write_sshd_drop_in",
                               side_effect=_fake_write), \
             mock.patch.object(privileged_ops, "_read_sshd_T_effective",
                               side_effect=_fake_effective), \
             mock.patch.object(privileged_ops, "_sshd_snapshot_after_change",
                               side_effect=_fake_snapshot), \
             mock.patch.object(privileged_ops.shell, "run",
                               return_value=subprocess.CompletedProcess(
                                   args=["sshd", "-t"], returncode=0,
                                   stdout="", stderr="")):
            result = privileged_ops.dispatch_in_process(
                ctx, {"action": "sshd.config", "payload": {
                    "settings": {"port": "22"}, "backup_name": backup_name,
                    "root": str(ctx.root)}})
        backup_dir = ctx.root / "backups" / backup_name
        self.assertTrue(backup_dir.is_dir())
        self.assertEqual(result["settings"], recorded["merged"])
        self.assertEqual(result["settings"]["port"], "22")
        self.assertEqual(recorded["drop_in"], ssh_domain.SSHD_DROP_IN_PATH)
        prev = backup_dir / "99-airctl.conf.prev"
        if before_md5 is not None:
            self.assertTrue(prev.is_file())
            self.assertEqual(
                hashlib.sha256(prev.read_bytes()).hexdigest(), before_md5)
            self.assertEqual(
                hashlib.sha256(drop_in.read_bytes()).hexdigest(), before_md5)
        self.assertEqual(before, _snapshot_watch())

    def test_systemd_install_target_resolves_against_validated_root(self):
        # install 的目标必须恰为校验过的根下的 server/<name> 或
        # agents/<name>：真实树目标在临时根下直接越界，临时根下不
        # 存在的目标报“不是已创建的目录”——两次都在写 unit 之前拒绝。
        from airctl_pkg.domain.service_spec import ServiceSpec
        from airctl_pkg.plugins import systemd as systemd_plugin
        ctx = make_ctx()
        unit_path = Path("/etc/systemd/system/airctl-worker.service")
        self.assertFalse(unit_path.exists())
        with mock.patch.object(systemd_plugin.os, "geteuid", return_value=0):
            spec = ServiceSpec(
                name="worker", target="/aircreach/server/worker",
                user="ops", group="ops", exec_start=("/bin/true",))
            with self.assertRaises(Exception):
                systemd_plugin.dispatch_as_root(
                    ctx, {"action": "install", "spec": spec.as_dict(),
                          "root": str(ctx.root)})
            spec = ServiceSpec(
                name="worker", target=str(ctx.root / "server" / "worker"),
                user="ops", group="ops", exec_start=("/bin/true",))
            with self.assertRaises(Exception) as caught:
                systemd_plugin.dispatch_as_root(
                    ctx, {"action": "install", "spec": spec.as_dict(),
                          "root": str(ctx.root)})
            self.assertIn("不是已创建的", str(caught.exception))
        self.assertFalse(unit_path.exists())

    def test_systemd_remove_external_backup_under_validated_root(self):
        # remove_external 唯一的数据根路径是备份目录：unit 文件本身
        # 在 /etc/systemd/system（固定系统路径，设计如此），测试里用
        # 临时目录替掉它，证明备份落在校验过的 root 下、原 unit 被删。
        from airctl_pkg.domain.service_spec import ServiceSpec  # noqa: F401
        from airctl_pkg.platform import manifest_store as manifest_mod
        from airctl_pkg.plugins import systemd as systemd_plugin
        ctx = make_ctx()
        unit_dir = Path(tempfile.mkdtemp()).absolute()
        unit_file = unit_dir / "old-ext.service"
        unit_file.write_text("[Unit]\nDescription=x\n", encoding="utf-8")
        target = ctx.root / "server" / "old-ext"
        target.mkdir(parents=True)
        manifest_mod.record(ctx, "old-ext", "server", "service", target,
                            service_unit="old-ext.service", status="active")
        before = _snapshot_watch()
        fake_group = grp.struct_group(("ops", "x", os.getegid(), []))

        def _fake_run(argv, **kwargs):
            if argv[:2] == ["systemctl", "show"]:
                return subprocess.CompletedProcess(
                    args=argv, returncode=0,
                    stdout="LoadState=not-found\n", stderr="")
            return subprocess.CompletedProcess(
                args=argv, returncode=0, stdout="", stderr="")

        with mock.patch.object(systemd_plugin.os, "geteuid", return_value=0), \
             mock.patch.object(systemd_plugin.os, "chown", return_value=None), \
             mock.patch.object(grp, "getgrnam", return_value=fake_group), \
             mock.patch.object(systemd_plugin.settings, "SYSTEMD_UNIT_DIR",
                               unit_dir), \
             mock.patch.object(systemd_plugin.shell, "run",
                               side_effect=_fake_run):
            result = systemd_plugin.dispatch_as_root(
                ctx, {"action": "remove_external", "unit": "old-ext.service",
                      "backup_name": "2026-12-10-000000-systemd-adopt-x",
                      "root": str(ctx.root)})
        backup_dir = (ctx.root / "backups"
                      / "2026-12-10-000000-systemd-adopt-x")
        self.assertEqual(result["backup_path"],
                         str(backup_dir / "old-ext.service.orig"))
        self.assertTrue((backup_dir / "old-ext.service.orig").is_file())
        self.assertFalse(unit_file.exists())
        self.assertEqual(before, _snapshot_watch())


class TestRequestPrivilegedClient(unittest.TestCase):
    """request_privileged：客户端永远从 Context.root 带 root，
    调用方拼进来的 root 值会被覆盖。"""

    def _completed(self, stdout, returncode=0):
        return subprocess.CompletedProcess(
            args=["sudo"], returncode=returncode, stdout=stdout, stderr="")

    def test_sudo_path_sends_explicit_root(self):
        ctx = make_ctx()
        seen = {}

        def _capture(*args, **kwargs):
            seen["input"] = kwargs.get("input_text")
            return self._completed('{"ok": true}')

        with mock.patch.object(privileges, "is_root", return_value=False), \
             mock.patch.object(privileges.shell, "run",
                               side_effect=_capture):
            import json
            result = privileges.request_privileged(
                ctx, "ssh.read_keys", {"user": "ubuntu"})
        sent = json.loads(seen["input"])
        self.assertEqual(sent["action"], "ssh.read_keys")
        self.assertEqual(sent["payload"]["user"], "ubuntu")
        self.assertEqual(sent["payload"]["root"], str(ctx.root))
        self.assertEqual(result, {"ok": True})

    def test_caller_supplied_root_is_overwritten(self):
        ctx = make_ctx()
        seen = {}

        def _capture(*args, **kwargs):
            seen["input"] = kwargs.get("input_text")
            return self._completed('{}')

        with mock.patch.object(privileges, "is_root", return_value=False), \
             mock.patch.object(privileges.shell, "run",
                               side_effect=_capture):
            import json
            privileges.request_privileged(
                ctx, "ssh.read_keys",
                {"user": "ubuntu", "root": "/evil"})
        sent = json.loads(seen["input"])
        self.assertEqual(sent["payload"]["root"], str(ctx.root))

    def test_in_process_root_path_injects_root(self):
        ctx = make_ctx()
        seen = {}

        def _capture_dispatch(call_ctx, request):
            seen["request"] = request
            return {"ok": True}

        with mock.patch.object(privileges, "is_root", return_value=True), \
             mock.patch.object(privileged_ops, "dispatch",
                               side_effect=_capture_dispatch):
            result = privileges.request_privileged(
                ctx, "net.listen", {})
        self.assertEqual(seen["request"]["payload"]["root"], str(ctx.root))
        self.assertEqual(result, {"ok": True})


class TestDispatchInProcessBoundary(unittest.TestCase):
    """dispatch_in_process 是测试专用入口，不接 CLI、不进生产代码。"""

    def test_in_process_entry_does_not_require_root_euid(self):
        # 用只读的 sshd.pins 证明入口本身不设 euid 门：写路径
        # （fs.ensure_dir）的属主逻辑与 euid 无关，不应由本测试
        # 用“假 euid + 真 root 属主目录”的不一致状态去测。
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid",
                               return_value=1000):
            result = privileged_ops.dispatch_in_process(
                ctx, {"action": "sshd.pins",
                      "payload": {"root": str(ctx.root)}})
        self.assertIn("pins", result)
        self.assertIsInstance(result["pins"], list)

    def test_production_code_never_calls_dispatch_in_process(self):
        base = Path(__file__).resolve().parent.parent
        offenders = []
        for path in sorted((base / "airctl_pkg").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if path.name == "privileged_ops.py":
                continue
            if "dispatch_in_process" in text:
                offenders.append(str(path.relative_to(base)))
        self.assertEqual(offenders, [])

    def test_cli_privileged_entry_uses_dispatch_only(self):
        base = Path(__file__).resolve().parent.parent
        cli = (base / "airctl_pkg" / "interfaces" / "cli.py").read_text(
            encoding="utf-8")
        self.assertIn("privileged_ops.dispatch(ctx, request)", cli)
        self.assertNotIn("dispatch_in_process", cli)


if __name__ == "__main__":
    unittest.main()
