"""Phase 8（broker 版）：特权侧的“根”与控制面不由调用方决定。

旧模型里特权请求 payload 带 `root`，helper 校验它等于自己的配置根
（confused deputy 的补丁）。新模型更简单也更硬：

- broker 的根来自它自己的 Context（systemd 以固定 ExecStart 拉起，
  读 root 独占控制目录里的 config.yaml）；请求里根本没有 `root` 字段，
  带了就是 schema 错误（每个 action 都测）。
- 目录类动作只在 broker 根内、只在受管理分类下、只经 fd 落笔；
  符号链接的分类目录被拒绝，外面的目录不会被写到。
- broker 以 root 执行的入口和读写的状态目录必须“封死”：父目录链 root
  所有、可写父目录带 sticky、入口本身 root 独占。根目录因此是 3771——
  否则 ops 能把 root 的 .system 改名、放上自己的入口，等下一个连接
  进来 broker 就以 root 跑了它（N1）。init 装 unit 前、broker 每次启动
  都检查，不满足就拒绝。

测试在临时目录里进行；“root 所有”用 stat 映射模拟（本机测试进程不是
root），模式位与 sticky 逻辑是真实的。
"""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import brokerkit  # noqa: E402
from airctl_pkg import settings  # noqa: E402
from airctl_pkg.broker import client as broker_client  # noqa: E402
from airctl_pkg.broker import deploy as broker_deploy  # noqa: E402
from airctl_pkg.broker import safefs  # noqa: E402
from airctl_pkg.broker import schema as broker_schema  # noqa: E402
from airctl_pkg.broker import server as broker_server  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError, UnsafePathError, ValidationError,
)

PKG_DIR = Path(__file__).resolve().parent.parent / "airctl_pkg"


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


class TestNoRootFieldAnywhere(unittest.TestCase):
    def test_every_action_rejects_a_root_field(self):
        for action in sorted(broker_schema.SCHEMAS):
            with self.subTest(action=action):
                with self.assertRaises(ValidationError) as caught:
                    broker_schema.validate(action, {"root": "/tmp/evil"})
                self.assertIn("root", str(caught.exception))

    def test_broker_rejects_root_field_even_for_admin(self):
        broker = brokerkit.InProcessBroker(make_ctx(), caller=brokerkit.ROOT)
        with self.assertRaises(ValidationError):
            broker.handle("fs.ensure_dirs", {"paths": ["server/x"],
                                             "root": "/tmp/evil"})

    def test_client_sends_payload_verbatim(self):
        sent = []

        class FakeConnection:
            def call(self, action, payload):
                sent.append((action, payload))
                return {}

        with mock.patch.object(broker_client, "_connection", FakeConnection()):
            broker_client.request(make_ctx(), "net.listen", {})
        self.assertEqual(sent, [("net.listen", {})])


class TestDirectoryActionsStayInBrokerRoot(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.outside = Path(tempfile.mkdtemp()).absolute()
        stack = [brokerkit.ops_is_me(), brokerkit.recorded_chown()]
        for cm in stack:
            cm.__enter__()
            self.addCleanup(cm.__exit__, None, None, None)

    def test_ensure_dirs_writes_only_inside_root(self):
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.ALICE)
        broker.handle("fs.ensure_dirs", {"paths": ["server/demo/state"]})
        self.assertTrue((self.ctx.root / "server" / "demo" / "state").is_dir())
        self.assertEqual(os.listdir(self.outside), [])

    def test_traversal_and_absolute_paths_rejected_by_schema(self):
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.ROOT)
        for bad in ("../escape", "server/../../escape", "/etc/cron.d",
                    "server//x", "server/\nx"):
            with self.subTest(path=bad), self.assertRaises(
                    (ValidationError, UnsafePathError)):
                broker.handle("fs.ensure_dirs", {"paths": [bad]})

    def test_unmanaged_category_refused(self):
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.ROOT)
        with self.assertRaises(PermissionBoundaryError):
            broker.handle("fs.ensure_dirs", {"paths": ["inventory/x"]})

    def test_system_subtree_admin_only(self):
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.OPS)
        with self.assertRaises(PermissionBoundaryError):
            broker.handle("fs.ensure_dirs", {"paths": [".system/env/x"]})
        self.assertFalse((self.ctx.root / ".system").exists())

    def test_symlinked_category_is_not_followed(self):
        (self.ctx.root / "server").symlink_to(self.outside)
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.ROOT)
        with self.assertRaises(UnsafePathError):
            broker.handle("fs.ensure_dirs", {"paths": ["server/pwn"]})
        self.assertEqual(os.listdir(self.outside), [])

    def test_normalize_only_staging_trees(self):
        broker = brokerkit.InProcessBroker(self.ctx, caller=brokerkit.ROOT)
        (self.ctx.root / "server" / "real").mkdir(parents=True)
        with self.assertRaises(PermissionBoundaryError):
            broker.handle("fs.normalize_tree", {"path": "server/real"})
        with self.assertRaises(PermissionBoundaryError):
            broker.handle("fs.normalize_tree",
                          {"path": "inventory/.airctl-migrate-" + "a" * 32})


class _RootOwned:
    """把测试进程拥有的文件在 safefs 眼里映射成 uid 0（模式位不变）。"""

    def __init__(self):
        self.me = os.geteuid()
        self.patchers = []

    def _map(self, info):
        if info is None or info.st_uid != self.me:
            return info
        values = list(info)
        values[stat.ST_UID] = 0
        return os.stat_result(values)

    def __enter__(self):
        real_stat, real_lstat = safefs.Dir.stat, safefs.Dir.lstat
        mapper = self._map
        self.patchers = [
            mock.patch.object(safefs.Dir, "stat",
                              lambda d: mapper(real_stat(d))),
            mock.patch.object(safefs.Dir, "lstat",
                              lambda d, n: mapper(real_lstat(d, n))),
        ]
        for p in self.patchers:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patchers:
            p.stop()


class TestSealedControlPlane(unittest.TestCase):
    """N1：入口/状态目录不可被非 root 替换。"""

    def _tree(self, root_mode=settings.ROOT_DIR_MODE):
        base = Path(tempfile.mkdtemp(dir="/tmp")).absolute()
        os.chmod(base, 0o755)
        root = base / "aircreach"
        control = root / ".system" / "airctl"
        control.mkdir(parents=True)
        os.chmod(root / ".system", settings.DIR_MODE_SYSTEM)
        os.chmod(control, settings.CONTROL_DIR_MODE)
        entry = control / "airctl"
        entry.write_text("#!/bin/sh\n")
        os.chmod(entry, settings.CONTROL_ENTRY_MODE)
        state = root / ".system" / "state"
        state.mkdir(mode=0o700)
        os.chmod(root, root_mode)
        self.addCleanup(lambda: os.chmod(root, 0o755))
        return root, entry, state

    def test_sticky_root_is_sealed(self):
        root, entry, state = self._tree()
        with _RootOwned():
            safefs.assert_sealed_chain(entry)
            safefs.assert_sealed_chain(state)

    def test_root_without_sticky_is_refused(self):
        root, entry, _ = self._tree(root_mode=0o2770)
        with _RootOwned(), self.assertRaises(UnsafePathError) as caught:
            safefs.assert_sealed_chain(entry)
        self.assertIn("sticky", str(caught.exception))

    def test_non_root_owned_component_refused(self):
        _root, entry, _ = self._tree()
        with self.assertRaises(UnsafePathError):
            safefs.assert_sealed_chain(entry)  # 没有映射：属主是测试进程

    def test_group_writable_entry_refused(self):
        _root, entry, _ = self._tree()
        os.chmod(entry, 0o770)
        with _RootOwned(), self.assertRaises(UnsafePathError):
            safefs.assert_sealed_chain(entry)

    def test_symlinked_system_dir_refused(self):
        root, entry, _ = self._tree()
        os.chmod(root, 0o755)
        real = root / ".system-real"
        (root / ".system").rename(real)
        (root / ".system").symlink_to(real)
        os.chmod(root, settings.ROOT_DIR_MODE)
        with _RootOwned(), self.assertRaises(UnsafePathError):
            safefs.assert_sealed_chain(entry)

    def test_file_in_the_middle_refused(self):
        _root, entry, _ = self._tree()
        with _RootOwned(), self.assertRaises(UnsafePathError):
            safefs.assert_sealed_chain(str(entry) + "/x")

    def test_real_interpreter_chain_is_sealed_on_this_box(self):
        safefs.assert_sealed_chain(os.path.realpath(sys.executable))

    def test_init_checks_before_writing_units(self):
        from airctl_pkg.services import lifecycle
        with mock.patch.object(broker_deploy, "assert_control_plane_sealed",
                               side_effect=UnsafePathError("not sealed")), \
                mock.patch.object(lifecycle, "_write_root_file") as write, \
                mock.patch.object(lifecycle.shell, "run") as run:
            with self.assertRaises(UnsafePathError):
                lifecycle._install_broker_units("/aircreach/.system/state")
        write.assert_not_called()
        run.assert_not_called()

    def test_broker_refuses_to_serve_when_not_sealed(self):
        fake_sock = mock.Mock()
        with mock.patch.object(broker_server.os, "geteuid", return_value=0), \
                mock.patch.object(broker_server, "harden_process"), \
                mock.patch.object(broker_server.os, "dup", return_value=99), \
                mock.patch.object(broker_server.os, "dup2"), \
                mock.patch.object(broker_server.socket, "socket",
                                  return_value=fake_sock), \
                mock.patch.object(broker_deploy, "assert_control_plane_sealed",
                                  side_effect=UnsafePathError("not sealed")), \
                mock.patch.object(broker_server, "serve_connection") as serve:
            with self.assertRaises(UnsafePathError):
                broker_server.serve_socket_activated(make_ctx())
        serve.assert_not_called()
        fake_sock.close.assert_called()

    def test_service_unit_runs_isolated_interpreter(self):
        text = broker_deploy.render_service_unit("/aircreach/.system/airctl/airctl")
        self.assertIn("ExecStart=/usr/bin/python3 -I -B "
                      "/aircreach/.system/airctl/airctl _broker\n", text)
        self.assertIn("User=root\n", text)
        for bad in ("relative/airctl", "/a b/airctl", "/x/%n", "/x/$HOME"):
            with self.subTest(entry=bad), self.assertRaises(ValueError):
                broker_deploy.render_service_unit(bad)


class TestOldPrivilegedPathIsGone(unittest.TestCase):
    def test_no_production_reference_to_old_helper(self):
        offenders = []
        for path in PKG_DIR.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for needle in ("privileged_ops", "dispatch_in_process",
                           "request_privileged", "confirm_root",
                           "confirm_sudo", "domain.rbac", "import spwd"):
                if needle in text:
                    offenders.append(f"{path.relative_to(PKG_DIR)}: {needle}")
        self.assertEqual(offenders, [])

    def test_old_modules_deleted(self):
        self.assertFalse((PKG_DIR / "platform" / "privileged_ops.py").exists())
        self.assertFalse((PKG_DIR / "domain" / "rbac.py").exists())


if __name__ == "__main__":
    unittest.main()
