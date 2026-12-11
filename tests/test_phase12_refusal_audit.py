"""Phase 12：拒绝审计回归测试（锁文件 0640 导致非 root 追加静默丢失）。

根因（2026-12-11 实测）：R-05 把审计/事件合并进统一日志后，追加写
复用清单写锁 inventory/installs.json.lock；`file_lock` 用
O_RDWR|O_CREAT 打开锁文件，而该文件由 R-05 迁移时的 root 运行创建，
mode 0640（open 的 0660 被 umask 022 偷改）。非 root 用户（ubuntu/ops）
O_RDWR 打不开 → UnifiedLog.append 抛 PermissionError → command_span
的 best-effort 只计 gap，而 gap 补记（audit_gap 事件）走同一把锁，
同样失败被吞掉——拒绝记录与缺口事件双双静默丢失，审计日志停在
42 行。root 运行一切正常，所以 Phase 11 的测试（全以 root 跑）没
抓到它。

修复（airctl_pkg/platform/locking.py::file_lock，无兼容层）：
- O_RDWR 打不开时退回 O_RDONLY 只做加锁：Linux 上 flock 的排他性
  只认 inode，与打开模式无关，O_RDONLY 的 fd 拿到的 LOCK_EX 照样
  与 O_RDWR 的持有者互斥（本文件有测试断言）。
- 打开成功后 fchmod 0660（best-effort）：新建锁文件的模式不再被
  umask 偷改；非属主时 fchmod 报 EPERM，忽略。

附带修复（airctl_pkg/interfaces/cli.py::cmd_ssh_add）：做 Phase 12
live 成功写验证时发现 `ssh add` 经 CLI 一直不可用——UserService.add_key
不收 ctx（ctx 在 self.ctx 里），但 cmd_ssh_add 多传了一个 ctx，
purpose 顶掉 name 形参再与 name= 关键字冲突（TypeError →
AIR-INTERNAL-001）。只改这一处调用点，另见 TestCliSshAddWiring。

覆盖（纯函数 + 临时目录，不需 root、不联网；mock 掉 os.open 才能
在 root 身份下也复现“锁文件打不开”的分支——root 会绕过文件权限）：
- 锁本身：只读锁文件仍能加排他锁、竞争者超时；O_RDWR 被拒时退回
  只读 fd；锁文件模式被治愈成 0660；文件不存在且目录不可写时仍
  抛原始 PermissionError（不静默放行）。
- 审计缝：锁打不开时，拒绝（带 safe_detail）与成功仍被记进审计，
  gap 为 0；只读模式的锁文件同理。
- CLI 路径：`ssh config set Port abc --yes`（domain 层校验拒绝，
  不碰 live sshd）经 main() 走 command_span，返回 2 且审计里有一条
  refused 记录；分发前（argparse 用法错误）的拒绝不在审计范围
  内——那时还没有 span，见 test_pre_dispatch_refusal_is_out_of_scope
  的说明。
"""
import io
import os
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit.services import audit_service as audit_mod  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ManifestError, ValidationError  # noqa: E402
from airctl_pkg.events.infrastructure import event_bus as bus_mod  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    UnifiedLog,
    log_path_for as unified_log_path_for,
)
from airctl_pkg.platform import locking as locking_mod  # noqa: E402


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


@contextmanager
def _deny_rdwr_open_for_lock(lock_path):
    """让 os.open 对指定锁文件的 O_RDWR 打开报 PermissionError。

    复现“锁文件由 root 建成 0640，非 root 用户打不开”的分支——
    在 root 身份下跑测试时，文件权限挡不住 root，只有 mock 能复现。
    O_RDONLY 照常放行（退路），其它路径一律放行。
    """
    real_open = os.open
    target = str(lock_path)

    def _guarded(path, flags, *args, **kwargs):
        if str(path) == target and (flags & os.O_RDWR):
            raise PermissionError(
                f"[Errno 13] Permission denied: {path!r} (Phase 12 模拟)")
        return real_open(path, flags, *args, **kwargs)

    with mock.patch.object(os, "open", side_effect=_guarded):
        yield


def _recorder(ctx):
    bus = bus_mod.EventBus()
    return ctx, bus, audit_mod.AuditRecorder(ctx, bus=bus).install()


class TestFileLockModeFallback(unittest.TestCase):
    def _hold_in_thread(self, lock_path, timeout=5):
        """在另一线程里拿锁（file_lock 的重入计数器是线程本地的，
        同线程内嵌套调用是 no-op，测互斥必须换线程）。"""
        acquired = threading.Event()
        release = threading.Event()
        errors = []

        def _holder():
            try:
                with locking_mod.file_lock(lock_path, timeout=timeout):
                    acquired.set()
                    release.wait(timeout=30)
            except Exception as exc:  # noqa: BLE001 — 收集后由主线程断言
                errors.append(exc)
                acquired.set()

        thread = threading.Thread(target=_holder, daemon=True)
        thread.start()
        self.assertTrue(acquired.wait(timeout=10))
        self.assertEqual(errors, [])
        return thread, release

    def test_readonly_lock_file_still_locks_exclusively(self):
        # 锁文件只读（模拟 root 建的 0640 对非 root 的效果）：仍能加锁，
        # 且加锁期间竞争者拿不到锁（O_RDONLY fd 的 LOCK_EX 同样互斥）。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o660)
        os.close(fd)
        os.chmod(lock_path, 0o444)
        thread, release = self._hold_in_thread(lock_path)
        try:
            with self.assertRaises(ManifestError) as caught:
                with locking_mod.file_lock(lock_path, timeout=0.3):
                    pass
            self.assertIn("另一进程正在写", str(caught.exception))
        finally:
            release.set()
            thread.join(timeout=10)
        # 释放后能再次拿到锁。
        with locking_mod.file_lock(lock_path, timeout=5):
            pass

    def test_lock_open_denied_falls_back_to_readonly_fd(self):
        # O_RDWR 被拒时退回 O_RDONLY：仍能加锁，且竞争者同样被挡住。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.touch()
        with _deny_rdwr_open_for_lock(lock_path):
            thread, release = self._hold_in_thread(lock_path)
            try:
                with self.assertRaises(ManifestError) as caught:
                    with locking_mod.file_lock(lock_path, timeout=0.3):
                        pass
                self.assertIn("另一进程正在写", str(caught.exception))
            finally:
                release.set()
                thread.join(timeout=10)
            with locking_mod.file_lock(lock_path, timeout=5):
                pass

    def test_lock_file_mode_healed_to_0660(self):
        # 0640 的锁文件：一次加锁后模式被治愈成 0660，不再被 umask 偷改。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o660)
        os.close(fd)
        os.chmod(lock_path, 0o640)
        with locking_mod.file_lock(lock_path, timeout=5):
            pass
        self.assertEqual(stat.S_IMODE(os.stat(lock_path).st_mode), 0o660)

    def test_lock_open_denied_and_file_missing_still_raises(self):
        # 文件不存在且 O_RDWR 打不开（目录不可写）：O_RDONLY 也会报
        # FileNotFoundError，此时仍抛原始 PermissionError，不静默放行。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        with mock.patch.object(os, "open",
                               side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                with locking_mod.file_lock(lock_path, timeout=0.3):
                    pass


class TestRefusalAuditWithLockedLockFile(unittest.TestCase):
    def test_refusal_recorded_with_safe_detail_when_lock_open_denied(self):
        # Phase 12 回归：锁文件打不开时，拒绝仍要进审计（带 safe_detail），
        # 且不计 gap。修之前这里是 0 条记录（append 失败 → gap 补记走
        # 同一把锁同样失败 → 静默丢失）。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.touch()
        ctx, bus, recorder = _recorder(ctx)
        try:
            with _deny_rdwr_open_for_lock(lock_path):
                with self.assertRaises(ValidationError):
                    with recorder.command_span(
                            "ssh.sshd_config_set",
                            "PasswordAuthentication", "config"):
                        raise ValidationError(
                            "拒绝写入：PasswordAuthentication 已被更早的 "
                            "drop-in 锁定。",
                            safe_detail="锁定文件：60-cloudimg-settings.conf"
                                        "（passwordauthentication=no）。")
            records, _ = audit_mod.list_records(ctx)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].outcome, "refused")
            self.assertEqual(records[0].action, "ssh.sshd_config_set")
            self.assertIn("60-cloudimg-settings.conf",
                          records[0].reason)
            self.assertEqual(recorder.gap_count(), 0)
            self.assertTrue(UnifiedLog(
                unified_log_path_for(ctx)).verify()["ok"])
        finally:
            recorder.uninstall()

    def test_success_still_audited_when_lock_open_denied(self):
        # 同一条件下，成功（无事件）的写操作也要被 span 补记。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.touch()
        ctx, bus, recorder = _recorder(ctx)
        try:
            with _deny_rdwr_open_for_lock(lock_path):
                with recorder.command_span("service.register", "probe-svc",
                                          "service"):
                    pass
            records, _ = audit_mod.list_records(ctx)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].outcome, "success")
            self.assertEqual(records[0].source, "cli")
            self.assertEqual(recorder.gap_count(), 0)
        finally:
            recorder.uninstall()

    def test_refusal_recorded_when_lock_file_is_readonly_mode(self):
        # 字面复现 live 状态：锁文件 0444（非 root 视角等价于 0640）。
        ctx = _make_ctx()
        lock_path = locking_mod.lock_path_for(ctx)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o660)
        os.close(fd)
        os.chmod(lock_path, 0o444)
        ctx, bus, recorder = _recorder(ctx)
        try:
            with self.assertRaises(ValidationError):
                with recorder.command_span("ssh.key_add", "ubuntu", "user"):
                    raise ValidationError("拒绝测试")
            records, _ = audit_mod.list_records(ctx)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0].outcome, "refused")
        finally:
            recorder.uninstall()


class TestCliSshAddWiring(unittest.TestCase):
    def test_cmd_ssh_add_does_not_pass_ctx_to_user_service(self):
        # Phase 12 附带修复：UserService.add_key 不收 ctx（ctx 在
        # self.ctx 里），cmd_ssh_add 多传一个 ctx 会让 purpose 顶掉
        # name 形参再与 name= 关键字冲突（TypeError），`ssh add` 经
        # CLI 一直不可用。只测接线，不碰 live authorized_keys。
        ctx = _make_ctx()
        seen = {}

        class _FakeService:
            def __init__(self, ctx_arg):
                seen["ctx"] = ctx_arg

            def add_key(self, *args, **kwargs):
                seen["args"] = args
                seen["kwargs"] = kwargs

        args = mock.Mock()
        args.user = "ubuntu"
        args.key = "ssh-ed25519 AAAA test"
        args.purpose = "test"
        args.name = "probe"
        args.yes = True
        args.plan = False
        with mock.patch.object(cli_mod.user_mod, "UserService",
                               _FakeService):
            self.assertEqual(cli_mod.cmd_ssh_add(ctx, args), 0)
        self.assertIs(seen["ctx"], ctx)
        self.assertEqual(seen["args"],
                         ("ubuntu", "ssh-ed25519 AAAA test", "test"))
        self.assertEqual(seen["kwargs"],
                         {"name": "probe", "yes": True,
                          "plan_only": False,
                          "confirm_root": args.confirm_root})


class TestCliRefusalAuditPath(unittest.TestCase):
    def _uninstall_default_bus_recorder(self):
        bus = events_emitter.default_bus()
        installed = audit_mod._INSTALLED.get(id(bus))
        if installed is not None and installed[1] is not None:
            installed[1].uninstall()

    def test_cli_ssh_config_set_refusal_is_audited(self):
        # CLI 全路径：Port abc 在 domain 层校验就拒绝，不碰 live sshd；
        # main() 的 command_span 应记一条 refused 审计记录，返回 2。
        ctx = _make_ctx()
        err = io.StringIO()
        try:
            with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                                   return_value=ctx), \
                    redirect_stderr(err):
                rc = cli_mod.main(["ssh", "config", "set",
                                   "Port", "abc", "--yes"])
        finally:
            self._uninstall_default_bus_recorder()
        self.assertEqual(rc, 2)
        self.assertIn("AIR-INPUT-001", err.getvalue())
        records, _ = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].action, "ssh.sshd_config_set")
        self.assertEqual(records[0].subject, "Port")
        self.assertEqual(records[0].outcome, "refused")

    def test_pre_dispatch_refusal_is_out_of_scope(self):
        # 分发前拒绝（argparse 用法错误：缺参数）不在审计范围——
        # 此时还没有 span：AuditAction 与 recorder 都只在成功解析出
        # 一条写命令后才存在；用法错误不是一次被审计的写操作，
        # 记它会把“打错命令”与“拒绝一次写操作”混为一谈。
        # command_span 覆盖从分发起的一切（含 ensure_ops_context），
        # 只覆盖不到解析与 Context 引导。
        ctx = _make_ctx()
        err = io.StringIO()
        with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                               return_value=ctx), \
                redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                cli_mod.main(["ssh", "config", "set"])
        self.assertEqual(caught.exception.code, 2)
        log_path = unified_log_path_for(ctx)
        self.assertFalse(log_path.exists())


if __name__ == "__main__":
    unittest.main()
