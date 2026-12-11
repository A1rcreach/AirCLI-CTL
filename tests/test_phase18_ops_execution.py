"""Phase 18：CLI 调用身份开放、内部执行默认 ops。

覆盖（见 docs/architecture/history/phase-18-ops-execution.md）：
- 调用谁都能吊起 ctl，内部执行默认 ops：ensure_ops_context 的
  三路（root 降级 / ops 直通 / 其他用户 sudo -u ops 重执行）；
- 例外表：_broker（socket 激活的 root 进程）、init、uninstall、提权上下文命令不切换；
  旧的 _privileged 入口已删除；
- 只在真实 CLI 入口（argv 未提供）时切换，编程式 main(argv)
  不切换——单进程测试套件以 root 跑，进程内降级会永久改变
  测试进程的身份；
- 授权（broker）只认内核身份：ops 只是 anyone，没有额外权限；
  root 与管理组成员才是 admin；
- 审计：actor=ops + invoked_by=原始调用方（仅注释，永不参与
  权限判断）；SystemExit（重执行信号）不进审计；回填不编造
  invoked_by；
- Phase 17 遗留：ssh_probe._read_keys_direct 兜底守卫回归；
- init 装的 sudoers 规则：只有任何人以 ops 跑固定 airctl 入口的行
  （+ closefrom_override），没有到 root 的规则。

不联网、不碰真实服务器树；main() 的路由测试把命令函数本身
mock 掉，只断言“切不切换”。
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit.domain.audit_record import (  # noqa: E402
    AuditRecord,
    new_audit_record,
)
from airctl_pkg.audit.services import audit_service as audit_mod  # noqa: E402
from airctl_pkg.broker import client as broker_client  # noqa: E402
from airctl_pkg.broker import policy as broker_policy  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError,
)
from airctl_pkg.events.domain.events import new_event  # noqa: E402
from airctl_pkg.events.infrastructure import event_bus as bus_mod  # noqa: E402
from airctl_pkg.events.services import emitter as events_emitter  # noqa: E402
from airctl_pkg.interfaces import api as api_mod  # noqa: E402
from airctl_pkg.interfaces import cli as cli_mod  # noqa: E402
from airctl_pkg.log.infrastructure.unified_log import (  # noqa: E402
    log_path_for as unified_log_path_for,
)
from airctl_pkg.platform import privileges  # noqa: E402
from airctl_pkg.platform.probes import ssh_probe  # noqa: E402
from airctl_pkg.services import lifecycle  # noqa: E402

FAKE_FP = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    (base / "airctl").write_text("#!/bin/sh\n", encoding="utf-8")
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _event(kind, subject="", actor="ops", payload=None):
    from datetime import datetime, timezone
    return new_event(
        source=kind.split(".", 1)[0], kind=kind, severity="info",
        actor=actor, subject=subject, payload=payload or {},
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"))


class TestOpsHasNoExtraRights(unittest.TestCase):
    """新模型：broker 按内核身份授权，ops 只是 anyone——它“跑了 ops”
    这件事不带来任何权限（旧模型里 SUDO_USER=ops 就能放行）。"""

    def _caller(self, user, uid, groups=()):
        from airctl_pkg.broker.identity import Caller
        return Caller(uid=uid, gid=uid, pid=1, user=user,
                      groups=frozenset(groups))

    def test_ops_is_not_admin(self):
        roles = broker_policy.roles_for(self._caller("ops", 999, ("ops",)),
                                        broker_policy.PolicyConfig())
        self.assertEqual(roles, {broker_policy.ANYONE})

    def test_ops_cannot_write_someone_elses_keys(self):
        decision = broker_policy.authorize(
            self._caller("ops", 999, ("ops",)), "ssh.authorized_keys",
            {"user": "alice"}, broker_policy.PolicyConfig())
        self.assertFalse(decision.allowed)

    def test_admin_group_member_and_root_are_admin(self):
        config = broker_policy.PolicyConfig()
        self.assertIn(broker_policy.ADMIN, broker_policy.roles_for(
            self._caller("ubuntu", 1000, ("ubuntu", "sudo")), config))
        self.assertIn(broker_policy.ADMIN, broker_policy.roles_for(
            self._caller("root", 0), config))


class TestEnsureOpsContext(unittest.TestCase):
    """ensure_ops_context 三路：root 降级 / ops 直通 / 他人重执行。"""

    def test_ops_proceeds_without_reexec(self):
        ctx = _make_ctx()
        with mock.patch.object(privileges, "is_root",
                               return_value=False), \
                mock.patch.object(privileges, "current_user",
                                  return_value="ops"), \
                mock.patch.object(broker_client, "establish") as establish, \
                mock.patch.object(broker_client, "disable_ptrace"), \
                mock.patch.object(privileges.subprocess, "run") as run:
            self.assertFalse(privileges.ensure_ops_context(ctx, ["status"]))
        run.assert_not_called()
        # ops 子进程先关 ptrace，再收养父进程传下来的 fd 3。
        establish.assert_called_once_with(adopt=True)

    def test_root_drops_to_ops(self):
        ctx = _make_ctx()
        with mock.patch.object(privileges, "is_root",
                               return_value=True), \
                mock.patch.object(privileges, "current_user",
                                  return_value="root"), \
                mock.patch.object(broker_client, "establish") as establish, \
                mock.patch.object(broker_client, "disable_ptrace"), \
                mock.patch.object(privileges, "drop_to_ops") as drop:
            self.assertFalse(privileges.ensure_ops_context(ctx, ["status"]))
        drop.assert_called_once_with(ctx)
        # 先以 root 身份连上 broker，再降权。
        establish.assert_called_once_with()

    def test_root_drop_failure_is_permission_error(self):
        ctx = _make_ctx()
        with mock.patch.object(privileges, "is_root",
                               return_value=True), \
                mock.patch.object(privileges, "current_user",
                                  return_value="root"), \
                mock.patch.object(broker_client, "establish"), \
                mock.patch.object(privileges, "drop_to_ops",
                                  side_effect=KeyError("ops")):
            with self.assertRaises(PermissionBoundaryError):
                privileges.ensure_ops_context(ctx, ["status"])

    def test_other_user_reexecs_via_sudo_as_ops(self):
        ctx = _make_ctx()
        entry = str(ctx.entry_path())
        result = mock.Mock(returncode=3)
        with mock.patch.object(privileges, "is_root",
                               return_value=False), \
                mock.patch.object(privileges, "current_user",
                                  return_value="ubuntu"), \
                mock.patch.object(broker_client, "establish",
                                  return_value=mock.Mock()), \
                mock.patch.object(broker_client, "handoff_fd",
                                  return_value=3), \
                mock.patch.object(privileges, "handoff_is_safe",
                                  return_value=True), \
                mock.patch.object(privileges.subprocess, "run",
                                  return_value=result) as run:
            with self.assertRaises(SystemExit) as caught:
                privileges.ensure_ops_context(ctx, ["ssh", "list"])
        self.assertEqual(caught.exception.code, 3)
        # 原始调用方的已认证连接作为 fd 3 带过 sudo（-C 4 保留 0-3）。
        run.assert_called_once_with(
            ["sudo", "-C", "4", "-u", "ops", entry, "ssh", "list"],
            check=False, pass_fds=(3,))

    def test_no_handoff_without_ptrace_protection(self):
        # yama ptrace_scope<1（或没有 yama）：fd 3 在 ops 子进程启动窗口里
        # 可被任何 ops 进程 ptrace 取走 → 不交出连接（失败即关闭）。
        ctx = _make_ctx()
        entry = str(ctx.entry_path())
        handoff = mock.Mock(return_value=3)
        for scope in (None, 0):
            with self.subTest(scope=scope), \
                    mock.patch.object(privileges, "is_root", return_value=False), \
                    mock.patch.object(privileges, "current_user",
                                      return_value="alice"), \
                    mock.patch.object(broker_client, "establish",
                                      return_value=mock.Mock()), \
                    mock.patch.object(broker_client, "handoff_fd", handoff), \
                    mock.patch.object(privileges.broker_deploy, "ptrace_scope",
                                      return_value=scope), \
                    redirect_stderr(io.StringIO()), \
                    mock.patch.object(privileges.subprocess, "run",
                                      return_value=mock.Mock(returncode=0)) as run:
                with self.assertRaises(SystemExit):
                    privileges.ensure_ops_context(ctx, ["ssh", "list"])
                run.assert_called_once_with(
                    ["sudo", "-u", "ops", entry, "ssh", "list"],
                    check=False, pass_fds=())
        handoff.assert_not_called()

    def test_reexec_without_broker_does_not_pass_fds(self):
        ctx = _make_ctx()
        entry = str(ctx.entry_path())
        with mock.patch.object(privileges, "is_root", return_value=False), \
                mock.patch.object(privileges, "current_user",
                                  return_value="alice"), \
                mock.patch.object(broker_client, "establish",
                                  return_value=None), \
                mock.patch.object(privileges.subprocess, "run",
                                  return_value=mock.Mock(returncode=0)) as run:
            with self.assertRaises(SystemExit):
                privileges.ensure_ops_context(ctx, ["status"])
        run.assert_called_once_with(["sudo", "-u", "ops", entry, "status"],
                                    check=False, pass_fds=())

    def test_reexec_exit_code_zero_passes_through(self):
        ctx = _make_ctx()
        with mock.patch.object(privileges, "is_root",
                               return_value=False), \
                mock.patch.object(privileges, "current_user",
                                  return_value="grok"), \
                mock.patch.object(broker_client, "establish",
                                  return_value=None), \
                mock.patch.object(privileges.subprocess, "run",
                                  return_value=mock.Mock(returncode=0)):
            with self.assertRaises(SystemExit) as caught:
                privileges.ensure_ops_context(ctx, ["status"])
        self.assertEqual(caught.exception.code, 0)


class TestOpsExecutionExceptions(unittest.TestCase):
    """例外表：真实解析结果进 _is_ops_execution_exception。"""

    def _args(self, argv):
        ctx = _make_ctx()
        parser = cli_mod._build_parser(ctx)
        return parser.parse_args(argv)

    def test_init_and_uninstall_are_exceptions(self):
        self.assertTrue(cli_mod._is_ops_execution_exception(
            self._args(["init"])))
        self.assertTrue(cli_mod._is_ops_execution_exception(
            self._args(["uninstall", "--yes"])))

    def test_sudo_context_commands_are_exceptions(self):
        self.assertTrue(cli_mod._is_ops_execution_exception(
            self._args(["install", "--type", "apt", "--name", "htop"])))
        self.assertTrue(cli_mod._is_ops_execution_exception(
            self._args(["add", "--kind", "system", "--name", "x"])))
        self.assertTrue(cli_mod._is_ops_execution_exception(
            self._args(["add", "--kind", "env", "--name", "x"])))

    def test_normal_add_and_read_commands_are_not_exceptions(self):
        for argv in (["add", "--kind", "server", "--name", "x"],
                     ["add", "--kind", "agents", "--name", "x"],
                     ["install", "--type", "binary", "--name", "x",
                      "--url", "https://example.org/x"],
                     ["status"], ["health"], ["list"], ["config"],
                     ["ssh", "list"], ["user", "add", "--name", "grok"],
                     ["user", "group", "create", "--name", "bots"],
                     ["bot", "add", "--name", "grok", "--generate-key"],
                     ["plan", "ssh", "add", "--user", "x"],
                     ["audit-log", "verify"], ["events", "list"]):
            with self.subTest(argv=argv):
                self.assertFalse(cli_mod._is_ops_execution_exception(
                    self._args(argv)))


class TestMainIdentitySwitch(unittest.TestCase):
    """main() 的身份切换路由：只在真实 CLI 入口（argv 未提供）时
    切换；编程式 main(argv) 不切换。命令函数本身 mock 掉。"""

    def _uninstall_default_bus_recorder(self):
        bus = events_emitter.default_bus()
        installed = audit_mod._INSTALLED.get(id(bus))
        if installed is not None and installed[1] is not None:
            installed[1].uninstall()

    def _run_main(self, argv, switch, patches):
        ctx = _make_ctx()
        out, err = io.StringIO(), io.StringIO()
        try:
            with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                                   return_value=ctx), \
                    mock.patch.object(cli_mod.privileges,
                                      "ensure_ops_context", switch), \
                    mock.patch.object(sys, "argv", ["airctl", *argv]), \
                    redirect_stdout(out), redirect_stderr(err):
                for patch in patches:
                    patch.start()
                try:
                    return cli_mod.main(), ctx, out, err
                finally:
                    for patch in reversed(patches):
                        patch.stop()
        finally:
            self._uninstall_default_bus_recorder()

    def test_real_entry_switches_for_read_command(self):
        switch = mock.Mock(return_value=False)
        with mock.patch.object(api_mod, "info", return_value={
                "command_name": "airctl", "root": "/aircreach",
                "user": "ops", "group": "ops", "identity": None}):
            rc, _ctx, _out, _err = self._run_main(
                ["config"], switch, [])
        self.assertEqual(rc, 0)
        switch.assert_called_once()
        self.assertEqual(switch.call_args.args[1], ["config"])

    def test_real_entry_switches_for_server_add(self):
        switch = mock.Mock(return_value=False)
        patch = mock.patch.object(cli_mod.wizard, "add", return_value=0)
        rc, _ctx, _out, _err = self._run_main(
            ["add", "--kind", "server", "--name", "x"], switch, [patch])
        self.assertEqual(rc, 0)
        switch.assert_called_once()

    def test_real_entry_skips_switch_for_init(self):
        switch = mock.Mock(return_value=False)
        patch = mock.patch.object(cli_mod.lifecycle, "do_init",
                                  return_value=0)
        rc, _ctx, _out, _err = self._run_main(["init"], switch, [patch])
        self.assertEqual(rc, 0)
        switch.assert_not_called()

    def test_real_entry_skips_switch_for_uninstall(self):
        switch = mock.Mock(return_value=False)
        patch = mock.patch.object(cli_mod.lifecycle, "do_uninstall",
                                  return_value=0)
        rc, _ctx, _out, _err = self._run_main(
            ["uninstall", "--yes"], switch, [patch])
        self.assertEqual(rc, 0)
        switch.assert_not_called()

    def test_real_entry_skips_switch_for_apt_install(self):
        switch = mock.Mock(return_value=False)
        patch = mock.patch.object(cli_mod, "cmd_install", return_value=0)
        rc, _ctx, _out, _err = self._run_main(
            ["install", "--type", "apt", "--name", "htop"], switch, [patch])
        self.assertEqual(rc, 0)
        switch.assert_not_called()

    def test_real_entry_skips_switch_for_system_add(self):
        switch = mock.Mock(return_value=False)
        patch = mock.patch.object(cli_mod.wizard, "add", return_value=0)
        rc, _ctx, _out, _err = self._run_main(
            ["add", "--kind", "system", "--name", "x"], switch, [patch])
        self.assertEqual(rc, 0)
        switch.assert_not_called()

    def test_old_privileged_entry_is_gone(self):
        ctx = _make_ctx()
        with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                               return_value=ctx), \
                redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                cli_mod.main(["_privileged"])
        self.assertEqual(caught.exception.code, 2)

    def test_broker_entry_never_switches(self):
        from airctl_pkg.broker import server as broker_server
        switch = mock.Mock(return_value=False)
        ctx = _make_ctx()
        with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                               return_value=ctx), \
                mock.patch.object(cli_mod.privileges,
                                  "ensure_ops_context", switch), \
                mock.patch.object(broker_server, "serve_socket_activated") as serve, \
                mock.patch.object(sys, "argv", ["airctl", "_broker"]):
            rc = cli_mod.main()
        self.assertEqual(rc, 0)
        serve.assert_called_once_with(ctx)
        switch.assert_not_called()

    def test_broker_entry_refuses_non_root(self):
        from airctl_pkg.broker import server as broker_server
        with mock.patch.object(broker_server.os, "geteuid", return_value=1000):
            with self.assertRaises(PermissionBoundaryError):
                broker_server.serve_socket_activated(_make_ctx())

    def test_programmatic_call_does_not_switch(self):
        switch = mock.Mock(return_value=False)
        ctx = _make_ctx()
        try:
            with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                                   return_value=ctx), \
                    mock.patch.object(cli_mod.privileges,
                                      "ensure_ops_context", switch), \
                    mock.patch.object(api_mod, "info", return_value={
                        "command_name": "airctl", "root": "/aircreach",
                        "user": "ops", "group": "ops",
                        "identity": None}), \
                    redirect_stdout(io.StringIO()):
                rc = cli_mod.main(["config"])
        finally:
            self._uninstall_default_bus_recorder()
        self.assertEqual(rc, 0)
        switch.assert_not_called()

    def test_switch_failure_is_pre_dispatch_and_unaudited(self):
        ctx = _make_ctx()
        err = io.StringIO()
        try:
            with mock.patch.object(cli_mod.bootstrap_mod, "build_context",
                                   return_value=ctx), \
                    mock.patch.object(
                        cli_mod.privileges, "ensure_ops_context",
                        side_effect=PermissionBoundaryError(
                            "管理用户尚未初始化")), \
                    mock.patch.object(sys, "argv",
                                      ["airctl", "ssh", "list"]), \
                    redirect_stderr(err):
                rc = cli_mod.main()
        finally:
            self._uninstall_default_bus_recorder()
        self.assertEqual(rc, 2)
        # 记录器还没装上：统一日志根本不存在，不存在一条
        # “切换失败”的审计记录（分发前失败，与用法错误同类）。
        self.assertFalse(unified_log_path_for(ctx).exists())


class TestAuditInvokedBy(unittest.TestCase):
    """审计：actor=ops（内部执行者）+ invoked_by=原始调用方。"""

    def _recorder(self, sudo_user=None):
        ctx = _make_ctx()
        bus = bus_mod.EventBus()
        env = {"SUDO_USER": sudo_user} if sudo_user is not None else {}
        with mock.patch.dict(os.environ, env, clear=False):
            if sudo_user is None:
                os.environ.pop("SUDO_USER", None)
                recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
            else:
                recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        return ctx, bus, recorder

    def test_invoked_by_from_sudo_user(self):
        self.assertEqual(
            audit_mod.invoked_by_from_environment({"SUDO_USER": "grok"}),
            "grok")
        self.assertEqual(
            audit_mod.invoked_by_from_environment({"SUDO_USER": "ubuntu"}),
            "ubuntu")

    def test_invoked_by_falls_back_to_current_user(self):
        import pwd
        expected = pwd.getpwuid(os.geteuid()).pw_name
        self.assertEqual(
            audit_mod.invoked_by_from_environment({}), expected)
        self.assertEqual(
            audit_mod.invoked_by_from_environment({"SUDO_USER": "  "}),
            expected)

    def test_command_span_stamps_actor_ops_and_invoked_by(self):
        ctx, _bus, recorder = self._recorder(sudo_user="ubuntu")
        try:
            with recorder.command_span("ssh.key_add", FAKE_FP, "key"):
                pass
            records, _ = audit_mod.list_records(ctx)
        finally:
            recorder.uninstall()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].actor, "ops")
        self.assertEqual(records[0].invoked_by, "ubuntu")

    def test_event_path_stamps_invoked_by(self):
        ctx, bus, recorder = self._recorder(sudo_user="grok")
        try:
            bus.publish(_event("ssh.key_added", subject=FAKE_FP,
                               payload={"user": "grok",
                                        "key_name": "probe"}))
            records, _ = audit_mod.list_records(ctx)
        finally:
            recorder.uninstall()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].actor, "ops")
        self.assertEqual(records[0].invoked_by, "grok")

    def test_system_exit_is_not_recorded(self):
        ctx, _bus, recorder = self._recorder(sudo_user="ubuntu")
        try:
            with self.assertRaises(SystemExit):
                with recorder.command_span("ssh.key_add", FAKE_FP, "key"):
                    raise SystemExit(0)
            records, _ = audit_mod.list_records(ctx)
        finally:
            recorder.uninstall()
        # 重执行信号不是一次命令结果：父进程不记 success 也不记
        # failure，子进程自己记；缺口也不应增加。
        self.assertEqual(records, [])
        self.assertEqual(recorder.gap_count(), 0)

    def test_old_record_without_invoked_by_reads_back_empty(self):
        record = new_audit_record(action="ssh.key_add", actor="ops")
        data = record.to_dict()
        del data["invoked_by"]
        self.assertEqual(AuditRecord.from_dict(data).invoked_by, "")

    def test_backfill_does_not_fabricate_invoked_by(self):
        # 先清掉默认总线上可能残留的记录器：emit 会走默认总线，
        # 残留记录器会在事件路径上盖 invoked_by，干扰本断言。
        bus = events_emitter.default_bus()
        installed = audit_mod._INSTALLED.get(id(bus))
        if installed is not None and installed[1] is not None:
            installed[1].uninstall()
        ctx = _make_ctx()
        events_emitter.emit(ctx, source="ssh", kind="ssh.key_added",
                            severity="info", actor="ops", subject=FAKE_FP,
                            payload={"user": "ubuntu",
                                     "key_name": "probe"})
        recorder = audit_mod.AuditRecorder(ctx)
        try:
            summary = recorder.backfill()
        finally:
            recorder.uninstall()
        self.assertGreaterEqual(summary["added"], 1)
        records, _ = audit_mod.list_records(ctx)
        event_records = [r for r in records
                         if r.source in ("event", "backfill")]
        self.assertTrue(event_records)
        for record in event_records:
            self.assertEqual(record.invoked_by, "")


class TestGroupSubjectTypeAudited(unittest.TestCase):
    """Phase 17 遗留 bug：用户组写命令审成 subject_type "group"，
    但审计模型与统一日志的 SUBJECT_TYPES 里没有 "group"，组命令的
    审计记录全部因校验失败而丢（只剩 AIR-AUDIT-001 缺口）。
    Phase 18 两处都补上 "group"。"""

    def _recorder(self, sudo_user=None):
        ctx = _make_ctx()
        bus = bus_mod.EventBus()
        env = {"SUDO_USER": sudo_user} if sudo_user is not None else {}
        with mock.patch.dict(os.environ, env, clear=False):
            if sudo_user is None:
                os.environ.pop("SUDO_USER", None)
            recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        return ctx, bus, recorder

    def test_group_subject_type_is_valid_in_both_models(self):
        record = new_audit_record(action="user.group_create",
                                  subject="bots", subject_type="group",
                                  actor="ops")
        self.assertEqual(record.subject_type, "group")
        from airctl_pkg.log.domain.log_entry import LogEntry
        entry = LogEntry.from_record("audit", record.to_dict())
        self.assertEqual(entry.subject_type, "group")

    def test_group_command_span_writes_record_without_gap(self):
        ctx, _bus, recorder = self._recorder(sudo_user="ubuntu")
        try:
            with recorder.command_span("user.group_create", "bots",
                                      "group"):
                pass
            records, _ = audit_mod.list_records(ctx)
        finally:
            recorder.uninstall()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].action, "user.group_create")
        self.assertEqual(records[0].subject_type, "group")
        self.assertEqual(records[0].outcome, "success")
        self.assertEqual(recorder.gap_count(), 0)


class TestOldLogLinesStillVerify(unittest.TestCase):
    """hash 链兼容：Phase 18 之前写的旧行（没有 invoked_by 字段）
    必须照常验过——invoked_by 不进 hash（它是可伪造的注释，
    不是防篡改的事实），新旧记录用同一规则校验。"""

    def _write_old_line(self, ctx):
        import hashlib
        from airctl_pkg.log.domain.log_entry import (
            GENESIS_PREV_HASH,
            canonical_json,
            new_log_entry,
        )
        entry = new_log_entry(
            "audit", "cli", actor="ops", action="ssh.key_add",
            subject=FAKE_FP, subject_type="key", outcome="success",
            correlation_id="old-line-test")
        data = entry.to_dict()
        data.pop("invoked_by", None)
        data["seq"] = 1
        data["prev_hash"] = GENESIS_PREV_HASH
        # 旧规则算 hash：除 entry_hash 外全部字段（当时没有 invoked_by）。
        data["entry_hash"] = hashlib.sha256(canonical_json(
            {k: v for k, v in data.items() if k != "entry_hash"}
        ).encode("utf-8")).hexdigest()
        path = unified_log_path_for(ctx)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        return data

    def test_old_line_without_invoked_by_verifies(self):
        from airctl_pkg.log.infrastructure.unified_log import UnifiedLog
        ctx = _make_ctx()
        self._write_old_line(ctx)
        result = UnifiedLog(unified_log_path_for(ctx)).verify()
        self.assertTrue(result["ok"], result)
        records, corrupt = audit_mod.list_records(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].invoked_by, "")
        self.assertEqual(corrupt, 0)

    def test_tampering_invoked_by_keeps_chain_but_actor_breaks_it(self):
        from airctl_pkg.log.infrastructure.unified_log import UnifiedLog
        ctx = _make_ctx()
        bus = bus_mod.EventBus()
        with mock.patch.dict(os.environ, {"SUDO_USER": "ubuntu"}):
            recorder = audit_mod.AuditRecorder(ctx, bus=bus).install()
        try:
            with recorder.command_span("ssh.key_add", FAKE_FP, "key"):
                pass
        finally:
            recorder.uninstall()
        log_path = unified_log_path_for(ctx)
        self.assertTrue(
            UnifiedLog(log_path).verify()["ok"])
        # 改 invoked_by（注释字段）：链不断。
        text = log_path.read_text(encoding="utf-8")
        self.assertIn('"invoked_by": "ubuntu"', text)
        log_path.write_text(text.replace('"invoked_by": "ubuntu"',
                                        '"invoked_by": "grok"'),
                            encoding="utf-8")
        self.assertTrue(
            UnifiedLog(log_path).verify()["ok"])
        # 改 actor（事实字段）：链断。
        text = log_path.read_text(encoding="utf-8")
        log_path.write_text(text.replace('"actor": "ops"',
                                        '"actor": "ubuntu"', 1),
                            encoding="utf-8")
        self.assertFalse(
            UnifiedLog(log_path).verify()["ok"])


class TestProbeGuardRegression(unittest.TestCase):
    """Phase 17 遗留：_read_keys_direct 兜底读不可 stat 的家目录时
    不抛错、不炸掉整个发现过程。"""

    def test_unstatable_ssh_dir_returns_not_present(self):
        # 用不存在的家目录：stat / 读文件必然报 OSError（与 root
        # 身份无关，不依赖 /root 的真实权限），断言只看守卫行为。
        with mock.patch.object(Path, "is_dir",
                               side_effect=PermissionError(13, "denied")), \
                mock.patch.object(Path, "is_file",
                                  side_effect=PermissionError(13, "denied")):
            result = ssh_probe._read_keys_direct(
                "root", "/nonexistent-home-xyz")
        self.assertFalse(result["ssh_dir_exists"])
        self.assertFalse(result["authorized_keys_exists"])
        self.assertFalse(result["readable"])
        self.assertEqual(result["keys"], [])
        self.assertEqual(result["key_count"], 0)

    def test_collect_user_keys_survives_privileged_failure(self):
        ctx = _make_ctx()
        with mock.patch.object(ssh_probe.broker_client, "request",
                               side_effect=Exception("helper down")), \
                mock.patch.object(Path, "is_dir",
                                  side_effect=PermissionError(13, "denied")), \
                mock.patch.object(Path, "is_file",
                                  side_effect=PermissionError(13, "denied")):
            user = ssh_probe._collect_user_keys(
                ctx, "root", 0, "/nonexistent-home-xyz", "/bin/bash")
        self.assertEqual(user.name, "root")
        self.assertFalse(user.ssh_dir_exists)
        self.assertEqual(user.note, "无 .ssh 目录")


class TestSudoersInvokeRule(unittest.TestCase):
    """init 装的 sudoers：只有“任何人以 ops 跑固定 airctl 入口”这一条
    （调用开放），没有到 root 的规则；特权只经 broker。"""

    def test_install_sudoers_has_no_root_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "airctl"
            check = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(lifecycle.settings, "SUDOERS_PATH",
                                   target), \
                    mock.patch.object(lifecycle.shell, "run",
                                      return_value=check) as run:
                lifecycle._install_sudoers("ops")
            text = target.read_text(encoding="utf-8")
            # 没有任何到 root 的规则；只保留调用开放的 ops 规则，外加
            # closefrom_override 让 broker 连接（fd 3）带过 sudo。
            self.assertNotIn("(root)", text)
            self.assertNotIn("_privileged", text)
            self.assertIn(
                "Defaults!/aircreach/.system/airctl/airctl closefrom_override\n",
                text)
            self.assertIn(
                "ALL ALL=(ops) NOPASSWD: "
                "/aircreach/.system/airctl/airctl\n", text)
            self.assertEqual(oct(target.stat().st_mode & 0o777), "0o440")
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:2],
                             ["visudo", "-cf"])

    def test_install_sudoers_refuses_symlink_target(self):
        from airctl_pkg.domain.errors import UnsafePathError
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"
            real.write_text("x", encoding="utf-8")
            link = Path(tmp) / "airctl"
            link.symlink_to(real)
            with mock.patch.object(lifecycle.settings, "SUDOERS_PATH",
                                   link):
                with self.assertRaises(UnsafePathError):
                    lifecycle._install_sudoers("ops")


if __name__ == "__main__":
    unittest.main()
