"""Phase 22：per-service 运行身份例外（komari-agent 改 ubuntu）。

覆盖（见 docs/architecture/history/phase-22-per-service-run-as.md）：
- 领域：RunAsException 字段校验、与规格一致性、清单 round-trip；
  旧 dict 无 run_as 键→None，as_dict 无例外时不写 run_as 键
  （清单 generation 不被无辜 +1，Phase 16 R-06）；
- 校验链 service.set_run_as：服务名、例外用户、例外组、原因；
- 插件守卫 validate_run_as（mock pwd/grp）：ops 默认放行、
  无例外非 ops 拒绝、root 拒绝、用户/组不存在拒绝、例外与
  规格不一致拒绝、ops 规格带例外拒绝；渲染 User=ubuntu/
  Group=ubuntu，沙箱（ProtectSystem/ProtectHome/ReadWritePaths/
  NoNewPrivileges）不变；
- L3 set-run-as（FakeAdapter + 临时清单）：未装 unit 只写清单；
  已装 unit 重渲染 + 重启 + 清单更新 + MainPID 变化；--yes
  缺失拒绝；root/未知用户/与 ops 相同/重复例外拒绝；--clear
  恢复 ops；清单与 live ExecStart 对不上拒绝；重启失败时
  补偿把旧身份 unit 装回去、清单不动；
- 接线：AUDITED_COMMANDS 有 ("service", "set-run-as")；
  observed.ServiceState 带 run_as；list_services 标注例外；
- 线上回归（只在服务器以 root 跑时执行，本机自动跳过）：
  komari-agent unit 文件 User=ubuntu/Group=ubuntu、进程以
  ubuntu 跑、agent active、status 显示例外、health UP、
  审计链通过、ubuntu sudo -n true 可用、其他服务仍是 ops。

不联网；秘密（komari-agent 的 -t 参数）永不进测试——
live ExecStart 用非秘密前缀，fake 的 read_unit 只还前缀。
"""
import grp
import json
import os
import pwd
import sys
import tempfile
import unittest
from dataclasses import replace as _replace_spec
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit import boundary as audit_boundary  # noqa: E402
from airctl_pkg.domain import observed as observed_mod  # noqa: E402
from airctl_pkg.domain import systemd_units as units_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    ConfirmationError,
    ServiceManagerError,
    StorageError,
    UnsafePathError,
    ValidationError,
)
from airctl_pkg.domain.service_spec import RunAsException, ServiceSpec  # noqa: E402
from airctl_pkg.domain.validation_chain import run_chain  # noqa: E402
from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.plugins import systemd as systemd_mod  # noqa: E402
from airctl_pkg.services import listing as listing_mod  # noqa: E402
from airctl_pkg.services import service_run_as as run_as_mod  # noqa: E402

REASON = ("Komari 终端继承 agent 进程用户；ops 终端不可用（无 sudo、"
          "切不了用户）；ubuntu 是面板操作员账号。")
KOMARI_PREFIX = ("/aircreach/server/komari-agent", "agent",
                 "-e", "http://127.0.0.1:25774")


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _register(ctx, name="komari-agent", service_unit="",
              status="active", exec_start=KOMARI_PREFIX):
    target = ctx.root / "server" / name
    target.mkdir(parents=True, exist_ok=True)
    return manifest_mod.record(
        ctx, name, "server", "binary-manual", target,
        exec_start=list(exec_start), user="ops", group="ops",
        environment_paths={"HOME": ".", "TMPDIR": "."},
        service_unit=service_unit, restart="always",
        status=status)


class _FakeAccount:
    def __init__(self, uid, gid=1000):
        self.pw_uid = uid
        self.pw_gid = gid


class _FakeGroup:
    def __init__(self, gid):
        self.gr_gid = gid


def _fake_accounts():
    """mock pwd/grp：ops（1001）、ubuntu（1000）、root（0）。"""
    accounts = {"ops": _FakeAccount(1001), "ubuntu": _FakeAccount(1000),
                "root": _FakeAccount(0)}
    groups = {"ops": _FakeGroup(1001), "ubuntu": _FakeGroup(1000),
              "root": _FakeGroup(0)}

    def getpwnam(name):
        try:
            return accounts[name]
        except KeyError:
            raise KeyError(name)

    def getgrnam(name):
        try:
            return groups[name]
        except KeyError:
            raise KeyError(name)

    return getpwnam, getgrnam


class _AccountsPatch:
    """with 块里把 pwd.getpwnam / grp.getgrnam 换成假账号表。"""

    def __enter__(self):
        getpwnam, getgrnam = _fake_accounts()
        self._patches = (mock.patch.object(pwd, "getpwnam",
                                           side_effect=getpwnam),
                         mock.patch.object(grp, "getgrnam",
                                           side_effect=getgrnam))
        for patch in self._patches:
            patch.start()
        return self

    def __exit__(self, *exc):
        for patch in reversed(self._patches):
            patch.stop()
        return False


class FakeAdapter:
    """In-memory stand-in：install 走真插件守卫，重渲染后重启换 PID。

    live_argv：设为完整 live argv（含秘密参数，如 komari 的 -t）
    时，read_unit 按它渲染——模拟真实 unit 里 ExecStart 带秘密、
    清单里只存非秘密前缀的状态；不设时按清单 spec 渲染。
    """

    def __init__(self, ctx, fail_restart_once=False):
        self.ctx = ctx
        self.calls = []
        self.install_specs = []
        self.installed = {}
        self.fail_restart_once = fail_restart_once
        self.live_argv = None

    def install(self, spec):
        systemd_mod.validate_run_as(self.ctx, spec)
        self.calls.append(("install", spec.name, spec.user, spec.group))
        self.install_specs.append(spec)
        # install 本身不重启进程：MainPID 只有 restart 才变（否则
        # 第二次 set-run-as 的 MainPID 变化断言会被假象触发）。
        previous = self.installed.get(spec.name, {})
        self.installed[spec.name] = {
            "unit": spec.unit_name, "ActiveState": "active",
            "SubState": "running",
            "MainPID": previous.get("MainPID", "1234")}
        return {"unit": spec.unit_name, "state": "enabled"}

    def read_unit(self, unit):
        name = unit.removeprefix("airctl-").removesuffix(".service")
        record = manifest_mod.load_manifest(self.ctx)
        spec = next(item.spec for item in record if item.name == name)
        if self.live_argv is not None:
            spec = _replace_spec(spec, exec_start=tuple(self.live_argv))
        return {"unit": unit,
                "content": systemd_mod.render_unit(spec)}

    def show_unit(self, unit):
        return {"unit": unit, "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running",
                "MainPID": "1234"}

    def status(self, name):
        state = self.installed.get(name)
        if state is None:
            return {"unit": f"airctl-{name}.service",
                    "LoadState": "not-found", "ActiveState": "inactive",
                    "SubState": "dead", "MainPID": "0"}
        return {"unit": state["unit"], "LoadState": "loaded",
                "ActiveState": state["ActiveState"],
                "SubState": state["SubState"], "MainPID": state["MainPID"]}

    def restart(self, name, mode="replace"):
        if self.fail_restart_once:
            self.fail_restart_once = False
            raise ServiceManagerError("fake restart 失败（测试用）")
        self.calls.append(("restart", name))
        state = self.installed[name]
        state["MainPID"] = str(int(state["MainPID"]) + 1)
        state["ActiveState"] = "active"
        return {"unit": f"airctl-{name}.service", "state": "restart",
                "mode": mode, "job_result": "done"}

    def start(self, name, mode="replace"):
        self.calls.append(("start", name))
        return {"unit": f"airctl-{name}.service", "state": "start",
                "mode": mode, "job_result": "done"}

    def stop(self, name, mode="replace"):
        self.calls.append(("stop", name))
        return {"unit": f"airctl-{name}.service", "state": "stop",
                "mode": mode, "job_result": "done"}

    def remove(self, name):
        self.calls.append(("remove", name))
        self.installed.pop(name, None)
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def disable(self, name):
        self.calls.append(("disable", name))
        return {"unit": f"airctl-{name}.service", "state": "disabled"}

    def logs(self, name, lines=50, since=None):
        return {"unit": f"airctl-{name}.service", "lines": "", "count": 0}


class TestRunAsExceptionDomain(unittest.TestCase):
    def _spec(self, user="ubuntu", group="ubuntu", run_as=None):
        return ServiceSpec(
            name="komari-agent", target="/aircreach/server/komari-agent",
            user=user, group=group,
            exec_start=KOMARI_PREFIX, run_as=run_as)

    def test_round_trip_preserves_exception(self):
        exc = RunAsException(user="ubuntu", group="ubuntu", reason=REASON,
                             approved_by="ops")
        spec = self._spec(run_as=exc)
        data = spec.as_dict()
        self.assertEqual(data["run_as"]["user"], "ubuntu")
        self.assertEqual(data["run_as"]["reason"], REASON)
        self.assertEqual(data["run_as"]["approved_by"], "ops")
        restored = ServiceSpec.from_dict(data)
        self.assertEqual(restored.run_as, exc)
        self.assertEqual(restored.user, "ubuntu")

    def test_old_dict_without_run_as_means_none(self):
        spec = self._spec()
        data = spec.as_dict()
        self.assertNotIn("run_as", data)
        restored = ServiceSpec.from_dict(data)
        self.assertIsNone(restored.run_as)

    def test_as_dict_without_exception_writes_no_run_as_key(self):
        # 清单 generation 是原始 dict 比对：无例外时多写 "run_as": None
        # 会让全部旧记录下次保存时 generation 全 +1（Phase 16 R-06）。
        spec = self._spec()
        self.assertNotIn("run_as", spec.as_dict())

    def test_exception_user_must_match_spec_user(self):
        exc = RunAsException(user="ubuntu", group="ubuntu", reason=REASON, approved_by="ops")
        with self.assertRaises(ValidationError):
            self._spec(user="ops", group="ops", run_as=exc)

    def test_exception_group_must_match_spec_group(self):
        exc = RunAsException(user="ubuntu", group="ops", reason=REASON, approved_by="ops")
        with self.assertRaises(ValidationError):
            self._spec(user="ubuntu", group="ubuntu", run_as=exc)

    def test_empty_reason_refused(self):
        with self.assertRaises(ValidationError):
            RunAsException(user="ubuntu", group="ubuntu", reason="", approved_by="ops")

    def test_multiline_reason_refused(self):
        with self.assertRaises(ValidationError):
            RunAsException(user="ubuntu", group="ubuntu",
                           reason="第一行\n第二行", approved_by="ops")

    def test_reason_over_500_refused(self):
        with self.assertRaises(ValidationError):
            RunAsException(user="ubuntu", group="ubuntu", reason="原" * 501, approved_by="ops")

    def test_reason_is_stripped(self):
        exc = RunAsException(user="ubuntu", group="ubuntu",
                             reason="  终端需要 ubuntu。  ", approved_by="ops")
        self.assertEqual(exc.reason, "终端需要 ubuntu。")

    def test_from_dict_missing_reason_refused(self):
        data = self._spec().as_dict()
        data["user"] = "ubuntu"
        data["group"] = "ubuntu"
        data["run_as"] = {"user": "ubuntu", "group": "ubuntu"}
        with self.assertRaises(ValidationError):
            ServiceSpec.from_dict(data)

    def test_from_dict_unknown_key_refused(self):
        data = self._spec().as_dict()
        data["run_as"] = {"user": "ubuntu", "group": "ubuntu",
                          "reason": REASON, "approved_by": "ops",
                          "surprise": "x"}
        with self.assertRaises(ValidationError):
            ServiceSpec.from_dict(data)


class TestValidationChain(unittest.TestCase):
    def test_valid_chain(self):
        out = run_chain("service.set_run_as", {
            "name": "komari-agent", "user": "ubuntu",
            "group": "ubuntu", "reason": REASON})
        self.assertEqual(out["instance_name"], "komari-agent")
        self.assertEqual(out["user_name"], "ubuntu")
        self.assertEqual(out["group_name"], "ubuntu")
        self.assertEqual(out["reason"], REASON)

    def test_missing_reason_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_run_as", {
                "name": "komari-agent", "user": "ubuntu",
                "group": "ubuntu", "reason": ""})

    def test_bad_user_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_run_as", {
                "name": "komari-agent", "user": "Ubuntu",
                "group": "ubuntu", "reason": REASON})

    def test_bad_group_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_run_as", {
                "name": "komari-agent", "user": "ubuntu",
                "group": "Ubuntu", "reason": REASON})

    def test_bad_service_name_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_run_as", {
                "name": "komari agent", "user": "ubuntu",
                "group": "ubuntu", "reason": REASON})


class TestExecStartPublicPrefix(unittest.TestCase):
    def test_flag_form_truncates_before_flag(self):
        argv = ("/x/agent", "-e", "http://127.0.0.1:25774",
                "-t", "FAKE-TOKEN-FOR-TEST-ONLY-0000")
        self.assertEqual(
            units_domain.exec_start_public_prefix(argv),
            ("/x/agent", "-e", "http://127.0.0.1:25774"))

    def test_inline_form_truncates_before_item(self):
        argv = ("/x/agent", "--token=FAKE", "--port", "8080")
        self.assertEqual(
            units_domain.exec_start_public_prefix(argv), ("/x/agent",))

    def test_no_secret_returns_as_is(self):
        argv = ("/bin/sleep", "infinity")
        self.assertEqual(
            units_domain.exec_start_public_prefix(argv), argv)

    def test_secret_at_start_returns_binary_only(self):
        argv = ("/x/agent", "--password", "FAKE", "--port", "1")
        self.assertEqual(
            units_domain.exec_start_public_prefix(argv), ("/x/agent",))

    def test_empty_returns_empty(self):
        self.assertEqual(units_domain.exec_start_public_prefix(()), ())


class TestValidateRunAsGuard(unittest.TestCase):
    def _spec(self, user="ops", group="ops", run_as=None):
        return ServiceSpec(
            name="komari-agent", target="/aircreach/server/komari-agent",
            user=user, group=group, exec_start=KOMARI_PREFIX,
            run_as=run_as)

    def _ctx(self):
        return make_ctx()

    def test_ops_without_exception_passes(self):
        systemd_mod.validate_run_as(self._ctx(), self._spec())

    def test_ops_with_exception_refused(self):
        exc = RunAsException(user="ops", group="ops", reason=REASON, approved_by="ops")
        with self.assertRaises(ValidationError):
            systemd_mod.validate_run_as(
                self._ctx(), self._spec(run_as=exc))

    def test_ubuntu_with_exception_passes(self):
        exc = RunAsException(user="ubuntu", group="ubuntu", reason=REASON, approved_by="ops")
        with _AccountsPatch():
            systemd_mod.validate_run_as(
                self._ctx(), self._spec(user="ubuntu", group="ubuntu",
                                        run_as=exc))

    def test_ubuntu_without_exception_refused(self):
        with self.assertRaises(UnsafePathError):
            systemd_mod.validate_run_as(
                self._ctx(), self._spec(user="ubuntu", group="ubuntu"))

    def test_root_refused(self):
        exc = RunAsException(user="root", group="root", reason=REASON, approved_by="ops")
        with _AccountsPatch():
            with self.assertRaises(UnsafePathError):
                systemd_mod.validate_run_as(
                    self._ctx(), self._spec(user="root", group="root",
                                            run_as=exc))

    def test_unknown_user_refused(self):
        exc = RunAsException(user="nobody-here", group="ubuntu",
                             reason=REASON, approved_by="ops")
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                systemd_mod.validate_run_as(
                    self._ctx(), self._spec(user="nobody-here",
                                            group="ubuntu", run_as=exc))

    def test_unknown_group_refused(self):
        exc = RunAsException(user="ubuntu", group="no-such-group",
                             reason=REASON, approved_by="ops")
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                systemd_mod.validate_run_as(
                    self._ctx(), self._spec(user="ubuntu",
                                            group="no-such-group",
                                            run_as=exc))

    def test_exception_mismatch_refused(self):
        exc = RunAsException(user="ubuntu", group="ubuntu", reason=REASON, approved_by="ops")
        with self.assertRaises(ValidationError):
            systemd_mod.validate_run_as(
                self._ctx(), self._spec(user="ops", group="ops",
                                        run_as=exc))


class TestRenderUnitException(unittest.TestCase):
    def setUp(self):
        # render_unit 要求工作目录真实存在（Phase 3 起的规则），
        # 用临时目录当 target；ReadWritePaths 随之是它的父父目录，
        # 线上的 =/aircreach 由服务器回归测试断言。
        self.target = Path(tempfile.mkdtemp()) / "komari-agent"
        self.target.mkdir(parents=True, exist_ok=True)

    def test_renders_ubuntu_and_keeps_sandbox(self):
        exc = RunAsException(user="ubuntu", group="ubuntu", reason=REASON, approved_by="ops")
        spec = ServiceSpec(
            name="komari-agent", target=str(self.target),
            user="ubuntu", group="ubuntu", exec_start=KOMARI_PREFIX,
            run_as=exc)
        text = systemd_mod.render_unit(spec)
        self.assertIn("User=ubuntu\n", text)
        self.assertIn("Group=ubuntu\n", text)
        self.assertIn("ProtectSystem=strict\n", text)
        self.assertIn("ProtectHome=yes\n", text)
        self.assertIn(f"ReadWritePaths={self.target.parent.parent}\n",
                      text)
        self.assertIn("NoNewPrivileges=yes\n", text)

    def test_renders_ops_without_exception_unchanged(self):
        spec = ServiceSpec(
            name="komari-agent", target=str(self.target),
            user="ops", group="ops", exec_start=KOMARI_PREFIX)
        text = systemd_mod.render_unit(spec)
        self.assertIn("User=ops\n", text)
        self.assertIn("Group=ops\n", text)


class TestSetRunAsL3(unittest.TestCase):
    def test_manifest_only_when_not_installed(self):
        ctx = make_ctx()
        _register(ctx, service_unit="")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            result = run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
        self.assertEqual(result["applied"], "manifest-only")
        self.assertEqual(result["run_as"]["user"], "ubuntu")
        self.assertEqual(backend.calls, [])
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.spec.run_as.user, "ubuntu")
        self.assertEqual(record.spec.user, "ubuntu")
        self.assertEqual(record.status, "active")

    def test_rerender_restart_and_manifest(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            result = run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        self.assertEqual(result["unit"], "airctl-komari-agent.service")
        self.assertEqual(result["before"]["user"], "ops")
        self.assertEqual(result["after"]["user"], "ubuntu")
        self.assertNotEqual(result["before"]["main_pid"],
                            result["after"]["main_pid"])
        self.assertEqual(result["after"]["active_state"], "active")
        install_calls = [c for c in backend.calls if c[0] == "install"]
        self.assertEqual(len(install_calls), 1)
        self.assertEqual(install_calls[0][2], "ubuntu")
        self.assertIn(("restart", "komari-agent"), backend.calls)
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.spec.user, "ubuntu")
        self.assertEqual(record.spec.group, "ubuntu")
        self.assertEqual(record.spec.run_as.reason, REASON)
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertEqual(record.status, "active")

    def test_manifest_keeps_public_prefix_when_live_has_secret(self):
        # 秘密只活在 unit 里：live argv 含 -t 假 token，渲染 spec
        # 带完整 argv（unit 要用），清单 spec 只留非秘密前缀。
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        backend.live_argv = KOMARI_PREFIX + (
            "-t", "FAKE-TOKEN-FOR-TEST-ONLY-0000")
        with _AccountsPatch():
            result = run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        # 渲染用的 spec 带完整 argv（含假 token），unit 才完整。
        self.assertEqual(tuple(backend.install_specs[0].exec_start),
                         tuple(backend.live_argv))
        # 清单里的 spec 只剩非秘密前缀，token 没进去。
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertNotIn("FAKE-TOKEN-FOR-TEST-ONLY-0000",
                         json.dumps(record.as_dict()))
        self.assertTrue(record.exec_start_has_secret)
        self.assertEqual(record.spec.run_as.user, "ubuntu")

    def test_yes_missing_refuses_and_changes_nothing(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ConfirmationError) as caught:
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason=REASON, backend=backend, yes=False)
        self.assertEqual(caught.exception.safe_detail,
                         "请确认后用 --yes 重新执行。")
        self.assertEqual(backend.calls, [])
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.run_as)
        self.assertEqual(record.spec.user, "ops")

    def test_root_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="root", group="root",
                    reason=REASON, backend=backend, yes=True)
        self.assertEqual(backend.calls, [])
        self.assertIsNone(manifest_mod.load_manifest(ctx)[0].spec.run_as)

    def test_unknown_user_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ghost", group="ubuntu",
                    reason=REASON, backend=backend, yes=True)

    def test_same_as_management_user_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ops", group="ops",
                    reason=REASON, backend=backend, yes=True)

    def test_missing_reason_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason="", backend=backend, yes=True)

    def test_duplicate_exception_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason="再设一次", backend=backend, yes=True)

    def test_clear_restores_ops(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
            result = run_as_mod.set_service_run_as(
                ctx, "komari-agent", clear=True, reason="不再需要终端。",
                backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        self.assertIsNone(result["run_as"])
        self.assertEqual(result["after"]["user"], "ops")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.run_as)
        self.assertEqual(record.spec.user, "ops")
        installs = [c for c in backend.calls if c[0] == "install"]
        self.assertEqual(installs[-1][2], "ops")

    def test_clear_with_user_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
            with self.assertRaises(ValidationError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", clear=True,
                    reason="x", backend=backend, yes=True)

    def test_clear_without_exception_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(StorageError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", clear=True, reason="清掉",
                    backend=backend, yes=True)

    def test_prefix_mismatch_refuses(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service",
                  exec_start=("/bin/true",))
        backend = FakeAdapter(ctx)

        def _drifted(unit):
            return {"unit": unit, "content": (
                "[Unit]\nDescription=x\n\n[Service]\n"
                "ExecStart=/somewhere/else --flag\n")}

        backend.read_unit = _drifted
        with _AccountsPatch():
            with self.assertRaises(ServiceManagerError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason=REASON, backend=backend, yes=True)
        self.assertEqual([c for c in backend.calls if c[0] == "install"],
                         [])
        self.assertIsNone(manifest_mod.load_manifest(ctx)[0].spec.run_as)

    def test_restart_failure_rolls_back_old_identity(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx, fail_restart_once=True)
        backend.live_argv = KOMARI_PREFIX + (
            "-t", "FAKE-TOKEN-FOR-TEST-ONLY-0000")
        with _AccountsPatch():
            with self.assertRaises(ServiceManagerError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason=REASON, backend=backend, yes=True)
        # 补偿：新身份装过一次，旧身份又装回去；清单仍是 ops。
        installs = [c for c in backend.calls if c[0] == "install"]
        self.assertEqual([c[2] for c in installs], ["ubuntu", "ops"])
        # 补偿装的是旧身份的渲染 spec（完整 live argv，含假 token）——
        # 用清单前缀 spec 补偿会丢 -t，agent 连不上。
        self.assertEqual(tuple(backend.install_specs[1].exec_start),
                         tuple(backend.live_argv))
        self.assertIsNone(backend.install_specs[1].run_as)
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.run_as)
        self.assertEqual(record.spec.user, "ops")
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertNotIn("FAKE-TOKEN-FOR-TEST-ONLY-0000",
                         json.dumps(record.as_dict()))

    def test_unregistered_service_refused(self):
        ctx = make_ctx()
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(StorageError):
                run_as_mod.set_service_run_as(
                    ctx, "komari-agent", user="ubuntu", group="ubuntu",
                    reason=REASON, backend=backend, yes=True)


class TestAuditAndVisibilityWiring(unittest.TestCase):
    def test_set_run_as_is_audited(self):
        entry = audit_boundary.AUDITED_COMMANDS.get(
            ("service", "set-run-as"))
        self.assertIsNotNone(entry)
        self.assertEqual(entry[0], "service.run_as_set")
        self.assertEqual(entry[1], "service")
        self.assertEqual(entry[2], "name")

    def test_observed_state_carries_run_as(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
        records = manifest_mod.load_manifest(ctx)
        states = observed_mod.build_service_states(records, [], [], {})
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0].run_as, "ubuntu")

    def test_observed_state_empty_without_exception(self):
        ctx = make_ctx()
        _register(ctx)
        records = manifest_mod.load_manifest(ctx)
        states = observed_mod.build_service_states(records, [], [], {})
        self.assertEqual(states[0].run_as, "")

    def test_listing_shows_exception(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            run_as_mod.set_service_run_as(
                ctx, "komari-agent", user="ubuntu", group="ubuntu",
                reason=REASON, backend=backend, yes=True)
        text = "\n".join(listing_mod.list_services(ctx))
        self.assertIn("运行身份：ubuntu（例外）", text)


class TestServerRegression(unittest.TestCase):
    """线上回归：只在服务器以 root 跑时执行，本机自动跳过。"""

    @classmethod
    def setUpClass(cls):
        cls.on_server = (
            os.geteuid() == 0
            and Path("/aircreach/.system/airctl").is_dir())

    def test_komari_agent_runs_as_ubuntu(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        unit = Path("/etc/systemd/system/airctl-komari-agent.service")
        text = unit.read_text(encoding="utf-8")
        self.assertIn("User=ubuntu\n", text)
        self.assertIn("Group=ubuntu\n", text)
        self.assertIn("ProtectSystem=strict\n", text)
        self.assertIn("ProtectHome=yes\n", text)
        self.assertIn("ReadWritePaths=/aircreach\n", text)
        # Phase 23：komari-agent 授了 NoNewPrivileges=no 沙箱例外
        # （终端 sudo 用），这里断言 no；默认仍是 yes，见 Phase 23 测试。
        self.assertIn("NoNewPrivileges=no\n", text)
        out = subprocess.run(
            ["systemctl", "show", "airctl-komari-agent.service",
             "--property=ActiveState,MainPID"],
            capture_output=True, text=True, check=True).stdout
        props = dict(line.split("=", 1) for line in out.splitlines()
                     if "=" in line)
        self.assertEqual(props.get("ActiveState"), "active")
        pid = int(props["MainPID"])
        import pwd as _pwd
        status_lines = Path(f"/proc/{pid}/status").read_text().splitlines()
        uid_line = next(line for line in status_lines
                        if line.startswith("Uid:"))
        real_uid = int(uid_line.split()[1])
        self.assertEqual(_pwd.getpwuid(real_uid).pw_name, "ubuntu")

    def test_status_shows_exception_and_health_up(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        status = subprocess.run(
            ["airctl", "status"], capture_output=True, text=True,
            check=True).stdout
        self.assertIn("komari-agent", status)
        self.assertIn("运行身份：ubuntu（例外", status)
        health = subprocess.run(
            ["airctl", "health"], capture_output=True, text=True,
            check=True).stdout
        self.assertIn("UP", health)

    def test_ubuntu_passwordless_sudo_works(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        result = subprocess.run(
            ["sudo", "-u", "ubuntu", "sudo", "-n", "true"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
