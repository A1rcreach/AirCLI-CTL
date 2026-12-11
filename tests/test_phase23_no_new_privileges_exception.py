"""Phase 23：per-service NoNewPrivileges=no 沙箱例外（komari-agent 终端 sudo）。

背景（Phase 22 的证伪，2026-12-11 18:04）：Phase 22 把 komari-agent
改成 ubuntu 后宣称终端里能 sudo 切用户，但 unit 模板自 Phase 7 起
硬编码 NoNewPrivileges=yes，agent 进程 NoNewPrivs: 1，实测
（prctl 设 NNP 再跑 sudo）失败，sudo 在终端里根本不能用。本期
只给 komari-agent 一个例外：NoNewPrivileges=no，其余沙箱行不动。

覆盖（见 docs/architecture/history/phase-23-komari-nnp.md）：
- 领域：SandboxOverride 字段校验（no_new_privileges 只能是
  False；原因必填单行≤500 字；approved_by 合法名）、清单
  round-trip；旧 dict 无 sandbox 键→None，as_dict 无例外时不写
  sandbox 键（清单 generation 不被无辜 +1，Phase 16 R-06）；
- 校验链 service.set_no_new_privileges：服务名、原因；
- 插件守卫 validate_sandbox_override（mock pwd）：无例外放行、
  例外放行、root 运行拒绝、用户不存在拒绝、reason 为空拒绝；
  渲染：默认 yes、例外 no，其余沙箱行（ProtectSystem/ProtectHome/
  ReadWritePaths/RestrictSUIDSGID）不变；
- L3 set-no-new-privileges（FakeAdapter + 临时清单）：未装 unit
  只写清单；已装 unit 重渲染 + 重启 + 清单更新 + MainPID 变化；
  --yes 缺失拒绝；--no/--clear 二选一；重复例外拒绝；--clear
  恢复 yes；root 运行拒绝；清单与 live ExecStart 对不上拒绝；
  重启失败时补偿把旧沙箱 unit 装回去、清单不动；run_as 例外
  在重渲染时原样保留（否则特权侧 validate_run_as 会拒）；
- 接线：AUDITED_COMMANDS 有 ("service", "set-no-new-privileges")；
  observed.ServiceState 带 no_new_privileges；list_services 与
  status 标注例外；service install 原样携带 sandbox（重装不丢例外）；
- 线上回归（只在服务器以 root 跑时执行，本机自动跳过）：
  komari-agent unit 文件 NoNewPrivileges=no、进程 NoNewPrivs: 0、
  agent active、status 显示例外、health UP、其他托管 unit 仍是
  NoNewPrivileges=yes、同沙箱 sudo 实证（systemd-run 复刻 unit
  沙箱跑 sudo -n true 与 sudo -u grok -n id；诚实结论：只放开
  NNP 不够，空的 CapabilityBoundingSet 同样拦住 sudo，见
  test_sudo_still_blocked_by_empty_bounding_set；最小充分集
  CAP_SETUID CAP_SETGID（+CAP_AUDIT_WRITE 去警告）见
  test_sudo_works_with_minimal_capabilities）。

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
from airctl_pkg.domain.service_spec import (  # noqa: E402
    RunAsException,
    SandboxOverride,
    ServiceSpec,
)
from airctl_pkg.domain.validation_chain import run_chain  # noqa: E402
from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.plugins import systemd as systemd_mod  # noqa: E402
from airctl_pkg.services import listing as listing_mod  # noqa: E402
from airctl_pkg.services import service_sandbox as sandbox_mod  # noqa: E402

REASON = ("模板的 NoNewPrivileges=yes 会拦住 setuid sudo，终端里"
          " sudo 不可用；终端必须能 sudo，信任边界仍是面板 OIDC。")
KOMARI_PREFIX = ("/aircreach/server/komari-agent", "agent",
                 "-e", "http://127.0.0.1:25774")
RUN_AS_REASON = ("Komari 终端继承 agent 进程用户；ops 终端不可用"
                 "（无 sudo、切不了用户）；ubuntu 是面板操作员账号。")


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _register(ctx, name="komari-agent", service_unit="",
              status="active", exec_start=KOMARI_PREFIX,
              user="ubuntu", group="ubuntu", with_run_as=True):
    """登记 komari-agent：Phase 22 结束时的状态（ubuntu + run_as 例外）。"""
    target = ctx.root / "server" / name
    target.mkdir(parents=True, exist_ok=True)
    manifest_mod.record(
        ctx, name, "server", "binary-manual", target,
        exec_start=list(exec_start), user=user, group=group,
        environment_paths={"HOME": ".", "TMPDIR": "."},
        service_unit=service_unit, restart="always",
        status=status)
    if with_run_as:
        records = manifest_mod.load_manifest(ctx)
        for item in records:
            if item.name == name:
                item.spec = _replace_spec(
                    item.spec,
                    run_as=RunAsException(user=user, group=group,
                                          reason=RUN_AS_REASON,
                                          approved_by="ubuntu"))
        manifest_mod.save_manifest(ctx, records)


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
        systemd_mod.validate_sandbox_override(self.ctx, spec)
        self.calls.append(("install", spec.name, spec.user, spec.group))
        self.install_specs.append(spec)
        # install 本身不重启进程：MainPID 只有 restart 才变（否则
        # 第二次 set 的 MainPID 变化断言会被假象触发）。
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


def _override(reason=REASON, approved_by="ubuntu"):
    return SandboxOverride(no_new_privileges=False, reason=reason,
                           approved_by=approved_by)


class TestSandboxOverrideDomain(unittest.TestCase):
    def _spec(self, sandbox=None):
        return ServiceSpec(
            name="komari-agent", target="/aircreach/server/komari-agent",
            user="ubuntu", group="ubuntu",
            exec_start=KOMARI_PREFIX, sandbox=sandbox)

    def test_round_trip_preserves_exception(self):
        spec = self._spec(sandbox=_override())
        data = spec.as_dict()
        self.assertEqual(data["sandbox"]["no_new_privileges"], False)
        self.assertEqual(data["sandbox"]["reason"], REASON)
        self.assertEqual(data["sandbox"]["approved_by"], "ubuntu")
        restored = ServiceSpec.from_dict(data)
        self.assertEqual(restored.sandbox, _override())
        self.assertEqual(restored.user, "ubuntu")

    def test_old_dict_without_sandbox_means_none(self):
        spec = self._spec()
        data = spec.as_dict()
        self.assertNotIn("sandbox", data)
        restored = ServiceSpec.from_dict(data)
        self.assertIsNone(restored.sandbox)

    def test_as_dict_without_exception_writes_no_sandbox_key(self):
        # 清单 generation 是原始 dict 比对：无例外时多写 "sandbox": None
        # 会让全部旧记录下次保存时 generation 全 +1（Phase 16 R-06）。
        self.assertNotIn("sandbox", self._spec().as_dict())

    def test_no_new_privileges_true_refused(self):
        # True 与默认相同，无需例外——构造时就拒绝。
        with self.assertRaises(ValidationError):
            SandboxOverride(no_new_privileges=True, reason=REASON,
                            approved_by="ubuntu")

    def test_non_bool_refused(self):
        with self.assertRaises(ValidationError):
            SandboxOverride(no_new_privileges="no", reason=REASON,
                            approved_by="ubuntu")

    def test_empty_reason_refused(self):
        with self.assertRaises(ValidationError):
            SandboxOverride(no_new_privileges=False, reason="",
                            approved_by="ubuntu")

    def test_multiline_reason_refused(self):
        with self.assertRaises(ValidationError):
            SandboxOverride(no_new_privileges=False,
                            reason="第一行\n第二行", approved_by="ubuntu")

    def test_reason_over_500_refused(self):
        with self.assertRaises(ValidationError):
            SandboxOverride(no_new_privileges=False, reason="原" * 501,
                            approved_by="ubuntu")

    def test_reason_is_stripped(self):
        exc = SandboxOverride(no_new_privileges=False,
                              reason="  终端要 sudo。  ",
                              approved_by="ubuntu")
        self.assertEqual(exc.reason, "终端要 sudo。")

    def test_from_dict_missing_reason_refused(self):
        data = self._spec().as_dict()
        data["sandbox"] = {"no_new_privileges": False}
        with self.assertRaises(ValidationError):
            ServiceSpec.from_dict(data)

    def test_from_dict_unknown_key_refused(self):
        data = self._spec().as_dict()
        data["sandbox"] = {"no_new_privileges": False, "reason": REASON,
                           "approved_by": "ubuntu", "surprise": "x"}
        with self.assertRaises(ValidationError):
            ServiceSpec.from_dict(data)

    def test_run_as_and_sandbox_coexist(self):
        # 两个例外独立共存：身份例外与沙箱例外互不覆盖。
        exc = RunAsException(user="ubuntu", group="ubuntu",
                             reason=RUN_AS_REASON, approved_by="ubuntu")
        spec = ServiceSpec(
            name="komari-agent", target="/aircreach/server/komari-agent",
            user="ubuntu", group="ubuntu", exec_start=KOMARI_PREFIX,
            run_as=exc, sandbox=_override())
        restored = ServiceSpec.from_dict(spec.as_dict())
        self.assertEqual(restored.run_as, exc)
        self.assertEqual(restored.sandbox, _override())


class TestValidationChain(unittest.TestCase):
    def test_valid_chain(self):
        out = run_chain("service.set_no_new_privileges", {
            "name": "komari-agent", "reason": REASON})
        self.assertEqual(out["instance_name"], "komari-agent")
        self.assertEqual(out["reason"], REASON)

    def test_missing_reason_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_no_new_privileges", {
                "name": "komari-agent", "reason": ""})

    def test_bad_service_name_refused(self):
        with self.assertRaises(ValidationError):
            run_chain("service.set_no_new_privileges", {
                "name": "komari agent", "reason": REASON})


class TestValidateSandboxGuard(unittest.TestCase):
    def _spec(self, user="ubuntu", group="ubuntu", sandbox=None):
        return ServiceSpec(
            name="komari-agent", target="/aircreach/server/komari-agent",
            user=user, group=group, exec_start=KOMARI_PREFIX,
            run_as=(RunAsException(user=user, group=group,
                                    reason=RUN_AS_REASON,
                                    approved_by="ubuntu")
                    if user != "ops" else None),
            sandbox=sandbox)

    def test_no_override_passes(self):
        systemd_mod.validate_sandbox_override(make_ctx(), self._spec())

    def test_override_passes_for_ubuntu(self):
        with _AccountsPatch():
            systemd_mod.validate_sandbox_override(
                make_ctx(), self._spec(sandbox=_override()))

    def test_override_passes_for_ops(self):
        # ops 不是 root：守卫只拒 root，不拒 ops（默认服务仍是 yes，
        # 只是本期不给 ops 授例外——授例外是 L3 命令的决定）。
        with _AccountsPatch():
            systemd_mod.validate_sandbox_override(
                make_ctx(), self._spec(user="ops", group="ops",
                                       sandbox=_override()))

    def test_root_run_service_refused(self):
        with _AccountsPatch():
            with self.assertRaises(UnsafePathError):
                systemd_mod.validate_sandbox_override(
                    make_ctx(), self._spec(user="root", group="root",
                                           sandbox=_override()))

    def test_unknown_user_refused(self):
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                systemd_mod.validate_sandbox_override(
                    make_ctx(), self._spec(user="ghost", group="ubuntu",
                                           sandbox=_override()))

    def test_empty_reason_refused(self):
        # reason 为空的例外构造时已被拒；这里用 object.__setattr__
        # 绕过构造校验，只测守卫本身的第二道检查。
        exc = _override()
        object.__setattr__(exc, "reason", "")
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                systemd_mod.validate_sandbox_override(
                    make_ctx(), self._spec(sandbox=exc))


class TestRenderUnitSandbox(unittest.TestCase):
    def setUp(self):
        # render_unit 要求工作目录真实存在（Phase 3 起的规则），
        # 用临时目录当 target；ReadWritePaths 随之是它的父父目录，
        # 线上的 =/aircreach 由服务器回归测试断言。
        self.target = Path(tempfile.mkdtemp()) / "komari-agent"
        self.target.mkdir(parents=True, exist_ok=True)

    def _spec(self, sandbox=None):
        exc = RunAsException(user="ubuntu", group="ubuntu",
                             reason=RUN_AS_REASON, approved_by="ubuntu")
        return ServiceSpec(
            name="komari-agent", target=str(self.target),
            user="ubuntu", group="ubuntu", exec_start=KOMARI_PREFIX,
            run_as=exc, sandbox=sandbox)

    def test_default_renders_yes(self):
        text = systemd_mod.render_unit(self._spec())
        self.assertIn("NoNewPrivileges=yes\n", text)

    def test_override_renders_no(self):
        text = systemd_mod.render_unit(self._spec(sandbox=_override()))
        self.assertIn("NoNewPrivileges=no\n", text)
        self.assertNotIn("NoNewPrivileges=yes\n", text)

    def test_override_keeps_rest_of_sandbox(self):
        text = systemd_mod.render_unit(self._spec(sandbox=_override()))
        self.assertIn("ProtectSystem=strict\n", text)
        self.assertIn("ProtectHome=yes\n", text)
        self.assertIn(f"ReadWritePaths={self.target.parent.parent}\n",
                      text)
        self.assertIn("RestrictSUIDSGID=yes\n", text)
        self.assertIn("User=ubuntu\n", text)
        self.assertIn("Group=ubuntu\n", text)


class TestSetNoNewPrivilegesL3(unittest.TestCase):
    def test_manifest_only_when_not_installed(self):
        ctx = make_ctx()
        _register(ctx, service_unit="")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            result = sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
        self.assertEqual(result["applied"], "manifest-only")
        self.assertEqual(result["sandbox"]["no_new_privileges"], False)
        self.assertEqual(result["after"]["no_new_privileges"], "no")
        self.assertEqual(backend.calls, [])
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(record.spec.sandbox.no_new_privileges, False)
        self.assertEqual(record.spec.sandbox.reason, REASON)
        # 身份例外不受影响。
        self.assertIsNotNone(record.spec.run_as)
        self.assertEqual(record.spec.run_as.user, "ubuntu")

    def test_rerender_restart_and_manifest(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            result = sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        self.assertEqual(result["unit"], "airctl-komari-agent.service")
        self.assertEqual(result["before"]["no_new_privileges"], "yes")
        self.assertEqual(result["after"]["no_new_privileges"], "no")
        self.assertNotEqual(result["before"]["main_pid"],
                            result["after"]["main_pid"])
        self.assertEqual(result["after"]["active_state"], "active")
        install_calls = [c for c in backend.calls if c[0] == "install"]
        self.assertEqual(len(install_calls), 1)
        # 渲染 spec 同时带两个例外：身份例外 + 沙箱例外。
        rendered = backend.install_specs[0]
        self.assertEqual(rendered.user, "ubuntu")
        self.assertIsNotNone(rendered.run_as)
        self.assertIsNotNone(rendered.sandbox)
        self.assertIs(rendered.sandbox.no_new_privileges, False)
        self.assertIn(("restart", "komari-agent"), backend.calls)
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNotNone(record.spec.sandbox)
        self.assertEqual(record.spec.sandbox.reason, REASON)
        self.assertIsNotNone(record.spec.run_as)
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertEqual(record.status, "active")

    def test_manifest_keeps_public_prefix_when_live_has_secret(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        backend.live_argv = KOMARI_PREFIX + (
            "-t", "FAKE-TOKEN-FOR-TEST-ONLY-0000")
        with _AccountsPatch():
            result = sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        self.assertEqual(tuple(backend.install_specs[0].exec_start),
                         tuple(backend.live_argv))
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertNotIn("FAKE-TOKEN-FOR-TEST-ONLY-0000",
                         json.dumps(record.as_dict()))
        self.assertTrue(record.exec_start_has_secret)

    def test_yes_missing_refuses_and_changes_nothing(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ConfirmationError) as caught:
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason=REASON,
                    backend=backend, yes=False)
        self.assertEqual(caught.exception.safe_detail,
                         "请确认后用 --yes 重新执行。")
        self.assertEqual(backend.calls, [])
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.sandbox)

    def test_neither_no_nor_clear_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", reason=REASON,
                    backend=backend, yes=True)

    def test_both_no_and_clear_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, clear=True,
                    reason=REASON, backend=backend, yes=True)

    def test_root_run_service_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service",
                  user="root", group="root", with_run_as=False)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason=REASON,
                    backend=backend, yes=True)
        self.assertEqual(backend.calls, [])
        self.assertIsNone(manifest_mod.load_manifest(ctx)[0].spec.sandbox)

    def test_missing_reason_refused(self):
        ctx = make_ctx()
        _register(ctx)
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(ValidationError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason="",
                    backend=backend, yes=True)

    def test_duplicate_exception_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
            with self.assertRaises(ValidationError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason="再设一次",
                    backend=backend, yes=True)

    def test_clear_restores_yes(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
            result = sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", clear=True, reason="不再需要终端 sudo。",
                backend=backend, yes=True)
        self.assertEqual(result["applied"], "re-rendered")
        self.assertIsNone(result["sandbox"])
        self.assertEqual(result["after"]["no_new_privileges"], "yes")
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.sandbox)
        # 清除后渲染 spec 的 sandbox 是 None（默认 yes），身份例外还在。
        self.assertIsNone(backend.install_specs[-1].sandbox)
        self.assertIsNotNone(backend.install_specs[-1].run_as)

    def test_clear_without_exception_refused(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(StorageError):
                sandbox_mod.set_service_no_new_privileges(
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
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason=REASON,
                    backend=backend, yes=True)
        self.assertEqual([c for c in backend.calls if c[0] == "install"],
                         [])
        self.assertIsNone(manifest_mod.load_manifest(ctx)[0].spec.sandbox)

    def test_restart_failure_rolls_back_old_sandbox(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx, fail_restart_once=True)
        backend.live_argv = KOMARI_PREFIX + (
            "-t", "FAKE-TOKEN-FOR-TEST-ONLY-0000")
        with _AccountsPatch():
            with self.assertRaises(ServiceManagerError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason=REASON,
                    backend=backend, yes=True)
        # 补偿：新沙箱装过一次，旧沙箱又装回去；清单仍是默认 yes。
        installs = [c for c in backend.calls if c[0] == "install"]
        self.assertEqual(len(installs), 2)
        # 补偿装的是旧沙箱的渲染 spec（完整 live argv，含假 token）——
        # 用清单前缀 spec 补偿会丢 -t，agent 连不上。
        self.assertEqual(tuple(backend.install_specs[1].exec_start),
                         tuple(backend.live_argv))
        self.assertIsNone(backend.install_specs[1].sandbox)
        # 补偿时身份例外必须还在，否则装回去的 unit 会被拒。
        self.assertIsNotNone(backend.install_specs[1].run_as)
        record = manifest_mod.load_manifest(ctx)[0]
        self.assertIsNone(record.spec.sandbox)
        self.assertEqual(tuple(record.spec.exec_start), KOMARI_PREFIX)
        self.assertNotIn("FAKE-TOKEN-FOR-TEST-ONLY-0000",
                         json.dumps(record.as_dict()))

    def test_unregistered_service_refused(self):
        ctx = make_ctx()
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            with self.assertRaises(StorageError):
                sandbox_mod.set_service_no_new_privileges(
                    ctx, "komari-agent", off=True, reason=REASON,
                    backend=backend, yes=True)


class TestAuditAndVisibilityWiring(unittest.TestCase):
    def test_set_no_new_privileges_is_audited(self):
        entry = audit_boundary.AUDITED_COMMANDS.get(
            ("service", "set-no-new-privileges"))
        self.assertIsNotNone(entry)
        self.assertEqual(entry[0], "service.sandbox_nnp_set")
        self.assertEqual(entry[1], "service")
        self.assertEqual(entry[2], "name")

    def test_observed_state_carries_no_new_privileges(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
        records = manifest_mod.load_manifest(ctx)
        states = observed_mod.build_service_states(records, [], [], {})
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0].no_new_privileges, "no")

    def test_observed_state_empty_without_exception(self):
        ctx = make_ctx()
        _register(ctx)
        records = manifest_mod.load_manifest(ctx)
        states = observed_mod.build_service_states(records, [], [], {})
        self.assertEqual(states[0].no_new_privileges, "")
        self.assertEqual(states[0].run_as, "ubuntu")

    def test_listing_shows_exception(self):
        ctx = make_ctx()
        _register(ctx, service_unit="airctl-komari-agent.service")
        backend = FakeAdapter(ctx)
        with _AccountsPatch():
            sandbox_mod.set_service_no_new_privileges(
                ctx, "komari-agent", off=True, reason=REASON,
                backend=backend, yes=True)
        text = "\n".join(listing_mod.list_services(ctx))
        self.assertIn("NoNewPrivileges：no（例外）", text)
        self.assertIn("运行身份：ubuntu（例外）", text)


class TestServerRegression(unittest.TestCase):
    """线上回归：只在服务器以 root 跑时执行，本机自动跳过。"""

    @classmethod
    def setUpClass(cls):
        cls.on_server = (
            os.geteuid() == 0
            and Path("/aircreach/.system/airctl").is_dir())

    def test_komari_agent_unit_and_process(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        unit = Path("/etc/systemd/system/airctl-komari-agent.service")
        text = unit.read_text(encoding="utf-8")
        self.assertIn("User=ubuntu\n", text)
        self.assertIn("Group=ubuntu\n", text)
        self.assertIn("NoNewPrivileges=no\n", text)
        self.assertIn("ProtectSystem=strict\n", text)
        self.assertIn("ProtectHome=yes\n", text)
        self.assertIn("ReadWritePaths=/aircreach\n", text)
        self.assertIn("RestrictSUIDSGID=yes\n", text)
        out = subprocess.run(
            ["systemctl", "show", "airctl-komari-agent.service",
             "--property=ActiveState,MainPID"],
            capture_output=True, text=True, check=True).stdout
        props = dict(line.split("=", 1) for line in out.splitlines()
                     if "=" in line)
        self.assertEqual(props.get("ActiveState"), "active")
        pid = int(props["MainPID"])
        status_lines = Path(f"/proc/{pid}/status").read_text().splitlines()
        nnp = next(line for line in status_lines
                   if line.startswith("NoNewPrivs:"))
        self.assertEqual(nnp.split()[1], "0")

    def test_status_shows_exception_and_health_up(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        status = subprocess.run(
            ["airctl", "status"], capture_output=True, text=True,
            check=True).stdout
        self.assertIn("komari-agent", status)
        self.assertIn("NoNewPrivileges：no（例外", status)
        self.assertIn("运行身份：ubuntu（例外", status)
        health = subprocess.run(
            ["airctl", "health"], capture_output=True, text=True,
            check=True).stdout
        self.assertIn("UP", health)

    def test_other_managed_units_still_default_yes(self):
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        others = [p for p in
                  Path("/etc/systemd/system").glob("airctl-*.service")
                  if p.name != "airctl-komari-agent.service"]
        if not others:
            # 服务器上只有 komari-agent 一个托管 unit，无对照；
            # “默认仍是 yes”由本地渲染测试守住（TestRenderUnitSandbox）。
            self.skipTest("服务器上只有 komari-agent 一个托管 unit，"
                          "无其他托管 unit 可对照")
        for path in others:
            text = path.read_text(encoding="utf-8")
            self.assertIn("NoNewPrivileges=yes\n", text, path.name)

    def test_sudo_still_blocked_by_empty_bounding_set(self):
        """同沙箱实证（Phase 22 的教训：不在沙箱外验证）。

        用 systemd-run 临时 unit 复刻 komari-agent unit 的全部沙箱
        属性（User/Group/SupplementaryGroups/UMask/NoNewPrivileges/
        ProtectSystem/ProtectHome/ReadWritePaths/PrivateDevices/
        ProtectKernelTunables/ProtectKernelModules/ProtectControlGroups/
        RestrictSUIDSGID/LockPersonality/RestrictNamespaces/
        CapabilityBoundingSet），在里面跑 sudo。

        诚实结论（2026-12-11 实测）：只放开 NoNewPrivileges 是
        不够的——空的 CapabilityBoundingSet 同样拦住 sudo
        （"unable to change to root gid"），因为 setuid 提权后
        没有 CAP_SETUID/CAP_SETGID 可用。NNP=yes 对照组则死于
        "no new privileges"。所以本期只证明了 NNP 这一道拦路
        项已除，终端 sudo 仍需下一步放开 CapabilityBoundingSet
        （最小集 CAP_SETUID CAP_SETGID，见
        test_sudo_works_with_minimal_capabilities）——不要谎称
        终端 sudo 已经可用。
        """
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        import time

        def _props(nnp, bounding_set):
            return [
                "User=ubuntu", "Group=ubuntu", "SupplementaryGroups=",
                "UMask=0007", f"NoNewPrivileges={nnp}",
                "ProtectSystem=strict", "ProtectHome=yes",
                "ReadWritePaths=/aircreach", "PrivateDevices=yes",
                "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
                "ProtectControlGroups=yes", "RestrictSUIDSGID=yes",
                "LockPersonality=yes", "RestrictNamespaces=yes",
                f"CapabilityBoundingSet={bounding_set}",
            ]

        def _run(props, argv, unit):
            cmd = ["systemd-run", "--wait", "--pipe",
                   f"--unit={unit}"] + [
                       f"-p{prop}" for prop in props] + argv
            return subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=60)

        def _cleanup(unit):
            subprocess.run(["systemctl", "stop", unit],
                           capture_output=True, timeout=30)
            subprocess.run(["systemctl", "reset-failed", unit],
                           capture_output=True, timeout=30)
            for _ in range(10):
                out = subprocess.run(
                    ["systemctl", "show", unit,
                     "--property=LoadState"],
                    capture_output=True, text=True).stdout
                if "LoadState=not-found" in out:
                    return True
                time.sleep(0.5)
            return False

        stamp = str(os.getpid())
        unit_fix = f"airctl-nnp-proof-fix-{stamp}.service"
        unit_ctrl = f"airctl-nnp-proof-ctrl-{stamp}.service"
        unit_caps = f"airctl-nnp-proof-caps-{stamp}.service"
        try:
            # NNP=no + 空 bounding set（= 本期改完的 live unit 沙箱）：
            # sudo 仍失败，拦在 setgid 上。
            fix = _run(_props("no", ""), ["sudo", "-n", "true"], unit_fix)
            self.assertNotEqual(fix.returncode, 0)
            self.assertIn("unable to change to root gid",
                          (fix.stderr or "") + (fix.stdout or ""))
            self.assertTrue(_cleanup(unit_fix), "fix 临时 unit 未清除")
            # NNP=yes 对照组：死于 "no new privileges"。
            ctrl = _run(_props("yes", ""), ["sudo", "-n", "true"],
                        unit_ctrl)
            self.assertNotEqual(ctrl.returncode, 0)
            self.assertIn("no new privileges",
                          (ctrl.stderr or "") + (ctrl.stdout or ""))
            self.assertTrue(_cleanup(unit_ctrl), "control 临时 unit 未清除")
        finally:
            for unit in (unit_fix, unit_ctrl, unit_caps):
                _cleanup(unit)

    def test_sudo_works_with_minimal_capabilities(self):
        """下一步的精确证据（不是 live unit 的断言，是候选配置的实证）。

        同上沙箱，只把 CapabilityBoundingSet 改为最小集
        CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE：sudo -n true 与
        sudo -u grok -n id 都通过，且无警告。说明终端 sudo 要
        真正可用，下一步必须把 CapabilityBoundingSet 也纳入
        沙箱例外（最小集 CAP_SETUID CAP_SETGID；加 CAP_AUDIT_WRITE
        可去掉 "unable to send audit message" 警告）。本期不做
        这一步——任务授权只到 NoNewPrivileges。
        """
        if not self.on_server:
            self.skipTest("只在服务器以 root 跑")
        import subprocess
        import time

        def _props(nnp, bounding_set):
            return [
                "User=ubuntu", "Group=ubuntu", "SupplementaryGroups=",
                "UMask=0007", f"NoNewPrivileges={nnp}",
                "ProtectSystem=strict", "ProtectHome=yes",
                "ReadWritePaths=/aircreach", "PrivateDevices=yes",
                "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
                "ProtectControlGroups=yes", "RestrictSUIDSGID=yes",
                "LockPersonality=yes", "RestrictNamespaces=yes",
                f"CapabilityBoundingSet={bounding_set}",
            ]

        def _run(props, argv, unit):
            cmd = ["systemd-run", "--wait", "--pipe",
                   f"--unit={unit}"] + [
                       f"-p{prop}" for prop in props] + argv
            return subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=60)

        def _cleanup(unit):
            subprocess.run(["systemctl", "stop", unit],
                           capture_output=True, timeout=30)
            subprocess.run(["systemctl", "reset-failed", unit],
                           capture_output=True, timeout=30)
            for _ in range(10):
                out = subprocess.run(
                    ["systemctl", "show", unit,
                     "--property=LoadState"],
                    capture_output=True, text=True).stdout
                if "LoadState=not-found" in out:
                    return True
                time.sleep(0.5)
            return False

        stamp = str(os.getpid())
        unit_caps = f"airctl-nnp-proof-caps-{stamp}.service"
        try:
            caps = "CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE"
            ok_true = _run(_props("no", caps), ["sudo", "-n", "true"],
                           unit_caps)
            self.assertEqual(ok_true.returncode, 0, ok_true.stderr)
            self.assertNotIn("unable to send audit message",
                             (ok_true.stderr or "") + (ok_true.stdout or ""))
            self.assertTrue(_cleanup(unit_caps), "caps 临时 unit 未清除")
            ok_grok = _run(_props("no", caps),
                           ["sudo", "-u", "grok", "-n", "id"], unit_caps)
            self.assertEqual(ok_grok.returncode, 0, ok_grok.stderr)
            self.assertIn("uid=1003(grok)", ok_grok.stdout)
            self.assertTrue(_cleanup(unit_caps), "caps 临时 unit 未清除")
        finally:
            _cleanup(unit_caps)


if __name__ == "__main__":
    unittest.main()
