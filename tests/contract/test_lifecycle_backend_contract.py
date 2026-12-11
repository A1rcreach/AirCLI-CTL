"""Phase 16 R-07（精修行 8）：LifecycleBackend 契约测试。

同一套用例跑两遍——一遍内存 fake 后端、一遍真实 SystemdBackend
（staging 临时根目录 + 一个 throwaway 服务 airctl-contract-test，
跑完即删）——行为必须一致。

真实后端用例只在 systemd 是 PID 1、当前用户存在于 passwd、且
以 root 运行时跑（staging 门），否则 skip；服务器上全部跑。
Fake 后端在内存里实现同一台状态机（installed → active →
stopped → removed），返回形状与真实后端一致。
"""
import os
import pwd
import shutil
import tempfile
import unittest
from pathlib import Path

from airctl_pkg.domain.context import Context
from airctl_pkg.domain.errors import ServiceManagerError, ValidationError
from airctl_pkg.domain.service_spec import ServiceSpec
from airctl_pkg.plugins.systemd import SystemdBackend

CONTRACT_NAME = "contract-test"


def make_ctx(base=None, user="ops", group="ops"):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user=user, group=group,
                   command_name="airctl", pkg_dir=base)


def _spec(ctx, name=CONTRACT_NAME):
    target = ctx.root / "server" / name
    target.mkdir(parents=True, exist_ok=True)
    return ServiceSpec(name=name, target=str(target),
                       user=ctx.user, group=ctx.group,
                       exec_start=("/bin/sleep", "infinity"),
                       working_directory=".")


class InMemoryLifecycleBackend:
    """LifecycleBackend 的内存替身：同一台状态机、同一返回形状。"""

    def __init__(self):
        self.units = {}

    def _require(self, name):
        from airctl_pkg.domain.validation import validate_instance_name
        validate_instance_name(name)
        if name not in self.units:
            raise ServiceManagerError(
                f"找不到 AirCLI 管理的 systemd unit：airctl-{name}.service")
        return self.units[name]

    def install(self, spec):
        spec = spec if isinstance(spec, ServiceSpec) \
            else ServiceSpec.from_dict(spec)
        if not spec.exec_start:
            raise ValidationError("尚未配置 ExecStart，不能注册 systemd 服务。")
        self.units[spec.name] = {
            "LoadState": "loaded", "ActiveState": "active",
            "SubState": "running", "MainPID": "1234", "NRestarts": "0",
            "enabled": True}
        return {"unit": spec.unit_name, "state": "enabled"}

    def start(self, name, mode="replace"):
        from airctl_pkg.domain.service import validate_job_mode
        validate_job_mode(mode)
        unit = self._require(name)
        unit["ActiveState"] = "active"
        unit["SubState"] = "running"
        return {"unit": f"airctl-{name}.service", "state": "start",
                "mode": mode, "job_result": "done"}

    def stop(self, name, mode="replace"):
        from airctl_pkg.domain.service import validate_job_mode
        validate_job_mode(mode)
        unit = self._require(name)
        unit["ActiveState"] = "inactive"
        unit["SubState"] = "dead"
        return {"unit": f"airctl-{name}.service", "state": "stop",
                "mode": mode, "job_result": "done"}

    def restart(self, name, mode="replace"):
        from airctl_pkg.domain.service import validate_job_mode
        validate_job_mode(mode)
        unit = self._require(name)
        unit["ActiveState"] = "active"
        unit["SubState"] = "running"
        unit["NRestarts"] = str(int(unit["NRestarts"]) + 1)
        return {"unit": f"airctl-{name}.service", "state": "restart",
                "mode": mode, "job_result": "done"}

    def status(self, name):
        unit = self._require(name)
        return {"unit": f"airctl-{name}.service",
                "LoadState": unit["LoadState"],
                "ActiveState": unit["ActiveState"],
                "SubState": unit["SubState"],
                "FragmentPath": f"/etc/systemd/system/airctl-{name}.service",
                "MainPID": unit["MainPID"],
                "NRestarts": unit["NRestarts"]}

    def disable(self, name):
        unit = self._require(name)
        unit["enabled"] = False
        return {"unit": f"airctl-{name}.service", "state": "disabled"}

    def remove(self, name):
        self._require(name)
        del self.units[name]
        return {"unit": f"airctl-{name}.service", "state": "removed"}

    def logs(self, name, lines=50, since=None):
        self._require(name)
        if not isinstance(lines, int) or not 1 <= lines <= 200:
            raise ValidationError("日志行数必须在 1..200 之间。")
        if since is not None:
            import re
            if not re.fullmatch(r"^\d+ (minutes?|hours?) ago$",
                                str(since)):
                raise ValidationError("日志时间范围格式无效。")
        return {"unit": f"airctl-{name}.service", "lines": "",
                "count": 0}


class LifecycleBackendContractTests:
    """契约用例（mixin）：fake 与真实后端各跑一遍，结果必须一致。"""

    backend = None  # 子类注入（callable(ctx) -> backend）

    def setUp(self):
        self.ctx = make_ctx()
        self.backend = self.make_backend(self.ctx)

    def make_backend(self, ctx):
        raise NotImplementedError

    def tearDown(self):
        # 真实后端：测试服务即使中途失败也要清掉（不留 unit 在 live 里）。
        try:
            self.backend.remove(CONTRACT_NAME)
        except Exception:
            pass

    # -- 正常路径 ------------------------------------------------------
    def test_install_then_status_active(self):
        result = self.backend.install(_spec(self.ctx))
        self.assertEqual(result["unit"], f"airctl-{CONTRACT_NAME}.service")
        self.assertEqual(result["state"], "enabled")
        live = self.backend.status(CONTRACT_NAME)
        self.assertEqual(live["LoadState"], "loaded")
        self.assertEqual(live["ActiveState"], "active")
        self.assertEqual(live["SubState"], "running")
        self.assertTrue(live["MainPID"].isdigit())
        self.assertEqual(live["NRestarts"], "0")

    def test_start_stop_restart_transitions(self):
        self.backend.install(_spec(self.ctx))
        stopped = self.backend.stop(CONTRACT_NAME)
        self.assertEqual(stopped["state"], "stop")
        self.assertEqual(stopped["job_result"], "done")
        self.assertEqual(stopped["mode"], "replace")
        self.assertEqual(
            self.backend.status(CONTRACT_NAME)["ActiveState"], "inactive")
        started = self.backend.start(CONTRACT_NAME, mode="fail")
        self.assertEqual(started["state"], "start")
        self.assertEqual(started["mode"], "fail")
        self.assertEqual(started["job_result"], "done")
        self.assertEqual(
            self.backend.status(CONTRACT_NAME)["ActiveState"], "active")
        restarted = self.backend.restart(CONTRACT_NAME)
        self.assertEqual(restarted["state"], "restart")
        self.assertEqual(restarted["job_result"], "done")
        self.assertEqual(
            self.backend.status(CONTRACT_NAME)["ActiveState"], "active")

    def test_disable(self):
        self.backend.install(_spec(self.ctx))
        result = self.backend.disable(CONTRACT_NAME)
        self.assertEqual(result["unit"], f"airctl-{CONTRACT_NAME}.service")
        self.assertEqual(result["state"], "disabled")

    def test_logs_shape(self):
        self.backend.install(_spec(self.ctx))
        result = self.backend.logs(CONTRACT_NAME, lines=10)
        self.assertEqual(result["unit"], f"airctl-{CONTRACT_NAME}.service")
        self.assertIsInstance(result["lines"], str)
        self.assertIsInstance(result["count"], int)
        self.assertGreaterEqual(result["count"], 0)

    def test_remove_then_status_raises(self):
        self.backend.install(_spec(self.ctx))
        result = self.backend.remove(CONTRACT_NAME)
        self.assertEqual(result["state"], "removed")
        with self.assertRaises(ServiceManagerError):
            self.backend.status(CONTRACT_NAME)

    # -- 拒绝行为一致 --------------------------------------------------
    def test_invalid_name_raises(self):
        with self.assertRaises(ValidationError):
            self.backend.start("bad name!")

    def test_invalid_job_mode_raises(self):
        self.backend.install(_spec(self.ctx))
        with self.assertRaises(ValidationError):
            self.backend.start(CONTRACT_NAME, mode="bogus")

    def test_logs_lines_out_of_range_raises(self):
        self.backend.install(_spec(self.ctx))
        with self.assertRaises(ValidationError):
            self.backend.logs(CONTRACT_NAME, lines=0)
        with self.assertRaises(ValidationError):
            self.backend.logs(CONTRACT_NAME, lines=201)

    def test_install_without_exec_start_raises(self):
        ctx = self.ctx
        target = ctx.root / "server" / CONTRACT_NAME
        target.mkdir(parents=True, exist_ok=True)
        spec = ServiceSpec(name=CONTRACT_NAME, target=str(target),
                           user=ctx.user, group=ctx.group,
                           exec_start=())
        with self.assertRaises(ValidationError):
            self.backend.install(spec)


class TestFakeLifecycleBackendContract(LifecycleBackendContractTests,
                                       unittest.TestCase):
    """fake 后端跑契约用例。"""

    def make_backend(self, ctx):
        return InMemoryLifecycleBackend()


def _real_backend_available():
    """真实后端 staging 门：systemd 是 PID 1、ops 存在、root 运行。"""
    if os.geteuid() != 0:
        return False
    if not shutil.which("systemctl"):
        return False
    try:
        if Path("/proc/1/comm").read_text(
                encoding="utf-8").strip() != "systemd":
            return False
    except OSError:
        return False
    try:
        pwd.getpwnam("ops")
    except KeyError:
        return False
    return True


@unittest.skipUnless(_real_backend_available(),
                     "真实 LifecycleBackend 契约需要 root + systemd + ops 用户"
                     "（staging 门）。")
class TestRealLifecycleBackendContract(LifecycleBackendContractTests,
                                       unittest.TestCase):
    """真实 SystemdBackend 跑同一套契约用例（throwaway 服务，随测随删）。"""

    def make_backend(self, ctx):
        return SystemdBackend(ctx)


if __name__ == "__main__":
    unittest.main()
