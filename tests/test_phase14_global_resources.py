"""Phase 14：全局资源的特权访问（Docker 只读先行）测试。

规则（设计 §13）：
- 默认不提权：airctl 永不以 root 运行、不 sudo 整条命令、不默认
  把用户加进 root 等价组；特权只走 broker（SO_PEERCRED 身份 + 按 action 授权）。
- 新动作只有两个只读项：docker.list_containers、docker.inspect_container。
  写动作（start/stop/rm/exec/logs/run/create）不在 allowlist 里，
  也不接受额外参数、不接受 shell、不接受 flag 形容器名。
- 读探针不进审计日志（Phase 9 的读不审规则）：每轮观测的提权
  只记在快照的 privileged_reads 里（一次观测记一次），status 打出来。

本文件不读 live 清单 / live docker：docker 命令一律 mock；
fixture 用 tests/fixtures/docker_ps.txt 与 docker_inspect.txt。
"""
import json
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path
from unittest import mock

from airctl_pkg.domain import manifest, observed
from airctl_pkg.domain.context import Context
from airctl_pkg.domain.errors import ValidationError
from airctl_pkg.broker import client as broker_client
from airctl_pkg.broker.actions import system_actions
from airctl_pkg.platform.probes import docker_probe, net_probe
from airctl_pkg.services import audit_service, observer
from airctl_pkg.services import ssh_discovery, systemd_discovery
from airctl_pkg.platform.probes import systemd_probe

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def fixture_records():
    data = json.loads(fixture("installs.json"))
    return [manifest.InstallRecord.from_dict(entry)
            for entry in data["services"]]


def fixture_containers():
    containers = docker_probe.parse_ps(fixture("docker_ps.txt"))
    info = docker_probe.parse_inspect(fixture("docker_inspect.txt"))
    return docker_probe.merge_inspect(containers, info)


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _completed(stdout, returncode=0):
    return subprocess.CompletedProcess(args=["docker"], returncode=returncode,
                                       stdout=stdout, stderr="")


sys.path.insert(0, str(Path(__file__).resolve().parent))
import brokerkit  # noqa: E402


def _dispatch(ctx, request):
    """以 ops 身份（无任何额外权限）走真实 Broker.handle。"""
    payload = {k: v for k, v in request["payload"].items() if k != "root"}
    broker = brokerkit.InProcessBroker(ctx, caller=brokerkit.OPS)
    return broker.handle(request["action"], payload)


class TestPrivilegedDockerList(unittest.TestCase):
    """docker.list_containers：固定 argv、解析、降级。"""

    def _run(self, ctx, ps_stdout, inspect_stdout, ps_rc=0, inspect_rc=0):
        calls = {"n": 0}

        def fake_run(argv, **kwargs):
            calls["n"] += 1
            if argv[1] == "ps":
                return _completed(ps_stdout, ps_rc)
            return _completed(inspect_stdout, inspect_rc)

        with mock.patch.object(system_actions.shell, "run",
                               side_effect=fake_run) as run_mock:
            result = _dispatch(ctx, {"action": "docker.list_containers",
                                     "payload": {"root": str(ctx.root)}})
        return result, run_mock, calls

    def test_returns_parsed_containers(self):
        ctx = make_ctx()
        result, run_mock, _ = self._run(
            ctx, fixture("docker_ps.txt"), fixture("docker_inspect.txt"))
        self.assertTrue(result["available"])
        by_name = {c["name"]: c for c in result["containers"]}
        self.assertEqual(sorted(by_name), ["gateway-authelia", "gateway-caddy",
                                           "gateway-homepage", "komari"])
        # 已发布端口 + host 网络容器的 PID 都对上 fixture。
        self.assertEqual(by_name["gateway-homepage"]["published_ports"], [3000])
        self.assertEqual(by_name["gateway-homepage"]["pid"], 35610)
        self.assertEqual(by_name["gateway-authelia"]["published_ports"], [9091])
        self.assertEqual(by_name["komari"]["published_ports"], [25774])
        self.assertEqual(by_name["gateway-caddy"]["published_ports"], [])
        self.assertEqual(by_name["gateway-caddy"]["pid"], 34756)
        self.assertTrue(by_name["komari"]["running"])
        # 只返回解析后的字段：没有 Env、挂载、完整配置，不可能带秘密。
        self.assertEqual(sorted(by_name["komari"]),
                         ["image", "name", "pid", "published_ports",
                          "running", "status"])
        # 固定 argv、无 shell：两次调用都是 docker ps / inspect。
        argv_calls = [call.args[0] for call in run_mock.call_args_list]
        self.assertEqual(argv_calls[0][:3], ["docker", "ps", "-a"])
        self.assertEqual(argv_calls[1][:3], ["docker", "inspect", "-f"])
        self.assertNotIn("--privileged", argv_calls[1])
        self.assertNotIn("-v", argv_calls[1])

    def test_docker_failure_degrades_not_raise(self):
        ctx = make_ctx()
        result, _, _ = self._run(ctx, "", "", ps_rc=1)
        self.assertFalse(result["available"])
        self.assertEqual(result["containers"], [])

    def test_docker_missing_degrades_not_raise(self):
        ctx = make_ctx()
        with mock.patch.object(system_actions.shell, "run",
                               side_effect=Exception("docker 不存在")):
            result = _dispatch(ctx, {"action": "docker.list_containers",
                                     "payload": {"root": str(ctx.root)}})
        self.assertFalse(result["available"])
        self.assertEqual(result["containers"], [])

    def test_rejects_extra_payload_fields(self):
        ctx = make_ctx()
        with mock.patch.object(system_actions.shell, "run") as run_mock:
            with self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "docker.list_containers",
                                "payload": {"root": str(ctx.root),
                                            "format": "{{.ID}}"}})
        run_mock.assert_not_called()


class TestPrivilegedDockerInspect(unittest.TestCase):
    """docker.inspect_container：名字白名单、按名/ID 查、找不到不抛错。"""

    def test_inspect_by_name(self):
        ctx = make_ctx()
        with mock.patch.object(system_actions.shell, "run",
                               return_value=_completed(
                                   fixture("docker_inspect.txt"))) as run_mock:
            result = _dispatch(ctx, {"action": "docker.inspect_container",
                                     "payload": {"name": "gateway-homepage",
                                                 "root": str(ctx.root)}})
        self.assertTrue(result["found"])
        self.assertEqual(result["name"], "gateway-homepage")
        self.assertEqual(result["pid"], 35610)
        self.assertEqual(result["published_ports"], [3000])
        argv = run_mock.call_args.args[0]
        self.assertEqual(argv[:4], ["docker", "inspect", "-f",
                                    docker_probe.INSPECT_FORMAT])
        self.assertEqual(argv[4], "gateway-homepage")

    def test_inspect_missing_container(self):
        ctx = make_ctx()
        with mock.patch.object(system_actions.shell, "run",
                               return_value=_completed("", 1)):
            result = _dispatch(ctx, {"action": "docker.inspect_container",
                                     "payload": {"name": "no-such-one",
                                                 "root": str(ctx.root)}})
        self.assertFalse(result["found"])

    def test_rejects_bad_names_before_any_docker_call(self):
        ctx = make_ctx()
        bad_names = ["--privileged", "-v", "a; docker ps", "a b", "../etc",
                     "a/b", "a|cat", "", "x" * 200, "--help", "-h"]
        for name in bad_names:
            with self.subTest(name=name), \
                 mock.patch.object(system_actions.shell, "run") as run_mock, \
                 self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "docker.inspect_container",
                                "payload": {"name": name,
                                            "root": str(ctx.root)}})
            run_mock.assert_not_called()

    def test_rejects_extra_payload_fields(self):
        ctx = make_ctx()
        with mock.patch.object(system_actions.shell, "run") as run_mock:
            with self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "docker.inspect_container",
                                "payload": {"name": "komari",
                                            "root": str(ctx.root),
                                            "format": "json"}})
        run_mock.assert_not_called()


class TestPrivilegedDockerForbidden(unittest.TestCase):
    """写动作与未授权动作一律拒绝，且在任何 docker 调用之前。"""

    def test_write_actions_not_in_allowlist(self):
        ctx = make_ctx()
        forbidden = ["docker.start", "docker.stop", "docker.rm",
                     "docker.exec", "docker.logs", "docker.run",
                     "docker.create", "docker.inspect", "docker",
                     "docker.ps"]
        for action in forbidden:
            with self.subTest(action=action), \
                 mock.patch.object(system_actions.shell, "run") as run_mock, \
                 self.assertRaises(ValidationError):  # 未登记 action：schema 先拒
                _dispatch(ctx, {"action": action,
                                "payload": {"root": str(ctx.root)}})
            run_mock.assert_not_called()


class TestDockerProbePrivilegedFirst(unittest.TestCase):
    """docker_probe.collect：特权优先、失败回落直接跑、直接跑也失败才降级。"""

    def test_privileged_success(self):
        ctx = make_ctx()
        payload = {"available": True, "containers": [
            {"name": "gateway-homepage", "image": "homepage:latest",
             "status": "Up 13 minutes (healthy)", "running": True,
             "published_ports": [3000], "pid": 35610}]}
        with mock.patch.object(broker_client, "request",
                               return_value=payload) as req, \
             mock.patch.object(docker_probe.shell, "run") as direct:
            scan = docker_probe.collect(ctx)
        req.assert_called_once_with(ctx, "docker.list_containers", {})
        direct.assert_not_called()
        self.assertTrue(scan.available)
        self.assertTrue(scan.via_privileged)
        self.assertEqual(scan.containers[0].name, "gateway-homepage")
        self.assertEqual(scan.containers[0].published_ports, (3000,))
        self.assertEqual(scan.containers[0].pid, 35610)

    def test_fallback_to_direct_when_privileged_fails(self):
        ctx = make_ctx()
        calls = {"ps": 0}

        def fake_run(argv, **kwargs):
            if argv[1] == "ps":
                calls["ps"] += 1
                return _completed(fixture("docker_ps.txt"))
            return _completed(fixture("docker_inspect.txt"))

        with mock.patch.object(broker_client, "request",
                               side_effect=Exception("特权通道失败")), \
             mock.patch.object(docker_probe.shell, "run",
                               side_effect=fake_run):
            scan = docker_probe.collect(ctx)
        self.assertTrue(scan.available)
        self.assertFalse(scan.via_privileged)
        self.assertEqual(len(scan.containers), 4)

    def test_privileged_unavailable_falls_back_to_direct(self):
        ctx = make_ctx()
        with mock.patch.object(broker_client, "request",
                               return_value={"available": False,
                                             "reason": "docker_unavailable",
                                             "containers": []}), \
             mock.patch.object(docker_probe.shell, "run",
                               return_value=_completed("", 1)):
            scan = docker_probe.collect(ctx)
        self.assertFalse(scan.available)
        self.assertFalse(scan.via_privileged)
        self.assertEqual(scan.reason, "permission")
        self.assertIn("权限", scan.note)


class TestDockerAttribution(unittest.TestCase):
    """9091 / 3000 的 docker-proxy 监听有了容器信息就能归属到 gateway。"""

    def test_docker_proxy_listeners_attributed(self):
        records = fixture_records()
        containers = fixture_containers()
        listeners = [
            observed.Listener(port=9091, address="127.0.0.1",
                              process="docker-proxy", pid=54995),
            observed.Listener(port=3000, address="127.0.0.1",
                              process="docker-proxy", pid=40220),
            observed.Listener(port=25774, address="0.0.0.0",
                              process="docker-proxy", pid=53383),
            observed.Listener(port=320, address="*",
                              process="caddy", pid=34756),
            # Caddy 的 admin 口 2019 与 :320 同进程，靠同一进程归属。
            observed.Listener(port=2019, address="*",
                              process="caddy", pid=34756),
        ]
        drift = observed.diff_ports(records, listeners, containers, {},
                                    docker_available=True)
        kinds = {(item.kind, item.service) for item in drift}
        self.assertNotIn(("unattributed_listener", None), kinds)
        self.assertNotIn(("unknown_listener", None), kinds)
        # 9091/3000 经容器 published 端口归属，不算未申报；
        # 2019 仍是 gateway 的未申报端口（靠同进程归属才报）。
        self.assertIn(("undeclared_port", "gateway"), kinds)

    def test_without_containers_still_unattributed(self):
        records = fixture_records()
        listeners = [observed.Listener(port=9091, address="127.0.0.1",
                                       process="docker-proxy", pid=54995)]
        drift = observed.diff_ports(records, listeners, [], {},
                                    docker_available=False)
        kinds = {(item.kind, item.service) for item in drift}
        self.assertIn(("unattributed_listener", None), kinds)


class TestObserverPrivilegedReads(unittest.TestCase):
    """observer：特权读取记进快照 privileged_reads，status 才能打出来。"""

    def _collect(self, docker_via_privileged=True):
        ctx = make_ctx()
        for rel in ("server/komari-agent", "container/komari",
                    "container/gateway", "workspace/telegram-bot",
                    ".system/1panel", ".system/airctl", ".system/env"):
            (ctx.root / rel).mkdir(parents=True, exist_ok=True)
        ctx.inventory.mkdir(parents=True, exist_ok=True)
        text = fixture("installs.json").replace("/aircreach", str(ctx.root))
        ctx.manifest_path.write_text(text, encoding="utf-8")
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        net_scan = net_probe.NetScan(listeners=listeners, complete=True,
                                     via_privileged=True)
        containers = fixture_containers()
        docker_scan = docker_probe.DockerScan(
            available=True, containers=containers,
            via_privileged=docker_via_privileged)
        unit_state = mock.Mock(active_state="active", pid=19836)
        with mock.patch.object(net_probe, "collect", return_value=net_scan), \
             mock.patch.object(docker_probe, "collect",
                               return_value=docker_scan), \
             mock.patch.object(systemd_probe, "unit_state",
                               return_value=unit_state), \
             mock.patch.object(ssh_discovery, "discover", return_value=(
                 {"users": [], "sshd": None, "complete": False, "drift": []},
                 [], [])), \
             mock.patch.object(systemd_discovery, "discover", return_value=(
                 [], [], [])):
            return observer.collect_status(ctx)

    def test_snapshot_records_privileged_reads(self):
        snapshot = self._collect()
        actions = {item["action"]
                   for item in snapshot.get("privileged_reads", [])}
        self.assertIn("docker.list_containers", actions)
        self.assertIn("net.listen", actions)
        # 9091/3000 有了容器信息不再是 unattributed。
        self.assertFalse(any(
            item["kind"] == "unattributed_listener"
            for item in snapshot["drift"]))

    def test_snapshot_empty_when_nothing_privileged(self):
        snapshot = self._collect(docker_via_privileged=False)
        actions = {item["action"]
                   for item in snapshot.get("privileged_reads", [])}
        self.assertNotIn("docker.list_containers", actions)
        self.assertIn("net.listen", actions)


class TestAuditUsesPrivilegedDocker(unittest.TestCase):
    """audit：scan_strays 与 docker_available 走特权感知的 probe。"""

    def test_scan_strays_sees_privileged_containers(self):
        ctx = make_ctx()
        from airctl_pkg.platform import manifest_store
        records = fixture_records()
        manifest_store.save_manifest(ctx, records)
        containers = [docker_probe.ContainerState(
            name="stray-app", image="img:1", status="Up", running=True)]
        scan = docker_probe.DockerScan(available=True, containers=containers)
        with mock.patch.object(docker_probe, "collect", return_value=scan), \
             mock.patch.object(audit_service.systemd_plugin,
                               "list_managed_unit_files", return_value=[]), \
             mock.patch.object(audit_service.audit_domain, "scan_outside_dir",
                               return_value=[]), \
             mock.patch.object(audit_service.audit_domain,
                               "check_outside_path", return_value=None), \
             mock.patch.object(audit_service.settings, "SYMLINK_DIR",
                               Path(tempfile.mkdtemp())):
            problems = audit_service.scan_strays(ctx)
        self.assertIn("stray-app", "\n".join(problems))

    def test_docker_available_uses_probe(self):
        ctx = make_ctx()
        scan = docker_probe.DockerScan(available=True, containers=[])
        with mock.patch.object(docker_probe, "collect", return_value=scan):
            self.assertTrue(audit_service.docker_available(ctx))
        scan = docker_probe.DockerScan(available=False, containers=[],
                                       reason="permission")
        with mock.patch.object(docker_probe, "collect", return_value=scan):
            self.assertFalse(audit_service.docker_available(ctx))


if __name__ == "__main__":
    unittest.main()
