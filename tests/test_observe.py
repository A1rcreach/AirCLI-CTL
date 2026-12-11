"""Observe（Phase 1：CLI 点查）测试，不需要 root、docker 或 systemd。

Fixture 取自服务器真实输出（tests/fixtures/）：
- ss_root.txt：sudo ss -tlnp（全量 PID）
- ss_user.txt：普通用户 ss -tlnp（无 PID）
- docker_ps.txt：sudo docker ps -a（Tab 分隔，含 Status）
- docker_inspect.txt：sudo docker inspect（Name、State.Pid、Ports）
- systemctl_show.txt：三个 unit 的 systemctl show
- installs.json：服务器清单副本（已确认不含密码/token）
"""
import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain import audit, manifest, observed  # noqa: E402
from airctl_pkg.services import audit_service  # noqa: E402
from airctl_pkg.platform import manifest_store  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import PermissionBoundaryError, ValidationError  # noqa: E402
from airctl_pkg.interfaces import cli  # noqa: E402
from airctl_pkg.platform import privileged_ops, privileges  # noqa: E402
from airctl_pkg.platform.probes import (  # noqa: E402
    docker_probe, fs_probe, net_probe, systemd_probe, systemd_units_probe,
)
from airctl_pkg.services import observer  # noqa: E402
from airctl_pkg.services import ssh_discovery, systemd_discovery  # noqa: E402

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
    merged = []
    for container in containers:
        pid, ports = info.get(container.name, (None, None))
        merged.append(docker_probe.ContainerState(
            name=container.name, image=container.image,
            status=container.status, running=container.running,
            published_ports=ports if ports is not None else container.published_ports,
            pid=pid if pid is not None else container.pid))
    return merged


def fixture_unit_pids():
    return {"komari-agent.service": 19836,
            "1panel-core.service": 21292,
            "1panel-agent.service": 21298}


def fixture_unit_states():
    states = {}
    current = None
    lines = []

    def flush():
        if current is not None:
            states[current] = systemd_probe.parse_systemctl_show(
                current, "\n".join(lines))

    for line in fixture("systemctl_show.txt").splitlines():
        if line.startswith("== "):
            flush()
            current = line.strip("= ").strip()
            lines = []
        elif current:
            lines.append(line)
    flush()
    return states


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def make_fixture_root(ctx):
    """按服务器真实布局在临时根目录建服务目录，并写入清单副本。

    清单里的 /aircreach 绝对路径要换成临时根目录，否则 diff 拿
    临时目录跟 /aircreach 下的 target 对不上。
    """
    for rel in ("server/komari-agent", "container/komari", "container/gateway",
                "workspace/telegram-bot", ".system/1panel", ".system/airctl",
                ".system/env"):
        (ctx.root / rel).mkdir(parents=True, exist_ok=True)
    ctx.inventory.mkdir(parents=True, exist_ok=True)
    text = fixture("installs.json").replace("/aircreach", str(ctx.root))
    (ctx.manifest_path).write_text(text, encoding="utf-8")
    return ctx


def remapped_records(ctx):
    """与 make_fixture_root 一致的记录：target 换成临时根目录。"""
    data = json.loads(fixture("installs.json").replace("/aircreach", str(ctx.root)))
    return [manifest.InstallRecord.from_dict(entry)
            for entry in data["services"]]


class TestParseSs(unittest.TestCase):
    def test_root_fixture_has_full_process_info(self):
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        self.assertEqual(len(listeners), 14)
        by_port = {}
        for item in listeners:
            by_port.setdefault(item.port, []).append(item)
        self.assertEqual(by_port[25774][0].process, "docker-proxy")
        self.assertEqual(by_port[25774][0].pid, 19316)
        self.assertEqual(by_port[25774][0].address, "0.0.0.0")
        self.assertEqual(by_port[25774][1].address, "::")
        self.assertEqual(by_port[18261][0].process, "1panel-core")
        self.assertEqual(by_port[18261][0].pid, 21292)
        self.assertEqual(by_port[320][0].process, "caddy")
        self.assertEqual(by_port[320][0].pid, 34756)
        self.assertEqual(by_port[53][0].address, "127.0.0.54")
        self.assertEqual({item.address for item in by_port[53]},
                         {"127.0.0.54", "127.0.0.53"})

    def test_user_fixture_has_ports_but_no_pids(self):
        listeners = net_probe.parse_ss_listening(fixture("ss_user.txt"))
        self.assertEqual(len(listeners), 14)
        self.assertTrue(all(item.pid is None for item in listeners))
        self.assertTrue(all(item.process is None for item in listeners))
        ports = sorted({item.port for item in listeners})
        self.assertIn(25774, ports)
        self.assertIn(18261, ports)
        self.assertIn(320, ports)

    def test_empty_and_garbage_input(self):
        self.assertEqual(net_probe.parse_ss_listening(""), [])
        self.assertEqual(net_probe.parse_ss_listening("State  Recv-Q\n"), [])


class TestParseDocker(unittest.TestCase):
    def test_ps_fixture(self):
        containers = docker_probe.parse_ps(fixture("docker_ps.txt"))
        self.assertEqual(len(containers), 4)
        by_name = {c.name: c for c in containers}
        self.assertEqual(by_name["komari"].published_ports, (25774,))
        self.assertTrue(by_name["komari"].running)
        self.assertEqual(by_name["gateway-caddy"].published_ports, ())
        self.assertTrue(by_name["gateway-caddy"].running)
        self.assertEqual(by_name["gateway-homepage"].published_ports, (3000,))
        self.assertEqual(by_name["gateway-authelia"].published_ports, (9091,))

    def test_ps_line_malformed(self):
        self.assertIsNone(docker_probe.parse_ps_line(""))
        self.assertIsNone(docker_probe.parse_ps_line("only-name"))
        exited = docker_probe.parse_ps_line(
            "old\timg:1\tExited (0) 2 days ago\t")
        self.assertFalse(exited.running)
        self.assertEqual(exited.published_ports, ())

    def test_published_ports_parsing(self):
        self.assertEqual(docker_probe.parse_published_ports(""), ())
        self.assertEqual(
            docker_probe.parse_published_ports(
                "0.0.0.0:25774->25774/tcp, [::]:25774->25774/tcp"),
            (25774,))
        self.assertEqual(
            docker_probe.parse_published_ports("127.0.0.1:3000->3000/tcp"),
            (3000,))

    def test_inspect_fixture(self):
        info = docker_probe.parse_inspect(fixture("docker_inspect.txt"))
        self.assertEqual(info["komari"], (19282, (25774,)))
        self.assertEqual(info["gateway-caddy"], (34756, ()))
        self.assertEqual(info["gateway-homepage"], (35610, (3000,)))
        self.assertEqual(info["gateway-authelia"], (33374, (9091,)))

    def test_inspect_skips_bad_lines(self):
        info = docker_probe.parse_inspect(
            "/good 123 {\"80/tcp\": [{\"HostPort\": \"80\"}]}\n"
            "broken line\n"
            "/zero 0 {}\n")
        self.assertEqual(info["good"], (123, (80,)))
        self.assertEqual(info["zero"], (None, ()))
        self.assertNotIn("broken", info)


class TestParseSystemctlShow(unittest.TestCase):
    def test_fixture(self):
        states = fixture_unit_states()
        self.assertEqual(states["komari-agent.service"].pid, 19836)
        self.assertEqual(states["komari-agent.service"].active_state, "active")
        self.assertEqual(states["1panel-core.service"].pid, 21292)
        self.assertEqual(states["1panel-agent.service"].pid, 21298)

    def test_inactive_unit_has_no_pid(self):
        state = systemd_probe.parse_systemctl_show(
            "x.service", "MainPID=0\nActiveState=inactive\n")
        self.assertIsNone(state.pid)
        self.assertEqual(state.active_state, "inactive")
        self.assertEqual(
            systemd_probe.parse_systemctl_show("x.service", "").active_state,
            "unknown")


class TestProbeCollectDegradation(unittest.TestCase):
    def test_docker_denied_degrades(self):
        ctx = make_ctx()
        completed = subprocess.CompletedProcess(
            args=["docker", "ps"], returncode=1, stdout="", stderr="权限拒绝")
        with mock.patch.object(docker_probe.shell, "run", return_value=completed):
            scan = docker_probe.collect(ctx)
        self.assertFalse(scan.available)
        self.assertIn("权限", scan.note)

    def test_docker_missing_degrades(self):
        ctx = make_ctx()
        with mock.patch.object(docker_probe.shell, "run",
                               side_effect=Exception("docker 不存在")):
            scan = docker_probe.collect(ctx)
        self.assertFalse(scan.available)
        self.assertEqual(scan.containers, [])
        self.assertIn("跳过", scan.note)

    def test_systemd_missing_degrades(self):
        with mock.patch.object(systemd_probe.shell, "run",
                               side_effect=Exception("systemctl 不存在")):
            state = systemd_probe.unit_state("komari-agent.service")
        self.assertIsNone(state.pid)
        self.assertEqual(state.active_state, "unknown")


class TestFsScan(unittest.TestCase):
    def test_scan_returns_service_dirs_only(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        (ctx.root / "backups" / "x").mkdir(parents=True)
        (ctx.root / "inventory").mkdir(parents=True, exist_ok=True)
        (ctx.root / "private").mkdir(parents=True, exist_ok=True)
        scanned = fs_probe.scan_service_dirs(ctx.root)
        kinds = {(kind, name) for kind, name, _ in scanned}
        self.assertIn(("server", "komari-agent"), kinds)
        self.assertIn(("container", "gateway"), kinds)
        self.assertIn((".system", "1panel"), kinds)
        self.assertIn((".system", "airctl"), kinds)
        self.assertNotIn(("backups", "x"), kinds)
        self.assertNotIn(("inventory", ""), kinds)

    def test_missing_kind_dirs_do_not_fail(self):
        ctx = make_ctx()
        self.assertEqual(fs_probe.scan_service_dirs(ctx.root), [])


class TestDiffDirectories(unittest.TestCase):
    def test_fixture_layout_has_one_unregistered_dir(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        records = remapped_records(ctx)
        scanned = fs_probe.scan_service_dirs(ctx.root)
        drift = observed.diff_directories(ctx.root, records, scanned)
        kinds = [(item.kind, item.service) for item in drift]
        # workspace/telegram-bot 是骨架目录，未登记；.system/airctl 和
        # .system/env 是基础设施，不产生 drift；docker-compose-plugin
        # 的 target 在根外，不查缺失。
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].kind, "unregistered_dir")
        self.assertIn("telegram-bot", drift[0].detail)

    def test_unregistered_and_missing_dirs(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        (ctx.root / "container" / "stray").mkdir(parents=True)
        records = remapped_records(ctx)
        scanned = fs_probe.scan_service_dirs(ctx.root)
        drift = observed.diff_directories(ctx.root, records, scanned)
        self.assertTrue(any(item.kind == "unregistered_dir"
                            and "stray" in item.detail for item in drift))
        scanned_without_agent = [item for item in scanned
                                 if "komari-agent" not in item[2]]
        drift = observed.diff_directories(ctx.root, records,
                                          scanned_without_agent)
        missing = [item for item in drift if item.kind == "missing_dir"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].service, "komari-agent")
        self.assertEqual(missing[0].severity, "error")


class TestAttributeAndDiffPorts(unittest.TestCase):
    def setUp(self):
        self.records = fixture_records()
        self.listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        self.containers = fixture_containers()
        self.unit_pids = fixture_unit_pids()

    def test_attribution(self):
        by_port = {}
        for item in self.listeners:
            by_port.setdefault(item.port, item)
        service, via = observed.attribute_listener(
            by_port[25774], self.records, self.containers, self.unit_pids)
        self.assertEqual((service, via), ("komari", "container_port"))
        service, via = observed.attribute_listener(
            by_port[18261], self.records, self.containers, self.unit_pids)
        self.assertEqual((service, via), ("1panel", "unit_pid"))
        service, via = observed.attribute_listener(
            by_port[320], self.records, self.containers, self.unit_pids)
        self.assertEqual((service, via), ("gateway", "container_pid"))
        service, via = observed.attribute_listener(
            by_port[22], self.records, self.containers, self.unit_pids)
        self.assertEqual((service, via), (None, None))

    def test_fixture_ports_match_declared(self):
        drift = observed.diff_ports(self.records, self.listeners,
                                    self.containers, self.unit_pids)
        mismatches = [item for item in drift if item.kind == "port_mismatch"]
        self.assertEqual(mismatches, [])
        undeclared = [item for item in drift if item.kind == "undeclared_port"]
        self.assertEqual(len(undeclared), 1)
        self.assertEqual(undeclared[0].service, "gateway")
        self.assertIn("2019", undeclared[0].detail)
        unknown = [item for item in drift if item.kind == "unknown_listener"]
        # 53/22/111/33021 都是已知系统服务，不再进 drift。
        self.assertEqual(unknown, [])
        system = observed.collect_system_services(
            self.listeners, self.records, self.containers, self.unit_pids)
        system_ports = sorted({item.port for item in system})
        self.assertEqual(system_ports, [22, 53, 111, 33021])
        # :53 有两个监听地址（127.0.0.54 和 127.0.0.53），按 (地址, 端口)
        # 去重后两个都要列出来，不能只留一个。
        addrs_53 = sorted({item.address for item in system if item.port == 53})
        self.assertEqual(addrs_53, ["127.0.0.53", "127.0.0.54"])
        self.assertEqual(
            {item.description for item in system},
            {"系统 SSH 服务", "系统 DNS 解析", "系统 RPC 服务", "容器运行时"})

    def test_declared_but_not_listening_reports_mismatch(self):
        records = fixture_records()
        stray = manifest.InstallRecord(
            name="ghost", kind="server", type="binary",
            spec={"target": "/aircreach/server/ghost", "ports": ["9999"]})
        drift = observed.diff_ports(records + [stray], self.listeners,
                                    self.containers, self.unit_pids)
        mismatches = [item for item in drift if item.kind == "port_mismatch"]
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0].service, "ghost")
        self.assertIn("9999", mismatches[0].detail)


class TestKnownSystemServices(unittest.TestCase):
    def setUp(self):
        self.records = fixture_records()
        self.listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        self.containers = fixture_containers()
        self.unit_pids = fixture_unit_pids()

    def test_known_pairs_recognized(self):
        from airctl_pkg.domain import known_services
        self.assertEqual(known_services.known_system_service("sshd", 22),
                         "系统 SSH 服务")
        self.assertEqual(known_services.known_system_service("systemd-resolve", 53),
                         "系统 DNS 解析")
        self.assertEqual(known_services.known_system_service("rpcbind", 111),
                         "系统 RPC 服务")
        self.assertEqual(known_services.known_system_service("containerd", 33021),
                         "容器运行时")

    def test_pair_must_match_both(self):
        from airctl_pkg.domain import known_services
        # sshd 跑在非 22 端口上：不认。
        self.assertIsNone(known_services.known_system_service("sshd", 2222))
        # 未知进程占了 22：不认。
        self.assertIsNone(known_services.known_system_service("mystery", 22))
        self.assertIsNone(known_services.known_system_service("systemd", 22))
        # 看不到进程信息时不能凭端口 alone 猜。
        self.assertIsNone(known_services.known_system_service(None, 22))

    def test_mismatched_pairs_still_unknown_listener(self):
        listeners = [
            net_probe.Listener(port=2222, address="0.0.0.0", process="sshd",
                               pid=9001),
            net_probe.Listener(port=22, address="0.0.0.0", process="mystery",
                               pid=9002),
        ]
        drift = observed.diff_ports(self.records, listeners,
                                    self.containers, self.unit_pids)
        unknown = [item for item in drift if item.kind == "unknown_listener"]
        self.assertEqual(len(unknown), 2)
        self.assertTrue(any("2222" in item.detail for item in unknown))
        self.assertTrue(any("22" in item.detail and "mystery" in item.detail
                            for item in unknown))

    def test_fixture_system_services_both_53_addresses(self):
        system = observed.collect_system_services(
            self.listeners, self.records, self.containers, self.unit_pids)
        self.assertEqual(len(system), 7)  # 22×2、53×2、111×2、33021×1
        by_port = {}
        for item in system:
            by_port.setdefault(item.port, []).append(item)
        self.assertEqual(sorted(item.address for item in by_port[53]),
                         ["127.0.0.53", "127.0.0.54"])
        self.assertEqual(sorted(item.address for item in by_port[22]),
                         ["0.0.0.0", "::"])
        self.assertEqual(by_port[33021][0].description, "容器运行时")


class TestDiffContainers(unittest.TestCase):
    def test_fixture_containers_all_match(self):
        drift = observed.diff_containers(fixture_records(), fixture_containers())
        self.assertEqual(drift, [])

    def test_stray_container_reported(self):
        containers = fixture_containers() + [
            docker_probe.ContainerState(name="stray-app", image="img:1",
                                        status="Up 1 minute", running=True)]
        drift = observed.diff_containers(fixture_records(), containers)
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].kind, "unregistered_container")
        self.assertIn("stray-app", drift[0].detail)


class TestAuditClaiming(unittest.TestCase):
    def test_claimed_paths_from_fixture(self):
        claimed = audit.claimed_paths(fixture_records())
        self.assertIn("/usr/local/bin/1panel-core", claimed)
        self.assertIn("/aircreach/.system/1panel", claimed)
        self.assertIn("/aircreach/container/komari/docker-compose.yml", claimed)

    def test_is_claimed_exact_under_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owned = base / "owned"
            owned.mkdir()
            (owned / "file.txt").write_text("x", encoding="utf-8")
            target = base / "real.bin"
            target.write_text("x", encoding="utf-8")
            link = base / "link.bin"
            link.symlink_to(target)
            claimed = {str(owned), str(target)}
            self.assertTrue(audit.is_claimed(owned / "file.txt", claimed))
            self.assertTrue(audit.is_claimed(link, claimed))
            self.assertFalse(audit.is_claimed(base / "other.txt", claimed))
            # 文件路径不能当成目录前缀认领
            self.assertFalse(audit.is_claimed(
                Path(str(target) + "-suffix"), claimed))

    def test_etc_1panel_needs_explicit_claim(self):
        # 服务器现有 1panel 记录的 paths 里没有 /etc/1panel，
        # 所以它目前认领不到——这是记录数据待补，不是认领逻辑问题。
        claimed = audit.claimed_paths(fixture_records())
        self.assertFalse(audit.is_claimed("/etc/1panel", claimed))
        with tempfile.TemporaryDirectory() as tmp:
            panel = Path(tmp) / "1panel"
            panel.mkdir()
            self.assertIsNotNone(audit.check_outside_path(panel, claimed))
            self.assertIsNone(audit.check_outside_path(
                panel, claimed | {str(panel)}))

    def test_scan_outside_dir_with_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "keep").mkdir()
            (base / "stray").mkdir()
            claimed = {str(base / "keep")}
            problems = audit.scan_outside_dir(base, claimed)
            self.assertEqual(len(problems), 1)
            self.assertIn("stray", problems[0])
            self.assertEqual(audit.scan_outside_dir(base / "missing", claimed), [])


class TestPrivilegedNetListen(unittest.TestCase):
    def _completed(self, stdout, returncode=0):
        return subprocess.CompletedProcess(args=["ss", "-tlnp"],
                                         returncode=returncode,
                                         stdout=stdout, stderr="")

    def test_dispatch_returns_parsed_listeners(self):
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0), \
             mock.patch.object(privileged_ops.shell, "run",
                               return_value=self._completed(fixture("ss_root.txt"))):
            result = privileged_ops.dispatch(ctx, {"action": "net.listen",
                                                  "payload": {"root": str(ctx.root)}})
        self.assertTrue(result["complete"])
        by_port = {item["port"]: item for item in result["listeners"]}
        self.assertEqual(by_port[18261]["process"], "1panel-core")
        self.assertEqual(by_port[18261]["pid"], 21292)
        self.assertNotIn("stdout", result)

    def test_dispatch_rejects_payload(self):
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0):
            with self.assertRaises(ValidationError):
                privileged_ops.dispatch(ctx, {"action": "net.listen",
                                            "payload": {"x": 1,
                                                        "root": str(ctx.root)}})

    def test_dispatch_requires_root(self):
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=1000):
            with self.assertRaises(PermissionBoundaryError):
                privileged_ops.dispatch(ctx, {"action": "net.listen",
                                            "payload": {"root": str(ctx.root)}})


class TestNetCollectFallback(unittest.TestCase):
    def test_privileged_then_direct(self):
        ctx = make_ctx()
        with mock.patch.object(privileges, "request_privileged",
                               return_value={"listeners": [
                                   {"port": 25774, "address": "0.0.0.0",
                                    "process": "docker-proxy", "pid": 19316}],
                                   "complete": True}):
            scan = net_probe.collect(ctx)
        self.assertTrue(scan.complete)
        self.assertTrue(scan.via_privileged)
        self.assertEqual(len(scan.listeners), 1)

    def test_fallback_when_privileged_fails(self):
        ctx = make_ctx()
        completed = subprocess.CompletedProcess(
            args=["ss", "-tlnp"], returncode=0,
            stdout=fixture("ss_user.txt"), stderr="")
        with mock.patch.object(privileges, "request_privileged",
                               side_effect=Exception("sudo 失败")), \
             mock.patch.object(net_probe.shell, "run", return_value=completed):
            scan = net_probe.collect(ctx)
        self.assertFalse(scan.complete)
        self.assertFalse(scan.via_privileged)
        self.assertEqual(len(scan.listeners), 14)
        self.assertIn("root", scan.note)

    def test_missing_ss_degrades_instead_of_failing(self):
        ctx = make_ctx()
        with mock.patch.object(privileges, "request_privileged",
                               side_effect=Exception("sudo 失败")), \
             mock.patch.object(net_probe.shell, "run",
                               side_effect=Exception("ss 不存在")):
            scan = net_probe.collect(ctx)
        self.assertEqual(scan.listeners, [])
        self.assertFalse(scan.complete)
        self.assertIn("跳过", scan.note)


class TestObserverCollect(unittest.TestCase):
    def _collect(self, docker_available=True):
        ctx = make_ctx()
        make_fixture_root(ctx)
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        net_scan = net_probe.NetScan(listeners=listeners, complete=True,
                                     via_privileged=True)
        containers = fixture_containers()
        docker_scan = docker_probe.DockerScan(
            available=docker_available, containers=containers if docker_available else [],
            note="" if docker_available else "当前用户没有 Docker 访问权限，容器部分已跳过。",
            reason="ok" if docker_available else "permission")
        unit_states = fixture_unit_states()
        with mock.patch.object(net_probe, "collect", return_value=net_scan), \
             mock.patch.object(docker_probe, "collect", return_value=docker_scan), \
             mock.patch.object(systemd_probe, "unit_state",
                               side_effect=lambda unit: unit_states[unit]), \
             mock.patch.object(ssh_discovery, "discover", return_value=(
                 {"users": [], "sshd": None, "complete": False, "drift": []},
                 [], [])), \
             mock.patch.object(systemd_discovery, "discover", return_value=(
                 [], [], [])):
            snapshot = observer.collect_status(ctx)
        return ctx, snapshot

    def test_snapshot_matches_fixture(self):
        ctx, snapshot = self._collect()
        self.assertEqual(snapshot["version"], 1)
        self.assertIn("generated_at", snapshot)
        by_name = {s["name"]: s for s in snapshot["services"]}
        self.assertEqual(len(by_name), 5)
        self.assertEqual(by_name["komari"]["ports_live"], [25774])
        self.assertEqual(by_name["komari"]["container_state"], "running")
        self.assertEqual(by_name["komari"]["pid"], 19282)
        self.assertEqual(by_name["1panel"]["ports_live"], [18261])
        self.assertEqual(by_name["1panel"]["unit_state"], "active")
        self.assertEqual(by_name["komari-agent"]["pid"], 19836)
        self.assertEqual(by_name["komari-agent"]["unit_state"], "active")
        self.assertEqual(by_name["gateway"]["ports_live"], [320, 2019, 3000, 9091])
        self.assertEqual(by_name["gateway"]["container_state"], "running")
        drift_kinds = {(item["kind"], item["service"]) for item in snapshot["drift"]}
        self.assertIn(("unregistered_dir", None), drift_kinds)
        self.assertIn(("undeclared_port", "gateway"), drift_kinds)
        # 已认出的系统服务不进 drift，进快照的 system_services。
        self.assertFalse(any(item["kind"] == "unknown_listener"
                             for item in snapshot["drift"]))
        system = snapshot["system_services"]
        self.assertEqual(len(system), 7)  # 22×2、53×2、111×2、33021×1
        self.assertEqual(
            sorted({(item["port"], item["process"]) for item in system}),
            [(22, "sshd"), (53, "systemd-resolve"), (111, "rpcbind"),
             (33021, "containerd")])
        self.assertFalse(any(item["kind"] == "port_mismatch"
                            for item in snapshot["drift"]))
        self.assertEqual(snapshot["degraded"], [])

    def test_docker_unavailable_degrades(self):
        ctx, snapshot = self._collect(docker_available=False)
        self.assertTrue(any("Docker" in note for note in snapshot["degraded"]))
        by_name = {s["name"]: s for s in snapshot["services"]}
        # docker 被跳过时容器状态写"未检查（无 Docker 权限）"，不是"未配置"。
        self.assertEqual(by_name["komari"]["container_state"],
                         "未检查（无 Docker 权限）")
        self.assertEqual(by_name["gateway"]["container_state"],
                         "未检查（无 Docker 权限）")
        drift = snapshot["drift"]
        # docker-proxy 的监听端口无法确认归属：报 unattributed_listener，
        # 不叫 unknown_listener，也不报 warn。
        unattributed = [item for item in drift
                        if item["kind"] == "unattributed_listener"]
        self.assertEqual(sorted({int(re.search(r"端口 (\d+)", item["detail"]).group(1))
                                 for item in unattributed}),
                         [3000, 9091])
        self.assertTrue(all(item["severity"] == "info" for item in unattributed))
        self.assertTrue(all("无 Docker 访问权限" in item["detail"]
                            for item in unattributed))
        self.assertFalse(any(item["kind"] == "unknown_listener"
                             and ("3000" in item["detail"] or "9091" in item["detail"])
                             for item in drift))
        # Caddy 的 admin 口 2019 与 :320 同进程，靠同一进程归属到 gateway。
        undeclared = [item for item in drift if item["kind"] == "undeclared_port"]
        self.assertEqual(len(undeclared), 1)
        self.assertEqual(undeclared[0]["service"], "gateway")
        self.assertIn("2019", undeclared[0]["detail"])
        # 真正没人认领的监听还是 unknown_listener；系统服务不再是。
        unknown = [item for item in drift if item["kind"] == "unknown_listener"]
        self.assertEqual(unknown, [])

    def test_write_snapshot_roundtrip(self):
        ctx, snapshot = self._collect()
        path = observer.write_snapshot(ctx, snapshot)
        self.assertTrue(path.exists())
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        self.assertEqual(len(data["services"]), 5)
        observer.write_snapshot(ctx, snapshot)  # 覆盖写不报错
        self.assertTrue(path.exists())


class TestCmdStatus(unittest.TestCase):
    def test_status_prints_services_and_drift(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        net_scan = net_probe.NetScan(listeners=listeners, complete=True,
                                     via_privileged=True)
        unit_states = fixture_unit_states()
        with mock.patch.object(net_probe, "collect", return_value=net_scan), \
             mock.patch.object(docker_probe, "collect", return_value=docker_probe.DockerScan(
                 available=True, containers=fixture_containers())), \
             mock.patch.object(systemd_probe, "unit_state",
                               side_effect=lambda unit: unit_states[unit]), \
             mock.patch.object(ssh_discovery, "discover", return_value=(
                 {"users": [], "sshd": None, "complete": False, "drift": []},
                 [], [])), \
             mock.patch.object(systemd_discovery, "discover", return_value=(
                 [], [], [])):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli.cmd_status(ctx)
        output = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("komari", output)
        self.assertIn("25774", output)
        self.assertIn("18261", output)
        self.assertIn("差异", output)
        self.assertIn("系统服务", output)
        self.assertIn("系统 SSH 服务", output)
        self.assertIn("系统 DNS 解析", output)
        self.assertIn("快照已写入", output)
        self.assertTrue((ctx.inventory / "observed.json").exists())

    def test_status_parser(self):
        ctx = make_ctx()
        parser = cli._build_parser(ctx)
        args = parser.parse_args(["status"])
        self.assertEqual(args.cmd, "status")
        self.assertTrue(callable(args.fn))


class TestContainerAttribution(unittest.TestCase):
    def test_explicit_containers_only(self):
        records = fixture_records()
        self.assertEqual(observed.container_record("gateway-caddy", records).name,
                         "gateway")
        self.assertEqual(observed.container_record("gateway-authelia", records).name,
                         "gateway")
        self.assertEqual(observed.container_record("komari", records).name, "komari")
        # 旧的按项目名前缀推断已删：gateway-foo 不归属任何记录。
        self.assertIsNone(observed.container_record("gateway-foo", records))
        # 容器名恰好等于记录名、但不在 containers 里时也不归属。
        self.assertIsNone(observed.container_record("1panel", records))

    def test_studio_containers(self):
        records = fixture_records() + [manifest.InstallRecord(
            name="muse-character-studio", kind="container", type="compose-manual",
            spec={"target": "/aircreach/container/muse-character-studio",
                  "ports": ["8788"],
                  "containers": ["mcs-frontend", "mcs-backend"]})]
        self.assertEqual(
            observed.container_record("mcs-frontend", records).name,
            "muse-character-studio")
        self.assertEqual(
            observed.container_record("mcs-backend", records).name,
            "muse-character-studio")
        containers = fixture_containers() + [
            docker_probe.ContainerState(
                name="mcs-frontend", image="mcs-frontend:local",
                status="Up 1 minute", running=True, published_ports=(8788,),
                pid=40001),
            docker_probe.ContainerState(
                name="mcs-backend", image="mcs-backend:local",
                status="Up 1 minute", running=True),
        ]
        self.assertEqual(observed.diff_containers(records, containers), [])

    def test_studio_containers_unregistered_without_record(self):
        containers = fixture_containers() + [
            docker_probe.ContainerState(
                name="mcs-frontend", image="mcs-frontend:local",
                status="Up 1 minute", running=True, published_ports=(8788,)),
        ]
        drift = observed.diff_containers(fixture_records(), containers)
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].kind, "unregistered_container")
        self.assertIn("mcs-frontend", drift[0].detail)


class TestSameProcessAttribution(unittest.TestCase):
    def test_same_process_inherits_service_without_docker(self):
        # ops 视角：没有容器数据，:2019 靠与 :320 同进程（caddy, 34756）
        # 归属到 gateway；3000/9091 的 docker-proxy 进程归属不上。
        records = fixture_records()
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        attributed = observed.attribute_listeners(listeners, records, [],
                                                  fixture_unit_pids())
        by_port = {}
        for listener, service, via in attributed:
            by_port.setdefault(listener.port, (service, via))
        self.assertEqual(by_port[320], ("gateway", "declared_port"))
        self.assertEqual(by_port[2019], ("gateway", "same_process"))
        self.assertEqual(by_port[3000], (None, None))
        self.assertEqual(by_port[9091], (None, None))

    def test_no_pid_means_no_inheritance(self):
        listeners = net_probe.parse_ss_listening(fixture("ss_user.txt"))
        attributed = observed.attribute_listeners(
            listeners, fixture_records(), [], fixture_unit_pids())
        by_port = {}
        for listener, service, via in attributed:
            by_port.setdefault(listener.port, (service, via))
        # 非 root 的 ss 没有 PID，同一进程推断做不了；:2019 归属不上。
        self.assertEqual(by_port[2019], (None, None))

    def test_first_pass_result_is_not_overridden(self):
        records = fixture_records()
        listeners = net_probe.parse_ss_listening(fixture("ss_root.txt"))
        attributed = observed.attribute_listeners(
            listeners, records, fixture_containers(), fixture_unit_pids())
        by_port = {}
        for listener, service, via in attributed:
            by_port.setdefault(listener.port, (service, via))
        # 有容器数据时 :2019 靠容器 PID 归属，不走 same_process。
        self.assertEqual(by_port[2019], ("gateway", "container_pid"))


class TestServiceStateWording(unittest.TestCase):
    def test_dirs_deduped_preserving_order(self):
        # 1panel 的 target 同时在 paths 里：合并后只出现一次，且排第一。
        records = fixture_records()
        panel = [r for r in records if r.name == "1panel"][0]
        states = observed.build_service_states([panel], [], [], {})
        self.assertEqual(states[0].dirs.count("/aircreach/.system/1panel"), 1)
        self.assertEqual(states[0].dirs[0], "/aircreach/.system/1panel")

    def test_container_state_wording(self):
        records = fixture_records()
        states = observed.build_service_states(
            records, [], [], {}, docker_status="permission")
        by_name = {s.name: s for s in states}
        self.assertEqual(by_name["komari"].container_state,
                         "未检查（无 Docker 权限）")
        states = observed.build_service_states(
            records, [], [], {}, docker_status="missing")
        by_name = {s.name: s for s in states}
        self.assertEqual(by_name["komari"].container_state,
                         "未检查（docker 不可用）")
        states = observed.build_service_states(
            records, [], [], {}, docker_status="available")
        by_name = {s.name: s for s in states}
        self.assertEqual(by_name["komari"].container_state, "未确定")


def fixture_units_scan(overrides=None):
    """与 fixture 清单一致的“假 live”unit 观测。

    fixture installs.json 里登记了 service_unit 的只有两条记录
    （komari-agent.service、1panel-core.service），都是外部 unit。
    overrides：{unit 名: {字段: 值}}，供隔离测试注入不同的假 live。
    """
    from airctl_pkg.domain import systemd_units as units_domain
    overrides = overrides or {}
    observations = []
    for unit in ("komari-agent.service", "1panel-core.service"):
        fields = {"unit": unit, "origin": "external",
                  "load_state": "loaded", "active_state": "active",
                  "sub_state": "running", "in_manifest": True,
                  "probed": True}
        fields.update(overrides.get(unit, {}))
        observations.append(units_domain.UnitObservation(**fields))
    return systemd_units_probe.UnitsScan(observations=observations)


class TestAuditUnifiedAttribution(unittest.TestCase):
    def _run_scan_strays(self, ctx, docker_lines, units_scan=None):
        # R-01：scan_strays 内部调 systemd_units_probe.collect()，它会读
        # live 的 systemctl 与 /etc/systemd/system——live 一变（例如
        # komari-agent 被收编为 airctl-komari-agent.service）测试就红。
        # 测试只用 fixture 清单，所以 live unit 采集必须 mock 掉；缺省
        # 用与 fixture 清单一致的“假 live”：fixture 里登记了 unit 的
        # 两条记录（komari-agent.service、1panel-core.service）都在，
        # 外部 origin、已加载、active。注意不能用空扫描——diff_units
        # 会把“清单登记了、观测里没有”的 unit 报成 missing_unit。
        # Phase 14：scan_strays 的容器检查走 docker_probe.collect
        #（特权通道优先），所以这里 mock collect 而不是 shell.run；
        # docker_lines 仍是 "名 镜像" 两列，拼成 ContainerState。
        from airctl_pkg.platform.probes import docker_probe as _docker_probe
        containers = []
        for line in docker_lines:
            parts = line.split(maxsplit=1)
            if parts:
                containers.append(_docker_probe.ContainerState(
                    name=parts[0], image=parts[1] if len(parts) > 1 else "",
                    status="Up", running=True))
        docker_scan = _docker_probe.DockerScan(
            available=True, containers=containers)
        if units_scan is None:
            units_scan = fixture_units_scan()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(_docker_probe, "collect",
                                   return_value=docker_scan), \
                 mock.patch.object(audit_service.systemd_plugin, "list_managed_unit_files",
                                   return_value=[]), \
                 mock.patch.object(audit_service.audit_domain, "scan_outside_dir",
                                   return_value=[]), \
                 mock.patch.object(audit_service.audit_domain, "check_outside_path",
                                   return_value=None), \
                 mock.patch.object(systemd_units_probe, "collect",
                                   return_value=units_scan), \
                 mock.patch.object(audit_service.settings, "SYMLINK_DIR", Path(tmp)):
                return audit_service.scan_strays(ctx)

    def test_scan_strays_uses_containers_field(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        problems = self._run_scan_strays(ctx, [
            "komari img:1", "gateway-caddy img:1",
            "mcs-frontend img:1", "stray-app img:1"])
        joined = "\n".join(problems)
        # 已登记的容器不报（komari 靠 containers 字段，gateway-caddy 同理）。
        self.assertNotIn("komari", joined)
        self.assertNotIn("gateway-caddy", joined)
        # 没登记的报：mcs-frontend（fixture 清单里没有 studio 记录）、stray-app。
        self.assertIn("mcs-frontend", joined)
        self.assertIn("stray-app", joined)

    def test_scan_strays_accepts_studio_containers(self):
        ctx = make_ctx()
        make_fixture_root(ctx)
        records = remapped_records(ctx) + [manifest.InstallRecord(
            name="muse-character-studio", kind="container", type="compose-manual",
            spec={"target": str(ctx.root / "container" / "muse-character-studio"),
                  "ports": ["8788"],
                  "containers": ["mcs-frontend", "mcs-backend"]})]
        manifest_store.save_manifest(ctx, records)
        problems = self._run_scan_strays(ctx, [
            "komari img:1", "mcs-frontend img:1", "mcs-backend img:1"])
        self.assertEqual(problems, [])


class TestLiveStateIsolation(unittest.TestCase):
    """R-01 守卫：测试不得读 live 清单 / live systemd 状态。

    两层守卫：(1) 静态——tests/ 源码里不出现 live 清单路径字面量；
    (2) 行为——同一组 fixture，注入两段不同的“假 live”unit 观测，
    scan_strays 的结果相同，证明结果与真实 live 无关。
    """

    def test_no_live_state_literals_in_tests(self):
        tests_dir = Path(__file__).resolve().parent
        # 字面量用拼接构造：本测试自身源码里不能出现这些字面量，
        # 否则静态检查会把自己当成违规者。
        forbidden = ("/aircreach/inventory/" + "installs.json",
                     "/aircreach/inventory/" + "observed.json")
        offenders = []
        for path in sorted(tests_dir.glob("test_*.py")):
            for lineno, line in enumerate(
                    path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                if any(token in line for token in forbidden):
                    offenders.append(f"{path.name}:{lineno}: {stripped}")
        self.assertEqual(offenders, [])
        # live systemd 采集的 mock 必须留在 _run_scan_strays 里：
        # 哪天有人删掉这一行 mock，测试又会开始读 live systemctl。
        import inspect
        source = inspect.getsource(
            TestAuditUnifiedAttribution._run_scan_strays)
        self.assertIn("systemd_units_probe", source)
        self.assertIn("collect", source)

    def test_scan_strays_result_independent_of_live_units(self):
        from airctl_pkg.domain import systemd_units as units_domain
        ctx = make_ctx()
        make_fixture_root(ctx)
        docker_lines = ["komari img:1", "gateway-caddy img:1",
                        "mcs-frontend img:1", "stray-app img:1"]
        # _run_scan_strays 属于 TestAuditUnifiedAttribution，这里复用它。
        helper = TestAuditUnifiedAttribution("_run_scan_strays")
        # 假 live A：与 fixture 一致的观测。
        scan_a = fixture_units_scan()
        result_a = helper._run_scan_strays(ctx, docker_lines,
                                           units_scan=scan_a)
        # 假 live B：同样的两条记录，但重启次数不同（1 次，未达阈值），
        # 再加一个未逐个查的系统 unit（probed=False，不下结论）。
        # 两段不同的“live”必须给出相同的结果——结果只取决于注入的
        # 观测是否与 fixture 一致，与真实 live 无关。
        scan_b = fixture_units_scan(
            overrides={"komari-agent.service": {"n_restarts": 1}})
        scan_b.observations.append(units_domain.UnitObservation(
            unit="ssh.service", origin="system", load_state="unknown",
            active_state="unknown", probed=False))
        result_b = helper._run_scan_strays(ctx, docker_lines,
                                           units_scan=scan_b)
        self.assertEqual(result_a, result_b)
        joined = "\n".join(result_b)
        self.assertIn("mcs-frontend", joined)
        self.assertIn("stray-app", joined)


if __name__ == "__main__":
    unittest.main()
