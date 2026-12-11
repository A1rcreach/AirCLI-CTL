"""broker 集成测试（本机非 root 可跑的部分，全部是真实系统调用）：

- 真实 unix socket + serve_connection：SO_PEERCRED 身份、线协议、
  审计链落盘与校验、篡改检测；
- 客户端对服务端的校验（对端路径、对端 uid）；
- fd 3 交接：子进程（subprocess pass_fds）收养父进程的已认证连接，
  broker 看到的 pid 是父进程的——身份在 connect 那一刻就定了；
  伪造的 fd（socketpair、管道）被拒绝；
- privdrop：真实 fork，降到自己；子进程拿不到父进程的其他 fd；
- accounts：/etc/shadow 解析（替代 Python 3.13 已删除的 spwd）；
- deploy：sudoers / socket / service unit 渲染。

需要 root 的部分（真实 sudo -C、其他 uid、fchown 给 root、封死的控制面）
在 tests/integration/root_namespace.py 里，用 `sudo unshare -m` 在私有
挂载命名空间里跑（不改宿主的 /etc）。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import brokerkit  # noqa: E402
from airctl_pkg.broker import accounts  # noqa: E402
from airctl_pkg.broker import audit  # noqa: E402
from airctl_pkg.broker import client as broker_client  # noqa: E402
from airctl_pkg.broker import deploy  # noqa: E402
from airctl_pkg.broker import privdrop  # noqa: E402
from airctl_pkg.broker.server import Broker, serve_connection  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError, ValidationError,
)

REPO = Path(__file__).resolve().parent.parent
ME = os.geteuid()


class LiveBroker:
    """在临时路径上监听；每个连接一个线程跑真实的 serve_connection。"""

    def __init__(self):
        base = Path(tempfile.mkdtemp(prefix="airctl-it-")).absolute()
        root = base / "aircreach"
        (root / "inventory").mkdir(parents=True)
        self.ctx = Context(root=root, user="ops", group="ops",
                           command_name="airctl", pkg_dir=base)
        self.state = brokerkit.make_state(base)
        self.path = str(base / "broker.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.broker = Broker(self.ctx, self.state)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            serve_connection(self.broker, conn)
        except Exception:  # noqa: BLE001
            pass
        finally:
            conn.close()

    def connect(self):
        return broker_client.connect(self.path, server_uid=ME)

    def audit_lines(self):
        with self.state.open() as directory:
            data = directory.read_bytes(audit.AUDIT_NAME, missing_ok=True) or b""
        return data.decode("utf-8").splitlines()

    def close(self):
        self.listener.close()


class TestRealSocket(unittest.TestCase):
    def setUp(self):
        self.live = LiveBroker()
        self.addCleanup(self.live.close)

    def test_identity_comes_from_so_peercred(self):
        conn = self.live.connect()
        try:
            who = conn.call("broker.whoami", {})
        finally:
            conn.close()
        self.assertEqual(who["caller"]["uid"], ME)
        self.assertEqual(who["caller"]["pid"], os.getpid())
        self.assertNotIn("admin", who["roles"])  # 测试账户不在 sudo 组

    def test_admin_action_refused_over_the_wire(self):
        conn = self.live.connect()
        try:
            with self.assertRaises(PermissionBoundaryError):
                conn.call("broker.audit_verify", {})
            with self.assertRaises(ValidationError):
                conn.call("broker.whoami", {"confirm_root": True})
            # 同一连接继续可用（错误不毒化连接）
            self.assertEqual(conn.call("broker.whoami", {})["caller"]["uid"], ME)
        finally:
            conn.close()

    def test_malformed_frames_get_error_frames(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(self.live.path)
        try:
            sock.sendall(b"not json\n")
            reply = json.loads(sock.makefile("rb").readline())
            self.assertFalse(reply["ok"])
            sock.sendall(json.dumps({"v": 1, "id": 1, "action": "broker.whoami",
                                     "payload": {}, "extra": 1}).encode() + b"\n")
        finally:
            sock.close()

    def test_every_request_is_audited_in_a_hash_chain(self):
        conn = self.live.connect()
        try:
            conn.call("broker.whoami", {})
            with self.assertRaises(PermissionBoundaryError):
                conn.call("sshd.reload", {})
        finally:
            conn.close()
        lines = self.live.audit_lines()
        self.assertEqual(audit.verify(lines), 2)
        records = [json.loads(line) for line in lines]
        self.assertEqual([r["action"] for r in records],
                         ["broker.whoami", "sshd.reload"])
        self.assertEqual(records[1]["decision"]["allowed"], False)
        self.assertEqual(records[0]["caller"]["uid"], ME)

    def test_audit_tampering_detected(self):
        conn = self.live.connect()
        try:
            for _ in range(3):
                conn.call("broker.whoami", {})
        finally:
            conn.close()
        lines = self.live.audit_lines()
        edited = json.loads(lines[1])
        edited["caller"]["uid"] = 0
        forged = [lines[0], json.dumps(edited), lines[2]]
        with self.assertRaises(ValidationError):
            audit.verify(forged)
        with self.assertRaises(ValidationError):
            audit.verify([lines[0], lines[2]])  # 删掉中间一条


class TestClientVerifiesServer(unittest.TestCase):
    def setUp(self):
        self.live = LiveBroker()
        self.addCleanup(self.live.close)

    def test_server_must_be_root(self):
        with self.assertRaises(PermissionBoundaryError):
            broker_client.connect(self.live.path)  # 默认要求对端 uid 0

    def test_server_path_must_match(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(self.live.path)
        try:
            with self.assertRaises(PermissionBoundaryError):
                broker_client.verify_server(sock, "/run/airctl/broker.sock",
                                            server_uid=ME)
        finally:
            sock.close()


_CHILD = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from airctl_pkg.broker import client
path, uid, given = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
os.dup2(given, 3)  # 模拟 sudo -C 4 交给子进程的 fd 3
os.close(given)
try:
    conn = client.adopt_inherited(path=path, server_uid=uid)
except Exception as exc:
    print(json.dumps({"refused": type(exc).__name__}))
    sys.exit(0)
if conn is None:
    print(json.dumps({"none": True}))
    sys.exit(0)
who = conn.call("broker.whoami", {})
print(json.dumps({"who": who, "child_pid": os.getpid(),
                  "inheritable": os.get_inheritable(conn.fileno())}))
"""


class TestFdHandoff(unittest.TestCase):
    def setUp(self):
        self.live = LiveBroker()
        self.addCleanup(self.live.close)

    def _child(self, fd3):
        out = subprocess.run(
            [sys.executable, "-I", "-c", _CHILD, str(REPO),
             self.live.path, str(ME), str(fd3)],
            pass_fds=(fd3,), capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_child_inherits_parents_identity(self):
        conn = self.live.connect()
        try:
            result = self._child(conn.fileno())
        finally:
            conn.close()
        # broker 记录的是 connect 的那个进程（父进程），不是使用连接的子进程。
        self.assertEqual(result["who"]["caller"]["pid"], os.getpid())
        self.assertNotEqual(result["who"]["caller"]["pid"], result["child_pid"])
        self.assertFalse(result["inheritable"])

    def test_forged_socketpair_refused(self):
        a, b = socket.socketpair()
        try:
            self.assertEqual(self._child(a.fileno()),
                             {"refused": "PermissionBoundaryError"})
        finally:
            a.close()
            b.close()

    def test_fake_broker_on_other_path_refused(self):
        fake_path = str(Path(tempfile.mkdtemp()) / "fake.sock")
        fake = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        fake.bind(fake_path)
        fake.listen(1)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(fake_path)
        try:
            self.assertEqual(self._child(sock.fileno()),
                             {"refused": "PermissionBoundaryError"})
        finally:
            sock.close()
            fake.close()

    def test_non_socket_fd_ignored(self):
        r, w = os.pipe()
        try:
            self.assertEqual(self._child(r), {"none": True})
        finally:
            os.close(r)
            os.close(w)


def _open_files():
    found = []
    for name in os.listdir("/proc/self/fd"):
        try:
            info = os.fstat(int(name))
        except OSError:
            continue
        found.append([info.st_dev, info.st_ino])
    return found


def _boom():
    raise PermissionBoundaryError("from child")


class TestPrivdrop(unittest.TestCase):
    def test_runs_in_child_as_target(self):
        me = __import__("pwd").getpwuid(ME).pw_name
        pid = privdrop.run_as_user(me, os.getpid)
        self.assertNotEqual(pid, os.getpid())

    def test_errors_keep_their_type(self):
        me = __import__("pwd").getpwuid(ME).pw_name
        with self.assertRaises(PermissionBoundaryError):
            privdrop.run_as_user(me, _boom)

    def test_cannot_switch_to_other_user_without_root(self):
        if ME == 0:
            self.skipTest("以 root 运行")
        with self.assertRaises(PermissionBoundaryError):
            privdrop.run_as_user("root", os.getpid)

    def test_child_does_not_inherit_parent_fds(self):
        me = __import__("pwd").getpwuid(ME).pw_name
        secret = tempfile.NamedTemporaryFile()
        os.set_inheritable(secret.fileno(), True)
        info = os.fstat(secret.fileno())
        try:
            files = privdrop.run_as_user(me, _open_files)
        finally:
            secret.close()
        self.assertNotIn([info.st_dev, info.st_ino], files)
        # 0/1/2 + 结果管道 + listdir 自己的目录 fd
        self.assertLessEqual(len(files), 5, files)


class TestShadowWithoutSpwd(unittest.TestCase):
    TEXT = ("root:*:19000:0:99999:7:::\n"
            "alice:$6$salt$hash:19000:0:99999:7:::\n"
            "bob:!:19000:0:99999:7:::\n"
            "carol:!$6$x$y:19000::::::\n")

    def test_spwd_is_not_used(self):
        import importlib.util
        self.assertIsNone(importlib.util.find_spec("spwd")
                          if sys.version_info >= (3, 13) else None)
        text = (REPO / "airctl_pkg" / "broker" / "accounts.py").read_text()
        self.assertNotIn("import spwd", text)

    def test_parse_and_lock_state(self):
        path = Path(tempfile.mkdtemp()) / "shadow"
        path.write_text(self.TEXT)
        os.chmod(path, 0o600)
        self.assertTrue(accounts.password_locked("root", str(path)))
        self.assertFalse(accounts.password_locked("alice", str(path)))
        self.assertTrue(accounts.password_locked("bob", str(path)))
        self.assertTrue(accounts.password_locked("carol", str(path)))
        with self.assertRaises(ValidationError):
            accounts.password_locked("ghost", str(path))

    def test_symlinked_shadow_refused(self):
        base = Path(tempfile.mkdtemp())
        (base / "real").write_text(self.TEXT)
        (base / "shadow").symlink_to(base / "real")
        with self.assertRaises(Exception):
            accounts.password_locked("alice", str(base / "shadow"))


class TestDeployArtifacts(unittest.TestCase):
    ENTRY = "/aircreach/.system/airctl/airctl"

    def test_sudoers_has_no_root_rule(self):
        text = deploy.render_sudoers("ops", self.ENTRY)
        rules = [l for l in text.splitlines() if l and not l.startswith("#")]
        self.assertEqual(rules, [f"Defaults!{self.ENTRY} closefrom_override",
                                 f"ALL ALL=(ops) NOPASSWD: {self.ENTRY}"])
        for bad in ("root", "ops ALL=(ALL)"):
            self.assertNotIn(f"({bad})" if bad == "root" else bad, text)

    def test_sudoers_rejects_unsafe_input(self):
        with self.assertRaises(ValidationError):
            deploy.render_sudoers("ops ALL", self.ENTRY)
        for entry in ("relative", "/a b", "/a,b", "/a:b", "/a=b"):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                deploy.render_sudoers("ops", entry)

    @unittest.skipUnless(subprocess.run(["which", "visudo"], capture_output=True)
                         .returncode == 0, "需要 visudo")
    def test_sudoers_passes_visudo(self):
        path = Path(tempfile.mkdtemp()) / "airctl"
        path.write_text(deploy.render_sudoers("ops", self.ENTRY))
        out = subprocess.run(["visudo", "-cf", str(path)], capture_output=True,
                             text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_socket_unit(self):
        text = deploy.render_socket_unit()
        for line in ("ListenStream=/run/airctl/broker.sock", "Accept=yes",
                     "SocketUser=root", "SocketMode=0666", "DirectoryMode=0755"):
            self.assertIn(line + "\n", text)

    def test_service_unit(self):
        text = deploy.render_service_unit(self.ENTRY)
        for line in (f"ExecStart=/usr/bin/python3 -I -B {self.ENTRY} _broker",
                     "StandardInput=socket", "User=root", "UMask=0077",
                     "LimitCORE=0"):
            self.assertIn(line + "\n", text)


if __name__ == "__main__":
    unittest.main()
