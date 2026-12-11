"""滥用用例：服务器评审的每条发现（C1–C4、H1–H3、M1–M3、L1）以及
实现过程中新发现的 C5、C6，各自至少一条“攻击者照着做会失败”的测试。

攻击者模型：机器上任意本地账户（含 www-data/nobody）都能
`sudo -u ops airctl …`，因此 ops 等同 anyone；ops 能改清单
（inventory/installs.json）、能在 /aircreach 的 ops 可写目录里放任何
东西、能在自己家里放符号链接。

所有请求都走真实的 Broker.handle（schema → 授权 → handler → 审计，
结果/错误经线协议编解码）。家目录读写走真实的 privdrop（fork 后降到
测试进程自己）。系统命令（systemctl、usermod…）与 root 属主用替身。

跨文件的相关测试：
- C6 封死控制面 → test_phase8_privileged_root.TestSealedControlPlane
- 真实 socket / SO_PEERCRED / fd 传递 → test_broker_integration
"""
import grp
import os
import pwd
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import brokerkit  # noqa: E402
from airctl_pkg import settings  # noqa: E402
from airctl_pkg.broker import policy as broker_policy  # noqa: E402
from airctl_pkg.broker import safefs  # noqa: E402
from airctl_pkg.broker.actions import ssh_actions  # noqa: E402
from airctl_pkg.broker.actions import systemd_actions  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError, UnsafePathError, ValidationError,
)
from airctl_pkg.platform import shell as shell_mod  # noqa: E402

KEY1 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIJsyUu5Olo3KGF95mqVM4l+dKl"
        "BAqlVw3SS8nTGdKL abuse-k1")
FP1 = "SHA256:2/w/QUPkW6dh4qT9FWUv2Ld3iKh6kRaRRAWiWqI5O0k"
KEY2 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJRl1pd9K5OCPVVfwQ/c0AVhXaly"
        "SvonrL7zgxq1soPR abuse-k2")
FP2 = "SHA256:W24JoLpU818WYA27M3KGc/XD9jE77O7ukKLbhqlaidw"
BACKUP = "2026-12-11-000000-ssh-keys-abuse"
ADOPT_BACKUP = "2026-12-11-000000-systemd-adopt-evil"
HAVE_SSH_KEYGEN = subprocess.run(["which", "ssh-keygen"],
                                 capture_output=True).returncode == 0


def make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def broker(caller, ctx=None, state=None):
    return brokerkit.InProcessBroker(ctx or make_ctx(), caller=caller,
                                     state=state)


# -- 假账户库：ops=测试进程；komari 普通；ubuntu 在 sudo 组 -------------------

class FakeAccounts:
    def __init__(self):
        me = os.geteuid()
        self.users = {
            "ops": (me, os.getegid(), "/home/ops"),
            "komari": (2001, 2001, "/home/komari"),
            "ubuntu": (1001, 1001, "/home/ubuntu"),
            "root": (0, 0, "/root"),
        }
        self.groups = {
            "ops": (os.getegid(), []), "komari": (2001, []),
            "ubuntu": (1001, []), "sudo": (27, ["ubuntu"]),
            "root": (0, []), "disk": (6, []), "lxd": (110, []),
            "shadow": (42, []), "airbots": (3001, []),
        }

    def getpwnam(self, name):
        if name not in self.users:
            raise KeyError(name)
        uid, gid, home = self.users[name]
        return pwd.struct_passwd((name, "x", uid, gid, "", home, "/bin/bash"))

    def getgrnam(self, name):
        if name not in self.groups:
            raise KeyError(name)
        gid, members = self.groups[name]
        return grp.struct_group((name, "x", gid, list(members)))

    def getgrgid(self, gid):
        for name, (g, members) in self.groups.items():
            if g == gid:
                return grp.struct_group((name, "x", g, list(members)))
        raise KeyError(gid)

    def getgrall(self):
        return [self.getgrnam(n) for n in self.groups]

    def patches(self):
        return [
            mock.patch.object(pwd, "getpwnam", side_effect=self.getpwnam),
            mock.patch.object(grp, "getgrnam", side_effect=self.getgrnam),
            mock.patch.object(grp, "getgrgid", side_effect=self.getgrgid),
            mock.patch.object(grp, "getgrall", side_effect=self.getgrall),
            mock.patch.object(os, "getgrouplist",
                              side_effect=lambda n, g: [g]),
        ]


class FakeSystemctl:
    def __init__(self):
        self.calls = []

    def run(self, argv, **kwargs):
        self.calls.append(list(argv))
        out = ""
        if argv[:2] == ["systemctl", "show"]:
            out = "ActiveState=active\nSubState=running\nLoadState=not-found\n"
        return subprocess.CompletedProcess(argv, 0, out, "")


class SystemdSandbox(unittest.TestCase):
    """unit 目录在临时目录；systemctl 用替身；账户库用 FakeAccounts。"""

    def setUp(self):
        self.ctx = make_ctx()
        self.unit_dir = Path(tempfile.mkdtemp()).absolute()
        self.systemctl = FakeSystemctl()
        self.accounts = FakeAccounts()
        stack = ExitStack()
        for p in [*self.accounts.patches(),
                  mock.patch.object(settings, "SYSTEMD_UNIT_DIR", self.unit_dir),
                  mock.patch.object(shell_mod, "run", side_effect=self.systemctl.run),
                  mock.patch.object(systemd_actions, "verify_unit_text"),
                  brokerkit.trust_my_files(), brokerkit.recorded_chown()]:
            stack.enter_context(p)
        self.addCleanup(stack.close)
        self.state = brokerkit.make_state()
        (self.ctx.root / "server" / "demo" / "app").mkdir(parents=True)

    def spec(self, **over):
        data = {"name": "demo", "target": str(self.ctx.root / "server" / "demo"),
                "user": "ops", "group": "ops",
                "exec_start": [str(self.ctx.root / "server/demo/app/run")]}
        data.update(over)
        return data

    def handle(self, caller, action, payload):
        return broker(caller, self.ctx, self.state).handle(action, payload)


# ===========================================================================
# C1：调用方不鉴权；“确认”是 payload 布尔值
# ===========================================================================

class TestC1CallerIdentityAndNoAssertions(unittest.TestCase):
    ADMIN_ONLY = {
        "user.grant_sudo": {"name": "cue"},
        "user.create": {"name": "cue", "shell": "/bin/bash"},
        "user.delete": {"name": "cue"},
        "sshd.config": {"settings": {"PasswordAuthentication": "no"},
                        "backup_name": BACKUP},
        "sshd.reload": {},
        "group.add_member": {"group": "airbots", "user": "cue"},
        "apt.install": {"package": "curl"},
        "systemd.restore_external": {"unit": "evil.service",
                                     "backup_name": ADOPT_BACKUP, "start": True},
        "systemd.read_unit": {"unit": "airctl-demo.service"},
        "policy.approve_sandbox": {"service": "demo", "reason": "需要 sudo 调试"},
        "broker.audit_verify": {},
    }

    def test_ops_and_ordinary_users_are_refused_every_admin_action(self):
        for who in (brokerkit.OPS, brokerkit.ALICE,
                    brokerkit.caller("www-data", 33, ("www-data",))):
            for action, payload in self.ADMIN_ONLY.items():
                with self.subTest(caller=who.user, action=action):
                    with self.assertRaises(PermissionBoundaryError):
                        broker(who).handle(action, payload)

    def test_root_key_write_needs_admin_not_a_flag(self):
        payload = {"user": "root", "keys": [KEY1], "add": [FP1], "remove": [],
                   "backup_name": BACKUP}
        with self.assertRaises(PermissionBoundaryError):
            broker(brokerkit.OPS).handle("ssh.authorized_keys", payload)
        for flag in ("confirm_root", "confirm_sudo", "yes", "approved"):
            with self.subTest(flag=flag), self.assertRaises(ValidationError):
                broker(brokerkit.OPS).handle("ssh.authorized_keys",
                                             {**payload, flag: True})

    def test_role_comes_only_from_kernel_identity(self):
        config = broker_policy.PolicyConfig()
        self.assertNotIn(broker_policy.ADMIN,
                         broker_policy.roles_for(brokerkit.OPS, config))
        self.assertIn(broker_policy.ADMIN,
                      broker_policy.roles_for(brokerkit.ADMIN, config))
        # SUDO_USER/SUDO_UID 之类环境变量不参与：Caller 里根本没有它们。
        with mock.patch.dict(os.environ, {"SUDO_USER": "root", "SUDO_UID": "0"}):
            self.assertNotIn(broker_policy.ADMIN,
                             broker_policy.roles_for(brokerkit.OPS, config))

    def test_cli_has_no_confirm_flags(self):
        from contextlib import redirect_stderr
        import io
        from airctl_pkg.interfaces import cli as cli_mod
        parser = cli_mod._build_parser(make_ctx())
        for argv in (["user", "grant-sudo", "cue", "--confirm-sudo"],
                     ["ssh", "add", "--user", "root", "--key", KEY1,
                      "--confirm-root"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                parser.parse_args(argv)

    def test_unknown_action_denied_by_default(self):
        with self.assertRaises((ValidationError, PermissionBoundaryError)):
            broker(brokerkit.ROOT).handle("shell.exec", {"argv": ["id"]})


# ===========================================================================
# C2：restore_external 把 ops 可写文件装成 root unit
# ===========================================================================

class TestC2RestoreOnlyFromRecordedBackups(SystemdSandbox):
    def test_planted_file_in_ops_backups_is_never_used(self):
        planted = self.ctx.root / "backups" / ADOPT_BACKUP
        planted.mkdir(parents=True)
        (planted / "evil.service.orig").write_text("[Service]\nExecStart=/bin/sh\n")
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.ROOT, "systemd.restore_external",
                        {"unit": "evil.service", "backup_name": ADOPT_BACKUP,
                         "start": True})
        self.assertFalse((self.unit_dir / "evil.service").exists())

    def test_tampered_backup_refused(self):
        original = b"[Service]\nExecStart=/usr/bin/true\n"
        import hashlib
        with self.state.backup_dir(ADOPT_BACKUP) as backup:
            backup.create_file("legit.service.orig", original, 0o600)
        self.state.record_unit_backup(ADOPT_BACKUP, "legit.service",
                                      hashlib.sha256(original).hexdigest(),
                                      brokerkit.ROOT)
        with self.state.open_existing("backups", ADOPT_BACKUP) as backup:
            backup.write_atomic("legit.service.orig",
                                b"[Service]\nExecStart=/bin/sh -c id\n", 0o600)
        with self.assertRaises(UnsafePathError):
            self.handle(brokerkit.ROOT, "systemd.restore_external",
                        {"unit": "legit.service", "backup_name": ADOPT_BACKUP,
                         "start": False})
        self.assertFalse((self.unit_dir / "legit.service").exists())

    def test_recorded_backup_restores_byte_identical(self):
        original = b"[Service]\nExecStart=/usr/bin/true\n"
        import hashlib
        with self.state.backup_dir(ADOPT_BACKUP) as backup:
            backup.create_file("legit.service.orig", original, 0o600)
        self.state.record_unit_backup(ADOPT_BACKUP, "legit.service",
                                      hashlib.sha256(original).hexdigest(),
                                      brokerkit.ROOT, mode=0o644)
        self.handle(brokerkit.ROOT, "systemd.restore_external",
                    {"unit": "legit.service", "backup_name": ADOPT_BACKUP,
                     "start": False})
        self.assertEqual((self.unit_dir / "legit.service").read_bytes(), original)

    def test_managed_unit_names_cannot_be_restored(self):
        with self.assertRaises(ValidationError):
            self.handle(brokerkit.ROOT, "systemd.restore_external",
                        {"unit": "airctl-demo.service",
                         "backup_name": ADOPT_BACKUP, "start": False})


# ===========================================================================
# C3：root 对 ops 可控路径 chown（备份目录符号链接）
# ===========================================================================

class TestC3BackupsAreRootOnly(unittest.TestCase):
    def test_backups_live_in_root_only_state_not_in_ops_tree(self):
        state = brokerkit.make_state()
        with state.backup_dir(BACKUP) as backup:
            backup.create_file("x", b"data", 0o600)
        info = os.stat(Path(state.path) / "backups" / BACKUP)
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(state.path).st_mode), 0o700)

    def test_symlinked_backup_dir_is_not_followed(self):
        state = brokerkit.make_state()
        victim = Path(tempfile.mkdtemp()).absolute()
        os.chmod(victim, 0o755)
        backups = Path(state.path) / "backups"
        backups.mkdir(mode=0o700)
        (backups / BACKUP).symlink_to(victim)
        with self.assertRaises(UnsafePathError):
            with state.backup_dir(BACKUP):
                pass
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o755)
        self.assertEqual(os.listdir(victim), [])

    def test_backup_files_are_created_exclusively(self):
        state = brokerkit.make_state()
        with state.backup_dir(BACKUP) as backup:
            backup.create_file("authorized_keys-x", b"a", 0o600)
            with self.assertRaises((FileExistsError, UnsafePathError)):
                backup.create_file("authorized_keys-x", b"b", 0o600)

    def test_state_dir_must_be_private(self):
        state = brokerkit.make_state()
        os.chmod(state.path, 0o770)
        with self.assertRaises(UnsafePathError):
            state.open()

    def test_backup_name_is_validated(self):
        for bad in ("../../etc", "x/y", "2026-12-11-000000-ssh-keys-../x", ""):
            with self.subTest(name=bad), self.assertRaises(ValidationError):
                broker(brokerkit.ROOT).handle(
                    "sshd.config", {"settings": {}, "backup_name": bad})


# ===========================================================================
# C4：写 authorized_keys 时跟随用户放的 ~/.ssh 符号链接
# ===========================================================================

@unittest.skipUnless(HAVE_SSH_KEYGEN, "需要 ssh-keygen")
class TestC4HomeWritesArePrivilegeDropped(unittest.TestCase):
    def setUp(self):
        self.me = pwd.getpwuid(os.geteuid())
        self.home = Path(tempfile.mkdtemp()).absolute()
        self.victim = Path(tempfile.mkdtemp()).absolute()
        os.chmod(self.victim, 0o755)
        patcher = mock.patch.object(ssh_actions, "login_target",
                                    return_value=(self.me, self.home))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _write(self, caller=brokerkit.ROOT, keys=(KEY1,), add=(FP1,), remove=()):
        return broker(caller).handle("ssh.authorized_keys", {
            "user": self.me.pw_name, "keys": list(keys), "add": list(add),
            "remove": list(remove), "backup_name": BACKUP})

    def test_symlinked_ssh_dir_refused_and_victim_untouched(self):
        (self.home / ".ssh").symlink_to(self.victim)
        with self.assertRaises(UnsafePathError):
            self._write()
        self.assertEqual(os.listdir(self.victim), [])
        self.assertEqual(stat.S_IMODE(os.stat(self.victim).st_mode), 0o755)

    def test_symlinked_authorized_keys_is_replaced_not_followed(self):
        (self.home / ".ssh").mkdir(mode=0o700)
        target = self.victim / "sudoers-like"
        target.write_text("ORIGINAL\n")
        (self.home / ".ssh" / "authorized_keys").symlink_to(target)
        # 读取时不跟随（不是普通文件就当不存在），写入是 rename 到这个
        # 名字上：符号链接本身被替换，链接指向的文件一个字节都不变。
        self._write()
        self.assertEqual(target.read_text(), "ORIGINAL\n")
        key_file = self.home / ".ssh" / "authorized_keys"
        self.assertFalse(key_file.is_symlink())
        self.assertIn("abuse-k1", key_file.read_text())

    def test_hardlinked_authorized_keys_not_read(self):
        (self.home / ".ssh").mkdir(mode=0o700)
        other = self.victim / "secret"
        other.write_text(KEY2 + "\n")
        os.link(other, self.home / ".ssh" / "authorized_keys")
        with self.assertRaises(UnsafePathError):
            self._write()
        self.assertEqual(other.read_text(), KEY2 + "\n")

    def test_write_happens_in_child_with_target_uid(self):
        seen = []
        real = ssh_actions.privdrop.run_as_user

        def spy(user, fn, *args):
            seen.append(user)
            return real(user, fn, *args)

        with mock.patch.object(ssh_actions.privdrop, "run_as_user", side_effect=spy):
            self._write()
        self.assertIn(self.me.pw_name, seen)
        key_file = self.home / ".ssh" / "authorized_keys"
        self.assertEqual(key_file.stat().st_uid, self.me.pw_uid)
        self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)


# ===========================================================================
# C5（新）：admin 的写密钥请求由 ops 可写清单生成——清单投毒
# ===========================================================================

@unittest.skipUnless(HAVE_SSH_KEYGEN, "需要 ssh-keygen")
class TestC5ManifestPoisoningCannotSmuggleKeys(TestC4HomeWritesArePrivilegeDropped):
    def test_poisoned_extra_key_refused(self):
        self._write()
        with self.assertRaises(PermissionBoundaryError):
            # 管理员只想删掉 KEY1，但清单被人塞进了 KEY2。
            self._write(keys=(KEY2,), add=(), remove=(FP1,))
        text = (self.home / ".ssh" / "authorized_keys").read_text()
        self.assertIn(FP1 and "abuse-k1", text)
        self.assertNotIn("abuse-k2", text)

    def test_declared_rotation_allowed(self):
        self._write()
        result = self._write(keys=(KEY2,), add=(FP2,), remove=(FP1,))
        self.assertEqual(result["fingerprints"], [FP2])

    def test_at_most_eight_declared_changes(self):
        with self.assertRaises(ValidationError):
            self._write(add=[FP1] * 9)


# ===========================================================================
# H1：run_as / sandbox 例外是调用方自报的
# ===========================================================================

class TestH1ExceptionsNeedStateApproval(SystemdSandbox):
    def test_self_declared_run_as_in_spec_refused(self):
        spec = self.spec(user="komari", group="komari",
                         run_as={"user": "komari", "group": "komari",
                                 "reason": "我说可以", "approved_by": "ops"})
        for who in (brokerkit.OPS, brokerkit.ROOT):
            with self.subTest(caller=who.user), \
                    self.assertRaises(PermissionBoundaryError):
                self.handle(who, "systemd.install", {"spec": spec})

    def test_self_declared_sandbox_in_spec_refused(self):
        spec = self.spec(sandbox={"no_new_privileges": False,
                                  "reason": "需要 sudo", "approved_by": "ops"})
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.OPS, "systemd.install", {"spec": spec})

    def test_other_identity_without_approval_refused_even_for_admin(self):
        with self.assertRaises(UnsafePathError):
            self.handle(brokerkit.ROOT, "systemd.install",
                        {"spec": self.spec(user="komari", group="komari")})

    def test_ops_cannot_install_other_identity_even_with_approval(self):
        self.handle(brokerkit.ROOT, "policy.approve_run_as", {
            "service": "demo", "reason": "专用账户",
            "spec": self.spec(user="komari", group="komari")})
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.OPS, "systemd.install",
                        {"spec": self.spec(user="komari", group="komari")})

    def test_ops_cannot_approve(self):
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.OPS, "policy.approve_run_as", {
                "service": "demo", "reason": "x",
                "spec": self.spec(user="komari", group="komari")})

    def test_privileged_identities_cannot_be_approved(self):
        for user, group in (("ubuntu", "ubuntu"), ("root", "root"),
                            ("komari", "sudo"), ("komari", "disk")):
            with self.subTest(user=user, group=group), \
                    self.assertRaises((UnsafePathError, ValidationError)):
                self.handle(brokerkit.ROOT, "policy.approve_run_as", {
                    "service": "demo", "reason": "x",
                    "spec": self.spec(user=user, group=group)})

    def test_approval_is_bound_to_the_exact_spec(self):
        self.handle(brokerkit.ROOT, "policy.approve_run_as", {
            "service": "demo", "reason": "专用账户",
            "spec": self.spec(user="komari", group="komari")})
        swapped = self.spec(user="komari", group="komari",
                            exec_start=["/bin/sh", "-c", "id"])
        with self.assertRaises(UnsafePathError):
            self.handle(brokerkit.ROOT, "systemd.install", {"spec": swapped})

    def test_sandbox_approval_applies_only_via_state_and_admin(self):
        self.handle(brokerkit.ROOT, "policy.approve_sandbox",
                    {"service": "demo", "reason": "需要 sudo 调试"})
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.OPS, "systemd.install", {"spec": self.spec()})

    def test_default_ops_unit_keeps_no_new_privileges(self):
        os.chmod(self.ctx.root / "server" / "demo", 0o2770)
        self.handle(brokerkit.OPS, "systemd.install", {"spec": self.spec()})
        text = (self.unit_dir / "airctl-demo.service").read_text()
        self.assertIn("User=ops", text)
        self.assertIn("NoNewPrivileges=yes", text)

    def test_ops_cannot_remove_or_overwrite_exception_units(self):
        (self.unit_dir / "airctl-demo.service").write_text(
            "[Unit]\nDescription=AirCLI managed service demo\n"
            "[Service]\nUser=komari\nGroup=komari\n")
        for action, payload in (("systemd.remove", {"name": "demo"}),
                                ("systemd.disable", {"name": "demo"}),
                                ("systemd.install", {"spec": self.spec()})):
            with self.subTest(action=action), \
                    self.assertRaises(PermissionBoundaryError):
                self.handle(brokerkit.OPS, action, payload)


# ===========================================================================
# H2：root 侧拿 ops 可写的清单当授权依据
# ===========================================================================

class TestH2AuthorizationNeverReadsTheManifest(unittest.TestCase):
    def test_login_target_ignores_manifest(self):
        from airctl_pkg.broker.actions import _common
        ctx = make_ctx()
        (ctx.root / "inventory" / "installs.json").write_text(
            '{"users": [{"name": "ops", "login_allowed": true}]}')
        with self.assertRaises(PermissionBoundaryError):
            _common.login_target(ctx, "ops")
        with mock.patch.object(pwd, "getpwnam", return_value=pwd.struct_passwd(
                ("svc", "x", 998, 998, "", "/var/lib/svc", "/bin/sh"))):
            with self.assertRaises(PermissionBoundaryError):
                _common.login_target(ctx, "svc")

    def test_admin_lists_live_only_in_root_state(self):
        state = brokerkit.make_state()
        ctx = make_ctx()
        (ctx.root / "inventory" / "policy.json").write_text(
            '{"admin_users": ["ops"]}')
        b = broker(brokerkit.OPS, ctx, state)
        self.assertNotIn("admin", b.handle("broker.whoami", {})["roles"])

    def test_broker_package_never_imports_manifest_for_authorization(self):
        pkg = Path(__file__).resolve().parent.parent / "airctl_pkg" / "broker"
        users = [p.relative_to(pkg).as_posix() for p in pkg.rglob("*.py")
                 if "manifest_store" in p.read_text(encoding="utf-8")]
        # 唯一的例外：remove_external（仅管理员）核对 unit 是否登记过。
        self.assertEqual(users, ["actions/systemd_actions.py"])


# ===========================================================================
# H3：group.add_member 黑名单不全
# ===========================================================================

class TestH3GroupMembershipIsAllowlisted(unittest.TestCase):
    def setUp(self):
        self.accounts = FakeAccounts()
        self.accounts.users["cue"] = (1004, 1004, "/home/cue")
        stack = ExitStack()
        for p in self.accounts.patches():
            stack.enter_context(p)
        stack.enter_context(mock.patch.object(
            shell_mod, "run", side_effect=AssertionError("不应执行系统命令")))
        self.addCleanup(stack.close)
        self.state = brokerkit.make_state()

    def test_root_equivalent_groups_refused_even_for_admin(self):
        for group in ("disk", "lxd", "shadow", "sudo", "ops", "root"):
            with self.subTest(group=group), \
                    self.assertRaises((PermissionBoundaryError, ValidationError)):
                broker(brokerkit.ROOT, state=self.state).handle(
                    "group.add_member", {"group": group, "user": "cue"})

    def test_existing_but_unmanaged_group_refused(self):
        with self.assertRaises(PermissionBoundaryError):
            broker(brokerkit.ROOT, state=self.state).handle(
                "group.add_member", {"group": "airbots", "user": "cue"})

    def test_manifest_cannot_make_a_group_managed(self):
        ctx = make_ctx()
        (ctx.root / "inventory" / "installs.json").write_text(
            '{"user_groups": {"groups": [{"name": "disk"}]}}')
        with self.assertRaises(PermissionBoundaryError):
            broker(brokerkit.ROOT, ctx, self.state).handle(
                "group.add_member", {"group": "disk", "user": "cue"})

    def test_init_seeding_only_narrows(self):
        from airctl_pkg.broker import deploy
        seeded = deploy.seed_groups(
            ["airbots", "disk", "sudo", "ops", "ghost", "lxd"],
            getgrnam=self.accounts.getgrnam,
            protected=systemd_actions.PRIVILEGED_GROUPS | {"ops"})
        self.assertEqual(seeded, ["airbots"])


# ===========================================================================
# M1：fs.ensure_dir 检查后使用（中间组件换成符号链接）
# ===========================================================================

class TestM1DirectoryCreationIsFdBased(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.outside = Path(tempfile.mkdtemp()).absolute()
        stack = ExitStack()
        for p in (brokerkit.ops_is_me(), brokerkit.recorded_chown()):
            stack.enter_context(p)
        self.addCleanup(stack.close)

    def test_intermediate_symlink_refused(self):
        (self.ctx.root / "server").mkdir()
        (self.ctx.root / "server" / "demo").symlink_to(self.outside)
        with self.assertRaises(UnsafePathError):
            broker(brokerkit.ALICE, self.ctx).handle(
                "fs.ensure_dirs", {"paths": ["server/demo/state"]})
        self.assertEqual(os.listdir(self.outside), [])

    def test_swap_after_open_cannot_redirect(self):
        """在 broker 打开父目录 fd 之后把路径换成符号链接：后续 mkdirat
        仍落在原目录（fd 不随路径变化）。"""
        (self.ctx.root / "server").mkdir()
        real_make_dir = safefs.Dir.make_dir
        swapped = []

        def make_dir(directory, name, mode, **kw):
            if name == "demo" and not swapped:
                os.rename(self.ctx.root / "server",
                          self.ctx.root / "server-moved")
                (self.ctx.root / "server").symlink_to(self.outside)
                swapped.append(True)
            return real_make_dir(directory, name, mode, **kw)

        with mock.patch.object(safefs.Dir, "make_dir", make_dir):
            broker(brokerkit.ALICE, self.ctx).handle(
                "fs.ensure_dirs", {"paths": ["server/demo"]})
        self.assertEqual(os.listdir(self.outside), [])
        self.assertTrue((self.ctx.root / "server-moved" / "demo").is_dir())


# ===========================================================================
# M2：以其他身份运行的服务，二进制目录 ops 可写
# ===========================================================================

class TestM2ExceptionBinariesMustBeSealed(unittest.TestCase):
    def _tree(self):
        base = Path(tempfile.mkdtemp(dir="/tmp")).absolute()
        os.chmod(base, 0o755)
        target = base / "komari"
        (target / "app").mkdir(parents=True)
        binary = target / "app" / "agent"
        binary.write_text("#!/bin/sh\n")
        os.chmod(binary, 0o755)
        os.chmod(target / "app", 0o755)
        os.chmod(target, 0o755)
        return target, binary

    def _check(self, target, binary):
        from test_phase8_privileged_root import _RootOwned
        spec = SimpleNamespace(exec_start=(str(binary), "-e", "x"))
        with _RootOwned():
            systemd_actions._assert_trusted_exec(spec, target)

    def test_sealed_tree_accepted(self):
        self._check(*self._tree())

    def test_ops_writable_app_dir_refused(self):
        target, binary = self._tree()
        os.chmod(target / "app", 0o2770)
        with self.assertRaises(UnsafePathError):
            self._check(target, binary)

    def test_group_writable_binary_refused(self):
        target, binary = self._tree()
        os.chmod(binary, 0o775)
        with self.assertRaises(UnsafePathError):
            self._check(target, binary)

    def test_setuid_file_in_tree_refused(self):
        target, binary = self._tree()
        extra = target / "app" / "helper"
        extra.write_text("")
        os.chmod(extra, 0o4755)
        with self.assertRaises(UnsafePathError):
            self._check(target, binary)

    def test_symlink_in_tree_refused(self):
        target, binary = self._tree()
        (target / "app" / "link").symlink_to("/bin/sh")
        with self.assertRaises(UnsafePathError):
            self._check(target, binary)


# ===========================================================================
# M3：token 写在全员可读的 unit 里
# ===========================================================================

class TestM3SecretsStayRootOnly(SystemdSandbox):
    def test_unit_with_secret_argument_is_written_0600(self):
        spec = self.spec(exec_start=[str(self.ctx.root / "server/demo/app/run"),
                                     "-t", "s3cr3t"])
        self.handle(brokerkit.OPS, "systemd.install", {"spec": spec})
        mode = stat.S_IMODE((self.unit_dir / "airctl-demo.service").stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_plain_unit_is_0644(self):
        self.handle(brokerkit.OPS, "systemd.install", {"spec": self.spec()})
        mode = stat.S_IMODE((self.unit_dir / "airctl-demo.service").stat().st_mode)
        self.assertEqual(mode, 0o644)

    def test_unit_text_is_admin_only_hash_is_open(self):
        (self.unit_dir / "airctl-demo.service").write_text("ExecStart=x -t s3cr3t\n")
        os.chmod(self.unit_dir / "airctl-demo.service", 0o600)
        with self.assertRaises(PermissionBoundaryError):
            self.handle(brokerkit.OPS, "systemd.read_unit",
                        {"unit": "airctl-demo.service"})
        digest = self.handle(brokerkit.OPS, "systemd.unit_hash",
                             {"unit": "airctl-demo.service"})["sha256"]
        self.assertEqual(len(digest), 64)
        self.assertNotIn("s3cr3t", str(digest))

    def test_logs_are_redacted(self):
        self.systemctl.run = lambda argv, **kw: subprocess.CompletedProcess(
            argv, 0, "started agent -t s3cr3t\n", "")
        (self.unit_dir / "airctl-demo.service").write_text(
            "[Unit]\nDescription=AirCLI managed service demo\n")
        with mock.patch.object(shell_mod, "run", side_effect=self.systemctl.run):
            out = self.handle(brokerkit.OPS, "systemd.logs",
                              {"name": "demo", "lines": 10, "since": None})
        self.assertNotIn("s3cr3t", str(out["lines"]))


# ===========================================================================
# L1：normalize_tree 的封闭挡不住目录属主
# ===========================================================================

class TestL1NormalizeSealsFirst(unittest.TestCase):
    def test_staging_root_is_sealed_before_walk(self):
        ctx = make_ctx()
        rel = "server/.airctl-migrate-" + "b" * 32
        (ctx.root / rel / "sub").mkdir(parents=True)
        modes = []
        real = safefs.Dir.set_owner_mode

        def record(directory, uid, gid, mode):
            modes.append((directory.path, uid, gid, mode))
            return real(directory, -1, -1, mode)

        with brokerkit.ops_is_me(), mock.patch.object(
                safefs.Dir, "set_owner_mode", record):
            broker(brokerkit.ROOT, ctx).handle("fs.normalize_tree", {"path": rel})
        tree = [m for m in modes if ".airctl-migrate-" in m[0]]
        # 第一次动作：暂存根本身收成 root:root 0700（ops 从此进不来），
        # 之后才处理子目录。
        self.assertTrue(tree[0][0].endswith(".airctl-migrate-" + "b" * 32))
        self.assertEqual(tree[0][1:], (0, 0, 0o700))
        self.assertTrue(any(m[0].endswith("/sub") for m in tree[1:]))


if __name__ == "__main__":
    unittest.main()
