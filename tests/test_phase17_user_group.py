"""Phase 17：通用用户管理与用户组子模块（L2/L1/L3）+ L4 bot 薄别名。

bot 不是模块：Grok / Cue 只是用户（UserRecord），bots 只是用户组
（UserGroupRecord）的一个实例。本文件测通用能力（任何用户/组）：
- L2：新建登录用户校验、用户组模型、清单段 round-trip；
- L1：特权 helper 的 user.* / group.* / ssh.generate_key（argv
  固定、无 shell、保留用户/组与 root 等价组拒绝、私钥不进返回值）；
- L3：UserService 的通用用户/组用例（建/删/禁/启、加/移成员、
  轮换、staging 清理）与所有权边界；
- L4：bot 别名命令只调通用 L3 操作（fake UserService 录调用），
  且 L0/L1/L2/L3 里没有 bot 模块/类/函数（源码扫描）。

私钥、密码、token 一律不在测试里出现。公钥行是公开的测试向量
（Phase 2 fixture 与 Phase 8 测试 key，指纹已核对过）。
"""
import grp
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit import boundary as audit_boundary  # noqa: E402
from airctl_pkg.domain import ssh as ssh_domain  # noqa: E402
from airctl_pkg.domain import user as user_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402
from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.broker import accounts as broker_accounts  # noqa: E402
from airctl_pkg.broker.actions import _common as broker_common  # noqa: E402
from airctl_pkg.platform import shell as shell_mod  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import brokerkit  # noqa: E402
from airctl_pkg.plugins import ssh as ssh_plugin_mod  # noqa: E402
from airctl_pkg.services import ssh_keys  # noqa: E402
from airctl_pkg.services import user as user_mod  # noqa: E402

FIXTURE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qD"
               "heyAmzLI8//NpmOsx3IN airctl-phase2-fixture")
FIXTURE_FP = "SHA256:hTaY1xjst1xtaH5AyjVsVzjOoreXOh9diz8xL219/U8"
KEY2_LINE = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKh7vzVoEwMQdD3NwgWkZXxquOcEe8WZsFkQIES5GfNM "
             "phase8-test-only")
KEY2_FP = "SHA256:lTSIgJFQPsVR8PwwzlYliMiNXZUumVkAfPbm1/14ILQ"


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _completed(stdout="", returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode,
                                       stdout=stdout, stderr="")


class _Shadow:
    def __init__(self, pwdp):
        self.sp_pwdp = pwdp


class FakeSystem:
    """一块假的 passwd/group/shadow：useradd/userdel/usermod/groupadd
    等只改这块假状态，不碰真实系统（测试以 root 跑，必须这样）。"""

    def __init__(self):
        self.users = {}
        self.groups = {"ops": {"gid": 1002, "members": []}}

    def getpwnam(self, name):
        if name not in self.users:
            raise KeyError(name)
        u = self.users[name]
        return pwd.struct_passwd((name, "x", u["uid"], u["gid"], "",
                                  u["home"], u["shell"]))

    def getgrnam(self, name):
        if name not in self.groups:
            raise KeyError(name)
        g = self.groups[name]
        return grp.struct_group((name, "x", g["gid"], list(g["members"])))

    def getspnam(self, name):
        if name not in self.users:
            raise KeyError(name)
        return _Shadow("!" if self.users[name]["locked"] else "x")

    def run(self, argv, **kwargs):
        cmd = argv[0]
        if cmd == "ssh-keygen":
            # 真跑：只写进临时备份目录，不碰系统。
            return subprocess.run(argv, shell=False, capture_output=True,
                                  text=True, timeout=120)
        if cmd == "useradd":
            name = argv[-1]
            shell_name = argv[argv.index("-s") + 1]
            uid = 1000 + len(self.users)
            self.users[name] = {"uid": uid, "gid": uid,
                                "home": f"/home/{name}",
                                "shell": shell_name, "locked": True,
                                "groups": [name]}
            self.groups[name] = {"gid": uid, "members": []}
            return _completed("", 0)
        if cmd == "passwd":
            return _completed("", 0)
        if cmd == "userdel":
            name = argv[-1]
            self.users.pop(name, None)
            self.groups.pop(name, None)
            for g in self.groups.values():
                g["members"] = [m for m in g["members"] if m != name]
            return _completed("", 0)
        if cmd == "usermod":
            if argv[1] == "-s":
                self.users[argv[-1]]["shell"] = argv[2]
            elif argv[1] == "-aG":
                self.groups[argv[2]]["members"].append(argv[3])
            return _completed("", 0)
        if cmd == "gpasswd":
            user, group = argv[2], argv[3]
            self.groups[group]["members"] = [
                m for m in self.groups[group]["members"] if m != user]
            return _completed("", 0)
        if cmd == "groupadd":
            name = argv[-1]
            self.groups[name] = {"gid": 2000 + len(self.groups),
                                 "members": []}
            return _completed("", 0)
        if cmd == "groupdel":
            self.groups.pop(argv[-1], None)
            return _completed("", 0)
        if cmd == "id":
            name = argv[-1]
            return _completed(" ".join(self.users[name]["groups"]) + "\n", 0)
        raise AssertionError(f"unexpected shell call: {argv}")


def _patch_fake_system(test_case, fake):
    """把 broker 用的 pwd/grp/shadow/shell 全接到 FakeSystem 上。"""
    patchers = [
        mock.patch.object(pwd, "getpwnam", side_effect=fake.getpwnam),
        mock.patch.object(grp, "getgrnam", side_effect=fake.getgrnam),
        mock.patch.object(broker_accounts, "password_locked",
                          side_effect=lambda name: fake.getspnam(name).sp_pwdp == "!"),
        mock.patch.object(shell_mod, "run", side_effect=fake.run),
        mock.patch.object(os, "fchown", return_value=None),
    ]
    for patcher in patchers:
        patcher.start()
    test_case.addCleanup(lambda: [p.stop() for p in patchers])
    return fake


_BROKERS = {}


def _dispatch(ctx, request):
    """以 root 身份走真实 Broker.handle（每个临时根一个状态目录）。"""
    broker = _BROKERS.get(str(ctx.root))
    if broker is None:
        broker = _BROKERS[str(ctx.root)] = brokerkit.InProcessBroker(ctx)
    payload = {k: v for k, v in request["payload"].items() if k != "root"}
    return broker.handle(request["action"], payload)


def _seed_ssh_section(ctx, users):
    section = user_domain.UserSection(users=list(users), sshd={})
    manifest_mod.save_ssh_section(ctx, section.as_dict())
    return section


def _user_record(name, uid=1003, keys=(), login_allowed=True,
                 shell="/bin/bash"):
    return user_domain.UserRecord(
        name=name, uid=uid, home=f"/home/{name}", shell=shell,
        managed=True, login_allowed=login_allowed,
        policy="test", keys=list(keys), key_count=len(keys))


def _key_record(fingerprint, status="active", name="test-key",
                added_by="airctl"):
    return ssh_domain.SshKeyRecord(
        name=name, fingerprint=fingerprint, type="ssh-ed25519",
        comment=name, public_key="", added_at="2026-12-11T00:00:00+00:00",
        added_by=added_by, purpose="test", status=status)


# ---------------------------------------------------------------------------
# L2：domain/user.py——新建登录用户校验与用户组模型
# ---------------------------------------------------------------------------

class TestValidateNewLoginUser(unittest.TestCase):
    def test_ok_defaults(self):
        spec = user_domain.validate_new_login_user("grok")
        self.assertEqual(spec, {"name": "grok", "home": "/home/grok",
                                "shell": "/bin/bash"})

    def test_nologin_shell_ok(self):
        spec = user_domain.validate_new_login_user(
            "grok", shell="/usr/sbin/nologin")
        self.assertEqual(spec["shell"], "/usr/sbin/nologin")

    def test_reserved_names_rejected(self):
        for name in ("root", "ubuntu", "opc", "ops"):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                user_domain.validate_new_login_user(name)

    def test_bad_shell_rejected(self):
        for shell in ("/bin/sh", "/bin/zsh", "/usr/bin/false", ""):
            with self.subTest(shell=shell), \
                    self.assertRaises(ValidationError):
                user_domain.validate_new_login_user("grok", shell=shell)

    def test_home_must_be_slash_home_name(self):
        for home in ("/root", "/tmp/grok", "/home/other", "/home/grok/"):
            with self.subTest(home=home), \
                    self.assertRaises(ValidationError):
                user_domain.validate_new_login_user("grok", home=home)

    def test_bad_name_rejected(self):
        for name in ("Grok", "grok bot", "grok;rm", ""):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                user_domain.validate_new_login_user(name)


class TestValidateGroupName(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(user_domain.validate_group_name("bots"), "bots")

    def test_reserved_groups_rejected(self):
        for name in ("root", "sudo", "docker", "adm", "ops",
                     "ubuntu", "opc"):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                user_domain.validate_group_name(name)


class TestUserGroupRecord(unittest.TestCase):
    def test_members_sorted_and_deduped(self):
        record = user_domain.UserGroupRecord(
            name="bots", members=["cue", "grok", "cue"],
            created_at="2026-12-11T00:00:00+00:00", note="x")
        self.assertEqual(record.members, ["cue", "grok"])
        back = user_domain.UserGroupRecord.from_dict(record.as_dict())
        self.assertEqual(back, record)

    def test_bad_member_rejected(self):
        with self.assertRaises(ValidationError):
            user_domain.UserGroupRecord(name="bots", members=["Bad Name"])

    def test_unknown_field_rejected(self):
        with self.assertRaises(ValidationError):
            user_domain.UserGroupRecord.from_dict(
                {"name": "bots", "members": [], "sudo": True})

    def test_section_round_trip_and_dup_group_rejected(self):
        section = user_domain.UserGroupsSection(groups=[
            user_domain.UserGroupRecord(name="bots", members=["grok"]),
            user_domain.UserGroupRecord(name="team", members=[]),
        ])
        back = user_domain.UserGroupsSection.from_dict(section.as_dict())
        self.assertEqual(back.groups_of_user("grok"), ["bots"])
        self.assertEqual(back.groups_of_user("cue"), [])
        with self.assertRaises(ValidationError):
            user_domain.UserGroupsSection.from_dict(
                {"groups": [{"name": "bots", "members": []},
                            {"name": "bots", "members": []}]})

    def test_empty_section(self):
        self.assertEqual(
            user_domain.UserGroupsSection.from_dict(None).groups, [])


class TestUserGroupsManifestStore(unittest.TestCase):
    def test_round_trip_preserves_services_and_ssh(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("ubuntu", uid=1001)])
        section = user_domain.UserGroupsSection(groups=[
            user_domain.UserGroupRecord(name="bots", members=["grok"])])
        manifest_mod.save_user_groups_section(ctx, section.as_dict())
        raw = manifest_mod.load_user_groups_section(ctx)
        back = user_domain.UserGroupsSection.from_dict(raw)
        self.assertEqual(back.groups[0].members, ["grok"])
        # ssh 段与服务记录原样保留（读-改-写不丢别的段）。
        self.assertIsNotNone(manifest_mod.load_ssh_section(ctx))
        self.assertEqual(manifest_mod.load_manifest(ctx), [])

    def test_missing_section_is_none(self):
        ctx = make_ctx()
        self.assertIsNone(manifest_mod.load_user_groups_section(ctx))


# ---------------------------------------------------------------------------
# L1：特权 helper——user.* / group.* / ssh.generate_key
# ---------------------------------------------------------------------------

class TestPrivilegedUserCreate(unittest.TestCase):
    def test_create_happy_path_exact_argv(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        with mock.patch.object(shell_mod, "run",
                               side_effect=fake.run) as run_mock:
            result = _dispatch(ctx, {"action": "user.create", "payload": {
                "name": "grok", "shell": "/bin/bash",
                "root": str(ctx.root)}})
        self.assertEqual(result["user"], "grok")
        self.assertEqual(result["home"], "/home/grok")
        self.assertEqual(result["shell"], "/bin/bash")
        self.assertEqual(result["groups"], ["grok"])
        self.assertGreaterEqual(result["uid"], 1000)
        argv_calls = [call.args[0] for call in run_mock.call_args_list]
        self.assertEqual(argv_calls[0][:4],
                         ["useradd", "-m", "-s", "/bin/bash"])
        self.assertNotIn("sudo", argv_calls[0])
        self.assertNotIn("docker", argv_calls[0])
        self.assertEqual(argv_calls[1], ["passwd", "-l", "grok"])
        self.assertEqual(argv_calls[2], ["id", "-nG", "grok"])
        # 附加组里没有 sudo / docker：默认不提权。
        self.assertNotIn("sudo", result["groups"])
        self.assertNotIn("docker", result["groups"])

    def test_create_refuses_reserved_users(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        for name in ("root", "ubuntu", "opc", "ops"):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "user.create", "payload": {
                    "name": name, "shell": "/bin/bash",
                    "root": str(ctx.root)}})

    def test_create_refuses_existing_user(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        fake.users["grok"] = {"uid": 1003, "gid": 1003,
                              "home": "/home/grok", "shell": "/bin/bash",
                              "locked": True, "groups": ["grok"]}
        with self.assertRaises(ValidationError):
            _dispatch(ctx, {"action": "user.create", "payload": {
                "name": "grok", "shell": "/bin/bash",
                "root": str(ctx.root)}})

    def test_create_refuses_extra_groups(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())

        def run_with_sudo(argv, **kwargs):
            if argv[0] == "id":
                return _completed("grok sudo\n", 0)
            return fake.run(argv, **kwargs)

        with mock.patch.object(shell_mod, "run",
                               side_effect=run_with_sudo):
            with self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "user.create", "payload": {
                    "name": "grok", "shell": "/bin/bash",
                    "root": str(ctx.root)}})

    def test_unknown_action_still_rejected(self):
        ctx = make_ctx()
        _patch_fake_system(self, FakeSystem())
        with self.assertRaises(Exception):
            _dispatch(ctx, {"action": "user.promote", "payload": {
                "name": "grok", "root": str(ctx.root)}})


class TestPrivilegedUserDeleteAndShell(unittest.TestCase):
    def _make_user(self, ctx, fake, name="grok"):
        _dispatch(ctx, {"action": "user.create", "payload": {
            "name": name, "shell": "/bin/bash", "root": str(ctx.root)}})

    def test_delete_happy_path(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        self._make_user(ctx, fake)
        with mock.patch.object(shell_mod, "run",
                               side_effect=fake.run) as run_mock:
            result = _dispatch(ctx, {"action": "user.delete", "payload": {
                "name": "grok", "root": str(ctx.root)}})
        self.assertEqual(result, {"user": "grok", "deleted": True})
        self.assertEqual(
            run_mock.call_args.args[0], ["userdel", "-r", "grok"])

    def test_delete_refuses_reserved_and_system(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        fake.users["daemon"] = {"uid": 1, "gid": 1, "home": "/usr/sbin",
                                "shell": "/usr/sbin/nologin",
                                "locked": True, "groups": ["daemon"]}
        for name in ("root", "ubuntu", "opc", "ops", "daemon"):
            with self.subTest(name=name), self.assertRaises(Exception):
                _dispatch(ctx, {"action": "user.delete", "payload": {
                    "name": name, "root": str(ctx.root)}})

    def test_set_shell_only_bash_or_nologin(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        self._make_user(ctx, fake)
        result = _dispatch(ctx, {"action": "user.set_shell", "payload": {
            "name": "grok", "shell": "/usr/sbin/nologin",
            "root": str(ctx.root)}})
        self.assertEqual(result["shell"], "/usr/sbin/nologin")
        for bad in ("/bin/sh", "/bin/zsh", "/usr/bin/false"):
            with self.subTest(bad=bad), \
                    self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "user.set_shell", "payload": {
                    "name": "grok", "shell": bad,
                    "root": str(ctx.root)}})

    def test_set_shell_refuses_reserved(self):
        ctx = make_ctx()
        _patch_fake_system(self, FakeSystem())
        with self.assertRaises(Exception):
            _dispatch(ctx, {"action": "user.set_shell", "payload": {
                "name": "ubuntu", "shell": "/usr/sbin/nologin",
                "root": str(ctx.root)}})


class TestPrivilegedGroup(unittest.TestCase):
    def test_create_add_remove_delete(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        result = _dispatch(ctx, {"action": "group.create", "payload": {
            "name": "bots", "root": str(ctx.root)}})
        self.assertEqual(result["group"], "bots")
        _dispatch(ctx, {"action": "user.create", "payload": {
            "name": "grok", "shell": "/bin/bash", "root": str(ctx.root)}})
        added = _dispatch(ctx, {"action": "group.add_member", "payload": {
            "group": "bots", "user": "grok", "root": str(ctx.root)}})
        self.assertTrue(added["changed"])
        again = _dispatch(ctx, {"action": "group.add_member", "payload": {
            "group": "bots", "user": "grok", "root": str(ctx.root)}})
        self.assertFalse(again["changed"])
        removed = _dispatch(ctx, {"action": "group.remove_member",
                                  "payload": {
                                      "group": "bots", "user": "grok",
                                      "root": str(ctx.root)}})
        self.assertTrue(removed["changed"])
        deleted = _dispatch(ctx, {"action": "group.delete", "payload": {
            "name": "bots", "root": str(ctx.root)}})
        self.assertTrue(deleted["deleted"])

    def test_add_member_refuses_privileged_groups(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        fake.groups["sudo"] = {"gid": 27, "members": []}
        fake.groups["docker"] = {"gid": 111, "members": []}
        fake.users["grok"] = {"uid": 1003, "gid": 1003,
                              "home": "/home/grok", "shell": "/bin/bash",
                              "locked": True, "groups": ["grok"]}
        for group in ("sudo", "docker", "root", "adm"):
            with self.subTest(group=group), self.assertRaises(Exception):
                _dispatch(ctx, {"action": "group.add_member", "payload": {
                    "group": group, "user": "grok",
                    "root": str(ctx.root)}})

    def test_delete_refuses_non_empty_group(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        _dispatch(ctx, {"action": "group.create", "payload": {
            "name": "bots", "root": str(ctx.root)}})
        _dispatch(ctx, {"action": "user.create", "payload": {
            "name": "grok", "shell": "/bin/bash", "root": str(ctx.root)}})
        _dispatch(ctx, {"action": "group.add_member", "payload": {
            "group": "bots", "user": "grok", "root": str(ctx.root)}})
        with self.assertRaises(ValidationError):
            _dispatch(ctx, {"action": "group.delete", "payload": {
                "name": "bots", "root": str(ctx.root)}})

    def test_create_refuses_reserved_groups(self):
        ctx = make_ctx()
        _patch_fake_system(self, FakeSystem())
        for name in ("sudo", "docker", "root", "adm", "ops"):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "group.create", "payload": {
                    "name": name, "root": str(ctx.root)}})


class TestPrivilegedGenerateKey(unittest.TestCase):
    def test_generate_returns_pubkey_only(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        _dispatch(ctx, {"action": "user.create", "payload": {
            "name": "grok", "shell": "/bin/bash", "root": str(ctx.root)}})
        # 用户须先进清单 ssh 段（login_allowed），helper 才认。
        _seed_ssh_section(ctx, [_user_record("grok", uid=1003)])
        backup_name = "2026-12-11-000000-ssh-keys-keygen-grok"
        result = _dispatch(ctx, {"action": "ssh.generate_key", "payload": {
            "name": "grok", "backup_name": backup_name,
            "comment": "grok@aircreach", "root": str(ctx.root)}})
        # 返回值里只有公钥与指纹，没有私钥原文。
        self.assertNotIn("PRIVATE KEY", json.dumps(result))
        self.assertEqual(result["user"], "grok")
        self.assertTrue(ssh_domain.is_valid_fingerprint(
            result["fingerprint"]))
        self.assertEqual(result["comment"], "grok@aircreach")
        # 私钥只落在 broker 的 root 独占状态目录（keys/<backup>/，0600）。
        self.assertTrue(result["path"].endswith(
            f"state/keys/{backup_name}/id_ed25519"))
        priv = Path(result["path"])
        self.assertTrue(priv.is_file())
        self.assertEqual(priv.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(str(ctx.root), result["path"])
        parsed = ssh_domain.parse_public_key_line(result["public_key"])
        self.assertEqual(parsed["fingerprint"], result["fingerprint"])

    def test_plugin_generate_keypair_routes_to_dispatch(self):
        # 回归：插件 generate_keypair 发的 payload 键必须是 helper
        # 认的 "name"（不是 "user"），否则 _dispatch 以“请求字段
        # 无效”拒绝，bot add --generate-key 会在真机上失败。
        # 本测试走插件 → broker_client.request（改道到进程内真实 Broker）
        # 的完整路径，不只测 _dispatch 本身。
        ctx = make_ctx()
        _patch_fake_system(self, FakeSystem())
        # 先建用户（fake 的 pwd 里才有 grok），再进清单 ssh 段。
        _dispatch(ctx, {"action": "user.create", "payload": {
            "name": "grok", "shell": "/bin/bash", "root": str(ctx.root)}})
        _seed_ssh_section(ctx, [_user_record("grok", uid=1003)])
        backup_name = "2026-12-11-000000-ssh-keys-keygen-grok"

        def _route(_ctx, action, payload):
            return _dispatch(ctx, {"action": action, "payload": dict(payload)})

        plugin = ssh_plugin_mod.SshAuthPlugin()
        with mock.patch.object(ssh_plugin_mod.broker_client, "request",
                               side_effect=_route):
            result = plugin.generate_keypair(
                ctx, "grok", backup_name, comment="grok@aircreach")
        self.assertEqual(result["user"], "grok")
        self.assertTrue(ssh_domain.is_valid_fingerprint(
            result["fingerprint"]))
        self.assertNotIn("PRIVATE KEY", json.dumps(result))

    def test_generate_refuses_unknown_user(self):
        ctx = make_ctx()
        _patch_fake_system(self, FakeSystem())
        with self.assertRaises(Exception):
            _dispatch(ctx, {"action": "ssh.generate_key", "payload": {
                "name": "grok",
                "backup_name": "2026-12-11-000000-ssh-keys-keygen-grok",
                "comment": "grok@aircreach", "root": str(ctx.root)}})

    def test_login_target_uses_system_accounts_not_manifest(self):
        # broker 只看系统账户库：/home/<name> 且 uid≥1000 即可，清单
        #（ops 可写）不参与；没进清单也一样。
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        fake.users["alice"] = {"uid": 1003, "gid": 1003,
                               "home": "/home/alice", "shell": "/bin/bash",
                               "locked": True, "groups": ["alice"]}
        entry, home = broker_common.login_target(ctx, "alice")
        self.assertEqual((entry.pw_name, str(home)), ("alice", "/home/alice"))

    def test_login_target_refuses_ops_unknown_and_odd_home(self):
        ctx = make_ctx()
        fake = _patch_fake_system(self, FakeSystem())
        fake.users["ops"] = {"uid": 1002, "gid": 1002, "home": "/home/ops",
                             "shell": "/bin/bash", "locked": True,
                             "groups": ["ops"]}
        fake.users["svc"] = {"uid": 1004, "gid": 1004, "home": "/srv/svc",
                             "shell": "/bin/bash", "locked": True,
                             "groups": ["svc"]}
        fake.users["daemon"] = {"uid": 1, "gid": 1, "home": "/home/daemon",
                                "shell": "/bin/bash", "locked": True,
                                "groups": ["daemon"]}
        for name in ("ops", "nobody-here", "svc", "daemon"):
            with self.subTest(name=name), self.assertRaises(Exception):
                broker_common.login_target(ctx, name)


# ---------------------------------------------------------------------------
# L3：UserService 通用用例（fake 插件 + 假的 user_ops）
# ---------------------------------------------------------------------------

class FakePlugin:
    """内存 authorized_keys：写操作只改内存，不碰系统。"""

    def __init__(self):
        self.lines = {}
        self.generated_key = FIXTURE_KEY
        self.generated_fp = FIXTURE_FP

    def list_credentials(self, ctx, user):
        creds = []
        for line in self.lines.get(user, []):
            parsed_line = ssh_domain.parse_authorized_keys_line(line)
            if parsed_line is None:
                continue
            disabled, parsed = parsed_line
            if not disabled:
                creds.append(user_domain.AuthCredential(
                    fingerprint=parsed["fingerprint"],
                    type=parsed["type"], comment=parsed["comment"],
                    status="active", added_by="external", added_at=""))
        return creds

    def read_key_lines(self, ctx, user):
        return list(self.lines.get(user, []))

    def write_key_lines(self, ctx, user, lines, backup_name, *,
                        add=(), remove=()):
        self.lines[user] = list(lines)
        fps = sorted({ssh_domain.parse_authorized_keys_key(line)["fingerprint"]
                      for line in lines if not line.startswith("# ")})
        return {"user": user, "fingerprints": fps, "key_count": len(fps),
                "backup_path": "", "ssh_dir_mode": "0700",
                "authorized_keys_mode": "0600"}

    def generate_keypair(self, ctx, user, backup_name, comment=""):
        return {"user": user, "public_key": self.generated_key,
                "fingerprint": self.generated_fp,
                "key_type": "ssh-ed25519",
                "comment": comment or f"{user}@aircreach",
                "path": f"/aircreach/backups/{backup_name}/id_ed25519",
                "backup_name": backup_name}


def _fake_user_ops(test_case, service):
    """把 platform/users.py 的特权客户端接到 FakeSystem 上。"""
    fake = FakeSystem()
    mapping = {
        "create_login_user": lambda ctx, name, shell_name="/bin/bash": (
            _dispatch(ctx, {"action": "user.create", "payload": {
                "name": name, "shell": shell_name, "root": str(ctx.root)}})),
        "delete_login_user": lambda ctx, name: (
            _dispatch(ctx, {"action": "user.delete", "payload": {
                "name": name, "root": str(ctx.root)}})),
        "set_login_shell": lambda ctx, name, shell_name: (
            _dispatch(ctx, {"action": "user.set_shell", "payload": {
                "name": name, "shell": shell_name, "root": str(ctx.root)}})),
        "create_group": lambda ctx, name: (
            _dispatch(ctx, {"action": "group.create", "payload": {
                "name": name, "root": str(ctx.root)}})),
        "delete_group": lambda ctx, name: (
            _dispatch(ctx, {"action": "group.delete", "payload": {
                "name": name, "root": str(ctx.root)}})),
        "add_group_member": lambda ctx, group, user: (
            _dispatch(ctx, {"action": "group.add_member", "payload": {
                "group": group, "user": user, "root": str(ctx.root)}})),
        "remove_group_member": lambda ctx, group, user: (
            _dispatch(ctx, {"action": "group.remove_member", "payload": {
                "group": group, "user": user, "root": str(ctx.root)}})),
    }
    patchers = []
    for attr, fn in mapping.items():
        patcher = mock.patch.object(user_mod.user_ops, attr,
                                    side_effect=fn)
        patcher.start()
        patchers.append(patcher)
    test_case.addCleanup(lambda: [p.stop() for p in patchers])
    # FakeSystem 也要接管 helper 内部的 pwd/grp/spwd/shell。
    _patch_fake_system(test_case, fake)
    return fake


class TestUserServiceCreateDelete(unittest.TestCase):
    def test_create_user_writes_manifest_record(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        record = service.create_user("grok", yes=True)
        self.assertEqual(record["name"], "grok")
        self.assertEqual(record["home"], "/home/grok")
        self.assertTrue(record["login_allowed"])
        self.assertEqual(record["keys"], [])
        section = ssh_keys.load_ssh_section(ctx)
        self.assertIsNotNone(section.find_user("grok"))
        # 清单与统一日志里都没有私钥。
        manifest_text = ctx.manifest_path.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE KEY", manifest_text)
        from airctl_pkg.log.infrastructure.unified_log import log_path_for
        log_path = log_path_for(ctx)
        if log_path.exists():
            self.assertNotIn(
                "PRIVATE KEY", log_path.read_text(encoding="utf-8"))

    def test_create_duplicate_refused(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_user("grok", yes=True)
        with self.assertRaises(ValidationError):
            service.create_user("grok", yes=True)

    def test_delete_removes_user_and_group_membership(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_user("grok", yes=True)
        service.create_group("bots", yes=True)
        service.add_group_member("bots", "grok", yes=True)
        result = service.delete_user("grok", yes=True)
        self.assertTrue(result["deleted"])
        self.assertEqual(result["removed_from_groups"], ["bots"])
        section = ssh_keys.load_ssh_section(ctx)
        self.assertIsNone(section.find_user("grok"))
        groups = service.load_user_groups()
        self.assertEqual(groups.find_group("bots").members, [])

    def test_delete_refuses_foreign_key(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_user("grok", yes=True)
        section = ssh_keys.load_ssh_section(ctx)
        record = section.find_user("grok")
        record.keys.append(_key_record(FIXTURE_FP, added_by="external"))
        record.key_count = 1
        ssh_keys.save_ssh_section(ctx, section)
        with self.assertRaises(ValidationError):
            service.delete_user("grok", yes=True)

    def test_delete_refuses_reserved(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        with self.assertRaises(ValidationError):
            service.delete_user("ubuntu", yes=True)

    def test_disable_enable_shell(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_user("grok", yes=True)
        disabled = service.set_user_shell(
            "grok", "/usr/sbin/nologin", yes=True)
        self.assertTrue(disabled["changed"])
        section = ssh_keys.load_ssh_section(ctx)
        self.assertFalse(section.find_user("grok").login_allowed)
        enabled = service.set_user_shell("grok", "/bin/bash", yes=True)
        self.assertTrue(enabled["changed"])
        section = ssh_keys.load_ssh_section(ctx)
        self.assertTrue(section.find_user("grok").login_allowed)


class TestUserServiceGroups(unittest.TestCase):
    def test_group_lifecycle(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_user("grok", yes=True)
        service.create_user("cue", yes=True)
        group = service.create_group("bots", note="bot 用户组", yes=True)
        self.assertEqual(group["members"], [])
        service.add_group_member("bots", "grok", yes=True)
        service.add_group_member("bots", "cue", yes=True)
        groups = service.load_user_groups()
        self.assertEqual(groups.find_group("bots").members,
                         ["cue", "grok"])
        self.assertEqual(service.show_group("bots")["group"]["members"],
                         ["cue", "grok"])
        lines = service.list_users(group="bots")
        self.assertTrue(any("grok" in line for line in lines))
        self.assertTrue(any("cue" in line for line in lines))
        service.remove_group_member("bots", "cue", yes=True)
        self.assertEqual(
            service.load_user_groups().find_group("bots").members,
            ["grok"])
        # 组非空时删组拒绝；成员清空后才能删。
        with self.assertRaises(ValidationError):
            service.delete_group("bots", yes=True)
        service.remove_group_member("bots", "grok", yes=True)
        self.assertTrue(service.delete_group("bots", yes=True)["deleted"])

    def test_add_member_requires_existing_user_and_group(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        service = user_mod.UserService(ctx, plugin=FakePlugin())
        service.create_group("bots", yes=True)
        with self.assertRaises(ValidationError):
            service.add_group_member("bots", "grok", yes=True)
        service.create_user("grok", yes=True)
        with self.assertRaises(ValidationError):
            service.add_group_member("nope", "grok", yes=True)


class TestUserServiceKeys(unittest.TestCase):
    def _service_with_key(self, ctx):
        _fake_user_ops(self, None)
        plugin = FakePlugin()
        service = user_mod.UserService(ctx, plugin=plugin)
        service.create_user("grok", yes=True)
        service.add_key("grok", FIXTURE_KEY, "bot:grok", yes=True)
        return service, plugin

    def test_rotate_with_generated_key(self):
        ctx = make_ctx()
        service, plugin = self._service_with_key(ctx)
        plugin.generated_key = KEY2_LINE
        plugin.generated_fp = KEY2_FP
        result = service.rotate_user_key("grok", generate_key=True,
                                         yes=True)
        self.assertEqual(result["old"], FIXTURE_FP)
        self.assertEqual(result["new"], KEY2_FP)
        self.assertIsNotNone(result["staged_key_path"])
        section = ssh_keys.load_ssh_section(ctx)
        record = section.find_user("grok")
        self.assertEqual(
            [k.status for k in record.keys if k.fingerprint == FIXTURE_FP],
            ["revoked"])
        self.assertEqual(
            [k.status for k in record.keys if k.fingerprint == KEY2_FP],
            ["active"])

    def test_rotate_refuses_foreign_old_key(self):
        ctx = make_ctx()
        _fake_user_ops(self, None)
        plugin = FakePlugin()
        service = user_mod.UserService(ctx, plugin=plugin)
        service.create_user("grok", yes=True)
        section = ssh_keys.load_ssh_section(ctx)
        record = section.find_user("grok")
        record.keys.append(_key_record(FIXTURE_FP, added_by="external"))
        record.key_count = 1
        ssh_keys.save_ssh_section(ctx, section)
        with self.assertRaises(ValidationError):
            service.rotate_user_key("grok", old_fingerprint=FIXTURE_FP,
                                    new_key_line=KEY2_LINE, yes=True)

    def _staged(self, ctx, backup_name, comment):
        """在 broker 的 root 独占状态目录里放一对 staging 密钥。"""
        broker = _BROKERS.get(str(ctx.root))
        if broker is None:
            broker = _BROKERS[str(ctx.root)] = brokerkit.InProcessBroker(ctx)
        with broker.state.key_dir(backup_name) as key_dir:
            key_dir.create_file("id_ed25519",
                                b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n",
                                0o600)
            key_dir.create_file(
                "id_ed25519.pub",
                (FIXTURE_KEY.replace("airctl-phase2-fixture", comment)
                 + "\n").encode("utf-8"), 0o600)
        return Path(broker.state.display_path("keys", backup_name))

    def _service(self, ctx):
        plugin = ssh_plugin_mod.SshAuthPlugin()
        patcher = mock.patch.object(
            ssh_plugin_mod.broker_client, "request",
            side_effect=lambda _c, action, payload: _dispatch(
                ctx, {"action": action, "payload": dict(payload)}))
        patcher.start()
        self.addCleanup(patcher.stop)
        return user_mod.UserService(ctx, plugin=plugin)

    def test_cleanup_staged_key(self):
        ctx = make_ctx()
        backup_name = "2026-12-11-000000-ssh-keys-keygen-alice"
        key_dir = self._staged(ctx, backup_name, "alice@aircreach")
        result = self._service(ctx).cleanup_staged_key("alice", backup_name,
                                                       yes=True)
        self.assertEqual(len(result["deleted"]), 2)
        self.assertEqual(result["fingerprint"], FIXTURE_FP)
        self.assertFalse((key_dir / "id_ed25519").exists())

    def test_cleanup_refuses_wrong_comment(self):
        ctx = make_ctx()
        backup_name = "2026-12-11-000000-ssh-keys-keygen-alice"
        key_dir = self._staged(ctx, backup_name, "mallory@aircreach")
        with self.assertRaises(ValidationError):
            self._service(ctx).cleanup_staged_key("alice", backup_name, yes=True)
        self.assertTrue((key_dir / "id_ed25519").exists())


# ---------------------------------------------------------------------------
# L4：bot 别名只调通用 L3 操作；审计接线；低层无 bot 标识扫描
# ---------------------------------------------------------------------------

class FakeUserService:
    """录调用的 UserService 替身：bot 别名只能调这些通用方法。"""

    GENERIC_METHODS = {
        "load_user_groups", "create_group", "create_user",
        "add_group_member", "remove_group_member", "list_users",
        "show_user", "set_user_shell", "delete_user", "rotate_user_key",
        "cleanup_staged_key", "add_key", "generate_keypair",
    }

    def __init__(self, ctx, plugin=None):
        self.ctx = ctx
        self.calls = []
        self._groups = user_domain.UserGroupsSection(groups=[])

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)

        def _call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            if name == "load_user_groups":
                return self._groups
            if name in ("create_group", "create_user", "add_group_member",
                        "remove_group_member", "set_user_shell",
                        "delete_user", "rotate_user_key",
                        "cleanup_staged_key", "add_key"):
                return {}
            if name == "generate_keypair":
                return {"public_key": FIXTURE_KEY,
                        "fingerprint": FIXTURE_FP,
                        "path": "/aircreach/backups/x/id_ed25519",
                        "backup_name": "x"}
            if name == "list_users":
                return ["== 登录用户 =="]
            if name == "show_user":
                return {"user": {"name": args[0] if args else ""}}
            return None

        return _call


class TestBotAliasCallsOnlyGenericOps(unittest.TestCase):
    def _run_bot(self, argv):
        from airctl_pkg.interfaces import cli as cli_mod
        ctx = make_ctx()
        fake = FakeUserService(ctx)
        with mock.patch.object(user_mod, "UserService",
                               return_value=fake):
            parser = cli_mod._build_parser(ctx)
            args = parser.parse_args(argv)
            code = args.fn(args)
        return ctx, fake, code

    def test_bot_add_composes_generic_ops(self):
        ctx, fake, code = self._run_bot(
            ["bot", "add", "--name", "grok", "--generate-key", "--yes"])
        self.assertEqual(code, 0)
        called = [name for name, _a, _k in fake.calls]
        self.assertIn("create_group", called)
        self.assertIn("create_user", called)
        self.assertIn("add_group_member", called)
        self.assertIn("generate_keypair", called)
        self.assertIn("add_key", called)
        # 只调通用方法，没有 bot 专属的 L3 方法。
        self.assertTrue(set(called) <= FakeUserService.GENERIC_METHODS)
        create_user = next(k for n, _a, k in fake.calls
                           if n == "create_user")
        self.assertEqual(create_user.get("policy"), "bot 用户：仅密钥登录，"
                         "无 sudo、无 docker，仅限自家目录。")
        _name, member_args, member_kwargs = next(
            (n, a, k) for n, a, k in fake.calls
            if n == "add_group_member")
        self.assertTrue(member_kwargs.get("group") == "bots"
                        or (member_args and member_args[0] == "bots"))

    def test_bot_add_with_pubkey_skips_generate(self):
        ctx, fake, code = self._run_bot(
            ["bot", "add", "--name", "cue", "--pubkey", FIXTURE_KEY,
             "--yes"])
        called = [name for name, _a, _k in fake.calls]
        self.assertNotIn("generate_keypair", called)
        self.assertIn("add_key", called)

    def test_bot_list_show_disable_remove_rotate(self):
        for argv, wanted in (
                (["bot", "list"], "list_users"),
                (["bot", "show", "grok"], "show_user"),
                (["bot", "disable", "grok", "--yes"], "set_user_shell"),
                (["bot", "enable", "grok", "--yes"], "set_user_shell"),
                (["bot", "remove", "grok", "--yes"], "delete_user"),
                (["bot", "rotate", "grok", "--generate-key", "--yes"],
                 "rotate_user_key")):
            with self.subTest(argv=argv):
                ctx, fake, code = self._run_bot(argv)
                called = [name for name, _a, _k in fake.calls]
                self.assertIn(wanted, called)
                self.assertTrue(set(called)
                                <= FakeUserService.GENERIC_METHODS)

    def test_user_commands_parse(self):
        from airctl_pkg.interfaces import cli as cli_mod
        ctx = make_ctx()
        parser = cli_mod._build_parser(ctx)
        args = parser.parse_args(
            ["user", "add", "--name", "grok", "--group", "bots",
             "--generate-key", "--yes"])
        self.assertEqual(args.user_action, "add")
        self.assertEqual(args.name, "grok")
        args = parser.parse_args(
            ["user", "group", "add-member", "--group", "bots",
             "--user", "grok", "--yes"])
        self.assertEqual(args.user_group_action, "add-member")
        self.assertEqual(args.group, "bots")


class TestAuditBoundaryUserGroup(unittest.TestCase):
    def test_user_and_bot_paths(self):
        cases = [
            (SimpleNamespace(cmd="user", user_action="add", name="grok"),
             ("user.create", "grok", "user")),
            (SimpleNamespace(cmd="user", user_action="remove",
                             name="grok"),
             ("user.delete", "grok", "user")),
            (SimpleNamespace(cmd="user", user_action="disable",
                             name="grok"),
             ("user.set_shell", "grok", "user")),
            (SimpleNamespace(cmd="user", user_action="group",
                             user_group_action="add-member",
                             group="bots", user="grok"),
             ("user.group_member_add", "bots", "group")),
            (SimpleNamespace(cmd="bot", bot_action="add", name="grok"),
             ("user.create", "grok", "user")),
            (SimpleNamespace(cmd="bot", bot_action="rotate", name="grok"),
             ("ssh.key_rotate", "grok", "user")),
        ]
        for args, wanted in cases:
            with self.subTest(args=args):
                action = audit_boundary.audit_action_for_args(args)
                self.assertIsNotNone(action)
                self.assertEqual(
                    (action.action, action.subject, action.subject_type),
                    wanted)

    def test_read_commands_not_audited(self):
        args = SimpleNamespace(cmd="user", user_action="list", group=None)
        self.assertIsNone(audit_boundary.audit_action_for_args(args))
        args = SimpleNamespace(cmd="bot", bot_action="list")
        self.assertIsNone(audit_boundary.audit_action_for_args(args))


class TestNoBotModuleInLowLayers(unittest.TestCase):
    """纠正的硬性守卫：L0/L1/L2/L3 里没有 bot 模块/类/函数。

    "bot" 这个词可以出现在注释与文档里（解释为什么没有 bot 模块），
    但不能出现 bot 专属的标识：文件名、类名、函数名、模块导入，
    以及 L3 硬编码 bots 组的操作。
    """

    LOW_DIRS = ("domain", "platform", "plugins", "services")

    def _low_py_files(self):
        base = Path(__file__).resolve().parent.parent / "airctl_pkg"
        files = []
        for sub in self.LOW_DIRS:
            files.extend((base / sub).rglob("*.py"))
        return files

    def test_no_bot_files_classes_or_functions(self):
        base = Path(__file__).resolve().parent.parent / "airctl_pkg"
        bot_files = [p for p in base.rglob("*bot*")
                     if p.suffix == ".py"]
        self.assertEqual(bot_files, [])
        ident = re.compile(r"(def|class)\s+\w*[Bb]ot\w*")
        bad_import = re.compile(r"from\s+[\w.]*bot|import\s+[\w.]*bot")
        for path in self._low_py_files():
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                ident.search(text),
                f"{path} 里有 bot 专属的函数/类")
            self.assertIsNone(
                bad_import.search(text),
                f"{path} 里 import 了 bot 模块")
            for marker in ("BotRecord", "BotService", "bot_add",
                           "bot_user"):
                self.assertNotIn(marker, text, f"{path} 里有 {marker}")

    def test_l3_never_hardcodes_bots_group(self):
        base = Path(__file__).resolve().parent.parent / "airctl_pkg"
        user_service = (base / "services" / "user.py").read_text(
            encoding="utf-8")
        self.assertNotRegex(user_service, r"""\(\s*["']bots["']""")
        self.assertNotIn('"bots"', user_service)
        self.assertNotIn("'bots'", user_service)


if __name__ == "__main__":
    unittest.main()
