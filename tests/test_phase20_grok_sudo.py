"""Phase 20：给 grok ubuntu 同款免密 sudo（sudo 组 + 免密行）。

ubuntu 的 sudo 是两部分（2026-12-11 线上实测）：
- sudo 组成员（/etc/sudoers 的 %sudo 行，给的是须密码的 sudo）；
- /etc/sudoers.d/90-cloud-init-users 里的
  `ubuntu ALL=(ALL) NOPASSWD:ALL`（cloud-init 创建）。
只进组不授免密行，grok 没密码、根本用不上 sudo；只授免密行
不进组，`id grok` 就和 ubuntu 对不上。“跟 ubuntu 一样”必须
两部分都有，且免密行须与 ubuntu 的行同形（只换用户名）。

本文件测：
- L2：免密行同形、sudo_grant 记录 round-trip、保留组仍拒绝；
- RBAC：user.grant_sudo 缺 confirm_sudo 断言拒绝，带上放行；
- L1：特权 helper 的 user.grant_sudo / user.revoke_sudo（argv
  固定、无 shell、visudo -cf 先验再落盘、失败回滚、校验）；
- L3：UserService 的 grant_sudo / revoke_sudo（确认、保留用户、
  清单记录、show/list 的 sudo 显示）；
- L4：CLI 解析与审计接线（授/收都审成 user 动作）。

私钥、密码、token 一律不在测试里出现。
"""
import grp
import os
import pwd
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.audit import boundary as audit_boundary  # noqa: E402
from airctl_pkg.domain import rbac as rbac_domain  # noqa: E402
from airctl_pkg.domain import user as user_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PermissionBoundaryError, ValidationError)
from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.platform import privileged_ops  # noqa: E402
from airctl_pkg.services import ssh_keys  # noqa: E402
from airctl_pkg.services import user as user_mod  # noqa: E402

# 线上实测的 ubuntu 免密行（/etc/sudoers.d/90-cloud-init-users，
# 2026-12-11）：冒号后无空格。grok 的行必须只换用户名、其余逐字相同。
UBUNTU_LIVE_LINE = "ubuntu ALL=(ALL) NOPASSWD:ALL"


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
    """一块假的 passwd/group/shadow/sudoers：usermod/gpasswd/visudo/
    sudo -l 只改这块假状态，不碰真实系统（测试以 root 跑，必须这样）。

    sudoers 文件本身是真的——helper 在测试 patch 的临时目录里做
    mkstemp / rename / read_bytes；fake 的 `sudo -l` 读那个目录里
    的真文件来决定输出。
    """

    def __init__(self, sudoers_dir):
        self.sudoers_dir = Path(sudoers_dir)
        self.users = {
            "grok": {"uid": 1003, "gid": 1004, "home": "/home/grok",
                     "shell": "/bin/bash", "locked": True,
                     "groups": ["grok"]},
            "cue": {"uid": 1004, "gid": 1005, "home": "/home/cue",
                    "shell": "/bin/bash", "locked": True,
                    "groups": ["cue"]},
            "daemon": {"uid": 1, "gid": 1, "home": "/usr/sbin",
                       "shell": "/usr/sbin/nologin", "locked": True,
                       "groups": ["daemon"]},
        }
        self.groups = {
            "sudo": {"gid": 27, "members": []},
            "ops": {"gid": 1002, "members": []},
            "grok": {"gid": 1004, "members": []},
            "cue": {"gid": 1005, "members": []},
            "daemon": {"gid": 1, "members": []},
        }
        self.visudo_fail = False
        # 打开时 sudo -l 恒显示 NOPASSWD（模拟别处另有免密行）。
        self.extra_nopasswd = False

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

    def _sudo_l_output(self, name):
        member = name in self.groups["sudo"]["members"]
        sudoers_file = self.sudoers_dir / f"airctl-{name}"
        has_line = False
        if sudoers_file.is_file():
            has_line = "NOPASSWD:ALL" in sudoers_file.read_text(
                encoding="utf-8")
        if self.extra_nopasswd:
            has_line = True
        lines = ["Matching Defaults entries for "
                 f"{name} on aircreach-tokyo-server:",
                 "    env_reset, mail_badpass, use_pty", "",
                 f"User {name} may run the following commands on "
                 "aircreach-tokyo-server:"]
        # 免密行不依赖组成员身份：per-user sudoers 规则对非成员也生效。
        if has_line:
            lines.append("    (ALL) NOPASSWD: ALL")
        elif member:
            lines.append("    (ALL : ALL) ALL")
        else:
            lines.append("    (ops) NOPASSWD: /aircreach/.system/airctl/airctl")
        return "\n".join(lines) + "\n"

    def run(self, argv, **kwargs):
        cmd = argv[0]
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
                group, user = argv[2], argv[3]
                if user not in self.groups[group]["members"]:
                    self.groups[group]["members"].append(user)
                if group not in self.users[user]["groups"]:
                    self.users[user]["groups"].append(group)
            return _completed("", 0)
        if cmd == "gpasswd":
            user, group = argv[2], argv[3]
            self.groups[group]["members"] = [
                m for m in self.groups[group]["members"] if m != user]
            self.users[user]["groups"] = [
                g for g in self.users[user]["groups"] if g != group]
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
        if cmd == "visudo":
            return _completed("", 1 if self.visudo_fail else 0)
        if cmd == "sudo":
            # sudo -l -U <name>
            return _completed(self._sudo_l_output(argv[-1]), 0)
        raise AssertionError(f"unexpected shell call: {argv}")


def _patch_fake_system(test_case, fake, sudoers_dir):
    """把 helper 用的 pwd/grp/spwd/shell/sudoers 目录全接到 fake 上。"""
    patchers = [
        mock.patch.object(privileged_ops.pwd, "getpwnam",
                          side_effect=fake.getpwnam),
        mock.patch.object(privileged_ops.grp, "getgrnam",
                          side_effect=fake.getgrnam),
        mock.patch("spwd.getspnam", side_effect=fake.getspnam),
        mock.patch.object(privileged_ops.shell, "run",
                          side_effect=fake.run),
        mock.patch.object(privileged_ops.os, "chown", return_value=None),
        mock.patch.object(privileged_ops, "_SUDOERS_DIR",
                          Path(sudoers_dir)),
    ]
    for patcher in patchers:
        patcher.start()
    test_case.addCleanup(lambda: [p.stop() for p in patchers])
    return fake


def _dispatch(ctx, request, actor="ops"):
    with mock.patch.dict(os.environ, {"SUDO_USER": actor}):
        return privileged_ops.dispatch_in_process(ctx, request)


def _seed_ssh_section(ctx, users):
    section = user_domain.UserSection(users=list(users), sshd={})
    manifest_mod.save_ssh_section(ctx, section.as_dict())
    return section


def _user_record(name, uid=1003, login_allowed=True,
                 shell="/bin/bash"):
    return user_domain.UserRecord(
        name=name, uid=uid, home=f"/home/{name}", shell=shell,
        managed=True, login_allowed=login_allowed,
        policy="test", keys=[], key_count=0)


class FakePlugin:
    """show_user 只要 list_credentials（本测试里无密钥）。"""

    def list_credentials(self, ctx, user):
        return []


def _fake_user_ops(test_case, sudoers_dir):
    """把 platform/users.py 的特权客户端接到 fake helper 上。"""
    fake = FakeSystem(sudoers_dir)
    mapping = {
        "grant_sudo": lambda ctx, name: (
            _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                "name": name, "confirm_sudo": True,
                "root": str(ctx.root)}})),
        "revoke_sudo": lambda ctx, name: (
            _dispatch(ctx, {"action": "user.revoke_sudo", "payload": {
                "name": name, "root": str(ctx.root)}})),
    }
    patchers = []
    for attr, fn in mapping.items():
        patcher = mock.patch.object(user_mod.user_ops, attr,
                                    side_effect=fn)
        patcher.start()
        patchers.append(patcher)
    test_case.addCleanup(lambda: [p.stop() for p in patchers])
    _patch_fake_system(test_case, fake, sudoers_dir)
    return fake


# ---------------------------------------------------------------------------
# L2：免密行同形 + sudo_grant 记录
# ---------------------------------------------------------------------------

class TestSudoersLineParity(unittest.TestCase):
    def test_grok_line_matches_ubuntu_line_modulo_name(self):
        # 与 ubuntu 的线上实测行逐字同形，只换用户名。
        self.assertEqual(
            user_domain.sudoers_nopasswd_line("grok"),
            UBUNTU_LIVE_LINE.replace("ubuntu", "grok"))
        self.assertEqual(
            user_domain.sudoers_nopasswd_line("cue"),
            "cue ALL=(ALL) NOPASSWD:ALL")

    def test_bad_name_rejected(self):
        for name in ("Grok", "grok bot", "grok;rm", ""):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                user_domain.sudoers_nopasswd_line(name)

    def test_sudoers_file_name_has_no_dot(self):
        # sudoers.d 会跳过含点号的文件名。
        self.assertEqual(user_domain.sudoers_file_name("grok"),
                         "airctl-grok")
        self.assertNotIn(".", user_domain.sudoers_file_name("grok"))


class TestSudoGrantRecord(unittest.TestCase):
    def test_round_trip(self):
        grant = {"granted": True,
                 "granted_at": "2026-12-11T07:00:00+00:00",
                 "granted_by": "airctl",
                 "mechanism": "sudo 组 + /etc/sudoers.d/airctl-grok",
                 "sudoers_file": "/etc/sudoers.d/airctl-grok"}
        record = _user_record("grok")
        record.sudo_grant = dict(grant)
        back = user_domain.UserRecord.from_dict(record.as_dict())
        self.assertEqual(back.sudo_grant, grant)

    def test_absent_by_default_and_not_written(self):
        record = _user_record("grok")
        self.assertIsNone(record.sudo_grant)
        self.assertNotIn("sudo_grant", record.as_dict())
        back = user_domain.UserRecord.from_dict(record.as_dict())
        self.assertIsNone(back.sudo_grant)

    def test_bad_grant_rejected(self):
        for bad in ({"granted": False}, {"granted": True, "evil": 1},
                    "yes", {"granted": "true"}):
            with self.subTest(bad=bad), \
                    self.assertRaises(ValidationError):
                user_domain.validate_sudo_grant(bad)

    def test_reserved_groups_still_refused(self):
        # 通用组守卫没动：sudo / docker / adm 仍不能建组、不能加人。
        for name in ("sudo", "docker", "adm"):
            with self.subTest(name=name), \
                    self.assertRaises(ValidationError):
                user_domain.validate_group_name(name)


# ---------------------------------------------------------------------------
# RBAC：user.grant_sudo 的 confirm_sudo 断言
# ---------------------------------------------------------------------------

class TestRbacConfirmSudo(unittest.TestCase):
    def test_grant_without_assertion_refused(self):
        allowed, reason = rbac_domain.authorize(
            "ops", "user.grant_sudo", "grok", {})
        self.assertFalse(allowed)
        self.assertIn("confirm_sudo", reason)

    def test_grant_with_assertion_allowed(self):
        allowed, _ = rbac_domain.authorize(
            "ops", "user.grant_sudo", "grok", {"confirm_sudo": True})
        self.assertTrue(allowed)

    def test_grant_false_assertion_refused(self):
        allowed, _ = rbac_domain.authorize(
            "ops", "user.grant_sudo", "grok", {"confirm_sudo": False})
        self.assertFalse(allowed)

    def test_unknown_actor_refused_even_with_assertion(self):
        allowed, _ = rbac_domain.authorize(
            "nobody", "user.grant_sudo", "grok", {"confirm_sudo": True})
        self.assertFalse(allowed)

    def test_subject_is_user_name(self):
        self.assertEqual(
            rbac_domain.subject_for("user.grant_sudo", {"name": "grok"}),
            "grok")
        self.assertIsNone(
            rbac_domain.subject_for("user.grant_sudo", {}))

    def test_confirm_root_message_unchanged(self):
        allowed, reason = rbac_domain.authorize(
            "ops", "ssh.authorized_keys", "root", {})
        self.assertFalse(allowed)
        self.assertIn("confirm_root", reason)


# ---------------------------------------------------------------------------
# L1：特权 helper——user.grant_sudo / user.revoke_sudo
# ---------------------------------------------------------------------------

class TestPrivilegedGrantSudo(unittest.TestCase):
    def test_grant_happy_path_exact_argv_and_file(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            _patch_fake_system(self, fake, tmp)
            with mock.patch.object(privileged_ops.shell, "run",
                                  side_effect=fake.run) as run_mock:
                result = _dispatch(ctx, {
                    "action": "user.grant_sudo", "payload": {
                        "name": "grok", "confirm_sudo": True,
                        "root": str(ctx.root)}})
            self.assertTrue(result["member"])
            self.assertTrue(result["changed"])
            self.assertEqual(result["sudoers_file"],
                             str(Path(tmp) / "airctl-grok"))
            self.assertIn("sudo", result["groups"])
            self.assertIn("NOPASSWD: ALL", result["sudo_l"])
            argv_calls = [call.args[0] for call in run_mock.call_args_list]
            self.assertIn(["usermod", "-aG", "sudo", "grok"], argv_calls)
            self.assertIn(["sudo", "-l", "-U", "grok"], argv_calls)
            self.assertIn(["visudo", "-c"], argv_calls)
            visudo_cf = [a for a in argv_calls
                         if a[:2] == ["visudo", "-cf"]]
            self.assertEqual(len(visudo_cf), 1)
            # sudoers 文件内容逐字正确，0440。
            written = (Path(tmp) / "airctl-grok").read_text(
                encoding="utf-8")
            self.assertEqual(
                written,
                "# airctl managed: passwordless sudo for grok "
                "(Phase 20, user decision 2026-12-11)\n"
                "grok ALL=(ALL) NOPASSWD:ALL\n")
            mode = (Path(tmp) / "airctl-grok").stat().st_mode & 0o777
            self.assertEqual(mode, 0o440)
            # fake 的系统状态也同步了。
            self.assertIn("grok", fake.groups["sudo"]["members"])
            self.assertIn("sudo", fake.users["grok"]["groups"])

    def test_grant_idempotent_second_time(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            _patch_fake_system(self, fake, tmp)
            _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                "name": "grok", "confirm_sudo": True,
                "root": str(ctx.root)}})
            result = _dispatch(ctx, {"action": "user.grant_sudo",
                                     "payload": {
                                         "name": "grok",
                                         "confirm_sudo": True,
                                         "root": str(ctx.root)}})
            self.assertFalse(result["changed"])
            self.assertTrue(result["member"])

    def test_grant_member_only_writes_file(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            fake.groups["sudo"]["members"].append("grok")
            fake.users["grok"]["groups"].append("sudo")
            _patch_fake_system(self, fake, tmp)
            with mock.patch.object(privileged_ops.shell, "run",
                                  side_effect=fake.run) as run_mock:
                result = _dispatch(ctx, {
                    "action": "user.grant_sudo", "payload": {
                        "name": "grok", "confirm_sudo": True,
                        "root": str(ctx.root)}})
            self.assertTrue(result["changed"])
            argv_calls = [call.args[0] for call in run_mock.call_args_list]
            self.assertNotIn(["usermod", "-aG", "sudo", "grok"],
                             argv_calls)

    def test_grant_without_confirm_refused_by_rbac(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(PermissionBoundaryError) as caught:
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "grok", "root": str(ctx.root)}})
            self.assertIn("confirm_sudo", str(caught.exception))
            with self.assertRaises(PermissionBoundaryError):
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "grok", "confirm_sudo": False,
                    "root": str(ctx.root)}})

    def test_grant_unknown_actor_refused(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(PermissionBoundaryError):
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "grok", "confirm_sudo": True,
                    "root": str(ctx.root)}}, actor="nobody")

    def test_grant_reserved_users_refused(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            for name in ("root", "ubuntu", "opc", "ops"):
                with self.subTest(name=name), self.assertRaises(
                        PermissionBoundaryError):
                    _dispatch(ctx, {"action": "user.grant_sudo",
                                    "payload": {
                                        "name": name, "confirm_sudo": True,
                                        "root": str(ctx.root)}})

    def test_grant_unknown_user_refused(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "ghost", "confirm_sudo": True,
                    "root": str(ctx.root)}})

    def test_grant_system_user_refused(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(PermissionBoundaryError):
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "daemon", "confirm_sudo": True,
                    "root": str(ctx.root)}})

    def test_grant_visudo_failure_rolls_back(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            fake.visudo_fail = True
            _patch_fake_system(self, fake, tmp)
            with self.assertRaises(ValidationError):
                _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
                    "name": "grok", "confirm_sudo": True,
                    "root": str(ctx.root)}})
            # 回滚干净：组里没人，文件没留下。
            self.assertNotIn("grok", fake.groups["sudo"]["members"])
            self.assertNotIn("sudo", fake.users["grok"]["groups"])
            self.assertFalse((Path(tmp) / "airctl-grok").exists())

    def test_group_add_member_still_refuses_sudo(self):
        # defense in depth 没动：通用加组仍拒绝 sudo。
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(PermissionBoundaryError):
                _dispatch(ctx, {"action": "group.add_member", "payload": {
                    "group": "sudo", "user": "grok",
                    "root": str(ctx.root)}})


class TestPrivilegedRevokeSudo(unittest.TestCase):
    def _grant(self, ctx, tmp):
        return _dispatch(ctx, {"action": "user.grant_sudo", "payload": {
            "name": "grok", "confirm_sudo": True,
            "root": str(ctx.root)}})

    def test_revoke_happy_path(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            _patch_fake_system(self, fake, tmp)
            self._grant(ctx, tmp)
            with mock.patch.object(privileged_ops.shell, "run",
                                  side_effect=fake.run) as run_mock:
                result = _dispatch(ctx, {
                    "action": "user.revoke_sudo", "payload": {
                        "name": "grok", "root": str(ctx.root)}})
            self.assertFalse(result["member"])
            self.assertTrue(result["changed"])
            self.assertNotIn("sudo", result["groups"])
            self.assertNotIn("NOPASSWD: ALL", result["sudo_l"])
            self.assertFalse((Path(tmp) / "airctl-grok").exists())
            argv_calls = [call.args[0] for call in run_mock.call_args_list]
            self.assertIn(["gpasswd", "-d", "grok", "sudo"], argv_calls)
            self.assertIn(["visudo", "-c"], argv_calls)

    def test_revoke_not_granted_is_noop(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            result = _dispatch(ctx, {"action": "user.revoke_sudo",
                                     "payload": {
                                         "name": "grok",
                                         "root": str(ctx.root)}})
            self.assertFalse(result["changed"])
            self.assertFalse(result["member"])

    def test_revoke_reserved_refused(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            _patch_fake_system(self, FakeSystem(tmp), tmp)
            with self.assertRaises(PermissionBoundaryError):
                _dispatch(ctx, {"action": "user.revoke_sudo", "payload": {
                    "name": "ubuntu", "root": str(ctx.root)}})

    def test_revoke_fails_when_other_nopasswd_line_exists(self):
        # 别处另有免密行时，收完校验失败、不假装收干净。
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(tmp)
            _patch_fake_system(self, fake, tmp)
            self._grant(ctx, tmp)
            fake.extra_nopasswd = True
            with self.assertRaises(ValidationError) as caught:
                _dispatch(ctx, {"action": "user.revoke_sudo", "payload": {
                    "name": "grok", "root": str(ctx.root)}})
            self.assertIn("NOPASSWD: ALL", str(caught.exception))


# ---------------------------------------------------------------------------
# L3：UserService 的 grant_sudo / revoke_sudo
# ---------------------------------------------------------------------------

class TestUserServiceGrantSudo(unittest.TestCase):
    def _service(self, ctx, tmp):
        _fake_user_ops(self, tmp)
        return user_mod.UserService(ctx, plugin=FakePlugin())

    def test_grant_writes_manifest_record(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("grok"),
                                _user_record("cue", uid=1004)])
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(ctx, tmp)
            result = service.grant_sudo("grok", yes=True,
                                        confirm_sudo=True)
        self.assertTrue(result["sudo_granted"])
        self.assertTrue(result["changed"])
        section = ssh_keys.load_ssh_section(ctx)
        record = section.find_user("grok")
        self.assertIsNotNone(record.sudo_grant)
        self.assertEqual(record.sudo_grant["granted_by"], "airctl")
        self.assertIn("airctl-grok",
                      record.sudo_grant["sudoers_file"])
        # cue 没动。
        self.assertIsNone(section.find_user("cue").sudo_grant)

    def test_grant_without_confirm_refused(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("grok")])
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(ctx, tmp)
            with self.assertRaises(ValidationError) as caught:
                service.grant_sudo("grok", yes=True, confirm_sudo=False)
            self.assertIn("--confirm-sudo", str(caught.exception))
            section = ssh_keys.load_ssh_section(ctx)
            self.assertIsNone(section.find_user("grok").sudo_grant)

    def test_grant_reserved_refused(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("grok")])
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(ctx, tmp)
            for name in ("ubuntu", "ops", "root", "opc"):
                with self.subTest(name=name), self.assertRaises(
                        ValidationError):
                    service.grant_sudo(name, yes=True, confirm_sudo=True)

    def test_grant_unknown_and_nologin_refused(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [
            _user_record("grok"),
            _user_record("sleepy", uid=1005, login_allowed=False,
                         shell="/usr/sbin/nologin")])
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(ctx, tmp)
            with self.assertRaises(ValidationError):
                service.grant_sudo("ghost", yes=True, confirm_sudo=True)
            with self.assertRaises(ValidationError):
                service.grant_sudo("sleepy", yes=True, confirm_sudo=True)

    def test_revoke_clears_manifest_record(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("grok")])
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(ctx, tmp)
            service.grant_sudo("grok", yes=True, confirm_sudo=True)
            result = service.revoke_sudo("grok", yes=True)
        self.assertFalse(result["sudo_granted"])
        section = ssh_keys.load_ssh_section(ctx)
        self.assertIsNone(section.find_user("grok").sudo_grant)

    def test_list_and_show_display_sudo(self):
        ctx = make_ctx()
        _seed_ssh_section(ctx, [_user_record("grok"),
                                _user_record("cue", uid=1004)])
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_user_ops(self, tmp)
            service = user_mod.UserService(ctx, plugin=FakePlugin())
            service.grant_sudo("grok", yes=True, confirm_sudo=True)
            lines = service.list_users()
            grok_line = [l for l in lines if l.startswith("- grok")][0]
            cue_line = [l for l in lines if l.startswith("- cue")][0]
            self.assertIn("免密 sudo", grok_line)
            self.assertNotIn("免密 sudo", cue_line)
            # show_user 的 live 组：fake 的 grp.getgrall 须接 fake。
            fake_groups = [
                grp.struct_group((g, "x", info["gid"],
                                  list(info["members"])))
                for g, info in fake.groups.items()]
            with mock.patch("grp.getgrall", return_value=fake_groups):
                shown = service.show_user("grok")
            self.assertTrue(shown["live_sudo_member"])
            self.assertIn("sudo", shown["live_groups"])
            self.assertIsNotNone(shown["user"]["sudo_grant"])


# ---------------------------------------------------------------------------
# L4：CLI 解析与审计接线
# ---------------------------------------------------------------------------

class TestCliGrantSudo(unittest.TestCase):
    def _parse(self, argv):
        from airctl_pkg.interfaces import cli as cli_mod
        ctx = make_ctx()
        parser = cli_mod._build_parser(ctx)
        return parser.parse_args(argv)

    def test_parse_grant_sudo(self):
        args = self._parse(["user", "grant-sudo", "grok",
                            "--confirm-sudo", "--yes"])
        self.assertEqual(args.user_action, "grant-sudo")
        self.assertEqual(args.name, "grok")
        self.assertTrue(args.confirm_sudo)
        self.assertTrue(args.yes)

    def test_parse_revoke_sudo(self):
        args = self._parse(["user", "revoke-sudo", "grok", "--yes"])
        self.assertEqual(args.user_action, "revoke-sudo")
        self.assertEqual(args.name, "grok")

    def test_parse_grant_sudo_confirm_defaults_false(self):
        args = self._parse(["user", "grant-sudo", "grok"])
        self.assertFalse(args.confirm_sudo)

    def test_audit_wiring(self):
        grant = audit_boundary.audit_action_for_args(
            type("A", (), {"cmd": "user", "user_action": "grant-sudo",
                           "name": "grok"})())
        self.assertEqual((grant.action, grant.subject_type, grant.subject),
                         ("user.sudo_grant", "user", "grok"))
        revoke = audit_boundary.audit_action_for_args(
            type("A", (), {"cmd": "user", "user_action": "revoke-sudo",
                           "name": "grok"})())
        self.assertEqual((revoke.action, revoke.subject_type,
                          revoke.subject),
                         ("user.sudo_revoke", "user", "grok"))

    def test_cmd_calls_service_with_confirm_flag(self):
        from airctl_pkg.interfaces import cli as cli_mod
        ctx = make_ctx()
        calls = []

        class FakeService:
            def grant_sudo(self, name, yes=False, confirm_sudo=False):
                calls.append((name, yes, confirm_sudo))

        with mock.patch.object(user_mod, "UserService",
                               return_value=FakeService()):
            args = self._parse(["user", "grant-sudo", "grok",
                                "--confirm-sudo", "--yes"])
            self.assertEqual(cli_mod.cmd_user_grant_sudo(ctx, args), 0)
        self.assertEqual(calls, [("grok", True, True)])

    def test_cmd_passes_confirm_false_through(self):
        # CLI 不替用户默认确认：没带 --confirm-sudo 就原样传 False，
        # 服务层拒绝——CLI 自己不补。
        from airctl_pkg.interfaces import cli as cli_mod
        ctx = make_ctx()
        calls = []

        class FakeService:
            def grant_sudo(self, name, yes=False, confirm_sudo=False):
                calls.append((name, yes, confirm_sudo))

        with mock.patch.object(user_mod, "UserService",
                               return_value=FakeService()):
            args = self._parse(["user", "grant-sudo", "grok", "--yes"])
            self.assertEqual(cli_mod.cmd_user_grant_sudo(ctx, args), 0)
        self.assertEqual(calls, [("grok", True, False)])


if __name__ == "__main__":
    unittest.main()
