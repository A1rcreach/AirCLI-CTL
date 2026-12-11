"""Phase 5：SSH 全用户模型的单元测试（纯函数，不需 root、不联网）。

改正 Phase 1-2 的“root / opc 已知但不管”：每个登录用户都有清单
记录（managed=True），区别只在 login_allowed / policy；origin
（airctl / user-paste / external）是 KEY 级别的来源，不是 USER
级别的排除。最后-key 保护是 PER USER 的，root 另有最严规则
（已验证替代密钥 + 显式确认）。

Fixture 公钥均为公开的测试密钥（与 Phase 2 测试同一批）：
- FIXTURE_KEY：本地 ssh-keygen 生成的 ed25519 测试 key。
- MUSE_KEY：设计文档里已公开的 Muse 公钥行，指纹已知。
私钥、密码、token 一律不在测试里出现。
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.platform import manifest_store as manifest_mod  # noqa: E402
from airctl_pkg.domain import ssh as ssh_domain
from airctl_pkg.domain import user as user_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402

FIXTURE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qD"
               "heyAmzLI8//NpmOsx3IN airctl-phase2-fixture")
FIXTURE_FP = "SHA256:hTaY1xjst1xtaH5AyjVsVzjOoreXOh9diz8xL219/U8"
MUSE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOKljA6/L2GJ5vCx4nmKDEG2v7"
            "TEAyEFqGmOGKa6Jw2R muse-aircreach-ubuntu")
MUSE_FP = "SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg"


def _key_record(fingerprint, status="active", name="test-key",
                public_key=""):
    return ssh_domain.SshKeyRecord(
        name=name, fingerprint=fingerprint, type="ssh-ed25519",
        comment=name, public_key=public_key,
        added_at="2026-12-10T00:00:00+00:00",
        added_by="airctl", purpose="test", status=status)


def _user_record(name, *keys, login_allowed=True, policy="",
                 managed=True):
    return user_domain.UserRecord(
        name=name, uid=0 if name == "root" else 1001,
        home="/root" if name == "root" else f"/home/{name}",
        shell="/bin/bash", managed=managed,
        login_allowed=login_allowed, policy=policy,
        keys=list(keys), key_count=len(keys))


def _live_user(name, fingerprints, dir_mode=0o700, file_mode=0o600):
    return ssh_domain.SshUser(
        name=name, uid=0 if name == "root" else 1001,
        home="/root" if name == "root" else f"/home/{name}",
        shell="/bin/bash", managed=True, ssh_dir_exists=True,
        ssh_dir_mode=dir_mode, authorized_keys_exists=True,
        authorized_keys_mode=file_mode,
        keys=[ssh_domain.SshKey(fingerprint=fp, type="ssh-ed25519",
                                comment="x") for fp in fingerprints])


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


class TestUserPolicyTable(unittest.TestCase):
    def test_four_known_users(self):
        ubuntu = user_domain.user_policy("ubuntu")
        self.assertTrue(ubuntu[0])
        ops = user_domain.user_policy("ops")
        self.assertFalse(ops[0])
        self.assertIn("Q2", ops[1])
        opc = user_domain.user_policy("opc")
        self.assertTrue(opc[0])
        self.assertIn("Q8", opc[1])
        root = user_domain.user_policy("root")
        self.assertTrue(root[0])
        self.assertIn("Q1", root[1])

    def test_unknown_user_defaults_to_login_allowed_pending_policy(self):
        allowed, policy = user_domain.user_policy("someone-new")
        self.assertTrue(allowed)
        self.assertIn("待用户确认", policy)


class TestUserRecordPolicyFields(unittest.TestCase):
    def test_round_trip_with_policy_fields(self):
        record = _user_record("root", _key_record(FIXTURE_FP),
                              login_allowed=True, policy="root policy")
        data = record.as_dict()
        self.assertTrue(data["login_allowed"])
        self.assertEqual(data["policy"], "root policy")
        restored = user_domain.UserRecord.from_dict(data)
        self.assertTrue(restored.login_allowed)
        self.assertEqual(restored.policy, "root policy")

    def test_old_record_without_policy_fields_loads_defaults(self):
        # Phase 2 的旧记录没有 login_allowed / policy：按默认值读，
        # 不是兼容层——新字段一律带默认值，老记录缺失时按默认值读。
        raw = {"name": "root", "uid": 0, "home": "/root",
               "shell": "/bin/bash", "managed": False, "keys": [],
               "key_count": 2, "note": ""}
        record = user_domain.UserRecord.from_dict(raw)
        self.assertTrue(record.login_allowed)
        self.assertEqual(record.policy, "")

    def test_ops_record_is_no_login(self):
        record = _user_record("ops", login_allowed=False,
                              policy="管理用户，不作 SSH 登录。")
        self.assertFalse(record.login_allowed)
        self.assertTrue(record.managed)


class TestPerUserLastKeyProtection(unittest.TestCase):
    def test_root_last_key_refused(self):
        user = _user_record("root", _key_record(FIXTURE_FP))
        ok, reason = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertFalse(ok)
        self.assertIn("唯一一把", reason)
        self.assertIn("root", reason)

    def test_ubuntu_last_key_refused_independently_of_root(self):
        # per user：ubuntu 只有一把 key 时拒绝，哪怕 root 有两把。
        ubuntu = _user_record("ubuntu", _key_record(FIXTURE_FP))
        root = _user_record("root", _key_record(FIXTURE_FP),
                            _key_record(MUSE_FP))
        self.assertFalse(ssh_domain.can_deactivate(ubuntu, FIXTURE_FP)[0])
        self.assertTrue(ssh_domain.can_deactivate(root, FIXTURE_FP)[0])

    def test_two_keys_can_deactivate_one(self):
        user = _user_record("root", _key_record(FIXTURE_FP),
                            _key_record(MUSE_FP))
        ok, _reason = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertTrue(ok)

    def test_unknown_fingerprint_refused(self):
        user = _user_record("root", _key_record(FIXTURE_FP))
        ok, _reason = ssh_domain.can_deactivate(user, MUSE_FP)
        self.assertFalse(ok)


class TestRootStrictRule(unittest.TestCase):
    def _root_two_keys(self):
        return _user_record("root", _key_record(FIXTURE_FP),
                            _key_record(MUSE_FP))

    def test_strict_requires_verified_replacement_in_live(self):
        user = self._root_two_keys()
        # live 里有另一把 key（已验证）→ 允许。
        ok, _ = ssh_domain.can_deactivate(
            user, FIXTURE_FP, live_fingerprints={MUSE_FP}, strict=True)
        self.assertTrue(ok)

    def test_strict_refuses_when_replacement_not_in_live(self):
        user = self._root_two_keys()
        # 另一把 key 只在清单里、live 文件里没有 → 拒绝。
        ok, reason = ssh_domain.can_deactivate(
            user, FIXTURE_FP, live_fingerprints=set(), strict=True)
        self.assertFalse(ok)
        self.assertIn("替代密钥", reason)

    def test_strict_refuses_when_live_not_given(self):
        user = self._root_two_keys()
        ok, reason = ssh_domain.can_deactivate(
            user, FIXTURE_FP, strict=True)
        self.assertFalse(ok)
        self.assertIn("替代密钥", reason)

    def test_strict_still_blocks_last_key(self):
        user = _user_record("root", _key_record(FIXTURE_FP))
        ok, reason = ssh_domain.can_deactivate(
            user, FIXTURE_FP, live_fingerprints={FIXTURE_FP}, strict=True)
        self.assertFalse(ok)
        self.assertIn("唯一一把", reason)

    def test_non_strict_does_not_need_live(self):
        user = self._root_two_keys()
        ok, _ = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertTrue(ok)


class TestDiffSshPerUser(unittest.TestCase):
    def test_unregistered_key_reported_for_root(self):
        live = [_live_user("root", [FIXTURE_FP]),
                _live_user("ubuntu", [MUSE_FP])]
        expected = {"root": {}, "ubuntu": {MUSE_FP: "active"}}
        drift = ssh_domain.diff_ssh(live, expected)
        kinds = [(item.kind, item.service) for item in drift]
        self.assertIn(("unregistered_key", "root"), kinds)
        self.assertNotIn(("unregistered_key", "ubuntu"), kinds)

    def test_missing_key_reported_for_opc(self):
        live = [_live_user("opc", []),
                _live_user("ubuntu", [MUSE_FP])]
        expected = {"opc": {FIXTURE_FP: "active"},
                    "ubuntu": {MUSE_FP: "active"}}
        drift = ssh_domain.diff_ssh(live, expected)
        kinds = [(item.kind, item.service) for item in drift]
        self.assertIn(("missing_key", "opc"), kinds)
        self.assertNotIn(("missing_key", "ubuntu"), kinds)

    def test_matching_keys_no_drift_for_all_users(self):
        live = [_live_user("root", [FIXTURE_FP, MUSE_FP]),
                _live_user("opc", [FIXTURE_FP]),
                _live_user("ubuntu", [MUSE_FP])]
        expected = {"root": {FIXTURE_FP: "active", MUSE_FP: "active"},
                    "opc": {FIXTURE_FP: "active"},
                    "ubuntu": {MUSE_FP: "active"}}
        self.assertEqual(ssh_domain.diff_ssh(live, expected), [])


class TestRootOpcSeeding(unittest.TestCase):
    def _stub_read_lines(self, lines_by_user):
        # Phase 7：种子读行走 AuthPlugin（read_key_lines），不再走
        # ssh_probe；这里给一个只返回固定行的 fake 插件。
        class FakeAuthPlugin:
            def read_key_lines(self, ctx, user):
                return list(lines_by_user.get(user, []))
        return FakeAuthPlugin()

    def test_seed_keys_from_live_root_external_origin(self):
        from airctl_pkg.services import ssh_keys
        record = _user_record("root")
        item = {"authorized_keys_exists": True}
        plugin = self._stub_read_lines(
            {"root": [FIXTURE_KEY, MUSE_KEY]})
        added = ssh_keys._seed_keys_from_live(None, record, item,
                                              plugin=plugin)
        self.assertEqual(len(added), 2)
        self.assertEqual(len(record.keys), 2)
        for key in record.keys:
            self.assertEqual(key.added_by, "external")
            self.assertEqual(key.status, "active")
        self.assertEqual({k.fingerprint for k in record.keys},
                         {FIXTURE_FP, MUSE_FP})

    def test_seed_keys_from_live_only_adds_missing(self):
        from airctl_pkg.services import ssh_keys
        record = _user_record("root", _key_record(
            FIXTURE_FP, public_key=FIXTURE_KEY))
        item = {"authorized_keys_exists": True}
        plugin = self._stub_read_lines(
            {"root": [FIXTURE_KEY, MUSE_KEY]})
        added = ssh_keys._seed_keys_from_live(None, record, item,
                                              plugin=plugin)
        self.assertEqual(added, ["muse-aircreach-ubuntu"])
        self.assertEqual(len(record.keys), 2)
        # 已有记录不动（added_by 保持 airctl，不被覆盖为 external）。
        existing = record.find_key(FIXTURE_FP)
        self.assertEqual(existing.added_by, "airctl")

    def test_render_round_trip_matches_live_fingerprints(self):
        # 渲染 → 解析 → 指纹一致：证明 root/opc 的全量重写路径
        # 与 live `ssh-keygen -l` 的口径一致（不写真实文件）。
        keys = [_key_record(FIXTURE_FP, public_key=FIXTURE_KEY,
                            name="airctl-phase5-fixture"),
                _key_record(MUSE_FP, public_key=MUSE_KEY,
                            name="muse-aircreach-ubuntu")]
        lines = ssh_domain.render_authorized_keys_lines(keys)
        parsed = [ssh_domain.parse_authorized_keys_line(line)
                  for line in lines]
        fps = {info["fingerprint"] for _disabled, info in parsed
               if info is not None}
        self.assertEqual(fps, {FIXTURE_FP, MUSE_FP})


class TestAdoptAllUsers(unittest.TestCase):
    def _old_section(self):
        return user_domain.UserSection(users=[
            user_domain.UserRecord(
                name="root", uid=0, home="/root", shell="/bin/bash",
                managed=False, keys=[], key_count=2, note=""),
            user_domain.UserRecord(
                name="opc", uid=1000, home="/home/opc", shell="/bin/sh",
                managed=False, keys=[], key_count=1, note=""),
            user_domain.UserRecord(
                name="ubuntu", uid=1001, home="/home/ubuntu",
                shell="/bin/bash", managed=True,
                keys=[_key_record(FIXTURE_FP, public_key=FIXTURE_KEY)],
                key_count=1, note=""),
            user_domain.UserRecord(
                name="ops", uid=1002, home="/aircreach", shell="/bin/bash",
                managed=False, keys=[], key_count=0, note="无 .ssh 目录"),
        ], sshd={"port": 22})

    def test_adopt_upgrades_old_section(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        manifest_mod.save_ssh_section(ctx, self._old_section().as_dict())
        snapshot = {
            "users": [
                {"name": "root", "uid": 0, "home": "/root",
                 "shell": "/bin/bash", "managed": True,
                 "authorized_keys_exists": True, "key_count": 2,
                 "note": ""},
                {"name": "opc", "uid": 1000, "home": "/home/opc",
                 "shell": "/bin/sh", "managed": True,
                 "authorized_keys_exists": True, "key_count": 1,
                 "note": ""},
                {"name": "ubuntu", "uid": 1001, "home": "/home/ubuntu",
                 "shell": "/bin/bash", "managed": True,
                 "authorized_keys_exists": True, "key_count": 1,
                 "note": ""},
                {"name": "ops", "uid": 1002, "home": "/aircreach",
                 "shell": "/bin/bash", "managed": True,
                 "authorized_keys_exists": False, "key_count": 0,
                 "note": "无 .ssh 目录"},
            ],
            "sshd": {"port": 22}, "complete": True, "drift": [],
        }
        original_discover = ssh_keys.ssh_discovery.discover
        ssh_keys.ssh_discovery.discover = lambda ctx: (snapshot, [], [])

        class FakeAuthPlugin:
            def read_key_lines(self, ctx, user):
                return {"root": [FIXTURE_KEY, MUSE_KEY],
                        "opc": [FIXTURE_KEY],
                        "ubuntu": [FIXTURE_KEY]}.get(user, [])

        try:
            section, changed = ssh_keys.adopt_all_users(
                ctx, plugin=FakeAuthPlugin())
        finally:
            ssh_keys.ssh_discovery.discover = original_discover
        self.assertTrue(all(u.managed for u in section.users))
        root = section.find_user("root")
        self.assertEqual(len(root.keys), 2)
        self.assertTrue(all(k.added_by == "external" for k in root.keys))
        self.assertTrue(root.login_allowed)
        self.assertIn("Q1", root.policy)
        opc = section.find_user("opc")
        self.assertEqual(len(opc.keys), 1)
        self.assertEqual(opc.keys[0].added_by, "external")
        self.assertIn("Q8", opc.policy)
        ubuntu = section.find_user("ubuntu")
        # ubuntu 已有记录不动（只有一把 key，未重复登记）。
        self.assertEqual(len(ubuntu.keys), 1)
        self.assertEqual(ubuntu.keys[0].added_by, "airctl")
        ops = section.find_user("ops")
        self.assertEqual(ops.keys, [])
        self.assertFalse(ops.login_allowed)
        self.assertIn("Q2", ops.policy)
        # 改动已写回清单。
        reloaded = user_domain.UserSection.from_dict(
            manifest_mod.load_ssh_section(ctx))
        self.assertEqual(len(reloaded.find_user("root").keys), 2)


class TestProbeAndPrivilegedScope(unittest.TestCase):
    def test_probe_manages_all_users(self):
        from airctl_pkg.platform.probes import ssh_probe
        for name in ("ubuntu", "root", "opc", "ops"):
            self.assertIn(name, ssh_probe.MANAGED_USERS)

    def test_privileged_write_scope_excludes_ops(self):
        from airctl_pkg.platform import privileged_ops
        from airctl_pkg.domain.errors import PermissionBoundaryError
        self.assertEqual(privileged_ops._MANAGED_SSH_USERS,
                         ("ubuntu", "root", "opc"))
        # 注意：并发的“Phase 17 用户组子模块”把 _ssh_managed_home 改
        # 成 (ctx, user)（可写用户扩到清单 login_allowed 用户）；这里
        # 只跟进签名，改动本身不属于本期（见报告的碰撞一节）。
        with self.assertRaises(PermissionBoundaryError):
            privileged_ops._ssh_managed_home(_make_ctx(), "ops")

    def test_privileged_root_home_is_slash_root(self):
        from airctl_pkg.platform import privileged_ops
        user, home = privileged_ops._ssh_managed_home(_make_ctx(), "root")
        self.assertEqual((user, str(home)), ("root", "/root"))


class TestAddKeyLoginGate(unittest.TestCase):
    def test_add_key_refuses_no_login_user(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        section = user_domain.UserSection(users=[
            _user_record("ops", login_allowed=False,
                         policy="管理用户，不作 SSH 登录。"),
        ], sshd={})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        with self.assertRaises(ValidationError) as caught:
            ssh_keys.add_key(ctx, "ops", FIXTURE_KEY, "test", yes=True)
        self.assertIn("不作 SSH 登录", str(caught.exception))


class TestKeyOwnershipBoundary(unittest.TestCase):
    """所有权边界：airctl 只改自己创建的 key。

    user-paste / external 的 key 对 airctl 是只读的（只登记、只观测）。
    这条边界与最后-key 保护是两道独立的检查：前者看 key 是谁创建的，
    后者看该用户还剩几把 active key。
    """

    def test_can_modify_key_airctl_only(self):
        ok, _ = ssh_domain.can_modify_key(_key_record(FIXTURE_FP))
        self.assertTrue(ok)
        for origin in ("user-paste", "external"):
            key = ssh_domain.SshKeyRecord(
                name="x", fingerprint=FIXTURE_FP, type="ssh-ed25519",
                comment="x", public_key=FIXTURE_KEY,
                added_at="2026-12-10T00:00:00+00:00", added_by=origin,
                purpose="test", status="active")
            ok, reason = ssh_domain.can_modify_key(key)
            self.assertFalse(ok)
            self.assertIn("只负责自己创建的 key", reason)

    def test_set_key_status_refuses_external_root_key(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        section = user_domain.UserSection(users=[
            user_domain.UserRecord(
                name="root", uid=0, home="/root", shell="/bin/bash",
                managed=True, login_allowed=True, policy="",
                keys=[ssh_domain.SshKeyRecord(
                    name="aircreach-tokyo", fingerprint=FIXTURE_FP,
                    type="ssh-ed25519", comment="aircreach-tokyo",
                    public_key=FIXTURE_KEY,
                    added_at="2026-12-10T00:00:00+00:00",
                    added_by="external", purpose="遗留密钥",
                    status="active")],
                key_count=1),
        ], sshd={})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        # 所有权检查在任何特权调用之前：不需要 stub 就能验证拒绝。
        with self.assertRaises(ValidationError) as caught:
            ssh_keys.set_key_status(ctx, FIXTURE_FP, "revoked", yes=True,
                                    confirm_root=True)
        self.assertIn("不是 airctl 创建的", str(caught.exception))

    def test_rotate_refuses_external_old_key_before_adding(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        section = user_domain.UserSection(users=[
            user_domain.UserRecord(
                name="ubuntu", uid=1001, home="/home/ubuntu",
                shell="/bin/bash", managed=True, login_allowed=True,
                policy="",
                keys=[ssh_domain.SshKeyRecord(
                    name="muse-aircreach-ubuntu", fingerprint=MUSE_FP,
                    type="ssh-ed25519", comment="muse-aircreach-ubuntu",
                    public_key=MUSE_KEY,
                    added_at="2026-12-10T00:00:00+00:00",
                    added_by="user-paste", purpose="Muse 直连 SSH",
                    status="active")],
                key_count=1),
        ], sshd={})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        with self.assertRaises(ValidationError) as caught:
            ssh_keys.rotate_key(ctx, "ubuntu", MUSE_FP, FIXTURE_KEY, "test",
                                yes=True)
        self.assertIn("不是 airctl 创建的", str(caught.exception))


class TestOptionsPrefixedLines(unittest.TestCase):
    """带 options 前缀的 authorized_keys 行（云镜像的 root key 实测）。

    root / opc 的 aircreach-tokyo key 行带 options 前缀
    （no-port-forwarding + command="echo ...;exit 142"，引号里含空格），
    按空白切分会有 17 个字段，严格的裸 key 解析会直接报错——Phase 2
    的读路径因此在 root 身上崩掉。改正：发现时已存在的 options 行
    原样登记、原样渲染；airctl 自己加 key 仍只接受裸公钥行。
    """

    OPTIONS_PREFIX = ('no-port-forwarding,no-agent-forwarding,'
                      'command="echo \'hi\';exit 142"')
    OPTIONS_LINE = OPTIONS_PREFIX + " " + FIXTURE_KEY

    def test_parse_options_line(self):
        parsed = ssh_domain.parse_authorized_keys_key(self.OPTIONS_LINE)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)
        self.assertEqual(parsed["type"], "ssh-ed25519")
        self.assertEqual(parsed["comment"], "airctl-phase2-fixture")
        self.assertEqual(parsed["options"], self.OPTIONS_PREFIX)
        self.assertEqual(parsed["public_key"], self.OPTIONS_LINE)

    def test_parse_authorized_keys_line_with_options(self):
        disabled, parsed = ssh_domain.parse_authorized_keys_line(
            self.OPTIONS_LINE)
        self.assertFalse(disabled)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)

    def test_disabled_options_line(self):
        disabled, parsed = ssh_domain.parse_authorized_keys_line(
            "# " + self.OPTIONS_LINE)
        self.assertTrue(disabled)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)

    def test_add_path_still_rejects_options(self):
        # airctl 自己加 key 不接受 options 前缀。
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(self.OPTIONS_LINE)

    def test_key_record_round_trips_options(self):
        record = ssh_domain.SshKeyRecord(
            name="aircreach-tokyo", fingerprint=FIXTURE_FP,
            type="ssh-ed25519", comment="aircreach-tokyo",
            public_key=self.OPTIONS_LINE,
            added_at="2026-12-10T00:00:00+00:00",
            added_by="external", purpose="遗留密钥", status="active")
        self.assertEqual(record.options, self.OPTIONS_PREFIX)
        restored = ssh_domain.SshKeyRecord.from_dict(record.as_dict())
        self.assertEqual(restored.options, self.OPTIONS_PREFIX)
        self.assertEqual(restored.public_key, self.OPTIONS_LINE)

    def test_render_preserves_options_line_verbatim(self):
        keys = [_key_record(FIXTURE_FP, public_key=self.OPTIONS_LINE,
                            name="aircreach-tokyo"),
                _key_record(MUSE_FP, public_key=MUSE_KEY,
                            name="muse-aircreach-ubuntu")]
        lines = ssh_domain.render_authorized_keys_lines(keys)
        self.assertEqual(lines[0], self.OPTIONS_LINE)
        self.assertEqual(lines[1], MUSE_KEY)


class TestSetKeyStatusRootConfirmation(unittest.TestCase):
    def _section_with_root(self):
        return user_domain.UserSection(users=[
            _user_record("root", _key_record(FIXTURE_FP,
                                             public_key=FIXTURE_KEY),
                         _key_record(MUSE_FP, public_key=MUSE_KEY)),
        ], sshd={})

    def _stub_live(self, fps):
        from airctl_pkg.services import ssh_keys
        original_live = ssh_keys._live_fingerprints
        original_check = ssh_keys._check_live_matches_manifest
        ssh_keys._live_fingerprints = lambda ctx, user, plugin=None: set(fps)
        ssh_keys._check_live_matches_manifest = lambda ctx, rec, plugin=None: None
        return ssh_keys, original_live, original_check

    def test_root_revoke_without_confirm_root_refused(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        manifest_mod.save_ssh_section(
            ctx, self._section_with_root().as_dict())
        mod, orig_live, orig_check = self._stub_live({FIXTURE_FP, MUSE_FP})
        try:
            with self.assertRaises(ValidationError) as caught:
                mod.set_key_status(ctx, FIXTURE_FP, "revoked", yes=True)
        finally:
            mod._live_fingerprints = orig_live
            mod._check_live_matches_manifest = orig_check
        self.assertIn("--confirm-root", str(caught.exception))

    def test_root_revoke_refused_when_no_verified_replacement(self):
        from airctl_pkg.services import ssh_keys
        ctx = _make_ctx()
        manifest_mod.save_ssh_section(
            ctx, self._section_with_root().as_dict())
        # live 里只有要吊销的那把：另一把只在清单里，不算已验证。
        mod, orig_live, orig_check = self._stub_live({FIXTURE_FP})
        try:
            with self.assertRaises(ValidationError) as caught:
                mod.set_key_status(ctx, FIXTURE_FP, "revoked", yes=True,
                                   confirm_root=True)
        finally:
            mod._live_fingerprints = orig_live
            mod._check_live_matches_manifest = orig_check
        self.assertIn("替代密钥", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
