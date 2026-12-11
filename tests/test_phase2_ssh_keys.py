"""Phase 2: SSH 密钥生命周期的单元测试（纯函数，不需 root、不联网）。

Fixture 公钥均为公开的测试密钥：
- FIXTURE_KEY：本地 ssh-keygen 生成的 ed25519 测试 key（注释
  airctl-phase2-fixture），指纹由 ssh-keygen -l 核对过。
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


def _key_record(fingerprint, status="active", name="test-key"):
    return ssh_domain.SshKeyRecord(
        name=name, fingerprint=fingerprint, type="ssh-ed25519",
        comment=name, public_key="", added_at="2026-12-10T00:00:00+00:00",
        added_by="airctl", purpose="test", status=status)


def _user_record(*keys):
    return user_domain.UserRecord(
        name="ubuntu", uid=1001, home="/home/ubuntu", shell="/bin/bash",
        managed=True, keys=list(keys), key_count=len(keys))


def _live_user(fingerprints, dir_mode=0o700, file_mode=0o600):
    return ssh_domain.SshUser(
        name="ubuntu", uid=1001, home="/home/ubuntu", shell="/bin/bash",
        managed=True, ssh_dir_exists=True, ssh_dir_mode=dir_mode,
        authorized_keys_exists=True, authorized_keys_mode=file_mode,
        keys=[ssh_domain.SshKey(fingerprint=fp, type="ssh-ed25519",
                                comment="x") for fp in fingerprints])


class TestParsePublicKeyLine(unittest.TestCase):
    def test_fixture_key_fingerprint_matches_ssh_keygen(self):
        parsed = ssh_domain.parse_public_key_line(FIXTURE_KEY)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)
        self.assertEqual(parsed["type"], "ssh-ed25519")
        self.assertEqual(parsed["comment"], "airctl-phase2-fixture")
        self.assertEqual(parsed["public_key"], FIXTURE_KEY)

    def test_muse_key_fingerprint_matches_known(self):
        parsed = ssh_domain.parse_public_key_line(MUSE_KEY)
        self.assertEqual(parsed["fingerprint"], MUSE_FP)

    def test_no_comment_ok(self):
        parsed = ssh_domain.parse_public_key_line(
            FIXTURE_KEY.rsplit(" ", 1)[0])
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)
        self.assertEqual(parsed["comment"], "")

    def test_rejects_options_prefix(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(
                'from="10.0.0.0/8" ' + FIXTURE_KEY)

    def test_rejects_bad_type(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(
                "ssh-unknown AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qDheyAmzLI8//NpmOsx3IN x")

    def test_rejects_bad_base64(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line("ssh-ed25519 !!!not-base64!!! x")

    def test_rejects_multiline_and_control_chars(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(FIXTURE_KEY + "\n" + FIXTURE_KEY)
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(FIXTURE_KEY + "\x00")

    def test_rejects_comment_with_space(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line(
                FIXTURE_KEY + " extra comment")

    def test_rejects_single_field(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_public_key_line("ssh-ed25519")


class TestParseAuthorizedKeysLine(unittest.TestCase):
    def test_active_line(self):
        disabled, parsed = ssh_domain.parse_authorized_keys_line(FIXTURE_KEY)
        self.assertFalse(disabled)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)

    def test_disabled_line(self):
        disabled, parsed = ssh_domain.parse_authorized_keys_line(
            "# " + FIXTURE_KEY)
        self.assertTrue(disabled)
        self.assertEqual(parsed["fingerprint"], FIXTURE_FP)

    def test_blank_and_plain_comment_skipped(self):
        self.assertIsNone(ssh_domain.parse_authorized_keys_line(""))
        self.assertIsNone(ssh_domain.parse_authorized_keys_line("   "))
        self.assertIsNone(ssh_domain.parse_authorized_keys_line("# just a note"))
        self.assertIsNone(ssh_domain.parse_authorized_keys_line("#"))

    def test_bad_active_line_raises(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_authorized_keys_line("not a key at all")


class TestRenderAuthorizedKeysLines(unittest.TestCase):
    def test_active_disabled_revoked(self):
        keys = [
            _key_record(FIXTURE_FP, "active", "a-key"),
            _key_record(MUSE_FP, "disabled", "b-key"),
            _key_record("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "revoked", "c-key"),
        ]
        # disabled/revoked 记录的 public_key 为空时渲染会取 public_key
        # 字段；这里直接给它们补上公钥行再渲染。added_at 不同，
        # 渲染顺序按 added_at 排（与指纹排序无关）。
        keys[0].added_at = "2026-12-10T00:00:00+00:00"
        keys[0].public_key = FIXTURE_KEY
        keys[1].added_at = "2026-12-10T00:00:01+00:00"
        keys[1].public_key = MUSE_KEY
        keys[2].public_key = FIXTURE_KEY
        lines = ssh_domain.render_authorized_keys_lines(keys)
        self.assertEqual(lines, [FIXTURE_KEY, "# " + MUSE_KEY])

    def test_unknown_status_raises(self):
        key = _key_record(FIXTURE_FP, "active")
        key.status = "bogus"
        with self.assertRaises(ValidationError):
            ssh_domain.render_authorized_keys_lines([key])

    def test_same_added_at_sorts_by_name_not_fingerprint(self):
        # 种子化时同批 key 的 added_at 相同（取自文件 mtime）：
        # 按 name 排能还原原文件行顺序，不按指纹排洗牌。
        keys = [
            _key_record(MUSE_FP, "active", "muse-aircreach-ubuntu"),
            _key_record(FIXTURE_FP, "active", "airctl-phase2-fixture"),
        ]
        keys[0].public_key = MUSE_KEY
        keys[1].public_key = FIXTURE_KEY
        lines = ssh_domain.render_authorized_keys_lines(keys)
        self.assertEqual(lines, [FIXTURE_KEY, MUSE_KEY])


class TestKeyRecordValidation(unittest.TestCase):
    def test_public_key_must_match_fingerprint(self):
        with self.assertRaises(ValidationError):
            ssh_domain.SshKeyRecord(
                name="x", fingerprint=MUSE_FP, public_key=FIXTURE_KEY,
                status="active")

    def test_bad_fingerprint_rejected(self):
        with self.assertRaises(ValidationError):
            _key_record("not-a-fingerprint")

    def test_bad_status_rejected(self):
        with self.assertRaises(ValidationError):
            _key_record(FIXTURE_FP, "bogus")

    def test_bad_added_by_rejected(self):
        with self.assertRaises(ValidationError):
            ssh_domain.SshKeyRecord(
                name="x", fingerprint=FIXTURE_FP, added_by="someone")


class TestUserSectionModel(unittest.TestCase):
    def test_round_trip_with_defaults(self):
        section = user_domain.UserSection(users=[_user_record(
            _key_record(FIXTURE_FP, "active"))], sshd={"port": 22})
        data = section.as_dict()
        back = user_domain.UserSection.from_dict(data)
        self.assertEqual(back.users[0].name, "ubuntu")
        self.assertEqual(back.users[0].keys[0].fingerprint, FIXTURE_FP)
        self.assertEqual(back.sshd["port"], 22)

    def test_none_and_empty_load_empty(self):
        self.assertEqual(user_domain.UserSection.from_dict(None).users, [])
        self.assertEqual(user_domain.UserSection.from_dict({}).sshd, {})

    def test_find_key_across_users(self):
        section = user_domain.UserSection(users=[_user_record(
            _key_record(FIXTURE_FP, "active"))])
        user, key = section.find_key(FIXTURE_FP)
        self.assertEqual(user.name, "ubuntu")
        self.assertEqual(key.fingerprint, FIXTURE_FP)
        self.assertEqual(section.find_key("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                         (None, None))

    def test_old_record_without_new_fields_loads_defaults(self):
        # 只有必填字段的旧记录：缺省字段取默认值，不是兼容层——
        # SshKeyRecord 的字段默认值就是设计规定的初值。
        key = ssh_domain.SshKeyRecord.from_dict(
            {"name": "x", "fingerprint": FIXTURE_FP})
        self.assertEqual(key.status, "active")
        self.assertEqual(key.added_by, "external")
        self.assertIsNone(key.expires_at)


class TestDiffSshPopulated(unittest.TestCase):
    def test_active_present_no_drift(self):
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP, MUSE_FP])],
            {"ubuntu": {FIXTURE_FP: "active", MUSE_FP: "active"}})
        self.assertEqual(drift, [])

    def test_disabled_not_reported_missing(self):
        # disabled 的 key 在文件里是注释行，ssh-keygen 读不到——不报 missing。
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP])],
            {"ubuntu": {FIXTURE_FP: "active", MUSE_FP: "disabled"}})
        self.assertEqual(drift, [])

    def test_missing_active_is_error(self):
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP])],
            {"ubuntu": {FIXTURE_FP: "active", MUSE_FP: "active"}})
        self.assertEqual([(d.kind, d.severity) for d in drift],
                         [("missing_key", "error")])

    def test_unregistered_live_key_is_warn(self):
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP, MUSE_FP])],
            {"ubuntu": {FIXTURE_FP: "active"}})
        self.assertEqual([(d.kind, d.severity) for d in drift],
                         [("unregistered_key", "warn")])

    def test_revoked_not_required_in_file(self):
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP])],
            {"ubuntu": {FIXTURE_FP: "active", MUSE_FP: "revoked"}})
        self.assertEqual(drift, [])

    def test_set_form_still_means_active(self):
        # live 有 FIXTURE、清单只登记了 MUSE：FIXTURE 未登记 + MUSE 缺失。
        drift = ssh_domain.diff_ssh(
            [_live_user([FIXTURE_FP])],
            {"ubuntu": {MUSE_FP}})
        self.assertEqual([d.kind for d in drift],
                         ["unregistered_key", "missing_key"])


class TestLastKeyProtection(unittest.TestCase):
    def test_last_active_cannot_be_disabled_or_revoked(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"))
        ok, reason = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertFalse(ok)
        self.assertIn("唯一一把", reason)

    def test_two_active_keys_can_deactivate_one(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"),
                            _key_record(MUSE_FP, "active"))
        ok, _reason = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertTrue(ok)

    def test_unknown_fingerprint_refused(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"))
        ok, _reason = ssh_domain.can_deactivate(
            user, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        self.assertFalse(ok)

    def test_non_active_key_refused(self):
        user = _user_record(_key_record(FIXTURE_FP, "disabled"),
                            _key_record(MUSE_FP, "active"))
        ok, reason = ssh_domain.can_deactivate(user, FIXTURE_FP)
        self.assertFalse(ok)
        self.assertIn("disabled", reason)


class TestRotateChecks(unittest.TestCase):
    def test_happy_path(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"))
        parsed = ssh_domain.parse_public_key_line(MUSE_KEY)
        draft, error = ssh_domain.check_rotate(user, FIXTURE_FP, parsed)
        self.assertEqual(error, "")
        self.assertEqual(draft["fingerprint"], MUSE_FP)

    def test_old_not_active(self):
        user = _user_record(_key_record(FIXTURE_FP, "disabled"))
        parsed = ssh_domain.parse_public_key_line(MUSE_KEY)
        _draft, error = ssh_domain.check_rotate(user, FIXTURE_FP, parsed)
        self.assertIn("disabled", error)

    def test_new_already_present(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"),
                            _key_record(MUSE_FP, "active"))
        parsed = ssh_domain.parse_public_key_line(MUSE_KEY)
        _draft, error = ssh_domain.check_rotate(user, FIXTURE_FP, parsed)
        self.assertIn("已在清单里", error)

    def test_old_missing(self):
        user = _user_record(_key_record(FIXTURE_FP, "active"))
        parsed = ssh_domain.parse_public_key_line(MUSE_KEY)
        _draft, error = ssh_domain.check_rotate(
            user, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            parsed)
        self.assertIn("没有", error)


class TestBackupName(unittest.TestCase):
    def test_backup_name_matches_privileged_allowlist(self):
        from airctl_pkg.platform import privileged_ops
        from airctl_pkg.services import ssh_keys
        name = ssh_keys.backup_name("add")
        self.assertRegex(name, r"^\d{4}-\d{2}-\d{2}-\d{6}-ssh-keys-add$")
        self.assertIsNotNone(privileged_ops._BACKUP_NAME_RE.fullmatch(name))
        # 旧的只有日期的格式不再产生（同一天多次 add 会撞备份文件）。
        self.assertNotEqual(name, "2026-12-10-ssh-keys-add")


class TestManifestUserSection(unittest.TestCase):
    def _make_ctx(self):
        base = Path(tempfile.mkdtemp()).absolute()
        root = base / "aircreach"
        (root / "inventory").mkdir(parents=True, exist_ok=True)
        return Context(root=root, user="ops", group="ops",
                       command_name="airctl", pkg_dir=base)

    def test_save_ssh_preserves_services(self):
        ctx = self._make_ctx()
        manifest_mod.record(ctx, "demo", "server", "binary-manual",
                            "/aircreach/server/demo")
        section = user_domain.UserSection(
            users=[_user_record(_key_record(FIXTURE_FP, "active"))],
            sshd={"port": 22})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        self.assertEqual([r.name for r in manifest_mod.load_manifest(ctx)],
                         ["demo"])
        raw = manifest_mod.load_ssh_section(ctx)
        self.assertEqual(raw["users"][0]["keys"][0]["fingerprint"],
                         FIXTURE_FP)
        self.assertEqual(raw["sshd"]["port"], 22)

    def test_save_manifest_preserves_ssh_section(self):
        ctx = self._make_ctx()
        section = user_domain.UserSection(
            users=[_user_record(_key_record(FIXTURE_FP, "active"))],
            sshd={"port": 22})
        manifest_mod.save_ssh_section(ctx, section.as_dict())
        # 之后再登记一个服务，ssh 段不能丢（旧 save_manifest 会丢）。
        manifest_mod.record(ctx, "demo", "server", "binary-manual",
                            "/aircreach/server/demo")
        raw = manifest_mod.load_ssh_section(ctx)
        self.assertIsNotNone(raw)
        self.assertEqual(raw["users"][0]["keys"][0]["fingerprint"],
                         FIXTURE_FP)

    def test_no_ssh_section_returns_none(self):
        ctx = self._make_ctx()
        manifest_mod.record(ctx, "demo", "server", "binary-manual",
                            "/aircreach/server/demo")
        self.assertIsNone(manifest_mod.load_ssh_section(ctx))

    def test_bad_ssh_section_raises(self):
        ctx = self._make_ctx()
        manifest_mod.record(ctx, "demo", "server", "binary-manual",
                            "/aircreach/server/demo")
        import json as _json
        path = ctx.manifest_path
        data = _json.loads(path.read_text(encoding="utf-8"))
        data["ssh"] = "not-an-object"
        path.write_text(_json.dumps(data), encoding="utf-8")
        with self.assertRaises(Exception):
            manifest_mod.load_ssh_section(ctx)


if __name__ == "__main__":
    unittest.main()
