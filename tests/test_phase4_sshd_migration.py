"""Phase 4：sshd 配置管理 + 一键迁移的单元测试（纯函数，不需 root、不联网）。

Fixture 公钥均为公开的测试密钥（与 test_phase2_ssh_keys.py 同源）：
- FIXTURE_KEY / MUSE_KEY：两把 active 密钥。
- REVOKED_KEY：Phase 2 live 测试用过的 throwaway 公钥（已 revoked，
  只用来证明导出会排除它）。
私钥、密码、token 一律不在测试里出现。重放脚本测试用 ssh-keygen
现场生成一把“目标原有”密钥（公开部分），验证 preserve-then-verify。
"""
import json
import os
import shutil
import subprocess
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
from airctl_pkg.services import ssh_migration as migration_mod  # noqa: E402

FIXTURE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEaGk0rN24EwtTFU2CeHg6qD"
               "heyAmzLI8//NpmOsx3IN airctl-phase2-fixture")
FIXTURE_FP = "SHA256:hTaY1xjst1xtaH5AyjVsVzjOoreXOh9diz8xL219/U8"
MUSE_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOKljA6/L2GJ5vCx4nmKDEG2v7"
            "TEAyEFqGmOGKa6Jw2R muse-aircreach-ubuntu")
MUSE_FP = "SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg"
REVOKED_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJHiHwNiBbF6CONgQ2BaXQu"
               "x87bNPoP13vW4L7prEXfo airctl-phase2-test-1")
REVOKED_FP = "SHA256:2UIcvuAj7OlXMCDDpHoX+sp6aIcf2CG/VIkRBASgK1g"

LIVE_MANAGED = {
    "port": "22", "permitrootlogin": "without-password",
    "passwordauthentication": "no", "pubkeyauthentication": "yes",
    "maxauthtries": "6", "logingracetime": "120",
    "clientaliveinterval": "0",
}
LIVE_HASH = "c7efa3f42e22499debb3ba5f0208204d3acef5c00a87dfaf21950306549e8b80"


def _key_record(fingerprint, public_key, status="active", name="test-key"):
    return ssh_domain.SshKeyRecord(
        name=name, fingerprint=fingerprint, type="ssh-ed25519",
        comment=name, public_key=public_key,
        added_at="2026-12-10T00:00:00+00:00",
        added_by="airctl", purpose="test", status=status)


def _section():
    user = user_domain.UserRecord(
        name="ubuntu", uid=1001, home="/home/ubuntu", shell="/bin/bash",
        managed=True, key_count=3, keys=[
            _key_record(FIXTURE_FP, FIXTURE_KEY, "active",
                        "airctl-phase2-fixture"),
            _key_record(MUSE_FP, MUSE_KEY, "active", "muse-aircreach-ubuntu"),
            _key_record(REVOKED_FP, REVOKED_KEY, "revoked",
                        "airctl-phase2-test-1"),
        ])
    return user_domain.UserSection(users=[user], sshd={
        "port": 22, "permit_root_login": "without-password",
        "password_authentication": False, "pubkey_authentication": True,
        "config_hash": LIVE_HASH,
        "last_checked_at": "2026-12-10T14:03:08+00:00"})


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    (root / "backups").mkdir(parents=True, exist_ok=True)
    ctx = Context(root=root, user="ops", group="ops",
                  command_name="airctl", pkg_dir=base)
    manifest_mod.save_ssh_section(ctx, _section().as_dict())
    return ctx


class TestValidateSshdSetting(unittest.TestCase):
    def test_all_managed_settings_accept_good_values(self):
        cases = {
            "port": ("22", "22"),
            "permitrootlogin": ("without-password", "without-password"),
            "passwordauthentication": ("no", "no"),
            "pubkeyauthentication": ("yes", "yes"),
            "maxauthtries": ("6", "6"),
            "logingracetime": ("120", "120"),
            "clientaliveinterval": ("0", "0"),
        }
        for name, (value, canonical) in cases.items():
            self.assertEqual(
                ssh_domain.validate_sshd_setting(name, value),
                (name, canonical))

    def test_name_normalization_case_and_underscores(self):
        self.assertEqual(
            ssh_domain.validate_sshd_setting("PermitRootLogin", "no"),
            ("permitrootlogin", "no"))
        self.assertEqual(
            ssh_domain.validate_sshd_setting("permit_root_login", "no"),
            ("permitrootlogin", "no"))
        self.assertEqual(
            ssh_domain.validate_sshd_setting("CLIENT_ALIVE_INTERVAL", "30"),
            ("clientaliveinterval", "30"))

    def test_login_grace_time_minutes_form_normalizes_to_seconds(self):
        self.assertEqual(
            ssh_domain.validate_sshd_setting("logingracetime", "2m"),
            ("logingracetime", "120"))
        self.assertEqual(
            ssh_domain.validate_sshd_setting("LoginGraceTime", "1M"),
            ("logingracetime", "60"))

    def test_bad_port_rejected(self):
        for bad in ("0", "65536", "abc", "22.5", "", "-1", "22 "):
            if bad == "22 ":
                continue  # strip 后是合法的 22，不测它
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("port", bad)

    def test_bad_permit_root_login_rejected(self):
        for bad in ("maybe", "prohibit", "without_password", ""):
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("permitrootlogin", bad)

    def test_bad_booleans_rejected(self):
        for bad in ("true", "false", "1", "on", ""):
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("passwordauthentication", bad)
                ssh_domain.validate_sshd_setting("pubkeyauthentication", bad)

    def test_bad_max_auth_tries_rejected(self):
        for bad in ("0", "11", "abc", "2.5"):
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("maxauthtries", bad)

    def test_bad_login_grace_time_rejected(self):
        for bad in ("abc", "-5", "86401", "0m", "2000m", "2h", "1.5m"):
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("logingracetime", bad)

    def test_bad_client_alive_interval_rejected(self):
        for bad in ("-1", "86401", "abc"):
            with self.assertRaises(ValidationError, msg=bad):
                ssh_domain.validate_sshd_setting("clientaliveinterval", bad)

    def test_no_touch_zone_refused(self):
        for name in ("AuthorizedKeysFile", "authorizedkeysfile",
                     "HostKey", "AuthorizedKeysCommand",
                     "PermitTunnel", "PermitUserEnvironment"):
            with self.assertRaises(ValidationError, msg=name):
                ssh_domain.validate_sshd_setting(name, "whatever")

    def test_unknown_setting_refused(self):
        for name in ("X11Forwarding", "UsePAM", "StrictModes",
                     "Banner", "AllowUsers"):
            with self.assertRaises(ValidationError, msg=name):
                ssh_domain.validate_sshd_setting(name, "yes")

    def test_non_string_value_refused(self):
        with self.assertRaises(ValidationError):
            ssh_domain.validate_sshd_setting("port", 22)


class TestRenderAndParseDropIn(unittest.TestCase):
    def test_render_sorted_one_line_per_setting_with_header(self):
        text = ssh_domain.render_sshd_drop_in(
            {"clientaliveinterval": "0", "port": "22"})
        self.assertTrue(text.startswith("# airctl 托管的 sshd 配置"))
        body = [line for line in text.splitlines()
                if line and not line.startswith("#")]
        self.assertEqual(body, ["ClientAliveInterval 0", "Port 22"])

    def test_render_empty_is_header_only(self):
        text = ssh_domain.render_sshd_drop_in({})
        self.assertTrue(all(line.startswith("#") or not line
                            for line in text.splitlines()))

    def test_parse_round_trip(self):
        settings = {"port": "22", "permitrootlogin": "without-password",
                    "logingracetime": "2m"}
        text = ssh_domain.render_sshd_drop_in(settings)
        parsed = ssh_domain.parse_sshd_drop_in(text)
        self.assertEqual(parsed, {"port": "22",
                                  "permitrootlogin": "without-password",
                                  "logingracetime": "120"})

    def test_parse_skips_comments_and_blanks(self):
        parsed = ssh_domain.parse_sshd_drop_in(
            "# note\n\nPort 22\n# another\nMaxAuthTries 6\n")
        self.assertEqual(parsed, {"port": "22", "maxauthtries": "6"})

    def test_parse_rejects_malformed_duplicate_and_no_touch(self):
        with self.assertRaises(ValidationError):
            ssh_domain.parse_sshd_drop_in("Port\n")
        with self.assertRaises(ValidationError):
            ssh_domain.parse_sshd_drop_in("Port 22\nPort 2222\n")
        with self.assertRaises(ValidationError):
            ssh_domain.parse_sshd_drop_in(
                "AuthorizedKeysFile .ssh/authorized_keys\n")

    def test_merge_add_remove_and_revalidate(self):
        merged = ssh_domain.merge_sshd_drop_in_settings(
            {"port": "22"}, {"clientaliveinterval": "30"})
        self.assertEqual(merged, {"port": "22",
                                  "clientaliveinterval": "30"})
        merged = ssh_domain.merge_sshd_drop_in_settings(
            merged, {"port": None})
        self.assertEqual(merged, {"clientaliveinterval": "30"})
        with self.assertRaises(ValidationError):
            ssh_domain.merge_sshd_drop_in_settings(
                {}, {"authorizedkeysfile": ".ssh/authorized_keys"})
        with self.assertRaises(ValidationError):
            ssh_domain.merge_sshd_drop_in_settings({}, {"port": "0"})


class TestManifestSshdSnapshotAndDiff(unittest.TestCase):
    def test_manifest_snapshot_types(self):
        snap = ssh_domain.manifest_sshd_snapshot(
            LIVE_MANAGED, LIVE_HASH,
            ["/etc/ssh/sshd_config"], "2026-12-10T00:00:00+00:00")
        self.assertEqual(snap["port"], 22)
        self.assertIs(snap["password_authentication"], False)
        self.assertIs(snap["pubkey_authentication"], True)
        self.assertEqual(snap["max_auth_tries"], 6)
        self.assertEqual(snap["login_grace_time"], 120)
        self.assertEqual(snap["client_alive_interval"], 0)
        self.assertEqual(snap["config_hash"], LIVE_HASH)

    def test_diff_matching_snapshot_is_clean(self):
        drift = ssh_domain.diff_sshd_config(
            _section().sshd, LIVE_MANAGED, LIVE_HASH)
        self.assertEqual(drift, [])

    def test_diff_value_mismatch_reports_sshd_config_changed(self):
        changed = dict(LIVE_MANAGED, port="2222")
        drift = ssh_domain.diff_sshd_config(
            _section().sshd, changed, LIVE_HASH)
        self.assertEqual([(d.kind, d.severity, d.service) for d in drift],
                         [("sshd_config_changed", "warn", "sshd")])
        self.assertIn("port", drift[0].detail)

    def test_diff_bool_mismatch(self):
        changed = dict(LIVE_MANAGED, passwordauthentication="yes")
        drift = ssh_domain.diff_sshd_config(
            _section().sshd, changed, LIVE_HASH)
        self.assertEqual(len(drift), 1)
        self.assertIn("password_authentication", drift[0].detail)

    def test_diff_hash_mismatch_alone_reports(self):
        drift = ssh_domain.diff_sshd_config(
            _section().sshd, LIVE_MANAGED, "0" * 64)
        self.assertEqual(len(drift), 1)
        self.assertIn("hash", drift[0].detail)

    def test_diff_missing_manifest_keys_tolerated(self):
        # Phase 1 种子化只写了 4 项 + hash：缺失的 3 项不下结论。
        partial = {"port": 22, "permit_root_login": "without-password",
                   "password_authentication": False,
                   "pubkey_authentication": True,
                   "config_hash": LIVE_HASH}
        drift = ssh_domain.diff_sshd_config(partial, LIVE_MANAGED, LIVE_HASH)
        self.assertEqual(drift, [])
        # 但 4 项里有一项不对还是要报。
        partial["port"] = 2222
        drift = ssh_domain.diff_sshd_config(partial, LIVE_MANAGED, LIVE_HASH)
        self.assertEqual(len(drift), 1)

    def test_diff_no_manifest_snapshot_is_clean(self):
        self.assertEqual(ssh_domain.diff_sshd_config({}, LIVE_MANAGED,
                                                     LIVE_HASH), [])
        self.assertEqual(ssh_domain.diff_sshd_config(None, LIVE_MANAGED,
                                                     LIVE_HASH), [])


class TestExport(unittest.TestCase):
    def test_export_active_only_revoked_excluded(self):
        ctx = _make_ctx()
        export = migration_mod.build_export(ctx)
        self.assertEqual(export["format_version"], 1)
        ubuntu = next(u for u in export["users"] if u["name"] == "ubuntu")
        self.assertEqual(
            {k["fingerprint"] for k in ubuntu["keys"]},
            {FIXTURE_FP, MUSE_FP})
        self.assertTrue(all(k["status"] == "active" for k in ubuntu["keys"]))
        self.assertEqual(export["sshd"]["config_hash"], LIVE_HASH)

    def test_export_contains_no_private_material(self):
        ctx = _make_ctx()
        export = migration_mod.build_export(ctx)
        text = json.dumps(export, ensure_ascii=False)
        # 私钥/密码/token 是“值”，不是字段名：sshd 快照里合法的
        # password_authentication（布尔设置名）不算。查的是真正的
        # 私钥块与这类字段名。
        self.assertNotIn("BEGIN", text)
        self.assertNotIn("PRIVATE KEY", text)
        for banned_field in ('"private_key"', '"password"',
                             '"token"', '"secret"'):
            self.assertNotIn(banned_field, text, msg=banned_field)
        # 递归查所有 key 名，不含敏感字段。
        def _walk(obj):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    self.assertNotIn(key, ("private_key", "password",
                                           "token", "secret"))
                    _walk(value)
            elif isinstance(obj, list):
                for item in obj:
                    _walk(item)
        _walk(export)

    def test_export_json_round_trip_via_cli_function(self):
        ctx = _make_ctx()
        text = migration_mod.export_ssh(ctx, fmt="json")
        data = json.loads(text)
        ubuntu = next(u for u in data["users"] if u["name"] == "ubuntu")
        self.assertEqual(len(ubuntu["keys"]), 2)

    def test_export_unknown_format_refused(self):
        ctx = _make_ctx()
        with self.assertRaises(ValidationError):
            migration_mod.export_ssh(ctx, fmt="yaml")

    def test_replay_script_refuses_unmanaged_and_unknown_user(self):
        ctx = _make_ctx()
        export = migration_mod.build_export(ctx)
        with self.assertRaises(ValidationError):
            migration_mod.render_replay_script(export, "nobody")
        export["users"].append({"name": "opc", "managed": False, "keys": []})
        with self.assertRaises(ValidationError):
            migration_mod.render_replay_script(export, "opc")


@unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("sh"),
                     "需要 ssh-keygen 与 sh")
class TestReplayScript(unittest.TestCase):
    def _seed_target_with_third_key(self, target_home):
        key_path = Path(tempfile.mkdtemp()) / "pre-existing"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path),
             "-C", "pre-existing"], check=True, capture_output=True)
        pub_line = (key_path.with_suffix(".pub").read_text(
            encoding="utf-8").strip())
        ssh_dir = target_home / ".ssh"
        ssh_dir.mkdir(parents=True)
        (ssh_dir / "authorized_keys").write_text(pub_line + "\n",
                                                 encoding="utf-8")
        return migration_mod._fingerprints_in_file(
            ssh_dir / "authorized_keys")

    def test_replay_preserves_existing_key_and_is_idempotent(self):
        ctx = _make_ctx()
        export = migration_mod.build_export(ctx)
        script = migration_mod.render_replay_script(export, "ubuntu")
        self.assertNotIn("PRIVATE", script)
        target = Path(tempfile.mkdtemp()) / "staging-home"
        target.mkdir()
        before = self._seed_target_with_third_key(target)
        self.assertEqual(len(before), 1)
        script_path = Path(tempfile.mkdtemp()) / "replay.sh"
        script_path.write_text(script, encoding="utf-8")
        for _run in range(2):  # 跑两遍：第二遍不能产生重复行
            result = subprocess.run(
                ["sh", str(script_path), str(target), "ubuntu"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, msg=result.stderr)
        key_file = target / ".ssh" / "authorized_keys"
        lines = [line for line in key_file.read_text(
            encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)  # 2 个迁移来的 + 1 个原有的
        self.assertEqual(len(set(lines)), 3)
        after = migration_mod._fingerprints_in_file(key_file)
        self.assertEqual(after, before | {FIXTURE_FP, MUSE_FP})
        self.assertEqual(oct((target / ".ssh").stat().st_mode & 0o777),
                         "0o700")
        self.assertEqual(oct(key_file.stat().st_mode & 0o777), "0o600")

    def test_replay_refuses_missing_target_home(self):
        ctx = _make_ctx()
        export = migration_mod.build_export(ctx)
        script = migration_mod.render_replay_script(export, "ubuntu")
        script_path = Path(tempfile.mkdtemp()) / "replay.sh"
        script_path.write_text(script, encoding="utf-8")
        result = subprocess.run(
            ["sh", str(script_path), "/tmp/definitely-not-a-home-xyz",
             "ubuntu"], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)

    def test_migrate_end_to_end_with_preserved_key(self):
        ctx = _make_ctx()
        target = Path(tempfile.mkdtemp()) / "staging-home"
        target.mkdir()
        before = self._seed_target_with_third_key(target)
        result = migration_mod.migrate(ctx, "ubuntu", str(target), yes=True)
        self.assertEqual(result["user"], "ubuntu")
        self.assertEqual(set(result["migrated"]), {FIXTURE_FP, MUSE_FP})
        self.assertEqual(set(result["preserved"]), before)
        after = migration_mod._fingerprints_in_file(
            target / ".ssh" / "authorized_keys")
        self.assertEqual(after, before | {FIXTURE_FP, MUSE_FP})

    def test_migrate_refuses_real_home_paths(self):
        ctx = _make_ctx()
        for bad in ("/home/ubuntu", "/root", "/home"):
            with self.assertRaises(ValidationError, msg=bad):
                migration_mod.migrate(ctx, "ubuntu", bad, yes=True)


class TestCollectSshdUsesPrivilegedHash(unittest.TestCase):
    """回归：特权 sshd.test 返回的 hash 是权威的，probe 不重算。

    Phase 4 实测发现：drop-in 曾是 0640 root:root，非 root 的 probe
    本地读不到它、算出的 hash 与 root 侧不一致，造成假 drift。
    修法是 probe 直接用特权返回的 hash（本测试）+ drop-in 改 0644。
    """

    def test_privileged_hash_wins_over_local_recompute(self):
        from airctl_pkg.platform.probes import ssh_probe
        canned = {
            "config_valid": True,
            "effective": dict(LIVE_MANAGED,
                              kbdinteractiveauthentication="no",
                              strictmodes="yes", usepam="yes",
                              x11forwarding="yes",
                              authorizedkeysfile=".ssh/authorized_keys"),
            "managed": dict(LIVE_MANAGED),
            "observed": dict(LIVE_MANAGED),
            "config_hash": "f" * 64,
            "config_sources": ["/etc/ssh/sshd_config"],
        }
        original = ssh_probe.request_privileged
        try:
            ssh_probe.request_privileged = (
                lambda ctx, action, payload: dict(canned))
            snap, note = ssh_probe.collect_sshd(None)
        finally:
            ssh_probe.request_privileged = original
        self.assertEqual(note, "")
        self.assertEqual(snap.config_hash, "f" * 64)
        self.assertEqual(snap.managed.get("port"), "22")
        self.assertTrue(snap.config_valid)


class TestSshdConfigBackupName(unittest.TestCase):
    def test_sshd_config_backup_name_matches_allowlist(self):
        from airctl_pkg.platform import privileged_ops
        from airctl_pkg.services import ssh_keys
        name = ssh_keys.backup_name("sshd-config")
        self.assertRegex(
            name, r"^\d{4}-\d{2}-\d{2}-\d{6}-ssh-keys-sshd-config$")
        self.assertIsNotNone(privileged_ops._BACKUP_NAME_RE.fullmatch(name))


@unittest.skipUnless(os.geteuid() == 0, "特权 dispatch 测试只在 root 下跑")
class TestPrivilegedSshdConfigRefusals(unittest.TestCase):
    """只测拒绝路径：以下调用都必须在写任何文件之前就报错。

    不测成功写入路径——那会真写 /etc/ssh/sshd_config.d/99-airctl.conf
    并 reload sshd，不属于单元测试。
    """

    def _ctx(self):
        base = Path(tempfile.mkdtemp()).absolute()
        root = base / "aircreach"
        (root / "inventory").mkdir(parents=True, exist_ok=True)
        (root / "backups").mkdir(parents=True, exist_ok=True)
        return Context(root=root, user="ops", group="ops",
                       command_name="airctl", pkg_dir=base)

    def test_sshd_config_rejects_bad_payload_shape(self):
        from airctl_pkg.platform import privileged_ops
        ctx = self._ctx()
        with self.assertRaises(ValidationError):
            privileged_ops.dispatch(ctx, {"action": "sshd.config",
                                          "payload": {"settings": {},
                                                      "root": str(ctx.root)}})
        with self.assertRaises(ValidationError):
            privileged_ops.dispatch(
                ctx, {"action": "sshd.config",
                      "payload": {"settings": {"port": "22"},
                                  "backup_name": "bad-name",
                                  "root": str(ctx.root),
                                  "extra": 1}})

    def test_sshd_config_rejects_no_touch_and_unknown(self):
        from airctl_pkg.platform import privileged_ops
        ctx = self._ctx()
        name = "2026-12-10-000000-ssh-keys-sshd-config"
        for settings in ({"authorizedkeysfile": ".ssh/authorized_keys"},
                         {"hostkey": "/etc/ssh/ssh_host_key"},
                         {"x11forwarding": "yes"},
                         {"port": "0"},
                         {"permitrootlogin": "maybe"}):
            with self.assertRaises(ValidationError, msg=str(settings)):
                privileged_ops.dispatch(
                    ctx, {"action": "sshd.config",
                          "payload": {"settings": settings,
                                      "backup_name": name,
                                      "root": str(ctx.root)}})

    def test_sshd_reload_and_read_config_reject_extra_fields(self):
        from airctl_pkg.platform import privileged_ops
        ctx = self._ctx()
        with self.assertRaises(ValidationError):
            privileged_ops.dispatch(
                ctx, {"action": "sshd.reload", "payload": {"x": 1}})
        with self.assertRaises(ValidationError):
            privileged_ops.dispatch(
                ctx, {"action": "sshd.read_config", "payload": {"x": 1}})


if __name__ == "__main__":
    unittest.main()
