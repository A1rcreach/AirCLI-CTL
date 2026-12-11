"""Phase 16 R-07（精修行 8）：AuthPlugin 契约测试。

同一套用例跑两遍——一遍内存 fake 适配器、一遍真实 SshAuthPlugin
（staging 临时根目录）——行为必须一致。

范围说明（诚实边界）：
- 读路径（list_credentials / read_key_lines / read_sshd /
  read_drop_in / read_pins）两边都跑同一套形状断言。
- 写路径只测“拒绝行为一致”：非法用户、非法 key 行、空列表、
  重复指纹、禁区 sshd 设置——两边都必须在写盘之前以同一类错误
  拒绝。写成功的回放只在 fake 上测：真实插件的写会动真实用户
  的 authorized_keys / 真实 sshd 配置，契约测试不替用户写。
- 真实插件用例只在 root + 本机有 sshd 时跑（staging 门），
  否则 skip；服务器上全部跑。
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from airctl_pkg.domain import ssh as ssh_domain
from airctl_pkg.domain import user as user_domain
from airctl_pkg.domain.context import Context
from airctl_pkg.domain.errors import (
    PermissionBoundaryError, ValidationError)
from airctl_pkg.plugins.ssh import SshAuthPlugin


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _make_keypair(directory):
    """生成一对测试用 ed25519 密钥，返回 (私钥路径, 公钥行)。"""
    key_path = Path(directory) / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "",
                    "-f", str(key_path), "-C", "contract-test"],
                   check=True, capture_output=True)
    line = (Path(str(key_path) + ".pub").read_text(
        encoding="utf-8").strip())
    return key_path, line


class InMemoryAuthPlugin:
    """AuthPlugin 的内存替身：与真实插件同一套校验、同一返回形状。

    校验直接调 domain/ssh 的纯函数（真实路径的 root 侧用的也是
    它们），所以“拒绝原因一致”是结构保证，不是巧合。
    """

    name = "fake-contract"

    def __init__(self, key_lines=None, sshd=None, drop_in=None, pins=None):
        self._lines = list(key_lines or [])
        self._sshd = sshd or {
            "config_valid": True,
            "effective": {"passwordauthentication": "no",
                          "permitrootlogin": "prohibit-password"},
            "managed": {"passwordauthentication": "no"},
            "observed": {},
            "config_hash": "fake",
            "config_sources": ["/etc/ssh/sshd_config"]}
        self._drop_in = drop_in or {}
        self._pins = pins or []

    # -- 凭证 --------------------------------------------------------
    def list_credentials(self, ctx, user):
        credentials = []
        for line in self._lines:
            parsed = ssh_domain.parse_authorized_keys_line(line)
            if parsed is None:
                continue
            disabled, info = parsed
            if disabled:
                continue
            credentials.append(user_domain.AuthCredential(
                fingerprint=info["fingerprint"], type=info["type"],
                comment=info["comment"], status="active",
                added_by="external", added_at=""))
        return credentials

    def read_key_lines(self, ctx, user):
        return list(self._lines)

    def write_key_lines(self, ctx, user, lines, backup_name,
                        confirm_root=False):
        self._validate_user_writable(user)
        # 与真实插件同一条 RBAC 规则（domain/rbac REQUIRE）：写 root
        # 的密钥必须带 confirm_root 断言，否则拒绝——fake 与 real 的
        # 拒绝行为一致（Phase 16 R-09）。
        if user == "root" and confirm_root is not True:
            raise PermissionBoundaryError(
                "写 root 的 authorized_keys 需要显式确认："
                "请带上 --confirm-root（缺断言 confirm_root）。")
        if not isinstance(lines, list) or not lines or len(lines) > 64:
            raise ValidationError("authorized_keys 行列表无效。")
        parsed = []
        for line in lines:
            if not isinstance(line, str):
                raise ValidationError("authorized_keys 行必须是文本。")
            item = ssh_domain.parse_authorized_keys_line(line)
            if item is None:
                raise ValidationError(f"authorized_keys 行无效：{line[:40]}")
            parsed.append(item)
        active_fps = {info["fingerprint"]
                      for disabled, info in parsed if not disabled}
        if not active_fps:
            raise ValidationError(
                "拒绝写入没有 active 密钥的 authorized_keys。")
        all_fps = [info["fingerprint"] for _disabled, info in parsed]
        if len(set(all_fps)) != len(all_fps):
            raise ValidationError("authorized_keys 里有重复指纹的密钥。")
        self._lines = list(lines)
        return {"user": user, "fingerprints": sorted(active_fps),
                "key_count": len(active_fps), "backup_path": "",
                "ssh_dir_mode": "0700", "authorized_keys_mode": "0600"}

    @staticmethod
    def _validate_user_writable(user):
        # 与 privileged_ops._ssh_managed_home 同一规则：可写用户只有
        # ubuntu/root/opc，ops 不作 SSH 登录。
        from airctl_pkg.domain.validation import validate_user_name
        user = validate_user_name(user)
        if user not in ("ubuntu", "root", "opc"):
            raise PermissionBoundaryError(
                f"拒绝管理用户 {user} 的 SSH 密钥（ops 不作 SSH 登录，"
                "可写用户只有 ubuntu, root, opc）。")

    # -- sshd 配置 ----------------------------------------------------
    def read_sshd(self, ctx):
        return dict(self._sshd)

    def read_drop_in(self, ctx):
        return {"exists": bool(self._drop_in), "content": "",
                "settings": dict(self._drop_in)}

    def read_pins(self, ctx):
        return {"pins": [{"file": item["file"],
                          "settings": dict(item["settings"])}
                         for item in self._pins]}

    def write_sshd_settings(self, ctx, settings, backup_name):
        if not isinstance(settings, dict) or not settings:
            raise ValidationError("sshd.config 的 settings 无效。")
        changes = {}
        for name, value in settings.items():
            # 与真实插件同一条校验（校验链的 sshd_settings 步，
            # Phase 16 R-11）：名与值都走 domain/ssh 的同一函数，
            # 禁区/非托管的错误与 helper 逐字相同。
            if value is None:
                changes[ssh_domain.validate_sshd_setting_name(name)] = None
                continue
            if not isinstance(value, str):
                key = ssh_domain.validate_sshd_setting_name(name)
                raise ValidationError(f"sshd 设置 {key} 的值必须是文本。")
            _k, canonical = ssh_domain.validate_sshd_setting(name, value)
            changes[_k] = canonical
        merged = {k: v for k, v in self._drop_in.items()}
        for key, value in changes.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        self._drop_in = merged
        return {"drop_in": "99-airctl.conf", "settings": dict(merged),
                "effective": dict(merged), "managed": dict(merged),
                "config_hash": "fake", "config_sources": [],
                "config_valid": True, "reloaded": True,
                "previous_existed": False, "backup_path": ""}


class AuthPluginContractTests:
    """契约用例（mixin）：fake 与真实插件各跑一遍，结果必须一致。

    读路径断言形状与不变量（不比较具体值——两边读的是不同的
    live 数据）；写路径断言拒绝行为一致（同一类错误、同一原因）。
    """

    plugin = None  # 子类注入
    key_line = ""  # 子类注入一条有效公钥行
    fingerprint = ""

    def setUp(self):
        self.ctx = make_ctx()

    # -- 读路径：形状与不变量 ----------------------------------------
    def test_list_credentials_shape(self):
        creds = self.plugin.list_credentials(self.ctx, "root")
        self.assertIsInstance(creds, list)
        for cred in creds:
            self.assertIsInstance(cred, user_domain.AuthCredential)
            self.assertTrue(
                ssh_domain.is_valid_fingerprint(cred.fingerprint),
                f"指纹格式无效：{cred.fingerprint}")
            self.assertEqual(cred.status, "active")
            self.assertTrue(cred.type)

    def test_read_key_lines_shape(self):
        lines = self.plugin.read_key_lines(self.ctx, "root")
        self.assertIsInstance(lines, list)
        for line in lines:
            self.assertIsInstance(line, str)
            if line.strip() and not line.lstrip().startswith("#"):
                parsed = ssh_domain.parse_authorized_keys_line(line)
                self.assertIsNotNone(parsed, f"行无法解析：{line[:40]}")

    def test_read_sshd_shape(self):
        data = self.plugin.read_sshd(self.ctx)
        self.assertIsInstance(data.get("config_valid"), bool)
        self.assertIsInstance(data.get("effective"), dict)
        self.assertIsInstance(data.get("managed"), dict)
        self.assertTrue(set(data["managed"]) <=
                        set(ssh_domain.MANAGED_SSHD_SETTINGS))

    def test_read_drop_in_shape(self):
        data = self.plugin.read_drop_in(self.ctx)
        self.assertIsInstance(data.get("settings"), dict)

    def test_read_pins_shape(self):
        data = self.plugin.read_pins(self.ctx)
        self.assertIsInstance(data.get("pins"), list)
        for pin in data["pins"]:
            self.assertIsInstance(pin.get("file"), str)
            self.assertIsInstance(pin.get("settings"), dict)

    # -- 写路径：拒绝行为一致 ----------------------------------------
    def test_write_key_lines_rejects_unmanaged_user(self):
        with self.assertRaises(PermissionBoundaryError):
            self.plugin.write_key_lines(
                self.ctx, "ops", [self.key_line],
                "2026-12-11-000000-ssh-keys-test")

    def test_write_key_lines_rejects_invalid_line(self):
        with self.assertRaises(ValidationError):
            self.plugin.write_key_lines(
                self.ctx, "ubuntu", ["not-a-key"],
                "2026-12-11-000000-ssh-keys-test")

    def test_write_key_lines_rejects_empty(self):
        with self.assertRaises(ValidationError):
            self.plugin.write_key_lines(
                self.ctx, "ubuntu", [],
                "2026-12-11-000000-ssh-keys-test")

    def test_write_key_lines_rejects_duplicate_fingerprint(self):
        with self.assertRaises(ValidationError):
            self.plugin.write_key_lines(
                self.ctx, "ubuntu", [self.key_line, self.key_line],
                "2026-12-11-000000-ssh-keys-test")

    def test_write_sshd_settings_rejects_forbidden(self):
        # AuthorizedKeysFile 是禁区设置（NO_TOUCH），不是托管设置。
        with self.assertRaises(ValidationError):
            self.plugin.write_sshd_settings(
                self.ctx, {"AuthorizedKeysFile": "/tmp/x"},
                "2026-12-11-000000-ssh-keys-test")

    def test_write_sshd_settings_rejects_unknown_setting(self):
        with self.assertRaises(ValidationError):
            self.plugin.write_sshd_settings(
                self.ctx, {"BogusSetting": "1"},
                "2026-12-11-000000-ssh-keys-test")

    def test_write_root_key_lines_needs_confirm_root(self):
        # RBAC 规则 fake/real 一致（Phase 16 R-09）：写 root 的密钥
        # 缺 confirm_root 拒绝——拒绝发生在 admission 之前，不碰文件，
        # 所以真实插件也可以跑这一例（成功分支只在 fake 上跑）。
        with self.assertRaises(PermissionBoundaryError):
            self.plugin.write_key_lines(
                self.ctx, "root", [self.key_line],
                "2026-12-11-000000-ssh-keys-test")


class TestFakeAuthPluginContract(AuthPluginContractTests,
                                 unittest.TestCase):
    """fake 适配器跑契约用例 + 写成功回放（只在 fake 上测）。"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp()
        _key_path, cls.key_line = _make_keypair(cls._tmp)
        cls.fingerprint = ssh_domain.parse_public_key_line(
            cls.key_line)["fingerprint"]

    def setUp(self):
        super().setUp()
        self.plugin = InMemoryAuthPlugin(key_lines=[self.key_line])

    def test_write_key_lines_roundtrip(self):
        result = self.plugin.write_key_lines(
            self.ctx, "ubuntu", [self.key_line],
            "2026-12-11-000000-ssh-keys-test")
        self.assertEqual(result["fingerprints"], [self.fingerprint])
        creds = self.plugin.list_credentials(self.ctx, "ubuntu")
        self.assertEqual([c.fingerprint for c in creds],
                         [self.fingerprint])
        self.assertEqual(self.plugin.read_key_lines(self.ctx, "ubuntu"),
                         [self.key_line])

    def test_write_root_key_lines_needs_confirm_root(self):
        # RBAC 规则 fake/real 一致（Phase 16 R-09）：写 root 的密钥
        # 缺 confirm_root 拒绝（mixin 已测）；带上断言放行——成功
        # 分支只在 fake 上跑，不碰真实 root 的 authorized_keys。
        with self.assertRaises(PermissionBoundaryError):
            self.plugin.write_key_lines(
                self.ctx, "root", [self.key_line],
                "2026-12-11-000000-ssh-keys-test")
        result = self.plugin.write_key_lines(
            self.ctx, "root", [self.key_line],
            "2026-12-11-000000-ssh-keys-test", confirm_root=True)
        self.assertEqual(result["fingerprints"], [self.fingerprint])

    def test_write_sshd_settings_roundtrip(self):
        result = self.plugin.write_sshd_settings(
            self.ctx, {"ClientAliveInterval": "0"},
            "2026-12-11-000000-ssh-keys-test")
        self.assertEqual(result["settings"].get("clientaliveinterval"), "0")
        self.assertEqual(
            self.plugin.read_drop_in(self.ctx)["settings"].get(
                "clientaliveinterval"), "0")


@unittest.skipUnless(
    shutil.which("sshd") and os.geteuid() == 0,
    "真实 AuthPlugin 契约需要 root + 本机 sshd（staging 门）。")
class TestRealAuthPluginContract(AuthPluginContractTests,
                                 unittest.TestCase):
    """真实 SshAuthPlugin 跑同一套契约用例（只读 + 拒绝行为）。"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp()
        _key_path, cls.key_line = _make_keypair(cls._tmp)
        cls.fingerprint = ssh_domain.parse_public_key_line(
            cls.key_line)["fingerprint"]

    def setUp(self):
        super().setUp()
        self.plugin = SshAuthPlugin()


if __name__ == "__main__":
    unittest.main()
