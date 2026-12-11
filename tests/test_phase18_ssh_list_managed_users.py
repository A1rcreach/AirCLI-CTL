"""Phase 18 尾巴：ssh list 对清单新增的托管用户误报 missing_key。

根因（实测定位，见 docs/architecture/history/phase-18-ops-execution.md）：
- 特权 helper 的 ssh.read_keys 对 grok / cue 返回正常（readable，
  key_count=1，指纹与清单一致）；root 身份跑 ssh list 也照样报
  missing——直接读兜底的权限问题不是原因。
- 真正的原因是 probe 的 MANAGED_USERS 硬编码只认四名老用户
  （ubuntu/root/opc/ops）。Phase 17 新建 grok / cue 后，probe
  仍按旧名单判定 managed=False，指纹读到了也在
  _collect_user_keys 里被丢掉，快照与 diff 随后都按“没有 key”
  算，于是误报 missing_key。
- 修复：托管用户以清单为准。services/ssh_discovery.discover
  先读清单 ssh 段算出 managed_names 传给 probe；probe 只在
  没传名单时用 MANAGED_USERS 作启动兜底。probe 本身不读清单、
  不维护用户名单；不改 RBAC，不碰特权 helper 的 allowlist。

不联网、不碰真实服务器树。
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain import ssh as ssh_domain  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.platform.probes import ssh_probe  # noqa: E402
from airctl_pkg.services import ssh_discovery  # noqa: E402

GROK_FP = "SHA256:ESP6sJaZxpIWfjyERNXaiku8IHc0oLIGZOXr80E+Ci4"
CUE_FP = "SHA256:UR43V/cPVlDp3Su7Gkl6hNvcFZe/M9I+sHF54W4jo7s"


def _make_ctx():
    base = Path(tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    (root / "inventory").mkdir(parents=True, exist_ok=True)
    (base / "airctl").write_text("#!/bin/sh\n", encoding="utf-8")
    return Context(root=root, user="ops", group="ops",
                   command_name="airctl", pkg_dir=base)


def _privileged_keys(user, fingerprint):
    return {"user": user, "home": f"/home/{user}",
            "ssh_dir_exists": True, "authorized_keys_exists": True,
            "readable": True,
            "keys": [{"fingerprint": fingerprint, "type": "ssh-ed25519",
                      "comment": f"{user}@aircreach"}],
            "key_count": 1, "ssh_dir_mode": "0o700",
            "authorized_keys_mode": "0o600",
            "authorized_keys_owner": user}


def _fake_section_dict():
    return {"users": [
        {"name": "grok", "uid": 1003, "home": "/home/grok",
         "shell": "/bin/bash", "managed": True, "login_allowed": True,
         "policy": "bot", "keys": [
             {"name": "grok@aircreach", "fingerprint": GROK_FP,
              "type": "ssh-ed25519", "comment": "grok@aircreach",
              "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyYhL7f6l5v0lvUmzc5XGMS02i5IG4vGdBwtBfjdilY grok@aircreach",
              "options": "", "added_at": "2026-12-11T06:28:07+00:00",
              "added_by": "airctl", "purpose": "bot:grok",
              "status": "active", "expires_at": None,
              "last_seen_at": None, "last_seen_from": None}],
         "key_count": 1, "note": "", "auth_methods": ["ssh"]},
        {"name": "cue", "uid": 1004, "home": "/home/cue",
         "shell": "/bin/bash", "managed": True, "login_allowed": True,
         "policy": "bot", "keys": [
             {"name": "cue@aircreach", "fingerprint": CUE_FP,
              "type": "ssh-ed25519", "comment": "cue@aircreach",
              "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIATu4xZ7HKvCVo45ThlXSRurxJf4qZbwfpUL7xzWodx cue@aircreach",
              "options": "", "added_at": "2026-12-11T06:28:13+00:00",
              "added_by": "airctl", "purpose": "bot:cue",
              "status": "active", "expires_at": None,
              "last_seen_at": None, "last_seen_from": None}],
         "key_count": 1, "note": "", "auth_methods": ["ssh"]},
    ]}


class TestProbeKeepsManifestManagedKeys(unittest.TestCase):
    """probe：调用方说托管，指纹就留；不说托管，才按兜底名单丢。"""

    def test_collect_keeps_keys_when_caller_says_managed(self):
        ctx = _make_ctx()
        with mock.patch.object(
                ssh_probe.broker_client, "request",
                return_value=_privileged_keys("grok", GROK_FP)):
            user = ssh_probe._collect_user_keys(
                ctx, "grok", 1003, "/home/grok", "/bin/bash",
                managed=True)
        self.assertTrue(user.managed)
        self.assertTrue(user.readable)
        self.assertEqual([k.fingerprint for k in user.keys], [GROK_FP])

    def test_collect_drops_keys_when_not_managed(self):
        #  gate 本身保留：非托管用户的指纹不进快照。
        ctx = _make_ctx()
        with mock.patch.object(
                ssh_probe.broker_client, "request",
                return_value=_privileged_keys("grok", GROK_FP)):
            user = ssh_probe._collect_user_keys(
                ctx, "grok", 1003, "/home/grok", "/bin/bash",
                managed=False)
        self.assertFalse(user.managed)
        self.assertEqual(user.keys, [])

    def test_collect_passes_manifest_names_through(self):
        ctx = _make_ctx()
        passwd = [("grok", 1003, "/home/grok", "/bin/bash"),
                  ("cue", 1004, "/home/cue", "/bin/bash")]

        def fake_privileged(_ctx, action, payload):
            return _privileged_keys(payload["user"],
                                    GROK_FP if payload["user"] == "grok"
                                    else CUE_FP)

        with mock.patch.object(ssh_domain, "parse_passwd",
                               return_value=passwd), \
                mock.patch.object(ssh_probe.broker_client, "request",
                                  side_effect=fake_privileged):
            users, _note = ssh_probe.collect_users(
                ctx, managed_names={"grok"})
        by_name = {u.name: u for u in users}
        self.assertTrue(by_name["grok"].managed)
        self.assertEqual([k.fingerprint for k in by_name["grok"].keys],
                         [GROK_FP])
        # 不在名单里的用户：沿用兜底，仍为非托管、指纹不留。
        self.assertFalse(by_name["cue"].managed)
        self.assertEqual(by_name["cue"].keys, [])


class TestDiscoverUsesManifestManagedNames(unittest.TestCase):
    """discover：managed_names 从清单来，传给 probe；快照不再丢 key。"""

    def test_discover_shows_manifest_managed_keys_no_missing(self):
        ctx = _make_ctx()
        seen = {}

        def fake_collect(_ctx, managed_names=None):
            seen["managed_names"] = managed_names
            grok = ssh_domain.SshUser(
                name="grok", uid=1003, home="/home/grok",
                shell="/bin/bash", managed=True,
                keys=[ssh_domain.SshKey(fingerprint=GROK_FP,
                                        type="ssh-ed25519",
                                        comment="grok@aircreach")],
                key_count=1, ssh_dir_exists=True, ssh_dir_mode=0o700,
                authorized_keys_exists=True, authorized_keys_mode=0o600,
                authorized_keys_owner="grok", readable=True)
            cue = ssh_domain.SshUser(
                name="cue", uid=1004, home="/home/cue",
                shell="/bin/bash", managed=True,
                keys=[ssh_domain.SshKey(fingerprint=CUE_FP,
                                        type="ssh-ed25519",
                                        comment="cue@aircreach")],
                key_count=1, ssh_dir_exists=True, ssh_dir_mode=0o700,
                authorized_keys_exists=True, authorized_keys_mode=0o600,
                authorized_keys_owner="cue", readable=True)
            return ssh_probe.SshScan(users=[grok, cue], sshd=None,
                                     complete=False, note="")

        with mock.patch.object(ssh_discovery.manifest_mod,
                               "load_ssh_section",
                               return_value=_fake_section_dict()), \
                mock.patch.object(ssh_probe, "collect",
                                  side_effect=fake_collect):
            snapshot, drift, _degraded = ssh_discovery.discover(ctx)
        self.assertEqual(seen["managed_names"], {"grok", "cue"})
        by_name = {u["name"]: u for u in snapshot["users"]}
        self.assertEqual([k["fingerprint"]
                          for k in by_name["grok"]["keys"]], [GROK_FP])
        self.assertEqual([k["fingerprint"]
                          for k in by_name["cue"]["keys"]], [CUE_FP])
        self.assertNotIn("missing_key", [d.kind for d in drift])

    def test_discover_falls_back_when_no_manifest(self):
        # 清单读不到：managed_names 传 None，probe 用兜底名单。
        ctx = _make_ctx()
        seen = {}

        def fake_collect(_ctx, managed_names=None):
            seen["managed_names"] = managed_names
            return ssh_probe.SshScan(users=[], sshd=None,
                                     complete=False, note="")

        with mock.patch.object(ssh_discovery.manifest_mod,
                               "load_ssh_section",
                               side_effect=Exception("no manifest")), \
                mock.patch.object(ssh_probe, "collect",
                                  side_effect=fake_collect):
            ssh_discovery.discover(ctx)
        self.assertIsNone(seen["managed_names"])


class TestDiffWouldHaveCaughtBug(unittest.TestCase):
    """对照：指纹在 live 里才不报 missing；丢了就报——本测试在
    修复前（probe 丢指纹）必 fail，修复后必 pass。"""

    def test_missing_key_only_when_live_keys_absent(self):
        expected = {"grok": {GROK_FP: "active"}}
        present = ssh_domain.SshUser(
            name="grok", uid=1003, home="/home/grok", shell="/bin/bash",
            managed=True,
            keys=[ssh_domain.SshKey(fingerprint=GROK_FP)],
            key_count=1, ssh_dir_exists=True, ssh_dir_mode=0o700,
            authorized_keys_exists=True, authorized_keys_mode=0o600,
            readable=True)
        self.assertNotIn("missing_key",
                         [d.kind for d in ssh_domain.diff_ssh(
                             [present], expected=expected)])
        dropped = ssh_domain.SshUser(
            name="grok", uid=1003, home="/home/grok", shell="/bin/bash",
            managed=False, keys=[], key_count=1,
            ssh_dir_exists=True, ssh_dir_mode=0o700,
            authorized_keys_exists=True, authorized_keys_mode=0o600,
            readable=False)
        self.assertIn("missing_key",
                      [d.kind for d in ssh_domain.diff_ssh(
                          [dropped], expected=expected)])


if __name__ == "__main__":
    unittest.main()
