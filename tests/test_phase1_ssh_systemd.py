"""Phase 1: SSH + systemd 只读发现的单元测试（纯函数，不需 root）。

Fixture 取自服务器真实输出（tests/fixtures/）：
- sshd_T.txt：sudo sshd -T（托管项 + 只读项）
- passwd.txt：/etc/passwd 里可登录用户的行
- keygen_l.txt：ssh-keygen -l -f /home/ubuntu/.ssh/authorized_keys
  （只有指纹、注释、算法——公钥全文不在 fixture 里）
- systemctl_show_full.txt：1panel-core / komari-agent / ssh.service 的
  systemctl show（7 个字段，含 NeedDaemonReload=yes）
- list_unit_files.txt：systemctl list-unit-files --type=service 节选
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain import observed, ssh as ssh_domain  # noqa: E402
from airctl_pkg.domain import systemd_units as units_domain  # noqa: E402
from airctl_pkg.platform.probes import systemd_probe  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def _show_block(name):
    """从 systemctl_show_full.txt 里取某 unit 的 show 文本。"""
    current = None
    lines = []
    for line in fixture("systemctl_show_full.txt").splitlines():
        if line.startswith("== "):
            if current == name:
                return "\n".join(lines)
            current = line.strip("= ").strip()
            lines = []
        elif current:
            lines.append(line)
    if current == name:
        return "\n".join(lines)
    raise AssertionError(f"fixture 里没有 {name}")


class TestParsePasswd(unittest.TestCase):
    def test_login_users_only(self):
        users = ssh_domain.parse_passwd(fixture("passwd.txt"))
        names = [u[0] for u in users]
        self.assertIn("ubuntu", names)
        self.assertIn("ops", names)
        self.assertIn("opc", names)
        self.assertIn("root", names)
        # nologin/false shell 的用户不算登录用户（包括 /usr/bin/false
        # 的 snap 系统用户）。
        self.assertNotIn("daemon", names)
        self.assertNotIn("snap_daemon", names)
        ubuntu = [u for u in users if u[0] == "ubuntu"][0]
        self.assertEqual(ubuntu, ("ubuntu", 1001, "/home/ubuntu", "/bin/bash"))
        ops = [u for u in users if u[0] == "ops"][0]
        self.assertEqual(ops[2], "/aircreach")


class TestParseSshdT(unittest.TestCase):
    def test_managed_settings(self):
        effective = ssh_domain.parse_sshd_T(fixture("sshd_T.txt"))
        self.assertEqual(effective["port"], "22")
        self.assertEqual(effective["permitrootlogin"], "without-password")
        self.assertEqual(effective["passwordauthentication"], "no")
        self.assertEqual(effective["pubkeyauthentication"], "yes")
        self.assertEqual(effective["maxauthtries"], "6")
        self.assertEqual(effective["logingracetime"], "120")
        self.assertEqual(effective["clientaliveinterval"], "0")
        self.assertEqual(effective["strictmodes"], "yes")

    def test_config_hash_stable_and_sensitive(self):
        snap1 = ssh_domain.sshd_config_snapshot(
            ssh_domain.parse_sshd_T(fixture("sshd_T.txt")),
            file_hashes=["/etc/ssh/sshd_config:aaa"],
            config_sources=["/etc/ssh/sshd_config"])
        snap2 = ssh_domain.sshd_config_snapshot(
            ssh_domain.parse_sshd_T(fixture("sshd_T.txt")),
            file_hashes=["/etc/ssh/sshd_config:aaa"],
            config_sources=["/etc/ssh/sshd_config"])
        self.assertEqual(snap1.config_hash, snap2.config_hash)
        changed = dict(snap1.managed)
        changed["port"] = "2222"
        snap3 = ssh_domain.sshd_config_snapshot(
            changed, file_hashes=["/etc/ssh/sshd_config:aaa"])
        self.assertNotEqual(snap1.config_hash, snap3.config_hash)
        snap4 = ssh_domain.sshd_config_snapshot(
            ssh_domain.parse_sshd_T(fixture("sshd_T.txt")),
            file_hashes=["/etc/ssh/sshd_config:bbb"])
        self.assertNotEqual(snap1.config_hash, snap4.config_hash)


class TestParseKeygenL(unittest.TestCase):
    def test_two_keys_fingerprints_only(self):
        keys = ssh_domain.parse_ssh_keygen_l(fixture("keygen_l.txt"))
        self.assertEqual(len(keys), 2)
        fingerprints = {k.fingerprint for k in keys}
        self.assertIn("SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg",
                      fingerprints)
        for key in keys:
            self.assertEqual(key.type, "ssh-ed25519")
            self.assertTrue(ssh_domain.is_valid_fingerprint(key.fingerprint))
        comments = {k.comment for k in keys}
        self.assertEqual(comments, {"aircreach-tokyo", "muse-aircreach-ubuntu"})

    def test_bad_lines_skipped(self):
        keys = ssh_domain.parse_ssh_keygen_l(
            "not a key line\n256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= x (ED25519)\n")
        self.assertEqual(len(keys), 1)


class TestDiffSsh(unittest.TestCase):
    def _user(self, name, managed=True, dir_mode=0o700, file_mode=0o600):
        return ssh_domain.SshUser(
            name=name, uid=1001, home=f"/home/{name}", shell="/bin/bash",
            managed=managed, ssh_dir_exists=True, ssh_dir_mode=dir_mode,
            authorized_keys_exists=True, authorized_keys_mode=file_mode,
            keys=[ssh_domain.SshKey(
                fingerprint="SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg",
                type="ssh-ed25519", comment="muse-aircreach-ubuntu")])

    def test_phase1_no_expected_no_key_drift(self):
        # Phase 1 清单里没有 ssh 段：没有期望值就不对 key 下结论。
        drift = ssh_domain.diff_ssh([self._user("ubuntu")], expected={})
        self.assertEqual(drift, [])

    def test_perms_drift(self):
        drift = ssh_domain.diff_ssh(
            [self._user("ubuntu", dir_mode=0o755, file_mode=0o644)],
            expected={})
        kinds = [d.kind for d in drift]
        self.assertEqual(kinds, ["ssh_perms", "ssh_perms"])
        self.assertTrue(all(d.severity == "error" for d in drift))

    def test_unregistered_and_missing_key(self):
        drift = ssh_domain.diff_ssh([self._user("ubuntu")], expected={
            "ubuntu": {"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}})
        kinds = sorted(d.kind for d in drift)
        self.assertEqual(kinds, ["missing_key", "unregistered_key"])


class TestParseSystemctlShowFull(unittest.TestCase):
    def test_need_daemon_reload(self):
        obs = units_domain.parse_systemctl_show_full(
            "1panel-core.service", _show_block("1panel-core.service"))
        self.assertEqual(obs.load_state, "loaded")
        self.assertEqual(obs.active_state, "active")
        self.assertEqual(obs.sub_state, "running")
        self.assertEqual(obs.main_pid, 21292)
        self.assertTrue(obs.need_daemon_reload)
        self.assertEqual(obs.n_restarts, 0)
        self.assertEqual(obs.fragment_path,
                         "/etc/systemd/system/1panel-core.service")

    def test_ssh_service_loaded(self):
        obs = units_domain.parse_systemctl_show_full(
            "ssh.service", _show_block("ssh.service"))
        self.assertEqual(obs.active_state, "active")
        self.assertFalse(obs.need_daemon_reload)

    def test_old_probe_still_parses_fixture(self):
        # 旧的 systemd_probe 解析（MainPID/ActiveState）不受扩展影响。
        state = systemd_probe.parse_systemctl_show(
            "komari-agent.service", _show_block("komari-agent.service"))
        self.assertEqual(state.pid, 19836)
        self.assertEqual(state.active_state, "active")


class TestClassifyUnit(unittest.TestCase):
    def test_managed(self):
        self.assertEqual(
            units_domain.classify_unit("airctl-cursor.service"), "managed")

    def test_external_from_manifest(self):
        self.assertEqual(
            units_domain.classify_unit(
                "komari-agent.service",
                external_units=("komari-agent.service",)), "external")

    def test_external_from_local_file(self):
        self.assertEqual(
            units_domain.classify_unit(
                "1panel-core.service", fragment_is_local_file=True),
            "external")

    def test_system_by_default(self):
        self.assertEqual(
            units_domain.classify_unit("containerd.service"), "system")
        self.assertEqual(
            units_domain.classify_unit("ssh.service"), "system")

    def test_list_unit_files(self):
        units = units_domain.parse_list_unit_files(
            fixture("list_unit_files.txt"))
        names = [u for u, _ in units]
        self.assertIn("1panel-core.service", names)
        self.assertIn("komari-agent.service", names)
        self.assertIn("containerd.service", names)


class TestDiffUnits(unittest.TestCase):
    def _obs(self, unit, origin, **kw):
        base = dict(unit=unit, origin=origin, load_state="loaded",
                    active_state="active", sub_state="running",
                    fragment_path=f"/etc/systemd/system/{unit}",
                    main_pid=100, n_restarts=0, need_daemon_reload=False,
                    in_manifest=False, probed=True)
        base.update(kw)
        return units_domain.UnitObservation(**base)

    def _record(self, name, unit, status="installed"):
        from airctl_pkg.domain.manifest import InstallRecord
        return InstallRecord(name=name, kind="system",
                             status={"state": status, "service_unit": unit})

    def test_unit_changed_drift(self):
        obs = [self._obs("1panel-core.service", "external",
                         need_daemon_reload=True, in_manifest=True,
                         service="1panel")]
        drift = units_domain.diff_units(
            obs, [self._record("1panel", "1panel-core.service")])
        self.assertEqual([d.kind for d in drift], ["unit_changed"])
        self.assertEqual(drift[0].severity, "warn")

    def test_missing_unit_when_file_gone(self):
        obs = [self._obs("komari-agent.service", "external",
                         load_state="not-found", fragment_path="",
                         main_pid=None, in_manifest=True,
                         service="komari-agent")]
        drift = units_domain.diff_units(
            obs, [self._record("komari-agent", "komari-agent.service")])
        self.assertEqual([d.kind for d in drift], ["missing_unit"])

    def test_unregistered_managed_unit_is_error(self):
        obs = [self._obs("airctl-foo.service", "managed")]
        drift = units_domain.diff_units(obs, [])
        self.assertEqual([(d.kind, d.severity) for d in drift],
                         [("unregistered_unit", "error")])

    def test_unregistered_external_unit_is_info(self):
        obs = [self._obs("some-tool.service", "external")]
        drift = units_domain.diff_units(obs, [])
        self.assertEqual([(d.kind, d.severity) for d in drift],
                         [("unregistered_external_unit", "info")])

    def test_restart_loop_threshold(self):
        obs = [self._obs("airctl-cursor.service", "managed", n_restarts=5,
                         in_manifest=True, service="cursor")]
        drift = units_domain.diff_units(
            obs, [self._record("cursor", "airctl-cursor.service")])
        self.assertIn("restart_loop", [d.kind for d in drift])
        obs[0].n_restarts = 4
        drift = units_domain.diff_units(
            obs, [self._record("cursor", "airctl-cursor.service")])
        self.assertNotIn("restart_loop", [d.kind for d in drift])

    def test_unit_inactive_only_when_manifest_active(self):
        obs = [self._obs("komari-agent.service", "external",
                         active_state="inactive", in_manifest=True,
                         service="komari-agent")]
        drift = units_domain.diff_units(
            obs, [self._record("komari-agent", "komari-agent.service",
                               status="active")])
        self.assertIn("unit_inactive", [d.kind for d in drift])
        drift = units_domain.diff_units(
            obs, [self._record("komari-agent", "komari-agent.service",
                               status="installed")])
        self.assertNotIn("unit_inactive", [d.kind for d in drift])

    def test_unprobed_units_produce_no_state_drift(self):
        obs = [self._obs("containerd.service", "system", probed=False,
                         load_state="unknown", active_state="unknown")]
        self.assertEqual(units_domain.diff_units(obs, []), [])


class TestSnapshotShape(unittest.TestCase):
    def test_build_snapshot_accepts_ssh_and_units(self):
        snap = observed.build_snapshot(
            [], [], [], [], version=1, system_services=[],
            ssh={"users": [], "sshd": {"port": "22"}},
            units=[{"unit": "ssh.service", "origin": "system"}])
        self.assertEqual(snap["ssh"]["sshd"]["port"], "22")
        self.assertEqual(snap["units"][0]["unit"], "ssh.service")
        # 旧调用方式（不传 ssh/units）仍然能用。
        snap2 = observed.build_snapshot([], [], [], [])
        self.assertEqual(snap2["ssh"], {"users": [], "sshd": None})
        self.assertEqual(snap2["units"], [])


if __name__ == "__main__":
    unittest.main()
