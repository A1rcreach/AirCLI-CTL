"""Phase 21：ops 不能 su 到 root。

覆盖（见 docs/architecture/history/phase-21-ops-no-su-root.md）：
- domain/pam.py 纯函数：限制行的插入（幂等）、位置校验、组判定；
- 线上回归（只在服务器以 root 跑时执行，本机自动跳过）：
  /etc/pam.d/su 里有限制行且位置合规；ops su root 当场被拒
  （Permission denied，连密码都不问）；ops sudo -i 仍被拒；
  ubuntu 在 sudo 组、ops 不在。
"""
import grp
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.domain import pam as pam_mod  # noqa: E402
from airctl_pkg.domain.errors import ValidationError  # noqa: E402

# 改动前的 /etc/pam.d/su 原文（2026-12-11 线上实查，Ubuntu 24.04 默认）。
SU_BEFORE = """#
# The PAM configuration file for the Shadow `su' service
#

# This allows root to su without passwords (normal operation)
auth       sufficient pam_rootok.so

# Uncomment this to force users to be a member of group wheel
# before they can use `su'. You can also add "group=foo"
# to the end of this line if you want to use a group other
# than the default "wheel" (but this may have side effect of
# denying "root" user, unless she's a member of "foo" or explicitly
# permitted earlier by e.g. "sufficient pam_rootok.so").
# (Replaces the `SU_WHEEL_ONLY' option from login.defs)
# auth       required   pam_wheel.so

# Uncomment this if you want wheel members to be able to
# su without a password.
# auth       sufficient pam_wheel.so trust

# Uncomment this if you want members of a specific group to not
# be allowed to use su at all.
# auth       required   pam_wheel.so deny group=nosu

# Uncomment and edit /etc/security/time.conf if you need to set
# time restrainst on su usage.
# (Replaces the `PORTTIME_CHECKS_ENAB' option from login.defs
# as well as /etc/porttime)
# account    requisite  pam_time.so

# This module parses environment configuration file(s)
# and also allows you to use an extended config
# file /etc/security/pam_env.conf.
# 
# parsing /etc/environment needs "readenv=1"
session       required   pam_env.so readenv=1
# locale variables are also kept into /etc/default/locale in etch
# reading this file *in addition to /etc/environment* does not hurt
session       required   pam_env.so readenv=1 envfile=/etc/default/locale

# Defines the MAIL environment variable
# However, userdel also needs MAIL_DIR and MAIL_FILE variables
# in /etc/login.defs to make sure that removing a user 
# also removes the user's mail spool file.
# See comments in /etc/login.defs
#
# "nopen" stands to avoid reporting new mail when su'ing to another user
session    optional   pam_mail.so nopen

# Sets up user limits according to /etc/security/limits.conf
# (Replaces the use of /etc/limits in old login)
session    required   pam_limits.so

# The standard Unix authentication modules, used with
# NIS (man nsswitch) as well as normal /etc/passwd and
# /etc/shadow entries.
@include common-auth
@include common-account
@include common-session


"""


class TestPamRestrictionPure(unittest.TestCase):
    def test_before_has_no_restriction(self):
        st = pam_mod.restriction_status(SU_BEFORE)
        self.assertFalse(st["present"])
        self.assertIsNone(st["group"])
        self.assertTrue(st["rootok_present"])
        problems = pam_mod.validate_su_config(SU_BEFORE)
        self.assertEqual(len(problems), 1)
        self.assertIn("pam_wheel.so", problems[0])

    def test_ensure_inserts_after_rootok_and_is_idempotent(self):
        after = pam_mod.ensure_restriction(SU_BEFORE)
        lines = after.splitlines()
        rootok = lines.index("auth       sufficient pam_rootok.so")
        self.assertEqual(lines[rootok + 1], pam_mod.WHEEL_LINE)
        self.assertEqual(pam_mod.validate_su_config(after), [])
        self.assertEqual(pam_mod.ensure_restriction(after), after)

    def test_ensure_refuses_unknown_structure(self):
        with self.assertRaises(ValidationError):
            pam_mod.ensure_restriction("auth required pam_unix.so\n")

    def test_ensure_refuses_wrong_group_instead_of_silently_rewriting(self):
        other = SU_BEFORE.replace(
            "auth       sufficient pam_rootok.so",
            "auth       sufficient pam_rootok.so\n"
            "auth       required   pam_wheel.so group=wheel",
        )
        with self.assertRaises(ValidationError):
            pam_mod.ensure_restriction(other)
        problems = pam_mod.validate_su_config(other)
        self.assertEqual(len(problems), 1)
        self.assertIn("wheel", problems[0])

    def test_wheel_line_before_common_auth_is_required(self):
        bad = pam_mod.ensure_restriction(SU_BEFORE)
        bad = bad.replace(
            pam_mod.WHEEL_LINE + "\n", "", 1
        ) + pam_mod.WHEEL_LINE + "\n"
        problems = pam_mod.validate_su_config(bad)
        self.assertEqual(len(problems), 1)
        self.assertIn("位置不对", problems[0])

    def test_may_su_to_root(self):
        self.assertTrue(pam_mod.may_su_to_root(True, {"ops"}))
        self.assertFalse(pam_mod.may_su_to_root(False, {"ops"}))
        self.assertFalse(pam_mod.may_su_to_root(False, set()))
        self.assertTrue(
            pam_mod.may_su_to_root(False, {"ubuntu", "sudo", "ops"})
        )


ON_SERVER = os.geteuid() == 0 and Path("/aircreach").is_dir()


@unittest.skipUnless(ON_SERVER, "只在服务器以 root 跑时执行线上回归")
class TestOpsCannotSuToRootLive(unittest.TestCase):
    def test_live_su_config_is_restricted(self):
        content = Path("/etc/pam.d/su").read_text(encoding="utf-8")
        self.assertEqual(pam_mod.validate_su_config(content), [])
        st = pam_mod.restriction_status(content)
        self.assertEqual(st["group"], "sudo")

    def test_live_ops_su_root_is_denied_before_password(self):
        proc = subprocess.run(
            ["sudo", "-u", "ops", "su", "-",
             "root", "-c", "id"],
            stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("Permission denied", combined)

    def test_live_ops_sudo_interactive_is_still_refused(self):
        proc = subprocess.run(
            ["sudo", "-u", "ops", "sudo", "-i"],
            stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=30,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_live_ubuntu_in_sudo_group_ops_not(self):
        sudo_members = set(grp.getgrnam("sudo").gr_mem)
        self.assertIn("ubuntu", sudo_members)
        self.assertNotIn("ops", sudo_members)

    def test_live_airctl_still_works_after_pam_change(self):
        proc = subprocess.run(
            ["airctl", "health"], capture_output=True,
            text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"status": "UP"', proc.stdout)


if __name__ == "__main__":
    unittest.main()
