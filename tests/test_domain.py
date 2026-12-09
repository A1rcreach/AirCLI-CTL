"""airctl domain 层单测：纯逻辑，不用 root、不用联网、不用服务器。

跑法：python3 -m unittest discover -s tests -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg import settings  # noqa: E402
from airctl_pkg.domain import context as context_mod  # noqa: E402
from airctl_pkg.domain import kinds  # noqa: E402
from airctl_pkg.domain import manifest as manifest_mod  # noqa: E402
from airctl_pkg.services import installer as installer_mod  # noqa: E402


def make_ctx():
    tmp = Path(tempfile.mkdtemp())
    return context_mod.Context(root=tmp / "aircreach", user="ops", group="ops",
                               command_name="airctl", pkg_dir=tmp)


class TestSettings(unittest.TestCase):
    def test_shared_constants_exist(self):
        # 公共配置项只在这里定义，各层不许各自再写一份
        self.assertEqual(settings.DIR_MODE_SHARED, 0o2770)
        self.assertEqual(settings.DIR_MODE_SYSTEM, 0o2750)
        self.assertTrue(settings.SUDOERS_PATH.as_posix().endswith("ops-airctl"))
        self.assertIn("server", settings.TOP_LEVEL_DIRS)
        self.assertIn(".system", settings.TOP_LEVEL_DIRS)


class TestKinds(unittest.TestCase):
    def test_all_kinds_have_target(self):
        ctx = make_ctx()
        for kind in kinds.KINDS:
            target = kinds.target_dir(ctx, kind, "demo")
            self.assertTrue(str(target).startswith(str(ctx.root)))

    def test_system_kinds_need_sudo(self):
        self.assertTrue(kinds.KINDS["system"].sudo)
        self.assertTrue(kinds.KINDS["env"].sudo)
        self.assertFalse(kinds.KINDS["server"].sudo)
        self.assertFalse(kinds.KINDS["container"].sudo)


class TestManifest(unittest.TestCase):
    def test_record_roundtrip(self):
        ctx = make_ctx()
        manifest_mod.record(ctx, "demo", "server", "skeleton", "/aircreach/server/demo")
        items = manifest_mod.load_manifest(ctx)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].name, "demo")
        self.assertEqual(items[0].kind, "server")

    def test_record_replaces_same_name(self):
        ctx = make_ctx()
        manifest_mod.record(ctx, "demo", "server", "skeleton", "/a")
        manifest_mod.record(ctx, "demo", "server", "skeleton", "/b")
        items = manifest_mod.load_manifest(ctx)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].target, "/b")


class TestComposeAnalysis(unittest.TestCase):
    def test_flags_host_paths_outside_root(self):
        text = """
services:
  web:
    image: nginx:latest
    ports: ["8080:80"]
    volumes:
      - /aircreach/container/web/data:/data
      - /etc/passwd:/etc/passwd:ro
"""
        info = installer_mod.analyze_compose_text(text, "/aircreach")
        self.assertEqual(info["images"], ["nginx:latest"])
        self.assertEqual(info["ports"], ["8080:80"])
        self.assertIn("/etc/passwd", info["bad"])
        self.assertNotIn("/aircreach/container/web/data", info["bad"])

    def test_clean_compose_has_no_bad(self):
        text = "services:\n  a:\n    image: x:1\n    volumes:\n      - ./data:/data\n"
        info = installer_mod.analyze_compose_text(text, "/aircreach")
        self.assertEqual(info["bad"], [])


if __name__ == "__main__":
    unittest.main()
