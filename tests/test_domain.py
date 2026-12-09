"""AirCLI 领域与安全边界回归测试，不需要 root、systemd 或联网。"""
import json
import grp
import os
import pwd
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg import settings  # noqa: E402
from airctl_pkg.domain.context import Context  # noqa: E402
from airctl_pkg.domain.errors import (  # noqa: E402
    PathBoundaryError, ProbeError, StorageError, UnsafePathError, ValidationError,
)
from airctl_pkg.domain import kinds, manifest  # noqa: E402
from airctl_pkg.domain.service_spec import ServiceSpec, probe_service  # noqa: E402
from airctl_pkg.domain.validation import (  # noqa: E402
    validate_apt_package, validate_instance_name, validate_relative_path,
)
from airctl_pkg.platform import config, fs, shell, systemd, privileges, privileged_ops  # noqa: E402
from airctl_pkg.services import installer, registration, service_manager, storage  # noqa: E402


def make_ctx(base=None):
    base = Path(base or tempfile.mkdtemp()).absolute()
    root = base / "aircreach"
    root.mkdir(parents=True, exist_ok=True)
    return Context(root=root, user="ops", group="ops", command_name="airctl", pkg_dir=base)


class TestValidation(unittest.TestCase):
    def test_instance_name_rejects_traversal_and_shell_metacharacters(self):
        for value in ("../etc", "/tmp/x", "x;id", "x\nfoo", "..", ""):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_instance_name(value)
        self.assertEqual(validate_instance_name("worker-1"), "worker-1")

    def test_relative_directory_rejects_escape(self):
        for value in ("../etc", "a/../../b", "/etc", r"a\b", "a\n"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_relative_path(value)
        self.assertEqual(validate_relative_path("state/cache"), "state/cache")
        self.assertEqual(validate_relative_path(".", allow_dot=True), ".")

    def test_root_path_is_normalized_and_system_roots_are_rejected(self):
        from airctl_pkg.domain.validation import validate_root
        self.assertEqual(validate_root("/srv/../aircreach"), Path("/aircreach"))
        for value in ("/", "/etc", "/tmp/../etc", "/usr/local"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_root(value)

    def test_apt_package_must_be_one_package(self):
        self.assertEqual(validate_apt_package("nginx"), "nginx")
        for value in ("nginx;id", "nginx htop", "$(id)"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                validate_apt_package(value)


class TestRootPathSafety(unittest.TestCase):
    def test_rejects_lexical_escape(self):
        ctx = make_ctx()
        with self.assertRaises(PathBoundaryError):
            fs.safe_path(ctx.root, ctx.root / ".." / "outside")

    def test_rejects_symlink_component(self):
        ctx = make_ctx()
        outside = ctx.root.parent / "outside"
        outside.mkdir()
        (ctx.root / "server").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(UnsafePathError):
            fs.safe_path(ctx.root, ctx.root / "server" / "demo")

    def test_kind_target_rejects_traversal(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            kinds.target_dir(ctx, "server", "../escape")

    def test_ensure_dir_sets_permissions_on_every_level(self):
        ctx = make_ctx()
        owner = pwd.getpwuid(os.geteuid()).pw_name
        group = grp.getgrgid(os.getegid()).gr_name
        target = ctx.root / "server" / "demo" / "state"
        fs.ensure_dir(target, root=ctx.root, owner=owner, group=group)
        for directory in (ctx.root, ctx.root / "server", ctx.root / "server" / "demo", target):
            self.assertEqual(directory.stat().st_mode & 0o7777, 0o2770)

    def test_ensure_dir_rejects_filesystem_root(self):
        with self.assertRaises(PathBoundaryError):
            fs.ensure_dir("/tmp/not-used", root="/")

    def test_normalize_tree_rejects_hardlinks_and_restores_directory_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "aircreach"
            stage = root / "server" / ".airctl-migrate-test"
            stage.mkdir(parents=True)
            inside = stage / "data"
            inside.write_text("payload", encoding="utf-8")
            outside = Path(tmp) / "outside"
            os.link(inside, outside)
            group = grp.getgrgid(os.getegid()).gr_name
            with mock.patch.object(fs.os, "geteuid", return_value=0), \
                 mock.patch.object(fs.os, "chown", return_value=None):
                with self.assertRaises(UnsafePathError):
                    fs.normalize_tree(root, stage, group)
            self.assertEqual(stage.stat().st_mode & 0o7777, 0o2770)
            self.assertEqual(inside.stat().st_ino, outside.stat().st_ino)


class TestConfigAndIdentity(unittest.TestCase):
    def test_config_uses_only_control_directory_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            (package / "config.yaml").write_text(
                "command_name: airctl\nroot: /srv/aircreach\nuser: operator\ngroup: ops\n",
                encoding="utf-8")
            result = config.load_config(package)
            self.assertEqual(result["root"], "/srv/aircreach")
            self.assertEqual(result["user"], "operator")
            # 不会回退或合并 /aircreach/.system/airctl/config.yaml。

    def test_defaults_do_not_hardcode_uid_or_gid(self):
        self.assertEqual(settings.DEFAULT_USER, "ops")
        self.assertFalse(hasattr(settings, "DEFAULT_UID"))
        self.assertFalse(hasattr(settings, "DEFAULT_GID"))
        self.assertEqual(settings.DIR_MODE_SHARED, 0o2770)

    def test_context_rejects_root_management_identity(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            Context(root=ctx.root, user="root", group="ops", command_name="airctl",
                    pkg_dir=ctx.pkg_dir)


class TestServiceProbeAndUnit(unittest.TestCase):
    def test_probe_reads_recipe_and_reports_candidates_without_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "state").mkdir()
            (source / "run-worker").write_text("#!/bin/sh\n", encoding="utf-8")
            (source / "run-worker").chmod(0o755)
            (source / settings.SERVICE_RECIPE_NAME).write_text(json.dumps({
                "directories": [{"path": "state", "purpose": "mutable state"}, "queue"],
                "exec_start": ["./run-worker", "--serve"],
                "working_directory": ".",
            }), encoding="utf-8")
            result = probe_service(source)
            self.assertTrue(result.recipe_found)
            self.assertEqual([item.path for item in result.required_directories], ["state", "queue"])
            self.assertIn("state", result.candidate_directories)
            self.assertEqual(result.exec_start, ("./run-worker", "--serve"))

    def test_probe_is_static_and_never_executes_candidate_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            marker = source / "executed"
            script = source / "install.sh"
            script.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
            script.chmod(0o755)
            result = probe_service(source)
            self.assertIn("install.sh", result.executable_candidates)
            self.assertFalse(marker.exists())

    def test_probe_rejects_symlink_source_and_path_escape_recipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ProbeError):
                probe_service(link)
            (real / settings.SERVICE_RECIPE_NAME).write_text(
                json.dumps({"directories": ["../outside"]}), encoding="utf-8")
            with self.assertRaises(ProbeError):
                probe_service(real)

    def test_registration_uses_selected_kind_and_creates_working_dir_need(self):
        ctx = make_ctx()
        plan = registration.discover(ctx, "workspace-demo", kind="workspace", directories=[])
        self.assertEqual(plan["target"], ctx.root / "workspace" / "workspace-demo")
        server = registration.discover(
            ctx, "worker", kind="server", exec_start=("./worker",),
            working_directory="state",
            environment_paths={"TMPDIR": "runtime", "XDG_CONFIG_HOME": "settings"})
        server_directories = {item.path for item in server["spec"].directories}
        self.assertTrue({"state", "runtime", "settings"}.issubset(server_directories))
        self.assertEqual(server["environment_paths"], {
            "HOME": ".", "TMPDIR": "runtime", "XDG_CONFIG_HOME": "settings"})
        with self.assertRaises(ValidationError):
            registration.discover(ctx, "unsafe", kind="server",
                                  environment_paths={"TMPDIR": "../tmp"})

    def test_non_server_cannot_register_exec_start(self):
        ctx = make_ctx()
        with self.assertRaises(ValidationError):
            registration.discover(ctx, "workspace-demo", kind="workspace",
                                  exec_start=("./worker",))

    def test_service_manager_does_not_touch_unmanaged_systemd_unit(self):
        ctx = make_ctx()
        with mock.patch.object(systemd.os, "geteuid", return_value=0):
            with self.assertRaises(Exception):
                systemd.dispatch_as_root(ctx, {"action": "start", "name": "unmanaged"})

    def test_migrated_spec_can_be_explicitly_installed_through_manager(self):
        ctx = make_ctx()
        target = ctx.root / "server" / "worker"
        target.mkdir(parents=True)
        adapter = mock.Mock()
        adapter.install.return_value = {"unit": "airctl-worker.service", "state": "enabled"}
        manifest.record(ctx, "worker", "server", "migration", target,
                        exec_start=["./worker"], user="ops", group="ops",
                        environment_paths={"HOME": ".", "TMPDIR": "."}, status="prepared")
        manager = service_manager.ServiceManager(ctx, adapter=adapter)
        result = manager.install("worker")
        adapter.install.assert_called_once()
        self.assertEqual(result["unit"], "airctl-worker.service")
        record = manifest.load_manifest(ctx)[0]
        self.assertEqual(record.service_unit, "airctl-worker.service")
        self.assertEqual(record.status, "active")

    def test_audit_uses_systemd_adapter_for_managed_unit_listing(self):
        from airctl_pkg.domain import audit
        ctx = make_ctx()
        unavailable = mock.Mock(returncode=1, stdout="", stderr="not available")
        with mock.patch.object(audit.manifest_mod, "load_manifest", return_value=[]), \
             mock.patch.object(audit.systemd, "list_managed_unit_files",
                               return_value=("airctl-orphan.service",)) as listing, \
             mock.patch.object(audit.shell, "run", return_value=unavailable):
            problems = audit.scan_strays(ctx)
        listing.assert_called_once_with()
        self.assertTrue(any("airctl-orphan.service" in item for item in problems))

    def test_normalized_compose_config_rejects_external_mounts_and_privileges(self):
        from airctl_pkg.domain.compose import analyze_compose_config
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "container" / "demo"
            root.mkdir(parents=True)
            valid = {"services": {"web": {"volumes": [
                {"type": "bind", "source": str(root / "data"), "target": "/data"}
            ]}}}
            self.assertEqual(analyze_compose_config(valid, root)["bad"], [])
            invalid = {"services": {"web": {
                "privileged": True,
                "volumes": [{"type": "bind", "source": "/etc", "target": "/etc"}],
            }}}
            bad = analyze_compose_config(invalid, root)["bad"]
            self.assertTrue(any("privileged" in item for item in bad))
            self.assertTrue(any("outside" in item for item in bad))

    def test_unit_is_argv_only_sandboxed_to_root_and_not_bind_mapped(self):
        ctx = make_ctx()
        target = ctx.root / "server" / "worker"
        target.mkdir(parents=True)
        spec = ServiceSpec(
            name="worker", target=str(target), user="ops", group="ops",
            directories=(), exec_start=("./run-worker", "--flag", "a b"),
            working_directory=".", environment_paths={"XDG_CONFIG_HOME": "settings"},
        )
        content = systemd.render_unit(spec, writable_root=ctx.root)
        self.assertIn(f'ReadWritePaths="{ctx.root}"', content)
        self.assertIn(f'ExecStart="{target}/run-worker" "--flag" "a b"', content)
        self.assertIn("ProtectSystem=strict", content)
        self.assertNotIn("BindPaths=", content)
        self.assertIn("User=ops", content)
        self.assertIn("SupplementaryGroups=", content)
        self.assertIn(f'Environment=HOME="{target}"', content)
        self.assertIn(f'Environment=TMPDIR="{target}"', content)
        self.assertIn(f'Environment=XDG_CONFIG_HOME="{target / "settings"}"', content)
        self.assertNotIn("Environment=XDG_CACHE_HOME=", content)
        self.assertNotIn("User=root", content)

    def test_service_spec_rejects_root_user_as_configured_identity(self):
        spec = ServiceSpec(name="worker", target="/aircreach/server/worker",
                           user="root", group="ops", exec_start=("/usr/bin/id",))
        ctx = make_ctx()
        with mock.patch.object(systemd.os, "geteuid", return_value=0), \
             mock.patch.object(systemd, "_safe_unit_path") as unit_path:
            unit_path.return_value = Path(tmp) if False else ctx.root / "unit.service"
            with self.assertRaises(UnsafePathError):
                systemd.dispatch_as_root(ctx, {"action": "install", "spec": spec.as_dict()})


class TestManifestStorage(unittest.TestCase):
    def test_manifest_json_roundtrip_and_replace(self):
        ctx = make_ctx()
        target = ctx.root / "server" / "demo"
        target.mkdir(parents=True)
        manifest.record(ctx, "demo", "server", "service", target,
                        directories=[{"path": "state", "purpose": "mutable"}],
                        exec_start=["./worker"], status="prepared")
        manifest.record(ctx, "demo", "server", "service", target, status="active")
        records = manifest.load_manifest(ctx)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].status, "active")
        self.assertTrue(ctx.manifest_path.read_text().startswith("{"))

    def test_backup_and_directory_migration(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        (ctx.root / "backups").mkdir(exist_ok=True)
        source = ctx.root / "server" / "old"
        source.mkdir()
        (source / "worker").write_text("binary", encoding="utf-8")
        for relative in ("state", "runtime", "settings"):
            (source / relative).mkdir()
        manifest.record(ctx, "old", "server", "service", source,
                        directories=[{"path": "state", "purpose": "persistent"},
                                     {"path": "runtime", "purpose": "temporary"},
                                     {"path": "settings", "purpose": "config"}],
                        exec_start=["./worker"], user="ops", group="ops",
                        environment_paths={"HOME": "state", "TMPDIR": "runtime",
                                           "XDG_CONFIG_HOME": "settings"})
        backup = storage.backup_service(ctx, "old")
        self.assertTrue(backup["path"].is_file())
        self.assertTrue(backup["consistency"]["may_be_inconsistent"])
        self.assertFalse(backup["consistency"]["service_stopped"])
        preview = storage.inspect_migration_source(backup["path"])
        self.assertFalse(preview.recipe_found)
        self.assertEqual(preview.metadata_status, "validated")
        archived_spec = ServiceSpec.from_dict(preview.metadata["service_spec"])
        self.assertEqual(archived_spec.environment_paths["XDG_CONFIG_HOME"], "settings")
        self.assertEqual(preview.metadata["registration"]["name"], "old")
        self.assertTrue({"state", "runtime", "settings"}.issubset(
            {item.path for item in storage.migration_directory_needs(preview, "server")}))
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)), \
             mock.patch.object(storage.fs, "normalize_tree",
                               side_effect=lambda root, path, group: Path(path)):
            restored = storage.migrate_service(ctx, backup["path"], "restored",
                                               confirmed_probe=preview)
        self.assertTrue((restored["target"] / "runtime").is_dir())
        self.assertFalse(restored["metadata_applied"])
        other = ctx.root.parent / "source"
        other.mkdir()
        (other / "config.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)), \
             mock.patch.object(storage.fs, "normalize_tree",
                               side_effect=lambda root, path, group: Path(path)):
            result = storage.migrate_service(ctx, other, "new")
        self.assertEqual((result["target"] / "config.json").read_text(), "{}")
        self.assertFalse((ctx.root / "server" / "new" / "app").exists())

    def test_cli_migrate_restores_confirmed_spec_without_installing_unit(self):
        import argparse
        import contextlib
        import io
        from airctl_pkg.interfaces import cli
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        (ctx.root / "backups").mkdir(exist_ok=True)
        source = ctx.root / "server" / "old"
        source.mkdir()
        (source / "worker").write_text("binary", encoding="utf-8")
        (source / "runtime").mkdir()
        manifest.record(ctx, "old", "server", "service", source,
                        directories=[{"path": "runtime", "purpose": "temporary"}],
                        exec_start=["./worker"], user="ops", group="ops",
                        environment_paths={"HOME": ".", "TMPDIR": "runtime"},
                        service_unit="airctl-old.service", status="active")
        archive = storage.backup_service(ctx, "old")["path"]
        args = argparse.Namespace(source=str(archive), recipe=None, kind="server",
                                  name="restored", yes=True)
        output = io.StringIO()
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)), \
             mock.patch.object(storage.fs, "normalize_tree",
                               side_effect=lambda root, path, group: Path(path)), \
             mock.patch.object(systemd.shell, "run") as systemd_run, \
             contextlib.redirect_stdout(output):
            self.assertEqual(cli.cmd_migrate(ctx, args), 0)
        systemd_run.assert_not_called()
        restored = next(item for item in manifest.load_manifest(ctx)
                        if item.name == "restored")
        self.assertEqual(restored.exec_start, ["./worker"])
        self.assertEqual(restored.environment_paths["TMPDIR"], "runtime")
        self.assertEqual(restored.service_unit, "")
        self.assertIn("airctl service install restored", output.getvalue())

    def test_archive_traversal_is_rejected(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        archive = ctx.root.parent / "malicious.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            data = b"escape"
            import io
            info = tarfile.TarInfo("payload/../escape")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)):
            with self.assertRaises(UnsafePathError):
                storage.migrate_service(ctx, archive, "victim")
        self.assertFalse((ctx.root.parent / "escape").exists())

    def test_migration_rejects_name_already_registered(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        source = ctx.root.parent / "source"
        source.mkdir()
        manifest.record(ctx, "taken", "server", "service", ctx.root / "server" / "old")
        with self.assertRaises(StorageError):
            storage.migrate_service(ctx, source, "taken")

    def test_migration_rejects_recipe_change_after_confirmation(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        source = ctx.root.parent / "source"
        source.mkdir()
        recipe = source / settings.SERVICE_RECIPE_NAME
        recipe.write_text(json.dumps({"directories": ["state"]}), encoding="utf-8")
        confirmed = storage.inspect_migration_source(source)
        recipe.write_text(json.dumps({"directories": ["state", "logs"]}), encoding="utf-8")
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)), \
             mock.patch.object(storage.fs, "normalize_tree",
                               side_effect=lambda root, path, group: Path(path)):
            with self.assertRaises(StorageError):
                storage.migrate_service(ctx, source, "new", confirmed_probe=confirmed)
        self.assertFalse((ctx.root / "server" / "new").exists())

    def test_migration_creates_confirmed_working_directory(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        source = ctx.root.parent / "source"
        source.mkdir()
        (source / settings.SERVICE_RECIPE_NAME).write_text(json.dumps({
            "exec_start": ["./worker"], "working_directory": "runtime"
        }), encoding="utf-8")
        confirmed = storage.inspect_migration_source(source)
        with mock.patch.object(storage.privileges, "is_root", return_value=True), \
             mock.patch.object(storage.fs, "ensure_dir",
                               side_effect=lambda path, **kw: Path(path).mkdir(
                                   parents=True, exist_ok=True, mode=0o2770)), \
             mock.patch.object(storage.fs, "normalize_tree",
                               side_effect=lambda root, path, group: Path(path)):
            result = storage.migrate_service(ctx, source, "migrated",
                                             confirmed_probe=confirmed)
        self.assertTrue((result["target"] / "runtime").is_dir())

    def test_backup_rejects_symlinked_service_tree(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        (ctx.root / "backups").mkdir(exist_ok=True)
        target = ctx.root / "server" / "demo"
        target.mkdir()
        outside = ctx.root.parent / "secret"
        outside.write_text("secret", encoding="utf-8")
        (target / "link").symlink_to(outside)
        manifest.record(ctx, "demo", "server", "service", target)
        with self.assertRaises(UnsafePathError):
            storage.backup_service(ctx, "demo")


class TestProcessBoundary(unittest.TestCase):
    def test_shell_runner_rejects_string_commands(self):
        with self.assertRaises(ValidationError):
            shell.run("echo unsafe")

    def test_shell_runner_never_enables_shell(self):
        completed = mock.Mock(returncode=0, stdout="ok", stderr="")
        with mock.patch.object(shell.subprocess, "run", return_value=completed) as run:
            shell.run(["printf", "%s", ";id"])
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(run.call_args.args[0], ["printf", "%s", ";id"])

    def test_command_error_has_stable_code_context_and_safe_text(self):
        from airctl_pkg.domain.errors import CommandError
        error = CommandError(["tool", "--token", "secret-value"], 7,
                             stdout="sensitive stdout", stderr="sensitive stderr",
                             context={"failure": "nonzero_exit"})
        self.assertEqual(error.code, "AIR-CMD-001")
        self.assertEqual(error.context["returncode"], 7)
        self.assertEqual(error.context["failure"], "nonzero_exit")
        self.assertNotIn("secret-value", str(error))
        self.assertNotIn("sensitive", str(error))

    def test_cli_shows_error_code_without_raw_command_data(self):
        import contextlib
        import io
        from airctl_pkg.domain.errors import CommandError
        from airctl_pkg.interfaces import cli
        ctx = make_ctx()
        output = io.StringIO()
        failure = CommandError(["tool", "--password", "secret-value"], 9,
                               stdout="private stdout", stderr="private stderr")
        with mock.patch.object(cli.context_mod.Context, "from_pkg_dir", return_value=ctx), \
             mock.patch.object(cli.manifest_mod, "load_manifest", side_effect=failure), \
             contextlib.redirect_stderr(output):
            code = cli.main(["list"])
        self.assertEqual(code, 2)
        self.assertIn("AIR-CMD-001", output.getvalue())
        self.assertIn("9", output.getvalue())
        for secret in ("secret-value", "private stdout", "private stderr", "--password"):
            self.assertNotIn(secret, output.getvalue())

    def test_privileged_dispatch_rejects_unknown_action(self):
        ctx = make_ctx()
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0):
            with self.assertRaises(Exception):
                privileged_ops.dispatch(ctx, {"action": "exec", "payload": {"cmd": "id"}})

    def test_compose_analysis_uses_path_boundary_not_string_prefix(self):
        text = "services:\n  web:\n    image: nginx\n    volumes:\n      - /aircreach-evil:/data\n"
        result = installer.analyze_compose_text(text, "/aircreach")
        self.assertIn("/aircreach-evil", result["bad"])


if __name__ == "__main__":
    unittest.main()
