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
    PathBoundaryError, PermissionBoundaryError, ProbeError, StorageError,
    UnsafePathError, ValidationError,
)
from airctl_pkg.domain import kinds  # noqa: E402
from airctl_pkg.platform import manifest_store as manifest  # noqa: E402
from airctl_pkg.domain.service_spec import ServiceSpec  # noqa: E402
from airctl_pkg.platform.probes.service_probe import probe_service  # noqa: E402
from airctl_pkg.domain.validation import (  # noqa: E402
    validate_apt_package, validate_instance_name, validate_relative_path,
)
from airctl_pkg.platform import config, fs, shell, privileges, privileged_ops  # noqa: E402
from airctl_pkg.plugins import systemd  # noqa: E402
from airctl_pkg.services import installer, lifecycle, registration, scaffolder, service_manager, storage  # noqa: E402
from airctl_pkg.interfaces import wizard  # noqa: E402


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
                systemd.dispatch_as_root(ctx, {"action": "start", "name": "unmanaged",
                                   "root": str(ctx.root)})

    def test_migrated_spec_can_be_explicitly_installed_through_manager(self):
        ctx = make_ctx()
        target = ctx.root / "server" / "worker"
        target.mkdir(parents=True)
        adapter = mock.Mock()
        adapter.install.return_value = {"unit": "airctl-worker.service", "state": "enabled"}
        adapter.status.return_value = {"ActiveState": "active", "SubState": "running"}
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
        from airctl_pkg.services import audit_service as audit
        from airctl_pkg.platform.probes import docker_probe
        ctx = make_ctx()
        unavailable = docker_probe.DockerScan(
            available=False, containers=[], reason="permission",
            note="当前用户没有 Docker 访问权限，容器部分已跳过。")
        with mock.patch.object(audit.manifest_mod, "load_manifest", return_value=[]), \
             mock.patch.object(audit.systemd_plugin, "list_managed_unit_files",
                               return_value=("airctl-orphan.service",)) as listing, \
             mock.patch.object(docker_probe, "collect",
                               return_value=unavailable):
            problems = audit.scan_strays(ctx)
        listing.assert_called_once_with()
        self.assertTrue(any("airctl-orphan.service" in item for item in problems))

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
        # WorkingDirectory / ReadWritePaths are unquoted: systemd takes
        # quotes in those directives literally (Phase 3 live-test finding).
        self.assertIn(f"ReadWritePaths={ctx.root}", content)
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
        # Phase 8：目标用临时根，不再引用真实 /aircreach/server/worker。
        ctx = make_ctx()
        spec = ServiceSpec(name="worker", target=str(ctx.root / "server" / "worker"),
                           user="root", group="ops", exec_start=("/usr/bin/id",))
        with mock.patch.object(systemd.os, "geteuid", return_value=0), \
             mock.patch.object(systemd, "_safe_unit_path") as unit_path:
            unit_path.return_value = Path(tmp) if False else ctx.root / "unit.service"
            with self.assertRaises(UnsafePathError):
                systemd.dispatch_as_root(ctx, {"action": "install", "spec": spec.as_dict(),
                                   "root": str(ctx.root)})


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
        self.assertEqual(restored.exec_start, ("./worker",))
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
        with mock.patch.object(cli.bootstrap_mod, "build_context", return_value=ctx), \
             mock.patch.object(cli.listing_mod.manifest, "load_manifest",
                              side_effect=failure), \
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
                privileged_ops.dispatch(ctx, {"action": "exec", "payload": {
                    "cmd": "id", "root": str(ctx.root)}})

class TestSystemDirectoryModes(unittest.TestCase):
    def test_control_plane_lives_under_aircreach_system(self):
        self.assertEqual(settings.CONTROL_DIR, Path("/aircreach/.system/airctl"))
        self.assertEqual(settings.CONTROL_ENTRY,
                         Path("/aircreach/.system/airctl/airctl"))
        self.assertEqual(settings.SUDOERS_PATH, Path("/etc/sudoers.d/airctl"))
        self.assertEqual(settings.LEGACY_SUDOERS_PATH, Path("/etc/sudoers.d/ops-airctl"))
        self.assertEqual(settings.DIR_MODE_SYSTEM, 0o2750)
        self.assertEqual(settings.CONTROL_DIR_MODE, 0o2750)
        self.assertEqual(settings.CONTROL_FILE_MODE, 0o640)
        self.assertEqual(settings.CONTROL_ENTRY_MODE, 0o750)

    def test_no_references_to_old_control_location(self):
        base = Path(__file__).resolve().parent.parent
        offenders = []
        for path in sorted(base.rglob("*")):
            if ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if not path.is_file() or path.suffix not in {".py", ".md", ".yaml"}:
                continue
            if path == Path(__file__).resolve():
                continue
            if "usr/local/lib" in path.read_text(encoding="utf-8"):
                offenders.append(str(path.relative_to(base)))
        self.assertEqual(offenders, [])

    def test_mode_for_directory(self):
        root = Path("/aircreach")
        self.assertEqual(settings.mode_for_directory(root, root), 0o2770)
        self.assertEqual(settings.mode_for_directory(root, root / ".system"), 0o2750)
        self.assertEqual(settings.mode_for_directory(root, root / ".system" / "env"), 0o2750)
        self.assertEqual(settings.mode_for_directory(root, root / ".system" / "env" / "nvm"),
                         0o2750)
        self.assertEqual(settings.mode_for_directory(root, root / "server"), 0o2770)
        self.assertEqual(settings.mode_for_directory(root, root / "server" / "demo"), 0o2770)
        self.assertEqual(settings.mode_for_directory(root, "/etc"), 0o2770)

    def test_ensure_dir_keeps_system_at_2750_on_rerun(self):
        ctx = make_ctx()
        owner = pwd.getpwuid(os.geteuid()).pw_name
        group = grp.getgrgid(os.getegid()).gr_name
        system = ctx.root / ".system"
        fs.ensure_dir(system, root=ctx.root, owner=owner, group=group, mode=0o2750)
        self.assertEqual(system.stat().st_mode & 0o7777, 0o2750)
        # 重复跑 init 式的调用：哪怕调用方传 2770，.system 也不能被改回去。
        fs.ensure_dir(ctx.root / ".system" / "env" / "nvm", root=ctx.root,
                      owner=owner, group=group, mode=0o2770)
        self.assertEqual(system.stat().st_mode & 0o7777, 0o2750)
        self.assertEqual((ctx.root / ".system" / "env").stat().st_mode & 0o7777, 0o2750)
        self.assertEqual((ctx.root / ".system" / "env" / "nvm").stat().st_mode & 0o7777, 0o2750)
        self.assertEqual(ctx.root.stat().st_mode & 0o7777, 0o2770)
        # 普通目录不受影响。
        fs.ensure_dir(ctx.root / "server" / "demo", root=ctx.root,
                      owner=owner, group=group, mode=0o2770)
        self.assertEqual((ctx.root / "server" / "demo").stat().st_mode & 0o7777, 0o2770)

    def test_normalize_tree_applies_system_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "aircreach"
            group = grp.getgrgid(os.getegid()).gr_name
            for rel, expected in (("server/.airctl-migrate-x", 0o2770),
                                  (".system/env/.airctl-migrate-x", 0o2750)):
                stage = root / rel
                stage.mkdir(parents=True)
                (stage / "data").write_text("payload", encoding="utf-8")
                with mock.patch.object(fs.os, "geteuid", return_value=0), \
                     mock.patch.object(fs.os, "chown", return_value=None):
                    fs.normalize_tree(root, stage, group)
                self.assertEqual(stage.stat().st_mode & 0o7777, expected)

    def test_privileged_ensure_dirs_applies_system_mode(self):
        # Phase 8：走测试专用 in-process 入口（同一份 helper 代码、临时
        # 配置根、不走 sudo），写操作只落在临时根内，不碰真实树。
        ctx = make_ctx()
        # 沙箱里没有 ops 组：让组名解析走当前组，验证真实建目录的权限。
        fake_group = grp.struct_group(("ops", "x", os.getegid(), []))
        with mock.patch.object(privileged_ops.os, "geteuid", return_value=0), \
             mock.patch.object(privileged_ops.os, "chown", return_value=None), \
             mock.patch.object(grp, "getgrnam", return_value=fake_group):
            privileged_ops.dispatch_in_process(
                ctx, {"action": "fs.ensure_dirs", "payload": {
                    "paths": [".system/env/nvm", "server/demo"], "group": "ops",
                    "root": str(ctx.root)}})
        self.assertEqual((ctx.root / ".system").stat().st_mode & 0o7777, 0o2750)
        self.assertEqual((ctx.root / ".system" / "env" / "nvm").stat().st_mode & 0o7777,
                         0o2750)
        self.assertEqual((ctx.root / "server" / "demo").stat().st_mode & 0o7777, 0o2770)


class TestKindSudo(unittest.TestCase):
    def test_requires_sudo_only_for_system_kinds(self):
        self.assertTrue(kinds.requires_sudo("system"))
        self.assertTrue(kinds.requires_sudo("env"))
        for kind in ("server", "container", "workspace"):
            self.assertFalse(kinds.requires_sudo(kind))
        with self.assertRaises(ValidationError):
            kinds.requires_sudo("nope")

    def test_require_sudo_context_refuses_non_root_system_install(self):
        for kind in ("system", "env"):
            with self.subTest(kind=kind), self.assertRaises(PermissionBoundaryError):
                kinds.require_sudo_context(kind, is_root=False)
            kinds.require_sudo_context(kind, is_root=True)
        for kind in ("server", "container", "workspace"):
            kinds.require_sudo_context(kind, is_root=False)

    def test_create_skeleton_refuses_system_kind_without_root(self):
        ctx = make_ctx()
        with mock.patch.object(scaffolder.privileges, "is_root", return_value=False):
            with self.assertRaises(PermissionBoundaryError):
                scaffolder.create_skeleton(ctx, "system", "panel")
        self.assertFalse((ctx.root / ".system" / "panel").exists())

    def test_create_skeleton_passes_kind_mode_to_ensure_dir(self):
        ctx = make_ctx()
        seen = {}

        def fake_ensure_dir(path, **kw):
            seen[str(path)] = kw.get("mode")
            return Path(path)

        with mock.patch.object(scaffolder.privileges, "is_root", return_value=True), \
             mock.patch.object(scaffolder.fs, "ensure_dir", side_effect=fake_ensure_dir):
            scaffolder.create_skeleton(ctx, "system", "panel", directories=())
            self.assertEqual(seen[str(ctx.root / ".system" / "panel")], 0o2750)
            seen.clear()
            scaffolder.create_skeleton(ctx, "server", "worker", directories=())
            self.assertEqual(seen[str(ctx.root / "server" / "worker")], 0o2770)

    def test_binary_installer_refuses_system_kind_without_root(self):
        ctx = make_ctx()
        inst = installer.create_installer("binary", kind="system")
        with mock.patch.object(installer.privileges, "is_root", return_value=False):
            with self.assertRaises(PermissionBoundaryError):
                inst.install(ctx, "panel", url="https://example.org/panel", yes=True)
        self.assertFalse((ctx.root / ".system" / "panel").exists())

    def test_wizard_add_refuses_system_kind_without_root(self):
        import argparse
        ctx = make_ctx()
        args = argparse.Namespace(kind="system", name="panel", source=None, recipe=None,
                                  directories=None, exec_start=None, working_directory=None,
                                  environment_path=None, file=None, yes=True)
        from airctl_pkg.platform import privileges as privileges_mod
        with mock.patch.object(privileges_mod, "is_root", return_value=False):
            with self.assertRaises(PermissionBoundaryError):
                wizard.add(ctx, args)
        self.assertFalse((ctx.root / ".system" / "panel").exists())

    def test_wizard_add_system_kind_as_root_creates_2750_directory(self):
        import argparse
        ctx = make_ctx()
        args = argparse.Namespace(kind="system", name="panel", source=None, recipe=None,
                                  directories=None, exec_start=None, working_directory=None,
                                  environment_path=None, file=None, yes=True)
        # 沙箱里没有 ops 组：让组名解析走当前组，验证真实建目录的权限。
        fake_group = grp.struct_group(("ops", "x", os.getegid(), []))
        from airctl_pkg.platform import privileges as privileges_mod
        with mock.patch.object(privileges_mod, "is_root", return_value=True), \
             mock.patch.object(grp, "getgrnam", return_value=fake_group):
            self.assertEqual(wizard.add(ctx, args), 0)
        target = ctx.root / ".system" / "panel"
        self.assertTrue(target.is_dir())
        self.assertEqual(target.stat().st_mode & 0o7777, 0o2750)
        self.assertEqual((ctx.root / ".system").stat().st_mode & 0o7777, 0o2750)

    def test_migrate_service_refuses_system_kind_without_root(self):
        ctx = make_ctx()
        (ctx.root / "server").mkdir(exist_ok=True)
        source = ctx.root.parent / "source"
        source.mkdir()
        with mock.patch.object(storage.privileges, "is_root", return_value=False):
            with self.assertRaises(PermissionBoundaryError):
                storage.migrate_service(ctx, source, "panel", kind="system")

    def test_cli_needs_sudo_context(self):
        import argparse
        from airctl_pkg.interfaces import cli
        self.assertFalse(cli._needs_sudo_context(
            argparse.Namespace(cmd="install", type="binary", kind="server")))
        self.assertTrue(cli._needs_sudo_context(
            argparse.Namespace(cmd="install", type="binary", kind="system")))
        self.assertTrue(cli._needs_sudo_context(
            argparse.Namespace(cmd="install", type="binary", kind="env")))
        # apt 本来就不经过降级，保持原行为。
        self.assertTrue(cli._needs_sudo_context(
            argparse.Namespace(cmd="install", type="apt", kind="server")))
        self.assertTrue(cli._needs_sudo_context(
            argparse.Namespace(cmd="add", kind="system")))
        self.assertFalse(cli._needs_sudo_context(
            argparse.Namespace(cmd="add", kind="server")))
        self.assertFalse(cli._needs_sudo_context(
            argparse.Namespace(cmd="add", kind=None)))


class TestLegacyCleanup(unittest.TestCase):
    def test_plan_is_empty_when_nothing_legacy(self):
        self.assertEqual(lifecycle.plan_legacy_cleanup(
            command_link_target=None, legacy_sudoers_present=False,
            legacy_sudoers_is_symlink=False), ())

    def test_plan_removes_legacy_sudoers(self):
        self.assertEqual(lifecycle.plan_legacy_cleanup(
            command_link_target=None, legacy_sudoers_present=True,
            legacy_sudoers_is_symlink=False), ("remove_legacy_sudoers",))

    def test_plan_refuses_symlinked_legacy_sudoers(self):
        with self.assertRaises(UnsafePathError):
            lifecycle.plan_legacy_cleanup(
                command_link_target=None, legacy_sudoers_present=True,
                legacy_sudoers_is_symlink=True)

    def test_plan_accepts_link_pointing_at_control_entry(self):
        target = str(settings.CONTROL_ENTRY.resolve(strict=False))
        self.assertEqual(lifecycle.plan_legacy_cleanup(
            command_link_target=target, legacy_sudoers_present=False,
            legacy_sudoers_is_symlink=False), ())

    def test_plan_refuses_link_pointing_elsewhere(self):
        with self.assertRaises(UnsafePathError):
            lifecycle.plan_legacy_cleanup(
                command_link_target="/tmp/elsewhere/airctl",
                legacy_sudoers_present=False, legacy_sudoers_is_symlink=False)

    def _patched_paths(self, base):
        return (
            mock.patch.object(lifecycle.settings, "LEGACY_SUDOERS_PATH",
                              base / "ops-airctl"),
            mock.patch.object(lifecycle.settings, "SYMLINK_DIR", base / "bin"),
        )

    def test_do_init_removes_legacy_sudoers_before_creating_user(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "bin").mkdir()
            legacy = base / "ops-airctl"
            legacy.write_text("ops ALL=(root) NOPASSWD: /x *\n", encoding="utf-8")
            patches = self._patched_paths(base)
            with patches[0], patches[1], \
                 mock.patch.object(lifecycle.privileges, "require_root"), \
                 mock.patch.object(lifecycle.users, "ensure_user",
                                   return_value={"uid": 1000, "gid": 1000}) as ensure_user, \
                 mock.patch.object(lifecycle.fs, "ensure_dir"), \
                 mock.patch.object(lifecycle.fs, "atomic_write"), \
                 mock.patch.object(lifecycle, "_install_control_plane"), \
                 mock.patch.object(lifecycle, "_install_sudoers"), \
                 mock.patch.object(lifecycle, "_install_command_link"):
                self.assertEqual(lifecycle.do_init(ctx), 0)
            self.assertFalse(legacy.exists())
            ensure_user.assert_called_once()

    def test_do_init_refuses_symlinked_legacy_sudoers_before_any_change(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "bin").mkdir()
            real = base / "real-sudoers"
            real.write_text("ops ALL=(root) NOPASSWD: /x *\n", encoding="utf-8")
            (base / "ops-airctl").symlink_to(real)
            patches = self._patched_paths(base)
            with patches[0], patches[1], \
                 mock.patch.object(lifecycle.privileges, "require_root"), \
                 mock.patch.object(lifecycle.users, "ensure_user",
                                   return_value={"uid": 1000, "gid": 1000}) as ensure_user, \
                 mock.patch.object(lifecycle.fs, "ensure_dir"), \
                 mock.patch.object(lifecycle.fs, "atomic_write"), \
                 mock.patch.object(lifecycle, "_install_control_plane"), \
                 mock.patch.object(lifecycle, "_install_sudoers"), \
                 mock.patch.object(lifecycle, "_install_command_link"):
                with self.assertRaises(UnsafePathError):
                    lifecycle.do_init(ctx)
            ensure_user.assert_not_called()

    def test_do_init_refuses_command_link_pointing_elsewhere(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir()
            (bin_dir / "airctl").symlink_to("/tmp/elsewhere/airctl")
            patches = self._patched_paths(base)
            with patches[0], patches[1], \
                 mock.patch.object(lifecycle.privileges, "require_root"), \
                 mock.patch.object(lifecycle.users, "ensure_user",
                                   return_value={"uid": 1000, "gid": 1000}) as ensure_user, \
                 mock.patch.object(lifecycle.fs, "ensure_dir"), \
                 mock.patch.object(lifecycle.fs, "atomic_write"), \
                 mock.patch.object(lifecycle, "_install_control_plane"), \
                 mock.patch.object(lifecycle, "_install_sudoers"), \
                 mock.patch.object(lifecycle, "_install_command_link"):
                with self.assertRaises(UnsafePathError):
                    lifecycle.do_init(ctx)
            ensure_user.assert_not_called()

    def test_do_uninstall_removes_legacy_sudoers(self):
        ctx = make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bin_dir = base / "bin"
            bin_dir.mkdir()
            legacy = base / "ops-airctl"
            legacy.write_text("ops ALL=(root) NOPASSWD: /x *\n", encoding="utf-8")
            new_sudoers = base / "airctl"
            new_sudoers.write_text("ops ALL=(root) NOPASSWD: /y _privileged\n",
                                   encoding="utf-8")
            control = base / "control"
            control.mkdir()
            (bin_dir / "airctl").symlink_to(str(settings.CONTROL_ENTRY))
            with mock.patch.object(lifecycle.settings, "LEGACY_SUDOERS_PATH", legacy), \
                 mock.patch.object(lifecycle.settings, "SUDOERS_PATH", new_sudoers), \
                 mock.patch.object(lifecycle.settings, "SYMLINK_DIR", bin_dir), \
                 mock.patch.object(lifecycle.settings, "CONTROL_DIR", control), \
                 mock.patch.object(lifecycle.privileges, "require_root"):
                self.assertEqual(lifecycle.do_uninstall(ctx, yes=True), 0)
            self.assertFalse(legacy.exists())
            self.assertFalse(new_sudoers.exists())
            self.assertFalse(control.exists())
            self.assertFalse((bin_dir / "airctl").exists())


class TestControlTreeShaping(unittest.TestCase):
    """init 整树定型回归：控制面内运行 init 时，_install_control_plane
    末尾无条件调 _fix_control_tree（目录 2750、文件 0640、入口 0750、
    全部 root:管理组）。rsync 同步的本地权限（0660/2770）必须在这里
    被纠正，不能靠部署时人工修。"""

    def _make_tree(self, base):
        control = base / "airctl"
        (control / "airctl_pkg").mkdir(parents=True)
        (control / "airctl").write_text("#!/bin/sh\n", encoding="utf-8")
        (control / "airctl_pkg" / "__init__.py").write_text("", encoding="utf-8")
        (control / "config.yaml").write_text("command_name: airctl\n",
                                             encoding="utf-8")
        # 故意写错权限，模拟 rsync 同步后的本地权限
        os.chmod(control, 0o2770)
        os.chmod(control / "airctl_pkg", 0o2770)
        os.chmod(control / "airctl", 0o660)
        os.chmod(control / "airctl_pkg" / "__init__.py", 0o660)
        os.chmod(control / "config.yaml", 0o660)
        return control

    def _mode(self, path):
        return oct(path.stat().st_mode & 0o7777)

    def test_fix_control_tree_shapes_wrong_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = self._make_tree(Path(tmp))
            lifecycle._fix_control_tree(control, "root")
            self.assertEqual(self._mode(control), "0o2750")
            self.assertEqual(self._mode(control / "airctl_pkg"), "0o2750")
            self.assertEqual(self._mode(control / "airctl"), "0o750")
            self.assertEqual(self._mode(control / "airctl_pkg" / "__init__.py"),
                             "0o640")
            self.assertEqual(self._mode(control / "config.yaml"), "0o640")
            self.assertEqual(control.stat().st_uid, 0)
            self.assertEqual(control.stat().st_gid, 0)

    def test_install_control_plane_in_place_shapes_tree(self):
        # 控制面内运行 init（target == pkg_dir）只重写 config.yaml，
        # 但末尾的 _fix_control_tree 必须把整树定型——这是本次回归要锁住的行为。
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            control = self._make_tree(base)
            ctx = Context(root=base / "aircreach", user="ops", group="ops",
                          command_name="airctl", pkg_dir=control)
            with mock.patch.object(lifecycle.settings, "CONTROL_DIR", control):
                lifecycle._install_control_plane(
                    ctx, root=ctx.root, user="ops", group="root",
                    command_name="airctl")
            self.assertEqual(self._mode(control), "0o2750")
            self.assertEqual(self._mode(control / "airctl_pkg"), "0o2750")
            self.assertEqual(self._mode(control / "airctl"), "0o750")
            self.assertEqual(self._mode(control / "airctl_pkg" / "__init__.py"),
                             "0o640")
            self.assertEqual(self._mode(control / "config.yaml"), "0o640")


if __name__ == "__main__":
    unittest.main()
