"""对照 AirCLI 清单和宿主机运行态；所有外部命令均无 shell。"""
from pathlib import Path

from .. import settings
from ..platform import shell, systemd
from . import manifest as manifest_mod


def scan_strays(ctx):
    problems = []
    records = manifest_mod.load_manifest(ctx)
    known = {item.name for item in records}
    known_units = {item.service_unit for item in records if item.service_unit}

    docker = shell.run(["docker", "ps", "-a", "--format", "{{.Names}} {{.Image}}"])
    if docker.returncode == 0:
        for line in docker.stdout.splitlines():
            parts = line.split(maxsplit=1)
            if parts and parts[0] not in known:
                problems.append(f"容器 {parts[0]} 未在安装清单中登记")

    for unit in systemd.list_managed_unit_files():
        if unit not in known_units:
            problems.append(f"AirCLI unit {unit} 未在清单登记")

    opt_dir = Path("/opt")
    if opt_dir.is_dir():
        for item in sorted(opt_dir.iterdir()):
            if item.name not in {"containerd", "inventory", "unified-monitoring-agent"}:
                problems.append(f"{item} 位于 /aircreach 外，需核对是否有意保留")

    bin_dir = settings.SYMLINK_DIR
    if bin_dir.is_dir():
        for item in sorted(bin_dir.iterdir()):
            if item.name == ctx.command_name and item.is_symlink():
                try:
                    if item.resolve() == settings.CONTROL_ENTRY.resolve():
                        continue
                except OSError:
                    pass
            problems.append(f"{item} 位于 AirCLI 控制目录外，需核对")
    return problems


def docker_available():
    return shell.run(["docker", "ps", "-a", "--format", "{{.Names}}"]
                     ).returncode == 0
