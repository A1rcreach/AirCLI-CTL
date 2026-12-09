"""审计规则：把现实与清单对照，清单里没有的就报出来。
系统自带的有白名单（见 settings.py），只报真正可疑的。"""
import os

from .. import settings
from ..platform import shell
from . import manifest as manifest_mod


def scan_strays(ctx):
    """返回问题列表。docker 检查失败时返回空容器列表，由调用方提示跳过。"""
    problems = []
    known = {i.name for i in manifest_mod.load_manifest(ctx)}

    r = shell.run("docker ps -a --format '{{.Names}} {{.Image}}'")
    for line in r.stdout.splitlines():
        parts = line.split()
        if parts and parts[0] not in known:
            problems.append(f"容器 {parts[0]} 未在安装清单中登记")

    r = shell.run("ls /etc/systemd/system/*.service 2>/dev/null")
    for f in r.stdout.split():
        unit = os.path.basename(f)
        if unit == "komari-agent.service" or unit.startswith(settings.SYSTEM_UNIT_PREFIXES):
            continue
        problems.append(f"systemd 服务 {unit} 未在安装清单中登记 (请核对是否系统自带)")

    r = shell.run("ls /opt/")
    for d in r.stdout.split():
        if d in settings.OPT_WHITELIST:
            continue
        if d == "komari":
            problems.append("/opt/komari 是旧位置, 应迁移到 /aircreach/container/komari")
        else:
            problems.append(f"/opt/{d} 在 /aircreach 外面, 请核对")

    r = shell.run("ls /usr/local/bin/ 2>/dev/null")
    for f in r.stdout.split():
        if f == "airctl":
            continue
        problems.append(f"/usr/local/bin/{f} 在 /aircreach 外面, 请核对")
    return problems


def docker_available():
    return shell.run("docker ps -a --format '{{.Names}}'").returncode == 0
