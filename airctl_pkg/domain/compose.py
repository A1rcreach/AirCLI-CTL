"""Compose 静态安全分析；解析不确定时拒绝，不执行 YAML 或 shell。"""
import os
import re
from pathlib import Path

from .errors import ValidationError


def _inside(root, path):
    root = Path(os.path.abspath(os.fspath(root)))
    path = Path(path)
    if not path.is_absolute():
        path = root / path
    path = Path(os.path.abspath(os.fspath(path)))
    if root.is_symlink():
        return False
    try:
        if Path(os.path.commonpath((str(root), str(path)))) != root:
            return False
        relative = path.relative_to(root)
    except (ValueError, OSError):
        return False
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return False
    return True


def analyze_compose_text(text, root):
    if not isinstance(text, str):
        raise ValidationError("Compose 内容必须是文本。")
    root = Path(os.path.abspath(os.fspath(root)))
    images = sorted(set(re.findall(r"(?m)^\s*image:\s*['\"]?([^\s'\"]+)", text)))
    ports = sorted(set(re.findall(r"['\"]?(\d{1,5}:\d{1,5})['\"]?", text)))
    volumes, bad, directory_needs = [], [], []
    unsafe_patterns = (
        (r"(?im)^\s*privileged\s*:\s*(?:true|yes|1)\b", "privileged container"),
        (r"(?im)^\s*(?:network_mode|pid|ipc)\s*:\s*host\b", "host namespace"),
        (r"(?im)^\s*devices\s*:", "device mapping"),
        (r"(?im)^\s*cap_add\s*:", "extra capabilities"),
        (r"(?im)^\s*build\s*:", "build context is outside this limited installer"),
    )
    for pattern, label in unsafe_patterns:
        if re.search(pattern, text):
            bad.append(label)

    lines = text.splitlines()
    in_volumes = False
    volume_indent = -1
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if re.match(r"^volumes\s*:\s*\S", stripped):
            bad.append(f"line {number}: unsupported inline volumes syntax")
            in_volumes = False
            continue
        if stripped == "volumes:":
            in_volumes = True
            volume_indent = indent
            continue
        if in_volumes and stripped and indent <= volume_indent:
            in_volumes = False
        if not in_volumes or not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-"):
            value = stripped[1:].strip().strip("'\"")
            if value.startswith(("type:", "source:", "target:")) or "${" in value or "\\" in value:
                bad.append(f"line {number}: unsupported or dynamic volume syntax")
                continue
            parts = value.split(":")
            if len(parts) < 2:
                bad.append(f"line {number}: unsupported volume declaration")
                continue
            host = parts[0].strip()
            container = parts[1].strip()
            if not host or not container or not container.startswith("/"):
                bad.append(f"line {number}: invalid volume target")
                continue
            if host.startswith("/"):
                candidate = Path(host)
                if not _inside(root, candidate):
                    bad.append(host)
                    continue
                relative_host = Path(os.path.abspath(os.fspath(candidate))).relative_to(root).as_posix()
            elif host in {".", "./"} or host.startswith("./"):
                candidate = Path(os.path.abspath(os.fspath(root / host)))
                if not _inside(root, candidate):
                    bad.append(host)
                    continue
                relative_host = candidate.relative_to(root).as_posix()
            else:
                # 无路径分隔符在 Compose 中通常是 Docker named volume，写入 Docker 数据根。
                bad.append(f"{host} (named volume is outside AirCLI root)")
                continue
            if relative_host in {"", "."}:
                bad.append(f"{host} (mounting the full AirCLI root is not allowed)")
                continue
            directory_needs.append(relative_host)
            volumes.append((host, container))
        elif stripped.startswith(("type:", "source:", "target:", "read_only:", "bind:")):
            bad.append(f"line {number}: long-form volume syntax is not supported")
    return {"images": images, "ports": ports, "vols": volumes,
            "bad": sorted(set(bad)), "directories": sorted(set(directory_needs))}


def analyze_compose_config(config, root):
    """复核 Docker Compose 展开插值后的规范化配置，拒绝越界写入和提权选项。"""
    if not isinstance(config, dict) or not isinstance(config.get("services"), dict):
        return {"bad": ["Compose config 未生成有效 services 对象"]}
    root = Path(os.path.abspath(os.fspath(root)))
    bad = []
    services = config["services"]
    if not services:
        bad.append("Compose 配置没有 services")
    for service_name, service in services.items():
        if not isinstance(service, dict):
            bad.append(f"service {service_name}: 配置不是对象")
            continue
        if service.get("privileged") is True:
            bad.append(f"service {service_name}: privileged container")
        for key in ("network_mode", "pid", "ipc"):
            if service.get(key) == "host":
                bad.append(f"service {service_name}: host {key} namespace")
        for key in ("devices", "cap_add", "build", "volumes_from", "configs", "secrets"):
            if service.get(key):
                bad.append(f"service {service_name}: unsupported {key}")
        for mount in service.get("volumes", []) or []:
            if not isinstance(mount, dict):
                bad.append(f"service {service_name}: unresolved volume entry")
                continue
            mount_type = mount.get("type")
            if mount_type == "bind":
                source = mount.get("source")
                if not isinstance(source, str) or not source:
                    bad.append(f"service {service_name}: bind mount has no source")
                    continue
                candidate = Path(os.path.abspath(source if Path(source).is_absolute()
                                                 else root / source))
                if candidate == root or not _inside(root, candidate):
                    bad.append(f"service {service_name}: bind mount outside AirCLI root: {source}")
                else:
                    try:
                        relative = candidate.relative_to(root)
                        if not relative.parts:
                            bad.append(f"service {service_name}: full root mount is forbidden")
                    except ValueError:
                        bad.append(f"service {service_name}: invalid bind source: {source}")
            elif mount_type not in {"tmpfs"}:
                bad.append(f"service {service_name}: named/unsupported volume type {mount_type!r}")
    if config.get("volumes"):
        bad.append("top-level named volumes are unsupported")
    if config.get("configs") or config.get("secrets"):
        bad.append("top-level configs/secrets are unsupported")
    return {"bad": sorted(set(bad))}
