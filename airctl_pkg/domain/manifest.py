"""安装清单：唯一事实来源。每次安装成功才记一条；审计时对照现实。"""
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import settings
from ..platform import fs


@dataclass
class InstallRecord:
    name: str
    kind: str = ""
    type: str = ""
    installed_at: str = ""
    target: str = ""
    ports: str = ""
    paths: str = ""
    note: str = ""

    def to_lines(self):
        lines = [f"- name: {self.name}"]
        for k in ("kind", "type", "installed_at", "target", "ports", "paths", "note"):
            v = getattr(self, k)
            if v:
                lines.append(f"  {k}: {v}")
        return lines


def load_manifest(ctx):
    path = ctx.manifest_path
    if not path.exists():
        return []
    items, cur = [], None
    for line in path.read_text().splitlines():
        if line.startswith("- name: "):
            cur = InstallRecord(name=line[8:].strip())
            items.append(cur)
        elif cur is not None and ": " in line:
            k, v = line.strip().split(": ", 1)
            if hasattr(cur, k):
                setattr(cur, k, v)
    return items


def save_manifest(ctx, items):
    lines = [settings.MANIFEST_HEADER]
    for it in items:
        lines.extend(it.to_lines())
    fs.atomic_write(ctx.manifest_path, "\n".join(lines) + "\n",
                    mode=settings.FILE_MODE_MANIFEST)


def record(ctx, name, kind, type_, target, ports="", paths="", note=""):
    items = [i for i in load_manifest(ctx) if i.name != name]
    items.append(InstallRecord(
        name=name, kind=kind, type=type_,
        installed_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        target=str(target), ports=ports, paths=paths, note=note))
    save_manifest(ctx, items)
