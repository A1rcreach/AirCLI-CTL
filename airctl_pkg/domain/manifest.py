"""版本化 JSON 清单：安装和服务规格的唯一登记来源。"""
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .. import settings
from ..domain.errors import ManifestError
from ..platform import fs


@dataclass
class InstallRecord:
    name: str
    kind: str = ""
    type: str = ""
    installed_at: str = ""
    target: str = ""
    ports: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    directories: list[dict] = field(default_factory=list)
    exec_start: list[str] = field(default_factory=list)
    working_directory: str = "."
    user: str = ""
    group: str = ""
    environment_paths: dict = field(default_factory=dict)
    service_unit: str = ""
    status: str = "installed"
    note: str = ""


def load_manifest(ctx):
    path = fs.safe_path(ctx.root, ctx.manifest_path)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != settings.MANIFEST_VERSION or not isinstance(data.get("services"), list):
            raise ManifestError("安装清单版本或结构不受支持。")
        records = []
        allowed = set(InstallRecord.__dataclass_fields__)
        for entry in data["services"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ManifestError("安装清单含无效记录。")
            records.append(InstallRecord(**{k: v for k, v in entry.items() if k in allowed}))
        return records
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        if isinstance(exc, ManifestError):
            raise
        raise ManifestError(f"无法读取安装清单 {path}: {exc}") from exc


def save_manifest(ctx, items):
    payload = {"version": settings.MANIFEST_VERSION,
               "services": [asdict(item) for item in items]}
    try:
        fs.atomic_write(ctx.manifest_path, json.dumps(payload, ensure_ascii=False,
                                                       indent=2) + "\n",
                        root=ctx.root, mode=settings.FILE_MODE_SHARED)
    except Exception as exc:
        raise ManifestError(f"无法保存安装清单：{exc}") from exc


def record(ctx, name, kind, type_, target, *, ports=None, paths=None,
           directories=None, exec_start=None, working_directory=".",
           user="", group="", environment_paths=None, service_unit="",
           status="installed", note=""):
    from .validation import validate_instance_name
    name = validate_instance_name(name)
    items = [item for item in load_manifest(ctx) if item.name != name]
    items.append(InstallRecord(
        name=name, kind=kind, type=type_,
        installed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        target=str(target), ports=list(ports or []), paths=list(paths or []),
        directories=list(directories or []), exec_start=list(exec_start or []),
        working_directory=working_directory, user=user, group=group,
        environment_paths=dict(environment_paths or {}), service_unit=service_unit,
        status=status, note=note,
    ))
    save_manifest(ctx, items)
    return items[-1]
