"""清单 JSON 文件的读写（L1 适配器，Phase 7）。

由 domain/manifest.py 搬来（设计 §9.4 第 2 条）：清单是文件，读/写
文件是 I/O，只能在 L1。domain/manifest.py 只剩 InstallRecord 纯记录。
函数签名与行为不变，调用方只改 import 行。

Phase 16 R-06（精修行 2）：spec/status 分段写。
- load_manifest：严格解析新格式（spec/status 段）；旧扁平格式、
  未知键、缺段一律报 ManifestError，不自动迁移。
- save_spec：只改 spec 段；spec 变了 generation +1，不变则保持。
- save_status：只改 status 段；含任何 spec 字段或 generation 键
  时直接拒绝（status 写路径不碰期望、不碰 generation）。
- save_manifest：全量写；同样在 spec 变了时自动 +1 generation、
  spec 不变时保持原 generation（调用方不手写 generation）。
"""
import json
from datetime import datetime, timezone

from .. import settings
from ..domain.errors import ManifestError
from ..domain.manifest import InstallRecord, ServiceStatus
from ..domain.service_spec import ServiceSpec
from . import fs
from . import locking


def _read_raw_manifest(ctx):
    """读清单文件的完整 JSON dict（services + ssh 段）。不存在时返回空。"""
    path = fs.safe_path(ctx.root, ctx.manifest_path)
    if not path.exists():
        return {"version": settings.MANIFEST_VERSION, "services": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ManifestError(f"无法读取安装清单 {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != settings.MANIFEST_VERSION:
        raise ManifestError("安装清单版本或结构不受支持。")
    return data


def _write_raw_manifest(ctx, data):
    try:
        fs.atomic_write(ctx.manifest_path, json.dumps(data, ensure_ascii=False,
                                                       indent=2) + "\n",
                        root=ctx.root, mode=settings.FILE_MODE_SHARED)
    except Exception as exc:
        raise ManifestError(f"无法保存安装清单：{exc}") from exc


def load_manifest(ctx):
    """读清单服务记录（严格新格式）。

    旧扁平格式记录直接报 ManifestError，不自动迁移（R-06）。
    """
    path = fs.safe_path(ctx.root, ctx.manifest_path)
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != settings.MANIFEST_VERSION or not isinstance(data.get("services"), list):
            raise ManifestError("安装清单版本或结构不受支持。")
        records = []
        for entry in data["services"]:
            records.append(InstallRecord.from_dict(entry))
        return records
    except ManifestError:
        raise
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ManifestError(f"无法读取安装清单 {path}: {exc}") from exc


def _generation_after_spec_write(old_entry, new_spec_dict):
    """spec 写路径的 generation 规则：spec 变了 +1，不变则保持。"""
    old_status = old_entry.get("status") or {}
    old_generation = old_status.get("generation", 1)
    if not isinstance(old_generation, int) or old_generation < 1:
        old_generation = 1
    old_spec = old_entry.get("spec")
    if isinstance(old_spec, dict) and old_spec != new_spec_dict:
        return old_generation + 1
    return old_generation


def save_manifest(ctx, items):
    """保存服务记录；已有的 ssh 段原样保留（不丢 Phase 2 的登记）。

    Phase 10 R-02：整个读-改-写包在 manifest_lock 里，两个进程
    同时写清单时串行化，不丢改动。读（load_manifest）不加锁，
    靠 atomic_write 的 rename 保证不读到撕裂文件。

    Phase 16 R-06：写时按 stored spec 段比对——spec 变了的记录
    generation +1，spec 不变的保持原 generation；新记录按自带
    的 generation（默认 1）写。
    """
    with locking.manifest_lock(ctx):
        data = _read_raw_manifest(ctx)
        old = {}
        for entry in data.get("services", []) or []:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                old[entry["name"]] = entry
        new_services = []
        for item in items:
            entry = item.as_dict()
            prev = old.get(item.name)
            if prev is not None:
                entry["status"]["generation"] = _generation_after_spec_write(
                    prev, entry["spec"])
                item._status.generation = entry["status"]["generation"]
            new_services.append(entry)
        data["version"] = settings.MANIFEST_VERSION
        data["services"] = new_services
        _write_raw_manifest(ctx, data)


def save_spec(ctx, name, spec):
    """只写某条记录的 spec 段（期望），返回写后的 generation。

    spec 是 ServiceSpec 或它的 as_dict 形 dict。spec 变了
    generation +1，不变则保持；status 段原样不动（observed_generation
    不变）。记录不存在时报错，不静默新建。
    """
    if isinstance(spec, ServiceSpec):
        if spec.name != name:
            raise ManifestError("spec.name 与记录名不一致。")
        new_spec = spec.as_dict()
    elif isinstance(spec, dict):
        merged = dict(spec)
        merged.setdefault("name", name)
        new_spec = ServiceSpec.from_dict(merged).as_dict()
    else:
        raise ManifestError("spec 必须是 ServiceSpec 或对象。")
    with locking.manifest_lock(ctx):
        data = _read_raw_manifest(ctx)
        entries = data.get("services")
        if not isinstance(entries, list):
            raise ManifestError("安装清单结构不受支持。")
        target = next((e for e in entries
                       if isinstance(e, dict) and e.get("name") == name), None)
        if target is None:
            raise ManifestError(f"清单里没有服务记录：{name}")
        if not isinstance(target.get("spec"), dict) \
                or not isinstance(target.get("status"), dict):
            raise ManifestError(
                f"清单记录 {name!r} 不是新格式（缺少 spec/status 段）。")
        old_entry = {"spec": target["spec"], "status": target["status"]}
        target["spec"] = new_spec
        target["status"]["generation"] = _generation_after_spec_write(
            old_entry, new_spec)
        _write_raw_manifest(ctx, data)
        return target["status"]["generation"]


def save_status(ctx, name, status):
    """只写某条记录的 status 段（观测），返回写后的 status dict。

    status 是 ServiceStatus 或它的 as_dict 形 dict（可只给要改的
    字段，与 stored status 合并）。含任何 spec 字段（见
    domain/manifest.SPEC_FIELD_NAMES）或 generation 键时直接拒绝：
    status 写路径不改期望、不改 generation。generation 只由 spec
    写路径改；observed_generation 由调和器/观测写。
    记录不存在、或记录不是新格式时报错。
    """
    from ..domain.manifest import SPEC_FIELD_NAMES
    if isinstance(status, ServiceStatus):
        updates = status.as_dict()
    elif isinstance(status, dict):
        updates = dict(status)
    else:
        raise ManifestError("status 必须是 ServiceStatus 或对象。")
    bad = set(updates) & set(SPEC_FIELD_NAMES)
    if bad:
        raise ManifestError(
            f"status 写路径拒绝改 spec 字段：{sorted(bad)}")
    if "generation" in updates:
        raise ManifestError(
            "status 写路径不改 generation（generation 只由 spec 写路径改）。")
    with locking.manifest_lock(ctx):
        data = _read_raw_manifest(ctx)
        entries = data.get("services")
        if not isinstance(entries, list):
            raise ManifestError("安装清单结构不受支持。")
        target = next((e for e in entries
                       if isinstance(e, dict) and e.get("name") == name), None)
        if target is None:
            raise ManifestError(f"清单里没有服务记录：{name}")
        if not isinstance(target.get("spec"), dict) \
                or not isinstance(target.get("status"), dict):
            raise ManifestError(
                f"清单记录 {name!r} 不是新格式（缺少 spec/status 段）。")
        merged = dict(target["status"])
        merged.update(updates)
        # generation 只保留 stored 值（updates 里不可能有它，上面已拒）。
        merged["generation"] = target["status"].get("generation", 1)
        target["status"] = ServiceStatus.from_dict(merged).as_dict()
        _write_raw_manifest(ctx, data)
        return dict(target["status"])


def load_ssh_section(ctx):
    """读清单顶层 ssh 段；没有时返回 None（调用方按“未登记”处理）。

    返回未经模型化的 dict；模型化由 domain/user.UserSection.from_dict 做。
    ssh 段结构不对时报 ManifestError，不静默当成空。
    """
    data = _read_raw_manifest(ctx)
    if "ssh" not in data:
        return None
    section = data["ssh"]
    if not isinstance(section, dict):
        raise ManifestError("清单 ssh 段必须是对象。")
    return section


def load_user_groups_section(ctx):
    """读清单顶层 user_groups 段（Phase 17，用户组子模块）。

    没有时返回 None（调用方按“未登记”处理，等同 ssh 段的约定）。
    返回未经模型化的 dict；模型化由
    domain/user.UserGroupsSection.from_dict 做。
    """
    data = _read_raw_manifest(ctx)
    if "user_groups" not in data:
        return None
    section = data["user_groups"]
    if not isinstance(section, dict):
        raise ManifestError("清单 user_groups 段必须是对象。")
    return section


def save_user_groups_section(ctx, groups_section):
    """保存清单顶层 user_groups 段；服务记录与 ssh 段原样保留。

    groups_section 须是 UserGroupsSection.as_dict() 形的 dict。
    与 save_ssh_section 同一条写锁（Phase 10 R-02），读-改-写
    不丢其他段。
    """
    if not isinstance(groups_section, dict):
        raise ManifestError("清单 user_groups 段必须是对象。")
    with locking.manifest_lock(ctx):
        data = _read_raw_manifest(ctx)
        if not isinstance(data.get("services"), list):
            raise ManifestError("安装清单结构不受支持。")
        data["version"] = settings.MANIFEST_VERSION
        data["user_groups"] = groups_section
        _write_raw_manifest(ctx, data)


def save_ssh_section(ctx, ssh_section):
    """保存清单顶层 ssh 段；服务记录原样保留。

    ssh_section 须是 UserSection.as_dict() 形的 dict。
    """
    if not isinstance(ssh_section, dict):
        raise ManifestError("清单 ssh 段必须是对象。")
    # Phase 10 R-02：同 save_manifest，读-改-写包在同一把写锁里。
    with locking.manifest_lock(ctx):
        data = _read_raw_manifest(ctx)
        if not isinstance(data.get("services"), list):
            raise ManifestError("安装清单结构不受支持。")
        data["version"] = settings.MANIFEST_VERSION
        data["ssh"] = ssh_section
        _write_raw_manifest(ctx, data)


def record(ctx, name, kind, type_, target, *, ports=None, paths=None,
           directories=None, exec_start=None, working_directory=".",
           user="", group="", environment_paths=None, service_unit="",
           restart="on-failure", unit_origin="", unit_hash="", health=None,
           auth_check=None, worker_dir="", environment=None,
           exec_start_has_secret=False, status="installed", note="",
           containers=None):
    from ..domain.service import DEFAULT_WORKER_DIR
    from ..domain.validation import validate_instance_name
    name = validate_instance_name(name)
    # Phase 10 R-02：读-改-写（load + append + save）整个包在同一把
    # 锁里；内层的 save_manifest 嵌套拿锁是 no-op（可重入），不自锁。
    with locking.manifest_lock(ctx):
        items = [item for item in load_manifest(ctx) if item.name != name]
        spec = ServiceSpec(
            name=name, target=str(target), user=user or "", group=group or "",
            directories=tuple(
                {"path": d["path"], "purpose": d.get("purpose", "")}
                if isinstance(d, dict) else d
                for d in (directories or [])),
            exec_start=tuple(exec_start or ()),
            working_directory=working_directory,
            environment_paths=dict(environment_paths or {}),
            restart=restart, auth_check=tuple(auth_check or ()),
            worker_dir=worker_dir or DEFAULT_WORKER_DIR,
            environment=dict(environment or {}),
            ports=tuple(ports or ()), paths=tuple(paths or ()),
            containers=tuple(containers or ()),
        )
        item = InstallRecord(
            name=name, kind=kind, type=type_,
            installed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            spec=spec,
            status=ServiceStatus(
                state=status, service_unit=service_unit,
                unit_origin=unit_origin, unit_hash=unit_hash,
                health=dict(health or {}), note=note,
                exec_start_has_secret=bool(exec_start_has_secret),
                generation=1, observed_generation=0,
            ),
        )
        items.append(item)
        save_manifest(ctx, items)
    return items[-1]
