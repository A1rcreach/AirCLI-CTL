"""服务目录备份与迁移；归档内容只在 AirCLI 根目录内写入。"""
import json
import os
import shutil
import stat
import tarfile
import tempfile
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .. import settings
from ..domain import kinds
from ..platform import manifest_store as manifest
from ..domain.errors import AirctlError, StorageError, UnsafePathError, ValidationError
from ..domain.service_spec import DirectoryNeed, ServiceSpec
from ..platform.probes.service_probe import probe_service
from ..domain.validation import validate_instance_name
from ..platform import fs, privileges

_METADATA_MEMBER = "airctl-metadata.json"
_METADATA_FORMAT = "airctl-storage-metadata"
_METADATA_VERSION = 1


@dataclass(frozen=True)
class MigrationInspection:
    """探测结果加上不可信输入的显式元数据和一致性说明。"""
    probe: object
    metadata: dict | None = None
    metadata_status: str = "absent"
    consistency: dict | None = None

    def __getattr__(self, name):
        return getattr(self.probe, name)


def _record_for(ctx, name):
    name = validate_instance_name(name)
    records = [item for item in manifest.load_manifest(ctx) if item.name == name]
    if not records:
        raise StorageError(f"清单中没有名为 {name!r} 的服务。")
    record = records[0]
    target = fs.safe_path(ctx.root, record.target)
    if not target.is_dir():
        raise StorageError(f"服务目录不存在：{target}")
    fs.check_tree_regular(target)
    return record, target


def _backup_metadata(ctx, record):
    # Phase 16 R-06：登记快照是新格式（身份 + spec/status 段），
    # 不再是扁平 asdict；service_spec 仍是原来的 ServiceSpec 形状。
    registered = record.as_dict()
    metadata = {"format": _METADATA_FORMAT, "version": _METADATA_VERSION,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "registration": registered, "service_spec": None}
    # The configured identity is the runtime identity for older records whose
    # manifest predates explicit user/group fields.
    if kinds.supports_systemd(record.kind):
        user = registered["spec"].get("user") or ctx.user
        group = registered["spec"].get("group") or ctx.group
        spec = ServiceSpec(name=record.name, target=record.target, user=user,
                           group=group, directories=record.directories,
                           exec_start=tuple(record.exec_start),
                           working_directory=record.working_directory,
                           environment_paths=getattr(record, "environment_paths", {}))
        metadata["service_spec"] = spec.as_dict()
    return metadata


def backup_service(ctx, name):
    record, source = _record_for(ctx, name)
    backup_dir = fs.safe_path(ctx.root, ctx.root / "backups")
    if not backup_dir.is_dir():
        raise StorageError(f"备份目录不存在，请先初始化：{backup_dir}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = fs.safe_path(ctx.root, backup_dir / f"{record.name}-{stamp}.tar.gz")
    if destination.exists() or destination.is_symlink():
        raise StorageError(f"备份目标已存在：{destination}")
    fd, temporary = tempfile.mkstemp(prefix=f".{record.name}-", suffix=".tmp", dir=backup_dir)
    try:
        with os.fdopen(fd, "wb") as stream:
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                archive.add(source, arcname="payload", recursive=True)
                raw = json.dumps(_backup_metadata(ctx, record), ensure_ascii=False,
                                 sort_keys=True, indent=2).encode("utf-8") + b"\n"
                info = tarfile.TarInfo(_METADATA_MEMBER)
                info.size, info.mode, info.mtime = len(raw), 0o600, int(datetime.now().timestamp())
                import io
                archive.addfile(info, io.BytesIO(raw))
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o660)
        fs.safe_path(ctx.root, destination)
        if destination.exists() or destination.is_symlink():
            raise StorageError(f"备份目标在写入期间已被创建：{destination}")
        os.replace(temporary, destination)
    except Exception as exc:
        if os.path.exists(temporary) and not Path(temporary).is_symlink():
            os.unlink(temporary)
        if isinstance(exc, StorageError):
            raise
        raise StorageError(f"创建备份失败：{exc}") from exc
    # No service stop is performed: this is a live file-level copy and may be inconsistent.
    return {"path": destination, "consistency": {
        "mode": "online-file-copy", "snapshot": False, "may_be_inconsistent": True,
        "service_stopped": False,
    }}


def _safe_member_parts(member_name):
    if "\\" in member_name or "\x00" in member_name:
        raise UnsafePathError(f"归档含无效成员路径：{member_name!r}")
    path = PurePosixPath(member_name)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise UnsafePathError(f"归档含越界成员路径：{member_name!r}")
    if path.parts[0] != "payload":
        raise UnsafePathError(f"归档成员不在 payload/ 下：{member_name!r}")
    return path.parts[1:]


def _validate_metadata(raw):
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StorageError(f"备份元数据不是有效 UTF-8 JSON：{exc}") from exc
    if (not isinstance(data, dict) or data.get("format") != _METADATA_FORMAT
            or type(data.get("version")) is not int or data.get("version") != _METADATA_VERSION):
        raise StorageError("备份元数据格式或版本不受支持。")
    if not isinstance(data.get("created_at"), str) or not data["created_at"]:
        raise StorageError("备份元数据缺少有效 created_at。")
    registration = data.get("registration")
    if not isinstance(registration, dict) or not isinstance(registration.get("name"), str):
        raise StorageError("备份元数据 registration 结构无效。")
    if registration.get("kind") not in kinds.KINDS:
        raise StorageError("备份元数据登记类别无效。")
    # Phase 16 R-06：登记快照是新格式（身份 + spec/status 段）；
    # 目标/目录/环境路径/ExecStart 都在 spec 段里，状态在 status 段。
    spec_dict = registration.get("spec")
    if not isinstance(spec_dict, dict):
        raise StorageError("备份元数据登记缺少 spec 段。")
    if not isinstance(spec_dict.get("target"), str):
        raise StorageError("备份元数据登记目标无效。")
    if not isinstance(spec_dict.get("directories", []), list):
        raise StorageError("备份元数据登记目录结构无效。")
    for item in spec_dict.get("directories", []):
        if (not isinstance(item, dict) or not isinstance(item.get("path"), str)
                or not isinstance(item.get("purpose", ""), str)):
            raise StorageError("备份元数据登记目录项结构无效。")
    if not isinstance(spec_dict.get("environment_paths", {}), dict):
        raise StorageError("备份元数据登记环境路径结构无效。")
    if not isinstance(spec_dict.get("exec_start", []), list):
        raise StorageError("备份元数据登记 ExecStart 结构无效。")
    try:
        validate_instance_name(registration["name"])
    except ValidationError as exc:
        raise StorageError(f"备份元数据登记名称无效：{exc}") from exc
    spec = data.get("service_spec")
    if spec is not None:
        try:
            parsed = ServiceSpec.from_dict(spec)
        except (ValidationError, TypeError, ValueError) as exc:
            raise StorageError(f"备份元数据 ServiceSpec 无效：{exc}") from exc
        if parsed.name != registration["name"]:
            raise StorageError("备份元数据 ServiceSpec 与登记名称不一致。")
        if spec_dict.get("target") and parsed.target != spec_dict["target"]:
            raise StorageError("备份元数据 ServiceSpec 与登记目标不一致。")
        for key, actual in (("user", parsed.user), ("group", parsed.group)):
            if spec_dict.get(key) and spec_dict[key] != actual:
                raise StorageError(f"备份元数据 ServiceSpec 与登记 {key} 不一致。")
        if spec_dict.get("directories") is not None:
            expected = tuple((item["path"], item.get("purpose", ""))
                             for item in spec_dict["directories"])
            actual = tuple((item.path, item.purpose) for item in parsed.directories)
            if expected != actual:
                raise StorageError("备份元数据 ServiceSpec 与登记目录需求不一致。")
        if spec_dict.get("environment_paths") is not None and \
                spec_dict["environment_paths"] != parsed.environment_paths:
            raise StorageError("备份元数据 ServiceSpec 与登记环境路径不一致。")
    return data


def _extract_archive(archive_path, stage):
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            if not members:
                raise StorageError("迁移归档为空。")
            metadata_members = [m for m in members if m.name == _METADATA_MEMBER]
            if len(metadata_members) > 1:
                raise StorageError("迁移归档重复包含元数据成员。")
            metadata = None
            for member in members:
                if member.name == _METADATA_MEMBER:
                    if not member.isfile() or member.size > 1024 * 1024:
                        raise UnsafePathError("归档元数据必须是小于 1 MiB 的普通文件。")
                    fileobj = archive.extractfile(member)
                    if fileobj is None:
                        raise StorageError("无法读取备份元数据。")
                    with fileobj:
                        metadata = _validate_metadata(fileobj.read(1024 * 1024 + 1))
                    continue
                parts = _safe_member_parts(member.name)
                if member.issym() or member.islnk() or not (member.isdir() or member.isfile()):
                    raise UnsafePathError(f"归档包含链接或特殊文件：{member.name}")
                if not parts:
                    if not member.isdir():
                        raise UnsafePathError("payload 顶层必须是目录。")
                    continue
                destination = stage.joinpath(*parts)
                fs.safe_path(stage, destination)
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True, mode=0o770)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o770)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise StorageError(f"无法读取归档成员：{member.name}")
                with extracted, destination.open("xb") as output:
                    shutil.copyfileobj(extracted, output)
                os.chmod(destination, member.mode & 0o770 or 0o660)
            return metadata
    except (tarfile.TarError, OSError) as exc:
        raise StorageError(f"读取迁移归档失败：{exc}") from exc


def _inspection_consistency(metadata):
    return {"mode": "archive-copy", "snapshot": False,
            "may_be_inconsistent": True, "service_stopped": False}


def inspect_migration_source(source, recipe=None):
    """只读检查目录/归档；归档元数据只作显式参考，不覆盖探测或执行配置。"""
    source = Path(source).expanduser().absolute()
    if source.is_symlink() or not source.exists():
        raise StorageError(f"迁移源不存在或是符号链接：{source}")
    if source.is_dir():
        fs.check_tree_regular(source)
        return MigrationInspection(probe_service(source, recipe))
    if not source.is_file() or not tarfile.is_tarfile(source):
        raise StorageError("迁移文件须为 AirCLI tar.gz 备份归档。")
    with tempfile.TemporaryDirectory(prefix="airctl-migrate-preview-") as temporary:
        preview = Path(temporary)
        metadata = _extract_archive(source, preview)
        fs.check_tree_regular(preview)
        probe = probe_service(preview, recipe)
        return MigrationInspection(probe, metadata,
                                   "validated" if metadata is not None else "absent",
                                   _inspection_consistency(metadata) if metadata is not None else None)


def _probe_signature(probe):
    return (probe.recipe_found,
            tuple((item.path, item.purpose) for item in probe.required_directories),
            tuple(probe.exec_start), probe.working_directory,
            tuple(sorted(probe.environment_paths.items())))


def migration_directory_needs(probe, kind=None):
    inspection = probe if isinstance(probe, MigrationInspection) else None
    probe = inspection.probe if inspection else probe
    needs = list(probe.required_directories)
    if inspection and inspection.metadata:
        registration = inspection.metadata.get("registration", {})
        archived_spec = inspection.metadata.get("service_spec")
        if archived_spec and (kind is None or registration.get("kind") == kind):
            spec = ServiceSpec.from_dict(archived_spec)
            needs.extend(spec.directories)
            for variable, path in spec.environment_paths.items():
                if path != ".":
                    needs.append(DirectoryNeed(path, f"{variable} 环境目录"))
            if spec.exec_start and spec.working_directory != ".":
                needs.append(DirectoryNeed(spec.working_directory, "systemd 工作目录"))
    for variable, path in probe.environment_paths.items():
        if path != ".":
            needs.append(DirectoryNeed(path, f"{variable} 环境目录"))
    if probe.exec_start and probe.working_directory != ".":
        needs.append(DirectoryNeed(probe.working_directory, "systemd 工作目录"))
    unique = {}
    for item in needs:
        unique.setdefault(item.path, item)
    return tuple(unique.values())


def _root_owned_stage(ctx, stage):
    relative = stage.relative_to(ctx.root).as_posix()
    if privileges.is_root():
        fs.ensure_dir(stage, root=ctx.root, owner="root", group=ctx.group,
                      mode=settings.DIR_MODE_SHARED)
    else:
        privileges.request_privileged(ctx, "fs.ensure_dirs",
                                      {"paths": [relative], "group": ctx.group})


def _normalize_stage(ctx, stage):
    relative = stage.relative_to(ctx.root).as_posix()
    if privileges.is_root():
        fs.normalize_tree(ctx.root, stage, ctx.group)
    else:
        privileges.request_privileged(ctx, "fs.normalize_tree",
                                      {"path": relative, "group": ctx.group})


def migrate_service(ctx, source, name, kind="server", *, recipe=None, confirmed_probe=None):
    if kind not in kinds.KINDS or kind == "container":
        raise ValidationError(f"此迁移命令不支持类别：{kind}")
    if kind == "agents":
        # migrate 暂不支持 agents：归一化会把目录树改成 root 所有、按
        # 2770/2750 取权限，与 agents 普通目录（ops 所有、0755）冲突。
        # 在复制/归一化发生之前就拒绝，不要等到暂存树已建好才失败。
        raise ValidationError("migrate 暂不支持 agents 类别：归一化会把目录树改成 root 所有，"
                              "与 agents 普通目录（ops 所有、0755）冲突；如需迁移请手动处理。")
    # system/env 类迁移会把目录写进 .system，必须走 sudo 提权路径。
    kinds.require_sudo_context(kind, is_root=privileges.is_root())
    name = validate_instance_name(name)
    if any(item.name == name for item in manifest.load_manifest(ctx)):
        raise StorageError(f"服务 {name!r} 已在清单登记，拒绝迁移覆盖。")
    source = Path(source).expanduser().absolute()
    if source.is_symlink() or not source.exists():
        raise StorageError(f"迁移源不存在或是符号链接：{source}")
    is_archive = source.is_file()
    if is_archive and not tarfile.is_tarfile(source):
        raise StorageError("迁移文件须为 AirCLI tar.gz 备份归档。")
    if not is_archive:
        fs.check_tree_regular(source)
    target = fs.safe_path(ctx.root, kinds.target_dir(ctx, kind, name))
    if target.exists() or target.is_symlink():
        raise StorageError(f"迁移目标已存在，拒绝覆盖：{target}")
    parent = fs.safe_path(ctx.root, target.parent)
    if not parent.is_dir():
        raise StorageError(f"目标分类目录不存在，请先运行 init：{parent}")
    stage = parent / f".airctl-migrate-{uuid.uuid4().hex}"
    fs.safe_path(ctx.root, stage)
    _root_owned_stage(ctx, stage)
    metadata = None
    try:
        if is_archive:
            metadata = _extract_archive(source, stage)
        else:
            for item in source.iterdir():
                info = item.lstat()
                if stat.S_ISLNK(info.st_mode):
                    raise UnsafePathError(f"迁移源含符号链接：{item}")
                destination = stage / item.name
                if stat.S_ISDIR(info.st_mode):
                    shutil.copytree(item, destination, symlinks=True)
                elif stat.S_ISREG(info.st_mode):
                    shutil.copy2(item, destination, follow_symlinks=False)
                else:
                    raise UnsafePathError(f"迁移源含特殊文件：{item}")
        fs.check_tree_regular(stage)
        probe = probe_service(stage, recipe)
        if isinstance(confirmed_probe, MigrationInspection) and metadata != confirmed_probe.metadata:
            raise StorageError("迁移归档元数据在确认后发生变化。")
        confirmed = confirmed_probe.probe if isinstance(confirmed_probe, MigrationInspection) else confirmed_probe
        if confirmed is not None and _probe_signature(probe) != _probe_signature(confirmed):
            raise StorageError("迁移源或配方在确认后发生变化；未应用未确认的目录/服务规格。")
        for need in migration_directory_needs(MigrationInspection(probe, metadata), kind):
            directory = fs.safe_path(stage, stage / need.path)
            directory.mkdir(parents=True, exist_ok=True, mode=0o2770)
        _normalize_stage(ctx, stage)
        fs.safe_path(ctx.root, target)
        if target.exists() or target.is_symlink():
            raise StorageError(f"迁移目标在执行期间已被创建：{target}")
        os.rename(stage, target)
        fs.safe_path(ctx.root, target)
        return {"target": target, "probe": probe, "source": str(source),
                "metadata": metadata, "metadata_status": "validated" if metadata is not None else "absent",
                "consistency": _inspection_consistency(metadata) if metadata is not None else None,
                "metadata_applied": False}
    except Exception as exc:
        if stage.exists() and not stage.is_symlink():
            try:
                shutil.rmtree(stage)
            except OSError as cleanup_error:
                raise StorageError(
                    f"迁移失败（{exc}），且无法清理暂存目录 {stage}：{cleanup_error}"
                ) from exc
        if isinstance(exc, AirctlError):
            raise
        if isinstance(exc, OSError):
            raise StorageError(f"迁移失败：{exc}") from exc
        raise

# ---------------------------------------------------------------------------
# Phase 7（L3）：归档 ServiceSpec 恢复（cmd_migrate 的 L4 层不再直接
# 读 domain/kinds、domain/service_spec）
# ---------------------------------------------------------------------------

def archived_spec_for_restore(ctx, inspection, kind, name):
    """归档里的 ServiceSpec 能否恢复到新登记。

    返回 ServiceSpec（身份按当前配置重绑定；不创建、不启动 unit），
    或 None（归档无完整规格，或类别不支持 systemd）。L4 只调这里。
    """
    from ..domain import kinds
    from ..domain.service_spec import ServiceSpec

    metadata = inspection.metadata
    if not metadata or not metadata.get("service_spec"):
        return None
    archived_spec = ServiceSpec.from_dict(metadata["service_spec"])
    archived_kind = (metadata.get("registration") or {}).get("kind")
    if not (kinds.supports_systemd(kind)
            and kinds.supports_systemd(archived_kind)):
        return None
    target = kinds.target_dir(ctx, kind, name)
    return ServiceSpec(
        name=name, target=str(target), user=ctx.user, group=ctx.group,
        directories=archived_spec.directories,
        exec_start=archived_spec.exec_start,
        working_directory=archived_spec.working_directory,
        environment_paths=archived_spec.environment_paths,
        auth_check=archived_spec.auth_check,
        worker_dir=archived_spec.worker_dir,
        environment=archived_spec.environment,
    )


def migration_target_dir(ctx, kind, name):
    """迁移目标目录（L4 不直接读 domain/kinds）。"""
    from ..domain import kinds
    return kinds.target_dir(ctx, kind, name)


def migration_supports_systemd(kind):
    """迁移类别是否支持 systemd（L4 展示判断）。"""
    from ..domain import kinds
    return kind in kinds.KINDS and kinds.supports_systemd(kind)

def record_migrated_service(ctx, name, kind, target, directories, exec_start,
                            working_directory, user, group, environment_paths,
                            note):
    """登记一次迁移的结果（L4 cmd_migrate 的写入口，不直接碰 manifest）。"""
    from ..platform import manifest_store as manifest_mod
    manifest_mod.record(ctx, name, kind, "migration", target,
                        directories=[{"path": item.path, "purpose": item.purpose}
                                     for item in directories],
                        exec_start=exec_start,
                        working_directory=working_directory,
                        user=user, group=group,
                        environment_paths=environment_paths,
                        status="prepared",
                        note=note)
