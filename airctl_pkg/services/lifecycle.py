"""AirCLI 生命周期：安全安装控制面、初始化根目录与精确 sudo 权限。"""
import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .. import settings
from ..domain.context import Context
from ..domain.errors import ConfigurationError, UnsafePathError
from ..domain.validation import validate_command_name, validate_root, validate_user_name
from ..platform import config as config_mod
from ..platform import fs, privileges, shell, users


def _require_real_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise UnsafePathError(f"拒绝使用符号链接目录：{path}")
    if path.exists() and not path.is_dir():
        raise ConfigurationError(f"需要目录但目标不是目录：{path}")
    return path


def _copy_control_files(source, stage, *, root, user, group, command_name):
    source = Path(source).resolve()
    entry = source / "airctl"
    package = source / "airctl_pkg"
    if not entry.is_file() or not package.is_dir():
        raise ConfigurationError(f"控制程序源目录不完整：{source}")
    shutil.copy2(entry, stage / "airctl")
    shutil.copytree(package, stage / "airctl_pkg",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (stage / "config.yaml").write_text(
        config_mod.render_config(root=root, user=user, group=group,
                                 command_name=command_name), encoding="utf-8")
    for base, dirs, files in os.walk(stage):
        os.chown(base, 0, 0)
        os.chmod(base, 0o755)
        for filename in files:
            file_path = Path(base) / filename
            os.chown(file_path, 0, 0)
            os.chmod(file_path, 0o755 if file_path.name == "airctl" else 0o644)


def _install_control_plane(ctx, *, root, user, group, command_name):
    lib_parent = _require_real_directory(settings.CONTROL_DIR.parent)
    lib_parent.mkdir(parents=True, exist_ok=True)
    target = settings.CONTROL_DIR
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise UnsafePathError(f"控制目录已存在但不安全：{target}")
    if target.resolve(strict=False) == Path(ctx.pkg_dir).resolve(strict=False):
        (target / "config.yaml").write_text(
            config_mod.render_config(root=root, user=user, group=group,
                                     command_name=command_name), encoding="utf-8")
        os.chown(target / "config.yaml", 0, 0)
        os.chmod(target / "config.yaml", 0o644)
    else:
        stage = Path(tempfile.mkdtemp(prefix=".airctl-install-", dir=lib_parent))
        old = None
        try:
            _copy_control_files(ctx.pkg_dir, stage, root=root, user=user,
                                group=group, command_name=command_name)
            if target.exists():
                old = lib_parent / f".airctl-old-{os.getpid()}"
                if old.exists() or old.is_symlink():
                    raise UnsafePathError(f"控制目录备份目标已存在：{old}")
                os.rename(target, old)
            try:
                os.rename(stage, target)
            except Exception:
                if old is not None and old.exists() and not target.exists():
                    os.rename(old, target)
                raise
            if old is not None and old.exists():
                shutil.rmtree(old)
        finally:
            if stage.exists() and not stage.is_symlink():
                shutil.rmtree(stage)
    # 明确固定控制代码所有权，不能由 ops 改写 sudo 目标程序。
    for base, dirs, files in os.walk(target):
        os.chown(base, 0, 0)
        os.chmod(base, 0o755)
        for filename in files:
            file_path = Path(base) / filename
            os.chown(file_path, 0, 0)
            os.chmod(file_path, 0o755 if file_path.name == "airctl" else 0o644)


def _install_sudoers(user):
    user = validate_user_name(user)
    directory = _require_real_directory(settings.SUDOERS_PATH.parent)
    directory.mkdir(parents=True, exist_ok=True)
    destination = settings.SUDOERS_PATH
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise UnsafePathError(f"sudoers 目标不是安全普通文件：{destination}")
    content = f"{user} ALL=(root) NOPASSWD: {settings.CONTROL_ENTRY} _privileged\n"
    fd, temporary = tempfile.mkstemp(prefix=".airctl-sudoers-", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o440)
        check = shell.run(["visudo", "-cf", temporary])
        if check.returncode != 0:
            raise ConfigurationError(
                f"visudo 校验失败，未替换现有规则：{check.stderr.strip() or check.stdout.strip()}"
            )
        if destination.is_symlink():
            raise UnsafePathError(f"sudoers 目标在校验后变成符号链接：{destination}")
        os.replace(temporary, destination)
        os.chmod(destination, 0o440)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _install_command_link(command_name):
    command_name = validate_command_name(command_name)
    directory = _require_real_directory(settings.SYMLINK_DIR)
    directory.mkdir(parents=True, exist_ok=True)
    link = directory / command_name
    if link.is_symlink():
        if link.resolve(strict=False) == settings.CONTROL_ENTRY.resolve(strict=False):
            return link
        raise UnsafePathError(f"命令软链已指向其他位置，拒绝覆盖：{link}")
    if link.exists():
        raise UnsafePathError(f"命令目标已存在且不是 AirCLI 软链，拒绝覆盖：{link}")
    link.symlink_to(settings.CONTROL_ENTRY)
    return link


def do_init(ctx, root=None, *, user=None, group=None, command_name=None):
    privileges.require_root()
    root = validate_root(root or ctx.root)
    user = validate_user_name(user or ctx.user)
    group = validate_user_name(group or ctx.group, "组名")
    command_name = validate_command_name(command_name or ctx.command_name)
    if user == "root" or group == "root":
        raise ConfigurationError("AirCLI 管理用户和组不能是 root。")
    print(f"== airctl init: 根目录 {root}, 用户 {user}:{group} ==")

    identity = users.ensure_user(user, group, str(root))
    fs.ensure_dir(root, root=root, owner="root", group=group,
                  mode=settings.DIR_MODE_SHARED)
    for relative in settings.TOP_LEVEL_DIRS:
        fs.ensure_dir(root / relative, root=root, owner="root", group=group,
                      mode=settings.DIR_MODE_SHARED)
    runtime = {
        "schema": 1,
        "user": user,
        "group": group,
        "uid": identity["uid"],
        "gid": identity["gid"],
        "initialized_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    fs.atomic_write(root / "inventory" / settings.IDENTITY_NAME,
                    json.dumps(runtime, ensure_ascii=False, indent=2) + "\n",
                    root=root, mode=0o640, owner="root", group=group)

    _install_control_plane(ctx, root=root, user=user, group=group,
                           command_name=command_name)
    _install_sudoers(user)
    link = _install_command_link(command_name)
    print(f"管理用户已就绪：{user}:{group} (UID {identity['uid']}, GID {identity['gid']})")
    print(f"控制程序：{settings.CONTROL_DIR}")
    print(f"命令已就绪：{link}")
    print(f"根目录：{root}；清单：{root / 'inventory' / settings.MANIFEST_NAME}")
    return 0


def do_uninstall(ctx, yes=False):
    """只删除 AirCLI 自身的控制文件，不删除根目录、服务数据或管理账户。"""
    privileges.require_root()
    print("将删除 AirCLI 控制程序、命令软链和 sudoers 规则；服务数据及管理用户不动。")
    if not yes and input("确认卸载 AirCLI 控制面? [y/N] ").strip().lower() not in ("y", "yes"):
        print("已取消。")
        return 1
    if settings.SUDOERS_PATH.is_symlink():
        raise UnsafePathError(f"拒绝删除符号链接 sudoers：{settings.SUDOERS_PATH}")
    if settings.SUDOERS_PATH.exists():
        settings.SUDOERS_PATH.unlink()
    if settings.SYMLINK_DIR.is_dir() and not settings.SYMLINK_DIR.is_symlink():
        for link in settings.SYMLINK_DIR.iterdir():
            if link.is_symlink() and link.resolve(strict=False) == settings.CONTROL_ENTRY.resolve(strict=False):
                link.unlink()
    if settings.CONTROL_DIR.is_symlink():
        raise UnsafePathError(f"拒绝递归删除符号链接控制目录：{settings.CONTROL_DIR}")
    if settings.CONTROL_DIR.exists():
        shutil.rmtree(settings.CONTROL_DIR)
    print("AirCLI 控制面已卸载；/aircreach 内容和管理账户未删除。")
    return 0
