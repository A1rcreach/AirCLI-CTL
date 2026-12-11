"""文件系统原语：限定在指定根目录内，并拒绝符号链接组件。"""
import os
import stat
import tempfile
from pathlib import Path

from .. import settings
from ..domain.errors import FilesystemError, PathBoundaryError, UnsafePathError, ValidationError


def _absolute(path):
    return Path(os.path.abspath(os.fspath(path)))


def _reject_symlink_components(path):
    return assert_no_symlink_components(path)


def assert_no_symlink_components(path):
    """公开的符号链接组件检查：path 本身与每个已存在组件都不得是 symlink。

    规则：不存在的组件跳过（还不存在的东西不可能是链接），已存在
    的组件是链接即拒绝。返回规范化后的绝对路径。"""
    path = _absolute(path)
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise UnsafePathError(f"拒绝经过符号链接访问路径：{current}")
    return path


def safe_path(root, path):
    """规范化并验证 path 处于 root 下；检查已存在的每个组件都不是 symlink。"""
    root = _absolute(root)
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = _absolute(candidate)
    try:
        common = Path(os.path.commonpath((str(root), str(candidate))))
    except ValueError as exc:
        raise PathBoundaryError(f"路径不在 AirCLI 根目录内：{candidate}") from exc
    if common != root:
        raise PathBoundaryError(f"拒绝访问根目录外路径：{candidate}（根目录：{root}）")
    _reject_symlink_components(root)
    _reject_symlink_components(candidate)
    resolved_root = root.resolve(strict=False)
    resolved_candidate = candidate.resolve(strict=False)
    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise PathBoundaryError(f"解析后的路径逃出根目录：{candidate}") from exc
    return candidate


def ensure_dir(path, *, root, owner="root", group="ops", mode=0o2770):
    """逐层创建/校正 root 内的目录；全部经目录 fd（openat + O_NOFOLLOW，
    fchown/fchmod 作用在已打开的 fd 上），没有“先检查后按路径改”的窗口。

    权限按组件逐层取（.system 子树一律 2750）。非 root 进程不能改属主：
    现有目录属主不是 (euid, group) 时报错。
    """
    from ..broker import safefs
    root = _absolute(root)
    if root == Path("/"):
        raise PathBoundaryError("拒绝把文件系统根目录作为 AirCLI 数据根。")
    path = safe_path(root, path)
    relative = path.relative_to(root)
    try:
        import grp
        import pwd
        uid = pwd.getpwnam(owner).pw_uid if isinstance(owner, str) else int(owner)
        gid = grp.getgrnam(group).gr_gid if isinstance(group, str) else int(group)
        is_root = os.geteuid() == 0
        current = safefs.open_dir(str(root))
        try:
            components = [(None, root)]
            walked = root
            for part in relative.parts:
                walked = walked / part
                components.append((part, walked))
            for part, directory in components:
                component_mode = settings.mode_for_directory(root, directory, mode)
                if part is not None:
                    nxt = current.make_dir(part, component_mode, exist_ok=True) \
                        if is_root else _open_or_create(current, part, component_mode)
                    current.close()
                    current = nxt
                info = current.stat()
                if is_root:
                    current.set_owner_mode(uid, gid, component_mode)
                else:
                    if (info.st_uid, info.st_gid) != (os.geteuid(), gid):
                        raise PermissionError(
                            f"非 root 进程不能设置目标属主，现有属主为 {info.st_uid}:{info.st_gid}")
                    current.set_owner_mode(-1, -1, component_mode)
        finally:
            current.close()
    except (KeyError, PermissionError, OSError) as exc:
        raise FilesystemError(
            f"无法逐层创建或设置目录 {path} ({owner}:{group}, {mode:o}): {exc}"
        ) from exc
    return path


def _open_or_create(directory, name, mode):
    try:
        os.mkdir(name, mode, dir_fd=directory.fd)
    except FileExistsError:
        pass
    return directory.open_dir(name)


def atomic_write(path, text, *, root, mode=0o660, owner=None, group=None):
    path = safe_path(root, path)
    if path.exists() and not path.is_file():
        raise UnsafePathError(f"目标不是普通文件：{path}")
    if path.is_symlink():
        raise UnsafePathError(f"拒绝覆盖符号链接：{path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    safe_path(root, path.parent)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        if owner is not None or group is not None:
            if os.geteuid() != 0:
                raise PermissionError("设置原子写入文件属主需要 root")
            import grp
            import pwd
            uid = pwd.getpwnam(owner).pw_uid if isinstance(owner, str) else int(owner) if owner is not None else -1
            gid = grp.getgrnam(group).gr_gid if isinstance(group, str) else int(group) if group is not None else -1
            os.chown(tmp, uid, gid, follow_symlinks=False)
        safe_path(root, path)
        os.replace(tmp, path)
        safe_path(root, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path


def read_text_under_root(root, path):
    """沿根目录的已打开目录 fd 逐层读取普通文件，拒绝符号链接竞态。"""
    root = _absolute(root)
    target = safe_path(root, path)
    try:
        relative = target.relative_to(root)
        if not relative.parts:
            raise UnsafePathError("不能把目录根本身作为普通文件读取。")
        directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in relative.parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                  dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            file_fd = os.open(relative.parts[-1], os.O_RDONLY | os.O_NOFOLLOW,
                              dir_fd=directory_fd)
        finally:
            os.close(directory_fd)
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(file_fd)
            raise UnsafePathError(f"目标不是普通文件：{target}")
        with os.fdopen(file_fd, "r", encoding="utf-8") as stream:
            return stream.read()
    except (OSError, UnicodeError) as exc:
        raise FilesystemError(f"无法安全读取根目录内文件 {target}: {exc}") from exc


def check_tree_no_symlinks(path):
    path = Path(path)
    if path.is_symlink():
        raise UnsafePathError(f"树根不能是符号链接：{path}")
    if not path.exists() or not path.is_dir():
        raise ValidationError(f"目录不存在：{path}")
    for base, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            item = Path(base) / name
            if item.is_symlink():
                raise UnsafePathError(f"目录树含符号链接，拒绝继续：{item}")
    return path


def check_tree_regular(path):
    """检查目录树仅含真实目录和普通文件，避免 FIFO、设备和 socket 参与归档。"""
    path = check_tree_no_symlinks(path)
    for base, dirs, files in os.walk(path, followlinks=False):
        for name in dirs:
            item = Path(base) / name
            if not stat.S_ISDIR(item.lstat().st_mode):
                raise UnsafePathError(f"目录树含非目录组件：{item}")
        for name in files:
            item = Path(base) / name
            if not stat.S_ISREG(item.lstat().st_mode):
                raise UnsafePathError(f"目录树含非普通文件：{item}")
    return path
