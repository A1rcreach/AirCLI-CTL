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

    供特权边界（platform/privileged_ops.py 的 root 校验）复用同一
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
    root = _absolute(root)
    if root == Path("/"):
        raise PathBoundaryError("拒绝把文件系统根目录作为 AirCLI 数据根。")
    path = safe_path(root, path)
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise PathBoundaryError(f"拒绝在根目录外创建目录：{path}") from exc
    try:
        import grp
        import pwd
        uid = pwd.getpwnam(owner).pw_uid if isinstance(owner, str) else int(owner)
        gid = grp.getgrnam(group).gr_gid if isinstance(group, str) else int(group)
        components = [root]
        current = root
        for part in relative.parts:
            current = current / part
            components.append(current)
        for directory in components:
            safe_path(root, directory)
            # 权限按组件逐层取：.system 及其子目录一律 2750（root 所有、ops 只读），
            # 其余用调用方给的 mode。init 重复跑也不会把已有的 .system 改回 2770。
            component_mode = settings.mode_for_directory(root, directory, mode)
            try:
                info = directory.lstat()
            except FileNotFoundError:
                # 只创建当前层；不隐式创建和修改 AirCLI 根目录之外的父目录。
                directory.mkdir(mode=component_mode)
                info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise UnsafePathError(f"目录路径组件不是实际目录：{directory}")
            if os.geteuid() == 0:
                os.chown(directory, uid, gid, follow_symlinks=False)
            elif (info.st_uid, info.st_gid) != (os.geteuid(), gid):
                raise PermissionError(
                    f"非 root 进程不能设置目标属主，现有属主为 {info.st_uid}:{info.st_gid}"
                )
            os.chmod(directory, component_mode, follow_symlinks=False)
            safe_path(root, directory)
    except (KeyError, PermissionError, OSError) as exc:
        raise FilesystemError(
            f"无法逐层创建或设置目录 {path} ({owner}:{group}, {mode:o}): {exc}"
        ) from exc
    return path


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


def normalize_tree(root, path, group):
    """将迁移暂存树归一为 root:group、目录 02770，并拒绝硬链接/特殊文件。"""
    import grp
    target = safe_path(root, path)
    if os.geteuid() != 0:
        raise FilesystemError("目录树属主归一化必须由 root helper 执行。")
    check_tree_regular(target)
    gid = grp.getgrnam(group).gr_gid if isinstance(group, str) else int(group)
    directories, files = [target], []
    try:
        # 先封闭暂存根和逐层目录，防止 ops 在 root 递归修改属主时替换内容。
        os.chmod(target, 0o700, follow_symlinks=False)
        for base, dirs, names in os.walk(target, topdown=True, followlinks=False):
            base_path = Path(base)
            for name in list(dirs):
                directory = base_path / name
                safe_path(root, directory)
                info = directory.lstat()
                if not stat.S_ISDIR(info.st_mode):
                    raise UnsafePathError(f"目录树含非目录组件：{directory}")
                directories.append(directory)
                os.chmod(directory, 0o700, follow_symlinks=False)
            files.extend(base_path / name for name in names)
        # 先检查整棵树，拒绝跨树硬链接，避免 chown 意外改动树外文件的属主。
        for file_path in files:
            safe_path(root, file_path)
            info = file_path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise UnsafePathError(f"拒绝归一化非普通文件：{file_path}")
            if info.st_nlink != 1:
                raise UnsafePathError(f"拒绝归一化硬链接文件（链接数 {info.st_nlink}）：{file_path}")
        for file_path in files:
            info = file_path.lstat()
            mode = stat.S_IMODE(info.st_mode) & 0o777
            mode |= 0o660
            if mode & 0o111:
                mode |= 0o110
            os.chmod(file_path, 0o600, follow_symlinks=False)
            os.chown(file_path, 0, gid, follow_symlinks=False)
            os.chmod(file_path, mode & 0o777, follow_symlinks=False)
        for directory in reversed(directories):
            safe_path(root, directory)
            os.chown(directory, 0, gid, follow_symlinks=False)
            # 目录权限按路径取：.system 子树的迁移目标一律 2750，其余 2770。
            os.chmod(directory, settings.mode_for_directory(root, directory, 0o2770),
                     follow_symlinks=False)
    except Exception:
        # 迁移事务会由调用方删除暂存树；不要把失败后的 0700 锁态留给 ops。
        for directory in reversed(directories):
            try:
                if stat.S_ISDIR(directory.lstat().st_mode):
                    os.chown(directory, 0, gid, follow_symlinks=False)
                    os.chmod(directory,
                             settings.mode_for_directory(root, directory, 0o2770),
                             follow_symlinks=False)
            except OSError:
                continue
        raise
    return target
