"""fd 安全的文件系统原语（broker 内部，L1）。

root 进程只通过这里碰文件系统。规则只有几条，全部靠内核保证，
不靠“先检查再操作”：

- 路径从 `/` 开始逐段 openat(O_NOFOLLOW|O_DIRECTORY)，任何一段是
  符号链接就失败（ELOOP）——没有“检查完到使用前”被换成链接的窗口。
- 所有属主/权限修改都对已打开的 fd 做（fchown/fchmod），绝不按路径
  chown/chmod；fd 指向的就是刚检查过的那个 inode。
- 新建一律 O_CREAT|O_EXCL（文件）或 mkdirat（目录，已存在即失败
  或按调用方要求复用并校验），原子替换用同目录临时名 + renameat。
- 普通文件读写前 fstat 校验 S_ISREG；硬链接（st_nlink != 1）按调用
  方要求拒绝。

本模块不认识 AirCLI 的业务（服务分类、备份名……），只提供原语；
业务规则在 broker/actions/*。
"""
import errno
import os
import secrets
import stat
from pathlib import PurePosixPath

from ..domain.errors import FilesystemError, UnsafePathError, ValidationError

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_CREATE_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                 | os.O_CLOEXEC)


def _check_name(name):
    if (not isinstance(name, str) or not name or name in {".", ".."}
            or "/" in name or "\x00" in name):
        raise UnsafePathError(f"非法路径组件：{name!r}")
    return name


def split_relative(rel):
    """把相对路径拆成组件；拒绝绝对路径、空组件、. 与 ..。"""
    if not isinstance(rel, str) or not rel or rel.startswith("/"):
        raise UnsafePathError(f"必须是相对路径：{rel!r}")
    parts = PurePosixPath(rel).parts
    for part in parts:
        _check_name(part)
    if "//" in rel or rel.endswith("/"):
        raise UnsafePathError(f"路径形式不规范：{rel!r}")
    return tuple(parts)


def split_absolute(path):
    path = os.fspath(path)
    if not isinstance(path, str) or not path.startswith("/"):
        raise UnsafePathError(f"必须是绝对路径：{path!r}")
    if path == "/":
        return ()
    if "//" in path or path.endswith("/"):
        raise UnsafePathError(f"路径形式不规范：{path!r}")
    parts = tuple(path.split("/")[1:])
    for part in parts:
        _check_name(part)
    return parts


class Dir:
    """一个已打开的目录 fd；所有操作都相对它（*at 系统调用）。"""

    def __init__(self, fd, path):
        self.fd = fd
        self.path = path

    # -- 生命周期 ---------------------------------------------------
    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def __repr__(self):
        return f"Dir({self.path!r})"

    # -- 查询 -------------------------------------------------------
    def stat(self):
        return os.fstat(self.fd)

    def lstat(self, name):
        """子项的 lstat；不存在返回 None。"""
        try:
            return os.stat(_check_name(name), dir_fd=self.fd,
                           follow_symlinks=False)
        except FileNotFoundError:
            return None

    def listdir(self):
        return sorted(os.listdir(self.fd))

    def _join(self, name):
        return self.path.rstrip("/") + "/" + name

    # -- 目录 -------------------------------------------------------
    def open_dir(self, name):
        try:
            fd = os.open(_check_name(name), _DIR_FLAGS, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise UnsafePathError(
                    f"路径组件不是真实目录（符号链接或文件）："
                    f"{self._join(name)}") from exc
            raise
        return Dir(fd, self._join(name))

    def make_dir(self, name, mode, *, uid=-1, gid=-1, exist_ok=False):
        """mkdirat + 在 fd 上 fchown/fchmod。exist_ok 时复用现有真实
        目录（同样在 fd 上把属主/权限改成要求的值）。"""
        _check_name(name)
        try:
            os.mkdir(name, 0o700, dir_fd=self.fd)
        except FileExistsError:
            if not exist_ok:
                raise UnsafePathError(f"目录已存在：{self._join(name)}") from None
        child = self.open_dir(name)
        try:
            child.set_owner_mode(uid, gid, mode)
        except Exception:
            child.close()
            raise
        return child

    def set_owner_mode(self, uid, gid, mode):
        if uid != -1 or gid != -1:
            os.fchown(self.fd, uid, gid)
        if mode is not None:
            os.fchmod(self.fd, mode)

    def remove_dir(self, name):
        os.rmdir(_check_name(name), dir_fd=self.fd)

    # -- 文件 -------------------------------------------------------
    def open_file(self, name, *, allow_hardlinks=False):
        """只读打开普通文件（O_NOFOLLOW），返回 fd；调用方负责关闭。"""
        try:
            fd = os.open(_check_name(name), _READ_FLAGS, dir_fd=self.fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnsafePathError(
                    f"拒绝经符号链接读取：{self._join(name)}") from exc
            raise
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            os.close(fd)
            raise UnsafePathError(f"不是普通文件：{self._join(name)}")
        if not allow_hardlinks and info.st_nlink != 1:
            os.close(fd)
            raise UnsafePathError(
                f"拒绝硬链接文件（链接数 {info.st_nlink}）：{self._join(name)}")
        os.set_blocking(fd, True)
        return fd

    def read_bytes(self, name, *, max_size=1024 * 1024, missing_ok=False,
                   allow_hardlinks=False):
        try:
            fd = self.open_file(name, allow_hardlinks=allow_hardlinks)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        try:
            data = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > max_size:
                    raise ValidationError(
                        f"文件超过上限 {max_size} 字节：{self._join(name)}")
            return data
        finally:
            os.close(fd)

    def _write_new(self, name, data, mode, uid, gid):
        fd = os.open(name, _CREATE_FLAGS, 0o600, dir_fd=self.fd)
        try:
            if uid != -1 or gid != -1:
                os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    def create_file(self, name, data, mode, *, uid=-1, gid=-1):
        """O_EXCL 新建（已存在即失败，绝不跟随/覆盖）。"""
        _check_name(name)
        try:
            self._write_new(name, bytes(data), mode, uid, gid)
        except FileExistsError:
            raise UnsafePathError(f"目标已存在：{self._join(name)}") from None

    def write_atomic(self, name, data, mode, *, uid=-1, gid=-1):
        """同目录临时文件（O_EXCL）写好、fchown/fchmod、fsync，再
        renameat 覆盖目标。目标若是目录或符号链接以外的东西照样被
        原子替换（rename 不跟随链接）；目标是目录时失败。"""
        _check_name(name)
        existing = self.lstat(name)
        if existing is not None and stat.S_ISDIR(existing.st_mode):
            raise UnsafePathError(f"目标是目录：{self._join(name)}")
        tmp = f".{name}.airctl-{secrets.token_hex(8)}"
        try:
            self._write_new(tmp, bytes(data), mode, uid, gid)
            os.rename(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        except Exception:
            try:
                os.unlink(tmp, dir_fd=self.fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(self.fd)

    def unlink(self, name, *, missing_ok=True):
        try:
            os.unlink(_check_name(name), dir_fd=self.fd)
        except FileNotFoundError:
            if not missing_ok:
                raise

    def walk_dir(self, rel_parts):
        """从本目录逐段 open_dir（不创建）；返回新的 Dir。"""
        current = Dir(os.dup(self.fd), self.path)
        try:
            for part in rel_parts:
                nxt = current.open_dir(part)
                current.close()
                current = nxt
        except Exception:
            current.close()
            raise
        return current


def open_dir(path):
    """从 `/` 起逐段 O_NOFOLLOW 打开绝对路径目录。"""
    parts = split_absolute(path)
    root = Dir(os.open("/", _DIR_FLAGS), "/")
    try:
        return root.walk_dir(parts)
    finally:
        root.close()


def open_parent(path):
    """打开绝对路径的父目录，返回 (Dir, 最后一个组件名)。"""
    parts = split_absolute(path)
    if not parts:
        raise UnsafePathError("不能对 / 取父目录。")
    parent = "/" + "/".join(parts[:-1])
    return open_dir(parent), parts[-1]


def assert_trusted(info, what, *, allow_group_write=False):
    """root 所有、不可被 group/other 写（allow_group_write 只放过
    group 写，用不上就别开）。"""
    mask = 0o002 if allow_group_write else 0o022
    if info.st_uid != 0 or info.st_mode & mask:
        raise UnsafePathError(
            f"{what} 不是 root 独占可写（uid={info.st_uid}, "
            f"mode={stat.S_IMODE(info.st_mode):o}）")


def assert_sealed_chain(path):
    """path 不可被非 root 替换：每一级父目录 root 所有；可被 group/other
    写的父目录必须带 sticky 位（否则 ops 能把 root 的子目录改名换掉）；
    path 本身 root 所有且 group/other 不可写；全程无符号链接。

    用于：broker 入口与状态目录（启动时、init 装 unit 前），以及以非 ops
    身份运行的服务的可执行文件/目录。"""
    parts = split_absolute(str(path))
    current = open_dir("/")
    try:
        for index, part in enumerate(parts):
            parent_info = current.stat()
            if parent_info.st_uid != 0:
                raise UnsafePathError(f"父目录不是 root 所有：{current.path}")
            if parent_info.st_mode & 0o022 and not parent_info.st_mode & stat.S_ISVTX:
                raise UnsafePathError(
                    f"父目录可被 group/other 写且没有 sticky 位：{current.path}")
            info = current.lstat(part)
            where = f"{current.path.rstrip('/')}/{part}"
            if info is None or stat.S_ISLNK(info.st_mode):
                raise UnsafePathError(f"路径不存在或是符号链接：{where}")
            if index == len(parts) - 1:
                assert_trusted(info, where)
                return info
            # 中间目录：root 所有即可；它可写与否在下一轮作为“父目录”
            # 检查（可写就必须 sticky）。
            if not stat.S_ISDIR(info.st_mode):
                raise UnsafePathError(f"路径中间组件不是目录：{where}")
            if info.st_uid != 0:
                raise UnsafePathError(f"目录不是 root 所有：{where}")
            nxt = current.open_dir(part)
            current.close()
            current = nxt
        return current.stat()
    finally:
        current.close()


def iter_tree(directory, *, max_entries=200000):
    """深度优先遍历目录树（只经 fd）；产出 (Dir 父, 名字, lstat)。

    子目录在产出之后才进入，调用方可以在拿到目录项时先改它的权限。
    遇到符号链接/特殊文件照样产出，由调用方决定拒绝与否。
    """
    count = 0
    stack = [Dir(os.dup(directory.fd), directory.path)]
    try:
        while stack:
            current = stack.pop()
            try:
                for name in current.listdir():
                    count += 1
                    if count > max_entries:
                        raise ValidationError("目录树条目过多，拒绝处理。")
                    info = current.lstat(name)
                    if info is None:
                        continue
                    yield current, name, info
                    if stat.S_ISDIR(info.st_mode):
                        stack.append(current.open_dir(name))
            finally:
                current.close()
    finally:
        for item in stack:
            item.close()


def wrap_os_errors(fn):
    """把未预料的 OSError 统一成 FilesystemError（消息不含内容）。"""
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (UnsafePathError, ValidationError):
            raise
        except OSError as exc:
            raise FilesystemError(f"文件系统操作失败：{exc}") from exc
    inner.__name__ = fn.__name__
    inner.__doc__ = fn.__doc__
    return inner
