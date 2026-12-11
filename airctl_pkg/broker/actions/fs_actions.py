"""fs.* ：在 AirCLI 根内建目录、归一化迁移暂存树（全部经 fd）。"""
import os
import re
import stat

from ... import settings
from ...domain.errors import PermissionBoundaryError, UnsafePathError
from .. import safefs
from ._common import ops_ids

_CATEGORIES = {"server", "container", "workspace", "agents", ".system"}
_STAGING_PARENTS = {"server", "workspace", ".system", ".system/env"}
_STAGING_RE = re.compile(r"\.airctl-migrate-[0-9a-f]{32}")


def _component_policy(ctx, parts, ops_uid, ops_gid):
    """(uid, gid, mode)：由路径本身决定（settings.mode_for_directory），
    调用方不能指定。.system 本身 2751、其下 2750；agents 归 ops。"""
    path = ctx.root.joinpath(*parts)
    mode = settings.mode_for_directory(ctx.root, path)
    uid = ops_uid if parts[0] == "agents" else 0
    return uid, ops_gid, mode


@safefs.wrap_os_errors
def ensure_dirs(call):
    ctx = call.ctx
    ops_uid, ops_gid = ops_ids(ctx)
    created = []
    with safefs.open_dir(str(ctx.root)) as root:
        for rel in call.payload["paths"]:
            parts = safefs.split_relative(rel) if rel != "." else ()
            if not parts or parts[0] not in _CATEGORIES:
                raise PermissionBoundaryError(
                    f"拒绝在受管理服务分类外创建目录：{rel}")
            current = safefs.Dir(os.dup(root.fd), root.path)
            try:
                for index, part in enumerate(parts):
                    uid, gid, mode = _component_policy(
                        ctx, parts[:index + 1], ops_uid, ops_gid)
                    nxt = current.make_dir(part, mode, uid=uid, gid=gid,
                                           exist_ok=True)
                    current.close()
                    current = nxt
            finally:
                current.close()
            created.append(str(ctx.root / rel))
    return {"created": created}


_MAX_DEPTH = 64


def _seal_tree(directory, gid, dir_mode, depth=0):
    """后序遍历：进入前把目录收成 root:root 0700，子树处理完再放开。"""
    if depth > _MAX_DEPTH:
        raise UnsafePathError("目录树过深，拒绝归一化。")
    for name in directory.listdir():
        info = directory.lstat(name)
        if info is None:
            continue
        if stat.S_ISDIR(info.st_mode):
            with directory.open_dir(name) as child:
                child.set_owner_mode(0, 0, 0o700)
                _seal_tree(child, gid, dir_mode, depth + 1)
                child.set_owner_mode(0, gid, dir_mode)
        elif stat.S_ISREG(info.st_mode):
            fd = directory.open_file(name)  # O_NOFOLLOW + S_ISREG + nlink==1
            try:
                mode = stat.S_IMODE(os.fstat(fd).st_mode) & 0o777
                mode |= 0o660
                if mode & 0o111:
                    mode |= 0o110
                os.fchmod(fd, 0o600)
                os.fchown(fd, 0, gid)
                os.fchmod(fd, mode & 0o777)
            finally:
                os.close(fd)
        else:
            raise UnsafePathError(
                f"目录树含符号链接或特殊文件：{directory.path}/{name}")


def _release_tree(directory, gid, dir_mode, depth=0):
    """失败善后：把已收紧的目录放回 root:ops，便于调用方删除暂存树。"""
    if depth > _MAX_DEPTH:
        return
    for name in directory.listdir():
        info = directory.lstat(name)
        if info is not None and stat.S_ISDIR(info.st_mode):
            try:
                with directory.open_dir(name) as child:
                    child.set_owner_mode(0, gid, dir_mode)
                    _release_tree(child, gid, dir_mode, depth + 1)
            except OSError:
                continue


@safefs.wrap_os_errors
def normalize_tree(call):
    ctx = call.ctx
    rel = call.payload["path"]
    parts = safefs.split_relative(rel)
    parent_rel = "/".join(parts[:-1])
    if parent_rel not in _STAGING_PARENTS or not _STAGING_RE.fullmatch(parts[-1]):
        raise PermissionBoundaryError("仅允许归一化 AirCLI 生成的迁移暂存目录。")
    _, gid = ops_ids(ctx)
    system = parts[0] == ".system"
    dir_mode = settings.DIR_MODE_SYSTEM if system else settings.DIR_MODE_SHARED
    with safefs.open_dir(str(ctx.root)) as root, \
            root.walk_dir(parts) as staging:
        # 先把暂存根收归 root 独占：ops 从此进不了这棵树，后面的
        # 逐项处理不存在与 ops 并发改动的竞争。
        staging.set_owner_mode(0, 0, 0o700)
        try:
            _seal_tree(staging, gid, dir_mode)
        except Exception:
            _release_tree(staging, gid, dir_mode)
            staging.set_owner_mode(0, gid, dir_mode)
            raise
        staging.set_owner_mode(0, gid, dir_mode)
    return {"path": str(ctx.root / rel)}
