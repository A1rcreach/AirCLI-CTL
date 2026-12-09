"""建骨架：按类别声明建目录。"""
from .. import settings
from ..domain import kinds
from ..platform import fs
from ..platform import privileges


def create_skeleton(ctx, kind, name, extra_subdirs=None):
    """按 KINDS 声明建目录骨架。system 类目录权限 2750，其他 2770。"""
    spec = kinds.KINDS[kind]
    target = kinds.target_dir(ctx, kind, name)
    mode = settings.DIR_MODE_SYSTEM if spec.sudo else settings.DIR_MODE_SHARED
    subdirs = list(spec.subdirs) + list(extra_subdirs or [])
    for sd in subdirs:
        fs.ensure_dir(target / sd, owner="root", group=ctx.group,
                      mode=mode, as_root=privileges.is_root())
    fs.ensure_dir(target, owner="root", group=ctx.group,
                  mode=mode, as_root=privileges.is_root())
    return target
