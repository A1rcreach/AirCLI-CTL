"""建服务目录：需求由调用方的探测结果/用户配置给出，不存在固定子目录。"""
import os

from ..domain import kinds
from ..domain.errors import ValidationError
from ..domain.validation import validate_relative_path
from ..platform import fs, privileges
from .. import settings


def create_skeleton(ctx, kind, name, directories=()):
    target = kinds.target_dir(ctx, kind, name)
    rels = [target.relative_to(ctx.root).as_posix()]
    for item in directories or ():
        rel = item.path if hasattr(item, "path") else item.get("path") if isinstance(item, dict) else item
        rel = validate_relative_path(rel)
        rels.append(f"{target.relative_to(ctx.root).as_posix()}/{rel}")
    # 稳定去重，同时拒绝任何通过构造绕出实例目录的路径。
    rels = list(dict.fromkeys(rels))
    for rel in rels:
        candidate = fs.safe_path(ctx.root, ctx.root / rel)
        try:
            candidate.relative_to(target)
        except ValueError as exc:
            raise ValidationError(f"目录越出服务目标：{candidate}") from exc
    if privileges.is_root():
        for rel in rels:
            fs.ensure_dir(ctx.root / rel, root=ctx.root, owner="root", group=ctx.group,
                          mode=settings.DIR_MODE_SHARED)
    else:
        privileges.request_privileged(ctx, "fs.ensure_dirs",
                                      {"paths": rels, "group": ctx.group})
    return target
