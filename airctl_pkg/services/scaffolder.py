"""建服务目录：需求由调用方的探测结果/用户配置给出，不存在固定子目录。"""
import os

from ..domain import kinds
from ..domain.errors import ValidationError
from ..domain.validation import validate_relative_path
from ..platform import fs, privileges
from .. import settings


def create_skeleton(ctx, kind, name, directories=()):
    # system/env 类安装必须走 sudo 提权路径：非提权上下文在这里直接拒绝，
    # 不会走到后面的 root helper。这是 KindSpec.sudo 的强制执行点，
    # 调用方（installer / registration）不再能绕过它。
    kinds.require_sudo_context(kind, is_root=privileges.is_root())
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
        # 目录属主与权限按 KindSpec 取：system/env 类 2750（root 所有、
        # ops 只读），server/container/workspace 类 2770（root 所有），
        # agents 类 0755（ops 所有，不带 setgid）。
        # ensure_dir 还会按组件逐层再算一遍，这里是调用方显式表态。
        spec = kinds.KINDS[kind]
        for rel in rels:
            fs.ensure_dir(ctx.root / rel, root=ctx.root, owner=spec.owner, group=ctx.group,
                          mode=spec.dir_mode)
    else:
        privileges.request_privileged(ctx, "fs.ensure_dirs",
                                      {"paths": rels, "group": ctx.group})
    return target
