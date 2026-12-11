"""建服务目录：需求由调用方的探测结果/用户配置给出，不存在固定子目录。"""

from ..domain import kinds
from ..domain.errors import ValidationError
from ..domain.validation import validate_relative_path
from ..broker import client as broker_client
from ..platform import fs, privileges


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
    # 目录属主与权限由 broker 按分类决定（.system 2750、agents 0755 ops
    # 所有、其余 2770 root:ops），调用方不能指定；root 与非 root 走同一
    # 条 fd 安全路径（root 进程内直接调 broker）。
    broker_client.request(ctx, "fs.ensure_dirs", {"paths": rels})
    return target
