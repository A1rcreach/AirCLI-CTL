"""控制面信息（L3，Phase 16 R-10）：`airctl config` 的数据来源。

只做一件事：把 Context（config.yaml 的唯一来源）投影成一个
dict。CLI 打印它，api.info() 返回它——同一份数据，不各写一套。
identity 文件不存在时 identity 为 None（不编造）。
"""
from pathlib import Path


def collect_info(ctx):
    """返回 {command_name, root, user, group, identity}。"""
    identity = None
    identity_path = getattr(ctx, "identity_path", None)
    if identity_path is not None and Path(identity_path).exists():
        identity = Path(identity_path).read_text(
            encoding="utf-8").strip()
    return {
        "command_name": ctx.command_name,
        "root": str(ctx.root),
        "user": ctx.user,
        "group": ctx.group,
        "identity": identity,
    }
