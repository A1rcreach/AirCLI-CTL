"""服务列表门面（L3，Phase 7）：`airctl list` 的唯一实现。

L4（CLI）只调这里，不直接读 domain/manifest（设计 §9.4 第 7 条）。
返回展示用的行列表；打印由 CLI 负责（命令与查询分离）。
"""
from ..platform import manifest_store as manifest


def records(ctx):
    """清单里的全部服务记录（L4 读清单的唯一入口，供 service-list /
    systemd discover 这类只读展示用）。"""
    return manifest.load_manifest(ctx)


def list_services(ctx):
    """返回 `airctl list` 的展示行（每条记录两行：摘要 + 目录/unit）。"""
    records = manifest.load_manifest(ctx)
    if not records:
        return ["清单为空。"]
    lines = []
    for item in records:
        directories = ", ".join(
            d.path if hasattr(d, "path") else d.get("path", "")
            for d in item.directories) or "无"
        lines.append(
            f"- {item.name} ({item.kind}/{item.type}, {item.status})"
            f" -> {item.target}")
        unit_line = (
            f"  目录：{directories}; unit：{item.service_unit or '未配置'}")
        # Phase 22：运行身份例外要看得见，不静默。
        exc = getattr(getattr(item, "spec", None), "run_as", None)
        if exc is not None:
            unit_line += f"；运行身份：{exc.user}（例外）"
        # Phase 23：沙箱例外要看得见，不静默。
        sandbox = getattr(getattr(item, "spec", None), "sandbox", None)
        if sandbox is not None:
            unit_line += "；NoNewPrivileges：no（例外）"
        lines.append(unit_line)
    return lines
