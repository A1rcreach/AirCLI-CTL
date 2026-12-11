"""清单认领与根外路径检查（L2 领域层）：纯函数，不碰 I/O。

scan_strays 与 docker_available 跑 docker / systemctl / probe，是
操作系统 I/O，已搬到 L3 的 services/audit_service.py（设计 §9.4
第 1 条）；这里只剩认领规则本身。
"""
from pathlib import Path


def claimed_paths(records):
    """所有记录认领的外部路径：paths 字段 + target。

    target 可能在 /aircreach 内，也可能在外（如系统工具、1Panel
    的二进制），认领逻辑只看路径本身，不看它在哪。
    """
    claimed = set()
    for item in records:
        for path in list(item.paths) + [item.target]:
            if path:
                claimed.add(path)
    return claimed


def is_claimed(path, claimed):
    """path 是否被认领：精确相等、在认领目录下、或软链解析后的
    目标被认领。认领目录必须是真实目录，防止文件路径被当成目录前缀。"""
    candidate = Path(path)
    for entry in claimed:
        entry_path = Path(entry)
        if candidate == entry_path:
            return True
        try:
            if entry_path.is_dir():
                candidate.relative_to(entry_path)
                return True
        except (ValueError, OSError):
            continue
    try:
        resolved = candidate.resolve(strict=False)
    except OSError:
        return False
    if resolved != candidate:
        for entry in claimed:
            entry_path = Path(entry)
            if resolved == entry_path:
                return True
            try:
                if entry_path.is_dir():
                    resolved.relative_to(entry_path)
                    return True
            except (ValueError, OSError):
                continue
    return False


def scan_outside_dir(directory, claimed, allow_names=(), skip=None):
    """检查一个根外的目录：逐项查认领，未认领的报问题。

    allow_names 是系统自带、不用管的名字；skip(item) 为 True 的
    项跳过（如 airctl 自己的命令软链）。不存在的目录返回空列表。
    """
    problems = []
    directory = Path(directory)
    if not directory.is_dir():
        return problems
    for item in sorted(directory.iterdir()):
        if item.name in allow_names:
            continue
        if skip is not None and skip(item):
            continue
        if is_claimed(item, claimed):
            continue
        problems.append(f"{item} 位于 /aircreach 外，需核对是否有意保留")
    return problems


def check_outside_path(path, claimed):
    """检查一个根外的路径（如 /etc/1panel）：不存在返回 None，
    被认领返回 None，否则返回一条问题。"""
    path = Path(path)
    if not path.exists():
        return None
    if is_claimed(path, claimed):
        return None
    return f"{path} 位于 /aircreach 外，需核对是否有意保留"


