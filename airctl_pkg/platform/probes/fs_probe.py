"""扫描 AirCLI 根目录下的服务目录；只读，不读清单。"""
from pathlib import Path

# 只扫这五个分类的直接子目录；backups/、inventory/、private/ 不是服务，不扫。
# .system 下也只看直接子目录（1panel、env、airctl 等），不递归。
SCAN_KINDS = ("server", "container", "workspace", "agents", ".system")


def scan_service_dirs(root):
    """返回 [(kind, name, path)] 列表，按 (kind, name) 排序。

    分类目录不存在时跳过，不报错（全新初始化的根目录只有空分类目录）。
    """
    root = Path(root)
    found = []
    for kind in SCAN_KINDS:
        base = root / kind
        try:
            entries = sorted(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir():
                    found.append((kind, entry.name, str(entry)))
            except OSError:
                continue
    found.sort(key=lambda item: (item[0], item[1]))
    return found
