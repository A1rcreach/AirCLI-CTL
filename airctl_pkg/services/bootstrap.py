"""入口 bootstrap（L3）：一次运行的 Context 构造。

唯一读 config.yaml 并构造 Context 的地方：L4（CLI 的 main）只调
这里，不直接 import domain、也不直接读配置文件（设计 §9.4 第 4 条）。
读文件本身在 L1（platform/config.py），这里只做“读 → 校验构造”。
"""
from pathlib import Path

from ..domain.context import Context
from ..platform import config as config_mod


def build_context(pkg_dir):
    """由控制面目录构造一次运行的 Context。"""
    pkg_dir = Path(pkg_dir).resolve()
    cfg = config_mod.load_config(pkg_dir)
    return Context.from_dict(cfg, pkg_dir)
