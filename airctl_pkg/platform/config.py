"""读配置：纯 key: value 解析，不依赖 PyYAML，不懂业务。"""
from pathlib import Path

DEFAULT_CONFIG = {
    "command_name": "airctl",
    "root": "/aircreach",
    "user": "ops",
    "group": "ops",
}


def load_config(pkg_dir):
    cfg = dict(DEFAULT_CONFIG)
    for p in (Path(pkg_dir) / "config.yaml",
              Path("/aircreach/.system/airctl/config.yaml")):
        if p.exists():
            for line in p.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or ": " not in line:
                    continue
                k, v = line.split(": ", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg
