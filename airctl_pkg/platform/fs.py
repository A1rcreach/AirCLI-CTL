"""文件系统原语：建目录、原子写文件、改权限。"""
import os
import tempfile
from pathlib import Path

from . import shell


def ensure_dir(path, owner="root", group="ops", mode=0o2770, as_root=True):
    """建目录。root 时改属主；非 root 时只改权限位（目录归执行者所有）。"""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if as_root:
        shell.run(f"chown {owner}:{group} {path}")
    try:
        os.chmod(path, mode)
    except PermissionError:
        pass
    return path


def atomic_write(path, text, mode=0o660):
    """原子写文件：写临时文件再 rename，只需目录写权限，
    不依赖目标文件本身的权限（root 建的 0644 文件 ops 写不了，用这个绕过）。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    try:
        os.chmod(path, mode)
    except PermissionError:
        pass
