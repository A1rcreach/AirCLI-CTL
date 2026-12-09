"""生命周期：init / uninstall。

落在 /aircreach 外面的两处（软链、白名单）都在这里管理：
生在 init，死在 uninstall。
"""
import shutil
from pathlib import Path

from .. import settings
from ..platform import fs, privileges, shell, users


def do_init(ctx, root):
    privileges.require_root()
    print(f"== airctl init: 根目录 {root}, 用户 {ctx.user} ==")
    created = users.ensure_user(ctx.user, str(root), "Operations")
    print(f"用户 {ctx.user}: {'已创建' if created else '已存在'}")
    for rel, mode in settings.TOP_LEVEL_DIRS.items():
        fs.ensure_dir(root / rel, mode=mode)
    fs.ensure_dir(root, mode=settings.DIR_MODE_SHARED)
    # sudo 白名单：ops 只能 sudo airctl
    sudoers = (f"{ctx.user} ALL=(root) NOPASSWD: "
               f"{ctx.pkg_dir}/airctl *, /usr/local/bin/airctl *\n")
    settings.SUDOERS_PATH.write_text(sudoers)
    shell.run(f"chmod 0440 {settings.SUDOERS_PATH}")
    r = shell.run(f"visudo -cf {settings.SUDOERS_PATH}")
    print(r.stdout.strip())
    link = settings.SYMLINK_DIR / ctx.command_name
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(ctx.entry_path())
    print(f"命令已就绪: {ctx.command_name}")
    print(f"根目录: {root}, 清单: {ctx.manifest_path}")
    return 0


def do_uninstall(ctx, yes=False):
    """卸载 airctl 自身：删软链、删 sudo 白名单、删程序目录。
    只动 airctl 自己的东西，/aircreach 里其他内容和 ops 用户不动。"""
    privileges.require_root()
    link = settings.SYMLINK_DIR / ctx.command_name
    print("将删除:")
    print(f"  软链: {link}")
    print(f"  sudo 白名单: {settings.SUDOERS_PATH}")
    print(f"  程序目录: {ctx.pkg_dir}")
    print("注意: /aircreach 里其他内容 (server/container/workspace 等) 和 ops 用户不受影响。")
    if not yes:
        ans = input("确认卸载 airctl? [y/N] ").strip().lower()
        if ans not in ("y", "yes"):
            print("已取消。")
            return 1
    if link.is_symlink() or link.exists():
        link.unlink()
        print(f"已删软链 {link}")
    if settings.SUDOERS_PATH.exists():
        settings.SUDOERS_PATH.unlink()
        print(f"已删 sudo 白名单 {settings.SUDOERS_PATH}")
    if ctx.pkg_dir.exists():
        shutil.rmtree(ctx.pkg_dir)
        print(f"已删程序目录 {ctx.pkg_dir}")
    print("airctl 已卸载。如需重装，从备份复制回 .system/airctl 后跑 airctl init。")
    return 0
