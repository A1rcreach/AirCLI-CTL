"""权限原语：判断身份、降权、提权。

模型（见 ARCHITECTURE.md）：
- add / install 默认以 ops 执行：ubuntu → sudo -u ops 重跑；root → setuid 降到 ops。
- system 模式：确认后 sudo 提权。提权状态用显式参数 --escalated 传递，
  绝不用环境变量（sudo 的 env_reset 会清掉环境变量，靠它传状态会丢，
  导致无限提权循环——2026-12-09 实测踩过这个坑）。
"""
import os
import subprocess

# 模块级标记：cli 解析到 --escalated 后设置。is_escalated() 的唯一可信来源之一。
ESCALATED = False


def is_root():
    return os.geteuid() == 0


def require_root():
    if not is_root():
        print("提示: 这个操作需要 root 权限, 请用 sudo airctl ... 运行。")
        raise SystemExit(1)


def current_user():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def is_escalated():
    return bool(ESCALATED) or os.environ.get("AIRCTL_ESCALATED") == "1"


def drop_to_ops(ctx):
    """root 降权到 ops，让创建的文件归 ops 所有。"""
    import pwd
    pw = pwd.getpwnam(ctx.user)
    os.setgroups([pw.pw_gid])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def ensure_ops_context(ctx, argv):
    """add/install 入口分流：非 system 安装一律以 ops 执行。
    需要重跑时直接退出（重跑的进程会接着做），不需要时返回 False。
    已提权的 system 安装绝不能再降回 ops，否则 root 建的目录 ops 写不进去。"""
    if is_escalated():
        return False
    if current_user() == ctx.user:
        return False
    if is_root():
        drop_to_ops(ctx)
        return False
    # 管理员（ubuntu）：sudo -u ops 重跑（状态靠用户身份判断，不靠环境变量）
    r = subprocess.run(["sudo", "-u", ctx.user, str(ctx.entry_path())] + argv)
    raise SystemExit(r.returncode)


def escalate(ctx, argv):
    """system 模式提权：确认后 sudo 重跑，末尾带 --escalated 参数。"""
    r = subprocess.run(["sudo", str(ctx.entry_path())] + argv + ["--escalated"])
    raise SystemExit(r.returncode)
