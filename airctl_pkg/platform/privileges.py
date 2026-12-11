"""执行身份路由：任何人都能调用 airctl，内部执行默认是 ops。

特权不在这里：root 操作只经 broker（airctl_pkg/broker），broker 按
内核认证的原始调用方身份授权。本模块只负责两件事：

1. 在切换到 ops 之前，以原始身份连上 broker（连接即身份）；
2. 切换到 ops：root 进程内降权；其他用户经
   `sudo -C 4 -u ops <entry> …` 重执行，并把已认证的 broker 连接作为
   fd 3 交给子进程。ops 子进程收养该连接（见 broker/client.py）。
"""
import os
import pwd
import subprocess
import sys

from ..broker import client as broker_client
from ..broker import deploy as broker_deploy
from ..domain.errors import PermissionBoundaryError


def is_root():
    return os.geteuid() == 0


def require_root():
    if not is_root():
        raise PermissionBoundaryError("此操作需要 root 权限；请使用 sudo 运行 airctl init。")


def current_user():
    return pwd.getpwuid(os.geteuid()).pw_name


def handoff_is_safe():
    scope = broker_deploy.ptrace_scope()
    return scope is not None and scope >= 1


def drop_to_ops(ctx):
    account = pwd.getpwnam(ctx.user)
    os.setgroups([account.pw_gid])
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)


def ensure_ops_context(ctx, argv):
    """把本次 CLI 调用切换到 ops 身份执行；返回 False 表示已在 ops 身份下。

    重执行时本进程以子进程的退出码退出（SystemExit）。
    """
    if is_root():
        broker_client.establish()
        try:
            drop_to_ops(ctx)
        except KeyError:
            raise PermissionBoundaryError(
                f"管理用户 {ctx.user} 尚未初始化；先运行 airctl init。") from None
        broker_client.disable_ptrace()
        return False
    if current_user() == ctx.user:
        broker_client.disable_ptrace()
        broker_client.establish(adopt=True)
        return False
    entry = str(ctx.entry_path())
    if not os.path.isfile(entry):
        raise PermissionBoundaryError(f"无法找到 AirCLI 可执行文件：{entry}")
    connection = broker_client.establish()
    command = ["sudo"]
    pass_fds = ()
    if connection is not None and not handoff_is_safe():
        # ops 子进程从 exec 到 PR_SET_DUMPABLE=0 之间可被同 uid（ops，
        # 即任何人）ptrace 取走 fd 3。没有 yama ptrace_scope≥1 就不交出
        # 连接：子进程以 ops 身份连接，只拿得到 anyone 的权限（失败即关闭）。
        print("警告：kernel.yama.ptrace_scope < 1，不把 broker 连接交给 ops "
              "子进程；本次请求按 ops（anyone）身份授权。", file=sys.stderr)
        connection = None
    if connection is not None:
        pass_fds = (broker_client.handoff_fd(connection),)
        command += ["-C", str(broker_client.INHERITED_FD + 1)]
    command += ["-u", ctx.user, entry, *list(argv)]
    result = subprocess.run(command, check=False, pass_fds=pass_fds)
    raise SystemExit(result.returncode)
