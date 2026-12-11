"""权限路由：root 操作仅经固定命令路径和 JSON action 协议。"""
import json
import os
import pwd
import subprocess

from .. import settings
from ..domain.errors import PermissionBoundaryError
from . import shell


def is_root():
    return os.geteuid() == 0


def require_root():
    if not is_root():
        raise PermissionBoundaryError("此操作需要 root 权限；请使用 sudo 运行 airctl init。")


def current_user():
    return pwd.getpwuid(os.geteuid()).pw_name


def is_escalated():
    # 不接受 CLI 参数或环境变量作为 root 身份证明。
    return is_root()


def drop_to_ops(ctx):
    account = pwd.getpwnam(ctx.user)
    os.setgroups([account.pw_gid])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def ensure_ops_context(ctx, argv):
    """把本次 CLI 调用切换到管理用户 ops 的身份下执行（Phase 18）。

    调用身份是开放的：谁都能吊起 airctl（ubuntu、root、grok、cue、
    以后的任何用户）。但内部执行默认一定是 ops：root 在本进程内降
    到 ops；ops 直接跑；其他用户经 `sudo -u ops <entry> *argv` 重
    新执行一次（嵌套 sudo 让特权 helper 看到的 SUDO_USER 是 ops，
    RBAC 才能放行）。重执行后本进程以子进程的退出码退出
    （SystemExit）；子进程里 current_user() 已是 ops，不会再重执行。

    例外不在这里判断——调用方（interfaces/cli.py::main）负责：
    _privileged 内部入口、init / uninstall、以及 _needs_sudo_context()
    的命令（system/env add/install、apt install）不走这条路。

    注意：SUDO_USER 在重执行后是原始调用方（如 ubuntu），审计用它
    记 invoked_by（仅注释，永不参与任何权限判断——环境变量可伪造）。
    """
    if is_root():
        if current_user() == "root":
            try:
                drop_to_ops(ctx)
            except KeyError:
                raise PermissionBoundaryError(f"管理用户 {ctx.user} 尚未初始化；先运行 airctl init。")
        return False
    if current_user() == ctx.user:
        return False
    entry = str(ctx.entry_path())
    if not os.path.isfile(entry):
        raise PermissionBoundaryError(f"无法找到 AirCLI 可执行文件：{entry}")
    result = subprocess.run(["sudo", "-u", ctx.user, entry, *list(argv)], check=False)
    raise SystemExit(result.returncode)


def request_privileged(ctx, action, payload):
    """调用 sudoers 中唯一的无参数 root helper；payload 由 root 端 action allowlist 再验证。

    Phase 8（特权信任边界）：每个请求都在 payload 里显式带上调用方
    的 root（取自 Context.root，唯一来源）。调用方 payload 里即使
    已有 root 也一律被覆盖——客户端永不信任调用链上游拼进来的 root
    值。root 侧收到后校验它与 helper 自身配置的根是否一致，不一致
    就拒绝，不静默默认。
    """
    payload = dict(payload or {})
    payload["root"] = str(ctx.root)
    request = {"action": action, "payload": payload}
    if is_root():
        from .privileged_ops import dispatch
        return dispatch(ctx, request)
    result = shell.run(["sudo", str(settings.CONTROL_ENTRY), "_privileged"],
                       input_text=json.dumps(request, ensure_ascii=False),
                       timeout=300)
    if result.returncode:
        from ..domain.errors import CommandError
        raise CommandError(["sudo", str(settings.CONTROL_ENTRY), "_privileged"],
                           result.returncode, result.stdout, result.stderr)
    if result.stdout.strip():
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"output": result.stdout.strip()}
    return {}
