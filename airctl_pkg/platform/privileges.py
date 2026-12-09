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
    """调用 sudoers 中唯一的无参数 root helper；payload 由 root 端 action allowlist 再验证。"""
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
