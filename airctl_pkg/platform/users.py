"""用户原语：无 shell 地创建账户，并返回系统分配的 UID/GID。

Phase 17（用户组子模块）：本模块另有 L1 客户端函数
（create_login_user / delete_login_user / set_login_shell /
create_group / delete_group / add_group_member /
remove_group_member），它们不直接跑命令——调用方以 ops 身份跑时，
经 privileges.request_privileged 走 sudo _privileged helper，
root 侧由 platform/privileged_ops.py 的同名 action 再校验一次
（保留用户/组、root 等价组、shell 白名单）。直接跑命令的
ensure_user 只在 init（已是 root）时用。
"""
import grp
import pwd

from ..domain.errors import ConfigurationError
from ..domain.validation import validate_user_name
from . import privileges, shell


def create_login_user(ctx, name, shell_name="/bin/bash"):
    """建一个普通登录用户（经特权 helper：user.create）。"""
    return privileges.request_privileged(
        ctx, "user.create", {"name": name, "shell": shell_name})


def delete_login_user(ctx, name):
    """删一个普通登录用户及其家目录（经特权 helper：user.delete）。"""
    return privileges.request_privileged(ctx, "user.delete", {"name": name})


def set_login_shell(ctx, name, shell_name):
    """改一个登录用户的 shell（经特权 helper：user.set_shell）。"""
    return privileges.request_privileged(
        ctx, "user.set_shell", {"name": name, "shell": shell_name})


def create_group(ctx, name):
    """建一个用户组（经特权 helper：group.create）。"""
    return privileges.request_privileged(ctx, "group.create", {"name": name})


def delete_group(ctx, name):
    """删一个空用户组（经特权 helper：group.delete）。"""
    return privileges.request_privileged(ctx, "group.delete", {"name": name})


def add_group_member(ctx, group, user):
    """把用户加进组（经特权 helper：group.add_member）。"""
    return privileges.request_privileged(
        ctx, "group.add_member", {"group": group, "user": user})


def remove_group_member(ctx, group, user):
    """把用户移出组（经特权 helper：group.remove_member）。"""
    return privileges.request_privileged(
        ctx, "group.remove_member", {"group": group, "user": user})


def grant_sudo(ctx, name):
    """给用户授免密 sudo（经特权 helper：user.grant_sudo）。

    confirm_sudo=True 随 payload 发给 helper——RBAC 的 REQUIRE
    规则在 helper 入口查它，缺失直接拒绝。
    """
    return privileges.request_privileged(
        ctx, "user.grant_sudo", {"name": name, "confirm_sudo": True})


def revoke_sudo(ctx, name):
    """收回用户的免密 sudo（经特权 helper：user.revoke_sudo）。"""
    return privileges.request_privileged(
        ctx, "user.revoke_sudo", {"name": name})


def user_exists(name):
    try:
        pwd.getpwnam(validate_user_name(name))
        return True
    except KeyError:
        return False


def group_exists(name):
    try:
        grp.getgrnam(validate_user_name(name, "组名"))
        return True
    except KeyError:
        return False


def ensure_user(name, group, home, comment="AirCLI service account"):
    name = validate_user_name(name)
    group = validate_user_name(group, "组名")
    if name == "root" or group == "root":
        raise ConfigurationError("AirCLI 管理用户和组不能是 root。")
    if not group_exists(group):
        shell.run(["groupadd", "--system", group], check=True)
    if not user_exists(name):
        shell.run([
            "useradd", "--system", "--gid", group, "--home-dir", str(home),
            "--shell", "/bin/bash", "--no-create-home", "--comment", comment, name,
        ], check=True)
        shell.run(["passwd", "--lock", name], check=True)
    account = pwd.getpwnam(name)
    grp.getgrgid(account.pw_gid)
    if account.pw_gid != grp.getgrnam(group).gr_gid:
        raise ConfigurationError(
            f"用户 {name} 的主组与配置组 {group} 不一致；拒绝静默修改已有账户。"
        )
    return {"created": True, "user": name, "group": group,
            "uid": account.pw_uid, "gid": account.pw_gid}
