"""用户原语：无 shell 地创建账户，并返回系统分配的 UID/GID。"""
import grp
import pwd

from ..domain.errors import ConfigurationError
from ..domain.validation import validate_user_name
from . import shell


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
