"""action handler 共用的调用上下文与账户守卫。"""
import grp
import pwd
from dataclasses import dataclass
from pathlib import Path

from ...domain.errors import PermissionBoundaryError, ValidationError
from ..policy import ADMIN

# airctl 永不创建/删除/改 shell/授 sudo 的保留账户。
PROTECTED_USERS = ("root", "ubuntu", "opc", "ops")
# root 等价或可直接读写系统关键资源的组：永不加/减成员，永不作为
# 服务运行身份的组，运行身份用户也不得是其成员。
PRIVILEGED_GROUPS = frozenset({
    "root", "sudo", "admin", "wheel", "adm", "docker", "lxd", "incus-admin",
    "disk", "shadow", "staff", "kvm", "libvirt", "systemd-journal",
})


@dataclass(frozen=True)
class Call:
    """一次已认证、已校验、已授权的请求。"""
    ctx: object
    caller: object
    roles: frozenset
    payload: dict
    state: object

    @property
    def is_admin(self):
        return ADMIN in self.roles

    def require_admin(self, why):
        if not self.is_admin:
            raise PermissionBoundaryError(f"仅管理员可执行：{why}")


def account(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        raise ValidationError(f"用户不存在：{name}") from None


def group_entry(name):
    try:
        return grp.getgrnam(name)
    except KeyError:
        raise ValidationError(f"组不存在：{name}") from None


def ops_ids(ctx):
    return account(ctx.user).pw_uid, group_entry(ctx.group).gr_gid


def groups_of(name):
    entry = account(name)
    names = set()
    try:
        import os
        gids = os.getgrouplist(name, entry.pw_gid)
    except OSError:
        gids = [entry.pw_gid]
    for gid in gids:
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    for item in grp.getgrall():
        if name in item.gr_mem:
            names.add(item.gr_name)
    return names


def login_target(ctx, name):
    """SSH 密钥可管理的账户：root，或家目录在 /home/<name> 的普通
    账户（uid≥1000）。管理用户（ops）不登录，拒绝。只看系统账户库，
    不看任何 ops 可写的清单。返回 (pwd 条目, 家目录 Path)。"""
    if name == ctx.user:
        raise PermissionBoundaryError(
            f"拒绝管理 {name} 的 SSH 密钥（管理用户不作 SSH 登录）。")
    entry = account(name)
    if name == "root":
        expected = Path("/root")
    else:
        if entry.pw_uid < 1000:
            raise PermissionBoundaryError(
                f"拒绝管理系统用户 {name} 的 SSH 密钥（uid {entry.pw_uid}<1000）。")
        expected = Path("/home") / name
    if Path(entry.pw_dir) != expected:
        raise PermissionBoundaryError(
            f"用户 {name} 的家目录不在白名单内：{entry.pw_dir}")
    return entry, expected


def ordinary_user(name, verb):
    """可由 airctl 管理的普通账户：非保留、uid≥1000。"""
    if name in PROTECTED_USERS:
        raise PermissionBoundaryError(f"拒绝{verb}保留用户 {name}。")
    entry = account(name)
    if entry.pw_uid < 1000:
        raise PermissionBoundaryError(
            f"拒绝{verb}系统用户 {name}（uid {entry.pw_uid}<1000）。")
    return entry
