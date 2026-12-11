"""user.* / group.* ：账户与组（全部仅管理员，见 policy.RULES）。

组成员变更只对 airctl 自己创建、记录在 root 独占状态里的组生效，
且永远不碰 PRIVILEGED_GROUPS（root 等价组）。
"""
import grp
import pwd
from pathlib import Path

from ...domain import user as user_domain
from ...domain.errors import PermissionBoundaryError, ValidationError
from ...platform import shell
from .. import accounts, safefs
from ._common import PRIVILEGED_GROUPS, account, group_entry, ordinary_user

SUDOERS_DIR = "/etc/sudoers.d"


def user_create(call):
    spec = user_domain.validate_new_login_user(call.payload["name"],
                                               call.payload["shell"])
    name = spec["name"]
    try:
        pwd.getpwnam(name)
    except KeyError:
        pass
    else:
        raise ValidationError(f"用户已存在：{name}")
    shell.run(["useradd", "-m", "-s", spec["shell"], "--comment",
               "airctl managed user", name], check=True, timeout=120)
    shell.run(["passwd", "-l", name], check=True, timeout=60)
    entry = pwd.getpwnam(name)
    if entry.pw_uid < 1000:
        raise ValidationError(
            f"新建用户 {name} 的 uid 是 {entry.pw_uid}，不是普通登录用户（uid>=1000），拒绝。")
    if Path(entry.pw_dir) != Path(spec["home"]):
        raise ValidationError(
            f"新建用户 {name} 的家目录是 {entry.pw_dir}，不是 {spec['home']}，拒绝。")
    if entry.pw_shell != spec["shell"]:
        raise ValidationError(
            f"新建用户 {name} 的 shell 是 {entry.pw_shell}，不是 {spec['shell']}，拒绝。")
    if not accounts.password_locked(name):
        raise ValidationError(f"新建用户 {name} 的密码未锁定（只允许密钥登录），拒绝。")
    groups = shell.run(["id", "-nG", name]).stdout.split()
    if groups != [name]:
        raise ValidationError(f"新建用户 {name} 的附加组不是只有主组：{groups}，拒绝。")
    return {"user": name, "uid": entry.pw_uid, "gid": entry.pw_gid,
            "home": spec["home"], "shell": spec["shell"], "groups": groups}


def user_delete(call):
    name = call.payload["name"]
    ordinary_user(name, "删除")
    shell.run(["userdel", "-r", name], check=True, timeout=120)
    try:
        pwd.getpwnam(name)
    except KeyError:
        return {"user": name, "deleted": True}
    raise ValidationError(f"删除后用户 {name} 仍存在。")


def user_set_shell(call):
    name, wanted = call.payload["name"], call.payload["shell"]
    ordinary_user(name, "改 shell：")
    shell.run(["usermod", "-s", wanted, name], check=True, timeout=60)
    if pwd.getpwnam(name).pw_shell != wanted:
        raise ValidationError(f"改 shell 后校验失败：{name}。")
    return {"user": name, "shell": wanted}


def _group_name(call, field="name"):
    return user_domain.validate_group_name(call.payload[field])


def group_create(call):
    name = _group_name(call)
    if name in PRIVILEGED_GROUPS:
        raise PermissionBoundaryError(f"拒绝创建保留组 {name}。")
    try:
        grp.getgrnam(name)
    except KeyError:
        pass
    else:
        raise ValidationError(f"组已存在：{name}")
    shell.run(["groupadd", name], check=True, timeout=60)
    entry = grp.getgrnam(name)
    call.state.add_managed_group(name)
    return {"group": name, "gid": entry.gr_gid}


def _managed_group(call, name, verb):
    if name in PRIVILEGED_GROUPS or name == call.ctx.group:
        raise PermissionBoundaryError(f"拒绝{verb} {name} 组：它是保留/root 等价组。")
    if name not in call.state.managed_groups():
        raise PermissionBoundaryError(
            f"拒绝{verb} {name} 组：它不是 airctl 创建的组（broker 状态里没有记录）。")
    return group_entry(name)


def group_delete(call):
    name = _group_name(call)
    entry = _managed_group(call, name, "删除")
    if entry.gr_mem:
        raise ValidationError(
            f"组 {name} 仍有成员（{', '.join(sorted(entry.gr_mem))}），先移出成员再删组。")
    shell.run(["groupdel", name], check=True, timeout=60)
    try:
        grp.getgrnam(name)
    except KeyError:
        call.state.remove_managed_group(name)
        return {"group": name, "deleted": True}
    raise ValidationError(f"删除后组 {name} 仍存在。")


def group_add_member(call):
    group, user = call.payload["group"], call.payload["user"]
    entry = _managed_group(call, group, "往")
    account(user)
    if user in entry.gr_mem:
        return {"group": group, "user": user, "member": True, "changed": False}
    shell.run(["usermod", "-aG", group, user], check=True, timeout=60)
    if user not in grp.getgrnam(group).gr_mem:
        raise ValidationError(f"加成员后校验失败：{user} 不在组 {group} 里。")
    return {"group": group, "user": user, "member": True, "changed": True}


def group_remove_member(call):
    group, user = call.payload["group"], call.payload["user"]
    entry = _managed_group(call, group, "从")
    account(user)
    if user not in entry.gr_mem:
        return {"group": group, "user": user, "member": False, "changed": False}
    shell.run(["gpasswd", "-d", user, group], check=True, timeout=60)
    if user in grp.getgrnam(group).gr_mem:
        raise ValidationError(f"删成员后校验失败：{user} 仍在组 {group} 里。")
    return {"group": group, "user": user, "member": False, "changed": True}


def _sudoers_dir():
    directory = safefs.open_dir(SUDOERS_DIR)
    try:
        safefs.assert_trusted(directory.stat(), SUDOERS_DIR)
    except Exception:
        directory.close()
        raise
    return directory


def grant_sudo(call):
    """授免密 sudo（root 等价）。只有管理员能走到这里（policy），
    payload 里没有任何确认字段——确认是 CLI 的交互，不是授权。"""
    name = call.payload["name"]
    ordinary_user(name, "授 sudo：")
    try:
        members = grp.getgrnam("sudo").gr_mem
    except KeyError:
        raise ValidationError("系统上没有 sudo 组。") from None
    already = name in members
    leaf = user_domain.sudoers_file_name(name)
    wanted = ("# airctl managed: passwordless sudo for "
              f"{name} (granted by uid {call.caller.uid})\n"
              f"{user_domain.sudoers_nopasswd_line(name)}\n").encode("utf-8")
    added = wrote = False
    with _sudoers_dir() as directory:
        old = directory.read_bytes(leaf, missing_ok=True)
        try:
            if not already:
                shell.run(["usermod", "-aG", "sudo", name], check=True, timeout=60)
                added = True
            if old != wanted:
                tmp = f".{leaf}.check"
                directory.unlink(tmp)
                directory.create_file(tmp, wanted, 0o440)
                try:
                    if shell.run(["visudo", "-cf", f"{SUDOERS_DIR}/{tmp}"]).returncode:
                        raise ValidationError("visudo -cf 未通过 sudoers 文件。")
                finally:
                    directory.unlink(tmp)
                directory.write_atomic(leaf, wanted, 0o440)
                wrote = True
            if shell.run(["visudo", "-c"]).returncode:
                raise ValidationError("visudo -c 未通过整份 sudoers 配置。")
            groups = shell.run(["id", "-nG", name]).stdout.split()
            if "sudo" not in groups:
                raise ValidationError(f"授 sudo 后校验失败：{name} 不在 sudo 组里。")
            sudo_l = shell.run(["sudo", "-l", "-U", name])
            if sudo_l.returncode or "NOPASSWD: ALL" not in sudo_l.stdout:
                raise ValidationError(
                    f"授 sudo 后校验失败：sudo -l -U {name} 未显示 NOPASSWD: ALL。")
        except Exception:
            errors = []
            if added:
                try:
                    shell.run(["gpasswd", "-d", name, "sudo"], check=True, timeout=60)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"gpasswd -d 失败：{exc}")
            if wrote:
                try:
                    if old is None:
                        directory.unlink(leaf)
                    else:
                        directory.write_atomic(leaf, old, 0o440)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"sudoers 文件回滚失败：{exc}")
            try:
                shell.run(["visudo", "-c"], check=True)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"回滚后 visudo -c 失败：{exc}")
            if errors:
                raise ValidationError("授 sudo 失败且回滚不完整：" + "；".join(errors)) from None
            raise
    return {"user": name, "member": True,
            "changed": (not already) or old != wanted,
            "sudoers_file": f"{SUDOERS_DIR}/{leaf}", "groups": groups,
            "sudo_l": sudo_l.stdout}


def revoke_sudo(call):
    name = call.payload["name"]
    ordinary_user(name, "收 sudo：")
    try:
        member = name in grp.getgrnam("sudo").gr_mem
    except KeyError:
        raise ValidationError("系统上没有 sudo 组。") from None
    leaf = user_domain.sudoers_file_name(name)
    with _sudoers_dir() as directory:
        had_file = directory.lstat(leaf) is not None
        if member:
            shell.run(["gpasswd", "-d", name, "sudo"], check=True, timeout=60)
        if had_file:
            directory.unlink(leaf)
    if shell.run(["visudo", "-c"]).returncode:
        raise ValidationError("收 sudo 后 visudo -c 未通过。")
    groups = shell.run(["id", "-nG", name]).stdout.split()
    if "sudo" in groups:
        raise ValidationError(f"收 sudo 后校验失败：{name} 仍在 sudo 组里。")
    sudo_l = shell.run(["sudo", "-l", "-U", name])
    if "NOPASSWD: ALL" in sudo_l.stdout:
        raise ValidationError(
            f"收 sudo 后校验失败：sudo -l -U {name} 仍显示 NOPASSWD: ALL（别处另有免密行）。")
    return {"user": name, "member": False, "changed": member or had_file,
            "sudoers_file": f"{SUDOERS_DIR}/{leaf}", "groups": groups,
            "sudo_l": sudo_l.stdout}
