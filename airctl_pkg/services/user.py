"""User 核心模块的 L3 门面（Phase 7）：User 用例的唯一入口。

User 是核心模块（用户、login_allowed、策略、组/归属、家目录、shell）；
SSH 只是它下面的一种认证插件（AuthPlugin）。本门面持有 ctx 与
插件实例，把 CLI 的 ssh / ssh config 命令转给 ssh_keys /
sshd_config 两个用例模块——调用方不直接碰那两个模块，也不拼
任何 ssh.* / sshd.* 特权请求（设计 §9.4 第 6 条）。

门面不复制用例逻辑：rotate_key = add + verify + revoke 的编排
仍在 ssh_keys.rotate_key 里，本门面只转发。
"""
from datetime import datetime, timezone

from ..domain import user as user_domain
from ..domain.errors import ValidationError
from ..events.services import emitter as events_emitter
from ..platform import manifest_store as manifest_mod
from ..platform import users as user_ops
from ..plugins import default_auth_plugin
from . import ssh_keys, sshd_config


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _confirm(yes, message):
    if yes:
        print(message)
        return
    print(message)
    answer = input("确认继续？[y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        from ..domain.errors import ConfirmationError
        raise ConfirmationError("操作未获确认，已取消。")


class UserService:
    """User 核心的 L3 入口：持有 ctx + 一个 AuthPlugin。"""

    def __init__(self, ctx, plugin=None):
        self.ctx = ctx
        self.plugin = plugin or default_auth_plugin()

    # -- 策略（纯 domain，不碰插件） ----------------------------------
    def policy(self, name):
        """某用户的 (login_allowed, policy)（设计 §3.6 策略表）。"""
        return user_domain.user_policy(name)

    def load_ssh_section(self):
        return ssh_keys.load_ssh_section(self.ctx)

    # -- 密钥生命周期（经插件） ----------------------------------------
    def list_ssh(self):
        return ssh_keys.list_ssh(self.ctx, plugin=self.plugin)

    def add_key(self, user, key_line, purpose, name=None, yes=False,
                plan_only=False, confirm_root=False):
        return ssh_keys.add_key(self.ctx, user, key_line, purpose,
                                name=name, yes=yes, plugin=self.plugin,
                                plan_only=plan_only,
                                confirm_root=confirm_root)

    def verify_user(self, user):
        return ssh_keys.verify_user(self.ctx, user, plugin=self.plugin)

    def generate_keypair(self, user, backup_name, comment=""):
        """现场生成一对 Ed25519 密钥（通用，SSH 插件的能力）。

        只返回公钥行、指纹与私钥 staging 路径；私钥原文永不进出。
        """
        return self.plugin.generate_keypair(self.ctx, user, backup_name,
                                            comment=comment)

    def set_key_status(self, fingerprint, status, yes=False,
                       confirm_root=False):
        return ssh_keys.set_key_status(
            self.ctx, fingerprint, status, yes=yes,
            confirm_root=confirm_root, plugin=self.plugin)

    def rotate_key(self, user, old_fingerprint, new_key_line, purpose,
                   yes=False, confirm_root=False):
        return ssh_keys.rotate_key(
            self.ctx, user, old_fingerprint, new_key_line, purpose,
            yes=yes, confirm_root=confirm_root, plugin=self.plugin)

    def seed_ssh_manifest(self):
        return ssh_keys.seed_ssh_manifest(self.ctx, plugin=self.plugin)

    def adopt_all_users(self):
        return ssh_keys.adopt_all_users(self.ctx, plugin=self.plugin)

    # -- sshd 配置（经插件） -------------------------------------------
    def test_config(self):
        return sshd_config.test_config(self.ctx, plugin=self.plugin)

    def show_config(self):
        return sshd_config.show_config(self.ctx)

    def set_config(self, setting, value, yes=False, plan_only=False):
        return sshd_config.set_config(self.ctx, setting, value, yes=yes,
                                      plugin=self.plugin, plan_only=plan_only)

    # -- 通用用户管理（Phase 17，用户组子模块） ------------------------
    # 全部是通用能力：任何登录用户都能建/删/禁/启，任何用户都能分组。
    # "bot" 只在 L4 别名命令与数据值（组名 bots、purpose bot:<name>、
    # policy 文本）里出现，不进这里的任何方法。
    def load_user_groups(self):
        raw = manifest_mod.load_user_groups_section(self.ctx)
        return user_domain.UserGroupsSection.from_dict(raw)

    def save_user_groups(self, section):
        manifest_mod.save_user_groups_section(self.ctx, section.as_dict())

    def create_user(self, name, shell="/bin/bash", policy=None, yes=False):
        """建一个普通登录用户：OS 账户 + 清单 UserRecord。

        顺序：先校验（domain 纯函数）→ 确认 → 特权建账户（无密码、
        无附加组）→ 写清单；清单保存失败时删掉刚建的账户回滚，
        不留“有账户、无登记”的一半状态。
        """
        spec = user_domain.validate_new_login_user(name, shell)
        section = ssh_keys.load_ssh_section(self.ctx)
        if section.find_user(name) is not None:
            raise ValidationError(f"清单里已有用户 {name}，拒绝重复创建。")
        _confirm(yes, f"将创建登录用户 {name}：\n"
                      f"  家目录：{spec['home']}\n"
                      f"  shell：{spec['shell']}\n"
                      f"  密码：无（passwd -l 锁定，只允许密钥登录）\n"
                      f"  附加组：无（不加 sudo / docker）")
        result = user_ops.create_login_user(self.ctx, name, spec["shell"])
        login_allowed = spec["shell"] == "/bin/bash"
        record = user_domain.UserRecord(
            name=name, uid=result["uid"], home=spec["home"],
            shell=spec["shell"], managed=True,
            login_allowed=login_allowed,
            policy=policy or "airctl 创建的登录用户：仅密钥登录，"
                            "无 sudo、无 docker。",
            keys=[], key_count=0)
        try:
            section.users.append(record)
            ssh_keys.save_ssh_section(self.ctx, section)
        except Exception:
            user_ops.delete_login_user(self.ctx, name)
            raise
        events_emitter.emit(
            self.ctx, source="user", kind="user.created",
            severity="info", subject=name,
            payload={"user": name, "uid": result["uid"],
                     "home": spec["home"], "shell": spec["shell"]})
        print(f"已创建用户 {name}（uid {result['uid']}，{spec['home']}，"
              f"{spec['shell']}，无密码、无附加组）。")
        return record.as_dict()

    def delete_user(self, name, yes=False):
        """删一个登录用户：清单先行，OS 账户随后（失败可回滚清单）。

        所有权边界：用户身上只要还有一把非 airctl 创建的密钥
        （active/disabled），就拒绝删除——userdel -r 会删掉它的
        authorized_keys，airctl 不删别人的密钥。保留用户
        （root/ubuntu/opc/ops）同样拒绝。
        删除后该用户的密钥记录随 UserRecord 一并移除（历史见审计
        日志与事件，不另留记录）；组里的成员关系一并移除。
        """
        if name in user_domain.RESERVED_USER_NAMES:
            raise ValidationError(
                f"拒绝删除保留用户 {name}（airctl 的管理身份，不删）。")
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}，先确认用户。")
        foreign = [k for k in record.keys
                   if k.added_by != "airctl"
                   and k.status in ("active", "disabled")]
        if foreign:
            raise ValidationError(
                f"拒绝删除用户 {name}：它有 {len(foreign)} 把非 airctl "
                f"创建的密钥（指纹 "
                + ", ".join(k.fingerprint for k in foreign)
                + "），airctl 只负责自己创建的 key；先由密钥所有者"
                f"手工处理。")
        groups = self.load_user_groups()
        member_of = groups.groups_of_user(name)
        _confirm(yes, f"将删除用户 {name} 及其家目录（userdel -r）：\n"
                      f"  清单里的 {len(record.keys)} 把密钥记录一并移除"
                      f"（历史见审计日志与事件）\n"
                      f"  组关系一并移除：{', '.join(member_of) or '无'}")
        kept_users = list(section.users)
        kept_groups = [g.as_dict() for g in groups.groups]
        section.users = [u for u in section.users if u.name != name]
        for group in groups.groups:
            group.members = [m for m in group.members if m != name]
        ssh_keys.save_ssh_section(self.ctx, section)
        self.save_user_groups(groups)
        try:
            user_ops.delete_login_user(self.ctx, name)
        except Exception:
            section.users = kept_users
            ssh_keys.save_ssh_section(self.ctx, section)
            self.save_user_groups(
                user_domain.UserGroupsSection.from_dict(
                    {"groups": kept_groups}))
            raise
        events_emitter.emit(
            self.ctx, source="user", kind="user.deleted",
            severity="info", subject=name,
            payload={"user": name, "removed_from_groups": member_of})
        print(f"已删除用户 {name} 及其家目录；已移出组："
              f"{', '.join(member_of) or '无'}。")
        return {"user": name, "deleted": True,
                "removed_from_groups": member_of}

    def set_user_shell(self, name, shell, yes=False):
        """改登录用户的 shell：/bin/bash（启用）与 /usr/sbin/nologin
        （禁用）之间切换。禁用的用户密钥原样保留在文件里，只是
        shell 不让登录；恢复即启用。保留用户拒绝。"""
        if name in user_domain.RESERVED_USER_NAMES:
            raise ValidationError(
                f"拒绝改保留用户 {name} 的 shell。")
        if shell not in user_domain.LOGIN_SHELLS:
            raise ValidationError(
                f"shell 只能是 {' / '.join(user_domain.LOGIN_SHELLS)}，"
                f"不接受 {shell}。")
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}，先确认用户。")
        if record.shell == shell:
            print(f"用户 {name} 的 shell 已是 {shell}，无需操作。")
            return {"user": name, "shell": shell, "changed": False}
        verb = "禁用（shell → nologin，不让登录）" \
            if shell == "/usr/sbin/nologin" else "启用（shell → /bin/bash）"
        _confirm(yes, f"将{verb}用户 {name}：当前 shell {record.shell}。")
        user_ops.set_login_shell(self.ctx, name, shell)
        record.shell = shell
        record.login_allowed = shell == "/bin/bash"
        ssh_keys.save_ssh_section(self.ctx, section)
        events_emitter.emit(
            self.ctx, source="user", kind="user.shell_changed",
            severity="info", subject=name,
            payload={"user": name, "shell": shell})
        print(f"用户 {name} 的 shell 已改为 {shell}。")
        return {"user": name, "shell": shell, "changed": True}

    # -- 免密 sudo（Phase 20，root 等价授权） ------------------------
    # 只授清单里 login_allowed 的 airctl 托管用户；保留用户
    # （root/ubuntu/opc/ops）一律拒绝——ubuntu 已有 sudo，ops 永不
    # 提权。授完用户就是 root 等价：能绕开 airctl 与审计直接改任何
    # 东西；这是用户 2026-12-11 的明确决定，不是默认操作。
    def grant_sudo(self, name, yes=False, confirm_sudo=False):
        """给用户 ubuntu 同款免密 sudo：sudo 组 + 免密行。"""
        name = user_domain.validate_user_name(name)
        if name in user_domain.RESERVED_USER_NAMES:
            raise ValidationError(
                f"拒绝给保留用户 {name} 授 sudo：保留身份不授 root "
                f"等价权限（ubuntu 已有 sudo，ops 永不提权）。")
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}，先确认用户。")
        if not record.login_allowed:
            raise ValidationError(
                f"拒绝给用户 {name} 授 sudo：它不允许登录。")
        if not confirm_sudo:
            raise ValidationError(
                "授 sudo 是 root 等价授权：须显式带 --confirm-sudo "
                "确认（只授这一次，不静默默认）。")
        _confirm(yes, f"将给用户 {name} 授 ubuntu 同款免密 sudo：\n"
                      f"  sudo 组成员（/etc/sudoers 的 %sudo 行）\n"
                      f"  免密行 {user_domain.sudoers_nopasswd_line(name)}"
                      f"（/etc/sudoers.d/"
                      f"{user_domain.sudoers_file_name(name)}，与 ubuntu "
                      f"的 cloud-init 行同形）\n"
                      f"  授完 {name} 就是 root 等价：能绕开 airctl 与"
                      f"审计直接改任何东西；收回用 "
                      f"`airctl user revoke-sudo {name} --yes`。")
        result = user_ops.grant_sudo(self.ctx, name)
        record.sudo_grant = {
            "granted": True, "granted_at": _now(),
            "granted_by": "airctl",
            "mechanism": "sudo 组 + /etc/sudoers.d/"
                         f"{user_domain.sudoers_file_name(name)}",
            "sudoers_file": result.get("sudoers_file", ""),
        }
        try:
            ssh_keys.save_ssh_section(self.ctx, section)
        except Exception:
            user_ops.revoke_sudo(self.ctx, name)
            raise
        events_emitter.emit(
            self.ctx, source="user", kind="user.sudo_granted",
            severity="warning", subject=name,
            payload={"user": name,
                     "sudoers_file": result.get("sudoers_file", ""),
                     "changed": result.get("changed")})
        print(f"已给用户 {name} 授免密 sudo（sudo 组 + "
              f"{result.get('sudoers_file', '')}）；"
              f"sudo -l -U {name} 已核对 NOPASSWD: ALL。")
        return {"user": name, "changed": result.get("changed"),
                "sudoers_file": result.get("sudoers_file", ""),
                "groups": result.get("groups", []),
                "sudo_granted": True}

    def revoke_sudo(self, name, yes=False):
        """收回用户的免密 sudo：移出 sudo 组 + 删 airctl 的 sudoers 文件。"""
        name = user_domain.validate_user_name(name)
        if name in user_domain.RESERVED_USER_NAMES:
            raise ValidationError(
                f"拒绝收保留用户 {name} 的 sudo（不在 airctl 的授权限内）。")
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}，先确认用户。")
        _confirm(yes, f"将收回用户 {name} 的免密 sudo：\n"
                      f"  移出 sudo 组\n"
                      f"  删除 /etc/sudoers.d/"
                      f"{user_domain.sudoers_file_name(name)}"
                      f"（只删 airctl 的文件，不动别人的 sudoers 文件）")
        result = user_ops.revoke_sudo(self.ctx, name)
        record.sudo_grant = None
        try:
            ssh_keys.save_ssh_section(self.ctx, section)
        except Exception:
            user_ops.grant_sudo(self.ctx, name)
            raise
        events_emitter.emit(
            self.ctx, source="user", kind="user.sudo_revoked",
            severity="warning", subject=name,
            payload={"user": name,
                     "changed": result.get("changed")})
        print(f"已收回用户 {name} 的免密 sudo。")
        return {"user": name, "changed": result.get("changed"),
                "groups": result.get("groups", []),
                "sudo_granted": False}

    # -- 用户组（Phase 17，用户模块的子模块，通用） --------------------
    def create_group(self, name, note="", yes=False):
        """建一个用户组：真实 Linux 组 + 清单 UserGroupRecord。"""
        validated = user_domain.validate_group_name(name)
        groups = self.load_user_groups()
        if groups.find_group(validated) is not None:
            raise ValidationError(f"用户组已存在：{validated}")
        _confirm(yes, f"将创建用户组 {validated}（真实 Linux 组 + 清单记录）。")
        result = user_ops.create_group(self.ctx, validated)
        record = user_domain.UserGroupRecord(
            name=validated, members=[], created_at=_now(),
            note=note or "")
        groups.groups.append(record)
        self.save_user_groups(groups)
        events_emitter.emit(
            self.ctx, source="user", kind="user.group_created",
            severity="info", subject=validated,
            payload={"group": validated, "gid": result.get("gid")})
        print(f"已创建用户组 {validated}（gid {result.get('gid')}）。")
        return record.as_dict()

    def delete_group(self, name, yes=False):
        """删一个用户组：只删空组；有成员时拒绝，先移出成员再删组。"""
        validated = user_domain.validate_group_name(name)
        groups = self.load_user_groups()
        record = groups.find_group(validated)
        if record is None:
            raise ValidationError(f"清单里没有用户组 {validated}。")
        if record.members:
            raise ValidationError(
                f"组 {validated} 仍有成员（{', '.join(record.members)}），"
                f"先移出成员再删组。")
        _confirm(yes, f"将删除用户组 {validated}（真实 Linux 组 + 清单记录）。")
        user_ops.delete_group(self.ctx, validated)
        groups.groups = [g for g in groups.groups if g.name != validated]
        self.save_user_groups(groups)
        events_emitter.emit(
            self.ctx, source="user", kind="user.group_deleted",
            severity="info", subject=validated,
            payload={"group": validated})
        print(f"已删除用户组 {validated}。")
        return {"group": validated, "deleted": True}

    def add_group_member(self, group, user, yes=False):
        """把用户加进组：Linux 组成员 + 清单成员，双边同步。"""
        groups = self.load_user_groups()
        record = groups.find_group(group)
        if record is None:
            raise ValidationError(f"清单里没有用户组 {group}，先创建组。")
        section = ssh_keys.load_ssh_section(self.ctx)
        if section.find_user(user) is None:
            raise ValidationError(f"清单里没有用户 {user}，先创建用户。")
        if user in record.members:
            print(f"用户 {user} 已在组 {group} 里，无需操作。")
            return {"group": group, "user": user, "member": True,
                    "changed": False}
        _confirm(yes, f"将用户 {user} 加进组 {group}。")
        user_ops.add_group_member(self.ctx, group, user)
        record.members = sorted(set(record.members) | {user})
        self.save_user_groups(groups)
        events_emitter.emit(
            self.ctx, source="user", kind="user.group_member_added",
            severity="info", subject=group,
            payload={"group": group, "user": user})
        print(f"已把用户 {user} 加进组 {group}。")
        return {"group": group, "user": user, "member": True,
                "changed": True}

    def remove_group_member(self, group, user, yes=False):
        """把用户移出组：Linux 组成员 + 清单成员，双边同步。"""
        groups = self.load_user_groups()
        record = groups.find_group(group)
        if record is None:
            raise ValidationError(f"清单里没有用户组 {group}。")
        if user not in record.members:
            print(f"用户 {user} 不在组 {group} 里，无需操作。")
            return {"group": group, "user": user, "member": False,
                    "changed": False}
        _confirm(yes, f"将用户 {user} 移出组 {group}。")
        user_ops.remove_group_member(self.ctx, group, user)
        record.members = [m for m in record.members if m != user]
        self.save_user_groups(groups)
        events_emitter.emit(
            self.ctx, source="user", kind="user.group_member_removed",
            severity="info", subject=group,
            payload={"group": group, "user": user})
        print(f"已把用户 {user} 移出组 {group}。")
        return {"group": group, "user": user, "member": False,
                "changed": True}

    def list_groups(self):
        """列出全部用户组（只读）。"""
        groups = self.load_user_groups()
        lines = ["== 用户组 =="]
        for record in groups.groups:
            members = ", ".join(record.members) or "无成员"
            lines.append(f"- {record.name}（{len(record.members)} 成员）："
                         f"{members}")
        if not groups.groups:
            lines.append("  （尚无用户组）")
        return lines

    def show_group(self, name):
        """看一个组的清单记录 + live Linux 组成员对照（只读）。"""
        groups = self.load_user_groups()
        record = groups.find_group(name)
        if record is None:
            raise ValidationError(f"清单里没有用户组 {name}。")
        live = None
        try:
            import grp
            live = sorted(grp.getgrnam(name).gr_mem)
        except KeyError:
            live = None
        return {"group": record.as_dict(), "live_members": live,
                "live_matches_manifest":
                    live is not None and live == record.members}

    def list_users(self, group=None):
        """列出登录用户（只读）；--group 只看该组的成员。"""
        section = ssh_keys.load_ssh_section(self.ctx)
        groups = self.load_user_groups()
        if group is not None:
            record = groups.find_group(group)
            if record is None:
                raise ValidationError(f"清单里没有用户组 {group}。")
            wanted = set(record.members)
            users = [u for u in section.users if u.name in wanted]
        else:
            users = list(section.users)
        lines = ["== 登录用户 =="]
        for user in users:
            member_of = groups.groups_of_user(user.name)
            keys = f"{len(user.active_keys())} 把 active 密钥" \
                if user.keys else "无密钥"
            login = "可登录" if user.login_allowed else "不登录"
            sudo = "；免密 sudo" if user.sudo_grant else ""
            lines.append(f"- {user.name} (uid {user.uid}, {login}，"
                         f"{user.shell}，{keys}；组："
                         f"{', '.join(member_of) or '无'}{sudo})")
        if not users:
            lines.append("  （无用户）")
        return lines

    def show_user(self, name):
        """看一个用户的清单记录 + 所在组 + live 密钥指纹（只读）。

        另附 live 系统组（/etc/group 世界可读，ops 也能读）与
        sudo 成员状态——清单里的 sudo_grant 只说明授过，live 组
        才是当下是不是 sudo 成员；免密行本身须 sudo -l -U 核对
        （ops 跑不了，授/收时由特权 helper 核）。
        """
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}。")
        groups = self.load_user_groups()
        credentials = self.plugin.list_credentials(self.ctx, name)
        live_groups = []
        try:
            import grp
            live_groups = sorted(
                g.gr_name for g in grp.getgrall() if name in g.gr_mem)
        except Exception:
            live_groups = []
        return {"user": record.as_dict(),
                "groups": groups.groups_of_user(name),
                "live_groups": live_groups,
                "live_sudo_member": "sudo" in live_groups,
                "live_fingerprints": sorted(
                    c.fingerprint for c in credentials)}

    def rotate_user_key(self, name, old_fingerprint=None, new_key_line=None,
                        generate_key=False, purpose="", yes=False,
                        confirm_root=False):
        """轮换某用户的密钥（通用）：--new 给公钥行，或 --generate-key
        现场生成一对 Ed25519（私钥 staging 在备份目录，取走后删除）。

        --old 缺省时须恰好一把 active 的 airctl 密钥，否则显式指定。
        旧密钥不是 airctl 创建的直接拒绝（所有权边界）。
        """
        section = ssh_keys.load_ssh_section(self.ctx)
        record = section.find_user(name)
        if record is None:
            raise ValidationError(f"清单里没有用户 {name}，先确认用户。")
        if old_fingerprint is None:
            airctl_active = [k for k in record.active_keys()
                             if k.added_by == "airctl"]
            if len(airctl_active) != 1:
                raise ValidationError(
                    f"用户 {name} 有 {len(airctl_active)} 把 active 的 "
                    f"airctl 密钥，轮换须显式指定 --old 指纹。")
            old_fingerprint = airctl_active[0].fingerprint
        if generate_key and new_key_line:
            raise ValidationError("--generate-key 与 --new 二选一。")
        staged_path = None
        if generate_key:
            backup = ssh_keys.backup_name(f"keygen-{name}")
            generated = self.plugin.generate_keypair(
                self.ctx, name, backup, comment=f"{name}@aircreach")
            new_key_line = generated["public_key"]
            staged_path = generated["path"]
            print(f"已生成新密钥：指纹 {generated['fingerprint']}，"
                  f"私钥 staging 在 {staged_path}（取走后用 "
                  f"`user key-cleanup --name {name} --backup-name "
                  f"{backup}` 删除服务器副本）。")
        elif not new_key_line:
            raise ValidationError(
                "轮换须给 --new 公钥行，或用 --generate-key 现场生成。")
        result = ssh_keys.rotate_key(
            self.ctx, name, old_fingerprint, new_key_line, purpose or "",
            yes=yes, confirm_root=confirm_root, plugin=self.plugin)
        return {"user": name, "old": old_fingerprint,
                "new": result.get("new"),
                "staged_key_path": staged_path}

    def cleanup_staged_key(self, name, backup_name, yes=False):
        """删除 staging 私钥的服务器副本（取走之后的手尾）。

        只删备份目录下该 backup_name 的 id_ed25519 + .pub，且 .pub
        注释须是 <name>@aircreach——不删别人的 staging 密钥。
        服务层以 ops 身份直接删（备份目录 2770 root:ops，ops 组可写），
        不走特权 helper；路径先过备份名白名单正则，防越界。
        """
        from ..domain import ssh as ssh_domain
        from ..platform import privileged_ops as _priv_ops
        name = user_domain.validate_user_name(name)
        if (not isinstance(backup_name, str)
                or not _priv_ops._BACKUP_NAME_RE.fullmatch(backup_name)):
            raise ValidationError("备份目录名无效。")
        backup_dir = self.ctx.root / "backups" / backup_name
        priv = backup_dir / "id_ed25519"
        pub = backup_dir / "id_ed25519.pub"
        if not priv.is_file() or not pub.is_file():
            raise ValidationError(
                f"staging 密钥不存在（已被删）：{backup_name}")
        try:
            parsed = ssh_domain.parse_public_key_line(
                pub.read_text(encoding="utf-8").strip())
        except ValidationError:
            raise ValidationError(
                f"staging 公钥无法解析，拒绝删除：{backup_name}")
        if parsed["comment"] != f"{name}@aircreach":
            raise ValidationError(
                f"staging 密钥的注释是 {parsed['comment']}，不是 "
                f"{name}@aircreach，拒绝删除别人的密钥。")
        _confirm(yes, f"将删除用户 {name} 的 staging 私钥服务器副本：\n"
                      f"  {priv}\n  {pub}\n"
                      f"（本地副本须已取走并核对过指纹，删除后服务器上"
                      f"不再有这把私钥。）")
        priv.unlink()
        pub.unlink()
        print(f"已删除 staging 密钥：{backup_name}。")
        return {"user": name, "backup_name": backup_name,
                "deleted": [str(priv), str(pub)]}
