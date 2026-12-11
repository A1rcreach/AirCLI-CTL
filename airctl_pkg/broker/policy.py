"""授权策略（broker 内部，L1；纯逻辑，不碰系统）。

角色只有三个，全部由内核认证的身份推出，没有任何“断言”或 payload
布尔值能提升角色：

- admin：uid 0，或账户在 policy.json 的 admin_groups（默认 sudo）里，
  或在 admin_users 里。policy.json 只存在于 root 独占的状态目录。
- self：调用方就是请求操作的那个账户（只用于“改自己的 SSH 公钥”）。
- anyone：任何经认证的本地账户（含 ops）。ops 没有任何额外权限。

每个 action 在 RULES 里有且只有一条规则；不在表里的 action 一律
拒绝（默认拒绝）。规则拿到的是已过 schema 校验的 payload。
"""
from dataclasses import dataclass

ADMIN = "admin"
SELF = "self"
ANYONE = "anyone"

DEFAULT_ADMIN_GROUPS = ("sudo",)


@dataclass(frozen=True)
class PolicyConfig:
    admin_groups: tuple = DEFAULT_ADMIN_GROUPS
    admin_users: tuple = ()

    @classmethod
    def from_dict(cls, data):
        data = data or {}
        groups = tuple(str(g) for g in data.get("admin_groups",
                                                DEFAULT_ADMIN_GROUPS))
        users = tuple(str(u) for u in data.get("admin_users", ()))
        return cls(admin_groups=groups, admin_users=users)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    role: str
    reason: str


def roles_for(caller, config):
    roles = {ANYONE}
    if caller.uid == 0 or (caller.user and (
            caller.user in config.admin_users
            or caller.groups & set(config.admin_groups))):
        roles.add(ADMIN)
    return frozenset(roles)


# -- 规则 ------------------------------------------------------------------

def _admin(caller, roles, payload):
    if ADMIN in roles:
        return Decision(True, ADMIN, "admin")
    return Decision(False, ANYONE, "仅管理员（uid 0 或管理组成员）可执行")


def _anyone(caller, roles, payload):
    return Decision(True, ADMIN if ADMIN in roles else ANYONE, "anyone")


def _admin_or_self(field):
    def rule(caller, roles, payload):
        if ADMIN in roles:
            return Decision(True, ADMIN, "admin")
        target = payload.get(field)
        if caller.user and caller.uid != 0 and target == caller.user:
            return Decision(True, SELF, f"self（{field}={target}）")
        return Decision(False, ANYONE,
                        f"只能管理自己的账户（{field}={target!r}，调用方 "
                        f"{caller.user or caller.uid}）；管理他人需要管理员")
    return rule


def _fs_paths(caller, roles, payload):
    paths = payload.get("paths") or [payload.get("path", "")]
    if any(p == ".system" or p.startswith(".system/") for p in paths):
        return _admin(caller, roles, payload)
    return _anyone(caller, roles, payload)


RULES = {
    # 目录：.system 子树只给管理员；服务分类目录 anyone（落在 ops 共享区）。
    "fs.ensure_dirs": _fs_paths,
    "fs.normalize_tree": _fs_paths,
    # 软件包：维护脚本以 root 运行 → 管理员。
    "apt.install": _admin,
    # 只读观测：返回值只有解析后的公开字段 → anyone。
    "net.listen": _anyone,
    "docker.list_containers": _anyone,
    "docker.inspect_container": _anyone,
    "sshd.test": _anyone,
    "sshd.read_config": _anyone,
    "sshd.pins": _anyone,
    "ssh.read_keys": _anyone,
    # authorized_keys 全文（含选项）：本人或管理员。
    "ssh.read_authorized_keys": _admin_or_self("user"),
    # 写自己的 authorized_keys：本人；写他人（含 root）：管理员。
    "ssh.authorized_keys": _admin_or_self("user"),
    "ssh.generate_key": _admin,
    "ssh.cleanup_staged_key": _admin,
    "sshd.config": _admin,
    "sshd.reload": _admin,
    # 账户与组：全部管理员。
    "user.create": _admin,
    "user.delete": _admin,
    "user.set_shell": _admin,
    "user.grant_sudo": _admin,
    "user.revoke_sudo": _admin,
    "group.create": _admin,
    "group.delete": _admin,
    "group.add_member": _admin,
    "group.remove_member": _admin,
    # systemd：只读 anyone；生命周期 anyone（模板 unit 只以 ops 或
    # 管理员批准的身份运行，启动/停止不改变身份）；安装/删除由
    # actions 层再按身份细分（非 ops 身份或沙箱例外要求批准记录）。
    "systemd.status": _anyone,
    "systemd.show_unit": _anyone,
    "systemd.unit_hash": _anyone,
    # unit 全文可能含秘密参数（M3）：只给管理员。
    "systemd.read_unit": _admin,
    "systemd.logs": _anyone,
    "systemd.start": _anyone,
    "systemd.stop": _anyone,
    "systemd.restart": _anyone,
    "systemd.install": _anyone,
    "systemd.remove": _anyone,
    "systemd.disable": _anyone,
    "systemd.remove_external": _admin,
    "systemd.restore_external": _admin,
    # 批准记录（运行身份 / 沙箱例外）：管理员。
    "policy.approve_run_as": _admin,
    "policy.revoke_run_as": _admin,
    "policy.approve_sandbox": _admin,
    "policy.revoke_sandbox": _admin,
    "policy.show": _anyone,
    # 自省：谁在调用。
    "broker.whoami": _anyone,
    "broker.audit_verify": _admin,
}


def authorize(caller, action, payload, config):
    rule = RULES.get(action)
    if rule is None:
        return Decision(False, ANYONE, f"未知 action，默认拒绝：{action!r}")
    roles = roles_for(caller, config)
    return rule(caller, roles, payload)
