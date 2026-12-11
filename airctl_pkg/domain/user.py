"""User 核心模型（L2 领域层，Phase 7）。

User 是核心模块：用户、login_allowed、策略、组成员关系（将来）、
家目录、shell。SSH 不是独立顶层模块——它是 User 之下的一个认证
插件（见 AuthPlugin）；password / certificate / SSO 是将来同一 SPI
的其他实现，本期不写。

本模块是纯领域代码：不碰 I/O、不 import platform / services /
interfaces；只依赖标准库与本层内的 domain.ssh（密钥记录类型）与
domain.errors。策略表（USER_POLICIES）与用户记录由 Phase 5 的
domain/ssh.py 搬来（SshUserRecord → UserRecord、SshSection →
UserSection，JSON 形状不变——清单里的 `ssh` 段键名仍是 "ssh"，
记录字段不变；改名只改 Python 类名，不改清单格式）。

设计依据：docs/ARCHITECTURE-ssh-systemd.md §3.6（全用户模型）与 §9。
"""
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .errors import ValidationError
from .ssh import SshKeyRecord
from .validation import validate_user_name

# 每用户的管理策略（设计 §3.6，全用户模型）：managed 对所有用户
# 都是 True，没有用户是永久“不管”的；区别只在 login_allowed 与
# policy 备注。airctl / user-paste / external 是 KEY 级别的来源
# （谁创建了这把 key），不是 USER 级别的排除。
# 未知用户（将来新增的登录用户）默认可登录、策略待确认：发现时
# 记录、不静默排除，策略由用户事后确认。
USER_POLICIES = {
    "ubuntu": (True, "登录用户：Muse 直连 SSH；密钥生命周期全托管。"),
    "ops": (False, "管理用户，不作 SSH 登录：无 .ssh；登录保持关闭，"
            "除非用户明确决定（Q2）。"),
    "opc": (True, "Oracle 镜像遗留用户：密钥已登记（origin=external），"
           "不清理、不禁用，等用户决定（Q8）。"),
    "root": (True, "仅密钥登录（PermitRootLogin without-password）：最严规则——"
            "吊销/禁用须有已验证的替代密钥并显式确认；PermitRootLogin "
            "改动待用户决定（Q1）。"),
}
DEFAULT_USER_POLICY = (True, "新发现用户，策略待用户确认。")


def user_policy(name):
    """某用户的 (login_allowed, policy)，未知用户取默认值。"""
    return USER_POLICIES.get(name, DEFAULT_USER_POLICY)


# ---------------------------------------------------------------------------
# Phase 17：通用用户创建与用户组（L2 领域层，User 模块的子模块）。
#
# bot 不是模块：Grok / Cue 只是用户（UserRecord），bot 用户组只是
# 用户组（UserGroupRecord）的一个实例。以下全部是通用能力——任何
# 登录用户都能建、任何用户都能分组；"bot" 这个词只出现在上层业务
# （L4 的 bot 别名命令与数据值 group=bots / purpose=bot:<name>）
# 里，不进 L2/L3 的模型与逻辑（tests/test_phase17_user_group.py
# 用源码扫描守住这一点）。
# ---------------------------------------------------------------------------

# airctl 自己的管理身份，永远不由 `user add` 创建：同名用户已存在，
# 再建一个会撞上现有的登录身份（ubuntu 是 Muse 直连、ops 是管理
# 用户、opc 是 Oracle 镜像遗留、root 是系统根用户）。
RESERVED_USER_NAMES = ("root", "ubuntu", "opc", "ops")
# 绝不由 airctl 创建 / 加成员的组：root 等价组（sudo / docker /
# adm）与 airctl 自己的组/用户同名组。docker 组实际等价 root
# （Phase 14 规则：默认不提权，永不默认把用户加进 root 等价组）。
RESERVED_GROUP_NAMES = ("root", "sudo", "docker", "adm", "ops",
                        "ubuntu", "opc")
# 新登录用户允许的 shell：可登录的 /bin/bash，或禁登录的
# /usr/sbin/nologin（disable/enable 就是在这两者之间切换）。
# 其他 shell（sh / zsh / false 等）一律不接受，不静默 fallback。
LOGIN_SHELLS = ("/bin/bash", "/usr/sbin/nologin")
# 用户组的默认策略文本（组本身不设策略；成员策略在各 UserRecord 上）。
DEFAULT_GROUP_NOTE = ""


def validate_new_login_user(name, shell="/bin/bash", home=None):
    """校验一个新建登录用户的规格（纯函数，不碰 I/O）。

    返回 {"name", "home", "shell"}：home 缺省为 /home/<name>，
    只接受这个家目录（不接受 /root、/tmp 等任意家目录——登录用户
    的家目录就是 /home 下的同名目录）；shell 只接受 LOGIN_SHELLS。
    保留名（RESERVED_USER_NAMES）与已存在用户由调用方再查
    （passwd 在 L1，domain 层不知道用户是否存在）。
    """
    name = validate_user_name(name)
    if name in RESERVED_USER_NAMES:
        raise ValidationError(
            f"拒绝创建用户 {name}：它是 airctl 的保留身份（"
            f"{'、'.join(RESERVED_USER_NAMES)}），不是新建用户。")
    if shell not in LOGIN_SHELLS:
        raise ValidationError(
            f"新建登录用户的 shell 只能是 {' / '.join(LOGIN_SHELLS)}，"
            f"不接受 {shell}。")
    if home is None:
        home = f"/home/{name}"
    if home != f"/home/{name}":
        raise ValidationError(
            f"新建登录用户的家目录只能是 /home/{name}，不接受 {home}。")
    return {"name": name, "home": home, "shell": shell}


# Phase 20：ubuntu 同款免密 sudo 的两部分，缺一不可——
# 1) sudo 组成员（/etc/sudoers 的 %sudo 行，给的是须密码的 sudo）；
# 2) 免密行（与 90-cloud-init-users 里 ubuntu 的行同形）。
# 只授免密行不进组、只进组不授免密行，都不是“跟 ubuntu 一样”。
# grok 无密码、只走密钥登录，所以免密行不是可选项——有密码的
# sudo 它根本用不上。sudoers 文件由特权 helper 写
# /etc/sudoers.d/airctl-<name>（visudo -cf 先验再落盘）。
SUDO_GROUP = "sudo"
SUDOERS_FILE_PREFIX = "airctl-"


def sudoers_nopasswd_line(name):
    """某用户的免密 sudo 行：与 ubuntu 的 cloud-init 行同形。

    实测 ubuntu 的行（/etc/sudoers.d/90-cloud-init-users）：
    `ubuntu ALL=(ALL) NOPASSWD:ALL`——注意冒号后无空格。
    """
    return f"{validate_user_name(name)} ALL=(ALL) NOPASSWD:ALL"


def sudoers_file_name(name):
    """某用户的 airctl 托管 sudoers 文件名（无点号，sudoers.d 不跳过）。"""
    return f"{SUDOERS_FILE_PREFIX}{validate_user_name(name)}"


# sudo_grant 记录的字段白名单（只存公开事实，不含秘密）。
SUDO_GRANT_FIELDS = ("granted", "granted_at", "granted_by",
                     "mechanism", "sudoers_file")


def validate_sudo_grant(data):
    """校验清单里一条 sudo_grant 记录（纯函数）：None 或合法 dict。"""
    if data is None:
        return None
    if not isinstance(data, dict):
        raise ValidationError("sudo_grant 记录必须是对象。")
    unknown = set(data) - set(SUDO_GRANT_FIELDS)
    if unknown:
        raise ValidationError(
            f"sudo_grant 记录含未知字段：{sorted(unknown)}")
    if data.get("granted") is not True:
        raise ValidationError("sudo_grant 记录的 granted 必须是 true。")
    return dict(data)


def validate_group_name(name):
    """校验一个用户组名（纯函数）：同用户名规则，且不在保留组里。"""
    name = validate_user_name(name, "组名")
    if name in RESERVED_GROUP_NAMES:
        raise ValidationError(
            f"拒绝创建用户组 {name}：它是保留组（"
            f"{'、'.join(RESERVED_GROUP_NAMES)}），其中 sudo / docker / "
            f"adm 是 root 等价组，airctl 永不默认往里加人。")
    return name


@dataclass
class UserGroupRecord:
    """一个用户组（User 模块的子模块，通用模型）。

    组是清单里的分组事实：成员是用户名列表（排序、去重）；组本身
    不带权限——权限来自成员各自的 UserRecord（login_allowed /
    policy）与系统侧的组成员关系（L1 建组时同步建真实 Linux 组）。
    "bots" 只是第一个组实例，不是特殊类型；任何用户都能进任何组。
    """

    name: str
    members: list = field(default_factory=list)
    created_at: str = ""
    note: str = ""

    def __post_init__(self):
        self.name = validate_group_name(self.name)
        cleaned = []
        for member in self.members or []:
            member = validate_user_name(member)
            if member not in cleaned:
                cleaned.append(member)
        self.members = sorted(cleaned)

    def as_dict(self):
        return {
            "name": self.name, "members": list(self.members),
            "created_at": self.created_at, "note": self.note,
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("用户组记录必须是对象。")
        allowed = {"name", "members", "created_at", "note"}
        unknown = set(data) - allowed
        if unknown:
            raise ValidationError(
                f"用户组记录含未知字段：{sorted(unknown)}")
        members = data.get("members", []) or []
        if not isinstance(members, list):
            raise ValidationError("用户组的 members 必须是列表。")
        return cls(name=data.get("name", ""), members=list(members),
                   created_at=data.get("created_at", "") or "",
                   note=data.get("note", "") or "")


@dataclass
class UserGroupsSection:
    """清单顶层 user_groups 段：组列表（与 ssh 段平行，各管各的事实）。

    清单里的键名是 "user_groups"。组记录只含公开信息：组名、成员
    用户名、创建时间、备注——不含密钥、私钥、密码、token。
    """

    groups: list = field(default_factory=list)  # list[UserGroupRecord]

    def as_dict(self):
        return {"groups": [g.as_dict() if isinstance(g, UserGroupRecord)
                           else dict(g) for g in self.groups]}

    @classmethod
    def from_dict(cls, data):
        if data is None:
            return cls(groups=[])
        if not isinstance(data, dict):
            raise ValidationError("清单 user_groups 段必须是对象。")
        groups = [UserGroupRecord.from_dict(item)
                  for item in data.get("groups", []) or []]
        names = [g.name for g in groups]
        if len(set(names)) != len(names):
            raise ValidationError("清单 user_groups 段里有重名组。")
        return cls(groups=groups)

    def find_group(self, name):
        for group in self.groups:
            if group.name == name:
                return group
        return None

    def groups_of_user(self, user):
        """某用户所在的所有组名（排序后）。"""
        return sorted(g.name for g in self.groups if user in g.members)


@dataclass
class UserRecord:
    """清单 ssh 段里的一个用户（User 核心的领域模型）。

    每个登录用户都有记录（设计 §3.6，全用户模型）：managed 恒为
    True——没有用户是永久“不管”的；区别只在 login_allowed 与
    policy：ops 不登录、opc 是遗留、root 最严规则。
    keys 按指纹主键，origin 见 SshKeyRecord.added_by（airctl /
    user-paste / external 是 KEY 级别的来源，不是 USER 级别的排除）。
    auth_methods 是该用户已登记的认证方式（插件名）；本期只有 "ssh"。
    """

    name: str
    uid: int = 0
    home: str = ""
    shell: str = ""
    managed: bool = False
    login_allowed: bool = True
    policy: str = ""
    keys: list = field(default_factory=list)  # list[SshKeyRecord]
    key_count: int = 0
    note: str = ""
    auth_methods: list = field(default_factory=lambda: ["ssh"])
    # Phase 20：免密 sudo 授权记录（None = 未授）。只记已授的；
    # 收回时字段清掉（历史见审计日志）。字段见 SUDO_GRANT_FIELDS。
    sudo_grant: dict | None = None

    def as_dict(self):
        result = {
            "name": self.name, "uid": self.uid, "home": self.home,
            "shell": self.shell, "managed": self.managed,
            "login_allowed": self.login_allowed, "policy": self.policy,
            "keys": [k.as_dict() if isinstance(k, SshKeyRecord)
                     else dict(k) for k in self.keys],
            "key_count": self.key_count, "note": self.note,
            "auth_methods": list(self.auth_methods),
        }
        # 只在已授时写出字段——未授用户的记录保持原样，不重写清单。
        if self.sudo_grant:
            result["sudo_grant"] = dict(self.sudo_grant)
        return result

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("用户记录必须是对象。")
        keys = [SshKeyRecord.from_dict(item)
                for item in data.get("keys", []) or []]
        methods = data.get("auth_methods", ["ssh"])
        if not isinstance(methods, list) or not methods:
            methods = ["ssh"]
        return cls(name=data.get("name", ""), uid=int(data.get("uid", 0)),
                   home=data.get("home", ""), shell=data.get("shell", ""),
                   managed=bool(data.get("managed", False)),
                   login_allowed=bool(data.get("login_allowed", True)),
                   policy=data.get("policy", "") or "", keys=keys,
                   key_count=int(data.get("key_count", len(keys))),
                   note=data.get("note", ""),
                   auth_methods=[str(m) for m in methods],
                   sudo_grant=validate_sudo_grant(
                       data.get("sudo_grant")))

    def active_keys(self):
        return [k for k in self.keys if k.status == "active"]

    def find_key(self, fingerprint):
        for key in self.keys:
            if key.fingerprint == fingerprint:
                return key
        return None


@dataclass
class UserSection:
    """清单顶层 ssh 段（与 services 平行），由 User 模块拥有。

    清单里的键名仍是 "ssh"（格式不变）；类名改成 UserSection 只说明
    归属：这是 User 模块的清单段，SSH 插件读写它的密钥内容。
    """

    users: list = field(default_factory=list)  # list[UserRecord]
    sshd: dict = field(default_factory=dict)

    def as_dict(self):
        return {
            "users": [u.as_dict() if isinstance(u, UserRecord)
                      else dict(u) for u in self.users],
            "sshd": dict(self.sshd),
        }

    @classmethod
    def from_dict(cls, data):
        if data is None:
            return cls(users=[], sshd={})
        if not isinstance(data, dict):
            raise ValidationError("清单 ssh 段必须是对象。")
        users = [UserRecord.from_dict(item)
                 for item in data.get("users", []) or []]
        sshd = data.get("sshd", {}) or {}
        if not isinstance(sshd, dict):
            raise ValidationError("清单 ssh.sshd 必须是对象。")
        return cls(users=users, sshd=dict(sshd))

    def find_user(self, name):
        for user in self.users:
            if user.name == name:
                return user
        return None

    def find_key(self, fingerprint):
        for user in self.users:
            key = user.find_key(fingerprint)
            if key is not None:
                return user, key
        return None, None


# ---------------------------------------------------------------------------
# AuthPlugin SPI：User 模块的认证插件接口（L2 定义，不依赖实现）。
# SSH 是第一个实现（plugins/ssh.py 的 SshAuthPlugin）；password /
# certificate / SSO 是将来同一接口的其他实现，本期不写空壳。
# ---------------------------------------------------------------------------

@dataclass
class AuthCredential:
    """一个认证凭证的公开信息（跨插件的通用形状）。

    SSH 插件在 SshKeyRecord 与它之间做适配：fingerprint 是主键；
    origin 与 added_by 同值（airctl / user-paste / external）；
    last_seen_* 只在有可信来源时填，否则为 None（调用方按 Q3 规则
    显示 "unknown"，不编造）。public_key 只在迁移导出时填。
    """

    fingerprint: str
    type: str = ""
    comment: str = ""
    status: str = "active"  # active | disabled | revoked
    added_by: str = "external"
    added_at: str = ""
    last_seen_at: str | None = None
    last_seen_from: str | None = None
    public_key: str = ""

    @property
    def origin(self):
        return self.added_by


@runtime_checkable
class AuthPlugin(Protocol):
    """认证插件接口：一个用户的一种登录认证方式。

    插件是 L1：这里的方法是唯一碰操作系统（authorized_keys 文件、
    sshd 配置）的认证入口；L3 只通过插件调它们，不直接拼特权请求。
    全部方法只处理公开信息：私钥、密码、token 原文永不进出。
    """

    name: str

    def list_credentials(self, ctx, user):
        """列出某用户在该插件下的凭证（live 读）。"""
        ...

    def read_key_lines(self, ctx, user):
        """读某用户 authorized_keys 全文行（种子与回滚用，公钥是公开的）。"""
        ...

    def write_key_lines(self, ctx, user, lines, backup_name):
        """全量重写某用户 authorized_keys（原子写 + 备份 + 指纹校验）。"""
        ...

    def read_sshd(self, ctx):
        """读 live sshd 生效配置（sshd -t + sshd -T，只读）。"""
        ...

    def read_drop_in(self, ctx):
        """读 airctl 的 sshd drop-in（99-airctl.conf，只读）。"""
        ...

    def read_pins(self, ctx):
        """读各 sshd_config.d/*.conf 锁定的托管设置（Q5 预检用，只读）。

        返回 {"pins": [{"file": "<文件名>", "settings": {key: value}}]}
        （字典序；含 99-airctl.conf 本身，调用方忽略它）。
        """
        ...

    def write_sshd_settings(self, ctx, settings, backup_name):
        """合并写 drop-in（sshd -t → reload → sshd -T 再校验，失败回滚）。"""
        ...


_AUTH_PLUGINS: dict = {}


def register_auth_plugin(plugin):
    """注册一个认证插件（按 plugin.name）。重复注册直接覆盖，不静默。"""
    if not isinstance(plugin, AuthPlugin):
        raise ValidationError("认证插件必须实现 AuthPlugin 接口。")
    if not getattr(plugin, "name", ""):
        raise ValidationError("认证插件必须有非空 name。")
    _AUTH_PLUGINS[plugin.name] = plugin
    return plugin


def get_auth_plugin(name="ssh"):
    """取已注册的认证插件；未注册时报错（不回落、不编造默认实现）。"""
    plugin = _AUTH_PLUGINS.get(name)
    if plugin is None:
        raise ValidationError(f"未注册的认证插件：{name}")
    return plugin


def list_auth_plugins():
    """已注册的认证插件名（排序后）。"""
    return sorted(_AUTH_PLUGINS)
