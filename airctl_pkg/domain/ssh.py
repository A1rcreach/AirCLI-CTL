"""SSH 领域模型与纯函数：用户、公钥指纹、sshd 生效配置、drift。

Phase 1 只读：解析文本、做对照，不碰 I/O、不 import platform。
Phase 2 增加写操作用的纯函数：公钥行校验、指纹计算、清单 ssh 段
模型、authorized_keys 渲染、最后-key 保护、轮换检查。
私钥、密码、token 一律不在这里出现——只处理公钥与指纹。

设计依据：docs/ARCHITECTURE-ssh-systemd.md §3。
"""
import base64
import hashlib
import re
from dataclasses import dataclass, field

from .errors import ValidationError

# airctl 托管的 sshd 设置（Phase 4 才可改；Phase 1 只读观测）。
MANAGED_SSHD_SETTINGS = (
    "port",
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "maxauthtries",
    "logingracetime",
    "clientaliveinterval",
)
# 只读观测的 sshd 设置（airctl 不改，只对照）。
OBSERVED_SSHD_SETTINGS = MANAGED_SSHD_SETTINGS + (
    "kbdinteractiveauthentication",
    "strictmodes",
    "usepam",
    "x11forwarding",
    "authorizedkeysfile",
    # Phase 7（Q3）：LogLevel 只观测、不托管——last_seen 只有在
    # LogLevel=VERBOSE 时才能从日志里算出来，否则如实报 unknown。
    "loglevel",
)

_FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=?$")
# 公钥行允许的类型（openssh authorized_keys 的 keytype 字段）。
ALLOWED_KEY_TYPES = frozenset({
    "ssh-ed25519", "ssh-rsa", "ssh-ecdsa", "ssh-dss",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "ssh-ed25519-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com",
})
# options 字段（如 from="...",command="..."）airctl 不主动创建：
# `add` 只接受裸公钥行；但发现时已存在的 options 行要原样登记、
# 原样渲染——改写时剥掉它会改变这把 key 的安全属性（例如云镜像给
# root key 加的强制 command）。见 parse_authorized_keys_key。
_KEY_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_COMMENT_RE = re.compile(r"^[^\s\x00-\x1f\x7f]+$")

KEY_STATUSES = ("active", "disabled", "revoked")
KEY_ADDED_BY = ("user-paste", "airctl", "external")

# （用户策略表与用户记录已搬到 domain/user.py：USER_POLICIES /
# user_policy / UserRecord / UserSection。SSH 插件只留密钥与 sshd
# 配置的纯函数；策略是 User 核心的，不是 SSH 插件的。）


def fingerprint_for_key_b64(key_b64):
    """按 OpenSSH 规则算 SHA256 指纹：sha256(key blob) 的 base64（去尾 =）。

    key blob 是 base64 解码后的二进制，不是公钥文本本身。
    """
    try:
        blob = base64.b64decode(key_b64, validate=True)
    except Exception as exc:
        raise ValidationError("公钥 base64 部分无效。") from exc
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def parse_public_key_line(line):
    """校验并解析一行裸公钥（`type base64 [comment]`），返回 dict。

    拒绝：多行、控制字符、options 前缀、未知类型、base64 无效、
    注释含空白或控制字符。返回的 public_key 是规范化后的单行文本
    （字段间一个空格），fingerprint 由 key blob 算出。
    """
    if not isinstance(line, str):
        raise ValidationError("公钥必须是单行文本。")
    if any(ch in line for ch in "\r\n\x00"):
        raise ValidationError("公钥不能包含换行或控制字符。")
    parts = line.strip().split()
    if len(parts) not in (2, 3):
        raise ValidationError(
            "公钥行格式应为 `类型 base64 [注释]`，不接受 options 前缀。")
    key_type, key_b64 = parts[0], parts[1]
    comment = parts[2] if len(parts) == 3 else ""
    if key_type not in ALLOWED_KEY_TYPES:
        raise ValidationError(f"不支持的公钥类型：{key_type}")
    if not _KEY_B64_RE.fullmatch(key_b64) or len(key_b64) < 20:
        raise ValidationError("公钥 base64 部分无效。")
    if comment and not _COMMENT_RE.fullmatch(comment):
        raise ValidationError("公钥注释只能是不含空白的单个 token。")
    return {
        "type": key_type,
        "key_b64": key_b64,
        "comment": comment,
        "fingerprint": fingerprint_for_key_b64(key_b64),
        "public_key": " ".join(parts),
    }


def _split_options_prefix(line):
    """拆 authorized_keys 行的 options 前缀。

    options 字段可能含带空格的引号值（如 command="echo '...';sleep 10"），
    不能按空白切分——按 keytype 定位才是可靠的：第一个“是合法 keytype、
    且下一 token 像 base64 密钥体”的位置就是 key 的起点，之前的是
    options 前缀。没有这样的位置时返回 ("", line)，调用方再按裸 key
    校验（报错仍由 parse_public_key_line 给出）。
    """
    parts = line.split()
    for i, token in enumerate(parts):
        if token in ALLOWED_KEY_TYPES and i + 1 < len(parts):
            nxt = parts[i + 1]
            if _KEY_B64_RE.fullmatch(nxt) and len(nxt) >= 20:
                if i == 0:
                    return "", line
                return " ".join(parts[:i]), " ".join(parts[i:])
    return "", line


def parse_authorized_keys_key(line):
    """解析 authorized_keys 里的一把 key 行（可带 options 前缀）。

    与 parse_public_key_line 不同：这里接受发现时已存在的 options 行
    （如云镜像给 root key 加的 no-port-forwarding / command= 限制），
    原样登记、原样渲染——改写时不剥掉别人的 options（剥掉会改变这把
    key 的安全属性）。airctl 自己加 key 仍走严格的 parse_public_key_line，
    不创建带 options 的行。
    返回 dict：parse_public_key_line 的字段 + options（前缀原文，无则 ""）；
    有 options 时 public_key 是原行全文（去首尾空白），无 options 时
    是规范化后的单行文本。
    """
    if not isinstance(line, str):
        raise ValidationError("公钥必须是单行文本。")
    stripped = line.strip()
    options, rest = _split_options_prefix(stripped)
    parsed = parse_public_key_line(rest)
    parsed["options"] = options
    if options:
        parsed["public_key"] = stripped
    return parsed


def parse_authorized_keys_line(line):
    """解析 authorized_keys 里的一行。

    返回 None（空行/纯注释行）、或 (disabled: bool, parsed dict)。
    disabled 行形如 `# <公钥行>`，原文保留在渲染时由调用方处理；
    这里只认行首恰好一个 `# ` 后跟合法公钥的行（公钥行可带 options
    前缀，见 parse_authorized_keys_key）。
    """
    if not isinstance(line, str):
        raise ValidationError("authorized_keys 行必须是文本。")
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("# "):
        try:
            return True, parse_authorized_keys_key(stripped[2:])
        except ValidationError:
            # "# " 开头的普通注释行（不是被禁用的密钥），直接跳过。
            return None
    if stripped.startswith("#"):
        return None
    return False, parse_authorized_keys_key(stripped)


def render_authorized_keys_lines(keys):
    """按清单密钥记录渲染 authorized_keys 全文行列表。

    keys: SshKeyRecord 列表（或同形 dict）。active 原样输出，
    disabled 行首加 `# `、原文保留，revoked 不输出。
    行顺序按 added_at、再按 name、再按 fingerprint 排序，保持稳定。
    用 name 而不用指纹做第二排序键：种子化时同批 key 的 added_at
    相同（取自文件 mtime），按 name 排能还原原文件的行顺序
    （aircreach-tokyo 在 muse-aircreach-ubuntu 之前），避免每次
    重写都把文件行顺序洗牌。
    """
    ordered = sorted(
        keys,
        key=lambda k: (((k.get("added_at") or ""), (k.get("name") or ""),
                        (k.get("fingerprint") or ""))
                       if isinstance(k, dict) else
                       ((k.added_at or ""), (k.name or ""),
                        (k.fingerprint or ""))))
    lines = []
    for key in ordered:
        record = key if isinstance(key, dict) else key.as_dict()
        if record["status"] == "revoked":
            continue
        if record["status"] == "disabled":
            lines.append("# " + record["public_key"])
        elif record["status"] == "active":
            lines.append(record["public_key"])
        else:
            raise ValidationError(f"未知密钥状态：{record['status']}")
    return lines


@dataclass
class SshKeyRecord:
    """清单 ssh 段里的一把密钥：只存公开信息，主键是 fingerprint。

    public_key 是公钥全文（公开的，可以存）；私钥、密码、token
    一律不存，字段都不留。
    """

    name: str
    fingerprint: str
    type: str = ""
    comment: str = ""
    public_key: str = ""
    options: str = ""  # authorized_keys 行的 options 前缀原文（无则 ""）。
    # airctl 不创建带 options 的 key；发现时已存在的 options 行原样
    # 登记、原样渲染，改写时不剥掉（见 parse_authorized_keys_key）。
    added_at: str = ""
    added_by: str = "external"  # user-paste | airctl | external
    purpose: str = ""
    status: str = "active"  # active | disabled | revoked
    expires_at: str | None = None
    last_seen_at: str | None = None
    last_seen_from: str | None = None

    def __post_init__(self):
        if not is_valid_fingerprint(self.fingerprint):
            raise ValidationError(f"指纹格式无效：{self.fingerprint}")
        if self.status not in KEY_STATUSES:
            raise ValidationError(f"未知密钥状态：{self.status}")
        if self.added_by not in KEY_ADDED_BY:
            raise ValidationError(f"未知密钥来源：{self.added_by}")
        if self.public_key:
            parsed = parse_authorized_keys_key(self.public_key)
            if parsed["fingerprint"] != self.fingerprint:
                raise ValidationError("公钥全文与指纹不符。")
            if not self.type:
                object.__setattr__(self, "type", parsed["type"])
            if not self.comment:
                object.__setattr__(self, "comment", parsed["comment"])
            if not self.options:
                object.__setattr__(self, "options", parsed["options"])

    def as_dict(self):
        return {
            "name": self.name, "fingerprint": self.fingerprint,
            "type": self.type, "comment": self.comment,
            "public_key": self.public_key, "options": self.options,
            "added_at": self.added_at,
            "added_by": self.added_by, "purpose": self.purpose,
            "status": self.status, "expires_at": self.expires_at,
            "last_seen_at": self.last_seen_at,
            "last_seen_from": self.last_seen_from,
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("密钥记录必须是对象。")
        allowed = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in allowed
                      and k in ("name", "fingerprint", "type", "comment",
                                "public_key", "options", "added_at",
                                "added_by",
                                "purpose", "status", "expires_at",
                                "last_seen_at", "last_seen_from")})


def active_fingerprints(user_record):
    """某用户 active 密钥的指纹集合（纯函数）。"""
    return {k.fingerprint for k in user_record.active_keys()}


def can_modify_key(key):
    """所有权边界（纯函数）：airctl 只改自己创建的 key。

    added_by=airctl 的 key 才能 disable / enable / revoke / rotate；
    user-paste / external 的 key 对 airctl 是只读的——只登记、只观测，
    不改文件。airctl 只负责自己创建的 key。返回 (允许, 原因)。
    """
    if key.added_by == "airctl":
        return True, ""
    return False, (
        f"拒绝：密钥 {key.name}（{key.fingerprint}）不是 airctl 创建的"
        f"（来源 {key.added_by}），airctl 只负责自己创建的 key，"
        f"不改他人密钥；如需处理，请由密钥所有者手工操作。")


def can_deactivate(user_record, fingerprint, live_fingerprints=None,
                   strict=False):
    """最后-key 保护：返回 (允许, 原因)。

    吊销/禁用一把 key 时，若它是该用户唯一一把 active key，拒绝——
    必须先有替代 key 已加进来并验证通过（rotate 的顺序保证这一点）。
    不存在的 key、非 active 的 key 也拒绝（由调用方按状态分别报错）。
    保护是 PER USER 的：只看该用户自己的 active 密钥数，别的用户
    有多少把 key 与此无关。
    strict=True（root 用，最严规则）：除最后-key 保护外，还要求
    至少一把其他 active 密钥已验证在 live 文件里（live_fingerprints
    须传入）；替代密钥只在清单里、不在 live 文件里时也拒绝——
    root 的替代密钥必须已证实在文件里，不只登记在清单里。
    """
    key = user_record.find_key(fingerprint)
    if key is None:
        return False, f"清单里没有指纹为 {fingerprint} 的密钥。"
    if key.status != "active":
        return False, f"密钥 {key.name}（{fingerprint}）当前状态是 " \
                      f"{key.status}，不是 active。"
    others = [k for k in user_record.active_keys()
              if k.fingerprint != fingerprint]
    if not others:
        return False, (
            f"拒绝：{fingerprint} 是用户 {user_record.name} 唯一一把 "
            f"active 密钥；先加一把替代密钥并验证通过，再吊销/禁用它。")
    if strict:
        live = set(live_fingerprints or ())
        verified = [k for k in others if k.fingerprint in live]
        if not verified:
            return False, (
                f"拒绝：用户 {user_record.name}（最严规则）吊销/禁用密钥"
                f"须有一把已验证在 live 文件里的替代密钥；先加替代密钥"
                f"并确认它已在 authorized_keys 里，再操作。")
    return True, ""


def check_rotate(user_record, old_fingerprint, new_parsed):
    """轮换的前置检查（纯函数）：旧 key 须 active，新 key 须不存在。

    返回 (新 key 的 SshKeyRecord 草稿字段, 错误原因或 "")。
    顺序保证由调用方执行：先加新 key 并验证，再吊销旧 key——
    加新 key 之前旧 key 仍在，任何时候不断掉唯一登录 key。
    """
    old = user_record.find_key(old_fingerprint)
    if old is None:
        return None, f"清单里没有指纹为 {old_fingerprint} 的密钥。"
    if old.status != "active":
        return None, f"旧密钥 {old.name}（{old_fingerprint}）当前状态是 " \
                     f"{old.status}，不是 active。"
    if user_record.find_key(new_parsed["fingerprint"]) is not None:
        return None, f"新密钥已在清单里（指纹 {new_parsed['fingerprint']}）。"
    return new_parsed, ""

_KEYGEN_LINE_RE = re.compile(
    r"^(\d+) (SHA256:[A-Za-z0-9+/=]+) (\S+) \((\w+)\)$"
)
_ALGO_TO_KEY_TYPE = {
    "ED25519": "ssh-ed25519",
    "RSA": "ssh-rsa",
    "ECDSA": "ssh-ecdsa",
    "ED25519-SK": "sk-ssh-ed25519@openssh.com",
    "ECDSA-SK": "sk-ecdsa-sha2-nistp256@openssh.com",
    "DSA": "ssh-dss",
}


@dataclass(frozen=True)
class SshKey:
    """一把公钥的公开信息。fingerprint 是主键；不存公钥全文以外的东西。"""

    fingerprint: str
    type: str = ""
    comment: str = ""
    status: str = "active"  # active | disabled | revoked（Phase 1 只有 active）


@dataclass
class SshUser:
    """一个登录用户及其 authorized_keys 的观测结果。"""

    name: str
    uid: int
    home: str
    shell: str
    managed: bool = False  # 是否由 airctl 管理：全用户模型下所有发现
    # 的用户都登记（见设计 §3.6）；ops 因 login_allowed=False 而不登录，
    # 但记录本身仍是托管记录。
    keys: list = field(default_factory=list)  # list[SshKey]，托管用户存指纹
    key_count: int = 0  # 文件里的 key 行数（指纹不存时只记数）
    ssh_dir_exists: bool = False
    ssh_dir_mode: int | None = None  # 应为 0o700
    authorized_keys_exists: bool = False
    authorized_keys_mode: int | None = None  # 应为 0o600
    authorized_keys_owner: str = ""
    readable: bool = False  # 本次观测是否读到了指纹
    note: str = ""  # 读不到时的原因，如“无 .ssh 目录”“无权读取”


@dataclass
class SshdConfig:
    """sshd 生效配置快照（sshd -T 的解析结果）。"""

    managed: dict = field(default_factory=dict)
    observed: dict = field(default_factory=dict)
    config_valid: bool = False  # sshd -t 是否通过
    config_hash: str = ""  # 托管项 + 配置文件 hash 的 sha256，供 drift 对照
    config_sources: list = field(default_factory=list)
    note: str = ""


def parse_passwd(text):
    """解析 /etc/passwd，返回 [(name, uid, home, shell)]。

    只返回能登录的用户：shell 不是 nologin/false 的行。uid 不过滤，
    调用方决定哪些用户进管理范围（root + uid>=1000）。
    """
    users = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _passwd, uid, _gid, _gecos, home, shell = parts[:7]
        # 不能登录的 shell：nologin / false（不论在 /usr/sbin 还是
        # /usr/bin 下，如 snap 的 snap_daemon 用 /usr/bin/false）。
        if shell.rsplit("/", 1)[-1] in ("nologin", "false"):
            continue
        try:
            uid = int(uid)
        except ValueError:
            continue
        users.append((name, uid, home, shell))
    return users


def parse_sshd_T(text):
    """解析 `sshd -T` 输出：key 全小写，后出现的值覆盖前面的。"""
    result = {}
    for line in text.splitlines():
        if not line or " " not in line:
            continue
        key, value = line.split(None, 1)
        result[key.strip().lower()] = value.strip()
    return result


def sshd_config_snapshot(effective, file_hashes=(), config_valid=True,
                         config_sources=()):
    """从 sshd -T 解析结果拼 SshdConfig，并算 config_hash。

    config_hash 是“托管项规范文本 + 各配置文件 sha256”的 sha256，
    配置文件或托管项任一变化都会变。公钥、密钥、token 不参与 hash。
    """
    managed = {k: effective.get(k, "") for k in MANAGED_SSHD_SETTINGS}
    observed = {k: effective.get(k, "") for k in OBSERVED_SSHD_SETTINGS}
    canonical = "\n".join(f"{k}={managed[k]}" for k in MANAGED_SSHD_SETTINGS)
    canonical += "\n" + "\n".join(sorted(file_hashes))
    return SshdConfig(
        managed=managed,
        observed=observed,
        config_valid=config_valid,
        config_hash=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        config_sources=list(config_sources),
    )


def parse_ssh_keygen_l(text):
    """解析 `ssh-keygen -l -f authorized_keys` 的每行输出。

    返回 SshKey 列表（指纹、类型、注释）。格式不对的行跳过，不抛错——
    一个坏行不应该让整个发现失败；调用方用 key_count 对照行数。
    """
    keys = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _KEYGEN_LINE_RE.match(line)
        if not match:
            continue
        _bits, fingerprint, comment, algo = match.groups()
        keys.append(SshKey(
            fingerprint=fingerprint,
            type=_ALGO_TO_KEY_TYPE.get(algo.upper(), "ssh-" + algo.lower()),
            comment=comment,
        ))
    return keys


def is_valid_fingerprint(value):
    return isinstance(value, str) and bool(_FINGERPRINT_RE.match(value))


# ---------------------------------------------------------------------------
# Phase 4：sshd 配置管理（托管设置校验、drop-in 渲染/解析、drift 对照）
# 纯函数：不碰 I/O。sshd 配置只通过特权 helper 的 sshd.config 写
# /etc/ssh/sshd_config.d/99-airctl.conf；本体与 60-cloudimg 不碰。
# ---------------------------------------------------------------------------

SSHD_DROP_IN_NAME = "99-airctl.conf"
SSHD_DROP_IN_PATH = "/etc/ssh/sshd_config.d/99-airctl.conf"
# 禁区设置：airctl 不碰。改 AuthorizedKeysFile / HostKey 可能把自己锁在
# 门外或改动 host 身份；其余三项见设计 §3.4(b)。禁区之外的非托管设置
# 同样拒绝（不在托管列表里），只是报错文案不同。
NO_TOUCH_SSHD_SETTINGS = (
    "authorizedkeysfile",
    "authorizedkeyscommand",
    "hostkey",
    "permittunnel",
    "permituserenvironment",
)
# sshd -T 的小写 key → 配置文件里的显示名。
_SSHD_DISPLAY_NAMES = {
    "port": "Port",
    "permitrootlogin": "PermitRootLogin",
    "passwordauthentication": "PasswordAuthentication",
    "pubkeyauthentication": "PubkeyAuthentication",
    "maxauthtries": "MaxAuthTries",
    "logingracetime": "LoginGraceTime",
    "clientaliveinterval": "ClientAliveInterval",
}
# 清单 sshd 快照（下划线命名）→ sshd -T 的小写 key。
_MANIFEST_SSHD_KEY_MAP = {
    "port": "port",
    "permit_root_login": "permitrootlogin",
    "password_authentication": "passwordauthentication",
    "pubkey_authentication": "pubkeyauthentication",
    "max_auth_tries": "maxauthtries",
    "login_grace_time": "logingracetime",
    "client_alive_interval": "clientaliveinterval",
}
_PERMIT_ROOT_LOGIN_VALUES = (
    "yes", "prohibit-password", "forced-commands-only", "no",
    "without-password",
)
_SSHD_INT_RE = re.compile(r"^\d+$")
_SSHD_MINUTES_RE = re.compile(r"^(\d+)[mM]$")


def normalize_sshd_setting_name(name):
    """设置名归一化：大小写、空格、下划线、连字符都不敏感。

    `PermitRootLogin` / `permitrootlogin` / `permit_root_login` 都是
    同一个设置。返回小写无分隔符形式；不是字符串时报错。
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("sshd 设置名必须是文本。")
    return re.sub(r"[^a-z0-9]", "", name.strip().lower())


def validate_sshd_setting_name(name):
    """只校验 sshd 设置名（禁区 / 非托管），返回小写 key。

    从 validate_sshd_setting 抽出来：校验链的 sshd_settings 步
    对 value=None（从 drop-in 删项）的设置也只用校验名，不校验值。
    """
    key = normalize_sshd_setting_name(name)
    if key in NO_TOUCH_SSHD_SETTINGS:
        raise ValidationError(
            f"拒绝：{key} 是禁区设置，airctl 不碰它（改动可能把自己锁在"
            f"门外或改动 host 身份）。")
    if key not in MANAGED_SSHD_SETTINGS:
        raise ValidationError(
            f"拒绝：{key} 不在 airctl 托管设置列表里 "
            f"（{', '.join(MANAGED_SSHD_SETTINGS)}），只读观测，不改。")
    return key


def validate_sshd_setting(name, value):
    """校验一个 sshd 设置，返回 (小写 key, 规范化后的值字符串)。

    禁区设置与非托管设置一律拒绝（domain 层第一道防线；root 侧
    sshd.config 还会再校验一次）。值按设置分别校验，见各分支。
    注意：LoginGraceTime 的 "Nm" 形式规范化为秒数字符串，与
    `sshd -T` 输出的秒数直接可比。
    """
    key = validate_sshd_setting_name(name)
    if not isinstance(value, str):
        raise ValidationError(f"sshd 设置 {key} 的值必须是文本。")
    raw = value.strip()
    if key == "port":
        if not _SSHD_INT_RE.fullmatch(raw) or not 1 <= int(raw) <= 65535:
            raise ValidationError("Port 必须是 1-65535 的整数。")
        return key, str(int(raw))
    if key == "permitrootlogin":
        lowered = raw.lower()
        if lowered not in _PERMIT_ROOT_LOGIN_VALUES:
            raise ValidationError(
                "PermitRootLogin 必须是 yes / prohibit-password / "
                "forced-commands-only / no / without-password 之一。")
        return key, lowered
    if key in ("passwordauthentication", "pubkeyauthentication"):
        lowered = raw.lower()
        if lowered not in ("yes", "no"):
            raise ValidationError(f"{key} 必须是 yes 或 no。")
        return key, lowered
    if key == "maxauthtries":
        if not _SSHD_INT_RE.fullmatch(raw) or not 1 <= int(raw) <= 10:
            raise ValidationError("MaxAuthTries 必须是 1-10 的整数。")
        return key, str(int(raw))
    if key == "logingracetime":
        minutes = _SSHD_MINUTES_RE.fullmatch(raw)
        if minutes:
            total = int(minutes.group(1)) * 60
            if not 60 <= total <= 86400:
                raise ValidationError(
                    "LoginGraceTime 的分钟形式必须是 1-1440 分钟。")
            return key, str(total)
        if not _SSHD_INT_RE.fullmatch(raw) or not 0 <= int(raw) <= 86400:
            raise ValidationError(
                "LoginGraceTime 必须是秒数（0-86400）或 Nm 分钟形式。")
        return key, str(int(raw))
    if key == "clientaliveinterval":
        if not _SSHD_INT_RE.fullmatch(raw) or not 0 <= int(raw) <= 86400:
            raise ValidationError(
                "ClientAliveInterval 必须是 0-86400 的整数（秒）。")
        return key, str(int(raw))
    raise ValidationError(f"未知托管设置：{key}")


def render_sshd_drop_in(settings):
    """把托管设置渲染成 99-airctl.conf 全文（纯函数）。

    settings: {小写 key: 值字符串}。按键排序，一行一个
    "DisplayName value"，头部注明 airctl 托管、不要手工改。
    空 dict 渲染出只有注释头的文本——调用方用空表示“删 drop-in”，
    不写空文件。
    """
    validated = {}
    for name, value in dict(settings).items():
        key, canonical = validate_sshd_setting(name, value)
        if key in validated:
            raise ValidationError(f"托管设置重复：{key}")
        validated[key] = canonical
    lines = [
        "# airctl 托管的 sshd 配置（99-airctl.conf）。",
        "# 由 `airctl ssh config set` 生成；不要手工改，手工改动会被下一次",
        "# set 覆盖。只含托管设置；禁区设置（AuthorizedKeysFile / HostKey",
        "# 等）与只读观测项不在这里。",
    ]
    for key in sorted(validated):
        lines.append(f"{_SSHD_DISPLAY_NAMES[key]} {validated[key]}")
    return "\n".join(lines) + "\n"


def parse_sshd_drop_in(text):
    """解析 drop-in 文本，返回 {小写 key: 规范化值}。

    跳过空行与 # 注释行；每行必须是 `设置 值`，设置必须在托管列表
    里（禁区/未知设置直接报错，不静默跳过——这个文件只应由 airctl
    写，出现别的东西说明有人手工改过，要明说）；重复设置报错。
    """
    if not isinstance(text, str):
        raise ValidationError("drop-in 内容必须是文本。")
    settings = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            raise ValidationError(f"drop-in 行格式无效：{line!r}")
        key, canonical = validate_sshd_setting(parts[0], parts[1])
        if key in settings:
            raise ValidationError(f"drop-in 里托管设置重复：{key}")
        settings[key] = canonical
    return settings


def merge_sshd_drop_in_settings(current, changes):
    """把一组改动合并进现有 drop-in 设置（纯函数）。

    changes: {设置名: 值字符串 | None}，None 表示从 drop-in 里删掉
    这一项（回滚到“该设置不在 drop-in 里”的状态，不是设回旧生效
    值——旧生效值可能来自主配置或默认值）。返回合并后的 dict。
    """
    merged = dict(current)
    for name, value in dict(changes).items():
        key = normalize_sshd_setting_name(name)
        if key in NO_TOUCH_SSHD_SETTINGS or key not in MANAGED_SSHD_SETTINGS:
            # 复用同一校验入口，报错文案与 set 一致。
            validate_sshd_setting(name, "" if value is None else value)
        if value is None:
            merged.pop(key, None)
        else:
            _key, canonical = validate_sshd_setting(name, value)
            merged[key] = canonical
    # 全量再校验一次：合并结果必须整体合法。
    for key, value in merged.items():
        validate_sshd_setting(key, value)
    return merged


def _manifest_sshd_value_to_text(manifest_key, value):
    """清单 sshd 快照的值 → 与 sshd -T 可比的文本。"""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return ""
    return str(value).strip().lower()


def manifest_sshd_snapshot(managed, config_hash, config_sources,
                           last_checked_at):
    """从 sshd -T 的托管项拼清单 sshd 快照的 flat dict（纯函数）。

    数值项存 int（与 Phase 1 种子化的 port 写法一致），布尔项存
    bool，config_hash / config_source / last_checked_at 照抄。
    """
    def _int(key, default=0):
        try:
            return int(str(managed.get(key, "")).strip())
        except (TypeError, ValueError):
            return default

    return {
        "port": _int("port", 22),
        "permit_root_login": str(managed.get("permitrootlogin", "")),
        "password_authentication":
            str(managed.get("passwordauthentication", "")).lower() == "yes",
        "pubkey_authentication":
            str(managed.get("pubkeyauthentication", "")).lower() == "yes",
        "max_auth_tries": _int("maxauthtries", 0),
        "login_grace_time": _int("logingracetime", 0),
        "client_alive_interval": _int("clientaliveinterval", 0),
        "config_source": " + ".join(config_sources or []),
        "config_hash": config_hash or "",
        "last_checked_at": last_checked_at or "",
    }


def diff_sshd_config(manifest_sshd, live_managed, live_config_hash):
    """对照清单 sshd 快照与 live 生效配置，报 sshd_config_changed。

    manifest_sshd: 清单 ssh.sshd 的 flat dict（Phase 1 种子化只写了
    port / permit_root_login / password_authentication /
    pubkey_authentication 四项 + config_hash；Phase 4 起补齐其余三
    项）。只对照清单里有的项：缺失的项不下结论（不编造 drift）。
    config_hash 覆盖全部 7 项托管值 + 各配置文件 hash，任一变化都
    会变，所以 hash 不一致本身就是一条 drift 原因。
    返回 DriftItem 列表（0 或 1 项）。
    """
    from .observed import DriftItem

    if not isinstance(manifest_sshd, dict) or not manifest_sshd:
        return []
    reasons = []
    for manifest_key, live_key in _MANIFEST_SSHD_KEY_MAP.items():
        if manifest_key not in manifest_sshd:
            continue
        expected = _manifest_sshd_value_to_text(
            manifest_key, manifest_sshd[manifest_key])
        if not expected:
            continue
        live = str(live_managed.get(live_key, "")).strip().lower()
        if live != expected:
            reasons.append(
                f"{manifest_key} 清单期望 {expected}，live 生效 {live or '（未读到）'}")
    manifest_hash = manifest_sshd.get("config_hash") or ""
    if manifest_hash and live_config_hash and manifest_hash != live_config_hash:
        reasons.append("配置 hash 与清单快照不一致（托管值或配置文件有变化）")
    if not reasons:
        return []
    return [DriftItem("sshd_config_changed", "warn", "sshd",
                      "sshd 生效配置与清单快照不一致：" + "；".join(reasons) + "。")]


def diff_ssh(users, expected):
    """对照发现的用户/密钥与清单期望（Phase 2 的 ssh 段）。

    expected: {用户名: {指纹: 状态}} 或 {用户名: {指纹, ...}}（后者
    视为全部 active，兼容 Phase 1 的测试调用）。空 dict 表示清单里
    还没有 ssh 段，此时只报权限 drift，不报 key 的增减——没有期望值
    就不对 key 下结论，不编造 drift。
    disabled 的 key 在文件里是注释行，ssh-keygen 读不到，故不报
    missing；revoked 的 key 已从文件移除，也不报 missing。
    返回 DriftItem 列表（kind 见设计 §3.3）。
    """
    from .observed import DriftItem

    drift = []
    for user in users:
        if user.authorized_keys_exists:
            if user.ssh_dir_mode is not None and user.ssh_dir_mode != 0o700:
                drift.append(DriftItem(
                    "ssh_perms", "error" if user.managed else "warn", user.name,
                    f"用户 {user.name} 的 .ssh 目录权限是 "
                    f"{user.ssh_dir_mode:03o}，应为 0700。"))
            if (user.authorized_keys_mode is not None
                    and user.authorized_keys_mode != 0o600):
                drift.append(DriftItem(
                    "ssh_perms", "error" if user.managed else "warn", user.name,
                    f"用户 {user.name} 的 authorized_keys 权限是 "
                    f"{user.authorized_keys_mode:03o}，应为 0600。"))
        if not expected:
            continue
        raw = expected.get(user.name, {})
        if isinstance(raw, dict):
            statuses = dict(raw)
        else:
            statuses = {fp: "active" for fp in raw}
        wanted_active = {fp for fp, st in statuses.items()
                         if st == "active"}
        wanted_known = {fp for fp, st in statuses.items()
                        if st in ("active", "disabled")}
        found = {key.fingerprint for key in user.keys}
        for fingerprint in sorted(found - wanted_known):
            drift.append(DriftItem(
                "unregistered_key", "warn", user.name,
                f"用户 {user.name} 的 authorized_keys 里有一把清单没有的密钥 "
                f"（指纹 {fingerprint}）。"))
        for fingerprint in sorted(wanted_active - found):
            drift.append(DriftItem(
                "missing_key", "error", user.name,
                f"清单登记用户 {user.name} 的密钥（指纹 {fingerprint}）"
                f"不在 authorized_keys 里。"))
    return drift


# ---------------------------------------------------------------------------
# Phase 7：Q5 改前锁定检测 与 Q3 密钥信息（纯函数）
# ---------------------------------------------------------------------------

def parse_sshd_conf_pinned(text):
    """宽松解析一份 sshd 配置文件，只提取托管设置（Q5 预检用）。

    与 parse_sshd_drop_in 不同：这里解析的是别人的文件
    （如 60-cloudimg-settings.conf），非托管行直接忽略、不报错；
    格式不对的行跳过（不让一个坏行挡住整个预检——sshd -t 仍是
    最终校验）。同一设置出现多次时第一次生效（sshd 的规则：先出现
    的值获胜），只记第一次。返回 {小写 key: 规范化值}。
    """
    if not isinstance(text, str):
        raise ValidationError("sshd 配置内容必须是文本。")
    pinned = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        try:
            key = normalize_sshd_setting_name(parts[0])
        except ValidationError:
            continue
        if key not in MANAGED_SSHD_SETTINGS or key in pinned:
            continue
        try:
            _key, canonical = validate_sshd_setting(parts[0], parts[1])
        except ValidationError:
            continue
        pinned[key] = canonical
    return pinned


def find_pinning_file(pins, setting, canonical=None):
    """在按字典序排列的 pins 里找第一个锁定了某设置的配置文件。

    pins: [{"file": "<文件名>", "settings": {key: value}}]（字典序）。
    setting: 设置名（归一化后比较）。canonical 不为空时只认“锁定值
    与目标值不同”的文件（锁定为同一值不算冲突，由调用方另行提示）。
    99-airctl.conf 是 airctl 自己的 drop-in，不是“锁定方”，跳过。
    返回 (文件名, 锁定值)，没锁定时返回 None。
    """
    key = normalize_sshd_setting_name(setting)
    for entry in pins or []:
        filename = entry.get("file", "")
        if filename == SSHD_DROP_IN_NAME:
            continue
        settings = entry.get("settings") or {}
        if key not in settings:
            continue
        if canonical is not None and settings[key] == canonical:
            continue
        return filename, settings[key]
    return None


def key_info_display(key, loglevel=None):
    """一把密钥的信息字段（Q3）：added_at / origin / status / last_seen。

    key: SshKeyRecord 或同形 dict。last_seen 只在有可信来源时填：
    记录里没有 last_seen_at 时不编造——sshd LogLevel 不是 VERBOSE
    时 sshd 根本不记“哪把 key 在何时登录过”，显示 unknown 并说明
    原因；本期不改 LogLevel（改它会放大日志量，另案决定）。
    返回 dict：{"added_at", "origin", "status", "last_seen"}，
    全部是展示用文本（公钥全文不在这里出现）。
    """
    record = key if isinstance(key, dict) else key.as_dict()
    last_seen_at = record.get("last_seen_at")
    last_seen_from = record.get("last_seen_from")
    if last_seen_at:
        if last_seen_from:
            last_seen = f"{last_seen_at}（来自 {last_seen_from}）"
        else:
            last_seen = str(last_seen_at)
    elif loglevel is not None and str(loglevel).strip().lower() != "verbose":
        last_seen = "unknown（sshd LogLevel 不是 VERBOSE）"
    else:
        last_seen = "unknown（无登录记录）"
    return {
        "added_at": record.get("added_at") or "未记录",
        "origin": record.get("added_by") or "external",
        "status": record.get("status") or "active",
        "last_seen": last_seen,
    }


def assert_key_matches_fingerprint(key_line, fingerprint):
    """公钥行（可带 options）的指纹必须等于 fingerprint，否则拒绝。

    用于“按指纹启用清单里的旧 key”：清单是 ops 可写的，写回前先确认
    清单里的公钥文本确实就是命令行指定的那把。
    """
    parsed = parse_authorized_keys_key(key_line)
    if parsed["fingerprint"] != fingerprint:
        raise ValidationError(
            f"清单里的公钥文本与指纹 {fingerprint} 不符（实为 "
            f"{parsed['fingerprint']}），拒绝写回；清单可能被篡改。")
    return parsed
