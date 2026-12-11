"""请求 schema（broker 内部，L1；纯逻辑）。

每个 action 一份 schema：精确的字段集合（多一个、少一个都拒绝）、
每个字段的类型与格式。校验发生在授权与任何系统调用之前；handler
只会拿到校验后的 payload。

schema 里没有、也不允许出现任何“授权断言”字段（confirm_*、
approved、run_as 批准记录……）：授权只看内核给的身份与 root 独占
状态目录里的记录，payload 永远不能授权。
"""
import re

from ..domain import validation as v
from ..domain.errors import ValidationError

_ADOPT_BACKUP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}-\d{6}-systemd-adopt-[a-z0-9-]+")
_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service")
_DOCKER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_SINCE_RE = re.compile(r"\d+ (minutes?|hours?) ago")
_REASON_MAX = 500


class Field:
    def check(self, value, where):  # pragma: no cover - 接口
        raise NotImplementedError


class Str(Field):
    def __init__(self, pattern=None, *, max_len=4096, validator=None,
                 allow_empty=False):
        self.pattern = re.compile(pattern) if isinstance(pattern, str) else pattern
        self.max_len = max_len
        self.validator = validator
        self.allow_empty = allow_empty

    def check(self, value, where):
        if not isinstance(value, str):
            raise ValidationError(f"{where} 必须是字符串。")
        if not value and not self.allow_empty:
            raise ValidationError(f"{where} 不能为空。")
        if len(value) > self.max_len or "\x00" in value:
            raise ValidationError(f"{where} 过长或含 NUL。")
        if self.pattern is not None and not self.pattern.fullmatch(value):
            raise ValidationError(f"{where} 格式无效。")
        if self.validator is not None:
            value = self.validator(value)
        return value


class Text(Str):
    """单行人类文本（原因等）：不含控制字符。"""
    def __init__(self, max_len=_REASON_MAX):
        super().__init__(max_len=max_len)

    def check(self, value, where):
        value = super().check(value, where)
        if any(ord(ch) < 0x20 for ch in value):
            raise ValidationError(f"{where} 不能含控制字符。")
        return value


class Int(Field):
    def __init__(self, lo, hi):
        self.lo, self.hi = lo, hi

    def check(self, value, where):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not self.lo <= value <= self.hi:
            raise ValidationError(f"{where} 必须是 {self.lo}..{self.hi} 的整数。")
        return value


class Bool(Field):
    def check(self, value, where):
        if not isinstance(value, bool):
            raise ValidationError(f"{where} 必须是布尔值。")
        return value


class Nullable(Field):
    def __init__(self, inner):
        self.inner = inner

    def check(self, value, where):
        return None if value is None else self.inner.check(value, where)


class ListOf(Field):
    def __init__(self, inner, *, max_items=256, min_items=0):
        self.inner, self.max_items, self.min_items = inner, max_items, min_items

    def check(self, value, where):
        if not isinstance(value, list) or not \
                self.min_items <= len(value) <= self.max_items:
            raise ValidationError(
                f"{where} 必须是 {self.min_items}..{self.max_items} 项的数组。")
        return [self.inner.check(item, f"{where}[{i}]")
                for i, item in enumerate(value)]


class MapOf(Field):
    def __init__(self, key, value, *, max_items=64):
        self.key, self.value, self.max_items = key, value, max_items

    def check(self, value, where):
        if not isinstance(value, dict) or len(value) > self.max_items:
            raise ValidationError(f"{where} 必须是对象（≤{self.max_items} 项）。")
        return {self.key.check(k, f"{where} 的键"): self.value.check(item, f"{where}[{k}]")
                for k, item in value.items()}


class JsonObject(Field):
    """结构由 handler 用领域构造器（如 ServiceSpec.from_dict）再严格校验；
    这里只限大小与深度。"""
    def __init__(self, max_depth=6):
        self.max_depth = max_depth

    def check(self, value, where):
        if not isinstance(value, dict):
            raise ValidationError(f"{where} 必须是对象。")

        def depth(obj, level):
            if level > self.max_depth:
                raise ValidationError(f"{where} 嵌套过深。")
            if isinstance(obj, dict):
                for key, item in obj.items():
                    if not isinstance(key, str):
                        raise ValidationError(f"{where} 的键必须是字符串。")
                    depth(item, level + 1)
            elif isinstance(obj, list):
                for item in obj:
                    depth(item, level + 1)
        depth(value, 0)
        return value


class Schema:
    def __init__(self, **fields):
        self.fields = fields

    def validate(self, action, payload):
        if not isinstance(payload, dict):
            raise ValidationError(f"{action} 的 payload 必须是对象。")
        expected = set(self.fields)
        got = set(payload)
        if got != expected:
            extra = sorted(got - expected)
            missing = sorted(expected - got)
            raise ValidationError(
                f"{action} 请求字段不符：多余 {extra}，缺少 {missing}。")
        return {name: field.check(payload[name], f"{action}.{name}")
                for name, field in self.fields.items()}


USER = Str(max_len=32, validator=v.validate_user_name)
GROUP = Str(max_len=32, validator=lambda s: v.validate_user_name(s, "组名"))
INSTANCE = Str(max_len=64, validator=v.validate_instance_name)
BACKUP = Str(max_len=128, validator=v.validate_backup_name)
ADOPT_BACKUP = Str(_ADOPT_BACKUP_RE, max_len=128)
UNIT = Str(_UNIT_RE, max_len=72)
REL_PATH = Str(max_len=1024,
               validator=lambda s: v.validate_relative_path(s, allow_dot=True))
KEY_LINE = Str(max_len=16384)
FINGERPRINT = Str(r"SHA256:[A-Za-z0-9+/]{43}", max_len=50)
JOB_MODE = Str(r"replace|fail")
SHELL = Str(r"/bin/bash|/usr/sbin/nologin")
COMMENT = Nullable(Str(r"[^\s]{1,64}", max_len=64))
REASON = Text()

SCHEMAS = {
    "fs.ensure_dirs": Schema(paths=ListOf(REL_PATH, max_items=64, min_items=1)),
    "fs.normalize_tree": Schema(path=REL_PATH),
    "apt.install": Schema(package=Str(max_len=128, validator=v.validate_apt_package)),
    "net.listen": Schema(),
    "docker.list_containers": Schema(),
    "docker.inspect_container": Schema(name=Str(_DOCKER_NAME_RE, max_len=128)),
    "sshd.test": Schema(),
    "sshd.read_config": Schema(),
    "sshd.pins": Schema(),
    "sshd.reload": Schema(),
    "sshd.config": Schema(settings=MapOf(Str(r"[A-Za-z]{1,64}"),
                                         Nullable(Str(max_len=256))),
                          backup_name=BACKUP),
    "ssh.read_keys": Schema(user=USER),
    "ssh.read_authorized_keys": Schema(user=USER),
    # add/remove 声明本次 active 指纹集合的变化；broker 核对
    # “新文件 active 集合 == live active − remove + add”，多出来的任何
    # 一把（例如被篡改的清单里混进来的）都会被拒绝。
    "ssh.authorized_keys": Schema(user=USER,
                                  keys=ListOf(KEY_LINE, max_items=256),
                                  add=ListOf(FINGERPRINT, max_items=8),
                                  remove=ListOf(FINGERPRINT, max_items=8),
                                  backup_name=BACKUP),
    "ssh.generate_key": Schema(name=USER, backup_name=BACKUP, comment=COMMENT),
    "ssh.cleanup_staged_key": Schema(name=USER, backup_name=BACKUP),
    "user.create": Schema(name=USER, shell=SHELL),
    "user.delete": Schema(name=USER),
    "user.set_shell": Schema(name=USER, shell=SHELL),
    "user.grant_sudo": Schema(name=USER),
    "user.revoke_sudo": Schema(name=USER),
    "group.create": Schema(name=GROUP),
    "group.delete": Schema(name=GROUP),
    "group.add_member": Schema(group=GROUP, user=USER),
    "group.remove_member": Schema(group=GROUP, user=USER),
    "systemd.install": Schema(spec=JsonObject()),
    "systemd.start": Schema(name=INSTANCE, mode=JOB_MODE),
    "systemd.stop": Schema(name=INSTANCE, mode=JOB_MODE),
    "systemd.restart": Schema(name=INSTANCE, mode=JOB_MODE),
    "systemd.status": Schema(name=INSTANCE),
    "systemd.remove": Schema(name=INSTANCE),
    "systemd.disable": Schema(name=INSTANCE),
    "systemd.logs": Schema(name=INSTANCE, lines=Int(1, 200),
                           since=Nullable(Str(_SINCE_RE, max_len=32))),
    "systemd.show_unit": Schema(unit=UNIT),
    "systemd.unit_hash": Schema(unit=UNIT),
    "systemd.read_unit": Schema(unit=UNIT),
    "systemd.remove_external": Schema(unit=UNIT, backup_name=ADOPT_BACKUP),
    "systemd.restore_external": Schema(unit=UNIT, backup_name=ADOPT_BACKUP,
                                       start=Bool()),
    # 批准绑定到完整的渲染规格（ExecStart/目录/环境的 sha256）：之后
    # 任何人（包括管理员自己的 ops 子进程读到被改过的清单）想用别的
    # 命令行以该身份安装，都会因 digest 不符被拒。
    "policy.approve_run_as": Schema(service=INSTANCE, spec=JsonObject(),
                                    reason=REASON),
    "policy.revoke_run_as": Schema(service=INSTANCE),
    "policy.approve_sandbox": Schema(service=INSTANCE, reason=REASON),
    "policy.revoke_sandbox": Schema(service=INSTANCE),
    "policy.show": Schema(service=INSTANCE),
    "broker.whoami": Schema(),
    "broker.audit_verify": Schema(),
}


def validate(action, payload):
    schema = SCHEMAS.get(action)
    if schema is None:
        raise ValidationError(f"未知 action：{action!r}")
    return schema.validate(action, payload)
