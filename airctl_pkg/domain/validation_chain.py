"""校验链（L2，Phase 16 R-11，精修行 17）：校验器注册表 + 顺序执行
+ 结构化错误。

以前校验散在三处：L3 入口各调各的 domain 函数，特权 helper 侧
各写各的 inline 检查——同一条非法输入在两边被拒的理由可能不
一样。现在只有一种写法：`run_chain(链名, 输入 dict)`，按注册
顺序跑纯校验器；第一个失败就停，报 ChainValidationError（是
ValidationError 的子类，旧的 except ValidationError 照常接住），
带 validator（哪个校验器）、reason（原始错误原文）、fix（怎么改）。

链与步骤的关系：
- 步骤（Validator）是共用的纯函数：L3 的链与 helper 的链调
  同一个步骤对象——同一条非法输入在两边被拒的 validator 与
  reason 完全一致（tests/test_phase16_p1.py::TestR11ChainParity
  守住这一点）。
- 链（CHAINS）是每条写命令的步骤顺序：L3 的 `ssh.add_key` 与
  helper 的 `ssh.authorized_keys` 是两条链，但它们共用
  `user_name` / `key_line` 步骤。
- 步骤只做纯校验（不读文件、不调系统、不碰清单/live）：需要
  上下文的检查（清单里有没有这个用户、live 里有没有这把 key、
  更早的 drop-in 锁定）仍留在调用方，链跑完之后再做。
"""
from dataclasses import dataclass

from . import ssh as ssh_domain
from .errors import ValidationError
from .validation import (
    validate_backup_name, validate_instance_name, validate_user_name)


class ChainValidationError(ValidationError):
    """校验链的结构化错误：validator + reason + fix。

    message 固定格式 `校验失败 [<validator>]：<reason>`（有 fix
    时追加 `（修正：<fix>）`），reason 是底层校验器报的原始错误
    原文——L3 与 helper 两边同一校验器报出的 reason 逐字相同。
    """

    def __init__(self, validator, reason, fix=""):
        self.validator = validator
        self.reason = reason
        self.fix = fix
        message = f"校验失败 [{validator}]：{reason}"
        if fix:
            message += f"（修正：{fix}）"
        super().__init__(message)


@dataclass(frozen=True)
class Validator:
    """一个校验步骤：名 + 纯函数 + 修正提示。

    fn(输入 dict) -> 校验后的值（或 None）；失败时抛
    ValidationError（reason 原样进 ChainValidationError）。
    """

    name: str
    fn: object
    fix: str = ""


def _step_user_name(data):
    return validate_user_name(data["user"])


def _step_public_key_line(data):
    return ssh_domain.parse_public_key_line(data["key_line"])


def _step_authorized_keys_lines(data):
    """helper 的 authorized_keys 全量行校验（纯函数）。

    行列表非空（≤64 行）；每行须是合法公钥行（可带 `# ` 禁用
    前缀、可带 options 前缀）；指纹唯一；至少一把 active。
    返回 active 指纹集合（供调用方对照）。
    """
    lines = data["keys"]
    if not isinstance(lines, list) or not lines or len(lines) > 64:
        raise ValidationError("authorized_keys 行列表无效。")
    active_fps = set()
    all_fps = []
    for line in lines:
        if not isinstance(line, str):
            raise ValidationError("authorized_keys 行必须是文本。")
        item = ssh_domain.parse_authorized_keys_line(line)
        if item is None:
            raise ValidationError(f"authorized_keys 行无效：{line[:40]}")
        disabled, info = item
        all_fps.append(info["fingerprint"])
        if not disabled:
            active_fps.add(info["fingerprint"])
    if not active_fps:
        raise ValidationError("拒绝写入没有 active 密钥的 authorized_keys。")
    if len(set(all_fps)) != len(all_fps):
        raise ValidationError("authorized_keys 里有重复指纹的密钥。")
    return active_fps


def _step_fingerprint(data, field="fingerprint"):
    value = data[field]
    if not ssh_domain.is_valid_fingerprint(value):
        raise ValidationError(f"指纹格式无效：{value}")
    return value


def _step_key_status(data):
    status = data["status"]
    if status not in ("disabled", "active", "revoked"):
        raise ValidationError(f"未知目标状态：{status}")
    return status


def _step_sshd_setting(data):
    """sshd 设置校验（L3 单条与 helper 全量共用同一个步骤）。

    data 有 "settings" dict 时是 helper 的全量写：逐条校验（值
    为 None 只校验名）；否则是 L3 的单条写：校验 (setting, value)。
    两种形状都 funnel 进 validate_sshd_setting，禁区/非托管/值
    格式的错误逐字相同。
    """
    if "settings" in data:
        settings = data["settings"]
        if (not isinstance(settings, dict) or not settings
                or len(settings) > len(ssh_domain.MANAGED_SSHD_SETTINGS)):
            raise ValidationError("sshd.config 的 settings 无效。")
        changes = {}
        for name, value in settings.items():
            if value is None:
                changes[ssh_domain.validate_sshd_setting_name(name)] = None
                continue
            if not isinstance(value, str):
                key = ssh_domain.validate_sshd_setting_name(name)
                raise ValidationError(f"sshd 设置 {key} 的值必须是文本。")
            key, canonical = ssh_domain.validate_sshd_setting(name, value)
            changes[key] = canonical
        return changes
    return ssh_domain.validate_sshd_setting(data["setting"], data["value"])


def _step_backup_name(data):
    return validate_backup_name(data["backup_name"])


def _step_instance_name(data):
    return validate_instance_name(data["name"])


def _step_group_name(data):
    return validate_user_name(data["group"], "组名")


def _step_reason(data):
    reason = data["reason"]
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ValidationError("原因必须是非空文本（≤500 字）。")
    if any(ch in reason for ch in "\x00\r\n"):
        raise ValidationError("原因不能包含换行或控制字符。")
    return reason.strip()


# -- 共用步骤（L3 链与 helper 链调同一个对象） -------------------------
USER_NAME = Validator("user_name", _step_user_name,
                      "用户名只允许小写字母、数字、下划线和连字符，"
                      "且须以字母或下划线开头。")
PUBLIC_KEY_LINE = Validator(
    "public_key_line", _step_public_key_line,
    "公钥行格式应为 `类型 base64 [注释]`，不接受 options 前缀。")
AUTHORIZED_KEYS_LINES = Validator(
    "authorized_keys_lines", _step_authorized_keys_lines,
    "每行须是合法公钥行（可带 `# ` 禁用前缀）；指纹唯一；"
    "至少一把 active。")
FINGERPRINT = Validator("fingerprint",
                        lambda d: _step_fingerprint(d, "fingerprint"),
                        "指纹格式应为 SHA256:<43 位 base64>。")
OLD_FINGERPRINT = Validator("fingerprint",
                            lambda d: _step_fingerprint(d, "old_fingerprint"),
                            "指纹格式应为 SHA256:<43 位 base64>。")
KEY_STATUS = Validator("key_status", _step_key_status,
                       "目标状态只能是 disabled / active / revoked。")
SSHD_SETTING = Validator("sshd_setting", _step_sshd_setting,
                         "只改托管设置（port / permitrootlogin / "
                         "passwordauthentication / pubkeyauthentication / "
                         "maxauthtries / logingracetime / "
                         "clientaliveinterval），值按设置格式写；"
                         "全量写时 null 表示删项。")
BACKUP_NAME = Validator(
    "backup_name", _step_backup_name,
    "备份目录名应为 <日期>-<时分秒UTC>-ssh-keys-<操作>。")
INSTANCE_NAME = Validator(
    "instance_name", _step_instance_name,
    "服务名称须为 1–64 位英文字母、数字、点、下划线或连字符，"
    "且不能以标点开头。")
GROUP_NAME = Validator(
    "group_name", _step_group_name,
    "组名只允许小写字母、数字、下划线和连字符，"
    "且须以字母或下划线开头。")
REASON = Validator(
    "reason", _step_reason,
    "原因必须是非空单行文本（≤500 字）。")


# -- 链：每条写命令的步骤顺序 -----------------------------------------
CHAINS = {
    # L3 写入口。
    "ssh.add_key": (USER_NAME, PUBLIC_KEY_LINE),
    "ssh.set_key_status": (FINGERPRINT, KEY_STATUS),
    "ssh.rotate": (USER_NAME, PUBLIC_KEY_LINE, OLD_FINGERPRINT),
    "sshd.config_set": (SSHD_SETTING,),
    "service.install": (INSTANCE_NAME,),
    "service.adopt": (INSTANCE_NAME,),
    # Phase 22：set-run-as 的纯校验（服务名、例外用户、例外组、原因）。
    # 用户/组是否存在、是不是 root，是上下文检查，留在调用方。
    "service.set_run_as": (INSTANCE_NAME, USER_NAME, GROUP_NAME, REASON),
    # Phase 23：set-no-new-privileges 的纯校验（服务名、原因）。
    # 服务是不是 root 运行，是上下文检查，留在调用方。
    "service.set_no_new_privileges": (INSTANCE_NAME, REASON),
    # 特权 helper 侧的重新校验（与 L3 共用步骤）。
    "ssh.authorized_keys": (USER_NAME, AUTHORIZED_KEYS_LINES, BACKUP_NAME),
    "sshd.config": (SSHD_SETTING, BACKUP_NAME),
}


def run_chain(chain_name, data):
    """按顺序跑一条链的全部步骤，返回 {步骤名: 校验后的值}。

    第一个失败的步骤即停，抛 ChainValidationError（validator /
    reason / fix 三个字段都在异常对象上）。未知链名直接报错，
    不静默当作空链通过。
    """
    chain = CHAINS.get(chain_name)
    if chain is None:
        raise ValidationError(f"未知校验链：{chain_name}")
    results = {}
    for step in chain:
        try:
            results[step.name] = step.fn(data)
        except ValidationError as exc:
            if isinstance(exc, ChainValidationError):
                raise
            raise ChainValidationError(
                step.name, str(exc), step.fix) from exc
    return results
