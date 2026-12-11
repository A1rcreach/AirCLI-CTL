"""账户库查询（broker 内部，L1）：pwd/grp 之外的 shadow 状态。

Python 3.13 移除了 spwd；这里直接以 root 读 /etc/shadow（fd 安全，
只取目标账户那一行的密码字段），只回答“密码是否锁定”。
"""
from ..domain.errors import ValidationError
from . import safefs

SHADOW_PATH = "/etc/shadow"


def parse_shadow_password(text, name):
    """返回 name 的密码字段；没有记录返回 None。"""
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 2 and fields[0] == name:
            return fields[1]
    return None


def shadow_password(name, path=SHADOW_PATH):
    directory, leaf = safefs.open_parent(path)
    with directory:
        data = directory.read_bytes(leaf, max_size=8 * 1024 * 1024)
    return parse_shadow_password(data.decode("utf-8", errors="replace"), name)


def password_locked(name, path=SHADOW_PATH):
    field = shadow_password(name, path)
    if field is None:
        raise ValidationError(f"用户 {name} 没有 shadow 记录。")
    return field.startswith("!") or field.startswith("*")
