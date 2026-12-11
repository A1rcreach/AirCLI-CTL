"""PAM `su` 限制的纯函数：解析与校验 /etc/pam.d/su，不碰 I/O、不 import platform。

Phase 21：ops 不能 su 到 root。机制是 /etc/pam.d/su 里的一行：

    auth       required   pam_wheel.so group=sudo

放在 `auth sufficient pam_rootok.so` 之后、`@include common-auth`
之前。效果：只有 sudo 组成员才能走到密码校验；ops 不在 sudo 组，
连密码都不问就直接被拒（"su: Permission denied"）；root 本人走
pam_rootok 不受影响；ubuntu 在 sudo 组，走完 pam_wheel 后照常到
密码校验（不知道 root 密码仍进不去）。

这只是校验与渲染逻辑：写文件本身是 Phase 21 的一次直接改动
（见 docs/architecture/history/phase-21-ops-no-su-root.md），
不是 airctl 托管的写操作；这个模块用来让测试与日后的
`airctl status` / `airctl audit` 能用同一份逻辑判定配置文件
是否合规，不各自手写解析。
"""
import re

from .errors import ValidationError

# Phase 21 在 /etc/pam.d/su 里加的唯一一行（直接改动，见历史文档）。
WHEEL_LINE = "auth       required   pam_wheel.so group=sudo"
# 锚点：root 走 su 不输密码，pam_wheel 必须放在它之后。
ROOTOK_LINE = "auth       sufficient pam_rootok.so"
# pam_wheel 限制的组：Ubuntu 没有 wheel 组，用 sudo 组。
WHEEL_GROUP = "sudo"

_WHEEL_RE = re.compile(
    r"^auth\s+required\s+pam_wheel\.so(?:\s+.*)?\bgroup=(\S+)"
)
_ROOTOK_RE = re.compile(r"^auth\s+sufficient\s+pam_rootok\.so\s*$")
_INCLUDE_RE = re.compile(r"^@include\s+common-auth\s*$")


def _active_lines(content):
    """去掉空行与注释行，返回 (行号, 去首尾空白后的内容)。"""
    out = []
    for i, raw in enumerate(content.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append((i, line))
    return out


def restriction_status(content):
    """判定一份 su 配置的限制状态（纯函数，只读）。

    返回 dict：present（有限制行）、group（限制的组名或 None）、
    rootok_present、order_ok（rootok 在前、限制行在其后、
    且限制行在 common-auth 引入之前）、wheel_line_no。
    """
    active = _active_lines(content)
    rootok_no = None
    wheel_no = None
    wheel_group = None
    include_no = None
    for i, line in active:
        if rootok_no is None and _ROOTOK_RE.match(line):
            rootok_no = i
        m = _WHEEL_RE.match(line)
        if wheel_no is None and m:
            wheel_no = i
            wheel_group = m.group(1)
        if include_no is None and _INCLUDE_RE.match(line):
            include_no = i
    order_ok = (
        rootok_no is not None
        and wheel_no is not None
        and rootok_no < wheel_no
        and (include_no is None or wheel_no < include_no)
    )
    return {
        "present": wheel_no is not None,
        "group": wheel_group,
        "rootok_present": rootok_no is not None,
        "order_ok": order_ok,
        "wheel_line_no": wheel_no,
        "rootok_line_no": rootok_no,
    }


def validate_su_config(content):
    """校验一份 su 配置：返回问题列表，空列表表示合规。"""
    st = restriction_status(content)
    problems = []
    if not st["rootok_present"]:
        problems.append("缺少 auth sufficient pam_rootok.so（root 走 su 会被影响）")
    if not st["present"]:
        problems.append("缺少 pam_wheel.so 限制行：任何用户都能尝试 su 到 root")
    elif st["group"] != WHEEL_GROUP:
        problems.append(
            f"pam_wheel.so 限制的组是 {st['group']}，不是 {WHEEL_GROUP}"
        )
    elif not st["order_ok"]:
        problems.append(
            "pam_wheel.so 行位置不对：必须在 pam_rootok.so 之后、"
            "@include common-auth 之前"
        )
    return problems


def ensure_restriction(content):
    """在配置里补上 pam_wheel 限制行（幂等，纯函数）。

    已有合规限制行时原样返回；已有 pam_wheel 行但组不对时拒绝
    （不静默改写别人的规则）；找不到 pam_rootok.so 锚点时拒绝。
    """
    st = restriction_status(content)
    if st["present"]:
        if st["group"] != WHEEL_GROUP:
            raise ValidationError(
                f"su 已有限制行，但组是 {st['group']}，不是 {WHEEL_GROUP}："
                "请人工确认，不要静默改写"
            )
        if not st["order_ok"]:
            raise ValidationError(
                "su 已有 pam_wheel.so 行，但位置不对：请人工确认，不要静默改写"
            )
        return content
    lines = content.splitlines(keepends=True)
    out = []
    inserted = False
    for raw in lines:
        out.append(raw)
        if not inserted and raw.strip() == ROOTOK_LINE:
            out.append(WHEEL_LINE + "\n")
            inserted = True
    if not inserted:
        raise ValidationError(
            "找不到 auth sufficient pam_rootok.so 锚点："
            "拒绝改写一份结构不认识的 /etc/pam.d/su"
        )
    return "".join(out)


def may_su_to_root(is_root, groups):
    """按 Phase 21 的规则判定一个调用方能不能 su 到 root。

    root 本人走 pam_rootok，不受限；其他用户只有在 sudo 组里
    才能走到密码校验（密码本身还要对才行，这里只判定能不能
    走到那一步）。groups 是调用方的组名集合。
    """
    if is_root:
        return True
    return WHEEL_GROUP in set(groups or ())
