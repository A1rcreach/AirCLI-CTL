"""最小 RBAC（L2，Phase 16 R-09，精修行 4）：纯函数 + 静态规则表。

只回答一个问题：这个 actor 能不能对这个对象做这个操作。
不读文件、不调系统、不认任何调用方的口头保证——输入只有
(actor, action, subject, assertions) 四项。

Actor 从特权 helper 进程的环境来：sudo 会把调用方记在
`SUDO_USER` 里（生产上是 ops）；没有 `SUDO_USER` 就是直接以
root 运行，actor 记为 "system"（本机 root 可信）。未知 actor
不匹配任何 ALLOW 规则 → 默认拒绝（fail-closed）。

规则分两类（按顺序查）：
- REQUIRE：命中（action, subject）却缺断言 → 拒绝。`--confirm-root`
  收敛成一条：subject=root 的 `ssh.authorized_keys` 写必须带
  `confirm_root` 断言——以前各命令自己加的特例（set_key_status /
  rotate_key 的 L3 检查）还在，RBAC 是特权边界上的第二道、也是
  最后一道：L3 漏了一个调用方，这里照样拦住。
- ALLOW：(actor, action, subject)，支持 "*" 通配。没有一条命中 →
  默认拒绝。ops 能调全部特权动作（action allowlist 之内）；system
  全允许。

注意：REQUIRE 不分 actor——规则管的是操作本身（写 root 的密钥
必须显式确认），不是谁在调；直接 root 运行也一样要带断言（测试
里写 root 密钥时显式传 confirm_root=True）。
"""
import os

ACTOR_SYSTEM = "system"

# (actor, action, subject)；"*" 通配。
ALLOW_RULES = (
    (ACTOR_SYSTEM, "*", "*"),  # 直接 root：本机可信，全允许。
    ("ops", "*", "*"),  # 管理用户：可调全部特权动作（allowlist 之内）。
)

# (action, subject, assertion)：命中了就必须带这个断言。
REQUIRE_RULES = (
    # root 的 authorized_keys 写：必须显式 --confirm-root。
    ("ssh.authorized_keys", "root", "confirm_root"),
    # Phase 20：授 sudo 是 root 等价授权：必须显式 --confirm-sudo。
    # 与 confirm_root 同一条防线——特权边界上的第二道、也是最后一道：
    # L3 漏了一个调用方，这里照样拦住。
    ("user.grant_sudo", "*", "confirm_sudo"),
)


def actor_from_environment(environ=None):
    """从进程环境取 actor：SUDO_USER，没有就是直接 root（system）。"""
    env = os.environ if environ is None else environ
    return env.get("SUDO_USER") or ACTOR_SYSTEM


def _match(pattern, value):
    return pattern == "*" or pattern == value


def subject_for(action, payload):
    """从 payload 取操作对象（RBAC 的 subject）；取不到返回 None。

    只有 ssh.authorized_keys 的 subject 参与 REQUIRE 规则，其余
    action 的 subject 只用来匹配 ALLOW（通配即可），取不到就记 "*”。
    ssh 写取不到 user 时返回 None——敏感写的对象不明，宁可拒绝。
    user.grant_sudo / user.revoke_sudo 的 subject 是被操作的用户
    名（取不到同样返回 None，拒绝）。
    """
    if action == "ssh.authorized_keys":
        user = payload.get("user") if isinstance(payload, dict) else None
        return user if isinstance(user, str) and user else None
    if action in ("user.grant_sudo", "user.revoke_sudo"):
        user = payload.get("name") if isinstance(payload, dict) else None
        return user if isinstance(user, str) and user else None
    return "*"


def authorize(actor, action, subject, assertions=None):
    """纯函数：返回 (allowed, reason)，reason 为空表示允许。

    assertions 是断言 dict（如 {"confirm_root": True}）；断言只有
    值为 True 才算带上。
    """
    assertions = assertions or {}
    if not isinstance(actor, str) or not actor:
        return False, "未知 actor，默认拒绝。"
    # REQUIRE 先查：命中了却缺断言 → 拒绝（不管 ALLOW 是否匹配）。
    for req_action, req_subject, assertion in REQUIRE_RULES:
        if _match(req_action, action) and _match(req_subject, subject):
            if assertions.get(assertion) is not True:
                if assertion == "confirm_root":
                    return False, (
                        f"写 root 的 authorized_keys 需要显式确认："
                        f"请带上 --confirm-root（缺断言 {assertion}）。")
                return False, (
                    f"{action} 需要显式确认：请带上 "
                    f"--{assertion.replace('_', '-')}"
                    f"（缺断言 {assertion}）。")
    for allow_actor, allow_action, allow_subject in ALLOW_RULES:
        if (_match(allow_actor, actor) and _match(allow_action, action)
                and _match(allow_subject, subject)):
            return True, ""
    return False, (f"actor {actor} 无权对 {subject} 执行 {action}"
                   f"（默认拒绝）。")
