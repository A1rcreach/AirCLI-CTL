"""审计的 CLI 边界接线（L4/L3 边界，审计接线的唯一位置）。

Java → Python 的 AOP 映射（见设计文档 §10.6）：
- Spring @Aspect / AspectJ 的切面 → 本文件 + AuditRecorder：
  横切逻辑集中在一处，业务代码不含审计代码。
- Pointcut `execution(* com.example.service.*.*(..))` →
  AUDITED_COMMANDS：被审计的命令显式列在这里，不是靠包扫描
  猜出来的；读命令不在表里，就不被审计。
- @Around / ProceedingJoinPoint.proceed() →
  AuditRecorder.command_span：包住一次命令分发，调用原函数、
  记录结果，返回值与异常原样透传。
- @AfterThrowing → command_span 的 refused / failure 分支：
  业务抛 AirctlError（拒绝）或其它异常（失败）时记一条
  outcome=refused/failure 的审计记录。
- @Audited 标记注解 → 本表就是标记：一个命令被审计，当且仅当
  它出现在这张表里；业务方法体上不贴任何标记。

本文件只读 argparse 的解析结果（args.cmd / args.<action> 等），
不 import CLI、不 import 业务模块；CLI 的 main() 在分发前调
audit_action_for_args(args)，拿到 (action, subject, subject_type)
就用 recorder.command_span 包住 args.fn(args)，拿不到就直接跑。
"""
from dataclasses import dataclass


# 命令路径 → (审计动作, 主体类别, subject 取自 args 的哪个字段)。
# 读命令（status / list / events / alerts / ssh list / config show /
# service list/status/logs / systemd discover / audit / audit-log）
# 不在表里：读操作不进审计日志（会淹没日志，见设计 §10.3）。
# init / uninstall 也不在表里：它们在 Context 引导前后跑，审计
# 记录器在那时还不可靠；它们的备份与确认输出本身就是记录，
# 见设计 §10.6 末尾的已知缺口。
AUDITED_COMMANDS = {
    ("ssh", "add"): ("ssh.key_add", "user", "user"),
    ("ssh", "disable"): ("ssh.key_disable", "key", "fingerprint"),
    ("ssh", "enable"): ("ssh.key_enable", "key", "fingerprint"),
    ("ssh", "revoke"): ("ssh.key_revoke", "key", "fingerprint"),
    ("ssh", "rotate"): ("ssh.key_rotate", "user", "user"),
    ("ssh", "config", "set"): ("ssh.sshd_config_set", "config", "setting"),
    ("ssh", "adopt-all-users"): ("ssh.adopt_all_users", "user", None),
    ("service", "install"): ("systemd.unit_install", "unit", "name"),
    ("service", "start"): ("systemd.unit_start", "unit", "name"),
    ("service", "stop"): ("systemd.unit_stop", "unit", "name"),
    ("service", "restart"): ("systemd.unit_restart", "unit", "name"),
    ("service", "remove"): ("systemd.unit_remove", "unit", "name"),
    ("service", "disable"): ("systemd.unit_disable", "unit", "name"),
    ("service", "adopt"): ("systemd.unit_adopt", "service", "name"),
    # Phase 22：per-service 运行身份例外授/清除，主体是服务名。
    ("service", "set-run-as"): ("service.run_as_set", "service", "name"),
    # Phase 23：per-service 沙箱例外授/清除，主体是服务名。
    ("service", "set-no-new-privileges"): ("service.sandbox_nnp_set",
                                            "service", "name"),
    ("add",): ("service.register", "service", "name"),
    ("install",): ("service.install_package", "service", "name"),
    ("migrate",): ("service.migrate", "service", "name"),
    # Phase 17（用户组子模块）：通用 user / user group 写命令。
    # bot 别名命令审成同一批动作（bot add 就是一次 user.create），
    # 主体都是用户名/组名，不另立 bot 审计动作——bot 不是模块。
    ("user", "add"): ("user.create", "user", "name"),
    ("user", "remove"): ("user.delete", "user", "name"),
    ("user", "disable"): ("user.set_shell", "user", "name"),
    ("user", "enable"): ("user.set_shell", "user", "name"),
    ("user", "rotate"): ("ssh.key_rotate", "user", "name"),
    ("user", "key-cleanup"): ("user.key_cleanup", "user", "name"),
    # Phase 20（免密 sudo，root 等价授权）：授/收都审，主体是用户名。
    ("user", "grant-sudo"): ("user.sudo_grant", "user", "name"),
    ("user", "revoke-sudo"): ("user.sudo_revoke", "user", "name"),
    ("user", "group", "create"): ("user.group_create", "group", "name"),
    ("user", "group", "delete"): ("user.group_delete", "group", "name"),
    ("user", "group", "add-member"): ("user.group_member_add",
                                       "group", "group"),
    ("user", "group", "remove-member"): ("user.group_member_remove",
                                         "group", "group"),
    ("bot", "add"): ("user.create", "user", "name"),
    ("bot", "remove"): ("user.delete", "user", "name"),
    ("bot", "disable"): ("user.set_shell", "user", "name"),
    ("bot", "enable"): ("user.set_shell", "user", "name"),
    ("bot", "rotate"): ("ssh.key_rotate", "user", "name"),
    ("bot", "key-cleanup"): ("user.key_cleanup", "user", "name"),
}


@dataclass(frozen=True)
class AuditAction:
    """一条被审计命令的接线结果：审计动作 + 主体 + 主体类别。"""
    action: str
    subject: str
    subject_type: str


def _command_path(args):
    """从 argparse 结果还原命令路径，如 ("ssh", "config", "set")。"""
    cmd = getattr(args, "cmd", None)
    if cmd is None:
        return None
    if cmd == "ssh":
        action = getattr(args, "ssh_action", None)
        if action == "config":
            return ("ssh", "config",
                    getattr(args, "ssh_config_action", None))
        return ("ssh", action)
    if cmd == "service":
        return ("service", getattr(args, "action", None))
    if cmd == "user":
        action = getattr(args, "user_action", None)
        if action == "group":
            return ("user", "group",
                    getattr(args, "user_group_action", None))
        return ("user", action)
    if cmd == "bot":
        return ("bot", getattr(args, "bot_action", None))
    return (cmd,)


def audit_action_for_args(args):
    """给一次 CLI 调用找审计接线：被审计的写命令返回 AuditAction，
    读命令 / 未列出的命令返回 None（不审计、不报错）。"""
    path = _command_path(args)
    if path is None or path not in AUDITED_COMMANDS:
        return None
    action, subject_type, subject_field = AUDITED_COMMANDS[path]
    if subject_field is None:
        subject = "ssh"
    else:
        subject = getattr(args, subject_field, None) or ""
    return AuditAction(action=action, subject=str(subject),
                       subject_type=subject_type)
