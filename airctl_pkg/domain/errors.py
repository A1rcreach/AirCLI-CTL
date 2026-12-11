"""AirCLI 可诊断异常体系；保留历史异常继承与构造方式。"""


class AirctlError(Exception):
    """所有可预期的 AirCLI 操作错误基类。

    safe_message：通用安全消息（可直接打印，不含路径与参数）。
    safe_detail：补充的安全细节（同样可直接打印，如“锁定文件是
    哪个”），由抛错处显式填；不填为空。message 是给人读的完整
    原因，可能含路径与参数，CLI 不打印它（审计 reason 同样只取
    safe_message + safe_detail，不取 message）。
    """

    code = "AIR-000"
    safe_message = "操作失败。"
    safe_detail = ""

    def __init__(self, message=None, *, context=None, safe_detail=""):
        self.message = str(message if message is not None else self.safe_message)
        # Context passed here is explicitly considered safe and must not contain secrets.
        self.context = dict(context or {})
        self.safe_detail = str(safe_detail or "")
        super().__init__(self.message)


class ConfigurationError(AirctlError):
    code = "AIR-CONFIG-001"
    safe_message = "配置无效或不可用。"


class ValidationError(AirctlError):
    code = "AIR-INPUT-001"
    safe_message = "输入无效。"


class PathBoundaryError(ValidationError):
    code = "AIR-PATH-001"
    safe_message = "路径超出允许范围。"


class UnsafePathError(PathBoundaryError):
    code = "AIR-PATH-002"
    safe_message = "路径不安全，操作已拒绝。"


class FilesystemError(AirctlError):
    """文件系统创建、属主或权限操作失败。"""
    code = "AIR-FS-001"
    safe_message = "文件系统操作失败。"


class ProbeError(AirctlError):
    code = "AIR-PROBE-001"
    safe_message = "探测失败。"


class ConfirmationError(AirctlError):
    code = "AIR-CONFIRM-001"
    safe_message = "操作未获确认。"


class PermissionBoundaryError(AirctlError):
    code = "AIR-PERM-001"
    safe_message = "权限不足或操作超出授权范围。"


class CommandError(AirctlError):
    """外部命令失败。旧 argv/stdout/stderr 属性保留供内部调用者使用。"""
    code = "AIR-CMD-001"
    safe_message = "外部命令执行失败。"

    def __init__(self, argv, returncode, stdout="", stderr="", *, context=None):
        self.argv = tuple(str(item) for item in argv)
        self.returncode = int(returncode)
        self.stdout = stdout or ""
        self.stderr = stderr or ""
        safe_context = {"returncode": self.returncode}
        if context:
            safe_context.update(context)
        super().__init__(self.safe_message, context=safe_context)


class ServiceManagerError(AirctlError):
    code = "AIR-SERVICE-001"
    safe_message = "服务管理操作失败。"


class PlanStaleError(ValidationError):
    code = "AIR-PLAN-001"
    safe_message = "计划已过期或与内容不符，拒绝执行。"


class ManifestError(AirctlError):
    code = "AIR-MANIFEST-001"
    safe_message = "安装清单无效或不可用。"


class StorageError(AirctlError):
    code = "AIR-STORAGE-001"
    safe_message = "存储操作失败。"
