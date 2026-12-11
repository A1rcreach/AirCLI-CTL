"""输入验证：名称、命令参数和相对路径在进入平台层前统一约束。"""
import os
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .errors import ValidationError

_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_COMMAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_APT_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?$")
# 备份目录名白名单（Phase 16 R-11：从 platform/privileged_ops 收到
# domain——特权 helper 与校验链共用同一条正则，不各写一份）：
# <日期>-<时分秒UTC>-ssh-keys-<操作>。
BACKUP_NAME_PATTERN = r"^\d{4}-\d{2}-\d{2}-\d{6}-ssh-keys-[a-z0-9-]+$"
_BACKUP_NAME_RE = re.compile(BACKUP_NAME_PATTERN)


def validate_instance_name(value):
    if not isinstance(value, str) or not _INSTANCE_RE.fullmatch(value):
        raise ValidationError("服务名称须为 1–64 位英文字母、数字、点、下划线或连字符，且不能以标点开头。")
    if value in {".", ".."}:
        raise ValidationError("服务名称不能是 '.' 或 '..'。")
    return value


def validate_user_name(value, label="用户名"):
    if not isinstance(value, str) or not _USER_RE.fullmatch(value):
        raise ValidationError(f"{label}格式无效：仅允许小写字母、数字、下划线和连字符，且须以字母或下划线开头。")
    return value


def validate_command_name(value):
    if not isinstance(value, str) or not _COMMAND_RE.fullmatch(value):
        raise ValidationError("命令名格式无效。")
    return value


def validate_apt_package(value):
    if not isinstance(value, str) or not _APT_RE.fullmatch(value):
        raise ValidationError("apt 包名无效；一次只允许一个标准包名。")
    return value


def validate_backup_name(value):
    """备份目录名必须是 <日期>-<时分秒UTC>-ssh-keys-<操作> 形式。"""
    if not isinstance(value, str) or not _BACKUP_NAME_RE.fullmatch(value):
        raise ValidationError("备份目录名无效。")
    return value


def validate_url(value):
    if not isinstance(value, str) or any(ch in value for ch in "\r\n\x00"):
        raise ValidationError("下载 URL 无效。")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValidationError("下载地址必须是无凭据的 HTTPS URL。")
    return value


def validate_argv(argv, label="启动命令"):
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValidationError(f"{label}必须是非空参数数组，不支持 shell 字符串。")
    result = []
    for arg in argv:
        if not isinstance(arg, str) or not arg or any(ch in arg for ch in "\x00\r\n"):
            raise ValidationError(f"{label}含无效参数。")
        result.append(arg)
    return tuple(result)


def validate_relative_path(value, *, allow_dot=False):
    if not isinstance(value, str) or not value or any(ch in value for ch in "\x00\r\n"):
        raise ValidationError("目录路径不能为空或包含控制字符。")
    if "\\" in value:
        raise ValidationError("目录路径仅允许使用 POSIX '/' 分隔符。")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"..", ""} for part in value.split("/")):
        raise ValidationError(f"目录必须是根目录内的相对路径：{value!r}")
    if value == "." and allow_dot:
        return value
    if value == "." or any(part == "." for part in path.parts):
        raise ValidationError("目录路径不能包含 '.' 组件。")
    if any(len(part) > 128 for part in path.parts):
        raise ValidationError("目录名过长。")
    return "/".join(path.parts)


def validate_root(value):
    path = Path(value)
    if not path.is_absolute():
        raise ValidationError("AirCLI 根目录必须是绝对路径。")
    if any(ch in str(path) for ch in "\x00\r\n"):
        raise ValidationError("AirCLI 根目录包含控制字符。")
    normalized = Path(os.path.abspath(os.fspath(path)))
    protected = {Path(item) for item in (
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
        "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin",
        "/srv", "/sys", "/tmp", "/usr", "/usr/local", "/var",
    )}
    if normalized in protected:
        raise ValidationError(f"拒绝将系统目录本身作为 AirCLI 数据根：{normalized}")
    return normalized
