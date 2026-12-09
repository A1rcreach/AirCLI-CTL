"""读取控制目录内唯一的 YAML 子集配置，不合并多个配置来源。"""
from pathlib import Path

from .. import settings
from ..domain.errors import ConfigurationError
from ..domain.validation import validate_command_name, validate_root, validate_user_name

DEFAULT_CONFIG = {
    "command_name": settings.DEFAULT_COMMAND_NAME,
    "root": settings.DEFAULT_ROOT,
    "user": settings.DEFAULT_USER,
    "group": settings.DEFAULT_GROUP,
}
_ALLOWED_KEYS = set(DEFAULT_CONFIG)


def load_config(pkg_dir):
    cfg = dict(DEFAULT_CONFIG)
    path = Path(pkg_dir) / "config.yaml"
    if path.exists():
        if path.is_symlink() or not path.is_file():
            raise ConfigurationError(f"配置必须是普通文件，不能是符号链接：{path}")
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                raise ConfigurationError(f"配置第 {number} 行格式错误。")
            key, value = line.split(":", 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key not in _ALLOWED_KEYS:
                raise ConfigurationError(f"配置第 {number} 行含未知字段：{key}")
            if not value:
                raise ConfigurationError(f"配置项 {key} 不能为空。")
            cfg[key] = value
    try:
        cfg["root"] = str(validate_root(cfg["root"]))
        cfg["user"] = validate_user_name(cfg["user"])
        cfg["group"] = validate_user_name(cfg["group"], "组名")
        cfg["command_name"] = validate_command_name(cfg["command_name"])
    except Exception as exc:
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError(f"配置无效：{exc}") from exc
    return cfg


def render_config(*, root, user, group, command_name):
    values = {
        "command_name": validate_command_name(command_name),
        "root": str(validate_root(root)),
        "user": validate_user_name(user),
        "group": validate_user_name(group, "组名"),
    }
    return "# AirCLI 唯一配置来源\n" + "".join(f"{key}: {values[key]}\n" for key in DEFAULT_CONFIG)
