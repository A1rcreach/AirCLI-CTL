"""全项目唯一设置来源；配置值由控制目录中的 config.yaml 覆盖。"""
from pathlib import Path

DEFAULT_ROOT = "/aircreach"
DEFAULT_USER = "ops"
DEFAULT_GROUP = "ops"
DEFAULT_COMMAND_NAME = "airctl"

# 常规服务数据目录：root 管理，ops 组共享可写，并继承 setgid。
DIR_MODE_SHARED = 0o2770
FILE_MODE_SHARED = 0o660
CONTROL_DIR_MODE = 0o755
CONTROL_FILE_MODE = 0o644

CONTROL_DIR = Path("/usr/local/lib/airctl")
CONTROL_ENTRY = CONTROL_DIR / "airctl"
SYMLINK_DIR = Path("/usr/local/bin")
SUDOERS_PATH = Path("/etc/sudoers.d/airctl")
SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")

MANIFEST_NAME = "installs.json"
IDENTITY_NAME = "identity.json"
SERVICE_RECIPE_NAME = "airctl-service.json"

# init 仅创建顶层分类，不会为每个服务创建固定的 app/config/data/logs。
TOP_LEVEL_DIRS = (
    "server",
    "container",
    "workspace",
    "backups",
    "inventory",
    "private",
    ".system",
)

MANIFEST_VERSION = 1
