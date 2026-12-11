"""全项目唯一设置来源；配置值由控制目录中的 config.yaml 覆盖。"""
from pathlib import Path

DEFAULT_ROOT = "/aircreach"
DEFAULT_USER = "ops"
DEFAULT_GROUP = "ops"
DEFAULT_COMMAND_NAME = "airctl"

# 常规服务数据目录：root 管理，ops 组共享可写，并继承 setgid。
DIR_MODE_SHARED = 0o2770
# 根目录本身：同 SHARED 再加 sticky。根下的顶层目录（.system、server…）
# 都是 root 所有；没有 sticky 时 ops 能把 root 的 .system 改名换成自己
# 的目录——控制面入口、broker 状态都在里面（broker 以 root 执行它）。
ROOT_DIR_MODE = 0o3771  # other 只能穿过（到控制面入口），不能列目录
# .system 子树：root 所有、ops 只读（不可写），只有 sudo 能改。
DIR_MODE_SYSTEM = 0o2750
# .system 目录本身：other 只能穿过（x），不能列目录——任何本地用户都要
# 以自己的身份执行控制面入口（先以原始身份连 broker，再 sudo -u ops）。
SYSTEM_ROOT_DIR_MODE = 0o2751
# agents 子树：普通服务器目录，ops 所有、0755，不带 setgid。智能体在
# 整个服务器上工作，不只改 /aircreach，故不用 /aircreach 的 2770 规矩。
DIR_MODE_AGENTS = 0o755
FILE_MODE_SHARED = 0o660
# 控制面：root 所有、任何人可读可执行、只有 root 可写。调用身份开放
# （任何本地用户都运行 airctl），代码本身不含秘密；秘密与授权依据都在
# root 0700 的 .system/state 里。
CONTROL_DIR_MODE = 0o2755
CONTROL_FILE_MODE = 0o644
CONTROL_ENTRY_MODE = 0o755

# 控制面回到了 /aircreach/.system/airctl/：我们装的东西都在 /aircreach 里面，
# 落到外面的只有 /usr/local/bin/airctl 软链和 /etc/sudoers.d/airctl 两样。
CONTROL_DIR = Path("/aircreach/.system/airctl")
CONTROL_ENTRY = CONTROL_DIR / "airctl"
SYMLINK_DIR = Path("/usr/local/bin")
SUDOERS_PATH = Path("/etc/sudoers.d/airctl")
SYSTEMD_UNIT_DIR = Path("/etc/systemd/system")

# v1 遗留的通配符 sudoers（ops 能以 root 跑任意 airctl 参数），init/uninstall
# 负责清理它。这是清理清单，不是兼容：新版不读它、不认它，只删它。
LEGACY_SUDOERS_PATH = Path("/etc/sudoers.d/ops-airctl")

SYSTEM_DIR_NAME = ".system"

MANIFEST_NAME = "installs.json"
IDENTITY_NAME = "identity.json"
OBSERVED_NAME = "observed.json"
OBSERVED_VERSION = 1
SERVICE_RECIPE_NAME = "airctl-service.json"

# init 仅创建顶层分类，不会为每个服务创建固定的 app/config/data/logs。
TOP_LEVEL_DIRS = (
    "server",
    "container",
    "workspace",
    "agents",
    "backups",
    "inventory",
    "private",
    ".system",
)

MANIFEST_VERSION = 1

# 清单写锁（Phase 10 R-02，精修行 6）：platform/locking.py 的
# manifest_lock 拿不到锁时最多等这么久，超时报“另一进程正在写”。
MANIFEST_LOCK_TIMEOUT_S = 10.0

# 统一日志（Phase 11 R-05，见 docs/ARCHITECTURE-ssh-systemd.md §12）：
# 审计与事件合并后只有一条日志：append-only JSONL，
# inventory/audit.jsonl；每条记录自带 schema_version（唯一当前版本，
# 不是兼容层）与 hash 链（seq + prev_hash + entry_hash）。
# 文件名沿用 audit.jsonl（精修文档 R-05 的二选一：保留其中一个旧名，
# 不留两条、不另起第三个名）；events.jsonl 不再产生，旧文件由迁移收走。
LOG_SCHEMA_VERSION = 1
LOG_NAME = "audit.jsonl"
# 统一日志轮换阈值：超过即改名归档（audit-YYYYMMDDTHHMMSS.jsonl），不改内容。
LOG_MAX_BYTES = 5 * 1024 * 1024
# 未能入链的审计缺口（Phase 13）：审计写失败且缺口事件也未能写入
# 统一日志时，缺口记进这份与统一日志同目录的 append-only JSONL
#（inventory/audit-gaps.jsonl），一行一个缺口；它是“日志本身坏了”
# 时的最后落点，health / status / verify 都读它。日志恢复后它不清
# 空——缺口是历史事实，只由人确认后处理（见设计文档 §13）。
AUDIT_GAPS_NAME = "audit-gaps.jsonl"
# 事件模型（Phase 6，见 docs/ARCHITECTURE-ssh-systemd.md §8）：
# 事件是统一日志上的一个投影（entry_kind="event"），模型仍自带
# schema_version（唯一当前版本，不是兼容层）。
EVENT_SCHEMA_VERSION = 1
# 告警去重窗口：同一 (kind, subject) 在此窗口内只算一条告警。
EVENT_DEDUP_WINDOW_SECONDS = 24 * 3600

# 审计记录（Phase 9，见 docs/ARCHITECTURE-ssh-systemd.md §10）：
# 审计是统一日志上的一个投影（entry_kind="audit"），记录模型仍自带
# schema_version（唯一当前版本，不是兼容层）。
AUDIT_SCHEMA_VERSION = 1


def is_system_path(root, path):
    """path 是否在 root/.system 子树内（不含 root 本身）。"""
    try:
        relative = Path(path).relative_to(Path(root))
    except ValueError:
        return False
    return bool(relative.parts) and relative.parts[0] == SYSTEM_DIR_NAME


def mode_for_directory(root, path, default=DIR_MODE_SHARED):
    """返回目录应有的权限位。

    根目录本身和非 .system 目录用 default；.system 及其子目录一律
    DIR_MODE_SYSTEM（root 所有、ops 只读）。调用方传什么 mode 都不
    能把 .system 子树改成可写——init 重复跑也不会。
    """
    if Path(path) == Path(root):
        return ROOT_DIR_MODE
    if Path(path) == Path(root) / SYSTEM_DIR_NAME:
        return SYSTEM_ROOT_DIR_MODE
    if is_system_path(root, path):
        return DIR_MODE_SYSTEM
    try:
        relative = Path(path).relative_to(Path(root))
    except ValueError:
        return default
    if relative.parts and relative.parts[0] == "agents":
        return DIR_MODE_AGENTS
    return default
