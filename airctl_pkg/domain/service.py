"""Service 核心模型与生命周期 SPI（L2 领域层，Phase 7）。

Service 是核心模块：服务生命周期（discover / register / install /
enable / start / stop / restart / disable / remove）与服务状态归
Service 所有。systemd 不是独立顶层模块——它是 Service 之下的一个
生命周期插件（LifecycleBackend 的第一个实现）；容器 / timer 是将来
同一 SPI 的其他实现，本期不写。

本模块是纯领域代码：不碰 I/O、不 import platform / services /
interfaces；只依赖标准库与 domain.errors。ServiceSpec 本身在
domain/service_spec.py（规格与校验），InstallRecord 在
domain/manifest.py（清单记录）；这里只放 SPI、状态机与 worker-dir
规则。

设计依据：docs/ARCHITECTURE-ssh-systemd.md §4 与 §9。
"""
from typing import Protocol, runtime_checkable

from .errors import ValidationError

# worker-dir 的默认取值（Q6）：每条记录可配；记录未显式设置时
# （InstallRecord.worker_dir == ""）取这个默认值。不是全局硬编码——
# 生效值永远由 effective_worker_dir(记录) 算出，调用方不直接写死路径。
DEFAULT_WORKER_DIR = "/aircreach/workspace"


def effective_worker_dir(record):
    """某条服务记录的生效 worker-dir。

    record 可以是 InstallRecord（.worker_dir 属性）或字符串（直接当
    成已配置的值）。空值 / 缺失时取 DEFAULT_WORKER_DIR。
    """
    if isinstance(record, str):
        return record or DEFAULT_WORKER_DIR
    value = getattr(record, "worker_dir", "") or ""
    return value or DEFAULT_WORKER_DIR


def validate_worker_dir(value):
    """worker-dir 必须是绝对路径，不含 ".." 与控制字符。"""
    if not isinstance(value, str) or not value:
        raise ValidationError("worker-dir 必须是非空文本。")
    if not value.startswith("/"):
        raise ValidationError(f"worker-dir 必须是绝对路径：{value!r}")
    if any(part == ".." for part in value.split("/")):
        raise ValidationError(f"worker-dir 不能包含 '..'：{value!r}")
    if any(ch in value for ch in "\x00\r\n"):
        raise ValidationError("worker-dir 不能包含控制字符。")
    return value


_ENV_KEY_RE = __import__("re").compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_SECRET_KEY_WORDS = ("token", "secret", "password", "passwd",
                        "api_key", "apikey", "private")


def validate_environment(value):
    """额外 Environment 字典校验：键是合法环境变量名，值不含控制字符。

    键名含 token/secret/password 类字样的一律拒绝——秘密不进清单。
    """
    if not isinstance(value, dict):
        raise ValidationError("environment 必须是对象。")
    result = {}
    for key, item in value.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
            raise ValidationError(f"环境变量名无效：{key!r}")
        lowered = key.lower()
        if any(word in lowered for word in _ENV_SECRET_KEY_WORDS):
            raise ValidationError(
                f"环境变量 {key} 疑似秘密，拒绝记进清单（秘密不进清单）。")
        if not isinstance(item, str) or any(
                ch in item for ch in "\x00\r\n"):
            raise ValidationError(f"环境变量 {key} 的值无效。")
        result[key] = item
    return result


def apply_worker_dir_to_argv(exec_start, worker_dir):
    """把 worker-dir 写进 ExecStart argv（纯函数）。

    argv 已含 `--worker-dir <值>` 时替换它的值；未含时追加
    `["--worker-dir", worker_dir]`。不含 --worker-dir 的服务
    （非 worker 类服务）由调用方决定要不要调本函数——本函数本身
    不判断服务是不是 worker，只做 argv 变换。
    返回 tuple；输入为空 argv 时返回空 tuple（不凭空造命令）。
    """
    argv = tuple(exec_start or ())
    if not argv:
        return ()
    worker_dir = validate_worker_dir(worker_dir)
    argv = list(argv)
    if "--worker-dir" in argv:
        index = argv.index("--worker-dir")
        if index + 1 >= len(argv):
            raise ValidationError("ExecStart 里的 --worker-dir 缺少取值。")
        argv[index + 1] = worker_dir
        return tuple(argv)
    return tuple(argv + ["--worker-dir", worker_dir])


# ---------------------------------------------------------------------------
# job 模式（Phase 16 R-12）：service start/stop/restart 的 systemd
# job-mode 语义。replace（默认）：替换已有同名 job；fail：已有冲突
# job 时直接失败。job 结果原样上报：done / failed / timeout。
# ---------------------------------------------------------------------------

JOB_MODES = ("replace", "fail")


def validate_job_mode(mode):
    """校验 job mode；非法值直接拒绝（不静默回落到 replace）。"""
    if mode not in JOB_MODES:
        raise ValidationError(
            f"job mode 无效：{mode!r}（只接受 replace/fail）。")
    return mode


# ---------------------------------------------------------------------------
# LifecycleBackend SPI：Service 模块的生命周期插件接口（L2 定义）。
# systemd 是第一个实现（plugins/systemd.py 的 SystemdBackend）；
# 容器 / timer 是将来同一接口的其他实现，本期不写空壳。
# 后端只执行，不拥有状态：状态归 Service 核心（清单）所有，后端
# 返回 live 结果，L3 核对后再写清单。
# ---------------------------------------------------------------------------

@runtime_checkable
class LifecycleBackend(Protocol):
    """服务生命周期执行后端接口。"""

    def install(self, spec):
        """渲染并安装 unit、daemon-reload、enable --now。返回安装结果。"""
        ...

    def start(self, name, mode="replace"):
        """启动已安装的 unit（mode 是 systemd job-mode：replace/fail）。"""
        ...

    def stop(self, name, mode="replace"):
        """停止 unit（保留 unit 文件）。"""
        ...

    def restart(self, name, mode="replace"):
        """重启 unit。"""
        ...

    def status(self, name):
        """读 unit 的 live 状态（LoadState/ActiveState/SubState/MainPID/…）。"""
        ...

    def disable(self, name):
        """只禁用自启，不停服务。"""
        ...

    def remove(self, name):
        """停止并删除 unit 文件、daemon-reload。"""
        ...

    def logs(self, name, lines=50, since=None):
        """读 unit 日志（脱敏后返回）。"""
        ...


_LIFECYCLE_BACKEND_METHODS = (
    "install", "start", "stop", "restart", "status", "disable",
    "remove", "logs")


def is_lifecycle_backend(obj):
    """结构检查：对象是否实现了 LifecycleBackend 的全部方法。

    不用 isinstance(obj, LifecycleBackend)：runtime_checkable 的
    isinstance 对 Mock 这类测试替身返回 False；这里只认“方法都在且
    可调用”，是鸭子类型检查，不是类型断言。
    """
    return all(callable(getattr(obj, name, None))
               for name in _LIFECYCLE_BACKEND_METHODS)


_LIFECYCLE_BACKENDS: dict = {}


def register_lifecycle_backend(name, backend):
    """注册一个生命周期后端（按名）。重复注册直接覆盖，不静默。"""
    if not is_lifecycle_backend(backend):
        raise ValidationError("生命周期后端必须实现 LifecycleBackend 接口。")
    if not name:
        raise ValidationError("生命周期后端必须有非空名。")
    _LIFECYCLE_BACKENDS[name] = backend
    return backend


def get_lifecycle_backend(name="systemd"):
    """取已注册的生命周期后端；未注册时报错（不回落、不编造默认实现）。"""
    backend = _LIFECYCLE_BACKENDS.get(name)
    if backend is None:
        raise ValidationError(f"未注册的生命周期后端：{name}")
    return backend


def list_lifecycle_backends():
    """已注册的生命周期后端名（排序后）。"""
    return sorted(_LIFECYCLE_BACKENDS)


# ---------------------------------------------------------------------------
# 生命周期状态机（纯函数）：记录 status → 允许的动作。
# 状态是清单记录的 status 字段（prepared / installed / active /
# stopped）；动作是 ServiceManager 的方法名。非法转移直接拒绝，
# 不走到后端才失败。
# ---------------------------------------------------------------------------

LIFECYCLE_STATES = ("prepared", "installed", "active", "stopped")

# 动作 → 允许的出发状态。install 允许从 prepared / installed /
# stopped 重装（幂等重建）；start 允许从 installed / stopped；
# stop / restart 只允许 active；disable / remove 允许已安装态。
LIFECYCLE_TRANSITIONS = {
    "install": {"prepared", "installed", "stopped"},
    "start": {"installed", "stopped"},
    "stop": {"active"},
    "restart": {"active"},
    "disable": {"installed", "active", "stopped"},
    "remove": {"installed", "active", "stopped"},
    "status": {"prepared", "installed", "active", "stopped"},
    "logs": {"prepared", "installed", "active", "stopped"},
}


def can_transition(state, action):
    """(state, action) 是否是允许的状态转移。未知状态/动作返回 False。"""
    allowed = LIFECYCLE_TRANSITIONS.get(action)
    if allowed is None:
        return False
    return state in allowed


def validate_transition(state, action):
    """校验一次状态转移；非法时报 ValidationError（说明允许的出发状态）。"""
    if action not in LIFECYCLE_TRANSITIONS:
        raise ValidationError(f"未知的生命周期动作：{action}")
    if state not in LIFECYCLE_STATES:
        raise ValidationError(f"未知的服务状态：{state}")
    if not can_transition(state, action):
        raise ValidationError(
            f"服务当前状态是 {state}，不能执行 {action}（允许的状态："
            f"{', '.join(sorted(LIFECYCLE_TRANSITIONS[action]))}）。")
