"""服务规格与校验：不假设 app/config/data/logs 等固定子目录。

静态候选探测（probe_service）已搬到 L1 的 platform/probes/service_probe.py：
它读文件系统，领域层不碰 I/O（设计 §9.4 第 3 条）。"""
from dataclasses import dataclass, field

from .errors import ValidationError
from .service import (DEFAULT_WORKER_DIR, validate_environment,
                      validate_worker_dir)
from .validation import validate_argv, validate_instance_name, validate_relative_path, validate_user_name

ENVIRONMENT_PATH_KEYS = frozenset({
    "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "XDG_DATA_HOME", "XDG_STATE_HOME",
})


def validate_environment_paths(value):
    if not isinstance(value, dict):
        raise ValidationError("environment_paths 必须是环境变量到相对路径的对象。")
    result = {}
    for key, path in value.items():
        if not isinstance(key, str) or key not in ENVIRONMENT_PATH_KEYS:
            raise ValidationError(f"不支持的 environment_paths 变量：{key!r}")
        result[key] = validate_relative_path(path, allow_dot=True)
    return result


@dataclass(frozen=True)
class DirectoryNeed:
    path: str
    purpose: str = ""

    def __post_init__(self):
        object.__setattr__(self, "path", validate_relative_path(self.path))
        if any(ch in self.purpose for ch in "\x00\r\n"):
            raise ValidationError("目录用途说明含控制字符。")


def _validate_port_list(value):
    """申报端口：每项是 1..65535 的数字字符串（清单里一直记字符串）。"""
    if not isinstance(value, (list, tuple)):
        raise ValidationError("ports 必须是端口字符串列表。")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.isdigit():
            raise ValidationError(f"申报端口无效：{item!r}")
        number = int(item)
        if not 1 <= number <= 65535:
            raise ValidationError(f"申报端口超出范围：{item!r}")
        result.append(item)
    return tuple(result)


def _validate_str_list(value, label):
    """登记路径/容器名：非空字符串，不含控制字符与空白。"""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{label} 必须是字符串列表。")
    result = []
    for item in value:
        if not isinstance(item, str) or not item \
                or any(ch in item for ch in "\x00\r\n\t "):
            raise ValidationError(f"{label}含无效项：{item!r}")
        result.append(item)
    return tuple(result)


def _validate_reason(value, label="运行身份例外原因"):
    """例外原因：非空单行文本（≤500 字），不含控制字符。

    原因进清单与审计，是例外合法性的唯一文字依据，所以不能为空；
    单行是为审计/事件 payload 保持一行一条，不藏换行。
    """
    if not isinstance(value, str) or not value.strip() or len(value) > 500:
        raise ValidationError(f"{label}必须是非空文本（≤500 字）。")
    if any(ch in value for ch in "\x00\r\n"):
        raise ValidationError(f"{label}不能包含换行或控制字符。")
    return value.strip()


@dataclass(frozen=True)
class RunAsException:
    """per-service 运行身份例外（Phase 22）：某一个服务被允许以
    管理用户/组以外的身份运行的批准记录。

    只有 user/group/reason/approved_by 四项齐全才有效；user/group
    必须与所在 ServiceSpec 的 user/group 逐字一致（单一事实来源，
    不允许例外与规格各说各话）。reason 是批准的理由，approved_by
    是批准人（原始调用方，只作注释——权限判断只认例外本身，
    不认 approved_by 的名字）。
    """
    user: str
    group: str
    reason: str
    approved_by: str

    def __post_init__(self):
        object.__setattr__(self, "user", validate_user_name(self.user))
        object.__setattr__(self, "group",
                           validate_user_name(self.group, "组名"))
        object.__setattr__(self, "reason", _validate_reason(self.reason))
        object.__setattr__(self, "approved_by",
                           validate_user_name(self.approved_by, "批准人"))

    def as_dict(self):
        return {"user": self.user, "group": self.group,
                "reason": self.reason, "approved_by": self.approved_by}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("运行身份例外必须是对象。")
        unknown = set(data) - {"user", "group", "reason", "approved_by"}
        if unknown:
            raise ValidationError(f"运行身份例外含未知字段：{sorted(unknown)}")
        return cls(user=data.get("user", ""), group=data.get("group", ""),
                   reason=data.get("reason", ""),
                   approved_by=data.get("approved_by", ""))


@dataclass(frozen=True)
class SandboxOverride:
    """per-service 沙箱例外（Phase 23）：某一个服务被允许把
    NoNewPrivileges 从默认 yes 改为 no 的批准记录。

    只有 no_new_privileges=False + reason + approved_by 齐全才有效；
    no_new_privileges=True 与默认相同，拒绝（无需例外）。reason 是
    批准的理由，approved_by 是批准人（原始调用方，只作注释——
    权限判断只认例外本身，不认 approved_by 的名字）。
    """
    no_new_privileges: bool
    reason: str
    approved_by: str

    def __post_init__(self):
        if not isinstance(self.no_new_privileges, bool):
            raise ValidationError(
                "沙箱例外 NoNewPrivileges 必须是布尔值。")
        if self.no_new_privileges is True:
            raise ValidationError(
                "NoNewPrivileges=yes 就是默认，无需例外。")
        object.__setattr__(
            self, "reason",
            _validate_reason(self.reason, "沙箱例外原因"))
        object.__setattr__(self, "approved_by",
                           validate_user_name(self.approved_by, "批准人"))

    def as_dict(self):
        return {"no_new_privileges": self.no_new_privileges,
                "reason": self.reason, "approved_by": self.approved_by}

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("沙箱例外必须是对象。")
        unknown = set(data) - {"no_new_privileges", "reason",
                               "approved_by"}
        if unknown:
            raise ValidationError(f"沙箱例外含未知字段：{sorted(unknown)}")
        return cls(no_new_privileges=data.get("no_new_privileges"),
                   reason=data.get("reason", ""),
                   approved_by=data.get("approved_by", ""))


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    target: str
    user: str
    group: str
    directories: tuple[DirectoryNeed, ...] = ()
    exec_start: tuple[str, ...] = ()
    working_directory: str = "."
    environment_paths: dict = None
    # systemd Restart 策略：默认 on-failure；常驻 worker 用 always
    # （worker 被释放时正常退出 exit 0，on-failure 不会重拉）。
    restart: str = "on-failure"
    # 认证前置检查（设计 §4.4a，Phase 7 起进 ServiceSpec）：安装前运行
    # 的 argv。为空表示不依赖外部认证；非空时必须退出 0 且输出不含
    # "Not logged in"，否则拒绝安装。清单 InstallRecord.auth_check
    # 是同一份数据，不各存一份。
    auth_check: tuple[str, ...] = ()
    # worker-dir（Q6，每记录可配）：默认 /aircreach/workspace。
    # exec_start 里 --worker-dir 的值以它为准（见 registration.discover
    # 与 domain/service.apply_worker_dir_to_argv）。
    worker_dir: str = DEFAULT_WORKER_DIR
    # 额外 Environment（非 HOME/TMPDIR/XDG_* 的环境变量，如收编
    # komari-agent 的 GODEBUG=disablethp=1）：原样写进 unit 的
    # Environment= 行。键名含 token/secret/password 类字样的一律拒绝——
    # 秘密不进清单、不进 unit 渲染输入（秘密只活在 live unit 文件里）。
    environment: dict = None
    # Phase 16 R-06：spec 段的登记项（同样是期望，不是观测）。
    # ports 是申报端口（字符串，如 "25774"）；paths 是登记路径；
    # containers 是该记录包含的容器名（归属只认这个字段，不按
    # compose 项目名前缀推断）。
    ports: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    containers: tuple[str, ...] = ()
    # Phase 22：per-service 运行身份例外。None 表示没有例外，服务
    # 以管理用户/组运行（默认规则不变）。有例外时 user/group 必须
    # 与例外里的 user/group 一致（__post_init__ 强制），渲染与安装
    # 都只读 spec.user/group，例外只是“为什么可以不是 ops”的批准。
    run_as: RunAsException | None = None
    # Phase 23：per-service 沙箱例外。None 表示没有例外，渲染
    # NoNewPrivileges=yes（默认不变）。有例外时只允许 no
    #（no_new_privileges=False），渲染 NoNewPrivileges=no。
    sandbox: SandboxOverride | None = None

    def __post_init__(self):
        object.__setattr__(self, "name", validate_instance_name(self.name))
        # Phase 16 R-06：user/group 允许为空——非 systemd 记录
        # （komari、gateway 等）没有运行身份；非空时仍须是合法名。
        # 安装时 ServiceManager 以 ctx 的管理用户/组补全，不从空值安装。
        if self.user:
            object.__setattr__(self, "user", validate_user_name(self.user))
        if self.group:
            object.__setattr__(self, "group",
                               validate_user_name(self.group, "组名"))
        object.__setattr__(self, "working_directory",
                           validate_relative_path(self.working_directory, allow_dot=True))
        object.__setattr__(self, "environment_paths", validate_environment_paths(
            {} if self.environment_paths is None else self.environment_paths))
        object.__setattr__(self, "directories", tuple(
            item if isinstance(item, DirectoryNeed) else DirectoryNeed(**item)
            for item in self.directories
        ))
        if self.exec_start:
            object.__setattr__(self, "exec_start", validate_argv(self.exec_start))
        else:
            object.__setattr__(self, "exec_start", ())
        if self.restart not in ("on-failure", "always"):
            raise ValidationError(f"不支持的 Restart 策略：{self.restart!r}")
        if self.auth_check:
            object.__setattr__(self, "auth_check",
                               tuple(validate_argv(self.auth_check)))
        else:
            object.__setattr__(self, "auth_check", ())
        object.__setattr__(self, "worker_dir",
                           validate_worker_dir(self.worker_dir))
        object.__setattr__(self, "environment", validate_environment(
            {} if self.environment is None else self.environment))
        object.__setattr__(self, "ports",
                           _validate_port_list(self.ports or ()))
        object.__setattr__(self, "paths",
                           _validate_str_list(self.paths or (), "paths"))
        object.__setattr__(self, "containers",
                           _validate_str_list(self.containers or (),
                                              "containers"))
        if any(ch in str(self.target) for ch in "\x00\r\n"):
            raise ValidationError("服务目标路径无效。")
        # Phase 22：例外与规格的 user/group 必须一致（单一事实来源）。
        # run_as 接受 RunAsException 或它的 dict 形；None 表示无例外。
        raw_run_as = self.run_as
        if raw_run_as is not None:
            exc = (raw_run_as if isinstance(raw_run_as, RunAsException)
                   else RunAsException.from_dict(raw_run_as))
            if exc.user != self.user or exc.group != self.group:
                raise ValidationError(
                    "运行身份例外与服务规格的 user/group 不一致。")
            object.__setattr__(self, "run_as", exc)
        else:
            object.__setattr__(self, "run_as", None)
        # Phase 23：沙箱例外接受 SandboxOverride 或它的 dict 形；
        # None 表示无例外（默认 NoNewPrivileges=yes）。
        raw_sandbox = self.sandbox
        if raw_sandbox is not None:
            exc = (raw_sandbox if isinstance(raw_sandbox, SandboxOverride)
                   else SandboxOverride.from_dict(raw_sandbox))
            object.__setattr__(self, "sandbox", exc)
        else:
            object.__setattr__(self, "sandbox", None)

    @property
    def unit_name(self):
        return f"airctl-{self.name}.service"

    def as_dict(self):
        # Phase 22：run_as 只在有例外时写出。无例外时不写这个键——
        # 清单的 generation 比对是原始 dict 比对，写出 "run_as": None
        # 会让全部旧记录的 spec 在下一次保存时都被判为“变了”
        # （generation 全 +1）。有例外的记录才带这个键。
        result = {
            "name": self.name,
            "target": str(self.target),
            "user": self.user,
            "group": self.group,
            "directories": [{"path": item.path, "purpose": item.purpose}
                            for item in self.directories],
            "exec_start": list(self.exec_start),
            "working_directory": self.working_directory,
            "environment_paths": dict(self.environment_paths),
            "restart": self.restart,
            "auth_check": list(self.auth_check),
            "worker_dir": self.worker_dir,
            "environment": dict(self.environment),
            "ports": list(self.ports),
            "paths": list(self.paths),
            "containers": list(self.containers),
        }
        if self.run_as is not None:
            result["run_as"] = self.run_as.as_dict()
        # Phase 23：sandbox 只在有例外时写出（与 run_as 同一条理由：
        # 无例外时多写 "sandbox": None 会让全部旧记录下次保存时
        # generation 全 +1，Phase 16 R-06）。
        if self.sandbox is not None:
            result["sandbox"] = self.sandbox.as_dict()
        return result

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("服务规格必须是对象。")
        # Phase 16 R-06：严格解析——未知键报错，不静默丢弃（清单
        # 里的拼写错误必须 loud，不能悄悄丢一个字段还继续跑）。
        allowed = {"name", "target", "user", "group", "directories",
                   "exec_start", "working_directory", "environment_paths",
                   "restart", "auth_check", "worker_dir", "environment",
                   "ports", "paths", "containers", "run_as", "sandbox"}
        unknown = set(data) - allowed
        if unknown:
            raise ValidationError(f"服务规格含未知字段：{sorted(unknown)}")
        run_as_raw = data.get("run_as")
        run_as = (None if run_as_raw is None
                  else RunAsException.from_dict(run_as_raw))
        sandbox_raw = data.get("sandbox")
        sandbox = (None if sandbox_raw is None
                   else SandboxOverride.from_dict(sandbox_raw))
        return cls(
            name=data.get("name", ""), target=data.get("target", ""),
            user=data.get("user", ""), group=data.get("group", ""),
            directories=tuple(data.get("directories", ())),
            exec_start=tuple(data.get("exec_start", ())),
            working_directory=data.get("working_directory", "."),
            environment_paths=data.get("environment_paths", {}),
            restart=data.get("restart", "on-failure"),
            auth_check=tuple(data.get("auth_check", ()) or ()),
            worker_dir=data.get("worker_dir", DEFAULT_WORKER_DIR)
            or DEFAULT_WORKER_DIR,
            environment=data.get("environment", {}) or {},
            ports=tuple(data.get("ports", ()) or ()),
            paths=tuple(data.get("paths", ()) or ()),
            containers=tuple(data.get("containers", ()) or ()),
            run_as=run_as,
            sandbox=sandbox,
        )
