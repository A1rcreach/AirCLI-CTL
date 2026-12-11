"""清单记录模型（L2 领域层）：安装和服务规格的唯一登记来源。

Phase 16 R-06（精修行 2）：spec/status 分离 + generation。

- 一条记录 = 身份（name/kind/type/installed_at）+ spec 段（期望，
  用户/写命令改）+ status 段（观测，调和器/观测写）。同一 JSON
  文件内分段，不另建文件。
- spec 段就是 ServiceSpec（domain/service_spec.py），另加 ports /
  paths / containers 三个登记项（同样是期望：申报端口、登记路径、
  包含的容器名）。非 systemd 记录（komari、gateway 等）没有运行身
  份，spec 的 user/group 允许为空（“未设置”，不是“任意用户”）；
  安装时 ServiceManager 仍以 ctx 的管理用户/组补全，不从空值安装。
- status 段是 ServiceStatus：生命周期状态（state）+ unit 观测
  （service_unit/unit_origin/unit_hash/health/note/
  exec_start_has_secret）+ generation / observed_generation +
  conditions[]。generation 每改一次 spec 就 +1（由清单写路径在
  写时比对 spec 段后自动加，不由调用方手写）；observed_generation
  是调和器/观测已处理到的 generation，落后时报 spec_not_applied
  drift（见 domain/observed.diff_spec_generation）。
- 写路径分离（platform/manifest_store.py）：save_spec 只改 spec
  段（并加 generation），save_status 只改 status 段（拒绝任何
  spec 字段、拒绝改 generation）；save_manifest 全量写，同样在
  spec 变了时自动 +1 generation、spec 不变时保持原 generation。
- 没有兼容行为：旧的扁平格式记录（没有 spec/status 段）直接报
  ManifestError，不自动迁移、不静默补默认值；spec/status 段里
  的未知键同样报错。

只剩纯记录与字段校验，不做文件 I/O：JSON 文件的读/写/原子写
已搬到 L1 的 platform/manifest_store.py（设计 §9.4 第 2 条）。
"""
from dataclasses import dataclass, field, replace as _replace

from .errors import ManifestError, ValidationError
from .service import DEFAULT_WORKER_DIR, LIFECYCLE_STATES
from .service_spec import ServiceSpec

# spec 段的字段名集合（ServiceSpec.as_dict 的键），status 写路径
# 拒绝这些键；也是 load 时 spec 段的合法键集合。
SPEC_FIELD_NAMES = frozenset({
    "name", "target", "user", "group", "directories", "exec_start",
    "working_directory", "environment_paths", "restart", "auth_check",
    "worker_dir", "environment", "ports", "paths", "containers",
})

# 记录顶层合法键（身份 + 两段）；其余键一律报错。
_RECORD_KEYS = frozenset({
    "name", "kind", "type", "installed_at", "spec", "status",
})

_UNIT_ORIGINS = ("", "managed", "external")


@dataclass
class ServiceStatus:
    """清单记录的 status 段（观测，只由调和器/观测写）。

    state 是生命周期状态（prepared/installed/active/stopped）；
    generation 是 spec 的版本号（spec 每改 +1），observed_generation
    是已处理到的 generation；conditions 是结构化状态条件
    （[{type, status, reason, message}]，本期只留位置、由观测填）。
    """

    state: str = "installed"
    service_unit: str = ""
    unit_origin: str = ""
    unit_hash: str = ""
    health: dict = field(default_factory=dict)
    note: str = ""
    exec_start_has_secret: bool = False
    generation: int = 1
    observed_generation: int = 0
    conditions: list = field(default_factory=list)

    def as_dict(self):
        return {
            "state": self.state,
            "service_unit": self.service_unit,
            "unit_origin": self.unit_origin,
            "unit_hash": self.unit_hash,
            "health": dict(self.health),
            "note": self.note,
            "exec_start_has_secret": bool(self.exec_start_has_secret),
            "generation": int(self.generation),
            "observed_generation": int(self.observed_generation),
            "conditions": [dict(c) for c in self.conditions],
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValidationError("清单记录的 status 段必须是对象。")
        unknown = set(data) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValidationError(
                f"清单记录的 status 段含未知字段：{sorted(unknown)}")
        state = data.get("state", "installed")
        if state not in LIFECYCLE_STATES:
            raise ValidationError(f"清单记录的状态无效：{state!r}")
        unit_origin = data.get("unit_origin", "")
        if unit_origin not in _UNIT_ORIGINS:
            raise ValidationError(
                f"清单记录的 unit_origin 无效：{unit_origin!r}")
        health = data.get("health", {}) or {}
        if not isinstance(health, dict):
            raise ValidationError("清单记录的 health 必须是对象。")
        conditions = data.get("conditions", []) or []
        if not isinstance(conditions, list) or any(
                not isinstance(c, dict) or "type" not in c
                or "status" not in c for c in conditions):
            raise ValidationError(
                "清单记录的 conditions 必须是 [{type, status, ...}]。")
        generation = data.get("generation", 1)
        observed = data.get("observed_generation", 0)
        if not isinstance(generation, int) or isinstance(generation, bool) \
                or generation < 1:
            raise ValidationError("清单记录的 generation 必须是 ≥1 的整数。")
        if not isinstance(observed, int) or isinstance(observed, bool) \
                or observed < 0 or observed > generation:
            raise ValidationError(
                "清单记录的 observed_generation 必须是 0..generation 的整数。")
        return cls(
            state=state,
            service_unit=data.get("service_unit", "") or "",
            unit_origin=unit_origin,
            unit_hash=data.get("unit_hash", "") or "",
            health=dict(health),
            note=data.get("note", "") or "",
            exec_start_has_secret=bool(
                data.get("exec_start_has_secret", False)),
            generation=generation,
            observed_generation=observed,
            conditions=[dict(c) for c in conditions],
        )


class InstallRecord:
    """清单里的一条服务记录：身份 + spec 段 + status 段。

    不是 dataclass：`status` 这个名字同时是 status 段的 JSON 键与
    旧代码读的“生命周期状态”属性——这里用 property 把旧的读/写
    （record.status、record.service_unit、record.exec_start 等）
    代理到两段上，调用方不改代码也能跑；新代码直接读 record.spec /
    record.status_segment。
    """

    # spec 段的代理属性（读/写都进 ServiceSpec；写时经 replace 重
    # 新校验，ServiceSpec 是 frozen 的）。
    _SPEC_ATTRS = ("target", "ports", "paths", "directories",
                   "exec_start", "working_directory", "user", "group",
                   "environment_paths", "restart", "auth_check",
                   "worker_dir", "environment", "containers")
    # status 段的代理属性（ServiceStatus 是可变的，直接赋值）。
    _STATUS_ATTRS = ("service_unit", "unit_origin", "unit_hash",
                     "health", "note", "exec_start_has_secret")

    def __init__(self, name, kind="", type="", installed_at="",
                 spec=None, status=None):
        if not isinstance(name, str) or not name:
            raise ValidationError("清单记录必须有非空名称。")
        self.name = name
        self.kind = kind or ""
        self.type = type or ""
        self.installed_at = installed_at or ""
        if spec is None:
            self._spec = ServiceSpec(name=name, target="", user="",
                                     group="")
        elif isinstance(spec, ServiceSpec):
            if spec.name != name:
                raise ValidationError(
                    "清单记录的 spec.name 与记录名不一致。")
            self._spec = spec
        elif isinstance(spec, dict):
            merged = dict(spec)
            merged.setdefault("name", name)
            self._spec = ServiceSpec.from_dict(merged)
        else:
            raise ValidationError("清单记录的 spec 段必须是对象。")
        if status is None:
            self._status = ServiceStatus()
        elif isinstance(status, ServiceStatus):
            self._status = status
        elif isinstance(status, dict):
            self._status = ServiceStatus.from_dict(status)
        else:
            raise ValidationError("清单记录的 status 段必须是对象。")

    # -- 两段本身 ----------------------------------------------------
    @property
    def spec(self):
        return self._spec

    @spec.setter
    def spec(self, value):
        if isinstance(value, ServiceSpec):
            if value.name != self.name:
                raise ValidationError(
                    "清单记录的 spec.name 与记录名不一致。")
            self._spec = value
        elif isinstance(value, dict):
            merged = dict(value)
            merged.setdefault("name", self.name)
            self._spec = ServiceSpec.from_dict(merged)
        else:
            raise ValidationError("清单记录的 spec 段必须是对象。")

    @property
    def status_segment(self):
        return self._status

    @status_segment.setter
    def status_segment(self, value):
        if isinstance(value, ServiceStatus):
            self._status = value
        elif isinstance(value, dict):
            self._status = ServiceStatus.from_dict(value)
        else:
            raise ValidationError("清单记录的 status 段必须是对象。")

    # -- 生命周期状态（旧属性名，直通 status 段的 state） ----------
    @property
    def status(self):
        return self._status.state

    @status.setter
    def status(self, value):
        if value not in LIFECYCLE_STATES:
            raise ValidationError(f"清单记录的状态无效：{value!r}")
        self._status.state = value

    # -- generation（只读代理；写路径由清单写路径管理） --------------
    @property
    def generation(self):
        return self._status.generation

    @property
    def observed_generation(self):
        return self._status.observed_generation

    @property
    def conditions(self):
        return self._status.conditions

    # -- spec/status 段字段的代理（__getattr__/__setattr__ 兜底） ---
    def __getattr__(self, name):
        if name in InstallRecord._SPEC_ATTRS:
            return getattr(self.__dict__["_spec"], name)
        if name in InstallRecord._STATUS_ATTRS:
            return getattr(self.__dict__["_status"], name)
        raise AttributeError(name)

    def __setattr__(self, name, value):
        if name in InstallRecord._SPEC_ATTRS:
            _spec = self.__dict__.get("_spec")
            if _spec is None:
                raise ValidationError("清单记录的 spec 段尚未初始化。")
            if name == "worker_dir" and not value:
                # 空值即“未显式设置”，与 from_dict 一致：取默认值。
                value = DEFAULT_WORKER_DIR
            self.__dict__["_spec"] = _replace(_spec, **{name: value})
            return
        if name in InstallRecord._STATUS_ATTRS:
            _status = self.__dict__.get("_status")
            if _status is None:
                raise ValidationError("清单记录的 status 段尚未初始化。")
            setattr(_status, name, value)
            return
        super().__setattr__(name, value)

    # -- 序列化 ------------------------------------------------------
    def as_dict(self):
        return {
            "name": self.name,
            "kind": self.kind,
            "type": self.type,
            "installed_at": self.installed_at,
            "spec": self._spec.as_dict(),
            "status": self._status.as_dict(),
        }

    @classmethod
    def from_dict(cls, data):
        """严格解析一条清单记录：旧扁平格式、未知键、缺段一律报错。

        不合新模型的旧记录直接报 ManifestError，不自动迁移、不静默
        补默认值（精修 R-06 与开发阶段无兼容行为的原则）。
        """
        if not isinstance(data, dict):
            raise ManifestError("安装清单含无效记录（记录必须是对象）。")
        name = data.get("name")
        if not isinstance(name, str) or not name:
            raise ManifestError("安装清单含无效记录（缺少名称）。")
        if "spec" not in data or "status" not in data:
            raise ManifestError(
                f"安装清单记录 {name!r} 不是新格式（缺少 spec/status 段，"
                "旧扁平格式已不再支持，不自动迁移）。")
        unknown = set(data) - _RECORD_KEYS
        if unknown:
            raise ManifestError(
                f"安装清单记录含未知字段：{sorted(unknown)}")
        try:
            return cls(
                name=name,
                kind=data.get("kind", "") or "",
                type=data.get("type", "") or "",
                installed_at=data.get("installed_at", "") or "",
                spec=data["spec"],
                status=data["status"],
            )
        except ValidationError as exc:
            raise ManifestError(
                f"安装清单记录 {name!r} 不合新模型：{exc}") from exc
