"""调和纯函数（L2，Phase 10 R-03，精修行 1）。

Kubernetes 控制器模式的最小版：水平触发（level-triggered）——
只看“期望（清单 spec）vs 实际（live 探测）”，不依赖事件流；
事件丢了、进程重启了、重复触发了，结果都一样收敛。

- 期望：清单里 unit_origin=managed 的记录（service_unit 必须
  是 airctl-*）。外部 unit（external / 系统 unit）永远不在动作
  集里，只进 skipped 说明。
- 实际：live 观测（unit 名 → UnitObservation 摘要：load_state /
  active_state / 磁盘 unit 文件 hash）。观测由 L3 采集，本层只
  做纯比较。
- 输出：最小动作集——只做差值，不重做已对的部分；每一步幂等
  （同一动作跑两次，第二跑为 no-op，由动作定义本身保证：
  start 已 active 的 unit / 重渲染与磁盘一致的 unit 都是 no-op）。

动作种类：
- install_unit：清单登记了托管 unit，但磁盘上没有 unit 文件
  （load_state=not-found 或根本没观测到）。
- start_unit：unit 文件在、但 active_state 不是 active。
- rerender_unit：unit 在跑，但磁盘文件 hash 与清单 unit_hash
  不符（有人手改了 unit 文件）。
- sync_manifest_status：unit 在跑，但清单 status 不是 active
  （只改清单 status 段，不动 unit）。

重试队列（RetryQueue）：失败的动作进队列，指数退避
（base * 2^attempt，上限 cap），同一 key 不并发（队列按 key
去重）。本期只做 --dry-run，不执行动作，所以队列只有定义与
测试，执行循环是 apply 模式的一部分（见 services/reconciler.py，
apply 模式尚未实现）。
"""
from dataclasses import dataclass, field


@dataclass
class ReconcileAction:
    """一个调和动作：幂等、可单独重试。"""
    kind: str  # install_unit | start_unit | rerender_unit | sync_manifest_status
    service: str
    unit: str
    reason: str
    detail: str = ""

    def as_dict(self):
        return {"kind": self.kind, "service": self.service,
                "unit": self.unit, "reason": self.reason,
                "detail": self.detail}


@dataclass
class ReconcileResult:
    actions: list = field(default_factory=list)  # list[ReconcileAction]
    skipped: list = field(default_factory=list)  # 未进动作集的原因说明
    in_sync: list = field(default_factory=list)  # 已是期望状态的服务名

    def as_dict(self):
        return {"actions": [a.as_dict() for a in self.actions],
                "skipped": list(self.skipped),
                "in_sync": list(self.in_sync)}


def compute_actions(records, observations):
    """期望 vs 实际 → 最小动作集。纯函数。

    records：InstallRecord 列表；observations：unit 名 →
    dict(load_state, active_state, unit_hash)，缺 key 视为未观测到。
    """
    result = ReconcileResult()
    for record in records:
        if not record.service_unit:
            result.skipped.append(
                f"{record.name}：未登记 service_unit，未接入 systemd，"
                "调和器不管。")
            continue
        if record.unit_origin != "managed":
            result.skipped.append(
                f"{record.name}：unit {record.service_unit} 不是 airctl "
                "托管（external/系统），调和器只观测、不碰。")
            continue
        unit = record.service_unit
        obs = observations.get(unit)
        if obs is None or obs.get("load_state") == "not-found":
            result.actions.append(ReconcileAction(
                "install_unit", record.name, unit,
                "managed_unit_missing",
                f"清单登记了托管 unit {unit}，但磁盘上没有该 unit 文件。"))
            continue
        if record.unit_hash and obs.get("unit_hash") \
                and obs["unit_hash"] != record.unit_hash:
            result.actions.append(ReconcileAction(
                "rerender_unit", record.name, unit,
                "unit_file_changed",
                "磁盘 unit 文件 hash 与清单 unit_hash 不符（可能被手改）。"))
            continue
        if obs.get("active_state") != "active":
            result.actions.append(ReconcileAction(
                "start_unit", record.name, unit,
                "managed_unit_not_active",
                f"unit {unit} 当前状态 "
                f"{obs.get('active_state', 'unknown')}，期望 active。"))
            continue
        if record.status != "active":
            result.actions.append(ReconcileAction(
                "sync_manifest_status", record.name, unit,
                "manifest_status_stale",
                f"unit {unit} 在跑，但清单 status 是 {record.status}。"))
            continue
        result.in_sync.append(record.name)
    return result


class RetryQueue:
    """失败动作的重试队列（纯数据 + 退避计算，不执行）。

    同一 key（service+kind）只留一条（去重）；delay 是指数退避：
    base * 2^attempt，上限 cap。apply 模式落地时由执行循环消费。
    """

    def __init__(self, base_seconds=5, cap_seconds=300, max_attempts=5):
        self.base_seconds = base_seconds
        self.cap_seconds = cap_seconds
        self.max_attempts = max_attempts
        self._queue = {}  # key -> {"action": ReconcileAction, "attempts": int}

    def delay_for(self, attempts):
        return min(self.base_seconds * (2 ** attempts), self.cap_seconds)

    def enqueue(self, action, attempts=0):
        """入队（同 key 去重，保留 attempts 较大的那条）。"""
        key = (action.service, action.kind)
        old = self._queue.get(key)
        if old is None or attempts >= old["attempts"]:
            self._queue[key] = {"action": action, "attempts": attempts}

    def next_delay(self, action):
        entry = self._queue.get((action.service, action.kind))
        attempts = entry["attempts"] if entry else 0
        return self.delay_for(attempts)

    def drop_after_max_attempts(self, action):
        entry = self._queue.get((action.service, action.kind))
        return entry is not None and entry["attempts"] >= self.max_attempts

    def __len__(self):
        return len(self._queue)
