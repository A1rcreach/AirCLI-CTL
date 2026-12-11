"""Plan 数据模型（L2 纯数据，Phase 10 R-04，精修行 5）。

plan 是“被评审过的计划”的一等对象：要改什么、改前值、改后值、
回滚步骤，全部锁死在一个带 hash 的对象里。apply 只执行 hash 对
得上的 plan，执行前重读 live、与 plan 的“改前值”对不上就拒绝，
不悄悄重算（TOCTOU 保护）。

- hash：对除 hash 本身外的全部内容做规范 JSON（sort_keys、紧凑
  分隔符）再 sha256。改一位就对不上。
- live_hash：plan 生成时刻的 live 状态摘要（由各写命令的 L3
  代码按“与本次写相关”的 live 状态算出，例如 ssh add 的 live
  指纹集合 + 清单 ssh 段）。apply 时重算，变了就拒绝。
- 本层只定义数据与 hash/校验纯函数，不碰 I/O、不读 live。
  live_hash 怎么算，由 services/planner.py 的各命令专属函数定。
"""
import hashlib
import json
from dataclasses import dataclass, field

from .errors import PlanStaleError


def canonical_json(value):
    """规范 JSON：sort_keys + 紧凑分隔符，hash 的唯一输入形式。"""
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def content_hash(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


@dataclass
class PlanStep:
    """一步操作：动作名 + 目标 + 参数（只放可 JSON 化的值）。"""
    action: str
    target: str
    params: dict = field(default_factory=dict)

    def as_dict(self):
        return {"action": self.action, "target": self.target,
                "params": dict(self.params)}


@dataclass
class Plan:
    """带 hash 的计划对象。"""
    kind: str  # ssh-add | sshd-config-set | service-install
    subject: str  # 本次写的主体：用户 / 设置名 / 服务名
    steps: list  # list[PlanStep]
    before: dict  # 改前值（live + 清单的相关切片）
    after: dict  # 改后值（期望状态）
    rollback: list  # list[PlanStep]：失败时的补偿步骤
    live_hash: str  # 生成时刻的 live 状态摘要
    created_at: str = ""  # ISO 时间，仅作记录，不进 hash 以外的判定
    hash: str = ""  # 内容 hash；空表示尚未封口

    def content(self):
        """进 hash 的内容（不含 hash 本身）。"""
        return {
            "kind": self.kind,
            "subject": self.subject,
            "steps": [s.as_dict() if isinstance(s, PlanStep) else s
                      for s in self.steps],
            "before": self.before,
            "after": self.after,
            "rollback": [s.as_dict() if isinstance(s, PlanStep) else s
                         for s in self.rollback],
            "live_hash": self.live_hash,
        }

    def seal(self):
        """封口：算出 hash 并写回，返回 self。"""
        self.hash = content_hash(self.content())
        return self

    def verify_hash(self):
        """hash 是否与内容相符；不符 → PlanStaleError（被篡改或过期）。"""
        if not self.hash or self.hash != content_hash(self.content()):
            raise PlanStaleError(
                "计划 hash 与内容不符（计划可能被改过或已过期），拒绝执行。")
        return True

    def verify_live(self, current_live_hash):
        """apply 前重算的 live 摘要是否与 plan 生成时一致。"""
        self.verify_hash()
        if current_live_hash != self.live_hash:
            raise PlanStaleError(
                "计划已过期：生成计划后 live 状态变了，"
                "拒绝按旧计划执行；请重新生成计划。")
        return True

    def as_dict(self):
        data = self.content()
        data["hash"] = self.hash
        data["created_at"] = self.created_at
        return data


def plan_from_dict(data):
    """由 dict 重建 Plan（只认本模型字段，不合模型直接报错）。"""
    if not isinstance(data, dict):
        raise PlanStaleError("计划不是对象，无法执行。")
    try:
        steps = [PlanStep(**s) for s in data["steps"]]
        rollback = [PlanStep(**s) for s in data.get("rollback", [])]
        plan = Plan(kind=str(data["kind"]), subject=str(data["subject"]),
                    steps=steps, before=dict(data["before"]),
                    after=dict(data["after"]), rollback=rollback,
                    live_hash=str(data["live_hash"]),
                    created_at=str(data.get("created_at", "")),
                    hash=str(data.get("hash", "")))
    except (KeyError, TypeError, AttributeError) as exc:
        raise PlanStaleError(f"计划缺少字段或结构不对：{exc}") from exc
    plan.verify_hash()
    return plan
