"""健康模型（L2，Phase 13，精修 R-10 的第一步）。

只定形状与总体判定，不碰 I/O：每项检查是一个 CheckResult
（status + detail + data），总体状态由 overall_status() 纯函数
算。检查项的 status 取值：ok / degraded / down / unknown；
总体取值：UP / DEGRADED / DOWN（R-10 的 Actuator 语言）。

判定规则（产品级约定，见设计文档 §13）：
- 任一项 down → DOWN（链断了 / 清单读不出，健康端点本身不可信）。
- 无 down 但有 degraded → DEGRADED（有缺口、锁模式不对）。
- unknown 不拉低总体（锁文件尚未创建就是 unknown：还没写过
  东西，不等于坏了），但 detail 里必须写明原因。
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CheckResult:
    """一项健康检查的结果。"""
    name: str
    status: str  # ok | degraded | down | unknown
    detail: str = ""
    data: dict = field(default_factory=dict)


def overall_status(checks):
    """由各检查项算总体状态：DOWN > DEGRADED > UP。"""
    statuses = [c.status for c in checks]
    if "down" in statuses:
        return "DOWN"
    if "degraded" in statuses:
        return "DEGRADED"
    return "UP"
