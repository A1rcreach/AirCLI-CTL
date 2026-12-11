"""事件框架（Phase 6）：基础能力包，供需要的模块选用，不是必经之路。

用哪种形式，见 docs/ARCHITECTURE-ssh-systemd.md §8.1 的决策规则：
事件 = “发生了什么，多方可能关心，异步可以”；直接调用 = “一个
调用方，马上要答案”；SPI = “一个接口，多个可换的实现”。

导出：Event / new_event（域模型）、EventBus（进程内 pub-sub）、
emit / sync_drift_events（发布入口）、rebuild_alerts / events_summary
（读侧投影）。日志本身是统一日志（airctl_pkg.log）：事件是它上面
的一个投影，见 docs/ARCHITECTURE-ssh-systemd.md §12。
"""
from .domain.events import EVENT_SCHEMA_VERSION, Event, new_event
from .infrastructure.event_bus import EventBus
from .services.event_projection import rebuild_alerts
from .services.emitter import default_bus, emit, list_events, sync_drift_events

__all__ = [
    "EVENT_SCHEMA_VERSION", "Event", "new_event", "EventBus",
    "rebuild_alerts", "default_bus", "emit", "list_events",
    "sync_drift_events",
]
