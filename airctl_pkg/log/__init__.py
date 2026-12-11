"""统一日志（Phase 11 R-05，见 docs/ARCHITECTURE-ssh-systemd.md §12）。

审计与事件合并后只有一条日志：`inventory/audit.jsonl`，每条记录是
一个 `LogEntry`（seq + prev_hash + entry_hash 的 hash 链），审计、
告警、事件是它上面的三个投影：

- 审计投影：`entry_kind="audit"` 的条目 → `AuditRecord`；
- 事件投影：`entry_kind="event"` 的条目 → `Event`；
- 告警投影：事件投影上重算的去重告警（`events/services/event_projection`）。

本包不 import 任何业务模块与事件/审计包（只依赖 settings、
domain.errors 与 platform.locking）：转换（`LogEntry` ↔ `Event` /
`AuditRecord`）由事件包与审计包各自做——`LogEntry.from_record` 只收
dict，`event_dict()` / `audit_dict()` 只出 dict，投影的校验仍由
`Event` / `AuditRecord` 各自的构造器负责。
"""
from .domain.log_entry import (
    GENESIS_PREV_HASH,
    LOG_SCHEMA_VERSION,
    LogEntry,
    compute_entry_hash,
    verify_chain,
)
from .infrastructure.unified_log import UnifiedLog, log_path_for

__all__ = [
    "GENESIS_PREV_HASH",
    "LOG_SCHEMA_VERSION",
    "LogEntry",
    "UnifiedLog",
    "compute_entry_hash",
    "log_path_for",
    "verify_chain",
]
