# Phase 11 落地记录：统一日志迁移

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §12（§12.1–§12.5） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 12.6 落地记录（2026-12-11 实施完成）

**备份：** `/aircreach/backups/2026-12-10-airctl-phase11-r05/`
（`airctl/` 完整复制、`installs.json` md5 `65cd9bec…`、旧 `audit.jsonl`
（4 条）与旧 `events.jsonl`（37 条）——迁移前的最后一份）。

**新增 / 改动：**

| 文件 | 性质 |
|---|---|
| `airctl_pkg/log/domain/log_entry.py` | 新增：`LogEntry`（统一日志条目模型 + 事件/审计双向投影） |
| `airctl_pkg/log/infrastructure/unified_log.py` | 新增：`UnifiedLog`（append-only 读写器，复用清单写锁） |
| `airctl_pkg/log/services/migration.py` | 新增：`migrate_legacy_logs`（一次性迁移，37+4=41+1 标记=42） |
| `airctl_pkg/audit/infrastructure/audit_log.py` | 删除：审计不再单独写文件 |
| `airctl_pkg/events/infrastructure/event_log.py` | 删除：事件不再单独写文件 |
| `airctl_pkg/audit/services/audit_service.py` | 改：读写走统一日志（订阅 / command_span / 回填 / verify 全是投影） |
| `airctl_pkg/audit/domain/audit_record.py` | 改：删 `compute_record_hash`，链由统一日志持有 |
| `airctl_pkg/events/services/emitter.py` | 改：发布经 `UnifiedLog.append` 写统一日志 |
| `airctl_pkg/interfaces/cli.py` | 改：`events show` / `audit-log show` 打出迁移 origin |
| `airctl_pkg/settings.py` | 加 `LOG_SCHEMA_VERSION` / `LOG_NAME` / `LOG_MAX_BYTES` |
| `tests/test_phase11_r05.py` | 新增 16 个测试（统一日志链、并发追加、迁移、投影、best-effort） |
| `tests/test_phase9_audit.py` | 补 1 个测试（随 R-05 改动） |
| `ARCHITECTURE.md` / `README.md` / 本文档 | 同步 §12（Phase 11 当时未做，Phase 12 补齐，见 §12.7） |

**测试：** 467 个（基线 450；Phase 11 新增 17 个）；`compileall` 通过。
服务器 root 下 467/467；ops 下 2 个已知 chown 失败 + 3 个 skip，与基线
一致。

**live 迁移（2026-12-11 04:15 UTC）：** 统一日志 42 行（seq 1–42），标记
`airctl.log_merged`（seq 42，`events_migrated=37`、`audit_migrated=4`、
`total=41`）；`events.jsonl` 已删除；`audit-log verify` hash 链通过。
