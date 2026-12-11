# ADR-006：审计与事件合成一条 hash 链日志

- 状态：已决定（2026-12-11，精修 R-05）
- 来源：设计文档 §12；精修文档 R-05。

## 背景

审计日志与事件日志各一条链，同一件事记两处，查起来要对两份账。

## 决定

合成一条统一日志 `inventory/audit.jsonl`（seq + prev_hash + entry_hash），审计、告警、事件是它上面的三个投影。旧日志一次性迁移（37 事件 + 4 审计 + 1 标记 = 42），原 seq 与原 hash 存在 `origin` 里。

## 后果

- `events.jsonl` 已删除，旧文件只留在 Phase 11 备份里。
- 完整设计见 `modules/unified-log.md` §12.1–§12.5。
