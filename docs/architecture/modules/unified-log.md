# Phase 11 R-05：审计与事件合并为一条统一日志

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §12（§12.1–§12.5），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 12. Phase 11 R-05：审计与事件合并为一条统一日志（2026-12-11）

精修文档 `docs/ARCHITECTURE-refinement.md` §3 的 R-05 本期落地；Phase 10
明确延期的那一项（§11 末尾）。两条日志并存的过渡态到此结束：之后只有
一条日志。

### 12.1 设计：一条日志，三个投影

- 之前：`inventory/events.jsonl`（事件）与 `inventory/audit.jsonl`（审计）
  是两条独立的 append-only JSONL，各自带 hash 链；审计是事件的订阅投影，
  但链是两条，verify 要各查各的，轮换与损坏处理也是两份。
- 之后：只有 `inventory/audit.jsonl`，文件名不变（它是清单目录里唯一的
  日志名，不另起第三个名），内容是统一日志：每行一个 `LogEntry`，带
  `entry_kind`（`event` / `audit`）区分；事件、审计、告警是它上面的三个
  只读投影。`events.jsonl` 不再产生，旧文件由迁移收走后删除——服务器上
  现在没有 `events.jsonl`（只剩 Phase 11 备份里的一份）。
- 新包 `airctl_pkg/log/`：`domain/log_entry.py`（`LogEntry` 模型：id、UTC
  时间戳、entry_kind、actor、source、correlation_id、host、kind/severity/
  subject/payload（事件侧）、action/subject_type/outcome/reason/
  source_event_id/before/after（审计侧）、origin（迁移标记）、seq/
  prev_hash/entry_hash（链）；`from_record` / `event_dict` / `audit_dict`
  做事件与审计 dict 的双向投影，字段映射只活在这里）、
  `infrastructure/unified_log.py`（`UnifiedLog`：append-only 读写器，
  `log_path_for(ctx)` 定路径）、`services/migration.py`
  （`migrate_legacy_logs`，一次性迁移，见 §12.4）。
- 旧写路径删除：`airctl_pkg/audit/infrastructure/audit_log.py` 与
  `airctl_pkg/events/infrastructure/event_log.py` 已删——审计与事件不再
  各写各的文件。`audit/services/audit_service.py`（AuditRecorder：订阅 +
  command_span + 回填）与 `events/services/emitter.py`（发布入口）现在都
  只依赖 `airctl_pkg.log` 写同一条日志；`audit` 包与 `events` 包之间仍不
  直接 import（审计订阅事件总线，不是事件文件）。
- 审计记录模型的变化：`audit/domain/audit_record.py` 不再自带 hash 纯函数
  （`compute_record_hash` 已删）——链由统一日志持有，`record_hash` 即统
  一日志的 `entry_hash`；`seq` / `prev_hash` / `record_hash` 由追加时填，
  模型只做投影时的校验与呈现。
- `from_dict` 是严进：`LogEntry.from_dict` 遇未知 `schema_version` 直接拒
  绝，不做格式兼容、不做静默转换；旧格式行缺新字段时报 `ValidationError`
  （字段缺失或非法），而不是裸 `TypeError` 冒到 CLI。读到损坏行跳过并计
  数，绝不静默改写或“修复”日志；没有删除日志条目的命令。

### 12.2 Hash 链与追加规则（硬规则）

- 只追加：追加写一行 → flush → fsync，永不原地改写、永不删除单行；每行
  自带 `schema_version`。
- 入链：append 时按链尾定 seq（上一条 +1）与 prev_hash，再算 entry_hash
  （覆盖除自身外的全部字段）；链尾若损坏（最后一行解析失败），拒绝追加
  ——日志坏了不能静默续写，须人工核查（verify 会报告）。
- 追加持锁：append 的“读链尾 → 定 seq → 写”是读-改-写，整个过程包在清
  单写锁里（`platform/locking.file_lock`，锁文件与清单写锁是同一个
  `inventory/installs.json.lock`，不另起一把）；两个进程并发追加不会算出
  同一个 seq。读不加锁（append-only，读到写一半的尾行只计 corrupt，不改
  日志）。
- 轮换只按大小改名（`audit-YYYYMMDDTHHMMSS.jsonl`），不改内容；读的时候
  把轮换文件（按名排序）+ 当前文件拼起来读；读的顺序就是链的顺序，
  `read_all` 不按时间戳重排（verify 依赖文件顺序）。
- 常量：`settings.LOG_SCHEMA_VERSION = 1`、`LOG_NAME = "audit.jsonl"`、
  `LOG_MAX_BYTES = 5 MiB`。

### 12.3 锁复用（R-02 的锁，R-05 复用）

- Phase 10 R-02 立锁时已定：事件/审计日志只追加写、无读-改-写，本期不走
  这把锁；合并后的链式追加（读链尾定 seq）是读-改-写，R-05 合并时复用同
  一把锁，不另起一把（§11.2）。`UnifiedLog` 的锁路径由日志路径的父目录 +
  清单名推出来（`_manifest_lock_path`），必须等于
  `platform/locking.lock_path_for(ctx)`，测试
  `test_unified_log_lock_path_is_manifest_lock` 守住。
- 锁文件里仍只写持有者信息（pid/argv/开始时间），不写日志内容。

### 12.4 一次性迁移（37 + 4 = 41 + 1 标记 = 42）

- `log/services/migration.py::migrate_legacy_logs(ctx, dry_run=False)`：读
  旧 `events.jsonl`（37 条事件）与旧 `audit.jsonl`（4 条审计记录），按原
  时间顺序重写入统一日志，末尾追加一条迁移标记事件
  （`airctl.log_merged`，`entry_kind="event"`，payload 含
  `events_migrated` / `audit_migrated` / `total` / 首末事件时间与说明），
  共 42 行（seq 1–42）。`dry_run` 只计数、不写。
- 原 seq 与原 `record_hash` 不丢：每条迁移进来的条目带 `origin`
  （`{"source": "merged", "file": "events.jsonl"|"audit.jsonl", "index":
  <原行号>}`，审计条目的原 seq 与 record_hash 也在 origin 里）；正常追
  加的条目 `origin` 为 `{}`。`events show` / `audit-log show` 在 origin
  非空时把它打出来（见 §12.5）。
- 拒绝条件（大声拒绝，不静默续写）：已迁移过（统一日志里已有
  `airctl.log_merged` 标记）→ 第二次运行拒绝；旧审计链断裂 → 拒绝；旧
  事件行损坏 → 拒绝。迁移本身不删旧文件——旧 `events.jsonl` 由操作者在
  核对计数（37+4=41+1=42）后删除；服务器上删除已完成，旧文件只剩
  Phase 11 备份里的一份。
- 拒绝的 reason 带 safe_detail（Phase 11 同步修）：`sshd config set` 被更
  早 drop-in 锁定时，拒绝原因里点名锁定文件——通用 `safe_message` 与安
  全细节 `safe_detail` 分开，`command_span` 把两者都写进审计 reason
  （`[AIR-INPUT-001] 输入无效。；锁定文件：60-cloudimg-settings.conf…`），
  CLI 只打印 `safe_message` + `safe_detail`，不打印可能含路径与参数的
  message 原文。

### 12.5 查询：三个投影与迁移 origin

- `airctl events list/show`、`airctl audit-log list/show/verify`、`airctl
  alerts list` 都读统一日志：`events` 是 `entry_kind="event"` 的投影，
  `audit-log` 是 `entry_kind="audit"` 的投影，`alerts` 是事件上的告警投
  影。命令本身的含义与参数不变（`audit-log verify` 校验整条链的 hash 与
  计数，审计投影的完整性即整条链的完整性；缺口事件 `airctl.audit_gap`
  仍按事件计）。
- `events show <id>` 与 `audit-log show <id>`：迁移进来的条目额外打印
  `origin`（source="merged"、原文件、原行号/原 seq），让“这条记录从哪
  来”可查；正常追加的条目没有 origin 段。
- 回填（`audit-log backfill`）只读统一日志里的事件投影（不再读
  `events.jsonl`）：只回填 `AUDITED_EVENT_KINDS` 里的写操作事件，按
  `source_event_id` 去重，可重复跑；时间戳与 actor 取自事件原文，不编
  造；最后写一条 `audit.backfill` 标记，说明覆盖窗口与“Phase 1–7 的逐
  条历史未单独记录”的边界。

> 落地记录已移至 [Phase 11 落地记录：统一日志迁移](../history/phase-11-unified-log.md)，此处只留指针，不重复内容。
> 落地记录（Phase 12）已移至 [Phase 12 落地记录：拒绝审计丢失的根因修复](../history/phase-12-refusal-audit.md)，此处只留指针，不重复内容。
