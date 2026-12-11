# Phase 13：审计缺口的产品级可见性

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §13（§13.1–§13.7），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 13. Phase 13：审计缺口的产品级可见性（2026-12-11）

### 13.1 问题：缺口只能计数，看不见

Phase 12 修了锁，但 best-effort 的尾巴还在：`UnifiedLog.append` 失败时
`command_span` 只计 gap，gap 事件本身走同一把锁、同一条链，失败就静默
吞掉——拒绝审计的 bug 就是这么丢的。用户决定：不要临时 stderr 打印，
要产品级的方案（“按产品级别的方案适配”）。产品级的意思是：缺口像 drift
一样，是一等状态——有稳定错误码、有输出契约、有地方查（status / verify /
health / alerts）、有落盘、有测试钉住，而不是某次运行里的一行临时输出。

### 13.2 结构化警告通道与 CLI 输出契约

- 格式（`audit/services/audit_service.py::format_gap_warning`，唯一格式源）：
  `[AIR-AUDIT-001] 审计记录未能写入（<reason>），操作本身已完成；缺口已计数。`
  一行，稳定错误码，可读原因，无堆栈，无秘密（reason 先过 `_sanitize_reason`：
  key=value 形秘密脱敏、去换行、截断 200 字符）。双失败时原因后追加一句：
  “缺口事件也未能写入，已记入 audit-gaps.jsonl”。
- 打印点：只在 CLI 的 `main()` 里，命令结束时（成功与拒绝都一样，
  try/finally），把本进程攒下的警告行打到 stderr，一条缺口一行。记录器本身
  没装上时，被审计的写命令发一条 `[AIR-AUDIT-002] 审计记录器未能启动，
  本次写操作将无审计记录；操作本身已完成。`
- CLI 输出契约（新，适用于全部命令）：stdout = 机器可读的结果；stderr =
  警告 / 错误；退出码 = 业务结果。审计写失败不改变退出码（成功仍 0，
  拒绝仍 2）。finally 里不再 import（import 失败会盖掉原结果）：格式函数
  从 main 已抓到的模块引用取，抓不到时用字面量兜底。
- 回填命令（`audit-log backfill`）自建记录器，不走 main 的 recorder：它在
  命令末尾同样把 `gap_warnings()` 打到 stderr。

### 13.3 缺口是可见状态：status / verify / health / alerts

- 唯一规范读口：`audit/services/audit_service.py::gap_summary(ctx)`——日志内
  `airctl.audit_gap` 事件数 + 落点文件里的双失败数（两边不重叠，total_gaps
  是和）+ 各自最后一次的时间与原因。日志读失败或有损坏行时
  `log_readable=False`、计数未知，不编零。
- 纯函数在 `events/services/event_projection.py::audit_gap_summary(events,
  unrecorded, corrupt=0)`——services/* 不能 import 审计包（Phase 9 扫描），
  observer 与 health 经事件投影 + 落点文件读口算同一份摘要，不各写一套。
- `airctl status`：total_gaps > 0 时打“== 审计缺口 ==”警告段（总数、日志内
  缺口事件数与最后一次时间/原因、未能入链的缺口数与最后一次时间/原因）；
  为 0 时不出现。快照 `observed.json` 新增 `audit` 段（同样形状），与 Phase 14
  的 `privileged_reads` 段并存。
- `airctl audit-log verify`：除链校验外，打印缺口事件数、最后一次缺口的时间
  与原因、未能入链的缺口数；缺口本身不改 verify 的退出码（链断 / 损坏行才
  返回 1），缺口是警告。
- `airctl health`（新，精修 R-10 第一步）：见 §13.4。
- 告警：`ALERT_RULES` 加一条 `"airctl.audit_gap": "warn"`——缺口事件进日志
  就产生一条 warn 告警，走 `rebuild_alerts` 同一套去重 / 解除规则；告警逻辑
  不进审计包，告警消费日志，不写日志。缺口事件进不了日志时（双失败）没有
  事件可投影，告警发不出——那条路走 stderr 警告 + 落点文件（见失败矩阵）。

### 13.4 健康端点：`airctl health`（R-10 第一步）

- `services/health.py::collect_health(ctx)`（L3）+ `domain/health.py`（L2
  模型：`CheckResult` + `overall_status` 纯函数）+ `interfaces/api.py::health()`
  （同一 L3 函数，CLI 与 api 共用）。api 驱动端口的全面重写
  （health/info/list/ssh_list/events_list 全部调 L3 用例、CLI 变薄壳）仍是
  P1 待办，不在本期。
- 只读：不写统一日志、不写清单、不进审计、不往日志里写“探针”记录。
- 检查项：`unified_log`（hash 链 verify + 记录数 + 损坏行）、`audit_gaps`
  （缺口摘要）、`last_audit_append`（最近一次审计追加：无缺口且日志可读 →
  ok；有缺口 → failed，取两边最晚一次缺口的时间与原因——即使日志不可读，
  落点文件里的失败也是已知失败；零缺口且日志不可读 → unknown）、
  `manifest_lock`（存在性、mode、属主；mode 须是 0660，Phase 12 的自愈值；
  文件尚未创建 → unknown）、`manifest`（可读、可解析）。
- 总体：任一项 down → DOWN；无 down 但有 degraded → DEGRADED；其余 UP
  （unknown 不拉低总体，但 detail 写明原因）。
- 输出：stdout 只有 JSON；总体 DOWN 时返回 1，DEGRADED 与 UP 返回 0
  （DEGRADED 是报告，不是命令失败）。

### 13.5 落点文件：`inventory/audit-gaps.jsonl`

- 统一日志的伴生文件，一行一个 JSON（`{at, action, reason,
  gap_event_failed}`），只在双失败时写，不走 hash 链、不走清单写锁（锁本身
  可能就是坏掉的那一环）。append-only（O_APPEND + fsync），与统一日志同一哲学。
- IO 在 `log/infrastructure/unified_log.py`（`append_unrecorded_gap` /
  `read_unrecorded_gaps` / `unrecorded_gaps_path`）：审计包拥有“何时写”，
  log 包拥有“文件格式与读写”，services/* 经这里读——Phase 9 扫描只允许
  audit/、interfaces/cli.py、log/services/migration.py 接线审计，services
  读缺口只能走 log 包，不 import 审计包。文件名在
  `settings.AUDIT_GAPS_NAME`。
- 读到损坏行跳过并计数；文件不存在返回空。日志恢复后不清掉——缺口是历史
  事实，只由人确认后处理。
- 注意：落点文件与统一日志同目录，目录本身不可写 / 磁盘满时它也写不上
  （见失败矩阵最后一行）。

### 13.6 失败矩阵（三种情况，用户看到什么）

| 情况 | 日志里有什么 | 用户在当次运行看到什么 | 事后在哪里查 |
|---|---|---|---|
| 主写失败，缺口事件成功 | 一条 `airctl.audit_gap` 事件（warn） | stderr 一行 `[AIR-AUDIT-001]`；退出码不变 | status 警告段 / verify（缺口事件数 + 最后一次）/ health（`audit_gaps` degraded，`last_audit_append` failed）/ alerts（一条 warn 告警） |
| 主写失败，缺口事件也失败（双失败） | 什么也没有（日志本身坏了） | stderr 一行 `[AIR-AUDIT-001]`（原因后附“缺口事件也未能写入，已记入 audit-gaps.jsonl”）；退出码不变 | 落点文件 `audit-gaps.jsonl`；status / verify / health 的“未能入链的缺口”数 |
| 双失败，且落点文件也写不上（同目录不可写 / 磁盘满） | 什么也没有 | 只有当次进程的 stderr 一行 `[AIR-AUDIT-001]`（进程结束即消失）；退出码不变 | 查不到——这是诚实边界：三条写路径（日志、缺口事件、落点）共用同一个坏掉的目录 / 磁盘，无处落盘。health 此时报 `unified_log` down / `log_readable` false，至少能看到“日志坏了” |
| 记录器没装上（`install_recorder` 失败） | 什么也没有 | stderr 一行 `[AIR-AUDIT-002]`（只在被审计的写命令上） | 无——审计本身不可用时无处可查 |

### 13.7 非侵入边界（Phase 9 的规矩不变）

- 业务文件（domain/、services/、plugins/、platform/）仍不 import 审计包；
  审计接线只在 audit/、interfaces/cli.py、log/services/migration.py。新增的
  services/health.py 与 observer.py 的改动经事件投影 + log 包读口读缺口，
  不 import 审计包；`tests/test_phase13_audit_visibility.py` 用 AST 扫描把
  这两条钉住（沿用 `test_phase9_audit.py` 的手法）。
- 审计包的 import 白名单不变（audit / events / log / settings /
  domain.errors）；本期新增的 import（`events.event_projection`、
  `log.unified_log` 的落点函数）都在白名单内。
- 告警不进审计包；health 不写日志；status 的 `audit` 段是派生摘要，不替代 drift。

> 落地记录已移至 [Phase 13 落地记录：审计缺口的产品级可见性](../history/phase-13-audit-visibility.md)，此处只留指针，不重复内容。
