# Phase 19 落地记录：审计缺口确认（gap acknowledgement）

> 日期：2026-12-11。任务：补 Phase 13 留下的尾巴——审计日志里有 1 条
> 永久缺口（bots 组创建记录丢失，2026-12-11T06:26:31+00:00），按
> Phase 13 设计任何缺口都让健康 DEGRADED，健康永远回不到 UP。
> 用户原话：`你自己补充`（信任架构师自行决定）。决定见
> `decisions/adr-011-gap-acknowledgement.md`，测试文件
> `tests/test_phase19_gap_ack.py`（23 个）。
>
> 同期补文档（Part B）：`ARCHITECTURE.md` 变更表补 Phase 17 行；
> 服务器文档树补 6 个缺失文件（phase-16-p1、phase-17-user-group、
> user-group 模块、adr-009、adr-010、ops-execution 模块）与 2 个
> 本地超前的文件（ARCHITECTURE-refinement.md、
> architecture/README.md）；Phase 19 文档同步进服务器。

## 1. 问题

- 缺口：2026-12-11T06:26:31+00:00，`user.group_create`（bots 组）
  的审计记录因 `subject_type "group"` 未登记而写失败，只剩一条
  `airctl.audit_gap` 事件（统一日志 seq 57，
  id `93050052b6254348b0e913e5e09b54d1`）。修复（Phase 18 补
  `"group"` 进两处 `SUBJECT_TYPES`）已落地，但丢失的记录无法
  重建——按设计不编造审计记录。
- 后果：`airctl health` 总体 DEGRADED（audit_gaps 检查 degraded），
  且没有任何合法途径回到 UP：缺口是历史事实，删不掉、改不得。

## 2. 决定（ADR-011 摘要）

确认是一条**新追加的审计记录**，不是缺口的修改：

- 新命令 `airctl audit-log acknowledge --gap <引用> --reason <原因>
  [--yes]`，追加 `audit.gap_acknowledge` 审计记录（actor=ops，
  invoked_by=原始调用方，subject=缺口规范引用，reason=确认原因，
  after=缺口快照）。缺口事件本身不删、不改、不重写。
- 引用形式：缺口事件 id（全长或 ≥8 字符前缀）、`seq:<n>`、缺口
  时间戳；落点缺口（audit-gaps.jsonl）用其 `at` 时间。解析不到
  大声失败，不猜。
- reason 必填（argparse + 服务层双重强制）；重复确认明确拒绝
  （不是静默 no-op），错误里带首次确认的时间与确认人。
- 健康规则：只有**未确认**的缺口拉低健康。已确认的缺口仍计入
  `total_gaps`，单列 `acknowledged_gaps` / `unacknowledged_gaps`；
  未确认归零时健康 UP。`verify` 永不谎称“0 缺口”。
- `last_audit_append` 不改写历史：缺口全确认后它仍是 failed，
  但 detail 注明“缺口已确认”；它不参与总体判定（总体只看
  down / degraded）。
- 不进 `AUDITED_COMMANDS` 表（与 backfill 同理：确认命令自己
  就是审计写操作，进了表会被 `command_span` 再补记一条重复记录）。
- 不新增 sudoers 规则：确认走正常调用路径、内部以 ops 执行，
  audit.jsonl 本就属组 ops 可写。

## 3. 改动

| 文件 | 改动 |
|---|---|
| `airctl_pkg/audit/services/audit_service.py` | `GAP_ACK_ACTION`、`resolve_gap`、`acknowledge_gap`、`list_acknowledgements`；`gap_summary` 带确认明细 |
| `airctl_pkg/events/services/event_projection.py` | `audit_gap_summary` 接受 `acknowledgements`，输出已确认/未确认拆分 |
| `airctl_pkg/services/health.py` | audit_gaps 只看未确认缺口；`last_audit_append` 全确认时注明已确认；只读统一日志，不 import 审计包 |
| `airctl_pkg/services/observer.py` | status 快照 audit 段带确认明细（同上，只读日志） |
| `airctl_pkg/interfaces/cli.py` | `audit-log acknowledge` 子命令；`verify` 输出确认明细；status 缺口段标题带拆分 |
| `tests/test_phase19_gap_ack.py` | 23 个（见 §4） |
| `tests/test_phase13_audit_visibility.py` | status 标题期望改为新格式（行为变更，非放宽） |

## 4. 测试（本地 23/23，服务器全量见 §5）

- happy path：确认记录进链（seq、actor、reason、after 快照），
  缺口事件仍在链上，链校验通过，`audit-log show` 可查确认记录。
- 引用：id 前缀 / `seq:` / 时间戳 / 落点缺口时间戳；未知引用
  （坏 id、坏 seq、坏时间戳、空引用）全部大声失败且不写记录。
- reason：空 / 全空白失败；缺 `--reason` 是 argparse 错误（退出 2）。
- 重复确认：第二次明确拒绝，日志里仍只有一条确认记录；换引用
  形式（时间戳）指同一缺口也拒绝。
- 健康跃迁：未确认 → DEGRADED；确认后 → UP；剩一条未确认仍
  DEGRADED；两缺口确认一条、剩一条时拆分计数正确。
- verify：确认前后都报“总数 1 条（已确认 0/1 条，未确认 1/0 条）”，
  不出现“0 缺口”/“无审计缺口”；链仍通过。
- CLI：`--yes` 端到端、未知缺口返回 1、重复确认返回 1、交互取消
  不写记录、确认命令不被 `command_span` 重复审计。
- 非侵入：health.py、observer.py 仍不 import 审计包。

## 5. 部署与真实确认

- 备份：`/aircreach/backups/2026-12-11-airctl-phase19-gap-ack/`
  （整树 + installs.json + observed.json + audit.jsonl，md5 校验）。
- 部署：单文件 scp + sudo cp，md5 校验；服务器全量测试
  `sudo env -u SUDO_USER python3 -m unittest discover -s tests`：
  **737/737**（714 基线 + 23 新增；本地 2 个 Phase 8 失败是本机
  缺 ops/ubuntu 用户的环境问题，服务器上通过）。
- 真实确认（服务器，调用方 ubuntu → 内部 ops）：
  `airctl audit-log acknowledge --gap
  93050052b6254348b0e913e5e09b54d1 --reason "bots 组创建的审计记录
  因 subject_type 'group' 未登记而丢失（Phase 17 缺陷，Phase 18
  已修复）；丢失的记录无法按设计重建，特此确认。" --yes`。
- 确认前健康 DEGRADED（audit_gaps degraded，未确认 1 条）；
  确认后健康 UP，`audit-log verify` 链通过、总数仍为 1 条
  （已确认 1 条，未确认 0 条），缺口事件 seq 57 仍在链上。
- 未做：确认不解除 `airctl.audit_gap` 的告警投影（alerts 仍有一条
  active warn 告警）。告警是事件历史的投影，确认只影响健康与
  verify；如需联动，需另发 `airctl.audit_gap.resolved` 事件——
  不在本期做，不假装已做。
