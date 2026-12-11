# 审计模块（Phase 9）

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §10（§10.1–§10.8），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 10. 审计模块（Phase 9，2026-12-10）

> 状态：**已落地的独立模块，不是告警的附属品**。告警是实时判断
> （“这件事要不要马上叫人”），审计是耐久、可查询的事实记录
> （“谁在什么时候从哪里对什么做了什么、结果如何”）。告警消费
> 事件；审计也消费事件，但审计的记录、存储、校验与查询是自己
> 的，不与告警投影合用一张表、不共用一条判定规则。

### 10.1 成熟参考（只借模式，不抄代码）

| 参考 | 借了什么 | 怎么落地的 |
|---|---|---|
| **Linux auditd** | 内核审计子系统：独立的审计守护进程收规则命中记录，审计日志与业务进程分离；`ausearch` / `aureport` 只读查询，日志本身不可改 | 审计是独立包 `airctl_pkg/audit/`，业务进程只发事件、不写审计；查询（`audit-log list/show/verify`）只读审计日志 |
| **Kubernetes audit logs** | API Server 的审计策略：只记写操作（create/update/delete）与拒绝，不记每一次 GET；每条记录含 user、verb、object、responseStatus、requestURI、sourceIPs | 只审写操作与拒绝（§10.3），不审读操作；记录含 actor、action、subject、outcome、host |
| **AWS CloudTrail** | 所有 API 调用留痕；日志文件完整性校验（hash 链 / 摘要文件）让篡改可被发现；日志投递失败本身也留痕 | hash 链（§10.2）+ 审计缺口事件 `airctl.audit_gap`（写失败本身留痕） |
| **SIEM（Splunk / Elastic）** | 统一采集、归一化字段、长期保留、可导出；消费方（告警规则、报表）只读日志，不反写 | 审计日志是 JSONL（每行自带 `schema_version` 的归一化记录），SIEM / 告警规则是未来的只读消费方（§10.8）；本期不建导出器、不留空壳接口 |

### 10.2 审计记录 schema 与 hash 链

审计日志：`inventory/audit.jsonl`（清单同目录），一行一条记录。
每条记录：

```json
{
  "schema_version": 1,
  "seq": 42,
  "id": "<uuid4 hex>",
  "timestamp": "2026-12-10T18:31:38+00:00",
  "actor": "ops",
  "action": "ssh.key_add",
  "subject": "SHA256:...",
  "subject_type": "key",
  "outcome": "success",
  "reason": "",
  "source": "event",
  "source_event_id": "<派生自哪条事件>",
  "correlation_id": "<一次命令的关联 id>",
  "host": "aircreach-tokyo-server",
  "before": {"setting": "ClientAliveInterval", "value": "300"},
  "after": {"setting": "ClientAliveInterval", "value": "0"},
  "prev_hash": "<前一条记录的 record_hash，全零为创世>",
  "record_hash": "<除 record_hash 外全部字段的 sha256>"
}
```

字段规则：

- `actor`：触发方用户名（ops / ubuntu / system / unknown），永不是秘密。
- `action`：小写点分动作名，如 `ssh.key_add`、`systemd.unit_install`。
- `subject`：动作主体——用户名、密钥指纹、unit 名、服务名；**永不放
  密钥材料、token、公钥全文**（构造时过秘密校验，与事件模型同一条
  规则：密码/token/私钥类字段名或值形态即拒绝）。
- `before` / `after`：操作前后的**公开摘要**——hash、计数、新旧值，
  不是文件全文。sshd 配置变更拆成 before/after（旧值/新值）；其余
  写操作事件的 payload 全进 after（payload 本身已过事件的秘密校验）。
- `outcome`：`success` / `failure` / `refused`（拒绝是独立的结果，
  不是失败——拒绝意味着安全检查生效了）。
- `source`：`event`（事件订阅派生）/ `cli`（边界包装器补记）/
  `backfill`（回填，见 §10.5）。
- `timestamp`：UTC ISO；只有 `source=backfill` 才允许写 `"unknown"`
  （无可验证时间戳时宁可写 unknown，不编造）。
- `seq` / `prev_hash` / `record_hash`：由 `AuditLog.append` 在追加
  时按链尾定，不由调用方自造。`record_hash = sha256(规范 JSON)`，
  规范 JSON 是除 `record_hash` 外全部字段的排序 key、紧凑分隔序列化。
- Hash 链校验（`audit-log verify`）：seq 从 1 开始连续；每条
  `prev_hash` 等于前一条的 `record_hash`（第一条接全零创世 hash）；
  每条 `record_hash` 与内容相符；id 不重复。删一条记录 → seq 缺口；
  改一条内容 → 该条 hash 对不上，且之后所有 `prev_hash` 全断；
  verify 定位到 seq，不静默“修复”。
- 轮换：只按大小（默认 5 MiB，`AUDIT_LOG_MAX_BYTES`）改名归档
  （`audit-YYYYMMDDTHHMMSS.jsonl`），不改内容；读时轮换文件 +
  当前文件按时间顺序拼起来，链跨文件不断。保留：默认无限期保留，
  只轮换、不删除；长期归档与 SIEM 导出是未来的消费方工作（§10.8），
  本期不删、不设过期。

### 10.3 审什么、不审什么

| 审（写操作与拒绝） | 不审 | 原因 |
|---|---|---|
| ssh add / disable / enable / revoke / rotate | 每次 `ssh list` / `config show` / `verify` | 读操作会淹没日志；Kubernetes audit 也是只记写操作 |
| sshd config set | `status` / `audit` 的直接探测 | 探测是读，且每次跑都有 drift 快照 |
| service install / start / stop / restart / remove / disable、service adopt | `service list/status/logs`、`systemd discover` | 同上 |
| add（登记服务）、install（apt/binary）、migrate | backup（备份本身是写备份文件，不是改被管状态）、export（只读导出） | backup/export 不改变被管系统的状态 |
| 全部写命令的**拒绝**（安全检查挡下）与**失败** | 成功的读命令 | 拒绝本身就是审计价值最高的记录（谁试图做不该做的事） |
| 审计写失败本身（audit gap，见 §10.4） | drift 事件（观测到的状态差异，不是“谁做了什么”） | drift 是观测，不是操作；它已有事件日志 |

### 10.4 非侵入三原则（本模块的硬边界）

**（1）业务路径非侵入——审计失败永不改变业务结果。**

- 审计写是 best-effort：事件订阅回调抛异常由总线捕获（总线
  本来就隔离订阅者）；`AuditRecorder` 再守一层，自己的异常只
  计 gap、不向上传；CLI 边界的 `command_span` 把审计写包在
  try/except 里，原函数的返回值与异常原样透传。
- 写命令成功，即使审计写失败也成功；失败本身被审计为一条缺口：
  gap 计数 + 1，并向事件总线发 `airctl.audit_gap`（事件日志是
  另一份存储，审计日志坏了事件日志通常还在）。订阅者收到
  `airctl.audit_gap` 时直接忽略（不在审计的事件白名单里），不会递归。
- 审计日志链尾损坏时 `append` 拒绝续写——坏了的链不能静默续成
  一条断链，须人工用 `audit-log verify` 核查后处理。

**（2）目标系统非侵入——审计不改被审计的东西。**

- 不改 sshd / systemd / 文件系统行为：不为审计改任何配置、不装
  改变目标的守护进程、不做会改变状态的轮询；只读事件日志与命令
  结果（这些是 airctl 自己产生的），不主动探测目标。
- 明确需要改日志级别才能拿到的数据（如 sshd `LogLevel VERBOSE`
  才能有的 key-use last_seen，见 §9.7.6），**不静默开启**：那是
  显式的 opt-in，须用户另案批准。本期审计的 `last_seen` 仍写
  unknown，不为审计放大日志量。
- 审计只写自己的文件（`inventory/audit.jsonl` 及其轮换文件），
  永不写清单、不写任何被审计的文件。

**（3）日志非侵入——审计日志只追加、不可改。**

- append-only：追加 + flush + fsync，永不原地改写、永不删单行；
  损坏行只跳过并计数，绝不“修复”日志。没有删除审计记录的命令
  （`verify` 失败也不删）。
- 查询（`list/show/verify/backfill --dry-run`）永不改日志；
  回填是唯一的“补写”入口，且只追加、只认事件原文（§10.5）。

### 10.5 回填（backfill，非侵入、只读事件日志）

- `airctl audit-log backfill [--dry-run]`：读 `events.jsonl`，把
  其中写操作事件（§10.7 的白名单）变成审计记录，`source=backfill`、
  时间戳与 actor 取自事件原文。已入链的按 `source_event_id` 去重，
  可重复跑；`--dry-run` 只计数、不写。
- 覆盖边界（诚实记录，不编造）：回填只覆盖事件日志里有的写操作。
  本次回填的事件窗口内只有 2 条写操作事件（komari-agent 收编的
  `systemd.unit_removed` / `systemd.unit_installed`，2026-12-10
  18:31:37/38 UTC），其余 14 条是 drift/观测事件，不进审计。
  Phase 1–7（2026-12-10）的逐条操作历史没有可验证的时间戳与
  actor，**未单独编造记录**；回填最后写一条 `audit.backfill`
  标记，写明事件窗口、新增条数与这条边界。将来如需补 Phase 1–7
  的逐条记录，只能以备份目录时间戳等可验证来源逐条核对后补，
  不能批量推断。
- 回填不读被审计的目标系统，只读事件日志；不改事件日志。

### 10.6 代码非侵入：AOP 式接线（Java → Python 映射）

审计是横切关注点（cross-cutting concern），不能撒在业务代码里。
业务模块**不得** import 审计、**不得**调审计、**不得**在函数体内
混审计行。接线只有两处，都在审计包与 CLI 边界：

| Java（Spring AOP / AspectJ） | Python-stdlib 等价（本代码库，无第三方 AOP 库） | 落点 |
|---|---|---|
| `@Aspect` 切面：横切逻辑集中一处 | `airctl_pkg/audit/` 整包就是切面 | `audit/` |
| Pointcut `execution(* com.example.service.*.*(..))`：哪些方法被切 | `audit/boundary.py::AUDITED_COMMANDS`：被审计的命令显式列成表 | `audit/boundary.py` |
| `@Around` + `ProceedingJoinPoint.proceed()`：包住原方法、调原方法、记结果 | `AuditRecorder.command_span`（`contextlib.contextmanager`）：`with` 包住一次命令分发，`yield` 处调原函数，结果与异常原样透传 | `audit/services/audit_service.py` + `interfaces/cli.py::main()` |
| `@AfterThrowing`：异常时记一条 | `command_span` 的 `except AirctlError → refused` / `except BaseException → failure` 分支 | 同上 |
| `@Audited` 标记注解：业务方法只贴标记，框架干活 | 本表就是标记：一个命令被审计当且仅当它在 `AUDITED_COMMANDS` 里；业务方法体上不贴任何标记 | `audit/boundary.py` |
| Interceptor / Filter 链：请求进 handler 前后各跑一遍 | CLI 分发链：`main()` 里“装记录器 → 查表 → 包 span → 分发”是唯一的中间件位置 | `interfaces/cli.py::main()` |
| 事件订阅（Spring `@EventListener`） | 事件订阅（主路）：业务发事件，审计订阅；业务代码零审计代码 | `AuditRecorder.install()` 订阅 `events` 总线 |

代码 sketch（示意，非全文；全文见源码）：

```java
// Java：切面与业务分离
@Aspect
class AuditAspect {
  @Around("execution(* com.example.service.*.*(..))")
  Object audited(ProceedingJoinPoint jp) throws Throwable {
    try { Object r = jp.proceed(); record("success"); return r; }
    catch (Refused e) { record("refused"); throw e; }
  }
}
```

```python
# Python-stdlib 等价：装饰器/上下文管理器 + 显式接线表，不在业务函数体内
# audit/boundary.py：AUDITED_COMMANDS = {("ssh", "add"): ("ssh.key_add", ...), ...}
# interfaces/cli.py::main()：唯一接线点
with recorder.command_span(action, subject, subject_type):  # @Around
    return _dispatch()  # ProceedingJoinPoint.proceed()
# audit/services/audit_service.py::command_span：yield 前后记 outcome，
# AirctlError → refused，其它异常 → failure，异常原样重抛。
```

接线位置（全量，grep 可验）：

- `airctl_pkg/audit/`：记录模型（`domain/audit_record.py`）、
  日志（`infrastructure/audit_log.py`）、记录器与订阅
  （`services/audit_service.py`）、边界接线表（`boundary.py`）。
- `airctl_pkg/interfaces/cli.py::main()`：装记录器
  （`install_recorder(ctx)`）+ 用 `command_span` 包住分发；
  另有 `audit-log list/show/verify/backfill` 四个只读/回填命令
  与 `audit` 末尾的审计日志摘要（只读）。
- 业务文件零审计：`domain/*`、`services/*` 的业务逻辑、
  `plugins/*`、`platform/*` 均不 import `airctl_pkg.audit`
  （`tests/test_phase9_audit.py::TestCodeNonInvasive` 用 AST
  扫描守住；`services/audit_service.py` 是 Phase 1 的
  stray/drift 直接检查，名字里的 audit 与本包无关，它本身也不
  import 本包）。
- 已知缺口（不藏）：`init` / `uninstall` 不在接线表里——它们在
  Context 引导前后跑，记录器那时不可靠；它们的备份与确认输出
  本身就是记录。`add` / `install`（apt/binary）成功时无事件，
  由 `command_span` 补记 success（事件白名单与接线表须对照，
  见 §10.7）；`service adopt` 是复合操作：两个事件各记一条，
  span 再补一条 `systemd.unit_adopt` 汇总记录。

### 10.7 发布者 / 订阅者对照（Phase 6 事件 → 审计记录）

订阅白名单（`EVENT_KIND_TO_ACTION`，唯一来源）：

| 事件 kind | 审计 action | 主体 |
|---|---|---|
| `ssh.key_added` | `ssh.key_add` | 指纹 |
| `ssh.key_disabled` | `ssh.key_disable` | 指纹 |
| `ssh.key_enabled` | `ssh.key_enable` | 指纹 |
| `ssh.key_revoked` | `ssh.key_revoke` | 指纹 |
| `ssh.key_rotated` | `ssh.key_rotate` | 新指纹 |
| `ssh.sshd_config_changed` | `ssh.sshd_config_set` | `sshd` |
| `systemd.unit_installed` | `systemd.unit_install` | unit 名 |
| `systemd.unit_started` | `systemd.unit_start` | unit 名 |
| `systemd.unit_stopped` | `systemd.unit_stop` | unit 名 |
| `systemd.unit_restarted` | `systemd.unit_restart` | unit 名 |
| `systemd.unit_removed` | `systemd.unit_remove` | unit 名 |
| `systemd.unit_disabled` | `systemd.unit_disable` | unit 名 |

去重：同一事件 id 只记一次（订阅时预读已入链的
`source_event_id` + 进程内集合）；`command_span` 在命令出口
处查 covered 集合——成功且已有事件的命令不重复记，成功但无
事件的命令补记，拒绝/失败的命令补记。复合操作（rotate、adopt）
按步骤各记一条，不合并成一条（合并会丢步骤）。

### 10.8 CLI 与下一个消费方

```text
airctl audit-log list [--actor] [--action] [--subject] [--since] [--until] [--limit]
airctl audit-log show <id>          # 全长或 ≥8 字符前缀
airctl audit-log verify             # hash 链 + 计数 + 缺口事件数；链断/有损坏行返回 1
airctl audit-log backfill [--dry-run]
```

- `airctl audit` 的含义不变（stray/drift 直接检查）；末尾多一节
  审计日志摘要（记录数 + hash 链状态），只读，读失败不影响结果。
- 没有删除审计记录的命令；`verify` 只读。
- 下一个消费方（本期不做，只写清接口）：
  - **SIEM 导出**：读 `inventory/audit.jsonl`（+ 轮换文件），每行
    已是归一化 JSON；按 `seq` 续传，`verify` 的结果可作导出前
    的完整性门禁；不要扫文件系统、不要解析 CLI 输出。
  - **告警规则（audit gap）**：`airctl.audit_gap` 事件已在事件
    日志里，`ALERT_RULES` 加一行即可对“审计写失败”告警；不要在
    审计包里写告警逻辑。
  - **前端 / 服务订阅**：读审计日志或订阅同一总线；审计包不为
    它们加接口。

> 落地记录已移至 [Phase 9 落地记录：审计模块](../history/phase-09-audit.md)，此处只留指针，不重复内容。
