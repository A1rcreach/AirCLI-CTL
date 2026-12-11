# 事件驱动基础框架（Phase 6）

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §8，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 8. 事件驱动基础框架（Phase 6，2026-12-10）

> 状态：**已落地的基础能力包，不是必经之路**。事件框架供需要的模块选用；不适合走事件的地方继续用直接调用或 SPI（见 §8.1 决策规则）。本节定模式、定边界、定“怎么加新事件”，不把所有模块强制改成事件驱动。

### 8.1 决策规则：事件 / 直接调用 / SPI，三选一

| 形式 | 用在什么时候 | 例子 | 本框架里的位置 |
|---|---|---|---|
| **事件（Event-driven，总线）** | “发生了什么，多方可能关心，异步可以”：发布者不知道谁在听，消费者不止一个，晚一点知道也没关系 | 告警、审计投影、状态快照摘要、将来服务/前端的订阅 | `airctl_pkg/events/`：总线 + 日志 + 投影 |
| **直接调用（Direct call）** | “一个调用方，马上要答案”：同步、强一致，调用方要拿到结果才继续 | CLI 命令先校验再写、写完报告结果；`status` 的实时探测与对照；`audit` 的直接检查 | 现有各模块不变：`status` / `audit` 的直接探测路径仍是权威读路径 |
| **SPI / 插件接口** | “一个接口，多个可换的实现”：服务拥有生命周期，插件实现它；换实现不改调用方 | service 生命周期的 systemd 插件、容器插件、timer 插件 | **不是本期内容**，不与事件总线混淆：插件是扩展机制，总线是通知机制。下一阶段（komari 收编 + service/systemd 插件拆分，见 §8.5）再设计 SPI |

三条都不许混用：不要为了“统一”把同步强一致的操作改成事件（调用方等不到答案），不要把多方订阅的通知写成直接调用（每加一个消费者就改一次发布者），不要把插件接口说成事件订阅（插件是“谁来干活”，事件是“发生了什么”）。

### 8.2 参考的成熟设计（只借模式，不抄代码）

| 参考 | 借了什么 | 怎么落地的 |
|---|---|---|
| **Kubernetes Events / informers** | watch（订阅新事件）+ resync（定期全量重读，只在变化时通知） | observer 的 `sync_drift_events`：每次 `status` 全量读 drift，但只对“新出现 / 已消失”的 drift 发事件；已存在的 drift 不重复发。`airctl events list` 就是 resync 的读口 |
| **Prometheus Alertmanager** | grouping（按 kind+subject 分组）、dedup（同一组只一条告警，count++）、silence、routing | 告警投影只取 grouping + dedup：同一 `(kind, subject)` 在 24h 去重窗口内只一条告警，重复事件 count++、last_seen 后移；`<kind>.resolved` 事件解除告警。silence 与 routing 是将来扩展，本期不做、不留空壳接口 |
| **Event Sourcing（Greg Young / Martin Fowler）** | append-only 事件日志是事实来源；快照/投影是派生状态，可重算；快照不是来源 | `inventory/events.jsonl` 是唯一事实：只追加、fsync 写、永不原地改写；告警与快照 `events` 段都是读日志重算的投影，删了重算即可恢复 |
| **Observer / Pub-Sub** | 发布者只依赖总线接口，订阅者只依赖事件类型 | `events/infrastructure/event_bus.py`：同步进程内总线；订阅者抛异常不中断其他订阅者、不让发布者失败 |
| **Linux systemd journal** | 只追加的日志本身就是事件存储，查询是派生 | 事件日志就是单节点 stdlib 版的同一思想：不另建数据库，文件本身就是存储；读侧（`events list` / `alerts list` / 快照 `events` 段）全是派生查询 |

### 8.3 包结构与模式

```text
airctl_pkg/events/
  domain/events.py            Event 模型（frozen dataclass，不可变）
  infrastructure/event_bus.py EventBus：同步进程内 Pub-Sub（Observer）
  infrastructure/event_log.py EventLog：append-only JSONL（Event Sourcing 的存储）
  services/event_projection.py 读侧投影：告警规则、去重、drift→event 映射（CQRS 的 Q）
  services/emitter.py          发布入口：写命令记事件、observer 同步 drift 事件（CQRS 的 C 侧出口）
```

- **Event 模型**：`id`（uuid4 hex）、`timestamp`（UTC ISO）、`source`（ssh/systemd/service/airctl）、`kind`（`<source>.<发生了什么>`，如 `ssh.key_added`）、`severity`（info/warn/critical）、`actor`（ops/user/system）、`subject`（指纹/unit 名/服务名）、`payload`（小而结构化的公开数据）、`correlation_id`（一次命令 → 它的事件 → 它的结果）。每条记录自带 `schema_version: 1`（唯一当前版本，不是兼容层；读到其他版本直接拒绝，不转换——旧记录要读，先从 live 状态重派生）。
- **秘密不进事件**：构造时校验，payload 含密码/token/私钥类字段名、`-----BEGIN ... PRIVATE KEY-----`、`token=` 形赋值即拒绝。公钥全文、指纹、unit 名、设置名可以进；私钥、密码、token 原文永远不进。komari-agent 的 ExecStart token 同理，事件里只记“含敏感参数（已脱敏）”，不记值。
- **事件日志**：`inventory/events.jsonl`（清单同目录），一行一个事件；写 = 追加 + flush + fsync；轮换只按大小（默认 5 MiB）改名归档（`events-YYYYMMDDTHHMMSS.jsonl`），不改内容；读 = 轮换文件（按时间戳+序号排序）+ 当前文件拼起来读；损坏行跳过并计数，绝不改写日志。**没有删除事件的命令**。
- **Adapter（传输层）**：总线与日志之间是接口边界——现在总线是同步进程内实现，日志是本地 JSONL；多节点时把 `EventBus` 换成同一 subscribe/publish 接口的分布式实现（消息队列之类）、把 `EventLog` 换成对应的存储适配器，发布者与订阅者不用改。分布式总线是未来的传输层替换，不是发布者/订阅者的重写。
- **发布者 vs 订阅者**：发布者 = 写命令成功后记一笔事件的模块（ssh key 生命周期、sshd config set、service 生命周期）与 observer 的 drift 同步；订阅者 = 读日志的投影（告警）与将来服务/前端。发布者不知道谁在订阅；订阅者只依赖事件类型。事件包本身不 import 任何业务模块（`services/` 除自身、`platform/`、`interfaces/` 一律不 import），用源码扫描测试守住这条边界。

### 8.4 已经接上的发布者与订阅者（Phase 6 的范围）

**发布者（opt-in，只追加，不改业务返回值；emit 永不抛异常）：**

| 发布者 | 事件 kind | 说明 |
|---|---|---|
| `ssh_keys.add_key` | `ssh.key_added` | 成功后记一笔，subject 是指纹 |
| `ssh_keys.set_key_status` | `ssh.key_disabled` / `ssh.key_enabled` / `ssh.key_revoked` | 按新状态取 kind |
| `ssh_keys.rotate_key` | `ssh.key_rotated` | add + revoke 各已记一笔，这里只记轮换的关联（old/new 指纹） |
| `sshd_config.set_config` | `ssh.sshd_config_changed` | 成功后记一笔，payload 只有设置名与新旧值 |
| `service_manager.install/start/stop/restart/remove/disable` | `systemd.unit_installed/started/stopped/restarted/removed/disabled` | 成功后记一笔，subject 是 unit 名 |
| `observer.collect_status` | 全部 drift kind 的映射（见下表） | 只对新出现/已消失的 drift 发事件；`status` 输出本身不变 |

**drift → event 映射**（`event_projection.DRIFT_TO_EVENT_KIND`，唯一来源；未列出的 drift kind 回退为 `service.<kind>`）：

| drift kind | 事件 kind | drift kind | 事件 kind |
|---|---|---|---|
| `unregistered_key` | `ssh.unregistered_key` | `unit_changed` | `systemd.unit_changed` |
| `missing_key` | `ssh.missing_key` | `unit_not_loaded` | `systemd.unit_not_loaded` |
| `key_changed` | `ssh.key_changed` | `unit_inactive` | `systemd.unit_inactive` |
| `ssh_perms` | `ssh.ssh_perms` | `restart_loop` | `systemd.restart_loop` |
| `sshd_config_changed` | `ssh.sshd_config_changed` | `unregistered_dir` 等服务类 | `service.<同名>` |
| `unregistered_unit` | `systemd.unregistered_unit` | `port_mismatch` / `unknown_listener` / `undeclared_port` 等 | `service.<同名>` |
| `missing_unit` | `systemd.missing_unit` | `unregistered_container` | `service.unregistered_container` |

drift 的主体（subject）：指纹优先（ssh 类，从 detail 提 `SHA256:...`），其次 unit 名（`*.service`），最后服务名。drift 指纹 = kind + subject + detail 的 sha256，用于变化检测。

**订阅者（目前只有一个，告警投影）：**

- 规则（`ALERT_RULES`）：只有 `systemd.restart_loop`（critical）、`systemd.unit_changed`、`ssh.sshd_config_changed`、`ssh.unregistered_key`（warn）产生告警；其他 kind 只进日志，不告警。
- 去重：同一 `(kind, subject)` 在 24h 去重窗口内只一条告警，重复事件 count++、last_seen 后移；窗口外的新事件开一条新告警，旧的标 resolved。`<kind>.resolved` 事件把待处理告警标 resolved。
- `restart_loop` 计数规则（Q7 暂定值）：除 drift 派生的 `systemd.restart_loop` 事件外，也直接数 `systemd.unit_restarted` 事件——同一 subject 在 10 分钟窗口内满 5 次即产生一条告警；与 probe 的 journal/NRestarts 判定互补（probe 看 live 状态，这里看事件历史）。
- 快照 `observed.json` 新增派生 `events` 段（`schema_version`、日志条数、待处理告警数与告警列表）：**只是派生视图，不替代 drift**——`status` / `audit` 的直接探测路径仍是权威读路径，`observed.json` 不再是“事件的来源”，事件日志才是。
- CLI（只读）：`airctl events list [--kind] [--severity] [--since] [--subject] [--limit]`（`--since` 接受 ISO 时间或 `10m` / `6h` / `7d`）、`airctl events show <id>`（全长或 ≥8 字符前缀）、`airctl alerts list [--status active|resolved|all]`。`audit` 末尾多一节事件摘要（日志条数 + 待处理告警），直接检查的结果不变。

**刻意保持直接、不走事件的地方（按 §8.1 决策规则）：**

- `status` 的实时探测与对照、`audit` 的直接检查：调用方马上要答案，且是单次点查，继续直接调用；事件只是事后通知。
- 全部写命令的执行路径：先校验、再写、写完报告结果——直接调用；事件只在成功后附加记一笔，记不上不影响业务结果。
- `service` 生命周期的插件拆分：那是 SPI（下一阶段），不是事件订阅，不在本期混进总线。

### 8.5 怎么加一个新事件 kind（给以后的模块用）

1. 在发布的地方调 `events.services.emitter.emit(ctx, source=..., kind="<source>.<动词>", severity=..., subject=..., payload={...})`——payload 只放公开的小数据，先过秘密校验。
2. 如果它要产生告警，在 `event_projection.ALERT_RULES` 里加一行（kind → 严重度下限）；不要在发布者里写告警逻辑。
3. 如果它是 drift 派生的，在 `DRIFT_TO_EVENT_KIND` 里加一行映射；不要在 observer 里另写一套判定。
4. 测试：在 `tests/test_phase6_events.py` 里加用例（模型、去重、映射三处至少各一）；跑全量测试（root 302 个全过是基线）。
5. 上层（服务/前端）消费：读 `inventory/events.jsonl`（JSONL，每行自带 `schema_version`）或快照 `observed.json` 的 `events` 段，不要扫文件系统、不要解析 CLI 输出。

### 8.6 下一阶段（komari 收编 + service/systemd 插件拆分，Q4）在事件框架上建什么

- komari-agent 的收编是用户逐个确认的显式迁移（删原 unit、按 airctl 模板重建），收编过程的每一步（`systemd.unit_removed`、`systemd.unit_installed`）已经是事件；收编本身走 SPI 插件（systemd 插件实现生命周期），不走事件总线发号施令。
- service/systemd 插件拆分（SPI）：服务拥有生命周期，systemd 插件、容器插件、timer 插件各自实现同一接口；插件的执行结果（装了、起了、失败了）以事件形式发布，供告警与审计订阅——“谁来干活”是 SPI，“发生了什么”是事件，两者各归其位。
- 多节点：如果以后 airctl 跑在多台机器上，只换 `EventBus` 的传输实现与 `EventLog` 的存储适配器（见 §8.3 Adapter），发布者、订阅者、事件模型、投影规则都不用改。

---

- Phase 7（2026-12-10，分层产品重构）：见 §9——分层落到代码与测试里；
  User 核心 + SSH 认证插件、Service 核心 + systemd 生命周期插件、komari-agent
  显式迁移收编、auth-gate 缺口、Q5 改前锁定检测、Q3 密钥信息、Q6 每记录
  worker-dir；落地记录见 §9.8，测试见 `tests/test_phase7_product_refactor.py`。
