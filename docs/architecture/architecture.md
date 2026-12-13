# airctl 架构（总纲）

> 日期：2026-12-11　分支：`security/privileged-broker`（本地，未推送）　状态：**已实施**（P-1…P8 见 §5；审查 `review.md` 的全部发现已在本轮重构中处理，见该文件）。由代码生成的分层 3D 视图见 `graph/`（`go run ./tools/archgraph`，测试保证与代码一致）。
>
> 配套文档：
> - `modules.md`：各模块的职责、op、验收标准（§1–§6 是设计期文档，§7–§8 已按代码校对，§9 起是规划中的设计）；
> - `schema.md`：SQLite schema、API 操作表、CLI 命令面（含规划中的变更）；
> - §10 术语表（一个概念一个名字）、§11 目录树、§12 规划中的基础能力（审计、备份、可观测性、环境隔离）、§13 规划中的网页前端、§14 规划中的四个后续事项、§15 实施排期（网关与认证、证书、审计、前端，按优先级）。
>
> 基本立场（用户决定）：
> - **不保留任何兼容**：不兼容旧行为、旧数据、旧 Python 版、也不兼容此前 Go 代码的包结构、op 名和 API。旧数据只在部署时手动迁移（`docs/operations/manual-migration.md`）。
> - **一个概念一个名字**：目录、包、类型、op、CLI 用同一个词（§10），不留别名。
> - **产品定位"登记 + 监管"**：airctl 管理它登记的服务；没登记的东西不阻止，但一定看得见（monitor 列出"未登记"）。
> - systemd 只走 D-Bus（`org.freedesktop.systemd1`），禁止解析 systemctl 文本，禁止 `sh -c`。

---

## 0. 一页结论

1. **分层严格向下**：L0 契约（`api`、`fault`）→ L1 领域（纯）→ L2 端口（接口）→ L3a 原语 / L3b 适配器（SQLite 也只是一个适配器）→ L4 应用（底座、用例模块、分派、装配）→ L5 守护进程入口 → L6 客户端。组合根 `cmd/airctl` 不编号。层表唯一来源是 `internal/archtest/layers.go`。
2. **依赖倒置**：L4 在 L2 声明需要什么，L3 实现；L4 不能 import L3。端口按消费方拆分（`Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`，`UnitControl`/`UnitObserver`/`TransientRunner`），组合根才持有完整的 `port.Accounts`、`port.Units`。
3. **模块契约**：每个用例模块声明 `module.Contract`（拥有的仓库、依赖、提供、发出/订阅的事件来源）和 op 表 `[]module.OpDef`（策略类别、效果、恢复器、资源载入器、处理函数）。`app/wiring` 只按这些声明装配：拓扑排序，缺失/重复提供者、依赖环、仓库重复拥有、无人发出的订阅都是启动错误（有测试）。
4. **作用域化的工作单元**：模块只拿到 `port.UnitOfWork[R]` / `journal.Scope[R]`，`R` 是它自己拥有的仓库；看不到 `port.Tx` 和 `port.Store`（archtest 规则 `unit-of-work`）。跨模块的原子提交用 `journal.Change`（命令对象）：例如删除服务时一并删除审批、轮换 secret 时一并重新交付服务。
5. **账号授权只在 CTL 服务，守护进程只有 `Decide`**：CTL 服务的 `control/app/dispatch` 对每个账号请求经 `control/app/authz` 授权一次（类别来自 op 表，`policy.Class`）；守护进程不认账号，`app/dispatch.Decide` 只接受两种调用方：本机 root（`local-root`）和经链路认证的 CTL 服务（`ctl-link`），后者转发账号请求时带 CTL 的授权结论 `acting.grant`。模块拿到的 `module.Call.Grant` 只是这个结论的证明，自己不判断角色。
6. **journal 是通用的**：操作状态机 + 显式迁移表；撤销步骤是不透明的 `Step{Kind, Payload}`，由各模块注册补偿器；journal 不 import 任何领域包。"需要入 journal ⇔ 有恢复器"由类型保证（`Effect == Journaled` 才允许 `Recover`）。
7. **事件总线独立**：`app/event` 是带类型的观察者总线；每个模块拿到的发布器只能发自己声明的来源（越界即 panic），订阅按 `Contract.Subscribes` 接到模块的 `On`。
8. **错误种类与错误码分离**：适配器和模块只返回 `fault` 种类，`AIR-*` 码只在 `api` 里定义、只在分派处映射（archtest 规则 `error-code`）。

---

## 1. 进程模型与信任边界

```
任意本地用户 ── airctl（L6 cli，无特权）── /run/airctl-ctl/ctl.sock（0666）── CTL 服务（授权、转发）──┐
root（机器侧请求）── airctl ──────────────────────────────────────────────────────────────────────────┤
                                                         ▼
                          /run/airctl/api.sock（0660 root:CTL 主组，systemd socket 激活）
                                                         │ SO_PEERCRED → uid/gid/pid
                                                         ▼
                 airctld（root，常驻，Type=notify，自带 systemd 沙箱）
                 L5 daemon：帧、严格解码（DisallowUnknownFields）、op 白名单、限流
                 L4 app/dispatch：Resolver 认调用方（local-root / ctl-link）→ OpDef.Resource 载入资源 → Decide（root 与链路全权；账号请求用 CTL 的 acting.grant）→ exec_log 意图 → 处理函数 → exec_log 结果
                 L4 机器模块：plan（plan.apply 执行器：units、secrets、keys、hosts、dropins、services、proxy、sshd）· owned · outbox · registry · observe · monitor（机器侧扫描）· sshd · system · audit（exec_log）
                 L3b 适配器：sqlite · systemdbus · backend/{systemd,nohup} · systemdcreds · file · passwd · proc · treewatch · treescan · privdrop · docker · journald …
```

不变的既定事实：
- 身份只来自 SO_PEERCRED；请求严格解码，未知字段 = `AIR-INVALID`，未知 op 拒绝。
- SQLite `/aircreach/.system/state/airctl.db`（root 0600，目录 0700，WAL）。
- 入 journal 的写操作：`Begin(planned)` → 每个副作用前先持久化撤销步骤 → 执行 → 核对 live → `Commit`（状态与审计同一事务）；启动时恢复未完成操作。kill -9 崩溃套件对每个入 journal 的 op × 每个状态点跑一遍（op 清单取自 op 表的 `Effect`）。
- 审计分两层，各是一条 hash 链，只存请求的 sha256（敏感 op 先脱敏）：CTL 授权审计（`ctl.db`，每个请求先记意图、后记结果，拒绝只在这一层，`airctl audit authz`）；守护进程执行审计（`airctl.db`，守护进程实际执行的操作，链头定期写 journald，`airctl audit exec`）。
- 需要以用户身份触碰的文件走 `__privdrop` 子进程（setuid 到目标用户，拒绝 uid/gid 0，openat2 `RESOLVE_NO_SYMLINKS`）。

---

## 2. 分层

### 2.1 总表

规则：编号大的层只能 import 编号小的层，且只能 import 层表里列出的前缀；同级包默认互不 import。

| 层 | 名称 | 职责 | 包 | 可 import（internal） |
|---|---|---|---|---|
| **L0** | 契约 | op 名、请求/响应类型、`AIR-*` 码、帧格式、严格解码；错误种类 | `internal/api`、`internal/fault` | 无（只标准库） |
| **L0** | 两面共用的输入规则 | 名称、路径、文本的校验；`secret://` 引用语法与版本路径规则；OpenSSH 公钥与 authorized_keys 语法（守护进程和 CTL 服务都引用这一份） | `internal/validate`、`internal/secretref`、`internal/authkeys` | `fault`（secretref 另可 `validate`；authkeys 只可 `validate`） |
| **L1** | 领域 | 纯模型与纯规则 | `internal/domain/{layout, access, service, unit, reconcile, monitor, notify, account, sshd, audit}` | `domain`、`fault` |
| **L2** | 端口 | 只有接口和数据类型 | `internal/port` | `domain`、`fault` |
| **L3a** | 原语 | 对内核/总线的最薄封装 | `internal/primitive/{fsx, execx, dbusx, procfs, inotify, dirwalk}` | `fault` |
| **L3b** | 适配器 | 实现端口，按所封装的技术命名 | `internal/adapter/*` | `port`、`domain`、`primitive`、`fault` |
| **L4** | 应用 | 见 §2.2 | `internal/app/*` | 见 §2.2 |
| **L5** | 入口 | 传输、对端身份、帧、限流 | `internal/daemon` | `api`、`app/dispatch`、`app/wiring` |
| **L6** | 客户端 | 输入 → 请求，响应 → 输出 | `internal/apiclient`、`internal/cli` | `api`、`apiclient` |
| — | 组合根 | 构造适配器，注入 app，选择角色（client/daemon/ui/admin/`__privdrop`/`__credexec`） | `cmd/airctl`（含进程入口 `cmd/airctl/credexec`） | 全部 internal |
| — | 测试与工具 | 假适配器、架构测试、视图生成器 | `internal/testkit/*`、`internal/archtest`、`test/*`、`tools/*` | 见层表 |

### 2.1a 控制面代码树

控制面（CTL 服务，`airctl.service`）在 `internal/control/*` 下按同样的层次组织，与上表的守护进程代码树（数据面）互不 import：

| 层 | 包 | 可 import（internal） |
|---|---|---|
| 控制面 L1 领域 | `internal/control/domain/*`（`audit` 审计链；`policy` 授权求值：内置类别（含 Entry、Self）、admin/user、多角色并集与自定义角色的服务权限，由守护进程原样搬来，第②步在此原地重写） | `control/domain`、`fault` |
| 控制面 L2 端口 | `internal/control/port` | `control/domain`、`fault` |
| 控制面 L3b 适配器 | `internal/control/adapter/*` | `control/port`、`control/domain`、`primitive`、`fault` |
| 控制面 L4.0 底座 | `internal/control/app/module`（`OpDef`、`Call`、`Caller`、`Effect`） | `api`、`control/domain`、`control/port`、`fault` |
| 控制面 L4.1 用例 | `internal/control/app/*`（`account`、`audit`、`authz`、`events`、`feed`、`gateway`、`identity`、`machine`、`monitor`、`notify`、`policy`、`reconcile`、`secret`、`service`、`settings`、`sshd`、`sshkey`）：账号请求唯一的授权求值器 `authz` 和全部业务模块 | 上一行 + `control/app/module` |
| 控制面 L4.2 分派 | `internal/control/app/dispatch`：严格解码 → 授权一次 → 审计 intent（写不进即拒绝，读也一样）→ 处理 → 审计 result | 同 L4.1 用例 |
| 控制面 L4.3 装配 | `internal/control/app/wiring`：拼 op 表、按模块收窄事务（`View`） | L4.1 用例 + `control/app/*` |
| 控制面入口 | `internal/control/server` | `api`、`apiclient`、`control/*`、`primitive`、`fault` |

两面之间只共享 `internal/api`（链路契约）、`internal/fault` 和 `internal/primitive/*`。archtest 规则 `control-imports`（控制面 import 了 `internal/{app,domain,port,adapter,daemon,spi,host}`）与 `daemon-imports`（数据面 import 了 `internal/control`）各报一种违规；控制面的领域与端口同样受纯度规则约束。组合根 `cmd/airctl` 可以同时组装两面。

### 2.2 L4 内部子层

守护进程（`internal/app/*`，数据面）：

| 子层 | 包 | 职责 | 可 import |
|---|---|---|---|
| L4.0 底座 | `app/module` | `Call`、`Handler`、`ResourceLoader`、`OpDef`、`Effect`、`Contract`、`Env`、`Notifier` | api、domain、port、fault、app/event、app/journal |
| L4.0 底座 | `app/journal` | 操作状态机（迁移表）、`Scope[R]`、`Change`、补偿器与恢复器注册、恢复 | port、fault |
| L4.0 底座 | `app/event` | 带类型的事件总线（观察者）、按来源受限的发布器、unit 信号转发 | port、fault |
| L4.1 用例模块 | `app/{audit, install, monitor, observe, outbox, owned, plan, registry, sshd, system}` | 机器侧模块：一个模块 = 一份 Contract + 一张 op 表（`install` 是 cmd 直接调用的本地用例，不经分派）；`plan` 执行 `plan.apply`，`owned` 是 owned 台账，`outbox` 是发件箱，`registry` 是注册表，`audit` 是 exec_log | api、domain、port、fault、app/module、app/journal、app/event |
| L4.2 分派 | `app/dispatch` | 解码 → 载入资源 → `Decide` → exec_log 意图 → 处理 → exec_log 结果；账号请求的授权结论来自 CTL（`acting.grant`） | api、domain、port、fault、app/module |
| L4.3 装配 | `app/wiring` | 按 Contract 拓扑装配、op 表自检、Scheduler（恢复、补结算、exec_log 同步、后台循环） | api、domain、port、fault、app/* |

守护进程里没有授权求值器，也不解析账号：`Decide` 只认 root 和 CTL 链路。控制面（`internal/control/app/*`）按同样的子层组织（见 2.1a）：`control/app/authz` 在 L4.1，`control/app/dispatch` 是 L4.2，`control/app/wiring` 是 L4.3。
### 2.3 层表与 archtest 规则

层表唯一来源 `internal/archtest/layers.go`（最长前缀匹配），`archtest` 与 `tools/archgraph` 都只读它。

| 规则 | 内容 |
|---|---|
| `layer` | 层表；未登记的包即违规 |
| `exec` | `os/exec` 只在 `primitive/execx`、testkit、`test/`、`tools/` |
| `thirdparty` | godbus 只在 `primitive/dbusx`，modernc 只在 `adapter/sqlite`，x/sys 只在原语、daemon、cli，cobra 只在 cli、cmd；`api` 只用标准库 |
| `pure` | L1/L2 不 import os/net/syscall/sql/第三方，不调用 `time.Now` |
| `unit-of-work` | L4.1 模块不得引用 `port.Tx`、`port.Store` |
| `backend` | `app/service`、`app/reconcile` 只经 `port.Backend` 驱动服务，不得使用 `UnitControl`/`TransientRunner`/`UnitFiles`/`Units`（可用 `UnitObserver` 观察） |
| `read-only` | `app/monitor` 不得引用任何会改变主机的端口 |
| `policy-entry` | 只有 `control/app/authz` 可调用 `Evaluate`（账号请求的授权求值只在 CTL 服务） |
| `error-code` | `AIR-*` 字面量只在 `internal/api` |
| `systemctl` / `shell` | 禁止 `systemctl` 字符串、`sh -c`/`bash -c`、shell + `-c` 的 argv |
| `secret-literal` | `secret://` 只在 `internal/secretref` |
| `port-shape` | `port` 里不得有超过 3 条语句的函数 |
| `version` | 标识符、字符串、注释、`docs/architecture` 里不得出现版本标记 |

规划中的规则（§12、§13，实现时加入，各带正反例）：`audit-entry`（只有 `app/dispatch` 调用 `port.Auditor`）、`write-resource`（写 op 的资源载入器不得是 `NoResource`）、`metric-name`（`airctl_` 指标名字面量符合命名规范）、`env-config`（prod/staging 配置模板不含 `dev` 段，模板键是配置结构体字段的子集）、`webui-deps`（`internal/webui/*` 只依赖 `api`、`apiclient`，不 import 任何 `app/*`、`domain/*`）；另有两个测试：契约生成物与代码一致（`tools/apigen`）、文档站目录不丢页（`TestDocsSummary`）。
### 2.4 模块契约与装配

```
part = Contract + build(registry)
  Contract{Module, Owns, Requires, Provides, Emits, Subscribes}
wiring.assemble(parts):
  1. 每个 Provides 名字恰好一个提供者；每个 Requires 都有提供者
  2. 拓扑排序（Kahn），环 → "dependency cycle a → b → c → a"
  3. 按序 build；need[T](r, name) 只能取本 part 声明过的依赖（否则 panic）
wiring.checkContracts：仓库只有一个拥有者；订阅的来源必须有人发出
wiring.tables：每个 api op 恰好一个定义，类别/效果合法，Recover 只在 Journaled
```

守护进程当前的依赖图（读侧单独成 part，以此打破环；CQRS）：

| part | 拥有 | 依赖 | 提供 | 发出 / 订阅 |
|---|---|---|---|---|
| journal（根） | OpRepo | — | journal.stats | — |
| event（根） | EventRepo | — | event.log | — |
| notify（根） | — | — | notify.notifier（把通知草稿作为 `notify.draft` 事件交给 CTL） | notify |
| audit | AuditRepo（exec_log） | — | audit.recorder、audit.chain | — |
| registry | — | — | service.registry | — |
| sshd | — | — | — | sshd |
| monitor | MonitorRepo | service.registry、notify.notifier | — | monitor |
| observe | — | service.registry | — | — |
| outbox | — | event.log | — | — |
| owned | OwnedRepo | — | owned.ledger | owned |
| plan | — | owned.ledger、audit.chain | — | plan |
| system | — | journal.stats、audit.chain、event.log、notify.notifier | — | — |

要点：
- 守护进程的模块都是机器侧的：执行 `plan.apply` 的各个机器意图、记 owned 台账、发件箱、exec_log、机器事实的观察与扫描。业务数据与业务规则（账号、角色与授权、身份与 OIDC、SSH 密钥、服务契约与审批、secret、gateway、reconcile、通知、设置）在 CTL 服务的 `control/app/*`，经链路意图下发，用控制面自己的装配（`control/app/wiring`，按模块收窄事务 `View`）。
- reconcile 在 CTL 服务（`control/app/reconcile`）：它比较期望与 `state.*` 返回的机器事实，纠正经 `plan.apply` 下发，守护进程的 `owned` 只比较自己台账里的期望摘要与机器上的实际内容。
- 主机账号和 SSH 密钥的记录在 ctl.db（`control/app/account`、`control/app/sshkey`），守护进程只执行 host.*、ssh.keys.* 意图；删除用户时 account 的 Finisher 在同一事务里删掉该用户的密钥记录。
- Scheduler 在守护进程只做恢复、补结算、exec_log 同步、unit 信号转发、owned 扫描与 monitor 扫描。
### 2.5 一个请求的完整路径

账号请求（CTL 服务授权，守护进程执行）：

```
airctl ─ ctl.sock ─ control/app/dispatch.Handle
  1. params := api.Ops[op].New(); DecodeStrict
  2. caller := identity.ResolveUID / Bearer(token)       // 账号与角色，只在 ctl.db
  3. def := ops[op]; res := def.Resource(...)                // 控制面模块自己的读侧；守护进程的事实经 access.describe 取
  4. d := authz.Authorize(caller, op, def.Class, res)        ← 唯一授权点（control/app/authz）
  5. 审计 intent（写不进即拒绝，读也一样）；!d.Allow → 审计 result 并回 AIR-DENIED
  6. handler：业务写入 ctl.db；涉及机器的部分组成 plan，经 plan.apply 链路意图（带 acting.grant）下发
  7. 审计 result
        │ ctl-link（链路认证，SO_PEERCRED 是 CTL 服务账号）
        ▼
app/dispatch.Handle（守护进程）
  1. DecodeStrict；Resolver 认调用方：local-root 或 ctl-link
  2. def.Resource(...) 载入资源（账号请求：用 grant.revision）
  3. Decide：root、CTL 链路全权；账号请求用 acting.grant（只检查 scope 与规则名）
  4. exec_log 意图（写不进即拒绝）→ Journaled 的 op 串行执行 handler（journal.Begin 比较 revision，不等 → AIR-CONFLICT）→ exec_log 结果
```
---

## 3. 模块总览

| 模块（包） | op 前缀 | 拥有的表 |
|---|---|---|
| `control/app/policy`（CTL） | `policy.*`（除 explain） | ctl.db policy_roles、policy_role_versions |
| `control/app/identity`（CTL） | `identity.*` | ctl.db identity_accounts、identity_sessions、identity_oidc_keys、identity_oidc_clients、identity_oidc_codes |
| `control/app/settings`（CTL） | `system.settings.show`、`system.settings.set` | ctl.db settings |
| `control/app/dispatch`（CTL） | `policy.explain` | — |
| `control/app/service`（CTL） | `service.*`（除审批）、`system.status` | ctl.db services（守护进程 `app/registry` 持有机器侧注册表） |
| `control/app/service` 的审批（CTL） | `service.run_as.*`、`service.sandbox.*` | ctl.db approvals |
| `control/app/reconcile`（CTL） | `reconcile.*` | ctl.db reconcile_drift |
| `app/monitor` | `monitor.items`、`monitor.scan`、`monitor.check` | fs_items、fs_scans（扫描报告经 `fs.scanned` 交给 CTL） |
| `control/app/monitor`（CTL） | `monitor.findings` | ctl.db monitor_findings |
| `control/app/notify`（CTL） | `notify.*` | ctl.db notifications、notification_reads、notification_deliveries |
| `control/app/account`（CTL） | `user.*`、`group.*` | ctl.db host_users、host_groups |
| `control/app/sshkey`（CTL） | `sshkey.*` | ctl.db sshkeys |
| `control/app/secret`（CTL） | `secret.*` | ctl.db secrets、secret_versions、secret_bindings |
| `control/app/sshd`（CTL） | `sshd.*`（守护进程 `app/sshd` 只执行 sshd 片段） | — |
| `app/system` | `system.health`、`system.events`、`system.link.*`、`system.ctl.restart`、`apt.install` | — |
| `app/audit` | `audit.exec.*` | exec_log |
| `control/app/audit`（CTL） | `audit.authz.*` | ctl.db audit |
| `app/backup`（规划） | `backup.*` | —（备份文件登记在目录里） |
| `app/metrics`（规划） | `metrics.*` | — |
| `app/plugin`（规划） | `plugin.*` | plugins |

op 名规则：op 名就是 CLI 路径，"-" 写作 "_"，顶层命令归在 `system.` 下（`airctl status` → `system.status`）。`internal/cli` 的测试遍历 cobra 命令树核对两边；例外见 `internal/cli/ops_test.go` 的 `opNames`：`notify.read_all`（`notify read --all`）、协议端点，以及三个内部主体各自的操作 `cert.renew`、`reconcile.correct`、`service.redeliver`（类别 `LinkOnly`，没有命令）。

---

## 4. 横切约定

- **错误**：模块与适配器返回 `fault` 种类（Invalid、Unsafe、Denied、NotFound、Conflict、Unsupported、Unit、Exec；不带种类的错误映射为 `AIR-INTERNAL`）；`api` 定义 `AIR-*` 码，分派处一次映射。
- **时间**一律注入 `port.Clock`；只有 `adapter/clock` 调用 `time.Now`（archtest 规则 `clock`，`time.Now/Since/Until` 在生产代码其它位置都报错）。
- **ID** 一律来自 `port.IDs`（`New()` 时间有序的 ID，`Token()` 256 位令牌）；只有 `adapter/ids` import `crypto/rand`/`math/rand`（archtest 规则 `ids`）。webui 经组合根注入令牌源。
- **日志**：`log/slog` JSON 记录写 stderr → journald（每个 unit 自带字段）；级别取配置 `log.level`（debug/info/warn/error）。分派器为每个请求帧（和内部分派）用 `port.IDs` 生成请求 ID，放进 context（`module.WithRequestID`）；`module.LogHandler` 把它加进每条带 context 的日志，审计记录的 `request_id` 列与响应的 `request_id` 是同一个值，CLI 出错时打印它。不记录请求参数原文，敏感 op 的参数实现 `api.Redactor`。
- **配置**：`/etc/airctl/config.json` 必须是单个 JSON 对象；空文件、未知字段、重复字段、尾随数据、缺少必填字段（`root`、`ops_user`、`ops_group`、`unit_dir`、`sshd_config_dir`、`sshd`、`ssh_unit`、`apt_get`、`socket`）、类型或取值错误一律拒绝启动，错误一次列出全部问题并写明字段（`app/install.ParseConfig`）；文件必须是 root:root、组和他人无权限（0600 或 0400），否则拒绝启动（`LoadConfig`），因为它决定哪些服务能以 root 运行（`privileged_services`，见 daemon-spi 7.3）。环境分文件（§12）尚未实现。
- **通用小工具**：不建 `common`/`utils` 包。切片与映射操作一律用标准库 `slices`、`maps`（原先 4 份手写 `contains`、去重排序、取有序键都已换掉）；"路径是否在目录之下"只有 `domain/validate.Within` 一个实现（`monitor.Under` 已删除），领域、用例与适配器共用；文件系统路径操作在 `primitive/fsx`。
- **国际化**：L0 `internal/i18n` 是唯一的消息目录（嵌入 `catalog/en.json`、`catalog/zh-CN.json`，扁平键值，`{name}` 命名占位符，只用标准库）。键空间：`err.*`（每个 `api.Code` 一条，`Code.MessageKey()`）、`cli.*`（命令帮助按命令路径 `cli.cmd.airctl.<路径>`、确认提示、通知计数）、`notify.<topic>`（通知标题，占位符 `{subject}`）、`web.*`。CLI 语言：`--lang` → `AIRCTL_LANG` → `LC_ALL` → `LC_MESSAGES` → `LANG` → `en`；错误显示为"本地化标题（AIR-码）：守护进程的详情"。本地页面经 `GET /api/i18n/{lang}` 取同一目录渲染通知标题。测试保证每个键在每种语言都有、占位符一致、每个命令与每个错误码都有文案。
- **重试**：`primitive/retry` 是有限次数 + 指数退避的小原语（无熔断器，只有本机调用）。`adapter/systemdbus` 在 D-Bus 连接被断开后下次调用自动重连（4 次，约 1.5 s）；只读调用（Status/List/Watch/Reload）在调用中途断线时换新连接重试，改动 unit 的调用不盲目重试。`adapter/sqlite` 在 `busy_timeout(5000)` 之外对 `BEGIN IMMEDIATE` 遇到 SQLITE_BUSY/LOCKED 再退避重试 3 次，事务体本身从不重跑。
- **事件 vs 通知**：`events` 是机器流（`status --watch`、调试，按 seq 追加）；`notifications` 是给人看的收件箱。两者不互相代替。
- **后台循环**由 `wiring.Scheduler` 启动：exec_log 同步到 journald（每 10 秒）、unit 信号转发、reconcile、monitor、通知清理。它们的写动作以内部主体经分派器发出。

---

## 5. 实施阶段（顺序即依赖）

> §5–§9 是设计与实施期的记录，保留当时的包名和 op 名；现行名字以 §10、§11 为准。

| 阶段 | 内容 | 退出条件 |
|---|---|---|
| **P-1** | reconcile 首版在旧布局上完成并提交 | 已完成（82a2801、a94580b、af75db4） |
| **P1 骨架搬迁** | 包改名/分层：`app/ports`→`port`（拆聚合仓库）、`store`→`adapter/sqlite`、`platform/*`→`adapter/*`、`fsx/execx`→`adapter/sys/*`、D-Bus 低层抽到 `adapter/sys/dbusx`；新 allow-map 与新 archtest 规则 | `go vet`、全部单测、archtest（含全部反例）通过；行为不变 |
| **P2 单一策略入口** | 新建 `domain/access`、`app/policy`、`app/core.Dispatcher`；删 `internal/authz`、`service.privileged/authorize`、daemon 内授权与审计；`policy_grants` 表与 `policy.grant/revoke/explain` | 每个 op 都有内置规则与资源载入器（启动自检）；AST 规则 `policy-entry` 通过；权限矩阵测试（§modules 3.6）全绿 |
| **P3 spec 契约 + 后端** | `domain/service` 契约、`domain/unit`、`port.Backend`、`adapter/backend/systemd`、`adapter/backend/nohup`（只观测）、新 schema 的 `services` | 渲染 golden 测试；真实 systemd harness 跑 install/start/stop/uninstall；nohup 后端对写能力返回 `AIR-UNSUPPORTED` |
| **P4 reconcile 对接 spec 契约** | `reconcile.Target` 由 spec 契约构造；`drift_state` 表；漂移→通知 | reconcile 首版的验收全部在新结构上复跑通过 |
| **P5 secret** | `internal/secretref`、`adapter/creds`、`app/secret`、`__credexec`、审计脱敏、staging 清扫 | §modules 6 的"秘密不出现"扫描测试通过；轮换崩溃套件通过 |
| **P6 monitor** | inotify 浅层监视 + 定时全量扫描、外部依赖发现、`monitor.check` | §modules 4 验收 |
| **P7 notify** | `domain/notify`、`app/notify`、站内通道、CLI、`webui` 通知页；email 槽 | §modules 7 验收 |
| **P8 收尾** | 重写 `docs/spec/*`、重写 `ARCHITECTURE.md`、重写手动迁移清单（含 komari-agent 专用账号与新 token）、验收套件与崩溃套件覆盖全部新写 op | `scripts/check.sh` + harness 全绿 |
| **S7 服务器切换** | 维护窗口执行手动迁移 | **需要用户单独授权**，不在本计划默认范围 |

每个阶段一个或几个本地提交；不推送、不部署。

---

## 6. 删除 / 重写清单

| 现有模块 | 处理 | 理由 |
|---|---|---|
| `internal/authz` | **删除** | 授权的一半；规则表只认 op 不认资源，导致 service 模块里又写了一遍。由 `app/policy` 取代，`Principal.Admin` 这种预先算好的布尔值也一并取消（admin 只在策略里判定） |
| `app/service/module.go` 的 `privileged()`、`authorize()` 及各 handler 里的调用 | **删除** | 第二道授权检查；"普通服务"判定移到 `domain/service.Classify`，作为资源事实交给策略 |
| `authz.Rules` 里"Anyone（用例再判 admin）"类条目 | **删除** | 单一求值点后不存在"先放行再细判" |
| `internal/daemon` 的 `authz.Check` 调用与 `audit()` | **重写** | daemon 只做传输；授权与审计在 `app/core.Dispatcher` |
| `internal/app/modules` | **重写为 `app/core`** | 增加 OpDef（资源载入器 + 写标记）、Dispatcher、Scheduler、启动自检 |
| `internal/app/ports`（单个 40+ 方法的 `Tx`） | **重写为 L2 `internal/port`** | 消除"适配器 import 上层子包"的向上依赖；按聚合拆分接口 |
| `internal/store` | **重写为 `adapter/sqlite`，新 schema** | 与其它适配器同层同规则；新表（secrets、notifications、monitor_*、policy_grants、drift_state）；`services.spec` 不再可能含秘密 |
| `internal/platform/*` | **搬迁为 `adapter/*`** | 命名与层号一致；`systemd` 拆成 `sys/dbusx`（总线细节）+ `adapter/systemd`（`port.Units`） |
| `platform/unitfiles` 与 `app/service/lifecycle.go` 中的 unit 写入/启停编排 | **重写进 `adapter/backend/systemd`** | 后端适配器统一"spec → 产物 → 落地 → 观测"，service 用例不再知道 unit 文件 |
| `domain/service.Spec`（扁平字段 + Registration-only 字段混在一起） | **重写** | 改为契约：`Run`、`Exec`、`Unit`、`Credentials`、`Monitor`、`Desired`、`DependsOn` 分组；`Origin` 决定哪些组必填 |
| `domain/service.RenderUnit` | **搬到 `domain/unit`** | 渲染是 systemd 后端的翻译规则，不是服务模型本身 |
| `domain/service.HasSecret`、`SecretValues`、按正则把 unit 写成 0600 | **删除** | 秘密不再进 spec/unit；改为校验时**拒绝**疑似秘密的明文环境变量与参数，强制走 `Credentials` |
| `domain/service.Redact` | **保留在 `domain/service`**（原计划拆到 `domain/logredact`，实施时未拆） | 服务自己打印到日志的秘密仍需尽力脱敏；不再依赖"已知秘密值"（守护进程不持有明文） |
| `app/effects` | **并入 `app/journal/undo`** | 撤销步骤执行属于 journal，不是一个独立"模块" |
| `internal/release` | **重写为 `app/install`（L4 本地用例）**（P8 已完成） | 现在直接 import platform/store，绕过端口；改为只用端口，由 `cmd/airctl admin` 调用 |
| `app/system/events.go` 的事件发布 | **保留，接口移到 `kit.Publisher`** | 事件流仍需要；与通知明确分开 |
| `api` 旧的 `ServiceInfo.Privileged`、`ServiceRegisterParams`（paths/ports/containers 平铺） | **重写** | 改为 `ServiceInfo.Facts` 与 spec 的 `Monitor` 组 |
| `cli` 命令树 | **重写** | 跟随新 API；新增 `monitor`、`secret`、`notify`、`policy role` |
| `testkit/fakes`（一个大假 Tx） | **重写** | 跟随端口拆分，每个仓库一个内存实现 |
| `docs/spec/*.md` | **P8 重写** | 与代码同步 |
| reconcile 首版 `app/reconcile/loop.go` 中 `allowAuto()` | **删除** | 第三处授权判断；改由内部主体经 `reconcile.correct` 走唯一策略入口 |
| reconcile 首版新增的 `platform/procfs`、`domain/reconcile`、`domain/service/desired.go`、`app/reconcile`（plan/apply/observe） | **保留并搬迁**（`adapter/sys/procfs` + `adapter/procs`；`domain/reconcile`；`Desired` 并入 spec 契约） | 设计与本文一致，只改包位置与输入类型 |

---

## 7. 明确不做（非目标）

- **部署前备份**：不做（用户决定"预部署备份不做"）。现有手动 `service.backup`（打包服务目录）原样保留、不扩展。收编外部 unit 时保存原文仍保留，那是 adopt/restore 的撤销材料，不是备份功能。**控制面的定期备份**（数据库快照、保留策略）已改为纳入规划，见 §12 与 `modules.md` §10；它不是部署前备份，也不替代 `service.backup`。
- **spec 版本号**：spec 没有 `version`/`apiVersion` 字段；数据库只有 `revision`（CAS 用），不做 spec 历史。
- **依赖强制**：`depends_on` 只存储、校验格式、展示；不生成 `After=/Requires=`、不排序启动、不参与漂移。
- **告警**：不做阈值、不做升级、不做外发；通知模块只是收件箱。
- **email**：`channel/email` 只有接口槽和配置结构，启用即报 `AIR-UNSUPPORTED`。
- 继续不做：HTTP 特权服务端（守护进程只有 unix socket；§12 的指标端口只读、只听回环，不是特权服务端）、分布式（多机只做接口预留）、OTel、自建 vault、GitOps。Prometheus 文本指标已纳入规划（§12、`modules.md` §11）。

---

## 8. 开放风险

| 风险 | 说明 | 缓解 / 下一步 |
|---|---|---|
| **服务器 systemd 255 未实测** | 本机 harness 是 systemd 257；只对照过 255 的 D-Bus 接口清单。新依赖：`LoadCredentialEncrypted=`（≥250）、`systemd-creds encrypt --name --with-key=host`（≥250）、`DropInPaths` 属性 | S7 前只读预检：`systemd --version`、`busctl introspect`、`systemd-creds has-tpm2`、`systemd-creds encrypt` 一个测试值再 `decrypt`；把 255 的结果写进 `docs/spec/systemd-dbus.md` |
| **生成密钥时、写 journal 之前崩溃会留下孤儿密钥文件**（SSH 密钥与 `.cred` 都已解决：生成在 `ssh.keys.generate`、`cred.seal` 步骤里，撤销先登记） | 旧的 `sshkey generate` 先生成后登记 | 已关闭：生成只发生在 journal 操作的步骤里（`journal.Begin` 之后），撤销（删除新文件与新建目录、恢复被替换的密文）在写文件之前登记，崩溃恢复按撤销回滚；崩溃套件在 planned/prepared/applied 三点覆盖 `ssh.keys.generate`、`cred.seal`、`system.ctl.rekey` 与 `system.ctl.rekey.promote`，回滚后不留孤儿文件。不再需要 staging 目录 |
| komari-agent token 经命令行参数传入 | 若 komari-agent 只支持 `-t <token>` 参数，`__credexec` 注入后 token 仍出现在 `/proc/<pid>/cmdline` | 部署前确认 komari-agent 是否支持环境变量/文件读取 token；不支持则在 `/proc` 以 `hidepid=invisible` 挂载并记录为已知限制 |
| 主机密钥加密的保护范围 | `--with-key=host`（服务器多半无 TPM2）防的是数据库/备份/磁盘副本泄露，防不了已拿到 root 的人 | 文档明确写出；有 TPM2 时用 `--with-key=host+tpm2` |
| inotify watch 数量 | 只监视浅层（深度 ≤ 2），数量与服务个数同级 | 超过上限时降级为仅定时全量扫描并发一条通知 |
| 策略收紧带来的行为变化 | 旧实现中任何人可操作"普通服务"；现默认只有 admin 与被授予组（安装时种一条 `ops` 组授权） | 手动迁移清单里写明；`policy.explain` 用于排查 |

---

## 9. 待用户拍板的点（设计里已给默认值）

1. **通知前端形态**：通知在 CLI（`airctl notify …`）和经 CTL 服务的网页控制台里读写；不再有本地通知页 `airctl ui`（控制面分离后，网页只由 CTL 服务提供）。
2. **nohup 后端能力**：默认只观测（登记 + 进程/端口/路径监管），不负责启停；如需启停，另行设计（需要 pidfd、降权、日志去向）。
3. **"普通服务"由谁操作**：默认 admin + `ops` 组授权；是否保留"任何本地用户都能启停普通服务"。
4. **komari-agent 专用账号的影响**：面板终端将以 `komari-agent`（nologin）身份运行，原先"面板终端可用（ubuntu 身份）"的能力会消失；是否接受。
5. **ops sudoers 规则移除（D3）**：默认全部移除。
6. **手动 `service.backup`**：默认原样保留；若按"不做备份"一并删除，只影响一个 op 和一条 CLI 命令。

---

## 10. 术语表（一个概念一个名字）

规则：同一个概念在目录、包、类型、op、CLI、事件来源里用同一个词；Go 标识符按 Go 习惯（缩写全大写，如 `SSHKey`），op/CLI 用小写和 `_`/空格。适配器按它封装的**技术**命名（`passwd`、`systemdbus`），端口按**角色**命名（`Directory`、`UnitControl`）——这是两个不同的概念，不是别名。

| 概念 | 目录 / 包 | 主要类型 | op 前缀 | CLI | 事件来源 |
|---|---|---|---|---|---|
| 服务（契约 + 记录） | `domain/service`、`app/service` | `service.Spec`、`service.Record`、`service.Catalog` | `service.*` | `airctl service` | `service` |
| 例外审批 | `app/service/approval` | `service.Approval`、`service.Approvals`、`approval.Module` | `service.run_as.*`、`service.sandbox.*` | `airctl service run-as/sandbox` | `service` |
| 漂移 / 纠正 | `domain/reconcile`、`control/app/reconcile` | `reconcile.Correction`、`reconcile.Observer` | `reconcile.*` | `airctl reconcile` | `reconcile` |
| 监控 | `domain/monitor`、`app/monitor` | `monitor.Module` | `monitor.*` | `airctl monitor` | `monitor` |
| 秘密 | `internal/secretref`、`control/app/secret` | `secret.Resolver` | `secret.*` | `airctl secret` | `secret` |
| 通知 | `domain/notify`、`control/app/notify` | `notify.Inbox`、`module.Notifier` | `notify.*` | `airctl notify` | `notify` |
| 访问策略（自定义角色 + 角色权限） | `control/app/policy` | `policy.Module`、`control/port.PolicyRepo`、`policy.Permission` | `policy.*` | `airctl policy` | — |
| 授权求值（账号请求） | `control/domain/policy`、`control/app/authz` | `policy.Request`、`policy.Class`、`authz.Policy` | `policy.explain` | `airctl policy explain` | — |
| 主机账号（用户 + 组） | `domain/account`、`control/app/account`（CTL）、`app/plan` host.* 执行器 | `account.User`、`account.Group`、`port.Directory` | `user.*`、`group.*` | `airctl user`、`airctl group` | `user`、`group` |
| SSH 密钥 | `internal/authkeys`、`control/app/sshkey`（CTL）、`app/plan` ssh.keys.* 执行器 | `authkeys.Key`、`control/port.SSHKeyRepo`、`api.SSHKeyInfo`、`policy.SSHKey` | `sshkey.*` | `airctl sshkey` | `sshkey` |
| sshd 配置 | `domain/sshd`、`app/sshd`、`adapter/sshd` | `port.Sshd` | `sshd.*` | `airctl sshd` | `sshd` |
| 执行审计 | `domain/audit`、`app/audit` | `audit.Entry`、`port.AuditRepo` | `audit.exec.*` | `airctl audit exec` | — |
| 授权审计（CTL） | `control/domain/audit`、`control/app/audit` | `audit.Record`、`port.AuditRepo`（控制面） | `audit.authz.*` | `airctl audit authz` | — |
| 系统 | `app/system` | `system.Module` | `system.*`、`apt.install` | `airctl status/health/events/whoami`、`airctl apt` | `apt` |
| 操作日志（journal） | `app/journal` | `journal.Op`、`journal.Scope`、`journal.Change`、`journal.Step` | — | — | — |
| 备份（控制面：数据库 + 加密凭据，规划） | `domain/backup`、`app/backup`、`primitive/seal`、`adapter/backupsink/*` | `backup.Meta`、`port.StoreSnapshot`、`port.BackupSink` | `backup.*` | `airctl backup`、`airctl admin restore` | `backup` |
| 指标（规划） | `domain/metric`、`app/metrics` | `metric.Registry`、`metric.Desc` | `metrics.*` | `airctl metrics` | — |
| 配置与环境（规划） | `domain/config`、`adapter/environ` | `config.Config`、`config.Environment`、`port.Environ` | — | `airctl admin config` | — |
| 网页前端（规划） | `internal/webui`（+ `plugin`、`assets`）、`internal/control/server`；前端仓库 `AirCLI-Web` | CTL 服务、`@aircreach/ui` | —（翻译同一批 op） | `airctl ui`、`airctl ctl-service` | — |
| 插件（网页扩展点，规划） | `app/plugin`、`internal/webui/plugin` | `plugin.Manifest` | `plugin.*` | `airctl plugin` | `plugin` |
| 契约指纹（规划） | `tools/apigen`、`internal/control/server` | `contract.json`、指纹（内容哈希，不是版本号） | — | — | — |
| 主机（规划） | `domain/config`、`port.Peers`（预留） | `config.Host`、`port.Peer` | — | `--host`（预留） | — |
| 事件 | `app/event` | `event.Bus`、`event.Kind`、`event.Publisher` | `system.events` | `airctl events` | — |
| 模块契约 | `app/module` | `module.Contract`、`module.OpDef`、`module.Effect` | — | — | — |
| 后端（运行时策略） | `port`、`adapter/backend/{systemd,nohup}` | `port.Backend`、`backend.Registry` | — | — | — |
| 错误种类 / 错误码 | `fault` / `api` | `fault.Kind` / `api.Code` | — | — | — |

说明：`service.backup`（打包某个服务目录）与 `backup.*`（airctl 控制面的备份）是两个概念：前者属于服务，后者是独立模块，名字上用 op 前缀区分，不互为别名。

重命名表（旧 → 新）见 `review.md` 末尾。表 `ssh_keys` 已改名 `sshkeys`（`schema.md` §4.1；已有库的手动 SQL 见 `manual-migration.md` §7.3）。

---

## 11. 目录树

```
cmd/airctl/                 组合根；credexec/ 是 __credexec 进程入口
internal/
  api/                      L0 线协议：op 表、类型、AIR-* 码、帧
  i18n/                     L0 消息目录（嵌入的 en、zh-CN）
  fault/                    L0 错误种类
  validate/                 L0 两面共用的输入规则（名称、路径、文本）
  secretref/                L0 两面共用的 secret:// 引用语法
  authkeys/                 L0 两面共用的公钥与 authorized_keys 语法
  domain/                   L1 纯领域
    access/ account/ audit/ layout/ monitor/ notify/ reconcile/ service/ sshd/ unit/
  port/                     L2 端口（按消费方拆分）
  primitive/                L3a 原语
    dbusx/ dirwalk/ execx/ fsx/ inotify/ procfs/ retry/
  adapter/                  L3b 适配器（按技术命名）
    backend/{systemd,nohup}/ channel/email/ clock/ docker/ ids/ dpkg/ file/ journald/ passwd/ privdrop/ proc/
    snapshot/ sqlite/ sshd/ sshkeygen/ systemdbus/ systemdcreds/ treescan/ treewatch/ unitfile/
  app/                      L4 守护进程应用（机器侧）
    module/ journal/ event/                                         L4.0 底座
    audit/ install/ monitor/ observe/ outbox/ owned/ plan/ registry/ sshd/ system/     L4.1 用例模块
    dispatch/               L4.2 分派（Decide）
    wiring/                 L4.3 装配 + Scheduler
  control/                  控制面（CTL 服务）：domain/ port/ adapter/ app/{module, authz, dispatch, wiring, account, audit, events, feed, gateway, identity, machine, monitor, notify, policy, reconcile, secret, service, settings, sshd, sshkey} server/；与上面的数据面互不 import
  daemon/                   L5
  apiclient/ cli/ webui/    L6
  archtest/ testkit/        测试支撑
test/{acceptance,harness}/  真机验收与崩溃套件
tools/archgraph/            分层视图生成器
```

规划新增（§12–§15，尚未实现，实现时同步进上面的树和 `layers.go`）：

```
internal/
  domain/{backup,metric,config}/        L1：备份元数据与保留策略、指标模型与文本编码、配置与环境规则
  primitive/seal/                       L3a：流式 AES-256-GCM
  adapter/{backupsink/{local,sftp},environ}/   L3b：备份目标（sftp 只是槽位）、环境变量读取
  app/{backup,metrics,plugin}/          L4.1：备份模块、指标模块、插件注册模块
  domain/cert/                          L1：证书元数据（§15）
  app/{cert,identity}/                  L4.1：证书模块、身份解析（从 app/policy 拆出，§15）
  adapter/caddy/                        L3b：proxy.apply 的 Caddy 适配器（固定 admin 头、/adapt、/load）
  control/domain/gateway/               网关路由/上游/站点模型（CTL，refactor-plan 15.16）
  control/app/gateway/                  CTL 网关模块：gateway_sites、渲染、gateway.install / proxy.apply / gateway.restart 计划
  control/adapter/caddy/                CTL 网关模块的站点块渲染（不含 admin、凭据）
  adapter/argon2id/                     L3b：口令哈希（§15）
  webui/{plugin,assets}/                L6：插件宿主、嵌入的前端产物
  control/server/                         L6：CTL 服务（网页控制台的 HTTP 服务进程）
deploy/config/{dev,staging,prod}.json   随仓库发布的配置模板
web/                                    git 子模块：AirCLI-Web（前端源码，构建期使用）
scripts/{build.sh,docs.sh}              构建前端并复制产物再 go build；渲染文档站（mdbook）
tools/apigen/                           契约生成器：contract.json、contract.ts、指纹
contract/                               预留：正式发布后的契约存档与 accepted.txt（现在不建）
docs/architecture/{book.toml,SUMMARY.md,graph.md,theme/}   文档站（mdBook）
```

---

## 12. 规划中的基础能力（审计、备份、可观测性、环境隔离）

> 状态：**设计，未实现**。逐项细节在 `modules.md` §9–§12，表结构草图与 op/CLI 表在 `schema.md` §4。本节只回答：放在哪一层、依赖哪些接口、有什么新规则。

### 12.1 总表

| 能力 | 层与包 | 依赖的接口（端口 / 模块提供） | 新增 op | 数据 |
|---|---|---|---|---|
| 统一审计 | L1 `domain/audit`；L2 `port.Auditor`、`AuditRepo`；L4.1 `app/audit`；L4.2 `app/dispatch` | `port.Clock`、`port.IDs`、`port.ExecSink` | `audit.exec.show`；`audit.exec.list` 增加过滤 | 表 `audit` 增列与索引 |
| 备份 | L1 `domain/backup`；L2 `StoreSnapshot`、`BackupSink`；L3a `primitive/seal`；L3b `adapter/backupsink/*`；L4.1 `app/backup` | `journal.gate`、`secret.credfiles`、`notify.notifier`、`port.Creds`、`port.Files` | `backup.create/list/show/verify/prune` | 无表；文件在 `<state>/db-backups/` |
| 可观测性 | L1 `domain/metric`；L4.1 `app/metrics`；L4.2 分派器推送；L5 `daemon.MetricsServer` | 各模块的只读提供（`journal.stats`、`audit.chain`、`reconcile.drift`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`） | `metrics.show` | 无（内存） |
| 环境隔离 | L1 `domain/config`；L2 `port.Environ`；L3b `adapter/environ`；组合根解析 | `port.Files`、`port.Environ` | 无（`system.status` 增加 `environment`） | `meta.environment`；文件 `config.<env>.json` |

### 12.2 新增的基础端口与提供

| 名字 | 层 | 说明 |
|---|---|---|
| `port.Auditor` | L2 | 分派器的审计出口：`Intent`、`Result`；取代 `dispatch.Recorder` |
| `port.IDs` | L2 | 统一 ID 生成（请求 ID、操作 ID、备份 ID 共用），由基础框架任务提供实现，本规划只依赖接口 |
| `port.StoreSnapshot` | L2 | 数据库一致快照；`adapter/sqlite` 的 `*DB` 已有 `Snapshot(dst)` |
| `port.BackupSink` | L2 | 备份目标：`Put/Get/List/Delete`；本地实现，sftp 是槽位 |
| `port.Environ` | L2 | 读环境变量 |
| `journal.gate` | L4.0 提供 | `Hold(ctx)`：新操作等待、在途操作结束 |
| `secret.credfiles`、`secret.catalog`、`monitor.stats`、`backup.status` | L4.1 提供 | 只读查询，供备份与指标使用 |

### 12.3 几个贯穿的决定

- **审计 fail-closed**：写操作先记意图，记不下就不执行（`modules.md` §9.4）。
- **备份不进数据库**：恢复会替换整个库，备份的登记簿因此只能是目录本身；恢复要求守护进程已停止，不做维护模式（§10.5）。
- **指标手写文本、守护进程内回环服务**：没有第三方依赖；不进网关；Caddy 若转发，鉴权在 Caddy（§11.2、§11.4）。
- **环境是组合根的事**：用例模块不知道环境；环境与数据库绑定，不一致拒绝启动（§12.5）。
- **不做的**：不做审计清理、不做指标告警、不做跨环境的备份恢复（`--force` 之外）。

### 12.4 实施顺序（依赖关系）

1. `port.IDs` 与日志里的请求 ID（基础框架任务）；
2. `domain/config` 与环境隔离（其它三项的配置段都挂在上面）；
3. 审计（改分派器、表、CLI）；
4. `journal.gate` → 备份；
5. 指标（依赖前面各模块的只读提供）。

---

## 13. 规划中的网页前端

> 状态：**设计，未实现**。细节在 `modules.md` §13；视觉与品牌在前端仓库 `AirCLI-Web/docs/design/`。
>
> 已被 §15 取代的部分：网关模式的信任条件改为“互信凭证 + `Remote-User` 映射到主机账号”（unix socket 只作备选）；不再有 `AdminConsole` 类别，网页可执行全部正常操作，敏感操作改为轻量确认（确认档）；网关不再是“仓库外、无 op”，数据模型进守护进程。以 §15 为准，实施时改写本节。

### 13.1 位置

网页前端是 **L6 客户端模块，与 CLI 平级**：浏览器里的 React 单页应用经网关模块到 CTL 服务（`internal/control/server`，Go，L6），由它把请求翻译成同一批 op；账号与授权在 CTL 服务内完成，转发给守护进程时带 `acting.grant`；它从不碰守护进程的数据库。`airctl ui` 与 `internal/webui` 已在 T-10 删除，通知页并入网页控制台。

```
浏览器 SPA ──HTTP──▶ control/server ──link（unix / TCP+共享密钥）──▶ L5 daemon ──▶ L4 dispatch（授权一次、审计）
前端仓库 AirCLI-Web ──构建（Node，仅构建期）──▶ dist ──embed──▶ internal/webui/assets
```

| 项 | 内容 |
|---|---|
| 层与包 | L6 `internal/control/server`、`internal/webui`、`webui/{plugin,assets}`；daemon 侧新增 L4.1 `app/plugin` |
| 依赖的接口 | 只有 `api`（op 表）与 `apiclient`；桥不 import `app/*`、`domain/*` |
| 页面包 | `service`、`secret`、`monitor`、`notify`、`gateway`（保留，暂无 op）、`auth` |
| 新 op | `plugin.install/remove/enable/disable/list/show` |
| 新表 | `plugins` |
| 新 CLI | `airctl plugin …`、`airctl ctl-service` |
| 线协议变化 | `Request.as`、`Request.via`、`Response.request_id` |
| 新策略类别 | `AdminConsole`（只能经非委托直连） |

### 13.2 要点

- **视觉**：全部视觉属性是 CSS 变量，主题只换变量值；令牌三层（原始值 → 语义 → 组件）；内置 `dark`（默认）、`light`、`glass`；`prefers-reduced-motion` 生效；自研组件库 `@aircreach/ui` 独立成包。
- **布局**：视口固定的应用外壳，组件外框固定、内部分区各自滚动，不做整页瀑布滚动（合适的地方）。
- **认证**：网关模式挂 Caddy `forward_auth`，只在"回环/unix socket + 网关证明头 + 能映射到账号"同时满足时信任 `Remote-User`。身份由 CTL 服务自己解析（账号与会话在 ctl.db），授权在 CTL 服务内按用户本人求值，转发给守护进程时带 `acting.grant`（daemon-spi 7.4）；守护进程只认 root 与 CTL 链路，不认委托连接。
- **插件**：不带 `allow-same-origin` 的沙箱 iframe、每个插件路径独立 CSP、`postMessage` 桥、清单里的 op 白名单；宿主与桥各查一次白名单，以当前用户的权限执行，写操作审计带插件 id；安装与启用只能由管理员在本机命令行做。
- **性能**：路由级代码分割、虚拟列表、骨架屏、图片懒加载；首屏 JS ≤ 120 KiB（gzip）等预算由构建脚本检查。
- **国际化**：与 CLI、通知共用同一个消息目录（Go 侧嵌入文件），前端运行时从桥取，不留副本。
- **两个仓库对齐**：git 子模块固定前端提交 + 契约指纹（`modules.md` §13.11、§14.1）；不设版本兼容层。

### 13.3 对既有设计的影响（实现时一并改）

- `internal/archtest/layers.go`：`internal/webui` 行的允许列表加入 `internal/webui`（子包互引）。
- 配置：`web` 段与 `dev.web_assets_dir`（`modules.md` §12 的 `Config` 增加）。

---

## 14. 规划中的四个后续事项

> 状态：**设计，未实现**。细节在 `modules.md` §14–§17，表与 op 变化在 `schema.md` §4.8。

| 事项 | 层与位置 | 依赖的接口 | 新 op / CLI / 表 | 现在做什么 | 预留到正式发布后 |
|---|---|---|---|---|---|
| 前后端接口契约（§14） | L0 `api.Spec.Result`；开发工具 `tools/apigen`；`control/server` 校验 | `api.Ops`、各模块 op 表 | `system.status.contract`；无新表 | 契约生成 TS 类型 + 内容指纹；构建时、CTL 服务启动时、页面连接时与每个请求都校验，不一致就拒绝；**不设版本号** | 独立发版与旧前端降级：已发布契约存档 + 逐 op 的 `same/compatible/broken` 状态 |
| 升级通道（§15） | L4.1 `app/install` 的 `Upgrade`；组合根注入探针 | `port.Snapshots`、`port.Files`、`port.Units`、新增 `port.DaemonProbe`（`cmd` 用 `apiclient` 实现） | `airctl admin upgrade`；无新表 | 预检（影子运行）→ 快照 → 落地 → 重启（socket 由 systemd 保持）→ 健康检查 → 失败自动回滚 | 配置迁移、数据库迁移（schema 内容指纹，不用序号） |
| 多机预留（§16） | L1 `domain/config`（`host` 段、主机覆盖）；L2 `port.Peers`（只有接口） | `port.Files`、`port.Environ` | 无；`meta.host`；审计表将来增 `host` 列 | 设计主机 × 环境配置分层与 `host.id` 绑定 | `Peers` 适配器、请求信封的 `host`、CLI `--host`；认证走 SSH 转发 socket + 委托用户 |
| 文档站（§17） | 文档与脚本，不进 Go 分层 | mdBook | `scripts/docs.sh`；`TestDocsSummary` | 推荐 mdBook；部署方式待定 | — |

### 14.1 与"开发阶段不留兼容"的关系

- 开发阶段，前后端同一个二进制，契约不一致就是构建错误；升级是"重启 + 健康检查 + 回滚"，没有数据迁移；多机只是配置字段与接口。
- 所有"兼容/迁移/降级"都做成**预留设计**：写清楚机制，但代码里没有任何旧格式的处理分支；启用它们需要一个明确的"已正式发布"开关，开发阶段打开会被配置校验拒绝。
- 所有"版本"都用**内容指纹**表达（契约指纹、schema 指纹）：只有"一样/不一样"，没有"新/旧"，所以也不需要版本比较代码。

---

## 15. 实施排期

> 状态：**排期，未实现**。本节把已拍板的方案排成执行队列，按优先级排序；每项写目标、依赖、预计产出与验收。与 §12–§14 或 `modules.md` §13 的旧写法冲突时，**以本节为准**，实施对应项时把旧文字改掉（不留两种说法）。所有提交只在本地，不推送、不部署；服务器切换仍需用户单独授权（§5 的 S7）。

### 15.1 顺序总览

| 序 | 事项 | 一句话 | 依赖 |
|---|---|---|---|
| 1 | 网关与认证 | 网关模块（Caddy 为适配器）、自建 argon2id 认证与委托令牌（`app/identity`）、CTL 服务、CTL 服务 → 守护进程链路互信（unix 默认，TCP 共享密钥备选）、两档确认 | 现有 `port.Backend`、`app/secret`、`app/account`、`app/policy` |
| 2 | 证书模块 | 新增 `domain/cert` 与 `app/cert`，私钥走 `secret://`，网关只引用证书名 | 1 |
| 3 | 审计记不下就不执行 | 把分派器的审计从"失败只记日志"改成写操作先记意图、记不下就不执行 | 1（审计表在 1 里加列，两次改动合并到同一张表的一次设计） |
| 4 | 前端实施 | 在 AirCLI-Web 装 Radix 与 Tailwind，基于现有令牌、品牌与布局规范做真实页面和组件库 | 3（后端前置）；接口契约生成器（§14） |
| 5 | 网页第一阶段 | 登录、仪表盘只读、密钥与策略的元数据查看；全部只读 | 1、4（对外开放域名与 TLS 另需 2） |

```mermaid
graph LR
  E1[1 网关与认证] --> E2[2 证书模块]
  E1 --> E3[3 审计记不下就不执行]
  E3 --> E4[4 前端实施]
  C[§14 接口契约生成器] --> E4
  E1 --> E5[5 网页第一阶段]
  E4 --> E5
  E2 -. 对外开放域名与 TLS .-> E5
```

审计改造单独列为第 3 项，而不是写进前端那一项：它只改后端分派器、和前端代码无关，可以和第 2 项并行；但它必须在任何网页写入口出现之前完成，所以放在第 4 项之前。

### 15.2 第 1 项：网关与认证（最高优先）

**目标**：网关从"仓库外的约定"变成有数据模型、有端口、有测试的模块；认证由我们自己实现，只有一套用户名单（主机账号）；"你是谁"与"请求是否来自 CTL 服务"由两层分别校验。

**角色与名称**：

| 角色 | 是什么 | 持有什么 |
|---|---|---|
| 网关模块 | `domain/gateway`（站点、路由、上游、控制台路由的纯模型）与 `port.GatewayRuntime`；Caddy 只是它的一个适配器 `adapter/caddy` | 不持有任何凭证；站点只按名字引用证书 |
| CTL 服务 | 网页控制台的 HTTP 服务进程（`internal/control/server`，`airctl ctl-service`，systemd 以专用账号运行）。浏览器经网关访问它；本机 CLI 经它的本地 socket `/run/airctl-ctl/ctl.sock`（0666，按 SO_PEERCRED 的 uid 找绑定的账号，root 固定映射为 `admin`，未绑定或停用的 uid 拒绝；配置 `local_socket`）；它自己的库是 `/var/lib/airctl/ctl.db`（配置 `database`），请求经控制面分派（审计 intent 写不进即拒绝）；它把 HTTP 请求翻译成 op 发给守护进程 | 不存会话：令牌只在浏览器 cookie 和守护进程库里（库里只有 sha256）；TCP 链路时读取并热加载链路密钥文件（带版本，inotify 监听），负责**出示** |
| 守护进程 | 唯一执行者 | **验证**链路（`daemon.Admission`）与令牌（`app/identity`） |
| 身份模块 `app/identity` | 主体解析（本机 uid 绑定账号、root 固定 admin、令牌换账号）、独立账号库（角色、主机账号绑定、停用、argon2id 口令、TOTP 第二因素、登录锁定）、会话令牌签发与吊销 | 表 `identity_accounts`、`identity_sessions` |
| 凭据模块 `app/secret` | `secret://` 引用的存与取（systemd-creds 加密、`LoadCredentialEncrypted` 交付） | 只存取，不做签名、出示或验证 |
| `__credexec` | 组合根的隐藏角色：服务启动时读 `$CREDENTIALS_DIRECTORY/<name>`，按 `env:`/`arg:` 规则注入后 `execve` 目标程序 | 只是凭据模块交付链的最后一步（把文件形态的凭据变成环境变量或参数），不参与认证，也不是链路凭证 |

网页和 CLI 是同等的客户端：权限跟账号走，不跟入口走。root 级操作在网页上也能做，用最高确认档。

**拍板结果（本项按此实现）**：

1. **自建认证，独立账号库**：账号与主机账号、用户组、uid 规则无关，存在身份模块自己的 `identity_accounts`。每个账号有一个角色、可选绑定一个主机账号、可停用。密码用 argon2id（`adapter/argon2id`，64 MiB、t=3、p=2，PHC 串，盐取自 `port.IDs`）。账号由管理员建：`airctl identity account create NAME --role ROLE [--host 主机账号]`；设密码：`airctl identity passwd [ACCOUNT]`（本人或管理员；至少 12 个字符；设完后该账号所有会话立即失效）。不依赖任何外部认证程序。
   - **角色与唯一授权入口**：内置角色 `admin`（一切，锁死）与 `user`（出厂模板为全部公开读，可编辑、重置、回滚）；一个账号可挂多个角色（`policy_assignments`，`identity account role add/remove`），权限取各角色生效版本的并集，没有角色只剩本人；角色的规则（op 列表 + 服务选择器，只能是 PublicRead 与 ServiceOp 类，带选择器的规则不能列公开读）按不可变版本保存，由 `control/app/policy` 管（`policy role show/history/create/edit/reset/rollback/delete`，修改带 `--expect-version`，表 `policy_roles`、`policy_role_versions`，在 CTL 服务的 ctl.db；不预置任何自定义角色）。操作类别七个：Entry（入口在认出账号前的表单）、Self（只作用于调用者自己，任何已登录账号可做，不能放进角色）、PublicRead（某个所持角色的生效版本按名字列出）、AdminOnly、SelfOrAdmin、ServiceOp、LinkOnly；原来的"管理员名单 + 组授权"整体换成"角色"：AdminOnly 要 `admin` 角色，ServiceOp 按主体角色生效版本的规则匹配，SelfOrAdmin 的"本人"是账号本身或它绑定的主机账号（主机用户、SSH 密钥）。判断只在 CTL 服务的 `control/app/authz` 里做一次（账号库与策略都在 ctl.db，守护进程不打开）；各入口先换成同一种账号主体：本机 CLI 经 `ctl.sock` 按对端内核 uid 找绑定的账号（root 固定 `admin`，未绑定的 uid 一律拒绝），网页、OIDC、远程 CLI 带令牌由 CTL 服务验令牌（远程 CLI 经 CTL 服务的回环 TCP 监听 `remote_cli` 接入，用独立的链路密钥准入后以 `identity login` 换会话令牌，远程机器经 SSH 隧道到达）；守护进程只认 root 与 CTL 链路，账号请求带 CTL 的授权结论。
   - **第二因素（TOTP，RFC 6238）**：默认关闭，用户自助绑定与解除。`airctl identity totp begin` 生成 160 位密钥（`port.IDs` 随机源），作为"待绑定"存入账号并只显示这一次（base32 与 `otpauth://` URI）；`identity totp confirm CODE` 用这把新密钥校验通过一个验证码后才生效，生效前登录不受影响。参数：HMAC-SHA1、30 秒步长、6 位、前后各容忍 1 步；每个验证码只能用一次（记录最后一次接受的步数）。登录时口令和验证码一起校验，失败的回答不区分是哪一项错。解除：本人须给出当前验证码（`identity totp disable --code`），管理员可直接解除任何人的（设备丢失）。**密钥保护**：待绑定与已绑定的密钥都经 `port.Sealer` 用 CTL 服务主密钥封存后存进 ctl.db（AES-256-GCM，附加数据绑定 `(identity_accounts, 账号, totp)`，两列登记在 `port.SealedColumns`，主密钥轮换自动覆盖）；明文只在 `identity totp begin` 的回答里出现一次，校验时解开、用完清零，不出现在审计、日志、journal 和数据库里（参数标记为敏感、审计前脱敏；harness 明文扫描覆盖）。
   - **OIDC 身份提供方**（`domain/oidc` 纯逻辑 + `app/identity` 用例，CTL 服务只翻译 HTTP）：配置 `web.oidc_issuer`（https，可选，空即关闭）后，CTL 服务在签发者 URL 下提供 `/.well-known/openid-configuration`、`/oidc/jwks`、`/oidc/authorize`、`/oidc/token`。只支持授权码 + PKCE（S256，必须）与 client credentials 两种授权；同时支持三种签名算法：EdDSA（Ed25519）、ES256（ECDSA P-256）、RS256（RSA 3072 位，下限 2048）；每个客户端登记时选定一种（`--sign-alg`，默认 EdDSA），签发用该算法的当前密钥；`/oidc/jwks` 列出三种算法全部仍有效的公钥，发现文档的 `id_token_signing_alg_values_supported` 为这三种。授权端点把浏览器交给控制台同意页（`/console/oidc/authorize`），已登录账号确认后调 `identity.oidc.authorize` 取得授权码（只存 sha256，60 秒、一次性，绑定客户端、重定向 URI 与 PKCE 挑战）；令牌端点只接受 CTL 服务连接调用 `identity.oidc.token`。访问令牌 5 分钟、`aud=airctl`，`sub` 是账号名；令牌只带 `sub` 和 JWT 自身的声明（`iss`、`aud`、`exp`、`iat`、`client_id`、`scope`、`nonce`），不带角色或权限；外部服务把它放在 `Authorization: Bearer` 里调 CTL 服务的 `/api/op/*`，CTL 服务的 `identity.Bearer` 按头里的 `kid` 找密钥、核对 `alg` 与该密钥一致（拒绝 `none` 和算法不符）、验签名、签发者、过期、账号启用、客户端仍在册后换成该账号主体，授权与 CLI 完全相同。客户端由管理员登记（`identity oidc client create`）：公开客户端无密钥、只能走授权码；机密客户端的密钥只显示一次、库里只存 sha256；client credentials 令牌代表登记时指定的账号。三种算法的密钥对由 `port.SigningKeys`（适配器 `adapter/signkey`）生成，统一编成 PKCS #8，用 CTL 服务主密钥加密后入库（见 4.3 与 refactor-plan T-42），库里没有明文，明文只在 CTL 服务签名时的内存里；每种算法各有一把当前密钥，CTL 服务启动时的清扫补齐三把；`identity oidc key rotate --alg A` 只轮换算法 A 的密钥，旧密钥继续出现在 JWKS 并用于验证，宽限期默认 10 分钟（两倍令牌寿命）、由运行时设置 `identity.oidc.rotation_grace_seconds` 决定（下限 60 秒，上限 86400 秒，三种算法共用，改后立即生效）。宽限期不存成到期时间，而是读取时用「换下时刻 + 当前设置值」判断：缩短后已超期的旧密钥立即失效，延长后尚未被清扫删除的旧密钥恢复有效，已删除的不再回来；清扫在启动和每次轮换时按当时的设置值删除超期的密钥。删除客户端、停用或删除账号后其令牌立即失效。
   - **登录限速与锁定**：同一账号连续失败 `identity.login.max_failures` 次（默认 5，范围 3～20）锁定 `identity.login.lock_seconds` 秒（默认 900，范围 60～86400），两个都是系统设置，每次失败时现读，改了立即生效；锁定期间口令正确也拒绝；所有失败（口令错、验证码错、账号不存在、已锁定）回答完全相同，都经过一次口令哈希校验（无账号时用诱饵哈希，启动时生成），真实原因只记在审计结果的 reason_code；登录成功清零计数；管理员用 `identity passwd` 重设口令会同时解除锁定。
2. **会话令牌**：`identity.login` 只接受 CTL 服务账号（`web.delegate_user`）的连接；校验口令后签发随机令牌，绑定账号名与过期时间（`web.session_ttl_seconds`，300～604800）。任何启用且设了口令的账号都可以登录；`root` 不是账号，不能经网页登录。每个请求带令牌，守护进程按令牌逐请求解析主体。委托连接总数上限 16（`daemon.MaxDelegate`），每个被代表用户另有并发上限。
3. **会话吊销**：`identity.account.disable`、`identity.account.delete` 在同一事务里删除该账号所有会话，改口令同样；主机账号被删除时（CTL 账号模块提交删除时调用）只解除绑定。过期会话由调度器定时清扫。
4. **CTL 服务 → 守护进程这一跳的互信**：同一个抽象两种实现。守护进程侧是 `daemon.Admission`（`PeerCredAdmission`、`SharedSecretAdmission`），CTL 服务侧是 `server.Link`（`UnixLink`、`SharedSecretLink`，由 `NewLink` 按配置构造）。
   - 默认 unix socket：`api.sock` 上 SO_PEERCRED 认出 CTL 服务账号。
   - 备选 TCP：只能监听回环；连接的第一帧 `LinkHello{version, proof}` 是某个版本链路密钥的十六进制，守护进程按版本常量时间比较，失败即断开。密钥放在独立的密钥文件里（root:CTL 服务主组，不宽于 0640，加载时校验属主与模式），两端用 inotify 热加载；`airctl system link rotate ctl` 原子写入下一版本（远程 CLI 的密钥用同一实现：`airctl system link rotate remote`），旧版本再有效 30 秒，已建立的连接不受影响（详见 modules.md §13.7 "链路密钥"）。
   - 传输必须在配置里显式选择；选 TCP 却没有选信任方式拒绝启动。双向 TLS 由第 2 项证书模块在同一抽象下加一个实现，本项不放空实现，配置里写 `mutual_tls` 会被拒绝。
5. **两档确认**：确认档取 `hold`（按住确认：删用户、改 root 策略、重启/删除服务、sudo 授权、sshd、密钥删除等高风险操作）或 `click`（点击加确认气泡：其余写操作）；读操作为 `none`。CTL 服务自己的操作在 `control/app/module.OpDef.Confirm` 标档，守护进程的操作在操作表 `api.Ops` 的 `Spec.Confirm` 导出档位；账号能发的每个写 op 都必须标档（两侧 `wiring` 启动校验）。确认档和只读模式只在控制面检查：已登录账号经网页的请求必须带 `confirm = "<档>:<op>"`，与档位一致才执行或转发，否则 `AIR-INVALID`；只读模式下网页写操作一律 `AIR-DENIED`。守护进程不再检查确认档；CLI 照旧 `[y/N]`。
6. **只读开关**：`web.read_only`（必填）。只读只用于内部测试，正式发布读写都开；同一代码路径，由调度器拒绝委托连接上的写操作并审计。
7. **网关模块与 Caddy**：网关模型渲染出的配置里，控制台路由是到 CTL 服务（unix socket 默认，或回环地址）的普通反向代理，不含 forward_auth、证明头或客户端证书。Caddy 的启停与 reload 走 `port.Backend`（D-Bus）。
8. **审计**：审计表与 `audit.Entry` 有 `delegate`、`via` 两列；`access.Subject` 有 `Delegate`、`Via`。

**已完成**：身份模块（口令、令牌、观察者吊销、两档确认、只读开关）、守护进程准入策略、CTL 服务（HTTP 端点 `/api/login`、`/api/logout`、`/api/session`、`/api/op/{op}`；会话 cookie 为 HttpOnly + Secure + SameSite=Strict；写请求要 `X-AirCreach-Request: 1` 与 JSON 内容类型；内部错误只回请求 ID）、网关领域模型、`port.GatewayRuntime` 与 Caddy 适配器。

**网关用例模块 `app/gateway`**（L4.1，拥有 `GatewayRepo` / 表 `gateway_sites`）：`gateway.site.list`（公开只读）、`gateway.site.set`（管理员，click）、`gateway.site.delete` 与 `gateway.apply`（管理员，hold）；CLI `airctl gateway site list|set|delete`、`airctl gateway apply`。Caddy 内置：apply 渲染全部站点 → 经 Caddy 管理接口（unix socket 上的 admin 端点）`POST /adapt` 校验 → 入日志并备份旧配置 → 写入网关账户拥有的目录（Caddy 启动时读的文件）→ `POST /load` 热加载，不重启；加载失败或崩溃时恢复旧文件，并把旧配置重新加载回 Caddy。渲染出的配置固定 `admin unix/<admin_socket>`，加载后管理端点不会移位。不执行 caddy 程序，也不经 systemd。

**验收标准**：

1. 非 CTL 服务账号的连接带令牌、伪造令牌、过期令牌、停用账号、未绑定账号的 uid，全部被拒；TCP 链路无证明、证明错误、首帧不是 hello 都被断开。
2. 同一用户经网页与经 CLI 对同一 op 得到相同的允许/拒绝；网页请求的确认档或 op 不符时不执行。
3. 删除或停用账号后，该账号的会话立即失效。
4. 网关渲染出的配置不含任何凭证；archtest 层表与新包一致；`scripts/check.sh` 与 harness 全绿。

### 15.3 第 2 项：证书模块

**目标**：补上缺失的证书管理，让网关只按名字引用证书。

**依赖**：第 1 项的网关模型（站点引用证书名）；守护进程的 systemd-creds 封存（`port.Creds`）、`app/notify`、`app/monitor`。

**预计产出**：

- 新增 `domain/cert`（证书元数据：名字、域名、签发者、有效期、指纹；校验）与 `app/cert`（L4.1，拥有 `CertRepo`，提供 `cert.catalog`）。
- 私钥的唯一可信来源是守护进程封存的 `.cred` 文件（ACME 时由守护进程生成，只把 CSR 交给 CTL 服务；手工导入时只在 CTL 服务内存里经过）；网关运行时才解到网关 RuntimeDirectory（tmpfs）里，Caddy 经管理接口热加载。数据库和网关模型里都没有私钥。网关站点只写证书名，渲染时引用运行时路径。详见 refactor-plan D-13 与 modules.md“站点证书”。
- 到期提醒复用 monitor 的定时扫描和 notify 的收件箱，不另建调度。
- 证书来源两种都支持：ACME 自动签发与手工导入证书和私钥。op：`cert.import/list/show/delete` 与 ACME 站点登记；CLI `airctl cert …`。
- CTL 服务 → 守护进程链路的双向 TLS 在本项落地：作为 `daemon.Admission` 与 `server.Link` 的第三种实现，链路 CA 与两端证书由本模块管理。
- 备份：私钥的 `.cred` 用主机密钥加密，只能在原机恢复；这与已定的"备份只在原机恢复、异地恢复第一批不做"一致，多机同步留到多机部署时再设计。
- 文档：`modules.md` 新增证书一章，`schema.md` 加表。测试：私钥不出现在数据库、审计与日志的扫描测试；到期提醒的时钟测试（用 `port.Clock`）。

**验收标准**：网关渲染出的配置只含凭据引用；删除仍被站点引用的证书被拒；到期前按配置天数产生通知。

### 15.4 第 3 项：审计记不下就不执行

**已完成**（refactor-plan 15.18，T-12/T-13）：两层审计都是写不进就拒绝，读写都一样；守护进程 `exec_log` 先写意图后执行，崩溃留下的意图启动时按 journal 补结算，记录逐条送进 journald；CTL 的悬空意图用专门查询补结算。设计见 `modules.md` §9。

### 15.5 第 4 项：前端实施（AirCLI-Web 仓库）

> 本节只是计划，本次不改 AirCLI-Web 仓库。

**目标**：从脚手架进入真实页面。

**依赖**：第 3 项（后端前置条件：审计记不下就不执行，任何网页入口出现前必须完成）；§14 的契约生成器 `tools/apigen`（页面用生成的类型）；前端仓库现有的 `src/styles/tokens.css`、`docs/design/brand.md`（航迹青 `#3dd6e6` 等）、`docs/design/dark-theme.md` §7 布局原则。

**预计产出**：

- 安装 Radix（按组件分包）与 Tailwind；Tailwind 主题全部映射到 `tokens.css` 的 CSS 变量，组件里不写颜色字面量。
- 组件库 `@aircreach/ui` 与控制台应用按 `modules.md` §13.3 的目标布局拆分；应用外壳按 dark-theme.md §7：视口固定、组件外框固定、内部分区各自滚动，只用在适合的页面（登录页、错误页可以整页滚动）。
- 敏感操作的轻量确认组件（输入操作名或滑动），第一阶段不会用到写操作，但组件与第 1 项的 `confirm` 字段一起定型。
- 测试：令牌 lint、对比度脚本、体积预算、`prefers-reduced-motion` 检查（`modules.md` §13.12 第 5 条）。

**验收标准**：组件画廊在三套主题下通过对比度与令牌检查；构建产物能被 `internal/webui/assets` 嵌入。

### 15.6 第 5 项：网页第一阶段范围

**目标**：第一个可用的网页，全部只读。后续阶段再开放全部正常操作（敏感操作走轻量确认，见第 1 项）。

**依赖**：第 1 项（登录与身份）、第 4 项（页面与组件）。经公网域名对外开放还需要第 2 项的站点证书；在此之前只在本机或内网验收。

**范围**：

1. 登录：经网关到 CTL 服务，用户名 + 口令（argon2id，`identity.login`），登录后显示 `identity.whoami` 的身份。
2. 仪表盘只读视图：服务状态、漂移、监控发现、通知未读数。
3. 密钥查看：`secret.list/show`，**只显示元数据，绝不显示密钥值**。
4. 策略查看：`policy.show/explain`。

**预计产出**：`internal/webui` 网关模式下只对白名单内的读 op 放行（第一阶段的白名单写在桥的配置里，后续阶段删掉）；前端对应页面；端到端测试覆盖"未登录被拒、写 op 被拒、密钥值不出现在任何响应里"。

**验收标准**：上述四项可用；对任何写 op 的请求都被拒；响应与页面里扫不到密钥值。
