# airctl 架构（总纲）

> 本文是 airctl 的总纲，描述当前代码。由代码生成的分层 3D 视图见 `graph/`（`go run ./tools/archgraph`，测试保证与代码一致）。
>
> 配套文档：
> - `daemon-spi.md`：主机代理的 SPI、默认实现 `host`、控制服务与主机代理之间的请求格式；
> - `modules.md`：各模块的职责、op、验收标准；
> - `schema.md`：两个库的 SQLite schema、API 操作表、CLI 命令面；
> - `docs/spec/`：线协议、CLI、schema、systemd D-Bus 的规格与验收清单。
>
> 文档约定：描述还没实现的设计时，整节放在标题含“规划（未实现）”的小节里；其余内容都是当前代码的事实。`tools/doccheck` 核对文档里的错误码、op、事件、配置键、unit 名、包路径和限定标识符，只跳过“规划（未实现）”小节里的名字和路径（错误码与 unit 名照样核对），记录类文档（`refactor-plan.md`、`docs/operations/manual-migration.md`）只核对错误码。
>
> 基本立场（用户决定）：
> - **不保留任何兼容**：代码里没有任何旧格式、旧包结构、旧 op 名的处理分支；部署时的手动步骤见 `docs/operations/manual-migration.md`。
> - **一个概念一个名字**：目录、包、类型、op、CLI 用同一个词（§8），不留别名。
> - **产品定位"登记 + 监管"**：airctl 管理它登记的服务；没登记的东西不阻止，但一定看得见（monitor 列出"未登记"）。
> - systemd 只走 D-Bus（`org.freedesktop.systemd1`），禁止解析 systemctl 文本，禁止 `sh -c`。

---

## 0. 一页结论

1. **分层严格向下**：L0 契约（`api`、`contract`、`fault`）→ L1 领域（纯）→ L2 端口（接口）→ L3a 原语 / L3b 适配器（SQLite 也只是一个适配器）→ L4 应用（底座、用例模块、分派、装配）→ L5 主机代理入口 → L6 客户端。组合根 `cmd/airctl` 不编号。层表唯一来源是 `internal/archtest/layers.go`。
2. **依赖倒置**：L4 在 L2 声明需要什么，L3 实现；L4 不能 import L3。端口按消费方拆分（`Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`，`UnitControl`/`UnitObserver`/`TransientRunner`），组合根才持有完整的 `spi.Accounts`、`spi.Units`。机器原语的接口在 L2 `internal/spi`（见 `daemon-spi.md`），存储接口在 L2 `internal/port`。
3. **模块契约**：每个用例模块声明 `module.Contract`（拥有的仓库、依赖、提供、发出/订阅的事件来源）和 op 表 `[]module.OpDef`（策略类别、效果、恢复器、资源载入器、处理函数）。`app/wiring` 只按这些声明装配：拓扑排序，缺失/重复提供者、依赖环、仓库重复拥有、无人发出的订阅都是启动错误（有测试）。
4. **作用域化的工作单元**：模块只拿到 `port.UnitOfWork[R]` / `journal.Scope[R]`，`R` 是它自己拥有的仓库；看不到 `port.Tx` 和 `port.Store`（archtest 规则 `unit-of-work`）。跨模块的原子提交用 `journal.Change`（命令对象）：例如删除服务时一并删除审批、轮换 secret 时一并重新交付服务。
5. **账号授权只在控制服务，主机代理只有 `Decide`**：控制服务的 `control/app/dispatch` 对每个账号请求经 `control/app/authz` 授权一次（类别来自 op 表，`policy.Class`）；主机代理不认账号，`app/dispatch.Decide` 只接受两种调用方：本机 root（`local-root`）和经内部通道认证的控制服务（`control-service`），后者转发账号请求时带控制服务的授权结论 `acting.grant`。模块拿到的 `module.Call.Grant` 只是这个结论的证明，自己不判断角色。
6. **journal 是通用的**：操作状态机 + 显式状态转换表；撤销步骤是不透明的 `Step{Kind, Payload}`，由各模块注册补偿器；journal 不 import 任何领域包。"需要入 journal ⇔ 有恢复器"由类型保证（`Effect == Journaled` 才允许 `Recover`）。
7. **事件总线独立**：`app/event` 是带类型的观察者总线；每个模块拿到的发布器只能发自己声明的来源（越界即 panic），订阅按 `Contract.Subscribes` 接到模块的 `On`。
8. **错误种类与错误码分离**：适配器和模块只返回 `fault` 种类，`AIR-*` 码只在 `api` 里定义、只在分派处映射（archtest 规则 `error-code`）。

---

## 1. 进程模型与信任边界

```
任意本地用户 ── airctl（L6 cli，无特权）── /run/airctl-ctl/ctl.sock（0666）── 控制服务（授权、转发）──┐
root（机器侧请求）── airctl ──────────────────────────────────────────────────────────────────────────┤
                                                         ▼
                          /run/airctl/api.sock（0660 root:控制服务主组，systemd socket 激活）
                                                         │ SO_PEERCRED → uid/gid/pid
                                                         ▼
                 airctld（root，常驻，Type=notify，自带 systemd 沙箱）
                 L5 daemon：帧、严格解码（DisallowUnknownFields）、op 白名单、限流
                 L4 app/dispatch：Resolver 认调用方（local-root / control-service）→ OpDef.Resource 载入资源 → Decide（root 与内部通道全权；账号请求用控制服务的 acting.grant）→ exec_log 意图 → 处理函数 → exec_log 结果
                 L4 机器模块：plan（plan.apply 执行器：units、secrets、keys、hosts、dropins、services、sitecerts、sshd）· placement（证书落位）· owned · outbox · registry · observe · monitor（机器侧扫描）· sshd · system · audit（exec_log）
                 L3b：adapter/{sqlite, snapshot}；SPI 默认实现 host/{systemd, files, useras, passwd, proc, creds, sshd, fswatch, docker, packages, journald, sshkeygen}
```

不变的既定事实：
- 身份只来自 SO_PEERCRED；请求严格解码，未知字段 = `AIR-INVALID`，未知 op 拒绝。
- SQLite `/aircreach/.airctl/data/host/airctl.db`（root 0600，目录 0700，WAL）。
- 入 journal 的写操作：`Begin(planned)` → 每个副作用前先持久化撤销步骤 → 执行 → 核对 live → `Commit`（状态与审计同一事务）；启动时恢复未完成操作。kill -9 崩溃套件对每个入 journal 的 op × 每个状态点跑一遍（op 清单取自 op 表的 `Effect`）。
- 审计分两层，各是一条 hash 链，只存请求的 sha256（敏感 op 先脱敏）：控制服务授权审计（`ctl.db`，每个请求先记意图、后记结果，拒绝只在这一层，`airctl audit authz`）；主机代理执行审计（`airctl.db`，主机代理实际执行的操作，链头定期写 journald，`airctl audit exec`）。
- 需要以用户身份触碰的文件走 `__privdrop` 子进程（setuid 到目标用户，拒绝 uid/gid 0，openat2 `RESOLVE_NO_SYMLINKS`）。

---

## 2. 分层

### 2.1 总表

规则：编号大的层只能 import 编号小的层，且只能 import 层表里列出的前缀；同级包默认互不 import。

| 层 | 名称 | 职责 | 包 | 可 import（internal） |
|---|---|---|---|---|
| **L0** | 契约 | op 名、请求/响应类型、`AIR-*` 码、帧格式、严格解码；错误种类；生成的接口契约与指纹（`internal/contract`，`control/app/wiring` 与 `control/server` 使用） | `internal/api`、`internal/contract`、`internal/fault` | 无（只标准库） |
| **L0** | 运行时描述表 | 每个运行时（systemd、docker、kube）的种类、origin 与规则：有无 enabled 状态、能否 plain、哪些 origin 要服务目录、有无程序文件；`api.Runtimes` 原样导出，两面的领域、策略、CLI、契约生成都取这一份 | `internal/runtimes` | 无（只标准库） |
| **L0** | 两面共用的输入规则 | 名称、路径、文本的校验；`secret://` 引用语法与版本路径规则；OpenSSH 公钥与 authorized_keys 语法（主机代理和控制服务都引用这一份） | `internal/validate`、`internal/secretref`、`internal/authkeys` | `fault`（secretref 另可 `validate`；authkeys 另可 `validate`、`primitive/sha256hex`） |
| **L0** | 两面共用的对象独占规则 | compose 项目与容器只属于一个服务（R6 claimed、R7 member、R8 split）；主机的归属与控制面的自动登记共用这一份 | `internal/primitive/membership` | 无（只标准库） |
| **L1** | 领域 | 纯模型与纯规则 | `internal/domain/{access, account, audit, layout, machine, monitor, notify, sshd}` | `domain`、L0 |
| **L2** | 端口 | 存储接口和数据类型 | `internal/port` | `domain`、L0 |
| **L2** | SPI | 机器原语的接口和数据类型（`daemon-spi.md`） | `internal/spi` | `fault`、`primitive/*` |
| **L3a** | 原语 | 对内核/总线的最薄封装；时钟与随机源 | `internal/primitive/{activation, clock, dbusx, dirwalk, execx, fsx, ids, inotify, peercred, periodic, procfs, retry, tlsbundle, unixhttp}`（unixhttp：HTTP over unix socket 的拨号、超时与响应体上限，Docker 后端与 Caddy 适配器共用）；`internal/sandbox`（控制服务子进程的沙箱：Policy 只描述需要的权限，Landlock 实现，内核不支持即拒绝运行；入口 `airctl sandbox-exec` 先设 no_new_privs 再 exec）；`internal/trustpath` 是 L0 规则（root 配置点名要运行的程序，从 / 到它的整条路径只归 root）；socket 激活的解析只在 `primitive/activation` 一处（`primitive/redact`、`primitive/hashchain`、`primitive/sha256hex` 是 L0 纯原语：两条审计链共用 hashchain，内容摘要（十六进制 SHA-256）只在 sha256hex 一处写） | `fault` |
| **L3b** | SPI 默认实现 | 实现 `spi`，按所封装的技术命名 | `internal/host/*` | `spi`、`primitive`、`fault`、`validate` |
| **L3b** | 适配器 | 实现 `port`（SQLite、快照） | `internal/adapter/{sqlite, snapshot}` | `port`、`domain`、`primitive`、`fault` |
| **L4** | 应用 | 见 §2.2 | `internal/app/*` | 见 §2.2 |
| **L5** | 入口 | 传输、对端身份、帧、限流 | `internal/daemon` | `api`、`app/dispatch`、`app/wiring` |
| **L6** | 客户端 | 输入 → 请求，响应 → 输出 | `internal/apiclient`、`internal/cli` | `api`、`apiclient` |
| **L6** | 网页控制台产物 | 嵌入的 AirCLI-Web 构建输出（`site/`，`tools/websync` 核对契约指纹后放入），没有时是占位页；`cmd` 交给控制服务（`modules.md` §7.10） | `internal/webui` | 无（只标准库） |
| — | 组合根 | 构造 SPI 实现与适配器，注入 app，选择角色（client/daemon/ctl-service/admin/`__privdrop`/`__credexec`） | `cmd/airctl`（含进程入口 `cmd/airctl/credexec`） | 全部 internal |
| — | 测试与工具 | 假适配器、架构测试、视图生成器 | `internal/testkit/*`、`internal/archtest`、`test/*`、`tools/*` | 见层表 |

### 2.1a 控制面代码树

控制面（控制服务，`airctl.service`）在 `internal/control/*` 下按同样的层次组织，与上表的主机代理代码树（数据面）互不 import：

| 层 | 包 | 可 import（internal） |
|---|---|---|
| 控制面 L1 领域 | `internal/control/domain/*`（`audit` 审计链；`policy` 授权求值：内置类别（含 Entry、Self）、admin/user、多角色并集与自定义角色的服务权限，由主机代理原样搬来，第②步在此原地重写） | `control/domain`、`fault` |
| 控制面 L2 端口 | `internal/control/port` | `control/domain`、`fault` |
| 控制面 L3b 适配器 | `internal/control/adapter/*`（`procsup` 监督控制服务的一个子进程，不认识它跑的是什么；`caddy` 给出网关每一代的命令并经管理套接字驱动它） | `control/port`、`control/domain`、`primitive`、`fault`、`sandbox` |
| 控制面 L4.0 底座 | `internal/control/app/module`（`OpDef`、`Call`、`Caller`、`Effect`） | `api`、`control/domain`、`control/port`、`fault` |
| 控制面 L4.1 用例 | `internal/control/app/*`（`account`、`audit`、`authz`、`events`、`feed`、`gateway`、`identity`、`machine`、`monitor`、`notify`、`policy`、`reconcile`、`secret`、`service`、`settings`、`sshd`、`sshkey`）：账号请求唯一的授权求值器 `authz` 和全部业务模块 | 上一行 + `control/app/module` |
| 控制面 L4.2 分派 | `internal/control/app/dispatch`：严格解码 → 授权一次 → 审计 intent（写不进即拒绝，读也一样）→ 处理 → 审计 result | 同 L4.1 用例 |
| 控制面 L4.3 装配 | `internal/control/app/wiring`：拼 op 表、按模块收窄事务（`View`） | L4.1 用例 + `control/app/*` |
| 控制面入口 | `internal/control/server` | `api`、`apiclient`、`control/*`、`primitive`、`fault` |

两面之间只共享 `internal/api`（内部通道契约）、`internal/runtimes`（运行时描述表）、`internal/fault` 和 `internal/primitive/*`。archtest 规则 `control-imports`（控制面 import 了 `internal/{app,domain,port,adapter,daemon,spi,host}`）与 `daemon-imports`（数据面 import 了 `internal/control`）各报一种违规；控制面的领域与端口同样受纯度规则约束。组合根 `cmd/airctl` 可以同时组装两面。

### 2.2 L4 内部子层

主机代理（`internal/app/*`，数据面）：

| 子层 | 包 | 职责 | 可 import |
|---|---|---|---|
| L4.0 底座 | `app/module` | `Call`、`Handler`、`ResourceLoader`、`OpDef`、`Effect`、`Contract`、`Env`、`Notifier` | api、domain、port、fault、app/event、app/journal |
| L4.0 底座 | `app/journal` | 操作状态机（状态转换表）、`Scope[R]`、`Change`、补偿器与恢复器注册、恢复 | port、spi、fault、primitive |
| L4.0 底座 | `app/event` | 带类型的事件总线（观察者）、按来源受限的发布器、unit 信号转发 | port、fault |
| L4.0 底座 | `app/placement` | 证书落位：目标校验、.tmp 写入并 fsync、原子 rename 后对目录 fsync、按 keep 列表清理（`Placer.Place`、`Placer.Prune`） | spi、fault |
| L4.1 用例模块 | `app/{audit, install, monitor, observe, outbox, owned, plan, registry, sshd, system}` | 机器侧模块：一个模块 = 一份 Contract + 一张 op 表（`install` 是 cmd 直接调用的本地用例，不经分派）；`plan` 执行 `plan.apply`，`owned` 是 owned 台账，`outbox` 是发件箱，`registry` 是注册表，`audit` 是 exec_log | api、domain、port、fault、app/module、app/journal、app/event |
| L4.2 分派 | `app/dispatch` | 解码 → 载入资源 → `Decide` → exec_log 意图 → 处理 → exec_log 结果；账号请求的授权结论来自控制服务（`acting.grant`） | api、domain、port、fault、app/module |
| L4.3 装配 | `app/wiring` | 按 Contract 拓扑装配、op 表自检、Scheduler（恢复、补结算、exec_log 同步、后台循环） | api、domain、port、fault、app/* |

主机代理里没有授权求值器，也不解析账号：`Decide` 只认 root 和控制服务内部通道。控制面（`internal/control/app/*`）按同样的子层组织（见 2.1a）：`control/app/authz` 在 L4.1，`control/app/dispatch` 是 L4.2，`control/app/wiring` 是 L4.3。
### 2.3 层表与 archtest 规则

层表唯一来源 `internal/archtest/layers.go`（最长前缀匹配），`archtest` 与 `tools/archgraph` 都只读它。

| 规则 | 内容 |
|---|---|
| `layer` | 层表；未登记的包即违规 |
| `exec` | `os/exec` 只在 `primitive/execx`、testkit、`test/`、`tools/` |
| `thirdparty` | godbus 只在 `primitive/dbusx`（和 testkit），modernc 只在两面的 `adapter/sqlite`（和 `test`），x/sys 只在原语、daemon、cli，cobra 只在 cli、cmd；`api` 只用标准库 |
| `pure` | L1/L2 不 import os/net/syscall/sql/第三方 |
| `clock` | 生产代码只有 `primitive/clock` 调用 `time.Now`/`Since`/`Until` |
| `unit-of-work` | L4.1 模块不得引用 `port.Tx`、`port.Store`（只拿 `port.UnitOfWork`、`journal.Scope`） |
| `read-only` | `app/monitor` 不得引用任何会改变主机的 SPI 接口 |
| `policy-entry` | 只有 `control/app/authz` 可调用 `Evaluate`（账号请求的授权求值只在控制服务） |
| `error-code` | `AIR-*` 字面量只在 `internal/api` |
| `systemctl` / `shell` | 禁止 `systemctl` 字符串、`sh -c`/`bash -c`、shell + `-c` 的 argv |
| `secret-literal` | `secret://` 只在 `internal/secretref` |
| `port-shape` | `port`、`spi` 里不得有超过 3 条语句的函数 |
| `spi-imports` | `internal/spi` 只 import `fault` 和 `primitive/*` |
| `docker-api` | `internal/host/docker` 不 import `primitive/execx`：Docker 只经 Engine API |
| `spi-neutral` | `internal/spi` 声明的名字不含业务词（列表见 `daemon-spi.md` 2.3） |
| `spi-callers` | 只有 `cmd`、`test`、`testkit/world` 和 `host` 自己的测试 import `internal/host/*` |
| `creds-open` | `Creds.Open` 只在 `app/linkca`、`app/placement`、`host/creds`、`testkit/hostfake` |
| `no-caddy` | 主机代理代码（`internal/app`、`internal/host`、`internal/daemon`、`internal/spi`、`internal/port`、`internal/domain`、`cmd/airctl/daemon.go`）的标识符、导入路径、字符串和注释里不出现网关程序名（不分大小写）；`testkit/fakecaddy` 与验收 harness 不受限 |
| `control-imports` / `daemon-imports` | 控制面与数据面互不 import（2.1a） |
| `version` | 标识符、字符串、注释、`docs/architecture` 里不得出现版本标记 |

#### 2.3.1 规划（未实现）：规则

各带正反例：`audit-entry`（只有 `app/dispatch` 调用 `port.Auditor`）、`write-resource`（写 op 的资源载入器不得是 `NoResource`）、`metric-name`（`airctl_` 指标名字面量符合命名规范）、`env-config`（prod/staging 配置模板不含 `dev` 段，模板键是配置结构体字段的子集）；另有一个测试：文档站目录不丢页（`TestDocsSummary`）。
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

主机代理当前的依赖图（读侧单独成 part，以此打破环；CQRS）：

| part | 拥有 | 依赖 | 提供 | 发出 / 订阅 |
|---|---|---|---|---|
| journal（根） | OpRepo | — | journal.stats | — |
| event（根） | EventRepo | — | event.log | — |
| notify（根） | — | — | notify.notifier（把通知草稿作为 `notify.drafted` 事件交给控制服务） | notify |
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
- 主机代理的模块都是机器侧的：执行 `plan.apply` 的各个机器意图、记 owned 台账、发件箱、exec_log、机器事实的观察与扫描。业务数据与业务规则（账号、角色与授权、身份与 OIDC、SSH 密钥、服务契约与审批、secret、gateway、reconcile、通知、设置）在控制服务的 `control/app/*`，经内部通道意图下发，用控制面自己的装配（`control/app/wiring`，按模块收窄事务 `View`）。
- reconcile 在控制服务（`control/app/reconcile`）：它比较期望与 `state.*` 返回的机器事实，纠正经 `plan.apply` 下发，主机代理的 `owned` 只比较自己台账里的期望摘要与机器上的实际内容。
- 主机账号和 SSH 密钥的记录在 ctl.db（`control/app/account`、`control/app/sshkey`），主机代理只执行 host.*、ssh.keys.* 意图；删除用户时 account 的 Finisher 在同一事务里删掉该用户的密钥记录。
- Scheduler 在主机代理只做恢复、补结算、exec_log 同步、unit 信号转发、owned 扫描与 monitor 扫描。
### 2.5 一个请求的完整路径

账号请求（控制服务授权，主机代理执行）：

```
airctl ─ ctl.sock ─ control/app/dispatch.Handle
  1. params := api.Ops[op].New(); DecodeStrict
  2. caller := identity.ResolveUID / Bearer(token)       // 账号与角色，只在 ctl.db
  3. def := ops[op]; res := def.Resource(...)                // 控制面模块自己的读侧；主机代理的事实经 state.target 取
  4. d := authz.Authorize(caller, op, def.Class, res)        ← 唯一授权点（control/app/authz）
  5. 审计 intent（写不进即拒绝，读也一样）；!d.Allow → 审计 result 并回 AIR-DENIED
  6. handler：业务写入 ctl.db；涉及机器的部分组成 plan，经 plan.apply 内部通道意图（带 acting.grant）下发
  7. 审计 result
        │ control-service（内部通道认证，SO_PEERCRED 是控制服务账号）
        ▼
app/dispatch.Handle（主机代理）
  1. DecodeStrict；Resolver 认调用方：local-root 或 control-service
  2. def.Resource(...) 载入资源（账号请求：用 grant.revision）
  3. Decide：root、控制服务内部通道全权；账号请求用 acting.grant（只检查 scope 与规则名）
  4. exec_log 意图（写不进即拒绝）→ Journaled 的 op 串行执行 handler（journal.Scope.Begin 比较 revision，不等 → AIR-CONFLICT）→ exec_log 结果
```
---

## 3. 模块总览

| 模块（包） | op 前缀 | 拥有的表 |
|---|---|---|
| `control/app/policy`（控制服务） | `policy.*`（除 explain） | ctl.db access_roles、access_role_versions |
| `control/app/identity`（控制服务） | `identity.*` | ctl.db identity_accounts、identity_sessions、identity_oidc_keys、identity_oidc_clients、identity_oidc_codes |
| `control/app/setting`（控制服务） | `setting.*`、`system.config.show` | ctl.db settings、account_settings、setting_policies |
| `control/app/dispatch`（控制服务） | `access.explain` | — |
| `control/app/service`（控制服务） | `service.*`（除审批）、`system.status` | ctl.db services（主机代理 `app/registry` 持有机器侧注册表） |
| `control/app/service` 的授予（控制服务） | `service.run_as.*`、`service.sandbox.*` | ctl.db service_grants |
| `control/app/reconcile`（控制服务） | `reconcile.*` | ctl.db reconcile_drift |
| `app/monitor` | `service.discovery.items`、`service.discovery.config.get/set`、`service.monitor.scan`、`service.monitor.check`、`service.monitor.observe` | fs_items、fs_scans（扫描报告经 `monitor.scanned` 交给控制服务） |
| `control/app/monitor`（控制服务） | `service.monitor.findings`、`service.monitor.query`、`service.monitor.catalog`、`service.monitor.alerts`；时间序列编排循环（`Run`） | ctl.db monitor_findings、monitor_points |
| `control/app/discovery`（控制服务） | `service.discovery.pending/ignore/run`；内部 `service.discovery.sync`（主体 `system:discovery`） | ctl.db discovery_ignored、discovery_seen、discovery_missing |
| `control/app/notify`（控制服务） | `notify.*` | ctl.db notifications、notification_events、notification_reads、notification_deliveries |
| `control/app/account`（控制服务） | `host_user.*`、`group.*` | ctl.db host_users、host_groups |
| `control/app/sshkey`（控制服务） | `sshkey.*` | ctl.db sshkeys |
| `control/app/secret`（控制服务） | `secret.*` | ctl.db secrets、secret_versions、secret_bindings、secret_redeliveries |
| `control/app/sshd`（控制服务） | `sshd.*`（主机代理 `app/sshd` 只执行 sshd 片段） | — |
| `control/app/gateway`（控制服务） | `gateway.*` | ctl.db gateway_sites |
| `control/app/cert`（控制服务） | `cert.*` | ctl.db certs、acme_accounts |
| `control/app/events`、`control/app/feed`（控制服务） | `system.events` | ctl.db event_stream、event_cursor |
| `app/system` | `system.health`、`system.link.*`、`system.control.*`、`system.remote.*`、`system.cert.keygen`、`system.agent.settings`、`apt.install` | — |
| `app/plan` | `plan.apply`、`plan.query` | operations（经 journal） |
| `app/observe` | `state.*`（除 `state.owned`、`state.sshd`） | — |
| `app/owned` | `state.owned` | owned |
| `app/outbox` | `events.fetch`、`events.ack` | events（发件箱） |
| `app/audit` | `audit.exec.*` | exec_log |
| `control/app/audit`（控制服务） | `audit.authz.*` | ctl.db audit |

op 名规则：op 名就是 CLI 路径，"-" 写作 "_"，顶层命令归在 `system.` 下（`airctl status` → `system.status`）。`internal/cli` 的测试遍历 cobra 命令树核对两边；例外见 `internal/cli/ops_test.go` 的 `opNames`：`notify.read_all`（`notify read --all`）、协议端点，以及三个内部主体各自的操作 `cert.renew`、`reconcile.correct`、`service.redeliver`（类别 `Internal`，没有命令）。

### 3.1 规划（未实现）：模块

| 模块（包） | op 前缀 | 拥有的表 |
|---|---|---|
| `app/backup` | `backup.*` | —（备份文件登记在目录里） |
| `app/metrics` | `metrics.*` | — |
| `app/plugin` | `plugin.*` | plugins |

---

## 4. 横切约定

- **错误**：模块与适配器返回 `fault` 种类（Invalid、Unsafe、Denied、NotFound、Conflict、Unsupported、Unit、Exec；不带种类的错误映射为 `AIR-INTERNAL`）；`api` 定义 `AIR-*` 码，分派处一次映射。
- **时间**一律注入 `clock.Clock`；只有 `primitive/clock` 调用 `time.Now`（archtest 规则 `clock`，`time.Now/Since/Until` 在生产代码其它位置都报错）。
- **ID** 一律来自 `ids.IDs`（`New()` 时间有序的 ID，`Token()`、`Secret()` 256 位随机值）；只有 `primitive/ids` import `crypto/rand`/`math/rand`（archtest 规则 `ids`）。
- **日志**：`log/slog` JSON 记录写 stderr → journald（每个 unit 自带字段）；级别取配置 `log.level`（debug/info/warn/error）。分派器为每个请求帧（和内部分派）用 `ids.IDs` 生成请求 ID，放进 context（`module.WithRequestID`）；`module.LogHandler` 把它加进每条带 context 的日志，审计记录的 `request_id` 列与响应的 `request_id` 是同一个值，CLI 出错时打印它。不记录请求参数原文，敏感 op 经 `api.Document` 投影后再哈希与记账（字段 audit:"keep"/audit:"drop"，由 tools/redactgen 生成）。
- **自有目录（便携）**：AirCreach 自己的一切都在根下的 `<root>/.airctl` 里（`domain/layout`）：`bin/airctl-<release>`、`etc/`（`config.json` root 0600、`ctl-service.json` root:<控制服务组> 0640）、`programs/gateway`（AirCreach 管理的网关程序）、`data/`（0711；`host/` root 0700：`airctl.db`、`tasks/`；`control/` 控制服务账号 0700：`ctl.db`）、`secrets/`（0711；`services/`、`creds/`、`certs/`、`keys/`、`linkca/` 均 root 0700，`channels/` root:<控制服务组> 0750 放链路证书包，`admin-initial-password` root 0600）、`backups/`（0711；`services/` root:ops 2750 放服务归档，`operations/` 与 `installs/` root 0700 放操作撤销材料与安装快照）、`tmp/`（root 0700）。目录树、属主与模式只有 `layout.Tree` 一处定义，安装、主机代理启动与测试世界都按它建树；只可穿越的 0711 父目录让控制服务只到得了它的两个子目录、ops 只到得了服务归档；搬动或备份 `<root>` 就带走了 AirCreach。根外只留操作系统要求放在系统位置的东西：`unit_dir` 里的 unit 与 drop-in、`/run/airctl*` 运行时套接字与网关代际目录、命令链接 `/usr/local/bin/airctl`。二进制靠自己的位置找到所在的树（`layout.RootOf`：`<root>/.airctl/bin/airctl-<release>` → `<root>`；不在树里时看命令链接指向的树，再没有就是 `/aircreach`）；`admin install --root DIR` 可指定别的根，配置文件里的 `root` 必须就是它所在的树。
- **配置**：`<root>/.airctl/etc/config.json` 必须是单个 JSON 对象；空文件、未知字段、重复字段、尾随数据、缺少必填字段（`root`、`ops_user`、`ops_group`、`unit_dir`、`sshd_config_dir`、`sshd`、`ssh_unit`、`apt_get`、`socket`）、类型或取值错误一律拒绝启动，错误一次列出全部问题并写明字段（`app/install.ParseConfig`）；文件必须是 root:root、组和他人无权限（0600 或 0400），否则拒绝启动（`LoadConfig`），因为它决定哪些服务能以 root 运行（`privileged_services`，见 daemon-spi 7.3）。
- **通用小工具**：不建 `common`/`utils` 包。切片与映射操作一律用标准库 `slices`、`maps`；"路径是否在目录之下"只有 `validate.Within` 一个实现，领域、用例与适配器共用；文件系统路径操作在 `primitive/fsx`。
- **国际化**：L0 `internal/i18n` 是唯一的消息目录（嵌入 `catalog/en.json`、`catalog/zh-CN.json`，扁平键值，`{name}` 或 `{name:kind}` 命名占位符，只用标准库；kind 说明值是什么：省略即 `text`，`time` 是 UTC 的 RFC3339 时刻（`api.TimeArg`），`duration` 是整数秒（`api.DurationArg`），前端按用户时区与语言本地化，CLI 的渲染器原样显示时刻、把秒数显示成 Go 的时长写法；测试保证两种语言的占位符名与 kind 一致）。键空间：`err.*`（每个 `api.Code` 一条，`Code.MessageKey()`）、`cli.*`（命令帮助按命令路径 `cli.cmd.airctl.<路径>`、确认提示、通知计数）、`notify.<topic>`（通知标题，占位符 `{subject}`）、`web.*`。CLI 语言：`--lang` → `AIRCTL_LANG` → `LC_ALL` → `LC_MESSAGES` → `LANG` → `en`；错误显示为"本地化标题（`AIR-*` 码）：服务给的详情"。本地页面经 `GET /api/i18n/{lang}` 取同一目录渲染通知标题。测试保证每个键在每种语言都有、占位符一致、每个命令与每个错误码都有文案。
- **重试**：`primitive/retry` 是有限次数 + 指数退避的小原语（无熔断器，只有本机调用）。`host/systemd` 在 D-Bus 连接被断开后下次调用自动重连（4 次，约 1.5 s）；只读调用（Status/List/Watch/Reload）在调用中途断线时换新连接重试，改动 unit 的调用不盲目重试。`adapter/sqlite` 在 `busy_timeout(5000)` 之外对 `BEGIN IMMEDIATE` 遇到 SQLITE_BUSY/LOCKED 再退避重试 3 次，事务体本身从不重跑。
- **事件 vs 通知**：`events` 是机器流（`status --watch`、调试，按 seq 追加）；`notifications` 是给人看的收件箱。两者不互相代替。
- **后台循环**：主机代理的 `wiring.Scheduler` 启动 exec_log 同步到 journald（每 10 秒）、unit 信号转发、owned 扫描、monitor 扫描；控制服务启动事件读取、reconcile、密钥重投递、证书续期、通知清理。控制服务的写动作以内部主体经 `Dispatch` 发出，和普通请求一样授权与审计。

---

## 5. 明确不做（非目标）

- **部署前备份**：不做（用户决定"预部署备份不做"）。手动 `service.backup`（systemd 服务打包服务目录；Docker 容器服务归档容器配置与所选挂载的数据）只做这一件事。收编外部 unit 时保存的原文是 adopt/restore 的撤销材料，不是备份功能。控制面的定期备份（数据库快照、保留策略）在规划里（§10、`modules.md` §10），它不是部署前备份，也不替代 `service.backup`。
- **spec 版本号**：spec 没有 `version`/`apiVersion` 字段；数据库只有 `revision`（CAS 用），不做 spec 历史。
- **依赖强制**：`depends_on` 只存储、校验格式、展示；不生成 `After=/Requires=`、不排序启动、不参与漂移。
- **告警**：不做阈值、不做升级、不做外发；通知模块只是收件箱。
- **email**：`control/adapter/channel/email` 只有通道槽，在控制服务配置里启用即拒绝启动。
- 继续不做：HTTP 特权服务端（主机代理只有 unix socket；§10 的指标端口只读、只听回环，不是特权服务端）、分布式（不做）、OTel、自建 vault、GitOps。Prometheus 文本指标在规划里（§10、`modules.md` §11）。

---

## 6. 开放风险

| 风险 | 说明 | 缓解 / 下一步 |
|---|---|---|
| **服务器 systemd 255 未实测** | 本机 harness 是 systemd 257；只对照过 255 的 D-Bus 接口清单。新依赖：`LoadCredentialEncrypted=`（≥250）、`systemd-creds encrypt --name --with-key=host`（≥250）、`DropInPaths` 属性 | 部署前只读预检：`systemd --version`、`busctl introspect`、`systemd-creds has-tpm2`、`systemd-creds encrypt` 一个测试值再 `decrypt`；把 255 的结果写进 `docs/spec/systemd-dbus.md` |
| komari-agent token 经命令行参数传入 | 若 komari-agent 只支持 `-t <token>` 参数，`__credexec` 注入后 token 仍出现在 `/proc/<pid>/cmdline` | 部署前确认 komari-agent 是否支持环境变量/文件读取 token；不支持则在 `/proc` 以 `hidepid=invisible` 挂载并记录为已知限制 |
| 主机密钥加密的保护范围 | `--with-key=host`（服务器多半无 TPM2）防的是数据库/备份/磁盘副本泄露，防不了已拿到 root 的人 | 文档明确写出；有 TPM2 时用 `--with-key=host+tpm2` |
| inotify watch 数量 | 只监视浅层（深度 ≤ 2），数量与服务个数同级 | 超过上限时降级为仅定时全量扫描并发一条通知 |

---

## 7. 默认行为（可由用户改变的决定）

1. **通知前端形态**：通知在 CLI（`airctl notify …`）和经控制服务的网页控制台里读写；网页只由控制服务提供。
2. **运行时后端**：S1 起只有 systemd 一个运行时；服务的运行时对象由 `ref` 指明，生命周期是通用的 `service.*` 意图，能做什么由后端的 `Describe` 与统一相位决定（`AIR-UNSUPPORTED` 带原因）。
3. **"普通服务"由谁操作**：默认只有 admin；管理员可以用自定义角色（service-op 规则，可限 `plain_only`）委托给其他账号。
4. **komari-agent 专用账号的影响**：面板终端以 `komari-agent`（nologin）身份运行，没有登录用户的终端能力。
5. **ops sudoers 规则**：不装。
6. **手动 `service.backup`**：保留（一个 op 和一条 CLI 命令）。

---

## 8. 术语表（一个概念一个名字）

规则：同一个概念在目录、包、类型、op、CLI、事件来源里用同一个词；Go 标识符按 Go 习惯（缩写全大写，如 `SSHKey`），op/CLI 用小写和 `_`/空格。适配器按它封装的**技术**命名（`passwd`、`systemdbus`），端口按**角色**命名（`Directory`、`UnitControl`）——这是两个不同的概念，不是别名。

| 概念 | 目录 / 包 | 主要类型 | op 前缀 | CLI | 事件来源 |
|---|---|---|---|---|---|
| 服务（契约 + 记录） | `control/domain/service`、`control/app/service`（主机代理只有机器侧注册表 `app/registry`） | `service.Spec`、`service.Record`、`service.Catalog` | `service.*` | `airctl service` | `service` |
| 例外授予 | `control/app/service` | `service.Grant`、`service.Grants` | `service.run_as.*`、`service.sandbox.*` | `airctl service run-as/sandbox` | `service` |
| 漂移 / 纠正 | `control/domain/reconcile`、`control/app/reconcile` | `reconcile.Correction`、`reconcile.Observer` | `reconcile.*` | `airctl reconcile` | `reconcile` |
| 监控 | `domain/monitor`、`app/monitor` | `monitor.Module` | `monitor.*` | `airctl monitor` | `monitor` |
| 秘密 | `internal/secretref`、`control/app/secret` | `secret.Resolver` | `secret.*` | `airctl secret` | `secret` |
| 通知 | `control/domain/notify`、`control/app/notify`（主机代理的草稿经 `api.NotifyDraft`、事件 `notify.drafted` 送来） | `notify.Inbox`、`module.Notifier` | `notify.*` | `airctl notify` | `notify` |
| 访问策略（自定义角色 + 角色权限） | `control/app/policy` | `policy.Module`、`control/port.PolicyRepo`、`policy.Permission` | `policy.*` | `airctl access` | — |
| 授权求值（账号请求） | `control/domain/policy`、`control/app/authz` | `policy.Request`、`policy.Class`、`authz.Policy` | `access.explain` | `airctl access explain` | — |
| 主机账号（用户 + 组） | `domain/account`、`control/app/account`（控制服务）、`app/plan` host.* 执行器 | `account.User`、`account.Group`、`spi.Directory` | `host_user.*`、`group.*` | `airctl host-user`、`airctl group` | `host_user`、`group` |
| SSH 密钥 | `internal/authkeys`、`control/app/sshkey`（控制服务）、`app/plan` ssh.keys.* 执行器 | `authkeys.Key`、`control/port.SSHKeyRepo`、`api.SSHKeyInfo`、`policy.SSHKey` | `sshkey.*` | `airctl sshkey` | `sshkey` |
| sshd 配置 | `internal/sshdconf`（两面共用的允许项、渲染与底线）、`control/app/sshd`、`app/sshd`、`host/sshd` | `spi.Sshd` | `sshd.*` | `airctl sshd` | `sshd` |
| 执行审计 | `domain/audit`、`app/audit` | `audit.Entry`、`port.AuditRepo` | `audit.exec.*` | `airctl audit exec` | — |
| 授权审计（控制服务） | `control/domain/audit`、`control/app/audit` | `audit.Record`、`port.AuditRepo`（控制面） | `audit.authz.*` | `airctl audit authz` | — |
| 系统 | `app/system` | `system.Module` | `system.*`、`apt.install` | `airctl status/health/events/whoami`、`airctl apt` | `apt` |
| 操作日志（journal） | `app/journal` | `journal.Op`、`journal.Scope`、`journal.Change`、`journal.Step` | — | — | — |
| 事件 | `app/event` | `event.Bus`、`event.Kind`、`event.Publisher` | `system.events` | `airctl events` | — |
| 模块契约 | `app/module` | `module.Contract`、`module.OpDef`、`module.Effect` | — | — | — |
| 后端（运行时策略） | `internal/spi`、`host/systemd` | `spi.Backend`、`spi.Stats`、`spi.BackendSet` | — | — | — |
| 错误种类 / 错误码 | `fault` / `api` | `fault.Kind` / `api.Code` | — | — | — |

说明：`service.backup`（打包某个服务：服务目录，或容器配置加挂载数据）与 `backup.*`（airctl 控制面的备份）是两个概念：前者属于服务，后者是独立模块，名字上用 op 前缀区分，不互为别名。


### 8.1 规划（未实现）：术语

| 概念 | 目录 / 包 | 主要类型 | op 前缀 | CLI | 事件来源 |
|---|---|---|---|---|---|
| 备份（控制面：数据库 + 加密凭据） | `domain/backup`、`app/backup`、`primitive/seal`、`adapter/backupsink/*` | `backup.Meta`、`port.StoreSnapshot`、`port.BackupSink` | `backup.*` | `airctl backup`、`airctl admin restore` | `backup` |
| 指标 | `domain/metric`、`app/metrics` | `metric.Registry`、`metric.Desc` | `metrics.*` | `airctl metrics` | — |
| 配置与环境 | `domain/config`、`adapter/environ` | `config.Config`、`config.Environment`、`port.Environ` | — | `airctl admin config` | — |
| 网页前端 | `internal/webui`（+ `plugin`）、`internal/control/server`；前端仓库 `AirCLI-Web` | 控制服务、`@aircreach/ui` | —（翻译同一批 op） | `airctl ui`、`airctl ctl-service` | — |
| 插件（网页扩展点） | `app/plugin`、`internal/webui/plugin` | `plugin.Manifest` | `plugin.*` | `airctl plugin` | `plugin` |
| 契约指纹 | `tools/apigen`、`internal/contract`、`control/app/dispatch`、`control/server` | `contract.json`、`contract.ts`、指纹（内容哈希，不是版本号） | — | — | — |

---

## 9. 目录树

```
cmd/airctl/                 组合根；credexec/ 是 __credexec 进程入口
internal/
  api/                      L0 线协议：op 表、类型、AIR-* 码、帧
  webui/                    L6 网页控制台产物（site/ 嵌入，没有时是占位页）
  contract/                 L0 生成的接口契约（contract.json、contract.ts，tools/apigen 写）与指纹
  i18n/                     L0 消息目录（嵌入的 en、zh-CN）
  fault/                    L0 错误种类
  runtimes/                 L0 运行时描述表（种类、origin、每个运行时的规则；api.Runtimes 导出）
  validate/                 L0 两面共用的输入规则（名称、路径、文本）
  secretref/                L0 两面共用的 secret:// 引用语法
  authkeys/                 L0 两面共用的公钥与 authorized_keys 语法
  domain/                   L1 纯领域
    access/ account/ audit/ layout/ machine/ monitor/ notify/ sshd/
  port/                     L2 存储端口
  spi/                      L2 SPI（机器原语接口）；spitest/ 是契约测试
  primitive/                L3a 原语
    activation/ clock/ dbusx/ dirwalk/ execx/ fsx/ hashchain/ ids/ inotify/ membership/（L0 纯规则） peercred/ periodic/ procfs/ redact/ retry/ sha256hex/ tlsbundle/
  sandbox/                  L3a 沙箱（Landlock；airctl sandbox-exec）
  host/                     L3b SPI 默认实现（按技术命名）
    creds/ docker/ files/ fswatch/ journald/ packages/ passwd/ proc/ sshd/ sshkeygen/ systemd/ useras/
  adapter/                  L3b 存储适配器：snapshot/ sqlite/
  app/                      L4 主机代理应用（机器侧）
    module/ journal/ event/ placement/                              L4.0 底座
    audit/ install/ monitor/ observe/ outbox/ owned/ plan/ registry/ sshd/ system/     L4.1 用例模块
    dispatch/               L4.2 分派（Decide）
    wiring/                 L4.3 装配 + Scheduler
  control/                  控制面（控制服务）：domain/ port/ adapter/ app/{module, authz, dispatch, wiring, account, audit, events, feed, gateway, identity, machine, monitor, notify, policy, reconcile, secret, service, settings, sshd, sshkey} server/；与上面的数据面互不 import
  daemon/                   L5
  apiclient/ cli/           L6
  archtest/ testkit/        测试支撑（testkit/hostfake 是 SPI 的测试替身）
test/{acceptance,harness}/  真机验收与崩溃套件
tools/archgraph/            分层视图生成器
tools/doccheck/             文档与代码的自动核对
tools/apigen/               接口契约生成器（modules.md §14）
tools/websync/              把 AirCLI-Web 的构建输出核对契约指纹后放进 internal/webui/site（modules.md §7.10）
```

### 9.1 规划（未实现）：目录

```
internal/
  domain/{backup,metric,config}/        L1：备份元数据与保留策略、指标模型与文本编码、配置与环境规则
  primitive/seal/                       L3a：流式 AES-256-GCM
  adapter/{backupsink/local,environ}/   L3b：本地备份目标、环境变量读取
  app/{backup,metrics,plugin}/          L4.1：备份模块、指标模块、插件注册模块
  webui/plugin/                         L6：插件宿主
deploy/config/{dev,staging,prod}.json   随仓库发布的配置模板
web/                                    git 子模块：AirCLI-Web（前端源码，构建期使用）
scripts/{build.sh,docs.sh}              构建前端并复制产物再 go build；渲染文档站（mdbook）
docs/architecture/{book.toml,SUMMARY.md,graph.md,theme/}   文档站（mdBook）
```

---

## 10. 规划（未实现）：基础能力（审计、备份、可观测性、环境隔离）

> 状态：**设计，未实现**。逐项细节在 `modules.md` §9–§12，表结构草图与 op/CLI 表在 `schema.md` §4。本节只回答：放在哪一层、依赖哪些接口、有什么新规则。

### 10.1 总表

| 能力 | 层与包 | 依赖的接口（端口 / 模块提供） | 新增 op | 数据 |
|---|---|---|---|---|
| 统一审计 | L1 `domain/audit`；L2 `port.Auditor`、`AuditRepo`；L4.1 `app/audit`；L4.2 `app/dispatch` | `clock.Clock`、`ids.IDs`、`spi.Anchor` | `audit.exec.show`；`audit.exec.list` 增加过滤 | 表 `audit` 增列与索引 |
| 备份 | L1 `domain/backup`；L2 `StoreSnapshot`、`BackupSink`；L3a `primitive/seal`；L3b `adapter/backupsink/*`；L4.1 `app/backup` | `journal.gate`、`secret.credfiles`、`notify.notifier`、`spi.Creds`、`spi.Files` | `backup.create/list/show/verify/prune` | 无表；文件在 `<state>/db-backups/` |
| 可观测性 | L1 `domain/metric`；L4.1 `app/metrics`；L4.2 分派器推送；L5 `daemon.MetricsServer` | 各模块的只读提供（`journal.stats`、`audit.chain`、`service.drifted`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`） | `metrics.show` | 无（内存） |
| 环境隔离 | L1 `domain/config`；L2 `port.Environ`；L3b `adapter/environ`；组合根解析 | `spi.Files`、`port.Environ` | 无（`system.status` 增加 `environment`） | `meta.environment`；文件 `config.<env>.json` |

### 10.2 新增的基础端口与提供

| 名字 | 层 | 说明 |
|---|---|---|
| `port.Auditor` | L2 | 分派器的审计出口：`Intent`、`Result`；取代 `dispatch.Recorder` |
| `port.IDs` | L2 | 统一 ID 生成（请求 ID、操作 ID、备份 ID 共用），由基础框架任务提供实现，本规划只依赖接口 |
| `port.StoreSnapshot` | L2 | 数据库一致快照；`adapter/sqlite` 的 `*DB` 已有 `Snapshot(dst)` |
| `port.BackupSink` | L2 | 备份目标：`Put/Get/List/Delete`；只有本地实现 |
| `port.Environ` | L2 | 读环境变量 |
| `journal.gate` | L4.0 提供 | `Hold(ctx)`：新操作等待、在途操作结束 |
| `secret.credfiles`、`secret.catalog`、`monitor.stats`、`backup.status` | L4.1 提供 | 只读查询，供备份与指标使用 |

### 10.3 几个贯穿的决定

- **审计 fail-closed**：写操作先记意图，记不下就不执行（`modules.md` §9.4）。
- **备份不进数据库**：恢复会替换整个库，备份的登记簿因此只能是目录本身；恢复要求主机代理已停止，不做维护模式（modules.md §10.5）。
- **指标手写文本、主机代理内回环服务**：没有第三方依赖；不进网关；Caddy 若转发，鉴权在 Caddy（modules.md §11.2、§11.4）。
- **环境是组合根的事**：用例模块不知道环境；环境与数据库绑定，不一致拒绝启动（modules.md §12.5）。
- **不做的**：不做审计清理、不做指标告警、不做跨环境的备份恢复（`--force` 之外）。

### 10.4 实施顺序（依赖关系）

1. `port.IDs` 与日志里的请求 ID（基础框架任务）；
2. `domain/config` 与环境隔离（其它三项的配置段都挂在上面）；
3. 审计（改分派器、表、CLI）；
4. `journal.gate` → 备份；
5. 指标（依赖前面各模块的只读提供）。

---

## 11. 规划（未实现）：网页前端

> 状态：**设计，未实现**。细节在 `modules.md` §13；视觉与品牌在前端仓库 `AirCLI-Web/docs/design/`。
>

### 11.1 位置

网页前端是 **L6 客户端模块，与 CLI 平级**：浏览器里的 React 单页应用经网关模块到控制服务（`internal/control/server`，Go，L6），由它把请求翻译成同一批 op；账号与授权在控制服务内完成，转发给主机代理时带 `acting.grant`；它从不碰主机代理的数据库。通知页在网页控制台里。

```
浏览器 SPA ──HTTPS──▶ 网关（TLS、反向代理）──▶ control/server（登录、授权一次、审计）──内部通道（daemon-spi.md §1）──▶ L5 daemon
前端仓库 AirCLI-Web ──构建（Node，仅构建期）──▶ dist ──tools/websync──▶ internal/webui/site ──embed
```

| 项 | 内容 |
|---|---|
| 层与包 | L6 `internal/control/server`、`internal/webui`、`webui/plugin`；daemon 侧新增 L4.1 `app/plugin` |
| 依赖的接口 | 只有 `api`（op 表）与 `apiclient`；桥不 import `app/*`、`domain/*` |
| 页面包 | `service`、`secret`、`monitor`、`notify`、`gateway`（`gateway.site.*`、`gateway.apply`、`gateway.status`）、`cert`、`identity` |
| 新 op | `plugin.install/remove/enable/disable/list/show` |
| 新表 | `plugins` |
| 新 CLI | `airctl plugin …`、`airctl ctl-service` |
| 线协议变化 | 无：网页渠道就是 `acting.via=web`；敏感写操作带确认串（确认档 `Spec.Confirm`，控制服务检查） |

### 11.2 要点

- **视觉**：全部视觉属性是 CSS 变量，主题只换变量值；令牌三层（原始值 → 语义 → 组件）；内置 `dark`（默认）、`light`、`glass`；`prefers-reduced-motion` 生效；自研组件库 `@aircreach/ui` 独立成包。
- **布局**：视口固定的应用外壳，组件外框固定、内部分区各自滚动，不做整页瀑布滚动（合适的地方）。
- **认证**：登录态就是身份。登录由控制服务自己的账号库完成（`control/app/identity`：密码、TOTP 第二因素、会话都在 ctl.db），网关只做 TLS 终止与反向代理，不参与认证；授权在控制服务内按账号本人求值，转发给主机代理时带 `acting.grant`（daemon-spi 7.4）；主机代理只认 root 与控制服务内部通道。网页可以做全部正常操作，敏感操作用轻量确认（确认档），第一阶段只读是排期范围。
- **插件**：不带 `allow-same-origin` 的沙箱 iframe、每个插件路径独立 CSP、`postMessage` 桥、清单里的 op 白名单；宿主与桥各查一次白名单，以当前用户的权限执行，写操作审计带插件 id；安装与启用只能由管理员在本机命令行做。
- **性能**：路由级代码分割、虚拟列表、骨架屏、图片懒加载；首屏 JS ≤ 120 KiB（gzip）等预算由构建脚本检查。
- **国际化**：与 CLI、通知共用同一个消息目录（Go 侧嵌入文件），前端运行时从桥取，不留副本。
- **两个仓库对齐**：git 子模块固定前端提交 + 契约指纹（`modules.md` §13.11、§14.1）；不设版本兼容层。

### 11.3 对既有设计的影响（实现时一并改）

- `internal/archtest/layers.go`：`internal/webui` 行的允许列表加入 `internal/webui`（子包互引）。
- 配置：`web` 段与 `dev.web_assets_dir`（`modules.md` §12 的 `Config` 增加）。

---

## 12. 规划（未实现）：三个后续事项

> 状态：**设计，未实现**。细节在 `modules.md` §14–§16，表与 op 变化在 `schema.md` §4.8。

| 事项 | 层与位置 | 依赖的接口 | 新 op / CLI / 表 | 做什么 |
|---|---|---|---|---|
| 前后端接口契约（modules.md §14） | L0 `api.Spec.Result`、L0 `internal/contract`（生成物与指纹）；开发工具 `tools/apigen`；控制服务分派器校验 | `api.Ops`、各模块 op 表、设置目录 | `GET /api/contract`、`X-AirCreach-Contract`；无新表 | 契约生成 TS 类型 + 内容指纹；生成物与代码一致（测试）、页面连接时与每个请求都校验，不一致就拒绝；**不设版本号** |
| 升级通道（modules.md §15） | L4.1 `app/install` 的 `Upgrade`；组合根注入探针 | `port.Snapshots`、`spi.Files`、`spi.Units`、新增 `port.DaemonProbe`（`cmd` 用 `apiclient` 实现） | `airctl admin upgrade`；无新表 | 预检（影子运行）→ 快照 → 落地 → 重启（socket 由 systemd 保持）→ 健康检查 → 失败自动回滚 |
| 文档站（modules.md §16） | 文档与脚本，不进 Go 分层 | mdBook | `scripts/docs.sh`；`TestDocsSummary` | 推荐 mdBook；部署方式待定 |

### 12.1 与"开发阶段不留兼容"的关系

- 前后端同一个二进制，契约不一致就是构建错误；升级是"重启 + 健康检查 + 回滚"，没有数据迁移，代码里没有任何旧格式的处理分支。
- 所有"版本"都用**内容指纹**表达（契约指纹、schema 指纹）：只有"一样/不一样"，没有"新/旧"，所以也不需要版本比较代码。

---


## 13. 网关与证书落位：职责与威胁模型

- 职责：网关程序是控制服务的子进程（`control/adapter/procsup` 监督，`control/adapter/caddy` 给出每一代的命令并驱动它，`cmd/airctl` 把两者组合成 `control/port.GatewayProcess`）。systemd 只启动控制服务；公网 HTTP/HTTPS 两个监听（地址与端口由主机代理配置 `web.gateway_listen` 决定，可以是 `:80`/`:443`，也可以是 `:8080`/`:320` 之类，`admin install --gateway-http/--gateway-https` 可直接指定）由 `airctl-http.socket`、`airctl-https.socket` 绑定（`admin install` 写入），控制服务把这两个描述符原样传给子进程（Caddy `bind fd/3`、`fd/4`），每一代另有自己的回环监听（`fd/5`，健康检查只拨它）和自己的管理套接字（0600，在代际目录里）。子进程崩溃按 1 秒起翻倍、封顶 5 分钟的退避重启，永不放弃；新的一代就绪后放置循环把上次通过的配置重新加载（触发是监督者报告的代号）。控制服务一停，子进程随之结束（Pdeathsig 加控制服务 unit 的 `KillMode=control-group`）：控制服务每次重启都会断开在途连接，这是接受的代价。升级网关程序是零停机的：替换程序文件后监督者在旧的一代旁边起新的一代，控制服务把上次通过的配置加载进去并健康检查，通过后才切换，旧的一代停止接受新连接、在 `gateway.grace_seconds` 内做完在途请求后退出；新的一代不合格就停掉它，旧的一代照常服务。网关程序本身是 AirCreach 的内部实现：网关模块开启时 `admin install` 按本机架构下载钉住摘要的构建、核对后原子装进 root 专属目录 `<root>/.airctl/programs`，用户不需要另装（离线用 `--gateway-source` 或 `--gateway-program`，modules.md §7.8）。主机代理只落位证书文件（`system.cert.place` / `system.cert.prune`），不认识网关程序（archtest `no-caddy`）。
- 沙箱：子进程经 `airctl sandbox-exec` 进入 Landlock（`internal/sandbox`）：只能执行网关程序、只读系统证书与解析文件和落位根目录、只写本代目录、不能自己绑定 TCP 端口；内核不支持 Landlock 时拒绝启动（fail closed），不会不受限地运行。程序路径由 `trustpath.Check` 核对整条链只归 root。
- 私钥：主机代理封存，落位时自己解封，明文只写到控制服务运行目录（tmpfs）下的落位根目录（`placement.root`，默认 `/run/airctl-ctl/certs`；0700，文件 0600，属控制服务账号），从不经过内部通道、从不落持久盘。
- 威胁模型：被攻破的控制服务本来就掌握网关管理接口，能让网关加载任意配置，包括读取落位根目录下的私钥文件；主机代理不再兜底这一层（不再检查站点配置）。接受这一残余风险，在控制服务侧收紧：适配器的 `Load` 只加载自己从结构化 `gateway.Config` 渲染的配置，不接受外部配置字节；站点模型没有 `root`、`file_server` 这类能指向任意目录的指令；渲染文本和 `/adapt` 返回的 JSON 里，引用落位根目录的只能是已落位文件的 `tls` 用法，其余一律拒绝。主机代理守住的是：明文私钥不离开本机进程边界、只写到配置的落位根目录下、属主与权限由它自己的配置决定。

## 多节点（当前实现）

一个平台（Hub）汇总多台机器；每个节点的服务清单仍是本机权威，Hub 只保存名录与非权威的库存摘要快照。

- 登记：Hub 发 join token（once/reusable）；节点出示 token 与 ed25519 公钥，换取 node_id、平台 CA 与节点证书。`node.enroll` 必须带管理员核对过的 `ca_fingerprint`，加入前先钉住平台 CA；本地保存的 Hub 地址始终是管理员填写的地址。平台 CA 与本机链路 CA（linkca）分离。
- 连接：节点出站连 Hub，走 TLS 1.3 mTLS 节点会话（`control/server/nodesession.go`，监听地址由 `node_hub.listen` 配置）；会话身份取客户端证书 CN `node:<node_id>`，证书由平台 CA 校验。`SpokeLoop`（`cmd/airctl` 启动）按心跳周期循环：先上报库存摘要，再心跳；心跳结果带回待应用的 Desired 与待执行的 work[]，节点执行后用 work.report 回报。断线按指数退避重连。join、心跳、库存上报、Desired 拉取/确认、work 回报都只在节点会话上可用，不走公开 API。
- Hub 本机：启用 Hub 时，运行 Hub 的机器以名 `localhost`、`labels.role=hub` 写入名录，`node.hub.status` 的 `node_id` 字段返回它的节点编号，可用于同步和异地恢复的源或目标。Hub 保持启用时重复 enable 复用同一 node_id。本机的 `SpokeLoop` 用进程内 `InprocPeer` 走同一套 SessionCall / ExecuteWork / 回报处理，不经 mTLS 回连自己。关闭 Hub 时删除本机名录行；再次启用时本机拿到新的 node_id。
- 角色互斥：已登记到别的 Hub 的机器启用本机 Hub 会被拒绝；Hub 启用中的机器向别的 Hub 登记也会被拒绝。
- 关闭与再次启用 Hub：关闭只是停止对外服务，不废弃这个平台。关闭会清掉 Hub 服务端证书、监听地址和本机节点，远端节点、加入令牌和任务记录保留。平台 CA 与签名密钥保存在 `node_platform_keys`，再次启用时若已存在就继续使用，不重新生成；服务端证书已被清掉时用原 CA 重新签发。因此已加入的远端节点用原证书即可重新连上，名录中的节点编号不变，管理员记下的平台 CA 指纹也不变。
- 库存摘要：每个节点（Hub 本机与远端）用同一套逻辑，从本机 `service.list` 视图生成 `{"services":[{name,kind,runtime,origin,installed,phase?,ports?}]}`，每个心跳周期经 `node.inventory.report` 上报；Hub 写入 `inventory_json` 与 `inventory_as_of`。生成或上报失败时忽略错误，不更新快照，也不打断心跳、Desired 与任务投递，下一周期重试。
- 期望状态：node.desired.submit 签发带 generation 的 Ed25519 签名信封；节点 get/ack；严格 CAS。不做自动 GitOps reconcile。
- 可选同步：node.sync.* 两阶段任务，对象限于可移植种类（角色模板、setting policy、网关站点定义）；默认冲突 reject。源节点经心跳取 extract work，目标节点取 apply work，Hub 本机作为源或目标时同样如此。
- 异地恢复：node.restore.* 编排服务归档跨节点；要求 content sha256 与 remap；不做整库克隆或自动故障转移。目标收齐归档与 remaps 旁路后为 `staged`，任务停在 `committing`；管理员在目标本机执行带该旁路的 `service.restore` 后，确认先落盘再回报 Hub（kind `confirm`），成功才记 `applied`，全部 applied 后任务 succeeded。取消后 Hub 向目标下发 abort 清理暂存；取消后迟到的 apply 若重新写入暂存，会再次下发 abort。确认与清理对 Hub 本机目标同样生效。
- 包：control/domain/node、control/app/node、control/port.NodeRepo、adapter/sqlite 表、control/server 节点会话、primitive/platsign。
