# airctl 架构（总纲）

> 本文是 airctl 的总纲，描述当前代码。由代码生成的分层 3D 视图见 `graph/`（`go run ./tools/archgraph`，测试保证与代码一致）。
>
> 配套文档：
> - `daemon-spi.md`：主机代理的 SPI、默认实现 `host`、控制服务与主机代理之间的请求格式；
> - `primitives.md`：L0/L3a 基础原语清单与跨模块语义不变量；
> - `modules.md`：各模块设计索引（按领域拆分于 `docs/architecture/modules/`）；
> - `roadmap.md`：尚未落地的后续规划（未实现）；
> - `schema.md`：两个库的 SQLite schema、API 操作表、CLI 命令面；
> - `docs/spec/`：线协议、CLI、schema、systemd D-Bus 的规格与验收清单；
> - `docs/operations/units.md`：自有 systemd unit 名与 `units` 配置；
> - `docs/operations/testing.md`：测试架构、`scripts/check.sh` 调度与耗时优化规范；
> - `docs/README.md`：全仓文档中心导航。
>
> 文档约定：描述尚未实现的设计时，整节放在标题含“规划（未实现）”的小节里；其余内容均为当前代码事实。`tools/doccheck` 核对文档里的错误码、op、事件、配置键、unit 名、包路径和限定标识符，只跳过“规划（未实现）”小节里的名字和路径（错误码与 unit 名照样核对），历史变更记录文档（`docs/operations/manual-migration.md`）仅核对错误码。
>
> 基本立场（用户决定）：
> - **不保留任何兼容**：代码里没有任何旧格式、旧包结构、旧 op 名的处理分支；部署时的手动步骤见 `docs/operations/manual-migration.md`。
> - **一个概念一个名字**：目录、包、类型、op、CLI 用同一个词（§8），不留别名。
> - **产品定位"登记 + 监管"**：airctl 管理它登记的服务；没登记的东西不阻止，但一定看得见（monitor 列出"未登记"）。主机用户按该节点 daemon 现场直管，不走服务那套登记门闩。
> - systemd 只走 D-Bus（`org.freedesktop.systemd1`），禁止解析 systemctl 文本，禁止 `sh -c`。

---

## 0. 一页结论

1. **分层严格向下**：L0 契约（`api`、`contract`、`fault`）→ L1 领域（纯）→ L2 端口（接口）→ L3a 原语 / L3b 适配器（SQLite 也只是一个适配器）→ L4 应用（底座、用例模块、分派、装配）→ L5 主机代理入口 → L6 客户端。组合根 `cmd/airctl` 不编号。层表唯一来源是 `internal/archtest/layers.go`。
2. **依赖倒置**：L4 在 L2 声明需要什么，L3 实现；L4 不能 import L3。端口按消费方拆分（`Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`，`UnitControl`/`UnitObserver`/`TransientRunner`），组合根才持有完整的 `spi.Accounts`、`spi.Units`。机器原语的接口在 L2 `internal/spi`（见 `daemon-spi.md`），存储接口在 L2 `internal/port`。
3. **模块契约**：每个用例模块声明 `module.Contract`（拥有的仓库、依赖、提供、发出/订阅的事件来源）和 op 表 `[]module.OpDef`（授权元数据 `OpMeta`、效果、恢复器、资源载入器、处理函数）。`app/wiring` 只按这些声明装配：拓扑排序，缺失/重复提供者、依赖环、仓库重复拥有、无人发出的订阅都是启动错误（有测试）。
4. **作用域化的工作单元**：模块只拿到 `port.UnitOfWork[R]` / `journal.Scope[R]`，`R` 是它自己拥有的仓库；看不到 `port.Tx` 和 `port.Store`（archtest 规则 `unit-of-work`）。跨模块的原子提交用 `journal.Change`（命令对象）：例如删除服务时一并删除审批、轮换 secret 时一并重新交付服务。
5. **账号授权只在控制服务，主机代理只有 `Decide`**：控制服务的 `control/app/dispatch` 对每个账号请求经 `control/app/authz`（`authz.PDP`，全仓唯一 `air-kit` 防腐层）授权一次（授权元数据来自 op 表，`api.OpMeta`）；主机代理不认账号，`app/dispatch.Decide` 只接受两种调用方：本机 root（`local-root`）和经内部通道认证的控制服务（`control-service`），后者转发账号请求时带控制服务的授权结论 `acting.grant`。模块拿到的 `module.Call.Grant` 只是这个结论的证明，自己不判断角色。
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
                 L4 机器模块：plan（plan.apply 执行器：units、secrets、keys、hosts、dropins、services、sitecerts、sshd）· placement（证书落位）· linkca（内部通道 CA）· layout · task · owned · outbox · registry · observe · monitor（机器侧扫描）· sshd · system · audit（exec_log）
                 L3b：adapter/{sqlite, snapshot}；SPI 默认实现 host/{systemd, files, useras, passwd, proc, creds, sshd, fswatch, docker, kube, nftables, packages, journald, sshkeygen}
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
| **L0** | 契约 | op 名、请求/响应类型、`AIR-*` 码、帧格式、严格解码；错误种类；生成的接口契约与指纹（`internal/contract`，`control/app/wiring` 与 `control/server` 使用） | `internal/api`、`internal/contract`、`internal/fault` | `internal/runtimes`、`internal/primitive/jsonstrict` |
| **L0** | 运行时描述表 | 每个运行时（systemd、docker、kube）的种类、origin 与规则：有无 enabled 状态、能否 plain、哪些 origin 要服务目录、有无程序文件；`api.Runtimes` 原样导出，两面的领域、策略、CLI、契约生成都取这一份 | `internal/runtimes` | 无（只标准库） |
| **L0** | 两面共用的输入规则 | 名称、路径、文本的校验；`secret://` 引用语法与版本路径规则；OpenSSH 公钥与 authorized_keys 语法（主机代理和控制服务都引用这一份） | `internal/validate`、`internal/secretref`、`internal/authkeys` | `fault`（secretref 另可 `validate`；authkeys 另可 `fault`、`validate`、`primitive/sha256hex`） |
| **L0** | 两面共用的对象独占规则 | compose 项目与容器只属于一个服务（R6 claimed、R7 member、R8 split）；主机的归属与控制面的自动登记共用这一份 | `internal/primitive/membership` | 无（只标准库） |
| **L0** | 纯原语 | 自有落盘 JSON 的严格解码：未知字段、尾随数据与空输入一律拒绝 | `internal/primitive/jsonstrict` | 无（只标准库） |
| **L1** | 领域 | 纯模型与纯规则 | `internal/domain/{access, account, audit, layout, machine, monitor, notify, sshd}` | `domain`、L0 |
| **L2** | 端口 | 存储接口和数据类型 | `internal/port` | `domain`、L0 |
| **L2** | SPI | 机器原语的接口和数据类型（`daemon-spi.md`） | `internal/spi` | `fault`、`primitive/*` |
| **L3a** | 原语 | 对内核/总线的最薄封装；时钟与随机源 | `internal/primitive/{activation, clock, dbusx, dirwalk, execx, fsx, ids, inotify, peercred, periodic, procfs, retry, tlsbundle, unixhttp}`（unixhttp：HTTP over unix socket 的拨号、超时与响应体上限，Docker 后端与 Caddy 适配器共用）；`internal/sandbox`（控制服务子进程的沙箱：Policy 只描述需要的权限，Landlock 实现，内核不支持即拒绝运行；入口 `airctl sandbox-exec` 先设 no_new_privs 再 exec）；`internal/trustpath` 是 L0 规则（root 配置点名要运行的程序，从 / 到它的整条路径只归 root）；socket 激活的解析只在 `primitive/activation` 一处（`primitive/redact`、`primitive/hashchain`、`primitive/sha256hex`、`primitive/jsonstrict` 是 L0 纯原语：两条审计链共用 hashchain，内容摘要（十六进制 SHA-256）只在 sha256hex 一处写，自有落盘 JSON 只经 jsonstrict 严格解码） | `fault` |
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
| 控制面 L1 领域 | `internal/control/domain/*`（`account` 主机用户资格、`audit` 审计链、`cert`、`discovery`、`firewall`、`jit`、`node`、`oidc`、`policy`、`reconcile`、`service`、`setting`、`sso`、`timer`） | `control/domain`、`fault` |
| 控制面 L2 端口 | `internal/control/port` | `control/domain`、`fault` |
| 控制面 L3b 适配器 | `internal/control/adapter/*`（`acme`、`argon2id`、`caddy`、`webhook`、`masterkey`、`procsup`、`signkey`、`sqlite`） | `control/port`、`control/domain`、`primitive`、`fault`、`sandbox` |
| 控制面 L4.0 底座 | `internal/control/app/module`（`OpDef`、`Call`、`Caller`、`Effect`、`Resource`、`Decision`）与 `internal/control/app/authz`（`PDP`：全仓库唯一 import `air-kit/go/authz/*` 的防腐层） | `api`、`control/domain`、`control/port`、`fault`（仅 `authz` 另可 `air-kit/go/authz/*`） |
| 控制面 L4.1 用例 | `internal/control/app/*`（`account`、`audit`、`cert`、`discovery`、`events`、`feed`、`gateway`、`identity`、`jit`、`machine`、`monitor`、`node`、`notify`、`plugin`、`policy`、`reconcile`、`secret`、`service`、`setting`、`sshd`、`sshkey`、`sso`、`telemetry`）：全部业务用例模块（零 `air-kit` 依赖；`access` 为 `dispatch` 的只读查询薄壳，不直接依赖 `authz`） | 上一行 + `control/app/module` |
| 控制面 L4.2 分派 | `internal/control/app/dispatch`：严格解码 → `Decide` 授权一次（含单快照 `Capabilities` / `CheckBatch` / `ExplainAsk`）→ 审计 intent（写不进即拒绝，读也一样）→ 本机执行或把 `Acting.Control` 送给 Spoke `Execute` → 审计 result | 同 L4.1 用例 + `control/app/authz` |
| 控制面 L4.3 装配 | `internal/control/app/wiring`：拼 op 表、按模块收窄事务（`View`）、契约模式自检 | L4.1 用例 + `control/app/*` |
| 控制面入口（L6 Sub 2） | `internal/control/server`：因依赖 `internal/apiclient`（L6 Sub 0）留在 L6 Sub 2；SSE 统一经 `serveSSE`；遥测与 Top N 经内部通道订阅本机主机代理 `state.host.telemetry` / `state.host.top` | `api`、`apiclient`、`control/*`、`primitive`、`fault` |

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

主机代理里没有授权求值器，也不解析账号：`Decide` 只认 root 和控制服务内部通道。控制面（`internal/control/app/*`）按同样的子层组织（见 2.1a）：`control/app/authz` 在 L4.0（唯一 `air-kit` 防腐层），`control/app/dispatch` 是 L4.2，`control/app/wiring` 是 L4.3。
### 2.3 层表与 archtest 规则

层表唯一来源 `internal/archtest/layers.go`（最长前缀匹配），`archtest` 与 `tools/archgraph` 都只读它。

| 规则 | 内容 |
|---|---|
| `layer` | 层表；未登记的包即违规 |
| `exec` | `os/exec` 只在 `primitive/execx`、testkit、`test/`、`tools/` |
| `thirdparty` | 第三方库按白名单收口：godbus 只在 `primitive/dbusx`（与 testkit），modernc 只在两面 `adapter/sqlite`、`primitive/sqlmigrate`、`primitive/sqliteopen`（与 `test`），x/sys 只在原语、sandbox、daemon、cli，cobra 只在 cli、cmd，`air-kit/go/authz` 只在 `control/app/authz`，加密/SFTP/ACME/WebSocket/yamux/YAML 各自限定在对应原语或适配器；`api` 只用标准库 |
| `pure` | L1/L2 不 import os/net/syscall/sql/第三方（无任何 `air-kit` 例外） |
| `clock` | 生产代码只有 `primitive/clock` 调用 `time.Now`/`Since`/`Until` |
| `unit-of-work` | L4.1 模块不得引用 `port.Tx`、`port.Store`（只拿 `port.UnitOfWork`、`journal.Scope`） |
| `read-only` | `app/monitor` 不得引用任何会改变主机的 SPI 接口 |
| `policy-entry` | 只有 `control/app/authz` 可调用 `Decide` 底层引擎（账号请求的授权求值只在控制服务唯一 PDP） |
| `error-code` | `AIR-*` 字面量只在 `internal/api` |
| `systemctl` / `shell` | 禁止 `systemctl` 字符串、`sh -c`/`bash -c`、shell + `-c` 的 argv |
| `secret-literal` | `secret://` 只在 `internal/secretref` |
| `port-shape` | `port`、`spi` 里不得有超过 3 条语句的函数 |
| `spi-imports` | `internal/spi` 只 import `fault` 和 `primitive/*` |
| `docker-api` | `internal/host/docker` 不 import `primitive/execx`：Docker 只经 Engine API |
| `spi-neutral` | `internal/spi` 声明的名字不含业务词（列表见 `daemon-spi.md` 2.3） |
| `spi-callers` | 只有 `cmd`、`test`、`testkit/world` 和 `host` 自己的测试 import `internal/host/*` |
| `creds-open` | `Creds.Open` 只在 `app/linkca`、`app/placement`、`app/task`、`host/creds`、`testkit/hostfake` |
| `no-caddy` | 主机代理代码（`internal/app`、`internal/host`、`internal/daemon`、`internal/spi`、`internal/port`、`internal/domain`、`cmd/airctl/daemon.go`）的标识符、导入路径、字符串和注释里不出现网关程序名（不分大小写）；`testkit/fakecaddy` 与验收 harness 不受限 |
| `control-imports` / `daemon-imports` | 控制面与数据面互不 import（2.1a） |
| `sealed` | 全仓 `port.Binding` 须为带键字面量且 `(Table, Purpose)` 注册于 `port.SealedColumns`，拦空字段、无键位置字面量、跨文件类型别名与事后赋值 |
| `bounded-bg-context` | 覆盖 `internal/control/app/*`、`internal/app/*`、`internal/control/server`：禁止向外部/存储 I/O 直接传入无界 `context.Background()` / `context.TODO()` |
| `no-os-tempdir` | 覆盖 `internal/control/app/*`、`internal/app/*`、`internal/control/server`：禁止调用 `os.TempDir()` 或空目录 `os.CreateTemp` / `os.MkdirTemp` |
| `typed-handler-params` | 禁止控制面模块手写裸 `.Params.(*api.X)` 类型断言 |
| `world-layer` / `testkit-world` / `no-legacy-brand` | 单测不依赖 `testkit/world`，testkit 子包不反向依赖 `world`，测试夹具不残留旧品牌名 |
| `version` | 标识符、字符串、注释、`docs/architecture` 与 `docs/spec` 里不得出现版本标记（Go 第三方模块导入路径与 Kubernetes REST 路径白名单除外） |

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
- 主机代理的模块都是机器侧的：执行 `plan.apply` 的各个机器意图、记 owned 台账、发件箱、exec_log、机器事实的观察与扫描。业务数据与业务规则（控制台账号、角色与授权、业务单点登录与 OIDC、SSH 密钥、服务契约与审批、secret、gateway、reconcile、通知、设置）在控制服务的 `control/app/*`，经内部通道意图下发，用控制面自己的装配（`control/app/wiring`，按模块收窄事务 `View`）。
- reconcile 在控制服务（`control/app/reconcile`）：它比较期望与 `state.*` 返回的机器事实，纠正经 `plan.apply` 下发，主机代理的 `owned` 只比较自己台账里的期望摘要与机器上的实际内容。
- 主机用户的权威是该节点 daemon 现场；`host_users` / `host_groups` 只保留本平台创建痕迹。SSH 密钥记录在 ctl.db（`control/app/sshkey`），主机代理只执行 host.*、ssh.keys.* 意图；删除用户时 account 的 Finisher 在同一事务里删掉该用户的密钥记录。
- Scheduler 在主机代理只做恢复、补结算、exec_log 同步、unit 信号转发、owned 扫描与 monitor 扫描。
### 2.5 一个请求的完整路径

每个请求从哪进、在哪取事实、在哪授权、在哪执行、失败记在哪，只有一套路径。RPC、`access.check`、`access.explain`、会话、事件流、`still()` 都走这一张图。本地节点与远端节点同一语义；差别只在描述：本机进程内装载，远端走 mTLS 隧道。

```
客户端（RPC / check / explain / session / events，必须能点名 node_id）
  → Hub 入口（拒绝客户端 Acting）
  → Hub.Decide
       Control() 取控制面 op 表 OpMeta；非 Control() 读契约静态表 api.Spec.Meta
       NodeLocal() 且目标远端 → StreamDescribe 取该 Spoke 真实资源（含 reconcile.plan / reconcile.status 范围事实）
       否则在本进程装载资源
       同一 PDP Snapshot 先做外层判定（reconcile.plan / reconcile.status 为集合打开）
       允许后再对这次已装载事实做跟进授权（show / apply / adopt），不二次描述、不靠事后剥 id
       结果写入 Grant.Hub（远端写入 Acting.Control）
  → 执行请求再跑 token scope、web 只读、确认词
  → Hub 写授权审计 intent
  → 目标是本机：本机重装资源并盖回判定时 revision，再走 handler（消费 Grant.Hub）或 Daemon.Forward（Acting.Grant）
     目标是远端：隧道送 Acting.Control（含 show / apply / adopt）
  → Spoke.Execute：重装资源，盖回判定时 revision，填入 Grant.Hub
  → 控制面 handler（只消费 Grant.Hub），或本机 Daemon.Forward（Control 转成 daemon Grant）
  → 列表过滤复用 Grant.Hub.Show（授权 revision 变化或临时授权到期时用已装载事实重算，不二次描述；若撤销计划签发则清空 ID 并清理计划簿）
  → Hub 写授权审计 result
     动手的控制面写执行 journal；daemon 写 exec_log
```

```mermaid
flowchart TD
  client[ClientNamesNode] --> hubEntry[HubEntry]
  hubEntry --> decide[Hub.Decide]
  decide --> axes["Control and NodeLocal"]
  axes -->|remote NodeLocal| describe[StreamDescribe]
  axes -->|local or Hub global| loadLocal[LoadLocalFacts]
  describe --> authz[OuterAuthorizeOnSnapshot]
  loadLocal --> authz
  authz --> followup["FollowUpShowApplyAdopt (Same Snapshot)"]
  followup --> gates[TokenScope Readonly Confirm]
  gates --> hubAudit[HubAuthzAudit]
  hubAudit -->|local target| localRun[LocalHandlerOrDaemon]
  hubAudit -->|remote target| acting["Acting.Control (Show Apply Adopt)"]
  acting --> execute[Spoke.Execute]
  execute --> stamp[StampDescribeRevision]
  stamp -->|Control| spokeHandler[SpokeHandler]
  stamp -->|daemon op| daemonGrant[Daemon.Forward]
  localRun --> filter["FilterByShowMap (No Second Describe)"]
  spokeHandler --> filter
```

六条总规则：

1. **两个正交轴。** `Control()` 决定控制面还是 daemon 拥有这个 op。`NodeLocal()` 决定集群里在哪台机器执行。`Control()==false` 的 op 一律 `NodeLocal()`。`access.*` 是 Hub 全局 op，判定条目里的 `node_id` 指向被问的那台机器。
2. **Hub 与 Spoke 是角色。** 每个节点都跑完整控制面。Hub 是客户端面对的授权点。Spoke 收到隧道请求后只执行（`Grant.Hub` 由 `Acting.Control` 还原，不再次授权）。Hub 本机既是授权点也是执行点。
3. **授权只有一个出口。** `Decide` 是唯一取资源、做外层判定并完成跟进授权的函数：`reconcile.plan` / `reconcile.status` 的范围事实由 `reconcile` 模块装载，跟进的 `service.show` / `reconcile.apply` 与 `service.create` 的 `service.adopt` 只消费这次已装载的事实和同一份 PDP snapshot，不二次描述；`Dispatch`、`still()`、`access.check`、`access.explain` 共用这一出口。
4. **本地与远端同一语义。** 授权、确认词、token scope、revision 盖回、点名不可见返回不存在同一套；范围装载不在外层授权前报不存在或冲突。
5. **事实、资格、底线三层。** 机器事实来自该节点 daemon。资格在 `control/domain/account`。机器底线在 `domain/machine`。服务权威是该节点 `ctl.db` 登记记录。主机用户权威是该节点 daemon 现场。
6. **信任边界。** 本机套接字、远程 CLI、会话通道已经拒绝客户端 `Acting`。HTTP `/api/op/` 只收 params。`StreamDescribe` 只在 Hub 打开的节点隧道上受理，只返回事实（不含授权分类）。

主机代理仍只认控制服务带来的 grant：

```
app/dispatch.Handle（主机代理）
  1. DecodeStrict；Resolver 认调用方：local-root 或 control-service
  2. def.Resource(...) 载入资源（账号请求：用 grant.revision）
  3. Decide：root、控制服务内部通道全权；账号请求用 acting.grant（只检查规则名）
  4. exec_log 意图（写不进即拒绝）→ Journaled 的 op 串行执行 handler（journal.Scope.Begin 比较 revision，不等 → AIR-CONFLICT）→ exec_log 结果
```
---

## 3. 模块总览

| 模块（包） | op 前缀 | 拥有的表 |
|---|---|---|
| `control/app/policy`（控制服务） | `policy.*`（除 explain） | ctl.db access_roles、access_role_versions |
| `control/app/identity`（控制服务） | `identity.*` | ctl.db identity_accounts、identity_sessions、identity_api_tokens |
| `control/app/sso`（控制服务） | `sso.*` | ctl.db sso_accounts、sso_sessions、sso_keys、sso_verify_keys、sso_oidc_keys、sso_oidc_clients、sso_oidc_codes |
| `control/app/setting`（控制服务） | `setting.*`、`system.config.show` | ctl.db settings、account_settings、setting_policies |
| `control/app/dispatch`（控制服务） | `access.explain` | — |
| `control/app/service`（控制服务） | `service.*`（除审批）、`system.status` | ctl.db services（主机代理 `app/registry` 持有机器侧注册表） |
| `control/app/service` 的授予（控制服务） | `service.run_as.*`、`service.sandbox.*` | ctl.db service_grants |
| `control/app/reconcile`（控制服务） | `reconcile.*` | ctl.db reconcile_drift |
| `app/monitor` | `service.discovery.items`、`service.discovery.config.get/set`、`service.monitor.scan`、`service.monitor.check`、`service.monitor.observe` | fs_items、fs_scans（扫描报告经 `monitor.scanned` 交给控制服务） |
| `control/app/monitor`（控制服务） | `service.monitor.findings`、`service.monitor.query`、`service.monitor.catalog`、`service.monitor.alerts`；时间序列编排循环（`Run`） | ctl.db monitor_findings、monitor_points |
| `control/app/discovery`（控制服务） | `service.discovery.pending/ignore/run`；内部 `service.discovery.sync`（主体 `system:discovery`） | ctl.db discovery_ignored、discovery_seen、discovery_missing |
| `control/app/notify`（控制服务） | `notify.*` | ctl.db notifications、notification_events、notification_reads、notification_deliveries |
| `control/app/account`（控制服务） | `host_user.*`、`group.*` | 该节点 daemon 现场；ctl.db host_users、host_groups 只记创建痕迹 |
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
| `control/app/backup`（控制服务） | `backup.*` | ctl.db backup_* |
| `control/app/node`（控制服务） | `node.*` | ctl.db nodes、node_* |
| `control/app/telemetry`（控制服务） | `node.telemetry.*` | ctl.db telemetry_* |
| `control/app/jit`（控制服务） | `jit.*` | ctl.db jit_grants |
| `control/app/sso`（控制服务） | `sso.*` | ctl.db sso_* |
| `control/app/machine`（控制服务） | 主机与防火墙编排（`firewall.*`、`control/domain/firewall`） | —（经主机代理 `host/nftables`） |
| `control/app/discovery`（控制服务） | `discovery.*` | ctl.db discovery_* |
| `app/task`（主机代理） | 后台长任务执行与终态查询 | task_outcomes |

op 名规则：op 名就是 CLI 路径，"-" 写作 "_"，顶层命令归在 `system.` 下（`airctl status` → `system.status`）。`internal/cli` 的测试遍历 cobra 命令树核对两边；例外见 `internal/cli/ops_test.go` 的 `opNames`：`notify.read_all`（`notify read --all`）、协议端点，以及内部主体操作（`RenewPrincipal`、`ReconcilePrincipal`、`RotationPrincipal`、`DiscoveryPrincipal`，对应 `cert.renew`、`reconcile.correct`、`service.redeliver` 等，类别 `Internal`，没有 CLI 命令）。

### 3.1 规划（未实现）：模块

| 模块（包） | op 前缀 | 拥有的表 |
|---|---|---|
| `app/metrics` | `metrics.*` | — |
| `app/plugin` | `plugin.*` | plugins |

---

## 4. 横切约定

- **错误**：模块与适配器返回 `fault` 种类（Invalid、SafetyCheck、Denied、NotFound、Conflict、Unsupported、ServiceFailed、CommandFailed、Internal；不带种类的错误映射为 `AIR-INTERNAL`）；`api` 定义 `AIR-*` 码，分派处一次映射。
- **时间**一律注入 `clock.Clock`；只有 `primitive/clock` 调用 `time.Now`（archtest 规则 `clock`，`time.Now/Since/Until` 在生产代码其它位置都报错）。
- **ID** 一律来自 `ids.IDs`（`New()` 时间有序的 ID，`Token()`、`Secret()` 256 位随机值）；只有 `primitive/ids` import `crypto/rand`/`math/rand`（archtest 规则 `ids`）。
- **日志**：`log/slog` JSON 记录写 stderr → journald（每个 unit 自带字段）；级别取配置 `log.level`（debug/info/warn/error）。分派器为每个请求帧（和内部分派）用 `ids.IDs` 生成请求 ID，放进 context（`module.WithRequestID`）；`module.LogHandler` 把它加进每条带 context 的日志，审计记录的 `request_id` 列与响应的 `request_id` 是同一个值，CLI 出错时打印它。不记录请求参数原文，敏感 op 经 `api.Document` 投影后再哈希与记账（字段 audit:"keep"/audit:"drop"，由 tools/redactgen 生成）。
- **自有目录（便携）**：AirCreach 自己的一切都在根下的 `<root>/.airctl` 里（`domain/layout`）：`bin/airctl-<release>`、`etc/`（`config.json` root 0600、`installed.json` root 0600、`ctl-service.json` root:<控制服务组> 0640）、`programs/gateway`（AirCreach 管理的网关程序）、`data/`（0711；`host/` root 0700：`airctl.db`、`tasks/`；`control/` 控制服务账号 0700：`ctl.db`）、`secrets/`（0711；`services/`、`creds/`、`certs/`、`keys/`、`linkca/` 均 root 0700，`channels/` root:<控制服务组> 0750 放链路证书包，`admin-initial-password` root 0600）、`backups/`（0711；`services/` root:ops 2750 放服务归档，`operations/` 与 `installs/` root 0700 放操作撤销材料与安装快照）、`tmp/`（root 0700）。目录树、属主与模式只有 `layout.Tree` 一处定义，安装、主机代理启动与测试世界都按它建树；只可穿越的 0711 父目录让控制服务只到得了它的两个子目录、ops 只到得了服务归档；搬动或备份 `<root>` 就带走了 AirCreach。根外只留操作系统要求放在系统位置的东西：`unit_dir` 里的 unit 与 drop-in、`/run/airctl*` 运行时套接字与网关代际目录、命令链接 `/usr/local/bin/airctl`。二进制靠自己的位置找到所在的树（`layout.RootOf`：`<root>/.airctl/bin/airctl-<release>` → `<root>`；不在树里时看命令链接指向的树，再没有就是 `/aircreach`）；`admin install --root DIR` 可指定别的根，配置文件里的 `root` 必须就是它所在的树。
- **配置**：`<root>/.airctl/etc/config.json` 必须是单个 JSON 对象；空文件、未知字段、重复字段、尾随数据、缺少必填字段（`root`、`ops_user`、`ops_group`、`unit_dir`、`sshd_config_dir`、`sshd`、`ssh_unit`、`apt_get`、`socket`）、类型或取值错误一律拒绝启动，错误一次列出全部问题并写明字段（`app/install.ParseConfig`）；文件必须是 root:root、组和他人无权限（0600 或 0400），否则拒绝启动（`LoadConfig`），因为它决定哪些服务能以 root 运行（`privileged_services`，见 daemon-spi 7.3）。自有 systemd unit 名在可省略的 `units` 段，默认与推导见 `docs/operations/units.md`。自有 unit 的已落地记录是 `<root>/.airctl/etc/installed.json`，`admin install` 按它收敛。
- **通用小工具**：不建 `common`/`utils` 包。切片与映射操作一律用标准库 `slices`、`maps`；"路径是否在目录之下"只有 `validate.Within` 一个实现，领域、用例与适配器共用；文件系统路径操作在 `primitive/fsx`。
- **国际化**：界面文案在网页控制台的消息目录（`zh-CN` 为基准，`en` 对齐）。后端目录是 L0 `internal/i18n`：源文件按语言分目录、再按键空间和产品模块分册（`catalog/<locale>/cli.json`、`err.json`、`err.<module>.json`、`result.json` 或 `result.<module>.json`、`notify.json`、`reason.json`、`trace.json`、`setting.json`）；启动时把该语言的全部 JSON 合并成一份目录，同一语言内重复键直接失败。运行时仍是每语言一份目录。文本是扁平键值，`{name}` 或 `{name:kind}` 命名占位符，只用标准库；kind 说明值是什么：省略即 `text`，`time` 是 UTC 的 RFC3339 时刻（`api.TimeArg`），`duration` 是整数秒（`api.DurationArg`）。读者按自己的语言渲染；CLI 的渲染器原样显示时刻、把秒数显示成 Go 的时长写法。键空间：`err.*`（每个 `api.Code` 一条标题，`Code.MessageKey()`）、`err.detail.<kind>`（种类级详情）与 `err.detail.<module>.<name>`（模块详情）、`result.<module>.<name>`（成功回执、采纳说明、候选原因）、`cli.*`、`notify.*`、`reason.*`、`trace.*`、`setting.*`。参数只用业务名。生产者只发键与参数（`api.Text`）；错误信封是 `{code, text, request_id}`，`text` 是具体的 `err.detail.*` 与参数。会回到调用方、且诊断句能区分用户动作的失败走 `fault.User`；种类级 `err.detail.<kind>` 只留给没有更具体原因的失败。`AIR-INTERNAL` 的信封是 `err.detail.internal`，诊断句留在日志与审计。成功回执、采纳 `notes`、候选 `summary` / `blocked` / `observed` 是 `result.*`。给人看的状态原因同样是 `api.Text`：`Support.reason`、`ServiceInfo.reason`、`RuntimeStatus.reason`、`RuntimeStatus.unsupported`、`CandidateRuntime.error`、`ServiceObservation.reason` / `error`、`StateObjectResult.reason`、`Collected.error`。SPI 只存目录键和参数，observe / 控制面用例转成 `api.Text`。`AccessDecision.detail` 不进入解释结果；解释页按 `reason_code` 渲染 `reason.<code>`，审计记录仍保存诊断英文。CLI 语言：`--lang` → `AIRCTL_LANG` → `LC_ALL` → `LC_MESSAGES` → `LANG` → `en`；错误显示为「本地化标题（`AIR-*` 码）：按目录渲染的详情」；确认提示、表头和状态行走 `cli.*`。契约 `messages` 收录 `notify.*`、`reason.*`、`trace.*`、`err.detail.*`、`result.*`。设置项文案由 `setting.catalog` 以 `setting.<key>.*` 下发。测试保证键落在这些前缀内、每种语言都有、占位符名与 kind 一致、禁止机械 `{a}`…`{j}` 与哈希后缀、每个命令与每个错误码都有标题。
- **重试**：`primitive/resilience` 是有限次数 + 指数退避的小原语（无熔断器，只有本机调用）。`host/systemd` 在 D-Bus 连接被断开后下次调用自动重连（4 次，约 1.5 s）；只读调用（Status/List/Watch/Reload）在调用中途断线时换新连接重试，改动 unit 的调用不盲目重试。`adapter/sqlite` 在 `busy_timeout(5000)` 之外对 `BEGIN IMMEDIATE` 遇到 SQLITE_BUSY/LOCKED 再退避重试 3 次，事务体本身从不重跑。
- **事件 vs 通知**：`events` 是机器流（`status --watch`、调试，按 seq 追加）；`notifications` 是给人看的收件箱。两者不互相代替。
- **后台循环**：主机代理的 `wiring.Scheduler` 启动 exec_log 同步到 journald（每 10 秒）、unit 信号转发、owned 扫描、monitor 扫描；控制服务启动事件读取、reconcile、密钥重投递、证书续期、通知清理。控制服务的写动作以内部主体经 `Dispatch` 发出，和普通请求一样授权与审计。

---

## 5. 明确不做（非目标）

- **部署前自动备份**：不做全量自动预部署备份。`service.backup` 用于手动归档单个服务目录或容器配置及所选挂载数据；控制服务支持离线加密快照导出与恢复（`airctl admin backup` / `airctl admin restore`）。收编外部 unit 时保存的原文属于撤销材料，不替代服务备份。
- **spec 版本号**：spec 没有 `version`/`apiVersion` 字段；数据库使用 `revision` 进行 CAS 并发控制，不做 spec 历史。
- **依赖强制**：`depends_on` 只存储、校验格式并展示；不生成 `After=/Requires=`、不排序启动、不参与漂移。
- **外发通道**：通知外发支持控制服务配置的 `webhooks` 通道（`control/adapter/webhook`）。每条 webhook 有 `locale`（`zh-CN` 或 `en`，缺省 `en`）；组合根用该语言的目录注入 `Translate`。未注入 `Translate` 时拒绝投递。通用 JSON 同时带渲染后的 `title`/`body` 与 `title_key`/`body_key`/`args`。渠道配置与密钥统一持久化于 `notify_channels` 表并通过 `control/port.Sealer` 加密管理。
- **边界约束**：主机代理不暴露 HTTP 服务，仅监听本地 Unix socket；控制服务的只读 Prometheus 指标端点（`/metrics`）按配置独立监听；不支持任意代码运行时插件加载（如 Go plugin / dlopen）与自动 GitOps reconcile。

---

## 6. 运行约束与风险提示

| 风险 | 说明 | 缓解与核对措施 |
|---|---|---|
| **生产环境 systemd 版本差异** | 验收 harness 运行在 systemd 257；D-Bus 清单与 `LoadCredentialEncrypted=`（≥250）、`systemd-creds encrypt --name --with-key=host`（≥250）、`DropInPaths` 已按 systemd 255 对齐 | 部署前执行 `airctl admin doctor` 与只读 `busctl introspect`、`systemd-creds` 实测，并将结果记录到 `docs/spec/systemd-dbus.md` |
| 命令行参数传递凭据风险 | 若受管第三方二进制仅支持通过命令行参数接收密钥，`__credexec` 注入后参数仍可能出现在 `/proc/<pid>/cmdline` | 优先通过环境变量（`deliver=env:KEY`）或凭据文件（`deliver=file`）交付；无法避免时建议挂载 `/proc` 时启用 `hidepid=invisible` |
| 主机密钥加密保护边界 | `systemd-creds --with-key=host` 防护数据库或磁盘副本静态泄露，不防御已取得宿主机 `root` 权限的攻击者 | 具备 TPM2 硬件的服务器建议使用 `--with-key=host+tpm2` |
| inotify watch 数量上限 | 监控仅对服务根目录执行浅层监听（深度 ≤ 2），watch 数量与受管服务规模同级 | 超出系统 `max_user_watches` 上限时自动降级为定时全量扫描并发送管理员通知 |

---

## 7. 默认策略与运行假设

1. **控制台交互形态**：通知与运维操作统一通过 CLI（`airctl …`）与控制服务托管的网页控制台访问。
2. **多运行时支持**：当前支持 `systemd`、`docker`（含 Compose 项目）与 `kube`（Kubernetes 的 Deployment、StatefulSet、DaemonSet）三类运行时；服务对象由 `ref` 显式指明，生命周期由统一的 `service.*` 操作驱动，具体能力依据后端 `Describe` 与统一相位决定（不支持的动作返回 `AIR-UNSUPPORTED` 及原因）。
3. **非管理员服务授权**：内置角色 `admin` 持有全部可授予操作，`member` 仅持有公开读。管理员可通过自定义角色授予 `ModeAuthorized` 操作；未标 `ExplicitOnly` 的操作可由前缀通配覆盖，规则可附加资源条件。
4. **零 sudoers 原则**：系统不安装面向 `airctl` 的提权 sudoers 规则。
5. **手动服务备份**：保留 `service.backup` 作为标准运维操作。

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
| 授权求值（账号请求） | `air-kit/go/authz`、`control/app/authz` | `authz.Request`、`schema.ActionMeta`、`authz.Policy` | `access.explain` | `airctl access explain` | — |
| 主机账号（用户 + 组） | `control/domain/account`、`control/app/account`（控制服务）、`app/plan` host.* 执行器 | `account.UserView`、`account.GroupView`、`spi.Directory` | `host_user.*`、`group.*` | `airctl host-user`、`airctl group` | `host_user`、`group` |
| SSH 密钥 | `internal/authkeys`、`control/app/sshkey`（控制服务）、`app/plan` ssh.keys.* 执行器 | `authkeys.Key`、`control/port.SSHKeyRepo`、`api.SSHKeyInfo`、`policy.SSHKey` | `sshkey.*` | `airctl sshkey` | `sshkey` |
| sshd 配置 | `internal/sshdconf`（两面共用的允许项、渲染与底线）、`control/app/sshd`、`app/sshd`、`host/sshd` | `spi.Sshd` | `sshd.*` | `airctl sshd` | `sshd` |
| 执行审计 | `domain/audit`、`app/audit` | `audit.Entry`、`port.AuditRepo` | `audit.exec.*` | `airctl audit exec` | — |
| 授权审计（控制服务） | `control/domain/audit`、`control/app/audit` | `audit.Record`、`port.AuditRepo`（控制面） | `audit.authz.*` | `airctl audit authz` | — |
| 系统 | `app/system` | `system.Module` | `system.*`、`apt.install` | `airctl status`、`airctl health`、`airctl events`、`airctl identity whoami`、`airctl apt` | `apt` |
| 操作日志（journal） | `app/journal` | `journal.Op`、`journal.Scope`、`journal.Change`、`journal.Step` | — | — | — |
| 事件 | `app/event` | `event.Bus`、`event.Kind`、`event.Publisher` | `system.events` | `airctl events` | — |
| 模块契约 | `app/module` | `module.Contract`、`module.OpDef`、`module.Effect` | — | — | — |
| 后端（运行时策略） | `internal/spi`、`host/{systemd,docker,kube}` | `spi.Backend`、`spi.Stats`、`spi.BackendSet` | — | — | — |
| 错误种类 / 错误码 | `fault` / `api` | `fault.Kind` / `api.Code` | — | — | — |

说明：`service.backup`（打包某个服务：服务目录，或容器配置加挂载数据）与 `backup.*`（airctl 控制面的备份）是两个概念：前者属于服务，后者是独立模块，名字上用 op 前缀区分，不互为别名。


| 网页前端与契约指纹 | `internal/webui`、`internal/contract`、`internal/control/server`、`tools/apigen`、`tools/websync` | `contract.json`、`contract.ts`、内容哈希指纹 | —（映射全部控制台操作） | `airctl ctl-service` | — |
| 多节点与遥测 | `control/domain/node`、`control/app/{node,telemetry}`、`control/server/metrics.go`、`primitive/platsign` | `node.Hub`、`telemetry.Hub` | `node.*`、`jit.*` | `airctl node`、`airctl jit` | `node` |
| 业务单点登录（SSO/OIDC） | `control/domain/{sso,oidc}`、`control/app/sso`、`control/server/sso.go` | `sso.Module` | `sso.*` | `airctl sso` | `sso` |

### 8.1 规划（未实现）：术语

| 概念 | 目录 / 包 | 主要类型 | op 前缀 | CLI | 事件来源 |
|---|---|---|---|---|---|
| 定时自动备份（控制面） | `control/domain/backup`、`control/app/backup`、`primitive/{aeadstream,keyset,schedule,sigv4}`、`control/adapter/{backupfmt,blobstore}` | `port.BackupRepo`、`port.BlobStore`、`port.BackupCodec` | `backup.*` | `airctl backup` | `backup` |
| 内部指标聚合 | `domain/metric`、`app/metrics` | `metric.Registry`、`metric.Desc` | `metrics.*` | `airctl metrics` | — |
| 插件（网页扩展点） | `control/app/plugin`、`internal/webui/plugin` | `plugin.Manifest` | `plugin.*` | `airctl plugin` | `plugin` |

---

## 9. 目录树

```
cmd/airctl/                 组合根；credexec/ 是 __credexec 进程入口
internal/
  api/                      L0 线协议：op 表、类型、AIR-* 码、帧
  webui/                    L6 网页控制台产物（site/ 嵌入，没有时是占位页）
  contract/                 L0 生成的接口契约（contract.json、contract.ts，tools/apigen 写）与指纹
  i18n/                     L0 消息目录（catalog/<locale>/*.json，启动时按语言合并）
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
    L0 纯原语：aeadstream/ hashchain/ jsonstrict/ keyset/ matcher/ membership/ redact/ resilience/ schedule/ sha256hex/ sigv4/ tmpl/
    L3a 运行时原语：activation/ clock/ composeyaml/ dbusx/ dirwalk/ execx/ fsx/ ids/ inotify/ mux/ netguard/ peercred/ periodic/ pidfd/ platsign/ procfs/ sdnotify/ sqliteopen/ sqlmigrate/ sqlwhere/ sysfs/ tlsbundle/ unixhttp/ websocket/
  sandbox/                  L3a 沙箱（Landlock；airctl sandbox-exec）
  host/                     L3b SPI 默认实现（按技术命名）
    creds/ docker/ files/ fswatch/ journald/ kube/ nftables/ packages/ passwd/ proc/ sshd/ sshkeygen/ systemd/ useras/
  adapter/                  L3b 存储适配器：snapshot/ sqlite/
  app/                      L4 主机代理应用（机器侧）
    module/ journal/ event/ placement/                              L4.0 底座
    audit/ install/ layout/ linkca/ monitor/ observe/ outbox/ owned/ plan/ registry/ sshd/ system/ task/     L4.1 用例模块
    dispatch/               L4.2 分派（Decide）
    wiring/                 L4.3 装配 + Scheduler
  control/                  控制面（控制服务）：domain/ port/ adapter/{acme, argon2id, backupfmt, blobstore, caddy, masterkey, procsup, signkey, slack, smtp, sqlite, telegram, webhook} app/{access, account, audit, authz, backup, cert, discovery, events, feed, gateway, identity, jit, machine, module, monitor, node, notify, plugin, policy, reconcile, runtimes, secret, service, setting, sshd, sshkey, sso, telemetry, dispatch, wiring} server/；与数据面互不 import
  daemon/                   L5
  apiclient/ cli/           L6
  archtest/ testkit/        测试支撑（testkit/hostfake 是 SPI 的测试替身）
test/{acceptance,harness}/  真机验收与崩溃套件
tools/archgraph/            分层视图生成器
tools/doccheck/             文档与代码的自动核对
tools/apigen/               接口契约生成器
tools/redactgen/            敏感字段脱敏投影生成器
tools/websync/              把 AirCLI-Web 的构建输出核对契约指纹后放进 internal/webui/site
```

### 9.1 规划（未实现）：目录

```
internal/
  domain/{metric,config}/               L1：统一指标模型、环境规则
  adapter/environ/                      L3b：环境变量读取
  app/metrics/                          L4.1：统一内部指标聚合模块
  webui/plugin/                         L6：插件宿主
deploy/config/{dev,staging,prod}.json   随仓库发布的配置模板
scripts/docs.sh                         渲染架构文档站（mdBook）
```

---

## 10. 规划（未实现）：后续演进能力（内部指标聚合、环境隔离）

> 状态：**设计，未实现**。声明式加密定时备份（`control/app/backup`，见 `modules.md` §10）、控制服务离线快照（`airctl admin backup` / `restore`）及节点/模块 Prometheus `/metrics` 端点（`port.MetricsCollector`）均已实现；本节记录尚未落地的统一内部指标聚合与多环境配置文件隔离设计。

### 10.1 总表

| 能力 | 层与包 | 依赖的接口（端口 / 模块提供） | 新增 op | 数据 |
|---|---|---|---|---|
| 内部指标聚合 | L1 `domain/metric`；L4.1 `app/metrics`；L4.2 分派器推送；L5 `daemon.MetricsServer` | 各模块的只读提供（`journal.stats`、`audit.chain`、`service.drifted`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`） | `metrics.show` | 无（内存） |
| 环境隔离 | L1 `domain/config`；L2 `port.Environ`；L3b `adapter/environ`；组合根解析 | `spi.Files`、`port.Environ` | 无（`system.status` 增加 `environment`） | `meta.environment`；文件 `config.<env>.json` |

### 10.2 新增的基础端口与提供

| 名字 | 层 | 说明 |
|---|---|---|
| `port.Environ` | L2 | 读环境变量 |
| `journal.gate` | L4.0 提供 | `Hold(ctx)`：新操作等待、在途操作结束 |
| `secret.credfiles`、`secret.catalog`、`monitor.stats`、`backup.status` | L4.1 提供 | 只读查询，供内部指标聚合使用 |

### 10.3 几个贯穿的决定

- **环境是组合根的事**：用例模块不感知环境；环境与数据库绑定，不一致时拒绝启动。

---

## 11. 网页控制台、插件扩展（插件部分未实现）

> 网页控制台（`internal/webui`、`internal/control/server`）、前后端接口契约（`tools/apigen`、`internal/contract`、`GET /api/contract`、`X-AirCreach-Contract`）及构建同步工具（`tools/websync`）**均已实现**；网页插件宿主（`plugin.*`、沙箱 iframe 与权限清单）处于预留/规划状态。

### 11.1 位置

网页前端作为 L6 客户端，通过 HTTPS 经网关接入控制服务（`internal/control/server`），与 CLI 共用同一套操作表与授权求值路径。控制台信息架构以 AirCLI-Web 设计文档为准。

```
浏览器 SPA ──HTTPS──▶ 网关（TLS、反向代理）──▶ control/server（登录、授权一次、审计）──内部通道（daemon-spi.md §1）──▶ L5 daemon
前端仓库 AirCLI-Web ──构建（Node，仅构建期）──▶ dist ──tools/websync──▶ internal/webui/site ──embed
```

#### 11.1.1 规划（未实现）：网页插件扩展

| 项 | 内容 |
|---|---|
| 层与包 | `internal/control/app/plugin`、`internal/webui/plugin` |
| 新 op / 表 / CLI | `plugin.install/remove/enable/disable/list/show`；表 `plugins`；`airctl plugin …` |
| 安全边界 | 无 `allow-same-origin` 沙箱 iframe、独立 CSP、`postMessage` 桥与白名单鉴权；安装与启用仅限管理员执行 |

---

## 12. 规划（未实现）：自动化在线升级与文档站

> 状态：**设计，未实现**。

| 事项 | 说明 |
|---|---|
| 自动化在线升级通道 | 在 `app/install` 新增预检、影子验证、自动回滚流程（`airctl admin upgrade`）；当前版本使用 `airctl admin install` + `airctl admin rollback` 手动升级回滚。 |
| 静态文档站（mdBook） | 通过 `scripts/docs.sh` 与 `TestDocsSummary` 将架构与规格文档构建为静态站。 |

### 12.1 与「开发阶段不留兼容」的关系

- 库 schema 用 stamp `1` 与当前 `sqlite_master` 核对：戳不符或结构漂移即拒绝打开，**没有**前向迁移或升级链；旧数据按运维清单重建。打开时启用 `recursive_triggers=ON`。
- 前后端契约用内容指纹表达（一样/不一样），不设版本号比较；不一致即构建错误或连接拒绝。

---


## 13. 网关与证书落位：职责与威胁模型

- 职责：网关程序是控制服务的子进程（`control/adapter/procsup` 监督，`control/adapter/caddy` 给出每一代的命令并驱动它，`cmd/airctl` 把两者组合成 `control/port.GatewayProcess`）。systemd 只启动控制服务；公网 HTTP/HTTPS 两个监听（地址与端口由主机代理配置 `web.gateway_listen` 决定，可以是 `:80`/`:443`，也可以是 `:8080`/`:320` 之类，`admin install --gateway-http/--gateway-https` 可直接指定）由默认的 `airctl-http.socket`、`airctl-https.socket` 绑定（`admin install` 写入，unit 名可被 `units.gateway_http` / `units.gateway_https` 覆盖），控制服务把这两个描述符原样传给子进程（Caddy `bind fd/3`、`fd/4`），每一代另有自己的回环监听（`fd/5`，健康检查只拨它）和自己的管理套接字（0600，在代际目录里）。子进程崩溃按 1 秒起翻倍、封顶 5 分钟的退避重启，永不放弃；新的一代就绪后放置循环把上次通过的配置重新加载（触发是监督者报告的代号）。控制服务一停，子进程随之结束（Pdeathsig 加控制服务 unit 的 `KillMode=control-group`）：控制服务每次重启都会断开在途连接，这是接受的代价。升级网关程序是零停机的：替换程序文件后监督者在旧的一代旁边起新的一代，控制服务把上次通过的配置加载进去并健康检查，通过后才切换，旧的一代停止接受新连接、在 `gateway.grace_seconds` 内做完在途请求后退出；新的一代不合格就停掉它，旧的一代照常服务。网关程序本身是 AirCreach 的内部实现：网关模块开启时 `admin install` 按本机架构下载钉住摘要的构建、核对后原子装进 root 专属目录 `<root>/.airctl/programs`，用户不需要另装（离线用 `--gateway-source` 或 `--gateway-program`，modules.md §7.8）。主机代理只落位证书文件（`system.cert.place` / `system.cert.prune`），不认识网关程序（archtest `no-caddy`）。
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
- 请求路径：客户端只对 Hub 说话。Hub 对每个请求调用 `Decide`：`Control()` 取控制面 op 表 `OpMeta`，非 `Control()` 读契约静态表 `api.Spec.Meta`；`NodeLocal()` 且目标远端则经 `StreamDescribe`（`0x06`）取该 Spoke 的真实资源（不含授权分类），否则在本进程装载；然后基于同一 PDP Snapshot 做外层判定及必要的跟进授权（show / apply / adopt）。Hub 全局 op 忽略请求上的远端执行含义。`access.check` / `access.explain` 先判定“能否问”，再对每条被问的 op 调用 `Decide`，条目里的 `node_id` 装载被问 op 的资源。描述失败、节点离线、授权拒绝都在 Hub 写下授权审计 result。
- Spoke 执行：Hub 经隧道把 `Acting.Control` 送给 Spoke。`StreamOpRPC` 与 `StreamSession` 共用 `Execute`：校验 `Acting.Control.allow=true`，重装本地资源，盖回判定时 revision，再走控制面 handler 或把 Control 转成 daemon `Grant` 后 `Daemon.Forward`。Spoke 不调用本地 `Authorize`，也不用 `system:node-tunnel` 做账号授权。Hub 本机目标可走进程内同一套描述与执行，不经 mTLS。
- 审计分工：账号授权审计只在 Hub（intent 与 result）。执行记录在动手的那一侧：目标节点控制面 journal，以及该节点 daemon 的 `exec_log`。Spoke 执行 journal 记动手账号。
- 对象权威：服务继续按该节点 `ctl.db` 登记记录监管。主机用户按该节点 daemon 现场直管；`host_users` / `host_groups` 只保留本平台创建痕迹，不再当写门闩。已有普通登录用户无需登记即可管。
- 包：control/domain/node、control/app/node、control/port.NodeRepo、adapter/sqlite 表、control/server 节点会话、primitive/platsign。
