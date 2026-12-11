# 架构审查（对照真实代码）

> **状态：全部发现已处理**（2026-12-11，提交 82bda5c…，见文末"处理结果"）。下文保留审查时的原始描述。

> 2026-12-11，审查对象：`security/privileged-broker` 上 f907cf5 的实现。方法：不信文档，用 `go list -json ./...` 取真实 import 图（69 个包、256 条内部依赖），逐包读代码核对。数字都来自 `go run ./tools/archgraph` 生成的 `graph/graph.json`。

## 结论

分层骨架健康，可以在上面继续开发：

- 256 条内部依赖里没有一条违规，也没有向上的箭头：138 条跨层向下，60 条是同层里高子层指向低子层（比如用例模块 → kit），6 条是领域包之间的同层依赖（都指向 `domain/service` 或 `secretref`），其余 52 条来自组合根和测试支撑。
- 依赖倒置是真的：L4 一个适配器都不 import，只有 `cmd/airctl` 同时看见适配器和应用。
- 授权确实只有一个入口：用例模块看不见 `app/policy`，`Evaluate` 只在 `app/core` 被调用。daemon 只依赖 `api` 和 `app/core`。

问题出在两处"名义上解耦、实际没解耦"（H1、H2），以及模块之间靠组合根手工接线形成的运行时环（M1）。

## 发现（按严重程度）

### 高

**H1 仓库端口拆分只是名义上的。** `port.Tx` 由 13 个仓库接口组合而成，共 66 个方法。文档说"用例模块只声明自己用到的仓库接口"，但实际上除 `app/policy`（用 `port.PolicyRepo`）以外，每个模块持有的都是 `port.Store`，回调拿到的是完整 `port.Tx`，`app` 里有 32 个文件直接写 `port.Tx`。后果：

- 任何模块都能读写任何表。`app/monitor` 号称只读，archtest 的 read-only 规则也只能查端口名，查不到 Tx 里的方法。
- 假实现必须实现全部 66 个方法，所以 `testkit/fakes` 有 1227 行。

修复：每个模块在自己包里声明 `type store interface{ Read(ctx, func(repo) error) error; ... }`，其中 `repo` 只嵌入它用到的那几个 `port.*Repo`。适配器的 Tx 天然满足这个接口，不用改适配器。archtest 再加一条规则：除 `core` 和 `journal` 外，禁止引用 `port.Tx`。

**H2 journal（L4.0 底座）写死了业务撤销步骤。** `app/journal/undo.go` 用一个封闭的 `switch` 处理 13 种撤销步骤，涉及文件、服务启停、账户、组、成员、authorized_keys。它为此 import 了 `domain/service`，`Op.BackupArtifact` 的参数里还带着 `service.BackendKind`。底座反过来知道上层业务，新增任何一种可撤销的写操作都得改 journal。文档写的是"撤销步骤注册表"，代码里并没有注册表。

修复：journal 只保留 `Step{Kind, Payload}` 和 `Register(kind, Undoer)`，各模块注册自己的撤销执行器，由 core 装配；文件类步骤作为 journal 自带的唯一内置种类。

### 中

**M1 模块间的运行时环。** import 图上没有环（allow-map 禁止模块互相 import），但 `app/core/core.go` 的 `Build` 用字段赋值把模块接成了环：

- `service.Secrets = secret`，`secret.Services = service`
- service 和 system 分别经 `rec.DriftFields`、`rec.DriftCount` 读 reconcile
- reconcile 经 `disp.Internal` 回调 Dispatcher
- 事件总线按前缀 `reconcile.` 触发 reconcile

能不能正常工作取决于赋值顺序和"字段非空"，编译器帮不上忙。修复：把"秘密路径解析"放进 `domain/secretref` 加 `SecretRepo`，或抽成 `app/credentials` 这样一个更低的 L4 子层，打破 service↔secret 环；漂移查询改为读 `DriftRepo`，不再回调 reconcile 模块。

**M2 事件总线放在用例模块里。** `app/system.Events` 实现了 `kit.Publisher`，core 把它当全局总线用，reconcile 的触发条件是按字符串前缀匹配事件种类。修复：Events 下沉到 L4.0（kit 或单独的 `app/events`），事件种类改成 `api` 或 `domain` 里的常量。

**M3 加一个 op 要改 4–5 处。** 要同时改 `api.Ops`（线协议）、`policy.Classes`（授权类别）、模块的 `Defs`（处理函数）、journal Recoverer（写操作），再加 cli 命令。`core.Build` 的自检能兜底，但这是典型的散弹式修改。修复：类别、写标记、敏感标记都放到模块的 `OpDef` 里声明，policy 从 core 传入的表读取。

**M4 适配器硬编码 API 错误码。** `adapter/sys/fsx`、`execx`、`adapter/systemd` 的 `AirCode()` 直接返回 `"AIR-UNSAFE"`、`"AIR-EXEC"` 这样的字符串，`kit.Map` 再把它们转回 `api.Code`。等于 L3 隐式依赖了 L0 线协议，archtest 查不到。修复：在 `port` 里定义错误种类（`port.ErrUnsafe`、`port.ErrExec`、`port.ErrUnit`），适配器 wrap 这些种类，由 kit 统一映射。

**M5 宽端口。** `port.Accounts` 有 18 个方法，`Files` 16 个，`Backend` 14 个，`Units` 11 个。只有 `app/monitor` 自己收窄出了 `UnitReader`，其他模块拿的都是整个接口。修复：按读写拆分（如 `AccountsReader` 和 `AccountsWriter`），由消费方在自己包里声明小接口。

**M6 `app/service` 过厚。** 它有 1838 行、48 个方法，是最大的用例包，同时负责契约增删改、生命周期、接管、运行身份和沙箱例外的批准（`exceptions.go` 362 行）、查询和备份。它自己的单元测试只有 62 行（端到端测试覆盖了 68% 的语句）。修复：把"例外批准"拆成 `app/approval`，把查询拆成读模型。

**M7 进程入口混在适配器层。** `adapter/credexec`（`Main`，以 `airctl __credexec` 身份跑在服务进程里）根本不实现任何端口，连 `port` 都不 import。`adapter/privdrop` 里也有子进程的 `Main`。它们是进程入口，不是适配器。修复：移到入口层（如 `internal/entry/credexec`、`internal/entry/privdrop`），适配器只保留"启动子进程"的那一半。

### 低

- **L1 用例层直接使用线协议类型。** 13 个 app 包都 import `api`，参数和返回值就是 wire 结构，线协议一改，用例跟着改。对单二进制的工具来说可以接受，记为权衡。
- **L2 有两个位置可以再斟酌的包。** `app/backendsel` 只有 33 行，做的是装配（按种类选实例），可以并入 core 或组合根。`app/install` 由 `cmd` 直接调用、不经 Dispatcher，这样做合理，但文档里没写明。
- **L3 单元测试分布不均（不含 harness）。** `cli` 的语句覆盖率为 0%；`adapter/files`、`snapshot`、`procs`、`creds`、`sshdcfg`、`keygen` 和 `sys/execx` 也是 0%，只靠真机 harness 覆盖；app 下 17 个包里有 11 个没有自己的 `_test.go`。
- **L4 `port` 是单个包（777 行、14 个文件）。** import 了 `port` 就能看见所有端口。等 H1 和 M5 做完，可以考虑按关注点拆成子包。

## 本次已顺手修掉的不一致（都很小，确认安全）

- `architecture.md`：L1 列表里的 `domain/logredact` 并不存在（`Redact` 仍在 `domain/service`），已删掉；L3a 列表补上 `dirwalk`；状态行改为"已实施"；§2.3 的 allow-map 代码副本删掉，改为指向唯一来源 `internal/archtest/layers.go`；`exec`、`thirdparty` 规则的例外按代码补全（`test/`、`tools/`、`cli` 的终端回显）；§2.4 如实写明 Tx 还没收窄（H1）、仓库是 13 个；journal 那一行如实写明"封闭 switch"（H2）。
- `app/core` 的包注释写的是 "L4.4"，已改为 L4.3。
- 根目录误提交了一个 15 MB 的 `airctl` 可执行文件（`go build ./cmd/airctl` 的产物），已从索引移除，并加进 `.gitignore`。文件本身还留在磁盘上，历史里的那份没有改写。
- 层表从 `archtest.go` 的私有 map 改为共享数据 `archtest.Layers`（`layers.go`）：archtest 和 `tools/archgraph` 读同一张表，表里不再有重复。

## 建议的修复顺序

H1（窄仓库接口 + archtest 规则）→ H2（撤销注册表）→ M1、M2（拆环、下沉事件总线）→ M4（错误种类进 port）→ M3、M5、M6、M7。每一步都能单独提交，不改变线协议。

## 处理结果

重构后：73 个包、313 条内部依赖、0 违规（`go run ./tools/archgraph`）。app 里只剩 `journal`（实现 Scope）和 `wiring`（组合根）引用 `port.Tx`，archtest 规则 `unit-of-work` 禁止用例模块引用 `port.Tx`/`port.Store`。

| 发现 | 状态 | 怎么解决的 | 提交 |
|---|---|---|---|
| H1 仓库端口名义拆分 | 已解决 | 模块只拿 `port.UnitOfWork[R]` / `journal.Scope[R]`，`R` = 本模块拥有的仓库（`type Repo = port.XRepo` 或嵌入组合）；读别人的数据只能经对方提供的读侧 part；archtest `unit-of-work` | 7b2520b |
| H2 journal 写死业务撤销 | 已解决 | `Step{Kind, Payload}` + 模块注册补偿器（`<module>.<verb>`），显式迁移表；恢复器放在 OpDef 里；journal 不 import 领域包（archtest 反例） | 82bda5c、7b2520b |
| M1 运行时环 | 已解决 | 模块声明 Contract，wiring 拓扑装配，环/缺失/重复都是启动错误；读侧单独成 part（notify.inbox、secret.resolver、reconcile.observer、approval.reader、service.catalog）；reconcile 返回纠正，由 Scheduler 经分派器发出；account→sshkey 改为事件 | 7b2520b、2a07d35 |
| M2 事件总线 | 已解决 | 独立的 `app/event`（L4.0）：带类型的 Kind、按来源受限的发布器（越界 panic）、订阅按 Contract 接线 | 0299235、7b2520b |
| M3 op 元数据分散 | 已解决 | op 表 `module.OpDef{Class, Effect, Recover, Resource, Handler}`；`api.Spec` 只剩线协议（New/Stream/Sensitive）；wiring 自检；cli 测试核对命令树与 op 名 | 7b2520b、7d18cc3 |
| M4 错误码散落 | 已解决 | `internal/fault` 种类；`AIR-*` 只在 `api`（archtest `error-code`） | 82bda5c、0299235 |
| M5 宽端口 | 已解决 | `Accounts` → `Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`；`Units` → `UnitControl`/`UnitObserver`/`TransientRunner`；组合接口只给适配器和组合根。`Files`、`Backend` 不拆（理由见下） | 3108bad |
| M6 service 过厚 | 已解决 | 审批拆为子包 `app/service/approval`（独立模块，拥有 approvals 表）；记录读模型 `service.Catalog`；`Approvals`、`CheckRunAs` 下沉到领域 | 2a07d35 |
| M7 进程入口在适配器层 | 已解决 | credexec → `cmd/airctl/credexec`。privdrop 保留在适配器：父进程一侧（`Dropper`）和子进程入口（`Main`）共享同一份子命令协议（动作名、参数、标准输入输出格式），拆到两个包会让协议分成两份 | 82bda5c |
| L2 backendsel | 已解决 | → `adapter/backend.Registry`（策略注册表） | 82bda5c |
| L4 port 单包 | 保留 | 按消费方拆分后，单包 + 小接口已足够；再拆子包只增加 import 路径 | — |

不拆的两个宽端口：`port.Files` 的每个使用者都既读又写，而且真正的边界是适配器里的封闭路径检查（`AssertSealed*`、允许列表），按方法拆接口不增加安全性；`port.Backend` 是策略接口，service 和 reconcile 都用到完整生命周期，拆开会破坏"一个后端 = 一个实现"。

### 重命名表（旧 → 新，不留别名）

| 类别 | 旧 | 新 |
|---|---|---|
| 目录 | `adapter/sys/*` | `primitive/*` |
| 目录 | `adapter/{files, accounts, procs, sshdcfg, keygen, systemd, creds, scan, fswatch, unitfiles}` | `adapter/{file, passwd, proc, sshd, sshkeygen, systemdbus, systemdcreds, treescan, treewatch, unitfile}` |
| 目录 | `app/kit` | `app/module` |
| 目录 | `app/core` | `app/dispatch`（分派）+ `app/wiring`（装配） |
| 目录 | `app/keys` | `app/sshkey` |
| 目录 | `app/auditlog` | `app/audit` |
| 目录 | `app/backendsel` | `adapter/backend.Registry` |
| 目录 | `app/identity` | `app/policy` |
| 目录 | `app/policy`（求值器） | `app/authz` |
| 目录 | `adapter/credexec` | `cmd/airctl/credexec` |
| 新增 | — | `app/event`、`app/service/approval`、`internal/fault` |
| 类型 | `policy.Classes` 表 | `module.OpDef.Class`（`access.Class`） |
| 类型 | `api.Spec.Write` / `Local` | `module.OpDef.Effect`（`Read`/`Local`/`Journaled`） |
| 类型 | `kit.OpDef` / `Defs()` | `module.OpDef` / `Ops()` |
| 类型 | `port.Accounts`（宽） | `port.Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`（`Accounts` 只作组合） |
| 类型 | `port.Units`（宽） | `port.UnitControl`/`UnitObserver`/`TransientRunner`（`Units` 只作组合） |
| 类型 | `port.Reader`（通知） | `port.NotifyReader`；`port.Reader[R]` 改为通用读侧 |
| 类型 | `port.KeyRepo`、`api.Key*`、`access.Key` | `port.SSHKeyRepo`、`api.SSHKey*`、`access.SSHKey` |
| 类型 | `dispatch.Dispatcher.{Store, Resolve, Lookup, Policy}` | `{Policy port.Reader[PolicyRepo], Resolver, Audit, Evaluator}` |
| 类型 | `monitor.UnitReader`、`service.UnitLister` | `port.UnitObserver` |
| 类型 | journal 撤销种类（封闭 switch） | `<module>.<verb>`，如 `service.stop`、`sshkey.keys_restore` |
| op | `status.get`、`events.list`、`whoami`、`health` | `system.status`、`system.events`、`system.whoami`、`system.health` |
| op | `service.approve_run_as` / `revoke_run_as` | `service.run_as.approve` / `revoke` |
| op | `service.approve_sandbox` / `revoke_sandbox` | `service.sandbox.approve` / `revoke` |
| op | `notify.mark_read` / `mark_unread` / `mark_all_read` | `notify.read` / `unread` / `read_all` |
| op | `user.grant_sudo` / `revoke_sudo` | `user.sudo.grant` / `revoke` |
| op / CLI / 事件 | `key.*`、`airctl key`、`key.orphan_removed` | `sshkey.*`、`airctl sshkey`、`sshkey.orphan_removed` |
| 文件 | 适配器和 `app/audit`、`app/sshkey` 里以旧包名命名的文件 | 以包名命名（如 `passwd/passwd.go`） |
