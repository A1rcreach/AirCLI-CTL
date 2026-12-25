# 主机代理 SPI 层

本文描述当前代码：主机代理（airctld）怎样经 SPI 碰机器、SPI 的边界由什么保证、默认实现 `host` 有哪些包，以及控制服务与主机代理之间的请求格式。

## 0. 结论

- **主机代理（airctld，root）只管机器。** 控制台账号与会话、业务单点登录与 OIDC、角色权限、完整服务 spec、审批、凭据元数据、SSH 公钥元数据、网关站点、监控结论、通知和审计都归控制服务。主机代理只有 8 张表：`meta`、`operations`、`owned`、`services`、`exec_log`、`events`、`fs_items`、`fs_scans`。
- **SPI（服务提供者接口，`internal/spi`）是主机代理碰机器的唯一一层。** 它只有机器名词：文件、目录、unit、进程、端口、主机用户和组、凭据密文、反向代理的管理接口、文件系统事件。SPI 只依赖 `fault` 和 `primitive/*`，它的类型都是自己的。
- **默认实现是 `host`**，包在 `internal/host/*`，按封装的技术分子包（`host/systemd`、`host/files` 等，见第 4 节）；测试替身是 `testkit/hostfake`，和 `host` 跑同一套契约测试 `spi/spitest`。
- **记账不在 SPI 里。** `exec_log`、`operations`、`owned`、`events` 由 SPI 之上的模块写，SPI 实现不碰数据库。换掉一个实现，记账照样发生。
- **渲染在控制服务。** 控制服务把业务 spec 渲染成机器意图，例如“把这段内容写成 `web-api.service` 的 drop-in 并重新加载”。主机代理不懂业务 spec，但用一条固定的机器安全底线检查渲染结果（7.3）。
- **只接两种调用方**：经内部通道准入的控制服务（`control-service`），以及本机 root（`local-root`，应急通道）。授权只在控制服务判断。内部通道 CA 和准入判断在主机代理。
- **unit 名**：主机代理默认是 `airctld.socket`（socket 激活）与 `airctld.service`；控制服务默认是 `airctl.service`（主机代理配置 `units.control`）。网关不是 unit：它是控制服务的子进程（控制服务配置 `gateway.program`），公网的两个端口由默认的 `airctl-http.socket`、`airctl-https.socket` 绑定并交给控制服务（主机代理配置 `web.gateway_listen`，unit 名可被 `units.gateway_http` / `units.gateway_https` 覆盖；`admin install` 写这两个 socket unit 和控制服务 unit 的 drop-in `airctl-gateway.conf`）。当前约定见 `docs/operations/units.md`。

---

## 1. 分层

本机 CLI 默认连控制服务的 `ctl.sock`，由控制服务授权、审计后转发给主机代理；只有 root 的机器侧请求（及 `--socket` 指定时）直连主机代理的 `api.sock`。`api.sock` 由 `airctld.socket` 以 `SocketMode=0660` 建立，属组是控制服务账号的主组，所以控制服务能连，其他非 root 用户连不上。

```mermaid
flowchart TD
    控制服务["控制服务<br/>（授权、业务数据、渲染）"] -->|内部通道：unix socket / TCP + 双向 TLS| ADM
    USER["本机非 root 用户<br/>airctl …"] -->|ctl.sock，SO_PEERCRED 识别账号| 控制服务
    ROOT["本机 root<br/>airctl …（机器侧请求、应急）"] -->|api.sock（0660 root:控制服务主组），SO_PEERCRED uid 0| ADM
    ADM["L5 内部通道准入<br/>internal/daemon"] --> DSP["L4.2 分派 app/dispatch<br/>解码 · 机器安全底线 · 幂等键"]
    DSP --> EL["exec_log（app/audit）<br/>先写后执行，哈希链；写不进就拒绝"]
    EL --> OP["L4.1 模块<br/>app/plan（plan 执行器）· app/journal（operations）<br/>app/owned · app/event + app/outbox（events）<br/>app/monitor（fs_items、fs_scans）"]
    OP --> SPI["L2 SPI 接口<br/>internal/spi"]
    SPI --> HOST["L3b 默认实现 host/*<br/>（或测试替身 testkit/hostfake）"]
    HOST --> PRIM["L3a 原语<br/>execx · fsx · dbusx · inotify · procfs …"]
    PRIM --> M["机器<br/>systemd · /etc · /aircreach · passwd"]
```

| 层 | 包 | 职责 | 可以 import |
|---|---|---|---|
| L0 | `internal/api`、`internal/fault`、`internal/validate` 等 | 内部通道线协议（意图、结果、错误码）、错误种类、输入规则 | 标准库（`validate` 还有 `fault`） |
| L1 | `internal/domain/*` | 纯规则：`domain/machine`（owned 对象、摘要、机器安全底线）、`domain/layout`（路径与模式）、`domain/access`（调用方）等 | L0 |
| L2 | `internal/spi` | **SPI**：机器原语的接口和数据类型 | `fault`、`primitive/*` |
| L2 | `internal/port` | 8 张表的仓库接口与 `Store` | `domain/*`、L0 |
| L3a | `internal/primitive/*` | 内核和总线的最薄封装；`primitive/clock`、`primitive/ids` 是时钟和随机源 | `fault` |
| L3b | `internal/host/*` | SPI 的默认实现 | `spi`、`primitive/*`、`fault`、`validate` |
| L3b | `internal/adapter/sqlite`、`internal/adapter/snapshot` | 8 张表；本地安装与回滚用的快照 | `port`、`domain/*`、`primitive/*`、`fault` |
| L4.0 | `app/module`、`app/journal`、`app/event` | 模块共享的调用约定、operations 状态机、事件流 | `port`、`spi`、`primitive/*`、`fault` |
| L4.1 | `app/plan`、`app/owned`、`app/audit`、`app/outbox`、`app/monitor`、`app/observe`、`app/registry`、`app/sshd`、`app/system`、`app/linkca`、`app/install` | 意图执行、记账、只读请求、后台循环 | `api`、`domain/*`、`port`、`spi`、`primitive/clock`、`primitive/ids`、`fault` |
| L4.2 | `app/dispatch` | 解码 → 底线检查 → exec_log 意图 → 模块 → exec_log 结果 | 同上 + L4.1 |
| L4.3 | `app/wiring` | 组装、启动恢复、后台循环 | `app/*` |
| L5 | `internal/daemon` | 监听、内部通道准入、帧 | `api`、`app/dispatch`、`app/wiring`、准入用到的原语 |
| — | `cmd/airctl` | 组合根：选定每个 SPI 槽位的实现 | 全部 |

层表在 `internal/archtest/layers.go`，`TestLayerTable` 和 `TestRepositoryFollowsArchitecture` 检查。

---

## 2. SPI 的边界

### 2.1 什么能进 SPI

只有“对机器做一件事”或“读机器的一项状态”。判断标准：这个动作在没有 AirCreach 的机器上也说得通，换一个产品也会这么叫。

### 2.2 什么不能进 SPI

- 业务概念：控制台账号、角色、权限、会话、令牌、业务单点登录与 OIDC、审计、通知、审批、策略、租户、站点（网关意义上的）。
- 调用方身份：SPI 方法不收调用方，也不知道请求来自控制服务还是本机 root。
- 记账：SPI 不写 `exec_log`、`operations`、`owned`、`events`，也不 import 存储。
- 领域规则：SPI 不 import `domain/*`。实现需要的领域规则由组合根注入（第 4 节），例如 `host/systemd` 的底座 unit 渲染与识别、`host/sshd` 的 drop-in 文件名。
- 渲染：SPI 收到的永远是渲染好的字节，例如 drop-in 全文，不收业务 spec。

### 2.3 用什么机制保证

archtest（`internal/archtest`）的规则，每条在 `testdata/bad` 有反例、在 `testdata/good` 有正例（`TestCheckerCatchesViolations`、`TestCheckerAllowsPermitted`）：

1. **`spi-imports`**：`internal/spi` 只 import `internal/fault` 和 `internal/primitive/*`；层表另外限定 `internal/host/*` 只 import `spi`、`primitive/*`、`fault` 和 `validate`。
2. **`spi-neutral`**：`internal/spi` 声明的名字（类型、字段、方法、函数、常量、变量）不得含业务词：`Service`、`Gateway`、`Secret`、`Policy`、`Role`、`Grant`、`Site`、`Cert`、`Notif`、`Audit`、`Monitor`、`Finding`、`Spec`、`Revision`、`Session`、`Identity`、`Tenant`、`Airctl`、`Business`、`Sentinel`。
3. **`spi-callers`**：只有组合根 `cmd`、测试世界 `internal/testkit/world`、验收测试 `test` 和 `host` 包自己的测试能 import `internal/host/*`；其余代码只经 `internal/spi` 的接口用机器。
4. **`creds-open`**：`Creds.Open` 只能在内部通道 CA（`app/linkca`）、证书落位（`app/placement`）、长任务（`app/task`）、`host/creds` 与 `testkit/hostfake` 里调用。
5. **评审口径**：要往 SPI 加原语时，先回答 2.1 的判断标准；答不上来就放到控制服务。

### 2.4 错误语义

错误统一用 `fault` 种类，SPI 不定义自己的错误码；分派把种类映射成 `AIR-*` 码（`internal/api/wire.go`）：

| 种类 | 含义 | 错误码 |
|---|---|---|
| `Invalid` | 参数不合法（相对路径、非法 unit 名） | `AIR-INVALID` |
| `SafetyCheck` | 路径不在允许的根下、路径上有符号链接、属主或模式比规则宽 | `AIR-SAFETY-CHECK` |
| `NotFound` | 对象不存在 | `AIR-NOT-FOUND` |
| `Conflict` | 前置条件不满足：现有内容与期望不符，或对象已存在且不归 AirCreach 管 | `AIR-CONFLICT` |
| `ServiceFailed` | systemd 作业失败或超时 | `AIR-SERVICE-FAILED` |
| `CommandFailed` | 外部程序非零退出或超时 | `AIR-COMMAND-FAILED` |
| `Unsupported` | 这个实现或对象现在不提供该原语（例如 unit 没有 ExecReload= 时的 reload、停着的服务没有资源计数） | `AIR-UNSUPPORTED` |
| 不带种类 | 内部错误 | `AIR-INTERNAL` |

---

## 3. SPI 原语清单

SPI 实现一律不碰数据库；“记账”说明 SPI 之上的模块为这个原语写哪些表。外部程序由实现经 `primitive/execx` 按固定 argv 执行（`os/exec` 只在 `execx` 里，archtest `exec` 规则），SPI 里没有通用的执行接口。

| 接口（`internal/spi`） | 方法 | 默认实现 | 记账 |
|---|---|---|---|
| `Files` | `ReadFile`、`Stat`、`WriteFile`、`CreateExcl`、`OpenCreate`、`Rename`、`SetOwnerMode`、`Remove`、`RemoveEmptyDir`、`RemoveTree`、`EnsureDir`、`Exists`、`List`、`Symlink`、`Lstat`、`AssertSealedChain`、`AssertSealedTree`：原子写，带属主和模式，路径上不跟随符号链接，只改允许的根 | `host/files` | 写和删前模块先记撤销步骤（operations），提交时更新 owned |
| `Dropped` | `ReadKeys`、`WriteKeys`、`Tar`：降权到目标用户读写 authorized_keys、打包服务目录 | `host/useras` | `ssh.keys.*` 记撤销步骤；`service.backup` 只读 |
| `Units` = `UnitControl` + `UnitObserver` + `TransientRunner` | 经 D-Bus 启停、重启、重新加载（`Reload`）、启用、禁用、`DaemonReload`、查状态（含 `CanReload`、`LoadError` 与资源计数）、列出、监视；`RunTransient` 跑完一个临时单元、`StartTransient` 起一个长期运行的临时单元（进程交接回滚时拉起原进程） | `host/systemd` | 由用到它的执行器记撤销步骤 |
| `UnitFiles` | `Dir`、`DropInPath`、`Read`、`Write`、`Remove`、`Verify`、`Logs(unit, LogQuery)`：airctl 的 drop-in 与底座 unit；日志按游标、起始时间或末尾行数读（`journalctl -o json`，有行数与字节上限） | `host/systemd` | 撤销步骤 + owned |
| `Backends` / `Backend`（+ 可选 `Stats`、`Watcher`、`Starter`、`DockerInventory`） | `For(kind)`、`All`；`Observer` 部分（`Kind`、`Observe(Ref)` 原生状态，`Observers` 是只读视图，监控只拿到它）加 `Probe`（运行时状态）、`Describe`（每个动作与读取现在能不能做、为什么不能）、`Discover`（可收养的对象）、`Logs`、`Act(Ref, Action)`；`spi.Inverse` 给出动作的撤销动作；可选：`Stats` 采样，`Watch` 变化提示（通道在订阅结束时关闭），`Start`/`Stop` 启停运行时自己的引擎，`Images`/`Networks`/`Volumes`；集合是 `spi.BackendSet` | `host/systemd`（`systemd`）、`host/docker`（`docker`，`Act` 只做 start/stop/restart，reload 与 enable/disable 不支持；容器不在时 `Observe` 按名字查，名字下现在是别的对象就在 `Observation.Replaced` 给出它的 ID）、`host/kube`（`kube`，集群 REST API；`Act` 只做 start/stop/restart，DaemonSet 没有副本数，start/stop 不支持） | `Act` 由 `service.*` 生命周期执行器先记撤销步骤再调用；`Start` 由 `runtime.start` 执行器记撤销步骤（停止）后调用；其余只读 |
| `Extension`（`Backend` 的可选部分） | `ExtRead`、`ExtUndoOf`、`ExtAct`（返回换上的对象 `*Ref`）、`ExtUndo`、`ExtDone`、`ExtLong`（长任务，带进度回调与凭据）：运行时专有操作按名字实现，名字与类型由 `api.Extensions` 声明（modules.md §1.9），`r *Ref` 为空表示运行时作用域 | `host/docker`（pause/unpause/kill/top/logs.export/logs.clear/remove/purge/recreate/create；df、image.pull/tag/remove/prune）、`host/kube`（scale、rollout.undo；pods、related、hpa、history） | 写由 `service.ext` 执行器先记 `ExtUndoOf` 再 `ExtAct`；长任务由 `app/task` 跑，终态结果落盘于 `task_outcomes` 表（唯一真相源），日志在 `<root>/.airctl/data/host/tasks/` |
| `Processes`、`Ports`、`Signaler` | `Process`、`Listeners`、`All`（带 PPID、start、存活时间、comm、cgroup）、`Paths`、`Snapshot`（argv、cwd、fd 1/2、环境变量名）、`Environ`（只在主机代理内、核对 start）；`Listening`；`Stop`（pidfd，按 PID+start，SIGTERM 后 SIGKILL） | `host/proc`（`primitive/procfs`、`primitive/pidfd`） | 只读；`Stop` 由 `process.stop` 先记撤销再调用 |
| `Accounts` = `Directory` + `UserAdmin` + `GroupAdmin` + `Sudoers` | 查 passwd 和 group，建删主机用户和组，改 shell，增减组成员，写删 sudoers drop-in | `host/passwd` | 撤销步骤 + owned |
| `Creds` | `Encrypt`、`Check`、`Open`、`KeyMode`：systemd-creds，明文只走 stdin 和 stdout | `host/creds` | 密文文件经 `Files` 记 |
| `Sshd` | `DropInPath`、`Test`、`Effective`：sshd 片段位置、`sshd -t`、生效配置 | `host/sshd` | 片段经 `Files` 记；重新加载经 `Units` |
| `KeyGen` | `Generate`：生成密钥对，私钥不出 root 目录 | `host/sshkeygen` | `ssh.keys.generate` 记撤销步骤 |
| `TreeWatcher`、`TreeScanner` | `Watch`；`Items`、`Walk`、`Lstat`：监视和有界遍历目录树 | `host/fswatch` | `fs_items`、`fs_scans`（`app/monitor`） |
| `Packages` | `Installed` | `host/packages` | 只读；安装经 `Units.RunTransient` |
| `HostMetricsSampler`、`HostTelemetryProber`、`HostProcessTop` | 多频主机指标流采样（static/fast/slow/cap 经 `state.host.telemetry` 扇出推送给控制服务）、P2 硬件与运行时能力探测、按需 Top N 进程采样（`state.host.top`）；控制服务进程不直接触碰 `/proc`、sysfs、D-Bus 或 docker.sock | `host/metrics`、`host/metrics/probes`（复用 `spi.UnitObserver` 与配置的 Docker socket） | 只读 |
| `Anchor` | `Write(AnchorRecord)`：把 exec_log 链头写进 journald | `host/journald` | — |

接口的完整签名和注释在 `internal/spi` 的源码里（`go doc ./internal/spi`）。

---

## 4. 默认实现 `host`

### 4.1 为什么叫 host

它就是“这台机器本身”。名字不带产品名，也不带 systemd 这类技术名，技术名只出现在子包上（例如 `host/systemd`）。

### 4.2 包一览

| 包 | 实现 | 说明 |
|---|---|---|
| `host/files` | `Files` | 允许修改的根由组合根按配置给 |
| `host/useras` | `Dropped` | `__privdrop` 子进程入口 |
| `host/systemd` | `Units`、`UnitFiles`、systemd 后端 | D-Bus 客户端、unit 文件与 drop-in、`systemd-analyze verify`；底座 unit 的渲染和识别由组合根注入；后端的 `Protected`（airctl 自己的 unit）在候选里标为不可收养 |
| `host/proc` | `Processes`、`Ports`、`Signaler` | |
| `host/passwd` | `Accounts` | |
| `host/creds` | `Creds` | |
| `host/sshd` | `Sshd` | drop-in 文件名由组合根注入 |
| `host/fswatch` | `TreeWatch`、`TreeScan` | |
| `host/docker` | docker 后端 | Docker Engine API（基于 `primitive/unixhttp` 拨号 unix socket），包含版本协商、四态探测、日志多路复用帧、一次性 stats、容器/Compose 观测、`/events` 订阅与扩展操作；禁止 import `execx` |
| `host/kube` | kube 后端 | 集群 REST API（HTTPS，用集群管理员 kubeconfig）；工作负载观测、`Watch` 订阅、日志与 kube 扩展操作 |
| `host/nftables` | `Firewall` | 基于 `nft` 固定参数执行的主机防火墙只读/受控规则管理 |
| `host/packages` | `Packages` | |
| `host/journald` | `Anchor` | 锚的是 `exec_log` |
| `host/sshkeygen` | 密钥对生成 | `ssh.keys.generate` 执行器用；私钥不出 root 目录 |

`host` 只依赖 `spi`、`primitive/*`、`fault` 和 L0 `validate`；服务后端的集合是 `spi.BackendSet`。时钟和随机源（`primitive/clock`、`primitive/ids`）不是机器操作，不在 SPI 里。测试替身是 `testkit/hostfake`，和 `host` 跑同一套 `spi/spitest`。

---

## 5. 替换点和约束

### 5.1 替换发生在哪里

1. **编译时组装**：`cmd/airctl` 是唯一构造 SPI 实现并填进 `app/wiring.Deps` 的地方。要换一个实现，就是在组合根里换一个构造函数再编译。
2. **服务后端按登记选择**：每个登记服务记着运行时对象引用 `ref`（`{kind, systemd:{unit}}` 或 `{kind, docker:{name, id, project}}`），`spi.Backends.For(kind)` 只从编译进二进制的 `spi.BackendSet` 里取，名字不存在就报错。原生状态到统一相位（absent/stopped/starting/running/degraded/paused/stopping/failed/unknown）的映射是纯函数 `internal/domain/machine/phase.go`，由主机代理的 app 层套用，SPI 不 import domain。
3. **不支持运行时加载**：不读插件目录，不用 Go plugin，不 dlopen。

### 5.2 硬约束

- **控制服务不能把代码送进主机代理。** 内部通道上只有数据：机器意图和渲染好的内容。没有任何意图能让主机代理装、加载或执行控制服务送来的程序。渲染好的 unit 里写的 ExecStart 也要过机器安全底线（7.3）。
- **换掉的实现也要记账。** `exec_log`、`operations`、`owned` 由 SPI 之上的分派和模块写，实现方接触不到也绕不过去；`spi-callers` 保证只有组合根和测试能选实现。
- **原子写和权限检查是同一套。** 路径根、不跟随符号链接、属主和模式的规则在 `domain/machine` 与 `domain/layout`，模块调用 `Files`、`UnitFiles`、`Dropped` 之前先查；实现内部再用 `primitive/fsx` 保证。
- **测试替身也是一种实现。** `testkit/hostfake` 和 `host` 跑同一套 `spi/spitest`（`Files`、`UnitFiles`、`TreeScanner`）；`host/systemd` 写 root 所有的文件，它的契约测试带 `harness` 构建标签，在 harness 里以 root 跑。

---

## 6. SPI 和 10 张表

### 6.1 谁写哪张表

| 表 | 写它的 | SPI 碰不碰 |
|---|---|---|
| `meta` | `app/wiring`（库结构标识、机器 ID、内部通道 CA 的公开证书指纹） | 不碰 |
| `operations` | `app/journal`：每个改动先写计划，每个副作用之前先写撤销步骤，最后提交或回滚；启动时恢复没完成的 | 不碰 |
| `owned` | `app/owned`，和 `operations` 的提交在同一个事务里；后台比较实际内容，写偏差状态 | 不碰 |
| `services` | `app/plan` 的 `service.register`、`service.forget`：名字、运行时对象引用 `ref`（运行时 kind 与 unit）、收编还是自管、生效的版本号；`app/registry` 读 | 不碰 |
| `exec_log` | `app/dispatch` 调 `app/audit`：执行前写意图，写不进就拒绝；执行后写结果；带哈希链，链头定期经 `Anchor` 写进 journald | 不碰 |
| `events` | `app/event` 记录、`app/outbox` 交给控制服务：操作提交、unit 状态变化、owned 偏差、扫描发现的变化；控制服务带游标来取，确认后游标前移 | 不碰 |
| `fs_items`、`fs_scans` | `app/monitor`，数据来自 `TreeWatcher`、`TreeScanner`、`Observers`（实现了 `PathReporter` 的观察器报告的挂载） | 不碰 |
| `task_outcomes` | `app/task`：长任务终态结果（唯一真相源，无磁盘 `end` 文件回退） | 不碰 |
| `outbox` | `app/outbox`：经 `internal/primitive/outbox` 管理的事务性异步发件箱中继记录 | 不碰 |

### 6.2 每个原语对应的表

| 原语 | exec_log | operations | owned | events |
|---|---|---|---|---|
| `Files` 写、删 | 是（属于哪个意图） | 是（备份旧内容） | 是 | 提交后 `plan.applied` |
| `Dropped.WriteKeys` | 是 | 是 | 否 | 提交后 `plan.applied` |
| `Units` 启停、重启 | 是 | 是 | 否 | unit 状态变化（`unit.state_changed`、`unit.job_finished`） |
| `UnitFiles.Write`、`UnitFiles.Remove` | 是 | 是 | 是 | 提交后 `plan.applied` |
| `Accounts` 写方法 | 是 | 是 | 是 | 提交后 `plan.applied` |
| `Creds.Encrypt` | 是（不记明文） | 否（密文文件经 `Files`） | 否 | 否 |
| `TreeWatcher`、`TreeScanner`、`Watcher` | 否（后台循环，不是请求） | 否 | 否 | 是（变化） |
| 只读原语（`Status`、`Directory`、`Processes`、`Ports`） | 是（先记意图；写不进就拒绝，回 `AIR-INTERNAL`） | 否 | 否 | 否 |

### 6.3 一个请求的完整路径

```mermaid
sequenceDiagram
    participant C as 控制服务
    participant A as 内部通道准入
    participant D as 分派
    participant X as exec_log
    participant H as plan 执行器
    participant O as operations / owned
    participant S as SPI 实现
    C->>C: 审计 intent（写不进 → 拒绝）
    C->>A: plan（幂等键 + 一组意图）
    A->>D: Caller = control-service
    D->>D: 严格解码、机器安全底线（逐个意图）
    D->>X: 意图（写不进 → AIR-INTERNAL，什么都不做）
    D->>H: 执行 plan
    H->>O: Begin（同一事务里查幂等键：已有就直接返回那次的结果）
    loop 每个意图
        H->>O: 撤销步骤（先记下，例如备份旧 drop-in）
        H->>S: UnitFiles.Write、Units.Restart …
    end
    H->>O: Commit + 更新 owned、services（同一事务）
    H-->>D: 结果
    D->>X: 结果（引用意图的 seq）
    D-->>C: 回复（op_id、状态、exec_log seq）
    C->>C: 提交业务数据 + 审计 result
```

崩溃时：
- 主机代理中途停止：`operations` 里没完成的 plan 在启动时按撤销步骤整组回滚（或由恢复器确认已经完成后提交）；`exec_log` 里只有意图、没有结果的记录在恢复之后补一条“主机代理在结果写入前停止”的结果；控制服务从 `events` 里看到恢复事件。
- 控制服务在发出 plan 之后、提交自己的数据之前停止：它的审计里留着只有 intent 的记录。重启后它对每条这样的记录用幂等键调 `plan.query`：已提交就补提交业务数据并写 result；已回滚或从未到达主机代理（`AIR-NOT-FOUND`）就写失败的 result，业务数据不动。
  - 补提交靠 ctl.db 的 `plan_pending`：同时改业务数据的请求，先把要提交的业务变更（按模块自己的编码）写成一行 pending（键是请求 ID），再发 plan（控制服务的 `control/app/machine` 里的 `Planner.Change`）；plan 提交后，模块的 Finisher 在一个事务里提交业务变更并删掉这一行；plan 回滚就删掉这一行；内部通道出错、不知道 plan 是否执行时保留，交给重启后的 Settle。
  - Settle 对每个悬空请求：plan 已提交且有 pending，调该模块的 Finisher 补提交，审计 result 为 ok 并带 `exec_seq`；已回滚或没到达，删掉 pending，result 为 `AIR-INTERRUPTED`。补提交幂等：Finisher 在同一事务里删 pending，result 写过的请求不再处理，Settle 执行多少次结果都一样（`TestSettlePendingIdempotent`）。
  - 控制服务的崩溃点有三个：`ctl.plan:before`（pending 已写、plan 未发）、`ctl.plan:after`（plan 已提交、Finisher 未调）、`ctl.plan:commit`（plan 已提交、业务数据未写）。harness 对 `sshd.set`、`reconcile.apply`、`reconcile.correct`、`service.desired_state.set`、`service.install`（多步 plan）和密钥轮换重投递（控制服务内部请求 `service.redeliver`）验证：重启后 before 为 `AIR-INTERRUPTED`、业务数据和机器都没变；after/commit 为 ok 带 `exec_seq`、业务数据被补写一次、机器状态与之一致（`TestCR_CTLSettlesInterrupted`、`TestCR_CTLFinishesPendingAtCommit`、`TestCR_CTLInstallCrash`、`TestCR_CTLRedeliverCrash`）。网关编排另有两个崩溃点：`ctl.gateway:placed`（证书已落位、网关未加载）与 `ctl.gateway:loaded`（已加载并通过健康检查、ctl.db 未记录）；重启后 gateway.apply 结算为 `AIR-INTERRUPTED`，放置循环收敛到 ctl.db 记录的生效配置并清掉多余的落位文件（`TestCR_CTLGatewayConverges`）。
- 主机代理的崩溃覆盖按意图：plan 执行器登记的每种意图在 `TestCR_CrashRecoveryEveryWriteOp` 里都有 planned/prepared/applied 三阶段用例，完整性检查读 `wiring.App.Intents`，缺一种即失败；`service.start`/`service.restart` 之后服务不是 running/starting 时整组回滚（含之前写的 drop-in）由 `TestCR_PlanStartCheckRollsBack` 覆盖。

---

## 7. 控制服务和主机代理之间的请求格式

### 7.1 plan：一组意图，整组原子执行

控制服务把一次业务修改渲染成一个 plan，经内部通道操作 `plan.apply` 发给主机代理：

```json
{
  "request_id": "20261212T074000-9f3a…",
  "idempotency_key": "ctl:20261212T074000-9f3a…",
  "subject": "web-api",
  "revision": 42,
  "steps": [
    {"intent": "unit.dropin.apply", "target": "web-api.service", "expect": "", "payload": {"content": "[Service]\nUser=web\n…"}},
    {"intent": "service.restart", "target": "web-api"}
  ]
}
```

- **整组原子。** 主机代理把整个 plan 当成一个 journal 操作执行：逐个意图先记撤销步骤再动机器；任何一步失败，按撤销步骤倒序把已做的全部撤回，整个 plan 回滚。补偿逻辑只在主机代理的 journal 里，控制服务不做补偿。细粒度意图（`unit.dropin.apply`、`service.register`、`service.start` 等，见 7.2）只作为 plan 的步骤出现，不单独发送。
- **严格解码。** 未知字段、未知意图、空 plan、超过 64 步、缺 `target` 一律拒绝（`api.DecodeStrict` 后 `Plan.Check`）；每一步的 `payload` 由该意图的处理器再严格解码一次，并过机器安全底线（7.3）。
- **不带账号和角色。** 调用方由内部通道准入认出来，只有 `control-service` 和 `local-root` 两种。`request_id` 是控制服务自己的请求 ID，主机代理原样写进 `exec_log`，两层审计靠它对上。
- **幂等键**：主机代理把键存进 `operations.idem_key`（唯一）。查键和建操作在同一事务里，同一个键重复提交不会再执行，直接返回第一次的操作和状态。`plan.query`（参数只有幂等键）返回这个键对应的操作 ID、状态（`planned` … `committed`、`rolled_back`）和 `exec_seq`：主机代理审计里运行这个 plan 的那次 `plan.apply` 请求的记录 seq（`plan.apply` 的回复同样带它，重复提交同一个键回第一次的 seq）。控制服务把它写进业务请求的授权审计 result，两层审计按它对上。主机代理执行后写审计，取的就是那条记录。没有这个键返回 `AIR-NOT-FOUND`。
- **期望摘要**：每一步对 owned 对象的改动带上控制服务认为的当前摘要（新对象为空），任何一步不符，整个 plan 返回 `AIR-CONFLICT`，什么都不做；这样既避免两个请求互相覆盖，也能发现机器上被人手改过。
- **版本号**：`revision` 是控制服务那边对象（服务 spec 等）的版本号。主机代理只把它存进 `services` 的“当前生效版本号”，不解释它。
- **敏感载荷**：明文只有两种来源。inline 已实现为 `secret.version.seal` 与 `cert.key.import`（站点私钥）：控制服务把值放进 plan，只在内存里，写 `operations`、`exec_log`、控制服务待提交记录和审计哈希之前脱敏（`plan.apply` Sensitive + `Plan.Redacted`），版本文件登记为 owned `cred-file`、只记密文 sha256。带明文的 plan 只在 unix 内部通道上接受：TCP 内部通道（共享密钥或双向 TLS）上控制服务发送前、主机代理分派时都以 `AIR-SAFETY-CHECK` 拒绝。结果不明时控制服务不重发，把业务请求结算为 `interrupted` 由调用方重试。generate（`cred.seal`）由主机代理生成随机值并封存，明文不出主机代理。
- **读不进 plan。** `state.*` 读意图、`events.fetch`/`events.ack`、`link.*` 是单独的内部通道操作，不进 plan。

### 7.2 意图清单（plan 的步骤与单独的内部通道操作）

plan 能带的意图是 `api.Intents`；它与 plan 执行器登记的意图一致由 `TestPlanExecutesEveryIntent` 检查，未知意图一律拒绝。

| 意图 | 作用 |
|---|---|
| `service.register`、`service.forget` | 在 `services` 里登记或删除一个服务的机器事实（种类、来源、运行时对象引用 `ref`、运行身份、程序、监控范围、凭据引用、子目录）；每个登记都要指明 unit，且不能是主机代理或控制服务自己的 unit（`Check` 底线，plan 不会开始）；登记时补建缺失的目录，已有目录不改 |
| `service.backup` | 以登记的运行身份读服务目录，归档到备份目录 |
| `unit.dropin.apply`、`unit.dropin.remove` | 写或删登记服务的 drop-in（需要时写或删底座 unit），先核对 expect 摘要；apply 的底线：unit 属于已登记服务且运行身份一致，例外要求程序链封存、服务目录 root 所有且组/其他不可写，按片段 verify，daemon-reload 后 unit 必须已加载；remove 不带 payload，也不重启：卸载接管的 unit 时，操作者选择是否随后按厂商设置重启（`service.uninstall` 的 `restart`，必填），选了且 unit 在运行，控制服务就在同一计划里接一步 `service.restart`；自管的 unit 先 `service.stop`、`service.disable` 再删 |
| `service.start`、`service.stop`、`service.restart`、`service.reload`、`service.enable`、`service.disable` | target 是登记服务名，不带 payload；expect 是对象身份：systemd 为空，容器为登记的容器 ID（与登记的 `ref` 不符为 `AIR-CONFLICT`，整组回滚：同名容器被重建后计划不会动到新容器）；容器的底线：只有 start（created/exited 时）、stop（running/restarting/paused 时）、restart（running/exited 时），经 Engine API `POST /containers/{id}/start|stop|restart`（304 视为已是目标状态），reload、enable、disable 为 `AIR-UNSUPPORTED`；按登记的 `ref` 选后端，先用 `Describe` 核对对象现在支持该动作（不支持 `AIR-UNSUPPORTED`），再记撤销步骤（`spi.Inverse`：start↔stop、enable↔disable）后 `Act`；start/restart 之后服务不是 running/starting 则整组回滚。restart 与 reload 没有撤销步骤（也不算不可撤销：不改变任何要还原的东西）：整组回滚（包括 applied 阶段崩溃后的回滚）后 unit 保持新进程，不会再重启一次去“还原”。主机代理和控制服务自己的 unit 不能被登记（`service.register` 的底线），所以这些意图碰不到它们 |
| `service.ext` | 扩展的写（modules.md §1.9）。载荷 `api.ExtStep`{runtime, name, params}；服务作用域 target 是登记服务名、expect 是容器 ID（或空），运行时作用域 target 是运行时、无 expect；底线：契约里的写且不是长任务、参数按类型严格解码、对象仍是计划期望的那个、后端 `Describe` 说现在可做（运行时作用域要求运行时 ready）。撤销先记；`final` 不可撤销、必须独占计划，恢复时问 `ExtDone`；换掉对象时登记随之改到新对象（旧登记先记撤销）。`ext.start` 不是计划意图，是只接受控制服务内部通道的 Journaled 请求：先回执，后台跑长任务（`state.ext.task` 读状态与日志）；`state.ext` 是扩展读 |
| `process.stop` | 进程收养交接。target 是接手的服务名（同一计划里先 `service.register`、写底座 unit 与 drop-in、`service.enable`），expect 是 `<pid>:<start>`（start 为 /proc/<pid>/stat 第 22 字段，防 PID 复用），载荷 `{env: [变量名]}`。底线：服务已登记、是 managed 的 systemd 服务；进程仍是 expect 指的那个（否则 `AIR-CONFLICT`）；进程可收养（`machine.ProcessBlocked`：不属于任何 system 服务或容器的 cgroup、不是交互程序、不在 supervisord/runsv/pm2/forever 之下——airctl 自己的进程都在它的 unit 里，碰不到）；进程的 uid 等于服务登记的运行身份（root 只在服务登记为 root 时，这需要 drop-in 底线检查的 run-as 例外）。先记撤销 `plan.process.respawn`（exe+argv、cwd、uid/gid、载荷里变量的值、stdout/stderr 若是文件则追加到原文件），再经 `spi.Signaler`（pidfd：先打开描述符、核对 start 再发信号）对进程和它的子孙发 SIGTERM，10 秒后 SIGKILL。撤销：原进程还在（信号没发出去）就不动，否则 `StartTransient` 以临时 unit `airctl-respawn-<服务>-<pid>.service`（Type=exec）原样拉起 |
| `cred.seal` | 封存一段凭据。target 是 `<owner>/<name>`（每段小写字母、数字、`-`，1..32 个字符），文件由主机代理按布局推出：`<root>/.airctl/secrets/creds/<owner>/<name>.cred`（root 0600，所在目录 0700），不接受任意路径。载荷只有 generate 来源 {generate: {bytes: 16..64}}：主机代理经 `ids.IDs.Secret`（crypto/rand）取随机值，立刻 `systemd-creds encrypt`，用完清零，明文不出主机代理、不进任何记录。expect 为空时文件必须不存在，否则必须等于现有密文的 sha256（换钥用）；先登记撤销（删新建目录、journal 文件备份：恢复旧密文或删除新密文），写后 `Check` 证明能解密；登记为 owned `cred-file`，只记密文摘要 |
| `cert.key.import` | 手工导入站点私钥。target 是证书名（`[a-z][a-z0-9-]{0,26}`），文件由主机代理按布局推出：`<root>/.airctl/secrets/certs/<name>/`（root，目录 0700、文件 0600）。载荷 {key: PEM}（PKCS#8、SEC 1 或 PKCS#1；ECDSA P-256/P-384、RSA ≥2048、Ed25519），带明文：`Plan.CarriesPlaintext`，只在 unix 内部通道上接受，持久化与审计哈希前由 `Plan.Redacted` 去掉；经 `systemd-creds encrypt` 封存为 `next.cred`（写后 `Check`）与 `next.pub`。先登记撤销（删新建目录、该目录每个文件的 journal 备份）；登记 owned `cred-file`，只记密文摘要 |
| `cert.install` | 换上证书链。载荷 {chain: PEM，叶子在前，≤64 KiB；handle}；带 handle 时私钥取自只读请求 `system.cert.keygen`（只接受控制服务内部通道，{name, domains} → {csr, handle, fingerprint}：生成 P-256 私钥只留在主机代理内存，TTL 1 小时、最多 16 条，写一条只含名字与公钥指纹的 journal）暂存的那把，取到即删：handle 不存在（用过、过期、被挤出、主机代理重启）为 `AIR-NOT-FOUND`，属于别的证书名为 `AIR-INVALID`，叶子公钥必须等于它，封存为 `key.cred`（写后 `Check`）并写 `key.pub`、删掉 `next.*`，之后从内存删掉；不是 generated 时expect 为当前 `chain.pem` 的 sha256（空表示没有）。叶子证书的公钥必须等于 `next.pub`（否则 `AIR-INVALID`），然后 `next.cred`/`next.pub` 改名为 `key.cred`/`key.pub`、写 `chain.pem`；撤销恢复全部文件。登记 owned `cred-file`（`key.cred`）与 `cert-file`（`chain.pem`） |
| `cert.remove` | 删除证书目录（不存在为 `AIR-NOT-FOUND`）；撤销恢复全部文件。主机代理不认识网关站点，不做引用检查：控制服务 `cert.delete` 在记录删除的写事务里检查站点引用，以它为准 |
| `secret.version.seal`、`secret.version.remove` | 控制服务的 secret 版本文件。target 是 secret 名（secretref 规则），路径由主机代理按 `secretref.VersionPath(layout.ServiceSecrets(), name, version)` 推出，不接受任意路径；不带 expect。seal 载荷 {version ≥1, value（1..64 KiB）}：文件已存在即冲突；先登记撤销（删文件、删新建的目录）再 `systemd-creds encrypt` 写 0600 密文并解密核对；value 在写 `operations`、审计之前由 `Plan.Redacted` 去掉（`plan.apply` 标为 Sensitive），错误信息不含 value；只在 unix 内部通道上接受（TCP 内部通道 `AIR-SAFETY-CHECK`）；版本文件登记为 owned `cred-file`，只记密文 sha256，remove 让它出账。remove 载荷 {version}：文件不在是空操作；底线检查扫描 unit 目录下所有 `*.d/*.conf`，被任何 drop-in 引用的文件以 `AIR-CONFLICT` 拒绝；删除前把密文存进 journal 备份，撤销按原路径写回，所以可回滚、不需要 Finality |
| `linkca.issue`、`linkca.revoke` | 内部通道 CA 的证书，记录只在 `<root>/.airctl/secrets/linkca/issued.json`。target `remote/<名字>`：issue 载荷是远端主机的证书请求（ECDSA P-256，签名校验通过），签发并吊销同名之前的证书；revoke 不带载荷，吊销当前那张。target `ctl`（只在 `web.channel` 为 tcp 时接受）：只接受 issue 且不得带载荷，吊销当前证书并以主机代理新生成的私钥换发下一张、原子写证书包，经 `Link.Rotate` 与每小时续期互斥；revoke 对 ctl 一律拒绝（单独吊销等于切断控制服务内部通道）。expect 是控制服务看到的当前序列号，不一致为 `AIR-CONFLICT`；先登记撤销（`issued.json`，ctl 另加证书包）再写，回滚恢复到字节一致 |
| `host.user.ensure`、`host.user.remove`、`host.group.ensure`、`host.group.remove`、`host.group.member`、`host.sudoers.put` | 主机用户、组和 sudoers。ensure：不存在就按种类建（建后核对 uid 范围、shell、不在特权组），再按载荷设 shell；member 载荷 {user, present}；sudoers 载荷 {present}，内容由主机代理按固定一行渲染。底线：保留账号、特权组（sudo 除外，且只给普通登录账号）、ops 账号/组、uid 0 一律不动；member 只给普通登录账号（ops 账号可入 sudo 以外的组），别的系统账号一律拒绝（`AIR-SAFETY-CHECK`）；删除 uid<1000 的账号只允许 nologin 且同名主组的服务账号。删除用户（连同家目录）和删除组无法撤销：这类步骤必须独占一个 plan，崩溃恢复时现场核对，账号已不在就前滚提交（`plan.Finality`） |
| `ssh.keys.apply`、`ssh.keys.generate`、`ssh.keys.cleanup` | 用户的 SSH 密钥，以该用户身份读写 authorized_keys，旧内容存备份作撤销。apply 载荷 {add（公钥行）, enable, disable, remove（指纹）}，expect 是读到的 authorized_keys 摘要（空文件为空串），不一致即冲突；改后的有效密钥集合必须恰好等于声明的增删（C5）。generate 载荷 {file, comment}：主机代理生成密钥对，私钥留在 root 的 `<root>/.airctl/secrets/keys/<user>/<file>`（不经内部通道传私钥），公钥加进 authorized_keys；撤销删掉这对文件并还原 authorized_keys。cleanup 删掉该用户生成的私钥目录，不可撤销（独占一个 plan，崩溃恢复时目录已不在就前滚）。底线：合法用户名、非保留用户；执行时再核对 uid≠0、uid≥1000 或运维用户、家目录为绝对路径；generate 的 comment 必须是 `<target>@airctl-<name>`。内部通道只读 `state.authkeys`{user} 返回摘要、条目（指纹、类型、注释、是否停用）与已生成密钥的公钥 |
| `sshd.fragment.apply` | 写 sshd 片段、校验、重新加载 |
| `system.cert.place`、`system.cert.prune` | 不是计划意图，是只接受控制服务内部通道的 Journaled 请求（`app/system`，实现 `app/placement.Placer`，契约见 api.md）。place：目标必须在 `placement.root` 下（`<root>/<name>`，名字规则、规范化比较、拒绝 `..` 与符号链接），证书链叶子公钥等于封存私钥引用的指纹，主机代理自己解封私钥，`.tmp` + fsync + 同目录原子 rename + 目录 fsync，属主是控制服务账号（`web.delegate_user`：落位根在控制服务的运行目录下，网关作为它的子进程读这些文件），目录 0700、文件 0600；明文私钥不离开主机代理。prune：只删 keep 之外的落位文件与残留 `.tmp`。没有网关、加载的概念；主机代理代码里不出现网关程序名（archtest `no-caddy`） |
| `state.*`（只读） | unit 状态、进程、端口、passwd、group、owned 列表与偏差、`fs_items` |
| `events.fetch`、`events.ack` | 取发件箱，确认游标 |
| `link.*` | 内部通道证书签发与吊销（只有 `local-root` 能签发控制服务自己的证书） |

#### 7.2.1 规划（未实现）：文件意图

`file.put`、`file.remove`：写或删一个由 AirCreach 管的文件（服务目录内的配置、证书文件、代理配置）。还没有执行器，`api.Intents` 里没有它们，随第一个使用方一起加入。

### 7.3 渲染在控制服务，底线在主机代理

| | 控制服务渲染（采用） | 主机代理渲染 |
|---|---|---|
| 业务数据位置 | 完整 spec 留在控制服务，符合“主机代理只管机器” | 主机代理要拿到完整 spec，等于把业务模型搬回来 |
| 主机代理体积和攻击面 | 小：只认识机器意图 | 大：要懂服务 spec、凭据交付方式、网关站点等 |
| 安全 | 控制服务被攻破时可能送来恶意的渲染结果，所以主机代理必须有一条不依赖业务的安全底线 | 主机代理自己渲染，但控制服务照样能送恶意 spec，底线一样少不了 |
| 改业务规则 | 只改控制服务 | 两边都要改 |
| 校验 | 主机代理按白名单解析渲染结果 | 主机代理渲染时顺手校验 |

**控制服务渲染，主机代理守底线。** 底线写在 `domain/machine`，内容固定，不随业务变：
- drop-in 只允许白名单里的指令；`User=root`、`User=0` 或留空（等于 root）、去掉加固项、`PrivilegeEscalation` 一类指令一律拒绝，除非这个服务在主机代理配置里列为特权服务（`<root>/.airctl/etc/config.json` 的 `privileged_services`，只有 root 改得了）；
- ExecStart 的程序必须在服务自己的目录下，或者在系统目录（`/usr`、`/bin`）里；
- 文件路径必须在允许的根下，属主和模式不宽于规则；
- sshd 片段只允许白名单选项；
- 主机用户不能是 uid 0，也不能是系统保留账号。

这样，即使控制服务被攻破，最坏也只能在底线以内改服务，拿不到 root。

底线的实现：sshd 片段（`sshdconf.CheckDropIn`，允许表与控制服务渲染共用 L0 `internal/sshdconf`）；unit drop-in（`domain/machine.CheckDropIn`，执行器 `app/plan.DropIns`）：只写 `.service`、受保护 unit 不写、白名单指令、`User=` 非 root、加固项必须在且不放宽（`NoNewPrivileges` 可为 `no`）、`CapabilityBoundingSet=` 与 `SupplementaryGroups=` 必须置空、恰好一条 ExecStart 且程序在受管根或 `/usr`、`/bin` 下、不允许 `+`/`!` 等前缀。特权服务例外（`privileged_services`）：只放开"可以用 root 身份运行"——注册时 `service.register` 对列出的服务登记 root:root 豁免 `CheckRunAs`，drop-in 可写 `User=root`/`Group=root`（`Run` 按该 unit 的注册服务名权威判定，`Check` 按 unit 名预检）；白名单、加固项、ExecStart 位置、程序链封存、服务目录 root 所有且组/他人不可写全部照旧（root 身份本身就是例外，必过这两道检查）。`<root>/.airctl/etc/config.json` 必须是 root:root 且组和他人无任何权限，否则主机代理拒绝启动（`install.LoadConfig`）。

---

### 7.4 账号请求的转发：`StreamDescribe`、本机 `state.target` 与 `acting`

授权全部在 Hub 的 `Decide` 判定；主机代理只认两种调用方：经内部通道认证的控制服务（`control-service`）和本机 root（`local-root`），不认具体账号。本地与远端的差别只在描述：

1. **取事实**：本机 daemon 操作，控制服务发 `state.target`（`{op, params}`，请求带 `acting` 说明为哪个账号问），主机代理用该操作的资源加载器读出策略要的事实（资源种类、名字、属主、修订号）原样返回，不做判断。只有控制服务内部通道能调用；这一问本身记一条审计（规则 `builtin/control-service`）。远端节点本地操作走 Hub 打开的节点隧道 `StreamDescribe`（`0x06`），Spoke 的 `DescribeLocal` 只返回事实，不含授权分类、不授权。控制面操作在目标节点进程内装载。
2. **判定并执行**：Hub `Decide` 基于同一 PDP Snapshot 得出决定（`Decision{Allow, Fields, ...}`）及必要的跟进授权（show / apply / adopt）。本机目标把原请求转发给本机主机代理，请求带 `acting{account, uid, host, via, grant{rule, reason, fields, revision}}`。远端目标经隧道送 `Acting.Control`；Spoke `Execute` 校验 `allow=true`，重装本地资源并盖回判定时 revision，再走控制面 handler 或把 Control 转成 daemon `Grant` 后转发。主机代理只检查连接是控制服务内部通道，不持有也不解释 `scope`；读操作的字段裁剪统一由控制面 PEP 依据 `Decision.Fields` 完成，写操作把目标当前修订号和 `grant.revision` 比较，不一致回 `AIR-CONFLICT`（取事实到执行之间目标被改过）。主机代理的审计记下账号和 `ctl:<规则>`，exec_log 记下账号的 uid。账号授权审计只在 Hub。

3. **操作元数据表**：daemon 操作的正交授权元数据（`OpMeta{mode, owner_relation, explicit_only}`）由 `tools/apigen` 从 daemon 操作表与分派器自有内部操作（`state.target`）同源生成并写入 `api.Ops[op].Meta`（`internal/api/opmeta_gen.go`）。控制面授权与装配只读控制面 op 表和契约静态表，不向任何节点的 daemon 询问元数据。

`state.target` 不进主机代理的操作表（`docs/spec/api.md` 的主机代理操作表也不列），由分派器直接处理，仅返回目标资源事实，不返回 `OpMeta`。只由控制服务自己或本机 root 发的内部通道操作（`mode` 为 `internal`，如 `plan.apply`）也不能经转发执行，控制服务的授权对任何账号都拒绝它；它没有确认档（确认已在控制服务的业务操作上完成）。主机代理自己的写操作的确认档由操作表 `api.Ops` 的 `Spec.Confirm` 导出，确认档和只读模式都在控制服务检查（主机代理不检查）：已登录账号经网页渠道（`via` 为 `web`）的写操作要带确认串；入口的匿名表单（登录、退出）不要求。主机代理连不上时控制服务回 `AIR-UNAVAILABLE`（HTTP 503）。

### 7.5 内部通道只读 `state.service`：服务的机器事实

`state.service`（类别 `internal`，只读）按名字（不给则全部已登记的服务）返回主机代理看到的机器事实，供控制服务的 reconcile 比较：

- 每个服务：`runtime`、`ref`、统一相位 `phase` 与原因 `reason`、是否存在、原生状态 `native.systemd`（`load_state/load_error/active_state/sub_state/unit_file_state`、ExecStart、`user/group`、主进程等）、`capabilities`（每个动作与读取现在能否做，已按相位收紧）、主进程及其 uid/gid、unit 的 drop-in 列表、磁盘上 airctl 产物的摘要；读失败的服务带 `error`，不拖垮整次读取；
- 主机：监听中的 TCP 端口及持有进程，运行中的容器。
- 容器不在而同名下有别的容器时带 `replaced`（现在那个对象的 ID），reconcile 据此报身份漂移。

它**只返回机器事实**：不带期望运行态、策略、监控意图、批准、spec、修订号、来源等任何业务字段（world 测试 `TestStateServiceNoBusinessFields` 按字段名和 JSON 名检查）。只登记过的服务可读，未知名字回 `AIR-NOT-FOUND`。

`state.object`（`internal`，只读）读一个**还没登记**的运行时对象（参数 `ref`）：相位与原因、是否存在、`replaced`、原生状态、能力。控制服务在登记或收养容器之前用它取重启策略、当前相位与能力预览；它也只给机器事实。

`state.process`（`internal`，只读）读一个进程（参数 `process{pid,start}`，start 为 0 表示现在用这个 PID 的进程；`env` 为要取值的变量名）：快照（账号、exe、argv、cwd、存活秒数、子孙、子孙树监听的端口、stdout/stderr 指向、环境变量名）、不可收养的原因，以及只针对所问变量的值。`state.candidates` 另列可收养的进程树（`source=process`，`machine.ProcessCandidates`：可收养且运行满 60 秒、父进程本身不可收养的进程为树根，托管器之下的列出但标 blocked），环境变量值从不出现在候选里。
