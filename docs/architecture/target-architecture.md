# airctl 目标架构与重构计划（分析 + 规划，2026-12-11）

> **⚠ 已被取代（2026-12-11）**：本文的目标架构、分层（L1–L4 + 未编号的契约/store/authz）与授权设计已由 **`redesign-v2.md`**（及 `redesign-v2-modules.md`、`redesign-v2-schema.md`）取代。v2 不兼容本文的包结构、API v1 与 schema v1。本文只保留为历史分析（Python 版现状、D-Bus 选型、S0–S6 实施记录），**实现以 v2 为准**。


> 范围：只做分析和规划，不含实现代码。基线是分支 `security/privileged-broker`（commit `22842e7`）。
> 证据里的路径都相对仓库根目录；依赖图用 `ast` 扫描 `airctl_pkg/` 全部 import 得到（脚本见附录 A）。
>
> **实施状态（2026-12-11）**：S0–S6 已在本地完成，仓库只剩 Go 代码（Python 代码已删除，第 1 节对 Python 版的分析保留作背景；Python 版文档在 `docs/archive/python/`）。与本计划的差异：旧数据不导入（用户决定，改为 `docs/operations/manual-migration.md` 手动迁移）；S5 缩减为发布物、全新初始化、升级、回滚到上一个 Go 发布物或卸载。S7（服务器切换）未开始。当前结构速览见根目录 `ARCHITECTURE.md`。

## 0. 结论先说

1. **现在的真实形态**：一个 Python CLI，约 1.99 万行，分成 12 个顶层包。CLI 以调用者身份启动，`sudo -u ops` 后在 ops 身份下跑全部业务编排（L3）。需要 root 的每一个原子步骤，经 unix socket 交给 root broker（共 45 个 action）。
   状态分散在四个地方：
   - ops 可写的清单 `inventory/installs.json`；
   - ops 可写的统一日志 `inventory/audit.jsonl`；
   - root 的 broker 状态（批准、组、备份、broker 审计）；
   - 宿主机本身（systemd、/etc、家目录）。
2. **根本问题不是语言，是"谁拥有真相、谁执行用例"没定**：
   - 业务编排在 ops 进程里，权威状态一半在 ops 可写文件里，一半在 root 状态里；
   - root 不能信任清单，于是每个 action 都得重新推导上下文；
   - 多步操作横跨两个进程、两种身份，崩溃后没有任何可恢复的记录。
3. **修正版方向**：把 root broker 升级成"控制面守护进程"（`airctld`）：
   - 它独占状态（一个 root 0600 的 SQLite），并执行全部写用例；
   - CLI 退化成纯展示层的瘦客户端，用一个版本化的 API v1 与守护进程通信；
   - systemd 一律走 D-Bus；
   - 用 Go 一次写成，不做 Go helper + Python 主程序的过渡态；
   - 用全新的黑盒验收测试（真实 systemd + 真实多用户命名空间）当切换闸门。
4. **可行性已在本机验证**：
   - Go 1.27.3 已安装；godbus、go-systemd、modernc sqlite 都能拉取；
   - 纯 Go 静态构建 SQLite 二进制 6.6 MB，WAL 与 CAS 正常；
   - 私有 dbus-daemon 上的假 systemd1 跑通了 StartUnit、JobRemoved 和 PropertiesChanged；
   - 在私有 PID/挂载/网络命名空间里能启动**真实的 systemd 257**（含 system D-Bus），所以 D-Bus 适配器与 socket 激活可以在本机做真实集成测试。这是上一轮列为"测不到"的项。

---

## 1. 现状：真实分层（不是文档里写的分层）

### 1.1 进程与身份

```
调用者(任意 uid) ──connect──▶ /run/airctl/broker.sock ──▶ broker(root, 每连接一个进程, 45 个原子 action)
      │                                  ▲
      └─ sudo -C 4 -u ops airctl … ──────┘  (fd 3 交接；L3 用例全部在 ops 进程里跑)
                │
                ├─ 读写 /aircreach/inventory/installs.json   (ops 可写 — 清单)
                ├─ 追加 /aircreach/inventory/audit.jsonl     (ops 可写 — 统一日志/审计/事件)
                └─ 直接 exec systemctl show / docker / ss / sshd -T …（观测）
```

### 1.2 包级依赖（扫描结果，跨包边）

| 包 | 依赖 |
|---|---|
| `interfaces`（L4） | audit, broker, domain, events, log, platform, services |
| `services`（L3） | broker, **broker.actions**, domain, events, log, platform, plugins, settings |
| `plugins`（L1） | **broker**, domain, platform |
| `platform`（L1） | **broker**, domain, settings |
| `broker.actions`（root） | broker, domain, **platform**, **plugins**, settings |
| `audit` | domain, events, log, settings |
| `events` | domain, log, settings |
| `log` | **audit**, **events**, domain, platform, settings |
| `domain`（L2） | settings |

粗体是违反分层或成环的边。

### 1.3 具体问题清单（附证据）

**A. 缺失的模块**

| # | 缺什么 | 证据 | 后果 |
|---|---|---|---|
| A1 | **状态归属/存储模块**（单一 store） | 四套持久化：`platform/manifest_store.py`（JSON + `platform/locking.py` flock）、`broker/state.py`（root JSON）、`log/infrastructure/unified_log.py`（JSONL hash 链）、`inventory/audit-gaps.jsonl` | 一次操作改几处状态，不可能原子提交 |
| A2 | **操作日志/崩溃恢复**（operation journal） | `services/transaction.py` 的补偿只在内存；进程被杀即丢 | 装服务做到一半崩溃：unit 已写、清单没写，或反过来，没有任何记录可以恢复 |
| A3 | **特权网关（单一端口）** | `broker_client.request` 散落在 `platform/users.py`、`platform/probes/{docker,ssh}_probe.py`、`plugins/{ssh,systemd}.py`、`services/{storage,scaffolder,installer,service_run_as,service_sandbox}.py` | 无法一眼看清哪些用例需要 root；改协议要动 10+ 个文件 |
| A4 | **systemd 适配器（单一模块）** | systemctl 被 6 处直接 exec：`broker/actions/systemd_actions.py`（16 处）、`platform/probes/systemd_probe.py`、`platform/probes/systemd_units_probe.py`、`plugins/systemd.py`、`services/lifecycle.py`、`services/reconciler.py` | 文本解析、超时、错误语义各写各的（这正是 D-Bus 要求要解决的） |
| A5 | **发布/安装/升级模块** | `services/lifecycle.py` 同时做"系统初始化""把自己拷成控制面""装 broker unit""写 sudoers" | 升级和回滚没有独立的产物与流程 |
| A6 | **API 契约** | broker 协议在 `broker/schema.py`；CLI↔用例之间没有契约；`interfaces/api.py` 只是 5 个转发函数 | 第二个入口（HTTP/MCP）没有可依赖的边界 |

**B. 边界不清**

| # | 问题 | 证据 |
|---|---|---|
| B1 | **权威状态放在不可信区域**：清单 ops 可写，root 却要拿它做判断 | `broker/actions/systemd_actions.py:370` 读 `manifest_store.load_manifest`；init 从清单播种托管组（`broker/deploy.py::seed_groups` 只能"收窄"来弥补） |
| B2 | **两条审计**：业务审计（ops 可写、`invoked_by` 来自环境变量）与 broker 审计（root、内核身份） | `audit/`、`log/` 与 `broker/audit.py` |
| B3 | **root 代码 import 非特权代码**，非特权代码又 import root 代码 | `broker/actions/systemd_actions.py` → `plugins.systemd.render_unit`、`platform.manifest_store`；`services/lifecycle.py` → `broker.actions._common.PRIVILEGED_GROUPS`、`broker.state.StateStore` |
| B4 | **授权粒度错位**：broker 只看得到原子 action，看不到用例 | 例如"以 ops 安装服务"在 broker 里是 `fs.ensure_dirs` + `systemd.install_unit` + `systemd.start` 三次独立授权；中间状态任何人都能制造 |
| B5 | **观测走两条路**：有的探针直接 exec（非 root），有的经 broker | `platform/probes/net_probe.py` 有回退路径，`system_actions.net_listeners` 也有一份 |

**C. 层次不分明**

| # | 问题 | 证据 |
|---|---|---|
| C1 | L4 直接依赖 L1/横切包，违反自己写的"L4 只依赖 L3" | `interfaces/cli.py` import `platform.privileges`、`broker.client`、`broker.server`、`events`、`log`、`audit`（33 处 import） |
| C2 | L1 依赖"进程边界"（broker client），而 broker 不在分层模型里 | `platform/users.py` 全部函数只是 `broker_client.request` 的转发 |
| C3 | L2 依赖配置常量；领域里放可变全局注册表 | `domain/context.py` 用 `settings.MANIFEST_NAME` 拼路径；`domain/user.py` 有 `register_auth_plugin` 全局表 |
| C4 | **`log ↔ audit ↔ events` 成环** | `log/services/migration.py` → `audit.domain`、`events.domain`；`audit`、`events` → `log` |
| C5 | services 平铺 30 个文件，没有按业务模块分组 | SSH 相关分散在 9 个文件：`domain/ssh.py`(915 行)、`services/{ssh_keys,ssh_discovery,ssh_migration,sshd_config}.py`、`plugins/ssh.py`、`platform/probes/ssh_probe.py`、`broker/actions/{ssh,sshd}_actions.py` |

**D. 职责重叠与半成品**

| # | 问题 | 证据 |
|---|---|---|
| D1 | 同一件事两份实现 | `systemd_probe.py` 与 `systemd_units_probe.py` 都跑 `systemctl show`；`plugins/systemd.py:31` 与 `systemd_units_probe.py:29` 都跑 `list-unit-files`；docker 列表在 `docker_probe.py` 与 `system_actions.py` 各一份 |
| D2 | 抽象多、落地少 | `reconciler` 只有 dry-run，`--apply` 直接拒绝；`RetryQueue` 定义了没有执行循环；`transaction.requires_new` "只留接口"；事件总线 + 三种投影 + AOP 式审计包装，对单机 CLI 而言过重 |
| D3 | CLI 太胖 | `interfaces/cli.py` 1634 行、64 个函数，包含格式化、交互、审计接线、部分查询逻辑 |
| D4 | 命令面重复 | `user …` 与 `bot …` 六个子命令一一对应；`service list`、`service-list`、`systemd list` 三个列表入口 |

**E. 已经做对、要保留的**

- 身份来自内核（SO_PEERCRED），不信任请求里的任何身份；默认拒绝；每个 action 一条规则。
- 基于 fd 的文件操作、降权写家目录、封死的控制面、带 sticky 的根目录。
- 批准记录绑定规格 sha256；特权身份永远拒绝。
- 外部调用全部用 argv（扫描结果：业务代码里没有 `shell=True`，也没有 `sh -c`）。**原计划阶段 2"消灭 sh"在 Python 里其实已经做完了。**
- 封死检查、hash 链审计、root 命名空间集成测试的思路。

---

## 2. 对原计划的评审

### 2.1 同意的

- 底线：单一事实来源、单一 root 写入口、依赖只向下并用架构测试强制、审计默认开启且独立、不加 docker 组。
- 换语言的理由是结构、严谨、交付一致性，而不是性能。
- argv exec、结构化错误、单文件版本化交付、SQLite 只放 root 能写的位置、CAS revision、按状态机恢复、hash 链审计、schema_version 显式迁移。
- "明确不做"清单全部同意，并补一条：**不做 HTTP 服务端**，直到 API v1 稳定。

### 2.2 有问题的，以及修正

| # | 原计划 | 问题 | 修正 |
|---|---|---|---|
| P1 | 阶段 1：先写 Go helper，与 Python 主程序并存 | ① helper 协议 v1 是"原子 action"粒度，本文 B4 已说明这个粒度本身是错的，写完就要推翻；② 两个运行时同时部署，正是"明确不做"里的那一条；③ 要维护两套构建、两套测试 | **不部署过渡态**。Go 版在分支里完整写成；服务器继续跑现在的 Python 版，直到一次性切换 |
| P2 | helper 是"唯一 root 写入口"，用例在非特权侧 | 用例在 ops 侧就意味着权威状态也在 ops 侧（或者每步重新授权）；事务跨进程，做不了原子 | **用例下沉到 root 守护进程**。守护进程 = 唯一 root 写入口 + 唯一状态所有者 + 用例执行者；CLI 只是展示 |
| P3 | 阶段 3："命令形状不变"，同时"不保留兼容" | 二者矛盾：保持旧命令形状就是兼容；而且现有命令面有重复（D4） | 重新定义 **CLI v1 命令规范**：好的形状保留，坏的直接改（合并 `bot` 到 `user --kind bot`，三个列表合成一个），不留别名。命令规范是验收测试的输入 |
| P4 | 阶段 0：把约 514 个测试改写成与语言无关的契约测试 | 数字已过时（现在 937 个）；其中 358 处 `mock.patch` 打在 Python 内部函数上，是白盒单元测试，不可能语言无关 | 新写**黑盒验收测试**：80–150 个场景，从需求、威胁模型（C1–C6、H1–H3、M1–M3、L1）和 CLI v1 规范推导；运行时只依赖二进制、真实 systemd 和真实多用户命名空间。Python 单元测试不移植，作为"行为参考"阅读即可 |
| P5 | 阶段 4：Go 切完之后再把存储换成 SQLite | 先用 JSON 写一遍 Go 的存储，再迁移到 SQLite，是写两次。而且没有 SQLite 的事务，A1/A2（原子提交、操作日志）做不成 | **存储在 Go 的第一天就是 SQLite**。旧数据不导入（2026-12-11 决定：不做兼容），部署时按 `docs/operations/manual-migration.md` 手动迁移 |
| P6 | DB 归 root，ops 只读 | 让 ops 直接读 DB 文件，会把 schema 变成公开接口；DB 里还有 unit 全文（可能含 token） | DB 是 **root 0600**，所有读都走 API。读接口按角色返回（unit 全文只给管理员） |
| P7 | 阶段 0 先测 p95 基线 | 方向对，但现在每次调用的固定开销主要来自 Python 启动加 sudo | 保留，作为参考数据；不作为闸门 |
| P8 | 协议要"显式 root" | broker 已证明请求里**不应该**有 root 字段（根目录来自守护进程自己的配置） | 去掉"显式 root"，改成"服务端配置决定根目录，请求中不得出现" |
| P9 | 没提进程模型 | D-Bus 订阅单元状态变化需要长驻订阅者；现在的 Accept=yes 是每连接一个进程 | 守护进程改为 **socket 激活 + 长驻单进程**（`Accept=no`，`Type=notify`），goroutine 处理并发连接 |
| P10 | 没提 sudo 那一跳 | `sudo -u ops` 只是为了让 L3 以 ops 身份写文件。用例下沉后，这一跳没有用了；而它恰好是 ptrace 窗口这个残留风险的来源 | 推荐 CLI **直接以调用者身份连接** socket，删掉 fd 交接和 closefrom_override。见决定 D3 |

### 2.3 broker 已有的设计如何保留

| 现有设计 | 在新架构中 |
|---|---|
| SO_PEERCRED 身份 | 保留：`internal/daemon/peer`，用 `unix.GetsockoptUcred` |
| socket 激活 | 保留：`sd_listen_fds`（LISTEN_FDS / LISTEN_PID），自己实现，约 30 行 |
| 默认拒绝 + 每操作一条规则 + 启动自检 | 保留：`internal/authz`，规则表、handler 表、schema 表三表一致，启动时校验 |
| 精确 schema | 升级：API v1 的 Go 类型即 schema，JSON 解码时 `DisallowUnknownFields`；另生成 JSON Schema 文档 |
| fd 安全文件系统 | 升级：`openat2(RESOLVE_BENEATH｜RESOLVE_NO_SYMLINKS｜RESOLVE_NO_MAGICLINKS)`，Linux ≥ 5.6。服务器内核需要确认（决定 D6） |
| privdrop | 改法：Go 不能安全 fork，改为**重新 exec 自身**的隐藏子命令，用 `SysProcAttr.Credential` 降权，并加 `Setpgid`、显式 fd 列表 |
| 控制面封死检查、sticky 根目录 | 保留，搬进 `internal/platform/fsx` 与 `internal/release` |
| 批准绑定规格 sha256 | 保留，存进 SQLite 的 `approvals` 表 |
| hash 链审计 | 保留并合并：只剩一条审计，在 SQLite 的 `audit` 表；定期导出 JSONL 并做外部锚定（决定 D7） |
| root 命名空间集成测试 | 升级为验收测试 harness，增加真实 systemd（§4.4） |

---

## 3. 修正版目标架构

### 3.1 进程模型

```
任意用户 ──▶ airctl (CLI, 调用者身份, 无特权)
                 │  API v1: 长度前缀 JSON over unix socket
                 ▼
          /run/airctl/api.sock (0666, systemd socket 激活)
                 │  SO_PEERCRED → Principal
                 ▼
          airctld (root, 长驻, Type=notify, 自带 systemd 沙箱)
          ├─ authz: Principal × Operation → allow/deny（纯函数）
          ├─ app: 用例（每个用例 = 一个 operation，journal 驱动）
          ├─ store: /aircreach/.system/state/airctl.db (root 0600, SQLite WAL)
          └─ platform 适配器: systemd(D-Bus) · fsx(openat2) · accounts · sshd · docker · privdrop(re-exec)
```

- **一个二进制，两个角色**：`airctl` 是客户端；`airctl daemon` 由 systemd 启动。版本相同、发布物相同，没有版本错配。
- 写用例全在守护进程里，客户端没有任何写能力。读用例也走 API（按角色裁剪）。
- 守护进程订阅 `airctl-*` 单元的状态变化（D-Bus 信号），写入 `events` 表；`airctl status --watch` 通过 API 订阅这个流。

### 3.2 分层：每层一句话

| 层 | 一句话职责 | 允许依赖 |
|---|---|---|
| **L4 interface**（`internal/cli`） | 把命令行翻译成 API v1 请求，把响应渲染给人看；没有业务判断 | `api`、`apiclient` |
| **契约**（`internal/api`） | API v1 的请求/响应类型、操作名、错误码，是客户端与守护进程唯一共享的东西 | 只有标准库 |
| **L3.5 daemon**（`internal/daemon`） | 传输、对端身份、限流、把请求分派给用例、在出口统一写审计 | `api`、`authz`、`app`、`store` |
| **L3 app**（`internal/app/<模块>`） | 用例编排：校验、授权上下文、写 journal、调用端口、核对 live、提交 | `domain`、自己定义的端口接口、`journal` |
| **L2 domain**（`internal/domain/<模块>`） | 纯模型与纯规则：spec、unit 渲染、key 解析、sshd 配置解析、校验、plan/diff；不做 I/O，不读配置 | 只有标准库 |
| **L1 platform**（`internal/platform/<适配器>`） | 实现 app 定义的端口；唯一碰操作系统的地方 | `domain`（只用于类型）、第三方驱动 |
| **store**（`internal/store`） | SQLite 实现的状态端口：manifest、approvals、groups、journal、audit、events | `domain`、驱动 |
| **组合根**（`cmd/airctl`） | 读配置，把具体适配器注入 app，启动 cli 或 daemon | 全部 |

依赖规则（用 `go list -deps` 写架构测试强制）：
- `cli` 不能 import `app`、`domain`、`platform`、`store`；
- `domain` 只能 import 标准库；
- `app` 不能 import `platform`、`store`（只依赖自己声明的接口）；
- `platform/*` 之间互不 import；
- 除 `internal/platform/execx` 外，任何包不得 import `os/exec`；
- 任何地方不得出现 `"sh", "-c"` 或 `"bash"`。

### 3.3 Go 包布局草案

```
cmd/airctl/                 main.go：组合根；子命令 daemon 与 __privdrop（隐藏）
internal/api/               v1 类型、Operation 枚举、错误码、JSON Schema 生成
internal/apiclient/         连接 socket、帧编解码、超时；没有业务逻辑
internal/cli/               命令树（标准库 flag + 自写路由，或 cobra，见决定 D8）、渲染、交互确认
internal/daemon/            listener(sd_listen_fds)、peer(SO_PEERCRED)、dispatch、审计出口、sd_notify
internal/authz/             Role{Admin,Self,Anyone}、规则表、自检
internal/app/
  service/                  install/start/stop/restart/remove/adopt/restore/run-as 例外/sandbox 例外/backup
  account/                  user（含 bot 种类）/group/sudo 授权
  sshkey/  sshd/            authorized_keys 增删、轮换；sshd drop-in 与 reload
  observe/                  status/drift/health/events 流
  system/                   健康、事件流、apt 临时单元、控制面自检
internal/journal/           operation 状态机：planned→backed_up→applied→verified→committed / rolled_back
internal/domain/
  service/  unit/  account/  sshkey/  sshd/  manifest/  validate/
internal/store/             sqlite.go、migrations/（嵌入 SQL）、repo 接口实现
internal/platform/
  systemd/                  D-Bus 适配器（§4）
  fsx/                      openat2、sealed chain、原子写
  accounts/                 /etc/passwd|group|shadow 解析；useradd/usermod/gpasswd 走 argv
  sshd/  docker/            sshd -t/-T；docker（argv，或 Engine API socket）
  privdrop/                 re-exec 自身降权执行
  execx/                    唯一的 os/exec 包装：argv、超时、stdin=/dev/null、环境白名单
internal/release/           unit 渲染、安装/升级/回滚（快照）、配置
internal/testkit/           fakebus、fake systemd1、沙箱 fs、fake accounts
test/acceptance/            黑盒场景（Go test 驱动二进制），在 harness 里跑
test/harness/               root 命名空间 + 真实 systemd 的启动脚本
```

### 3.4 状态（SQLite）

| 表 | 内容 |
|---|---|
| `meta` | schema_version、instance_id |
| `services` | spec（JSON 列）、generation、revision（CAS）、origin(managed/external) |
| `service_status` | 最后观测值（与 spec 分开写） |
| `approvals` | run_as / sandbox 例外：spec_digest、批准人 uid、时间、理由 |
| `groups` | airctl 建的组 |
| `ssh_keys` | 托管密钥：用户、指纹、来源、状态 |
| `operations` | journal：op_id、类型、发起者、状态、计划、备份引用、错误 |
| `audit` | seq、prev_hash、hash、principal(uid/pid/user)、operation、决策、结果 |
| `events` | 单元状态变化、漂移、告警（来自 D-Bus 订阅与观测） |

- 一个用例在**一个 SQLite 事务里**同时写 `operations` 状态推进、`services` revision 和 `audit`，这就是 A1/A2 的解。
- 外部副作用（写 unit、启停服务）不在事务里，由 journal 保证可恢复：
  1. 写 planned 和备份；
  2. 执行；
  3. 核对 live；
  4. committed。
  守护进程启动时扫描未完成的 operation，按 live 状态决定回滚还是补提交。
- 备份文件放在 `state/backups/<op_id>/`，DB 里只存引用和 sha256。

### 3.5 授权

角色不变（admin = uid 0 或 policy 里的组，默认 sudo；self；anyone）。规则按**操作（用例）**写，不再按原子 action 写，所以一个用例只授权一次，中间状态不可能由外部制造。批准、例外、托管组都只读 DB。

### 3.6 审计与可观测

- 只有一条审计：守护进程在 dispatch 出口写，内容包括内核身份、操作、请求 sha256、决策、结果、op_id。
- 业务审计、统一日志、事件总线、AOP 式包装全部删除（D2）。
- 告警是 `events` 表上的查询，不是框架。
- `airctl health` 输出结构化计数：操作数、失败数、未完成 operation 数、漂移数、审计链状态。
- 守护进程日志用 `log/slog` 的 JSON 输出到 journald。

---

## 4. systemd：D-Bus 方案

### 4.1 库选择：godbus/dbus/v5（直接用），不用 go-systemd

> 更正：go-systemd 的当前主版本是 `github.com/coreos/go-systemd/v22`（v22.8.0），不是 v5；v5 是 godbus 的主版本。

| 维度 | godbus/dbus/v5 + 自写适配器 | coreos/go-systemd/v22/dbus |
|---|---|---|
| 方法调用 | 自己写约 10 个方法的类型包装 | 现成 |
| 等 job 完成 | 自己写：先订阅 JobRemoved、再调用、按 job path 关联，约 60 行 | 现成，但内部用 map 保存 job 回调，结果是字符串 |
| 订阅状态变化 | 按单元 object path 精确 `AddMatchSignal`（PropertiesChanged、UnitNew/UnitRemoved），纯信号 | `SubscribeUnits` 是**轮询** ListUnits；`SetPropertiesSubscriber` 是信号，但同一连接只能有一个订阅者，并带忽略表 |
| 连接 | 自选：system bus 或 `/run/systemd/private` | root 时默认用 private socket（不稳定的内部接口） |
| 依赖 | 1 个 | 2 个（它本身就依赖 godbus） |
| 可测性 | 端口接口由我们定义，fake 只需实现我们用到的部分 | 可以用 `NewConnection(dial)` 指向测试 bus，但行为细节由库决定 |

**结论**：直接用 godbus，在 `internal/platform/systemd` 里写一个约 400 行的类型化适配器；go-systemd 的实现作为参考。理由：我们只用到很少的 API，信号订阅必须精确且非轮询，错误语义要自己掌控；而且依赖越少，静态单文件越好审计。

### 4.2 端口接口（由 app 定义，适配器实现）

```go
type Units interface {
    Reload(ctx context.Context) error                                   // Manager.Reload
    Start(ctx context.Context, unit string) (JobResult, error)          // StartUnit(name,"replace") + 等 JobRemoved
    Stop(ctx context.Context, unit string) (JobResult, error)
    Restart(ctx context.Context, unit string) (JobResult, error)
    ReloadOrRestart(ctx context.Context, unit string) (JobResult, error)
    Enable(ctx context.Context, unitFiles []string) ([]FileChange, error) // EnableUnitFiles(files,false,false)
    Disable(ctx context.Context, units []string) ([]FileChange, error)
    Status(ctx context.Context, units ...string) ([]UnitStatus, error)   // ListUnitsByNames + 必要的 Get 属性
    Watch(ctx context.Context, f Filter) (<-chan UnitEvent, error)       // Manager.Subscribe + 信号
}
type UnitStatus struct {
    Name, LoadState, ActiveState, SubState, UnitFileState, FragmentPath string
    MainPID uint32; NRestarts uint32; ExecMainStatus int32; InvocationID string
}
type JobResult string // done|canceled|timeout|failed|dependency|skipped
```

要点：
- **先订阅再调用**，避免 JobRemoved 在拿到 job path 之前就到达的竞态；订阅以 job path 关联。
- 调用 `Manager.Subscribe()` 后 systemd 才会发信号；守护进程退出时调用 `Unsubscribe`。
- 订阅只匹配 `airctl-*` 单元的 object path（用 systemd 的路径转义），外加 Manager 的 `UnitNew`/`UnitRemoved`/`JobRemoved`/`Reloading`。
- 错误按 D-Bus 错误名映射成结构化错误码，例如 `org.freedesktop.systemd1.NoSuchUnit` → `AIR-UNIT-404`，`org.freedesktop.DBus.Error.AccessDenied` → `AIR-UNIT-403`。
- 连接用 system bus（`/run/dbus/system_bus_socket`）：
  - 稳定、可以用 `busctl monitor` 调试；
  - 守护进程是 root，不经过 polkit。
- 没有 D-Bus 对等接口的两件事继续用 argv 执行，并且只取结构化输出：
  - `systemd-analyze verify`：看退出码；
  - 日志：`journalctl -u X -o json --no-pager -n N`，逐行 JSON。
  不引入 cgo 的 sdjournal。
- 写 unit 文件本身仍然是文件操作（fsx 原子写到 `/etc/systemd/system`），随后 `Reload`。

### 4.3 apt 与长任务

`apt install` 这类长任务，用 `StartTransientUnit` 作为临时单元运行（同样走 D-Bus），日志自动进 journald，守护进程不被阻塞。是否保留 apt 功能见决定 D9。

### 4.4 没有真实 systemd 的机器怎么测（本机已验证三层都可行）

| 层 | 做法 | 本机验证 |
|---|---|---|
| 1. 用例单测 | `testkit.FakeUnits` 实现 `Units` 接口（内存状态机，可注入 job 失败、超时、信号乱序） | — |
| 2. 适配器契约测试 | 启动私有 `dbus-daemon`（临时 config 与 socket），testkit 在上面导出假的 `org.freedesktop.systemd1`（Manager 子集与 Unit 属性，能发 PropertiesChanged/JobRemoved、返回 NoSuchUnit），适配器连到这个地址 | **已跑通**：`StartUnit` → job path → `PropertiesChanged(ActiveState=active, SubState=running)` → `JobRemoved(result=done)`（spike 在 `/workspace/programs/arch-analysis/spike/cmd/dbusspike`，不入库） |
| 3. 真实 systemd 集成 | `unshare --pid --fork --mount --net --uts --ipc --cgroup` 里，以 `container=` 环境变量启动 `/lib/systemd/systemd --system`（宿主已装 systemd 257），在命名空间里装 airctld 的 socket/service 单元，跑验收场景 | **已跑通**：命名空间里 `SystemState=running`，dbus、journald、logind 都在运行 |

真实 systemd harness 必须做好隔离。第一次试验时发现，命名空间里的 systemd 会：
- 在调用者的 cgroup 下建子 cgroup；
- 在宿主的 `/var/lib/systemd` 里留下 `linger/` 目录和 `catalog/database`。

所以 harness 要：
- 给命名空间单独建一个子 cgroup，并加 `--cgroup`；
- 用 tmpfs 覆盖 `/etc/systemd/system`、`/var/lib/systemd`、`/var/log/journal`、`/run`；
- 停止时 SIGKILL 命名空间的 PID 1，然后 rmdir 空的 cgroup。

---

## 5. 分阶段实施计划

每个阶段都在本地分支完成，自测通过后提交，不推送，不碰服务器。服务器在切换前一直运行现在的版本。

| 阶段 | 内容 | 验收标准（全部可在本机自动验证） |
|---|---|---|
| **S0 规格**（1 次提交，只有文档） | ① CLI v1 命令规范（命令树、参数、退出码、输出格式 `--json`）；② API v1 规范（操作名、请求/响应、错误码、角色）；③ SQLite schema v1；④ 威胁模型与验收场景清单（每个场景 = 前置 + 命令 + 断言） | 文档入库；每个 C/H/M/L 发现至少对应一个场景；每个 CLI 命令至少对应一个场景；用户确认决定 D1–D9 |
| **S1 骨架与基础设施** | `go.mod`、目录布局、`execx`、`fsx`（openat2）、`store` + migrations、`journal`、`authz`、`api` 类型、架构测试（依赖规则 + 禁止 shell + 禁止 `os/exec`） | `go vet`、`staticcheck`、`go test ./...` 全过；架构测试能抓出故意违规（负向测试）；`CGO_ENABLED=0` 静态构建出 linux/amd64 与 arm64 两个二进制 |
| **S2 守护进程与传输** | listener(sd_listen_fds)、SO_PEERCRED、dispatch、审计出口、sd_notify、apiclient、`airctl whoami` | 真实 socket 上不同 uid 得到不同 principal；畸形帧、超大帧、未知字段都被拒绝且有审计；审计链篡改能被 `audit verify` 发现；`-race` 通过 |
| **S3 systemd D-Bus 适配器** | §4 的 `Units` 实现、testkit 的假 systemd1、真实 systemd harness | 契约测试（私有 dbus-daemon）覆盖 start/stop/enable/status/watch/NoSuchUnit/job failed/信号先于返回；真实 systemd harness 里安装并启停一个测试 unit，Watch 收到 active→inactive；代码库里出现 `systemctl` 字符串会让架构测试失败 |
| **S4 模块用例**（按模块逐个提交：service → account → sshkey/sshd → observe） | 每个模块：domain + app + 所需 platform 适配器 + CLI 命令 | 该模块的验收场景全过（多用户命名空间 + 真实 systemd）；每个写用例有 journal 崩溃恢复测试（在每个状态点 kill -9 后重启守护进程，最终状态一致） |
| **S5 发布物与安装工具** | `release`：静态单文件（版本号 + sha256）、socket/service 单元渲染、全新初始化（ops、布局）、升级、回滚到上一个 Go 发布物或卸载；手动迁移清单（文档，不写代码） | 在 harness 里：全新安装 → 全部验收场景 + 每个写操作 × 每个 journal 点的 kill -9 → 升级 → 回滚 → 回滚首次安装 = 卸载 |
| **S6 删除 Python** | 删除 `airctl_pkg/`、Python 测试、旧文档里的过时部分（历史文档归档） | 仓库里没有 Python 运行时代码；README/ARCHITECTURE 只描述 Go 版；全部验收测试通过 |
| **S7 服务器切换**（单独授权后才执行） | 维护窗口：只读预检 → 停旧版 → 安装 → 按手动迁移清单重建数据 → 验收冒烟 → komari 迁移 | 在服务器上跑验收冒烟；回滚演练记录 |

**估计规模**：Go 代码约 1.2–1.6 万行（含测试），比现在少，因为删掉了事件/日志/AOP 框架和重复的探针。验收场景 80–150 个。

---

## 6. 需要用户拍板的决定

| # | 决定 | 选项 | 推荐 |
|---|---|---|---|
| **D1** | 是否确认换 Go | 换 / 不换（在 Python 内按同样的目标架构重构） | **换 Go**：静态单文件、类型化 API 契约、`openat2`/`SO_PEERCRED`/D-Bus 有成熟原生库，交付一致；而且本机已验证可行。不换也能落地 §3 的架构，但发布物仍依赖服务器上的 Python 版本 |
| **D2** | 写用例放在哪里 | A：root 守护进程执行用例（本文）；B：原计划，helper 只做原子动作 | **A**：唯一能做到原子提交与崩溃恢复，授权一次而不是每步一次 |
| **D3** | `ALL ALL=(ops) NOPASSWD: airctl` 与 sudo 这一跳 | 删除（CLI 直连 socket）/ 保留 | **删除**：用例下沉后它没有用处，删掉能消除 ptrace 窗口和 closefrom_override。这与你之前"保留这条规则"的硬性要求冲突，所以必须由你拍板；如果保留，以 ops 身份运行的人只有 anyone 权限，仍然安全 |
| **D4** | SQLite 驱动 | modernc.org/sqlite（纯 Go）/ mattn/go-sqlite3（cgo） | **modernc**：`CGO_ENABLED=0` 静态构建与交叉编译 arm64 无痛（本机实测：静态二进制 6.6 MB，WAL、CAS 正常）。性能差距对单机控制面无关紧要 |
| **D5** | 守护进程模型 | 长驻（socket 激活 + 一直运行）/ 空闲退出 | **长驻**：订阅单元状态变化需要长驻订阅者，Go 常驻内存约 10–20 MB |
| **D6** | `openat2` 的内核要求 | 服务器内核 ≥ 5.6 就用 openat2；否则用现在的逐级 O_NOFOLLOW | 需要一次只读检查 `uname -r`；**不做双实现**，按服务器内核二选一 |
| **D7** | 审计外部锚定 | 定期把审计链头 hash 写进 journald / 发到远端 / 不做 | **写进 journald**（零依赖），能挡住 root 整体重写的事后掩盖（只能挡事后修改，不能挡持有 root 的攻击者） |
| **D8** | CLI 框架 | 标准库 flag + 自写路由 / spf13/cobra | **cobra**：命令树深，需要自动补全和帮助文本，换来一个依赖 |
| **D9** | 命令面裁剪 | 合并 `bot` 到 `user --kind bot`；三个列表合成 `service list [--all]`；apt 安装是否保留（保留则改为临时单元） | 推荐全部合并；**apt 安装去掉**（它不属于服务管理，root 用户可以直接用 apt） |

---

## 7. 剩余风险与不做的事

- 一次性切换的风险：用 harness 演练"安装 + 升级 + 回滚"，旧数据按手动清单迁移，并在维护窗口执行来缓解。
- 真实 systemd harness 运行在共享内核上，与服务器的 Ubuntu systemd 版本不同（本机 257）。D-Bus 接口稳定，但切换后仍需在服务器做冒烟。
- 守护进程以 root 长驻，攻击面比按需启动更大。用 systemd 沙箱收紧：`ProtectSystem=strict`，加最小 `ReadWritePaths` 和 `CapabilityBoundingSet`，`NoNewPrivileges` 不适用于它（它要 setuid 降权）。
- 不做：分布式、HTTP 服务端、Prometheus/OTel、自建 vault、GitOps 自动 reconcile、两个运行时并存。

---

## 附录 A：证据采集方式

- 依赖图：`/workspace/programs/arch-analysis/imports.py`（ast 扫描，按顶层包聚合跨包 import）。
- 外部调用扫描：`rg -n "shell.run\(|subprocess|shell=True" airctl_pkg`。
- 测试规模：937 个测试（`python3 -m unittest discover -s tests`，OK，跳过 39 个）；`mock.patch` 类调用 358 处。
- Go 工具链：`go version go1.27.3 linux/amd64`（`/usr/local/bin/go`）；`go get` 拉取 godbus/dbus/v5 v5.2.4、coreos/go-systemd/v22 v22.8.0、modernc.org/sqlite v1.64.0 成功。
- spike（不入库）：`/workspace/programs/arch-analysis/spike/cmd/{dbusspike,sqlspike}`。
