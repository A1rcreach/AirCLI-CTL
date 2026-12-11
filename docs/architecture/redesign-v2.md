# airctl 架构重设计 v2（总纲）

> 日期：2026-12-11　分支：`security/privileged-broker`（本地，未推送）　状态：**设计已定稿，待逐阶段实施**
>
> 本文取代 `target-architecture.md`（后者保留为历史分析）。配套文档：
> - `redesign-v2-modules.md`：每个模块的职责、包路径、Go 接口、依赖规则、验收标准；
> - `redesign-v2-schema.md`：SQLite schema v2、API v2 操作表、CLI 命令面。
>
> 基本立场（用户决定）：
> - **不保留任何兼容**：不兼容旧行为、旧数据、旧 Python 版、也不兼容当前 Go 代码的包结构和 API v1。旧数据只在部署时手动迁移（`docs/operations/manual-migration.md` 在 P8 重写）。
> - **对现有代码不信任**：现有模块只当参考实现。凡与本文冲突的，按 §6 清单删除或重写，不做适配层、不留别名。
> - **产品定位改为"登记 + 监管"**：airctl 管理它登记的服务；没登记的东西**不阻止**，但**一定看得见**（监控模块列出"未登记"）。
> - systemd 只走 D-Bus（`org.freedesktop.systemd1`），禁止解析 systemctl 文本，禁止 `sh -c`。

---

## 0. 一页结论

1. **分层重新编号，严格向下**：L0 契约（`api`）→ L1 领域（纯）→ L2 端口（接口）→ L3 适配器（含 SQLite、systemd、文件系统等，**store 就是一个普通适配器**）→ L4 应用（用例 + 唯一策略入口）→ L5 入口进程（daemon）→ L6 客户端（cli、webui）。`authz` 不再游离：并入 L4 `app/policy`。组合根 `cmd/airctl` 不编号。
2. **依赖倒置**：L4 定义需要什么（接口放在 L2 `port`），L3 实现；L4 **不准** import L3。只有组合根知道具体适配器。
3. **服务 spec 是契约**：运行身份、单元配置、监控范围、凭据绑定、期望状态、`depends_on`（只预留）都是一等字段；systemd / nohup 是 `port.Backend` 后面的适配器，负责把 spec 翻译成各自的产物。
4. **一个策略入口**：每个请求在 `app/core.Dispatcher` 里**只求值一次** `policy.Evaluate(Subject, Op, Resource)`；用例模块拿到的是已授权的 `Grant`，代码层面**无法**再做第二次授权（模块不能 import `app/policy`，`Subject` 上也没有 `Admin` 字段）。支持按组授权（`policy_grants` 表）。
5. **新增三个模块**：`monitor`（扫描 `/aircreach`，已登记/未登记分列，外部路径依赖报告，只报告不阻止，兼部署后健康检查）、`secret`（库里只存 `secret://` 引用，真值用 systemd-creds 加密落盘，`LoadCredentialEncrypted` 交付）、`notify`（多通道接口，首版站内通知 + 已读/未读 + CLI + 本地页面；email 只留接口槽）。
6. **reconcile** 沿用正在实现的 COD-6 设计（纯函数 `Diff` + `report|apply|auto` 三档 + 绑定观测指纹的计划），把输入改为 v2 spec 契约，自动纠正仍是显式可选模式。
7. **不做**：备份、spec 版本号、依赖强制/排序、告警、email 发送。

---

## 1. 进程模型与信任边界（不变的部分）

```
任意本地用户 ── airctl（L6 cli，无特权）──┐
任意本地用户 ── airctl ui（L6 webui，无特权，127.0.0.1）──┤  API v2：长度前缀 JSON，unix socket
                                                         ▼
                          /run/airctl/api.sock（0666，systemd socket 激活）
                                                         │ SO_PEERCRED → uid/gid/pid
                                                         ▼
                 airctld（root，常驻，Type=notify，自带 systemd 沙箱）
                 L5 daemon：帧、严格解码（DisallowUnknownFields）、op 白名单、限流
                 L4 app/core：解析 Subject → 载入 Resource 事实 → policy.Evaluate（一次）→ 用例 → 审计出口
                 L4 用例：service · reconcile · monitor · secret · notify · account · keys · sshd · system · auditlog
                 L3 适配器：sqlite · systemd(D-Bus) · backend/{systemd,nohup} · creds(systemd-creds) · fs · accounts · procfs · fswatch · privdrop · docker · journald
```

保留且不再讨论的既定事实：
- 身份只来自 SO_PEERCRED；请求严格解码，未知字段 = `AIR-INVALID`，未知 op 拒绝。
- SQLite `/aircreach/.system/state/airctl.db`（root 0600，目录 0700，WAL）。
- 写操作 journal 生命周期：`Begin(planned)` → 每个副作用前先持久化撤销步骤 → 执行 → **核对 live** → `Commit`（状态与审计同一事务）；启动时恢复未完成操作。kill -9 崩溃套件对每个写操作 × 每个状态点跑一遍。
- 审计：每个请求（含拒绝）一条，hash 链，链头定期写 journald。审计只存请求的 sha256（敏感 op 先脱敏再算，见 secret 模块）。
- 需要以用户身份触碰的文件走 `__privdrop` 子进程（setuid 到目标用户，拒绝 uid/gid 0，openat2 `RESOLVE_NO_SYMLINKS`）。

---

## 2. 分层（重新编号）

### 2.1 总表

规则：**编号大的层只能 import 编号小的层，且只能 import 表里"可 import"列出的那些**（不是"所有更低层"）。同层的同级包默认互不 import，例外在"层内子层"列写明。

| 层 | 名称 | 一句话职责 | 包（子包） | 可 import（internal） | archtest 怎么管 |
|---|---|---|---|---|---|
| **L0** | 契约 contract | 客户端与守护进程唯一共享的东西：op 名、请求/响应类型、错误码、帧格式、严格解码 | `internal/api` | 无（只标准库） | allow=`{}`；禁止第三方 import |
| **L1** | 领域 domain | 纯模型与纯规则：spec 契约及校验、systemd 单元渲染、reconcile 比对、访问模型、secret 引用语法、监控/通知模型、sshkey/sshd 解析 | `internal/domain/{validate, layout, access, service, unit, reconcile, secretref, monitor, notify, logredact, account, sshkey, sshd, audit}` | `internal/domain`（同层 DAG；`validate` 是子层底座，不 import 任何 domain） | 禁止 import `os`、`os/exec`、`net`、`syscall`、`database/sql`、`golang.org/x/sys`、`godbus`、`modernc`；不得 import `api` |
| **L2** | 端口 port | 应用层需要的外部能力，**只有接口和数据类型**，由 L4 拥有语义、由 L3 实现 | `internal/port`（按关注点分文件：`repo.go`、`units.go`、`backend.go`、`files.go`、`accounts.go`、`creds.go`、`watch.go`、`procs.go`、`channel.go`、`clock.go`…） | `internal/domain` | 同 L1 的标准库黑名单；AST 检查：除构造错误外不得有函数体超过 3 条语句 |
| **L3a** | 系统原语 sys | 对内核/总线的最薄封装，不懂业务 | `internal/adapter/sys/{fsx, execx, dbusx, procfs, inotify}` | 无 internal | 唯一允许 `os/exec`（仅 `execx`）、`godbus`（仅 `dbusx`）、`unix.Inotify*`（仅 `inotify`） |
| **L3b** | 适配器 adapter | 实现 L2 端口；SQLite 就是其中一个适配器 | `internal/adapter/{sqlite, systemd, backend/systemd, backend/nohup, creds, files, accounts, privdrop, fswatch, scan, procs, docker, journald, sshdcfg, keygen, dpkg, channel/email}` | `internal/port`、`internal/domain`、`internal/adapter/sys` | 同级适配器互不 import；`modernc` 只在 `sqlite` |
| **L4** | 应用 app | 用例编排、唯一策略入口、journal、审计出口 | 子层见 §2.2 | `api`、`domain`、`port`（**不可** import `adapter`） | 见 §2.3 allow-map |
| **L5** | 入口 entry | 进程入口：传输、对端身份、帧、限流、socket 激活、sd_notify | `internal/daemon` | `api`、`app/core` | 只能看见 `core` 的门面 |
| **L6** | 客户端 client | 把人的输入翻译成 API 请求，把响应渲染出来；没有业务判断 | `internal/apiclient`、`internal/cli`、`internal/webui` | `api`、`apiclient`（cli/webui 可 import apiclient） | 不得 import domain/port/adapter/app |
| — | 组合根 | 读配置、构造适配器、注入 app、选择角色（client/daemon/ui/install/__privdrop/__credexec） | `cmd/airctl` | 全部 internal | 唯一能同时看见 adapter 和 app 的地方 |
| — | 测试支撑 | 假适配器、架构测试 | `internal/testkit/*`、`internal/archtest`、`test/*` | testkit/test：全部；archtest：无 | 不进发布物（build tag 校验） |

### 2.2 L4 内部子层

| 子层 | 包 | 职责 | 可 import |
|---|---|---|---|
| L4.0 底座 | `app/kit` | `Call`、`Grant`、`Handler`、`OpDef`、错误映射、`Notifier`/`Publisher` 接口（模块间协作只经由这里的接口） | api、domain、port |
| L4.0 底座 | `app/journal` | 操作状态机、撤销步骤注册表、恢复、崩溃注入点、staging 目录清扫 | domain、port、app/kit |
| L4.1 策略 | `app/policy` | 唯一授权求值器：内置规则 + 组授权；不读请求 JSON，只看 `access.Request` | api、domain、port、app/kit |
| L4.2 用例模块 | `app/{identity, service, backendsel, reconcile, monitor, secret, notify, account, keys, sshd, system, auditlog, install}` | 一个模块 = 一组 op（或本地 install 用例），互不 import | api、domain、port、app/kit、app/journal |
| L4.3 聚合 | `app/core` | 唯一知道全部模块的地方：拼 op 表、自检、`Dispatcher`（解析主体 → 载事实 → 策略 → 调用 → 审计）、后台循环调度（reconcile、monitor、notify 清理） | api、domain、port、app（全部子包） |

> `app/backendsel` 只负责"按 spec.Backend 选出 `port.Backend` 实例"并持有能力表；后端本身在 L3b。

### 2.3 新的 archtest allow-map（精确版，替换 `internal/archtest/archtest.go` 现有 `allow`）

```go
// allow maps a package prefix (relative to the module) to the internal
// prefixes it may import. The longest matching key wins. A package that
// matches no key is a violation.
var allow = map[string][]string{
	// L0 contract
	"internal/api": {},

	// L1 domain (pure). validate is the domain's own base.
	"internal/domain/validate": {},
	"internal/domain":          {"internal/domain"},

	// L2 ports (interfaces + data types only)
	"internal/port": {"internal/domain"},

	// L3a system primitives
	"internal/adapter/sys": {},
	// L3b adapters (implement ports; siblings never import each other)
	"internal/adapter": {"internal/port", "internal/domain", "internal/adapter/sys"},

	// L4 application
	"internal/app/kit":     {"internal/api", "internal/domain", "internal/port"},
	"internal/app/journal": {"internal/domain", "internal/port", "internal/app/kit"},
	"internal/app/policy":  {"internal/api", "internal/domain", "internal/port", "internal/app/kit"},
	"internal/app":         {"internal/api", "internal/domain", "internal/port", "internal/app/kit", "internal/app/journal"},
	"internal/app/core":    {"internal/api", "internal/domain", "internal/port", "internal/app"},

	// L5 entry
	"internal/daemon": {"internal/api", "internal/app/core"},

	// L6 clients
	"internal/apiclient": {"internal/api"},
	"internal/cli":       {"internal/api", "internal/apiclient"},
	"internal/webui":     {"internal/api", "internal/apiclient"},

	// composition root and test support
	"cmd":               {"internal"},
	"internal/testkit":  {"internal"},
	"internal/archtest": {},
	"test":              {"internal"},
}
```

要点：
- `"internal/adapter"` 的列表里**不含** `"internal/adapter"` 本身（只含 `adapter/sys`），所以 L3b 适配器之间互不 import 由 allow-map 自动保证。
- `"internal/app"` 的列表里**不含** `app/policy`、`app/core`、其它模块，所以"模块不能二次授权""模块互不引用"由 allow-map 自动保证。
- 同一 `_test.go` 豁免收窄为：测试可额外 import `internal/testkit`（不再豁免 `store`/`apiclient`，需要真库的测试放 `test/` 或 `adapter/sqlite` 自己的测试里）。

archtest 规则全集（每条都有 `testdata/bad/...` 反例）：

| 规则 ID | 内容 |
|---|---|
| `layer` | 上表；未登记的包即违规 |
| `exec` | `os/exec` 只在 `internal/adapter/sys/execx` 与 `internal/testkit` |
| `thirdparty` | `github.com/godbus/dbus` 只在 `adapter/sys/dbusx`；`modernc.org/sqlite` 只在 `adapter/sqlite`；`golang.org/x/sys/unix` 只在 `adapter/sys/*`、`daemon`（SO_PEERCRED）；`cobra` 只在 `cli`、`cmd` |
| `pure` | L1/L2 禁止 import `os`、`os/exec`、`net`、`syscall`、`database/sql`、`golang.org/x/sys`、任何第三方包；AST：调用 `time.Now` 视为违规（时间经 `port.Clock` 注入） |
| `systemctl` | 任何字符串字面量含 `systemctl` 即违规 |
| `shell` | 字面量含 `sh -c`/`bash -c`，或 argv 复合字面量同时含 shell 名与 `-c` |
| `policy-entry` | 只有 `app/core` 可调用 `Evaluate`（AST 查选择子 `.Evaluate(`）；`app/policy` 只被 `app/core` import（allow-map 已保证，AST 再查一次以给出清楚报错） |
| `secret-literal` | 字面量 `"secret://"` 只允许出现在 `domain/secretref` |
| `port-shape` | `internal/port` 中除 `New*Error`/`String()` 外不得有函数体超过 3 条语句的函数 |

### 2.4 依赖倒置：谁拥有端口

```
L4 app/service  ──需要──▶  port.ServiceRepo / port.Backend / port.Units     （接口在 L2，语义由 app 决定）
                               ▲                ▲              ▲
L3b adapter/sqlite ──实现──────┘                │              │
L3b adapter/backend/systemd ──实现──────────────┘              │
L3b adapter/systemd ──实现─────────────────────────────────────┘
cmd/airctl：new(sqlite.DB) / new(systemd.Manager) / backend.NewSystemd(...) → modules.Deps{...}
```

- **端口由应用拥有**：端口的方法集合、错误语义（`port.ErrNotFound`、`port.ErrConflict`、`port.ErrUnsupported`）、数据类型都按用例需要定义；适配器不能往端口里"塞"自己方便的方法。新增方法必须先有用例需要。
- **端口放在独立的 L2 包而不是 `app/ports`**：这样适配器 import 的是一个比自己低的层（L2），不是"上面那层里的一个子包"，分层图上没有向上的箭头。语义所有权写在每个接口的注释里（`// Owned by app/<module>`）。
- **大 `Tx` 接口拆分**：v1 的 `ports.Tx` 一个接口 40+ 方法。v2 按聚合拆为 `ServiceRepo`、`ApprovalRepo`、`AccountRepo`、`KeyRepo`、`PolicyRepo`、`SecretRepo`、`NotificationRepo`、`MonitorRepo`、`DriftRepo`、`OpRepo`、`AuditRepo`、`EventRepo`；`port.Tx` 只是这些的组合。用例模块的 `Deps` 只声明自己用到的那几个仓库接口，便于假实现。

### 2.5 一个请求的完整路径

```
daemon.handleConn
  └─ peer := SO_PEERCRED
  └─ frame → api.DecodeStrict(envelope) → op 在 api.Ops 白名单？
  └─ core.Dispatcher.Invoke(ctx, peer, op, rawParams)
        1. params := api.Ops[op].New(); DecodeStrict(rawParams, params)
        2. subject := identity.Resolve(peer)              // uid→user、组（/etc/group）、Internal=""
        3. def := opTable[op]                             // 每个 op 一个 OpDef（模块注册）
        4. res := def.Resource(ctx, readTx, params)       // 载入资源事实：现有记录 + 提议的新 spec 的事实 + revision
        5. d := policy.Evaluate(access.Request{subject, op, res, def.Write})   ← 唯一求值点
        6. if !d.Allow → audit(deny, d.Rule, d.Reason) → AIR-DENIED
        7. out, err := def.Handler(&kit.Call{Grant: access.Grant{d, res}, Params: params, ...})
              └─ 写用例 journal.Begin 时 CAS 检查 res.Revision（授权与写入之间被改 → AIR-CONFLICT）
        8. audit(allow|error, d.Rule, …, opID)            // 唯一审计出口（敏感 op 用脱敏后的 sha256）
  └─ 写响应帧
```

---

## 3. 模块总览（细节见 `redesign-v2-modules.md`）

| 模块 | 层/包 | 状态 |
|---|---|---|
| 契约 | L0 `api` | 重写为 v2（op 表增加 Sensitive/Resource 元数据；新增 monitor/secret/notify/policy grant op） |
| 访问模型 | L1 `domain/access` | 新建（取代 `authz.Principal` 等类型） |
| 服务契约 | L1 `domain/service` | 重写 |
| 单元渲染 | L1 `domain/unit` | 新建（从 `domain/service.RenderUnit` 拆出） |
| reconcile 规则 | L1 `domain/reconcile` | 沿用 COD-6，输入改为 v2 spec |
| secret 引用 | L1 `domain/secretref` | 新建 |
| 监控/通知模型 | L1 `domain/monitor`、`domain/notify` | 新建 |
| 端口 | L2 `port` | 由 `app/ports` 重写拆分 |
| 后端适配器 | L3b `adapter/backend/{systemd,nohup}` | 新建（systemd 由 `app/service` + `platform/unitfiles` 逻辑重写；nohup v2 只观测） |
| SQLite | L3b `adapter/sqlite` | 由 `store` 重写，schema v2 |
| systemd-creds | L3b `adapter/creds` | 新建 |
| 文件监视/扫描 | L3a `adapter/sys/inotify`、L3b `adapter/fswatch`、`adapter/scan` | 新建 |
| 策略 | L4 `app/policy` | 新建（取代 `authz` + `service.privileged/authorize`） |
| 用例 | L4 `app/*` | service 重写；reconcile/monitor/secret/notify 新建；其余迁移 |
| 聚合/分派 | L4 `app/core` | 由 `app/modules` + daemon 的授权/审计部分重写 |
| 守护进程 | L5 `daemon` | 瘦身：不再 import authz，不再自己写审计 |
| 客户端 | L6 `cli`、`webui` | cli 按 v2 命令面重写；webui 新建（通知页） |

---

## 4. 横切约定

- **错误码**沿用 `AIR-INVALID / DENIED / NOTFOUND / CONFLICT / UNSAFE / UNIT / EXEC / INTERNAL`，新增 `AIR-UNSUPPORTED`（后端不具备某能力，如 nohup 的 start）。
- **时间**一律经 `port.Clock`；L1/L2 不读时钟。
- **日志**：`log/slog` JSON → journald。日志里禁止出现请求参数原文；敏感 op 的参数类型实现 `api.Redactor`，任何格式化都走它。
- **事件 vs 通知**：`events` 是机器流（`status --watch`、调试，按 seq 追加，不分人）；`notifications` 是给人看的收件箱（有受众、已读/未读、去重）。两者不互相代替。
- **后台循环**（reconcile、monitor、通知清理）由 `app/core.Scheduler` 统一启动，主体是内部主体 `access.Internal("reconciler"|"monitor")`，它们的写动作同样经 `policy.Evaluate`（内置规则只允许 reconcile 的 `auto` 档动作），审计记录 uid=0、user=`internal:<名>`。

---

## 5. 实施阶段（顺序即依赖）

| 阶段 | 内容 | 退出条件 |
|---|---|---|
| **P-1** | 等 COD-6（reconcile，当前工作区未提交）在**现有布局**上完成并提交 | COD-6 测试通过并提交；本设计不与其抢改同一批文件 |
| **P1 骨架搬迁** | 包改名/分层：`app/ports`→`port`（拆聚合仓库）、`store`→`adapter/sqlite`、`platform/*`→`adapter/*`、`fsx/execx`→`adapter/sys/*`、D-Bus 低层抽到 `adapter/sys/dbusx`；新 allow-map 与新 archtest 规则 | `go vet`、全部单测、archtest（含全部反例）通过；行为不变 |
| **P2 单一策略入口** | 新建 `domain/access`、`app/policy`、`app/core.Dispatcher`；删 `internal/authz`、`service.privileged/authorize`、daemon 内授权与审计；`policy_grants` 表与 `policy.grant/revoke/explain` | 每个 op 都有内置规则与资源载入器（启动自检）；AST 规则 `policy-entry` 通过；权限矩阵测试（§modules 3.6）全绿 |
| **P3 spec 契约 + 后端** | `domain/service` v2、`domain/unit`、`port.Backend`、`adapter/backend/systemd`、`adapter/backend/nohup`（只观测）、schema v2 的 `services` | 渲染 golden 测试；真实 systemd harness 跑 install/start/stop/uninstall；nohup 后端对写能力返回 `AIR-UNSUPPORTED` |
| **P4 reconcile 对接 v2** | `reconcile.Target` 由 v2 spec 构造；`drift_state` 表；漂移→通知 | COD-6 的验收全部在 v2 上复跑通过 |
| **P5 secret** | `domain/secretref`、`adapter/creds`、`app/secret`、`__credexec`、审计脱敏、staging 清扫 | §modules 6 的"秘密不出现"扫描测试通过；轮换崩溃套件通过 |
| **P6 monitor** | inotify 浅层监视 + 定时全量扫描、外部依赖发现、`monitor.check` | §modules 4 验收 |
| **P7 notify** | `domain/notify`、`app/notify`、站内通道、CLI、`webui` 通知页；email 槽 | §modules 7 验收 |
| **P8 收尾** | `docs/spec/*-v2`、重写 `ARCHITECTURE.md`、重写手动迁移清单（含 komari-agent 专用账号与新 token）、验收套件与崩溃套件覆盖全部新写 op | `scripts/check.sh` + harness 全绿 |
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
| `internal/store` | **重写为 `adapter/sqlite`，schema v2** | 与其它适配器同层同规则；新表（secrets、notifications、monitor_*、policy_grants、drift_state）；`services.spec` 不再可能含秘密 |
| `internal/platform/*` | **搬迁为 `adapter/*`** | 命名与层号一致；`systemd` 拆成 `sys/dbusx`（总线细节）+ `adapter/systemd`（`port.Units`） |
| `platform/unitfiles` 与 `app/service/lifecycle.go` 中的 unit 写入/启停编排 | **重写进 `adapter/backend/systemd`** | 后端适配器统一"spec → 产物 → 落地 → 观测"，service 用例不再知道 unit 文件 |
| `domain/service.Spec`（扁平字段 + Registration-only 字段混在一起） | **重写** | 改为契约：`Run`、`Exec`、`Unit`、`Credentials`、`Monitor`、`Desired`、`DependsOn` 分组；`Origin` 决定哪些组必填 |
| `domain/service.RenderUnit` | **搬到 `domain/unit`** | 渲染是 systemd 后端的翻译规则，不是服务模型本身 |
| `domain/service.HasSecret`、`SecretValues`、按正则把 unit 写成 0600 | **删除** | 秘密不再进 spec/unit；改为校验时**拒绝**疑似秘密的明文环境变量与参数，强制走 `Credentials` |
| `domain/service.Redact` | **保留但移到 `domain/logredact`** | 服务自己打印到日志的秘密仍需尽力脱敏；不再依赖"已知秘密值"（守护进程不持有明文） |
| `app/effects` | **并入 `app/journal/undo`** | 撤销步骤执行属于 journal，不是一个独立"模块" |
| `internal/release` | **重写为 `app/install`（L4 本地用例）** | 现在直接 import platform/store，绕过端口；改为只用端口，由 `cmd/airctl admin` 调用 |
| `app/system/events.go` 的事件发布 | **保留，接口移到 `kit.Publisher`** | 事件流仍需要；与通知明确分开 |
| `api` v1 的 `ServiceInfo.Privileged`、`ServiceRegisterParams`（paths/ports/containers 平铺） | **重写** | 改为 `ServiceInfo.Facts` 与 v2 spec 的 `Monitor` 组 |
| `cli` 命令树 | **重写** | 跟随 API v2；新增 `monitor`、`secret`、`notify`、`policy grant` |
| `testkit/fakes`（一个大假 Tx） | **重写** | 跟随端口拆分，每个仓库一个内存实现 |
| `docs/spec/*-v1.md` | **P8 以 v2 取代** | 与代码同步 |
| COD-6 的 `app/reconcile/loop.go` 中 `allowAuto()` | **删除** | 第三处授权判断；改由内部主体经 `reconcile.correct` 走唯一策略入口 |
| COD-6 新增的 `platform/procfs`、`domain/reconcile`、`domain/service/desired.go`、`app/reconcile`（plan/apply/observe） | **保留并搬迁**（`adapter/sys/procfs` + `adapter/procs`；`domain/reconcile`；`Desired` 并入 v2 spec） | 设计与本文一致，只改包位置与输入类型 |

---

## 7. 明确不做（非目标）

- **备份**：不做部署前备份、不做自动/定时备份（用户决定"预部署备份不做"）。现有手动 `service.backup`（打包服务目录）原样迁移、不扩展（是否删除见 §9）。收编外部 unit 时保存原文仍保留，那是 adopt/restore 的撤销材料，不是备份功能。
- **spec 版本号**：spec 没有 `version`/`apiVersion` 字段；数据库只有 `revision`（CAS 用），不做 spec 历史。
- **依赖强制**：`depends_on` 只存储、校验格式、展示；不生成 `After=/Requires=`、不排序启动、不参与漂移。
- **告警**：不做阈值、不做升级、不做外发；通知模块只是收件箱。
- **email**：`channel/email` 只有接口槽和配置结构，启用即报 `AIR-UNSUPPORTED`。
- 继续不做：HTTP 特权服务端、分布式、Prometheus/OTel、自建 vault、GitOps。

---

## 8. 开放风险

| 风险 | 说明 | 缓解 / 下一步 |
|---|---|---|
| **服务器 systemd 255 未实测** | 本机 harness 是 systemd 257；只对照过 255 的 D-Bus 接口清单。v2 新依赖：`LoadCredentialEncrypted=`（≥250）、`systemd-creds encrypt --name --with-key=host`（≥250）、`DropInPaths` 属性 | S7 前只读预检：`systemd --version`、`busctl introspect`、`systemd-creds has-tpm2`、`systemd-creds encrypt` 一个测试值再 `decrypt`；把 255 的结果写进 `docs/spec/systemd-dbus.md` |
| **生成密钥时、写 journal 之前崩溃会留下孤儿密钥文件** | v1 的 `key generate` 先生成后登记 | v2 规定：任何生成型产物（SSH 私钥、`.cred` 文件）只能写进 `state/staging/<op_id>/`，且该目录只在 `journal.Begin` 之后创建；启动恢复时清扫不属于任何未完成操作的 staging 目录。**在崩溃套件覆盖"Begin 前/后"两个点之前，此风险仍算开放** |
| komari-agent token 经命令行参数传入 | 若 komari-agent 只支持 `-t <token>` 参数，`__credexec` 注入后 token 仍出现在 `/proc/<pid>/cmdline` | 部署前确认 komari-agent 是否支持环境变量/文件读取 token；不支持则在 `/proc` 以 `hidepid=invisible` 挂载并记录为已知限制 |
| 主机密钥加密的保护范围 | `--with-key=host`（服务器多半无 TPM2）防的是数据库/备份/磁盘副本泄露，防不了已拿到 root 的人 | 文档明确写出；有 TPM2 时用 `--with-key=host+tpm2` |
| inotify watch 数量 | 只监视浅层（深度 ≤ 2），数量与服务个数同级 | 超过上限时降级为仅定时全量扫描并发一条通知 |
| 策略收紧带来的行为变化 | v1 任何人可操作"普通服务"；v2 默认只有 admin 与被授予组（安装时种一条 `ops` 组授权） | 手动迁移清单里写明；`policy.explain` 用于排查 |

---

## 9. 待用户拍板的点（设计里已给默认值）

1. **通知前端形态**：默认 `airctl ui`——以调用者身份运行的本地无特权 HTTP（只监听 127.0.0.1，随机端口 + 一次性 token，经 `ssh -L` 访问），页面只读写通知。备选：不做网页，只做 CLI + TUI。
2. **nohup 后端能力**：默认 v2 只观测（登记 + 进程/端口/路径监管），不负责启停；如需启停，另行设计（需要 pidfd、降权、日志去向）。
3. **"普通服务"由谁操作**：默认 admin + `ops` 组授权；是否保留"任何本地用户都能启停普通服务"。
4. **komari-agent 专用账号的影响**：面板终端将以 `komari-agent`（nologin）身份运行，原先"面板终端可用（ubuntu 身份）"的能力会消失；是否接受。
5. **ops sudoers 规则移除（D3）**：沿用 v1 默认（全部移除）。
6. **手动 `service.backup`**：默认原样保留；若按"不做备份"一并删除，只影响一个 op 和一条 CLI 命令。
