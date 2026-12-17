# 架构速览（Go 版）

总纲见 `docs/architecture/architecture.md`（模块契约 §2.4、术语表 §10、目录树 §11；模块见 `modules.md`，表结构见 `schema.md`）；线协议、操作表、命令树、DDL 与验收清单见 `docs/spec/`。规划中、尚未实现的基础能力（统一审计、控制面备份、Prometheus 指标、环境隔离）见 `docs/architecture/architecture.md` §12；本文只描述现有代码。本文描述**现有代码**的形状；分层规则由 `internal/archtest` 在 `go test` 里强制执行。

## 进程与信任边界

```
任何本地用户 ── airctl（客户端，无特权）── /run/airctl-ctl/ctl.sock（0666）── 控制服务（账号、授权、业务数据 ctl.db）
                    │ control-service（控制服务账号）；root 的机器侧请求直连 /run/airctl/api.sock（0660），SO_PEERCRED → uid/gid/pid
                    ▼
            airctld（root，systemd socket 激活，常驻，Type=notify）
              ├─ daemon：帧协议、严格解码、身份解析、审计出口
              ├─ app/dispatch：Dispatcher（主机代理的 Decide 与 exec_log 审计出口；账号授权在控制服务的 control/app/authz）
              ├─ app/wiring：按模块契约装配、op 表自检、Scheduler（恢复、清扫、后台循环）
              ├─ app/<模块>：用例；入 journal 的写操作经 planned→prepared→applied→committed/rolled_back
              ├─ port：接口与数据类型（应用层拥有）
              └─ adapter：SQLite、D-Bus systemd、openat2 文件系统、inotify、降权子进程、固定 argv 的外部命令
```

- 身份只来自 SO_PEERCRED。授权类别（anonymous / self / role-read / admin-only / owner-or-admin / service-op / internal）每个 op 恰好一条；group grant 让某个组对选择器匹配的服务执行指定操作（数据库首次创建时播种 `install.OpsGrant`：ops 组对普通服务可 start/stop/restart/backup，以及 `monitor.check`）。
- 不存在任何 airctl 的 sudoers 规则；客户端不经 sudo。用户的 sudo 授权（`user sudo grant`）是被管理的对象，不是 airctl 的提权通道。
- systemd 只经 D-Bus；不解析 systemctl 输出；不使用 `sh -c`；外部命令只经 `primitive/execx`（固定 argv、清空环境）。
- 以用户身份触碰的文件（`authorized_keys`、服务目录打包、通知页面）在降权子进程或调用者自己的进程里完成；路径用 openat2（`RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV|NO_MAGICLINKS`）逐级打开。
- 运行身份 / 沙箱例外的批准绑定服务 spec 摘要；spec 一改，批准失效。

## 分层（`internal/archtest` 强制）

层表的唯一来源是 `internal/archtest/layers.go`（`Layers`），archtest 与 `tools/archgraph` 共用。由代码生成的 3D 分层视图在 `docs/architecture/graph/index.html`，重新生成：`go run ./tools/archgraph`。实现审查见 `docs/architecture/review.md`。

| 层 | 包 | 可依赖 |
|---|---|---|
| L0 契约 | `internal/api`、`internal/fault`、`internal/runtimes`（运行时描述表） | 无 |
| L1 领域（纯） | `internal/domain/*`（access、account、audit、layout、monitor、notify、reconcile、secretref、service、sshd、sshkey、unit、validate） | domain、fault；禁止 os/net/syscall/database/sql |
| L2 端口 | `internal/port`（按消费方拆分的小接口） | domain、fault |
| L3a 原语 | `internal/primitive/*`（dbusx、dirwalk、execx、fsx、inotify、procfs） | fault；x/sys/unix 只能在这里（及 daemon 的 peercred、cli 的终端回显） |
| L3b 适配器 | `internal/adapter/*`（backend/systemd、channel/email、docker、dpkg、file、journald、passwd、privdrop、proc、snapshot、sqlite、sshd、sshkeygen、systemdbus、systemdcreds、treescan、treewatch、unitfile） | port、domain、primitive、fault；兄弟适配器互不引用 |
| L4.0 底座 | `internal/app/{module, journal, event}` | 见层表 |
| L4.1 用例模块 | `internal/app/{audit, install, monitor, observe, outbox, owned, plan, registry, sshd, system}`（机器侧） | api、domain、port、fault、module、journal、event；模块互不 import，只经 Contract 声明的接口协作 |
| L4.2 分派 | `internal/app/dispatch` | api、domain、port、fault、module |
| L4.3 装配 | `internal/app/wiring` | api、domain、port、fault、app/* |
| L5 入口 | `internal/daemon` | api、app/dispatch、app/wiring |
| L6 客户端 | `internal/apiclient`、`internal/cli` | api（cli 另可 apiclient） |
| 组合根 | `cmd/airctl`（含 `__credexec` 入口 `cmd/airctl/credexec`） | 全部 |
| 测试与工具 | `internal/testkit/*`、`internal/archtest`、`test/*`、`tools/archgraph` | testkit/test 全部；tools 只 archtest；生产代码不得 import 它们 |

附加规则：用例模块看不到 `port.Tx`/`port.Store`，只拿到自己拥有的仓库（`unit-of-work`）；`app/service`、`app/reconcile` 只经 `port.Backend` 驱动运行时；`app/monitor` 只读，不得引用会改主机的端口（Backend、Files、UserAdmin、KeyGen、Creds、Sshd、UnitControl、UnitFiles 等）；`AIR-*` 码只在 `api`；代码、schema、API、CLI、注释、文件名里不得出现版本标记（archtest 的 version 规则），发布物自身的版本号（`airctl-<release>`）除外。过渡表（`transitional`）已清空。

## 一个请求的路径

1. `daemon` 读帧，按 `api.Ops` 严格解码 params，取 SO_PEERCRED。
2. `dispatch.Dispatcher`：认调用方（本机 root 或控制服务内部通道）→ 模块的资源载入器 → `Decide` 一次（账号请求用控制服务带来的 `acting.grant`）→ exec_log 意图 → 入 journal 的 op 串行 → 模块 handler → exec_log 结果（脱敏后的请求摘要、决定、结果；`fault` 种类映射为 `AIR-*`）。账号与授权在控制服务（`internal/control/app/{identity, authz, dispatch}`，ctl.db），授权审计是它自己的一条链。
3. 写 handler 用 `journal.Begin` 记录意图与撤销步骤，副作用完成并核对 live 后与库内对象同事务提交。
4. 启动时 `Scheduler.Recover` 把非终态操作交给该 op 在 op 表里声明的恢复器（没有声明的回滚；只有入 journal 的 op 能声明恢复器，启动时校验）；随后运行清扫（孤儿凭据文件、孤儿生成密钥、库内明文秘密检查），再启动后台循环（reconcile、monitor、notify、审计锚定）。恢复结果发一条 `journal.recovered` 通知给管理员。

## 模块

| 模块 | 职责 |
|---|---|
| service | 服务契约（spec）、目录、unit 渲染、生命周期；运行时后端（systemd）；`service.backup`；记录读模型 `service.Catalog` |
| service/approval | 运行身份 / 沙箱例外的批准与撤销（绑定 spec 摘要），删除服务时随同一事务删除 |
| reconcile | 期望 vs 实际（`domain/reconcile.Diff`），计划 / 单次应用 / auto 策略下的修正 |
| secret | 加密凭据（systemd-creds），交付给服务（`LoadCredentialEncrypted` 或 `airctl __credexec` 启动器），轮换、清理、孤儿清扫 |
| account / sshkey / sshd | 用户与组（human/bot/system）、SSH 密钥生命周期（生成的密钥对孤儿在启动时清扫）、sshd drop-in |
| policy / audit | 账号、角色与授权求值在控制服务（`control/app/{identity, policy, authz}`）；两层哈希链审计（控制服务授权审计、主机代理 exec_log），exec_log 逐条同步到 journald |
| monitor | 根目录清单（inotify 浅监听 + 每 10 分钟完整扫描）、发现（符号链接逃逸、全局可写、未登记、外部依赖、陌生监听者）、`monitor check` 健康判定（pass/warning/fail） |
| notify | 收件箱（按用户/组/管理员受众，去重计数，按读者已读）、外发通道（配置 `notify_channels`；email 尚未实现，配置了会拒绝启动） |
| system | apt 安装（临时单元）、健康计数 |
| install | 本机 `admin install|uninstall|rollback`：快照 → 布局（`layout.Tree`：`.airctl` 下每个目录的属主与模式）→ 二进制与链接 → 配置 → unit（D-Bus）；回滚逐字节还原 |

## 安装与回滚

`airctl admin install`（root）经端口完成：先用 `port.Snapshots`（`adapter/snapshot`）记录将被改动的每个路径（内容、属主、模式、符号链接、不存在）和两个 unit 的启用/活动状态；再建 ops 账户与布局、写 `<root>/.airctl/bin/airctl-<release>`、原子替换 `/usr/local/bin/airctl` 链接、写 `<root>/.airctl/etc/config.json` 与 `airctl.{socket,service}`，经 D-Bus Reload/Enable/Start。`rollback` 把快照逐条还原（先目录后文件），恢复 unit 状态；首次安装后回滚即回到未安装。数据与数据库从不被安装/回滚触碰。数据库首次启动时一次建好并播种，没有 schema 版本或迁移机制；旧系统的数据按 `docs/operations/manual-migration.md` 手动迁移。

## 外部文件

AirCreach 自己的文件全在 `<root>/.airctl`（便携，`domain/layout`）：`bin/`（`airctl-<release>`）、`etc/`（`config.json`、`ctl-service.json`）、`programs/`（受管网关程序）、`data/{host,control}/`（按进程身份隔离的数据库）、`secrets/{services,creds,certs,keys,linkca,channels}/` 与 `admin-initial-password`（全部密钥材料）、`backups/{services,operations,installs}/`（服务归档、操作撤销材料、安装快照）、`tmp/`。`data/`、`secrets/`、`backups/` 是只可穿越的 0711，控制服务只能到 `data/control` 与 `secrets/channels`，ops 只能到 `backups/services`。根外只有：`/usr/local/bin/airctl` 链接、`/etc/systemd/system` 下的 unit、`/run/airctl*` 运行时套接字；按需 `/etc/sudoers.d/airctl-<用户>`（用户 sudo 授权，visudo 校验）、`/etc/ssh/sshd_config.d/10-airctl.conf`。

## 测试

- `scripts/check.sh`：gofmt、vet、staticcheck、单元测试与 `internal/testkit/world`（全假端口的端到端用例）、archtest、`tools/archgraph`（包/层/依赖与已提交的视图不一致时失败）。
- `scripts/harness-test.sh`：在私有命名空间里起真实 systemd，以多个真实账户跑 `test/acceptance`（`//go:build harness`），包括每个写操作 × 每个 journal 状态点的崩溃恢复（`crashtest` 构建）与生成密钥孤儿用例。
