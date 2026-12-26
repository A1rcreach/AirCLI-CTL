# 架构速览（Go 版）

全仓文档导航参见 [docs/README.md](docs/README.md)；详细架构总纲参见 [docs/architecture/architecture.md](docs/architecture/architecture.md)（模块契约 §2.4、术语表 §8、目录树 §9；基础原语见 [primitives.md](docs/architecture/primitives.md)，各模块设计见 [modules.md](docs/architecture/modules.md)，存储边界见 [schema.md](docs/architecture/schema.md)）；自有 systemd unit 与测试架构分别见 [docs/operations/units.md](docs/operations/units.md) 与 [docs/operations/testing.md](docs/operations/testing.md)；线协议、操作表、命令树、DDL 与验收场景清单见 [docs/spec/](docs/spec/README.md)。尚未落地的演进设计统一收拢在 [docs/architecture/roadmap.md](docs/architecture/roadmap.md) 及“规划（未实现）”章节内；本文仅描述**现有代码**结构，所有包依赖与分层规则均由 `internal/archtest` 在 `go test` 中强制校验。

## 进程与信任边界

```text
本地/远程用户 ── airctl（L6 客户端 / Web 控制台）── /run/airctl-ctl/ctl.sock 或 HTTPS/mTLS
                                                        │
                                                        ▼
             airctl ctl-service（airctl.service，非特权专用账号，持 ctl.db）
               ├─ control/server：HTTP/WebSocket/SSE、mTLS 节点会话、SSO/OIDC、Prometheus /metrics
               ├─ control/app/dispatch + authz：唯一账号授权求值与授权审计链（audit）
               ├─ control/app/*：access、account、audit、backup、cert、discovery、events、feed、gateway、identity、jit、machine、monitor、node、notify、plugin、policy、reconcile、runtimes、secret、service、setting、sshd、sshkey、sso、telemetry
               └─ control/adapter/*：SQLite、Caddy 子进程监督（Landlock 沙箱）、ACME、Argon2id、Webhook/Slack/Telegram/SMTP 通道、ACBK 编解码（backupfmt）与对象存储（blobstore）
                                                        │ 内部通道（/run/airctl/api.sock 或 mTLS），root 机器侧操作可直连 api.sock
                                                        ▼
             airctld（airctld.service，root，systemd socket 激活，常驻，Type=notify）
               ├─ daemon：帧编解码、严格解码、SO_PEERCRED 身份解析、限流
               ├─ app/dispatch：主机代理 Decide（仅认 local-root 与 control-service）与 exec_log 审计
               ├─ app/wiring：按模块契约拓扑装配、op 表自检、Scheduler（崩溃恢复、同步锚定、后台扫描）
               ├─ app/*：journal（planned→prepared→applied→committed/rolled_back）、plan、owned、placement、monitor、observe、outbox、registry、sshd、system、install
               ├─ port / spi：面向存储与机器原语的抽象接口
               └─ adapter / host / primitive：SQLite、快照、D-Bus systemd、Docker API、Kubernetes REST API、openat2、inotify、nftables、降权子进程
```

- **身份与授权**：身份完全来自 `SO_PEERCRED`、会话令牌/Cookie、Scoped API Token 或 mTLS 证书。每个操作声明授权元数据 `OpMeta{Mode, OwnerRelation, ExplicitOnly}`（模式为 `anonymous` / `self` / `authorized` / `internal`）。账号授权求值仅在控制服务 `internal/control/app/authz` 完成一次，主机代理不解析账号角色，仅校验通道身份及控制服务签发的 `acting.grant`。
- **零 sudo 提权**：系统不安装任何供 `airctl` 使用的 sudoers 规则，客户端无需经由 `sudo` 运行；用户 sudo 授权（`host-user sudo grant`）仅作为受管配置对象由管理员操作。
- **安全原语**：systemd 仅通过 D-Bus 驱动，禁止解析 `systemctl` 文本或调用 `sh -c`；外部命令统一经由 `internal/primitive/execx`（固定 argv、清空环境变量）执行；涉及用户目录文件的读写在降权子进程（`__privdrop`）内通过 `openat2`（`RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV|NO_MAGICLINKS`）逐级打开。
- **特权审批绑定**：运行身份（`run-as`）与沙箱豁免（`sandbox`）批准均与服务契约 `spec` 摘要绑定；契约一旦变更，既有批准立即失效。

## 分层架构（由 `internal/archtest` 强制校验）

分层表的唯一数据源为 `internal/archtest/layers.go`（`Layers`），由 `archtest` 与 `tools/archgraph` 共用。基于代码自动生成的 3D 架构依赖视图位于 `docs/architecture/graph/index.html`，可使用 `go run ./tools/archgraph` 重新生成。

| 层级 | 包路径 | 允许依赖（internal） |
|---|---|---|
| L0 契约与共享规则 | `internal/api`、`internal/contract`、`internal/fault`、`internal/i18n`、`internal/runtimes`、`internal/validate`、`internal/secretref`、`internal/authkeys`、`internal/sshdconf`、`internal/trustpath`、`internal/primitive/{aeadstream,hashchain,jsonstrict,keyset,matcher,membership,redact,resilience,schedule,sha256hex,sigv4,tmpl}` | 仅标准库及 `fault`/`validate` 等指定 L0 包 |
| L1 领域（纯） | 数据面 `internal/domain/*`；控制面 `internal/control/domain/*` | 同面 `domain` 与 L0；禁止 `os`/`net`/`syscall`/`database/sql` |
| L2 端口与 SPI | `internal/port`、`internal/spi`、`internal/control/port` | 同面 `domain`、L0（`spi` 仅 `fault` 与 `primitive/*`） |
| L3a 原语与沙箱 | `internal/primitive/*`（`activation`、`clock`、`composeyaml`、`dbusx`、`dirwalk`、`execx`、`fsx`、`ids`、`inotify`、`mux`、`netguard`、`peercred`、`periodic`、`pidfd`、`platsign`、`procfs`、`sdnotify`、`sqliteopen`、`sqlmigrate`、`sqlwhere`、`sysfs`、`tlsbundle`、`unixhttp`、`websocket`；L0 纯原语见上）、`internal/sandbox` | `fault`（`x/sys/unix` 仅限原语与特定入口） |
| L3b 适配器与主机实现 | 数据面 `internal/adapter/{sqlite,snapshot}` 与 `internal/host/{creds,docker,files,fswatch,journald,kube,nftables,packages,passwd,proc,sshd,sshkeygen,systemd,useras}`；控制面 `internal/control/adapter/{acme,argon2id,backupfmt,blobstore,caddy,masterkey,procsup,signkey,slack,smtp,sqlite,telegram,webhook}` | 同面 `port`/`spi`、`domain`、`primitive`、`fault`；兄弟适配器互不引用 |
| L4.0 应用底座 | 数据面 `internal/app/{module,journal,event,placement}`；控制面 `internal/control/app/{module,authz}` | 见 `layers.go` |
| L4.1 用例模块 | 数据面 `internal/app/{audit,install,layout,linkca,monitor,observe,outbox,owned,plan,registry,sshd,system,task}`；控制面 `internal/control/app/{access,account,audit,backup,cert,discovery,events,feed,gateway,identity,jit,machine,monitor,node,notify,plugin,policy,reconcile,runtimes,secret,service,setting,sshd,sshkey,sso,telemetry}` | 同面 `api`、`domain`、`port`、`fault`、底座（同级模块互不直接 import，经契约协作；控制面与数据面互不 import） |
| L4.2 分派 | `internal/app/dispatch`、`internal/control/app/dispatch` | 同面 `api`、`domain`、`port`、`fault`、用例 |
| L4.3 装配 | `internal/app/wiring`、`internal/control/app/wiring` | 同面 `api`、`domain`、`port`、`fault`、`app/*` |
| L5 / 入口 | `internal/daemon`、`internal/control/server` | 各自平面 `api`、`dispatch`、`wiring`（`server` 另含 `apiclient`） |
| L6 客户端与界面 | `internal/apiclient`、`internal/cli`、`internal/webui` | `api`、`apiclient`（`webui` 仅标准库） |
| 组合根 | `cmd/airctl`（含 `cmd/airctl/credexec`） | 全部 `internal` 包 |
| 测试与工具 | `internal/testkit/*`、`internal/archtest`、`test/*`、`tools/*` | 生产代码禁止引用 |

核心守护规则：L4.1 模块仅持有所属仓库的 `UnitOfWork` / `Scope`（`unit-of-work`）；`app/monitor` 保持只读，不得引入任何主机变更 SPI（`read-only`）；`AIR-*` 错误码仅在 `internal/api` 定义（`error-code`）；主机代理代码禁止出现网关程序名（`no-caddy`）；代码、DDL 与架构文档禁止残留版本兼容标记（`version`）。

## 请求与持久化路径

1. **控制面入口**：客户端只对 Hub 说话。`airctl` CLI 或 Web 控制台通过 `ctl.sock`、mTLS 远程入口或 HTTPS 访问 `control/server`。四个入口拒绝客户端 `Acting`。`control/app/dispatch` 对每个请求调用 `Decide`：`Control()` 取控制面 op 表 `OpMeta`，非 `Control()` 读契约静态表 `api.Spec.Meta`；`NodeLocal()` 且目标远端则经 `StreamDescribe` 取该 Spoke 真实资源（不含授权分类），否则在本进程装载，再基于同一 PDP Snapshot 完成外层判定与必要的跟进授权（show / apply / adopt）。执行请求随后跑 token scope、web 只读与确认词，写入授权审计 `intent`。本机目标重装资源并盖回判定时 revision，再走 handler 或 `Daemon.Forward`（`Acting.Grant`）。远端目标经隧道送 `Acting.Control`，Spoke `Execute` 只执行 Hub 的决定。Hub 写下授权审计 `result`。
2. **主机代理执行**：`daemon` 校验 `SO_PEERCRED` 与请求帧后交由 `app/dispatch`；仅允许 `local-root` 与经认证的 `control-service` 接入。写入型 handler 通过 `journal.Begin` 登记意图与补偿步骤，执行并核对现场状态后在同一事务中提交对象与 `exec_log` 审计记录。执行 journal 记在动手的那一侧。
3. **启动恢复与 schema 身份**：主机代理 `airctl.db` 与控制服务 `ctl.db` 的 schema 戳均为 `1`。打开已有库时 `sqlmigrate.Require` 核 `PRAGMA user_version` 并比对当前 `sqlite_master`，戳不符或结构漂移即拒绝打开。连接启用 `recursive_triggers=ON`。主机代理启动时 `Scheduler.Recover` 会自动结算或回滚非终态 `journal` 操作，清理孤儿密文/密钥材料，并启动监控扫描、事件推送及审计锚定循环。

## 核心子系统概览

| 子系统 | 职责说明 |
|---|---|
| `service` / `reconcile` | 服务契约、目录布局、unit drop-in 渲染与托管生命周期（Systemd、Docker/Compose 与 Kubernetes）；期望与实际状态对比及漂移收敛（`report`/`apply`/`auto`）。 |
| `secret` / `cert` / `gateway` | 基于 `systemd-creds` 的服务凭据加密交付（`LoadCredentialEncrypted` 与 `__credexec`）及轮换；ACME 与导入证书管理；由控制服务监督并经 Landlock 沙箱隔离的 Caddy 子进程与证书动态落位。 |
| `identity` / `policy` / `sso` / `jit` | 控制台账号（密码 + TOTP）、Scoped API Token、不可变角色版本与授权求值；隔离的业务域 SSO 账号与 OIDC IdP；面向多节点的限时 JIT 提权授权。 |
| `node` / `telemetry` | Hub/Spoke mTLS 联邦、节点注册与心跳、Signed Desired State、跨节点可移植对象同步、跨节点服务归档恢复、实时主机遥测（环形缓冲 + SSE + Prometheus `/metrics`）及月度流量统计。 |
| `monitor` / `notify` / `audit` | 浅层 `inotify` + 周期性只读目录与端口巡检（符号链接逃逸、全局可写、未登记、外部依赖）；多受众站内收件箱与 Webhook/Slack/Telegram/SMTP 外发管道；双层 SHA-256 审计链与 `journald` 定期锚定。 |
| `backup` | 声明式 opt-in 加密定时备份（Hub 自备份与 Spoke direct / hub_relay 服务备份恢复、恢复密钥仪式、GFS 保留与密文完整性校验）。 |
| `account` / `sshkey` / `sshd` / `system` / `install` | 主机用户/组按该节点 daemon 现场直管（`host_users` 只记创建痕迹）、SSH 公钥由管理员点名用户管理、sshd 白名单片段、受控 apt 安装、主机 `nftables` 防火墙及 `admin install/uninstall/rollback/doctor/backup/restore`。 |

## 测试体系

- `scripts/check-fast.sh`：日常开发秒级入口，运行 `gofmt`、`internal/archtest`（L1 架构守卫）与除 `test/e2e` 外的全部 L2 单元测试。
- `scripts/check.sh`：全量静态格式与语义检查（`gofmt`、并行 `go vet` 含 `crashtest`/`harness` 标签、`staticcheck`、`tools/redactgen`），以及全部 L2 单元测试、`test/e2e` 全仿真内存端到端测试（基于 `internal/testkit/world`）、`internal/archtest` 架构规则测试、`tools/doccheck` 文档一致性校验与 `tools/archgraph` 依赖图一致性校验。
- `scripts/harness-test.sh`：在独立命名空间的真实 systemd 环境中以多账户运行 `test/acceptance`（`//go:build harness`）全套端到端验收测试与每写操作 × 每状态点的 `kill -9` 崩溃恢复测试（`crashtest` 构建）。
