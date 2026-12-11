# 架构速览（Go 版）

目标架构见 `docs/architecture/architecture.md`（模块见 `modules.md`，表结构/API/CLI 见 `schema.md`）；接口契约见 `docs/spec/`。

## 进程与信任边界

```
任何本地用户 ── airctl（客户端，无特权）
                    │ unix socket /run/airctl/api.sock（0666），SO_PEERCRED → uid/gid/pid
                    ▼
            airctld（root，systemd socket 激活，常驻）
              ├─ daemon：帧协议、严格解码（未知字段 = AIR-INVALID）、身份解析、默认拒绝授权、审计出口
              ├─ app：用例模块（service/account/keys/sshd/system/identity/auditlog），journal 包住每个写操作
              ├─ store：SQLite（root 0600，目录 0700），一个事务内提交状态 + 审计
              └─ platform：D-Bus systemd、openat2 文件系统、降权子进程（写家目录、打包备份）、固定 argv 的外部命令
```

- 身份只来自 SO_PEERCRED；角色 = admin（uid 0、策略里的管理组/管理用户）、self、anyone。规则表与操作表在启动时互相校验。
- 需要以用户身份触碰的文件（`~/.ssh/authorized_keys`、服务目录打包）在 `__privdrop` 子进程里完成：setuid/setgid 到目标用户，拒绝 uid/gid 0，路径用 openat2 `RESOLVE_NO_SYMLINKS` 逐级打开。
- 运行身份 / 沙箱例外的批准绑定服务 spec 的摘要；spec 一改，批准失效。
- 审计链：每个请求（含拒绝）一条记录，hash 串联；每小时（以及 `audit anchor`）把链头写进 journald。

## 模块与依赖规则（`internal/archtest` 强制）

| 层 | 可以依赖 |
|---|---|
| `cmd/airctl`（组合根：配置、接线、admin 命令） | 全部 internal |
| `internal/cli`（命令树） | api、apiclient |
| `internal/daemon` | api、authz、app、domain/audit |
| `internal/app/modules`（唯一知道全部模块的地方） | api、authz、domain、app/* |
| `internal/app/<模块>` | api、authz、domain、app/ports、app/journal、app/kit（模块之间互不引用） |
| `internal/store` | app/ports、domain |
| `internal/platform/*`（适配器） | domain、app/ports、fsx、execx |
| `internal/release` | platform、store、domain、app/ports |
| `internal/domain/*` | 只依赖 domain |

另外：`os/exec` 只允许在 `platform/execx` 和测试支撑代码里；代码和测试里禁止出现 `systemctl` 字符串与 `sh -c` 形式的命令。

## 写操作的生命周期（journal）

`Begin`（planned，记录计划）→ 每个副作用之前先持久化对应的撤销步骤 → `Prepared` → 执行副作用 → `Applied` → `Commit`（库的改动与状态在同一事务）。守护进程启动时先恢复未完成的操作：多数类型按记录的撤销步骤逆序回滚；不可逆的类型（删用户、删组、清私钥、apt install）检查 live 状态后补提交或回滚。`crashtest` 构建在每个状态点可以 `kill -9` 自己，验收套件对每个写操作 × 每个状态点都跑一遍。

## systemd

只通过 D-Bus（godbus），只用 systemd 255 已有的接口（清单：`docs/spec/systemd-dbus.md`）：作业用 JobRemoved 信号关联结果，状态变化用 PropertiesChanged 订阅，unit 文件启用状态变化用 UnitFilesChanged，apt 在 `StartTransientUnit` 的临时单元里运行。

## reconcile：期望状态 vs 实际状态

思路取自 Terraform 的 plan/apply 和 Kubernetes 的收敛循环，但只在本机、只做少量安全动作。

**期望状态**（`internal/domain/service/desired.go`，纯数据 + 校验，存在服务 spec 的 `desired` 字段里）：

| 字段 | 含义 |
|---|---|
| `state` | `running` / `stopped`（登记的外部服务没有 unit 时为空） |
| `enabled` | 是否开机启用 |
| `ports` | 必须在监听的 TCP 端口（1–65535，去重，最多 32 个） |
| `depends_on` | **只预留**：可存、可显示，不参与偏差判定，不做依赖编排或依赖校验 |
| `policy` | `report`（默认）/ `apply` / `auto` |

运行身份（user:group）不单独声明，就是 spec 里已经批准过的 `user`/`group`（默认 ops:ops）。`desired` 不进 spec 摘要，所以改期望状态不会让运行身份/沙箱批准失效。airctl 自己的 start/stop/restart/disable/install 在提交时同步改写 `desired`（"意图"），因此只有绕过 airctl 的改动才算偏差。

**观测**（platform 适配器，经 `app/ports`）：

- D-Bus 单元属性：`LoadState ActiveState SubState UnitFileState MainPID User Group ExecStart DropInPaths`；
- `/proc/<MainPID>/status` 的真实 uid/gid、`/proc/<pid>/cgroup` 推出所属 unit（`platform/procfs`）；
- `/proc/net/tcp{,6}` 的 LISTEN 行 → socket inode → `/proc/*/fd` → 进程与 unit（谁占着端口）；
- 磁盘上的 unit 文件与库里登记的摘要比较。

**比较**（`internal/domain/reconcile`，纯函数 `Diff(Target, Observed) []Drift`）。每条偏差是 `{field, expected, actual, action, risk, permit, blocked}`：

| field | 例子 | action / risk |
|---|---|---|
| `unit.file` | unit 文件缺失 / 被改 / 读不了 | reinstall 或 investigate / high |
| `unit.load` `unit` | 加载失败 / 登记的 unit 不存在 | investigate / high |
| `unit.dropins` | `<unit>.d/` 下出现覆盖片段 | investigate / high |
| `exec_start` | 运行命令与 spec 不同 | investigate / high |
| `run_as.user` `run_as.group` `run_as.account` | unit 配置的身份不对 / 账户不存在 | investigate / high |
| `process.uid` `process.gid` | 主进程实际 uid/gid 不对 | investigate / high |
| `state` | 应运行却 inactive（start/low）或 failed（start/medium）；应停却在跑（stop/medium）；过渡态不判 | |
| `enabled` | 应启用却 disabled（enable/low）；masked 等（investigate） ；不应启用却 enabled（disable/low） | |
| `port:N` | 没在监听（medium）；被别的进程占着（high）；systemd 自己（PID 1 / init.scope）持有的激活 socket 视为中性 | investigate |
| `container:C` | 登记的容器没在跑 | investigate / medium |

任何 high 偏差都会把同一服务的 start/enable 标成 `blocked`：airctl 不会去启动一个它无法担保文件、覆盖、命令或身份的 unit。

**策略与放行**（`permit`）：

- `report`：只报告、发事件（`reconcile.drift` / `reconcile.converged`），计入 `health` 的 drift；
- `apply`：管理员 `reconcile plan` 拿到计划 ID，`reconcile apply <id>` 执行。计划只存在守护进程内存里，单次使用，15 分钟过期，绑定每个服务"实际状态指纹"（去掉 PID 等易变量后的 sha256）；执行前重新观测，指纹不同就 `AIR-CONFLICT` 拒绝；
- `auto`：只用于"普通 ops 服务"（airctl 托管、ops:ops、非 system、没有任何批准例外），只做 low 风险的 start（从 inactive）和 enable。身份不对、端口被别人占、failed 等一律只报告。登记/收编的外部对象永远不自动改（登记只能 report，收编不能 auto）。

**执行**：每次修正（apply 或 auto）都是一个 journal 操作 `reconcile.apply`：Begin（带服务 revision 校验）→ 先持久化撤销步骤 → Prepared → D-Bus 动作（先 enable/disable 再 start/stop）→ Applied → 重新读状态核对 → Commit 同时写一条 `reconcile.correct` 审计（auto 记为 uid 0 "airctld (auto policy)"）。崩溃恢复一律回滚。auto 每服务 10 分钟最多 3 次，超过发一次 `reconcile.suppressed` 后只报告。

**触发**（`internal/app/reconcile/loop.go`）：启动时一次；每 `reconcile_interval_seconds`（默认 60）一次；任何非 `reconcile.*` 事件（D-Bus PropertiesChanged → `unit.state`、JobRemoved → `unit.job`、UnitFilesChanged → `unit.files`、airctl 自己的写操作）都会触发一次，250 ms 去抖；以及任何人手动 `reconcile plan`（只读）。

**分层**：纯比较在 `domain/reconcile`，观测在 `platform/{systemd,procfs,unitfiles}`，循环、计划、执行在 `app/reconcile`（和 `app/service` 互不引用，由 `app/modules` 接线：service 的 drift 显示和 system 的 health 计数都调用 reconcile 模块的函数），守护进程只负责 `go Run(ctx, interval)`。

不覆盖：`depends_on` 不判定不编排；计划在守护进程重启后丢失；不做 stop/disable 的自动执行；不修改 unit 文件或身份（这些只能人工处理后再 `service install`/`restore`）。

## 布局

`/aircreach`：根 3771 root:ops；分类目录（server/workspace/agents/container/system）3770 root:ops；服务目录 2770；归档 `backups/` 2750、归档文件 0640 root:ops；`.system` 0755；`.system/state` 0700（数据库、journal 撤销材料、收编 unit 备份、生成的私钥、发布快照）。

外部文件：`/usr/local/lib/airctl/airctl-<版本>`、`/usr/local/bin/airctl` 链接、`/etc/airctl/config.json`、`/etc/systemd/system/airctl.{socket,service}`；按需 `/etc/sudoers.d/airctl-<用户>`（用户 sudo 授权，visudo 校验）、`/etc/ssh/sshd_config.d/10-airctl.conf`。
