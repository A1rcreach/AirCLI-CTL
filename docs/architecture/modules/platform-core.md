# 平台核心模块、适配实现清单与多节点遥测

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md) · 基础原语：[primitives.md](../primitives.md)

---

## 7. 其余模块

### 7.1 契约 `internal/api`（L0）

- 职责：op 名常量（`api.Op*`）、参数/结果类型、`AIR-*` 码（`api.Code`）、帧（4 字节长度前缀 JSON，`MaxFrame` = 4 MiB）、`DecodeStrict`（未知字段 = `AIR-INVALID`）、op 白名单 `api.Ops`。线协议不带版本号：客户端、控制服务与主机代理是同一个二进制。
- `api.Spec` 只描述线上形态；策略类别和效果不在这里，在各模块的 op 表（`module.OpDef`）里，两边由 `wiring` 启动自检核对：

```go
type Spec struct {
	New       func() any // 返回参数的零值指针
	Stream    bool       // 可以发多个响应
	Sensitive bool       // 参数含秘密：经 audit 字段投影；审计、日志、journal 只用 api.Document
}
```

- 验收：反射测试（`secretfields_test.go`）——每个 `Sensitive` op 都有生成投影（`redaction_test` / redactgen -check）；结果类型不含 `Value`/`Plaintext`/`Token` 字段；`api` 只用标准库。

### 7.2 身份 `internal/control/app/identity`（控制面 L4.1，控制服务）

- 契约：拥有 `IdentityRepo`（ctl.db 表 `identity_accounts`、`identity_groups`、`identity_group_members`、`identity_account_attrs`、`identity_sessions`、`identity_api_tokens`）；纯逻辑在 `control/domain/identity`（TOTP、锁定规则）。本模块只管理控制台账号、身份组/属性、控制台会话与 `actl_` 作用域 API 令牌，不读写 `access_grants`（归属 `control/app/policy`）也不解释授权规则。业务单点登录与 OIDC 由 `sso` 模块提供，见 §18。需要通知收件箱、PDP 摘要回调、`settings.reader`；向其它模块提供账号解析；订阅 `user` 事件（主机账号删除 → 解除绑定）。
- **独立账号库**：账号与主机账号、用户组、uid 规则无关。每个账号有零到多个角色授予（内置 `admin`/`member` 或 `control/app/policy` 定义的自定义角色，角色授予走 `access.grant.create/revoke`）、可选的绑定主机账号（名字 + uid，绑定时经 `spi.Directory` 查一次，只用于本机 CLI 认人和"本人的主机资源"）、停用标记、argon2id 口令、TOTP 与登录锁定。账号名不能是 `root`、`ctl-service`。
- **主体解析（各入口换成同一种主体）**：本机 CLI 经 `ctl.sock`，按对端内核 uid 解析（`ResolveUID`）：uid 0 → `root`（角色 `admin`）；其余 uid 必须绑定到一个启用的账号，否则拒绝。网页与远程 CLI 的带令牌请求由 `Bearer` 解析：以 `actl_` 开头的是作用域 API 令牌，其余是会话令牌。解析结果是该令牌所属的控制台账号。之后全部交给 `control/app/authz` 一处判断；主机代理不参与，只认 root 与控制服务内部通道。
- 操作：`identity.whoami`、`identity.login/logout`（只接受控制服务连接）、`identity.passwd`（本人或管理员）、`identity.totp.begin/confirm/disable`、`identity.token.create/list/revoke`、`identity.account.list/create/delete/disable/enable/bind/unbind`、`identity.account.attr.set/list`、`identity.group.create/list/delete/member.add/member.remove`（管理员；`delete`、`disable` 在同一事务里删除该账号全部会话；角色授予统一走 `access.grant.create/revoke`）、`identity.session.list/revoke`（本人或管理员）、`identity.session.revoke_all`（管理员，critical：一次结束某账号的全部会话，账号本身不变）。会话有效期来自 `web.session_ttl_seconds`；过期会话由调度器清扫。`identity.token.create` 签发的明文以 `actl_` 开头，只在创建响应中出现一次。
- 验收：未绑定的 uid、停用账号、非控制服务连接登录或带令牌、伪造与过期令牌都被拒；停用或删除账号后会话立即失效；控制面 API 只认控制台会话令牌或 `actl_` 作用域 API 令牌。

### 7.3 journal `internal/app/journal`（L4.0）

- 职责：操作状态机 `planned → prepared → applied → committed | rolled_back`（`next` 迁移表，非法迁移是编程错误）；撤销步骤是不透明的 `Step{Kind, Payload}`，各模块用 `journal.Compensate[P]` 注册补偿器（必须幂等）；每个入 journal 的 op 类型注册一个 `Recoverer`（`Verify` 为 nil 即"一律回滚"）；启动恢复；崩溃注入点（build tag `crashtest`）；每个操作的备份目录 `state/journal/<op id>/`（`Layout.OpBackups`）。journal 不 import 任何领域包，只依赖 `port`、`spi`（`Files`）、`fault` 与原语。
- 接口（模块只通过自己的 `Scope[R]` 使用，`R` 是它拥有的仓库）：

```go
type Scope[R any] struct{ /* j *Journal; view func(port.Tx) R */ }
func (s Scope[R]) Begin(ctx, typ, subject string, uid uint32, plan any, check func(R) error) (*Op, error)
func (s Scope[R]) Change(fn func(R) error) Change               // 延迟到提交时执行，与状态变更同一事务
func (s Scope[R]) Commit(ctx, op *Op, fn func(R) error, more ...Change) error

func (o *Op) Undo(ctx, steps ...Step) error                      // 副作用之前持久化撤销步骤
func (o *Op) Prepared(ctx) error
func (o *Op) Applied(ctx) error
func (o *Op) Commit(ctx, changes ...Change) error                // 跨模块的原子提交
func (o *Op) Abort(ctx, cause error) error
func (o *Op) BackupDir() (string, error)
func (j *Journal) Recover(ctx) (RecoveryReport, error)
func (j *Journal) Counts(ctx) (port.OpCounts, error)             // system.health 用
```

- 生成型产物（SSH 私钥、`.cred`）在 journal 步骤里生成，回滚即删除，不留孤儿。
- 验收：崩溃套件（每个入 journal 的 op × 每个状态点）；恢复报告非空时产生 `journal.recovered` 通知。

### 7.4 分派与装配 `internal/app/dispatch`（L4.2）、`internal/app/wiring`（L4.3）

- `dispatch.Dispatcher`（主机代理）：`Open`（SO_PEERCRED → `Session`，只认 `local-root` 与 `control-service`）、`Handle`（一帧）、`Reject`（读不出的帧，只写审计）、`Internal`（后台循环的内部主体）。每个请求经 `Decide` 一次（账号请求用控制服务带来的 `acting.grant`），并写 exec_log 意图与结果（§9）；journal 型 op 串行（`writeMu`）；handler panic 被兜住，返回 `AIR-INTERNAL`；`fault.Kind → api.Code` 只在这里映射（`apiCodes`）。
- `wiring.Build(Deps)`：收集各模块的 `Contract` 与 op 表，拓扑排序装配（缺失或重复提供者、依赖环、仓库重复拥有、无人发出的订阅都是启动错误），核对 op 表与 `api.Ops`（每个 op 恰好一个定义、类别与效果合法、`Recover` 只在 `Journaled`），返回 `App{Ops, Dispatcher, Scheduler, Journal}`。
- `wiring.Scheduler`：`Recover`（journal 恢复 → exec_log 悬空意图补结算 → 启动清扫）、`Start`（exec_log 每 10 秒同步到 journald、unit 信号转发、owned 扫描、monitor 扫描）；reconcile 在控制服务（`control/app/reconcile`），纠正经 `plan.apply` 下发。
- 验收：删掉任一 op 的资源载入器或类别 → `Build` 失败并列出缺失项；`docs/spec/api.md` 的 op 表由测试与代码核对（`TestAPIDocMatchesOps`）；每种结局（invalid/deny/error/ok）恰好写一条审计。

### 7.5 主机代理 `internal/daemon`（L5）

- 职责：socket 激活（`LISTEN_FDS`）、SO_PEERCRED（只接受 root 与控制服务内部通道）、帧读写、读超时（默认 60 s）、每 uid 并发连接上限（默认 16）、`sd_notify`；**不**做授权、**不**写审计（交给 `dispatch.Dispatcher` 的 `Open`/`Handle`/`Reject`）。
- 验收：archtest 保证只 import `api`、`app/dispatch`、`app/wiring`；协议模糊测试（随机帧）不 panic，且每个畸形帧都有一条 `invalid` 审计。
- 看门狗：`READY=1` 之后按 systemd 的 `WATCHDOG_USEC` 每半个超时发一次 `WATCHDOG=1`（`watchdog.go`）。

### 7.6 其它用例模块

| 模块 | op | 说明 |
|---|---|---|
| `control/app/account`（控制服务；机器侧为 `app/plan` 的 `host.*` 执行器） | `host_user.*`、`group.*` | 权威是该节点 daemon 现场。资格在 `control/domain/account`：普通登录用户无需 `host_users` 记录即可管；停用用户不能授 sudo。`host_user.show` / `host_user.list` 返回 `UserInfo` 资格字段 `manageable`、`login`、`disabled`、`can_shell`、`can_sudo`、`can_keys`、`can_join_group`；`group.list` 返回 `GroupInfo.manageable`。结果没有 `managed`。ctl.db `host_users`、`host_groups` 只记本平台创建痕迹。`user create --kind human|bot|system`（system = 系统账号，供系统守护进程或采集代理等服务使用） |
| `control/app/sshkey`（控制服务；机器侧为 `ssh.keys.*` 执行器） | `sshkey.*` | 全部 `admin-only`，必须点名用户。记录在 ctl.db `sshkeys`；authorized_keys 由主机代理以用户身份读写（`state.authkeys`、`ssh.keys.apply`）；`sshkey generate` 的私钥由主机代理在 journal 步骤里生成并留在 `state/generated-keys`，回滚即删除 |
| `app/sshd`（主机代理）与 `control/app/sshd`（控制服务） | `state.sshd`（internal 读）、意图 `sshd.fragment.apply`；`sshd.show`、`sshd.set` | 控制服务校验（`sshdconf.Normalize`）并渲染 `10-airctl.conf`，经 `plan.apply` 下发；主机代理的底线（`sshdconf.CheckDropIn`，与控制服务用同一张允许表）要求每行都是允许项且值合规，写入前备份，`sshd -t` 失败或崩溃即还原 |
| `control/app/setting`（控制服务） | `setting.*`、`system.config.show` | 设置是唯一的配置来源：每个模块实现 `module.Configurer`（`Settings() setting.Set`，所有者即模块名，键以它为前缀），组装层收齐后 `Load` 建登记表（`control/domain/setting`：键、范围 user/system、类型 int/bool/enum/list（list 的元素要么取自 values，要么整体匹配 pattern）、默认值、分类、文案键），声明有误服务不启动。有效值 = 策略锁定值 > 底线 > 个人值 > 系统值 > 默认值；使用方经 `SettingReader.Int` 每次现读，不缓存。表 `settings`（系统值）、`account_settings`（个人值，账号删除时级联）、`setting_policies`（锁定与底线），账号的 `settings_revision` 每次自助操作加一。自助操作的效果是 `SelfService`：不要确认，只读模式放行。主机代理自己的配置由 `system.agent.settings` 只读给出，`system.config.show` 汇总配置文件部分 |
| `control/app/plugin`（控制服务） | 无（插件操作随插件批次） | 目前只声明插件配置项（所有者 `plugin`，类别 `plugins`）：个人项 `plugin.risk_detail`（enum summary/full，默认 full）、`plugin.notify_events`（list ⊆ installed/updated/permission_changed/globally_disabled，默认全部）；系统项 `plugin.allow_forms`/`allow_popups`/`allow_external_origins`/`allow_inspector`（bool，默认 true，安全相关，Public）与 `plugin.rules`（list，每条 `allow|block` + `signer:<指纹>` / `<插件 ID>` / `<ID>`<版本>`，≤200，默认空） |
| `control/app/runtimes`（控制服务；机器侧为 `app/observe` 与 `app/plan.Runtimes`） | `runtime.list`（authorized，公开读）、`runtime.start`（authorized，写 / standard）、`runtime.docker.inventory`（authorized，读；不进 member 内置模板） | `runtime.list` 读 `state.runtimes`（每次现探测）；`runtime.start` 只接受 stopped 的运行时（其余为 `AIR-CONFLICT`，没有该运行时为 `AIR-NOT-FOUND`），plan 一步 `runtime.start`，提交后发 `runtime.started`；`runtime.docker.inventory` 读 `state.docker.inventory`（引擎不是 ready 为 `AIR-UNSUPPORTED`） |
| `app/system`（主机代理） | `system.health`、`system.control.restart`、`system.control.rekey`、`system.control.rekey.promote`、`system.channel.certs`、`system.remote.verify`、`system.cert.keygen`、`system.agent.settings`、`apt.install` | `system.health` 给 journal 操作计数（总数、失败、未完成）与 exec_log 记录数和链状态；`apt.install` 在临时单元里运行 |
| `app/audit`（主机代理）与 `control/app/audit`（控制服务） | `audit.exec.*`、`audit.authz.*` | 见 §9 |
| `app/install` | （本地用例，不是 op） | 由 `airctl admin install/uninstall/rollback` 调用；只用端口（`port.Snapshots` 记录将被改动的路径，回滚逐字节还原）；自有 unit 名取解析后的 `units`（见 `docs/operations/units.md`）；有 web 段时经 `cred.seal` 生成控制服务主密钥并写控制服务 unit 的 drop-in。内置角色与授权数据由控制服务在建 ctl.db 时写入；初始管理员见 §7.6.1 |

验收：每个模块的依赖只含它用到的端口（编译期保证）；SEC/F 系列验收场景按命令面通过。

#### 7.6.1 初始管理员（`admin install`）

- 控制服务启动之后，`admin install` 以 root 经本机套接字 `ctl.sock`（root 在那里是管理员）查看账号库：账号库为空时建**唯一一个**平台管理员（角色 `admin`），默认名 `admin`，`--admin-user NAME` 指定别的名字（账号名规则，保留名 `root`、`control-service`、`remote-cli` 拒绝）。
- 密码：`--admin-password-stdin` 从标准输入读一行（12–1024 个字符）；否则生成 24 个字符的随机密码（`ids.Random.Secret`），写进 `<root>/.airctl/secrets/admin-initial-password`（root:root 0600），输出只给文件路径，密码不进日志、参数或环境变量。登录后用 `airctl identity passwd` 改掉并删掉该文件。
- 幂等：账号库里已有任何账号（例如已有管理员 `aircreach`）时什么都不建、不改任何密码，只报告现有管理员；唯一例外是上次建了账号却没来得及设密码（账号库只有这一个无密码的管理员），这时补设密码。不按 Linux 系统用户批量建账号。
- 控制服务还没运行（缺 `<root>/.airctl/etc/ctl-service.json` 或主密钥）时不建，提示配好后再执行一次 `admin install`。

### 7.7 客户端 `internal/apiclient`、`internal/cli`（L6）

- `apiclient`：连接（`Dial`）、`Call`、`Stream`、`Raw`；不可用时返回 `UnavailableError`；无业务逻辑。
- `cli`：cobra 命令树（`root.go` 注册各组命令），渲染文本或 `--json`；写命令需要 `--yes` 或交互确认；秘密输入只走 TTY/stdin；不做任何权限预判（被拒就显示服务给的 Reason）；命令路径与 op 名一一对应，由 `cli/ops_test.go` 遍历命令树核对。
- 网页：由控制服务（`internal/control/server`）提供，不在 L6 客户端包里；网页控制台已实现，插件宿主未实现，见 §13。
- 验收：archtest；`cli` 包里搜索不到 `Admin` 判断；`airctl secret set NAME --value x` 这种参数不存在（cobra 定义测试）。

---

### 7.8 网关 `internal/control/app/gateway`（控制服务）

- 契约：拥有 ctl.db 表 `gateway_sites`、`gateway_applied`、`gateway_placed`（`control/port.GatewayRepo`）；网关程序端口 `control/port.Gateway`（唯一实现 `control/adapter/caddy.Runtime`）与网关进程端口 `control/port.GatewayProcess`（`cmd/airctl/gatewayproc.go` 把 `procsup.Supervisor` 与 `caddy.Runtime` 组合而成）；发出 `gateway` 事件（`gateway.site_updated`、`gateway.site_deleted`、`gateway.applied`、`gateway.load_failed`、`gateway.rolled_back`、`gateway.rollback_failed`、`gateway.placement_failed`、`gateway.placement_recovered`、`gateway.process_started`、`gateway.process_exited`、`gateway.process_failed`、`gateway.upgraded`、`gateway.upgrade_failed`）。
- 模型：`control/domain/gateway`（站点、路由、上游；`ValidateSites` 保证主机名跨站点唯一；控制台路由 `console` 指向控制服务自己的监听：unix socket（0600，网关以控制服务账号运行）或回环地址，来自控制服务配置 `listen`）。模型里没有 `root`/`file_server` 一类能指向任意目录的指令，也没有凭证、admin 或全局块。
- 网关进程（控制服务的子进程）：
  - systemd 只启动控制服务。公网两个端口由默认的 `airctl-http.socket`、`airctl-https.socket` 绑定（主机代理配置 `web.gateway_listen {http, https}`，unit 名可被 `units.gateway_http` / `units.gateway_https` 覆盖；`admin install` 写这两个 socket unit 和控制服务 unit 的 drop-in `airctl-gateway.conf`：`Wants=`/`After=`、`Sockets=`、`KillMode=control-group`；用 `Wants=` 不用 `Requires=`：卸载或回滚停掉 socket unit 时不连带停掉控制服务，它手里的监听描述符照常可用），控制服务启动时经 `primitive/activation` 按名字（`http`、`https`）取到这两个描述符。
  - 监督（`control/adapter/procsup`，不认识网关）：每一代由 `Command(gen)` 给出命令，经 `execx.Start` 启动（自己的进程组、`Pdeathsig=SIGKILL`），`Ready` 每 100 ms 探测一次、15 秒没就绪就按确切进程组停掉；就绪报 `Started`，结束报 `Exited`，起不来或没就绪报 `Failed`。退避从 1 秒起翻倍、封顶 5 分钟，永不放弃；一代跑满 60 秒后退避清零。升级交接：监督者每 10 秒查看 `Watch`（网关程序文件，比较 inode、大小与修改时间），连续两次看到同一个新文件才动手；新的一代在旧的一代旁边启动并就绪，再过 `Gate`（见下“升级”），通过后成为当前一代（`Upgraded`），旧的一代 `Drain` 后最多再等 `Grace` 就按确切进程组停掉；失败（起不来、没就绪、没过 Gate）就停掉新的一代、旧的一代照常服务（`UpgradeFailed`），同一个文件不再重试，文件再变才再试。`Current` 是就绪的那一代，`Status` 是阶段（`starting`、`running`、`backoff`、`stopped`）、代号、进程号、启动时间、重启次数、下次启动时间与上次退出原因。控制服务停止时停掉子进程。
  - 一代的命令（`caddy.Runtime.Command(n)`）：在 `gateway.dir`（默认 `/run/airctl-ctl/gateway`，控制服务启动时清空）下建 `gen-<n>/`（启动配置 `caddyfile`、管理套接字 `admin.sock`、Caddy 的数据目录）；继承描述符 3、4 是公网 80、443，5 是这一代自己的回环监听（`127.0.0.1:0`，健康检查只拨它，升级时新旧两代共用公网描述符也能各自核对）；命令是 `airctl sandbox-exec --parent <控制服务 pid> --policy <json> -- <gateway.program> run --config <caddyfile> --adapter caddyfile`：沙箱只许执行网关程序、只读系统证书与解析文件和落位根目录、只写本代目录、不能绑定 TCP 端口，内核不支持 Landlock 时这一代起不来（`Failed`，不会不受限运行）。启动配置只有全局块：`admin unix/<sock>|0600`、`persist_config off`、`auto_https off`、`grace_period <gateway.grace_seconds>s`，没有站点、不监听任何端口。
- 网关程序端口（`control/port.Gateway`，都带代号 `GatewayGeneration{Number, PID, Admin, Verify}`）：`Load(ctx, g, gateway.Config, GatewayPlacement)` 只加载自己从模型渲染的配置（不接受外部配置字节）：https 块 `bind fd/4 fd/5`、80 端口块 `bind fd/3`，证书标记换成落位文件路径，渲染文本里引用落位根目录的只能是 `tls <placed.crt> <placed.key>` 这一种行，再经 `/adapt` 检查返回的 JSON（指向落位根目录的字符串只能是已落位的文件，或同样通过检查的配置文本），最后 `/load`；`Verify` 健康检查：对每个有证书的站点用其主机名做 SNI 的 TLS 握手（拨这一代的回环地址），出示的叶子 sha256 必须等于落位的指纹，并且 `GET /config/` 里有落位文件路径；超时与重试次数有上限。
- op：`gateway.site.list`（authorized）、`gateway.site.set`（authorized，standard）、`gateway.site.delete`、`gateway.apply`（authorized，critical）、`gateway.status`（authorized：进程的阶段、代号、进程号、启动时间、重启次数、下次启动时间、上次退出原因、沙箱，站点数，当前与上一代落位的目标与叶子指纹）。站点增删改只改 ctl.db。没有安装、重启、卸载：网关随控制服务启停，崩溃由监督者重启。没有配置网关（控制服务配置无 `gateway` 段）时 `apply`、`status` 为 `AIR-UNSUPPORTED`；进程正在启动（控制服务刚启动它或正在重启它）时 `apply` 最多等 20 秒到它就绪；退避中、已停止或等满仍未就绪时为 `AIR-SERVICE-FAILED`。
- 编排（`gateway.apply` 与落位循环共用 `converge`，同一时间只有一次，针对当时就绪的那一代）：读齐站点引用的每张证书（缺任何一张或没有证书链即失败，什么都不落位、不加载）；每张证书的目标是 `<placement root>/<name>-<证书链 sha256 前 16 位>`，换证书就是新目标，网关正在用的文件从不被覆盖；依次 `system.cert.place`（链 PEM + 封存私钥引用：证书名与叶子公钥 sha256），核对主机代理返回的叶子指纹；落位中途失败则 `system.cert.prune` 只保留当前生效的目标，不加载；再 `Gateway.Load`、`Gateway.Verify`。成功：一个写事务记 `gateway_applied`（站点）与 `gateway_placed`（每张证书的当前引用，原来的当前变成上一代），之后才 `system.cert.prune` 删掉其它目标。加载或健康检查失败：发 `gateway.load_failed`，按 `gateway_applied` 与 `gateway_placed` 的当前引用回滚——再落位、再加载、再健康检查（从未成功过时回滚目标是没有站点的配置）；成功发 `gateway.rolled_back` 并通知管理员（warn），失败发 `gateway.rollback_failed` 并通知管理员（error），正文写明手动处理命令（`airctl gateway status`、`journalctl -u <控制服务的 unit>`、`airctl gateway apply`）与落位目录；配置和落位与上次成功的完全相同时没有可回滚的，按失败通知。请求本身返回错误。生效记录在 ctl.db，控制服务重启后照样能回滚。
- 落位循环（`gateway.Module.Run`，控制服务启动时运行）：新的一代只跑启动配置，循环把上次成功的配置重新落位并加载（落位文件在控制服务的运行目录里，换代时还在）。触发：控制服务启动（立刻一轮）、监督者报告一代就绪（`Started`）、被引用证书安装（`cert` 模块 Finisher 提交后调用 `CertChanged`，同一代也重来）。每次触发重置 1 秒防抖，静默期内的触发合并；每轮先取就绪的一代：没有就不做，代号与上次成功记下的相同则跳过（证书安装除外），加载不产生新的一代，所以循环不会触发自己。失败退避从 2 秒起翻倍、封顶 5 分钟，成功清零；每次失败发 `gateway.placement_failed`（data 为失败类别），一段连续失败只在第一次通知管理员（加载失败已由编排通知的不再重复），之后第一次成功发 `gateway.placement_recovered`。
- 升级（`gateway.Module.Gate`，零停机）：替换网关程序文件即升级，不需要任何命令。Gate 拿着与 `converge` 同一把锁，把上次通过的配置（`gateway_applied`，证书按 `gateway_placed` 的当前引用原样再落位到同一目标）加载进新的一代并对它自己的回环地址做健康检查，旧的一代此时照常服务；通过后 commit 让新的一代成为当前一代，之后的 apply 与落位循环只针对它（`converge` 拿锁后重新取当前一代）。从没 apply 过就只跑启动配置。Gate 失败不动 ctl.db、不动旧的一代。旧的一代收到 Caddy 管理接口的 `POST /stop`：不再接受新连接，在途请求在启动配置的 `grace_period`（控制服务配置 `gateway.grace_seconds`，默认 30 秒）内做完，监督者在此基础上再多等 5 秒。新旧两代共用 systemd 传来的同一对公网描述符，所以交接期间不丢连接。
- 进程报告（`gateway.Module` 实现 `procsup.Observer`）：`Started` 发 `gateway.process_started`（data 为代号）并触发落位循环；`Exited` 发 `gateway.process_exited`（data 为退出状态）并通知管理员（error）；`Failed` 发 `gateway.process_failed`（data 为失败类别）并通知管理员，正文写明原因与下次尝试的时间；`Upgraded` 发 `gateway.upgraded`（data 为 `<旧代号>-><新代号>`）；`UpgradeFailed` 发 `gateway.upgrade_failed`（data 为失败类别）并通知管理员（error），正文写明旧的一代继续服务、修好或放回程序文件即可再试。每一代启动前都重新 `trustpath.Check` 网关程序，替换成不可信的文件就起不来。
- 威胁模型见 architecture.md“网关与证书落位”：控制服务掌握管理接口，被攻破的控制服务本来就能让网关做任何事；落位根目录只许 tls 引用是控制服务侧的收紧，主机代理不再兜底这一层。
- 配置：控制服务配置的 `gateway` 段：`program`（可省略，默认 `<root>/.airctl/programs/gateway`，即 AirCreach 自己安装和维护的内置网关程序；写别的绝对路径表示由运维自己提供和维护的程序；无论哪种，控制服务启动时 `trustpath.Check` 核对从 / 到它的整条链只归 root、组和其他人不可写）、`dir`（代际目录，默认 `/run/airctl-ctl/gateway`）、`grace_seconds`（升级时旧的一代收尾的时间，1–300，默认 30）。主机代理配置：`web.gateway_listen {http, https}`（两个不同的地址，`host:port` 或表示本机所有地址的 `:port`，端口任意，例如 `:8080` 与 `:320`；写进 socket unit，`:port` 写成 `ListenStream=<port>`；`admin install --gateway-http/--gateway-https` 直接写这两项；https 不在 443 时，80 端口的跳转带上该端口）；`placement` 段 `root`（必须是 `/run/<dir>/<name>`，即控制服务运行目录下，默认用法 `/run/airctl-ctl/certs`；落位文件属 `web.delegate_user`，所以要求有 `web` 段）。没有 `placement` 段时 `apply` 为 `AIR-UNSUPPORTED`。


### 7.8.1 内置服务管理（两层）

airctl 自带的服务分两层管理：
- 总览在服务模块：`service.builtin.list`（`airctl service builtin list`，authorized）列出它们（名称、unit、状态、主进程）并给出各自的管理命令。服务模块只读状态，不认识任何一个内置服务的细节；清单是 `service.Builtins`（`control` → `units.control`）。网关不是 unit，不在清单里：它是控制服务的子进程，状态看 `gateway.status`。
- 专属操作在所属模块：控制服务归系统模块（`system.control.restart`，先回执后重启，`app/module` 的 `SelfRestart`；网关随之重启）。
- 网关程序的安装（`admin install`，`cmd/airctl/admin.go` 组合 `control/adapter/caddy.ProgramInstaller`）：网关模块开启（有 `web.gateway_listen`）时，生效的程序（控制服务配置的 `gateway.program`，没有则默认路径）若在受管目录 `<root>/.airctl/programs`（root 所有、0755）里，且缺失或不是本版本钉住的构建（`caddy.Pinned`：版本、每个平台归档的 SHA-512 与其中程序的 SHA-256），就按本机 `GOOS/GOARCH`（linux/amd64、linux/arm64）从官方发布页下载归档，两个摘要都核对通过后在同目录写临时文件、fsync、rename 原子替换（运行中的网关据此交接到新程序）；摘要不符拒绝安装，什么都不改。下载在改动主机之前进行，失败则整个安装中止。`--gateway-source` 换成 https 镜像或本地目录（同名归档，仍核对钉住的摘要），供内网与离线主机；`--gateway-program FILE` 或 `gateway.program` 指向受管目录之外时只核对信任链，绝不下载或改写，也绝不碰系统里其他同类程序及其 unit。单元测试用 httptest 与本地归档覆盖下载、核对与安装，从不访问外网。
- 验收：world（`World.Gateway` 代替监督者，每一代是一个新的 fakecaddy）与真机 harness（控制服务配置 `gateway.program` 指向独立程序 `airctl-fakecaddy`，由控制服务经沙箱作为子进程运行；测试经管理接口 `GET /config/` 读当前配置）覆盖权限、重复主机、非回环上游、加载、加载失败回滚、子进程崩溃后重启并重新落位、控制服务重启后恢复。

### 7.8.2 站点证书

职责划分（refactor-plan D-13）：控制服务的 `control/app/cert` 管元数据、ACME 网络交互与到期提醒；主机代理管私钥的生成、封存、证书链落盘与运行时落位。

- **唯一可信来源**：主机代理秘密目录 `<root>/.airctl/secrets/certs/<name>/` 下的 `key.cred`（systemd-creds 主机密钥封存，凭据名 `cert-<name>`）、`key.pub`（公钥，封存时写，用于核对证书链，不必解密）与 `chain.pem`（公开证书链）；登记为 owned。证书名匹配 `[a-z][a-z0-9-]{0,26}`。待换的新私钥是同目录的 `next.cred`/`next.pub`。
- **意图**（全部 `target=<name>`）：
  - 只读请求 `system.cert.keygen {name, domains}`（只接受控制服务内部通道，Internal）：生成 P-256 私钥，PKCS#8 只放在主机代理内存里，返回 CSR（PEM）、一次性 handle（256 位随机）与公钥指纹。虽然只读，也写一条主机代理 journal（只记证书名与公钥指纹，不记 handle 与私钥）。暂存有上限：`StagedKeyTTL` 1 小时（长于一次 ACME 订单）、`StagedKeyMax` 16 条（超出时清掉最旧的），同一证书名再次 keygen 替换旧的；到期、被挤出、被替换或用掉的私钥字节都清零。主机代理重启后暂存全部丢失。
  - `cert.key.import {key: base64}`：带明文（`Plan.CarriesPlaintext`，只走 unix 内部通道），字段敏感、写 `operations`/`exec_log`/CTL 待提交记录/审计哈希前脱敏；封存为 `next.cred`，结果只给公钥指纹与密文 sha256。
  - `cert.install {chain, handle}`：带 `handle` 时按 handle 取暂存私钥，取到即删（一次性）：handle 不存在（用过、过期、被挤出或主机代理重启）为 `AIR-NOT-FOUND`，属于别的证书名为 `AIR-INVALID`（同样作废），叶子公钥必须等于暂存私钥的公钥，封存为 `key.cred` 后清零；控制服务收到错误即订单失败，不写证书记录（新注册的账号也不存），主机代理这边撤销不留文件。否则（`expect` 为当前 `chain.pem` 的 sha256，空表示新建）：核对叶子证书的公钥等于 `next.pub`，把 `next` 换成当前、写 `chain.pem`；撤销恢复旧文件。
  - `cert.remove`：删除整个目录。引用检查只在控制服务：`cert.delete` 在记录删除的同一个写事务里检查站点引用（`control/app/machine.Planner` 的 Begin 后 `PutPending`），以它为准；主机代理不认识站点。
  - 安装新私钥时上一代 `key.cred`/`key.pub` 留作 `prev.cred`/`prev.pub`，回滚时 `system.cert.place` 还能落位上一张证书（`placement.Keys.Sealed` 按公钥指纹在当前与上一代里找）。
- **ACME 挑战应答**：网关只为 ACME 站点在 80 端口渲染一条路由，只匹配 `/.well-known/acme-challenge/*` 这一个前缀，转给控制服务；控制台的其它路径不出现在 80 端口。控制服务的应答处理只认当前进行中订单的 token，其余一律 404；它不走会话认证，也不暴露任何其它接口（测试覆盖：未知 token、订单结束后的 token、前缀以外的路径都是 404）。
- **ACME**（op `cert.acme {name, domains}`，authorized，standard；CLI `airctl cert acme NAME --domain D…`；控制服务配置没有 `acme {directory, contact}` 时为 `AIR-UNSUPPORTED`，下单失败为 `AIR-COMMAND-FAILED`）：控制服务发 `system.cert.keygen` 拿 CSR，`control/adapter/acme`（唯一可引入 `x/crypto/acme` 的包）用 CSR 下单（`CreateOrderCert`），HTTP-01 挑战由控制服务在 `/.well-known/acme-challenge/` 应答（网关为 ACME 站点的 80 端口渲染到控制台上游的这条路由），拿到证书链核对域名后，整个请求只有一个 plan：`cert.install {chain, generated: true}`（expect 为库里证书链的 sha256），plan 成功后一个写事务存证书记录（新注册的账号也在这个事务里存）。账号私钥在 ctl.db 表 `acme_accounts`（主键为目录 URL），`port.Sealer` 封存（binding 用途 `acme-account`）、登记 `SealedColumns`、纳入 rekey；plan 失败时新账号不存，下次重新注册。网关渲染（`control/adapter/caddy`）：启动配置的全局块写 `auto_https off`，Caddy 从不自己签发或续期证书、也不自加重定向，证书只来自主机代理落位的文件；每个站点都有 80 端口块 `http://<host>`，只把挑战前缀转给控制服务。站点有证书时渲染 `https://<host>` 块（证书先写成标记行 `tls airctl-cert <name>`，加载前由适配器换成落位文件路径），80 端口其余请求重定向到 https；站点没有证书（尚未签发）时不生成 https 块，80 端口其余请求一律 503，这样首次签发能完成挑战、也不会明文提供服务。证书被删除的情况：控制服务的 `cert.delete` 在仍有站点引用时为 `AIR-CONFLICT`。控制服务的挑战路由在 Host 检查之前、不走会话，token 在每次挑战结束后即移除。测试用 testkit 里自写的假 ACME 服务器，不连外网。
- **op（控制服务 `control/app/cert`）**：`cert.list`/`cert.show`（authorized，列表不带证书链；`kind` 是叶子证书的密钥 `ecdsa-p256`/`ecdsa-p384`/`ecdsa-p521`/`rsa-<位数>`/`ed25519`，读时从证书链算，解析不了为 `unknown`）、`cert.import`（authorized，standard；Sensitive，审计哈希前去掉私钥；一个 plan：`cert.key.import` + `cert.install`，expect 为库里证书链的 sha256，plan 成功后一个写事务存记录）、`cert.delete`（authorized，critical；有网关站点引用即 `AIR-CONFLICT`，否则 `cert.remove` 后删记录）。`gateway.site.set` 引用不存在的证书为 `AIR-NOT-FOUND`。CLI：`airctl cert import NAME --chain FILE --key FILE`（私钥文件须为调用者所有、0600 以内）、`cert list`、`cert show`、`cert delete`。
- **表 `certs`**（ctl.db，只存公开信息）：名字、域名、来源（`import`/`acme`）、签发者、`not_before`/`not_after`、叶子指纹、证书链、已提醒的 `not_after`。
- **到期提醒与自动续期**：控制服务自己每小时扫一次（`cert.Module.Run`，周期任务用 `internal/primitive/periodic`，和 notify 的每日清理共用），不复用 monitor 的扫描。时间来自 `clock.Clock`。
  - 剩余天数低于设置 `cert.notice_days`（默认 21，范围 1..90）时，按事件键 `cert-expiry:<name>:<not_after>` 给管理员发一条通知，并记下 `notified_for`；同一个到期时间只发一次。
  - ACME 证书在剩余三分之一有效期时自动续期，并且要过了 `renew_after`（certs 表的列）。续期是一个完整的请求：内部主体 `system:cert-renew`（不是账号，名字带冒号，任何账号名都不合法）经 `Dispatcher.Dispatch` 发 `cert.renew {name}`，和普通请求走同一条授权、审计、plan 路径；审计 actor 记这个主体，`reason_code` 为 `auto-renew`。内部主体只能由 `module.InternalCaller` 构造（`Caller` 的未导出字段）；每个用途一个主体（`system:cert-renew`、`system:reconcile`、`system:secret-rotation`、`system:discovery`，后者只在 `control/app/discovery` 发 `service.discovery.sync`），archtest 规则 `internal-caller` 按主体限定调用包（续期只在 `control/app/cert`、纠正只在 `control/app/reconcile`、重投递只在 `control/app/service`，参数不是这三个常量之一也算违规），任何入口都不能构造；授权对每个主体只放行它自己的那个操作，其余一律 `internal-op` 拒绝；`cert.renew` 的类别是 `Internal`，任何账号（含管理员）都不能调用。
  - 请求号是确定性的 `renew:<name>:<not_after>:<renew_after>`（证书名只含 `[a-z0-9-]`，幂等键 `ctl:renew:…` 只含合法字符，不进任何路径）。崩溃后重跑同一次续期：handler 先按幂等键查 plan，已提交就不再下单（记录由启动时的 Settle 落库），其他状态算失败；没有 plan 才下单。
  - 续期失败：按事件键 `cert-renew-failed:<name>:<not_after>` 给管理员发一条通知（同一个到期时间只发一次），把 `renew_after` 设为 6 小时后（在 certs 表里，重启不丢）；每次失败 `renew_after` 变化，所以下次重试是新的请求号和新的幂等键。
  - 记录统一走 pending change：`cert.import`、`cert.acme`、`cert.renew`、`cert.delete` 都用 `Planner.Change`（kind `cert`），证书记录（和新注册的 ACME 账号）是 plan 的待提交记录，plan 提交后由 Finisher 在一个写事务里落库；控制服务在两者之间死掉时由 Settle 补上。
- **落位**（主机代理 `internal/app/placement`，内部通道请求 `system.cert.place` / `system.cert.prune`，只接受控制服务内部通道，Journaled；契约见 api.md）：
  - `Placer.Place(ctx, target, CertMaterial) (Placed, error)`：目标必须是 `<placement.root>/<name>`（名字 `[a-z0-9][a-z0-9_-]{0,63}`，规范化后比较，拒绝 `..`；文件经 `spi.Files` 的目录句柄写，不跟随符号链接）；证书链叶子的公钥 sha256 必须等于封存私钥引用的指纹；按引用取密文（`Keys.Sealed`）、`spi.Creds` 解封、核对私钥与叶子成对；根目录 0700、文件 0600，属控制服务账号（`web.delegate_user`）；先写 `.key` 再写 `.crt`，各自写 `.tmp`（`O_EXCL`、fsync）后在同一目录原子 rename，再 fsync 目录；返回两个文件路径与叶子指纹。签名与实现里没有网关、Caddy、加载的概念。archtest `creds-open` 只放行 `app/placement` 与 `app/linkca`。
  - `Placer.Prune(ctx, keep)`：只删 keep 之外的 `.crt`/`.key` 和所有残留 `.tmp`；根目录不存在时什么都不做。
  - 明文只在控制服务运行期间存在：落位根目录在控制服务的 RuntimeDirectory（tmpfs）下，控制服务停止时 systemd 删掉，从不落到持久盘；控制服务重启后由落位循环重新落位。
  - 不用 `load_pem`：私钥会进网关配置，经 `GET /config/` 可读。不用 `LoadCredentialEncrypted`：它只在 unit 启动时解密，换证书就得重启网关。
  - 验证：world 的 `TestGateway*`、`TestPlacement*` 覆盖落位、换证书（新目标、旧文件加载成功后才删、上一代记录）、缺证书全部不写、加载失败回滚与事件、落位根目录的非 tls 用法被拒、跳过同一代、换代后恢复、防抖合并、证书安装后重落位、失败退避与恢复事件；`internal/app/placement` 的单元测试覆盖原子写、属主权限、根外目标、不成对的私钥；崩溃矩阵覆盖 `system.cert.place` 与 `system.cert.prune`。harness 里 `fakecaddy` 在 `/load` 时读 `tls` 行指向的文件，按 SNI 在 `127.0.0.1:18443` 提供 TLS，`TestG_GatewayServesImportedCertificate` 核对出示的证书指纹，`TestG_GatewayChildRestarts` 核对子进程被杀后监督者起新的一代并自动重新加载，`TestG_GatewayFollowsCTLRestart` 核对控制服务重启后网关随之回来。

### 7.9 事件读取与合并事件流（控制服务 `control/app/feed`、`control/app/events`）

- 主机代理的 `events` 表是发件箱（`app/outbox`）：`events.fetch` 按控制服务的游标长轮询取件，`events.ack` 确认后主机代理删掉已确认的事件；序号 AUTOINCREMENT，删除后不复用。
- 控制服务的读取器（`feed`）先执行处理器，再在同一事务里把事件复制进 `event_stream` 并前移 `event_cursor`，最后 ack。复制恰好一次，**处理器至少一次**。
- **契约：处理器必须幂等。** 注册形式是 `feed.Handler{Kind, Apply(ctx, e, key)}`，`key` 为 `daemon.events:<seq>`。处理器要么用 key 跳过已做过的（通知草稿：`notification_events` 每个 key 只记一次，重复不累计、不重投），要么效果本身可重复（解绑已删用户：重复时找不到仍绑定的账号）。无法处理的事件记日志后跳过，不无限重试。
- 约束：世界测试 `TestFeedHandlersIdempotent` 遍历读取器注册的每个 kind，必须有重放夹具（发事件、快照、对同一事件再跑一次处理器、快照不变）；新增处理器没有夹具测试就失败。
- 主机代理不可用时按指数退避重试（1 秒起、翻倍、上限 30 秒，成功即复位）；日志在连续第 1、2、4、8… 次失败时记，恢复时记一条。
- 控制服务业务事件（如 `sshd.updated`）在业务操作提交后追加进 `event_stream`（`source=ctl`）；`system.events` 与 `airctl events --follow` 读合并流。不跟随时 `system.events` 与 `airctl events -n N` 的语义同 `tail`、`journalctl -n`：返回最新的 N 条（默认 100，至多 1000），按时间正序；`since` 是下界（只要 seq 大于它的），`before` 是游标（只要 seq 小于它的），翻页时把上一页第一条的 seq 作为 `before` 取更早一页，空页即到头。跟随（`follow`）同 `journalctl -f`：先立即发出一批 `since` 之后最新的 `limit` 条（`limit` 为 0 时是空批，表示流已建立；上限 1000），再持续推送之后的每一条，不受 `before` 影响；`airctl events -f` 不写 `-n` 时取 10 条，`-n 0` 只看新事件，`status --watch` 只看新事件。主机代理发件箱的 `events.fetch` 仍按序号从旧到新取件（控制服务依游标消费），不在此列。

### 7.10 网页控制台的托管 `internal/control/server`、`internal/webui`

- 产物：`internal/webui` 嵌入 `site/`（AirCLI-Web 的构建输出）；仓库里 `site/` 只有 `.gitignore`，没有同步产物的二进制只提供占位页 `placeholder.html`（作为 `index.html`）。`cmd/airctl` 把 `webui.Site()` 交给 `server.Server.Site`。
- 同步：`go run ./tools/websync --from <AirCLI-Web 的 dist>` 先核对产物根目录的 `contract-fingerprint.txt`（构建所用 `contract.ts` 的指纹）等于 `contract.Fingerprint` 且有 `index.html`，不符就拒绝、不动原目录；通过后替换 `site/` 里除 `.gitignore` 外的全部内容。`scripts/build-release.sh` 在设置了 `WEB_DIST` 时先做这一步。
- 回退规则（GET/HEAD，`/api/` 之外）：产物里存在的文件照原样提供（`/assets/` 下带内容哈希，`Cache-Control: public, max-age=31536000, immutable`；其它 `no-cache`）；`/`、`/index.html` 与 `Accept` 含 `text/html` 的页面路径得到 `index.html`（`no-store`，页面自己的 CSP：脚本、样式、图片、字体、请求、框架都只许本站，不许被嵌入）；`/assets/` 与 `/plugin-assets/` 下不存在的文件、非页面请求、其它方法一律 404，不回退。`/plugin-assets/` 先保留给插件自己的文件（还没有插件安装，现在总是 404）。
- 网关站点用 `--route /=console` 把整站交给控制服务（§7.8），页面与 `/api/` 同源。

## 8. 实现清单（host 与 adapter，实现哪个接口）

| 包 | 实现 / 角色 |
|---|---|
| `primitive/fsx` | （原语）openat2、原子写 |
| `primitive/execx` | （原语）唯一的 os/exec：固定 argv、超时、环境白名单、可选 stdin |
| `primitive/dbusx` | （原语）systemd1 总线连接、订阅、JobRemoved 关联、信号分发 |
| `primitive/procfs`、`primitive/inotify`、`primitive/dirwalk` | （原语）/proc 解析、inotify、目录遍历 |
| `primitive/websocket` | （原语）RFC 6455 帧编解码（两个方向）与服务端连接：握手、分片重组、ping/pong、消息上限、写超时、关闭握手 |
| `adapter/sqlite` | 主机代理的全部仓库与 `port.Store` |
| `adapter/snapshot` | `port.Snapshots`（安装/回滚用，不是备份） |
| `host/systemd` | `spi.Units`（控制、观测、临时单元）、`spi.UnitFiles`、`spi.Backend`（systemd） |
| `host/creds` | `spi.Creds` |
| `host/files` | `spi.Files` |
| `host/passwd` | `spi.Accounts`（`Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`） |
| `host/useras` | `spi.Dropped` |
| `host/fswatch` | `spi.TreeWatcher`、`spi.TreeScanner` |
| `host/proc` | `spi.Processes`、`spi.Ports` |
| `host/docker` | `spi.Backend`（docker，加 `Stats`、`Watcher`、`Starter`、`DockerInventory`、`Extension`），Docker Engine API over unix socket；不 import `execx` |
| `host/journald` | `spi.Anchor`（exec_log 记录逐条写入 journald） |
| `host/sshd`、`host/sshkeygen`、`host/packages` | `spi.Sshd`、`spi.KeyGen`、`spi.Packages` |
| `control/adapter/sqlite` | 控制服务的全部仓库（ctl.db） |
| `control/adapter/caddy` | `control/port.Gateway`（启动配置、渲染、`/adapt` 检查、`/load`、健康检查） |
| `control/adapter/argon2id` | `control/port.Passwords`（账号口令哈希） |
| `control/adapter/signkey` | `control/port.SigningKeys`（Ed25519、ECDSA P-256、RSA 3072 位密钥对） |
| `control/adapter/masterkey` | 控制服务主密钥（systemd 解密交付）与 `control/port.Sealer` |
| `control/adapter/acme` | `control/port.ACME` |
| `control/adapter/webhook` | `control/port.ChannelSender`（Webhook 外发适配器） |

共同验收：host 包有针对 `testkit` 假实现的**契约测试**（`spi/spitest`：同一套测试同时跑真实现与假实现）；需要 root/systemd 的在 harness 里跑。

---

### 7.11 长任务状态（`internal/app/task`）、ACME 注册与 Kubernetes 日志分页

- **`task_outcomes` 单一真相源（`internal/app/task`）**：长任务（扩展长任务与后台作业）的终态结果统一落盘于主机代理 SQLite `airctl.db` 的 `task_outcomes` 表，启动前强制校验 `Store != nil`；已彻底移除旧磁盘 `end` 文件双写/回退与 `Store == nil` 降级分支。
- **ACME 账户三阶段持久化意图（`internal/control/app/cert/acme.go`）**：注册 ACME 账户按三阶段推进——阶段 1 生成私钥、经主密钥封存并先持久化本地唯一待定意图行；阶段 2 向远端 ACME 目录发起并发安全注册；阶段 3 回填确认后的账户 KID（失败时保留待定行供后续恢复，不丢私钥、不产生孤儿账户）。
- **Kubernetes Pod 日志分页（`internal/host/kube/logs.go`）**：仅在 tail 模式（无游标且 `Since <= 0`）下向 apiserver 透传 `limitBytes`，forward 游标分页在本地强制 `MaxBytes` 以避免超长首行在游标推进前被截断；若响应在单秒内因 4 MiB 上限截断导致游标停滞，显式输出 `Warn` 告警日志。

---

## 17. 多节点、遥测与临时提权（node / telemetry / jit）

- **多节点联邦（`control/app/node`、`control/domain/node`）**：控制服务支持启用 Hub 模式，颁发一次性或可复用 join token；远端节点经 TLS 1.3 mTLS 节点会话（`control/server/nodesession.go`）接入并定期上报库存快照（`node.inventory.report`）与心跳；支持 Ed25519 签名的期望状态分发（`node.desired.*`）、跨节点配置同步（`node.sync.*`）与跨节点服务归档恢复（`node.restore.*`）。
- **实时遥测与 Prometheus 指标（`control/app/telemetry`、`control/server/metrics.go`）**：Hub 对各节点上报的 CPU、负载、内存、交换分区、磁盘、网络速率及累计流量维护 450 点内存环形缓冲（约 15 分钟 @ 2s），并按分钟/10 分钟双级聚合写入 `telemetry_rollup_1m` / `telemetry_rollup_10m` 与按月写入 `telemetry_traffic_monthly`；支持向前端推送实时遥测 SSE 流（`/api/nodes/telemetry/stream`）及按配置独立监听只读 Prometheus `/metrics` 端点；支持离线与阈值告警通知。
- **临时提权（`control/app/jit`、`control/domain/jit`）**：管理员可针对特定节点的主机用户申请有严格 TTL 上限的临时提权授权（`jit.grant.request`、`jit.grant.list`、`jit.grant.revoke`），后台巡检（`SweepExpired`）定时回收过期授权并清理内存终态租约；底层 `internal/primitive/lease` 的 `PurgeExpired` 保护 `StateRevoking` 租约不被提前清除，全生命周期记录审计链。

---
