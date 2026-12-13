# airctl 架构：模块设计

> **说明**：§1–§6 是设计期文档，现行的包名、op 名和装配方式以 `architecture.md` §2.4（模块契约）、§10（术语表）、§11（目录树）为准；其名字已按 2026-12-11 的重命名表机械更新，内部结构的描述可能比代码旧。§7、§8 已按当前代码（HEAD 6e7cdec）校对。§9 起是**规划中**的设计（尚未实现），写法与前面一致，并多一项"Contract"。

> 总纲见 `architecture.md`（分层、allow-map、阶段、删除清单）；表结构与 op 全表见 `schema.md`。
> 每个模块固定六项：**职责 / 层与包 / 关键接口 / 数据模型 / 依赖规则 / 验收标准**。验收标准都是可以写成自动化测试的断言；标 `[harness]` 的在真实 systemd 命名空间里跑，其余是单元/集成测试。

目录
1. 服务契约与后端适配器（spec 契约化）
2. 单一策略入口（policy）
3. 监控模块（monitor）
4. reconcile 循环
5. 密钥（secret）
6. 通知模块（notify）
7. 其余模块：契约 api、policy、journal、dispatch、wiring、daemon、service 其余用例、account/sshkey/sshd/system/audit/install、客户端
8. L3 适配器清单（现状）
9. 统一审计（audit，规划）
10. 备份（backup，规划）
11. 可观测性（metrics，规划）
12. 环境隔离（config，规划）
13. 网页前端（webui，规划）
14. 前后端接口契约（规划）
15. airctl 自身的升级通道（规划）
16. 多机部署预留（规划）
17. 文档站（规划）

---

## 1. 服务契约与后端适配器

### 1.1 职责

- `domain/service`：定义**服务契约**——一个服务"是谁、以谁的身份跑、怎么跑、airctl 盯它哪些东西、期望它处于什么状态"；做纯校验与分类。
- `domain/unit`：把契约翻译成 systemd unit 文本（纯函数），供 systemd 后端使用。
- `port.Backend`：后端抽象。`adapter/backend/systemd`、`adapter/backend/nohup` 是两个实现。
- `app/service`：服务用例（create/update/install/start/stop/…/adopt/register），只和契约与 `port.Backend` 打交道，不知道 unit 文件。

定位"登记 + 监管"：
- `origin=managed`：airctl 渲染并拥有产物（unit）；
- `origin=adopted`：外部 unit 被收编，原文已保存，之后按 managed 处理；
- `origin=registered`：只登记、只监管（观测 + 漂移报告 + 监控范围），airctl 从不修改它；
- 未登记：不在库里；监控模块把它列在"未登记"栏，**不阻止任何事**。

### 1.2 层与包

| 包 | 层 |
|---|---|
| `internal/domain/service` | L1 |
| `internal/domain/unit` | L1 |
| `internal/port`（`backend.go`） | L2 |
| `internal/adapter/backend/systemd`、`internal/adapter/backend/nohup` | L3b |
| `internal/app/service`、`internal/app/service/approval` | L4.1 |

### 1.3 契约（L1 `domain/service`）

```go
package service

type Origin string    // "managed" | "adopted" | "registered"
type BackendKind string // "systemd" | "nohup"

// Spec is the declared contract of one service. Every group is first-class;
// which groups are required depends on Origin (see Validate).
type Spec struct {
	Name        string      `json:"name"`        // [a-z][a-z0-9-]{0,47}，不得为 airctl / airctl-*
	Kind        string      `json:"kind"`        // server|workspace|agents|container|system（= /aircreach 下的分类目录）
	Description string      `json:"description"`
	Backend     BackendKind `json:"backend"`

	Run         RunIdentity   `json:"run"`         // 运行身份
	Exec        Exec          `json:"exec"`        // 进程怎么启动（registered 可为空）
	Unit        UnitConfig    `json:"unit"`        // 单元配置（后端无关的抽象；systemd 后端翻译）
	Credentials []Credential  `json:"credentials"` // 只含 secret:// 引用，见 §5
	Monitor     MonitorScope  `json:"monitor"`     // 监控范围
	Desired     Desired       `json:"desired"`     // reconcile 的期望状态
	DependsOn   []string      `json:"depends_on"`  // 预留：存储、校验格式、展示；不强制、不排序、不参与漂移
}

type RunIdentity struct {
	User  string `json:"user"`  // 必填；非 ops 身份需要 run_as 批准（绑定 spec 摘要）
	Group string `json:"group"` // 必填
	// 没有 SupplementaryGroups：渲染固定 SupplementaryGroups=（空）
}

type Exec struct {
	Argv       []string          `json:"argv"`        // argv[0] 绝对路径或相对服务目录；1..64 项；禁止控制字符
	WorkingDir string            `json:"working_dir"` // 相对服务目录，默认 "."
	Env        map[string]string `json:"env"`         // 明文环境变量；疑似秘密的键/值一律拒绝（AIR-UNSAFE），必须改用 Credentials
	EnvPaths   map[string]string `json:"env_paths"`   // HOME/TMPDIR/XDG_*，相对服务目录
}

type UnitConfig struct {
	Name           string   `json:"name"`            // managed 由 airctl 生成 "<name>.service"；adopted/registered 为外部 unit 名（可空=无 unit）
	Restart        string   `json:"restart"`         // on-failure|always|no
	RestartSec     int      `json:"restart_sec"`     // 1..600，默认 3
	Hardening      string   `json:"hardening"`       // "strict"（默认）| "relaxed"（需要 sandbox 批准；仅放开 NoNewPrivileges）
	ReadWritePaths []string `json:"read_write_paths"` // 相对服务目录；服务目录本身总是可写
}

type MonitorScope struct {
	Paths        []string `json:"paths"`         // 该服务拥有/使用的绝对路径（监控把这些归到"已登记"）；服务目录总是隐含在内
	Ports        []int    `json:"ports"`         // 应当由本服务监听的 TCP 端口
	Containers   []string `json:"containers"`    // 应当在运行的容器名
	ExternalDeps []string `json:"external_deps"` // 已声明的外部路径依赖（监控发现的外部依赖若在此列表内则标 declared）
}

type Credential struct {
	Name    string `json:"name"`    // 交付名（$CREDENTIALS_DIRECTORY/<name>），[a-z0-9_.-]{1,64}
	Ref     string `json:"ref"`     // secret://<name>（internal/secretref 解析）
	Deliver string `json:"deliver"` // "file"（默认）| "env:<KEY>" | "arg:<index>"（后两者经 __credexec 注入，见 §5）
}

// Desired 沿用 reconcile 首版：State running|stopped、Enabled *bool、Policy report|apply|auto。
// 变化：Ports 从 Desired 移到 Monitor.Ports；DependsOn 提升为 Spec 顶层字段。
type Desired struct {
	State   string `json:"state"`
	Enabled *bool  `json:"enabled"`
	Policy  string `json:"policy"`
}

// Record is a stored service.
type Record struct {
	Spec           Spec
	Origin         Origin
	Revision       int64  // CAS；不是版本号
	Installed      bool
	ArtifactDigest string // 后端产物（unit 文本）的 sha256
	Note           string
	CreatedAt, UpdatedAt int64
}

// Facts are what policy and reconcile need to know about a service,
// computed purely from the record, its approvals and the ops identity.
type Facts struct {
	Name, Kind      string
	Origin          Origin
	Backend         BackendKind
	RunUser, RunGrp string
	Approvals       []string // "run_as" | "sandbox"
	Plain           bool     // managed && systemd && run 身份 = ops && kind != system && 无批准 && hardening=strict
	Revision        int64
}

func (s *Spec) Normalize(ops Identity)
func (s Spec) Validate(origin Origin) error            // 返回 *validate.Error
func Classify(r Record, approvals []Approval, ops Identity) Facts
func Digest(s Spec) string                             // 批准绑定的摘要：不含 Desired、Monitor、DependsOn、Description
func TargetDir(root string, s Spec) string             // /aircreach/<kind>/<name>
```

校验矩阵（`Validate`）：

| 组 | managed / adopted | registered |
|---|---|---|
| `Run` | 必填 | 选填（填了就被 reconcile 核对） |
| `Exec` | 必填 | 必须为空 |
| `Unit.Name` | managed 自动生成；adopted 必填 | 选填 |
| `Unit` 其它 | 选填（有默认） | 必须为空 |
| `Credentials` | 选填 | 必须为空（airctl 不交付给它管不了的东西） |
| `Monitor` | 选填 | 选填（registered 的核心就是它） |
| `Desired.Policy` | report/apply/auto（auto 仅 managed 且 Plain） | 只能 report |
| `Backend` | systemd（nohup 不支持 managed） | systemd 或 nohup |

秘密拒绝规则（取代旧的 `HasSecret` 写 0600 方案）：`Exec.Env` 键匹配 `(?i)token|secret|passw|apikey|api_key|auth|credential|private`，或 `Exec.Argv[1:]` 中出现 `--token=…`、`-t` 后跟值等形式 → `AIR-UNSAFE: use credentials`。

### 1.4 单元渲染（L1 `domain/unit`）

```go
package unit

type Options struct {
	Root             string            // /aircreach
	CredentialPaths  map[string]string // credential name → 加密文件绝对路径（由 secret 用例解析出来）
	CredExec         string            // __credexec 绝对路径（只有 env:/arg: 交付才用）
}

// Render translates a managed/adopted spec into a hardened unit text.
// Deterministic: same input → byte-identical output (golden-tested).
func Render(s service.Spec, o Options) ([]byte, error)
func Quote(arg string) string
```

渲染固定项：`User=/Group=`、`SupplementaryGroups=`、`UMask=0007`、`NoNewPrivileges=yes`（relaxed 时 no）、`ProtectSystem=strict`、`ProtectHome=yes`、`ReadWritePaths=<服务目录> <声明的子路径>`、`PrivateTmp/PrivateDevices/ProtectKernel*/ProtectControlGroups/RestrictSUIDSGID/LockPersonality/RestrictNamespaces=yes`、`CapabilityBoundingSet=`；每个凭据一行 `LoadCredentialEncrypted=<name>:<path>`。**unit 文本里不可能出现秘密明文**（Render 的输入里就没有）。

### 1.5 后端接口（L2 `port/backend.go`）

```go
package port

type BackendCaps struct {
	Install, Remove, Start, Stop, Restart, Enable, Logs bool
	Observe bool // 所有后端都必须为 true
}

// Artifact is what a backend would put on the system for a spec.
type Artifact struct {
	Name   string // unit 名，或 nohup 的登记名
	Body   []byte // systemd：unit 文本；nohup：nil
	Digest string
}

// Observation is backend-neutral live state, fed to domain/reconcile.
type Observation struct {
	Present                         bool
	LoadState, ActiveState, SubState string
	UnitFileState                   string
	ArtifactDigest                  string   // 磁盘上产物的 sha256（managed/adopted）
	DropIns                         []string
	ExecStart                       []string
	User, Group                     string   // 单元配置里的
	MainPID                         uint32
	NRestarts                       uint32
}

// Backend translates a service contract and drives one runtime.
// Owned by app/service; implemented in adapter/backend/*.
type Backend interface {
	Kind() service.BackendKind
	Caps() BackendCaps
	Render(s service.Spec, o unit.Options) (Artifact, error) // 纯翻译，可在 Begin 前调用以写进计划
	Install(ctx context.Context, a Artifact) error           // 原子写 + daemon-reload + Verify
	Remove(ctx context.Context, name string) error
	Start(ctx context.Context, name string) (JobResult, error)
	Stop(ctx context.Context, name string) (JobResult, error)
	Restart(ctx context.Context, name string) (JobResult, error)
	SetEnabled(ctx context.Context, name string, on bool) error
	Observe(ctx context.Context, s service.Spec) (Observation, error)
	Current(ctx context.Context, name string) ([]byte, error) // airctl 当前装着的产物（drop-in 文本），无则 nil
}
// 不具备的能力返回 port.ErrUnsupported（core 映射为 AIR-UNSUPPORTED）。
```

- `adapter/backend/systemd`：用 `primitive/dbusx`（StartUnit/StopUnit/RestartUnit/EnableUnitFiles/DaemonReload，JobRemoved 关联）、`port.UnitFiles`（`adapter/unitfile`，`primitive/fsx` 原子写）、`domain/unit.Overrides`。**systemd unit 一律用 drop-in**：
  - `domain/unit.Overrides` 是唯一数据源，只产出"要覆盖哪些字段"（`[]Field{Section, Key, Values, Reset}`），不碰文件；列表型字段（`ExecStart`、`Environment`、`LoadCredentialEncrypted`、`ReadWritePaths`、`SupplementaryGroups`、`CapabilityBoundingSet`）带 `Reset`。只渲染服务契约里本来就有的字段，没有 `ExecReload`，也没有 `[Install]`。
  - 适配层把字段渲染成 `/etc/systemd/system/<unit>.d/50-airctl.conf`：按节输出，`Reset` 字段先写一行空赋值（如 `ExecStart=`）清空厂商的值再写新值，符合 systemd 的列表语义。厂商 unit 一字节不动。
  - **底座**：systemd 不加载"只有 drop-in、没有主 unit"的单元（真机 harness，systemd 257 实测：`LoadState=not-found`，`start` 报 Unit not found；放上最小底座后 `loaded` 并能启动）。所以 airctl 原生服务（没有厂商 unit）由 `adapter/unitfile` 在 `/etc/systemd/system/<unit>` 写一个最小底座：首行 airctl 标识注释、`[Unit] Description`、`[Install] WantedBy=multi-user.target`（`systemctl enable` 只从主 unit 读 `[Install]`），覆盖字段仍全部在 drop-in 里。已经有 unit 文件（厂商或管理员）时从不写底座。
  - Install：drop-in（和需要时的底座）原子写，root 0644 → 经 D-Bus `DaemonReload` → 核对 `LoadState=loaded`。Verify 在私有目录里把主 unit（厂商文件、已有的管理员文件或底座）和 drop-in 按同样布局放好后跑 `systemd-analyze verify`。
  - 卸载与清理：删 airctl 的片段文件，目录空了连目录一起删；底座只在首行是 airctl 标识时删；然后经 D-Bus `DaemonReload`。其他管理员的 drop-in 不动。
  - Observe 的 `DropIns` 不含 airctl 自己的片段（它不是漂移）；`ArtifactDigest` 是 drop-in 的 sha256。
Observe 读 D-Bus 属性（LoadState、ActiveState、SubState、UnitFileState、FragmentPath、DropInPaths、ExecStart、User、Group、MainPID、NRestarts）。
- `adapter/backend/nohup`：Caps 只有 `Observe`；Observe 通过 `primitive/procfs` 按 `Monitor` 范围找进程（exe 路径位于服务目录、或 `Exec.Argv[0]` 匹配），报告 `Present`、`MainPID`、uid/gid；写能力全部 `ErrUnsupported`。
- `adapter/backend.Registry`：`func (r *Registry) For(k service.BackendKind) (port.Backend, error)`（策略注册表）；未知后端 = `fault.Invalid`。

### 1.6 依赖规则

- `domain/service` 只 import `internal/validate`、`internal/secretref`；`domain/unit` 只 import `domain/service`。
- `app/service` 只经 `port.Backend` 操作运行时；**禁止** import 任何 adapter，也不再直接调用 `port.Units`/`port.UnitFiles`（这两个端口只给 reconcile 观测、monitor 列 unit、system 的临时单元用）。
- 后端适配器不读数据库、不做授权。

### 1.7 验收标准

1. `Validate` 表驱动测试覆盖 §1.3 矩阵每一格（每格至少一个正例一个反例）。
2. `Exec.Env{"API_TOKEN":"x"}`、`Argv` 含 `--token=abc` → `AIR-UNSAFE`，错误信息不含值本身。
3. `domain/unit.Render` golden 测试：同一输入两次渲染字节相同；含凭据时出现 `LoadCredentialEncrypted=` 且不出现任何凭据值。
4. `Digest` 只随 Run/Exec/Unit/Credentials 变化：改 `Desired`、`Monitor`、`DependsOn` 后 run_as 批准仍有效；改 `Run.User` 后批准失效（`AIR-UNSAFE: approval stale`）。
5. `depends_on` 写入一个不存在的服务名：create 成功、`service show` 原样显示、reconcile 不产生任何与之相关的漂移、unit 中没有 `After=`/`Requires=` 来自它。
6. `[harness]` systemd 后端：install → start → Observe(active) → stop → uninstall，drop-in 与底座消失且 DaemonReload 后 `LoadState=not-found`；收编的厂商 unit 卸载后回到厂商设置。
   - **收编服务的 uninstall 由操作者选择是否重启**（D-11）：删掉 drop-in 后不禁用，并解除收编（记录回到自建、unit 名回到默认）。`service.uninstall` 的参数 `restart` 对收编服务必填：`true` 时原来在运行的单元在同一个 plan 里以厂商配置重启（`unit.dropin.remove` 之后接 `unit.restart`，原来没运行的不启动）；`false` 时运行中的进程继续带着 airctl 的配置，直到下次重启（结果消息写明）；缺省为 `AIR-INVALID`，什么都不做。托管服务卸载是停止、禁用、删除底座和 drop-in，`restart: true` 为 `AIR-INVALID`。CLI `airctl service uninstall NAME [--restart|--no-restart]`：两个都给是用法错误；都没给时 CLI 先查 `service.show`，收编服务在终端里问“卸载后按厂商配置重启？[y/N]”，标准输入不是终端或带 `--yes` 时以用法错误退出（退出码 2），不猜。
7. nohup 后端：对 Start/Stop/Install 返回 `ErrUnsupported`，CLI 显示 `AIR-UNSUPPORTED`；Observe 能找到一个用测试进程模拟的服务。
8. archtest：`app/service` 若 import `adapter/...` 或引用 `port.UnitFiles` 即失败。

---

## 2. 单一策略入口（policy）

### 2.1 职责

对每个账号请求**恰好一次**回答"这个主体能不能对这个资源做这个操作，凭哪条规则，可见范围是什么"。只在 CTL 服务做（`control/app/authz`），守护进程不认账号。角色的权限是一串规则，按**不可变版本**保存：每次修改追加一个版本并移动角色的生效指针。一个账号可以挂任意多个角色（表 `policy_assignments`），权限取它们生效版本的并集；没有任何角色的账号只能做 `self` 类操作和本人资源上的 `self-or-admin` 操作。

### 2.2 层与包

- 模型与规则：控制面 L1 `internal/control/domain/policy`（`Class`、`Subject`（账号名 + 角色列表 + 绑定主机账号）、`Request`、`Resource`、`Decision`、`Evaluate`（判定并返回逐步记录）；角色模型 `Role`、`Version`、`Rule`、`Canonical`、`Digest`、`UserFactory`、`CheckRules`）
- 求值器：控制面 L4.1 `internal/control/app/authz`（`Authorize`、`Explain`）：只在类别由角色规则决定（public-read、service-op）、主体不是 admin 且有角色时，在一个读事务里取所有角色的生效版本（`PolicyRepo.Current`）
- 角色管理：控制面 L4.1 `internal/control/app/policy`（`policy.show`、`policy.role.show/history/create/edit/reset/rollback/delete`）
- 调用点：控制面 L4.2 `internal/control/app/dispatch`（唯一）
- 存储：`control/port.PolicyRepo`（ctl.db，表 `policy_roles`、`policy_role_versions`；版本只有插入与读取，没有修改或删除，只随自定义角色的删除级联删除）；角色分配 `policy_assignments` 由 `control/port.IdentityRepo` 读写（`RolesOf`、`Assignments`、`Assign`、`Unassign`、`RoleHolders`），解析主体时与账号在同一个读事务里读出
- 守护进程：`internal/domain/access` 只留调用方、操作类别和授权证明（`Grant`）的类型；`app/dispatch.Decide` 只认 `local-root` 与 `ctl-link`，账号请求用 CTL 带来的 `acting.grant`（见 daemon-spi 7.4）。

### 2.3 求值顺序

短路，默认拒绝：
1. op 不在内置类别表 → `default-deny`（启动自检保证不会发生）。
2. `LinkOnly` → 拒绝（只由 CTL 服务自己或本机 root 经链路发出，从不代账号）。
3. `Entry` → `builtin:entry`，Scope=public：入口在认出账号之前的表单（`identity.login`、`identity.logout`、`identity.oidc.discovery`/`jwks`/`token`），匿名也可以。
4. 没有登录的账号（主体账号名为空）→ 拒绝。
5. `Self` → `builtin:self`，Scope=own：只作用于调用者自己的操作（`identity.whoami`、`identity.totp.begin`/`confirm`、`identity.oidc.authorize`、`notify.list`/`count`、`policy.explain`），任何已登录账号都可以，永远不能写进角色规则（`CheckRules` 拒绝，archtest `TestSelfOpsNeverInRoles`）。
6. 是否 admin：主体的角色里有内置角色 `admin`（root 在本机连接上固定为 `admin`）→ `builtin:admin`，Scope=full。角色是授权器在判断的读事务里从 ctl.db 读出的（见 2.4），求值器不看主机账号、用户组或 uid。
7. `SelfOrAdmin`：Owner==User（或绑定的主机账号）→ `builtin:self`；否则拒绝。
8. 主体没有任何角色 → `no-role` 拒绝。
9. `PublicRead`：某个所持角色的生效版本里有一条规则**按名字**列出该 op → 允许，规则写 `role:<名字>`<版本>`，Scope 按资源取 own/public；否则拒绝。通配符从不覆盖公开读。
10. `AdminOnly` → 拒绝。
11. `ServiceOp`：对 `Resource.Service` **和** `Resource.Proposed`（两者都要满足）逐条匹配主体**所有**角色生效版本的规则（并集），规则按名字或 `service.*` 这类前缀通配符命中 op，选择器（名字、kind、`plain_only`）覆盖所有涉及的服务 → `role:<名字>`<版本>`。
12. 其余 → 拒绝（每一步的结论另带固定词 `ReasonCode`，见 refactor-plan 15.28），Reason 写明缺什么（"requires admin"、"service not plain: has run_as approval"、"no rule of roles … covers …"、"no role of … lists …"）。

### 2.4 调用位置与"只一次"的保证

- 唯一调用：`control/app/dispatch` 的授权步骤（授权 → 审计 intent → 处理 → 审计 result，见总纲 §2.5）。
- 一个快照：`control/app/authz` 在一个读事务里读 `meta.authz_revision`、账号行（不存在或停用 → 拒绝）、账号的角色与这些角色的生效版本，结论带上该版本号（`Decision.Revision`）。会话和 OIDC 令牌只认账号名。
- 长连接：分发器在每条流式消息前比较当前 `authz_revision`，变了就重新判断，不再允许则以 `AIR-DENIED` 结束流。
- 守护进程的处理函数签名 `func(c *module.Call) (any, error)`，`module.Call.Grant` 是 CTL 授权结论的证明；模块看不到角色，无从"再判一次"。需要按角色裁剪输出的读 op 只看 `c.Grant.Decision.Scope`。
- TOCTOU：账号请求先用 `access.describe` 取事实（含修订号），带 `acting.grant.revision` 转发；写 handler 在 `journal.Begin` 的检查函数里比较 `Grant.Resource.Revision` 与当前修订号，不等 → `AIR-CONFLICT`（不重新授权，客户端重试会重新走一次授权）。
- 每个 op 的资源载入器在 `module.OpDef.Resource` 注册。
### 2.5 数据模型

- `policy_roles(name, builtin, note, current_version, created_by, created_at)`：建库时插入内置行 `admin`（`current_version` 为 NULL，没有版本）与 `user`（`current_version=1`）；CHECK 约束保证只有 `admin` 没有生效版本。
- `policy_role_versions(role, version, rules, digest, source, factory_digest, created_by, created_at)`，主键 `(role, version)`，外键到 `policy_roles`（自定义角色删除时级联）；`source` ∈ factory/edit/reset/rollback；触发器拒绝任何 UPDATE（版本不可变，`TestVersionsImmutable`）。`rules` 是规范化规则的 JSON（op 与选择器列表排序去重，规则按 JSON 排序去重），`digest` 是它的 sha256；`factory_digest` 记下写入时 user 出厂模板的摘要（自定义角色为空）。
- `policy_assignments(account, role)`：主键 `(account, role)`，账号删除时级联，`role` 外键到 `policy_roles`（还有人持有的角色删不掉）。
- 规则 `{ops, selector}`：op 只能是 public-read 或 service-op 类（`Class.Delegable`）；通配符只选 service-op；带选择器的规则不能列公开读（`AIR-INVALID`）；Self、Entry、AdminOnly、SelfOrAdmin、LinkOnly 一律 `AIR-INVALID`，库里伪造的这类规则也不生效（求值先看类别）。选择器按整串精确匹配名字和 kind，不接受模式字符和空串。
- 内置角色：`admin` 锁死（不能建、改、重置、回滚、删除，`AIR-INVALID`）；`user` 的出厂模板 `policy.UserFactory` 是全部公开读的显式列表（archtest `TestUserFactoryIsThePublicReads` 保证与操作表一致，`TestFactoryTemplateDigestStable` 钉住摘要），可以 edit、reset（把出厂模板发布为新版本）、rollback。不预置任何自定义角色。
- 出厂默认变化（T-23）：建库时 `meta.factory_digest.user` 记下模板摘要；CTL 启动时 `policy.Module.CheckFactory` 发现摘要不同 → 给管理员发一条去重通知（键 `policy.factory.user:<摘要>`，列出 reset 会增加和去掉的 op），再记下新摘要；从不改变 user 的生效版本（`TestFactoryChangeNotifiesOnly`）。
- 授权版本号 `meta.authz_revision`：触发器在角色创建删除、版本发布、分配增减、账号停用启用删除、绑定解绑的同一事务里加一；每个成功回复带上它（写操作带处理后的值）。
- 变更预览：角色写与分配增减的回复带 `change`（op × 选择器的新增与移除、受影响账号数）；带 `dry_run` 时只在读事务里算出它，不写库、不动版本号，审计 outcome 为 `dry-run`。改变权限的操作全是 admin-only，admin-only 进不了角色，因此没有提权路径。
- 写操作（一个请求一个 ctl.db 事务）：`create` = 角色行 + 第 1 版（source=edit）；`edit NAME --expect-version N --rules` 整版替换；`reset user --expect-version N`；`rollback NAME --to M --expect-version N` 追加 source=rollback 的新版本（内容复制第 M 版，历史不改写）；生效版本不是 N → `AIR-CONFLICT`，什么都不写。`delete` 只删没人持有的自定义角色（`AIR-CONFLICT`）。每个写在事务内与提交后各有崩溃点 `ctl.policy:before-commit` / `ctl.policy:after`。

### 2.6 依赖规则

- `control/domain/policy` 只 import 控制面领域与 `fault`；守护进程的 `domain/access` 不含求值规则。
- `control/app/authz` 只被 `control/app/dispatch` 使用；只通过 `control/port.PolicyRepo` 读角色的生效版本，不写任何东西，不做其它 I/O（数据在分派打开的同一个读事务里读入）。
- 授权不依赖请求 JSON：`policy` 只接受 `access.Request`。

### 2.7 验收标准

1. **权限矩阵测试**：(主体 ∈ {root, admin 角色账号, 自定义角色账号（测试夹具角色，如 deployer）, user 账号, CTL 服务连接, 内部 reconciler}) × (全部 op) × (资源 ∈ {Plain 服务, 有 run_as 批准的服务, registered 服务, 自己的 key, 别人的 key}) 的期望结果写成一张 golden 表，任何变化必须改表。
2. archtest `policy-entry`：`control/app/authz` 之外出现 `.Evaluate(` 调用即失败；仓库里搜索不到 `authorize(`、`privileged(`、`IsAdmin(`（`IsAdmin` 只作为 `policy` 的未导出函数存在）。
3. 每个请求的 CTL 审计恰好一条意图、一条结果，且 `rule` 字段非空（`TestEveryRequestAuditedTwice`，含拒绝、含 handler 出错）。
4. 角色规则不能越界：规则里写 `user.create`、`policy.role.edit`、Self 类 op 或给公开读带选择器 → `policy.role.edit`/`create` 返回 `AIR-INVALID`（`TestPolicyRuleValidation`、`TestSelfOpNeverPermitted`）。
7. 版本：过期的 `expect_version` → `AIR-CONFLICT`（`TestEditStaleVersionConflict`）；reset 把出厂模板发布为新版本（`TestResetPublishesFactoryAsNewVersion`）；rollback 追加副本并前移指针（`TestRollbackMovesPointer`）；崩溃前后版本与指针全有或全无（`TestCR_CTLPolicyCrash`）。
5. `selector.plain_only=true` 时，自定义角色账号对有 run_as 批准的服务 `service.stop` → 拒绝，Reason 含 "not plain"。
6. create/update 用 Proposed 事实：自定义角色账号提交 `run.user=root` 的 create → 拒绝（即使当前资源不存在）。
7. TOCTOU：在授权后、Begin 前插入一次 revision 变更（测试钩子）→ `AIR-CONFLICT`，无副作用。
8. `policy.explain --as <user> <op> <resource>` 输出与真实授权的决定一致（属性测试随机抽样 1000 组）。

---

## 3. 监控模块（monitor）

### 3.1 职责

持续扫描专有目录 `/aircreach`：
- 把看到的东西分成**已登记**（被某个服务记录覆盖）和**未登记**两栏；
- 发现并报告**外部路径依赖**（服务用到的 `/aircreach/<kind>/<name>` 之外的路径）；
- **只报告，从不阻止、从不修改**（不 chmod、不删、不停进程）；
- 兼作**部署后健康检查**（`monitor.check NAME`）。

### 3.2 方案选择：inotify 浅层监视 + 定时全量扫描（不用 fanotify）

| 维度 | inotify（选用） | fanotify |
|---|---|---|
| 要看的事件 | 我们需要的是"条目级"变化：分类目录下出现/消失/改名/改属主的服务目录、根下出现异常条目 | 适合"整个文件系统的内容访问审计" |
| 作用范围 | 只给 `/aircreach`、5 个分类目录、每个服务目录本身加 watch（深度 ≤ 2），watch 数 ≈ 服务数 + 6 | 能报告创建/删除/改名的模式要 `FAN_REPORT_DFID_NAME` + `FAN_MARK_FILESYSTEM`，标记的是**整个文件系统**（`/aircreach` 多半就在根分区），需要在用户态丢弃绝大多数无关事件 |
| 权限 | root 守护进程即可 | 需要 `CAP_SYS_ADMIN`，扩大守护进程沙箱 |
| 深层内容 | 不监视（node_modules 之类会耗尽 watch 上限）；交给定时全量扫描 | 也会被深层写入淹没 |
| 实现 | `golang.org/x/sys/unix.InotifyInit1/AddWatch`，无第三方依赖 | 同样无第三方库，但解析 FID/句柄更复杂 |

结论：实时性只需要到"条目级"，用 inotify 浅层监视（`IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF`），收到事件后对**该条目**做一次增量扫描；深层内容（符号链接逃逸、权限、外部依赖）由**定时全量扫描**（默认 10 分钟，`monitor.scan` 可手动触发）覆盖。inotify 队列溢出（`IN_Q_OVERFLOW`）或 watch 上限不足时，自动触发一次全量扫描并发一条 warn 通知。

### 3.3 层与包

| 包 | 层 | 内容 |
|---|---|---|
| `internal/domain/monitor` | L1 | 条目分类、外部依赖判定、发现（finding）去重键、健康检查判定（纯） |
| `internal/port`（`watch.go`、`procs.go`） | L2 | `TreeWatcher`、`TreeScanner`、`Processes`、`ContainerMounts` |
| `internal/primitive/inotify` | L3a | inotify 原语 |
| `internal/adapter/fswatch` | L3b | 实现 `TreeWatcher`（维护浅层 watch 集、目录改名重挂） |
| `internal/adapter/scan` | L3b | 实现 `TreeScanner`（openat2 `RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV`，不跟随符号链接，只 `readlinkat`；条目数/深度/时间预算） |
| `internal/adapter/procs` | L3b | 实现 `Processes`（`/proc/<pid>/{exe,cwd,fd,status,cgroup}`、`/proc/net/tcp{,6}`） |
| `internal/app/monitor` | L4.1 | 用例与后台循环 |

### 3.4 关键接口

```go
package monitor // internal/domain/monitor

type Category string // "registered" | "unregistered" | "system"（.system、backups 等 airctl 自己的目录）| "ignored"

// Item is one top-level thing under /aircreach: /aircreach/<kind>/<name>,
// or an unexpected entry directly under /aircreach.
type Item struct {
	Path      string
	Kind      string // 分类目录名，根下异常条目为 ""
	Name      string
	Category  Category
	Service   string // 已登记时的服务名
	UID, GID  uint32
	Mode      uint32
	IsDir     bool
}

type DepSource string // "unit" | "symlink" | "process.exe" | "process.cwd" | "process.fd" | "container.mount" | "spec"

type ExternalDep struct {
	Item     string    // 归属条目路径
	Path     string    // 外部路径
	Source   DepSource
	Detail   string    // 例如 "ExecStart"、"fd 7"、"bind /var/lib/x"；不含文件内容
	Declared bool      // 在 spec.Monitor.ExternalDeps 里声明过
}

type FindingKind string // "unregistered" | "external_dep" | "symlink_escape" | "world_writable" | "owner_mismatch" | "path_missing" | "unit_outside_registry"

type Finding struct {
	Kind     FindingKind
	Subject  string // 条目路径或服务名
	Detail   string
	Severity string // info|warn
	Key      string // 去重键 = sha256(kind|subject|规范化 detail)
}

// Classify assigns categories from the registry (pure).
func Classify(items []Item, services []service.Record, root string) []Item
// ExternalDeps decides which observed paths are external to an item.
// SystemAllow (/usr, /lib*, /etc/ssl, /etc/ld.so.*, /proc, /sys, /dev, /run/systemd, /tmp of PrivateTmp…) are never reported.
func ExternalDeps(item Item, observed []ObservedPath, spec *service.Spec) []ExternalDep
func Findings(items []Item, deps []ExternalDep, services []service.Record) []Finding

// Health check (post-deploy).
type CheckResult struct {
	Service string
	Status  string        // pass|warn|fail
	Checks  []CheckItem   // reconcile 漂移、稳定窗口内 active 且 NRestarts 未增加、声明端口由本服务监听、声明路径存在且属主正确、无新的未声明外部依赖
}
func Judge(in CheckInput) CheckResult
```

```go
package port

type TreeEvent struct {
	Path string
	Op   string // create|delete|move|attrib|overflow
}

// TreeWatcher watches /aircreach shallowly (depth ≤ 2).
type TreeWatcher interface {
	Watch(ctx context.Context, root string, depth int) (<-chan TreeEvent, error)
}

type ScanLimits struct {
	MaxDepth   int           // 默认 8
	MaxEntries int           // 默认 200000
	Budget     time.Duration // 默认 60s；超出则标记扫描不完整
}

type ScanEntry struct {
	Path       string
	UID, GID   uint32
	Mode       uint32
	LinkTarget string // 符号链接目标（不解析）
}

type TreeScanner interface {
	Items(ctx context.Context, root string) ([]monitor.Item, error)                         // 只列顶层条目
	Walk(ctx context.Context, dir string, l ScanLimits, fn func(ScanEntry) error) (complete bool, err error)
}

type Processes interface { // reconcile 首版已有，扩展 Paths
	Process(pid uint32) (ProcessInfo, error)
	Listeners() ([]Listener, error)
	Paths(pid uint32) ([]monitor.ObservedPath, error) // exe、cwd、fd 目标（只 readlink，不打开）
	All() ([]ProcessInfo, error)
}

type ContainerMounts interface {
	Mounts(ctx context.Context, container string) ([]string, error) // docker inspect 的 bind 源路径
}
```

```go
package monitor // internal/app/monitor

type Module struct{ /* Deps: TreeWatcher, TreeScanner, Processes, ContainerMounts, Units, ServiceRepo, MonitorRepo, Clock, module.Notifier */ }

func (m *Module) Ops() []module.OpDef     // monitor.items / monitor.scan / monitor.check（monitor.findings 在 CTL）
func (m *Module) Run(ctx context.Context) // 后台：inotify 事件 → 增量扫描；定时全量扫描；每次扫描发 fs.scanned 报告
```

未登记的判定来源（全部只读）：
1. `/aircreach/<kind>/<name>` 不被任何服务的服务目录或 `Monitor.Paths` 覆盖；
2. `/aircreach` 根下除分类目录、`.system`、`backups` 外的条目；
3. systemd unit（`port.Units.List`）的 `ExecStart`/`WorkingDirectory`/`FragmentPath` 落在 `/aircreach` 下但没有对应服务 → `unit_outside_registry`；
4. 监听端口的进程 exe/cwd 落在 `/aircreach` 下但没有对应服务。

### 3.5 数据模型

守护进程（airctl.db）：`fs_items`、`fs_scans`（机器事实：条目与扫描记录）。每次扫描完成后，守护进程把这次扫描去重后的全部 finding 作为发件箱事件 `fs.scanned`（`api.FsScanned`：mode、complete、started_at、resolve_before、findings）发给 CTL；完整的全量扫描带 `resolve_before` = 上一次完整全量扫描的开始时间。报告因崩溃丢失时由下一次扫描补上（finding 是快照）。

CTL（ctl.db，15.17 后）：`monitor_findings` 由 `control/app/monitor` 持有，它是 `fs.scanned` 的 feed 处理器。finding 用去重键 upsert：同键持续存在只更新 `last_seen`（取扫描自己的时间，所以重放写出同样的值）；`resolve_before` 之前就不再出现的写 `resolved_at`（即连续两次完整全量扫描都没看到）。新的警告级 finding（首次出现或 resolved 后复现）→ 先通知（topic `monitor.<kind>`，受众 admins，事件键 = 事件键 + finding 键，重放不重复通知），再写库，最后发 CTL 事件 `monitor.finding`。崩溃点 `ctl.monitor:before`（通知后、写库前）与 `ctl.monitor:after`（写库后、事件保存前），见 `TestCR_CTLMonitorCrash`。`monitor.findings`（AdminOnly）在 CTL。

### 3.6 依赖规则

- `app/monitor` 只读：它依赖的端口没有任何写方法（`TreeScanner`、`Processes` 只读；仓库只写 `fs_items`、`fs_scans`）。archtest：`app/monitor` 不得引用 `port.Backend`、`port.Files`、`port.Accounts`。
- 扫描永不跟随符号链接，不跨挂载点，不读文件内容（只 stat/readlink）。
- `/aircreach/.system/state` 只列为 `system`，不进入（避免触碰数据库与 `.cred`）。

### 3.7 验收标准

1. 在测试根里建 `server/a`（已登记）、`server/b`（未登记）、根下 `stray.txt` → `monitor.items` 两栏分别是 `[a]` 与 `[b, stray.txt]`，`.system` 归 `system`。
2. 新建 `workspace/c` 后 ≤ 2s 内出现在未登记栏（inotify 路径）；把 inotify 关掉（假 watcher 只发 overflow）后，下一次全量扫描能发现它。
3. `server/a/link -> /etc/shadow` → `symlink_escape` finding；扫描过程中 `/etc/shadow` 从未被 open（假文件系统计数）。
4. 测试进程 cwd 在 `server/a`，打开 `/srv/data/x` → `external_dep`（source=process.fd）；在 `Monitor.ExternalDeps` 声明 `/srv/data` 后该依赖标 `declared=true` 且不再产生 warn。
5. **只报告不阻止**：整套测试中监控模块对假 `Files/Backend/Accounts` 的写调用次数 = 0；未登记服务照常运行，`service.*` op 对它无任何拦截。
6. `monitor.check NAME`：服务 active 且 10s 窗口内 NRestarts 未变、端口在听 → pass，退出码 0；端口未听 → fail，退出码 2；仅有未声明外部依赖 → warn，退出码 1。`[harness]` 跑一次真实服务。
7. 预算：20 万条目的合成树上全量扫描 ≤ 60s 或标记 `complete=false` 并通知，不阻塞 API（扫描在独立 goroutine，读事务不跨扫描）。
8. 同一 finding 连续扫描 10 次只产生 1 条通知。

---

## 4. reconcile（CTL 服务）

### 4.1 职责

reconcile 是 CTL 服务的模块（`internal/control/app/reconcile`，纯规则在 `internal/control/domain/reconcile`）。它比较期望状态（服务记录：期望运行态、策略、契约渲染出的 ExecStart、运行身份、已安装产物摘要、监控范围）与守护进程报告的机器事实（链路只读 `state.service`：unit 运行态、进程身份、端口、产物摘要），产出漂移；按服务的 `Desired.Policy` 决定每项漂移能否纠正：`report`（默认，只报告）、`apply`（管理员审阅绑定观测指纹的计划后执行）、`auto`（CTL 服务自动执行低风险 start/enable，**显式选择**且仅限 Plain 的 managed 服务）。守护进程不再有 reconcile：它只报告机器事实、执行 plan。

### 4.2 沿用的规则

- `Diff(Target, Observed) []Drift`、`Drift{Field, Expected, Actual, Action, Risk, Permit, Blocked}`；
- 动作集合 start/stop/enable/disable 可执行，reinstall/investigate 只提示；
- 任一高风险漂移阻止 start/enable（"不为说不清来历的 unit 背书"）；
- `Fingerprint(Target, Observed)`：计划只在指纹仍匹配时可 apply；计划带 `ID` 和过期时间（15 分钟），只给能 apply 的主体（Scope full），存在 CTL 服务内存里，重启即失效；
- op：`reconcile.plan`、`reconcile.status`（public-read）、`reconcile.apply`（service-op，确认档 click）。

### 4.3 数据来源与端口

| 端口 | 第一版实现 | 之后 |
|---|---|---|
| `Services`：服务记录 → `domain/reconcile.Record` + 策略事实 | `LinkServices`：以 CTL 自身身份经链路调 `service.list`/`service.show`；`service.show` 的 `expected` 给出 `installed_digest`、`exec_start`、解析后的 `uid/gid` | service 子批 2 换成 ctl.db；子批 3 后改用 owned 偏差并删掉摘要比对 |
| `Machine`：机器事实 | 链路 `state.service`（只返回机器事实，不是过渡接口） | 不变 |
| `Plans`：纠正 | `control/app/machine.Planner` 发 plan（`unit.enable/disable/start/stop`） | 不变 |

`TargetFrom(Record)`：已安装的 managed/adopted 服务（Rendered）比对产物摘要、ExecStart 与运行身份；registered 只比对它声明的身份；nohup 后端缺进程即漂移。

### 4.4 触发与节奏

- **事件触发**：两路，互不依赖。① 守护进程事件：CTL 的事件读取（`control/app/feed`）把 `reconcile.TriggerKinds`（`unit.state`、`unit.job`、`unit.files`、`owned.drift`、`plan.apply`）交给 reconcile。② CTL 自己的业务事件：服务模块在业务变更提交后发布 `service.*`（`reconcile.BusinessKinds`：created/updated/deleted/desired/installed/uninstalled/registered/adopted/start/stop/restart/enable/disable/backup/redelivered/run_as_*/sandbox_*），装配层（`control/app/wiring`，L4.3 组合根）用 `events.Log.Subscribe(reconcile.BusinessKinds, rec.Trigger)` 订阅；服务模块不引用 reconcile，reconcile 不引用服务模块，events 也不引用 reconcile。订阅回调在追加成功后调用，进程崩溃时丢失的那一次由 reconcile 的定时兜底核对补上。触发名不手写：发布和订阅引用同一组常量 `internal/api/events.go`；`archtest` 的 `TestReconcileTriggersArePublished` 检查 TriggerKinds 每个都由守护进程发布、BusinessKinds 每个都由 CTL（`internal/control/app`）发布。处理器只做"请求一次核对"（合并、250ms 去抖），重复触发不改变任何东西，每种都有回放用例。
- **密钥轮换的重投递**：rotate 只在自己的那个写事务里写待重投递记录，提交后唤醒服务模块的重投递循环（`Wake`，不阻塞、不发请求）；循环（`service.Module.Run`，CTL 服务启动的后台 goroutine）在被唤醒、上一次运行留下的请求全部结算完（Settle 结束时唤醒）以及每 5 分钟兜底时逐项处理（同在 CTL 服务，不经事件 feed）。不允许在一个请求里分派另一个请求：`Dispatch` 发现上下文里已有请求就以 AIR-INTERNAL 拒绝，不写审计、不进处理函数（`TestNestedDispatchRefused`）。对每条待重投递记录，内部主体 `system:secret-rotation` 经 `Dispatch` 发一个 `service.redeliver {service, secret}` 请求（`reason_code` `secret-rotated`，请求号每次新取，理由同自动纠正：处理函数从记录和重新渲染的 drop-in 判断，已在当前版本只删记录，重放不会重复投递）。处理函数对引用该密钥、已安装且批准仍有效的服务发一个计划（unit.dropin.apply（expect = 当前 drop-in 摘要）→ 运行中则 restart），已在当前版本的服务跳过（幂等）。队列项带要投递的版本（`secret_redeliveries.version`）：投递前又轮换一次只把版本抬高，投递成功只删除仍是该版本的项，所以中间的轮换不会被吞掉。结果对前端和 CLI 可见：每次投递成功发 feed 事件 `service.redelivered`（subject 服务名，data `secret <名> version <n>`），每次失败在请求结束后由循环发 `service.redeliver_failed`（data 再加错误码），并经通知模块告诉管理员（去重键 `secret-redeliver-failed:<服务>:<secret>:<版本>`，同一服务同一版本只通知一次）。轮换和重投递不是原子的：重投递失败或未发生时，绑定记录的已投递版本不变（prune 保留该版本），reconcile 用"记录现在渲染出的摘要 ≠ 已安装摘要"报告 `unit.render` 漂移（动作 reinstall），直到重投递或重新 install。
- **兜底核对**：运行时设置 `reconcile.fallback_seconds`（默认 600，范围 60..86400，`system settings set` 改，下一次等待即生效），只兜住没有事件报告的变化。守护进程原来的 `reconcile_interval_seconds` 配置已删除；owned 扫描固定 10 分钟。

### 4.5 一次核对

1. 列出要核对的服务（已安装的 managed/adopted 与 registered），一次 `state.service` 取机器事实，算漂移；
2. 同一事务写 ctl.db `reconcile_drift`（每服务一行：指纹、漂移 JSON、since、checked_at），删掉不再核对的服务；
3. 指纹变化才发 `reconcile.drift / reconcile.converged` 业务事件（source=ctl）和管理员通知（去重键按服务）；
4. auto 档的动作经频率预算（每服务 10 分钟内 3 次，超出发 `reconcile.suppressed`）后执行。

### 4.6 纠正与审计

- 一次请求的所有纠正合成**一个 plan**，在请求自己的幂等键（`ctl:<request id>`）下发出，守护进程整组执行或整组回滚；提交后经 `state.service` 复核，未收敛只报 `reconcile.failed`（plan 已提交，不再回滚），收敛则发 `reconcile.corrected`。
- 自动纠正是一个完整的请求：内部主体 `system:reconcile` 经 `Dispatch` 发 `reconcile.correct {service, actions}`，和普通请求走同一条授权、审计、plan 路径。审计 intent 的 actor 是这个主体、via `internal`、规则 `internal:system:reconcile`、`reason_code` `auto-correct`、理由带 `(service <名>)`；result 的 `exec_seq` 是守护进程审计里该 plan.apply 请求那条记录的 seq。处理函数重新观测这个服务，`actions` 必须仍然等于 auto 策略此刻允许的纠正，否则 AIR-CONFLICT（核对与请求之间状态变了，下一轮再判断）。请求号每次新取：纠正由新的观测决定，已收敛就不再发；固定请求号会让回滚或未收敛的那次纠正永远占着键、不能重试。CTL 服务在两条审计之间停止时，重启后由 Settle 经 `plan.query` 补写（未发出或回滚 → AIR-INTERRUPTED；已提交 → ok 带 exec_seq）。
- 守护进程侧原来的 `internal-only` 类别、`internal` 确认档、内部主体与 `reconcile.correct` 操作已删除。

### 4.7 健康视图

守护进程的 `system.health` 不再带 `drift/services`，`service.list/status/show` 不再带漂移字段，`airctl status` 不再打印漂移数；偏差数由 CTL 的 `reconcile.status`（`drifted`）提供。

### 4.8 依赖规则

- `control/domain/reconcile` 纯函数，不 import 守护进程任何包；
- `control/app/reconcile` 只经端口取记录和机器事实、只经 plan 改机器；不改 spec、不重装 unit、不碰 registered 服务；不处理 `depends_on`。

### 4.9 验收标准

1. `control/domain/reconcile` 单测（Diff 矩阵、指纹、TargetFrom）通过。
2. `report` 服务：外部 stop 后出现 `state` 漂移、一条事件与一条通知，不纠正；漂移不变时重复核对不再产生事件。
3. `auto` + Plain：外部 stop/disable → 由事件触发的核对自动 start/enable；授权审计有 `reconcile.correct` 的 intent/result，result 的 exec_seq 指向守护进程审计里的 `plan.apply`。`[harness]`
4. 非 Plain 或有高风险漂移：auto 不执行（start/enable 项 `blocked`）。
5. `reconcile.apply` 时观测已变（指纹不符）→ `AIR-CONFLICT`，无副作用。
6. 自动纠正途中 CTL 服务在 `ctl.plan:before/after` 被 kill → Settle 补写（interrupted / ok 带 exec_seq），重启后的核对使服务收敛（崩溃套件）。

---

## 5. 密钥（secret）

### 5.1 职责

- 数据库只存 `secret://<name>` 引用和元数据，**永不**存明文；
- 真值用 `systemd-creds encrypt` 加密后单独落盘；
- 服务通过 systemd `LoadCredentialEncrypted=` 拿到明文（systemd 在启动服务时解密到服务私有的 `$CREDENTIALS_DIRECTORY`）；
- 秘密**永不**出现在 unit 文件、审计、API 响应、事件、通知、journal 计划、日志里；
- 轮换（rotate）是一等操作；
- komari-agent 改为专用系统账号 + 新 token。

### 5.2 层与包

| 包 | 层 |
|---|---|
| `internal/secretref` | L0（两面共用）：引用语法、名称校验、版本路径规则 |
| `internal/port`（`creds.go`）、`control/port`（`secret.go` 的 `SecretRepo`） | L2 |
| `internal/adapter/creds` | L3b：经 `execx` 调 `systemd-creds encrypt/decrypt`（固定 argv，明文只走 stdin），经 `fsx` 原子落盘 |
| `internal/control/app/secret`（CTL）、`internal/app/plan`（secret.version.* 执行器） | L4.1 |
| `cmd/airctl __credexec` | 组合根的隐藏角色：读 `$CREDENTIALS_DIRECTORY/<name>`，按 `env:`/`arg:` 规则注入后 `execve` 目标（无 shell） |

### 5.3 关键接口

```go
package secretref

type Ref struct{ Name string } // secret://<name>，name = [a-z0-9][a-z0-9._-]{0,62}(/[a-z0-9][a-z0-9._-]{0,62})?，例如 komari-agent/token

func Parse(s string) (Ref, error)
func (r Ref) String() string
// VersionPath is where version v of a secret lives (deterministic, under state).
func VersionPath(stateDir string, r Ref, v int) string // <state>/secrets/<name>/<v>.cred
```

```go
package port

// Creds encrypts secret material for systemd. Plaintext is passed as
// []byte, never as a string field of any struct that gets logged.
type Creds interface {
	// Encrypt writes an encrypted credential bound to credName to path
	// (atomic, 0600 root). Plaintext goes to systemd-creds via stdin.
	Encrypt(ctx context.Context, credName string, plaintext []byte, path string) error
	// Check proves a file decrypts (used by verify-live) without returning the value.
	Check(ctx context.Context, credName, path string) error
	Remove(ctx context.Context, path string) error
	KeyMode() string // "host" | "host+tpm2"
}

type SecretRepo interface {
	GetSecret(name string) (SecretMeta, error)
	ListSecrets() ([]SecretMeta, error)
	PutSecret(m SecretMeta, expect int64) error
	DeleteSecret(name string, expect int64) error
	PutVersion(v SecretVersion) error
	ListVersions(name string) ([]SecretVersion, error)
	DeleteVersion(name string, v int) error
	Bindings(name string) ([]string, error) // 引用它的服务（由 services.spec 派生，sqlite 里用 secret_bindings 表维护）
}

type SecretMeta struct {
	Name      string
	Current   int    // 当前版本
	Revision  int64
	CreatedBy string
	CreatedAt, RotatedAt int64
	Note      string
}

type SecretVersion struct {
	Name       string
	Version    int
	Path       string
	CipherSHA  string // 密文 sha256（用于发现被篡改/丢失；不是明文的哈希）
	State      string // active|retiring|retired
	CreatedAt  int64
}
```

```go
package api

// Redactor is implemented by params of Sensitive ops: the audit hash, the
// journal plan and every log line use Redacted(), never the raw params.
type Redactor interface{ Redacted() any }

type SecretSetParams struct {
	Name  string `json:"name"`
	Value []byte `json:"value"` // base64 on the wire；Redacted() 置为 nil
	Note  string `json:"note"`
}
```

### 5.4 流程

> 15.15（secret 批次）后的现状：secret 业务在 CTL 服务（`control/app/secret`，ctl.db），守护进程只执行 `secret.version.seal` / `secret.version.remove`（daemon-spi 7.2）。下面是现行流程。

**设置（`secret.set`，AdminOnly，Sensitive）**：CLI 从 TTY 无回显读取（或 `--from-stdin`）；审计哈希按 `Redacted()` 请求求；CTL 用 pending 变更（不含 value）发一个 seal 步骤（版本 1），plan 提交后写 `secrets`、`secret_versions` 并发 `secret.set` 事件。plan 的 value 在守护进程写 journal 与审计前由 `Plan.Redacted` 去掉。

**绑定**：服务 spec 的 `Credentials[i].Ref` 写 `secret://…`；install 时服务模块读 ctl.db 的当前版本，用 `secretref.VersionPath(<state>, ref, current)` 推出路径渲染 `LoadCredentialEncrypted=`，并把每个凭据投递的版本记进 `secret_bindings.delivered`。引用不存在的 secret 在 install 时 `AIR-NOT-FOUND`。

**`env:`/`arg:` 交付**：渲染为 `ExecStart=<airctl> __credexec --env KOMARI_TOKEN=token -- <argv…>`，明文只在被启动进程的内存里。

**轮换（`secret.rotate`）**：CAS 写元数据，active 版本标 retiring，新版本 active，发 seal 步骤；同一事务里给每个绑定服务写一条待重投递记录（`secret_redeliveries`），提交后由服务模块的重投递循环逐条作为独立请求投递（不在 rotate 请求里），投递成功在记录新版本的同一事务里删掉那条；失败的留在队列，循环下一轮再投（幂等）。重投递失败不算轮换失败：旧版本保持投递，prune 保留它。

**清理（`secret.prune`）**：只删没有任何绑定还记录为已投递的 retiring 版本；只剩在用版本时 `AIR-CONFLICT`。守护进程底线：被任何 unit drop-in 引用的版本文件拒绝删除（冲突）。删除前密文存进 journal 备份，可回滚。

**删除（`secret.delete`）**：有绑定服务则 `AIR-CONFLICT`；否则每个未 retired 的版本发一个 remove 步骤，提交后删记录。

### 5.5 komari-agent 改造（部署时手动步骤，写进 P8 迁移清单）

1. 新建系统账号：`airctl user create komari-agent --kind system`（nologin、无家目录登录、主组 `komari-agent`）。
2. 在 komari 面板里为该节点**生成新 token**，旧 token 作废。
3. `airctl secret set komari-agent/token`（TTY 输入新 token）。
4. 重建服务：`service create komari-agent --kind agents --backend systemd --run-user komari-agent --run-group komari-agent --exec … --credential token=secret://komari-agent/token,deliver=<env:…|arg:…>`；`service run-as approve`（非 ops 身份需要批准）；`service install`。
5. 销毁旧材料：旧 drop-in（含旧 token 明文时）用 `shred -u` 删除；确认 `rg` 在 `/etc/systemd`、`/aircreach/.system/state`、`journalctl` 输出里找不到旧 token。
6. `monitor.check komari-agent` 通过。

### 5.6 依赖规则

- 只有 `app/secret` 能调用 `port.Creds.Encrypt`；其它模块只能拿到"引用 → 路径"的解析结果（`secret.resolver`，由 wiring 按 Contract 注入）。
- `adapter/creds` 的 execx 调用：argv 固定为 `systemd-creds encrypt --name=<credName> --with-key=<mode> - <tmp>`，明文写 stdin；`execx` 增加 `Stdin []byte` 选项（只此一处使用），环境变量白名单为空。
- 任何 API 结果类型不得有名为 `Value`/`Plaintext` 的字段（api 包反射测试）。

### 5.7 验收标准

1. **秘密不出现扫描**：用随机 32 字节高熵测试值跑 set → bind → install → rotate → uninstall → delete 全流程，之后在以下位置做字节级搜索都找不到该值（也找不到其 base64/hex）：`airctl.db`（含 WAL）、`state/` 下除 `.cred` 外的全部文件、`/etc/systemd/system/*`、守护进程 journald 输出、审计表、事件表、通知表、全部 API 响应、崩溃套件留下的 journal 计划。`[harness]`
2. `.cred` 文件：0600 root，目录 0700；`systemd-creds decrypt` 能还原；服务内 `$CREDENTIALS_DIRECTORY/token` 内容等于测试值，服务以外的用户读不到。`[harness]`
3. 审计 `request_sha256` 对同一请求、不同秘密值相同（证明哈希不含明文）。
4. `services.spec` 写入含明文的 `env` 秘密 → `AIR-UNSAFE`；直接改库塞入明文后守护进程启动自检报错并拒绝启动该服务的任何写 op。
5. 轮换崩溃套件：每个 journal 状态点 kill -9，恢复后要么全在旧版本、要么全在新版本，服务 active。
6. 孤儿清扫：在 `Begin` 之前注入崩溃（测试钩子先写 staging 文件）→ 重启后 staging 被清空，并记一条事件。
7. `secret.list` 只返回元数据（名字、当前版本、绑定服务、时间），无任何值字段。

---

## 6. 通知模块（notify）

### 6.1 职责

给人看的收件箱：其它模块（reconcile、monitor、secret、journal 恢复、system）产生通知；通知按受众投递到**通道**；首个通道是**平台内部通知**（存库，已读/未读按用户记录），用户经 API、CLI 和本地页面查看与标记。email 只占接口槽、不实现。告警（阈值、升级、外发）不在范围内。

### 6.2 层与包

| 包 | 层 |
|---|---|
| `internal/domain/notify` | L1：通知模型、受众解析规则、去重 |
| `internal/port`（`channel.go`、`repo.go` 的 `NotificationRepo`） | L2 |
| `internal/app/notify` | L4.1：用例、通道注册表、内部通道（inbox） |
| `internal/adapter/channel/email` | L3b：空实现，`Deliver` 返回 `ErrUnsupported` |
| `internal/cli`（`notify` 命令组）、`internal/webui`（通知页） | L6 |

### 6.3 关键接口

```go
package notify // internal/domain/notify

type Severity string // info|warn|error
type AudienceKind string // admins|user|group

type Audience struct {
	Kind  AudienceKind
	Value string // user 名或组名；admins 为空
}

// Draft is what producers hand in.
type Draft struct {
	Topic    string   // "reconcile.drift" | "monitor.unregistered" | "monitor.external_dep" | "secret.rotated" | "journal.recovered" | …
	Severity Severity
	Subject  string   // 服务名/路径/用户名
	Title    string   // ≤ 120 字节，无控制字符
	Body     string   // ≤ 4 KiB，纯文本；生产者负责不放秘密（secret 模块的通知只写名字和版本号）
	Audience Audience
	DedupeKey string  // 空 = 不去重
}

type Notification struct {
	ID        int64
	Draft
	Count     int   // 去重合并次数
	CreatedAt int64
	LastAt    int64
}

func (d Draft) Validate() error
```

```go
package port

// NotifyChannel delivers a stored notification to recipients.
// Owned by app/notify; the internal inbox is built into app/notify,
// other channels (email…) are adapters.
type NotifyChannel interface {
	ID() string // "inbox" | "email"
	Deliver(ctx context.Context, n notify.Notification, to []Recipient) error
}

type Recipient struct {
	User  string
	Email string // 仅 email 通道用；首版恒空
}

type NotificationRepo interface {
	// Upsert inserts, or (same unresolved dedupe key) bumps count/last_at
	// and clears read marks so the item shows as unread again.
	Upsert(n notify.Notification) (notify.Notification, bool /*new*/, error)
	List(user string, admin bool, f NotifyFilter) ([]NotifyView, error)
	Count(user string, admin bool) (total, unread int64, err error)
	MarkRead(user string, ids []int64, at int64) (int64, error)
	MarkUnread(user string, ids []int64) (int64, error)
	MarkAllRead(user string, admin bool, at int64) (int64, error)
	Prune(before int64) (int64, error)
}

type NotifyFilter struct {
	UnreadOnly bool
	Topic      string
	Severity   string
	BeforeID   int64 // 分页
	Limit      int   // ≤ 200
}

type NotifyView struct {
	notify.Notification
	Read   bool
	ReadAt int64
}
```

```go
package kit

// Notifier is how any module produces a notification (implemented by
// app/notify, injected by core; modules never import app/notify).
type Notifier interface {
	Notify(ctx context.Context, d notify.Draft)
}
```

```go
package notify // internal/app/notify

type Module struct {
	// Deps: NotificationRepo, Accounts(组成员解析), PolicyRepo(admin 名单，用于受众展开), Clock, Channels []port.NotifyChannel
}

func (m *Module) Notify(ctx context.Context, d notify.Draft) // 存库 → 新的才投递到已启用通道；通道失败只记事件，不影响生产者
func (m *Module) Ops() []module.OpDef // notify.list / notify.count / notify.read / notify.unread / notify.read_all
```

可见性：普通用户看到受众为 `user=<自己>` 或 `group∈自己的组` 的通知；admin 另外看到 `admins` 受众的全部通知（Scope=full 由 policy 给出，模块据 Scope 选择查询）。已读/未读按"用户 × 通知"记录，一个人标已读不影响别人。

### 6.4 API / CLI / 页面

- op（全部 `Self` 或 `SelfOrAdmin`，资源 Owner = 调用者）：`notify.list {unread_only, topic, severity, before_id, limit}`、`notify.count`、`notify.read {ids}`、`notify.unread {ids}`、`notify.read_all`。生产通知没有外部 op（只由内部模块产生）。
- CLI：`airctl notify list [--unread] [--topic T] [--json]`、`airctl notify read ID…|--all`、`airctl notify unread ID…`、`airctl notify count`；`airctl identity whoami` 顺带显示未读数。
- 页面：通知页在 CTL 服务的网页控制台（`internal/control/server`）里；`airctl ui` 与 `internal/webui` 已在 T-10 删除。

### 6.5 数据模型

`notifications`、`notification_reads`（见 schema）。保留期：默认 90 天，由 `wiring.Scheduler` 每天 `Prune`。

### 6.6 依赖规则

- 生产者只依赖 `module.Notifier`；`app/notify` 不 import 任何生产者模块。
- 通道注册：组合根构造 `[]port.NotifyChannel`；配置里启用 `email` → 启动时报错 `email channel not implemented`（不是静默忽略）。
- 通知内容不得含秘密：`Draft.Validate` 拒绝匹配秘密模式的 Body（与 spec 的秘密拒绝规则同一个正则）。

### 6.7 验收标准

1. 生产一条 `admins` 受众通知：admin A、admin B 都看到未读；A 标已读后 A 的 `notify.count` 未读 -1，B 不变。
2. 普通用户 U 看不到 `admins` 受众通知；`notify.read` 传入该 ID → 影响行数 0（不报错，不泄露存在性）。
3. 去重：同 DedupeKey 连续 Notify 50 次 → 1 行，`count=50`；已读后再次 Notify → 重新变未读。
4. `email` 通道在配置里启用 → 守护进程启动失败，日志说明 not implemented。
5. CLI `notify list --json` 输出与 `notify.list` 响应一致；`notify read --all` 后 `count` 未读为 0。
6. webui：不带 token 访问 → 401；token 只能用一次；非 127.0.0.1 监听的配置被拒绝；页面里 "标已读" 发出的是 `notify.read`（用假 apiclient 断言）。
7. 通道 Deliver 失败（假通道返回错误）→ 通知仍入库，生产者调用不返回错误，事件表有一条 `notify.delivery_failed`。

---

## 7. 其余模块

### 7.1 契约 `internal/api`（L0）

- 职责：op 名常量（`api.Op*`）、参数/结果类型、`AIR-*` 码（`api.Code`）、帧（4 字节长度前缀 JSON，`MaxFrame` = 4 MiB）、`DecodeStrict`（未知字段 = `AIR-INVALID`）、op 白名单 `api.Ops`。没有任何版本号：线协议不带版本，客户端与守护进程是同一个二进制。
- `api.Spec` 只描述线上形态；策略类别和效果不在这里，在各模块的 op 表（`module.OpDef`）里，两边由 `wiring` 启动自检核对：

```go
type Spec struct {
	New       func() any // 返回参数的零值指针
	Stream    bool       // 可以发多个响应
	Sensitive bool       // 参数含秘密：实现 Redactor；审计、日志、journal 只用 Redacted()
}
```

- 验收：反射测试（`secretfields_test.go`）——每个 `Sensitive` op 的参数类型实现 `Redactor`；结果类型不含 `Value`/`Plaintext`/`Token` 字段；`api` 只用标准库。
- 规划中的变化：`audit.exec.list` 的参数扩展（§9）、`Response` 增加 `request_id`（§9.3）、`Request` 增加可选的 `as`、`via`（§13.7）。

### 7.2 身份 `internal/control/app/identity`（控制面 L4.1，CTL 服务）

- 契约：拥有 `IdentityRepo`（ctl.db 表 `identity_accounts`、`policy_assignments`、`identity_sessions`）与 `OIDCRepo`（ctl.db 表 `identity_oidc_keys`、`identity_oidc_clients`、`identity_oidc_codes`）；纯逻辑在 `control/domain/identity`（TOTP、锁定规则）与 `control/domain/oidc`（EdDSA、ES256、RS256 三种 JWT 与 JWKS、PKCE、重定向 URI 规则、发现文档）；密钥对由 `port.SigningKeys` 生成，私钥统一编成 PKCS #8，经 `port.Sealer`（CTL 服务主密钥，AES-256-GCM，附加数据绑定表 `identity_oidc_keys`、行 kid 与算法）加密入库；需要 `notify.inbox`、`policy.roles`（分配角色时校验角色存在）、`settings.reader`（读 `identity.oidc.rotation_grace_seconds`，每次判断都现读）；提供 `identity.resolver`、`identity.members`（通知受众 admins 与 role:<名>）；订阅 `user` 事件（主机账号删除 → 解除绑定）。
- **独立账号库**：账号与主机账号、用户组、uid 规则无关。每个账号有零到多个角色（内置 `admin`/`user` 或 `control/app/policy` 定义的自定义角色，`identity account role add/remove`，权限取并集）、可选的绑定主机账号（名字 + uid，绑定时经 `port.Directory` 查一次，只用于本机 CLI 认人和"本人的主机资源"）、停用标记、argon2id 口令、TOTP 与登录锁定。账号名不能是 `root`、`ctl-service`。
- **主体解析（各入口换成同一种主体）**：本机 CLI 经 `ctl.sock`，按对端内核 uid 解析（`ResolveUID`）：uid 0 → `root`（角色 `admin`）；其余 uid 必须绑定到一个启用的账号，否则拒绝。带令牌的请求（网页、OIDC、远程 CLI）由 `Bearer` 验令牌换成账号主体：形如 JWT 的是 OIDC 访问令牌（按 `kid` 找密钥并核对 `alg`，验签名、签发者、`aud`、过期、客户端在册；令牌只带 `sub`，不带角色或权限），其余是会话令牌。之后全部交给 `control/app/authz` 一处判断；守护进程不参与，只认 root 与 CTL 链路。
- 操作：`identity.whoami`、`identity.login/logout`（只接受 CTL 服务连接）、`identity.passwd`（本人或管理员）、`identity.totp.begin/confirm/disable`、`identity.account.list/create/delete/disable/enable/role.add/role.remove/bind/unbind`（管理员；账号可挂多个角色，权限取并集；`delete`、`disable` 在同一事务里删除该账号全部会话）；OIDC：`identity.oidc.discovery/jwks`（公开）、`identity.oidc.authorize`（账号本人，控制台同意页调用）、`identity.oidc.token`（只接受 CTL 服务连接）、`identity.oidc.client.list/create/delete`（`create` 带 `sign_alg`，默认 EdDSA）与 `identity.oidc.key.list/rotate`（管理员；`rotate` 必须指明算法，只轮换该算法）。清扫同时删除过期授权码与宽限期已过的签名密钥，并在启动时补齐三种算法各一把当前密钥。会话有效期来自 `web.session_ttl_seconds`；过期会话由调度器清扫。
- 验收：未绑定的 uid、停用账号、非 CTL 服务连接登录或带令牌、伪造与过期令牌都被拒；停用或删除账号后会话立即失效；授权码只能兑换一次、PKCE 不符被拒；ID 令牌不能当访问令牌；每种算法的两个流程（授权码、client credentials）都能签发并验证；JWKS 含三种算法的全部有效公钥且 kty/crv/alg/use/kid 正确；各算法独立轮换，旧密钥在宽限期内可验、过期后不可验；改 `identity.oidc.rotation_grace_seconds` 立即生效（缩短即失效、延长恢复未删除的）（单元测试 `TestOIDCJWKSAndDiscovery`、`TestOIDCFlowsPerAlgorithm`、`TestOIDCRotationPerAlgorithm`、`TestOIDCRotationGraceFollowsTheSetting`）；删除客户端或停用账号后其访问令牌立即被拒（单元测试 `TestOIDCProvider`，harness `TestI_OIDCClientCredentials` 用真实 systemd-creds）。

### 7.3 journal `internal/app/journal`（L4.0）

- 职责：操作状态机 `planned → prepared → applied → committed | rolled_back`（`next` 迁移表，非法迁移是编程错误）；撤销步骤是不透明的 `Step{Kind, Payload}`，各模块用 `journal.Compensate[P]` 注册补偿器（必须幂等）；每个入 journal 的 op 类型注册一个 `Recoverer`（`Verify` 为 nil 即"一律回滚"）；启动恢复；崩溃注入点（build tag `crashtest`）；每个操作的备份目录 `state/journal/<op id>/`（`Layout.OpBackups`）。journal 不 import 任何领域包，只依赖 `port`、`fault`。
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

- 与旧设计的差别：没有 `Staging(op)`；生成型产物（SSH 私钥、`.cred`）目前由各模块自己的启动清扫处理孤儿（见 `architecture.md` §8 第二行，该风险的关闭条件不变）。
- 规划中的变化：提供 `journal.gate`（§10.3），备份时让新写操作等待、在途操作先结束。
- 验收：崩溃套件（每个入 journal 的 op × 每个状态点）；恢复报告非空时产生 `journal.recovered` 通知。

### 7.4 分派与装配 `internal/app/dispatch`（L4.2）、`internal/app/wiring`（L4.3）

- `dispatch.Dispatcher`（守护进程）：`Open`（SO_PEERCRED → `Session`，只认 `local-root` 与 `ctl-link`）、`Handle`（一帧）、`Reject`（读不出的帧，只写审计）、`Internal`（后台循环的内部主体）。每个请求经 `Decide` 一次（账号请求用 CTL 带来的 `acting.grant`），并写 exec_log 意图与结果（§9）；journal 型 op 串行（`writeMu`）；handler panic 被兜住，返回 `AIR-INTERNAL`；`fault.Kind → api.Code` 只在这里映射（`apiCodes`）。
- `wiring.Build(Deps)`：收集各模块的 `Contract` 与 op 表，拓扑排序装配（缺失或重复提供者、依赖环、仓库重复拥有、无人发出的订阅都是启动错误），核对 op 表与 `api.Ops`（每个 op 恰好一个定义、类别与效果合法、`Recover` 只在 `Journaled`），返回 `App{Ops, Dispatcher, Scheduler, Journal}`。
- `wiring.Scheduler`：`Recover`（journal 恢复 → exec_log 悬空意图补结算 → 启动清扫）、`Start`（exec_log 每 10 秒同步到 journald、unit 信号转发、owned 扫描、monitor 扫描）；reconcile 在 CTL 服务（`control/app/reconcile`），纠正经 `plan.apply` 下发。
- 验收：删掉任一 op 的资源载入器或类别 → `Build` 失败并列出缺失项；`docs/spec/api.md` 的 op 表由测试与代码核对（`TestAPIDocMatchesOps`）；每种结局（invalid/deny/error/ok）恰好写一条审计。

### 7.5 守护进程 `internal/daemon`（L5）

- 职责：socket 激活（`LISTEN_FDS`）、SO_PEERCRED、帧读写、读超时（默认 60 s）、每 uid 并发连接上限（默认 16）、`sd_notify`；**不**做授权、**不**写审计（交给 `dispatch.Dispatcher` 的 `Open`/`Handle`/`Reject`）。
- 验收：archtest 保证只 import `api`、`app/dispatch`、`app/wiring`；协议模糊测试（随机帧）不 panic，且每个畸形帧都有一条 `invalid` 审计。
- 规划中的变化：同进程内增加只听 127.0.0.1 的指标服务（§11）；watchdog 心跳与 panic 兜底由基础框架任务实现，不在本文范围。

### 7.6 其它用例模块（迁移，不改语义，只按新端口/新策略改写）

| 模块 | op | 说明 |
|---|---|---|
| `app/service` | service.builtin.list、service.create/update/delete/install/uninstall/start/stop/restart/enable/disable/list/show/status/logs/unit/adopt/register/backup（审批 op `service.run_as.*`、`service.sandbox.*` 在 `app/service/approval`） | 只经 `port.Backend`；删除 `privileged/authorize`；`update` 是新 op（替换整个 spec，CAS） |
| `control/app/account`（CTL；机器侧为 `app/plan` 的 host.* 执行器） | user.*、group.* | `user create --kind human|bot|system`（system = 系统账号，供 komari-agent 这类服务用） |
| `control/app/sshkey`（CTL；机器侧为 `app/plan` 的 ssh.keys.* 执行器） | sshkey.* | 记录在 ctl.db `sshkeys`；authorized_keys 由守护进程以用户身份读写（`state.authkeys`、`ssh.keys.apply`）；`sshkey generate` 的私钥由守护进程生成并留在 `state/generated-keys`，生成在 journal 步骤里，回滚即删除，没有孤儿；user.delete 同事务删该用户的密钥记录 |
| `app/sshd`（守护进程，机器模块） | state.sshd（link-only 读）、意图 sshd.fragment.apply | 安全底线：只认 `10-airctl.conf`，内容每行都是允许项且值合规（`domain/sshd.CheckDropIn`）；写入前备份，`sshd -t` 失败或崩溃即还原；sshd.show/set 在 CTL 服务的 `control/app/sshd`：校验（`control/domain/sshd.Normalize`）、渲染（`Render`），经 plan.apply 下发 |
| `app/settings` | system.settings.show、system.settings.set | 运行时设置：键、默认值、取值范围在 `domain/setting` 登记；`show` 列出全部可改项与当前值，`set KEY VALUE` 校验范围、写入并审计，立即生效，不需重启；提供只读部件 `settings.reader`，使用方每次判断都现读，不缓存；表 `settings` 只存被改过的项 |
| `app/system` | system.health、system.events、system.link.status、system.link.rotate、system.ctl.restart、apt.install（`system.status` 在 `app/service`） | health 增加：未读通知数、未登记条目数、漂移服务数、最后一次全量扫描时间与完整性 |
| `app/audit` | audit.exec.list/verify/flush（授权审计 `audit.authz.*` 在 CTL 的 `control/app/audit`） | 现状：哈希链、逐条同步到 journald、`rule` 字段已有；规划扩展见 §9 |
| `app/install` | （本地用例，非 API） | 由 `cmd/airctl admin install/uninstall/rollback` 调用；只用端口（`port.Snapshots` 记录将被改动的路径，回滚逐字节还原）；种子 policy 与 `ops` 组授权由守护进程在建库时完成 |

验收：每个模块的 `Deps` 只含它用到的端口（编译期保证）；原有验收场景（SEC/F 系列）全部按新命令面改写并通过。

### 7.7 客户端 `internal/apiclient`、`internal/cli`（L6）

- `apiclient`：连接（`Dial`）、`Call`、`Stream`、`Raw`；不可用时返回 `UnavailableError`；无业务逻辑。
- `cli`：cobra 命令树（`root.go` 注册各组命令），渲染文本或 `--json`；写命令需要 `--yes` 或交互确认；秘密输入只走 TTY/stdin；不做任何权限预判（被拒就显示守护进程给的 Reason）；命令路径与 op 名一一对应，由 `cli/ops_test.go` 遍历命令树核对。
- 网页：由 CTL 服务（`internal/control/server`）提供，不在 L6 客户端包里；网页前端的完整规划见 §13（规划中）。
- 验收：archtest；`cli` 包里搜索不到 `Admin` 判断；`airctl secret set NAME --value x` 这种参数不存在（cobra 定义测试）。

---

### 7.8 网关 `internal/control/app/gateway`（CTL 服务，15.16 后）

- 契约：拥有 ctl.db 表 `gateway_sites`（`control/port.GatewayRepo`）；渲染端口 `control/port.GatewayRenderer`，唯一实现 `control/adapter/caddy.Renderer`；发出 `gateway` 事件（`gateway.site.set`、`gateway.site.delete`、`gateway.applied`）；重启结果 `gateway.restarted`、`gateway.restart_failed` 和卸载结果 `gateway.uninstalled`、`gateway.uninstall_failed` 由守护进程发出。
- 模型：`control/domain/gateway`（站点、路由、上游；`ValidateSites` 保证主机名跨站点唯一；控制台路由 `console` 指向 CTL 服务自己的监听：unix socket 或回环地址，来自 CTL 配置 `listen`）。模型和渲染结果都不含任何凭证，也没有 admin 或全局块。
- op：`gateway.site.list`（PublicRead）、`gateway.site.set`（AdminOnly，click）、`gateway.site.delete`、`gateway.apply`（AdminOnly，hold）、`gateway.status`（PublicRead）、`gateway.restart`（AdminOnly，hold）、`gateway.install`（AdminOnly，hold）。站点增删改只改 ctl.db；`install` 发一个三步计划（`gateway.register`、`gateway.base`、`gateway.dropin`，CTL 只提供加固 drop-in `control/domain/unit.GatewayDropIn`）；`apply` 渲染全部站点并发一个 `proxy.apply` 计划，网关没安装时守护进程返回 `AIR-NOT-INSTALLED`，第一次 apply 启动网关。
- 机器侧（守护进程）：`app/plan.Gateway` 执行 `gateway.*` 与 `proxy.apply`（底线见 daemon-spi 7.2），规格 `domain/machine.Gateway` 来自守护进程配置；经 `port.GatewayRuntime`（`Compose` 固定 admin 头、`Validate`=`/adapt`、`Install`、`Load`=`/load`、`ConfigPath`，实现 `adapter/caddy.Runtime`）驱动管理接口，网关程序由底座 unit 经 systemd 运行，守护进程从不直接执行它。
- 底座 unit 是 `Type=notify`（`NotifyAccess=main`）：`caddy run` 在管理端点监听、配置加载后才报 `READY=1`，所以 unit 为 active 就表示网关已能服务、管理接口可用（`Type=simple` 时重启后 unit 已 active 而管理 socket 还不存在，`gateway.restart` 之后立即读配置会失败）。
- 网关程序：`gateway.status` 的 unit 来自 `state.host` 的 `Units["gateway"]`，状态经 `state.units`；`gateway.restart` 先回执再重启：CTL 授权并审计后发 `gateway.restart` 计划，守护进程提交即回执（`api.Receipt` `{op_id, unit, message}`，与 `system.ctl.restart` 同格式），回复发出后经 D-Bus 重启。应用配置从不需要重启。
- 回执之后的工作（`gateway.restart`、`gateway.uninstall`、CTL 服务的重启共用一套，`app/module` 的 `Promise`/`Keep`/`Promises`）：回执操作提交前，守护进程先在 journal 开一条 `receipt.after` 操作（记下回执 op id、归属模块 `plan` 或 `system` 和要做的工作：计划的那一步，或 CTL 服务的 unit），工作做完、结果事件发出后再把它提交。回执之后、工作做完之前崩溃（崩溃点 `<回执 op>:deferred`，如 `plan.apply:deferred`、`system.ctl.restart:deferred`，在工作开始前），这条操作就留在未完成状态；启动恢复时等其余未完成操作都处理完，再逐条结算（`journal.Recoverer.Settle`）：回执没提交的（客户端没拿到回执）只回滚；事件表里已有这个回执的结果事件的（崩溃发生在报告之后）只回滚；否则由归属模块补报：网关重启补发 `gateway.restart_failed`，CTL 服务的重启（`system.ctl.restart`、`system.ctl.rekey`、`system.ctl.rekey.promote`）补发 `ctl.restart_failed`，通知写明“守护进程在执行前停止，未做任何改动”，unit 照旧运行，由管理员手动重启（`airctl gateway restart`、`airctl system ctl restart`）；`system.ctl.rekey` 与 `system.ctl.rekey.promote` 的回执之后崩溃时，通知写明“主密钥轮换未完成，CTL 服务重启后才会完成”（`the master key rotation is not finished, it completes only once <unit> restarts`）并给出 `airctl system ctl restart`，此时再发 `system.ctl.rekey` 回 `AIR-CONFLICT`，消息同样指向这条命令；重启后 CTL 服务重新封存记录、请求晋升，轮换完成；卸载按执行计划（键 `receipt-work:<op id>`）的状态补发——没开始是 `gateway.uninstall_failed`“守护进程在执行前停止，未做任何改动”，已被恢复回滚是 `gateway.uninstall_failed`“执行中停止，已回滚，未做任何改动”，已提交只是结果丢了则补发 `gateway.uninstalled`；失败都按同名主题通知管理员，事件数据是回执 op id。补报先于回滚，两者之间再崩溃时下次启动会在事件表里找到这次补报（恢复先于服务，CTL 还没取走事件），所以每个回执只补报一次，启动多少次都不重复（`TestCR_CrashAfterReceipt` 覆盖网关卸载、网关重启、CTL 服务重启）。
- 配置：守护进程配置的 `gateway` 段：`admin_socket`（必须是 `/run/<dir>/<socket>`，`<dir>` 即底座的 RuntimeDirectory）、`config`、`unit`（默认 `gateway-caddy.service`）、`program`（底座 ExecStart 的程序，默认 `/usr/bin/caddy`；整条目录链必须 root 所有、组和其他人不可写，守护进程启动时和每次写底座前检查，不通过拒绝）、`user`（运行账号，默认 `caddy`；不能是 root 或 ops）。三个路径里不许有空白、引号、`%`、`$`、反斜杠（会写进底座）。没有该段时站点仍可登记，`install`、`apply` 被守护进程以 `AIR-UNSUPPORTED` 拒绝，`status`、`restart` 返回 `AIR-UNSUPPORTED`。


### 7.8.1 内置服务管理（两层）

airctl 自带的服务——CTL 服务与网关（Caddy）——分两层管理：
- 总览在服务模块：`service.builtin.list`（`airctl service builtin list`，PublicRead）把它们并排列出（名称、unit、状态、主进程）并给出各自的管理命令。服务模块只读状态，不认识任何一个内置服务的细节；清单由组装层按配置生成（`web.ctl_unit` → `ctl`，`gateway.unit` → `gateway`），作为 `service.Builtin` 注入。
- 专属操作在所属模块：CTL 服务归系统模块（`system.ctl.restart`，先回执后重启，`app/module` 的 `SelfRestart`），网关归 CTL 的网关模块（`gateway.install`、`gateway.status`、`gateway.restart`，后者是先回执再重启的 `gateway.restart` 计划）。
- 验收：world 与真机 harness（harness 里 `gateway.program` 指向独立程序 `airctl-fakecaddy`，由底座 unit 经真 systemd 运行；测试经管理接口 `GET /config/` 读当前配置）覆盖权限、重复主机、非回环上游、安装属主与权限、加载、加载失败回滚与崩溃恢复。

### 7.8.2 站点证书（`T-81`/`T-82`）

职责划分（refactor-plan D-13）：CTL 服务的 `control/app/cert` 管元数据、ACME 网络交互与到期提醒；守护进程管私钥的生成、封存、证书链落盘与运行时落位。

- **唯一可信来源**：守护进程状态目录 `<state>/certs/<name>/` 下的 `key.cred`（systemd-creds 主机密钥封存，凭据名 `cert-<name>`）、`key.pub`（公钥，封存时写，用于核对证书链，不必解密）与 `chain.pem`（公开证书链）；登记为 owned。证书名匹配 `[a-z][a-z0-9-]{0,26}`。待换的新私钥是同目录的 `next.cred`/`next.pub`。
- **意图**（全部 `target=<name>`）：
  - 只读请求 `system.cert.keygen {name, domains}`（只接受 CTL 链路，LinkOnly）：生成 P-256 私钥，PKCS#8 只放在守护进程内存里，返回 CSR（PEM）、一次性 handle（256 位随机）与公钥指纹。虽然只读，也写一条守护进程 journal（只记证书名与公钥指纹，不记 handle 与私钥）。暂存有上限：`StagedKeyTTL` 1 小时（长于一次 ACME 订单）、`StagedKeyMax` 16 条（超出时清掉最旧的），同一证书名再次 keygen 替换旧的；到期、被挤出、被替换或用掉的私钥字节都清零。守护进程重启后暂存全部丢失。
  - `cert.key.import {key: base64}`：带明文（`Plan.CarriesPlaintext`，只走 unix 链路），字段敏感、写 `operations`/`exec_log`/CTL 待提交记录/审计哈希前脱敏；封存为 `next.cred`，结果只给公钥指纹与密文 sha256。
  - `cert.install {chain, handle}`：带 `handle` 时按 handle 取暂存私钥，取到即删（一次性）：handle 不存在（用过、过期、被挤出或守护进程重启）为 `AIR-NOT-FOUND`，属于别的证书名为 `AIR-INVALID`（同样作废），叶子公钥必须等于暂存私钥的公钥，封存为 `key.cred` 后清零；CTL 收到错误即订单失败，不写证书记录（新注册的账号也不存），守护进程这边撤销不留文件。否则（`expect` 为当前 `chain.pem` 的 sha256，空表示新建）：核对叶子证书的公钥等于 `next.pub`，把 `next` 换成当前、写 `chain.pem`；撤销恢复旧文件。
  - `cert.remove`：删除整个目录；当前网关配置仍引用该证书时守护进程拒绝（底线），CTL 服务先按站点引用拒绝。
- **ACME 挑战应答**：网关只为 ACME 站点在 80 端口渲染一条路由，只匹配 `/.well-known/acme-challenge/*` 这一个前缀，转给 CTL 服务；控制台的其它路径不出现在 80 端口。CTL 的应答处理只认当前进行中订单的 token，其余一律 404；它不走会话认证，也不暴露任何其它接口（测试覆盖：未知 token、订单结束后的 token、前缀以外的路径都是 404）。
- **ACME**（op `cert.acme {name, domains}`，AdminOnly，click；CLI `airctl cert acme NAME --domain D…`；CTL 配置没有 `acme {directory, contact}` 时为 `AIR-UNSUPPORTED`，下单失败为 `AIR-EXEC`）：CTL 服务发 `system.cert.keygen` 拿 CSR，`control/adapter/acme`（唯一可引入 `x/crypto/acme` 的包）用 CSR 下单（`CreateOrderCert`），HTTP-01 挑战由 CTL 服务在 `/.well-known/acme-challenge/` 应答（网关为 ACME 站点的 80 端口渲染到控制台上游的这条路由），拿到证书链核对域名后，整个请求只有一个 plan：`cert.install {chain, generated: true}`（expect 为库里证书链的 sha256），plan 成功后一个写事务存证书记录（新注册的账号也在这个事务里存）。账号私钥在 ctl.db 表 `acme_accounts`（主键为目录 URL），`port.Sealer` 封存（binding 用途 `acme-account`）、登记 `SealedColumns`、纳入 rekey；plan 失败时新账号不存，下次重新注册。网关渲染（`control/adapter/caddy`）：守护进程拼上的全局块写 `auto_https off`，Caddy 从不自己签发或续期证书、也不自加重定向，证书只来自守护进程落位的文件；每个站点都有 80 端口块 `http://<host>`，只把挑战前缀转给 CTL 服务。站点有证书时渲染 `https://<host>` 块（证书只写成守护进程的标记行 `tls airctl-cert <name>`），80 端口其余请求重定向到 https；站点没有证书（尚未签发）时不生成 https 块，80 端口其余请求一律 503，这样首次签发能完成挑战、也不会明文提供服务。证书被删除的情况：CTL 的 `cert.delete` 在仍有站点引用时为 `AIR-CONFLICT`，守护进程 `cert.remove` 的引用检查是底线（`T-82`）。CTL 的挑战路由在 Host 检查之前、不走会话，token 在每次挑战结束后即移除。测试用 testkit 里自写的假 ACME 服务器，不连外网。
- **op（CTL `control/app/cert`）**：`cert.list`/`cert.show`（PublicRead，列表不带证书链）、`cert.import`（AdminOnly，click；Sensitive，审计哈希前去掉私钥；一个 plan：`cert.key.import` + `cert.install`，expect 为库里证书链的 sha256，plan 成功后一个写事务存记录）、`cert.delete`（AdminOnly，hold；有网关站点引用即 `AIR-CONFLICT`，否则 `cert.remove` 后删记录）。`gateway.site.set` 引用不存在的证书为 `AIR-NOT-FOUND`。CLI：`airctl cert import NAME --chain FILE --key FILE`（私钥文件须为调用者所有、0600 以内）、`cert list`、`cert show`、`cert delete`。
- **表 `certs`**（ctl.db，只存公开信息）：名字、域名、来源（`import`/`acme`）、签发者、`not_before`/`not_after`、叶子指纹、证书链、已提醒的 `not_after`。
- **到期提醒与自动续期**：CTL 服务自己每小时扫一次（`cert.Module.Run`，周期任务用 `internal/primitive/periodic`，和 notify 的每日清理共用），不复用 monitor 的扫描。时间来自 `port.Clock`。
  - 剩余天数低于设置 `cert.notice_days`（默认 21，范围 1..90）时，按事件键 `cert-expiry:<name>:<not_after>` 给管理员发一条通知，并记下 `notified_for`；同一个到期时间只发一次。
  - ACME 证书在剩余三分之一有效期时自动续期，并且要过了 `renew_after`（certs 表的列）。续期是一个完整的请求：内部主体 `system:cert-renew`（不是账号，名字带冒号，任何账号名都不合法）经 `Dispatcher.Dispatch` 发 `cert.renew {name}`，和普通请求走同一条授权、审计、plan 路径；审计 actor 记这个主体，`reason_code` 为 `auto-renew`。内部主体只能由 `module.InternalCaller` 构造（`Caller` 的未导出字段）；每个用途一个主体（`system:cert-renew`、`system:reconcile`、`system:secret-rotation`），archtest 规则 `internal-caller` 按主体限定调用包（续期只在 `control/app/cert`、纠正只在 `control/app/reconcile`、重投递只在 `control/app/service`，参数不是这三个常量之一也算违规），任何入口都不能构造；授权对每个主体只放行它自己的那个操作，其余一律 `internal-op` 拒绝；`cert.renew` 的类别是 `LinkOnly`，任何账号（含管理员）都不能调用。
  - 请求号是确定性的 `renew:<name>:<not_after>:<renew_after>`（证书名只含 `[a-z0-9-]`，幂等键 `ctl:renew:…` 只含合法字符，不进任何路径）。崩溃后重跑同一次续期：handler 先按幂等键查 plan，已提交就不再下单（记录由启动时的 Settle 落库），其他状态算失败；没有 plan 才下单。
  - 续期失败：按事件键 `cert-renew-failed:<name>:<not_after>` 给管理员发一条通知（同一个到期时间只发一次），把 `renew_after` 设为 6 小时后（在 certs 表里，重启不丢）；每次失败 `renew_after` 变化，所以下次重试是新的请求号和新的幂等键。
  - 记录统一走 pending change：`cert.import`、`cert.acme`、`cert.renew`、`cert.delete` 都用 `Planner.Change`（kind `cert`），证书记录（和新注册的 ACME 账号）是 plan 的待提交记录，plan 提交后由 Finisher 在一个写事务里落库；CTL 在两者之间死掉时由 Settle 补上。
- **网关卸载**（op `gateway.uninstall`，AdminOnly，hold；CLI `airctl gateway uninstall`）：先回执后执行，与 `gateway.restart` 同一机制，Web 与 CLI 对等（控制台路由本身经网关，先卸载就收不到回复）。CTL 负责鉴权、审计，发只含一步 `gateway.uninstall` 的计划（`plan.Deferred`，执行时只核对网关已安装）；守护进程提交即回执（`api.Receipt` `{op_id, unit, message}`），回复发出后把下面四步作为一个独立的 journal 计划执行（`plan.Module.Execute`，幂等键 `receipt-work:<回执 op id>`）。成功发事件 `gateway.uninstalled`，失败整体回滚并发 `gateway.uninstall_failed`、同名主题通知管理员（主体是 unit，数据是回执 op id）。四步与 install 逆序对称：`gateway.sites.remove`（删存储的站点文件与 `certs/` 下全部落位文件；网关在运行时先 `/load` 只有全局块的启动配置，这样它不再引用这些文件）→ `gateway.stop`（经 D-Bus 停止并禁用 unit）→ `gateway.dropin.remove`（删加固 drop-in，目录空了一并删）→ `gateway.base.remove`（只删首行是 airctl 标识的基础 unit，管理员自己的 unit 文件为 `AIR-CONFLICT` 并整体回滚；连同启动配置一起删）。网关没有登记记录（`gateway.register` 只做检查），所以没有注销步骤。每一步都先备份要删的文件，只有落位私钥不备份（明文不落持久盘），撤销时由 `plan.proxy.reload` 从封存文件重新落位并加载。失败或崩溃按 journal 整体回滚。崩溃矩阵覆盖回执计划和四个意图；回执之后的崩溃按下面“回执之后的工作”补报结果。
  - fail closed：CTL 里还有站点（`gateway_sites` 非空）时为 `AIR-CONFLICT`，要求先 `gateway site delete`；证书不随卸载删除，站点删完后它们不再被引用，由 `cert delete` 单独删除。卸载后 `gateway apply`/`gateway restart` 为 `AIR-NOT-INSTALLED`，`gateway install` 可以重新安装。
- **落位与加载（`T-82`）**：
  - 只认标记：CTL 渲染的 https 块里证书只写成一行 `tls airctl-cert <name>`，不含任何路径。守护进程检查 `proxy.apply` 的站点（`machine.CheckGatewaySites`）只接受渲染器会写的行：站点地址、handle、路径匹配器、reverse_proxy、到 https 的重定向、respond 和这一种标记（名字符合证书名规则）；文件路径、其它 tls 形式、`load_pem`、`import`、`root`/`file_server`、`{env.*}`/`{file.*}`/`{$VAR}` 等占位符一律拒绝（`TestCheckGatewaySites` 的反例），CTL 不能借配置让网关读任意文件或环境变量。
  - 站点与启动配置分开：`proxy.apply` 把站点存到守护进程状态目录的 `gateway-sites.caddy`（root 0600，无秘密，owned `proxy-config`），网关启动文件由 `gateway.base` 写成只有全局块（管理端点、`persist_config off`、`auto_https off`）。
  - 落位（`plan.Placement`，archtest `creds-open` 只放行 `app/plan/placement.go` 这一个文件）：先读齐所有被引用证书的密文和链，缺任何一个就 `AIR-NOT-FOUND`，什么都不写、不发 `/load`，网关继续跑原配置；再把新文件写进 `certs/<name>-<id>.key|.crt`（id 由密文和链决定，换新或续期就是新文件名）；再 `/load` 组合后的配置（标记换成这些路径）；加载成功后才删掉不再引用的旧文件，加载失败删掉这次新写的文件。同一时间只有一次落位。
  - 明文只在网关运行期间存在：守护进程用 `port.Creds` 解封被引用证书的私钥，写到网关底座 RuntimeDirectory（`/run/<dir>/`，tmpfs）下的 `certs/<name>-<id>.key`（0600）与 `certs/<name>-<id>.crt`（0600），目录 `certs/` 0700，都归网关账号；守护进程的文件根只多放行这一个目录。网关停止时 systemd 删掉 RuntimeDirectory，明文随之消失；从不落到持久盘。
  - Caddy 配置只引用这些路径。网关启动所用的配置文件（`gateway.config`）只含守护进程固定的管理端点，并关掉 Caddy 的 autosave（`admin.config.persist: false`，Caddyfile 全局选项写作 `persist_config off`），没有站点：守护进程才是唯一可信来源，Caddy 不往持久盘写配置副本；完整站点配置存守护进程状态目录（无秘密），由守护进程先落位私钥、再经管理接口 `/load` 热加载，所以 Caddy 加载站点之前私钥一定已经就位。
  - 触发统一落位并加载的时机：`proxy.apply`、被引用证书的 `cert.install`、守护进程启动、网关 unit 变为 active（D-Bus 单元事件，覆盖开机、systemd 自动重启与管理员手工启动）、`gateway.restart`。网关先于守护进程起来时只提供管理端点，不会带着缺失的私钥加载站点。
  - 落位循环（`Placement.Run`，由守护进程的 Scheduler 启动；只在配置了网关时）：自己经 `port.UnitObserver.Watch` 订阅网关 unit 的 D-Bus 信号（org.freedesktop.systemd1 PropertiesChanged，不解析 systemctl 输出；连接断了一分钟后重订并补一轮）。守护进程启动时立刻跑一轮；ActiveState 变为 active 的信号和 `Trigger`（被引用证书 `cert.install` 成功后由执行器调用；要等防抖，所以 plan 提交或回滚后才跑，读到的是最终的文件）都只是重置 1 秒防抖计时器，静默期内的多次触发合并成一轮。每轮先查 unit 状态：不是 active 不做；MainPID 与上次成功落位记下的相同则跳过（`Trigger` 除外），所以新进程（开机、自动重启、`gateway.restart`、管理员手工启动）必定重新加载，而 `/load` 不改变 unit 状态、同一进程的 reloading→active 信号也被 MainPID 挡住，落位不会触发自己。`proxy.apply` 仍同步落位，成功后同样记下 MainPID。记下的是加载前读到的 MainPID：加载期间网关恰好重启时，新进程的 PID 不同，它自己的 active 信号仍会触发落位。同一时间只有一次落位（与 `proxy.apply` 共用一把锁）。
  - 落位失败（缺证书、`/load` 被拒）：存着的站点和已落位的文件都不动，网关继续跑原配置，记错误日志；下一轮的等待从 2 秒起翻倍、封顶 5 分钟（成功后清零），systemd 连续重启或证书一直缺失时也不会形成重试风暴；没有单独的重试定时器，等下一个信号或触发。
  - 落位结果对外可见（与异步重投递同一模式）：循环每次失败发守护进程事件 `gateway.placement_failed`（subject 为网关 unit，data 为失败类别，如 `not found`），经 CTL 读取进合并事件流；一段连续失败中只在第一次失败时经通知通道（`notify.draft`）通知管理员，主题同名，正文是错误文本（只含证书名和路径，不含私钥），退避重试不再通知；连续失败后的第一次成功发 `gateway.placement_recovered`（data 为空）并清掉失败状态，之后再失败是新的一段，重新通知。失败状态只在内存里，守护进程重启后若仍失败会再通知一次。循环失败期间 `proxy.apply` 同步落位成功时，清零退避并立刻触发循环补跑一轮，由循环发恢复事件。
  - 验证：world 的 `TestGatewayPlaces*`/`TestPlacement*` 覆盖落位、换证书、缺证书、跳过同一进程、重启后恢复、守护进程启动时落位、防抖合并、并发触发只跑一次、不自我触发、失败退避与事件通知。测试用的网关 `fakecaddy` 在 `/load` 时读 `tls` 行指向的证书与私钥，读不到或不成对就 500、运行配置不变，成功后按 SNI 用这对证书提供 TLS（harness 中网关账号不能绑 443，监听 `127.0.0.1:18443`）；harness `TestG_GatewayServesImportedCertificate` 导入自签名证书、apply，用 https 客户端核对网关出示的证书 SHA-256 指纹等于导入的证书，`TestSYS_BuiltinServices` 核对 `gateway restart` 后站点自动重新加载。
  - 不用 `load_pem`：私钥会进 Caddy 配置，经 `GET /config/` 可读、被 Caddy 的 autosave 写到持久盘、还会进 `proxy.apply` 载荷与审计。不用 `LoadCredentialEncrypted`：它只在 unit 启动时解密，换证书就得重启网关。

### 7.9 事件读取与合并事件流（CTL `control/app/feed`、`control/app/events`）

- 守护进程的 `events` 表是发件箱（`app/outbox`）：`events.fetch` 按 CTL 的游标长轮询取件，`events.ack` 确认后守护进程删掉已确认的事件；序号 AUTOINCREMENT，删除后不复用。
- CTL 的读取器（`feed`）先执行处理器，再在同一事务里把事件复制进 `event_stream` 并前移 `event_cursor`，最后 ack。复制恰好一次，**处理器至少一次**。
- **契约：处理器必须幂等。** 注册形式是 `feed.Handler{Kind, Apply(ctx, e, key)}`，`key` 为 `daemon.events:<seq>`。处理器要么用 key 跳过已做过的（通知草稿：`notification_events` 每个 key 只记一次，重复不累计、不重投），要么效果本身可重复（解绑已删用户：重复时找不到仍绑定的账号）。无法处理的事件记日志后跳过，不无限重试。
- 约束：世界测试 `TestFeedHandlersIdempotent` 遍历读取器注册的每个 kind，必须有重放夹具（发事件、快照、对同一事件再跑一次处理器、快照不变）；新增处理器没有夹具测试就失败。
- 守护进程不可用时按指数退避重试（1 秒起、翻倍、上限 30 秒，成功即复位）；日志在连续第 1、2、4、8… 次失败时记，恢复时记一条。
- CTL 业务事件（如 `sshd.set`）在业务操作提交后追加进 `event_stream`（`source=ctl`）；`system.events` 与 `airctl events --follow` 读合并流。不跟随时 `system.events` 与 `airctl events -n N` 的语义同 `tail`、`journalctl -n`：返回最新的 N 条（默认 100，至多 1000），按时间正序；`since` 是下界（只要 seq 大于它的），`before` 是游标（只要 seq 小于它的），翻页时把上一页第一条的 seq 作为 `before` 取更早一页，空页即到头。跟随（`follow`）同 `journalctl -f`：先立即发出一批 `since` 之后最新的 `limit` 条（`limit` 为 0 时是空批，表示流已建立；上限 1000），再持续推送之后的每一条，不受 `before` 影响；`airctl events -f` 不写 `-n` 时取 10 条，`-n 0` 只看新事件，`status --watch` 只看新事件。守护进程发件箱的 `events.fetch` 仍按序号从旧到新取件（CTL 依游标消费），不在此列。

## 8. L3 适配器清单（现状，实现哪个端口）

| 包 | 实现 / 角色 |
|---|---|
| `primitive/fsx` | （原语）openat2、原子写 |
| `primitive/execx` | （原语）唯一的 os/exec：固定 argv、超时、环境白名单、可选 stdin |
| `primitive/dbusx` | （原语）systemd1 总线连接、订阅、JobRemoved 关联、信号分发 |
| `primitive/procfs`、`inotify`、`dirwalk` | （原语）/proc 解析、inotify、目录遍历 |
| `adapter/sqlite` | 全部 `*Repo`、`port.Store`；`Snapshot(dst)`（`VACUUM INTO`） |
| `adapter/systemdbus` | `port.Units`（观测、列 unit、临时单元、监视） |
| `adapter/backend/{systemd,nohup}` | `port.Backend`（nohup 只观测） |
| `adapter/systemdcreds` | `port.Creds` |
| `adapter/signkey` | `port.SigningKeys`（Ed25519、ECDSA P-256、RSA 3072 位密钥对） |
| `adapter/file` | `port.Files` |
| `adapter/passwd` | `port.Accounts`（`Directory`/`UserAdmin`/`GroupAdmin`/`Sudoers`） |
| `adapter/privdrop` | `port.Dropped` |
| `adapter/treewatch`、`adapter/treescan` | `port.TreeWatcher`、`port.TreeScanner` |
| `adapter/proc` | `port.Processes`、`port.Ports` |
| `adapter/docker` | `port.Containers`、`port.ContainerMounts` |
| `adapter/journald` | `port.ExecSink`（exec_log 记录逐条写入 journald） |
| `adapter/sshd`、`adapter/sshkeygen`、`adapter/dpkg`、`adapter/unitfile` | `port.Sshd`、`port.KeyGen`、`port.Packages`、`port.UnitFiles` |
| `adapter/snapshot` | `port.Snapshots`（安装/回滚用，不是备份） |
| `adapter/caddy` | `port.GatewayRuntime`（`proxy.apply` 执行器的 Caddy 适配器：固定 admin 头、校验、安装、加载） |
| `control/adapter/caddy` | `control/port.GatewayRenderer`（CTL 网关模块的站点块渲染） |
| `adapter/argon2id` | `port.Passwords`（网页口令哈希） |
| `adapter/channel/email` | `port.NotifyChannel`（未实现的空壳） |

规划中新增的适配器见 §10（`backupsink/local`、`backupsink/sftp`）。

适配器共同验收：每个适配器有针对 `testkit` 假实现的**契约测试**（同一套测试同时跑真实现与假实现，保证假实现不说谎）；真实现的契约测试中需要 root/systemd 的标 `[harness]`。

---

> 以下 §9–§12 是**规划中**的设计，尚未实现。每节固定七项：职责与现状 / 层与包 / Contract / op 与 CLI / 数据模型 / 依赖规则 / 验收标准。命名遵循 `architecture.md` §10：一个概念一个名字，op 为 `module.object.action`。

## 9. 两层审计（exec_log 与 CTL audit）

审计分两层，各在自己的进程和库里，**两层都是写不进就拒绝**（读和写都一样）：守护进程的 `exec_log` 记"机器上执行了什么"，CTL 服务的 `audit` 记"谁凭什么规则请求了什么"。两层用 `exec_seq` 串起来：CTL 的结果记录带上守护进程为这个 plan 写的结果记录的 seq。

### 9.1 守护进程：exec_log（`internal/app/audit`，airctl.db）

- **每个请求两条记录**：分派器（`app/dispatch`）在处理器运行之前写一条意图记录（`phase=intent`），运行之后写一条结果记录（`phase=result`），两条同一个 `request_id`。意图写不进，请求以 `AIR-INTERNAL` 拒绝，处理器不运行（`TestExecLogFailureRefusesAll`，读 `state.*` 也一样）。处理器之前就被拒绝的请求（参数错误、未授权、未确认、TCP 上的明文……）在一个事务里写意图和结果；写不进则回复 `AIR-INTERNAL`，请求照样不执行。`access.describe`、`access.classes` 这类不改机器的应答在回复之前写这一对记录，写不进就不回复结果。
- **内容**：时间、阶段、调用者（uid、pid、用户、委托、via）、op、请求 sha256、决定与规则、结果（ok/error、错误码、原因）、journal 操作 id、链哈希。Journaled 操作（`plan.apply` 等）的意图记录在 `body` 里保存去掉敏感字段的请求（`Plan.Redacted`：secret 版本的明文不进库），结果记录保存回复：plan 的状态和各步骤的结果（`api.StepResult`：意图、目标、写下的机器对象）。读操作的 `body` 为空。
- **结果写失败**：已经执行的不能撤回。分派器把失败报给调用者（"已执行但结果没写进，下次启动补结算"），不只记日志。
- **启动补结算**：journal 恢复之后，`Module.Settle` 用专门查询 `OpenIntents`（索引 `(request_id, phase)`，只取没有结果的意图）找出崩溃留下的请求：`plan.apply` 按意图里的幂等键查 journal 操作，已提交写 ok（带 op id），否则写 `AIR-INTERRUPTED`；其它请求一律 `AIR-INTERRUPTED`（`TestSettleOpenIntents`；崩溃套件在每个 plan.apply 用例恢复后检查补结算的结果与 journal 状态一致，且没有悬空的 plan 意图）。
- **哈希链**：每条记录的哈希覆盖上一条的哈希和本条全部字段（含阶段与 body）；`audit.exec.verify` 校验整条链并定位第一条坏记录。
- **送到 journald**：`Module.Sync` 从持久化的位置（meta `exec_log.journald_seq`）起把每条记录写进 journald（`MESSAGE_ID=airctl-exec-log`，字段 `AIRCTL_EXEC_SEQ`、`AIRCTL_EXEC_PHASE`、`AIRCTL_EXEC_REQUEST`、`AIRCTL_EXEC_HASH`），送出后才推进位置，所以至少送达一次（重复的按 seq 识别）。启动时、每 10 秒（`audit.SyncEvery`）、关闭时各同步一次；`audit.exec.flush` 立即同步。journald 写不进只告警，下次从同一位置接着送，不拒绝操作（`TestSyncToJournaldAtLeastOnce`）。

### 9.2 CTL 服务：audit（`internal/control/app/audit`，ctl.db）

- **每个请求两条记录**：控制面分派在授权判定之后、处理器之前写意图（决定、规则、原因、资源），之后写结果（ok/error、错误码、`exec_seq`）。被拒绝的请求同样一条意图一条结果。意图写不进以 `AIR-INTERNAL` 拒绝，读写都一样，什么也不改（`TestCTLAuditFailureRefuses`）；结果写不进时把失败报给调用者。每个请求恰好一条意图加一条结果（`TestWriteOpsAudited`）。CTL 自己发起的动作（证书续期、自动纠正、密钥轮换后的重投递）是内部主体经 `Dispatch` 发的普通请求，写同样的两条记录：actor 为主体名、via 为 `internal`、`reason_code` 写明用途（`auto-renew`、`auto-correct`、`secret-rotated`）。
- **补结算**：CTL 启动时和之后每轮 Settle，用专门查询 `OpenIntents(upTo)`（索引 `(request_id, phase)`）取出 upTo（启动时的链头）以内没有结果的意图，按 `plan.query` 的状态补写：committed → ok（带 exec_seq），rolled_back → `AIR-INTERRUPTED`，仍在恢复的留到下一轮；守护进程没收到 plan 时看 CTL 自己有没有提交：分派器把请求放进处理函数的 context（`port.WithRequest`）；本地请求只能有一个 ctl.db 写事务（第二次 `Write` → `AIR-INTERNAL`，要分步的走 plan，`Plan()` 必须在任何写之前），这个事务里同时写一行 `request_commits(request_id, kind, reason)`（写入结果记录时同一事务删掉）；处理函数用 `port.CommitWith(err)` 提交并返回业务错误时，kind 与 reason 记下该错误。有标记且没有等待 plan 的 `plan_pending` → 按 kind 补 ok（无 exec_seq）或对应错误码，否则 `AIR-INTERRUPTED`。业务事件在同一事务里 `events.Log.Append`，提交后 `Published`。对所有 CTL 本地写统一生效。不再每次扫描整条审计链。
- **查询**：`audit.authz.list`、`audit.authz.verify`（AdminOnly），哈希链与守护进程相同的规则。

### 9.3 op 与 CLI

| op | 层 | 类别 | 说明 |
|---|---|---|---|
| `audit.exec.list` | 守护进程 | AdminOnly / Read | 最近的 exec_log 记录（含阶段、request_id） |
| `audit.exec.verify` | 守护进程 | AdminOnly / Read | 校验 exec_log 哈希链 |
| `audit.exec.flush` | 守护进程 | AdminOnly / Read | 立即把未送出的记录写进 journald |
| `audit.authz.list`、`audit.authz.verify` | CTL | AdminOnly / Read | CTL 审计的查询与校验 |

`airctl audit exec list|verify|flush`，`airctl audit authz list|verify`。

### 9.4 数据模型

- airctl.db `exec_log`：`seq`、`ts`、`phase`（intent/result）、`uid`、`pid`、`user`、`op`、`request_sha256`、`decision`、`rule`、`reason`、`outcome`、`code`、`op_id`、`request_id`、`delegate`、`via`、`body`、`prev_hash`、`hash`；索引 `exec_log_request(request_id, phase)`。journald 位置存在 `meta`。
- ctl.db `audit`：`seq`、`ts`、`phase`、`request_id`、`user`、`via`、`op`、`request_sha256`、`decision`、`rule`、`reason`、`outcome`、`code`、`exec_seq`、`prev_hash`、`hash`；索引 `audit_request(request_id, phase)`。

### 9.5 依赖规则与验收

- 只有两层的分派器写审计；用例模块不直接写。exec_log 的记录器是 `app/audit`（`Provides audit.recorder`），CTL 的是 `control/app/audit.Log`。
- 验收：`TestExecLogFailureRefusesAll`、`TestSettleOpenIntents`、`TestSyncToJournaldAtLeastOnce`、`TestCTLAuditFailureRefuses`、`TestCTLStoreAuditFailureRefuses`、`TestWriteOpsAudited`、`TestSEC_AUD_TamperEvidentChain`（篡改定位、记录进 journald）、`TestSEC_AUD_AuthorizationChain`、崩溃套件的补结算检查。

## 10. 备份（backup）

### 10.1 职责

- 守护进程在空闲时定期给 SQLite 做一份**单文件快照**，加密后存本地目录；可选再拷贝到远程目标；按保留策略清理。
- 手动触发（`backup.create`）；恢复（`admin restore`）只在守护进程停止时进行。
- 与现有 `service.backup` 无关：`service.backup` 是"把某个服务目录打包"，属于服务模块；本节的备份只针对 airctl 自己的控制面状态（数据库与加密凭据文件）。`architecture.md` §7 原来的"不做自动/定时备份"据此更新。

快照方式：`VACUUM INTO`（`adapter/sqlite` 已有 `DB.Snapshot(dst)`），不用在线备份 API。理由：一条 SQL，得到一致且已压缩的单文件，不依赖驱动的内部接口。注意：数据库只开一个连接（`SetMaxOpenConns(1)`），所以快照期间所有读写都会排队，必须在数据库不大、系统空闲时做（几十 MB 以内是毫秒到秒级），并且只持有这一步，不把加密和拷贝放进去。

### 10.2 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/backup` | `Meta`（id、created_at、大小、sha256、来源 scheduled/manual、环境、instance_id）、`Retention`（`KeepLast`、`KeepDays`）与纯函数 `Select(metas, now) → 待删集合`、ID 格式 |
| L2 | `port` | `StoreSnapshot`（`Snapshot(ctx, dst string) error`，`adapter/sqlite` 的 `*DB` 实现）；`BackupSink`（`Put/Get/List/Delete`）；复用 `Creds`、`Clock`、`Files`；新增 `IDs` |
| L3a | `primitive/seal` | 流式 AES-256-GCM 分块加密/解密（只用标准库 `crypto`；分块带序号与结束标记，防截断与重排） |
| L3b | `adapter/backupsink/local` | 本地目录 `<state>/db-backups/`（root 0700）；先写 `.partial`、`fsync` 再 `rename` |
| L3b | `adapter/backupsink/sftp` | **只是槽位**：配置启用即拒绝启动（与 `channel/email` 同样处理）；将来用 `execx` 调 `sftp`/`scp`（固定 argv），密钥用 `sshkey generate` 生成的专用密钥 |
| L4.0 | `app/journal` | 新增提供 `journal.gate`：`Hold(ctx) (release func(), error)`——新的 `Begin` 等待，在途操作结束后返回 |
| L4.1 | `app/backup` | 模块与本地用例 `Restore` |
| L4.3 | `app/wiring` | Scheduler 增加备份循环 |
| L6/根 | `cli`、`cmd/airctl admin` | `airctl backup …`；`airctl admin restore` |

加密为什么是"数据密钥 + 信封"：`systemd-creds` 的单个凭据有大小上限（约 1 MiB，以实测为准），数据库会超过。做法：每份备份随机生成 32 字节数据密钥，用 `seal` 加密备份内容，再用 `port.Creds.Encrypt`（主机密钥绑定，与 secret 模块同一套）把数据密钥包起来放进文件头。没有任何新的密钥管理。

### 10.3 流程（定期）

1. Scheduler 的备份循环每 `backup.interval_hours`（默认 24）触发；首次在启动后 10 分钟。
2. **等空闲**：`journal.gate.Hold`，最多等 `gate_timeout_seconds`（默认 10）；等不到就推迟 5 分钟再试，最多 6 次，仍不行发一条 `warn` 通知。门只在快照这一步持有。
3. `Snapshot` 到 `<state>/scratch/backup-<id>.db`（0600）；释放门；对快照跑 `PRAGMA integrity_check`，不为 `ok` 则放弃并告警。
4. 打包为一个 `tar` 流（标准库）：`airctl.db`、`secrets/<name>/<N>.cred`（全部凭据密文，否则恢复后 `secret_versions` 会指向不存在的文件）、`manifest.json`（每项的 sha256）；用 `seal` 加密写入 sink 的 `.partial`，成功后重命名为 `<id>.airbak`，同时写不含秘密的 `<id>.meta.json`。
5. 回读校验（解开文件头、核对 sha256）；删除 scratch 文件。
6. 保留策略 `Select`：保留最近 `keep_last`（默认 7）份，以及 `keep_days`（默认 30）天内每天最新的一份；永不删除最新一份。
7. 远程目标（若启用）：把同一个 `.airbak` 复制过去；失败不影响本地成功，下一轮重试；远程另有 `remote.keep_last`。
8. 发 `backup.completed` 事件；失败连续 1 次发 `warn`、连续 3 次发 `error` 通知给管理员。

文件格式要点（不带任何版本号）：魔数 `AIRBAK`；头部是 JSON（`algo`、`chunk_bytes`、`wrapped_key`、`created_at`、`env`、`instance_id`）；之后是分块密文。

备份的**登记簿就是目录本身**（文件名 + `.meta.json`），不在数据库里建表：恢复会整体替换数据库，记录在库里的话，恢复之后新备份的记录会凭空消失。

**异地恢复**（可选，默认关）：`backup.recovery_recipient` 填一个 X25519 公钥（`crypto/ecdh`）时，数据密钥另外用它封一份放进文件头，私钥离线保管；不配置时，备份只能在同一台主机恢复（主机密钥丢了，secret 的 `.cred` 文件本来也就丢了）。这一项是否纳入第一批实现，见开放点。

### 10.4 Contract、op 与 CLI

```go
var Contract = module.Contract{
	Module:   "backup",
	Owns:     nil, // 没有表
	Requires: []module.Name{"journal.gate", "secret.credfiles", "notify.notifier"},
	Provides: []module.Name{"backup.status"},
	Emits:    []string{"backup"},
}
```

`secret.credfiles` 是 secret 模块新增的只读提供：列出每个凭据版本的路径与密文摘要。

| op | 类别 | 效果 | 资源 | 说明 |
|---|---|---|---|---|
| `backup.create` | AdminOnly | Local | system | 立即做一份；模块内互斥，同一时刻只有一个备份在跑；残留的 `.partial` 与 scratch 文件由启动清扫处理 |
| `backup.list` | AdminOnly | Read | system | 本地（和远程，若启用）的备份列表 |
| `backup.show` | AdminOnly | Read | backup | 一份的元数据 |
| `backup.verify` | AdminOnly | Read | backup | 解密、核对 manifest 的 sha256、对其中的数据库跑 `integrity_check` |
| `backup.prune` | AdminOnly | Local | system | 立即按保留策略清理；`dry_run` 只列出 |

`domain/access` 增加资源种类 `Backup`（`object` 为备份 ID）。写 op 照 §9 先记意图。

```
airctl backup create [--note TEXT]
airctl backup list | show ID | verify ID
airctl backup prune [--dry-run]
airctl admin restore (ID | --file PATH) [--force] [--discard-unfinished] [--start]     # 本地、root、守护进程必须已停止
```

### 10.5 恢复（`admin restore`，本地用例，不是 op）

为什么不是 op，也不做"维护模式"：数据库文件被守护进程打开着，运行中替换会让它继续写旧文件；让守护进程进入维护模式再换文件，等于要做一套"关闭数据库再重开"的机制，收益只是少停几秒。所以：**守护进程必须已停止**。

步骤：
1. 前置：必须是 root；`airctld.socket` 和 `airctld.service` 都不在运行（经 D-Bus 查询；先停 socket，否则 socket 激活会在恢复中途拉起守护进程）。有 `--stop` 时由命令停掉它们。
2. 解开备份（需要同一主机的密钥，否则明确报错）、核对 manifest、解出到 scratch、`integrity_check`。
3. 核对备份里的 `instance_id` 与 `environment`：与当前库的不一致时拒绝，`--force` 才继续（防止把 staging 的备份恢复到 prod，见 §12.6）。
4. **journal 的交互**：备份是在 journal 门里做的，所以备份里没有未完成的操作，启动时的 `Scheduler.Recover` 无事可做。反过来要看**当前**库：若有未完成操作（守护进程在操作中途崩溃），恢复会丢掉这些记录而它们的副作用还留在主机上——默认拒绝，`--discard-unfinished` 才继续，并把这些操作 ID 写进 journald。
5. 把当前的 `airctl.db`、`-wal`、`-shm` 移到 `<state>/db-backups/pre-restore-<UTC 时间>/`（保留，不受保留策略清理，由管理员手动删除），再把恢复出的数据库原子 `rename` 到位（0600）。凭据文件：缺少或摘要不同的放回；不删除备份之外的文件（孤儿由启动清扫处理）。
6. 写标记文件 `<state>/restored.json`（备份 ID、恢复前后的审计链头），并写 journald 一条。
7. 下次守护进程启动时：读标记，追加一条审计（`actor=internal:restore`）并给管理员发 `warn` 通知"数据库已恢复到 <时间>"，然后删掉标记。
8. 局限（文档与命令输出都要写明）：恢复只把**控制面**带回过去；主机上的 unit、账号、文件不变。恢复后 reconcile 与 monitor 会把差异显示为偏差/发现，用 `airctl reconcile plan` 查看。审计链会回退，journald 里更靠后的锚点就是"发生过回退"的外部证据。

### 10.6 数据模型与配置

没有新表。目录 `<state>/db-backups/`（`Layout.DBBackups()`，root 0700）。配置段（环境差异见 §12）：

```json
"backup": {
  "enabled": true,
  "interval_hours": 24,
  "keep_last": 7,
  "keep_days": 30,
  "gate_timeout_seconds": 10,
  "remote": {"enabled": false, "kind": "sftp", "target": "", "keep_last": 14},
  "recovery_recipient": ""
}
```

### 10.7 依赖规则与验收标准

- 依赖：`app/backup` 只用 `port.StoreSnapshot`、`BackupSink`、`Creds`、`Files`、`Clock`、`IDs` 与契约声明的三个提供；`primitive/seal` 只 import 标准库与 `fault`。
- 验收：
  1. 往返：备份 → 恢复到另一个空目录 → 数据库内容逐表一致；凭据文件摘要一致。
  2. 篡改任意一个字节、截断、调换分块顺序，`backup.verify` 与恢复都失败。
  3. 门：备份期间发起的写 op 等到快照结束再开始；有在途 op 时备份不会越过门。
  4. 保留策略 `Select` 的表驱动测试（含"永不删最新一份""刚好边界"）。
  5. 守护进程在运行时 `admin restore` 拒绝；`--force` 缺失时环境/instance 不一致拒绝；恢复后启动能追加审计与通知。
  6. 备份文件里搜不到数据库明文片段（扫描测试，与 secret 的"秘密不出现"扫描同类）。
  7. 远程槽位配置启用时守护进程拒绝启动并说明未实现。

---

## 11. 可观测性（metrics）

### 11.1 职责

守护进程自己在本机回环地址上提供 Prometheus 文本格式的指标，供本机或 Caddy 转发后的采集器拉取。**不**放进网关模块（网关是仓库外的 Caddy，不是 airctl 的模块）：Caddy 要不要转发、转发时怎么鉴权，是网关配置的事。

覆盖：守护进程状态、各服务健康、reconcile 偏差数、监控扫描耗时、密钥数量、请求数/耗时/错误、journal 未完成数、审计与备份状态。**不做告警**（`architecture.md` §7 不变）；阈值和告警由采集端决定。

### 11.2 方案：手写文本输出，不引入 `client_golang`

- 文本格式（`text/plain; version=0.0.4`）只需要 `# HELP`、`# TYPE`、样本行、直方图的 `_bucket/_sum/_count`、标签值转义和稳定排序，约 200 行，加一个黄金文件测试就能钉死。
- 官方客户端库会带来一串传递依赖、全局默认注册表和默认采集器（go 运行时、进程），都不是我们要的；`archtest` 的 `thirdparty` 规则也要为它开例外。守护进程是 root 常驻进程，依赖越少越好。
- 代价：不支持 OpenMetrics 的 exemplar 等高级特性——用不上。若将来真要，替换的只是 `domain/metric` 的编码函数。

### 11.3 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/metric` | `Desc`（名字、HELP、类型、标签名）、`ValidName`/`ValidLabels`（命名规范，§11.5）、`Registry`（进程内计数器与直方图，带互斥）、`Family`/`Sample`、`Encode(w io.Writer, []Family)` |
| L4.1 | `app/metrics` | 模块：把各模块提供的只读查询拼成采集器（拉取式）；提供 `metrics.meter` 给分派器推送请求指标；`metrics.show` op |
| L4.2 | `app/dispatch` | 通过消费方接口 `Meter.ObserveRequest(module, op, result, kind string, d time.Duration)` 推送请求指标 |
| L4.3 | `app/wiring` | `App.Gather(ctx) ([]byte, error)` |
| L5 | `daemon` | `MetricsServer`：回环 HTTP 服务，只调 `Gather` |

拉取式为主：除请求计数与耗时外（由分派器推送），所有指标都在抓取时从各模块**已有的只读查询**读出（`journal.stats`、`audit.chain`、`reconcile.drift`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`），模块自己不需要知道指标的存在。抓取结果缓存 `metrics.cache_seconds`（默认 5）秒，整次采集预算 250 ms；超时的采集器本轮缺席并计入 `airctl_metrics_collect_errors_total{collector}`。

### 11.4 HTTP 端点

- 地址：`metrics.listen`，默认 `127.0.0.1:9877`；配置校验要求主机部分是回环地址（`127.0.0.0/8` 或 `::1`），否则拒绝启动；空字符串 = 关闭（dev 默认关，staging/prod 默认开）。
- 路由：只有 `GET /metrics` 和 `GET /healthz`（守护进程存活即 200）；其它方法与路径 404/405。**不鉴权**：能连上回环地址的本机进程都能读。指标的标签规则（§11.5）保证里面没有秘密、路径、用户名。
- 经 Caddy 转发是可选的，由网关配置负责鉴权；为避免"误配置成公网可读"，请求若带 `Forwarded` 或 `X-Forwarded-*` 头，默认返回 403（配置 `metrics.allow_forwarded` 才放行，prod 默认 false）。

### 11.5 命名规范

| 规则 | 内容 |
|---|---|
| 前缀 | 全部以 `airctl_` 开头，随后是子系统（模块名）：`airctl_journal_…`、`airctl_reconcile_…` |
| 字符 | 小写字母、数字、下划线；以 `[a-z_:]` 规则校验，不用冒号（留给记录规则） |
| 单位 | 基本单位写进名字结尾：`_seconds`、`_bytes`；不用毫秒、不用 KiB；时间点用 `_timestamp_seconds`（Unix 秒） |
| 计数器 | 只增不减，以 `_total` 结尾；重启归零（Prometheus 按计数器处理） |
| 仪表 | 当前状态，不加 `_total`；布尔状态用 0/1，名字用 `_up`、`_ok` 这类 |
| 直方图 | 名字不带 `_bucket`；桶固定为 `0.005 0.01 0.025 0.05 0.1 0.25 0.5 1 2.5 5 10`（秒） |
| 标签名 | 白名单：`op`、`module`、`result`、`kind`、`service`、`mode`、`state`、`severity`、`collector`、`release`、`environment`、`host` |
| 标签值 | 只能来自**封闭集合**或**登记的名字**（op 名、模块名、服务名）；绝不使用用户名、uid、路径、请求 ID、错误文本、秘密名 |
| 基数 | 每个指标族最多 200 个序列；超出的丢弃并计入 `airctl_metrics_dropped_series_total{metric}`，不崩溃 |
| 校验 | `domain/metric.Registry` 在注册时校验名字与标签（违规 panic，启动即发现）；archtest 规则 `metric-name` 检查源码里写死的 `airctl_` 字符串字面量符合规范 |

### 11.6 指标清单

| 名字 | 类型 | 标签 | 来源 | 含义 |
|---|---|---|---|---|
| `airctl_up` | gauge | — | 常量 1 | 守护进程在线（抓取成功即为 1） |
| `airctl_build_info` | gauge | `release`、`environment`、`host` | 构建信息 | 常量 1，信息放在标签里 |
| `airctl_start_time_seconds` | gauge | — | 进程启动时刻 | |
| `airctl_uptime_seconds` | gauge | — | 抓取时 `now - start` | |
| `airctl_requests_total` | counter | `module`、`op`、`result`（`ok`/`error`/`denied`/`invalid`） | 分派器推送 | 请求数 |
| `airctl_request_errors_total` | counter | `op`、`kind`（`fault.Kind` 名，如 `not_found`、`conflict`、`internal`） | 分派器推送 | 失败请求按错误种类计数 |
| `airctl_request_duration_seconds` | histogram | `op` | 分派器推送 | 从解码到响应的耗时 |
| `airctl_services` | gauge | `origin` | `service.catalog` | 已登记服务数 |
| `airctl_service_up` | gauge | `service` | 目录 + 一次批量 unit 观测 | 1 = 运行中（nohup 后端按进程/端口观测） |
| `airctl_service_drifted` | gauge | `service` | CTL `reconcile_drift` | 1 = 有未收敛的偏差 |
| `airctl_reconcile_drifted_services` | gauge | — | CTL `reconcile_drift` | 有偏差的服务数（CTL `reconcile.status` 的 `drifted`） |
| `airctl_reconcile_last_pass_timestamp_seconds` | gauge | — | reconcile 状态 | 最近一次 pass 完成时刻 |
| `airctl_reconcile_corrections_total` | counter | `result` | CTL 授权审计里 `reconcile.correct` 的 result | 自动纠正次数 |
| `airctl_monitor_last_scan_duration_seconds` | gauge | `mode`（`full`/`incremental`/`check`） | `monitor.stats`（`fs_scans` 最新行） | 最近一次扫描耗时 |
| `airctl_monitor_last_scan_timestamp_seconds` | gauge | `mode` | 同上 | 最近一次扫描完成时刻 |
| `airctl_monitor_scan_complete` | gauge | — | 同上 | 1 = 最近一次完整扫描没有被截断 |
| `airctl_fs_scans_total` | counter | `mode`、`result`（`ok`/`error`） | `fs_scans` 计数 | 扫描次数 |
| `airctl_monitor_open_findings` | gauge | `severity` | ctl.db `monitor_findings`（CTL） | 未解决的发现数 |
| `airctl_secrets` | gauge | — | `secret.catalog` | 密钥数量（只有数量，没有名字） |
| `airctl_secret_versions` | gauge | `state` | 同上 | 各状态的版本数 |
| `airctl_journal_pending_operations` | gauge | — | `journal.stats` | 未完成的 journal 操作数（`Unfinished`） |
| `airctl_journal_operations_total` | counter | `state`（`committed`/`rolled_back`） | `journal.stats` | 已结束的操作数 |
| `airctl_audit_entries_total` | counter | — | `audit.chain` | 审计记录数 |
| `airctl_audit_write_failures_total` | counter | `phase` | 审计器 | 审计写入失败次数 |
| `airctl_audit_chain_ok` | gauge | — | `audit.exec.verify` | 1 = 整条链校验通过 |
| `airctl_backup_last_success_timestamp_seconds` | gauge | — | `backup.status` | 最近一次成功备份时刻 |
| `airctl_backup_last_duration_seconds`、`airctl_backup_last_size_bytes` | gauge | — | 同上 | 最近一次备份耗时与大小 |
| `airctl_backup_failures_total` | counter | — | 同上 | 失败次数 |
| `airctl_metrics_collect_errors_total` | counter | `collector` | 自身 | 某个采集器失败或超时 |
| `airctl_metrics_dropped_series_total` | counter | `metric` | 自身 | 因基数上限被丢弃的序列 |

### 11.7 Contract、op 与 CLI

```go
var Contract = module.Contract{
	Module: "metrics",
	Requires: []module.Name{"journal.stats", "audit.chain", "service.catalog",
		"monitor.stats", "backup.status", "secret.catalog"},
	Provides: []module.Name{"metrics.meter", "metrics.gatherer"},
}
```

`monitor.stats`、`secret.catalog` 是对应模块新增的只读提供；`reconcile.drift` 已有。依赖是一棵无环图：metrics 是叶子消费者，没有任何模块依赖它（分派器经 wiring 拿到 `metrics.meter`，不是模块之间的依赖）。

| op | 类别 | 效果 | 资源 | 说明 |
|---|---|---|---|---|
| `metrics.show` | AdminOnly | Read | system | 返回指标族（JSON）；`text=true` 返回与 HTTP 相同的文本 |

```
airctl metrics [--text]
```

### 11.8 数据模型

没有新表，指标计数在内存里，重启归零。

### 11.9 依赖规则与验收标准

- 依赖：`domain/metric` 纯（不 import os/net）；`daemon.MetricsServer` 只依赖 `wiring.App.Gather`；`app/metrics` 不 import 其它用例模块，只用 Contract 声明的提供。
- 验收：
  1. 文本输出的黄金文件测试（含标签转义、直方图、稳定排序）；若本机有 `promtool`，harness 里再用它校验一次。
  2. 命名规则的单元测试：非法名字/标签注册会 panic；超过基数上限的序列被丢弃并计数。
  3. 端点：非回环监听地址拒绝启动；带 `X-Forwarded-For` 的请求得 403；`POST` 得 405。
  4. 标签里搜不到用户名、路径、秘密名（扫描测试：用含这些字符串的夹具跑一遍，输出中不得出现）。
  5. 一次抓取的耗时在假端口下 < 50 ms；缓存期内多次抓取只读一次库。

---

## 12. 环境隔离（config）

### 12.1 职责与现状

现状（代码）：配置是单个文件 `/etc/airctl/config.json`，由 `app/install` 里的 `Config`、`LoadConfig`、`ParseConfig` 严格解码（`DisallowUnknownFields`）并校验，`LoadConfig` 先要求文件 root:root、组和他人无权限；`privileged_services` 列出可以 root 身份运行的服务（注册与 drop-in 底线只对它们放开 root，其余底线不变，见 daemon-spi 7.3）；没有"环境"概念；`bus`（非系统 D-Bus 地址）与 `daemon --listen`（改用指定 socket）这两个开发开关混在正式配置和命令行里。

目标：
1. 引入环境 `dev`/`staging`/`prod`；配置按环境分文件；
2. 环境变量可覆盖，优先级固定；
3. 严格校验：未知字段、非法值、未知的 `AIRCTL_*` 变量一律拒绝启动；
4. 开发开关集中在 `dev` 段，prod/staging 里出现就拒绝，archtest 再从源码层面检查随仓库发布的 prod 配置；
5. CLI 在启动时显示当前环境。

### 12.2 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/config` | `Environment`（`Dev`/`Staging`/`Prod`）、`Config` 与各段、默认值（按环境）、`Overlay`（把 `map[string]string` 形式的环境变量按固定映射覆盖到配置上）、`Validate`（通用规则 + 按环境的规则 + dev 开关规则）；全部纯函数，不读文件、不读环境 |
| L2 | `port` | 复用 `Files`；新增 `Environ`（`Lookup(key) (string, bool)`、`All() []string`，由 `os` 实现） |
| L3b | `adapter/environ` | `port.Environ` 的 `os.Environ` 实现 |
| 根 | `cmd/airctl` | 解析 `--env`，读文件（`adapter/file`）与环境变量（`adapter/environ`），调用 `config.Resolve`；`airctl admin config show` |
| L4.1 | `app/install` | 安装时写入 `/etc/airctl/config.<env>.json` 与带 `--env` 的 unit；`Config` 类型迁到 `domain/config`（`install` 改为使用它，不留旧位置） |
| 测试 | `archtest` | 规则 `env-config`（§12.6） |

`app/*` 用例模块不 import 配置：组合根把需要的值（根目录、ops 用户、间隔等）按原样传给它们。这样环境是组合根的事，模块不知道也不判断环境。

### 12.3 文件与优先级

文件（`/etc/airctl/`，root:root）：`config.dev.json`、`config.staging.json`、`config.prod.json`；一台机器上可以同时放几份，但**一个守护进程实例只加载一份**，实例用的环境由 `--env` 决定。

选择环境：`airctl daemon --env <env>`（安装时写进 unit 的 `ExecStart`）；`AIRCTL_ENV` 可以替代 `--env`；两者都没有 → 拒绝启动（不存在"默认环境"，避免静默落到 prod 或 dev）。

优先级（高 → 低）：

1. 命令行参数：只有 `--env`、`--config-dir`；
2. 环境变量 `AIRCTL_<段>_<字段>`（全大写）：如 `AIRCTL_BACKUP_KEEP_LAST=14`、`AIRCTL_LOG_LEVEL=debug`；数组用逗号分隔；只支持标量和标量数组，不支持嵌套更深的对象；
3. 环境配置文件 `config.<env>.json`；
4. 内置默认值（按环境不同，见 §12.4）。

（预留：多机部署时在第 3 条与第 4 条之间插入可选的主机覆盖文件，见 §16.1。）

严格规则：文件里有未知字段、`AIRCTL_*` 变量不对应任何字段（`AIRCTL_ENV` 与 `AIRCTL_CONFIG_DIR` 除外）、值类型或范围不对、环境变量试图覆盖 `dev` 段而环境不是 `dev`，都**拒绝启动**并在错误里写明来源（"文件 /etc/airctl/config.prod.json 的字段 x"、"环境变量 AIRCTL_X"）。

### 12.4 配置结构与按环境的规则

```json
{
  "root": "/aircreach",
  "ops_user": "ops", "ops_group": "ops",
  "unit_dir": "/etc/systemd/system",
  "sshd_config_dir": "/etc/ssh/sshd_config.d", "sshd": "/usr/sbin/sshd", "ssh_unit": "ssh.service",
  "apt_get": "/usr/bin/apt-get",
  "socket": "/run/airctl/api.sock",
  "notify_channels": [],
  "log":     {"level": "info"},
  "metrics": {"listen": "127.0.0.1:9877", "cache_seconds": 5, "allow_forwarded": false},
  "backup":  {"enabled": true, "interval_hours": 24, "keep_last": 7, "keep_days": 30},
  "dev":     {"bus": "", "socket": "", "skip_self_check": false}
}
```

与现有 `install.Config` 的关系：已有字段保持名字与含义不变；新增 `log`、`metrics`、`backup`、`dev` 四段；`bus` 移入 `dev.bus`；`daemon --listen` 命令行参数删除，改用 `dev.socket`。`dev` 段里恰好是"只应该在开发/测试中出现的开关"，实现时以 harness 实际用到的为准收敛。

| 规则 | dev | staging | prod |
|---|---|---|---|
| `dev` 段非零 | 允许 | **拒绝** | **拒绝** |
| `log.level` 可取 | debug/info/warn/error | 同左 | info/warn/error（拒绝 debug） |
| `backup.enabled` | 默认 false | 默认 true | **必须 true** 且 `keep_last ≥ 3` |
| `metrics.listen` | 默认空（关） | 默认开 | 默认开；`allow_forwarded` 默认 false |
| `notify_channels` | 只允许已实现的通道 | 同左 | 同左 |
| 默认 `socket` | `/run/airctl/dev/api.sock` | `/run/airctl/staging/api.sock` | `/run/airctl/api.sock` |
| 默认 `root` | `/aircreach-dev` | `/aircreach-staging` | `/aircreach` |

同一台主机上并存多个环境时，`root`（因此数据库）、`socket`、unit 名（非 prod 为 `airctl-<env>.service`/`.socket`）都按环境区分，互不共享。

### 12.5 环境与数据的绑定

数据库首次创建时在 `meta` 表写入 `environment`（和已有的 `instance_id`）。之后每次启动，守护进程核对配置的环境与库里的 `environment`，**不一致就拒绝启动**——防止 staging 的配置指到 prod 的库。`admin restore` 也核对（§10.5）。

### 12.6 archtest：prod 配置不含开发开关

1. 随仓库发布的配置模板放在 `deploy/config/{dev,staging,prod}.json`，安装时按所选环境复制并填入机器相关的值。
2. archtest 规则 `env-config`（源码与文件层面，不 import 被测代码）：
   - 用 AST 读 `internal/domain/config` 里 `Dev` 结构体的 JSON 字段名，得到"开发开关集合"；
   - 读 `deploy/config/prod.json` 与 `staging.json`，其中不得出现 `dev` 段（哪怕值为空或 false）；
   - 三个模板的键都必须是 `Config` 结构体 JSON 字段的子集（防止模板与结构体漂移）；
   - 不得有字段在 `Dev` 之外被标注为开发专用而漏进 prod 模板（结构体字段的 tag `airctl:"dev"` 只允许出现在 `Dev` 里）。
3. 运行期再查一道：`config.Validate` 对 prod/staging 的 `dev` 段非零直接报错（规则表第一行）。
4. 规则有正反例（`archtest/testdata`：一个带 `dev` 段的 prod 模板应被报出）。

### 12.7 CLI 显示当前环境

环境以守护进程为准：`system.status`（和 `system.whoami`）的结果增加 `environment`、`release`。CLI：
- `airctl status`、`whoami`、`health` 的文本输出第一行是 `AirCreach · <environment>`；
- 每个写命令在确认提示前先取一次 `system.status`，提示里带环境，如 `[prod] stop service web-api? [y/N]`；`--yes` 时也打印这一行到 stderr；
- 非 prod 环境的这一行加醒目颜色（TTY 时）；`--json` 不加横幅，字段在结果里；
- `airctl admin …`（本地用例）直接读配置文件，显示它正在操作的环境。

### 12.8 依赖规则与验收标准

- 依赖：`domain/config` 纯；`Resolve` 只接收 `[]byte`（文件内容）、`map[string]string`（环境变量）、环境名，返回 `Config` 与"每个键来自哪里"的来源表（供 `admin config show --sources`）。
- 验收：
  1. 优先级：同一个键在默认、文件、环境变量、参数里各设一个值，结果取优先级最高者（表驱动）。
  2. 严格：未知字段、未知的 `AIRCTL_*` 变量、类型错误、范围错误都拒绝，错误里带来源。
  3. prod 配置带 `dev.bus` 拒绝；`log.level=debug` 在 prod 拒绝；`backup.enabled=false` 在 prod 拒绝。
  4. 环境与库不一致拒绝启动；两份环境的 root/socket 默认值互不相同。
  5. archtest `env-config` 正反例。
  6. CLI 的写命令提示里出现环境名（假端口的 world 测试）。

---

## 13. 网页前端（webui，规划）

### 13.1 职责与现状

现状（代码）：`internal/webui`（L6）只有站内通知页——Go 标准库 HTTP 服务加 `embed` 的一个 41 行 HTML 和一个 35 行原生 JS；`airctl ui` 以调用者身份运行，只听 127.0.0.1，一次性 token 换 `HttpOnly; SameSite=Strict` cookie，写请求要 CSRF 头与 JSON 内容类型；页面只有四个接口（通知列表、未读数、标已读、标未读），每个都是把请求翻译成 `notify.*` op 发给守护进程。没有前端框架、没有路由、没有组件结构、没有 OpenAPI，

目标：完整的网页控制台——服务、密钥、监控、通知、网关、认证六个页面包，视觉上是 AirCreach 自己的品牌（见前端仓库 `docs/design/brand.md`），暗色黑色系为默认和主推，并为第三方插件留一个受限的扩展点。

不变的原则：
- 网页前端是 **L6 客户端模块，与 CLI 平级**；它只通过 L6 的 CTL 服务（`internal/control/server`）把请求翻译成**同一批 op**，经 `apiclient` 发给守护进程；**从不碰数据库**，不在前端或 CTL 服务里做任何授权判断（被拒就显示守护进程给的原因）。
- 授权仍只在守护进程的唯一策略入口里求值一次。

### 13.2 总体结构

```
浏览器（React SPA，嵌在二进制里）
   │ HTTP（回环；经 Caddy forward_auth 时由网关终止 TLS）
   ▼
airctl ctl-service       ← L6 internal/control/server：CTL 服务（登录、op 翻译）
airctl ui                ← L6 internal/webui：本地通知页 + 静态资源 + 插件宿主
   │ apiclient（unix socket，同一套帧协议）
   ▼
airctld（SO_PEERCRED 身份；委托通道见 §13.7）→ dispatch → 授权一次 → 模块
```

两个仓库：
- `AirCLI-CTL`（本仓库，Go）：守护进程、CLI、CTL 服务、嵌入的前端产物。
- `AirCLI-Web`（`/workspace/programs/AirCLI-Web`）：前端源码与设计文档（`docs/design/dark-theme.md`、`brand.md`）。

Go 侧包（L6，`internal/webui` 前缀；实现时 `layers.go` 的 `internal/webui` 行需要把 `internal/webui` 自己加进允许列表，使子包可以互相引用，仍只能依赖 `api`、`apiclient`）：

| 包 | 内容 |
|---|---|
| `internal/webui` | 服务装配：监听、模式选择（本地/网关）、路由、安全头 |
| `internal/control/server` | CTL 服务：HTTP ↔ op 的翻译：路由表由 `api.Ops` 生成，不手写；错误映射；SSE 流 |
| `internal/webui/auth` | 两种身份模式（§13.7）；会话与 CSRF |
| `internal/webui/plugin` | 插件宿主：读清单与资源目录、CSP、资产服务、白名单检查 |
| `internal/webui/assets` | `//go:embed all:dist`：前端构建产物 |

前端页面包（在 `AirCLI-Web` 里，一个页面包 = 一个路由级代码分割单元）：

| 页面包 | 主要 op | 说明 |
|---|---|---|
| `service` | `service.list/show/status/logs/create/update/delete/install/uninstall/start/stop/restart/enable/disable/set_desired`、`reconcile.plan/apply/status` | 服务目录、详情、生命周期、漂移 |
| `secret` | `secret.list/show/set/rotate/delete/prune` | 只有元数据；值只在表单提交时出现，提交后立即清空 |
| `monitor` | `monitor.items/findings/scan/check`、`system.health/events`；审计、备份、指标的查看页暂作为它的子路由 | 监管与观测 |
| `notify` | `notify.list/count/read/unread/read_all` | 取代现有通知页 |
| `gateway` | `gateway.site.*`、`gateway.route.*`、`gateway.render`、`gateway.apply`（规划，`architecture.md` §15.2） | 网关的数据模型（站点、路由、上游）在守护进程的 `domain/gateway` 与 `app/gateway` 里，守护进程只写库并渲染配置；Caddy 是独立登记的服务，只负责执行（`port.GatewayRuntime` + `adapter/caddy`，启停与 reload 走 `port.Backend`）。站点只引用证书名（证书模块，`architecture.md` §15.3） |
| `auth` | `system.whoami`、`policy.show/explain`、`user.list/show`、`group.list`、`sshkey.list` | 当前身份、权限解释、账号与密钥；策略的写操作不在网页上做（§13.7 的 `AdminConsole`） |

### 13.3 技术栈

| 项 | 选择 | 理由 |
|---|---|---|
| 语言与构建 | React + TypeScript + Vite | 用户已定；Vite 的产物是静态文件，可以 `embed` |
| 组件基础 | Radix（按组件分包引入）+ Tailwind | Radix 只提供无样式的行为与可访问性；Tailwind 只在构建时存在，它的主题全部映射到 CSS 变量 |
| 组件库 | 自研，抽成独立包 `@aircreach/ui`（`packages/ui`） | 视觉统一、可单独测试；页面包只能用它，不直接写颜色 |
| 路由 | `react-router`（数据路由 + 路由级 `lazy`） | 代码分割天然按路由 |
| 数据 | 自写的小钩子 `useOp(op, params)`（缓存、失败重试、请求去重，约 150 行） | 不引入大型状态库；需要时再评估 |
| 虚拟列表 | 小型库（如 `@tanstack/react-virtual`）或自写 | 只此一处需要 |
| 动画 | 不引入任何动画库 | CSS 变量 + `transition`/`@keyframes`/Web Animations API 足够（§13.6） |
| 国际化 | 自写 30 行 `t(key, args)`，目录来自桥（§13.9） | 不引入 `i18next` |
| 图标 | 内联 SVG 精灵 | 不用图标字体 |

前端仓库的目标布局（现有脚手架是单包，迁移是前端仓库自己的任务）：

```
AirCLI-Web/
  packages/ui/             @aircreach/ui：组件库 + tokens + themes（dark、light、glass）
  apps/console/            SPA：shell、pages/{service,secret,monitor,notify,gateway,auth}、plugin-host、i18n、contract/
  apps/gallery/            组件画廊（视觉回归用，不用 Storybook）
  docs/design/             dark-theme.md、brand.md、本章对应的前端设计
  scripts/                 budget.mjs（体积预算）、contrast.py、lint-tokens.mjs
```

### 13.4 视觉系统

视觉与品牌的完整设计在前端仓库（`dark-theme.md`：背景层级、文字灰阶、边框、毛玻璃、渐变与噪点、三套主题、对比度、布局原则；`brand.md`：航迹青、破晓杏、标志、字体、品牌母题）。本章只定与架构相关的约束：

1. **一切视觉属性都是 CSS 变量**：颜色、间距、圆角、字体、模糊、渐变、噪点、动效时长与缓动。组件的 CSS 里不出现颜色字面量、不出现硬编码的 `px` 间距（`scripts/lint-tokens.mjs` 与 stylelint 规则在 CI 里扫 `packages/ui` 与 `apps/console`，违规即失败；tokens 文件本身除外）。
2. **三层令牌**：原始值（`--raw-*`）→ 语义变量（`--color-*`、`--shadow-*`、`--material-*`、`--space-*`、`--radius-*`、`--font-*`、`--motion-*`）→ 组件变量（`--button-*`、`--card-*` 等，默认指向语义变量）。组件只读后两层；原始值只出现在主题块内部。
3. **主题 = 只换变量值**：根元素 `data-theme="dark|light|glass"`，每套主题是一个 CSS 文件，覆盖原始值与少量语义/材质变量；布局、尺寸、动效曲线不随主题变（主题不改 DOM 与结构）。内置三套：`dark`（黑色系，默认与主推）、`light`、`glass`（毛玻璃 + 渐变光晕 + 噪点的高端主题）。主题选择存在 `localStorage`，首屏前由内联极小脚本设置，避免闪烁；默认固定为 dark（不跟随系统配色）。
4. **减少动效**：`@media (prefers-reduced-motion: reduce)` 把 `--motion-duration-*` 置为接近 0，关闭航迹描线、光晕漂移等装饰动画；界面里另有一个手动开关，写入同一个变量。
5. **品牌**：品牌色、渐变、航迹线与节点、等高线背景都是变量（`--brand-*`），出现在登录页、概览页顶部、空状态与加载动画；字体 Sora、IBM Plex Sans、JetBrains Mono，自托管子集化的 `woff2`。
6. **效果**：微交互、过渡、玻璃拟态都用变量表达——如 `--material-glass-bg/-blur/-border`、`--motion-duration-fast/-base/-slow`、`--motion-ease-standard/-emphasized`；不引入重型动画库。毛玻璃只用在顶栏、侧栏与浮层，不叠在大面积内容上（`backdrop-filter` 有成本，且低端设备上降级为不透明底，用 `@supports` 与一个 `--material-glass-enabled` 开关控制）。

### 13.5 布局原则

只在合适的地方使用，不是教条：
- **视口固定的应用外壳**：`html, body, #root { height: 100%; overflow: hidden }`；外壳是网格（侧栏、列表、详情，窄屏依次收起为抽屉直至单栏）。
- **组件有固定的外框尺寸，内部分区各自滚动**：每个滚动区域是 `overflow: auto` 的独立容器（弹性布局里祖先链上写 `min-height: 0`），滚动条按主题定制；整页不出现"瀑布式"一直往下滚。
- 例外：日志、长文本、文档类内容在**自己的滚动区**里滚动；确实适合整页流式的页面（登录页、错误页）可以整页滚。
- 因为列表在固定高度的容器里，长列表必须虚拟化（§13.10）。

### 13.6 CTL 服务（`internal/control/server`，Go）

CTL 服务是网页控制台的 HTTP 服务进程，是**翻译器**，不是 API 设计：

| 路由 | 说明 |
|---|---|
| `POST /api/op/{op}` | 请求体是 op 的 params（JSON），响应 `{"result": …}` 或 `{"error": {"code","message","request_id"}}`。`{op}` 必须在生成的白名单里（`api.Ops` 中除 `LinkOnly` 类以外的全部）；用 `api.DecodeStrict` 解码，未知字段 400 |
| `POST /api/stream/{op}` | 流式 op（`system.events`、`service.logs`）：`text/event-stream`，每个响应一个 SSE 事件，客户端断开即取消 |
| `GET /api/session` | 当前身份（`identity.whoami`）、环境、语言、已启用的插件列表 |
| `GET /api/contract` | 契约指纹与 op 描述（§14.1） |
| `GET /api/i18n/{lang}` | 消息目录（§13.9） |
| `GET /plugins/{id}/…` | 插件资源（§13.8） |
| 其它 `GET` | 嵌入的 SPA 静态资源；未知路径回落到 `index.html`（客户端路由） |

要点：
- 路由表由 `api.Ops` 生成（同一个来源也生成前端的 TS 类型，§14.1），所以 CLI、CTL 服务、前端三处不会各写一份。读 op 也用 `POST`（避免缓存、统一 CSRF 规则）。
- 错误映射（一处）：`AIR-INVALID` → 400、`AIR-DENIED` → 403、`AIR-NOTFOUND` → 404、`AIR-CONFLICT` → 409、`AIR-UNSAFE` → 422、`AIR-UNSUPPORTED` → 501、`AIR-UNIT`/`AIR-EXEC` → 502、`AIR-INTERNAL` → 500、守护进程不可用 → 503。
- 安全：只接受同源请求；所有 `POST` 要求自定义头 `X-AirCreach-Request: 1`（强制预检）和 `Content-Type: application/json`；校验 `Host`（本地模式只接受 `127.0.0.1:<port>`，网关模式是配置的 `web.allowed_hosts`，防 DNS 重绑定）；请求体上限 1 MiB（插件安装不走网页）；响应带 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
- CTL 服务不缓存、不持久化任何东西（密钥值只在请求内存里经过，敏感 op 的参数已由守护进程按 `Sensitive` 规则处理）。

### 13.7 认证与身份

守护进程认人只有两种依据：直连时是 SO_PEERCRED；经 CTL 服务时是 CTL 服务连接（链路已被 `daemon.Admission` 验证）加每个请求里的委托令牌。

**本地模式（`airctl ui`）**：以调用者本人运行，监听 `127.0.0.1:<随机端口>`，一次性 token 换 cookie；用调用者自己的 uid 连守护进程。

**CTL 服务（`airctl ctl-service`，systemd 以专用账号运行，配置 `/etc/airctl/ctl-service.json`）**：浏览器经网关模块（Caddy 适配器渲染的普通反向代理）到 CTL 服务。网关与 Caddy 不持有任何凭证，也不传任何身份头。

- **登录**：`POST /api/login` → CTL 服务以无令牌请求调用 `identity.login`；守护进程只接受 CTL 服务账号（`web.delegate_user`）的这个请求，用 argon2id 校验 `identity_accounts` 里的口令（绑定了 TOTP 时用主密钥解开封存的密钥同时校验验证码；连续失败次数与锁定时长来自系统设置 `identity.login.max_failures`、`identity.login.lock_seconds`，默认 5 次、15 分钟），签发随机令牌（库里只存 sha256，绑定账号名与过期时间）。令牌放进 `airctl_session` cookie（HttpOnly、Secure、SameSite=Strict），不出现在响应体里。
- **每个请求**：CTL 服务把 cookie 里的令牌放进 `api.Request.token`，`via=web`，确认头 `X-AirCreach-Confirm` 原样放进 `confirm`。CTL 服务按令牌逐请求解析主体（`identity.Bearer`）：令牌存在、未过期、被代表的账号存在且未停用，否则 `AIR-DENIED`。授权按该账号的角色求值：网页用户和他在 CLI 上的权限完全相同，root 级操作也可在网页上做，用 `hold` 档确认。
- **确认档**：守护进程的操作不在定义里标档，而由操作表 `api.Ops` 的 `Spec.Confirm` 导出：`hold`（按住确认，高风险）或 `click`（点击加确认气泡）。CTL 服务转发这些操作时按导出的档位检查网页请求的 `confirm`（必须等于 `"<档>:<op>"`）和只读模式，守护进程分派器不再检查。装配检查强制：账号能发的写操作（非 `link-only`）必须有档；读操作和 `link-only` 写操作（如 `plan.apply`，确认已在 CTL 服务的业务操作上完成）必须没有。
- **退出与吊销**：`POST /api/logout` 调 `identity.logout` 删除会话；`identity.passwd` 改口令后该账号全部会话失效；`identity.account.disable`、`identity.account.delete` 在同一事务里删除该账号的全部会话。
- **上限**：委托连接总数 16（`daemon.MaxDelegate`），每个被代表用户另有并发上限；`web.read_only` 为真时（只用于内部测试）委托连接上的写操作一律拒绝并审计。
- **OIDC**：CTL 服务额外提供 `/.well-known/openid-configuration`、`/oidc/jwks`（转发只读操作，按协议原样输出 JSON）、`/oidc/authorize`（302 到控制台同意页 `/console/oidc/authorize`）、`/oidc/token`（表单请求，`client_secret_basic` 或 `client_secret_post`；拒绝时按 RFC 6749 返回 `{"error":"invalid_client|invalid_grant|..."}`）。带 `Authorization: Bearer <访问令牌>` 的 `/api/op/*` 请求以 `via=oidc` 转发，与 cookie 会话走同一个 `Bearer`。
- 审计记录 `delegate`（CTL 服务账号）与 `via`；`via` 对任何连接都只是标注，不改变授权。

**CTL 服务 → 守护进程的链路**（同一抽象：守护进程侧 `daemon.Admission` 验证，CTL 服务侧 `server.Link` 出示）：

| 模式 | 守护进程配置 `web.link` | CTL 服务配置 `daemon` | 校验 |
|---|---|---|---|
| unix（默认） | `{"mode":"unix"}` | `{"mode":"unix","socket":"/run/airctl/api.sock"}` | SO_PEERCRED 认出 CTL 服务账号 |
| tcp + 共享密钥 | `{"mode":"tcp","listen":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"}` | `{"mode":"tcp","addr":"127.0.0.1:7443","trust":"shared_secret","key_file":"/etc/airctl/link.key"}` | 第一帧 `LinkHello{version, proof}`（该版本密钥的十六进制），按版本常量时间比较；见下"链路密钥" |
| tcp + 双向 TLS | `{"mode":"tcp","listen":"0.0.0.0:7443","trust":"mutual_tls","cert_file":"/etc/airctl/link.pem"}` | `{"mode":"tcp","addr":"ctl-host:7443","trust":"mutual_tls","cert_file":"/etc/airctl/link.pem"}` | TLS 1.3 双向认证：客户端证书须由守护进程的链路 CA 签发、CN 为 `airctl-link-ctl`、序列号是该链路当前未吊销的那张；守护进程证书按名字 `airctld` 校验 |

传输必须显式选择；选 tcp 不写信任方式拒绝启动；shared_secret 只能是回环地址，mutual_tls 可以监听任意地址。

**链路 CA**（`internal/app/linkca`，只在守护进程）：

- **材料**：`<state>/linkca/` 下 `ca.pem`（CA 证书，ECDSA P-256，十年）、`ca.key.cred`（CA 私钥，经 systemd-creds 封存；只有 `linkca` 调用 `port.Creds.Open`，archtest 规则 `creds-open`）、`issued.json`（签发与吊销记录，root 0600）。签发记录不进 airctl.db：恢复数据库不能把吊销的证书恢复成有效。
- **客户端证书包**：`cert_file` 是一个文件，依次为客户端证书、`EC PRIVATE KEY`、CA 证书，root:<CTL 组> 0640，原子写，证书与私钥不会错配；必须在 `/etc/airctl` 下。启动时没有包或 7 天内到期就签发（90 天有效），之后每小时检查一次续期。CTL 服务每次拨号重新读包，轮换与续期对下一次拨号生效。
- **轮换**：`system.link.rotate ctl` 签发新证书包并立即吊销旧证书；已建立的连接不受影响，新连接只认新证书。`system.link` 状态里的版本号是证书的签发代数。
- **服务端证书**：只在内存里，30 天有效，到期前 7 天换新。
- 带明文的 plan 仍然只走本机 unix 链路：双向 TLS 链路的 `Private()` 为 false，守护进程对任何 TCP 对端都拒绝。

**链路密钥**（`internal/primitive/keyring`，两端同一份实现）：

- **文件**：独立的密钥文件，内容为一个 JSON 对象 `{"version":N,"key":"<十六进制>"}`，密钥至少 32 字节，版本从 1 起递增。属主必须是 root、属组必须是 CTL 服务账号的主组、模式不宽于 `0640`，且不能是符号链接；每次加载都校验，不合格拒绝加载（启动时拒绝启动，运行中拒绝本次重载并记录，继续用当前密钥）。
- **写入**：一律原子写——同目录临时文件，先设好属主与模式，fsync，再 rename 覆盖。
- **热加载**：两端都用 inotify 监听密钥文件所在目录（`IN_CLOSE_WRITE`、`IN_MOVED_TO`、`IN_CREATE`、`IN_ATTRIB`，按文件名过滤），文件出现更高版本即切换；同版本忽略，更低版本拒绝并记录。
- **宽限期**：切换后旧版本再有效 30 秒（`keyring.Grace`），期间新连接出示新旧任一版本都放行；30 秒后旧版本失效。准入只在连接建立时做一次，已建立的连接不受轮换影响——零重启、零断连。CTL 服务每次拨号出示自己当前持有的版本。
- **轮换**：`airctl system link rotate LINK`（op `system.link.rotate`，参数 `link` 为 `ctl` 或 `remote`，仅管理员，按住确认，记日志）在守护进程里生成该链路密钥的下一版本并原子写入；"通知两端"就是这次原子写——守护进程与 CTL 服务都经 inotify 收到。两条链路是同一套实现：系统模块按名字持有 `port.LinkKeys`（`ctl` = `web.link.key_file`，root:CTL 服务账号主组、不宽于 0640；`remote` = `remote_cli.key_file`，root:root、不宽于 0600），守护进程用同一个 `openKeys` 打开、同一个 `adapter/linkkey.Keys` 写入，远程 CLI 的准入直接用这个热加载的 ring。轮换不可撤销：日志主题为 `<link>:v<起始版本>`，崩溃恢复时该链路文件版本已高于起始版本即提交，否则回滚（无可撤销的步骤）。`airctl system link status LINK`（op `system.link.status`，仅管理员）显示当前版本、宽限期内的旧版本及截止时间、最近 32 条热加载记录（时间、版本、拒绝原因）。链路未配置时两者都返回 `AIR-UNSUPPORTED`，未知链路名返回参数错误。

**系统分区**：守护进程与 CTL 服务自身的设置归在 system 组：`airctl system settings show`（op `system.settings.show`，仅管理员）按分区列出守护进程（root、socket、unit 目录、对账间隔、远程 CLI 监听与会话期）、CTL 服务（unit、委托账号、会话期、只读开关、链路方式与监听、OIDC issuer）和各已配置链路的密钥版本；不含任何密钥材料；同一个结果还列出全部运行时设置（键、当前值、默认值、允许范围）。同组还有 `system link status|rotate` 与 `system ctl restart`。上述守护进程与 CTL 服务的设置来自配置文件（组装层生成后注入），改它们仍是改配置文件并重启守护进程；运行时设置由 `airctl system settings set KEY VALUE`（op `system.settings.set`，仅管理员、网页上按住确认）修改，当前只有 `identity.oidc.rotation_grace_seconds`（轮换后旧签名密钥的验证宽限期，默认 600 秒，范围 60..86400）。
**远程 CLI**（另一台机器上的 airctl）：入口在 CTL 服务。CTL 配置 `remote_cli` 段 `{"listen":"127.0.0.1:7445","key_file":"/etc/airctl/remote.key","session_ttl_seconds":28800}` 后多开一个回环 TCP 监听（`control/server.Remote`），第一帧 `LinkHello` 证明链路密钥（同一套 `keyring` 文件格式、热加载与宽限期，常量时间比较、不记日志）。密钥文件 `root:<CTL 服务主组>`、模式不宽于 `0640`（守护进程以 root 轮换，CTL 服务只读；客户端保存一份属于自己、模式 `0600` 的副本）；守护进程配置的 `remote_cli` 段只剩 `key_file`（轮换与版本查询用，要求有 `web` 段）。准入后每个请求必须 `via=cli-remote`、不带确认与代理身份；不带令牌只能登录（`identity.login`），带令牌按会话解析为该账号（`Delegate=remote-cli`），授权与本机 CLI 相同，守护进程操作照常经链路转发。会话有效期取 CTL 的 `remote_cli.session_ttl_seconds`。监听只能是回环地址，远程机器用 SSH 隧道（`ssh -L 7445:127.0.0.1:7445 主机`）到达。客户端：`airctl --remote 127.0.0.1:7445 --link-key ~/.config/airctl/remote.key identity login 账号`，令牌存 `~/.config/airctl/session`（`0600`，不打印）；`identity logout` 删除会话与令牌文件。轮换：`airctl system link rotate remote`（守护进程写新版本，守护进程与 CTL 服务都经 inotify 热加载，旧版本 30 秒宽限），再把新副本交给远程用户。

**远程 CLI 的两种信任方式**（守护进程配置与 CTL 配置的 `remote_cli.trust` 必须一致，必填）：

| 方式 | 守护进程 `remote_cli` | CTL `remote_cli` | 客户端 |
|---|---|---|---|
| shared_secret | `{"trust":"shared_secret","key_file":"/etc/airctl/remote.key"}` | `{"listen":"127.0.0.1:7445","trust":"shared_secret","key_file":"/etc/airctl/remote.key",...}`，只能回环（经 SSH 隧道） | `--link-key` 指向自己那份密钥（0600） |
| mutual_tls | `{"trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem"}` | `{"listen":"0.0.0.0:7445","trust":"mutual_tls","cert_file":"/etc/airctl/remote.pem",...}`，任意地址 | `--link-key` 自己的私钥（0600）+ `--link-cert` 链路 CA 签的证书 |

- mutual_tls 下，守护进程的链路 CA 给入口签服务端证书包（名字 `airctl-remote`，root:<CTL 组> 0640）。客户端不查服务端证书的吊销，所以入口证书是短证书：有效期 24 小时，守护进程每小时检查一次，剩不到 12 小时就换新；`system.link.rotate remote` 立即换新。换新不吊销旧证书，**入口私钥泄露后的暴露窗口最长 24 小时**（到旧证书自然过期为止）；怀疑泄露时立即轮换。CTL 服务每次握手重读这个包。
- 远端主机：`airctl cert remote request --key FILE` 在本机生成 ECDSA P-256 私钥（0600，已存在就沿用）并打印证书请求；私钥从不离开远端主机。
- 管理员：`airctl cert remote issue NAME --csr FILE [--out FILE]`（op `cert.remote.issue`，仅管理员，点击确认）由 CTL 的 cert 模块发 plan（意图 `linkca.issue`，目标 `remote/<NAME>`，expect 为当前证书序列号），守护进程签发 90 天的证书（CN `airctl-remote-<NAME>`）并吊销同名旧证书；`cert remote revoke NAME`（`cert.remote.revoke`，按住确认，意图 `linkca.revoke`）；`cert remote list`（`cert.remote.list`）。签发记录只在守护进程的 `<state>/linkca/issued.json`，plan 的撤销步骤是这个文件的备份；ctl.db 不存证书。
- 准入：TLS 1.3，客户端证书须由链路 CA 签发；CTL 服务对每个连接经链路问守护进程 `system.remote.verify`（仅链路），序列号必须是该名字当前未吊销、未过期的那张。吊销从下一个连接起生效；守护进程不可达时拒绝。
- 会话与之前一样：连接准入之后仍要 `identity login --remote` 拿会话令牌，证书只决定能不能连上。

**重启 CTL 服务（先回执后重启）**：`airctl system ctl restart`（op `system.ctl.restart`，仅管理员，按住确认）重启 `web.ctl_unit` 指定的 unit。网页上的这个请求本身经 CTL 服务到达，先重启就收不到回复，所以顺序固定为：journal 操作提交（这就是回执，回复里带 op id）→ 回复发出 → 再经 D-Bus 重启 unit。"回复之后再做"由分派器的 `module.Receipt{Result, Then}` 统一提供：处理函数返回回执与后续动作，分派器先发 Result，再在后台（脱离请求的 context）执行 Then；重启本身是 `module.SelfRestart`（网关重启用同一个）。重启结果发事件 `ctl.restarted` 或 `ctl.restart_failed`，失败同时通知管理员。崩溃恢复：提交前崩溃一律回滚（尚未重启任何东西）；回执之后、重启之前崩溃，启动恢复时补发 `ctl.restart_failed` 并通知管理员，CTL 服务照旧运行，需再执行一次 `airctl system ctl restart`（见上文“回执之后的工作”）。

**谁负责什么**：凭据模块（`app/secret`）只存取 `secret://` 引用的值并交付给服务；链路密钥由 `airctl system link rotate` 生成，出示在 CTL 服务，验证在守护进程；`__credexec` 只是凭据交付链的最后一步（服务启动时把 `$CREDENTIALS_DIRECTORY` 里的凭据按 `env:`/`arg:` 注入目标程序后 `execve`），不参与认证；身份模块管口令、令牌与主体解析。

### 13.8 插件扩展点

目标：别人发布的插件可以在受限范围内扩展界面，但不能拿到宿主页面的权限。（参考上游 komari 的做法与它的缺点：主题与插件都与宿主同源、JS 全权限、iframe 同时开了同源与脚本，沙箱形同虚设；这里反过来设计。）

**形态**：插件是一个目录（静态 HTML/JS/CSS），在宿主页面的**沙箱 iframe** 里运行。

| 项 | 规定 |
|---|---|
| iframe | `sandbox="allow-scripts"`，**不带** `allow-same-origin`（插件是不透明源，读不到 cookie、`localStorage`，也碰不到宿主 DOM）；不带 `allow-forms`、`allow-popups`、`allow-modals`、`allow-top-navigation` |
| 插件路径 | `/plugins/<id>/…`，每个响应带 `Content-Security-Policy: sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'`（`sandbox` 指令使直接打开该 URL 也在沙箱里；`connect-src 'none'` 使插件不能自己发网络请求）；资源另带 `Access-Control-Allow-Origin: *` 与 `Cross-Origin-Resource-Policy: cross-origin`，因为不透明源加载模块脚本需要 CORS |
| 清单 `manifest.json` | `id`（小写短名）、`name`（按语言）、`entry`、`mounts`（挂载点列表）、`ops`（允许调用的 op 白名单，精确名字，无通配）。**没有版本字段**；内容摘要由安装时计算并记录 |
| 挂载点 | 只开放三个：`sidebar.page`（侧栏里的一个页面）、`overview.card`（概览页的卡片，固定高度）、`notify.detail`（通知详情的附加区） |
| 通信 | 只有 `postMessage`。插件 → 宿主：`{type:"op", id, op, params}`；宿主 → 插件：`{type:"result"|"error", id, …}`、`{type:"theme", vars}`（把当前主题的 CSS 变量发给插件，iframe 不继承）、`{type:"locale", lang}`、`{type:"resize"}` 请求 |
| 宿主校验 | 消息的 `event.source` 必须是该插件 iframe 的 `contentWindow`；`op` 必须在清单白名单内；参数 ≤ 256 KiB；每插件 20 次/秒；不支持流式 op |
| 执行 | 宿主以**当前登录用户**的会话调 `POST /api/op/{op}`，带头 `X-AirCreach-Plugin: <id>`；桥再次校验"插件已启用且该 op 在其白名单内"，把 `via` 设成 `web:plugin:<id>`；守护进程照常按该用户本人的权限求值，写操作审计里带插件 id |
| 不能进白名单的 op | `AdminConsole` 类（§13.7）；安装时清单含这类 op 直接拒绝 |

**注册、发现、加载流程**：
1. 管理员在本机运行 `airctl plugin install DIR`：CLI 把目录打成压缩包（≤ 2 MiB，受 4 MiB 帧上限约束），发 `plugin.install`（`AdminConsole`，journal 型）；守护进程校验清单、拒绝路径穿越与未知字段、计算内容摘要，解到 `<root>/.system/plugins/<id>/`（root:root 0755，桥以只读方式读取），写 `plugins` 表，**默认未启用**。
2. `airctl plugin enable ID`：启用（`AdminConsole`）；摘要与记录不一致拒绝。`disable`、`remove` 同理。**安装与启用只能由管理员在本机命令行做，网页上没有上传入口。**
3. SPA 启动时 `GET /api/session` 带回已启用插件及挂载点；侧栏/概览按挂载点创建 iframe，`src=/plugins/<id>/<entry>`。
4. 桥启动时和每次插件列表变化时，对已启用插件的文件重新计算摘要，不一致则该插件不提供服务并发 `warn` 通知。

**daemon 侧模块 `app/plugin`（L4.1）**：

```go
var Contract = module.Contract{
	Module:   "plugin",
	Owns:     []string{"PluginRepo"},
	Requires: []module.Name{"notify.notifier"},
	Provides: []module.Name{"plugin.registry"},
	Emits:    []string{"plugin"},
}
```

| op | 类别 | 效果 | 资源 | 说明 |
|---|---|---|---|---|
| `plugin.install` | AdminConsole | Journaled | plugin | 参数含压缩包；`Sensitive` 否，但审计只记摘要 |
| `plugin.remove` | AdminConsole | Journaled | plugin | 删除文件与记录 |
| `plugin.enable`、`plugin.disable` | AdminConsole | Local | plugin | 只改 `plugins` 表 |
| `plugin.list`、`plugin.show` | PublicRead | Read | none / plugin | 普通用户只看到已启用的（桥用它生成会话里的插件列表） |

`domain/access` 增加资源种类 `Plugin`。CLI：`airctl plugin install DIR | list | show ID | enable ID | disable ID | remove ID`。

```sql
CREATE TABLE plugins(
  id TEXT PRIMARY KEY,
  manifest TEXT NOT NULL,           -- 清单 JSON（已校验）
  digest TEXT NOT NULL,             -- 目录内容摘要（sha256）
  enabled INTEGER NOT NULL DEFAULT 0,
  installed_by TEXT NOT NULL, installed_at INTEGER NOT NULL,
  enabled_by TEXT NOT NULL DEFAULT '', enabled_at INTEGER NOT NULL DEFAULT 0);
```

### 13.9 国际化

网页、CLI、站内通知**共用同一个消息目录**（Go 侧的嵌入式文件，至少 `zh-CN` 与 `en`；这是基础框架里 i18n 任务的产物，本规划只依赖它的键空间约定）：
- 键空间：`err.*`（错误码对应的文案）、`cli.*`、`notify.*`、`web.*`（只有网页用）。
- 前端**不自带目录副本**：运行时 `GET /api/i18n/{lang}` 取桥从嵌入目录输出的 JSON（`ETag` 是内容哈希，浏览器缓存），所以目录只有一个来源，不会漂移。
- 要求通知存"键 + 参数"而不是渲染后的文本，这样每个读者按自己的语言显示；这是对通知模块的约束，由 i18n 任务落实。
- 语言选择：用户设置（`localStorage`）→ `Accept-Language` → `zh-CN`；缺键时回落到 `en`，再缺则显示键名并在开发构建里报警。
- CI 检查：前端源码里出现的每个 `t("web.…")` 键都必须存在于目录（扫描脚本读取桥的 `/api/i18n`）。

### 13.10 性能

目标值（在 CI 里用 `scripts/budget.mjs` 对 `dist/` 做体积预算，超出即构建失败；时间类指标作为手动/定期的度量目标）：

| 项 | 目标 |
|---|---|
| 首屏 JS（外壳 + 首页路由，gzip） | ≤ 120 KiB |
| 首屏 CSS（gzip） | ≤ 25 KiB |
| 单个路由分片（gzip） | ≤ 60 KiB |
| 字体 | 首屏只预加载展示字体与一个正文字重，合计 ≤ 80 KiB（子集化 `woff2`），`font-display: swap` |
| 嵌入的 `dist/` 总大小 | ≤ 2 MiB（直接增加二进制体积） |
| LCP / INP / CLS | ≤ 1.5 s（回环或局域网，冷缓存、普通笔记本）/ ≤ 200 ms / ≤ 0.05 |

手段：
- **路由级代码分割**：每个页面包是一个 `lazy` 路由；悬停导航项时预取。
- **虚拟列表**：服务、通知、审计、日志等长列表只渲染可见行加上下各 10 行；固定行高（或带测量缓存）；目标是 1 万行保持 60 fps。
- **骨架屏**：数据 150 ms 内到则不显示；显示了至少停留 300 ms，避免闪烁；骨架与真实布局同尺寸，CLS 为 0。
- **图片懒加载**：`loading="lazy"` 加 `decoding="async"`，并预留固定宽高比的盒子。品牌图形尽量用内联 SVG/CSS（航迹、等高线），不用位图。
- 数据：同一 op+参数的并发请求去重；列表轮询在标签页不可见时暂停。

### 13.11 构建与两个仓库如何保持一致（不设版本兼容层）

- Node 只在**构建时**使用：`web/`（`AirCLI-Web` 作为 git 子模块固定在某个提交）→ `scripts/build.sh` 在其中 `npm ci && npm run build`，把 `dist/` 复制到 `internal/webui/assets/dist/`，再 `go build`。
- `internal/webui/assets/dist/` 不提交构建产物，只提交一个占位页（"前端未构建"）和 `.gitignore`，这样没有 Node 的环境也能 `go build`、`go test`；发布脚本再加一项检查，确认嵌入的是真实产物（构建标签 `webbuilt` 下的测试）。
- 对齐靠两样东西，都不是版本号：
  1. **固定提交**：airctl 记录的子模块提交就是出货的前端，一对一；
  2. **契约指纹**：op 表生成的 TS 类型与内容指纹（§14.1）——后端改了 op 的参数，前端重新生成类型后编译就会在不匹配处失败，改完才能再固定新提交；构建期与连接期都会校验指纹。
- 改一个 op 的工作流：改 Go → `go run ./tools/apigen`（把契约写进 `web/src/contract/`）→ 修前端的类型错误 → 提交前端 → 更新子模块指针 → `scripts/check.sh` 与前端的构建都通过。
- 开发期可以不嵌入：配置里的 `dev.web_assets_dir`（开发开关，prod/staging 拒绝）让桥直接从磁盘目录或 Vite 的构建输出提供静态资源，便于热更新。

### 13.12 依赖规则与验收标准

- 依赖：`internal/webui/*` 只 import `api`、`apiclient`、标准库（archtest 保证，不得 import `app/*`、`domain/*`）；不 import 任何数据库驱动；前端代码不直接发请求到桥以外的地方（CSP 的 `connect-src 'self'` 兜底）。
- 验收：
  1. 桥：路由表与 `api.Ops` 一致（增删 op 自动变化）；每个错误码的 HTTP 映射有用例；未带 CSRF 头的 `POST` 被拒；错误的 `Host` 被拒；流式 op 断开即取消。
  2. 网关模式：没有证明头、不在回环/unix socket、`Remote-User` 不对应账号，三种情况都得 403；伪造 `as` 的非委托连接得 `AIR-DENIED`；委托连接下 `AdminConsole` 类 op 被拒（对全部此类 op 做表驱动）。
  3. 授权不被绕过：同一用户经网页与经 CLI 对同一 op 得到相同的允许/拒绝（world 测试里用同一份策略数据对照）。
  4. 插件：iframe 的 `sandbox` 属性与响应头 CSP 的快照测试；白名单外的 op 在宿主与桥两处都被拒；插件写操作的审计带 `web:plugin:<id>`；目录被改动后不再提供服务。
  5. 前端：令牌 lint 通过（组件里没有颜色字面量）；三套主题的对比度脚本通过；`prefers-reduced-motion` 下装饰动画关闭；体积预算通过；`t()` 键扫描通过。
  6. archtest：`internal/webui` 的子包依赖规则；`layers.go` 对应行已更新。

---

## 14. 前后端接口契约（规划）

### 14.1 开发阶段：契约自动生成，指纹不一致就拒绝

前提：开发阶段没有任何版本号，前端产物嵌在同一个二进制里（§13.11），所以"兼容"不存在，要做的是**让不一致在最早的地方失败**。

**契约是什么**：全部 op 的名字、策略类别、效果、是否流式、是否敏感、参数与结果的结构，以及错误码集合。唯一来源是代码：`api.Ops`（参数类型）加各模块的 op 表（类别、效果）。现在 `api.Spec` 只有参数类型，没有结果类型，前端拿不到结果的结构，所以 `api.Spec` 增加 `Result func() any`（结果类型的零值指针）；测试（`testkit/world`）校验每个 handler 实际返回的类型与声明一致。

**生成器** `tools/apigen`（开发工具，`go run ./tools/apigen --out <目录>`；`layers.go` 的 `tools` 行允许列表需要加入 `internal/api`、`internal/app/module`、`internal/app/wiring`，只有它使用）：
- 用反射把 Go 类型转成简化的结构描述（对象、数组、字符串、数字、布尔、映射；字段名取 JSON tag，`omitempty` 即可选）；
- 输出 `contract.json`（规范化：键排序、op 排序）与 `contract.ts`（每个 op 的参数/结果类型和一个带类型的 `callOp` 签名表）；
- **指纹** = `contract.json` 规范化字节的 sha256（十六进制）。指纹是内容的哈希，不是有序的版本号：没有"新旧"之分，只有"一样"和"不一样"。

**检查点（三处，全部是拒绝，不降级）**：
1. **构建时**：`scripts/build.sh` 把前端产物复制进 `assets/dist/` 后，比较产物里的 `contract.json` 指纹与 `apigen` 当场算出的指纹；`go test`（`webbuilt` 标签）也查。不一致 → 构建失败。前端自己的构建同样会因为类型不匹配而在编译期失败（§13.11 的工作流）。
2. **桥启动与重连时**：桥向守护进程取契约指纹（`system.status` 增加 `contract` 字段，由 `wiring` 启动时算出），与嵌入产物的指纹比较；不一致 → 桥拒绝提供 `/api/*`（返回 503，日志写明两个指纹），不会带病运行。
3. **页面连接时与每个请求**：`GET /api/session` 返回服务端指纹，SPA 与自己编进去的指纹比较，不一致显示整页的"前后端不匹配，请刷新或联系管理员"，不发任何 op；SPA 之后的每个请求带头 `X-AirCreach-Contract: <指纹>`，桥比较，不一致返回 `409 AIR-CONFLICT`（`message: contract mismatch`）。这一条专门对付"升级之后，浏览器里还开着旧页面"（§15）。

不变量：生成物（`contract.json`、`contract.ts`）提交在前端仓库的 `src/contract/`；它们不手改；`go run ./tools/apigen` 之后 `git diff` 为空是后端侧的一个检查（`scripts/check.sh` 增加"生成物与代码一致"一项，仿 `tools/archgraph`）。

### 14.2 预留设计：正式发布后的独立发版与降级（现在不实现）

只在**正式发布之后**启用，配置开关 `contract.degrade`（默认 false；开发阶段打开它会被 `Validate` 拒绝）。原则：不引入版本号，用"已发布契约的存档"表达兼容范围。

- **存档**：每次正式发布，把当时的 `contract.json` 以指纹为文件名存入仓库 `contract/released/<指纹>.json`，并在 `contract/accepted.txt` 里列出后端仍然支持的指纹（不支持的就从列表删除）。
- **旧前端连新后端**：桥收到的前端指纹若在 `accepted.txt` 里，就取存档与当前契约逐个 op 比较，得到每个 op 的状态：`same`（一致）、`compatible`（只多了可选字段或多了 op）、`broken`（删除、改名、类型变化、新增必填字段）。`same`/`compatible` 的请求照常通过；`broken` 的返回 `409 AIR-CONFLICT`（`message: contract: op broken`）；`GET /api/session` 附带每个 op 的状态，旧前端据此把依赖 `broken` op 的功能灰掉，并显示"页面较旧，部分功能不可用，请刷新"。指纹不在列表里 → 与开发阶段一样整体拒绝。
- **新前端连旧后端**：一律拒绝（指纹对不上），提示先升级后端。因此发版顺序固定为**先后端、后前端**。
- **兼容责任**：契约变更在一个发布周期内只许增加（新 op、新可选字段）；要删除或改名，先把旧指纹从 `accepted.txt` 删除，再发版。这样兼容代码（接受但忽略旧字段之类）不会进入代码库。
- **重要局限**：这套机制不判断字段的**语义**是否变化（同名字段含义变了，指纹会变，但 `compatible` 判断不出）；语义变化必须按 `broken` 处理（改名）。

---

## 15. airctl 自身的升级通道（规划）

### 15.1 现状

`airctl admin install` 兼管首次安装与升级（"install or upgrade to this binary"）：对将被改动的路径与两个 unit 的状态做快照（`port.Snapshots`）→ 写 `/usr/local/lib/airctl/airctl-<release>` → 原子替换 `/usr/local/bin/airctl` 链接 → 写配置与 unit → D-Bus `Reload`/`Enable`/`Start(socket)`/`Restart(service)`。已经具备的关键性质：
- `airctld.socket` 由 systemd 持有（`Accept=no`），`install` 只 `Start` 它、不重启；`airctld.service` 是 `Requires=airctld.socket` 的 `Type=notify` 服务，所以重启服务时监听 socket 不关闭，连接请求在内核队列里等待，**不会被拒绝**；
- 数据库不被安装/回滚触碰；`rollback` 把快照逐条还原。

缺口：没有升级前的预检；重启后只看 unit 是否启动，不核对"新版本真的健康"；失败时要人手 `rollback`；在途请求直接被断开。

### 15.2 设计：`airctl admin upgrade`

分工：`admin install` 只做**首次安装**（已安装则拒绝并提示用 `upgrade`，不留"兼管"的别名）；`admin upgrade` 由**新版本的二进制**执行（"新二进制安装自己"）。逻辑是 `app/install` 的新用例 `Upgrade`，只用端口。

| 步骤 | 做什么 | 失败时 |
|---|---|---|
| 1 预检 | 以 root 运行；用严格校验解析配置（§12）；新二进制 `daemon --check` 的**影子运行**：对数据库的一份 `VACUUM INTO` 副本，跑配置校验、`wiring.Build` 自检、`integrity_check`，在临时目录的私有 socket 上起服务并调一次 `system.health`，然后退出并删除副本 | 中止，什么都没改 |
| 2 快照 | `port.Snapshots.Take`（沿用现有机制）记录将被改动的路径与 unit 状态 | 中止 |
| 3 落地 | 写 `airctl-<新 release>`（不影响运行中的进程）→ 重写 unit（ExecStart 固定到新二进制）→ 切换 `/usr/local/bin/airctl` 链接 → `Reload`。若 socket unit 的内容变了，需要 `--allow-socket-restart` 才继续（重启 socket 会短暂拒绝连接） | 自动回滚 |
| 4 切换 | `Restart(airctld.service)`：旧进程收到 SIGTERM 后**优雅退出**——不再读新帧，等在途请求完成（受 `TimeoutStopSec` 限制，默认 30 s），未完成的 journal 操作留给新进程的 `Recover`；新进程恢复与清扫完成后发 `READY=1` | 自动回滚 |
| 5 健康检查 | 经 socket 调 `system.status`、`system.health`：`release` 等于新版本、`environment` 与配置一致、`契约指纹` 与新二进制一致、审计链完好、`unfinished` 为 0（恢复报告里的除外）；连续 3 次、间隔 3 s 通过才算成功，总超时 60 s | 自动回滚 |
| 6 回滚 | `Rollback(快照 ID)`（逐字节还原文件与 unit 状态）→ `Restart` → 对旧版本做同样的健康检查 → 报告失败原因并以非零退出；守护进程起来后读标记文件 `<state>/upgrade.json` 给管理员发 `error` 通知"升级失败，已回滚到 <release>" | 若回滚后旧版本也不健康：停下并保留现场，明确提示人工介入 |
| 7 收尾 | 保留上一个二进制（`airctl-<旧 release>`），默认只保留最近 2 个，多余的由 `admin upgrade --prune` 删除 | — |

关于"不中断"，说清楚边界：
- **监听 socket 不断**（systemd 持有），升级窗口内的新连接排队等待，窗口通常是几秒（取决于恢复与清扫耗时）；`Backlog` 提高到 256，CLI 与 CTL 服务对连接失败重试 3 次（读操作）。
- **在途的连接会被断开**：已发出但未完成的写请求，客户端收到的是连接断开，不是结果。CLI 对写操作**不自动重试**，提示"用 `airctl audit exec list --request-id` 或 journal 查看是否已完成"。这正是审计"先意图后结果"（§9.4）能帮上的地方。
- 这是**重启式升级**，不是进程内热补丁：不做 fd 传递、不让新旧进程并存。理由：socket 激活已经解决了"监听不断"，再做并存要让两个进程同时写同一个 SQLite，风险大于收益。

systemd 侧要补的两项（实现时在 `RenderService` 里加）：`TimeoutStopSec=30`；`WatchdogSec=30s` 已由基础框架任务启用（守护进程按 `WATCHDOG_USEC` 的一半发送 `WATCHDOG=1`）。

### 15.3 配置迁移与数据库迁移：预留，正式发布后才启用

- 开发阶段：配置文件解析是严格的，新二进制遇到旧配置里已删除或改名的字段会拒绝启动（有错误来源）；数据库没有迁移机制，换 schema 就手动迁移（`docs/operations/manual-migration.md`）。升级预检因此会在影子运行里发现问题并中止，而不是带着旧配置硬上。
- 正式发布后的预留设计（不实现）：
  - **数据库**：`meta` 表记录 schema 的**内容指纹**（DDL 的哈希，不是序号）；启动时与二进制内置的指纹比较，不一致 → 拒绝启动并提示运行 `airctl admin migrate`。迁移步骤是发布时随二进制附带的**一次性、只增不删的**脚本（"先加后删"两步走，使上一个 release 仍能读新库，从而保证升级失败时能回滚）。
  - **配置**：`airctl admin config migrate` 按一张"旧键 → 新键"的表改写配置文件（先备份原文件，写完后用严格解析再验一遍）；表随发布附带，用过一次后的下个发布周期删除。
  - 两者都只在 `contract.degrade` 同一个"已正式发布"开关之后可用，开发阶段这些命令不存在。

---

## 16. 多机部署预留（规划）

本次只做**设计与接口预留**，不实现节点间通信。

### 16.1 身份与配置：主机 × 环境

- 新增配置段 `host`：`id`（小写短名，如 `tokyo-1`；prod/staging 必填，dev 默认 `dev`）。`id` 写进数据库 `meta.host`，与 `meta.environment` 一起在每次启动时核对（不一致拒绝启动，防止把一台机器的库拷到另一台）。
- 配置分层（在 §12.3 的优先级里插入一层）：命令行 → 环境变量 → **主机覆盖文件** `host.<env>.json`（可选）→ 环境文件 `config.<env>.json` → 内置默认。
  - 主机覆盖只允许改"本来就因机器而异"的键：`root`、`socket`、`ops_user`、`ops_group`、各路径、`metrics.listen`、`web.listen`、`backup.remote.target`、`host.*`；其它键出现在主机覆盖里 → 拒绝启动。
  - **合并之后**再按环境规则校验（§12.4）：主机覆盖无法绕过 prod 的限制。
- 仓库里的模板：`deploy/config/<env>.json`（环境级）与 `deploy/hosts/<host-id>/<env>.json`（主机级，可选）；安装时按所选环境与主机复制到 `/etc/airctl/`。**清单（哪台机器属于哪个环境）不在 airctl 里**，由外部部署工具决定；airctl 只知道自己是谁。
- 指标与审计：`airctl_build_info` 已带 `host` 标签；多机启用时审计表增加 `host` 列（现在不建），指标其余序列不加 `host`（采集端按实例区分）。

### 16.2 节点间通信：只定义接口

```go
// port/peers.go（L2）。预留，没有任何适配器；未配置对端时 wiring 注入空实现。
type Peer struct{ Host, Environment string }

type Peers interface {
	List(ctx context.Context) ([]Peer, error)
	// Call 把一个已编码的请求帧发给对端，返回对端的响应帧。L2 不 import api，所以是不透明字节。
	Call(ctx context.Context, host string, frame []byte) ([]byte, error)
}
```

规则：
- **只能在同一环境内通信**：`Call` 的实现必须拒绝 `Environment` 与本机不同的对端（prod 永远不与 staging 对话）；
- 配置里的 `peers`（`[{id, address, environment}]`）预留：现在非空就拒绝启动（与 `channel/email` 同样的处理），等实现后再放开；
- **认证方案（预留，二选一，倾向第一种）**：（a）经 SSH 转发对端的 unix socket——不新开监听端口，复用已有的 sshd 与 airctl 管理的专用密钥；对端看到的 SO_PEERCRED 是专用账号 `airctl-peer`，把它登记成与 §13.7 相同的**委托用户**，请求带 `as`（原用户）与 `via=peer:<host>`，授权仍按用户本人求值；（b）mTLS 的新监听端口——被否决，因为 root 守护进程不应新增网络监听面；
- 请求信封预留可选字段 `host`（目标主机，缺省为本机）与 CLI 的 `--host`；每台机器有自己的数据库，**不做数据库复制**；跨机视图由调用方并发 `Peers.Call` 汇总；
- 备份、审计链、journal 都是每台机器自己的。

### 16.3 启用顺序

1. 与环境隔离一起做（轻，且是纯收益）：`host.id`、`meta.host` 核对、主机覆盖文件；
2. 之后才考虑 `Peers` 适配器与 `host` 信封字段，且必须先过"委托用户"（§13.7）那一关的确认。

---

## 17. 文档站（规划）

### 17.1 目标

把 `docs/architecture/` 渲染成可浏览的静态站点：层级导航、代码高亮、内嵌 `docs/architecture/graph/index.html` 的 3D 分层视图；纯静态输出，**部署方式待定**。

### 17.2 候选比较

| | mdBook | VitePress | Hugo | Zola |
|---|---|---|---|---|
| 运行时 | 一个 Rust 二进制，无 npm | Node + npm 依赖树 | 一个 Go 二进制 | 一个 Rust 二进制 |
| 导航 | 手写 `SUMMARY.md`，层级清楚；侧栏只列页面，不列页内标题 | 侧栏 + 右侧自动页内目录 | 靠目录结构与主题；需要选/写主题 | 靠目录结构与模板 |
| 代码高亮 | 内置（highlight.js，覆盖 go/sql/json/bash） | 内置（Shiki） | 内置（Chroma） | 内置 |
| 嵌入 3D 视图 | 页面里直接写 `<iframe>`，目录里的静态文件原样复制 | 放进 `public/`，页面里写 `<iframe>` | 放进 `static/` | 放进 `static/` |
| 现有 md 要不要改 | 不用加前置元数据 | 不用 | 最好加前置元数据 | 需要前置元数据 |
| 品牌化 | 附加 CSS 覆盖变量，够用 | 主题变量，最容易做得精致，可直接复用前端的令牌 | 要自己写模板 | 要自己写模板 |
| 中文全文搜索 | 弱（内置搜索不做中文分词） | 一般（本地搜索，中文需要额外配置分词） | 需另配 | 需另配 |
| 与本仓库的契合 | 仓库保持无 Node；文档在 `docs/architecture` 原地即可 | 文档构建要装 npm 依赖，但前端仓库本来就有 Node | Go 生态一致，但要自己搭主题 | 同 Hugo |

没有列入的：MkDocs Material（Python 依赖，较重）、Docusaurus（React 全家桶，对纯文档过重）。

### 17.3 推荐：mdBook

理由：单个二进制，**airctl 仓库继续不需要 Node**（Node 只存在于前端仓库，与 §13.11 的原则一致）；现有 Markdown 一个字不用改，只加一个 `SUMMARY.md`；高亮与静态文件复制开箱即用，3D 视图就是一个 `<iframe src="graph/index.html">`；品牌样式用附加 CSS 覆盖变量即可。

已知的弱点与应对：
- 页内标题不进侧栏、`modules.md` 很长：先用页内目录插件（如 `mdbook-pagetoc`，实装时核对），不急着拆文件——代码注释里有多处"`modules.md` §x.y"的引用，拆文件会让它们失效，真要拆时同步改这些引用；
- 中文全文搜索弱：靠导航与页内目录，可接受；若成为痛点，再换 VitePress（备选，文档不用改）。

### 17.4 结构草案（实现时才建）

```
docs/architecture/
  book.toml            title = "AirCreach airctl 架构"，language = "zh-CN"，src = "."，build-dir 指向仓库外的临时目录
  SUMMARY.md           总纲 → 模块设计（按 §1…§17 分组）→ 表结构 → 审查 → 3D 分层视图
  graph.md             一个全宽 <iframe src="graph/index.html">，外加"单独打开"的链接
  theme/aircreach.css  附加样式：暗色默认，沿用前端仓库的品牌变量名
```

- 检查：一个 Go 测试 `TestDocsSummary` 保证 `docs/architecture/*.md`（除 `SUMMARY.md`）都出现在 `SUMMARY.md` 里、`SUMMARY.md` 里的链接都存在、`graph/index.html` 存在——这样不装 mdBook 也能在 `scripts/check.sh` 里守住"文档站不丢页"；真正的渲染由 `scripts/docs.sh`（调 `mdbook build`）完成，不放进 `check.sh`（避免没装 mdBook 的环境失败）。
- 3D 视图由 `go run ./tools/archgraph` 生成、测试保证与代码一致；文档站只是引用它，不拷贝。
- 版本标记规则同样适用于这些文档。

### 17.5 部署（待定，列出选项，不做决定）

| 选项 | 优点 | 代价 |
|---|---|---|
| 网关模块（Caddy 适配器）提供静态目录，经 CTL 服务登录后可见（内部可见） | 不出内网；复用已有网关与登录 | 要在网关配置里加一个站点；构建产物要同步到服务器 |
| 公开托管（如代码托管平台的静态页） | 免运维 | 需要推送仓库，**要用户单独批准**；架构文档是否适合公开也要先判断 |
| 内嵌进 airctl 的网页前端（`/docs`） | 一个入口 | 二进制变大，文档与产品发布绑定，不推荐 |

---
