# airctl 架构：模块设计

> **说明**：本文是设计期文档。现行的包名、op 名和装配方式以 `architecture.md` §2.4（模块契约）、§10（术语表）、§11（目录树）为准；下文的名字已按 2026-12-11 的重命名表机械更新，模块内部结构的描述可能比代码旧。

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
8. L3 适配器清单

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
| `internal/app/service`、`internal/app/service/approval` | L4.2 |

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
	Ref     string `json:"ref"`     // secret://<name>（domain/secretref 解析）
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
	Install, Remove, Start, Stop, Restart, Enable bool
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
	ReadArtifact(ctx context.Context, name string) ([]byte, error) // adopt 时保存原文
}
// 不具备的能力返回 port.ErrUnsupported（core 映射为 AIR-UNSUPPORTED）。
```

- `adapter/backend/systemd`：用 `primitive/dbusx`（StartUnit/StopUnit/RestartUnit/EnableUnitFiles/Reload，JobRemoved 关联）、`primitive/fsx`（openat2 原子写 `/etc/systemd/system/<unit>`）、`domain/unit.Render`。Observe 读 D-Bus 属性（LoadState、ActiveState、SubState、UnitFileState、FragmentPath、DropInPaths、ExecStart、User、Group、MainPID、NRestarts）。
- `adapter/backend/nohup`：Caps 只有 `Observe`；Observe 通过 `primitive/procfs` 按 `Monitor` 范围找进程（exe 路径位于服务目录、或 `Exec.Argv[0]` 匹配），报告 `Present`、`MainPID`、uid/gid；写能力全部 `ErrUnsupported`。
- `adapter/backend.Registry`：`func (r *Registry) For(k service.BackendKind) (port.Backend, error)`（策略注册表）；未知后端 = `fault.Invalid`。

### 1.6 依赖规则

- `domain/service` 只 import `domain/validate`、`domain/secretref`；`domain/unit` 只 import `domain/service`。
- `app/service` 只经 `port.Backend` 操作运行时；**禁止** import 任何 adapter，也不再直接调用 `port.Units`/`port.UnitFiles`（这两个端口只给 reconcile 观测、monitor 列 unit、system 的临时单元用）。
- 后端适配器不读数据库、不做授权。

### 1.7 验收标准

1. `Validate` 表驱动测试覆盖 §1.3 矩阵每一格（每格至少一个正例一个反例）。
2. `Exec.Env{"API_TOKEN":"x"}`、`Argv` 含 `--token=abc` → `AIR-UNSAFE`，错误信息不含值本身。
3. `domain/unit.Render` golden 测试：同一输入两次渲染字节相同；含凭据时出现 `LoadCredentialEncrypted=` 且不出现任何凭据值。
4. `Digest` 只随 Run/Exec/Unit/Credentials 变化：改 `Desired`、`Monitor`、`DependsOn` 后 run_as 批准仍有效；改 `Run.User` 后批准失效（`AIR-UNSAFE: approval stale`）。
5. `depends_on` 写入一个不存在的服务名：create 成功、`service show` 原样显示、reconcile 不产生任何与之相关的漂移、unit 中没有 `After=`/`Requires=` 来自它。
6. `[harness]` systemd 后端：install → start → Observe(active) → stop → uninstall，unit 文件消失且 daemon-reload 后 `LoadState=not-found`。
7. nohup 后端：对 Start/Stop/Install 返回 `ErrUnsupported`，CLI 显示 `AIR-UNSUPPORTED`；Observe 能找到一个用测试进程模拟的服务。
8. archtest：`app/service` 若 import `adapter/...` 或引用 `port.UnitFiles` 即失败。

---

## 2. 单一策略入口（policy）

### 2.1 职责

对每个请求**恰好一次**回答"这个主体能不能对这个资源做这个操作，凭哪条规则，可见范围是什么"。取代 `internal/authz` 与 `app/service` 的 `privileged()/authorize()` 两道检查。支持按组扩展（管理员把某些 op 授予某个组，可再按服务选择器收窄）。

### 2.2 层与包

- 模型：L1 `internal/domain/access`（纯类型 + 规则匹配辅助）
- 求值器：L4.1 `internal/app/authz`
- 调用点：L4.3 `internal/app/dispatch.Dispatcher`（唯一）；后台循环通过 `wiring.Scheduler` 以内部主体调用同一个 Dispatcher 路径
- 存储：`port.PolicyRepo`（`adapter/sqlite`）

### 2.3 关键接口

```go
package access // internal/domain/access

// Subject is the kernel-attested caller, resolved once per connection.
// There is deliberately no Admin field: only policy decides roles.
type Subject struct {
	UID      uint32
	GID      uint32
	PID      int32
	User     string
	Groups   []string // 名字，来自 /etc/group（含主组）
	Internal string   // "" = 外部请求；"reconciler" | "monitor" = 守护进程自身的后台循环
}

type ResourceKind string // "none" | "service" | "user" | "group" | "key" | "secret" | "notification" | "system"

// Resource are the facts policy may look at. Loaded by the op's resource
// loader inside one read transaction, before evaluation.
type Resource struct {
	Kind     ResourceKind
	Name     string
	Owner    string         // key/notification：所属用户；user：用户本身
	Service  *service.Facts // 现有服务的事实（不存在则 nil）
	Proposed *service.Facts // create/update/set_desired：提议后的 spec 的事实
	Revision int64          // 授权时看到的 revision；写用例 Begin 时 CAS 校验
}

type Request struct {
	Subject  Subject
	Op       string // api.Op 的字符串值（domain 不 import api）
	Write    bool
	Resource Resource
}

type Scope string // "full" | "own" | "public"：读类 op 的可见范围，handler 据此裁剪输出

type Decision struct {
	Allow  bool
	Rule   string // 命中的规则 ID："builtin:admin"、"builtin:self"、"builtin:public-read"、"grant:7"、"builtin:internal-auto"、"default-deny"
	Reason string // 人可读原因，进审计、进拒绝错误信息
	Scope  Scope
}

// Grant is handed to the handler; it is the only proof of authorization.
type Grant struct {
	Decision Decision
	Resource Resource
}

// Grant rows (group extension).
type GroupGrant struct {
	ID        int64
	Group     string
	Ops       []string        // 精确 op 名或 "service.*" 前缀通配
	Selector  ServiceSelector // 只对 service 资源有意义
	Note      string
	CreatedBy string
	CreatedAt int64
}

type ServiceSelector struct {
	Names     []string `json:"names"`      // 空 = 不限
	Kinds     []string `json:"kinds"`      // 空 = 不限
	PlainOnly bool     `json:"plain_only"` // 默认 true；false 需要 grant 创建者显式指定
}
```

```go
package policy // internal/app/authz

// Evaluator is the single authorization point.
type Evaluator interface {
	Evaluate(ctx context.Context, r access.Request) access.Decision
	// Explain is Evaluate plus the full rule trace; backs policy.explain.
	Explain(ctx context.Context, r access.Request) (access.Decision, []Trace)
}

type Class int // 每个 op 的内置类别（builtin.go 里一张表，启动自检要求覆盖 api.Ops 全部 op）

const (
	PublicRead   Class = iota + 1 // 任何人可读；Scope 由资源决定（自己的 = own，其余 = public）
	AdminOnly                     // 只有 admin
	SelfOrAdmin                   // 资源 Owner == 主体，或 admin
	ServiceOp                     // admin；或命中组授权且（selector.PlainOnly ⇒ 资源 Plain）
	InternalOnly                  // 只允许内部主体（如 reconcile.correct）
)

// NonDelegable ops can never be granted to a group: policy.*, secret.*,
// user.*, group.*, sshd.set, audit.*, apt.install, service.run_as.*,
// service.sandbox.*, service.adopt, service.restore.
var NonDelegable map[string]bool

func New(repo port.PolicyRepo, ops service.Identity) *Policy // 实现 Evaluator
```

求值顺序（短路，默认拒绝）：
1. op 不在内置类别表 → `default-deny`（启动自检保证不会发生）。
2. `Subject.Internal != ""`：只看 `InternalOnly` 与 `builtin:internal-auto`（reconcile 的 auto 档动作，且资源必须 Plain）；其余一律拒绝。
3. 是否 admin：`uid==0` ∨ `User ∈ admin_users` ∨ `Groups ∩ admin_groups ≠ ∅` → `builtin:admin`，Scope=full。
4. 按类别：`PublicRead` → 允许；`SelfOrAdmin` → Owner==User 则 `builtin:self`；`AdminOnly` → 拒绝。
5. `ServiceOp`：对 `Resource.Service` **和** `Resource.Proposed`（两者都要满足）逐条匹配组授权；命中 → `grant:<id>`。
6. 其余 → 拒绝，Reason 写明缺什么（"requires admin"、"service not plain: has run_as approval"、"no grant for group(s) …"）。

### 2.4 调用位置与"只一次"的保证

- 唯一调用：`app/dispatch.Dispatcher.Handle` 第 5 步（见总纲 §2.5）。
- 模块 handler 签名 `func(c *module.Call) (any, error)`，`module.Call` 含 `Grant access.Grant`；模块看不到 `policy` 包（allow-map），`Subject` 上没有 Admin 字段，模块无从"再判一次"。需要按角色裁剪输出的读 op 只看 `c.Grant.Decision.Scope`。
- TOCTOU：写 handler 在 `journal.Begin` 的检查函数里比较 `c.Grant.Resource.Revision` 与当前 revision，不等 → `AIR-CONFLICT`（不重新授权，客户端重试会重新走一次策略）。
- 每个 op 的资源载入器在 `module.OpDef.Resource` 注册：

```go
package kit
type OpDef struct {
	Op       api.Op
	Write    bool
	Resource func(ctx context.Context, r port.Reader, params any) (access.Resource, error)
	Handler  Handler
}
```

### 2.5 数据模型

`policy`（键值：`admin_users`、`admin_groups`）与 `policy_grants` 表，见 schema 文档。安装时种子：`admin_groups=["sudo"]`；`policy_grants` 一行：`group=ops, ops=["service.start","service.stop","service.restart","service.backup","monitor.check"], selector={plain_only:true}`（读类 op 本来就是 PublicRead，无需授予）。

### 2.6 依赖规则

- `domain/access` 只 import `domain/service`（Facts）。
- `app/authz` 只被 `app/dispatch` import；只通过 `port.PolicyRepo` 读取 admin 名单与组授权，不写任何东西，不做其它 I/O（仓库数据在 Dispatcher 打开的同一个读事务里读入）。
- 授权不依赖请求 JSON：`policy` 只接受 `access.Request`。

### 2.7 验收标准

1. **权限矩阵测试**：(主体 ∈ {root, admin 组成员, ops 组成员, 普通用户, 内部 reconciler}) × (全部 op) × (资源 ∈ {Plain 服务, 有 run_as 批准的服务, registered 服务, 自己的 key, 别人的 key}) 的期望结果写成一张 golden 表，任何变化必须改表。
2. archtest `policy-entry`：`app/dispatch` 之外出现 `.Evaluate(` 调用即失败；仓库里搜索不到 `authorize(`、`privileged(`、`IsAdmin(`（`IsAdmin` 只作为 `policy` 的未导出函数存在）。
3. 每个请求的审计记录恰好一条，且 `rule` 字段非空；用计数假 Evaluator 断言一次请求 `Evaluate` 只被调用 1 次（含拒绝、含 handler 出错）。
4. 组授权不能越权：给组授予 `secret.set` 或 `policy.grant` → `policy.grant` 本身返回 `AIR-INVALID: non-delegable`。
5. `selector.plain_only=true` 时，ops 组成员对有 run_as 批准的服务 `service.stop` → 拒绝，Reason 含 "not plain"。
6. create/update 用 Proposed 事实：ops 组成员提交 `run.user=root` 的 create → 拒绝（即使当前资源不存在）。
7. TOCTOU：在授权后、Begin 前插入一次 revision 变更（测试钩子）→ `AIR-CONFLICT`，无副作用。
8. `policy.explain --as <user> <op> <resource>` 输出与真实 Evaluate 的决定一致（属性测试随机抽样 1000 组）。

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
| `internal/app/monitor` | L4.2 | 用例与后台循环 |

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

func (m *Module) Ops() []module.OpDef     // monitor.items / monitor.findings / monitor.scan / monitor.check
func (m *Module) Run(ctx context.Context) // 后台：inotify 事件 → 增量扫描；定时全量扫描；新 finding → 通知
```

未登记的判定来源（全部只读）：
1. `/aircreach/<kind>/<name>` 不被任何服务的服务目录或 `Monitor.Paths` 覆盖；
2. `/aircreach` 根下除分类目录、`.system`、`backups` 外的条目；
3. systemd unit（`port.Units.List`）的 `ExecStart`/`WorkingDirectory`/`FragmentPath` 落在 `/aircreach` 下但没有对应服务 → `unit_outside_registry`；
4. 监听端口的进程 exe/cwd 落在 `/aircreach` 下但没有对应服务。

### 3.5 数据模型

`monitor_items`、`monitor_findings`、`monitor_scans`（见 schema）。finding 用去重键 upsert：同键持续存在只更新 `last_seen`；连续两次全量扫描都不再出现则写 `resolved_at`。新 finding（首次出现或 resolved 后复现）→ 通知（topic `monitor.<kind>`，受众 admins）。

### 3.6 依赖规则

- `app/monitor` 只读：它依赖的端口没有任何写方法（`TreeScanner`、`Processes` 只读；仓库只写 `monitor_*` 表）。archtest：`app/monitor` 不得引用 `port.Backend`、`port.Files`、`port.Accounts`。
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

## 4. reconcile 循环

### 4.1 职责

比较期望状态（库里的 spec + 已安装产物摘要）与实际状态（后端 Observe + 进程/端口/容器），产出漂移报告；按服务的 `Desired.Policy` 决定每项漂移能否被纠正：`report`（默认，只报告）、`apply`（管理员审阅绑定观测指纹的计划后执行）、`auto`（守护进程自动执行低风险 start/enable，**显式选择**且仅限 Plain 的 managed 服务）。

### 4.2 与 reconcile 首版的一致性（直接沿用的部分）

- `domain/reconcile.Diff(Target, Observed) []Drift`、`Drift{Field, Expected, Actual, Action, Risk, Permit, Blocked}`；
- 动作集合 start/stop/enable/disable 可执行，reinstall/investigate 只提示；
- 任一高风险漂移阻止 start/enable（"不为说不清来历的 unit 背书"）；
- `Fingerprint(Target, Observed)`：计划只在指纹仍匹配时可 apply；计划带 `ID` 和过期时间，只给 admin（现改为"给能 apply 的主体"，由 Scope 决定）；
- op：`service.set_desired`、`reconcile.plan`、`reconcile.apply`；API 类型 `DriftItem`、`ServicePlan`、`PlanResult`、`ApplyResult`、`Correction`；
- 触发源：D-Bus `PropertiesChanged`、`JobRemoved`、`UnitFilesChanged`（systemd 适配器已有）；`/proc` 观测进程身份与端口归属（`primitive/procfs`）。

### 4.3 变化

| 项 | 首版 | 现在 |
|---|---|---|
| Target 来源 | 由旧 Record 拼字段 | `reconcile.TargetFrom(rec service.Record, facts service.Facts, ids Resolved)`：Run → User/Group/UID/GID；Unit.Name；ArtifactDigest；Exec.Argv；Monitor.Ports/Containers；Desired |
| Observed 来源 | systemd 端口 + procfs | `port.Backend.Observe` + `port.Processes` + `port.Containers`；nohup 后端同样适用（只有 report） |
| "Plain" 判定 | `service.Plain(...)` 在 domain/service/desired.go | `service.Classify(...).Plain`，同一个函数同时喂给 policy 与 reconcile |
| 自动纠正的授权 | `Permit` 里硬编码 | `Permit` 仍决定"这项漂移按服务策略属于哪档"；**是否允许执行**由 policy 决定：auto 档由内部主体 `reconciler` 调内部 op `reconcile.correct`（`InternalOnly` + `builtin:internal-auto`），apply 由用户调 `reconcile.apply`（`ServiceOp`/admin） |
| 自动纠正的入口 | `app/reconcile/loop.go` 的 `Pass` → `allowAuto()` 自判后直接 `correct()`，journal 类型记为 `reconcile.apply` | 删除 `allowAuto()`（它是又一处授权判断）；`Pass` 只产出「auto 档候选」，交给 `wiring.Scheduler` 以内部主体调 `reconcile.correct`，journal 类型 = `reconcile.correct` |
| 漂移持久化 | 事件 | `drift_state` 表（每服务一行：指纹、漂移 JSON、since）；指纹变化才发事件/通知 |
| Ports | `Desired.Ports` | `Monitor.Ports`（端口属于监控范围） |

### 4.4 关键接口

```go
package reconcile // internal/domain/reconcile（沿用，增加构造函数）

func TargetFrom(r service.Record, f service.Facts, ids Resolved) Target
func ObservedFrom(o port.Observation /*在 app 层转换，domain 不 import port*/) Observed
func Diff(t Target, o Observed) []Drift
func Permit(t Target, d Drift) string
func Fingerprint(t Target, o Observed) string
```

> 注：domain 不能 import port，`ObservedFrom` 实际放在 `app/reconcile`（L4）里做类型转换；domain 只保留 `Diff/Permit/Fingerprint/TargetFrom`。

```go
package reconcile // internal/app/reconcile

type Module struct{ /* Deps: ServiceRepo, ApprovalRepo, DriftRepo, Backends (backend.Registry), Processes, Containers, Accounts(只读 uid/gid 解析), Clock, module.Notifier, event.Publisher, journal */ }

func (m *Module) Ops() []module.OpDef // service.set_desired / reconcile.plan / reconcile.apply / reconcile.status / reconcile.correct(internal)

// Loop: debounce unit events (2s), periodic full pass (60s), monitor hints.
func (m *Module) Run(ctx context.Context, correct func(ctx context.Context, service string, actions []string) error)
```

`Run` 拿到的 `correct` 回调由 `wiring.Scheduler` 提供：它以 `Subject{Internal:"reconciler"}` 走 `Dispatcher.Handle(reconcile.correct)`，于是自动纠正同样经过唯一策略入口、journal 与审计。

### 4.5 数据模型

- `drift_state(service PK, fingerprint, drift JSON, since, checked_at)`；
- 计划：守护进程内存（与首版一致），带过期时间（默认 10 分钟），重启即失效（apply 时 `AIR-NOTFOUND: plan expired`）。

### 4.6 依赖规则

- `domain/reconcile` 只 import `domain/service`。
- `app/reconcile` 的写动作只有 start/stop/enable/disable，经 `port.Backend`；不改 spec、不重装 unit、不碰 registered 服务。
- 不处理 `depends_on`（不排序、不级联）。

### 4.7 验收标准

1. 首版 `domain/reconcile` 单测在新输入类型上原样通过（只改构造方式）。
2. `report` 服务：手动 stop 后 ≤ 5s 出现 `state` 漂移事件与一条通知；守护进程不调用任何 Start。
3. `auto` + Plain：手动 stop → ≤ 5s 内被自动 start；审计里有一条 `user=internal:reconciler op=reconcile.correct rule=builtin:internal-auto`。`[harness]`
4. `auto` 但服务有 run_as 批准（非 Plain）：`service.set_desired policy=auto` 被拒（`AIR-INVALID`）；绕过（直接改库）后循环也不执行（policy 拒绝，审计记录 deny）。
5. unit 文件被外部改动（摘要不符）→ 高风险漂移，start/enable 项 `blocked`；auto 不执行任何动作。
6. `reconcile.apply` 时观测已变（指纹不符）→ `AIR-CONFLICT`，无副作用。
7. 漂移不变时重复检查 100 次只产生 1 条通知、1 条事件。
8. kill -9 在 `reconcile.correct` 每个 journal 状态点 → 重启恢复后服务状态与库一致（崩溃套件）。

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
| `internal/domain/secretref` | L1：引用语法、名称校验、版本路径规则 |
| `internal/port`（`creds.go`、`repo.go` 的 `SecretRepo`） | L2 |
| `internal/adapter/creds` | L3b：经 `execx` 调 `systemd-creds encrypt/decrypt`（固定 argv，明文只走 stdin），经 `fsx` 原子落盘 |
| `internal/app/secret` | L4.2 |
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

**设置 / 新建（`secret.set`，AdminOnly，Sensitive）**
1. CLI 从 TTY 无回显读取（或 `--from-stdin`），绝不接受命令行参数形式的值。
2. Dispatcher：审计哈希 = sha256(规范化的 `Redacted()` 请求，`value` 字段置空)；**不**对含明文的原始请求求 sha256（低熵秘密可被离线穷举）。
3. `journal.Begin`：计划只记录 `{name, version, path}`；创建 `state/staging/<op_id>/`（只有 Begin 之后才创建）。
4. `Creds.Encrypt` 写到 staging → rename 到 `VersionPath`；撤销步骤 = 删除该路径。
5. verify-live：`Creds.Check` 能解密（不回传值）；密文 sha256 与记录一致。
6. Commit：`secrets`、`secret_versions` 一个事务。明文 `[]byte` 立即清零。

**绑定**：服务 spec 的 `Credentials[i].Ref` 写 `secret://…`；create/update 校验引用存在。`service.install` 时 secret 用例把引用解析成当前版本路径（`unit.Options.CredentialPaths`），渲染成 `LoadCredentialEncrypted=token:/aircreach/.system/state/secrets/komari-agent/token/3.cred`。

**`env:`/`arg:` 交付**：systemd 本身只交付文件。需要环境变量或命令行参数的程序，渲染为 `ExecStart=<airctl> __credexec --env KOMARI_TOKEN=token -- <argv…>` 或 `--arg 3=token`；`__credexec` 读文件、`execve` 目标，没有 shell。`arg:` 方式会让值出现在 `/proc/<pid>/cmdline`，校验时给 warn，并列为开放风险。

**轮换（`secret.rotate`，AdminOnly，Sensitive）**
1. Begin：计划 = `{name, from:v, to:v+1, services:[绑定且已安装的服务]}`。
2. 加密新版本到 `<N+1>.cred`（staging → rename）。
3. 对每个绑定服务：重新渲染 unit（路径换到新版本）→ `Backend.Install` → 若在运行则 `Restart` → 核对 active。撤销步骤：恢复旧 unit 文本并重启。
4. Commit：`current=v+1`，旧版本 `state=retiring`。
5. 清理：`secret.prune NAME` 或下一次启动的维护任务把 `retiring` 且没有任何 unit 引用的版本删除（`retired`）。保留至少一个旧版本直到清理，保证回滚可行。

**主机密钥轮换（大纲，非首版 op）**：`systemd-creds setup` 生成新主机密钥前，`airctl admin secrets reencrypt` 以 root 逐个 `decrypt`（明文只在内存）→ 用新密钥 `encrypt` 成新版本 → 按上面的"轮换"流程替换并重启绑定服务。整个过程在维护窗口手动执行，写进运维文档，不做成自动功能。

**删除（`secret.delete`）**：有绑定服务则 `AIR-CONFLICT`；否则删除所有版本文件与记录。

### 5.5 komari-agent 改造（部署时手动步骤，写进 P8 迁移清单）

1. 新建系统账号：`airctl user create komari-agent --kind system`（nologin、无家目录登录、主组 `komari-agent`）。
2. 在 komari 面板里为该节点**生成新 token**，旧 token 作废。
3. `airctl secret set komari-agent/token`（TTY 输入新 token）。
4. 重建服务：`service create komari-agent --kind agents --backend systemd --run-user komari-agent --run-group komari-agent --exec … --credential token=secret://komari-agent/token,deliver=<env:…|arg:…>`；`service run-as approve`（非 ops 身份需要批准）；`service install`。
5. 销毁旧材料：旧 unit 文件、旧收编原文备份（它们含旧 token 明文）用 `shred -u` 删除；确认 `rg` 在 `/etc/systemd`、`/aircreach/.system/state`、`journalctl` 输出里找不到旧 token。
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
| `internal/app/notify` | L4.2：用例、通道注册表、内部通道（inbox） |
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

- op（全部 `PublicRead` 或 `SelfOrAdmin`，资源 Owner = 调用者）：`notify.list {unread_only, topic, severity, before_id, limit}`、`notify.count`、`notify.read {ids}`、`notify.unread {ids}`、`notify.read_all`。生产通知没有外部 op（只由内部模块产生）。
- CLI：`airctl notify list [--unread] [--topic T] [--json]`、`airctl notify read ID…|--all`、`airctl notify unread ID…`、`airctl notify count`；`airctl whoami` 顺带显示未读数。
- 页面（L6 `internal/webui`，`airctl ui` 子命令）：以调用者身份运行的无特权进程，监听 `127.0.0.1:<随机端口>`，启动时打印带一次性 token 的 URL；token 换成 `HttpOnly; SameSite=Strict` cookie；页面由 `embed` 内嵌的 HTML + 少量原生 JS 组成，功能：未读/全部切换、按 topic/severity 过滤、单条/全部标已读、标未读、20s 轮询未读数。页面后端只把请求翻译成上面的 op，经 `apiclient` 以调用者身份发给守护进程，所以**授权仍在守护进程里的唯一策略入口**。远程访问用 `ssh -L`。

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

- 职责：op 名、参数/结果类型、错误码、帧（长度前缀 JSON）、`DecodeStrict`、版本号 `V=2`。
- 关键变化：

```go
type Spec struct {
	New       func() any
	Write     bool
	Stream    bool
	Sensitive bool // 参数实现 Redactor；审计/日志/journal 只用 Redacted()
}
```

- 验收：反射测试——每个 `Sensitive` op 的参数类型实现 `Redactor`；没有任何结果类型含 `Value`/`Plaintext`/`Token` 字段；`api` 不 import 任何 internal 包。

### 7.2 身份 `internal/app/policy`（L4.2）

- 职责：`Resolve(peer) access.Subject`（uid→用户名，组列表）；`system.whoami`（显示 Subject、policy 判定出的角色描述、未读通知数）。不再判定 admin。
- 接口：`func (m *Module) Resolve(ctx context.Context, uid, gid uint32, pid int32) (access.Subject, error)`。
- 验收：不存在的 uid → Subject.User = `uid:<n>`，Groups 只含主组名；`whoami` 的角色描述来自 `policy.Explain`。

### 7.3 journal `internal/app/journal`（L4.0）

- 职责：操作状态机 planned → prepared → applied → committed / rolled_back；撤销步骤注册表（吸收 `app/effects`，成为 `journal/undo`）；启动恢复；崩溃注入点（build tag `crashtest`）；**staging 目录**管理与孤儿清扫。
- 接口：

```go
type Journal interface {
	Begin(ctx context.Context, typ, subject string, plan any, check func(port.Tx) error) (*Op, error)
	Staging(op *Op) (dir string, err error)                     // 只有 Begin 之后才能拿到
	Prepare(ctx context.Context, op *Op, undo Step) error         // 副作用之前持久化撤销
	Applied(ctx context.Context, op *Op) error
	Commit(ctx context.Context, op *Op, fn func(port.Tx) error) error
	Recover(ctx context.Context) (RecoveryReport, error)          // 含 staging 清扫
}
```

- 验收：沿用原有崩溃套件；新增"Begin 前崩溃不留 staging 残留"、"恢复报告非空时产生 `journal.recovered` 通知"。

### 7.4 装配 `internal/app/wiring`（L4.4）

- 职责：从各模块收集 `[]module.OpDef`，与 `api.Ops` 核对（类别与效果就在 OpDef 里）（缺一不可，守护进程拒绝启动）；`Dispatcher.Handle`（总纲 §2.5）；`Scheduler`（reconcile 循环、monitor 循环、通知清理、审计锚点）；按 Contract 注入 `module.Notifier`、受限的 `event.Publisher`、`secret.resolver` 等。
- 接口：

```go
type Dispatcher interface {
	Invoke(ctx context.Context, peer Peer, op api.Op, raw json.RawMessage, emit func(any) error) (any, *api.Error)
	Reject(ctx context.Context, peer Peer, op api.Op, raw []byte, reason string, e *api.Error) // daemon 在解码失败时调用，只写审计
}
type Peer struct{ UID, GID uint32; PID int32 }
func Build(d Deps) (*Core, error)
```

- 验收：删掉任一 op 的资源载入器或内置类别 → `Build` 返回错误并列出缺失项；`Invoke` 对每种结局（invalid/deny/error/ok）恰好写一条审计。

### 7.5 守护进程 `internal/daemon`（L5）

- 职责：socket 激活（`LISTEN_FDS`）、SO_PEERCRED、帧读写、超时与并发限制、写操作串行锁、sd_notify；**不**做授权、**不**写审计（调用 `dispatch.Dispatcher.Open`/`Handle`）。
- 验收：archtest 保证只 import `api`、`app/dispatch`、`app/wiring`；协议模糊测试（随机帧）不 panic，且每个畸形帧都有一条 `invalid` 审计。

### 7.6 其它用例模块（迁移，不改语义，只按新端口/新策略改写）

| 模块 | op | 说明 |
|---|---|---|
| `app/service` | service.create/update/delete/install/uninstall/start/stop/restart/enable/disable/list/show/status/logs/unit/adopt/restore/register/backup（审批 op `service.run_as.*`、`service.sandbox.*` 在 `app/service/approval`） | 只经 `port.Backend`；删除 `privileged/authorize`；`update` 是新 op（替换整个 spec，CAS） |
| `app/account` | user.*、group.* | `user create --kind human|bot|system`（system = 系统账号，供 komari-agent 这类服务用） |
| `app/sshkey` | sshkey.* | `sshkey generate` 的私钥改写入 staging（见开放风险） |
| `app/sshd` | sshd.show/set | 不变 |
| `app/system` | system.health、system.events、apt.install（`system.status` 在 `app/service`） | health 增加：未读通知数、未登记条目数、漂移服务数、最后一次全量扫描时间与完整性 |
| `app/audit` | audit.list/verify/anchor | 不变；审计字段新增 `rule` |
| `app/install` | （本地用例，非 API） | 由 `cmd/airctl admin install/uninstall/rollback` 调用；只用端口；安装时种子 policy 与 `ops` 组授权；创建 `state/secrets`（0700） |

验收：每个模块的 `Deps` 只含它用到的端口（编译期保证）；原有验收场景（SEC/F 系列）全部按新命令面改写并通过。

### 7.7 客户端 `internal/apiclient`、`internal/cli`、`internal/webui`（L6）

- `apiclient`：连接、帧、超时、流式；无业务逻辑。
- `cli`：cobra 命令树，渲染表格/JSON；秘密输入只走 TTY/stdin；不做任何权限预判（被拒就显示守护进程给的 Reason）。
- `webui`：见 §6.4；首版只有通知页。
- 验收：archtest；`cli` 包里搜索不到 `Admin` 判断；`airctl secret set NAME --value x` 这种参数不存在（cobra 定义测试）。

---

## 8. L3 适配器清单（实现哪个端口）

| 包 | 实现 | 来源 |
|---|---|---|
| `primitive/fsx` | （原语）openat2、sealed chain、原子写 | `platform/fsx` 搬迁 |
| `primitive/execx` | （原语）唯一的 os/exec：argv、超时、环境白名单、可选 stdin | `platform/execx` 搬迁 + Stdin |
| `primitive/dbusx` | （原语）systemd1 总线连接、Subscribe、JobRemoved 关联、信号分发 | 从 `platform/systemd` 拆出 |
| `primitive/procfs` | （原语）/proc 解析 | `platform/procfs` 搬迁 |
| `primitive/inotify` | （原语）inotify | 新建 |
| `adapter/sqlite` | 全部 `*Repo`、`port.Store` | `store` 重写为新 schema |
| `adapter/systemdbus` | `port.Units`（观测、列 unit、临时单元、Watch） | `platform/systemd` 重写 |
| `adapter/backend/systemd` | `port.Backend` | 新建（吸收 `platform/unitfiles`） |
| `adapter/backend/nohup` | `port.Backend`（只 Observe） | 新建 |
| `adapter/creds` | `port.Creds` | 新建 |
| `adapter/files` | `port.Files` | 搬迁 |
| `adapter/accounts` | `port.Accounts` | 搬迁 |
| `adapter/privdrop` | `port.Dropped` | 搬迁 |
| `adapter/fswatch` | `port.TreeWatcher` | 新建 |
| `adapter/scan` | `port.TreeScanner` | 新建 |
| `adapter/procs` | `port.Processes` | reconcile 首版逻辑搬迁 + Paths/All |
| `adapter/docker` | `port.Containers`、`port.ContainerMounts` | 搬迁 + Mounts |
| `adapter/journald` | `port.Anchor`、`port.Logs` | 搬迁 |
| `adapter/sshdcfg`、`adapter/keygen`、`adapter/dpkg` | 对应端口 | 搬迁 |
| `adapter/channel/email` | `port.NotifyChannel`（未实现） | 新建空壳 |

适配器共同验收：每个适配器有针对 `testkit` 假实现的**契约测试**（同一套测试同时跑真实现与假实现，保证假实现不说谎）；真实现的契约测试中需要 root/systemd 的标 `[harness]`。
