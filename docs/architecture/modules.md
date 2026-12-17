# airctl 架构：模块设计

> **说明**：本文按模块写职责、op、数据模型与验收标准，描述当前代码；包名、op 名和装配方式见 `architecture.md` §2.4（模块契约）、§8（术语表）、§9（目录树）。标题含“规划（未实现）”的章节是还没实现的设计，写法相同，多一项“Contract”。

> 总纲见 `architecture.md`；主机代理的 SPI 见 `daemon-spi.md`；表结构与 op 全表见 `schema.md`。
> 每个模块固定六项：**职责 / 层与包 / 关键接口 / 数据模型 / 依赖规则 / 验收标准**。验收标准都是可以写成自动化测试的断言；标 `[harness]` 的在真实 systemd 命名空间里跑，其余是单元/集成测试。

目录
1. 服务契约（service）
2. 单一策略入口（policy）
3. 监控模块（monitor）
4. reconcile 循环
5. 密钥（secret）
6. 通知模块（notify）
7. 其余模块：契约 api、identity、journal、dispatch、wiring、daemon、account/sshkey/sshd/settings/system/audit/install、客户端、网关与证书、事件流
8. 实现清单（host 与 adapter）
9. 两层审计（exec_log 与控制服务 audit）
10. 备份（backup，规划）
11. 可观测性（metrics，规划）
12. 环境隔离（config，规划）
13. 网页前端（webui，规划）
14. 前后端接口契约（规划）
15. airctl 自身的升级通道（规划）
16. 文档站（规划）

---

## 1. 服务契约（service）

### 1.1 职责

- `control/domain/service`：**服务契约**——一个服务是谁、以谁的身份跑、怎么跑、airctl 盯它哪些东西、期望它处于什么状态；纯校验（`Validate`）、分类（`Classify` / `Proposed` 得出授权用的 `policy.Facts`）、批准绑定的摘要（`Digest`）。
- `control/domain/unit`：把契约翻译成 airctl 覆盖的 systemd 字段（`Overrides`）和 drop-in 文本（`Render`），纯函数、确定性。
- `control/app/service`（控制服务）：服务用例。契约、收编、登记与特权批准存在 ctl.db；改机器时把变更渲染成 plan（`unit.*`、`service.*` 意图），经 `control/app/machine.Planner` 发给主机代理。
- 主机代理：`app/plan` 的执行器写 drop-in 与底座 unit、驱动 unit、记录登记（`service.register/forget`），每一步先过 `domain/machine` 的安全底线；`app/observe` 经 `spi.Backends` 报告运行态（内部通道只读 `state.service`）。

定位是"登记 + 监管"：

- `origin=managed`：airctl 渲染并拥有产物（drop-in，没有厂商 unit 时再加底座）；
- `origin=adopted`：收编外部 unit，airctl 只写自己的 drop-in，厂商 unit 不动；或收养一个容器，airctl 只启停它，不创建、不改它（删除记录即释放）；
- `origin=registered`：只登记、只监管（观测、漂移报告、监控范围），airctl 从不修改它；
- 未登记：不在库里；监控模块把它列在"未登记"栏，**不阻止任何事**。

### 1.2 层与包

| 包 | 层 |
|---|---|
| `internal/control/domain/service`、`internal/control/domain/unit` | 控制面 L1 |
| `internal/control/app/service`（含批准） | 控制面 L4.1 |
| `internal/app/plan`（`DropIns`、`Lifecycle`、`Services` 执行器）、`internal/app/observe`、`internal/app/registry` | 主机代理 L4.1 |
| `internal/domain/machine`（安全底线、相位映射 `phase.go`） | 主机代理 L1 |
| `internal/spi`（`Backend`、`Stats`、`Backends`、`UnitFiles`、`Units`） | SPI |
| `internal/host/systemd` | host |

### 1.3 契约（`control/domain/service`）

```go
type Origin string      // "managed" | "adopted" | "registered"
type RuntimeKind string // "systemd" | "docker" | "kube"

type Spec struct {
	Name        string       `json:"name"`    // [a-z][a-z0-9-]{0,47}，不得为 airctl / airctl-*
	Home        string       `json:"home,omitempty"`  // 服务根名（managed 与收养的 systemd 服务必填，缺省 services）；Docker/Kube 收养与登记没有目录
	Group       string       `json:"group,omitempty"` // 根的 pattern 有 {group} 时的分组路径
	Description string       `json:"description"`
	Runtime     RuntimeSpec  `json:"runtime"` // 运行时变体：kind + 该运行时的字段
	Monitor     MonitorScope `json:"monitor"`
	Desired     Desired      `json:"desired"`    // reconcile 的期望状态，见 §4
	DependsOn   []string     `json:"depends_on"` // 只存储、校验格式、展示；不排序、不参与漂移
}

type RuntimeSpec struct {
	Kind    RuntimeKind  `json:"kind"`
	Systemd *SystemdSpec `json:"systemd,omitempty"` // kind=systemd 时必填
	Docker  *DockerSpec  `json:"docker,omitempty"`  // kind=docker 时必填（registered、adopted，或 managed：airctl 创建的容器，§1.9）
	Kube    *KubeSpec    `json:"kube,omitempty"`    // kind=kube 时必填（只 registered 或 adopted：airctl 从不创建工作负载）
}

// KubeSpec 是服务的 Kubernetes 工作负载：namespace、kind（deployment|statefulset|daemonset）、
// name、UID（对象身份，生命周期与扩展步骤的 expect）以及 start 恢复的副本数
// （Deployment/StatefulSet：收养时的副本数，至少 1，此后随 scale；DaemonSet 为 0）。
// 契约不能改它，只有 scale 改副本数；工作负载被删掉重建（UID 变了）要重新收养。
type KubeSpec struct {
	Namespace, Kind, Name, UID string
	Replicas                   int
}

// DockerSpec 是服务的容器：名字、完整 ID（生命周期步骤的 expect，即对象身份；
// 容器不在时为空，扩展换掉对象后由计划提交时绑定），以及重启策略（期望，reconcile 比对）。
// 登记或收养的容器只有这三项，契约不能改；受管容器另有镜像、命令、环境变量、用户、端口与挂载（§1.9）。
type DockerSpec struct {
	Container string            `json:"container"`
	ID        string            `json:"id"`
	Restart   string            `json:"restart"` // no|always|unless-stopped|on-failure[:N]
	Image     string            `json:"image,omitempty"`
	Command   []string          `json:"command,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	User      string            `json:"user,omitempty"`
	Ports     []DockerPort      `json:"ports,omitempty"`
	Mounts    []DockerMount     `json:"mounts,omitempty"`
}

type SystemdSpec struct {
	Run         RunIdentity  `json:"run"`
	Exec        Exec         `json:"exec"`        // registered 为空
	Unit        UnitConfig   `json:"unit"`
	Credentials []Credential `json:"credentials"` // 只含 secret:// 引用，见 §5
}

type RunIdentity struct{ User, Group string }  // 渲染固定 SupplementaryGroups=（空）

type Exec struct {
	Argv       []string          // argv[0] 绝对路径或相对服务目录；1..64 项；无控制字符
	WorkingDir string            // 相对服务目录，默认 "."
	Env        map[string]string // 明文变量；疑似秘密的键/值拒绝（AIR-SAFETY-CHECK），改用 Credentials
	EnvPaths   map[string]string // HOME/TMPDIR/XDG_*，相对服务目录
}

type UnitConfig struct {
	Name           string   // managed：<name>.service；adopted/registered：外部 unit（必填）
	Restart        string   // on-failure|always|no
	RestartSec     int      // 1..600，默认 3
	Hardening      string   // strict（默认）| relaxed（需要 sandbox 批准，只放开 NoNewPrivileges）
	ReadWritePaths []string // 相对服务目录，create 时建好；服务目录本身总是可写
}

type MonitorScope struct {
	Paths        []string // 服务拥有/使用的绝对路径（监控归到"已登记"）；服务目录总是隐含
	Ports        []int    // 应由本服务监听的 TCP 端口
	ExternalDeps []string // 已声明的外部路径依赖
}

type Credential struct {
	Name    string // 交付名（$CREDENTIALS_DIRECTORY/<name>），[a-z0-9_.-]{1,64}
	Ref     string // secret://<name>
	Deliver string // file（默认）| env:<KEY> | arg:<index>（后两者经 __credexec 注入）
}

type Desired struct {
	State   string // running|stopped（默认 running）
	Enabled *bool  // nil = 不核对（登记）
	Policy  string // report|apply|auto
}

type Record struct {
	Spec           Spec
	Origin         Origin
	Revision       int64          // CAS 计数
	Installed      bool
	ArtifactDigest string         // 已安装产物（drop-in 文本）的 sha256
	Delivered      map[string]int // 凭据名 → 已投递的 secret 版本
	Note           string
	CreatedAt, UpdatedAt int64
}
```

- `Classify(r, grants, ops)` / `Proposed(spec, origin, grants, ops)` 得出 `policy.Facts`；**Plain** = managed、systemd、以 ops 身份运行、kind 不是 system、hardening=strict、没有批准。只有 Plain 服务能被 `plain_only` 的角色规则委托、能被自动纠正。
- `Digest(spec)`：去掉 Description、Desired、Monitor、DependsOn 之后的规范 JSON（即 name、kind 与整个 runtime 变体）的 sha256。批准（`service.run_as.grant`、`service.sandbox.grant`）绑定它；改 Desired、Monitor、DependsOn、Description 不需要重新批准。
- 其余：`TargetDir`（`/aircreach/<kind>/<name>`）、`BinaryPath`、`UnitName`、`LaunchArgv`（env:/arg: 交付时的 `__credexec` 启动行）。

校验矩阵（`Validate`）：

| 组 | managed / adopted | registered |
|---|---|---|
| `Run` | 必填 | 选填（填了就被 reconcile 核对） |
| `Exec` | 必填 | 必须为空 |
| `Unit.Name` | managed 自动生成；adopted 必填 | 必填 |
| `Unit` 其它 | 选填（有默认） | 必须为空 |
| `Credentials` | 选填 | 必须为空 |
| `Monitor` | 选填 | 选填 |
| `Desired.Policy` | report/apply/auto（auto 仅 Plain） | 只能 report |
| `Runtime.Kind` | systemd | systemd |

秘密拒绝：`Exec.Env` 的键匹配 `(?i)token|secret|passw|apikey|api_key|auth|credential|private`，或 `Exec.Argv[1:]` 里有这类名字的选项（`--token=…`、`--api-key` 后跟值）→ `AIR-SAFETY-CHECK`，错误信息不含值。

### 1.4 drop-in 渲染（`control/domain/unit`）

```go
type Options struct {
	Root            string            // /aircreach
	CredentialPaths map[string]string // 凭据名 → 加密文件（secret 用例解析）
	CredExec        string            // __credexec 的绝对路径（env:/arg: 交付才用）
}
type Field struct{ Section, Key string; Values []string; Reset bool }
type DropIn struct{ Unit, Text, Digest string }

func Overrides(s service.Spec, o Options) ([]Field, error) // 唯一数据源
func Render(s service.Spec, o Options) (DropIn, error)     // <unit>.d/50-airctl.conf 的文本
```

- 固定项：`User=`/`Group=`、`SupplementaryGroups=`（空）、`UMask=0007`、`NoNewPrivileges=yes`（relaxed 时 no）、`ProtectSystem=strict`、`ProtectHome=yes`、`ReadWritePaths=<服务目录> <声明的子路径>`、`PrivateTmp`/`PrivateDevices`/`ProtectKernelTunables`/`ProtectKernelModules`/`ProtectControlGroups`/`RestrictSUIDSGID`/`LockPersonality`/`RestrictNamespaces=yes`、`CapabilityBoundingSet=`；每个凭据一行 `LoadCredentialEncrypted=<name>:<path>`。
- 列表字段（`ExecStart`、`Environment`、`LoadCredentialEncrypted`、`ReadWritePaths`、`SupplementaryGroups`、`CapabilityBoundingSet`）带 `Reset`：先写一行空赋值清掉厂商的值再写新值。只渲染契约里有的字段，没有 `[Install]`。
- 渲染的输入里没有秘密值，drop-in 里不可能出现明文。

### 1.5 用例与 plan（`control/app/service`）

| op | 类别 | 效果 / 确认 | plan |
|---|---|---|---|
| `service.create`、`service.update`（整份替换，CAS；runtime kind 与 unit 不可改）、`service.desired_state.set` | service-op | 写 / standard | `service.register`（登记交给主机代理，带 `ref`） |
| `service.delete` | service-op | 写 / critical | 已安装为 `AIR-CONFLICT`；`service.forget` |
| `service.install` | service-op | 写 / standard | `unit.dropin.apply`（expect = 当前 drop-in 摘要）→ `service.enable` → `service.start`（运行中则 `service.restart`）；启动后不是 running/starting，整组回滚 |
| `service.start/stop/restart/reload/enable/disable` | service-op | 写 / standard | 记录本身排除一切生命周期操作时（registered 的服务：airctl 从不改它；未 install 的 managed 服务）为 `AIR-CONFLICT`；否则看主机代理报告的 `capabilities`（已按相位收紧：start ← stopped/failed，stop ← running/starting/degraded/paused，restart ← running/degraded/failed，reload ← running 且 unit 有 ExecReload=），不支持为 `AIR-UNSUPPORTED`（带原因，不发 plan）；支持则对应的 `service.*` 意图一步；`service.status/list/show` 的 `ServiceInfo.capabilities` 同样折算记录：这两种记录的每个生命周期操作都是 `ok=false`，`reason` 就是操作本身会回的拒绝原因（读取能力照主机代理报告），界面不会显示一个按了必被 409 拒绝的按钮 |
| `service.uninstall` | service-op | 写 / standard | managed：`service.stop`（在运行时）→ `service.disable` → `unit.dropin.remove`；adopted：`unit.dropin.remove`（`restart: true` 时接 `service.restart`），并解除收编 |
| `service.backup` | service-op | 写 / standard | systemd 服务：`service.backup`，主机代理以登记的运行身份打包服务目录；Docker 容器服务（含登记的，只读容器）：计划步骤 `service.ext` `backup`（可撤销，撤销=删归档），归档容器配置与所选挂载的数据（`mounts`，缺省全部 bind 与 volume 挂载） |
| `service.restore` | admin-only | 写 / critical | Docker 容器服务（接管的，或已安装的 managed）：计划步骤 `service.ext` `restore`（不可撤销，独占计划）；归档必须来自容器当前的镜像 |
| `service.template.list` | role-read | 读 | 内置的受管容器模板（只读数据；`service.create` 用它的契约） |
| `service.compose.history`；`service.compose.show`；`service.compose.import`；`service.compose.set` | role-read；service-op；service-op（写 / standard）；admin-only（写 / critical） | | compose 项目文件的版本（ctl.db `compose_versions`）；set 发计划步骤 `service.ext` `compose.write`，提交后同一事务记版本 |
| `service.adopt` | admin-only | 写 / critical | 把已 create、未 install 的 managed 记录绑到一个候选 unit（`source=unit`、`ref`）：先 `dry_run` 得到将记录的契约与 `preview` 摘要（sha256(Digest + origin + revision)），再带 `preview` 提交；没有 preview 为 `AIR-INVALID`，摘要不符（记录或 unit 变了）为 `AIR-CONFLICT`；候选被排除（airctl 自己的 unit）为 `AIR-SAFETY-CHECK`；只改 ctl.db，登记随 install。容器（`source=container`）不需要先 create：dry run 经 `state.candidates` 解析 ID、`state.object` 读重启策略与相位，期望运行态取当前相位（running/starting/degraded/paused 为 running，其余 stopped），preview = sha256(Digest:state:revision)；提交时新建 adopted 记录并在同一 plan 里 `service.register`；同名的 docker 记录已在（容器被重建、身份漂移）就换绑到新 ID（重启策略沿用记录的）；收养的容器 install/uninstall/backup 一律 `AIR-CONFLICT`，`service delete` 释放它（只忘记登记，容器不动）。工作负载（`source=workload`，`ref.kind=kube`）同容器：dry run 解析 UID 与副本数（0 记为 1，期望运行态 stopped），被 GitOps 工具管理的为 `AIR-SAFETY-CHECK`（只能登记），同名记录在而 UID 变了就换绑；`service delete` 释放它（工作负载不动）。进程（`source=process`，参数 `process{pid,start}` 与要保留的环境变量名 `env`）：dry run 经 `state.process` 取快照，契约为 managed systemd 服务——argv[0] 换成 exe、其余参数原样，工作目录必须在服务目录内（否则 `AIR-INVALID`），运行身份是进程的账号，只保留所列变量（疑似秘密的名字被契约校验拒绝，要求改用 secret:// 凭据），监控端口取进程树监听的端口；结果另带进程快照（含 start，CLI 真跑时回填）、将安装的 unit 文本与交接说明（停机窗口、原日志文件、失败时原样拉起）；preview = sha256(Digest:pid:start:revision)。提交是一个计划：`service.register` → `unit.dropin.apply` → `service.enable` → `process.stop`（expect pid:start）→ `service.start`，任一步失败整组回滚并拉起原进程。名字不存在则新建记录；已存在则必须是已 create 未 install 的 managed 记录，且 argv、工作目录、运行身份与进程一致（`AIR-CONFLICT`），这是需要 run-as 等批准的契约的路径（新建记录需要批准时真跑为 `AIR-DENIED`，dry run 在 notes 里说明）；进程不可收养为 `AIR-SAFETY-CHECK` |
| `service.register` | admin-only | 写 / standard | `service.register`（`ref` 必填）；工作负载（`ref.kind=kube`）给 namespace/kind/name，控制服务从候选解析 UID、从观测读副本数写进契约（GitOps 管理的也可以登记）；容器（`ref.kind=docker`）只给名字，控制服务从 `state.candidates` 解析完整 ID 写进契约，找不到为 `AIR-NOT-FOUND`，同一容器已有服务为 `AIR-CONFLICT`，带运行身份为 `AIR-INVALID` |
| `service.candidates` | admin-only | 读 | 读 `state.candidates`：各就绪运行时里还没有服务记录的对象（systemd：非模板的 .service；docker：全部容器；process：可收养的进程树，见 daemon-spi 7.5），带不可收养原因 |
| `service.run_as.grant/revoke`、`service.sandbox.grant/revoke` | admin-only | 写 / critical | 只改 ctl.db |
| `service.redeliver` | internal | 写 / standard | 见 §4.4 的重投递 |
| `service.list/show/status/logs/stats/builtin.list`、`system.status` | role-read | 读 | 读 `state.service`、`state.logs`（游标 → 起始时间 → 末尾行数，最多 2000 行、1 MiB，`cut` 表示截断）、`state.stats`（资源采样，不支持的计数为 -1）、`state.host`（固定布局）、`state.roots`（服务根，每次现读） |
| `service.unit` | admin-only | 读 | 读 `state.units` |

- 每个写请求一个 ctl.db 事务；需要改机器的在 plan 提交后才落库（`Finish` 结算）。业务事件 `service.*`（`reconcile.BusinessKinds`）在提交后发出。
- 收编服务的 uninstall 由操作者选择是否重启：`restart` 对收编服务必填，缺省为 `AIR-INVALID`，什么都不做；`true` 时原来在运行的单元在同一个 plan 里按厂商配置重启；`false` 时运行中的进程带着 airctl 的配置直到下次重启（结果消息写明）。managed 服务带 `restart: true` 为 `AIR-INVALID`。CLI `airctl service uninstall NAME [--restart|--no-restart]`：两个都给是用法错误；都没给时先查 `service.show`，收编服务在终端里问“卸载后按厂商配置重启？[y/N]”，标准输入不是终端或带 `--yes` 时以用法错误退出（退出码 2）。
- 容器服务只观测：所有动作的能力都是“不支持”（原因写明 airctl 只观测容器），登记来源的服务本来也拒绝生命周期写（`AIR-CONFLICT`）。日志来自 Engine API（多路复用帧，游标 `<unix 纳秒>:<同一纳秒已交付行数>`），采样来自一次性 stats。
- 内置服务：`service.builtin.list` 列出 `Builtins`（`ctl`）的 unit、状态与管理命令，见 §7.8.1。

### 1.6 主机代理侧

- `app/plan.DropIns`（`unit.dropin.apply/remove`）：drop-in 写在 `/etc/systemd/system/<unit>.d/50-airctl.conf`，root 0644，原子写。底线（`domain/machine`）：unit 必须属于已登记的服务，drop-in 写的运行账号就是登记的账号；只有登记为特权的服务能以 root 运行；例外运行（非 ops 账号、root、relaxed）要求程序链封死、服务目录 root 所有且组和其他人不可写；drop-in 叠在它扩展的主 unit 上校验，reload 后 unit 必须能加载。
- **底座**：systemd 不加载只有 drop-in、没有主 unit 的单元（`LoadState=not-found`），所以没有厂商 unit 时执行器在 `/etc/systemd/system/<unit>` 写最小底座（首行 airctl 标识注释、`[Unit] Description`、`[Install] WantedBy=multi-user.target`），覆盖字段仍全在 drop-in 里。已经有 unit 文件时从不写底座；卸载时底座只在首行是 airctl 标识时删除。其他管理员的 drop-in 不动。
- 执行器先备份 drop-in 与底座、记下撤销步骤，再写文件、经 D-Bus `Reload`、核对 `LoadState=loaded`；撤销时先还原文件再 reload。
- `app/plan.Lifecycle`（`service.start/stop/restart/reload/enable/disable`，target 是服务名）：按登记的 `ref` 选后端，`Describe` 复核对象级能力（unit 不存在、masked、没有 ExecReload=），记 `spi.Inverse` 的撤销步骤（journal kind `plan.service.<action>`，载荷是 `spi.Ref`）后 `Act`；start/restart 后不是 running/starting 即失败。相位门槛只在控制服务检查（计划发出时的快照），主机代理不重复。主机代理和控制服务自己的 unit 由 `service.register` 的底线拒绝登记。
- 观测：`spi.Backend.Observe(Ref)` 返回 `Observation`（Present、`Native.Systemd`：LoadState、LoadError、ActiveState、SubState、UnitFileState、FragmentPath、DropIns、ExecStart、User、Group、WorkingDir、MainPID、NRestarts、ExecMainStatus、CanReload；Artifact）。`host/systemd.Backend` 读 D-Bus 属性，`DropIns` 不含 airctl 自己的片段，`Artifact` 是 airctl 的 drop-in 原文。`app/observe` 用 `machine.SystemdPhase` 得出相位，把 `Describe` 的能力按相位收紧后放进 `state.service`；它每 `ProbeEvery` 探测一次各运行时，状态变化时发 `host.runtime_changed`。Backend 的写只有 `Act`，只由生命周期执行器调用。
- Docker 后端（`host/docker`，Engine API over unix socket，配置 `runtimes.docker.socket`，默认 `/var/run/docker.sock`）：版本协商 T = max(1.41, MinAPIVersion)，T 高于引擎 ApiVersion 为 unreachable；四态 not_installed（无 socket 且 D-Bus 上没有 docker.service/docker.socket）、stopped（unit 在但都不活动）、unreachable（ping 失败、权限不足、引擎太旧）、ready，判断不看 PATH。`Watch` 订阅 `/events`（容器与主机代理事件，忽略 exec_* ），没有 socket 时用 inotify 等 socket 出现；订阅断开按退避重订，每次重订发一次 `runtime.object_changed`（主题是运行时）让 reconcile 补一轮。`Start`/`Stop` 经 D-Bus 启停 docker.service（plan 意图 `runtime.start`，撤销是停止，启动后必须重新探测为 ready）。`state.runtimes` 每次现探测（状态变化发 `host.runtime_changed`），`state.docker.inventory` 读镜像、网络与卷。
- 引擎 flavor 与可配置端点（S7）：`runtimes.docker.socket` 可指向 Podman 的 API 服务（rootful `/run/podman/podman.sock`），`runtimes.docker.engine_unit`/`socket_unit`（默认 docker.service/docker.socket，Podman 为 podman.service/podman.socket）是探测四态与 `runtime start` 用的 unit，`runtimes.docker.daemon_json`（默认 `/etc/docker/daemon.json`）是引擎配置文件。探测从 `/version` 的 Components 识别 Podman（名为 `Podman Engine`）：`state.runtimes` 的 `flavor=podman`，协商下限为 1.40（Docker 为 1.41），`unsupported` 列出 podman 没有的 runtime 级扩展及原因（engine.show/preview/set），服务级的 logs.clear 在描述符里置灰。Quadlet（.container/.pod/.kube 经 systemd 生成器变成普通 unit）按 systemd 服务登记或收养（`service adopt --unit NAME.service`），不经 Docker 运行时。
- 网络与卷（S7）：runtime 级扩展 network.create/remove、volume.create/remove（管理员；删卷确认档 critical）与服务级 network.connect/disconnect（service-op）；删除前自己检查使用者（网络的 Containers、容器列表里的卷挂载），引擎自带网络（bridge/host/none/podman）不删。列表读只有一个：`runtime.docker.inventory`（admin-only，与其余 runtime 级读同级：它列出整台机器的容器名，成员无权，也不进 member 内置模板），带给删除确认的信息——网络：驱动、范围、是否 internal、是否引擎自带（`builtin`）、创建时间、标签、选项、地址池、正在使用的容器名（同 network.remove 的判据：引擎 inspect 的 Containers）；卷：驱动、范围、挂载点、创建时间、标签、选项、挂载它的容器名（同 volume.remove 的判据：含已停止的容器）。没有另起的 list/show 扩展；Docker 与 Podman 兼容层同一条路径。
- 引擎配置（S7）：engine.show/preview（读）与 engine.set（写，管理员，critical）。只改白名单键（live-restore、log-driver、log-opts.max-size/max-file、max-concurrent-downloads/uploads、shutdown-timeout、registry-mirrors、dns、debug），其余键原样保留；写文件（fsx，不跟随符号链接，保留权限与属主）后经 D-Bus 重启引擎 unit 并等引擎应答，起不来则写回原文件再重启并报 AIR-SERVICE-FAILED；撤销载荷是原文件内容，撤销时文件已一致且引擎应答则不重启。预演的警告按“当前”是否开了 live-restore 选消息键（本次重启才打开的 live-restore 不保护本次重启）。
- 容器终端（S7）：`service.ext.docker.exec` 是唯一的会话扩展（`ExtDescriptor.Session`，操作 `Stream`+`Session`）：高危、管理员、critical。控制服务授权后写审计 intent（会话打开），另拨一条链路连接以自己的身份发 `session.exec`（internal），两头转发帧；主机代理经 `spi.Terminal`（Docker 后端：`POST /containers/{id}/exec`，`/exec/{id}/start` 升级为原始流，没有终端时按 8 字节头分 stdout/stderr，`/exec/{id}/resize`，结束后读 `/exec/{id}/json` 的退出码）运行，第一帧给容器 ID，空闲 30 分钟或满 8 小时结束。会话结束时控制服务写审计 result（会话关闭）：容器、用户、是否终端、命令（`audit.Command`：脱敏、截到 256 字节）、结束原因、退出码、双向字节数、时长；输入输出内容不记录。会话独占它的连接，结束即关闭；会话外的 `session.input` 两个平面都拒绝（`AIR-DENIED`，原因词 `outside-session`，审计 deny）。网页经会话通道（`GET /api/session/channel` 的 WebSocket，`control/server/channel.go`）承载同一个会话：它只是传输适配——第一条消息是会话请求，交给同一个分派器（授权、critical 确认、审计），之后的消息经 `module.WithInbound` 作为 `session.input` 帧读入；Origin 必须是控制台自己，每条输入帧与每次保活重新核对登录凭据。
- Compose 项目（S7）：一个 compose 项目可以作为服务登记（外部，只读）或接管（来源 `compose`，规格只写项目名 `DockerSpec.Project`，受管创建拒绝）。只经 Engine API，不调用 compose 命令，AirCreach 不负责把项目拉起。成员是带 `com.docker.compose.project=<名字>` 标签的容器，一次性运行（`oneoff=True`）不算；相位按成员聚合（全跑 running、部分 degraded、全停 stopped）。组操作：start 按 compose 服务名的顺序启动没在跑的成员，stop 反序停在跑的，restart 全部重启；enable/disable 不支持（重启策略属于 compose 文件），reload 不支持。日志合并各成员、每行前缀 `<容器> | `、共用一个游标；统计为在跑成员之和。扩展：`compose.show`（成员与状态，公开只读）、`compose.files`（按 `com.docker.compose.project.config_files` 标签读文件，不跟随符号链接，每个 ≤1 MiB、最多 8 个；`Raw` 读，服务操作级）、`compose.write`（只作计划步骤，可撤销，保留属主与权限）、`compose.rebuild`（逐个按各自配置重建成员，失败的成员由 recreate 自行恢复并停在那里，不可撤销）。项目文件的文本按版本存在 ctl.db 的 `compose_versions`（随服务删除）：`service.compose.history`（公开只读）、`service.compose.show`（含文本，服务操作级）、`service.compose.import`（读机器上的现状，内容变了才记新版本；登记的项目也可以）、`service.compose.set`（只对接管的项目；管理员、critical，因为 compose 文件能挂载宿主机；必须基于当前最新版本 `expect_version`，写文件的计划提交后在同一事务记版本）。写入文件不会自动重新拉起项目。Podman 上 compose.write/rebuild 不提供（只读）。
- 备份还原、镜像更新提示、内置模板（S7）：`service.backup` 对 Docker 容器服务写一个 tar.gz（`<归档目录>/<服务>/<服务>-<UTC 时间>.tar.gz`，root 0600）：第一项 `container.json`（容器名、ID、镜像、inspect 的 Config 与 HostConfig 原样、所含挂载），之后每个挂载一项（引擎 `GET /containers/{id}/archive?path=<挂载点>` 的 tar，单个 ≤4 GiB，最多 16 个）；先写临时文件再改名。`backup.list`（公开只读）列出归档。`service.restore` 先核对镜像与挂载点，容器在跑则先停，按挂载 `PUT /containers/{id}/archive?path=<挂载点的上级>` 写回（归档里的文件覆盖同名文件，归档外的文件保留——引擎 API 不能删文件），再按原状态启动；容器规格只用于核对（镜像不同为 `AIR-CONFLICT`，先按归档的镜像重建），不据此重建容器。崩溃时 restore 视为未完成（重做无害）。`image.check`（公开只读）比较引擎里该镜像的 RepoDigests 与 `GET /distribution/<镜像>/json` 的摘要，`update` 为仓库有不同摘要；按摘要固定的镜像不适用；Podman 不提供。内置模板 `service.template.list`：nginx、redis、registry（固定大版本，端口除 nginx 外只绑 127.0.0.1，数据放服务目录下的 bind 挂载），CLI `service template list ID` 输出契约 JSON 供 `service create NAME --from-file`。
- Kubernetes 后端（`host/kube`，REST API，不用 client-go、不跑 kubectl；配置 `runtimes.kube`：`kubeconfig` 缺省依次找 k3s、RKE2、k0s、MicroK8s、kubeadm 的位置，`namespaces` 是允许名单（空 = 除 kube-system/kube-public/kube-node-lease 外全部），`allow_remote` 允许配置的 kubeconfig 指向非本机 API）：只用 current-context 一个集群；kubeconfig 必须属 root（或主机代理自己的账号）且组与其他人不可写，拒绝 exec/auth-provider 凭据程序、insecure-skip-tls-verify、proxy-url、tokenFile、basic auth 与非 https；服务器必须是 localhost、回环或本机网卡地址（不解析名字），除非 allow_remote。三态 not_installed（没有 kubeconfig）、unreachable（kubeconfig 被拒或 API 不答）、ready（版本）；没有 stopped（airctl 不管集群本身）。候选是允许名单内的 Deployment/StatefulSet/DaemonSet；Argo CD 跟踪注解或非 Helm 的 `app.kubernetes.io/managed-by` 标签标为 `observed`（只能登记，收养为 `AIR-SAFETY-CHECK`）。`Act`：start = 把副本数设回记录的 `Replicas`（至少 1），stop = 0，restart = 在 Pod 模板上打 `kubectl.kubernetes.io/restartedAt`；有 HPA 的工作负载不能 start/stop/scale，DaemonSet 不能 start/stop/scale；reload 与 enable 不支持。UID 不符时 `Observe` 在 `Replaced` 给出新 UID。日志按 Pod/容器读 `log?timestamps=true`，按时间合并，前缀 `pod[/container]`，游标是 RFC3339Nano 时间；`Stats` 汇总 metrics.k8s.io 的 Pod 用量（`cpu_rate` 纳核、内存），没有 metrics-server 为不支持。`Watch` 先列出取 resourceVersion，再开三类工作负载的 watch；收到 ERROR/410 Gone 或流结束就关闭通道，调用方重订并重新列出。

### 1.7 依赖规则

- `control/domain/service` 只依赖 `internal/validate`、`internal/secretref` 与控制面领域；`control/domain/unit` 只依赖 `control/domain/service`。
- `control/app/service` 只经 `control/port` 的仓库和 plan 端口工作，看不到任何 host 包；机器侧的写只在 `app/plan`，每步过底线。

### 1.8 验收标准

1. `Validate` 表驱动测试覆盖 §1.3 矩阵每一格。
2. `Exec.Env{"API_TOKEN":"x"}`、`Argv` 含 `--token=abc` → `AIR-SAFETY-CHECK`，错误信息不含值。
3. `Render` golden 测试：同一输入两次渲染字节相同；含凭据时出现 `LoadCredentialEncrypted=` 且不出现凭据值。
4. `Digest` 只随 runtime 变体（及名字、kind）变化：改 Desired、Monitor、DependsOn 后批准仍有效；改 `Run.User` 后批准失效。
5. `depends_on` 写一个不存在的服务名：create 成功、`service show` 原样显示、reconcile 不产生相关漂移、drop-in 里没有来自它的依赖。
6. `[harness]` install → 观测 running → 运行中 start 为 `AIR-UNSUPPORTED` → stop → start → uninstall，drop-in 与底座消失、reload 后 `LoadState=not-found`；收编的厂商 unit 卸载后回到厂商设置（F-SVC 系列）。
7. 能力：没有 ExecReload= 的 unit reload 为 `AIR-UNSUPPORTED`；日志游标翻页不重不漏；候选列表排除已登记的 unit，airctl 自己的 unit 不可收养；收编必须先 dry_run，过期的 preview 被拒（world `runtime_test.go`、harness `TestF_SVC_9_Capabilities`、`TestF_SVC_4_Candidates`）。
8. 安全底线：drop-in 写别的账号、非特权服务以 root 运行、例外运行而目录可写 → plan 被拒，什么都不写（world 与崩溃套件）。

### 1.9 扩展操作（运行时专有操作）

运行时自己才有的操作（Docker 的暂停、日志导出、重建、镜像拉取……）不进通用生命周期，按"声明一次、生成其余"的方式接入：

- **声明**：`internal/api/ext.go` 的 `api.Extensions` 是唯一来源。每条 `ExtDescriptor` 写明运行时、名字、作用域（`service` 作用在服务的对象上，`runtime` 作用在整个引擎上）、读或写、危险级别（`normal`|`high`）、撤销方式（`reversible` 可撤销的计划步骤 | `final` 不可撤销）、所属面板、`Long`（长任务）、`Replaces`（动作换掉了对象：create/recreate/remove/purge）、`PlanOnly`（只给 airctl 自己的计划用，如受管容器安装时的 create）、`Params`（调用者要填的参数：名字、种类 `string`/`bool`/`int`/`enum`/`secret_ref`、是否必填、枚举值、缺省值、整数下限；服务作用域的 `name` 是服务本身，不列；单元测试保证与参数类型的字段一一对应，kill 的信号表 `api.ExtKillSignals` 与 Docker 后端发送的相同由世界测试保证）以及参数与结果类型。`api.Panels` 声明详情页的面板（kv/table/logs/…，由某个扩展读取填充），前端只认面板种类，不认运行时。
- **生成**：操作名 `service.ext.<运行时>.<名字>`、`runtime.ext.<运行时>.<名字>` 由描述生成进 `api.Ops`；控制服务的操作表、CLI 命令（`airctl service ext docker pause NAME`、`airctl runtime ext docker image pull --params '{…}'`、`airctl runtime ext task OPID`）、契约（contract.json 的 `extensions`（含 `params`）与 `panels`）都由同一份描述生成；contract.json 另有 `service_kinds`（服务契约可用的 kind，取自 `control/domain/service.Kinds`）。
- **类别**：服务作用域的读 = RoleRead；写 = ServiceOp（点击确认）；`high` 的写 = AdminOnly（长按确认）；运行时作用域一律 AdminOnly（写为点击，`high` 为长按）。不新增策略类别；角色可用前缀通配 `service.ext.docker.*` 授予某些服务的扩展写，通配不会越过 AdminOnly（类别决定）。
- **执行**：读走内部通道只读请求 `state.ext`（日志导出的行在主机代理脱敏）；写是一个计划步骤 `service.ext`（载荷 `api.ExtStep`，target 是服务名或运行时，expect 是对象身份），执行器 `app/plan.Extensions` 先记后端给的撤销再动作；`final` 的步骤不可撤销，必须是计划里唯一的步骤，崩溃恢复问后端 `ExtDone` 判断是否已生效。动作换掉了对象时，主机代理把登记改到新对象（旧登记先记为撤销），控制服务的变更带 `Bind`：计划提交后把记录的容器 ID 改成主机代理登记的那个。长任务（镜像拉取）是 `ext.start`：先给回执（op id），任务在后台跑，任务目录 `state/tasks/<op>/` 与回执在同一操作里建立（没提交就撤销），日志是其中的 `log`、结束标记是 `end`，结果以事件 `service.ext.done`/`service.ext.failed`（数据是回执 op id）发布，`state.ext.task`/`runtime.ext.task` 读状态与最后 500 行；注册表凭据是 secret（`user:password`），只由 `app/task` 在任务内打开、用完清零。
- **能力折叠**：`Capabilities.Ext` 是后端报告的每个扩展现在能否做、为什么，控制服务再折入记录的限制：登记（registered）的服务扩展写一律不可（读保留）；受管服务未安装时全部不可；受管容器的 `Replaces` 扩展不可（用 install/uninstall）。`PlanOnly` 的扩展不出现在能力里。
- **受管容器**（`origin=managed`、`runtime=docker`）：契约写镜像、命令、普通环境变量（像密钥的名字一律 `AIR-SAFETY-CHECK`）、用户、端口、挂载（bind 的源相对服务目录，安装时创建；volume 是卷名），容器名就是服务名。`service install` = 一个计划 [`service.register`（建服务目录与 bind 目录）, `service.ext docker create`（要求镜像已在本机，带标签 `airctl.service=<名字>`，创建后启动）]；`service uninstall` = 只有 `service.ext docker remove`（final，保留卷、记录与目录）。已安装的受管容器改契约后要 uninstall 再 install。`service export` 把它渲染成 `docker run` 命令和 compose 文本，只读。
- **Docker 的 enable/disable** 是重启策略：enable = `unless-stopped`，disable = `no`；记录里的 `Restart` 同步更新，不算漂移。撤销 disable 设回 `unless-stopped`（已知限制：原来是 `always` 时不还原成 `always`）。
- **Kubernetes 扩展**：`scale`（写，normal，可撤销：撤销设回原副本数；1–1000，0 用 stop；成功后控制服务把记录的 `Replicas` 同步成新值，随计划的 `service.register` 送到主机代理登记）、`pods`、`related`（选中它的 Service 与指向这些 Service 的 Ingress）、`hpa`、`history`（ReplicaSet 或 ControllerRevision 的修订，新的在前）、`rollout.undo`（只限 Deployment，必须给出修订号，high/final：JSON patch 先 test UID 再替换 `/spec/template`，崩溃恢复按模板是否一致判断是否已生效）。面板 `kube.pods`、`kube.related`、`kube.hpa`、`kube.history`。
- **契约测试**：world `TestExtensionsMatchBackend` 检查后端 `docker.ObjectExtensions`、`kube.ObjectExtensions` 与契约里各自运行时的服务作用域扩展完全一致；`TestExtensionClasses` 检查每个生成操作的类别与确认方式、前缀通配与"final 必须独占计划"。

---

## 2. 单一策略入口（policy）

### 2.1 职责

对每个账号请求**恰好一次**回答"这个主体能不能对这个资源做这个操作，凭哪条规则，可见范围是什么"。只在控制服务做（`control/app/authz`），主机代理不认账号。角色的权限是一串规则，按**不可变版本**保存：每次修改追加一个版本并移动角色的生效指针。一个账号可以挂任意多个角色（表 `access_assignments`），权限取它们生效版本的并集；没有任何角色的账号只能做 `self` 类操作和本人资源上的 `owner-or-admin` 操作。

### 2.2 层与包

- 模型与规则：控制面 L1 `internal/control/domain/policy`（`Class`、`Subject`（账号名 + 角色列表 + 绑定主机账号）、`Request`、`Resource`、`Decision`、`Evaluate`（判定并返回逐步记录）；角色模型 `Role`、`Version`、`Rule`、`Canonical`、`Digest`、`MemberTemplate`、`CheckRules`）
- 求值器：控制面 L4.1 `internal/control/app/authz`（`Authorize`、`Explain`）：只在类别由角色规则决定（role-read、service-op）、主体不是 admin 且有角色时，在一个读事务里取所有角色的生效版本（`PolicyRepo.Current`）
- 角色管理：控制面 L4.1 `internal/control/app/policy`（`access.show`、`access.role.show/history/create/edit/reset/rollback/delete`）
- 调用点：控制面 L4.2 `internal/control/app/dispatch`（唯一）
- 权限事实：同包的 `AccessModule` 提供 `access.capabilities`（每个 op 在“不指定资源”下的判定）、`access.check`（成批 op + 资源）与 `access.explain`（带规则逐步记录）；三者都用 dispatcher 自己的 op 表、资源加载器（`Dispatcher.target`）和一次读事务的 `authz.Snapshot` 判定，没有第二条判定路径。每个 op 的目标声明在 `api.Ops`（`Spec.Resource = api.Target{Kind, Field}`），两边的装配都校验模块定义加载 `NoResource` 当且仅当目标种类为 `none`。
- 存储：`control/port.PolicyRepo`（ctl.db，表 `access_roles`、`access_role_versions`；版本只有插入与读取，没有修改或删除，只随自定义角色的删除级联删除）；角色分配 `access_assignments` 由 `control/port.IdentityRepo` 读写（`RolesOf`、`Assignments`、`Assign`、`Unassign`、`RoleHolders`），解析主体时与账号在同一个读事务里读出
- 主机代理：`internal/domain/access` 只留调用方、操作类别和授权证明（`Grant`）的类型；`app/dispatch.Decide` 只认 `local-root` 与 `control-service`，账号请求用控制服务带来的 `acting.grant`（见 daemon-spi 7.4）。

### 2.3 求值顺序

短路，默认拒绝：
1. op 不在内置类别表 → `builtin/deny`（启动自检保证不会发生）。
2. `Internal` → 拒绝（只由控制服务自己或本机 root 经内部通道发出，从不代账号）。
3. `Entry` → `builtin/entry`，Scope=public：入口在认出账号之前的表单（`identity.login`、`identity.logout`、`identity.oidc.discovery`/`jwks`/`token`），匿名也可以。
4. 没有登录的账号（主体账号名为空）→ 拒绝。
5. `Self` → `builtin/self`，Scope=own：只作用于调用者自己的操作（`identity.whoami`、`identity.totp.begin`/`confirm`、`identity.oidc.authorize`、`notify.list`/`count`、`access.explain`），任何已登录账号都可以，永远不能写进角色规则（`CheckRules` 拒绝，archtest `TestSelfOpsNeverInRoles`）。
6. 是否 admin：主体的角色里有内置角色 `admin`（root 在本机连接上固定为 `admin`）→ `builtin/admin`，Scope=full。角色是授权器在判断的读事务里从 ctl.db 读出的（见 2.4），求值器不看主机账号、用户组或 uid。
7. `OwnerOrAdmin`：Owner==User（或绑定的主机账号）→ `builtin/self`；否则拒绝。
8. 主体没有任何角色 → `no-role` 拒绝。
9. `RoleRead`：某个所持角色的生效版本里有一条规则**按名字**列出该 op → 允许，规则写 `role/<名字>@<版本>`，Scope 按资源取 own/public；否则拒绝。通配符从不覆盖公开读。
10. `AdminOnly` → 拒绝。
11. `ServiceOp`：对 `Resource.Service` **和** `Resource.Proposed`（两者都要满足）逐条匹配主体**所有**角色生效版本的规则（并集），规则按名字或 `service.*` 这类前缀通配符命中 op，选择器（名字、kind、`plain_only`）覆盖所有涉及的服务 → `role/<名字>@<版本>`。
12. 其余 → 拒绝（每一步的结论另带固定词 `ReasonCode`），Reason 写明缺什么（"requires admin"、"service not plain: has run_as grant"、"no rule of roles … covers …"、"no role of … lists …"）。

### 2.4 调用位置与"只一次"的保证

- 唯一调用：`control/app/dispatch` 的授权步骤（授权 → 审计 intent → 处理 → 审计 result，见总纲 §2.5）。
- 一个快照：`control/app/authz` 在一个读事务里读 `meta.authz_revision`、账号行（不存在或停用 → 拒绝）、账号的角色与这些角色的生效版本，结论带上该版本号（`Decision.Revision`）。会话和 OIDC 令牌只认账号名。
- 长连接：分发器在每条流式消息前比较当前 `authz_revision`，变了就重新判断，不再允许则以 `AIR-DENIED` 结束流。
- 主机代理的处理函数签名 `func(c *module.Call) (any, error)`，`module.Call.Grant` 是控制服务授权结论的证明；模块看不到角色，无从"再判一次"。需要按角色裁剪输出的读 op 只看 `c.Grant.Decision.Scope`。
- TOCTOU：账号请求先用 `state.target` 取事实（含修订号），带 `acting.grant.revision` 转发；写 handler 在 `journal.Scope.Begin` 的检查函数里比较 `Grant.Resource.Revision` 与当前修订号，不等 → `AIR-CONFLICT`（不重新授权，客户端重试会重新走一次授权）。
- 每个 op 的资源载入器在 `module.OpDef.Resource` 注册。
### 2.5 数据模型

- `access_roles(name, builtin, note, current_version, created_by, created_at)`：建库时插入内置行 `admin`（`current_version` 为 NULL，没有版本）与 `member`（`current_version=1`）；CHECK 约束保证只有 `admin` 没有生效版本。
- `access_role_versions(role, version, rules, digest, source, template_digest, created_by, created_at)`，主键 `(role, version)`，外键到 `access_roles`（自定义角色删除时级联）；`source` ∈ managed/edit/reset/rollback；触发器拒绝任何 UPDATE（版本不可变，`TestVersionsImmutable`）。`rules` 是规范化规则的 JSON（op 与选择器列表排序去重，规则按 JSON 排序去重），`digest` 是它的 sha256；`template_digest` 记下写入时 user 预置模板的摘要（自定义角色为空）。
- `access_assignments(account, role)`：主键 `(account, role)`，账号删除时级联，`role` 外键到 `access_roles`（还有人持有的角色删不掉）。
- 规则 `{ops, selector}`：op 只能是 role-read 或 service-op 类（`Class.Delegable`）；通配符只选 service-op；带选择器的规则不能列公开读（`AIR-INVALID`）；Self、Entry、AdminOnly、OwnerOrAdmin、Internal 一律 `AIR-INVALID`，库里伪造的这类规则也不生效（求值先看类别）。选择器按整串精确匹配名字和 kind，不接受模式字符和空串。
- 内置角色：`admin` 锁死（不能建、改、重置、回滚、删除，`AIR-INVALID`）；`member` 的预置模板 `policy.MemberTemplate` 是全部公开读的显式列表（archtest `TestMemberTemplateIsThePublicReads` 保证与操作表一致，`TestManagedTemplateDigestStable` 钉住摘要），可以 edit、reset（把预置模板发布为新版本）、rollback。不预置任何自定义角色。
- 预置默认变化：建库时 `access_template` 记下模板摘要（状态 `adopted`）；控制服务启动时 `policy.Module.CheckTemplate` 发现摘要不同 → 记一条 `pending` 提示（摘要、发现时的版本、reset 会增加和去掉的 op），给管理员发一条去重通知（键 `access.template.member:<摘要>`），写事件 `access.template_changed`；从不改变 member 的生效版本（`TestTemplateChangeNotifiesOnly`）。管理员 `access.template.dismiss` 忽略，或 `access role reset member` 在重置的同一事务里采用（`TestTemplateAdoptedByReset`）；决定后经 `Notifier.Resolve` 结束通知，决定已提交而通知未结束的，下次启动补上。
- 授权版本号 `meta.authz_revision`：触发器在角色创建删除、版本发布、分配增减、账号停用启用删除、绑定解绑的同一事务里加一；每个成功回复带上它（写操作带处理后的值）。
- 变更预览：角色写与分配增减的回复带 `change`（op × 选择器的新增与移除、受影响账号数）；带 `dry_run` 时只在读事务里算出它，不写库、不动版本号，审计 outcome 为 `dry-run`。改变权限的操作全是 admin-only，admin-only 进不了角色，因此没有提权路径。
- 写操作（一个请求一个 ctl.db 事务）：`create` = 角色行 + 第 1 版（source=edit）；`edit NAME --expect-version N --rules` 整版替换；`reset member --expect-version N`；`rollback NAME --to M --expect-version N` 追加 source=rollback 的新版本（内容复制第 M 版，历史不改写）；生效版本不是 N → `AIR-CONFLICT`，什么都不写。`delete` 只删没人持有的自定义角色（`AIR-CONFLICT`）。每个写在事务内与提交后各有崩溃点 `ctl.policy:before-commit` / `ctl.policy:after`。

### 2.6 依赖规则

- `control/domain/policy` 只 import 控制面领域与 `fault`；主机代理的 `domain/access` 不含求值规则。
- `control/app/authz` 只被 `control/app/dispatch` 使用；只通过 `control/port.PolicyRepo` 读角色的生效版本，不写任何东西，不做其它 I/O（数据在分派打开的同一个读事务里读入）。
- 授权不依赖请求 JSON：`policy` 只接受 `access.Request`。

### 2.7 验收标准

1. **权限矩阵测试**：(主体 ∈ {root, admin 角色账号, 自定义角色账号（测试夹具角色，如 deployer）, member 角色账号, 控制服务连接, 内部 reconciler}) × (全部 op) × (资源 ∈ {Plain 服务, 有 run_as 批准的服务, registered 服务, 自己的 key, 别人的 key}) 的期望结果写成一张 golden 表，任何变化必须改表。
2. archtest `policy-entry`：`control/app/authz` 之外出现 `.Evaluate(` 调用即失败；仓库里搜索不到 `authorize(`、`privileged(`、`IsAdmin(`（`IsAdmin` 只作为 `policy` 的未导出函数存在）。
3. 每个请求的控制服务审计恰好一条意图、一条结果，且 `rule` 字段非空（`TestEveryRequestAuditedTwice`，含拒绝、含 handler 出错）。
4. 角色规则不能越界：规则里写 `host_user.create`、`access.role.edit`、Self 类 op 或给公开读带选择器 → `access.role.edit`/`create` 返回 `AIR-INVALID`（`TestPolicyRuleValidation`、`TestSelfOpNeverPermitted`）。
5. 版本：过期的 `expect_version` → `AIR-CONFLICT`（`TestEditStaleVersionConflict`）；reset 把预置模板发布为新版本（`TestResetPublishesTemplateAsNewVersion`）；rollback 追加副本并前移指针（`TestRollbackMovesPointer`）；崩溃前后版本与指针全有或全无（`TestCR_CTLPolicyCrash`）。
6. `selector.plain_only=true` 时，自定义角色账号对有 run_as 批准的服务 `service.stop` → 拒绝，Reason 含 "not plain"。
7. create/update 用 Proposed 事实：自定义角色账号提交 `run.user=root` 的 create → 拒绝（即使当前资源不存在）。
8. TOCTOU：在授权后、Begin 前插入一次 revision 变更（测试钩子）→ `AIR-CONFLICT`，无副作用。
9. `access.explain --account <账号> <op> <resource>` 输出与真实授权的决定一致（属性测试随机抽样 1000 组）。

---

## 3. 监控模块（monitor）

### 3.1 职责

持续扫描专有目录 `/aircreach`：
- 把看到的东西分成**已登记**（被某个服务记录覆盖）和**未登记**两栏；
- 发现并报告**外部路径依赖**（服务用到的 `/aircreach/<kind>/<name>` 之外的路径）；
- **只报告，从不阻止、从不修改**（不 chmod、不删、不停进程）；
- 兼作**部署后健康检查**（`service.monitor.check NAME`）。
- **AirCreach 自己的目录从不成为发现**（`domain/monitor.OwnPath`：根下唯一的自有目录 `.airctl`，平台产出的备份也在其中）：分类时它是 System 栏；`UnitFindings` 不把指进这些目录的路径算作"指进根"（主机代理 `airctld.service` 与控制服务 unit 都从 `<root>/.airctl/bin/airctl-<release>` 启动）；`ListenerFindings` 不报告从这些目录运行的监听进程（控制服务及其监督的网关程序 `<root>/.airctl/programs/gateway`）；`ExternalDeps` 不把服务进程碰到的这些目录里的文件算作外部依赖。没有服务记录认领、又指进根的其他 unit 与监听仍照常报告（`TestMonitorIgnoresOwnTree`）。

### 3.2 方案选择：inotify 浅层监视 + 定时全量扫描（不用 fanotify）

| 维度 | inotify（选用） | fanotify |
|---|---|---|
| 要看的事件 | 我们需要的是"条目级"变化：分类目录下出现/消失/改名/改属主的服务目录、根下出现异常条目 | 适合"整个文件系统的内容访问审计" |
| 作用范围 | 只给 `/aircreach`、5 个分类目录、每个服务目录本身加 watch（深度 ≤ 2），watch 数 ≈ 服务数 + 6 | 能报告创建/删除/改名的模式要 `FAN_REPORT_DFID_NAME` + `FAN_MARK_FILESYSTEM`，标记的是**整个文件系统**（`/aircreach` 多半就在根分区），需要在用户态丢弃绝大多数无关事件 |
| 权限 | root 主机代理即可 | 需要 `CAP_SYS_ADMIN`，扩大主机代理沙箱 |
| 深层内容 | 不监视（node_modules 之类会耗尽 watch 上限）；交给定时全量扫描 | 也会被深层写入淹没 |
| 实现 | `golang.org/x/sys/unix.InotifyInit1/AddWatch`，无第三方依赖 | 同样无第三方库，但解析 FID/句柄更复杂 |

结论：实时性只需要到"条目级"，用 inotify 浅层监视（`IN_CREATE|IN_DELETE|IN_MOVED_FROM|IN_MOVED_TO|IN_ATTRIB|IN_DELETE_SELF|IN_MOVE_SELF`），收到事件后对**该条目**做一次增量扫描；深层内容（符号链接逃逸、权限、外部依赖）由**定时全量扫描**（默认 10 分钟，`service.monitor.scan` 可手动触发）覆盖。inotify 队列溢出（`IN_Q_OVERFLOW`）或 watch 上限不足时，自动触发一次全量扫描并发一条 warn 通知。

### 3.3 层与包

| 包 | 层 | 内容 |
|---|---|---|
| `internal/domain/monitor` | L1 | 条目分类（`Classify`）、外部依赖判定（`ExternalDeps`）、各类 finding（`EntryFindings`、`DepFindings`、`UnitFindings`、`ListenerFindings`、`PathFindings`、`UnregisteredFindings`）、去重（`Key`、`Dedupe`）、健康检查判定（`Judge`），纯函数 |
| `internal/spi` | SPI | `TreeWatcher`、`TreeScanner`、`Processes`、`UnitObserver`、`Observers`（按运行时读服务对象）；采集适配接口（可选，由各运行时后端实现）：`VitalsReporter`（状态词、重启数、主进程、在跑/期望的部件数）、`PathReporter`（挂载与 hostPath）、`Stats`（资源采样） |
| `internal/primitive/inotify`、`internal/primitive/dirwalk` | L0 | inotify 与目录遍历原语 |
| `internal/host/fswatch` | host | `TreeWatcher`（维护浅层 watch 集、目录改名重挂）与 `TreeScanner`（openat2 `RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV`，只 `readlinkat`，条目数/深度/时间预算） |
| `internal/host/proc` | host | `Processes`（`/proc/<pid>/{exe,cwd,fd,status,cgroup}`、`/proc/net/tcp{,6}`） |
| `internal/host/docker` | host | Docker 后端（Engine API）：观测里带容器的挂载（bind 与 volume 的源路径） |
| `internal/host/kube` | host | Kubernetes 后端（REST API）：观测里带副本、就绪数、镜像、Pod、HPA 与管理者 |
| `internal/app/module`（`Collect`） | 主机代理 L4.0 | 采集层门面：观测一个服务对象并经其运行时的采集适配器读出生命体征与路径；扫描、健康检查与 `state.collect` 只经它读对象 |
| `internal/app/monitor` | 主机代理 L4.1 | 扫描、`service.discovery.items`、`service.monitor.scan/check/observe`、后台循环 |
| `internal/app/observe` | 主机代理 L4.1 | `state.collect`（内部）：按服务名批量采集（生命体征，要求时附资源采样；单个服务失败只在其条目里报错） |
| `internal/control/domain/monitor` | 控制面 L1 | 时间序列三层的纯模型：采集（`Reading` → `Points`，CPU 由运行时速率或两次 CPU 时间算出）、配置与编排（`Collect`、`Limits`、`Due`）、查询与暴露（`Query`、`Shape`、`Fold`）与告警判定（`Alert`、`Evaluate`） |
| `internal/control/app/monitor` | 控制面 L4.1 | `monitor_findings` 与 `service.monitor.findings`；编排循环 `Run`（每 5 秒找到期的服务，按批调 `state.collect`，写 `monitor_points` 并按保留期裁剪，再评估告警）；查询层 `Query`（`service.monitor.query` 与告警评估共用）；`service.monitor.catalog`、`service.monitor.alerts` |
| `internal/control/app/discovery` | 控制面 L4.1 | Docker 自动发现：`service.discovery.pending/ignore/run`，后台轮次经内部操作 `service.discovery.sync`；ctl.db `discovery_*` |

### 3.4 关键接口

```go
// internal/domain/monitor
type Category string // registered | external | system（.airctl）| ignored（分类目录本身）
type Item struct {
	Path, Kind, Name string
	Category         Category
	Service          string // 已登记时的服务
	UID, GID, Mode   uint32
	IsDir            bool
}
type DepSource string // process.exe | process.cwd | process.fd | runtime.mount | spec
type ExternalDep struct {
	Item, Path string
	Source     DepSource
	Detail     string // "ExecStart"、"fd 7"、"bind /var/lib/x"；不含文件内容
	Declared   bool   // 在服务的 Monitor.ExternalDeps 里声明过
}
type FindingKind string // external | external_dep | symlink_escape | world_writable | owner_mismatch | path_missing | unit_outside_registry
type Finding struct {
	Kind              FindingKind
	Subject, Detail   string
	Severity          string // info|warn
	Declared          bool
	Key               string // sha256(kind|subject|规范化 detail)
}
func Classify(items []Item, services []machine.Service, root string) []Item
func ExternalDeps(item Item, observed []ObservedPath, spec *machine.Service) []ExternalDep // SystemAllow 里的路径从不报告
func Judge(in CheckInput) CheckResult // pass|warn|fail，逐项 CheckItem

// internal/spi
type TreeWatcher interface {
	Watch(ctx context.Context, root string, depth int) (<-chan TreeEvent, error) // Op: create|delete|move|attrib|overflow
}
type TreeScanner interface {
	Items(ctx context.Context, root string, expand []string) ([]TreeItem, error)
	Walk(ctx context.Context, dir string, l ScanLimits, exclude []string, fn func(Entry) error) (complete bool, err error)
	Lstat(p string) (Entry, error)
}
type ScanLimits struct{ MaxDepth, MaxEntries int; Budget time.Duration } // 默认 8、200000、60s
type Processes interface {
	Process(pid uint32) (ProcessInfo, error)
	Listeners() ([]Listener, error)
	All() ([]ProcessInfo, error)
	Paths(pid uint32) ([]ProcessPath, error) // exe、cwd、fd 目标（只 readlink，不打开）
}
type Observers interface{ Observer(kind RuntimeKind) (Observer, error) } // Observer: Kind、Observe(Ref)
```

`app/monitor.Module` 的依赖：`Store port.UnitOfWork[Repo]`（`fs_items`、`fs_scans`）、`Services`（主机代理的服务登记，`app/registry`）、`Watcher`、`Scanner`、`Procs`、`Observers spi.Observers`（Docker 服务的挂载读 inspect）、`Units spi.UnitObserver`；`Every` 是全量扫描周期（`DefaultEvery` 10 分钟），`Debounce` 合并树事件后的增量扫描。`Run` 是后台循环：inotify 事件 → 增量扫描；定时全量扫描；每次扫描结束发 `monitor.scanned`。扫描不完整或 inotify 溢出时经 `module.Notifier` 发主题为 `monitor.scan_incomplete` / `monitor.queue_overflowed` 的草稿（成为 `notify.drafted` 事件，由控制服务收件箱接收）。

未登记的判定来源（全部只读）：

1. `/aircreach/<kind>/<name>` 不被任何登记服务的服务目录或 `Monitor.Paths` 覆盖；
2. `/aircreach` 根下除分类目录、`.airctl` 外的条目；
3. systemd unit（`spi.UnitObserver`）的 `ExecStart`/`WorkingDirectory`/`FragmentPath` 落在 `/aircreach` 下但没有对应服务 → `unit_outside_registry`；
4. 监听端口的进程 exe/cwd 落在 `/aircreach` 下但没有对应服务。

### 3.5 数据模型

主机代理（airctl.db）：`fs_items`、`fs_scans`（机器事实：条目与扫描记录）。每次扫描完成后，主机代理把这次扫描去重后的全部 finding 作为发件箱事件 `monitor.scanned`（`api.FsScanned`：mode、complete、started_at、resolve_before、findings）发给控制服务；完整的全量扫描带 `resolve_before` = 上一次完整全量扫描的开始时间。报告因崩溃丢失时由下一次扫描补上（finding 是快照）。

控制服务（ctl.db）：`monitor_findings` 由 `control/app/monitor` 持有，它是 `monitor.scanned` 的 feed 处理器。finding 用去重键 upsert：同键持续存在只更新 `last_seen`（取扫描自己的时间，所以重放写出同样的值）；`resolve_before` 之前就不再出现的写 `resolved_at`（即连续两次完整全量扫描都没看到）。新的警告级 finding（首次出现或 resolved 后复现）→ 先通知（topic `monitor.<kind>`，受众 admins，事件键 = 事件键 + finding 键，重放不重复通知），再写库，最后发控制服务事件 `monitor.finding_raised`。崩溃点 `ctl.monitor:before`（通知后、写库前）与 `ctl.monitor:after`（写库后、事件保存前），见 `TestCR_CTLMonitorCrash`。`service.monitor.findings`（AdminOnly）在控制服务。

**时间序列三层**（控制服务，ctl.db `monitor_points(service_id, metric, at, value)`）：

1. **采集层**：每个运行时的后端就是它的采集适配器——systemd（ActiveState/SubState、NRestarts、MainPID）、Docker 容器（状态/健康、RestartCount）、Compose（在跑成员/全部成员、成员重启之和）、Kubernetes（就绪/副本、Pod 重启之和）实现 `spi.VitalsReporter`；资源采样走 `spi.Stats`，路径走 `spi.PathReporter`。主机代理只经 `module.Collect` 读对象，没有按运行时的分支；控制服务经内部操作 `state.collect` 取。
2. **配置与编排层**：页面按服务配置采集对象（服务 monitor 配置的 collect 开关）、频率（`interval_seconds`）、指标（`service.monitor.catalog` 列出：cpu、memory、pids、io_read、io_write、net_rx、net_tx、restarts、up、running）、保留天数与告警规则（alerts：指标、`>`/`<`、阈值、持续秒数），随 `service.create/update` 的 `monitor` 写进服务记录并校验；系统设置 `monitor.collect.default_interval_seconds`、`monitor.collect.min_interval_seconds`、`monitor.collect.retention_days` 给出默认值与下限。编排循环按 `dm.Due` 调度，只在有采样类指标时要采样。
3. **查询与暴露层**：`Query` 是唯一的读法——`service.monitor.query`（指标、区间、步长、聚合 avg/max/min/last/rate，每条序列至多 2000 点）给页面，告警评估用同一个 `Query` 读窗口后 `dm.Evaluate`：开始触发时通知管理员一次（topic `monitor.alert`，去重键 `monitor:alert:<服务ID>:<规则>`），停止或规则被删时 resolve；`service.monitor.alerts` 列出正在触发的规则。

### 3.6 依赖规则

- `app/monitor` 只读：archtest `read-only` 规则禁止它引用任何会改主机的 SPI 接口（`spi.Backend`、`spi.Backends`、`spi.Files`、`spi.Accounts`、`spi.Dropped`、`spi.KeyGen`、`spi.Creds`、`spi.Sshd`、`spi.UnitFiles`、`spi.UnitControl`、`spi.TransientRunner`、`spi.Units`、`spi.UserAdmin`、`spi.GroupAdmin`、`spi.Sudoers`）；它只写自己的 `fs_items`、`fs_scans`。
- 扫描永不跟随符号链接，不跨挂载点，不读文件内容（只 stat/readlink）。
- `/aircreach/.airctl` 只列为 `system`，不进入。

### 3.7 验收标准

1. 在测试根里建 `services/a`（已登记）、`services/b`（未登记）、根下 `stray.txt` → `service.discovery.items` 里 `services/a` 归 `service`，`services/b` 归 `unregistered`；根下非服务根的条目只合成一条 `layout` 提示（info），不逐条报告。
2. 新建 `services/c` 后 ≤ 2s 内出现在未登记栏（inotify 路径）；把 inotify 关掉（假 watcher 只发 overflow）后，下一次全量扫描能发现它。
3. `services/a/link -> /etc/shadow` → `symlink_escape` finding；扫描过程中 `/etc/shadow` 从未被 open（假文件系统计数）。
4. 测试进程 cwd 在 `services/a`，打开 `/srv/data/x` → `external_dep`（subject `services/a -> /srv/data/x`，source=process.fd；锚点只用于归属，不豁免依赖）；在 `Monitor.ExternalDeps` 声明 `/srv/data` 后该依赖标 `declared=true` 且不再产生 warn。
5. **只报告不阻止**：整套测试中监控模块对假 `Files/Backend/Accounts` 的写调用次数 = 0；未登记服务照常运行，`service.*` op 对它无任何拦截。
6. `service.monitor.check NAME`：服务 active 且 10s 窗口内 NRestarts 未变、端口在听 → pass，退出码 0；端口未听 → fail，退出码 2；仅有未声明外部依赖 → warn，退出码 1。`[harness]` 跑一次真实服务。
7. 预算：20 万条目的合成树上全量扫描 ≤ 60s 或标记 `complete=false` 并通知，不阻塞 API（扫描在独立 goroutine，读事务不跨扫描）。
8. 同一 finding 连续扫描 10 次只产生 1 条通知。


### 3.8 服务根、扫描范围与自动发现

- **服务根**（`domain/layout.ServiceRoot`，主机代理 `app/layout` 持有并实现 `port.RootCatalog`，经 `state.roots` 交给控制服务；默认根就是标了 `default` 的那个，不另带 `default_home`）：两个独立标记——`default`（新服务不写 home 时落到哪个根；恰好一个，必须是 managed，可切换）与 `builtin`（安装时建的根，受保护：不能删除、不能改路径、不能变成 watch；只由主机代理带过来，客户端不能设）。全新安装只有 `services`（`<root>/services`，pattern `{service}`，managed，default + builtin，默认监控）；初始根表 `layout.DefaultRoots` 与内建根名 `layout.BuiltinRoot` 只有 `app/layout` 与 `app/install` 可以引用（archtest `root-bootstrap`），其它代码只读已配置的根（`layout.Catalog`）。其余根是管理员用 `service.discovery.config.set` 自建的：managed 根可以放在安装根之下的任意路径（不再要求 `<root>/<name>`，特权建目录仍限在 AirCreach 树内），watch 根只扫描；pattern 可带一到两级 `{group}`。服务目录只由 `ServiceRoot.Dir`（主机代理 `Catalog.ServiceDir`，控制服务 `service.Roots.Dir`）算出：控制服务在登记步骤带上 `dir`，主机代理按自己的根表核对，不一致即 `AIR-SAFETY-CHECK`。卸载只清理内建根。没有 ServiceKinds、没有 `kind` 字段与别名、没有额外扫描目录。
- **固定布局与可变配置分开**：`state.host` 只答主机代理运行期间不变的布局（安装根、ops 身份、凭据启动器、备份与秘密目录、自身 unit、证书落位根），控制服务 `server.Daemon.Host` 读一次后保留；服务根是管理员随时改的配置（`service.discovery.config.set`：新增、改、删、设为默认），只经 `state.roots` 读，`server.Daemon.Roots` 从不缓存。控制服务的用例按请求取一次快照：`control/app/service` 的 `layout`（固定布局 + 本次读到的 `svc.Roots`，建服务、收编、登记、目录计算、展示都从它来；只要 ops 身份的用例走 `ops`，不读根），`control/app/discovery` 每轮发现现读 `state.roots`。因此改根或切换默认根后无需重启 `airctl.service`，下一次请求立即按新根生效（`testkit/world` `TestServiceRootsLiveWithoutRestart`）。
- **运行时对象的唯一写法**（`internal/runtimes` object.go，L0 叶子，两个平面、契约与客户端共用；`api.RuntimeRef.Key/Object/Label`、`api.DockerRef.Key`、`api.KubeRef.Label` 是它在线上类型上的方法）：键是运行时内的写法——systemd unit 名、`container/<名字>`、`compose/<项目>`、`<namespace>/<kind>/<name>`（Docker 两种键也就是发现的忽略名单与认领用的键，`runtimes.ParseDockerKey` 是唯一解析）；对象名带上运行时：`systemd:<unit>`、`docker:container/<名字>`、`docker:compose/<项目>`、`kube:<namespace>/<kind>/<name>`，CLI `service list` 与 `service candidates` 的 OBJECT 列就是它。其它地方不手拼对象写法；控制服务判断“是不是同一个对象”的 `refKey` 只在 kube 上改用 UID（同名重建的 workload 是另一个对象）。
- **运行时描述表**（L0 `internal/runtimes`，`api.Runtimes` 原样导出，契约 `runtimes` 与 `RuntimeKind`）：每个运行时的种类、有无 enabled 状态、能否是 plain、哪些 origin 要服务目录、有无程序文件。主机领域、控制领域、策略、CLI 都从这里取运行时常量与规则，不再各写一份；控制领域的 `service.RuntimeTraits` 按运行时给出校验、规范化、身份、登记目录与程序路径（测试保证每个运行时都有完整 traits）；SPI 保留自己的 `spi.RuntimeKind`，由测试对齐描述表。
- **运行时报告路径**（可选 `spi.PathReporter`：`ObservedPaths(Observation)`）：Docker 后端报告容器与 compose 每个成员的 bind/volume 挂载，kube 后端报告 pod 模板的 hostPath 卷；监控对实现了它的观察器统一取路径（来源 `runtime.mount`），不再按运行时特判。compose 成员带 `mounts` 与 `restart_count`，健康检查的重启数是成员之和。
- **扫描范围**（`domain/discovery.Scope`）：发现是平台全局的，不受服务根约束；扫描按 root/runtime/path 定范围。`service.monitor.scan` 不带参数只扫 managed 根；`roots` 点名任意模式的根，`runtimes` 只列这些运行时的对象，`path` 只看某目录这一线上的根与条目；`all` 扫全部（后台定时扫描就是它）。只有 `all` 是 `full` 模式，其余记为 `scoped`：范围扫描不标记条目消失、不解决发现项（只有连续两次完整的全量扫描缺席才解决）。CLI：`--all`、`--root`、`--runtime`、`--path`。
- **统一归属**（`domain/discovery.Resolve`，R1–R8）：根下每个条目按序归属——服务目录 → 服务声明的路径或派生锚点（Docker 绑定目录、compose 工作目录；多对一允许）→ 未登记的运行时对象（compose 项目整体认领成员与其锚点，拆分的项目按成员认领）→ 分组目录 → 忽略模式 → `unregistered`。根之外的条目只合成一条 `layout` 提示。
- **对象独占**（L0 纯原语 `internal/primitive/membership`，`membership.Judge`）：一个 compose 项目或独立容器只属于一个服务——R6 claimed（服务点名对象，或点名容器所在项目）、R7 member（未认领项目的成员不是独立单元）、R8 split（成员被单独认领时项目既不拆分也不整体登记）、其余为 free。主机的归属（`domain/discovery.ResolveObjects`）与控制面的自动登记（`control/domain/discovery.Resolve`）共用这一份规则，收养与登记（`control/app/service.Adopter`）经 `control/domain/discovery.Judge` 用的也是它。
- **自动发现**（`control/app/discovery`，控制面 L4.1；纯核心 `control/domain/discovery`）：自动登记管线，单向三段：
  1. 发现：每个来源（`Source`：声明名称、运行时、列举周期、策略——稳定窗口与忽略规则）按自己的周期列出候选；循环每 5 秒看一次哪个来源到期，未到期的来源沿用上次的列举。Docker/Compose 是第一个来源（读 `state.candidates`，含是否列出成功），设置 `discovery.docker.cadence_seconds`（默认 30）、`discovery.docker.mode`、`discovery.docker.stable_seconds`、`discovery.docker.exclude_names`、`discovery.docker.include_stopped`、`discovery.docker.gc_grace_minutes`。
  2. 解析（`control/domain/discovery.Resolve`，纯）：多个来源列到同一键时按来源顺序去重；按对象独占规则判定；按锚点映射到所在服务根（pending 项的 `roots`，只用于定位，不限制发现）；按来源策略与忽略表（`service.discovery.ignore`）过滤；剩下的就是未登记对象。模式 `auto`（默认，稳定后登记）/`suggest`（只列在 `service.discovery.pending`）/`off`（不登记、不刷新、不回收）。只有某运行时本轮列出成功，才判断它的登记对象是否消失。
  3. 存储：只写终态（`Resolution.Finals`）——簿记（首次可见、缺席起点）与每一步内部请求 `service.discovery.sync`（主体 `system:discovery`，reason `auto-discover`），与普通请求走同一条授权、审计、plan 路径：
     - register：建 `origin=registered, auto=true` 的记录，监控关闭（管理员打开后才检查行为）；
     - refresh：容器被重建时跟随新 ID 与锚点（带 revision，非 managed）；
     - collect：只对 `auto && !pinned` 的登记记录，且 Docker 本轮列出成功、对象缺席超过 `gc_grace_minutes` 才删除记录（不动容器）。
- **接管**：管理员以发现时的服务名 `service.adopt` 即接管（origin 变 adopted、`pinned=true`），此后发现不再刷新或回收；用其它名字收养会被 `AIR-CONFLICT` 拒绝并提示用原名。
- **持久化**（ctl.db）：`discovery_ignored`、`discovery_seen`（首次可见，稳定窗口跨重启）、`discovery_missing`（缺席起点，宽限期跨重启）。
- 验收（world 测试）：`TestDockerDiscoveryRegistersFollowsAndCollects`、`TestDockerDiscoveryKeepsWhileEngineDown`、`TestDockerDiscoveryModesAndIgnore`、`TestDockerDiscoveryTakeover`、`TestDockerDiscoveryProjectExclusive`、`TestMonitorScopedScan`；纯逻辑见 `internal/primitive/membership`、 `internal/domain/discovery`、`internal/control/domain/discovery` 的单元测试。

---

## 4. reconcile（控制服务）

### 4.1 职责

reconcile 是控制服务的模块（`internal/control/app/reconcile`，纯规则在 `internal/control/domain/reconcile`）。它比较期望状态（服务记录：期望运行态、策略、契约渲染出的 ExecStart、运行身份、已安装产物摘要、监控范围）与主机代理报告的机器事实（内部通道只读 `state.service`：unit 运行态、进程身份、端口、产物摘要），产出漂移；按服务的 `Desired.Policy` 决定每项漂移能否纠正：`report`（默认，只报告）、`apply`（管理员审阅绑定观测指纹的计划后执行）、`auto`（控制服务自动执行低风险 start/enable，**显式选择**且仅限 Plain 的 managed 服务）。主机代理没有 reconcile：它只报告机器事实、执行 plan。

### 4.2 规则

- `Diff(Target, Observed) []Drift`、`Drift{Field, Expected, Actual, Action, Risk, Permit, Blocked}`；
- 动作集合 start/stop/enable/disable 可执行，reinstall/investigate 只提示；
- 任一高风险漂移阻止 start/enable（"不为说不清来历的 unit 背书"）；
- `Fingerprint(Target, Observed)`：计划只在指纹仍匹配时可 apply；计划带 `ID` 和过期时间（15 分钟），只给能 apply 的主体（Scope full），存在控制服务内存里，重启即失效；
- op：`reconcile.plan`、`reconcile.status`（role-read）、`reconcile.apply`（service-op，确认档 standard）。

### 4.3 数据来源与端口

| 端口 | 实现 |
|---|---|
| `Services`：服务记录 → `control/domain/reconcile` 的目标与策略事实 | `RecordServices`：读服务模块的记录（`ServiceList`、`ServiceShow`，ctl.db），给出已安装产物摘要、渲染出的 ExecStart、运行身份与策略事实 |
| `Machine`：机器事实 | 内部通道只读 `state.service` |
| `Plans`：纠正 | `control/app/machine.Planner` 发 plan（`service.enable/disable/start/stop`） |
| `Settings`、`Notifier`、`Events` | 运行时设置、收件箱、控制服务业务事件 |

`TargetFrom(Record)`：已安装的 managed/adopted 服务（Rendered）比对产物摘要、ExecStart 与运行身份；registered 只比对它声明的身份。运行态按相位比较（running 即在运行）。容器与工作负载：同名下换成了别的对象（`replaced`）为 `container.id`/`workload.id` 高风险 investigate；容器重启策略与记录不符为 `restart_policy` 中风险 investigate；在运行的工作负载副本数与记录不符（手工、HPA 或 GitOps 改的）为 `replicas` 中风险 investigate；期望 running 时 failed → start（中）、stopped → start（低）、degraded → 看健康、paused 等 → investigate；期望 stopped 而在运行 → stop（中）。registered 的容器动作仍只报告。

### 4.4 触发与节奏

- **事件触发**：两路，互不依赖。① 主机代理事件：控制服务的事件读取（`control/app/feed`）把 `reconcile.TriggerKinds`（`unit.state_changed`、`unit.job_finished`、`unit.files_changed`、`managed_file.drifted`、`plan.applied`）交给 reconcile。② 控制服务自己的业务事件：服务模块在业务变更提交后发布 `service.*`（`reconcile.BusinessKinds`：created/updated/deleted/desired_set/installed/uninstalled/registered/adopted/started/stopped/restarted/enabled/disabled/backed_up/redelivered/run_as_*/sandbox_*），装配层（`control/app/wiring`，L4.3 组合根）用 `events.Log.Subscribe(reconcile.BusinessKinds, rec.Trigger)` 订阅；服务模块不引用 reconcile，reconcile 不引用服务模块，events 也不引用 reconcile。订阅回调在追加成功后调用，进程崩溃时丢失的那一次由 reconcile 的定时兜底核对补上。触发名不手写：发布和订阅引用同一组常量 `internal/api/events.go`；`archtest` 的 `TestReconcileTriggersArePublished` 检查 TriggerKinds 每个都由主机代理发布、BusinessKinds 每个都由控制服务（`internal/control/app`）发布。处理器只做"请求一次核对"（合并、250ms 去抖），重复触发不改变任何东西，每种都有回放用例。
- **密钥轮换的重投递**：rotate 只在自己的那个写事务里写待重投递记录，提交后唤醒服务模块的重投递循环（`Wake`，不阻塞、不发请求）；循环（`service.Module.Run`，控制服务启动的后台 goroutine）在被唤醒、上一次运行留下的请求全部结算完（Settle 结束时唤醒）以及每 5 分钟兜底时逐项处理（同在控制服务，不经事件 feed）。不允许在一个请求里分派另一个请求：`Dispatch` 发现上下文里已有请求就以 AIR-INTERNAL 拒绝，不写审计、不进处理函数（`TestNestedDispatchRefused`）。对每条待重投递记录，内部主体 `system:secret-rotation` 经 `Dispatch` 发一个 `service.redeliver {service, secret}` 请求（`reason_code` `secret-rotated`，请求号每次新取，理由同自动纠正：处理函数从记录和重新渲染的 drop-in 判断，已在当前版本只删记录，重放不会重复投递）。处理函数对引用该密钥、已安装且批准仍有效的服务发一个计划（unit.dropin.apply（expect = 当前 drop-in 摘要）→ 运行中则 restart），已在当前版本的服务跳过（幂等）。队列项带要投递的版本（`secret_redeliveries.version`）：投递前又轮换一次只把版本抬高，投递成功只删除仍是该版本的项，所以中间的轮换不会被吞掉。结果对前端和 CLI 可见：每次投递成功发 feed 事件 `service.redelivered`（subject 服务名，data `secret <名> version <n>`），每次失败在请求结束后由循环发 `service.redelivery_failed`（data 再加错误码），并经通知模块告诉管理员（去重键 `secret-redeliver-failed:<服务>:<secret>:<版本>`，同一服务同一版本只通知一次）。轮换和重投递不是原子的：重投递失败或未发生时，绑定记录的已投递版本不变（prune 保留该版本），reconcile 用"记录现在渲染出的摘要 ≠ 已安装摘要"报告 `unit.render` 漂移（动作 reinstall），直到重投递或重新 install。
- **兜底核对**：运行时设置 `reconcile.fallback_seconds`（默认 600，范围 60..86400，`setting system set` 改，下一次等待即生效），只兜住没有事件报告的变化。主机代理的 owned 扫描固定 10 分钟，与 reconcile 无关。

### 4.5 一次核对

1. 列出要核对的服务（已安装的 managed/adopted 与 registered），一次 `state.service` 取机器事实，算漂移；
2. 同一事务写 ctl.db `reconcile_drift`（每服务一行：指纹、漂移 JSON、since、checked_at、观测到的运行相位 phase 与它开始的时间 phase_since），删掉不再核对的服务；
3. 相位与上一轮不同（不含首次看到）发 `service.phase_changed`（data `{"phase","previous"}`）；`ServiceInfo.changed_at` 取记录的 updated_at 与 phase_since 中较晚者；
4. 指纹变化才发 `service.drifted / service.converged` 业务事件（source=ctl）和管理员通知（去重键按服务）；
5. auto 档的动作经频率预算（每服务 10 分钟内 3 次，超出发 `service.correction_suppressed`）后执行。

### 4.6 纠正与审计

- 一次请求的所有纠正合成**一个 plan**，在请求自己的幂等键（`ctl:<request id>`）下发出，主机代理整组执行或整组回滚；提交后经 `state.service` 复核，未收敛只报 `service.correction_failed`（plan 已提交，不再回滚），收敛则发 `service.corrected`。
- 自动纠正是一个完整的请求：内部主体 `system:reconcile` 经 `Dispatch` 发 `reconcile.correct {service, actions}`，和普通请求走同一条授权、审计、plan 路径。审计 intent 的 actor 是这个主体、via `internal`、规则 `internal:system:reconcile`、`reason_code` `auto-correct`、理由带 `(service <名>)`；result 的 `exec_seq` 是主机代理审计里该 plan.apply 请求那条记录的 seq。处理函数重新观测这个服务，`actions` 必须仍然等于 auto 策略此刻允许的纠正，否则 AIR-CONFLICT（核对与请求之间状态变了，下一轮再判断）。请求号每次新取：纠正由新的观测决定，已收敛就不再发；固定请求号会让回滚或未收敛的那次纠正永远占着键、不能重试。控制服务在两条审计之间停止时，重启后由 Settle 经 `plan.query` 补写（未发出或回滚 → AIR-INTERRUPTED；已提交 → ok 带 exec_seq）。

### 4.7 健康视图

偏差数只由控制服务的 `reconcile.status`（`drifted`）提供；主机代理的 `system.health` 与服务查询不带漂移。

### 4.8 依赖规则

- `control/domain/reconcile` 纯函数，不 import 主机代理任何包；
- `control/app/reconcile` 只经端口取记录和机器事实、只经 plan 改机器；不改 spec、不重装 unit、不碰 registered 服务；不处理 `depends_on`。

### 4.9 验收标准

1. `control/domain/reconcile` 单测（Diff 矩阵、指纹、TargetFrom）通过。
2. `report` 服务：外部 stop 后出现 `state` 漂移、一条事件与一条通知，不纠正；漂移不变时重复核对不再产生事件。
3. `auto` + Plain：外部 stop/disable → 由事件触发的核对自动 start/enable；授权审计有 `reconcile.correct` 的 intent/result，result 的 exec_seq 指向主机代理审计里的 `plan.apply`。`[harness]`
4. 非 Plain 或有高风险漂移：auto 不执行（start/enable 项 `blocked`）。
5. `reconcile.apply` 时观测已变（指纹不符）→ `AIR-CONFLICT`，无副作用。
6. 自动纠正途中控制服务在 `ctl.plan:before/after` 被 kill → Settle 补写（interrupted / ok 带 exec_seq），重启后的核对使服务收敛（崩溃套件）。

---

## 5. 密钥（secret）

### 5.1 职责

- ctl.db 只存 `secret://<name>` 引用和元数据，**永不**存明文；
- 真值由主机代理用 systemd-creds 加密后单独落盘（`<root>/.airctl/secrets/services/<name>/<v>.cred`）；
- 服务通过 systemd `LoadCredentialEncrypted=` 拿到明文（systemd 启动服务时解密到服务私有的 `$CREDENTIALS_DIRECTORY`）；
- 秘密**永不**出现在 unit 文件、审计、API 响应、事件、通知、journal 计划、日志里；
- 轮换（rotate）是一等操作，轮换后的重投递见 §4.4。

### 5.2 层与包

| 包 | 层 |
|---|---|
| `internal/secretref` | L0（两面共用）：引用语法、名称校验、版本路径 |
| `internal/control/domain/secret` | 控制面 L1：备注的边界 |
| `internal/control/app/secret` | 控制面 L4.1：元数据、版本、绑定与重投递队列（ctl.db `secrets`、`secret_versions`、`secret_bindings`、`secret_redeliveries`） |
| `internal/app/plan`（`Secrets` 执行器：`secret.version.seal`、`secret.version.remove`） | 主机代理 L4.1 |
| `internal/spi`（`Creds`）、`internal/host/creds` | SPI / host：经 `execx` 调 `systemd-creds encrypt`，固定 argv，明文只走 stdin |
| `cmd/airctl` 的隐藏命令 `__credexec` | 读 `$CREDENTIALS_DIRECTORY/<name>`，按 `env:`/`arg:` 注入后 `execve` 目标（无 shell） |

### 5.3 关键接口

```go
// internal/secretref
type Ref struct{ Name string } // secret://<name>，例如 komari-agent/token
func Parse(s string) (Ref, error)
func ValidName(name string) error
func VersionPath(stateDir string, r Ref, v int) string // <root>/.airctl/secrets/services/<name>/<v>.cred

// internal/spi
type Creds interface {
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	Check(ctx context.Context, ciphertext []byte) error  // 证明能解密，不返回值
	Open(ctx context.Context, ciphertext []byte) ([]byte, error) // 只有 app/linkca 调用（archtest creds-open）
	KeyMode() string
}

// internal/control/port
type SecretRepo interface {
	GetSecret(name string) (SecretMeta, error)
	ListSecrets() ([]SecretMeta, error)
	PutSecret(m SecretMeta, expect int64) error
	DeleteSecret(name string, expect int64) error
	PutVersion(v SecretVersion) error
	ListVersions(name string) ([]SecretVersion, error)
	Bindings(name string) ([]SecretBinding, error) // 服务、凭据名、已投递版本
	PutRedelivery(r Redelivery) error
	DeleteRedelivery(r Redelivery) error
	// …
}

// internal/api
// Sensitive op 的参数：字段带 audit:"keep"/audit:"drop"，tools/redactgen 生成投影；审计哈希、journal、日志只用 api.Document 的结果
```

### 5.4 流程

op 全部是 admin-only：`secret.set`、`secret.rotate`（写，standard，Sensitive）、`secret.list`、`secret.show`（读，只有元数据）、`secret.delete`、`secret.prune`（写，critical）。

**设置（`secret.set`）**：CLI 从 TTY 无回显读取（或 `--from-stdin`）；审计哈希按 `Redacted()` 求；控制服务发一个 `secret.version.seal` 步骤（版本 1，值内联在 plan 里），plan 提交后写 `secrets`、`secret_versions` 并发 `secret.set` 事件。主机代理写 journal 与审计前由 `Plan.Redacted` 去掉值。

**绑定**：服务契约的 `Credentials[i].Ref` 写 `secret://…`；install 时服务模块读当前版本，用 `secretref.VersionPath` 推出路径渲染 `LoadCredentialEncrypted=`，并把每个凭据投递的版本记进 `secret_bindings`。引用不存在的 secret 在 install 时 `AIR-NOT-FOUND`。

**`env:`/`arg:` 交付**：渲染为 `ExecStart=<airctl> __credexec --env KOMARI_TOKEN=token -- <argv…>`，明文只在被启动进程的内存里。

**轮换（`secret.rotate`）**：CAS 写元数据，旧的 active 版本标 retiring，新版本 active，发 seal 步骤；同一事务里给每个绑定服务写一条待重投递记录（`secret_redeliveries`），提交后由服务模块的重投递循环逐条作为独立请求投递。重投递失败不算轮换失败：旧版本保持投递，prune 保留它。

**清理（`secret.prune`）**：只删没有任何绑定还记录为已投递的 retiring 版本；只剩在用版本时 `AIR-CONFLICT`。主机代理底线：被任何 unit drop-in 引用的版本文件拒绝删除。删除前密文存进 journal 备份，可回滚。

**删除（`secret.delete`）**：有绑定服务则 `AIR-CONFLICT`；否则每个未 retired 的版本发一个 `secret.version.remove` 步骤，提交后删记录。

### 5.5 komari-agent 改造（部署时手动步骤，见 `docs/operations/manual-migration.md`）

1. 新建系统账号：`airctl host-user create komari-agent --kind system`。
2. 在 komari 面板里为该节点生成新 token，旧 token 作废。
3. `airctl secret set komari-agent/token`（TTY 输入新 token）。
4. `service create komari-agent --run-user komari-agent --run-group komari-agent --exec … --credential token=secret://komari-agent/token,deliver=<env:…|arg:…>`；`service run-as grant`（非 ops 身份需要批准）；`service install`。
5. 销毁旧材料：确认 `/etc/systemd`、`/aircreach/.airctl`、journald 输出里找不到旧 token。
6. `monitor check komari-agent` 通过。

### 5.6 依赖规则

- 加密只在主机代理：`spi.Creds.Encrypt` 的调用方是 `app/plan` 的执行器（secret 版本、`cred.seal`、站点私钥）和 `app/linkca`；`Open` 只给 `app/linkca`。控制服务没有任何 `spi` 接口。
- `host/creds` 经 `execx` 调用 systemd-creds，argv 固定，明文写 stdin，环境变量白名单为空。
- 任何 API 结果类型不得有名为 `Value`/`Plaintext`/`Token` 的字段（`api` 包反射测试）。

### 5.7 验收标准

1. **秘密不出现扫描**：用随机 32 字节高熵测试值跑 set → bind → install → rotate → uninstall → delete 全流程，之后在以下位置做字节级搜索都找不到该值（也找不到其 base64/hex）：`airctl.db`（含 WAL）、`.airctl/{data,secrets,backups,tmp}` 下除 `.cred` 外的全部文件、`/etc/systemd/system/*`、主机代理 journald 输出、审计表、事件表、通知表、全部 API 响应、崩溃套件留下的 journal 计划。`[harness]`
2. `.cred` 文件：0600 root，目录 0700；`systemd-creds decrypt` 能还原；服务内 `$CREDENTIALS_DIRECTORY/token` 内容等于测试值，服务以外的用户读不到。`[harness]`
3. 审计 `request_sha256` 对同一请求、不同秘密值相同（证明哈希不含明文）。
4. `services.spec` 写入含明文的 `env` 秘密 → `AIR-SAFETY-CHECK`；直接改库塞入明文后主机代理启动自检报错并拒绝启动该服务的任何写 op。
5. 轮换崩溃套件：每个 journal 状态点 kill -9，恢复后要么全在旧版本、要么全在新版本，服务 active。
6. 孤儿清扫：在 `Begin` 之前注入崩溃（测试钩子先写 staging 文件）→ 重启后 staging 被清空，并记一条事件。
7. `secret.list` 只返回元数据（名字、当前版本、绑定服务、时间），无任何值字段。

---

## 6. 通知模块（notify）

### 6.1 职责

给人看的收件箱，在控制服务。生产者（reconcile、monitor、secret、cert、gateway、service 的重投递、policy 的预置模板检查）交草稿；通知存 ctl.db、按受众投递到已启用的**通道**。首个通道是收件箱本身（已读/未读按账号记录），账号经 API、CLI 和网页控制台查看与标记。email 只占通道槽、不实现。告警（阈值、升级、外发）不在范围内。

主机代理的模块也能产生通知：主机代理的 `module.Notifier` 把草稿作为 `notify.drafted` 事件写进发件箱，控制服务的读取器（§7.9）把它交给收件箱（每个事件键只入库一次）。

### 6.2 层与包

| 包 | 层 |
|---|---|
| `internal/control/domain/notify` | 控制面 L1：草稿、受众、校验 |
| `internal/api` 的 `NotifyDraft` | 主机代理送来的草稿的线格式（事件 `notify.drafted` 的数据，带 json 名）；控制服务的 feed 转成 `control/domain/notify.Draft` 后由收件箱校验，主机代理没有自己的通知模型 |
| `internal/control/port`（`NotificationRepo`、`NotifyChannel`） | 控制面端口 |
| `internal/control/app/notify` | 控制面 L4.1：用例、收件箱、通道投递、清理 |
| `internal/control/adapter/channel/email` | 空实现，`Deliver` 返回 `fault.Unsupported` |
| `internal/cli`（`notify` 命令组）、`internal/control/server`（网页控制台的通知页） | 客户端 |

### 6.3 关键接口

```go
// internal/control/domain/notify
type Severity string     // info|warn|error
type AudienceKind string // admins|account|role
type Audience struct{ Kind AudienceKind; Value string } // 账号名或角色名；admins 为空
type Draft struct {
	Topic     string // "service.drifted"、"monitor.external_dep"、"secret-redeliver-failed" 一类
	Severity  Severity
	Subject   string
	Title     string // ≤ 120 字节，无控制字符
	Body      string // 纯文本，有上限；不得像是带着秘密
	Audience  Audience
	DedupeKey string // 空 = 不合并
}
type Notification struct {
	ID int64
	Draft
	Count             int
	CreatedAt, LastAt int64
	EventKey          string
}

// internal/control/port
type NotifyChannel interface {
	ID() string // "inbox" | "email"
	Deliver(ctx context.Context, n notify.Notification, to []Recipient) error
}
type NotifyReader struct{ User string; Roles []string; Admin bool }
type NotificationRepo interface {
	UpsertNotification(n notify.Notification) (notify.Notification, bool, error)
	ListNotifications(r NotifyReader, f NotifyFilter) ([]NotifyView, error)
	CountNotifications(r NotifyReader) (total, unread int64, err error)
	MarkRead(r NotifyReader, ids []int64, at int64) (int64, error)
	MarkUnread(r NotifyReader, ids []int64) (int64, error)
	MarkAllRead(r NotifyReader, at int64) (int64, error)
	RecordDelivery(id int64, channel, state, errText string, at int64) error
	PruneNotifications(before int64) (int64, error)
}
```

`control/app/notify.Module.Notify(ctx, draft, eventKey)`：校验 → 去重入库 → 新的才按受众展开收件人（`Members` 由身份模块提供：role 受众是持有该角色的账号，admins 是持有 admin 的账号）并投递到已启用的通道；通道失败记 `RecordDelivery` 和日志，不发事件，不影响生产者。`Prune` 按 `Retention`（90 天）清理，`Run` 每天跑一次。

可见性：账号看到受众为 `account=<自己>` 或 `role∈自己的角色` 的通知；admin 另外看到 `admins` 受众的通知。已读/未读按“账号 × 通知”记录，一个人标已读不影响别人。

### 6.4 API / CLI / 页面

- op：`notify.list {unread_only, topic, severity, before_id, limit}`、`notify.count`（self，读）；`notify.read {ids}`、`notify.unread {ids}`、`notify.read_all`（owner-or-admin，本地写）。生产通知没有外部 op。
- CLI：`airctl notify list [--unread] [--topic T] [--json]`、`airctl notify read ID…|--all`、`airctl notify unread ID…`、`airctl notify count`。
- 页面：通知页在控制服务的网页控制台（`internal/control/server`）里。

### 6.5 数据模型

ctl.db `notifications`、`notification_reads`、`notification_events`（每个事件键只记一次）与投递记录，见 `docs/spec/schema.md`。

### 6.6 依赖规则

- 生产者只依赖 `module.Notifier`（各自进程的那一个）；`control/app/notify` 不 import 任何生产者模块。
- 通道由组合根按控制服务配置 `notify_channels` 构造；启用 `email` → 启动失败，说明未实现（不是静默忽略）。
- 通知内容不得含秘密：`Draft.Validate` 拒绝看起来带着秘密的文本。

### 6.7 验收标准

1. 生产一条 `admins` 受众通知：admin A、admin B 都看到未读；A 标已读后 A 的 `notify.count` 未读 -1，B 不变。
2. 普通用户 U 看不到 `admins` 受众通知；`notify.read` 传入该 ID → 影响行数 0（不报错，不泄露存在性）。
3. 去重：同 DedupeKey 连续 Notify 50 次 → 1 行，`count=50`；已读后再次 Notify → 重新变未读。
4. `email` 通道在配置里启用 → 控制服务启动失败，说明未实现。
5. CLI `notify list --json` 输出与 `notify.list` 响应一致；`notify read --all` 后 `count` 未读为 0。
7. 通道 Deliver 失败（假通道返回错误）→ 通知仍入库，生产者调用不返回错误；投递失败只记日志（不发事件）。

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

- 契约：拥有 `IdentityRepo`（ctl.db 表 `identity_accounts`、`access_assignments`、`identity_sessions`）与 `OIDCRepo`（ctl.db 表 `identity_oidc_keys`、`identity_oidc_clients`、`identity_oidc_codes`）；纯逻辑在 `control/domain/identity`（TOTP、锁定规则）与 `control/domain/oidc`（EdDSA、ES256、RS256 三种 JWT 与 JWKS、PKCE、重定向 URI 规则、发现文档）；密钥对由 `port.SigningKeys` 生成，私钥统一编成 PKCS #8，经 `port.Sealer`（控制服务主密钥，AES-256-GCM，附加数据绑定表 `identity_oidc_keys`、行 kid 与算法）加密入库；需要通知收件箱、角色表（分配角色时校验角色存在）、`settings.reader`（读 `identity.oidc.rotation_grace_seconds`，每次判断都现读）；向其它模块提供账号解析与通知受众（admins 与 role:<名>）的成员查询；订阅 `user` 事件（主机账号删除 → 解除绑定）。
- **独立账号库**：账号与主机账号、用户组、uid 规则无关。每个账号有零到多个角色（内置 `admin`/`member` 或 `control/app/policy` 定义的自定义角色，`identity account role add/remove`，权限取并集）、可选的绑定主机账号（名字 + uid，绑定时经 `spi.Directory` 查一次，只用于本机 CLI 认人和"本人的主机资源"）、停用标记、argon2id 口令、TOTP 与登录锁定。账号名不能是 `root`、`ctl-service`。
- **主体解析（各入口换成同一种主体）**：本机 CLI 经 `ctl.sock`，按对端内核 uid 解析（`ResolveUID`）：uid 0 → `root`（角色 `admin`）；其余 uid 必须绑定到一个启用的账号，否则拒绝。带令牌的请求（网页、OIDC、远程 CLI）由 `Bearer` 验令牌换成账号主体：形如 JWT 的是 OIDC 访问令牌（按 `kid` 找密钥并核对 `alg`，验签名、签发者、`aud`、过期、客户端在册；令牌只带 `sub`，不带角色或权限），其余是会话令牌。之后全部交给 `control/app/authz` 一处判断；主机代理不参与，只认 root 与控制服务内部通道。
- 操作：`identity.whoami`、`identity.login/logout`（只接受控制服务连接）、`identity.passwd`（本人或管理员）、`identity.totp.begin/confirm/disable`、`identity.account.list/create/delete/disable/enable/role.add/role.remove/bind/unbind`（管理员；账号可挂多个角色，权限取并集；`delete`、`disable` 在同一事务里删除该账号全部会话）、`identity.session.list/revoke`（本人或管理员）、`identity.session.revoke_all`（管理员，critical：一次结束某账号的全部会话，账号本身不变）；OIDC：`identity.oidc.discovery/jwks`（公开）、`identity.oidc.authorize`（账号本人，控制台同意页调用）、`identity.oidc.token`（只接受控制服务连接）、`identity.oidc.client.list/create/delete`（`create` 带 `sign_alg`，默认 EdDSA）与 `identity.oidc.key.list/rotate`（管理员；`rotate` 必须指明算法，只轮换该算法）。清扫同时删除过期授权码与宽限期已过的签名密钥，并在启动时补齐三种算法各一把当前密钥。会话有效期来自 `web.session_ttl_seconds`；过期会话由调度器清扫。
- 验收：未绑定的 uid、停用账号、非控制服务连接登录或带令牌、伪造与过期令牌都被拒；停用或删除账号后会话立即失效；授权码只能兑换一次、PKCE 不符被拒；ID 令牌不能当访问令牌；每种算法的两个流程（授权码、client credentials）都能签发并验证；JWKS 含三种算法的全部有效公钥且 kty/crv/alg/use/kid 正确；各算法独立轮换，旧密钥在宽限期内可验、过期后不可验；改 `identity.oidc.rotation_grace_seconds` 立即生效（缩短即失效、延长恢复未删除的）（单元测试 `TestOIDCJWKSAndDiscovery`、`TestOIDCFlowsPerAlgorithm`、`TestOIDCRotationPerAlgorithm`、`TestOIDCRotationGraceFollowsTheSetting`）；删除客户端或停用账号后其访问令牌立即被拒（单元测试 `TestOIDCProvider`，harness `TestI_OIDCClientCredentials` 用真实 systemd-creds）。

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
| `control/app/account`（控制服务；机器侧为 `app/plan` 的 `host.*` 执行器） | `host_user.*`、`group.*` | ctl.db `host_users`、`host_groups` 记 airctl 建的账号与组；`user create --kind human|bot|system`（system = 系统账号，供 komari-agent 这类服务用） |
| `control/app/sshkey`（控制服务；机器侧为 `ssh.keys.*` 执行器） | `sshkey.*` | 记录在 ctl.db `sshkeys`；authorized_keys 由主机代理以用户身份读写（`state.authkeys`、`ssh.keys.apply`）；`sshkey generate` 的私钥由主机代理在 journal 步骤里生成并留在 `state/generated-keys`，回滚即删除 |
| `app/sshd`（主机代理）与 `control/app/sshd`（控制服务） | `state.sshd`（internal 读）、意图 `sshd.fragment.apply`；`sshd.show`、`sshd.set` | 控制服务校验（`sshdconf.Normalize`）并渲染 `10-airctl.conf`，经 `plan.apply` 下发；主机代理的底线（`sshdconf.CheckDropIn`，与控制服务用同一张允许表）要求每行都是允许项且值合规，写入前备份，`sshd -t` 失败或崩溃即还原 |
| `control/app/setting`（控制服务） | `setting.*`、`system.config.show` | 设置是唯一的配置来源：每个模块实现 `module.Configurer`（`Settings() setting.Set`，所有者即模块名，键以它为前缀），组装层收齐后 `Load` 建登记表（`control/domain/setting`：键、范围 user/system、类型 int/bool/enum/list（list 的元素要么取自 values，要么整体匹配 pattern）、默认值、分类、文案键），声明有误服务不启动。有效值 = 策略锁定值 > 底线 > 个人值 > 系统值 > 默认值；使用方经 `SettingReader.Int` 每次现读，不缓存。表 `settings`（系统值）、`account_settings`（个人值，账号删除时级联）、`setting_policies`（锁定与底线），账号的 `settings_revision` 每次自助操作加一。自助操作的效果是 `SelfService`：不要确认，只读模式放行。主机代理自己的配置由 `system.agent.settings` 只读给出，`system.config.show` 汇总配置文件部分 |
| `control/app/plugin`（控制服务） | 无（插件操作随插件批次） | 目前只声明插件配置项（所有者 `plugin`，类别 `plugins`）：个人项 `plugin.risk_detail`（enum summary/full，默认 full）、`plugin.notify_events`（list ⊆ installed/updated/permission_changed/globally_disabled，默认全部）；系统项 `plugin.allow_forms`/`allow_popups`/`allow_external_origins`/`allow_inspector`（bool，默认 true，安全相关，Public）与 `plugin.rules`（list，每条 `allow|block` + `signer:<指纹>` / `<插件 ID>` / `<ID>`<版本>`，≤200，默认空） |
| `control/app/runtimes`（控制服务；机器侧为 `app/observe` 与 `app/plan.Runtimes`） | `runtime.list`（role-read）、`runtime.start`（admin-only，写 / standard）、`runtime.docker.inventory`（admin-only，读） | `runtime.list` 读 `state.runtimes`（每次现探测）；`runtime.start` 只接受 stopped 的运行时（其余为 `AIR-CONFLICT`，没有该运行时为 `AIR-NOT-FOUND`），plan 一步 `runtime.start`，提交后发 `runtime.started`；`runtime.docker.inventory` 读 `state.docker.inventory`（引擎不是 ready 为 `AIR-UNSUPPORTED`） |
| `app/system`（主机代理） | `system.health`、`system.control.restart`、`system.control.rekey`、`system.control.rekey.promote`、`system.channel.certs`、`system.remote.verify`、`system.cert.keygen`、`system.agent.settings`、`apt.install` | `system.health` 给 journal 操作计数（总数、失败、未完成）与 exec_log 记录数和链状态；`apt.install` 在临时单元里运行 |
| `app/audit`（主机代理）与 `control/app/audit`（控制服务） | `audit.exec.*`、`audit.authz.*` | 见 §9 |
| `app/install` | （本地用例，不是 op） | 由 `airctl admin install/uninstall/rollback` 调用；只用端口（`port.Snapshots` 记录将被改动的路径，回滚逐字节还原）；有 web 段时经 `cred.seal` 生成控制服务主密钥并写控制服务 unit 的 drop-in。内置角色与授权数据由控制服务在建 ctl.db 时写入；初始管理员见 §7.6.1 |

验收：每个模块的依赖只含它用到的端口（编译期保证）；SEC/F 系列验收场景按命令面通过。

#### 7.6.1 初始管理员（`admin install`）

- 控制服务启动之后，`admin install` 以 root 经本机套接字 `ctl.sock`（root 在那里是管理员）查看账号库：账号库为空时建**唯一一个**平台管理员（角色 `admin`），默认名 `admin`，`--admin-user NAME` 指定别的名字（账号名规则，保留名 `root`、`control-service`、`remote-cli` 拒绝）。
- 密码：`--admin-password-stdin` 从标准输入读一行（12–1024 个字符）；否则生成 24 个字符的随机密码（`ids.Random.Secret`），写进 `<root>/.airctl/secrets/admin-initial-password`（root:root 0600），输出只给文件路径，密码不进日志、参数或环境变量。登录后用 `airctl identity passwd` 改掉并删掉该文件。
- 幂等：账号库里已有任何账号（例如已有管理员 `aircreach`）时什么都不建、不改任何密码，只报告现有管理员；唯一例外是上次建了账号却没来得及设密码（账号库只有这一个无密码的管理员），这时补设密码。不按 Linux 系统用户批量建账号。
- 控制服务还没运行（缺 `<root>/.airctl/etc/ctl-service.json` 或主密钥）时不建，提示配好后再执行一次 `admin install`。

### 7.7 客户端 `internal/apiclient`、`internal/cli`（L6）

- `apiclient`：连接（`Dial`）、`Call`、`Stream`、`Raw`；不可用时返回 `UnavailableError`；无业务逻辑。
- `cli`：cobra 命令树（`root.go` 注册各组命令），渲染文本或 `--json`；写命令需要 `--yes` 或交互确认；秘密输入只走 TTY/stdin；不做任何权限预判（被拒就显示服务给的 Reason）；命令路径与 op 名一一对应，由 `cli/ops_test.go` 遍历命令树核对。
- 网页：由控制服务（`internal/control/server`）提供，不在 L6 客户端包里；网页前端的完整规划见 §13（规划中）。
- 验收：archtest；`cli` 包里搜索不到 `Admin` 判断；`airctl secret set NAME --value x` 这种参数不存在（cobra 定义测试）。

---

### 7.8 网关 `internal/control/app/gateway`（控制服务）

- 契约：拥有 ctl.db 表 `gateway_sites`、`gateway_applied`、`gateway_placed`（`control/port.GatewayRepo`）；网关程序端口 `control/port.Gateway`（唯一实现 `control/adapter/caddy.Runtime`）与网关进程端口 `control/port.GatewayProcess`（`cmd/airctl/gatewayproc.go` 把 `procsup.Supervisor` 与 `caddy.Runtime` 组合而成）；发出 `gateway` 事件（`gateway.site_updated`、`gateway.site_deleted`、`gateway.applied`、`gateway.load_failed`、`gateway.rolled_back`、`gateway.rollback_failed`、`gateway.placement_failed`、`gateway.placement_recovered`、`gateway.process_started`、`gateway.process_exited`、`gateway.process_failed`、`gateway.upgraded`、`gateway.upgrade_failed`）。
- 模型：`control/domain/gateway`（站点、路由、上游；`ValidateSites` 保证主机名跨站点唯一；控制台路由 `console` 指向控制服务自己的监听：unix socket（0600，网关以控制服务账号运行）或回环地址，来自控制服务配置 `listen`）。模型里没有 `root`/`file_server` 一类能指向任意目录的指令，也没有凭证、admin 或全局块。
- 网关进程（控制服务的子进程）：
  - systemd 只启动控制服务。公网两个端口由 `airctl-http.socket`、`airctl-https.socket` 绑定（主机代理配置 `web.gateway_listen {http, https}`，`admin install` 写这两个 socket unit 和控制服务 unit 的 drop-in `airctl-gateway.conf`：`Wants=`/`After=`、`Sockets=`、`KillMode=control-group`；用 `Wants=` 不用 `Requires=`：卸载或回滚停掉 socket unit 时不连带停掉控制服务，它手里的监听描述符照常可用），控制服务启动时经 `primitive/activation` 按名字（`http`、`https`）取到这两个描述符。
  - 监督（`control/adapter/procsup`，不认识网关）：每一代由 `Command(gen)` 给出命令，经 `execx.Start` 启动（自己的进程组、`Pdeathsig=SIGKILL`），`Ready` 每 100 ms 探测一次、15 秒没就绪就按确切进程组停掉；就绪报 `Started`，结束报 `Exited`，起不来或没就绪报 `Failed`。退避从 1 秒起翻倍、封顶 5 分钟，永不放弃；一代跑满 60 秒后退避清零。升级交接：监督者每 10 秒查看 `Watch`（网关程序文件，比较 inode、大小与修改时间），连续两次看到同一个新文件才动手；新的一代在旧的一代旁边启动并就绪，再过 `Gate`（见下“升级”），通过后成为当前一代（`Upgraded`），旧的一代 `Drain` 后最多再等 `Grace` 就按确切进程组停掉；失败（起不来、没就绪、没过 Gate）就停掉新的一代、旧的一代照常服务（`UpgradeFailed`），同一个文件不再重试，文件再变才再试。`Current` 是就绪的那一代，`Status` 是阶段（`starting`、`running`、`backoff`、`stopped`）、代号、进程号、启动时间、重启次数、下次启动时间与上次退出原因。控制服务停止时停掉子进程。
  - 一代的命令（`caddy.Runtime.Command(n)`）：在 `gateway.dir`（默认 `/run/airctl-ctl/gateway`，控制服务启动时清空）下建 `gen-<n>/`（启动配置 `caddyfile`、管理套接字 `admin.sock`、Caddy 的数据目录）；继承描述符 3、4 是公网 80、443，5 是这一代自己的回环监听（`127.0.0.1:0`，健康检查只拨它，升级时新旧两代共用公网描述符也能各自核对）；命令是 `airctl sandbox-exec --parent <控制服务 pid> --policy <json> -- <gateway.program> run --config <caddyfile> --adapter caddyfile`：沙箱只许执行网关程序、只读系统证书与解析文件和落位根目录、只写本代目录、不能绑定 TCP 端口，内核不支持 Landlock 时这一代起不来（`Failed`，不会不受限运行）。启动配置只有全局块：`admin unix/<sock>|0600`、`persist_config off`、`auto_https off`、`grace_period <gateway.grace_seconds>s`，没有站点、不监听任何端口。
- 网关程序端口（`control/port.Gateway`，都带代号 `GatewayGeneration{Number, PID, Admin, Verify}`）：`Load(ctx, g, gateway.Config, GatewayPlacement)` 只加载自己从模型渲染的配置（不接受外部配置字节）：https 块 `bind fd/4 fd/5`、80 端口块 `bind fd/3`，证书标记换成落位文件路径，渲染文本里引用落位根目录的只能是 `tls <placed.crt> <placed.key>` 这一种行，再经 `/adapt` 检查返回的 JSON（指向落位根目录的字符串只能是已落位的文件，或同样通过检查的配置文本），最后 `/load`；`Verify` 健康检查：对每个有证书的站点用其主机名做 SNI 的 TLS 握手（拨这一代的回环地址），出示的叶子 sha256 必须等于落位的指纹，并且 `GET /config/` 里有落位文件路径；超时与重试次数有上限。
- op：`gateway.site.list`（RoleRead）、`gateway.site.set`（AdminOnly，standard）、`gateway.site.delete`、`gateway.apply`（AdminOnly，critical）、`gateway.status`（RoleRead：进程的阶段、代号、进程号、启动时间、重启次数、下次启动时间、上次退出原因、沙箱，站点数，当前与上一代落位的目标与叶子指纹）。站点增删改只改 ctl.db。没有安装、重启、卸载：网关随控制服务启停，崩溃由监督者重启。没有配置网关（控制服务配置无 `gateway` 段）时 `apply`、`status` 为 `AIR-UNSUPPORTED`；进程正在启动（控制服务刚启动它或正在重启它）时 `apply` 最多等 20 秒到它就绪；退避中、已停止或等满仍未就绪时为 `AIR-SERVICE-FAILED`。
- 编排（`gateway.apply` 与落位循环共用 `converge`，同一时间只有一次，针对当时就绪的那一代）：读齐站点引用的每张证书（缺任何一张或没有证书链即失败，什么都不落位、不加载）；每张证书的目标是 `<placement root>/<name>-<证书链 sha256 前 16 位>`，换证书就是新目标，网关正在用的文件从不被覆盖；依次 `system.cert.place`（链 PEM + 封存私钥引用：证书名与叶子公钥 sha256），核对主机代理返回的叶子指纹；落位中途失败则 `system.cert.prune` 只保留当前生效的目标，不加载；再 `Gateway.Load`、`Gateway.Verify`。成功：一个写事务记 `gateway_applied`（站点）与 `gateway_placed`（每张证书的当前引用，原来的当前变成上一代），之后才 `system.cert.prune` 删掉其它目标。加载或健康检查失败：发 `gateway.load_failed`，按 `gateway_applied` 与 `gateway_placed` 的当前引用回滚——再落位、再加载、再健康检查（从未成功过时回滚目标是没有站点的配置）；成功发 `gateway.rolled_back` 并通知管理员（warn），失败发 `gateway.rollback_failed` 并通知管理员（error），正文写明手动处理命令（`airctl gateway status`、`journalctl -u <控制服务的 unit>`、`airctl gateway apply`）与落位目录；配置和落位与上次成功的完全相同时没有可回滚的，按失败通知。请求本身返回错误。生效记录在 ctl.db，控制服务重启后照样能回滚。
- 落位循环（`gateway.Module.Run`，控制服务启动时运行）：新的一代只跑启动配置，循环把上次成功的配置重新落位并加载（落位文件在控制服务的运行目录里，换代时还在）。触发：控制服务启动（立刻一轮）、监督者报告一代就绪（`Started`）、被引用证书安装（`cert` 模块 Finisher 提交后调用 `CertChanged`，同一代也重来）。每次触发重置 1 秒防抖，静默期内的触发合并；每轮先取就绪的一代：没有就不做，代号与上次成功记下的相同则跳过（证书安装除外），加载不产生新的一代，所以循环不会触发自己。失败退避从 2 秒起翻倍、封顶 5 分钟，成功清零；每次失败发 `gateway.placement_failed`（data 为失败类别），一段连续失败只在第一次通知管理员（加载失败已由编排通知的不再重复），之后第一次成功发 `gateway.placement_recovered`。
- 升级（`gateway.Module.Gate`，零停机）：替换网关程序文件即升级，不需要任何命令。Gate 拿着与 `converge` 同一把锁，把上次通过的配置（`gateway_applied`，证书按 `gateway_placed` 的当前引用原样再落位到同一目标）加载进新的一代并对它自己的回环地址做健康检查，旧的一代此时照常服务；通过后 commit 让新的一代成为当前一代，之后的 apply 与落位循环只针对它（`converge` 拿锁后重新取当前一代）。从没 apply 过就只跑启动配置。Gate 失败不动 ctl.db、不动旧的一代。旧的一代收到 Caddy 管理接口的 `POST /stop`：不再接受新连接，在途请求在启动配置的 `grace_period`（控制服务配置 `gateway.grace_seconds`，默认 30 秒）内做完，监督者在此基础上再多等 5 秒。新旧两代共用 systemd 传来的同一对公网描述符，所以交接期间不丢连接。
- 进程报告（`gateway.Module` 实现 `procsup.Observer`）：`Started` 发 `gateway.process_started`（data 为代号）并触发落位循环；`Exited` 发 `gateway.process_exited`（data 为退出状态）并通知管理员（error）；`Failed` 发 `gateway.process_failed`（data 为失败类别）并通知管理员，正文写明原因与下次尝试的时间；`Upgraded` 发 `gateway.upgraded`（data 为 `<旧代号>-><新代号>`）；`UpgradeFailed` 发 `gateway.upgrade_failed`（data 为失败类别）并通知管理员（error），正文写明旧的一代继续服务、修好或放回程序文件即可再试。每一代启动前都重新 `trustpath.Check` 网关程序，替换成不可信的文件就起不来。
- 威胁模型见 architecture.md“网关与证书落位”：控制服务掌握管理接口，被攻破的控制服务本来就能让网关做任何事；落位根目录只许 tls 引用是控制服务侧的收紧，主机代理不再兜底这一层。
- 配置：控制服务配置的 `gateway` 段：`program`（可省略，默认 `<root>/.airctl/programs/gateway`，即 AirCreach 自己安装和维护的内置网关程序；写别的绝对路径表示由运维自己提供和维护的程序；无论哪种，控制服务启动时 `trustpath.Check` 核对从 / 到它的整条链只归 root、组和其他人不可写）、`dir`（代际目录，默认 `/run/airctl-ctl/gateway`）、`grace_seconds`（升级时旧的一代收尾的时间，1–300，默认 30）。主机代理配置：`web.gateway_listen {http, https}`（两个不同的地址，`host:port` 或表示本机所有地址的 `:port`，端口任意，例如 `:8080` 与 `:320`；写进 socket unit，`:port` 写成 `ListenStream=<port>`；`admin install --gateway-http/--gateway-https` 直接写这两项；https 不在 443 时，80 端口的跳转带上该端口）；`placement` 段 `root`（必须是 `/run/<dir>/<name>`，即控制服务运行目录下，默认用法 `/run/airctl-ctl/certs`；落位文件属 `web.delegate_user`，所以要求有 `web` 段）。没有 `placement` 段时 `apply` 为 `AIR-UNSUPPORTED`。


### 7.8.1 内置服务管理（两层）

airctl 自带的服务分两层管理：
- 总览在服务模块：`service.builtin.list`（`airctl service builtin list`，RoleRead）列出它们（名称、unit、状态、主进程）并给出各自的管理命令。服务模块只读状态，不认识任何一个内置服务的细节；清单是 `service.Builtins`（`ctl` → `web.control_unit`）。网关不是 unit，不在清单里：它是控制服务的子进程，状态看 `gateway.status`。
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
- **ACME**（op `cert.acme {name, domains}`，AdminOnly，standard；CLI `airctl cert acme NAME --domain D…`；控制服务配置没有 `acme {directory, contact}` 时为 `AIR-UNSUPPORTED`，下单失败为 `AIR-COMMAND-FAILED`）：控制服务发 `system.cert.keygen` 拿 CSR，`control/adapter/acme`（唯一可引入 `x/crypto/acme` 的包）用 CSR 下单（`CreateOrderCert`），HTTP-01 挑战由控制服务在 `/.well-known/acme-challenge/` 应答（网关为 ACME 站点的 80 端口渲染到控制台上游的这条路由），拿到证书链核对域名后，整个请求只有一个 plan：`cert.install {chain, generated: true}`（expect 为库里证书链的 sha256），plan 成功后一个写事务存证书记录（新注册的账号也在这个事务里存）。账号私钥在 ctl.db 表 `acme_accounts`（主键为目录 URL），`port.Sealer` 封存（binding 用途 `acme-account`）、登记 `SealedColumns`、纳入 rekey；plan 失败时新账号不存，下次重新注册。网关渲染（`control/adapter/caddy`）：启动配置的全局块写 `auto_https off`，Caddy 从不自己签发或续期证书、也不自加重定向，证书只来自主机代理落位的文件；每个站点都有 80 端口块 `http://<host>`，只把挑战前缀转给控制服务。站点有证书时渲染 `https://<host>` 块（证书先写成标记行 `tls airctl-cert <name>`，加载前由适配器换成落位文件路径），80 端口其余请求重定向到 https；站点没有证书（尚未签发）时不生成 https 块，80 端口其余请求一律 503，这样首次签发能完成挑战、也不会明文提供服务。证书被删除的情况：控制服务的 `cert.delete` 在仍有站点引用时为 `AIR-CONFLICT`。控制服务的挑战路由在 Host 检查之前、不走会话，token 在每次挑战结束后即移除。测试用 testkit 里自写的假 ACME 服务器，不连外网。
- **op（控制服务 `control/app/cert`）**：`cert.list`/`cert.show`（RoleRead，列表不带证书链；`kind` 是叶子证书的密钥 `ecdsa-p256`/`ecdsa-p384`/`ecdsa-p521`/`rsa-<位数>`/`ed25519`，读时从证书链算，解析不了为 `unknown`）、`cert.import`（AdminOnly，standard；Sensitive，审计哈希前去掉私钥；一个 plan：`cert.key.import` + `cert.install`，expect 为库里证书链的 sha256，plan 成功后一个写事务存记录）、`cert.delete`（AdminOnly，critical；有网关站点引用即 `AIR-CONFLICT`，否则 `cert.remove` 后删记录）。`gateway.site.set` 引用不存在的证书为 `AIR-NOT-FOUND`。CLI：`airctl cert import NAME --chain FILE --key FILE`（私钥文件须为调用者所有、0600 以内）、`cert list`、`cert show`、`cert delete`。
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
| `host/docker` | `spi.Backend`（docker，加 `Stats`、`Watcher`、`Starter`、`DockerInventory`），Engine API over unix socket（`primitive/unixhttp`） |
| `host/kube` | `spi.Backend`（kube，加 `Stats`、`Watcher`、`Extension`），Kubernetes REST API over TLS（bearer token 或客户端证书）；不 import `execx` |
| `host/journald` | `spi.Anchor`（exec_log 记录逐条写入 journald） |
| `host/sshd`、`host/sshkeygen`、`host/packages` | `spi.Sshd`、`spi.KeyGen`、`spi.Packages` |
| `control/adapter/sqlite` | 控制服务的全部仓库（ctl.db） |
| `control/adapter/caddy` | `control/port.Gateway`（启动配置、渲染、`/adapt` 检查、`/load`、健康检查） |
| `control/adapter/argon2id` | `control/port.Passwords`（账号口令哈希） |
| `control/adapter/signkey` | `control/port.SigningKeys`（Ed25519、ECDSA P-256、RSA 3072 位密钥对） |
| `control/adapter/masterkey` | 控制服务主密钥（systemd 解密交付）与 `control/port.Sealer` |
| `control/adapter/acme` | `control/port.ACME` |
| `control/adapter/channel/email` | `control/port.NotifyChannel`（未实现的空壳） |

共同验收：host 包有针对 `testkit` 假实现的**契约测试**（`spi/spitest`：同一套测试同时跑真实现与假实现）；需要 root/systemd 的在 harness 里跑。

---

## 9. 两层审计（exec_log 与控制服务 audit）

审计分两层，各在自己的进程和库里，**两层都是写不进就拒绝**（读和写都一样）：主机代理的 `exec_log` 记"机器上执行了什么"，控制服务的 `audit` 记"谁凭什么规则请求了什么"。两层用 `exec_seq` 串起来：控制服务的结果记录带上主机代理为这个 plan 写的结果记录的 seq。

### 9.1 主机代理：exec_log（`internal/app/audit`，airctl.db）

- **每个请求两条记录**：分派器（`app/dispatch`）在处理器运行之前写一条意图记录（`phase=intent`），运行之后写一条结果记录（`phase=result`），两条同一个 `request_id`。意图写不进，请求以 `AIR-INTERNAL` 拒绝，处理器不运行（`TestExecLogFailureRefusesAll`，读 `state.*` 也一样）。处理器之前就被拒绝的请求（参数错误、未授权、未确认、TCP 上的明文……）在一个事务里写意图和结果；写不进则回复 `AIR-INTERNAL`，请求照样不执行。`state.target`、`state.classes` 这类不改机器的应答在回复之前写这一对记录，写不进就不回复结果。
- **内容**：时间、阶段、调用者（uid、pid、用户、委托、via）、op、请求 sha256、决定与规则、结果（ok/error、错误码、原因）、journal 操作 id、链哈希。Journaled 操作（`plan.apply` 等）的意图记录在 `body` 里保存去掉敏感字段的请求（`Plan.Redacted`：secret 版本的明文不进库），结果记录保存回复：plan 的状态和各步骤的结果（`api.StepResult`：意图、目标、写下的机器对象）。读操作的 `body` 为空。
- **结果写失败**：已经执行的不能撤回。分派器把失败报给调用者（"已执行但结果没写进，下次启动补结算"），不只记日志。
- **启动补结算**：journal 恢复之后，`Module.Settle` 用专门查询 `OpenIntents`（索引 `(request_id, phase)`，只取没有结果的意图）找出崩溃留下的请求：`plan.apply` 按意图里的幂等键查 journal 操作，已提交写 ok（带 op id），否则写 `AIR-INTERRUPTED`；其它请求一律 `AIR-INTERRUPTED`（`TestSettleOpenIntents`；崩溃套件在每个 plan.apply 用例恢复后检查补结算的结果与 journal 状态一致，且没有悬空的 plan 意图）。
- **哈希链**：每条记录的哈希覆盖上一条的哈希和本条全部字段（含阶段与 body）；`audit.exec.verify` 校验整条链并定位第一条坏记录。
- **送到 journald**：`Module.Sync` 从持久化的位置（meta `exec_log.journald_seq`）起把每条记录写进 journald（`MESSAGE_ID=airctl-exec-log`，字段 `AIRCTL_EXEC_SEQ`、`AIRCTL_EXEC_PHASE`、`AIRCTL_EXEC_REQUEST`、`AIRCTL_EXEC_HASH`），送出后才推进位置，所以至少送达一次（重复的按 seq 识别）。启动时、每 10 秒（`audit.SyncEvery`）、关闭时各同步一次；`audit.exec.flush` 立即同步。journald 写不进只告警，下次从同一位置接着送，不拒绝操作（`TestSyncToJournaldAtLeastOnce`）。

### 9.2 控制服务：audit（`internal/control/app/audit`，ctl.db）

- **每个请求两条记录**：控制面分派在授权判定之后、处理器之前写意图（决定、规则、原因、资源），之后写结果（ok/error、错误码、`exec_seq`）。被拒绝的请求同样一条意图一条结果。意图写不进以 `AIR-INTERNAL` 拒绝，读写都一样，什么也不改（`TestCTLAuditFailureRefuses`）；结果写不进时把失败报给调用者。每个请求恰好一条意图加一条结果（`TestWriteOpsAudited`）。控制服务自己发起的动作（证书续期、自动纠正、密钥轮换后的重投递）是内部主体经 `Dispatch` 发的普通请求，写同样的两条记录：actor 为主体名、via 为 `internal`、`reason_code` 写明用途（`auto-renew`、`auto-correct`、`secret-rotated`）。
- **补结算**：控制服务启动时和之后每轮 Settle，用专门查询 `OpenIntents(upTo)`（索引 `(request_id, phase)`）取出 upTo（启动时的链头）以内没有结果的意图，按 `plan.query` 的状态补写：committed → ok（带 exec_seq），rolled_back → `AIR-INTERRUPTED`，仍在恢复的留到下一轮；主机代理没收到 plan 时看控制服务自己有没有提交：分派器把请求放进处理函数的 context（`port.WithRequest`）；本地请求只能有一个 ctl.db 写事务（第二次 `Write` → `AIR-INTERNAL`，要分步的走 plan，`Plan()` 必须在任何写之前），这个事务里同时写一行 `request_commits(request_id, kind, reason)`（写入结果记录时同一事务删掉）；处理函数用 `port.CommitWith(err)` 提交并返回业务错误时，kind 与 reason 记下该错误。有标记且没有等待 plan 的 `plan_pending` → 按 kind 补 ok（无 exec_seq）或对应错误码，否则 `AIR-INTERRUPTED`。业务事件在同一事务里 `events.Log.Append`，提交后 `Published`。对所有控制服务本地写统一生效。不再每次扫描整条审计链。
- **查询**：`audit.authz.list`、`audit.authz.verify`（AdminOnly），哈希链与主机代理相同的规则。两层的记录都带 `target`（请求所针对的对象 `kind:name`，无名对象只有 kind，无对象为空；主机代理的 plan.apply 记控制服务请求的对象，由 plan 的 `target` 带来），执行层另带 `delegate`、`via`；两个 list 在服务端按 `kind`、`subject`、`op`（可前缀）、`outcome`、`target`（精确）、`via`（入口；`web` 也匹配 `web:<插件>`）、`request_id` 与时间范围过滤，游标绑定全部过滤条件。

### 9.3 op 与 CLI

| op | 层 | 类别 | 说明 |
|---|---|---|---|
| `audit.exec.list` | 主机代理 | AdminOnly / Read | 最近的 exec_log 记录（含阶段、request_id） |
| `audit.exec.verify` | 主机代理 | AdminOnly / Read | 校验 exec_log 哈希链 |
| `audit.exec.flush` | 主机代理 | AdminOnly / Read | 立即把未送出的记录写进 journald |
| `audit.authz.list`、`audit.authz.verify` | 控制服务 | AdminOnly / Read | 控制服务审计的查询与校验 |

`airctl audit exec list|verify|flush`，`airctl audit authz list|verify`。

### 9.4 数据模型

- airctl.db `exec_log`：`seq`、`ts`、`phase`（intent/result）、`uid`、`pid`、`account`、`op`、`target`、`request_sha256`、`decision`、`rule`、`reason_code`、`detail`、`outcome`、`code`、`op_id`、`request_id`、`delegate`、`via`、`body`、`prev_hash`、`hash`；索引 `exec_log_request(request_id, phase)`。journald 位置存在 `meta`。
- ctl.db `audit`：`seq`、`ts`、`phase`、`request_id`、`account`、`via`、`op`、`target`、`request_sha256`、`decision`、`rule`、`reason_code`、`detail`、`outcome`、`code`、`exec_seq`、`roles`、`authz_revision`、`prev_hash`、`hash`；索引 `audit_request(request_id, phase)`。

### 9.5 依赖规则与验收

- 只有两层的分派器写审计；用例模块不直接写。exec_log 的记录器是 `app/audit`（`Provides audit.recorder`），控制服务的是 `control/app/audit.Log`。
- 验收：`TestExecLogFailureRefusesAll`、`TestSettleOpenIntents`、`TestSyncToJournaldAtLeastOnce`、`TestCTLAuditFailureRefuses`、`TestCTLStoreAuditFailureRefuses`、`TestWriteOpsAudited`、`TestSEC_AUD_TamperEvidentChain`（篡改定位、记录进 journald）、`TestSEC_AUD_AuthorizationChain`、崩溃套件的补结算检查。

## 10. 规划（未实现）：备份（backup）

### 10.1 职责

- 主机代理在空闲时定期给 SQLite 做一份**单文件快照**，加密后存本地目录；按保留策略清理。
- 手动触发（`backup.create`）；恢复（`admin restore`）只在主机代理停止时进行。
- 与现有 `service.backup` 无关：`service.backup` 是"把某个服务目录打包"，属于服务模块；本节的备份只针对 airctl 自己的控制面状态（数据库与加密凭据文件）。`architecture.md` §5 原来的"不做自动/定时备份"据此更新。

快照方式：`VACUUM INTO`（`adapter/sqlite` 已有 `DB.Snapshot(dst)`），不用在线备份 API。理由：一条 SQL，得到一致且已压缩的单文件，不依赖驱动的内部接口。注意：数据库只开一个连接（`SetMaxOpenConns(1)`），所以快照期间所有读写都会排队，必须在数据库不大、系统空闲时做（几十 MB 以内是毫秒到秒级），并且只持有这一步，不把加密和拷贝放进去。

### 10.2 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/backup` | `Meta`（id、created_at、大小、sha256、来源 scheduled/manual、环境、instance_id）、`Retention`（`KeepLast`、`KeepDays`）与纯函数 `Select(metas, now) → 待删集合`、ID 格式 |
| L2 | `port` | `StoreSnapshot`（`Snapshot(ctx, dst string) error`，`adapter/sqlite` 的 `*DB` 实现）；`BackupSink`（`Put/Get/List/Delete`）；复用 `Creds`、`Clock`、`Files`；新增 `IDs` |
| L3a | `primitive/seal` | 流式 AES-256-GCM 分块加密/解密（只用标准库 `crypto`；分块带序号与结束标记，防截断与重排） |
| L3b | `adapter/backupsink/local` | 本地目录 `<root>/.airctl/backups/database/`（root 0700）；先写 `.partial`、`fsync` 再 `rename` |
| L4.0 | `app/journal` | 新增提供 `journal.gate`：`Hold(ctx) (release func(), error)`——新的 `Begin` 等待，在途操作结束后返回 |
| L4.1 | `app/backup` | 模块与本地用例 `Restore` |
| L4.3 | `app/wiring` | Scheduler 增加备份循环 |
| L6/根 | `cli`、`cmd/airctl admin` | `airctl backup …`；`airctl admin restore` |

加密为什么是"数据密钥 + 信封"：`systemd-creds` 的单个凭据有大小上限（约 1 MiB，需在目标机实测），数据库会超过。做法：每份备份随机生成 32 字节数据密钥，用 `seal` 加密备份内容，再用 `spi.Creds.Encrypt`（主机密钥绑定，与 secret 模块同一套）把数据密钥包起来放进文件头。没有任何新的密钥管理。

### 10.3 流程（定期）

1. Scheduler 的备份循环每 `backup.interval_hours`（默认 24）触发；首次在启动后 10 分钟。
2. **等空闲**：`journal.gate.Hold`，最多等 `gate_timeout_seconds`（默认 10）；等不到就推迟 5 分钟再试，最多 6 次，仍不行发一条 `warning` 通知。门只在快照这一步持有。
3. `Snapshot` 到 `<root>/.airctl/tmp/backup-<id>.db`（0600）；释放门；对快照跑 `PRAGMA integrity_check`，不为 `ok` 则放弃并告警。
4. 打包为一个 `tar` 流（标准库）：`airctl.db`、`secrets/<name>/<N>.cred`（全部凭据密文，否则恢复后 `secret_versions` 会指向不存在的文件）、`manifest.json`（每项的 sha256）；用 `seal` 加密写入 sink 的 `.partial`，成功后重命名为 `<id>.airbak`，同时写不含秘密的 `<id>.meta.json`。
5. 回读校验（解开文件头、核对 sha256）；删除 scratch 文件。
6. 保留策略 `Select`：保留最近 `keep_last`（默认 7）份，以及 `keep_days`（默认 30）天内每天最新的一份；永不删除最新一份。
7. 发 `backup.completed` 事件；失败连续 1 次发 `warning`、连续 3 次发 `error` 通知给管理员。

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
airctl admin restore (ID | --file PATH) [--force] [--discard-unfinished] [--start]     # 本地、root、主机代理必须已停止
```

### 10.5 恢复（`admin restore`，本地用例，不是 op）

为什么不是 op，也不做"维护模式"：数据库文件被主机代理打开着，运行中替换会让它继续写旧文件；让主机代理进入维护模式再换文件，等于要做一套"关闭数据库再重开"的机制，收益只是少停几秒。所以：**主机代理必须已停止**。

步骤：
1. 前置：必须是 root；`airctld.socket` 和 `airctld.service` 都不在运行（经 D-Bus 查询；先停 socket，否则 socket 激活会在恢复中途拉起主机代理）。有 `--stop` 时由命令停掉它们。
2. 解开备份（需要同一主机的密钥，否则明确报错）、核对 manifest、解出到 scratch、`integrity_check`。
3. 核对备份里的 `instance_id` 与 `environment`：与当前库的不一致时拒绝，`--force` 才继续（防止把 staging 的备份恢复到 prod，见 §12.6）。
4. **journal 的交互**：备份是在 journal 门里做的，所以备份里没有未完成的操作，启动时的 `Scheduler.Recover` 无事可做。反过来要看**当前**库：若有未完成操作（主机代理在操作中途崩溃），恢复会丢掉这些记录而它们的副作用还留在主机上——默认拒绝，`--discard-unfinished` 才继续，并把这些操作 ID 写进 journald。
5. 把当前的 `airctl.db`、`-wal`、`-shm` 移到 `<root>/.airctl/backups/database/pre-restore-<UTC 时间>/`（保留，不受保留策略清理，由管理员手动删除），再把恢复出的数据库原子 `rename` 到位（0600）。凭据文件：缺少或摘要不同的放回；不删除备份之外的文件（孤儿由启动清扫处理）。
6. 写标记文件 `<root>/.airctl/data/host/restored.json`（备份 ID、恢复前后的审计链头），并写 journald 一条。
7. 下次主机代理启动时：读标记，追加一条审计（`actor=internal:restore`）并给管理员发 `warning` 通知"数据库已恢复到 <时间>"，然后删掉标记。
8. 局限（文档与命令输出都要写明）：恢复只把**控制面**带回过去；主机上的 unit、账号、文件不变。恢复后 reconcile 与 monitor 会把差异显示为偏差/发现，用 `airctl reconcile plan` 查看。审计链会回退，journald 里更靠后的锚点就是"发生过回退"的外部证据。

### 10.6 数据模型与配置

没有新表。目录 `<root>/.airctl/backups/database/`（`Layout.DatabaseBackups()`，root 0700）。配置段（环境差异见 §12）：

```json
"backup": {
  "enabled": true,
  "interval_hours": 24,
  "keep_last": 7,
  "keep_days": 30,
  "gate_timeout_seconds": 10,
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
  5. 主机代理在运行时 `admin restore` 拒绝；`--force` 缺失时环境/instance 不一致拒绝；恢复后启动能追加审计与通知。
  6. 备份文件里搜不到数据库明文片段（扫描测试，与 secret 的"秘密不出现"扫描同类）。

---

## 11. 规划（未实现）：可观测性（metrics）

### 11.1 职责

主机代理自己在本机回环地址上提供 Prometheus 文本格式的指标，供本机或 Caddy 转发后的采集器拉取。**不**放进网关模块（网关是仓库外的 Caddy，不是 airctl 的模块）：Caddy 要不要转发、转发时怎么鉴权，是网关配置的事。

覆盖：主机代理状态、各服务健康、reconcile 偏差数、监控扫描耗时、密钥数量、请求数/耗时/错误、journal 未完成数、审计与备份状态。**不做告警**（`architecture.md` §5 不变）；阈值和告警由采集端决定。

### 11.2 方案：手写文本输出，不引入 `client_golang`

- 文本格式（`text/plain; version=0.0.4`）只需要 `# HELP`、`# TYPE`、样本行、直方图的 `_bucket/_sum/_count`、标签值转义和稳定排序，约 200 行，加一个黄金文件测试就能钉死。
- 官方客户端库会带来一串传递依赖、全局默认注册表和默认采集器（go 运行时、进程），都不是我们要的；`archtest` 的 `thirdparty` 规则也要为它开例外。主机代理是 root 常驻进程，依赖越少越好。
- 代价：不支持 OpenMetrics 的 exemplar 等高级特性——用不上。若将来真要，替换的只是 `domain/metric` 的编码函数。

### 11.3 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/metric` | `Desc`（名字、HELP、类型、标签名）、`ValidName`/`ValidLabels`（命名规范，§11.5）、`Registry`（进程内计数器与直方图，带互斥）、`Family`/`Sample`、`Encode(w io.Writer, []Family)` |
| L4.1 | `app/metrics` | 模块：把各模块提供的只读查询拼成采集器（拉取式）；提供 `metrics.meter` 给分派器推送请求指标；`metrics.show` op |
| L4.2 | `app/dispatch` | 通过消费方接口 `Meter.ObserveRequest(module, op, result, kind string, d time.Duration)` 推送请求指标 |
| L4.3 | `app/wiring` | `App.Gather(ctx) ([]byte, error)` |
| L5 | `daemon` | `MetricsServer`：回环 HTTP 服务，只调 `Gather` |

拉取式为主：除请求计数与耗时外（由分派器推送），所有指标都在抓取时从各模块**已有的只读查询**读出（`journal.stats`、`audit.chain`、`service.drifted`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`），模块自己不需要知道指标的存在。抓取结果缓存 `metrics.cache_seconds`（默认 5）秒，整次采集预算 250 ms；超时的采集器本轮缺席并计入 `airctl_metrics_collect_errors_total{collector}`。

### 11.4 HTTP 端点

- 地址：`metrics.listen`，默认 `127.0.0.1:9877`；配置校验要求主机部分是回环地址（`127.0.0.0/8` 或 `::1`），否则拒绝启动；空字符串 = 关闭（dev 默认关，staging/prod 默认开）。
- 路由：只有 `GET /metrics` 和 `GET /healthz`（主机代理存活即 200）；其它方法与路径 404/405。**不鉴权**：能连上回环地址的本机进程都能读。指标的标签规则（§11.5）保证里面没有秘密、路径、用户名。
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
| `airctl_up` | gauge | — | 常量 1 | 主机代理在线（抓取成功即为 1） |
| `airctl_build_info` | gauge | `release`、`environment`、`host` | 构建信息 | 常量 1，信息放在标签里 |
| `airctl_start_time_seconds` | gauge | — | 进程启动时刻 | |
| `airctl_uptime_seconds` | gauge | — | 抓取时 `now - start` | |
| `airctl_requests_total` | counter | `module`、`op`、`result`（`ok`/`error`/`denied`/`invalid`） | 分派器推送 | 请求数 |
| `airctl_request_errors_total` | counter | `op`、`kind`（`fault.Kind` 名，如 `not_found`、`conflict`、`internal`） | 分派器推送 | 失败请求按错误种类计数 |
| `airctl_request_duration_seconds` | histogram | `op` | 分派器推送 | 从解码到响应的耗时 |
| `airctl_services` | gauge | `origin` | `service.catalog` | 已登记服务数 |
| `airctl_service_up` | gauge | `service` | 目录 + 一次批量 unit 观测 | 1 = 运行中（相位 running） |
| `airctl_service_drifted` | gauge | `service` | 控制服务 `reconcile_drift` | 1 = 有未收敛的偏差 |
| `airctl_reconcile_drifted_services` | gauge | — | 控制服务 `reconcile_drift` | 有偏差的服务数（控制服务 `reconcile.status` 的 `drifted`） |
| `airctl_reconcile_last_pass_timestamp_seconds` | gauge | — | reconcile 状态 | 最近一次 pass 完成时刻 |
| `airctl_reconcile_corrections_total` | counter | `result` | 控制服务授权审计里 `reconcile.correct` 的 result | 自动纠正次数 |
| `airctl_monitor_last_scan_duration_seconds` | gauge | `mode`（`full`/`incremental`/`check`） | `monitor.stats`（`fs_scans` 最新行） | 最近一次扫描耗时 |
| `airctl_monitor_last_scan_timestamp_seconds` | gauge | `mode` | 同上 | 最近一次扫描完成时刻 |
| `airctl_monitor_scan_complete` | gauge | — | 同上 | 1 = 最近一次完整扫描没有被截断 |
| `airctl_fs_scans_total` | counter | `mode`、`result`（`ok`/`error`） | `fs_scans` 计数 | 扫描次数 |
| `airctl_monitor_open_findings` | gauge | `severity` | ctl.db `monitor_findings`（控制服务） | 未解决的发现数 |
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

`monitor.stats`、`secret.catalog` 是对应模块新增的只读提供；`service.drifted` 已有。依赖是一棵无环图：metrics 是叶子消费者，没有任何模块依赖它（分派器经 wiring 拿到 `metrics.meter`，不是模块之间的依赖）。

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

## 12. 规划（未实现）：环境隔离（config）

### 12.1 职责与现状

现状（代码）：配置是单个文件 `<root>/.airctl/etc/config.json`，由 `app/install` 里的 `Config`、`LoadConfig`、`ParseConfig` 严格解码（`DisallowUnknownFields`）并校验，`LoadConfig` 先要求文件 root:root、组和他人无权限；`privileged_services` 列出可以 root 身份运行的服务（注册与 drop-in 底线只对它们放开 root，其余底线不变，见 daemon-spi 7.3）；没有"环境"概念；`bus`（非系统 D-Bus 地址）与 `daemon --listen`（改用指定 socket）这两个开发开关混在正式配置和命令行里。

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
| 根 | `cmd/airctl` | 解析 `--env`，读文件（`host/files`）与环境变量（`adapter/environ`），调用 `config.Resolve`；`airctl admin config show` |
| L4.1 | `app/install` | 安装时写入 `<root>/.airctl/etc/config.<env>.json` 与带 `--env` 的 unit；`Config` 类型迁到 `domain/config`（`install` 改为使用它，不留旧位置） |
| 测试 | `archtest` | 规则 `env-config`（§12.6） |

`app/*` 用例模块不 import 配置：组合根把需要的值（根目录、ops 用户、间隔等）按原样传给它们。这样环境是组合根的事，模块不知道也不判断环境。

### 12.3 文件与优先级

文件（`<root>/.airctl/etc/`，root:root）：`config.dev.json`、`config.staging.json`、`config.prod.json`；一台机器上可以同时放几份，但**一个主机代理实例只加载一份**，实例用的环境由 `--env` 决定。

选择环境：`airctl daemon --env <env>`（安装时写进 unit 的 `ExecStart`）；`AIRCTL_ENV` 可以替代 `--env`；两者都没有 → 拒绝启动（不存在"默认环境"，避免静默落到 prod 或 dev）。

优先级（高 → 低）：

1. 命令行参数：只有 `--env`、`--config-dir`；
2. 环境变量 `AIRCTL_<段>_<字段>`（全大写）：如 `AIRCTL_BACKUP_KEEP_LAST=14`、`AIRCTL_LOG_LEVEL=debug`；数组用逗号分隔；只支持标量和标量数组，不支持嵌套更深的对象；
3. 环境配置文件 `config.<env>.json`；
4. 内置默认值（按环境不同，见 §12.4）。


严格规则：文件里有未知字段、`AIRCTL_*` 变量不对应任何字段（`AIRCTL_ENV` 与 `AIRCTL_CONFIG_DIR` 除外）、值类型或范围不对、环境变量试图覆盖 `dev` 段而环境不是 `dev`，都**拒绝启动**并在错误里写明来源（"文件 <root>/.airctl/etc/config.prod.json 的字段 x"、"环境变量 AIRCTL_X"）。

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

与现有 `install.Config` 的关系：已有字段保持名字与含义不变；新增 `log`、`metrics`、`backup`、`dev` 四段；`bus` 移入 `dev.bus`；`daemon --listen` 命令行参数删除，改用 `dev.socket`。`dev` 段里恰好是"只应该在开发/测试中出现的开关"，实现时按 harness 实际用到的收敛。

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

数据库首次创建时在 `meta` 表写入 `environment`（和已有的 `instance_id`）。之后每次启动，主机代理核对配置的环境与库里的 `environment`，**不一致就拒绝启动**——防止 staging 的配置指到 prod 的库。`admin restore` 也核对（§10.5）。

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

环境由主机代理决定：`system.status`（和 `identity.whoami`）的结果增加 `environment`、`release`。CLI：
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

## 13. 规划（未实现）：网页前端（webui）

### 13.1 职责与现状

现状（代码）：通知页在控制服务的网页控制台（`internal/control/server`）里，页面只用通知相关的接口（列表、未读数、标已读、标未读），每个都是 `notify.*` op。没有前端框架、没有路由、没有组件结构、没有 OpenAPI，

目标：完整的网页控制台——服务、密钥、监控、通知、网关、认证六个页面包，视觉上是 AirCreach 自己的品牌（见前端仓库 `docs/design/brand.md`），暗色黑色系为默认和主推，并为第三方插件留一个受限的扩展点。

不变的原则：
- 网页前端是 **L6 客户端模块，与 CLI 平级**；它只通过 L6 的控制服务（`internal/control/server`）把请求翻译成**同一批 op**，经 `apiclient` 发给主机代理；**从不碰数据库**，不在前端或控制服务里做任何授权判断（被拒就显示主机代理给的原因）。
- 授权仍只在主机代理的唯一策略入口里求值一次。

### 13.2 总体结构

```
浏览器（React SPA，嵌在二进制里）
   │ HTTP（回环；经 Caddy forward_auth 时由网关终止 TLS）
   ▼
airctl ctl-service       ← L6 internal/control/server：控制服务（登录、op 翻译）
airctl ui                ← L6 internal/webui：本地通知页 + 静态资源 + 插件宿主
   │ apiclient（unix socket，同一套帧协议）
   ▼
airctld（SO_PEERCRED 身份；委托通道见 §13.7）→ dispatch → 授权一次 → 模块
```

两个仓库：
- `AirCLI-CTL`（本仓库，Go）：主机代理、CLI、控制服务、嵌入的前端产物。
- `AirCLI-Web`（`/workspace/programs/AirCLI-Web`）：前端源码与设计文档（`docs/design/dark-theme.md`、`brand.md`）。

Go 侧包（L6，`internal/webui` 前缀；实现时 `layers.go` 的 `internal/webui` 行需要把 `internal/webui` 自己加进允许列表，使子包可以互相引用，仍只能依赖 `api`、`apiclient`）：

| 包 | 内容 |
|---|---|
| `internal/webui` | 服务装配：监听、模式选择（本地/网关）、路由、安全头 |
| `internal/control/server` | 控制服务：HTTP ↔ op 的翻译：路由表由 `api.Ops` 生成，不手写；错误映射；SSE 流 |
| `internal/webui/auth` | 两种身份模式（§13.7）；会话与 CSRF |
| `internal/webui/plugin` | 插件宿主：读清单与资源目录、CSP、资产服务、白名单检查 |
| `internal/webui/assets` | `//go:embed all:dist`：前端构建产物 |

前端页面包（在 `AirCLI-Web` 里，一个页面包 = 一个路由级代码分割单元）：

| 页面包 | 主要 op | 说明 |
|---|---|---|
| `service` | `service.list/show/status/logs/create/update/delete/install/uninstall/start/stop/restart/enable/disable/set_desired`、`reconcile.plan/apply/status` | 服务目录、详情、生命周期、漂移 |
| `secret` | `secret.list/show/set/rotate/delete/prune` | 只有元数据；值只在表单提交时出现，提交后立即清空 |
| `monitor` | `service.discovery.items`、`service.monitor.findings/scan/check`、`system.health/events`；审计、备份、指标的查看页暂作为它的子路由 | 监管与观测 |
| `notify` | `notify.list/count/read/unread/read_all` | 取代现有通知页 |
| `gateway` | `gateway.site.*`、`gateway.route.*`、`gateway.render`、`gateway.apply`（规划，`architecture.md` §13.2） | 网关的数据模型（站点、路由、上游）与网关程序的驱动在控制服务（`control/app/gateway`、`control/port.Gateway`）；主机代理只运行 unit 并落位证书文件。站点只引用证书名（证书模块，`architecture.md` §13.3） |
| `auth` | `identity.whoami`、`access.show/explain`、`host_user.list/show`、`group.list`、`sshkey.list` | 当前身份、权限解释、账号与密钥；策略的写操作不在网页上做（§13.7 的 `AdminConsole`） |

### 13.3 技术栈

| 项 | 选择 | 理由 |
|---|---|---|
| 语言与构建 | React + TypeScript + Vite | 用户已定；Vite 的产物是静态文件，可以 `embed` |
| 组件基础 | Radix（按组件分包引入）+ Tailwind | Radix 只提供无样式的行为与可访问性；Tailwind 只在构建时存在，它的主题全部映射到 CSS 变量 |
| 组件库 | 自研，抽成独立包 `@aircreach/ui`（`packages/ui`） | 视觉统一、可单独测试；页面包只能用它，不直接写颜色 |
| 路由 | TanStack Router（`@tanstack/react-router` 文件式路由，`@tanstack/router-plugin` 生成带类型的路由树并自动拆包；history 模式，base 为 `/`） | 路径参数与搜索参数都受类型检查，按滚动区恢复位置；只有 `src/routing/` 引用它，对外接口不出现 TanStack 类型，可整体替换 |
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

### 13.6 控制服务（`internal/control/server`，Go）

控制服务是网页控制台的 HTTP 服务进程，是**翻译器**，不是 API 设计：

| 路由 | 说明 |
|---|---|
| `POST /api/op/{op}` | 请求体是 op 的 params（JSON），响应 `{"result": …}` 或 `{"error": {"code","message","request_id"}}`。`{op}` 必须在生成的白名单里（`api.Ops` 中除 `Internal` 类以外的全部）；用 `api.DecodeStrict` 解码，未知字段 400 |
| `GET /api/events` | 推送：合并事件流（`system.events` follow）的 `text/event-stream`，每个事件一条消息（`id` = seq），`?contract=` 带指纹，`Last-Event-ID` 续传，客户端断开即取消；其他流式 op 不经网页 |
| `GET /api/session/channel` | 会话通道：WebSocket（子协议 `airctl.session`），承载会话 op（`service.ext.docker.exec`），帧与 CLI 连接相同（见 docs/spec/api.md 传输段） |
| `GET /api/session` | 当前身份（`identity.whoami`）、环境、语言、已启用的插件列表 |
| `GET /api/contract` | 契约指纹与契约（§14.1），无需登录；`ETag` = 指纹、`no-cache`，`If-None-Match` 命中 304 |
| `GET /api/i18n/{lang}` | 消息目录（§13.9） |
| `GET /plugins/{id}/…` | 插件资源（§13.8） |
| 其它 `GET` | 嵌入的 SPA 静态资源；未知路径回落到 `index.html`（客户端路由） |

要点：
- 路由表由 `api.Ops` 生成（同一个来源也生成前端的 TS 类型，§14.1），所以 CLI、控制服务、前端三处不会各写一份。读 op 也用 `POST`（避免缓存、统一 CSRF 规则）。
- 错误映射（一处）：`AIR-INVALID` → 400、`AIR-DENIED` → 403、`AIR-NOT-FOUND` → 404、`AIR-CONFLICT`/`AIR-CONTRACT` → 409、`AIR-SAFETY-CHECK` → 422、`AIR-UNSUPPORTED` → 501、`AIR-SERVICE-FAILED`/`AIR-COMMAND-FAILED` → 502、`AIR-INTERNAL` → 500、主机代理不可用 → 503。
- 安全：只接受同源请求；所有 `POST` 要求自定义头 `X-AirCreach-Request: 1`（强制预检）和 `Content-Type: application/json`；校验 `Host`（本地模式只接受 `127.0.0.1:<port>`，网关模式是配置的 `web.allowed_hosts`，防 DNS 重绑定）；请求体上限 1 MiB（插件安装不走网页）；响应带 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
- 控制服务不缓存、不持久化任何东西（密钥值只在请求内存里经过，敏感 op 的参数已由主机代理按 `Sensitive` 规则处理）。

### 13.7 认证与身份

主机代理认人只有两种依据：直连时是 SO_PEERCRED；经控制服务时是控制服务连接（内部通道已被 `daemon.Admission` 验证）加每个请求里的委托令牌。

**本地模式（`airctl ui`）**：以调用者本人运行，监听 `127.0.0.1:<随机端口>`，一次性 token 换 cookie；用调用者自己的 uid 连主机代理。

**控制服务（`airctl ctl-service`，systemd 以专用账号运行，配置 `<root>/.airctl/etc/ctl-service.json`）**：浏览器经网关模块（Caddy 适配器渲染的普通反向代理）到控制服务。网关与 Caddy 不持有任何凭证，也不传任何身份头。

- **登录**：`POST /api/login` → 控制服务以无令牌请求调用 `identity.login`；主机代理只接受控制服务账号（`web.delegate_user`）的这个请求，用 argon2id 校验 `identity_accounts` 里的口令（绑定了 TOTP 时用主密钥解开封存的密钥同时校验验证码；连续失败次数与锁定时长来自系统设置 `identity.login.max_failures`、`identity.login.lock_seconds`，默认 5 次、15 分钟），签发随机令牌（库里只存 sha256，绑定账号名与过期时间）。令牌放进 `airctl_session` cookie（HttpOnly、Secure、SameSite=Strict），不出现在响应体里。
- **每个请求**：控制服务把 cookie 里的令牌放进 `api.Request.token`，`via=web`，确认头 `X-AirCreach-Confirm` 原样放进 `confirm`。控制服务按令牌逐请求解析主体（`identity.Bearer`）：令牌存在、未过期、被代表的账号存在且未停用，否则 `AIR-DENIED`。授权按该账号的角色求值：网页用户和他在 CLI 上的权限完全相同，root 级操作也可在网页上做，用 `critical` 档确认。
- **确认档**：主机代理的操作不在定义里标档，而由操作表 `api.Ops` 的 `Spec.Confirm` 导出：`critical`（按住确认，高风险）或 `standard`（点击加确认气泡）。控制服务转发这些操作时按导出的档位检查网页请求的 `confirm`（必须等于 `"<档>:<op>"`）和只读模式，主机代理分派器不再检查。装配检查强制：账号能发的写操作（非 `internal`）必须有档；读操作和 `internal` 写操作（如 `plan.apply`，确认已在控制服务的业务操作上完成）必须没有。
- **退出与吊销**：`POST /api/logout` 调 `identity.logout` 删除会话；`identity.passwd` 改口令后该账号全部会话失效；`identity.account.disable`、`identity.account.delete` 在同一事务里删除该账号的全部会话。
- **上限**：委托连接总数 16（`daemon.MaxDelegate`），每个被代表用户另有并发上限；`web.read_only` 为真时（只用于内部测试）委托连接上的写操作一律拒绝并审计。
- **OIDC**：控制服务额外提供 `/.well-known/openid-configuration`、`/oidc/jwks`（转发只读操作，按协议原样输出 JSON）、`/oidc/authorize`（302 到控制台同意页 `/console/oidc/authorize`）、`/oidc/token`（表单请求，`client_secret_basic` 或 `client_secret_post`；拒绝时按 RFC 6749 返回 `{"error":"invalid_client|invalid_grant|..."}`）。带 `Authorization: Bearer <访问令牌>` 的 `/api/op/*` 请求以 `via=oidc` 转发，与 cookie 会话走同一个 `Bearer`。
- 审计记录 `delegate`（控制服务账号）与 `via`；`via` 对任何连接都只是标注，不改变授权。

**控制服务 → 主机代理的内部通道**（同一抽象：主机代理侧 `daemon.Admission` 验证，控制服务侧 `server.Link` 出示）：

| 模式 | 主机代理配置 `web.channel` | 控制服务配置 `agent` | 校验 |
|---|---|---|---|
| unix（默认） | `{"mode":"unix"}` | `{"mode":"unix","socket":"/run/airctl/api.sock"}` | SO_PEERCRED 认出控制服务账号 |
| tcp（双向 TLS） | `{"mode":"tcp","listen":"0.0.0.0:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"}` | `{"mode":"tcp","addr":"ctl-host:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"}` | TLS 1.3 双向认证：客户端证书须由主机代理的内部通道 CA 签发、CN 为 `aircontrol-service-ctl`、序列号是该内部通道当前未吊销的那张；主机代理证书按名字 `airctld` 校验 |

传输必须显式选择；选 tcp 必须写 `cert_file`（`<root>/.airctl/secrets/channels` 下），可以监听任意地址。认证只有两种：unix 靠内核，tcp 靠双向 TLS，没有共享密钥。

**内部通道 CA**（`internal/app/linkca`，只在主机代理）：

- **材料**：`<root>/.airctl/secrets/linkca/` 下 `ca.pem`（CA 证书，ECDSA P-256，十年）、`ca.key.cred`（CA 私钥，经 systemd-creds 封存；只有 `linkca` 调用 `spi.Creds.Open`，archtest 规则 `creds-open`）、`issued.json`（签发与吊销记录，root 0600）。签发记录不进 airctl.db：恢复数据库不能把吊销的证书恢复成有效。
- **客户端证书包**：`cert_file` 是一个文件，依次为客户端证书、`EC PRIVATE KEY`、CA 证书，root:<控制服务组> 0640，原子写，证书与私钥不会错配；必须在 `<root>/.airctl/secrets/channels` 下（root:<控制服务组> 0750，控制服务只读）。启动时没有包或 7 天内到期就签发（90 天有效），之后每小时检查一次续期。控制服务每次拨号重新读包，轮换与续期对下一次拨号生效。
- **续期与吊销**：证书只经 `Link.Rotate` 一个入口更换，它持有一把锁，比对“当前序列号仍是预期的那张”后签发下一张并吊销之前的全部。每小时的续期（`Link.Renewals` → `Ensure`）在到期前 7 天调用它；管理员发现证书包泄露时用 `airctl cert channel revoke ctl --serial HEX --reason TEXT`（op `cert.channel.revoke`，仅管理员、按住确认、只读模式拒绝）：控制服务的 cert 模块经 `Planner.Change` 发一步计划（意图 `linkca.issue`，目标 `ctl`，expect 为被吊销的序列号，不带载荷），主机代理在同一把锁里先登记撤销（备份 `issued.json` 与证书包），再生成新私钥、签发并原子写新证书包；吊销即换发，控制服务内部通道不会没有证书，控制服务下次拨号读新包。计划提交后 Finisher 写事件 `cert.channel_revoked`（`{request_id, op_id, by, via, link, serial, fingerprint, generation, new_serial, new_fingerprint, new_generation, reason}`）并通知管理员（去重键 `cert.channel_revoked:<serial>`）；请求合法但没吊销成（序列号不是当前、计划失败或回滚）发 `cert.channel_revoke_failed`（带 code）。`airctl cert channel list`（`cert.channel.list`）列出 ctl 的全部证书与指纹。`system.config.show` 里各内部通道的 `current` 是证书的签发代数。
- **吊销立即生效**：准入时主机代理把对端证书记进连接（`access.Peer.Cert{Link, Serial}`），之后每读到一个请求帧、每写一个流式中间帧之前都再问一次 `CA.Valid`（与握手同一个判断）；无效就回 `AIR-DENIED`（certificate revoked）并关闭连接。已经在处理的请求照常收到最终回复（吊销请求本身多半就在被吊销的连接上），`system.events` 流在下一帧结束。`issued.json` 的读取按文件身份（设备、inode、大小、mtime 纳秒）缓存，文件被原子替换或被计划撤销恢复后下一次查询重新读；来源仍然只有这个文件。
- **服务端证书**：只在内存里，30 天有效，到期前 7 天换新。
- 带明文的 plan 仍然只走本机 unix 内部通道：双向 TLS 内部通道的 `Private()` 为 false，主机代理对任何 TCP 对端都拒绝。

**系统分区**：主机代理与控制服务来自配置文件的设置归在 system 组：`airctl system config show`（op `system.config.show`，仅管理员）按分区列出主机代理（root、socket、unit 目录、对账间隔、远程 CLI 监听与会话期）、控制服务（unit、委托账号、会话期、只读开关、内部通道方式与监听、OIDC issuer）和各已配置内部通道的证书代数；不含任何密钥材料。同组还有 `system control restart`。改它们是改配置文件并重启主机代理。可在运行时改的设置全部走 `setting.*`（`airctl setting`，见 §7 `control/app/setting`），例如 `airctl setting system set identity.oidc.rotation_grace_seconds 1800`（仅管理员、网页上按住确认）。
**远程 CLI**（另一台机器上的 airctl）：入口在控制服务。控制服务配置 `remote_cli` 段 `{"listen":"0.0.0.0:7445","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem","session_ttl_seconds":28800}` 后多开一个 TCP 监听（`control/server.Remote`），准入是双向 TLS（见下）。主机代理配置的 `remote_cli` 段只剩 `cert_file`（内部通道 CA 签发与续期入口证书包用，要求有 `web` 段）。准入后每个请求必须 `via=remote-cli`、不带确认与代理身份；不带令牌只能登录（`identity.login`），带令牌按会话解析为该账号（`Delegate=remote-cli`），授权与本机 CLI 相同，主机代理操作照常经内部通道转发。会话有效期取控制服务的 `remote_cli.session_ttl_seconds`。客户端：`airctl --remote 主机:7445 --remote-cert ~/.config/airctl/remote.pem --remote-cert-key ~/.config/airctl/remote.key identity login 账号`（也可用环境变量 `AIRCTL_REMOTE`、`AIRCTL_REMOTE_CERT`、`AIRCTL_REMOTE_CERT_KEY`），令牌存 `~/.config/airctl/session`（`0600`，不打印）；`identity logout` 删除会话与令牌文件。

**远程 CLI 的信任方式（双向 TLS）**：

| 主机代理 `remote_cli` | 控制服务 `remote_cli` | 客户端 |
|---|---|---|
| `{"cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"}` | `{"listen":"0.0.0.0:7445","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem",...}`，任意地址 | `--remote-cert-key` 自己的私钥（0600）+ `--remote-cert` 内部通道 CA 签的证书 |

- 主机代理的内部通道 CA 给入口签服务端证书包（名字 `airctl-remote`，root:<控制服务组> 0640）。客户端不查服务端证书的吊销，所以入口证书是短证书：有效期 24 小时，主机代理每小时检查一次，剩不到 12 小时就换新。换新不吊销旧证书，**入口私钥泄露后的暴露窗口最长 24 小时**（到旧证书自然过期为止）。控制服务每次握手重读这个包。
- 远端主机：`airctl cert remote-cli request --key FILE` 在本机生成 ECDSA P-256 私钥（0600，已存在就沿用）并打印证书请求；私钥从不离开远端主机。
- 管理员：`airctl cert remote-cli issue NAME --csr FILE [--out FILE]`（op `cert.remote_cli.issue`，仅管理员，点击确认）由控制服务的 cert 模块发 plan（意图 `linkca.issue`，目标 `remote/<NAME>`，expect 为当前证书序列号），主机代理签发 90 天的证书（CN `airctl-remote-<NAME>`）并吊销同名旧证书；`cert remote-cli revoke NAME --reason TEXT`（`cert.remote_cli.revoke`，按住确认，经 `Planner.Change` 发意图 `linkca.revoke`，提交后写事件 `cert.remote_cli_revoked`，形状同 `cert.channel_revoked`、没有 new_*）；`cert remote-cli list`（`cert.remote_cli.list`）。签发记录只在主机代理的 `<root>/.airctl/secrets/linkca/issued.json`，plan 的撤销步骤是这个文件的备份；ctl.db 不存证书。
- 准入：TLS 1.3，客户端证书须由内部通道 CA 签发；控制服务在握手时和之后每个请求之前都经内部通道问主机代理 `system.remote.verify`（仅内部通道），序列号必须是该名字当前未吊销、未过期的那张。吊销从下一个请求起生效：已建立的连接下一个请求得到 `AIR-DENIED` 并被关闭；主机代理不可达时拒绝。
- 会话与之前一样：连接准入之后仍要 `identity login --remote` 拿会话令牌，证书只决定能不能连上。

**重启控制服务（先回执后重启）**：`airctl system control restart`（op `system.control.restart`，仅管理员，按住确认）重启 `web.control_unit` 指定的 unit。网页上的这个请求本身经控制服务到达，先重启就收不到回复，所以顺序固定为：journal 操作提交（这就是回执，回复里带 op id）→ 回复发出 → 再经 D-Bus 重启 unit。"回复之后再做"由分派器的 `module.Receipt{Result, Then}` 统一提供：处理函数返回回执与后续动作，分派器先发 Result，再在后台（脱离请求的 context）执行 Then；重启本身是 `module.SelfRestart`（网关重启用同一个）。重启结果发事件 `control.restarted` 或 `control.restart_failed`，失败同时通知管理员。崩溃恢复：提交前崩溃一律回滚（尚未重启任何东西）；回执之后、重启之前崩溃，启动恢复时补发 `control.restart_failed` 并通知管理员，控制服务照旧运行，需再执行一次 `airctl system control restart`（见上文“回执之后的工作”）。

**谁负责什么**：凭据模块（`app/secret`）只存取 `secret://` 引用的值并交付给服务；内部通道证书由主机代理的内部通道 CA 签发与续期，出示在控制服务，验证在主机代理；`__credexec` 只是凭据交付链的最后一步（服务启动时把 `$CREDENTIALS_DIRECTORY` 里的凭据按 `env:`/`arg:` 注入目标程序后 `execve`），不参与认证；身份模块管口令、令牌与主体解析。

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
| 执行 | 宿主以**当前登录用户**的会话调 `POST /api/op/{op}`，带头 `X-AirCreach-Plugin: <id>`；桥再次校验"插件已启用且该 op 在其白名单内"，把 `via` 设成 `web:plugin:<id>`；主机代理照常按该用户本人的权限求值，写操作审计里带插件 id |
| 不能进白名单的 op | `AdminConsole` 类（§13.7）；安装时清单含这类 op 直接拒绝 |

**注册、发现、加载流程**：
1. 管理员在本机运行 `airctl plugin install DIR`：CLI 把目录打成压缩包（≤ 2 MiB，受 4 MiB 帧上限约束），发 `plugin.install`（`AdminConsole`，journal 型）；主机代理校验清单、拒绝路径穿越与未知字段、计算内容摘要，解到 `<root>/.system/plugins/<id>/`（root:root 0755，桥以只读方式读取），写 `plugins` 表，**默认未启用**。
2. `airctl plugin enable ID`：启用（`AdminConsole`）；摘要与记录不一致拒绝。`disable`、`remove` 同理。**安装与启用只能由管理员在本机命令行做，网页上没有上传入口。**
3. SPA 启动时 `GET /api/session` 带回已启用插件及挂载点；侧栏/概览按挂载点创建 iframe，`src=/plugins/<id>/<entry>`。
4. 桥启动时和每次插件列表变化时，对已启用插件的文件重新计算摘要，不一致则该插件不提供服务并发 `warning` 通知。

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
| `plugin.list`、`plugin.show` | RoleRead | Read | none / plugin | 普通用户只看到已启用的（桥用它生成会话里的插件列表） |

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

- Node 只在**构建时**使用：AirCLI-Web 自己构建出 `dist/`，`tools/websync` 核对指纹后放进 `internal/webui/site/`，再 `go build`（现行做法见 §7.10）。
- `internal/webui/site/` 不提交构建产物，没有产物时二进制只带占位页，这样没有 Node 的环境也能 `go build`、`go test`。
- 对齐靠两样东西，都不是版本号：
  1. **固定提交**：airctl 记录的子模块提交就是出货的前端，一对一；
  2. **契约指纹**：op 表生成的 TS 类型与内容指纹（§14.1）——后端改了 op 的参数，前端换上新的 `contract.ts` 后编译就会在不匹配处失败，改完才能再固定新提交；连接时与每个请求都校验指纹。
- 改一个 op 的工作流：改 Go → `go run ./tools/apigen`（写 `internal/contract/`）→ 前端复制 `contract.ts` 并修类型错误 → 提交前端 → 更新子模块指针 → `scripts/check.sh` 与前端的构建都通过。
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

## 14. 前后端接口契约

### 14.1 契约自动生成，指纹不一致就拒绝

开发阶段没有任何版本号，所以"兼容"不存在，要做的是**让不一致在最早的地方失败**。

**契约是什么**：全部 op 的名字、策略类别、效果（`read` / `write` / `self_service`，与 `access.capabilities` 同一规则）、确认档、资源（种类与参数字段）、是否流式、是否敏感、参数与结果的结构，以及错误码、原因词（`policy.ReasonCodes`）和设置项（键、范围、种类、默认值、取值约束）。唯一来源是代码：`api.Ops`（参数与结果类型）加两个平面的 op 表（类别、效果、确认档）与设置目录。

**结果类型**：`api.Spec.Result` 是结果的 `reflect.Type`（`res[T]()`）；两个分派器把每个 handler 的结果（流式 op 的每条消息）交给 `Spec.Conforms` 核对，不符就以 `AIR-INTERNAL` 失败，不把错误的形状发出去；缺结果类型的 op 是装配错误（`wiring.tables` / `complete`，有反例测试）。

**生成器** `tools/apigen`（开发工具，`go run ./tools/apigen`）：用两个平面的 `wiring.Build`（空依赖）取 op 表与设置目录，反射把 Go 类型转成结构描述（字符串、整数、数字、布尔、数组、映射、未知、引用、匿名对象；字段名取 JSON tag，`omitempty` 或指针即可选，嵌入结构展开，`[]byte` 与 `time.Time` 为字符串，`json.RawMessage` 为未知；命名结构体只在 `types` 里出现一次），写出 `internal/contract/contract.json`（键与列表排序，同一输入同一字节）与 `contract.ts`（指纹常量、错误码/原因词/设置键/op 名的联合类型、全部结构体的 interface、`OpParams` / `OpResults` 映射、`ops` 与 `settings` 常量表）。它的测试（`TestCurrent`）在提交的生成物与代码不一致时失败（`go test ./...` 与 `scripts/check.sh` 都跑），另有类型转换表、指纹随内容变化、缺结果类型拒绝的测试。

**契约里的文案（`messages`）**：每项 `{key, params, text}`，`params` 是 `[{name, kind}]`（按名字排序），`kind` 来自目录文本里的 `{name:kind}` 写法：`text`（默认）、`time`（UTC 的 RFC3339 字符串，由 `api.TimeArg` 生成）、`duration`（整数秒，由 `api.DurationArg` 生成）。前端看到 `time` 就按用户时区格式化，看到 `duration` 就按用户语言格式化时长；`contract.ts` 的 `MessageParamKind` 是这三个词的联合类型。

**指纹** = `contract.json` 字节的 sha256（十六进制），`internal/contract` 嵌入 `contract.json` 并算出 `contract.Fingerprint`。指纹是内容的哈希，不是有序的版本号：只有"一样"和"不一样"。

**检查点（全部是拒绝，不降级）**：
1. **后端提交时**：生成物与代码一致（上面的测试）。
2. **页面连接时**：`GET /api/contract`（无需登录）应答 `{fingerprint, contract}`；SPA 与自己编进去的指纹比较，不一致就整页提示"前后端不匹配，请刷新"，不发任何 op。
3. **每个请求**：已登录账号经网页的请求（`Via` 为 `web` 或 `web:*`）必须带头 `X-AirCreach-Contract: <指纹>`，控制服务分派器在解析参数之前比较（`dispatch.Dispatcher.Contract`，装配时取 `contract.Fingerprint`），缺少或不同 → 409 `AIR-CONTRACT`（专用错误码，信封 `error.code`；前端按代码判断，不再匹配文字），审计 intent 为 `invalid`。这一条专门对付"升级之后，浏览器里还开着旧页面"（§15）。登录、登出（还没有账号，用户的明确动作）、OIDC 的 Bearer 令牌（第三方客户端）与 CLI 不带。

不变量：生成物不手改；前端仓库把 `contract.ts` 复制到自己的 `src/contract/` 后编译，后端不读前端仓库。

---

## 15. 规划（未实现）：airctl 自身的升级通道

### 15.1 现状

`airctl admin install` 兼管首次安装与升级（"install or upgrade to this binary"）：对将被改动的路径与两个 unit 的状态做快照（`port.Snapshots`）→ 写 `<root>/.airctl/bin/airctl-<release>` → 原子替换 `/usr/local/bin/airctl` 链接 → 写配置与 unit → D-Bus `Reload`/`Enable`/`Start(socket)`/`Restart(service)`。已经具备的关键性质：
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
| 6 回滚 | `Rollback(快照 ID)`（逐字节还原文件与 unit 状态）→ `Restart` → 对旧版本做同样的健康检查 → 报告失败原因并以非零退出；主机代理起来后读标记文件 `<root>/.airctl/data/host/upgrade.json` 给管理员发 `error` 通知"升级失败，已回滚到 <release>" | 若回滚后旧版本也不健康：停下并保留现场，明确提示人工介入 |
| 7 收尾 | 保留上一个二进制（`airctl-<旧 release>`），默认只保留最近 2 个，多余的由 `admin upgrade --prune` 删除 | — |

关于"不中断"，说清楚边界：
- **监听 socket 不断**（systemd 持有），升级窗口内的新连接排队等待，窗口通常是几秒（取决于恢复与清扫耗时）；`Backlog` 提高到 256，CLI 与控制服务对连接失败重试 3 次（读操作）。
- **在途的连接会被断开**：已发出但未完成的写请求，客户端收到的是连接断开，不是结果。CLI 对写操作**不自动重试**，提示"用 `airctl audit exec list --request-id` 或 journal 查看是否已完成"。这正是审计"先意图后结果"（§9.4）能帮上的地方。
- 这是**重启式升级**，不是进程内热补丁：不做 fd 传递、不让新旧进程并存。理由：socket 激活已经解决了"监听不断"，再做并存要让两个进程同时写同一个 SQLite，风险大于收益。

systemd 侧要补的两项（实现时在 `RenderService` 里加）：`TimeoutStopSec=30`；`WatchdogSec=30s` 已由基础框架任务启用（主机代理按 `WATCHDOG_USEC` 的一半发送 `WATCHDOG=1`）。

### 15.3 配置与数据库不做迁移

- 配置文件解析是严格的，新二进制遇到旧配置里已删除或改名的字段会拒绝启动（有错误来源）；数据库没有迁移机制，换 schema 就手动迁移（`docs/operations/manual-migration.md`）。升级预检因此会在影子运行里发现问题并中止，而不是带着旧配置硬上。

---

## 16. 规划（未实现）：文档站

### 16.1 目标

把 `docs/architecture/` 渲染成可浏览的静态站点：层级导航、代码高亮、内嵌 `docs/architecture/graph/index.html` 的 3D 分层视图；纯静态输出，**部署方式待定**。

### 16.2 候选比较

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

### 16.3 推荐：mdBook

理由：单个二进制，**airctl 仓库继续不需要 Node**（Node 只存在于前端仓库，与 §13.11 的原则一致）；现有 Markdown 一个字不用改，只加一个 `SUMMARY.md`；高亮与静态文件复制开箱即用，3D 视图就是一个 `<iframe src="graph/index.html">`；品牌样式用附加 CSS 覆盖变量即可。

已知的弱点与应对：
- 页内标题不进侧栏、`modules.md` 很长：先用页内目录插件（如 `mdbook-pagetoc`，实装时核对），不急着拆文件——代码注释里有多处"`modules.md` §x.y"的引用，拆文件会让它们失效，真要拆时同步改这些引用；
- 中文全文搜索弱：靠导航与页内目录，可接受；若成为痛点，再换 VitePress（备选，文档不用改）。

### 16.4 结构草案（实现时才建）

```
docs/architecture/
  book.toml            title = "AirCreach airctl 架构"，language = "zh-CN"，src = "."，build-dir 指向仓库外的临时目录
  SUMMARY.md           总纲 → 模块设计（按 §1…§16 分组）→ 表结构 → 审查 → 3D 分层视图
  graph.md             一个全宽 <iframe src="graph/index.html">，外加"单独打开"的链接
  theme/aircreach.css  附加样式：暗色默认，沿用前端仓库的品牌变量名
```

- 检查：一个 Go 测试 `TestDocsSummary` 保证 `docs/architecture/*.md`（除 `SUMMARY.md`）都出现在 `SUMMARY.md` 里、`SUMMARY.md` 里的链接都存在、`graph/index.html` 存在——这样不装 mdBook 也能在 `scripts/check.sh` 里守住"文档站不丢页"；真正的渲染由 `scripts/docs.sh`（调 `mdbook build`）完成，不放进 `check.sh`（避免没装 mdBook 的环境失败）。
- 3D 视图由 `go run ./tools/archgraph` 生成、测试保证与代码一致；文档站只是引用它，不拷贝。
- 版本标记规则同样适用于这些文档。

### 16.5 部署（待定，列出选项，不做决定）

| 选项 | 优点 | 代价 |
|---|---|---|
| 网关模块（Caddy 适配器）提供静态目录，经控制服务登录后可见（内部可见） | 不出内网；复用已有网关与登录 | 要在网关配置里加一个站点；构建产物要同步到服务器 |
| 公开托管（如代码托管平台的静态页） | 免运维 | 需要推送仓库，**要用户单独批准**；架构文档是否适合公开也要先判断 |
| 内嵌进 airctl 的网页前端（`/docs`） | 一个入口 | 二进制变大，文档与产品发布绑定，不推荐 |

---

## 多节点（node）

控制面模块 control/app/node：Hub 启停、join token、名录、签名期望状态、同步任务与异地恢复任务。操作面见 docs/spec/api.md 的 node.*；表见 schema.md / ctl DDL。
