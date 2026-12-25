# 服务契约与单一策略入口

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md)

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
	Home        string       `json:"home,omitempty"`  // 服务根名（managed 与收养的 systemd 服务必填，缺省 services）；Docker 收养与登记没有目录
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
	Kube    *KubeSpec    `json:"kube,omitempty"`    // kind=kube 时必填（adopted 或 registered 的工作负载；airctl 只接管工作负载，不创建）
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
| `service.create`、`service.update`（整份替换，CAS；runtime kind 与 unit 不可改）、`service.desired_state.set` | authorized | 写 / standard | `service.register`（登记交给主机代理，带 `ref`） |
| `service.delete` | authorized | 写 / critical | 已安装为 `AIR-CONFLICT`；`service.forget` |
| `service.install` | authorized | 写 / standard | `unit.dropin.apply`（expect = 当前 drop-in 摘要）→ `service.enable` → `service.start`（运行中则 `service.restart`）；启动后不是 running/starting，整组回滚 |
| `service.start/stop/restart/reload/enable/disable` | authorized | 写 / standard | 记录本身排除一切生命周期操作时（registered 的服务：airctl 从不改它；未 install 的 managed 服务）为 `AIR-CONFLICT`；否则看主机代理报告的 `capabilities`（已按相位收紧：start ← stopped/failed，stop ← running/starting/degraded/paused，restart ← running/degraded/failed，reload ← running 且 unit 有 ExecReload=），不支持为 `AIR-UNSUPPORTED`（带原因，不发 plan）；支持则对应的 `service.*` 意图一步；`service.status/list/show` 的 `ServiceInfo.capabilities` 同样折算记录：这两种记录的每个生命周期操作都是 `ok=false`，`reason` 就是操作本身会回的拒绝原因（读取能力照主机代理报告），界面不会显示一个按了必被 409 拒绝的按钮 |
| `service.uninstall` | authorized | 写 / standard | managed：`service.stop`（在运行时）→ `service.disable` → `unit.dropin.remove`；adopted：`unit.dropin.remove`（`restart: true` 时接 `service.restart`），并解除收编 |
| `service.backup` | authorized | 写 / standard | systemd 服务：`service.backup`，主机代理以登记的运行身份打包服务目录；Docker 容器服务（含登记的，只读容器）：计划步骤 `service.ext` `backup`（可撤销，撤销=删归档），归档容器配置与所选挂载的数据（`mounts`，缺省全部 bind 与 volume 挂载） |
| `service.restore` | authorized | 写 / critical | Docker 容器服务（接管的，或已安装的 managed）：计划步骤 `service.ext` `restore`（不可撤销，独占计划）；归档必须来自容器当前的镜像 |
| `service.template.list` | authorized | 读 | 内置的受管容器模板（只读数据；`service.create` 用它的契约） |
| `service.compose.history`；`service.compose.show`；`service.compose.import`；`service.compose.set` | authorized | 读；读；写 / standard；写 / critical | compose 项目文件的版本（ctl.db `config_versions`）；set 发计划步骤 `service.ext` `compose.write`，提交后同一事务记版本 |
| `service.adopt` | authorized（`ExplicitOnly`） | 写 / critical | 把已 create、未 install 的 managed 记录绑到一个候选 unit（`source=unit`、`ref`）：先 `dry_run` 得到将记录的契约与 `preview` 摘要（sha256(Digest + origin + revision)），再带 `preview` 提交；没有 preview 为 `AIR-INVALID`，摘要不符（记录或 unit 变了）为 `AIR-CONFLICT`；候选被排除（airctl 自己的 unit）为 `AIR-SAFETY-CHECK`；只改 ctl.db，登记随 install。容器（`source=container`）不需要先 create：dry run 经 `state.candidates` 解析 ID、`state.object` 读重启策略与相位，期望运行态取当前相位（running/starting/degraded/paused 为 running，其余 stopped），preview = sha256(Digest:state:revision)；提交时新建 adopted 记录并在同一 plan 里 `service.register`；同名的 docker 记录已在（容器被重建、身份漂移）就换绑到新 ID（重启策略沿用记录的）；收养的容器 install/uninstall/backup 一律 `AIR-CONFLICT`，`service delete` 释放它（只忘记登记，容器不动）。进程（`source=process`，参数 `process{pid,start}` 与要保留的环境变量名 `env`）：dry run 经 `state.process` 取快照，契约为 managed systemd 服务——argv[0] 换成 exe、其余参数原样，工作目录必须在服务目录内（否则 `AIR-INVALID`），运行身份是进程的账号，只保留所列变量（疑似秘密的名字被契约校验拒绝，要求改用 secret:// 凭据），监控端口取进程树监听的端口；结果另带进程快照（含 start，CLI 真跑时回填）、将安装的 unit 文本与交接说明（停机窗口、原日志文件、失败时原样拉起）；preview = sha256(Digest:pid:start:revision)。提交是一个计划：`service.register` → `unit.dropin.apply` → `service.enable` → `process.stop`（expect pid:start）→ `service.start`，任一步失败整组回滚并拉起原进程。名字不存在则新建记录；已存在则必须是已 create 未 install 的 managed 记录，且 argv、工作目录、运行身份与进程一致（`AIR-CONFLICT`），这是需要 run-as 等批准的契约的路径（新建记录需要批准时真跑为 `AIR-DENIED`，dry run 在 notes 里说明）；进程不可收养为 `AIR-SAFETY-CHECK` |
| `service.register` | authorized（`ExplicitOnly`） | 写 / standard | `service.register`（`ref` 必填）；容器或 Compose 项目（`ref.kind=docker`）传入名称或项目名，控制服务从 `state.candidates` 解析完整对象标识写入契约，找不到返回 `AIR-NOT-FOUND`，同一对象已有服务记录返回 `AIR-CONFLICT`，带运行身份参数返回 `AIR-INVALID`。该操作把尚未纳入目录的运行时对象登记为服务，不属于已登记服务的操作家族，须按名字授予 |
| `service.candidates` | authorized（`ExplicitOnly`、`NoOpen`） | 读 | 读 `state.candidates`：各就绪运行时里还没有服务记录的对象（systemd：非模板的 .service；docker：全部容器；process：可收养的进程树，见 daemon-spi 7.5），带不可收养原因；不得被 `service.*` 通配覆盖或 `service.show` 打开；未认领项保留，已认领项按 `service.show` 完整事实过滤 |
| `service.run_as.grant/revoke`、`service.sandbox.grant/revoke` | authorized（`ExplicitOnly`） | 写 / critical | 只改 ctl.db。批准或收回服务特权，不属于已登记服务的日常操作家族，须按名字授予 |
| `service.redeliver` | internal | 写 / standard | 见 §4.4 的重投递 |
| `service.list/show/status/logs/stats/builtin.list`、`system.status` | authorized | 读 | 读 `state.service`、`state.logs`（游标 → 起始时间 → 末尾行数，最多 2000 行、1 MiB，`cut` 表示截断）、`state.stats`（资源采样，不支持的计数为 -1）、`state.host`（固定布局）、`state.roots`（服务根，每次现读）；列表与状态项按 `service.show` 完整权威事实逐项过滤 |
| `service.unit` | authorized | 读 | 读该服务已安装的 AirCreach drop-in 原文 |

- 每个写请求一个 ctl.db 事务；需要改机器的在 plan 提交后才落库（`Finish` 结算）。业务事件 `service.*`（`reconcile.BusinessKinds`）在提交后发出。
- 收编服务的 uninstall 由操作者选择是否重启：`restart` 对收编服务必填，缺省为 `AIR-INVALID`，什么都不做；`true` 时原来在运行的单元在同一个 plan 里按厂商配置重启；`false` 时运行中的进程带着 airctl 的配置直到下次重启（结果消息写明）。managed 服务带 `restart: true` 为 `AIR-INVALID`。CLI `airctl service uninstall NAME [--restart|--no-restart]`：两个都给是用法错误；都没给时先查 `service.show`，收编服务在终端里问“卸载后按厂商配置重启？[y/N]”，标准输入不是终端或带 `--yes` 时以用法错误退出（退出码 2）。
- 仅登记（`registered`）的容器服务只作观测，其生命周期写操作返回 `AIR-CONFLICT`；受管与收养的容器服务可按当前相位与能力描述符执行生命周期与扩展操作（详见 §1.6 与 §1.9）。日志来自 Engine API（多路复用帧，游标 `<unix 纳秒>:<同一纳秒已交付行数>`），采样来自一次性 stats。
- 内置服务：`service.builtin.list` 列出 `Builtins`（`ctl`）的 unit、状态与管理命令，见 §7.8.1。

### 1.6 主机代理侧

- `app/plan.DropIns`（`unit.dropin.apply/remove`）：drop-in 写在 `/etc/systemd/system/<unit>.d/50-airctl.conf`，root 0644，原子写。底线（`domain/machine`）：unit 必须属于已登记的服务，drop-in 写的运行账号就是登记的账号；只有登记为特权的服务能以 root 运行；例外运行（非 ops 账号、root、relaxed）要求程序链封死、服务目录 root 所有且组和其他人不可写；drop-in 叠在它扩展的主 unit 上校验，reload 后 unit 必须能加载。
- **底座**：systemd 不加载只有 drop-in、没有主 unit 的单元（`LoadState=not-found`），所以没有厂商 unit 时执行器在 `/etc/systemd/system/<unit>` 写最小底座（首行 airctl 标识注释、`[Unit] Description`、`[Install] WantedBy=multi-user.target`），覆盖字段仍全在 drop-in 里。已经有 unit 文件时从不写底座；卸载时底座只在首行是 airctl 标识时删除。其他管理员的 drop-in 不动。
- 执行器先备份 drop-in 与底座、记下撤销步骤，再写文件、经 D-Bus `Reload`、核对 `LoadState=loaded`；撤销时先还原文件再 reload。
- `app/plan.Lifecycle`（`service.start/stop/restart/reload/enable/disable`，target 是服务名）：按登记的 `ref` 选后端，`Describe` 复核对象级能力（unit 不存在、masked、没有 ExecReload=），记 `spi.Inverse` 的撤销步骤（journal kind `plan.service.<action>`，载荷是 `spi.Ref`）后 `Act`；start/restart 后不是 running/starting 即失败。相位门槛只在控制服务检查（计划发出时的快照），主机代理不重复。主机代理和控制服务自己的 unit 由 `service.register` 的底线拒绝登记。
- 观测：`spi.Backend.Observe(Ref)` 返回 `Observation`（Present、`Native.Systemd`：LoadState、LoadError、ActiveState、SubState、UnitFileState、FragmentPath、DropIns、ExecStart、User、Group、WorkingDir、MainPID、NRestarts、ExecMainStatus、CanReload；Artifact）。`host/systemd.Backend` 读 D-Bus 属性，`DropIns` 不含 airctl 自己的片段，`Artifact` 是 airctl 的 drop-in 原文。`app/observe` 用 `machine.SystemdPhase` 得出相位，把 `Describe` 的能力按相位收紧后放进 `state.service`；它每 `ProbeEvery` 探测一次各运行时，状态变化时发 `host.runtime_changed`。Backend 的写只有 `Act`，只由生命周期执行器调用。
- Docker 后端（`host/docker`，Engine API over unix socket，配置 `runtimes.docker.socket`，默认 `/var/run/docker.sock`）：版本协商 T = max(1.41, MinAPIVersion)，T 高于引擎 ApiVersion 为 unreachable；四态 not_installed（无 socket 且 D-Bus 上没有 docker.service/docker.socket）、stopped（unit 在但都不活动）、unreachable（ping 失败、权限不足、引擎太旧）、ready，判断不看 PATH。`Watch` 订阅 `/events`（容器与主机代理事件，忽略 exec_* ），没有 socket 时用 inotify 等 socket 出现；订阅断开按退避重订，每次重订发一次 `runtime.object_changed`（主题是运行时）让 reconcile 补一轮。`Start`/`Stop` 经 D-Bus 启停 docker.service（plan 意图 `runtime.start`，撤销是停止，启动后必须重新探测为 ready）。`state.runtimes` 每次现探测（状态变化发 `host.runtime_changed`），`state.docker.inventory` 读镜像、网络与卷。
- 引擎 flavor 与可配置端点：`runtimes.docker.socket` 可指向 Podman 的 API 服务（rootful `/run/podman/podman.sock`），`runtimes.docker.engine_unit`/`socket_unit`（默认 docker.service/docker.socket，Podman 为 podman.service/podman.socket）是探测四态与 `runtime start` 用的 unit，`runtimes.docker.daemon_json`（默认 `/etc/docker/daemon.json`）是引擎配置文件。探测从 `/version` 的 Components 识别 Podman（名为 `Podman Engine`）：`state.runtimes` 的 `flavor=podman`，协商下限为 1.40（Docker 为 1.41），`unsupported` 列出 podman 没有的 runtime 级扩展及原因（engine.show/preview/set），服务级的 logs.clear 在描述符里置灰。Quadlet（.container/.pod/.kube 经 systemd 生成器变成普通 unit）按 systemd 服务登记或收养（`service adopt --unit NAME.service`），不经 Docker 运行时。
- 网络与卷：runtime 级扩展 network.create/remove、volume.create/remove（写为点击确认，删卷为长按确认）与服务级 network.connect/disconnect（authorized）；删除前自己检查使用者（网络的 Containers、容器列表里的卷挂载），引擎自带网络（bridge/host/none/podman）不删。列表读只有一个：`runtime.docker.inventory`（authorized，与其余 runtime 级读同级：它列出整台机器的容器名，不进 member 内置模板），带给删除确认的信息——网络：驱动、范围、是否 internal、是否引擎自带（`builtin`）、创建时间、标签、选项、地址池、正在使用的容器名（同 network.remove 的判据：引擎 inspect 的 Containers）；卷：驱动、范围、挂载点、创建时间、标签、选项、挂载它的容器名（同 volume.remove 的判据：含已停止的容器）。没有另起的 list/show 扩展；Docker 与 Podman 兼容层同一条路径。
- 引擎配置：engine.show/preview（读）与 engine.set（写，管理员，critical）。只改白名单键（live-restore、log-driver、log-opts.max-size/max-file、max-concurrent-downloads/uploads、shutdown-timeout、registry-mirrors、dns、debug），其余键原样保留；写文件（fsx，不跟随符号链接，保留权限与属主）后经 D-Bus 重启引擎 unit 并等引擎应答，起不来则写回原文件再重启并报 AIR-SERVICE-FAILED；撤销载荷是原文件内容，撤销时文件已一致且引擎应答则不重启。预演的警告按“当前”是否开了 live-restore 选消息键（本次重启才打开的 live-restore 不保护本次重启）。
- 容器终端：`service.ext.docker.exec` 是唯一的会话扩展（`ExtDescriptor.Session`，操作 `Stream`+`Session`）：高危、管理员、critical。控制服务授权后写审计 intent（会话打开），另拨一条链路连接以自己的身份发 `session.exec`（internal），两头转发帧；主机代理经 `spi.Terminal`（Docker 后端：`POST /containers/{id}/exec`，`/exec/{id}/start` 升级为原始流，没有终端时按 8 字节头分 stdout/stderr，`/exec/{id}/resize`，结束后读 `/exec/{id}/json` 的退出码）运行，第一帧给容器 ID，空闲 30 分钟或满 8 小时结束。会话结束时控制服务写审计 result（会话关闭）：容器、用户、是否终端、命令（`audit.Command`：脱敏、截到 256 字节）、结束原因、退出码、双向字节数、时长；输入输出内容不记录。会话独占它的连接，结束即关闭；会话外的 `session.input` 两个平面都拒绝（`AIR-DENIED`，原因词 `outside-session`，审计 deny）。网页经会话通道（`GET /api/session/channel` 的 WebSocket，`control/server/channel.go`）承载同一个会话：它只是传输适配——第一条消息是会话请求，交给同一个分派器（授权、critical 确认、审计），之后的消息经 `module.WithInbound` 作为 `session.input` 帧读入；Origin 必须是控制台自己，每条输入帧与每次保活重新核对登录凭据。
- Compose 项目：一个 compose 项目可以作为服务登记（外部，只读）或接管（来源 `compose`，规格只写项目名 `DockerSpec.Project`，受管创建拒绝）。只经 Engine API，不调用 compose 命令，AirCreach 不负责把项目拉起。成员是带 `com.docker.compose.project=<名字>` 标签的容器，一次性运行（`oneoff=True`）不算；相位按成员聚合（全跑 running、部分 degraded、全停 stopped）。组操作：start 按 compose 服务名的顺序启动没在跑的成员，stop 反序停在跑的，restart 全部重启；enable/disable 不支持（重启策略属于 compose 文件），reload 不支持。日志合并各成员、每行前缀 `<容器> | `、共用一个游标；统计为在跑成员之和。扩展：`compose.show`（成员与状态，公开只读）、`compose.files`（按 `com.docker.compose.project.config_files` 标签读文件，不跟随符号链接，每个 ≤1 MiB、最多 8 个；`Raw` 读，服务操作级）、`compose.write`（只作计划步骤，可撤销，保留属主与权限）、`compose.rebuild`（逐个按各自配置重建成员，失败的成员由 recreate 自行恢复并停在那里，不可撤销）。项目文件的文本按版本存在 ctl.db 的 `config_versions`（随服务删除）：`service.compose.history`（公开只读）、`service.compose.show`（含文本，服务操作级）、`service.compose.import`（读机器上的现状，内容变了才记新版本；登记的项目也可以）、`service.compose.set`（只对接管的项目；管理员、critical，因为 compose 文件能挂载宿主机；必须基于当前最新版本 `expect_version`，写文件的计划提交后在同一事务记版本）。写入文件不会自动重新拉起项目。Podman 上 compose.write/rebuild 不提供（只读）。
- 备份还原、镜像更新提示、内置模板：`service.backup` 与 `service.restore` 已彻底收口至 ACBK 加密容器格式（`zstd` + `aeadstream`）与 `backup_snapshots` 统一管理：宿主侧通过 `state.backup.stream` / `state.restore.stream` 与控制面流式传输确定性 tar（不落地裸 `.tar.gz` 或 `.remaps.json`），Spoke 节点支持 `direct` 与 `hub_relay`（复用既有 `StreamBlob (0x05)`）两种传输模式；快照列表统一由 `backup.snapshot.list` 提供。`service.restore` 保持管理员高危确认（`ConfirmCritical`），容器在跑则先停、流式解包写回挂载后按原状态启动；带 `remaps` 时按新规格重建容器并保持停止等待显式 `service.start`。`image.check`（公开只读）比较引擎里该镜像的 RepoDigests 与 `GET /distribution/<镜像>/json` 的摘要，`update` 为仓库有不同摘要；按摘要固定的镜像不适用；Podman 不提供。内置模板 `service.template.list`：nginx、redis、registry（固定大版本，端口除 nginx 外只绑 127.0.0.1，数据放服务目录下的 bind 挂载），CLI `service template list ID` 输出契约 JSON 供 `service create NAME --from-file`。
- Kubernetes 后端（`host/kube`，集群 REST API，用集群管理员 kubeconfig）：配置 `runtimes.kube.kubeconfig`（缺省依次找 k3s、RKE2、k0s、MicroK8s、kubeadm 的管理员 kubeconfig）、`runtimes.kube.namespaces`（允许的命名空间，空为除系统命名空间外的全部）与 `runtimes.kube.allow_remote`（允许 kubeconfig 指向别的机器上的集群；缺省拒绝）。探测三态：没有 kubeconfig 为 not_installed，kubeconfig 不可用或 `/version` 失败为 unreachable，否则 ready（带集群版本）。对象身份是工作负载的 UID，ref 为 `kube:<ns>/<kind>/<name>`。start/stop 改 Deployment 或 StatefulSet 的副本数（scale 子资源），restart 是 rollout restart（改 pod 模板的 restartedAt 注解）。`Watch` 订阅工作负载变更。服务级扩展：`kube.scale`、`kube.rollout.undo`（写）与 `kube.pods`、`kube.related`、`kube.hpa`、`kube.history`（读）。
- 运行时后端以 Linux `systemd`、`Docker/Compose` 与 `Kubernetes` 为核心。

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
- **授权**：扩展操作一律为 `ModeAuthorized`。服务作用域操作作用于已登记服务，属于 `service.*` 与 `service.ext.<运行时>.*` 家族；运行时作用域操作作用于引擎本身，属于 `runtime.*` 与 `runtime.ext.<运行时>.*` 家族。未标 `ExplicitOnly` 的操作可由对应前缀通配授予。`DangerHigh` 只将确认档定为长按（`ConfirmCritical`），普通写为点击确认（`ConfirmStandard`）；危险级别与作用域都不推导 `ExplicitOnly`。
- **执行**：读走内部通道只读请求 `state.ext`（日志导出的行在主机代理脱敏）；写是一个计划步骤 `service.ext`（载荷 `api.ExtStep`，target 是服务名或运行时，expect 是对象身份），执行器 `app/plan.Extensions` 先记后端给的撤销再动作；`final` 的步骤不可撤销，必须是计划里唯一的步骤，崩溃恢复问后端 `ExtDone` 判断是否已生效。动作换掉了对象时，主机代理把登记改到新对象（旧登记先记为撤销），控制服务的变更带 `Bind`：计划提交后把记录的容器 ID 改成主机代理登记的那个。长任务（镜像拉取）是 `ext.start`：先给回执（op id），任务在后台跑，任务目录 `state/tasks/<op>/` 与回执在同一操作里建立（没提交就撤销），日志是其中的 `log`、结束标记是 `end`，结果以事件 `service.ext.done`/`service.ext.failed`（数据是回执 op id）发布，`state.ext.task`/`runtime.ext.task` 读状态与最后 500 行；注册表凭据是 secret（`user:password`），只由 `app/task` 在任务内打开、用完清零。
- **能力折叠**：`Capabilities.Ext` 是后端报告的每个扩展现在能否做、为什么，控制服务再折入记录的限制：登记（registered）的服务扩展写一律不可（读保留）；受管服务未安装时全部不可；受管容器的 `Replaces` 扩展不可（用 install/uninstall）。`PlanOnly` 的扩展不出现在能力里。
- **受管容器**（`origin=managed`、`runtime=docker`）：契约写镜像、命令、普通环境变量（像密钥的名字一律 `AIR-SAFETY-CHECK`）、用户、端口、挂载（bind 的源相对服务目录，安装时创建；volume 是卷名），容器名就是服务名。`service install` = 一个计划 [`service.register`（建服务目录与 bind 目录）, `service.ext docker create`（要求镜像已在本机，带标签 `airctl.service=<名字>`，创建后启动）]；`service uninstall` = 只有 `service.ext docker remove`（final，保留卷、记录与目录）。已安装的受管容器改契约后要 uninstall 再 install。`service export` 把它渲染成 `docker run` 命令和 compose 文本，只读。
- **Docker 的 enable/disable** 是重启策略：enable = `unless-stopped`，disable = `no`；记录里的 `Restart` 同步更新，不算漂移。撤销 disable 设回 `unless-stopped`（已知限制：原来是 `always` 时不还原成 `always`）。
- **端口归属（`spi.PortReporter`）**：主机代理的 `state.service` 一次性读取内核 TCP 监听套接字（读取失败显式报错，绝不静默返回空监听表），交由各运行时 backend 的 `ObservedPorts(ref, o, listeners)` 按内核持有者精准归属并写入 `ServiceObservation.ListeningPorts`（与 `PathReporter` / `VitalsReporter` 对称）：`systemd` 按 unit、`MainPID`、D-Bus `TriggeredBy` 的 `.socket` unit 及其 `Listen` TCP 端口归属（socket activation 不盲认无关的 `init.scope` 端口）；`docker`（含 Podman 与 Compose）仅上报内核监听表中经验证由运行中容器自身（`PID` / scope unit / unified `Cgroup`）或明确的运行时引擎 unit（`docker.service`、`containerd.service`、`podman.service`、`podman-user.service`）及白名单代理进程 `Comm`（`docker-proxy`、`rootlesskit`、`rootlessport`、`pasta`、`slirp4netns`、`podman`、`conmon`；非引擎具名 `.service` 一律拒绝以防 `prctl` 伪造，`PID==0` 与未知持有者 fail-closed）持有的 TCP 端口；`kube` 仅在宿主机套接字持有者的 unit 或 unified `Cgroup` 匹配运行中 Pod 的 `UID` 或 `ContainerID` 时归属，绝不按模板声明的 `hostPort` 盲认其它服务的端口。
- **控制面与权限裁剪**：`ServiceInfo.listening_ports` 透传归属后的实际监听端口（与声明端口 `ports` 区分）。主机监听表读取或整体观察失败时 `system.status` 与 `reconcile` 显式报错（`service.list` 仍降级展示记录与 `phase=unknown`）。单个服务观察失败（`phase=unknown`）时保持局部容错以免拖垮其它健康服务，但在安全底线上 fail-closed 不认领未归属端口：`system.status` 的 `listening_ports` 无论主机有 0、1 还是 N 个服务，**始终严格等于**保留服务 `kept` 的 `ServiceInfo.listening_ports` 与主机监听端口的交集并集（不保留 `len(kept)==len(r.Services)` 旁路，不泄露 `sshd` 等未登记端口）。

- **契约测试**：world `TestExtensionsMatchBackend` 检查后端 `docker.ObjectExtensions` 与契约里运行时的服务作用域扩展完全一致；`TestExtensionClasses` 检查每个生成操作的类别与确认方式、前缀通配与"final 必须独占计划"。

---

## 2. 单一策略入口（policy）

### 2.1 职责

对每个账号请求**恰好一次**回答"这个主体能不能对这个资源做这个操作，凭哪条授予"。只在控制服务做（`control/app/authz`），主机代理不认账号。授权语言与通用求值内核由基础库 `github.com/A1rcreach/air-kit/go/authz` 提供，`control/app/authz` 为其薄领域适配层：一条规则同时表达允许与拒绝，选择器比对资源属性，`when` 比对主体、资源和请求上下文，`fields` 收窄结果字段。求值只匹配加载器交来的 `AttrSets`。操作的授权元数据正交：`Mode` 决定该操作能否进入授予，`OwnerRelation` 决定属主能否在没有授予时通过，`ExplicitOnly` 决定授予能否以操作名前缀通配覆盖该操作。确认档由效果与危险级别决定，不参与授予匹配。`ExplicitOnly` 只用于能力不属于其名称前缀所代表家族的操作：未认领对象的发现、登记与收养，服务特权的批准与收回，授权本身的变更，以及主机提权。已登记服务的生命周期、备份、恢复与服务作用域扩展属于 `service.*` 家族；引擎及其运行时作用域扩展属于 `runtime.*` 家族；秘密操作属于 `secret.*` 家族。角色的权限是一串规则，按**不可变版本**保存：每次修改追加一个版本并移动角色的生效指针。一个账号可以持有任意多条授予（表 `access_grants`，来源 `role` / `direct` / `temporary`）；持有角色的人看到的是该角色当前版本。过期授予不生效；拒绝覆盖允许。账号 `admin` 走锁定模板 `AdminTemplate`，拒绝规则可以约束它。本机 root 是破窗入口，规则管不到。没有任何授予的账号只能做 `self` 类操作和本人资源上声明了 `OwnerRelation` 的操作。主机 JIT 是另一件事，不属于本节。

### 2.2 层与包

- 模型与规则：通用授权内核 `github.com/A1rcreach/air-kit/go/authz`（`schema.ActionMeta`、`expr.Cond` Kleene-K3 AST、`authz/spi` 的 `Rule`/`Grant`/`Attenuation`、`authz.Engine`/`Snapshot`/`StillValid`/`AuthorizeDelegationInTx`、`audit.DecisionTrace`）；控制面 L2 `internal/control/port/policy.go` 仅持有纯持久化 DTO（`Role`、`RoleVersion`、`AccessGrant`、`TemplateNotice`）与 `PolicyRepo` 接口；控制面 L4.0 `internal/control/app/authz` 为唯一 PDP 入口与领域薄适配层（单例不可变 `Engine`、`AdminTemplate`、`MemberTemplate`、`RuleDigest`、`CheckRules`、`NormalizeLocalNode`、`TokenScopes` 衰减映射、原因码与审计 Trace 映射）
- 求值器：控制面 L4.0 `internal/control/app/authz`（唯一 PDP：`Snapshot.Decide`、`StillValid`、`AuthorizeGrantInTx`）：在一个读事务里取账号的授予，丢掉时间窗外的项，角色授予填入该角色当前版本，读时将 `context.node` 的 `"local"` 别名归一为当前规范本地节点 ID，再交给 `Evaluate`。分派与委派只通过 PDP 判定，没有第二条生产入口
- 角色与授予管理：控制面 L4.1 `internal/control/app/policy`（`access.show`、`access.role.show/history/create/edit/reset/rollback/delete`、`access.grant.create/list/revoke`）；写路径在事务外单次预取 `OpMetas`，事务内调 `authz.AuthorizeGrantInTx`
- 调用点：控制面 L4.2 `internal/control/app/dispatch`（纯净 PEP：路由、调 PDP、审计、执行、转发）
- 权限事实：独立模块 `internal/control/app/access`（L4.1）提供 `access.capabilities`（每个 op 在“不指定资源”下的判定）、`access.check`（成批 op + 资源 + 节点）与 `access.explain`（带规则逐步记录）；三者都走 PDP 的同一次判定：目标节点上的事实、`authz.Snapshot`、集合形状、令牌范围。每个 op 的目标声明在 `api.Ops`（`Spec.Resource = api.Target{Kind, Field}`），两边的装配都校验模块定义加载 `NoResource` 当且仅当目标种类为 `none`。
- 存储：`control/port.PolicyRepo`（ctl.db，独占表 `access_roles`、`access_role_versions`、`access_grants`；版本只有插入与读取，没有修改或删除，只随自定义角色的删除级联删除）；`identity` 不再读写 `access_grants`，仅通过只读投影汇总账号角色。
- 主机代理：`internal/domain/access` 只留调用方、操作类别和授权证明（`Grant`）的类型；`app/dispatch.Decide` 只认 `local-root` 与 `control-service`，账号请求用控制服务带来的 `acting.grant`（见 daemon-spi 7.4）。

### 2.3 求值顺序

短路，默认拒绝：
1. op 不在操作表 → `builtin/deny`（启动自检保证不会发生）。
2. `Internal` → 拒绝（只由控制服务自己或本机 root 经内部通道发出，从不代账号）。
3. `Anonymous` → `builtin/anonymous`：入口在认出账号之前的表单（`identity.login`、`identity.logout`），匿名也可以。
4. 没有登录的账号（主体账号名为空）→ 拒绝。
5. `Self` → `builtin/self`：只作用于调用者自己的操作（`identity.whoami`、`identity.totp.begin`/`confirm`、`identity.token.create`、`notify.list`/`count`），任何已登录账号都可以，永远不能写进角色规则（`CheckRules` 拒绝，archtest `TestSelfOpsNeverInRoles`）。
6. 本机 root → `builtin/root`。规则不约束 root。
7. 属主关系：操作声明 `OwnerRelation`，且资源 `Owner` 等于调用账号名 → `builtin/owner`，除非另有拒绝规则命中；否则继续匹配授予。绑定的主机账号只服务本机 CLI 认人，不参与授权。属主不从类别 `owner-or-admin` 推断。
8. 主体没有任何有效授予且没有任何角色 → `no-role` 拒绝。
9. 其余可授予操作走同一套授予匹配：标记 `ExplicitOnly` 的操作必须被规则按名字列出，其它操作可被前缀通配覆盖。条件树 `when` 统一比对 `AttrSets`、主体和上下文；引用缺失时条件得 `TriUnknown` 并失败关闭，`not` 不能把缺失翻成允许。非集合请求的 `AttrSets` 代表本次请求触及的全部状态（单服务变更的 `existing`+`proposed`，或多服务计划中的全部服务）：**`allow` 用全称量词**（每个 `AttrSet` 上全部 `when` 均须为 `TriTrue`，两条独立 `allow` 规则不跨多个 `AttrSet` 求并），**`deny` 用存在量词**（只要存在某个 `AttrSet` 使全部 `when` 在该同一 `AttrSet` 上同时为 `TriTrue`，即整单拒绝；禁止把不同 `AttrSet` 上的条件拼接命中）。因此 `service.create`/`service.update` 同时受当前状态与拟建状态约束，`reconcile.apply` 与 `reconcile.plan` 跟进授权（`Grant.Hub.Apply`）在混合计划里任一服务命中 `deny` 即整单拒绝。拒绝优先。允许结果带上合并后的 `FieldSet`（并集）。
10. 其余 → 拒绝（每一步的结论另带固定词 `ReasonCode`），Reason 写明缺什么（`no-rule`、`no-role`、"no grant covers …"、"no grant lists …"）。

### 2.4 调用位置与"只一次"的保证

- 唯一调用：`control/app/dispatch` 的 `Decide`（取事实 → 授权一次 → 审计 intent → 处理或转发 → 审计 result，见总纲 §2.5）。
- 一个快照：`control/app/authz` 在一个读事务里读 `meta.authz_revision`、账号行（不存在或停用 → 拒绝）、账号的角色名与授予，角色授予再读这些角色的生效版本，丢掉过期授予，结论带上该版本号（`Decision.Revision`）。控制面会话令牌与 `actl_` 作用域 API 令牌只认账号名。
- 一次判定：入口、列表项、流重判、权限事实都调用同一个 `Decide`。它先装载该节点真实资源，再在一份快照上求值，集合请求走集合形状，最后与调用方令牌范围求交。修订变化后的流重判也走这一次判定。
- 长连接：分发器在每条流式消息前再走 `Decide`，不再允许则以 `AIR-DENIED` 结束流；仍允许时用新决定的 `Fields` 继续裁剪。远端会话由 Hub `Decide` 后把 `Acting.Control` 送给 Spoke `Execute`。
- 列表：集合由 `OpDef.ItemScopeOf()` 识别（`ListFilter` 或 `StreamFilter` 声明且 `!NoOpen`；两者正交，流式操作仅允许 `StreamFilter`，列表操作仅允许 `ListFilter`），不看操作名后缀，分发器与 `access.Module`（`capabilities`/`check`/`explain`）共用同一谓词。`system.status`、`reconcile.plan`、`reconcile.status` 与 `*.list` 在未点名资源上按同一集合形状求值：选择器不要求命中某一个名字，`when`、拒绝和字段仍匹配。集合操作未允许且不是显式拒绝时，再用对应读操作的集合形状打开集合。`service.candidates` 与 `service.discovery.pending` 标记 `ExplicitOnly: true` 与 `NoOpen: true`：须按名字授予，也不得由 `service.show` 打开集合；返回后未认领项保留，已认领/已注册/重名冲突（`RuleTaken`）项必须通过 `service.show` 完整事实判定（自定义 `Keep` 保证本地与远端全未认领场景一致）。`service.register`、`service.adopt`、`service.discovery.run` 与 `service.discovery.ignore` 同样标记 `ExplicitOnly`：它们处理尚未纳入目录的对象或发现面，不属于已登记服务的操作家族。处理函数返回后，分派对每一项用对应读操作的完整权威事实再判一次（本机通过 `ListFilter.LoadFacts(ctx, res)` 单次读事务批量加载，绝不从 wire DTO 拼凑残缺属性；并发删除的记录静默跳过 fail-closed，存储/主机读错则整单失败）。`reconcile.plan` / `reconcile.status` 点名无权查看的服务时返回与不存在一致的 `NotFound` 错误（防存在性与 `Conflict` 探测）；`reconcile.plan` 若发生裁剪则同步重算 `drifted`/`executable` 并清空 `digest` 与 `id`。
- 令牌范围：`ops` 与角色规则使用同一套前缀通配（`service.*`）。`nodes` 只匹配请求执行节点，不把 `node.show` 的资源名当成执行节点。`ops` / `nodes` / `services` 任一轴非空且当前请求给不出该轴目标时拒绝。多服务非集合资源（`reconcile.apply` 与 `reconcile.plan` 跟进 `reconcile.apply`）逐一校验 `AttrSets` 中每个服务的 `name` 是否都在 `services` 轴内。集合打开时服务轴留给逐项判定。
- 条件算子：`context.node` 是不透明节点标识，只允许 `eq`/`ne`/`in`/`exists` 精确算子。`CheckCond` 在写期静态拒绝 `prefix`/`lt`/`gt`/`le`/`ge`；历史遗留非法规则在 `ruleFits` 与 `evalWith` 中按效果 fail-closed（`allow` 不匹配且不开集合，`deny` 视为命中拒绝）。
- 远端节点：只有节点本地操作可带远端节点。节点本地是 `host_user.*`、`group.*`、`sshkey.*`、`sshd.*`、`service.*`、`runtime.*`、`secret.*`、`gateway.*`、`reconcile.*`、`system.status`、`system.config.show`、`system.events`、`system.health`、`system.control.restart`、`system.control.rekey`、`system.control.rekey.promote`、`cert.list`、`cert.show`、`cert.import`、`cert.delete`、`cert.renew`、`cert.acme`，以及主机代理操作。Hub 全局操作（`identity.*`、`sso.*`、`jit.*`、`access.*`、`audit.authz.*`、`notify.*`、`setting.*`、`node.*`、`cert.channel.*`、`cert.remote_cli.*`）即使带了远端节点也留在 Hub。节点本地操作由 Hub 的 `Decide` 经 `StreamDescribe` 向目标节点取事实，按具名资源授权一次，再把 `Acting.Control` 转发。账号调用 `node.describe` 直接按 Internal 拒绝。Spoke 的 `Execute` 只执行 Hub 的决定，不按账号重判、不过滤列表、不重判流；处理函数的 `Caller` 是 `Acting` 里的账号。权限事实的节点与随后真实请求的执行节点相同。在节点授权模型中，`"local"` 是跨 standalone 与 Hub 开关持久指向本机的规范节点别名；而具体 Hub UUID 绑定到当次 Hub 实例身份（`node.hub.disable` 销毁实例并重置节点 ID，与 Spoke 退群重加语义一致）。
- 主机代理的处理函数签名 `func(c *module.Call) (any, error)`，`module.Call.Grant` 是控制服务授权结论的证明；模块看不到角色，无从"再判一次"。读结果由分派按 `Decision.Fields` 裁剪，远端节点转发的成功回复同样裁剪。
- TOCTOU：本机 daemon 操作经 `Daemon.Describe`（内部通道 `state.target`）取事实；远端节点本地操作经 `StreamDescribe` 取该 Spoke 事实。判定时的 revision 在执行前盖回。写 handler 在 `journal.Scope.Begin` 的检查函数里比较 `Grant.Resource.Revision` 与当前修订号，不等 → `AIR-CONFLICT`（不重新授权，客户端重试会重新走一次授权）。
- 每个 op 的资源载入器在 `module.OpDef.Resource` 注册。
### 2.5 数据模型

- `access_roles(name, builtin, note, current_version, created_by, created_at)`：建库时插入内置行 `admin`（`current_version` 为 NULL，没有版本）与 `member`（`current_version=1`）；CHECK 约束保证只有 `admin` 没有生效版本。
- `access_role_versions(role, version, rules, digest, source, template_digest, created_by, created_at)`，主键 `(role, version)`，外键到 `access_roles`（自定义角色删除时级联）；`source` ∈ managed/edit/reset/rollback；触发器拒绝任何 UPDATE（版本不可变，`TestVersionsImmutable`）。`rules` 是规范化规则的 JSON（op 与选择器列表排序去重，规则按 JSON 排序去重），`digest` 是它的 sha256；`template_digest` 记下写入时 `member` 预置模板的摘要（自定义角色为空）。
- `access_grants(id, account, source, role, rules, not_before, not_after, created_by, created_at)`：账号删除时级联。`source` ∈ role/direct/temporary；角色授予的 `role` 外键到 `access_roles`（还有人持有的角色删不掉）；同一账号同一角色只有一条角色授予。空时间表示一直有效；临时授予必须有 `not_after`。插入和删除递增 `authz_revision`。
- 规则 `{effect, ops, when, fields}`：`effect` 为 `allow` 或 `deny`，缺省拒绝写入。op 必须满足 `OpMeta.Delegable()`（`ModeAuthorized`）；通配符不覆盖 `ExplicitOnly`、`Self`、`Anonymous`、`Internal`；`Self`、`Anonymous`、`Internal` 一律不能写进规则。`when` 是类型化 `Cond` AST，支持 all/any/not/eq/ne/in/prefix/exists/lt/gt/le/ge/contains/intersects，树深不超过 8、节点不超过 64；引用缺失失败关闭。`fields` 为显式 `FieldSet`（`{"all":true}` 全部字段，`{"list":[...]}` 指定字段，`{"list":[]}` 零字段）；写出的字段名必须落在所列操作的 `OpDef.Fields` 上。业务模块把资源属性填进 `AttrSets`，身份模块提供组与账号属性，策略只做匹配。
- 内置角色：`admin` 锁死（不能建、改、重置、回滚、删除，`AIR-INVALID`），权限来自 `AdminTemplate`（全部可授予操作）；`member` 的预置模板 `authz.MemberTemplate` 是全部公开读的显式列表（archtest `TestMemberTemplateIsThePublicReads` 保证与操作表一致，`TestManagedTemplateDigestStable` 钉住摘要），可以 edit、reset（把预置模板发布为新版本）、rollback。不预置任何自定义角色。
- 预置默认变化：建库时 `access_template` 记下模板摘要（状态 `adopted`）；控制服务启动时 `policy.Module.CheckTemplate` 发现摘要不同 → 记一条 `pending` 提示（摘要、发现时的版本、reset 会增加和去掉的 op），给管理员发一条去重通知（键 `access.template.member:<摘要>`），写事件 `access.template_changed`；从不改变 member 的生效版本（`TestTemplateChangeNotifiesOnly`）。管理员 `access.template.dismiss` 忽略，或 `access role reset member` 在重置的同一事务里采用（`TestTemplateAdoptedByReset`）；决定后经 `Notifier.Resolve` 结束通知，决定已提交而通知未结束的，下次启动补上。
- 授权版本号 `meta.authz_revision`：触发器在角色创建删除、版本发布、授予写入与撤销、账号停用启用删除、绑定解绑、组删除、组成员增删、账号属性增改删的同一事务里加一；每个成功回复带上它（写操作带处理后的值）。
- 变更预览：角色写与分配增减的回复带 `change`（op × 选择器的新增与移除、受影响账号数）；带 `dry_run` 时只在读事务里算出它，不写库、不动版本号，审计 outcome 为 `dry-run`。写角色、授予、创建账号时分配的角色、重置与回滚时，授出的允许规则必须被调用者持有的允许规则按结构包含：操作、选择器的每个取值、`when` 与 `fields` 都不能更宽。调用者自己被拒绝规则盖住的取值不能再授出。写出拒绝规则不要求调用者持有该操作。本机 root 不受这条限制。
- 写操作（一个请求一个 ctl.db 事务）：`create` = 角色行 + 第 1 版（source=edit）；`edit NAME --expect-version N --rules` 整版替换；`reset member --expect-version N`；`rollback NAME --to M --expect-version N` 追加 source=rollback 的新版本（内容复制第 M 版，历史不改写）；生效版本不是 N → `AIR-CONFLICT`，什么都不写。`delete` 只删没人持有的自定义角色（`AIR-CONFLICT`）。每个写在事务内与提交后各有崩溃点 `ctl.policy:before-commit` / `ctl.policy:after`。

### 2.6 依赖规则

- 只有 `control/app/authz` 可实例化或调用 `air-kit/go/authz` 引擎与委托证明（`archtest` `policy-entry` 规则）；主机代理的 `domain/access` 不含求值规则。
- `control/app/authz` 只被 `control/app/dispatch` 使用；只通过 `control/port.PolicyRepo` 读角色的生效版本，不写任何东西，不做其它 I/O（数据在分派打开的同一个读事务里读入）。
- 授权不依赖请求 JSON：`policy` 只接受 `access.Request`。

### 2.7 验收标准

1. **权限矩阵测试**：(主体 ∈ {root, admin 角色账号, 自定义角色账号（测试夹具角色，如 deployer）, member 角色账号, 控制服务连接, 内部 reconciler}) × (全部 op) × (资源 ∈ {Plain 服务, 有 run_as 批准的服务, registered 服务, 自己的 key, 别人的 key}) 的期望结果写成一张 golden 表，任何变化必须改表。
2. archtest `policy-entry`：`control/app/authz` 之外出现 `.Evaluate(` 调用即失败；仓库里搜索不到 `authorize(`、`privileged(`、`IsAdmin(`（`IsAdmin` 只作为 `policy` 的未导出函数存在）。
3. 每个请求的控制服务审计恰好一条意图、一条结果，且 `rule` 字段非空（`TestEveryRequestAuditedTwice`，含拒绝、含 handler 出错）。
4. 角色规则不能越界：规则里写 Self、Anonymous、Internal 类 op → `access.role.edit`/`create` 返回 `AIR-INVALID`（`TestPolicyRuleValidation`、`TestSelfOpNeverPermitted`）。公开读可以带选择器与条件。
5. 版本：过期的 `expect_version` → `AIR-CONFLICT`（`TestEditStaleVersionConflict`）；reset 把预置模板发布为新版本（`TestResetPublishesTemplateAsNewVersion`）；rollback 追加副本并前移指针（`TestRollbackMovesPointer`）；崩溃前后版本与指针全有或全无（`TestCR_CTLPolicyCrash`）。
6. 选择器 `attrs.plain=["true"]` 时，自定义角色账号对有 run_as 批准的服务 `service.stop` → 拒绝。
7. create/update 用 Proposed 事实：自定义角色账号提交 `run.user=root` 的 create → 拒绝（即使当前资源不存在）。
8. TOCTOU：在授权后、Begin 前插入一次 revision 变更（测试钩子）→ `AIR-CONFLICT`，无副作用。
9. `access.explain --account <账号> <op> <resource>` 输出与真实授权的决定一致（属性测试随机抽样 1000 组）。

---
