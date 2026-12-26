# 监控与对账（monitor / reconcile）

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md)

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

控制服务（ctl.db）：`monitor_findings` 由 `control/app/monitor` 持有，它是 `monitor.scanned` 的 feed 处理器。finding 用去重键 upsert：同键持续存在只更新 `last_seen`（取扫描自己的时间，所以重放写出同样的值）；`resolve_before` 之前就不再出现的写 `resolved_at`（即连续两次完整全量扫描都没看到）。新的警告级 finding（首次出现或 resolved 后复现）→ 先通知（topic `monitor.<kind>`，受众 admins，事件键 = 事件键 + finding 键，重放不重复通知），再写库，最后发控制服务事件 `monitor.finding_raised`。崩溃点 `ctl.monitor:before`（通知后、写库前）与 `ctl.monitor:after`（写库后、事件保存前），见 `TestCR_CTLMonitorCrash`。`service.monitor.findings`（authorized）在控制服务。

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
- **运行时对象的唯一写法**（`internal/runtimes` object.go，L0 叶子，两个平面、契约与客户端共用；`api.RuntimeRef.Key/Object/Label`、`api.DockerRef.Key` 是它在线上类型上的方法）：键是运行时内的写法——systemd unit 名、`container/<名字>`、`compose/<项目>`（Docker 两种键也就是发现的忽略名单与认领用的键，`runtimes.ParseDockerKey` 是唯一解析）；对象名带上运行时：`systemd:<unit>`、`docker:container/<名字>`、`docker:compose/<项目>`、`kube:<命名空间>/<种类>/<名字>`，CLI `service list` 与 `service candidates` 的 OBJECT 列就是它。`service.discovery.items` 的运行时对象（`objects[].key`）与关联目录条目的 `object` 也是它。其它地方不手拼对象写法。
- **运行时描述表**（L0 `internal/runtimes`，`api.Runtimes` 原样导出，契约 `runtimes` 与 `RuntimeKind`）：每个运行时的种类、有无 enabled 状态、能否是 plain、哪些 origin 要服务目录、有无程序文件。主机领域、控制领域、策略、CLI 都从这里取运行时常量与规则，不再各写一份；控制领域的 `service.RuntimeTraits` 按运行时给出校验、规范化、身份、登记目录与程序路径（测试保证每个运行时都有完整 traits）；SPI 保留自己的 `spi.RuntimeKind`，由测试对齐描述表。
- **运行时报告路径**（可选 `spi.PathReporter`：`ObservedPaths(Observation)`）：Docker 后端报告容器与 compose 每个成员的 bind/volume 挂载，kube 后端报告 pod 模板的 hostPath 卷；监控对实现了它的观察器统一取路径（来源 `runtime.mount`），不再按运行时特判。compose 成员带 `mounts` 与 `restart_count`，健康检查的重启数是成员之和。
- **扫描范围**（`domain/discovery.Scope`）：发现是平台全局的，不受服务根约束；扫描按 root/runtime/path 定范围。`service.monitor.scan` 不带参数只扫 managed 根；`roots` 点名任意模式的根，`runtimes` 只列这些运行时的对象，`path` 只看某目录这一线上的根与条目；`all` 扫全部（后台定时扫描就是它）。只有 `all` 是 `full` 模式，其余记为 `scoped`：范围扫描不标记条目消失、不解决发现项（只有连续两次完整的全量扫描缺席才解决）。CLI：`--all`、`--root`、`--runtime`、`--path`。
- **统一归属**（`domain/discovery.Resolve`，R1–R8）：根下每个条目按序归属——服务目录 → 服务声明的路径或派生锚点（Docker 绑定目录、compose 工作目录；多对一允许）→ 未登记的运行时对象（compose 项目整体认领成员与其锚点，拆分的项目按成员认领；Kubernetes 工作负载以其 hostPath 卷为锚点）→ 分组目录 → 忽略模式 → `unregistered`。根之外的条目只合成一条 `layout` 提示。监控扫描（`app/monitor` 的 `objectsSeen`）经各就绪运行时的 `spi.Discoverer` 列出范围内的对象：Docker 的 compose 项目与容器、Kubernetes 的工作负载，每个对象带运行时给出的锚点（`spi.Candidate.Anchors`）；systemd unit 不在其中，由扫描单独判定（指向根内的未登记 unit）。对象与解释它的条目都以运行时限定的对象名标识（`docker:compose/<项目>`、`docker:container/<名字>`、`kube:<命名空间>/<种类>/<名字>`）。Kubernetes 工作负载：服务点名它即 R6 已认领，否则 pending。
- **对象独占**（L0 纯原语 `internal/primitive/membership`，`membership.Judge`）：一个 compose 项目或独立容器只属于一个服务——R6 claimed（服务点名对象，或点名容器所在项目）、R7 member（未认领项目的成员不是独立单元）、R8 split（成员被单独认领时项目既不拆分也不整体登记）、其余为 free。主机的归属（`domain/discovery.ResolveObjects`）与控制面的自动登记（`control/domain/discovery.Resolve`）共用这一份规则，收养与登记（`control/app/service.Adopter`）经 `control/domain/discovery.Judge` 用的也是它。
- **自动发现**（`control/app/discovery`，控制面 L4.1；纯核心 `control/domain/discovery`）：自动登记管线，单向三段。账号操作 `service.discovery.pending`、`service.discovery.ignore`、`service.discovery.run` 均为 `authorized` 且 `ExplicitOnly`，作用于尚未纳入目录的发现面，须按名字授予。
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
- `Fingerprint(Target, Observed)`：计划只在指纹仍匹配时可 apply；计划带 `ID` 和过期时间（15 分钟），只给能 apply 的主体，存在控制服务内存里，重启即失效；
- op：`reconcile.plan`、`reconcile.status`（authorized，均按 `service.show` 完整事实逐项过滤，点名无权服务统一返回 `NotFound`）、`reconcile.apply`（authorized，确认档 standard，单次 `Decide` 提交计划内全部服务的 `AttrSets` 并校验令牌服务轴；所有服务均须 `allow`，任一服务命中 `deny` 即整单拒绝）。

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
