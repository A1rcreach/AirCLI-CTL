# 守护进程 SPI 层设计

> 日期：2026-12-12　分支：`security/privileged-broker`（本地，未推送）　状态：**设计，未实施**。起点是提交 `7e6c72a` 的代码。

## 0. 结论先行

- **守护进程（airctld，root）只管机器。** 账号、会话、OIDC、角色权限、完整服务 spec、审批、凭据元数据、SSH 公钥元数据、网关站点、监控结论、通知和审计都归 CTL 服务。守护进程只留 8 张表：`meta`、`operations`、`owned`、`services`（瘦身）、`exec_log`、`events`、`fs_items`、`fs_scans`。
- **SPI（服务提供者接口）是守护进程碰机器的唯一一层。** 它只有机器名词：文件、目录、unit、进程、端口、主机用户和组、凭据密文、反向代理配置、文件系统事件。SPI 的类型和名字里不出现任何业务概念。
- **默认实现叫 `host`**，包在 `internal/host/*`，按封装的技术分子包，例如 `host/systemd`、`host/fs`。
- **记账不在 SPI 里。** `exec_log`、`operations`、`owned`、`events` 由 SPI 之上的协调层写，SPI 实现不碰数据库。所以换掉一个实现，记账照样发生，不需要实现方配合。
- **渲染在 CTL 服务。** CTL 服务把业务 spec 渲染成机器意图，例如“把这段内容写成 `web-api.service` 的 drop-in 并重新加载”。守护进程不懂业务 spec，但会用一条固定的“机器安全底线”检查渲染结果（`7.3）。
- **只接两种调用方**：经链路准入的 CTL 服务，以及本机 root（应急通道）。授权只在 CTL 服务判断。链路 CA 和准入判断留在守护进程。

---

## 1. 分层

```mermaid
flowchart TD
    CTL["CTL 服务<br/>（授权、业务数据、渲染）"] -->|链路：unix socket / TCP + 链路密钥 / 双向 TLS| ADM
    ROOT["本机 root<br/>airctl admin …（应急）"] -->|api.sock，SO_PEERCRED uid 0| ADM
    ADM["L5 链路准入<br/>daemon.Admission"] --> DSP["L4.2 分派<br/>解码 · 机器安全底线 · 幂等键"]
    DSP --> EL["exec_log<br/>先写后执行，哈希链；写不进就拒绝"]
    EL --> OP["L4.1 意图处理 + 协调<br/>operations（撤销步骤、崩溃恢复）<br/>owned（期望摘要、渲染内容、偏差）<br/>events（发件箱）"]
    OP --> SPI["L2 SPI 接口<br/>internal/spi"]
    SPI --> HOST["L3b 默认实现 host/*<br/>（或测试替身 testkit/hostfake）"]
    HOST --> PRIM["L3a 原语<br/>execx · fsx · dbusx · inotify · procfs …"]
    PRIM --> M["机器<br/>systemd · /etc · /aircreach · passwd · Caddy admin socket"]
```

| 层 | 包 | 职责 | 可以 import |
|---|---|---|---|
| L0 | `internal/api`、`internal/fault` | 链路线协议：机器意图、结果、错误码；错误种类 | 只有标准库 |
| L1 | `internal/domain/machine` | 纯规则：owned 对象模型、摘要、偏差判定、机器安全底线（drop-in 指令白名单、sshd 选项白名单、路径规则） | `fault` |
| L2 | `internal/spi` | **SPI**：机器原语的接口和数据类型 | `fault` |
| L2 | `internal/port` | 只剩 8 张表的仓库接口、`Store`、`Clock`、`IDs` | `domain/machine`、`fault` |
| L3a | `internal/primitive/*` | 内核和总线的最薄封装（不变） | `fault` |
| L3b | `internal/host/*` | SPI 的默认实现 | `spi`、`primitive/*`、`fault` |
| L3b | `internal/adapter/sqlite` | 8 张表 | `port`、`domain/machine`、`fault` |
| L4.1 | `internal/app/*` | 意图处理器和协调：`app/execlog`、`app/oplog`（原 journal）、`app/owned`、`app/outbox`、`app/fswatch`、`app/linkca`，以及按意图分的处理器（`app/unit`、`app/file`、`app/hostuser`、`app/cred`、`app/proxy`、`app/sshd`、`app/process`） | `api`、`domain/machine`、`port`、`spi`、`fault` |
| L4.2 | `internal/app/dispatch` | 解码 → 底线检查 → exec_log 意图 → 处理器 → exec_log 结果 | 同上 + `app/execlog` |
| L4.3 | `internal/app/wiring` | 组装、启动恢复、后台循环 | `app/*` |
| L5 | `internal/daemon` | 监听、链路准入、帧 | `api`、`app/dispatch`、`app/wiring`、准入用到的原语 |
| — | `cmd/airctl` | 组合根：选定每个 SPI 槽位的实现 | 全部 |

---

## 2. SPI 的边界

### 2.1 什么能进 SPI

只有“对机器做一件事”或“读机器的一项状态”。判断标准：这个动作在没有 AirCreach 的机器上也说得通，换一个产品也会这么叫。

### 2.2 什么不能进 SPI

- 业务概念：账号、角色、权限、会话、令牌、OIDC、审计、通知、审批、策略、租户、站点（网关意义上的）。
- 调用方身份：SPI 方法不收调用方，也不知道请求来自 CTL 服务还是本机 root。
- 记账：SPI 不写 `exec_log`、`operations`、`owned`、`events`，也不 import 存储。
- 渲染：SPI 收到的永远是渲染好的字节，例如 drop-in 的全文、Caddy 配置全文，不收业务 spec。

### 2.3 用什么机制保证

1. **archtest 规则 `spi-imports`**：`internal/spi` 只能 import 标准库和 `internal/fault`；`internal/host/**` 只能 import 标准库、`internal/spi`、`internal/primitive/**`、`internal/fault` 和层表里列出的第三方包。禁止 import `internal/api`、`internal/domain/**`、`internal/port`、`internal/app/**`、`database/sql` 和任何 SQLite 驱动。
2. **archtest 规则 `spi-neutral`**：扫描 `internal/spi` 与 `internal/host/**` 的导出标识符、结构体字段名、字符串字面量和注释，出现这些词就报错（不分大小写，按单词边界匹配）：`account`、`role`、`permission`、`session`、`token`、`oidc`、`audit`、`notif`、`approv`、`policy`、`tenant`、`site`。规则在 `archtest/testdata` 里各带一个正例和一个反例。
3. **archtest 规则 `spi-callers`**：只有 `internal/app/**` 里的意图处理器和协调包可以 import `internal/spi`；`internal/daemon`、`internal/cli`、`internal/control/server` 不行。这保证每次调用 SPI 都在分派和记账之后。
4. **签名约束**：SPI 方法的参数和返回值只用 SPI 自己的类型和标准库类型，不出现 `any`。这样业务结构体塞不进来。
5. **评审口径**：要往 SPI 加原语时，先回答 `2.1` 的判断标准；答不上来就放到 CTL 服务。

### 2.4 公共类型与错误语义

```go
package spi

// Owner is a numeric owner; names are resolved by Accounts beforehand.
type Owner struct{ UID, GID uint32 }

// Digest is the sha256 of content, hex.
type Digest string
```

错误统一用 `fault` 种类，SPI 不定义自己的错误码：

| 种类 | 含义 |
|---|---|
| `Invalid` | 参数不合法（相对路径、非法 unit 名、空 argv） |
| `Unsafe` | 路径不在允许的根下、路径上有符号链接、属主或模式比规则宽 |
| `NotFound` | 对象不存在（读、删除时；删除不存在的对象在幂等方法里不算错） |
| `Conflict` | 前置条件不满足：现有内容的摘要与期望不符，或者对象已存在且不归 AirCreach 管 |
| `Unit` | systemd 作业失败或超时 |
| `Exec` | 外部程序非零退出或超时 |
| `Unsupported` | 这个实现不提供该原语（例如 nohup 后端不能启停） |
| 不带种类 | 内部错误，映射为 `AIR-INTERNAL` |

---

## 3. SPI 原语清单

下表的“记账”一列说明协调层为这个原语写哪些表。SPI 实现本身一律不碰数据库。

| 接口 | 一句话 | 幂等 | 进 operations | 进 owned |
|---|---|---|---|---|
| `Exec` | 按固定 argv 执行一个程序，不经 shell | 否（看程序本身） | 只在作为某个改动的一步时 | 否 |
| `Files` | 原子写、读、删文件和目录，带属主和模式，不跟随符号链接 | 写入和删除是幂等的 | 写和删：是（先备份旧内容作撤销步骤） | 写：是 |
| `AsUser` | 以目标用户身份读写其家目录下的文件（authorized_keys 标记段） | 是 | 是 | 是（只记标记段） |
| `Units` | 经 D-Bus 启停、重启、查状态、列出、监视 unit，daemon-reload，临时单元 | 启停和 reload 是；临时单元否 | 启停、重启：是 | 否 |
| `UnitFiles` | 写和删某个 unit 的 drop-in 与底座 unit，校验 | 是 | 是 | 是 |
| `Processes` | 按可执行文件找进程、读进程信息（nohup 后端的观测） | 是（只读） | 否 | 否 |
| `Ports` | 列出监听中的端口及其进程 | 是（只读） | 否 | 否 |
| `Accounts` | 查 passwd 和 group，建删主机用户和组，增减组成员，写 sudoers drop-in | 是 | 是 | 是（AirCreach 建的用户、组、sudoers 文件） |
| `Creds` | systemd-creds 加密、校验、解密 | 加密否（每次密文不同），校验和解密是 | 否（写密文文件走 `Files`） | 否 |
| `Sshd` | 校验 sshd 配置（含片段），重新加载 sshd | 是 | 重新加载：是 | 否（片段文件经 `Files` 记） |
| `Proxy` | 经反向代理的管理接口校验和加载一份配置 | 是 | 加载：是 | 否（配置文件经 `Files` 记） |
| `TreeWatch` | 监视一棵目录树浅层的变化（inotify） | 是（只读） | 否 | 否 |
| `TreeScan` | 有界地遍历一棵目录树，返回条目快照 | 是（只读） | 否 | 否 |
| `Containers` | 读运行中容器的挂载点（扫描时把容器内路径归到容器） | 是（只读） | 否 | 否 |
| `Packages` | 查询已装的包、经临时单元安装包 | 查询是；安装否 | 安装：是 | 否 |
| `Anchor` | 把 exec_log 的链头写进系统日志（journald） | 否 | 否 | 否 |

下面逐个给签名草案。

### 3.1 Exec：执行命令

```go
// Command is a fixed argv run without a shell.
type Command struct {
	Path    string        // absolute path of the program
	Args    []string      // argv[1:]
	Env     []string      // KEY=VALUE, the whole environment (nothing inherited)
	Stdin   []byte        // optional; never logged
	Timeout time.Duration // 0 = 30s; the process group is killed on expiry
	As      *Owner        // nil = root; otherwise setuid/setgid before exec (uid/gid 0 refused)
}

type Output struct {
	Code   int
	Stdout []byte // capped at 1 MiB
	Stderr []byte // capped at 64 KiB
}

type Exec interface {
	Run(ctx context.Context, c Command) (Output, error)
}
```

- 输入：绝对路径的程序、完整 argv、完整环境。没有 shell，没有 `-c`，也没有命令字符串拼接。
- 输出：退出码和截断后的输出。非零退出码返回 `Exec` 错误，`Output` 照样填好。
- 实现只能是 `host/exec`，它是 `primitive/execx` 的薄壳。`os/exec` 只在 `execx` 里（现有的 `exec` 规则不变）。
- 记账：协调层在 `exec_log` 记程序路径、argv 的 sha256 和退出码，不记 stdin 和环境的值。

### 3.2 Files：文件和目录

```go
type FileInfo struct {
	Owner
	Mode  uint32 // permission bits incl. setuid/setgid/sticky
	IsDir bool
	Size  int64
}

type Write struct {
	Path   string
	Data   []byte
	Mode   uint32
	Owner  Owner
	Expect Digest // "" = any current content; otherwise the current content must match (CAS)
}

type Files interface {
	// Write replaces Path atomically (temp file in the same directory, fsync, rename).
	Write(ctx context.Context, w Write) (Digest, error)
	Read(ctx context.Context, path string, max int64) ([]byte, FileInfo, error)
	Stat(ctx context.Context, path string) (FileInfo, error)
	// Remove deletes a file; a missing file is not an error.
	Remove(ctx context.Context, path string, expect Digest) error
	// EnsureDir creates or tightens a directory; the parent must exist.
	EnsureDir(ctx context.Context, path string, mode uint32, o Owner) error
	RemoveEmptyDir(ctx context.Context, path string) error
	List(ctx context.Context, dir string) ([]string, error)
	Symlink(ctx context.Context, target, link string) error
}
```

- 每条路径都在允许的根下（`/aircreach`、unit 目录、sshd 片段目录、`/etc/sudoers.d`、代理配置目录、链路凭据目录、证书目录），逐段用 openat2 `RESOLVE_NO_SYMLINKS` 打开，不跟随符号链接，否则返回 `Unsafe`。
- `Expect` 让协调层做比较并交换：只覆盖它上次写过的那份内容。外面有人改过，就返回 `Conflict`，并把偏差记到 owned 的偏差状态里。
- 幂等：同样的内容、属主和模式再写一次，结果不变。返回的摘要用来更新 owned。
- 记账：写和删之前，协调层先把旧内容备份成 operations 的撤销步骤，成功后在同一事务里更新 owned。

### 3.3 AsUser：以用户身份读写

```go
type AsUser interface {
	// ReadSegment returns the lines between the begin and end markers of
	// file under the user's home ("" and false when there is no segment).
	ReadSegment(ctx context.Context, u Owner, home, file, marker string) (string, bool, error)
	// WriteSegment replaces only that segment; lines outside it are kept byte for byte.
	WriteSegment(ctx context.Context, u Owner, home, file, marker, content string) error
}
```

- 实现：`host/useras`（原 `adapter/privdrop`）。重新执行自身，setuid 到目标用户再动文件，拒绝 uid/gid 0，路径不跟随符号链接。
- authorized_keys 里只有标记圈出的那一段归 AirCreach，段外的行一个字节都不改。owned 记的是这一段的摘要和内容。

### 3.4 Units 与 UnitFiles：进程和服务

```go
type JobResult string // "done", "failed", "timeout", "canceled", "dependency", "skipped"

type UnitStatus struct {
	Name, Load, Active, Sub string
	MainPID                 uint32
	Restarts                uint32
	FragmentPath            string
	DropIns                 []string
}

type UnitEvent struct{ Unit, Active, Sub string }

type Units interface {
	DaemonReload(ctx context.Context) error
	Start(ctx context.Context, unit string) (JobResult, error)
	Stop(ctx context.Context, unit string) (JobResult, error)
	Restart(ctx context.Context, unit string) (JobResult, error)
	Enable(ctx context.Context, unit string) error
	Disable(ctx context.Context, unit string) error
	Status(ctx context.Context, unit string) (UnitStatus, error)
	List(ctx context.Context, pattern string) ([]UnitStatus, error)
	Watch(ctx context.Context, units []string) (<-chan UnitEvent, error)
	RunTransient(ctx context.Context, name string, c Command) (JobResult, int, error)
}

type UnitFiles interface {
	// WriteDropIn writes <dir>/<unit>.d/50-airctl.conf; with base it also
	// writes a minimal base unit when the unit has no fragment of its own.
	WriteDropIn(ctx context.Context, unit string, content []byte, base bool) (Digest, error)
	ReadDropIn(ctx context.Context, unit string) ([]byte, error)
	// Remove deletes the drop-in (and the base unit if it is airctl's); vendor units are never touched.
	Remove(ctx context.Context, unit string) error
	// Verify checks the fragment with the drop-in applied (systemd-analyze verify through Exec).
	Verify(ctx context.Context, unit string, content []byte) error
}
```

- 只走 D-Bus（`org.freedesktop.systemd1`），不解析 systemctl 的文本输出。
- 启停、重启、`DaemonReload` 是幂等的：已经在跑的 unit 再 `Start` 返回 `done`。
- 后端（服务怎么跑）是一个可选的槽位：`systemd` 后端用 `Units` + `UnitFiles`；`nohup` 后端只观测，`Start`、`Stop` 返回 `Unsupported`，用 `Processes` 按可执行文件找进程。
- 记账：启停和重启进 operations（失败时恢复成原来的状态）；drop-in 和底座 unit 进 owned，类型分别是 `dropin`、`base-unit`。

### 3.5 Processes 与 Ports：读运行状态

```go
type Process struct {
	PID, PPID uint32
	Owner
	Exe     string
	Cmdline []string // values of arguments are not logged
	Unit    string   // the systemd unit of its cgroup, "" if none
}

type Listener struct {
	Proto string // "tcp", "udp"
	Addr  string // address:port
	PID   uint32
}

type Processes interface {
	ByExe(ctx context.Context, exe string) ([]Process, error)
	Get(ctx context.Context, pid uint32) (Process, error)
}

type Ports interface {
	Listening(ctx context.Context) ([]Listener, error)
	// Probe reports whether something accepts connections on addr (loopback only).
	Probe(ctx context.Context, addr string, timeout time.Duration) (bool, error)
}
```

只读，幂等，不记 operations 和 owned。实现是 `host/proc`（`/proc` 解析，原 `adapter/proc`）。

### 3.6 Accounts：主机用户和组

```go
type User struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

type Group struct {
	Name    string
	GID     uint32
	Members []string
}

type NewUser struct {
	Name, Group, Home, Shell string
	System                   bool // nologin system account
}

type Accounts interface {
	LookupUser(ctx context.Context, name string) (User, error)
	LookupUID(ctx context.Context, uid uint32) (User, error)
	LookupGroup(ctx context.Context, name string) (Group, error)
	CreateUser(ctx context.Context, u NewUser) (User, error) // Conflict if it exists
	DeleteUser(ctx context.Context, name string) error         // missing = not an error
	CreateGroup(ctx context.Context, name string) (Group, error)
	DeleteGroup(ctx context.Context, name string) error
	SetMember(ctx context.Context, group, user string, member bool) error
	// WriteSudoers writes /etc/sudoers.d/airctl-<user> after visudo -c; empty content removes it.
	WriteSudoers(ctx context.Context, user string, content []byte) error
}
```

- 实现：`host/passwd`（原 `adapter/passwd`，经 `Exec` 调 useradd、groupadd 等，读 `/etc/passwd` 和 `/etc/group`）。
- `CreateUser` 对已存在的用户返回 `Conflict`，协调层再看 owned：是 AirCreach 自己建的就当成功，不是就拒绝，不会把外人的账号认领过来。
- 记账：建删用户、组和 sudoers 文件都进 operations 和 owned（类型 `host-user`、`host-group`、`sudoers`）。

### 3.7 Creds：凭据加密

```go
type Creds interface {
	// Seal encrypts plaintext for systemd (bound to the host key); name is
	// the credential name LoadCredentialEncrypted will use.
	Seal(ctx context.Context, name string, plaintext []byte) ([]byte, error)
	// Check proves ciphertext decrypts on this host without returning the value.
	Check(ctx context.Context, name string, ciphertext []byte) error
	// Open decrypts. Only the daemon's own material uses it (the link CA key).
	Open(ctx context.Context, name string, ciphertext []byte) ([]byte, error)
}
```

- 实现：`host/creds`（原 `adapter/systemdcreds`，经 `Exec` 调 `systemd-creds`，明文只走 stdin 和 stdout）。
- 密文写到哪里是另一个动作：协调层拿到密文后用 `Files.Write` 写到 `state/creds/<服务>/<名字>.cred`（root 0600），这一步进 owned（类型 `cred-file`）。证书私钥同样处理（类型 `cert-file`）。
- `Open` 只给守护进程自己的链路 CA 私钥用。archtest 规则 `creds-open` 只允许 `app/linkca` 调用它。

### 3.8 Sshd：sshd 配置

```go
type Sshd interface {
	// Check runs sshd -t over the main configuration with its fragments.
	Check(ctx context.Context) error
	Reload(ctx context.Context) error // ReloadOrRestart of the ssh unit over D-Bus
}
```

片段文件本身经 `Files.Write` 写进 sshd 片段目录（owned 类型 `sshd-fragment`）。处理器按“写片段 → `Check` → 失败就用撤销步骤恢复 → `Reload`”的顺序走，这些步骤都进 operations。

### 3.9 Proxy：反向代理管理接口

```go
type Proxy interface {
	// Validate asks the proxy to parse conf without loading it.
	Validate(ctx context.Context, conf []byte) error
	// Load makes conf live without restarting the proxy.
	Load(ctx context.Context, conf []byte) error
}
```

- 默认实现：`host/caddy`，只剩管理接口客户端（admin unix socket 上的 `POST /adapt` 和 `POST /load`）。把站点渲染成配置的代码搬到 CTL 服务。
- 配置文件经 `Files.Write` 落盘（owned 类型 `proxy-config`）。`Load` 进 operations：加载失败时恢复旧文件，再把旧配置加载回去。
- 接口名用中性的 `Proxy`，以后换别的反向代理只是换实现。

### 3.10 TreeWatch、TreeScan、Containers：文件系统监控

```go
type TreeEvent struct {
	Path string
	Op   string // "create", "remove", "write", "rename", "attrib", "overflow"
}

type TreeWatch interface {
	// Watch follows root and its first two levels until ctx ends.
	Watch(ctx context.Context, root string, depth int) (<-chan TreeEvent, error)
}

type ScanLimits struct {
	MaxDepth   int
	MaxEntries int
	Timeout    time.Duration
}

type Entry struct {
	Path string
	FileInfo
	MTime int64
}

type TreeScan interface {
	Scan(ctx context.Context, root string, lim ScanLimits) ([]Entry, bool, error) // bool = truncated
}

type Containers interface {
	// Mounts maps host paths to the running containers that mount them.
	Mounts(ctx context.Context) (map[string][]string, error)
}
```

- 实现：`host/fswatch`（合并原 `adapter/treewatch` 和 `adapter/treescan`，用 `primitive/inotify` 与 `primitive/dirwalk`），`host/docker`（原 `adapter/docker`）。
- 结果由协调层 `app/fswatch` 写进 `fs_items`、`fs_scans`，变化以事件发到 `events`。哪些条目算“未登记”、要不要提醒，由 CTL 服务判断。

### 3.11 Packages 与 Anchor

```go
type Packages interface {
	Installed(ctx context.Context, name string) (version string, ok bool, err error)
	// Install runs the package manager as a transient unit (Units.RunTransient).
	Install(ctx context.Context, names []string) (JobResult, int, error)
}

type Anchor interface {
	// Write records the chain head in the system log.
	Write(ctx context.Context, seq int64, head Digest) error
}
```

实现：`host/packages`（合并原 `adapter/dpkg` 与 `apt.install` 的临时单元调用），`host/journald`（原 `adapter/journald`）。`Anchor` 只给 `app/execlog` 用。

### 3.12 SPI 集合

```go
// Set is every SPI slot the daemon uses; the composition root fills it.
type Set struct {
	Exec       Exec
	Files      Files
	AsUser     AsUser
	Units      Units
	UnitFiles  UnitFiles
	Backends   map[string]Backend // "systemd", "nohup"
	Processes  Processes
	Ports      Ports
	Accounts   Accounts
	Creds      Creds
	Sshd       Sshd
	Proxy      Proxy // nil = no proxy configured
	TreeWatch  TreeWatch
	TreeScan   TreeScan
	Containers Containers
	Packages   Packages
	Anchor     Anchor
}

// Backend is how a service runs: started and observed through units, or
// observed only (nohup).
type Backend interface {
	Name() string
	Start(ctx context.Context, unit string) (JobResult, error)
	Stop(ctx context.Context, unit string) (JobResult, error)
	Restart(ctx context.Context, unit string) (JobResult, error)
	Observe(ctx context.Context, target string) (UnitStatus, error)
}
```

---

## 4. 默认实现 `host`

### 4.1 为什么叫 host

它就是“这台机器本身”。名字不带产品名，也不带 systemd、Caddy 这些技术名，技术名只出现在子包上（例如 `host/systemd`）。测试替身叫 `testkit/hostfake`，和它对称。

### 4.2 现有包怎么变

| 现在 | 以后 | 说明 |
|---|---|---|
| `primitive/*` | 不变 | `execx`、`fsx`、`dbusx`、`inotify`、`procfs`、`dirwalk`、`keyring`、`peercred`、`retry` |
| `adapter/file` | `host/fs` | 实现 `Files`；允许的根列表改由组合根按配置给 |
| `adapter/privdrop` | `host/useras` | 实现 `AsUser`；`__privdrop` 子进程入口不变 |
| `adapter/systemdbus` + `adapter/unitfile` | `host/systemd` | 合并成一个包，同时实现 `Units` 和 `UnitFiles` |
| `adapter/backend/systemd`、`adapter/backend/nohup`、`adapter/backend`（注册表） | `host/systemd`（systemd 后端）、`host/nohup` | 注册表删掉，由 `spi.Set.Backends` 代替 |
| `adapter/proc` | `host/proc` | 实现 `Processes`、`Ports`；`Ports.Probe` 是新加的 |
| `adapter/passwd` | `host/passwd` | 实现 `Accounts` |
| `adapter/systemdcreds` | `host/creds` | 实现 `Creds` |
| `adapter/sshd` | `host/sshd` | 实现 `Sshd` |
| `adapter/caddy` | `host/caddy` | 只留管理接口客户端；`Render` 搬到 CTL 服务 |
| `adapter/treewatch` + `adapter/treescan` | `host/fswatch` | 合并 |
| `adapter/docker` | `host/docker` | 实现 `Containers` |
| `adapter/dpkg` | `host/packages` | 加上安装 |
| `adapter/journald` | `host/journald` | 实现 `Anchor`，锚的是 `exec_log` |
| `adapter/clock`、`adapter/ids` | 不变 | 时钟和随机源不是机器操作，留在 `port` |
| `adapter/sqlite` | 不变，只剩 8 张表 | 其余 20 张表的代码删掉 |
| `adapter/snapshot` | 不变 | 只给 `admin install/rollback` 这种本地用例用，不经分派 |
| `adapter/argon2id`、`adapter/channel/email` | 删除，搬到 CTL 服务 | 口令哈希和通知外发是业务 |
| `adapter/sshkeygen` | 保留（`ssh.keys.generate` 执行器用） | 公钥解析与 authorized_keys 语法在 L0 `internal/authkeys`，两面共用；密钥对仍由守护进程生成，私钥不出 root 目录（若在 CTL 生成就得经链路内联传私钥，见 refactor-plan 15.14） |
| `adapter/linkkey` | `app/linkca` 旁的 `host/linkfiles` | 链路密钥文件和链路证书文件的写入与热加载 |
| `port`（全部端口） | `spi`（机器原语）+ `port`（只剩 8 张表的仓库、`Store`、`Clock`、`IDs`） | `port.Creds`、`port.Files`、`port.Units` 等移进 `spi` |
| `app/identity`、`app/policy`、`app/authz`、`app/notify`、`app/audit`、`app/secret`、`app/service/approval`、`app/gateway`、`app/monitor`、`app/account`、`app/sshkey` | 删除，业务部分搬到 CTL 服务 | 守护进程这边只留机器意图处理器（`1` 的表） |
| `app/journal` | `app/oplog` | 改名对应表 `operations`；状态机和恢复不变 |
| `app/reconcile` | `app/owned` | 只比较 owned 的期望摘要和机器上的实际内容，标偏差、按意图恢复；“该不该纠正”由 CTL 服务决定 |
| `app/event` | `app/outbox` | 改成写 `events` 的发件箱，带 CTL 取件游标 |
| `domain/access` | 缩成 `domain/machine` 里的 `Caller`（`ctl-link` 或 `local-root`） | 角色、类别、授权规则搬到 CTL 服务 |
| `domain/{account, identity, oidc, notify, secretref, service, gateway, monitor, audit}`（`domain/sshkey` 已拆：语法到 L0 `internal/authkeys`，记录到 `control/port.SSHKey`） | 搬到 CTL 服务 | `domain/unit` 的渲染一起搬走，守护进程只留 drop-in 白名单检查 |
| `internal/webui`（`airctl ui`） | 删除 | 网页由 CTL 服务提供 |

---

## 5. 替换点和约束

### 5.1 替换发生在哪里

1. **编译时组装**：`cmd/airctl` 是唯一构造 `spi.Set` 的地方。要换一个实现，就是在组合根里换一个构造函数再编译。这是唯一的“代码级”替换方式。
2. **按配置选择已注册的实现**：只适用于有多个内置实现的槽位，目前只有服务后端（`systemd` / `nohup`），以后可能有反向代理。配置写的是名字，只能从编译进二进制的实现里选，选不存在的名字守护进程拒绝启动。
3. **不支持运行时加载**：不读插件目录，不用 Go plugin，不 dlopen。

### 5.2 硬约束

- **CTL 服务不能把代码送进守护进程。** 链路上只有数据：机器意图和渲染好的内容。没有任何意图能让守护进程装、加载或执行 CTL 服务送来的程序。即使渲染好的 unit 里写了 ExecStart，那也只是 systemd 用服务自己的身份去跑的程序，受机器安全底线约束（`7.3），不是在 root 守护进程里执行。
- **换掉的实现也要记账。** `exec_log`、`operations`、`owned` 由 SPI 之上的分派层和协调层写（`6`），实现方接触不到也绕不过去：`spi-callers` 规则保证 SPI 只能从意图处理器调用，而意图处理器只能被分派器调用。
- **原子写和权限检查是同一套。** 路径根、不跟随符号链接、属主和模式的规则写在 `domain/machine` 里，由协调层在调用 `Files`、`UnitFiles`、`AsUser` 之前先查一次；实现内部还得用 `primitive/fsx` 再保证一次（openat2、临时文件加 rename）。替换的实现必须通过同一套契约测试 `spi/spitest`，其中包括符号链接攻击、写到一半崩溃、模式过宽这些用例。
- **测试替身也是一种实现。** `testkit/hostfake` 实现完整的 `spi.Set`，跑同一套 `spitest`，保证替身不说谎。真机实现里需要 root 或 systemd 的用例标 `[harness]`，在 harness 里跑。

---

## 6. SPI 和 8 张表

### 6.1 谁写哪张表

| 表 | 写它的 | SPI 碰不碰 |
|---|---|---|
| `meta` | `app/wiring`（库结构标识、机器 ID、链路 CA 的公开证书指纹） | 不碰 |
| `operations` | `app/oplog`：每个改动先写计划，每个副作用之前先写撤销步骤，最后提交或回滚；启动时恢复没完成的 | 不碰 |
| `owned` | `app/owned`，和 `operations` 的提交在同一个事务里；后台比较实际内容，写偏差状态 | 不碰 |
| `services` | 服务意图处理器：名字、后端、unit 名或进程文件、收编还是自管、当前生效的版本号（CTL 服务给的版本号） | 不碰 |
| `exec_log` | `app/dispatch` 调 `app/execlog`：执行前写意图，写不进就拒绝；执行后写结果；带哈希链，链头定期经 `Anchor` 写进 journald | 不碰 |
| `events` | `app/outbox`：操作提交、unit 状态变化、owned 偏差、扫描发现的变化；CTL 服务带游标来取，确认后游标前移 | 不碰 |
| `fs_items`、`fs_scans` | `app/fswatch`，数据来自 `TreeWatch`、`TreeScan`、`Containers` | 不碰 |

### 6.2 每个原语对应的表

| 原语 | exec_log | operations | owned | events | 其它 |
|---|---|---|---|---|---|
| `Exec.Run` | 是（程序和 argv 摘要） | 作为改动的一步时是 | 否 | 否 | — |
| `Files.Write/Remove` | 是（属于哪个意图） | 是（备份旧内容） | 是 | 提交后发 `owned.changed` | — |
| `AsUser.WriteSegment` | 是 | 是 | 是（标记段） | 是 | — |
| `Units` 启停、重启 | 是 | 是 | 否 | 状态变化 | `services`（读） |
| `UnitFiles.WriteDropIn/Remove` | 是 | 是 | 是 | 是 | `services`（生效的版本号） |
| `Accounts` 写方法 | 是 | 是 | 是 | 是 | — |
| `Creds.Seal` | 是（不记明文） | 否 | 否（密文文件经 `Files` 进 owned） | 否 | — |
| `Sshd.Reload` | 是 | 是 | 否 | 是 | — |
| `Proxy.Load` | 是 | 是 | 否（配置文件经 `Files`） | 是 | — |
| `TreeWatch/TreeScan/Containers` | 否（后台循环，不是请求） | 否 | 否 | 是（变化） | `fs_items`、`fs_scans` |
| 只读原语（`Status`、`Lookup*`、`Processes`、`Ports`） | 是（只记结果，写失败只记日志，不拦截） | 否 | 否 | 否 | — |

### 6.3 一个请求的完整路径

```mermaid
sequenceDiagram
    participant C as CTL 服务
    participant A as 链路准入
    participant D as 分派
    participant X as exec_log
    participant H as plan 执行器
    participant O as operations / owned
    participant S as SPI 实现
    C->>C: 审计 intent（写不进 → 拒绝）
    C->>A: plan（幂等键 + 一组意图）
    A->>D: Caller = ctl-link
    D->>D: 严格解码、机器安全底线（逐个意图）
    D->>X: 意图（写不进 → AIR-INTERNAL，什么都不做）
    D->>H: 执行 plan
    H->>O: Begin（同一事务里查幂等键：已有就直接返回那次的结果）
    loop 每个意图
        H->>O: 撤销步骤（先记下，例如备份旧 drop-in）
        H->>S: UnitFiles.WriteDropIn、Units.Restart …
    end
    H->>O: Commit + 更新 owned、services（同一事务）
    H-->>D: 结果
    D->>X: 结果（引用意图的 seq）
    D-->>C: 回复（op_id、状态、exec_log seq）
    C->>C: 提交业务数据 + 审计 result
```

崩溃时：
- 守护进程中途停止：`operations` 里没完成的 plan 在启动时按撤销步骤整组回滚（或由恢复器确认已经完成后提交）；`exec_log` 里只有意图、没有结果的记录在恢复之后补一条“守护进程在结果写入前停止”的结果；CTL 服务从 `events` 里看到恢复事件。
- CTL 服务在发出 plan 之后、提交自己的数据之前停止：它的审计里留着只有 intent 的记录。重启后它对每条这样的记录用幂等键调 `plan.query`：已提交就补提交业务数据并写 result；已回滚或从未到达守护进程（`AIR-NOTFOUND`）就写失败的 result，业务数据不动。
  - 补提交靠 ctl.db 的 `plan_pending`：同时改业务数据的请求，先把要提交的业务变更（按模块自己的编码）写成一行 pending（键是请求 ID），再发 plan（`machine.Planner.Change`）；plan 提交后，模块的 Finisher 在一个事务里提交业务变更并删掉这一行；plan 回滚就删掉这一行；链路出错、不知道 plan 是否执行时保留，交给重启后的 Settle。
  - Settle 对每个悬空请求：plan 已提交且有 pending，调该模块的 Finisher 补提交，审计 result 为 ok 并带 `exec_seq`；已回滚或没到达，删掉 pending，result 为 `AIR-INTERRUPTED`。补提交幂等：Finisher 在同一事务里删 pending，result 写过的请求不再处理，Settle 执行多少次结果都一样（`TestSettlePendingIdempotent`）。
  - CTL 的崩溃点有三个：`ctl.plan:before`（pending 已写、plan 未发）、`ctl.plan:after`（plan 已提交、Finisher 未调）、`ctl.plan:commit`（plan 已提交、业务数据未写）。harness 对 `sshd.set`、`reconcile.apply`、`reconcile.correct`、`service.set_desired`、`service.install`（多步 plan）和密钥轮换重投递（CTL 内部请求 `service.redeliver`）验证：重启后 before 为 `AIR-INTERRUPTED`、业务数据和机器都没变；after/commit 为 ok 带 `exec_seq`、业务数据被补写一次、机器状态与之一致（`TestCR_CTLSettlesInterrupted`、`TestCR_CTLFinishesPendingAtCommit`、`TestCR_CTLInstallCrash`、`TestCR_CTLRedeliverCrash`）。
- 守护进程的崩溃覆盖按意图：plan 执行器登记的每种意图在 `TestCR_CrashRecoveryEveryWriteOp` 里都有 planned/prepared/applied 三阶段用例，完整性检查读 `wiring.App.Intents`，缺一种即失败；`unit.start`/`unit.restart` 之后 unit 没在运行时整组回滚（含之前写的 drop-in）由 `TestCR_PlanStartCheckRollsBack` 覆盖。

---

## 7. CTL 服务和守护进程之间的请求格式

### 7.1 plan：一组意图，整组原子执行

CTL 服务把一次业务修改渲染成一个 plan，经链路操作 `plan.apply` 发给守护进程：

```json
{
  "request_id": "20261212T074000-9f3a…",
  "idempotency_key": "ctl:20261212T074000-9f3a…",
  "subject": "web-api",
  "revision": 42,
  "steps": [
    {"intent": "file.put", "target": "/aircreach/web-api/config.toml", "expect": "<上次写入的摘要>", "payload": {"content": "…", "mode": 416}},
    {"intent": "unit.dropin.apply", "target": "web-api.service", "expect": "", "payload": {"content": "[Service]\nUser=web\n…"}},
    {"intent": "unit.restart", "target": "web-api.service"}
  ]
}
```

- **整组原子。** 守护进程把整个 plan 当成一个 journal 操作执行：逐个意图先记撤销步骤再动机器；任何一步失败，按撤销步骤倒序把已做的全部撤回，整个 plan 回滚。补偿逻辑只在守护进程的 journal 里，CTL 服务不做补偿。细粒度意图（`unit.dropin.apply`、`service.register`、`unit.start` 等，见 7.2）只作为 plan 的步骤出现，不单独发送。
- **严格解码。** 未知字段、未知意图、空 plan、超过 64 步、缺 `target` 一律拒绝（`api.DecodePlan`）；每一步的 `payload` 由该意图的处理器再严格解码一次，并过机器安全底线（7.3）。
- **不带账号和角色。** 调用方由链路准入认出来，只有 `ctl-link` 和 `local-root` 两种。`request_id` 是 CTL 服务自己的请求 ID，守护进程原样写进 `exec_log`，两层审计靠它对上。
- **幂等键**：守护进程把键存进 `operations.idem_key`（唯一）。查键和建操作在同一事务里，同一个键重复提交不会再执行，直接返回第一次的操作和状态。`plan.query`（参数只有幂等键）返回这个键对应的操作 ID、状态（`planned` … `committed`、`rolled_back`）和 `exec_seq`：守护进程审计里运行这个 plan 的那次 `plan.apply` 请求的记录 seq（`plan.apply` 的回复同样带它，重复提交同一个键回第一次的 seq）。CTL 服务把它写进业务请求的授权审计 result，两层审计按它对上。现在守护进程是执行后写审计，取的就是那条记录；T-12 改成先写后执行后语义不变。没有这个键返回 `AIR-NOTFOUND`。
- **期望摘要**：每一步对 owned 对象的改动带上 CTL 服务认为的当前摘要（新对象为空），任何一步不符，整个 plan 返回 `AIR-CONFLICT`，什么都不做；这样既避免两个请求互相覆盖，也能发现机器上被人手改过。
- **版本号**：`revision` 是 CTL 服务那边对象（服务 spec 等）的版本号。守护进程只把它存进 `services` 的“当前生效版本号”，不解释它。
- **敏感载荷**：明文只有两种来源。inline 已实现为 `secret.version.seal` 与 `cert.key.import`（站点私钥）：CTL 服务把值放进 plan，只在内存里，写 `operations`、`exec_log`、CTL 待提交记录和审计哈希之前脱敏（`plan.apply` Sensitive + `Plan.Redacted`），版本文件登记为 owned `cred-file`、只记密文 sha256。带明文的 plan 只在 unix 链路上接受：TCP + shared_secret 时 CTL 服务发送前、守护进程分派时都以 `AIR-UNSAFE` 拒绝；双向 TLS 随 cert 模块再加进放行条件。结果不明时 CTL 服务不重发，把业务请求结算为 `interrupted` 由调用方重试。generate（`cred.seal`，计划中，随 T-42）由守护进程用 `crypto/rand` 生成，明文不出守护进程。
- **读不进 plan。** `state.*` 读意图、`events.fetch`/`events.ack`、`link.*` 是单独的链路操作，不进 plan。

### 7.2 意图清单（第一批，plan 的步骤与单独的链路操作）

标“计划中”的意图还没有执行器，`api.Intents` 里没有它们（守护进程按未知意图拒绝），随第一个使用方一起加入；`api.Intents` 与 plan 执行器登记的意图一致由 `TestPlanExecutesEveryIntent` 检查。

| 意图 | 作用 |
|---|---|
| `service.register`、`service.forget` | 在 `services` 里登记或删除一个服务的机器事实（种类、来源、后端、unit、运行身份、程序、监控范围、凭据引用、子目录）；登记时补建缺失的目录，已有目录不改 |
| `service.backup` | 以登记的运行身份读服务目录，归档到备份目录 |
| `unit.dropin.apply`、`unit.dropin.remove` | 写或删登记服务的 drop-in（需要时写或删底座 unit；网关的 unit 拒绝，它走 `gateway.dropin`），先核对 expect 摘要；apply 的底线：unit 属于已登记服务且运行身份一致，例外要求程序链封存、服务目录 root 所有且组/其他不可写，按片段 verify，daemon-reload 后 unit 必须已加载 |
| `unit.start`、`unit.stop`、`unit.restart`、`unit.enable`、`unit.disable` | 不能动守护进程、CTL 服务和网关自己的 unit（网关属于守护进程自己的一类 unit，由守护进程按本地配置判定，只走 `gateway.*` 与 `proxy.apply`）；start/restart 之后 unit 没在运行则整组回滚。restart 没有撤销步骤：整组回滚（包括 applied 阶段崩溃后的回滚）后 unit 保持重启后的新进程，不会再重启一次去“还原” |
| `file.put`、`file.remove`（计划中） | 写或删一个由 AirCreach 管的文件（服务目录内的配置、证书文件、代理配置） |
| `cred.seal` | 封存一段凭据。target 是 `<owner>/<name>`（每段小写字母、数字、`-`，1..32 个字符），文件由守护进程按布局推出：`<state>/creds/<owner>/<name>.cred`（root 0600，所在目录 0700），不接受任意路径。载荷目前只有 generate 来源 {generate: {bytes: 16..64}}：守护进程经 `port.IDs.Secret`（crypto/rand）取随机值，立刻 `systemd-creds encrypt`，用完清零，明文不出守护进程、不进任何记录。expect 为空时文件必须不存在，否则必须等于现有密文的 sha256（换钥用）；先登记撤销（删新建目录、journal 文件备份：恢复旧密文或删除新密文），写后 `Check` 证明能解密；登记为 owned `cred-file`，只记密文摘要 |
| `cert.key.import` | 手工导入站点私钥（D-13）。target 是证书名（`[a-z][a-z0-9-]{0,26}`），文件由守护进程按布局推出：`<state>/certs/<name>/`（root，目录 0700、文件 0600）。载荷 {key: PEM}（PKCS#8、SEC 1 或 PKCS#1；ECDSA P-256/P-384、RSA ≥2048、Ed25519），带明文：`Plan.CarriesPlaintext`，只在 unix 链路上接受，持久化与审计哈希前由 `Plan.Redacted` 去掉；经 `systemd-creds encrypt` 封存为 `next.cred`（写后 `Check`）与 `next.pub`。先登记撤销（删新建目录、该目录每个文件的 journal 备份）；登记 owned `cred-file`，只记密文摘要 |
| `cert.install` | 换上证书链。载荷 {chain: PEM，叶子在前，≤64 KiB；handle}；带 handle 时私钥取自只读请求 `system.cert.keygen`（只接受 CTL 链路，{name, domains} → {csr, handle, fingerprint}：生成 P-256 私钥只留在守护进程内存，TTL 1 小时、最多 16 条，写一条只含名字与公钥指纹的 journal）暂存的那把，取到即删：handle 不存在（用过、过期、被挤出、守护进程重启）为 `AIR-NOT-FOUND`，属于别的证书名为 `AIR-INVALID`，叶子公钥必须等于它，封存为 `key.cred`（写后 `Check`）并写 `key.pub`、删掉 `next.*`，之后从内存删掉；不是 generated 时expect 为当前 `chain.pem` 的 sha256（空表示没有）。叶子证书的公钥必须等于 `next.pub`（否则 `AIR-INVALID`），然后 `next.cred`/`next.pub` 改名为 `key.cred`/`key.pub`、写 `chain.pem`；撤销恢复全部文件。登记 owned `cred-file`（`key.cred`）与 `cert-file`（`chain.pem`） |
| `cert.remove` | 删除证书目录（不存在为 `AIR-NOT-FOUND`）；撤销恢复全部文件。网关已应用的站点（守护进程存的 `gateway-sites.caddy`）仍引用该证书时 `AIR-CONFLICT`，谁发的 plan 都一样，是 CTL `cert.delete` 检查之下的底线 |
| `secret.version.seal`、`secret.version.remove` | CTL 的 secret 版本文件。target 是 secret 名（secretref 规则），路径由守护进程按 `secretref.VersionPath(<state>, name, version)` 推出，不接受任意路径；不带 expect。seal 载荷 {version ≥1, value（1..64 KiB）}：文件已存在即冲突；先登记撤销（删文件、删新建的目录）再 `systemd-creds encrypt` 写 0600 密文并解密核对；value 在写 `operations`、审计之前由 `Plan.Redacted` 去掉（`plan.apply` 标为 Sensitive），错误信息不含 value；只在 unix 链路上接受（TCP 链路 `AIR-UNSAFE`）；版本文件登记为 owned `cred-file`，只记密文 sha256，remove 让它出账。remove 载荷 {version}：文件不在是空操作；底线检查扫描 unit 目录下所有 `*.d/*.conf`，被任何 drop-in 引用的文件以 `AIR-CONFLICT` 拒绝；删除前把密文存进 journal 备份，撤销按原路径写回，所以可回滚、不需要 Finality |
| `host.user.ensure`、`host.user.remove`、`host.group.ensure`、`host.group.remove`、`host.group.member`、`host.sudoers.put` | 主机用户、组和 sudoers。ensure：不存在就按种类建（建后核对 uid 范围、shell、不在特权组），再按载荷设 shell；member 载荷 {user, present}；sudoers 载荷 {present}，内容由守护进程按固定一行渲染。底线：保留账号、特权组（sudo 除外，且只给普通登录账号）、ops 账号/组、uid 0 一律不动；删除 uid<1000 的账号只允许 nologin 且同名主组的服务账号。删除用户（连同家目录）和删除组无法撤销：这类步骤必须独占一个 plan，崩溃恢复时现场核对，账号已不在就前滚提交（`plan.Finality`） |
| `ssh.keys.apply`、`ssh.keys.generate`、`ssh.keys.cleanup` | 用户的 SSH 密钥，以该用户身份读写 authorized_keys，旧内容存备份作撤销。apply 载荷 {add（公钥行）, enable, disable, remove（指纹）}，expect 是读到的 authorized_keys 摘要（空文件为空串），不一致即冲突；改后的有效密钥集合必须恰好等于声明的增删（C5）。generate 载荷 {file, comment}：守护进程生成密钥对，私钥留在 root 的 `state/generated-keys/<user>/<file>`（不经链路传私钥），公钥加进 authorized_keys；撤销删掉这对文件并还原 authorized_keys。cleanup 删掉该用户生成的私钥目录，不可撤销（独占一个 plan，崩溃恢复时目录已不在就前滚）。底线：合法用户名、非保留用户；执行时再核对 uid≠0、uid≥1000 或运维用户、家目录为绝对路径；generate 的 comment 必须是 `<target>@airctl-<name>`。链路只读 `state.authkeys`{user} 返回摘要、条目（指纹、类型、注释、是否停用）与已生成密钥的公钥 |
| `sshd.fragment.apply` | 写 sshd 片段、校验、重新加载 |
| `proxy.apply` | 网关（Caddy）配置。target 固定为 `gateway`，不带 expect；载荷 {content}，只含 CTL 渲染的站点块（≤1 MiB）。底线：出现全局块（以 `{` 开头的行）或 `admin` 指令即拒绝；文件路径来自守护进程配置 `gateway.config`，不接受任意路径；网关没装好（底座 unit 不是按当前配置渲染的那份，或没有 drop-in）以 `AIR-NOT-INSTALLED` 拒绝。守护进程在站点块前加固定的 `admin unix/<admin_socket>` 头（`Runtime.Compose`）。网关在运行：先经 Caddy 管理接口 `/adapt` 校验，再备份旧文件、登记撤销、安装（0640，属主随网关目录）、`/load`；网关没在运行：备份、安装，再经 D-Bus 启动（撤销先登记 stop），等管理接口应答后 `/adapt` 校验，不通过整组回滚。撤销把旧文件写回，网关在运行时重新加载（旧文件不存在则删除新文件、不加载）；安装的文件登记为 owned `proxy-config`（内容摘要）。Caddy 只是适配器，不持有任何凭据 |
| `gateway.register`、`gateway.base`、`gateway.dropin` | `gateway install` 的一个计划（三步，一个写事务）。网关是守护进程托管的固定组件，不是登记服务：unit 名、程序（`gateway.program`）、配置文件、管理套接字和运行账号（`gateway.user`）都来自守护进程本地的 root 配置，CTL 的计划里不带，target 固定为 `gateway`。register 不写任何东西，只核对：账号已存在、是非 root 的系统账号（uid 1..999）、不是 ops、不是任何登记服务的运行账号；程序可信（见下）。base 再查一次程序，然后写守护进程按配置渲染的底座 unit（`machine.Gateway.Base`：ExecStart=`<program> run --config <config> --adapter caddyfile`、User=、RuntimeDirectory=（管理套接字所在的 `/run/<dir>`）、StateDirectory=、CAP_NET_BIND_SERVICE），已有的若不是 airctl 底座（管理员自己的 unit 文件）以 `AIR-CONFLICT` 拒绝；登记为 owned `base-unit`。dropin 走单独的底线 `machine.CheckGatewayDropIn`：只许 [Service] 下的加固项且取规定值，ExecStart/ExecStartPre/ExecStartPost/User/Group/Environment/能力等一律拒绝；按底座 verify，daemon-reload 后必须已加载，再 enable（撤销 disable）；登记为 owned `dropin`。程序可信性（`machine.CheckTrustedProgram`，守护进程启动时与每次写底座前）：从 `/` 到程序文件的每一级目录和文件本身都必须 root 所有、组和其他人不可写；路上的符号链接（须 root 所有）解析后对新路径重复同样的检查，最终目标必须是普通文件。sealed 程序链规则只管登记服务的例外运行，不适用于网关；网关的可信性由 root 配置加这条目录链检查保证 |
| `gateway.restart` | 先回执再重启：必须独占一个计划（`plan.Deferred`）；执行时只核对网关已安装，操作提交即回执，守护进程把回复发出后再经 D-Bus 重启（`module.SelfRestart`，与 `system.ctl.restart` 同一机制），结果是事件 `gateway.restarted` 或 `gateway.restart_failed`（后者通知管理员）|
| `gateway.uninstall` | 先回执后卸载：必须独占一个计划（`plan.Deferred`）；执行时只核对网关已安装，操作提交即回执；回复发出后守护进程把 `gateway.sites.remove`、`gateway.stop`、`gateway.dropin.remove`、`gateway.base.remove` 作为一个计划执行（`plan.Module.Execute`，键 `receipt-work:<op id>`），结果是事件 `gateway.uninstalled` 或 `gateway.uninstall_failed`（整体回滚，通知管理员）|
| `gateway.sites.remove` | 网关卸载第一步：删 `<state>/gateway-sites.caddy`（备份）和网关 RuntimeDirectory `certs/` 下全部落位文件（不备份，撤销经 `plan.proxy.reload` 重新落位）；网关在运行时先加载只有全局块的启动配置 |
| `gateway.stop` | 经 D-Bus 停止并禁用网关 unit；撤销按原状态启用、启动 |
| `gateway.dropin.remove` | 删网关加固 drop-in（备份），目录空了一并删，`DaemonReload` |
| `gateway.base.remove` | 删网关基础 unit（只删 airctl 标识的，否则 `AIR-CONFLICT`）与启动配置（都备份），`DaemonReload` |
| `state.*`（只读） | unit 状态、进程、端口、passwd、group、owned 列表与偏差、`fs_items` |
| `events.fetch`、`events.ack` | 取发件箱，确认游标 |
| `link.*` | 链路密钥轮换、链路证书签发与吊销（只有 `local-root` 能签发 CTL 服务自己的证书） |

### 7.3 渲染放哪边

| | CTL 服务渲染（推荐） | 守护进程渲染 |
|---|---|---|
| 业务数据位置 | 完整 spec 留在 CTL 服务，符合“守护进程只管机器” | 守护进程要拿到完整 spec，等于把业务模型搬回来 |
| 守护进程体积和攻击面 | 小：只认识机器意图 | 大：要懂服务 spec、凭据交付方式、网关站点等 |
| 安全 | CTL 服务被攻破时可能送来恶意的渲染结果，所以守护进程必须有一条不依赖业务的安全底线 | 守护进程自己渲染，但 CTL 服务照样能送恶意 spec，底线一样少不了 |
| 改业务规则 | 只改 CTL 服务 | 两边都要改 |
| 校验 | 守护进程按白名单解析渲染结果 | 守护进程渲染时顺手校验 |

**推荐 CTL 服务渲染，守护进程守底线。** 底线写在 `domain/machine`，内容固定，不随业务变：
- drop-in 只允许白名单里的指令；`User=root`、`User=0` 或留空（等于 root）、去掉加固项、`PrivilegeEscalation` 一类指令一律拒绝，除非这个服务在守护进程配置里列为特权服务（`/etc/airctl/config.json` 的 `privileged_services`，只有 root 改得了）；
- ExecStart 的程序必须在服务自己的目录下，或者在系统目录（`/usr`、`/bin`）里；
- 文件路径必须在允许的根下，属主和模式不宽于规则；
- sshd 片段只允许白名单选项；
- 主机用户不能是 uid 0，也不能是系统保留账号。

这样，即使 CTL 服务被攻破，最坏也只能在底线以内改服务，拿不到 root。

已落地的底线：sshd 片段（`domain/sshd.CheckDropIn`）；unit drop-in（`domain/machine.CheckDropIn`，执行器 `app/plan.DropIns`）：只写 `.service`、受保护 unit 不写、白名单指令、`User=` 非 root、加固项必须在且不放宽（`NoNewPrivileges` 可为 `no`）、`CapabilityBoundingSet=` 与 `SupplementaryGroups=` 必须置空、恰好一条 ExecStart 且程序在受管根或 `/usr`、`/bin` 下、不允许 `+`/`!` 等前缀。特权服务例外（`privileged_services`）：只放开"可以用 root 身份运行"——注册时 `service.register` 对列出的服务登记 root:root 豁免 `CheckRunAs`，drop-in 可写 `User=root`/`Group=root`（`Run` 按该 unit 的注册服务名权威判定，`Check` 按 unit 名预检）；白名单、加固项、ExecStart 位置、程序链封存、服务目录 root 所有且组/他人不可写全部照旧（root 身份本身就是例外，必过这两道检查）。`/etc/airctl/config.json` 必须是 root:root 且组和他人无任何权限，否则守护进程拒绝启动（`install.LoadConfig`）。

---

### 7.4 账号请求的转发：`access.describe`、`access.classes` 与 `acting`

授权全部在 CTL 服务判定（T-08）；守护进程只认两种调用方：经链路认证的 CTL 服务（`ctl-link`）和本机 root（`local-root`），不认具体账号。CTL 服务处理不归自己的操作（还在守护进程里的模块）分两步：

1. **取事实**：CTL 服务发 `access.describe`（`{op, params}`，请求带 `acting` 说明为哪个账号问），守护进程用该操作的资源加载器读出策略要的事实（资源种类、名字、属主、服务事实、修订号）原样返回，不做判断。只有 CTL 服务链路能调用；这一问本身记一条审计（规则 `builtin:ctl-link`）。
2. **判定并转发**：CTL 服务用自己的授权求值得出决定，允许时把原请求转发给守护进程，请求带 `acting{user, uid, host, via, grant{rule, reason, scope, revision}}`。守护进程只检查连接是 CTL 服务链路、`scope` 是 `full / own / public` 之一，然后用这个授权运行处理函数：读操作按 `scope` 裁剪输出，写操作把目标当前修订号和 `grant.revision` 比较，不一致回 `AIR-CONFLICT`（取事实到执行之间目标被改过）。守护进程的审计记下账号和 `ctl:<规则>`，exec_log 记下账号的 uid。

3. **类别表**：CTL 服务每次连上守护进程时发一次 `access.classes`（无参数），守护进程返回全部守护进程操作的类别（`{classes: {op: class}}`），CTL 服务缓存它，用于校验角色规则（`policy.role.create/edit` 只接受 PublicRead 与 ServiceOp 类的操作）、archtest 对照 user 出厂模板与 `policy explain`。同样只有 CTL 服务链路能调用。

`access.describe` 与 `access.classes` 不进守护进程的操作表（`docs/spec/api.md` 的守护进程操作表也不列），由分派器直接处理。只由 CTL 服务自己或本机 root 发的链路操作（类别 `LinkOnly`，如 `plan.apply`）也不能经转发执行，CTL 服务的授权对任何账号都拒绝它；它没有确认档（确认已在 CTL 服务的业务操作上完成）。守护进程自己的写操作的确认档由操作表 `api.Ops` 的 `Spec.Confirm` 导出，确认档和只读模式都在 CTL 服务检查（守护进程不检查）：已登录账号经网页渠道（`via` 为 `web`）的写操作要带确认串；入口的匿名表单（登录、退出、OIDC token）不要求。守护进程连不上时 CTL 服务回 `AIR-UNAVAILABLE`（HTTP 503）。

### 7.5 链路只读 `state.service`：服务的机器事实

`state.service`（类别 `link-only`，只读）按名字（不给则全部已登记的服务）返回守护进程看到的机器事实，供 CTL 服务的 reconcile 比较：

- 每个服务：后端、unit、是否存在、`LoadState/ActiveState/SubState/UnitFileState`、systemd 报告的 ExecStart 与 `User/Group`、主进程及其 uid/gid、unit 的 drop-in 列表、磁盘上 airctl 产物的摘要；读失败的服务带 `error`，不拖垮整次读取；
- 主机：监听中的 TCP 端口及持有进程，运行中的容器。

它**只返回机器事实**：不带期望运行态、策略、监控意图、批准、spec、修订号、来源等任何业务字段（world 测试 `TestStateServiceNoBusinessFields` 按字段名和 JSON 名检查）。service 模块搬到 CTL 之后它照样成立，不是过渡接口。只登记过的服务可读，未知名字回 `AIR-NOTFOUND`。

## 8. 会过时的现有段落

写本文时列出的待改段落。第①步已改写的：`architecture.md` 第 1 节进程模型（`api.sock` 0660 root:CTL 主组、CLI 经 `ctl.sock`）、`docs/spec/{api,cli,schema}.md`、`manual-migration.md` 的 operator 预置与远程 CLI；其余仍待对应任务改写。

**`architecture.md`**
- 开头的“配套文档”和“基本立场”：模块清单与“登记 + 监管”的分工（监管结论搬到 CTL 服务）。
- `0 一页结论：第 2 条（端口拆分）、第 3–4 条（模块契约和作用域工作单元的对象变了）、第 5 条（授权入口搬到 CTL 服务）、第 7 条（事件总线改成发件箱）。
- `2.1–`2.3 分层总表、L4 子层、archtest 规则（`unit-of-work`、`backend`、`read-only`、`policy-entry` 要改写或删，要加 `spi-imports`、`spi-neutral`、`spi-callers`、`creds-open`）。
- `2.4 模块契约与装配里的依赖图，`2.5 一个请求的完整路径。
- `3 模块总览，`4 横切约定里的配置必填项和国际化（CLI 文案大多搬到 CTL 服务），`5 实施阶段，`6 删除和重写清单。
- `10 术语表，`11 目录树，`12 规划中的基础能力（审计搬到 CTL 服务，守护进程只剩 `exec_log`）。
- `13 规划中的网页前端，`14 四个后续事项，`15.2–`15.6 实施排期（证书、审计、前端的落点都变了）。

**`modules.md`**
- `1.5 后端接口，`1.6 依赖规则。
- `2 单一策略入口（整章搬到 CTL 服务）。
- `3 监控模块（守护进程只留扫描快照，结论搬走），`4 reconcile 循环（改成 owned 偏差）。
- `5 密钥（元数据搬走，守护进程只留加密和写密文文件），`6 通知（整章搬走）。
- `7.2 身份，`7.3 journal（改名 `oplog`），`7.4 分派与装配，`7.5 守护进程，`7.6 其它用例模块，`7.7 客户端，`7.8 网关，`7.8.1 内置服务管理。
- `8 L3 适配器清单（全部换成 `host/*`）。
- `9 统一审计（换成守护进程的 `exec_log` 加 CTL 服务的审计）。
- `10 备份（备份对象变了），`11 可观测性的指标清单，`12 环境隔离的配置结构。
- `13.6 CTL 服务，`13.7 认证与身份。

另外 `schema.md`、`docs/spec/api.md`、`docs/spec/cli.md` 和 `docs/operations/manual-migration.md` 的 `7` 也会随实施一起改写。
