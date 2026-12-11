# AirCLI-CTL (`airctl`)

AirCLI 为 Linux 主机上的服务目录整理、有限安装、备份和迁移提供统一入口。常规服务默认位于 `/aircreach/server/<name>`；程序不会假设或批量创建 `app/config/data/logs`。探测仅对已有目录和 `airctl-service.json` 做静态候选扫描，不是隔离试装或运行时路径观察，不能发现软件安装/运行时会访问的全部路径；目录需求仍须由用户确认。本 MVP 不会自动执行任意安装脚本。

## 快速开始

```bash
# 初始化；可指定 AirCLI 根目录、管理用户和管理组
sudo airctl init --root /aircreach --user ops --group ops

# 交互式探测与配置普通服务目录
airctl add

# 用已有目录作为只读静态候选探测上下文；可读取其中的标准配方
airctl add --kind server --name worker --source /tmp/worker-source

# 明确指定目录和启动参数；ExecStart 按 argv 执行，不经 shell
airctl add --kind server --name reporter --directories state,run \
  --exec-start './worker --serve' --working-directory . --yes

# 也可为服务单独配置临时/XDG 路径；非点路径会进入确认目录清单
airctl add --kind server --name api --exec-start './worker --serve' \
  --environment-path TMPDIR=runtime --environment-path XDG_CONFIG_HOME=settings

# 查看登记、检查状态、备份与迁移
airctl list
airctl status
airctl service status worker
airctl backup --name worker
airctl migrate --source /mnt/old-worker --name restored --kind server
# 仅对迁移后尚未安装 unit 且含 ExecStart 的 server 执行：显式安装并启动
airctl service install restored

# 系统级 apt 包（明确例外）；binary 下载到对应服务根目录
airctl install --type apt --name htop
airctl install --type binary --name worker --url https://example.org/worker
```

`airctl add` 支持 `server`、`container`、`workspace`、`agents`、`system`、`env` 目录类别；容器服务放在 `container/` 下，compose 文件可手写并手动启动，airctl 只登记和审计，不自动安装或启动容器。systemd 目前接入 `server` 与 `agents`（`supports_systemd`）。其他类别可准备并登记目录，但不能用 `ExecStart` 创建服务。`--yes` 跳过交互确认，仅适合调用方已明确审阅完整参数的情形。

## 配方与服务目录

在探测源目录放置 `airctl-service.json`，例如：

```json
{
  "directories": [
    {"path": "state", "purpose": "持久化状态"},
    {"path": "run", "purpose": "运行时文件"}
  ],
  "exec_start": ["./worker", "--serve"],
  "working_directory": ".",
  "environment_paths": {
    "HOME": ".",
    "TMPDIR": "runtime",
    "XDG_CONFIG_HOME": "settings"
  }
}
```

静态探测会列出有限扫描范围内的候选目录和可执行文件，但不会运行安装脚本、启动软件或追踪运行时文件访问，也不能证明已发现所有需要的路径。扫描到的目录不会自动当作需求。配方明确声明的目录会保留，用户确认后才创建；没有目录需求时只准备服务根目录。工作目录若被明确指定且需要启动服务，也会成为实际目录需求。

`environment_paths` 可配置 `HOME`、`TMPDIR`、`XDG_CONFIG_HOME`、`XDG_CACHE_HOME`、`XDG_DATA_HOME` 和 `XDG_STATE_HOME`，值是服务根目录内的相对路径；也可用重复的 `--environment-path KEY=PATH` 指定或覆盖。未设置时 `HOME` 和 `TMPDIR` 都指向服务根目录 `.`，避免落入共享 `ops` 家目录或系统临时目录；XDG 变量只有明确配置时才写入 unit，未设置时应用按 `HOME` 的常规约定处理。每个显式非 `.` 路径会成为目录需求并纳入用户确认，不会静默创建固定的 `app/config/data/logs` 等子目录。

服务由配置的管理用户/组运行。systemd unit 由唯一的 `plugins/systemd.py`（`LifecycleBackend` 的 systemd 实现）生成、安装、daemon-reload 并控制；`airctl service install NAME` 是显式安装并启动已登记规格的入口，安装前过认证前置检查、启用后核对 live 状态再写清单，失败回滚。`airctl service remove NAME` 停止并移除 unit，但服务记录保留；`disable` 只禁用自启，`logs` 读脱敏后的 unit 日志，`service list` 列出全部 unit 的三分类与状态。`airctl service adopt NAME --yes` 把一个清单登记的外部 unit 显式收编为托管（备份旧 unit、按 live ExecStart 重渲染；komari-agent 已于 2026-12-10 收编，1panel 永远不收编）。外部 unit（如 1panel-core.service）只观测、不接管。服务启用 `ProtectSystem=strict`，可写范围仅为 AirCLI 根目录，不提供外部 `BindPaths`，也不做服务间权限隔离。`airctl add` 新增 `--auth-check`（安装前认证检查）与 `--worker-dir`（每记录可配，默认 `/aircreach/workspace`）；`add --exec-start` 同样过认证前置检查，失败时连目录都不建。

## 根目录、配置与权限

- 默认根目录：`/aircreach`；默认管理身份：`ops:ops`。UID/GID 由系统分配并写入 `inventory/identity.json`，不使用固定数值。
- 目录由 root 管理：根目录 `03771`（setgid + sticky：ops 不能改名替换 root 的顶层目录；其他用户只能穿过）；普通目录管理组共享写入 `02770`；`.system` 本身 `02751`、其下 root 所有、ops 只读 `02750`；broker 状态 `.system/state` root `0700`。`init` 只创建分类、`backups`、`inventory`、`private` 等顶层目录，不创建每个服务的固定子目录。
- 控制面位于 `/aircreach/.system/airctl/`（目录 `02755`、文件 `0644`、入口 `0755`，root 所有、只有 root 可写；任何本地用户都以自己的身份执行它）。落到 `/aircreach` 外的有 `/usr/local/bin/airctl` 软链、`/etc/sudoers.d/airctl` 与 broker 的两个 systemd unit（`airctl-broker.socket`、`airctl-broker@.service`）。init 装 unit 前、broker 每次启动都检查入口与状态目录“封死”（父目录链 root 所有、可写父目录带 sticky），否则拒绝。`init` 每次运行都会把控制面整树定型到这套权限，不靠部署时人工修。
- `system`/`env` 类安装必须用 sudo 运行（提权上下文），直接以 ops 运行会被拒绝。`init` 会先清理 v1 遗留的通配符 sudoers（`/etc/sudoers.d/ops-airctl`）；命令软链指向未知位置时，`init` 在改动任何东西之前就拒绝退出。
- 唯一运行配置位于 `/aircreach/.system/airctl/config.yaml`。它包含 `root`、`user`、`group` 和 `command_name`；不会合并根目录内的第二份配置。
- 安装清单为根目录内的 `inventory/installs.json`。初始化另写入身份记录 `inventory/identity.json`。
- 特权只走 broker（详见 `docs/architecture/privileged-broker.md`）：sudoers 只有 `ALL ALL=(ops) NOPASSWD: <entry>` 一条（加 `closefrom_override`），没有到 root 的规则；root 是 systemd socket 激活的 broker，按内核 SO_PEERCRED 认定的原始调用方授权（admin / self / anyone，默认拒绝），typed schema 精确校验每个请求，授权依据与批准记录只在 root 0700 的 `.system/state`，从不读 ops 可写的清单。`confirm_root`/`confirm_sudo`、请求里自带的 `run_as`/`sandbox` 批准都已删除：运行身份与沙箱例外由管理员经 `policy.approve_*` 写入 broker 状态，且绑定规格 sha256。全局资源不默认提权（Phase 14）：docker 只有只读的 `docker.list_containers` / `docker.inspect_container`。

## 实时状态（观测）

`airctl status` 是只读的点查：把清单（期望状态）和实时扫描（实际状态）对照，打印每个已登记服务一行（名字、类别、目标目录、申报端口、实测端口、unit/容器状态），然后是 SSH 小节（用户与密钥指纹、sshd 生效配置）与 systemd unit 小节（托管 / 外部 / 系统三分类、LoadState/ActiveState/SubState、重启次数），再列出差异（未登记目录、缺失目录、申报端口未在监听、未对应任何服务的监听、未登记容器、SSH 密钥与 unit 的 drift，含 `unit_changed`、`restart_loop` 与 `sshd_config_changed`），再单独列出已认出的系统服务（sshd、systemd-resolve、rpcbind、containerd 等，只说明、不算差异），最后把快照写到 `inventory/observed.json`（覆盖写）。观测不做自动修复。容器归属只认清单记录的 `containers` 字段；当前用户无 Docker 权限时，容器列表走特权通道的只读 `docker.list_containers`（Phase 14），docker-proxy 的监听端口能归属到容器所属的服务，不再报"无法确认归属"；特权通道也失败时才报 `unattributed_listener` 而不是"未知监听"。系统服务认领必须 (进程名, 端口) 同时对上，只按端口或只按进程名都不认。

## 事件（Phase 6，2026-12-10）

事件框架是基础能力包，供需要的模块选用，不是必经之路：事件 = “发生了什么，多方可能关心，异步可以”（告警、审计投影）；直接调用 = “一个调用方，马上要答案”（CLI 命令、`status` 探测、`audit` 检查）；SPI = “一个接口，多个可换的实现”（service 生命周期插件已在 Phase 7 落地为 `LifecycleBackend`，容器/timer 插件是未来的实现）。`status` / `audit` 的直接探测路径保持权威，输出含义不变。

`inventory/audit.jsonl` 是统一日志（Phase 11 R-05：事件与审计同一条 hash 链；事件是 `entry_kind="event"` 的投影，`events.jsonl` 已删），append-only（每条事件自带 `schema_version: 1`，一行一个事件，追加写 + fsync，永不原地改写，超 5 MiB 轮换改名）；告警与快照 `events` 段是读日志重算的投影。秘密（私钥、密码、token）不进事件，只放指纹、unit 名、服务名等公开小数据。写命令成功后附加记一笔事件（ssh key 生命周期、sshd config set、service 生命周期）；`status` 只对新出现/已消失的 drift 发事件。

只读命令：`airctl events list [--kind] [--severity] [--since] [--subject]`（`--since` 接受 ISO 时间或 `10m` / `6h` / `7d`）、`airctl events show <id>`、`airctl alerts list`（去重后的告警：次数、首末时间、状态 active/resolved；只有 restart_loop、unit_changed、sshd_config_changed、unregistered_key 四类产生告警）。没有删除事件的命令。

## 审计（Phase 9，2026-12-10）

审计是独立模块，与告警分离：告警是实时判断，审计是耐久、可查询的事实记录（谁在什么时候从哪里对什么做了什么、结果如何）。参考 Linux auditd、Kubernetes audit（只记写操作与拒绝）、AWS CloudTrail（日志文件完整性校验）、SIEM（Splunk/Elastic：统一采集、只读消费）。

`inventory/audit.jsonl` 是统一日志（Phase 11 R-05：审计是 `entry_kind="audit"` 的投影，与事件同一条 hash 链；`record_hash` 即统一日志的 `entry_hash`），append-only（每条记录自带 `schema_version: 1`，一行一个记录，追加写 + fsync，永不原地改写，超 5 MiB 轮换改名），并带 hash 链：每条记录含前一条的 `prev_hash`，`record_hash` 覆盖除自身外的全部字段，改一条会断掉它自己与之后所有的链。只审写操作与拒绝（ssh key 生命周期、sshd config set、service 生命周期、add/install/migrate），不审读操作与 drift 事件；before/after 只放公开摘要（hash、计数、新旧值），秘密（私钥、密码、token）不进审计。审计写失败不再静默（Phase 13）：每次缺口发一条 `[AIR-AUDIT-001]` stderr 警告（不改退出码），缺口事件与落点文件（`inventory/audit-gaps.jsonl`）双通道留痕，`status` / `audit-log verify` / `health` 可见，`airctl.audit_gap` 是一条 warn 告警；`airctl health` 输出 JSON 健康聚合（统一日志、缺口、锁文件、清单）。

代码非侵入：业务代码零审计代码——审计接线只在两处：事件订阅（业务发事件、审计订阅，把写操作变成审计记录）与 CLI 分发处的 `command_span` 包装器（成功且已有事件的不重复记，成功但无事件的补记，拒绝记 `refused`、失败记 `failure`）；审计写失败只计缺口（`airctl.audit_gap` 事件）+1，永不让业务操作失败。`airctl audit` 的含义不变（stray/drift 直接检查），末尾多一节审计日志摘要。

只读命令：`airctl audit-log list [--actor] [--action] [--subject] [--since] [--until]`、`airctl audit-log show <id>`、`airctl audit-log verify`（hash 链 + 计数 + 缺口事件数；链断/有损坏行返回 1）、`airctl audit-log backfill [--dry-run]`（把统一日志里事件投影的写操作事件回填成审计记录，时间戳与 actor 取自事件原文，不编造）。没有删除审计记录的命令。下一个消费方（SIEM 导出、audit-gap 告警规则）只读审计日志，本期不建。

## SSH 密钥管理

清单顶层 `ssh` 段登记登录用户与公钥（只存公开信息：公钥全文、指纹、用途、状态；私钥、密码、token 一律不进清单）。`airctl ssh list` 列出用户与密钥指纹并对照清单，每把已登记的 key 另起一行标出 added_at / origin / status / last_seen（last_seen 只有 sshd LogLevel=VERBOSE 时才可从日志算出，否则如实写 unknown，不编造；本期不改 LogLevel）；`airctl ssh add/verify/disable/enable/revoke/rotate` 走完整密钥生命周期：`authorized_keys` 只由特权 helper 全量重写（先备份、原子写、校验指纹与 0700/0600 权限），`rotate` 先加新 key 并验证再废旧 key，吊销/禁用该用户唯一一把 active 密钥时直接拒绝。

全用户模型（Phase 5，2026-12-10）：服务器上每个登录用户都有清单记录（`managed` 恒为 `true`），没有永久“不管”的用户——`ubuntu`（登录用户）、`root`（仅密钥登录，2 把遗留 key 已登记）、`opc`（Oracle 遗留用户，1 把遗留 key 已登记）、`ops`（管理用户，`login_allowed=false`，不登录）。`airctl ssh add --user <任一可登录用户>` 对 root / opc 同样可用；最后-key 保护是 per user 的，root 另有最严规则（吊销/禁用须有一把已验证在 live 文件里的替代密钥 + `--confirm-root`）。所有权边界：airctl 只改自己创建的 key（`added_by=airctl`），用户自己贴的 / 发现时已存在的 key 只读。

sshd 配置（Phase 4）：只改 airctl 自己的 drop-in `/etc/ssh/sshd_config.d/99-airctl.conf`，不动 `sshd_config` 本体与 `60-cloudimg-settings.conf`。`airctl ssh config show` 显示 `sshd -T` 的生效配置与清单快照的对照；`airctl ssh config test` 只读跑 `sshd -t` + `sshd -T`；`airctl ssh config set <设置> <值>` 单次改一个托管设置（Port、PermitRootLogin、PasswordAuthentication、PubkeyAuthentication、MaxAuthTries、LoginGraceTime、ClientAliveInterval 这 7 个），Phase 7 起写前先查更早 drop-in 的锁定（锁定为不同值直接拒绝并点名文件，锁定为同一值提示后不写），再走写 drop-in → `sshd -t` → `systemctl reload ssh`（不是 restart）→ `sshd -T` 再校验，失败回滚。禁区设置（AuthorizedKeysFile、HostKey 等）与非托管设置直接拒绝。`airctl ssh export --format json|script` 导出 active 托管密钥（私钥永不迁移，disabled / revoked 的不迁），script 是可直接拷到目标服务器上跑的重放脚本；`airctl ssh migrate --user <用户> --target-home <目录>` 在本机对暂存家目录重放同一份脚本（验证用，不写真实用户家目录），重放保留目标已有的 key，跑完按指纹校验。PermitRootLogin 未改（仍是 `without-password`）：`/root/.ssh/authorized_keys` 存在（2 把密钥，Phase 5 起已登记在清单里，origin=external，只读），Q1 已决定：不改（2026-12-10 用户确认）。

降级会明说：`ss` 拿不到全量进程信息时（非 root）只显示能看到的；当前用户没有 Docker 权限时，容器部分走特权通道的只读 `docker.list_containers`（Phase 14），特权通道也失败时才跳过容器部分并注明；`ss`/`docker` 命令不存在时对应部分跳过。`audit` 检查根外路径（`/opt`、`/usr/local/bin`、`/etc/1panel` 等）时，先看是不是某个清单记录的 `paths` 字段里认领的，认领了就不报。

## 备份与迁移

`airctl backup --name NAME` 将已登记服务目录和登记元数据打包到根目录的 `backups/`。版本化 `airctl-metadata.json` 保存登记记录及可用的完整 `ServiceSpec`（包括目录、ExecStart、工作目录、运行身份和环境路径）。备份前拒绝符号链接和特殊文件。

备份和迁移都不会自动停止源服务。备份是在线文件级副本而非应用一致性快照；若服务写入期间文件互相关联，归档可能不一致。需要一致性时，操作者应自行协调服务写入后再备份。

`airctl migrate` 接受现有目录或 AirCLI `.tar.gz` 备份，拒绝越界路径、链接和特殊文件；迁移暂存树归一为 `root:<group>`，目录权限按路径取（`.system` 子树 `02750`，其余 `02770`），目标不覆盖已有目录或已登记名称。迁移进 `system`/`env` 类别同样需要 sudo 提权上下文。对含有效元数据的归档，CLI 会展示原登记和已确认规格；用户确认后，将 server 规格按新名称、目标和当前管理身份重绑定并写入清单。迁移仍只复制目录并准备清单，不创建或启动 unit；如需启用，之后显式运行 `airctl service install NAME`，该命令会安装、启用并启动服务。

## 安装类别

apt 安装由 root helper 执行，可能写入 `/usr`、`/etc`、`/var` 等 AirCLI 根目录外位置；包管理器可能执行软件包自带的维护脚本，这是明确的系统级例外。MVP 不会运行任意安装脚本。Binary 安装会下载 HTTPS 文件到所选类别的服务根目录，不自动运行它。容器不自动安装：compose 文件可手写放在 `container/<name>/` 下手动启动，airctl 只登记和审计。

预期错误以稳定 `AIR-*` 错误码和简短安全消息呈现。外部命令错误会保留结构化诊断上下文（如错误类型和退出码），CLI 不会把命令参数、原始 stdout/stderr 无差别打印到终端。

## 开发与测试

```bash
python3 -m compileall -q airctl airctl_pkg tests
python3 -m unittest discover -s tests -v
./airctl --help
```

这些测试不需要 root、systemd、apt 或 Docker。需要 root 的特权 broker 集成测试（真实 `sudo -C 4` fd 交接、跨 uid 的 SO_PEERCRED、降权写家目录、真实 fchown、sticky 根目录与控制面封死自检）用 `tests/integration/run_root_namespace.sh` 在私有挂载命名空间里跑（需要免密 sudo 与 `unshare`；/etc 换成临时副本，不改宿主；宿主上只临时建一个空的 `/aircreach` 挂载点，结束即删）。实际服务器上的 `init` 与 apt 仍需在目标 Linux 环境做集成验证；systemd 生命周期已在 2026-12-10 用临时测试服务（`airctl-phase3-test`，`/bin/sleep infinity`）在服务器上全程验证（安装 → 状态 → 重启 → 停止 → 启动 → 禁用 → 日志 → 移除），验证后测试服务与 unit 已全部清除。Phase 7（2026-12-10）：分层重构完成，测试 302→360；服务器上 root 跑全量 360/360，ops 跑全量是 2 个已知 chown 失败 + 3 个 skip；komari-agent 已显式收编为托管（`airctl-komari-agent.service`，active）。观测（`airctl status`）的实时端口归属也需在服务器上验证：root 下 `ss -tlnp` 的全量 PID 与容器映射是否与清单申报一致。Phase 8（2026-12-10）：特权 helper 改显式 root 协议（每个请求 payload 带 `root`，root 侧校验与配置根一致，旧协议直接断掉；根治 Phase 7 的测试隔离缺口），测试 360→388；服务器 root 下 386 过（2 个是收编后已失败的 scan_strays 测试），ops 下同一 2 失败 + 2 chown 错误 + 3 skip；live 验证（`status` / `ssh list` / `service status komari-agent`）均通过，密钥/sshd/unit/清单 md5 不变。Phase 9（2026-12-10）：审计模块完成，测试 388→428；服务器 root 下 426 过（2 个是收编后已失败的 scan_strays 测试，Phase 8 已有），ops 下同一 2 失败 + 2 chown 错误 + 3 skip。Phase 10（2026-12-10/11）：P0 精修 R-01–R-04 落地：测试去 live 化（`TestLiveStateIsolation` 守住不读 live 清单/unit 文件）、清单写锁（`fcntl.flock`，10s 超时）、调和器 `airctl reconcile --dry-run`（`--apply` 明确拒绝，exit 2）、plan/apply 分离（`ssh add` / `sshd config set` / `service install` 三个写命令，带 hash 的 plan + apply 前重算 live 摘要，过期拒绝；`--plan` 只打印不执行；`airctl plan <写命令…>` 同一调用方式）；测试 428→450，服务器 root 下 450/450，ops 下 2 个已知 chown 失败 + 3 个 skip。R-05（审计与事件合并为一条 hash 链）本期延期，见 Phase 11。Phase 11（2026-12-11）：R-05 落地：审计与事件合并为一条统一日志（`inventory/audit.jsonl`，`events.jsonl` 已删；迁移 37+4=41+1 标记=42 行）；测试 450→467，服务器 root 下 467/467，ops 下 2 个已知 chown 失败 + 3 个 skip。Phase 12（2026-12-11）：修拒绝审计丢失（锁文件 0640 堵住非 root 追加；`file_lock` 退回只读 fd 加锁 + `fchmod 0660` 自愈）与 `ssh add` 经 CLI 不可用（多传 ctx）；测试 467→477，服务器 root 下 477/477，ops 下 2 个已知 chown 失败 + 3 个 skip。Phase 13（2026-12-11）：审计缺口产品级可见性（`[AIR-AUDIT-001]` 结构化警告 + 落点文件 `audit-gaps.jsonl` + `airctl health` JSON 端点 + `airctl.audit_gap` warn 告警规则）；测试 477→496（新增 19 个），同期另一路 Phase 14 新增 18 个，全量 514，服务器 root 下 514/514，ops 下 2 个已知 chown 失败 + 3 个 skip。Phase 15（2026-12-11）：文档集重组（单文件设计文档拆为 `docs/architecture/` 模块集），测试数不变。Phase 16（2026-12-11）：P1 精修 R-06–R-12（spec/status 分离 + generation、SPI 契约与架构测试、事务边界、RBAC、api 驱动端口、校验链、渲染后校验 + job 模式）；测试 514→620（新增 106 个），本地 root 下 618/620（2 个是 `/aircreach` 不存在的环境相关已知项），ops 下与基线一致，服务器 live 验证待 SSH 恢复后补。Phase 17（2026-12-11）：用户组子模块（User 模块的子模块；bot 不是模块，Grok/Cue 只是用户，bots 组只是用户组的一个实例；通用用户创建 + 分组 + SSH 密钥生命周期；本地测试 53/53；部署时与 P1 撞车，清单随后迁移为嵌套格式；bots 组 gid 1003，grok uid 1003 / cue uid 1004，各 1 把 active 密钥）。Phase 18（2026-12-11）：调用开放、内部执行默认 ops（任何人可吊起 ctl，内部默认切 ops，例外只有 `_privileged` 特权通道与提权上下文命令；RBAC 未动，仍只认 system/ops；sudoers 加 `ALL ALL=(ops)` 行；审计 actor=ops + invoked_by=原始调用方）；服务器 root 下全量 708/708（含 contract 44 个）；尾巴修 ssh list 对新增托管用户误报 missing_key（probe 的 MANAGED_USERS 硬编码改为清单为准），全量 714/714；grok/cue 登录探针均通；health 因 1 条永久审计缺口（bots 组创建时丢的 group 记录）为 DEGRADED，缺口本身不再补。Phase 19（2026-12-11）：审计缺口确认：`audit-log acknowledge` 只追加确认记录、不改写缺口事件；只有未确认的缺口拉低健康；bots 组缺口已确认，健康回 UP；测试 737→737（新增 23 个），服务器 root 下 737/737。Phase 20（2026-12-11）：授 sudo 的能力建成（`grant-sudo` / `revoke-sudo`，双重确认 + RBAC REQUIRE，已部署，服务器 root 下 776/776），但给 grok 的实际授权执行被安全策略拦下，未授成，grok 仍无 sudo；用户随后决定不给免密 sudo。Phase 21（2026-12-11）：ops 不能 su 到 root：线上实查发现 root 密码是设好的（P）不是锁定的、pam_wheel 全是注释，防御只有“密码没人知道”单层；/etc/pam.d/su 加 `auth required pam_wheel.so group=sudo`（直接改动，有备份/验证/回滚），ops su 当场 `Permission denied`，ubuntu 不受影响，airctl 与 grok/cue 登录照常；测试 776→787（新增 11 个），服务器 root 下 787/787。Phase 22（2026-12-11）：per-service 运行身份例外：`ServiceSpec.run_as` + `service set-run-as`（两道守卫：L3 校验 + 特权侧 install 再验；root 拒绝；原因必填；`--yes` 缺失时 `ConfirmationError` 拒绝），komari-agent 例外为 ubuntu/ubuntu（面板终端可用；沙箱 ProtectSystem/ProtectHome/ReadWritePaths/NoNewPrivileges 不变），agent 仍上报（WebSocket 已连接），`airctl status` 显示例外，审计 `service.run_as_set`（actor=ops，invoked_by=ubuntu）；第一版曾把 `-t` token 写进清单 exec_start，核对时发现，已修（渲染 spec 与清单 spec 分离 + `exec_start_public_prefix`），经 `--clear` + 重设公开命令修复（清除时重渲染的 unit hash 与改动前基线完全一致），清单 exec_start 回到 3 项非秘密前缀；唯一未证实项是面板终端里跑 `whoami`（需浏览器）；测试 787→840（新增 53 个），服务器 root 下 840/840。

更完整的模块边界与数据流见 [ARCHITECTURE.md](ARCHITECTURE.md)。分层架构与 SPI 契约见设计文档 `docs/architecture/modules/layered.md`，落地记录见 `docs/architecture/history/phase-07-layered.md`。设计文档入口与地图见 `docs/ARCHITECTURE-ssh-systemd.md`，新旧对照见 `docs/architecture/README.md`。
