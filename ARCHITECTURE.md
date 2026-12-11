# AirCLI 架构

AirCLI 的常规服务流程是：静态候选探测 → 展示规格 → 用户确认 → 创建实际需要的目录 →（可选）通过 systemd adapter 安装服务 → 写入清单。探测不是隔离试装或运行时路径观察，不能宣称发现软件会访问的全部路径；MVP 不执行任意安装脚本。服务目录不使用固定子目录模板。

## 模块边界（分层，Phase 7，2026-12-10）

分层见设计文档 `docs/ARCHITECTURE-ssh-systemd.md` §9。依赖方向：上层依赖下层，
绝不反向；L2 不依赖任何层；插件依赖 L2/L3 定义的 SPI，不互相依赖。

```text
L4 interfaces/
  cli.py, wizard.py       参数解析、交互确认和用例分发；只调 L3 门面

L3 services/
  registration.py         探测结果、用户选择、创建、服务注册；auth-gate 先行
  scaffolder.py           仅创建调用方明确给出的目录
  storage.py              服务目录备份、迁移、暂存与清单前置检查
  service_manager.py      已登记服务的统一安装与生命周期入口；只依赖 LifecycleBackend
  service_auth.py         auth-gate 唯一实现（install 与 add 共用）
  service_adoption.py     显式收编外部 unit（service adopt）
  user.py                 UserService 门面：ssh / sshd 命令的唯一入口
  listing.py              airctl list 的唯一实现
  bootstrap.py            build_context（唯一 Context 构造）
  audit_service.py        审计的直接检查（scan_strays / docker_available）
  installer.py            apt 与 binary 安装流程
  lifecycle.py            init / uninstall 与受保护控制面安装
  observer.py             观测唯一编排点：跑 probes、对照清单、写快照与 drift
  ssh_keys.py             SSH 密钥生命周期用例（经 AuthPlugin）
  sshd_config.py          sshd 配置用例（经 AuthPlugin；Q5 预检）
  ssh_discovery.py        SSH 发现（只读）
  systemd_discovery.py    systemd unit 发现（只读）

L2 domain/
  context.py              一次运行的根目录、管理身份和命令名（纯模型）
  user.py                 User 核心：用户记录、策略表、AuthPlugin SPI
  service.py              Service 核心：LifecycleBackend SPI、状态机、worker-dir 规则
  service_spec.py         DirectoryNeed、ServiceSpec、配方与静态候选探测
  kinds.py                类别到目标根目录的映射
  manifest.py             JSON 安装清单模型（I/O 在 L1 的 manifest_store）
  observed.py             观测数据模型（ServiceState、Listener、DriftItem）与纯函数 diff
  systemd_units.py        unit 分类、drift、收编用的 unit 解析与秘密启发式
  ssh.py                  密钥解析、指纹、sshd 配置纯函数、锁定检测、key info
  audit.py                根外路径检查的纯函数
  validation.py, errors.py 输入验证与稳定错误码/结构化异常

L1 plugins/ + platform/
  plugins/ssh.py          SshAuthPlugin：AuthPlugin 的 SSH 实现；唯一拼 ssh.* / sshd.* 请求的地方
  plugins/systemd.py      SystemdBackend：LifecycleBackend 的 systemd 实现；唯一的 unit 生成、
                          安装、daemon-reload 和生命周期执行
  plugins/__init__.py     组合根：默认插件的构造与注册
  platform/manifest_store.py  清单原子读写（L2 的 manifest.py 只剩模型）
  platform/probes/service_probe.py  配方探测（从 domain/service_spec 移出）
  platform/fs.py          根内安全路径、拒绝链接、目录权限和原子操作
  platform/shell.py       argv-only 子进程执行器，永远不启用 shell
  platform/privileges.py  固定控制入口的权限路由
  platform/privileged_ops.py  root helper 的有限 JSON action allowlist
                          （新增只读 sshd.pins、systemd.remove_external / show_unit）
  platform/probes/        只读采集器，一个数据源一个文件（fs、net、docker、systemd、ssh）
  platform/config.py, users.py  唯一配置读取与系统账户操作

L0 平台：sshd、systemd、文件系统、sudoers（服务器本身）
```

界面层调用服务用例；服务层组合领域规则与平台原语。领域模型尽量保持无副作用，清单原子写入和上下文加载通过显式模块完成。`plugins/systemd.py` 是唯一可以生成/安装 unit、调 daemon-reload 或启停服务的模块；安装器与服务管理层不得自行写 unit 或散落调用 systemctl。只读的 systemctl 查询（`show` / `list-unit-files`）由 probes（`systemd_probe` / `systemd_units_probe`）负责，不走 lifecycle。SSH 侧同理：`plugins/ssh.py` 是唯一拼 `ssh.*` / `sshd.*` 特权请求的地方，`services/ssh_keys.py` 与 `services/sshd_config.py` 经注入的插件调它，不直接拼 action 名与 payload。

## 单一配置与身份记录

运行配置只有 `/aircreach/.system/airctl/config.yaml` 一处，字段为：

```yaml
command_name: airctl
root: /aircreach
user: ops
group: ops
```

`settings.py` 给出默认值，初始化后的控制目录配置是唯一运行时配置来源；根目录中不再搜索第二份配置。`Context` 在命令入口构造一次，并传给后续用例。

`init` 创建或复用管理用户和组，由系统分配 UID/GID；写入 `inventory/identity.json` 供诊断。配置的管理用户和组不能是 root。目录树归 root 管理：普通目录管理组共享写入（`02770`，含 setgid），`.system` 及其子目录 root 所有、ops 只读（`02750`）。`system`/`env` 类安装必须在提权上下文（root）中执行，非提权上下文直接拒绝（`KindSpec.sudo` 是强制执行点，不是摆设）。不做服务间权限隔离。

控制面在 `/aircreach/.system/airctl/`，按 `.system` 的规矩来（目录 `02750`、文件 `0640`、入口 `0750`，全部 root:管理组）。我们装的东西都在 `/aircreach` 里面，落到外面的只有 `/usr/local/bin/airctl` 软链和 `/etc/sudoers.d/airctl` 两样。`init` 会先清理 v1 遗留的通配符 sudoers（`/etc/sudoers.d/ops-airctl`），命令软链指向未知位置时在改动任何东西之前就拒绝退出。

开发阶段不保留向后兼容：控制面位置、清单格式、命令和提权机制变了就直接断掉，旧东西删掉，不写迁移或兼容代码。

## 服务规格与探测

`ServiceSpec` 描述实例名、类别目标、运行身份、目录需求、argv 启动命令、工作目录和可选 `environment_paths`。环境路径仅接受服务根目录内相对路径；系统默认 `HOME` 与 `TMPDIR` 为服务根目录 `.`，XDG 变量只有显式配置时才写入 unit。非点路径会作为 DirectoryNeed 出现在确认计划中，不从 `app/config/data/logs` 之类约定推导目录。

`probe_service(source, recipe)` 对已有源目录做静态、只读的候选扫描：

1. 列出有限深度内的候选目录与可执行文件；候选只供显示，不会自动创建。
2. 可读取标准配方 `airctl-service.json` 或用户指定配方，提取明确的 `directories`、`exec_start`、`working_directory` 和 `environment_paths`。
3. 对名称、相对路径、argv 与配方结构进行校验；拒绝路径穿越和符号链接探测源。
4. wizard 展示探测结果与目录清单，用户确认后才创建；配方声明的需求不会在没有提示的情况下被丢弃。
5. 没有目录需求时只创建实例根目录。工作目录在明确用于 systemd 服务时，也作为一项具体目录需求。

候选目录/可执行文件来自有限深度文件系统扫描；显式需求来自配方或用户输入。此流程不隔离安装软件、不运行任意安装脚本、不启动程序来观测文件访问，也不能发现全部安装/运行时路径。部署者必须核对并确认配方及目录需求；将来若加入动态观测，需要单独设计隔离执行和路径审计，不属于当前 MVP。apt 包安装是用户明确选择的系统级例外，可能运行包自带维护脚本；不会执行用户任意安装脚本。

`server` 与 `agents` 是可安装 systemd unit 的服务类别（判定唯一依据是 `domain/kinds.py` 的 `supports_systemd(kind)`）；`workspace`、`container`、`system` 和 `env` 可准备并登记目录，但不接受 `ExecStart`。`agents` 类的目录是 ops 所有、0755、不带 setgid 的普通服务器目录，不走 `server` 的 root:ops 2770 规矩。`system`/`env` 类安装必须以 root（sudo）运行，非提权上下文直接拒绝。`container` 类别只是容器服务的文件夹位置：compose 文件可手写放在 `container/<name>/` 下手动启动，airctl 不自动安装或启动容器，只登记和审计。

## 路径、权限与提权边界

`platform/fs.py` 先把路径限制在配置根目录内，并拒绝路径上已有的符号链接组件。目录确保操作逐级执行，逐层检查真实目录并按路径设置权限：`.system` 子树一律 `02750`，其余 `02770`；重复 `init` 也不会把已有的 `.system` 改回 `02770`。迁移归一化还拒绝硬链接与特殊文件，并在逐项 chown 前封闭暂存树，避免把属主更改带到树外。

`platform/shell.py` 只接受参数数组并明确 `shell=False`。预期错误拥有稳定 `AIR-*` code、短安全消息和结构化 context；`CommandError` 内部保留退出码及原始输出供受控调用者诊断，但 CLI 不打印完整 argv/stdout/stderr。apt 包名、服务名、相对路径、用户/组和 systemd unit 名都在进入 root 操作前验证，root 端仍重新校验。

sudoers 有两行（Phase 18）：`ops` 调固定的无参数 `_privileged` 控制入口（`/aircreach/.system/airctl/airctl _privileged`），以及任何人以 `ops` 跑固定的 `airctl` 入口（调用开放、内部执行默认 ops）。调用方通过 stdin 传递 JSON `{ "action": ..., "payload": ... }`；`privileged_ops.py` 只分发有限 action（安全目录操作、迁移暂存归一化、apt、systemd、`net.listen`，以及 SSH 的 `ssh.read_keys` / `ssh.read_authorized_keys` / `ssh.authorized_keys` / `sshd.test` / `sshd.read_config` / `sshd.config` / `sshd.reload`；systemd 的 `logs` 动作额外带 `lines`（1..200）与 `since`（只接受如 '10 minutes ago'）），不执行任意命令或用户 shell。

**特权协议：显式 root（Phase 8，2026-12-10；设计文档 `docs/architecture/history/phase-08-privileged-root.md`）。**每个特权请求 payload 必须显式带 `root`（调用方声明的根目录）；客户端唯一拼请求的地方是 `platform/privileges.py::request_privileged`，总从 `Context.root` 取值写入（调用方拼入的 root 会被覆盖）。root 侧 `dispatch()` 在分发任何 action 之前调 `validate_privileged_root()` 校验：缺失、非字符串、相对路径、含控制字符、本身或任一组件是符号链接、不是真实目录、与 helper 自身配置的根（生产上即 helper 读到的 `config.yaml` 的 root）不一致，一律在任何写操作之前拒绝；旧请求（不带 `root`）直接断掉，不留兼容层、不静默默认。校验通过后全部路径解析（目录创建/归一化目标、密钥与 sshd 配置的备份目录、systemd 安装目标与收编备份目录）都以校验过的 root 为准，没有隐式根、没有硬编码根。systemd 的内层请求同样带一份 `root`，由 `dispatch_as_root` 再校验一次。测试专用入口 `dispatch_in_process()` 与 `dispatch()` 是同一套分发与校验逻辑，只不要求 euid==0，供单元测试用临时配置根调用（不走 sudo、不碰真实树）；它永不接 CLI，生产代码禁止调用。`settings.DEFAULT_ROOT` 只是无配置文件时的默认值，不参与特权路径解析；`CONTROL_DIR`、`/etc/systemd/system`、sshd drop-in 是固定系统路径（设计如此），不是数据根。`net.listen` 固定跑 `ss -tlnp`，不接受任何参数，只返回解析后的端口/PID/进程名，不返回完整命令行。`ssh.read_keys` 只返回指纹列表与权限位，不返回公钥全文；`sshd.test` 只返回 `sshd -t` 校验结果与 `sshd -T` 生效配置；`sshd.config` 只写 airctl 自己的 drop-in（`/etc/ssh/sshd_config.d/99-airctl.conf`），`sshd.reload` 只做 `systemctl reload ssh`，不提供 restart。托管 unit（`server` / `agents`）固定以配置的非 root 管理用户/组运行，并使用 `ProtectSystem=strict`；唯一可写树是配置的 AirCLI 根目录，不配置外部 `BindPaths`。

apt 是明确的系统级例外，软件包管理器可在 AirCLI 根目录外安装文件。Binary 下载目标位于选定类别的服务根目录，不自动执行下载内容。

## systemd 生命周期与环境

`services/service_manager.py` 将 `install`、start、stop、restart、status、remove、disable、logs 统一委派给 `SystemdAdapter`（另有 `service list` 列出全部 unit 的三分类与状态）。`airctl service install NAME` 只从已登记的确认规格安装并启用/启动；迁移本身不调用它。安装前过认证前置检查（清单记录的 `auth_check` argv 必须退出 0 且输出不含 "Not logged in"，否则拒绝安装——Cursor worker 未登录时就是这个情况）；启用后核对 live 状态（ActiveState 必须为 active），不是 active 就把脱敏后的 journal 尾部带进错误、回滚删除 unit、清单不变。`remove` 保留服务记录（只清 `service_unit`/`unit_origin`/`unit_hash`，状态回 `installed`），不删记录。`disable` 只禁用自启，不停服务；`logs` 读 `journalctl -u` 并脱敏（token/api_key/password/secret 行只输出 `[已脱敏]`）。生命周期动作拒绝触碰外部 unit（`service_unit` 不是 `airctl-*` 的，如 1panel-core.service）：只观测，不接管。adapter/root dispatcher 检查：

- action 和请求字段是否在 allowlist 内；
- unit 名是否符合 AirCLI 命名，已有 unit 是否是 root 拥有、不可由组/其他用户写入的 AirCLI unit；
- 安装目标是否恰为根目录中的 `server/<name>` 或 `agents/<name>`；
- user/group 存在且不是 root UID/GID；
- 工作目录、规格目录和显式环境路径目录已存在且位于服务根内。

只有检查通过后才原子写入 unit、daemon-reload 并启用/启动。生命周期动作拒绝触碰不存在于 AirCLI systemd 目录中的同名系统 unit。渲染出的 unit 文件 sha256 记进清单 `unit_hash`（`unit_origin="managed"`），`status` 对照磁盘文件 hash，不一致报 `unit_changed`。`restart_loop` 判定：累计 NRestarts >= 5 是后备，journal 可用时以 10 分钟窗口内启动次数 >= 5 为准（暂定阈值，设计开放问题 Q7 未决）。unit 文件里 `WorkingDirectory` 与 `ReadWritePaths` 不加引号——systemd 会把引号当成路径的一部分（"path is not absolute"），只有 ExecStart 参数与 `Environment=` 的值支持引号；这是 Phase 3 实测发现并修复的旧渲染 bug。

unit 明确将 `HOME` 与 `TMPDIR` 指向该实例根目录，防止默认落入共享管理用户家目录或系统临时目录；配置了 XDG 路径时逐项设为安全解析后的实例内绝对路径。未配置的 XDG 键保持 unset，由应用按 `HOME` 约定处理。AirCLI 不静默创建固定子目录。

## sshd 配置与迁移（Phase 4，2026-12-10 完成）

sshd 配置只通过 airctl 自己的 drop-in 文件 `/etc/ssh/sshd_config.d/99-airctl.conf`（0644，与本体和 `60-cloudimg-settings.conf` 一致）管理，不直接改 `/etc/ssh/sshd_config` 本体，不碰云镜像的 `60-cloudimg-settings.conf`。托管设置只有 7 个（`domain/ssh.py` 的 `MANAGED_SSHD_SETTINGS`，唯一来源）：Port、PermitRootLogin、PasswordAuthentication、PubkeyAuthentication、MaxAuthTries、LoginGraceTime、ClientAliveInterval；其余生效设置只读观测。禁区设置（AuthorizedKeysFile、AuthorizedKeysCommand、HostKey、PermitTunnel、PermitUserEnvironment）与任何非托管设置在 domain 层和 root 侧两道拒绝，`airctl ssh config set` 碰到就直接报错，不写文件、不 reload。

`airctl ssh config set <设置> <值> [--yes]` 单次只改一个设置：domain 层先校验值（Port 1-65535、PermitRootLogin 五值之一、布尔 yes/no、MaxAuthTries 1-10、LoginGraceTime 秒数或 Nm 分钟形式、ClientAliveInterval 0-86400），再经特权 `sshd.config` 合并写 drop-in（写临时文件 → fsync → 原子 rename）→ `sshd -t` → `systemctl reload ssh`（reload 不是 restart，不断已建立的连接；sshd 跑在 `ssh.service` 下，ExecReload 是 `sshd -t` + `kill -HUP`）→ `sshd -T` 再校验生效值与预期一致才算成功，任一步失败回滚到改前 drop-in（存在则恢复内容，不存在则删文件）并 reload；成功后清单 sshd 快照（7 项托管值 + `config_hash`）才更新，清单保存失败时 drop-in 也按改前状态回滚。`airctl ssh config show` 显示生效配置与清单快照的对照，`airctl ssh config test` 只读跑 `sshd -t` + `sshd -T`。`status` 对照 live 生效配置与清单快照，不一致报 `sshd_config_changed`（warn）。注意：排序更靠前的配置文件已锁定的设置（如 `60-cloudimg-settings.conf` 的 `PasswordAuthentication no`）无法被 99-airctl.conf 覆盖。Phase 7 起 `airctl ssh config set` 在写之前先查全部 drop-in（特权只读 `sshd.pins`）：锁定为不同值时直接拒绝并点名锁定文件，锁定为同一值时提示后不写；不再走到写后校验才回滚。

观测的 `config_hash` 以特权 `sshd.test`（root 侧算的）为准，probe 不在本地重算——本地重算会因读不到某些权限位的文件而算出不一样的 hash，造成假 drift（Phase 4 实测发现并修复）。

一键迁移：清单就是迁移包。`airctl ssh export --format json`（默认）导出全部托管用户的 active 密钥（公钥全文、指纹、用途）与 sshd 快照；`--format script [--user <用户>]` 导出单用户的重放 shell 脚本（目标机上不需 airctl，只依赖 sh + ssh-keygen），把它拷到目标服务器上 `sh replay.sh <目标家目录> [目标用户名]` 就能重建 `authorized_keys`。`airctl ssh migrate --user <用户> --target-home <目录>` 在本机用同一份脚本对暂存家目录做重放（验证用；目标家目录必须在 `/home`、`/root` 之外，拒绝写真实用户的家目录）。三者都只迁 active 密钥：disabled / revoked 的不迁，私钥永不迁移；重放保留目标已有的 key（只追加缺失的，preserve-then-verify），跑完用 `ssh-keygen -l` 核对清单 active 指纹全在、目标原有指纹全在，缺一个就报错。2026-12-10 已在暂存目录上端到端验证通过（2 把 active 密钥迁入、1 把目标原有密钥保留、重复跑不产生重复行），暂存目录已删除。

PermitRootLogin 未改（仍是 `without-password`）：设计开放问题 Q1 已决定：不改（2026-12-10 用户确认）——`/root/.ssh/authorized_keys` 存在（2 把密钥，Phase 5 起已登记在清单里，origin=external，只读）。Phase 4 只建了改配置的能力并用等值（ClientAliveInterval 0）验证了全流程，未改任何生效值。Phase 5（全用户模型）起每个登录用户都有清单记录：root / opc 的遗留 key 已登记，`airctl ssh add` 对 root / opc 同样可用；最后-key 保护是 per user 的，root 另有最严规则（已验证替代密钥 + `--confirm-root`）；airctl 只改自己创建的 key，用户贴的 / 发现时已存在的 key 只读。

## 备份与迁移

备份只处理清单登记的真实目录树，拒绝链接和特殊文件，写入 `backups/` 下的临时归档后原子改名。归档含 `payload/` 和版本化 `airctl-metadata.json`，元数据存登记记录及可用完整 ServiceSpec（目录、ExecStart、工作目录、身份、environment_paths）。备份不自动停服，是在线文件级拷贝，不提供应用一致性快照保证；活跃写入可能使归档中的文件互不一致。迁移可以接收现有目录或 AirCLI 备份归档：

- 拒绝已登记名称、已存在目标、越界归档成员、符号链接、硬链接和特殊文件；
- 先写入类别目录下的 `.airctl-migrate-<随机值>` 暂存目录；root helper 只允许归一化该格式的直接子目录；
- 检查并补齐配方及适用归档 ServiceSpec 中确认的目录需求，将目录归一为 `root:管理组`（目录权限按路径取：`.system` 子树 `02750`，其余 `02770`）后原子改名；
- 执行前比对已确认的静态探测签名和归档元数据，源变化则拒绝继续；
- 用户确认后把适用的归档 ServiceSpec 按新名称、目标和当前管理身份重绑定写入清单，不恢复旧 unit 状态，也不自动停止源服务或创建/启动 systemd unit；如需启用，用户显式运行 `airctl service install NAME`。

## 容器与 Compose（手动启动）

airctl 不提供 compose 自动安装：没有 compose 安装器，也不经 root helper 启动容器。容器服务的做法是把手写的 compose 文件放在 `container/<name>/` 下，用 `docker compose` 自行手动启动；airctl 只登记容器目录和审计（`audit` 用 `docker ps` 扫描未登记容器）。容器运行状态查看由观测子系统覆盖（见下节 `airctl status`）。

## 观测（Observe，Phase 1：CLI 点查）

观测是只读的，不做自动修复。`airctl status` 把清单（期望状态）和实时扫描（实际状态）对照，打印每个已登记服务一行（名字、类别、目标目录、申报端口、实测端口、unit/容器状态），然后列出 drift 和已认出的系统服务，再把快照写到 `inventory/observed.json`（version 1 + 生成时间，覆盖写）。

模块边界：

- `platform/probes/` 一个数据源一个文件，每个 probe 分两层：纯函数解析（输入命令输出文本，输出 typed dataclass，可单测）+ 很薄的执行层（调 `shell.run`）。probe 里不放业务逻辑、不读清单。`fs_probe` 扫 `server/`、`container/`、`workspace/`、`agents/`、`.system/` 的直接子目录（不扫 `backups/`、`inventory/`、`private/`）；`net_probe` 解析 `ss -tlnp`；`docker_probe` 解析 `docker ps -a` 与 `docker inspect` 的端口部分；`systemd_probe` 解析 `systemctl show <unit> -p LoadState,ActiveState,SubState,FragmentPath,MainPID,NRestarts,NeedDaemonReload`；`systemd_units_probe` 列出全部 unit 文件并三分类（托管 / 外部 / 系统），逐个查状态的只有托管的、清单登记的和 sshd 相关的 unit；`ssh_probe` 读 `/etc/passwd`、经特权 helper 读 `authorized_keys` 指纹与 `sshd -T` 生效配置（`config_hash` 以特权 `sshd.test` 返回的为准，probe 不在本地重算）。SSH 与 systemd 的发现服务（`services/ssh_discovery.py`、`services/systemd_discovery.py`）互不调用，只由 `observer` 编排进同一份快照（`observed.json` 的 `ssh` / `units` 段，只存指纹与 unit 状态，不存公钥全文与 ExecStart 全文）。drift kind 在原有基础上加：`ssh_perms`、`unregistered_key`、`missing_key`、`sshd_config_changed`（sshd 生效配置与清单快照不一致，warn）、`unregistered_unit`、`unregistered_external_unit`、`missing_unit`、`unit_changed`（含 NeedDaemonReload 与清单 `unit_hash` 不一致两种来源）、`unit_not_loaded`、`unit_inactive`、`restart_loop`。清单 `InstallRecord` 新增字段（全部带默认值，老记录能直接读）：`unit_origin`（"" / managed / external）、`unit_hash`、 `health`（默认 `{"type": "process"}`）、`auth_check`（安装前运行的 argv，为空表示不依赖外部认证）、`worker_dir`（Phase 7：每记录可配，默认 `""` 表示未显式设置、生效值回落到 `/aircreach/workspace`）、`environment`（Phase 7：额外 `Environment=`，秘密键名拒绝进清单）、`exec_start_has_secret`（Phase 7：ExecStart 含清单外的秘密参数时为 true，从清单直接 install 会被拒绝，须走收编）；顶层新增 `ssh` 段（用户、密钥、sshd 生效配置快照，Phase 4 起快照含全部 7 项托管值），见设计文档 `docs/ARCHITECTURE-ssh-systemd.md` §3.2 与 §5.1。
- `domain/observed.py` 观测数据模型（`ServiceState`、`Listener`、`DriftItem`、`SystemService`）与纯函数 diff，不碰 I/O。容器归属只认清单记录的 `containers` 字段（`observed.container_record`，`status` 和 `audit` 共用这一处；旧的按 compose 项目名前缀推断已删掉）。监听归属：`attribute_listeners` 先逐个跑（unit 主进程 PID → 容器 PID/端口映射 → 申报端口），再做第二遍——同一进程（进程名 + PID 相同）监听的多个端口属于同一个服务。drift kind：`unregistered_dir`（未登记目录）、`missing_dir`（清单有但目录缺失）、`port_mismatch`（申报端口未在监听）、`unknown_listener`（未对应任何已登记服务、也不是已知系统服务的监听）、`unattributed_listener`（当前用户无 Docker 权限、无法确认归属的 docker-proxy 监听，severity info）、`unregistered_container`（未登记容器）、`undeclared_port`（已归属到已知服务但未申报的端口，severity info，如 Caddy 的 admin API 2019）。去重按 (地址, 端口)：同一端口不同地址是两个监听。`ServiceState.dirs` 合并时保序去重；容器状态文案：docker 被跳过时写"未检查（无 Docker 权限）"或"未检查（docker 不可用）"，docker 可用但没对上容器时写"未确定"。
- `domain/known_services.py` 已知系统服务表（纯数据）：(进程名, 端口) 同时对上才认领，如 sshd:22→系统 SSH 服务、systemd-resolve:53→系统 DNS 解析、rpcbind:111→系统 RPC 服务、containerd:33021→容器运行时。认出的监听进快照的 `system_services`，在 status 里单独列一个"系统服务"区，只说明、不算 drift；sshd 跑在非 22 端口、未知进程占了 22、看不到进程信息时都不认领，继续报 unknown_listener。
- `services/observer.py` 唯一编排点：跑 probes → join 清单 → 生成快照 + drift 报告。
- `audit` 的根外路径检查先查清单记录的 `paths` 字段认领：精确相等、在认领目录下、或软链解析目标被认领的都不报；没认领的才报陌生文件。容器 stray 检查也用 `observed.container_record`，与 status 同一套归属规则。服务器上的 1panel 记录已于 2026-12-10 补齐（paths 5→13，含 `/etc/1panel`、1panel-agent、lang/、1panel-kvm 和 4 个 `/usr/bin` 软链）。

降级（明说，不静默）：`ss` 拿不到全量 PID 时（非 root）只显示能看到的并注明不完整；`ss`/`docker` 命令不存在或跑不起来时对应部分跳过并注明；当前用户没有 Docker 权限时，容器部分走特权通道的只读 `docker.list_containers`（Phase 14，ops 故意不在 docker 组，docker 组约等于 root）；特权通道也失败时才跳过容器部分并注明，此时 docker-proxy 的监听端口报 `unattributed_listener` 而不是 `unknown_listener`；`ss` 全量 PID 走特权通道的 `net.listen` action。probe 解析失败不让整个 `status` 失败。

## 事件驱动基础框架（Phase 6，2026-12-10 完成）

事件框架是基础能力包，供需要的模块选用，不是必经之路。决策规则：事件 = “发生了什么，多方可能关心，异步可以”（告警、审计投影、快照摘要）；直接调用 = “一个调用方，马上要答案”（CLI 命令先校验再写、`status` 的实时探测、`audit` 的直接检查）；SPI = “一个接口，多个可换的实现”（service 生命周期的 systemd 插件已在 Phase 7 落地为 `LifecycleBackend`，容器/timer 插件是未来的 SPI 实现，不与事件总线混淆）。`status` / `audit` 的直接探测路径保持权威、输出含义不变；只有告警投影消费事件。

- `airctl_pkg/events/`：`domain/events.py`（Event 模型：id、UTC 时间戳、source、kind、severity、actor、subject、payload、correlation_id；每条记录自带 `schema_version: 1`）、`infrastructure/event_bus.py`（同步进程内 Pub-Sub：发布者只依赖总线接口，订阅者只依赖事件类型；订阅者抛异常不中断其他订阅者）、`infrastructure/event_log.py`（append-only JSONL：`inventory/events.jsonl`，追加写 + fsync，永不原地改写；超 5 MiB 按大小轮换改名，不改内容；损坏行跳过并计数）、`services/event_projection.py`（读侧投影：告警规则、去重、drift→event 映射）、`services/emitter.py`（发布入口）。
- Event Sourcing：事件日志是事实来源，告警与快照 `events` 段是读日志重算的投影，可重算、不丢事实；快照（`observed.json`）不再是事件的来源。旧记录与新模型不一致时从 live 状态重派生，不做格式兼容（开发阶段，无兼容层）。
- 秘密不进事件：payload 含密码/token/私钥类字段名、PEM 私钥头、`token=` 形赋值即拒绝；只放指纹、unit 名、服务名、设置名等公开小数据。
- 发布者（成功后附加记一笔，记不上不影响业务结果）：ssh key 生命周期（`ssh.key_added/disabled/enabled/revoked/rotated`）、`sshd config set`（`ssh.sshd_config_changed`）、service 生命周期（`systemd.unit_installed/started/stopped/restarted/removed/disabled`）、observer 的 drift 同步（只对新出现/已消失的 drift 发事件，drift→event 映射见设计文档 `docs/architecture/modules/events.md` §8.4）。
- 订阅者（告警投影）：只有 `systemd.restart_loop`（critical）、`systemd.unit_changed`、`ssh.sshd_config_changed`、`ssh.unregistered_key`（warn）产生告警；同一 `(kind, subject)` 在 24h 去重窗口内只一条告警（count++）；`<kind>.resolved` 事件解除告警；`restart_loop` 另有事件计数规则（同一 subject 10 分钟内 5 次 `systemd.unit_restarted`，Q7 暂定值）。
- CLI 只读：`airctl events list [--kind] [--severity] [--since] [--subject] [--limit]`、`airctl events show <id>`、`airctl alerts list [--status active|resolved|all]`；无删除事件命令。`audit` 末尾多一节事件摘要，直接检查结果不变。
- 多节点是未来的传输层替换：把 `EventBus` 换成同一 subscribe/publish 接口的分布式实现，发布者与订阅者不用改。事件包不 import 任何业务模块（源码扫描测试守住）。

## 分层架构与插件（Phase 7，2026-12-10 完成）

分层与 SPI 契约见设计文档 `docs/architecture/modules/layered.md`；落地记录见 `docs/architecture/history/phase-07-layered.md`。

- **User 是核心模块，SSH 是它下面的认证插件。** `domain/user.py`（用户记录、策略表：ubuntu 登录、ops 不登录、opc 遗留、root 最严）+ `services/user.py`（UserService 门面）；SSH 只是 `AuthPlugin` 的第一个实现（`plugins/ssh.py`），密码/证书/SSO 是未来的同接口插件，不改门面与 CLI。`airctl ssh list/add/verify/disable/enable/revoke/rotate` 与 `ssh config show/set/test`、`ssh export/migrate` 命令形状不变。
- **Service 是核心模块，systemd 是它下面的生命周期插件。** `domain/service.py` 定义 `LifecycleBackend`（install/start/stop/restart/status/disable/remove/logs）与生命周期状态机；`services/service_manager.py` 只依赖该 SPI（构造注入，默认 systemd 插件）；`plugins/systemd.py` 是第一个实现。`airctl service install/start/stop/restart/status/disable/remove/logs/list` 命令形状不变。
- **显式收编：** `airctl service adopt <name> [--yes]`（L3 `services/service_adoption.py`）。komari-agent 已于 2026-12-10 18:31 UTC 收编：旧 unit 备份（`backups/2026-12-10-183137-systemd-adopt-komari-agent/`，md5 与原文件一致）、按 live ExecStart 重渲染为 `airctl-komari-agent.service`（User=ops、Restart=always、GODEBUG 原样保留，秘密参数只活在 unit 文件里）、重启后 active（MainPID 19836→343508）、清单 `unit_origin` external→managed、事件 `systemd.unit_removed` / `systemd.unit_installed` 各一笔。1panel 永远不收编，只观测。
- **缺口关闭：** auth-gate 贯通 `ServiceSpec → wizard → registration.apply`（`airctl add --exec-start` 也过 gate，失败时连目录都不建；`add` 新增 `--auth-check` 与 `--worker-dir`）；`ssh config set` 写前查更早 drop-in 的锁定（Q5，锁定为不同值拒绝并点名文件）；`ssh list` 每把 key 标出 added_at / origin / status / last_seen（Q3；LogLevel 非 VERBOSE 时 last_seen 如实写 unknown，不改 LogLevel）；worker-dir 是每记录字段（Q6，cursor 记录显式写上 `/aircreach/workspace`）。
- **测试：** 360 个（基线 302；Phase 7 新增 58 个，`tests/test_phase7_product_refactor.py`）。服务器 root 下 360/360；ops 下 2 个已知 chown 失败 + 3 个 skip，与基线一致。


## 变更记录（按阶段）

详细设计与落地记录不在这里重复——一个事实只在一个地方。本表每行一句话摘要 + 链接，
完整内容见 `docs/architecture/history/`，设计见 `docs/architecture/modules/`，决定见 `docs/architecture/decisions/`。

| 阶段 | 日期 | 内容（一句话） | 测试（服务器 root） | 详见 |
|---|---|---|---|---|
| Phase 1–5 | 2026-12-10 | 只读发现、SSH 密钥生命周期、systemd 生命周期、sshd 配置 + 迁移、全用户模型 | 273/273 | `docs/architecture/modules/ssh.md`、`docs/architecture/modules/systemd.md` |
| Phase 6 | 2026-12-10 | 事件驱动基础框架（opt-in，不强制） | 302/302 | `docs/architecture/modules/events.md` |
| Phase 7 | 2026-12-10 | 分层产品重构 L0–L4，komari-agent 收编为托管 | 360/360 | `docs/architecture/history/phase-07-layered.md` |
| Phase 8 | 2026-12-10 | 特权 helper 显式 root（无隐式根、无旧协议兼容） | 386/388（2 个收编后已失败） | `docs/architecture/history/phase-08-privileged-root.md` |
| Phase 9 | 2026-12-10 | 审计模块，三层无侵入 | 426/428（同上 2 个） | `docs/architecture/history/phase-09-audit.md` |
| Phase 10 | 2026-12-10/11 | P0 精修：测试去 live 化、清单写锁、调和器 dry-run、plan/apply | 450/450 | `docs/architecture/history/phase-10-p0.md` |
| Phase 11 | 2026-12-11 | R-05：审计与事件合并为一条统一日志（37+4=41+1 标记=42） | 467/467 | `docs/architecture/history/phase-11-unified-log.md` |
| Phase 12 | 2026-12-11 | 拒绝审计丢失修复（锁文件 0640 退回只读 fd 加锁） | 477/477 | `docs/architecture/history/phase-12-refusal-audit.md` |
| Phase 13 | 2026-12-11 | 审计缺口产品级可见性（`[AIR-AUDIT-001]`、落点文件、`airctl health`） | 514/514（含 Phase 14 的 18 个） | `docs/architecture/history/phase-13-audit-visibility.md` |
| Phase 14 | 2026-12-11 | 全局资源不默认提权；docker 只读动作，9091/3000 归属到 gateway，漂移 7→5 | 514/514 | `docs/architecture/history/phase-14-privileged.md` |
| Phase 15 | 2026-12-11 | 文档集重组：单文件设计文档拆为 `docs/architecture/`；旧 §13 引用改为 §14 | 514/514 | `docs/architecture/README.md`（新旧对照表） |
| Phase 16 | 2026-12-11 | P1 精修 R-06–R-12：spec/status 分离 + generation、SPI 契约 + 架构测试、事务边界、RBAC、api 驱动端口、校验链、渲染后校验 + job 模式 | 待服务器验证（本地 618/620，2 个环境相关已知项） | `docs/architecture/history/phase-16-p1.md` |
| Phase 17 | 2026-12-11 | 用户组子模块：bots 组 + grok/cue 用户（无 bot 模块，bot 是用户模块 + 用户组子模块的上层业务）；登录探针 pass，私钥已取回 | 53/53（本地；服务器全量 714/714 含本期） | `docs/architecture/history/phase-17-user-group.md` |
| Phase 18 | 2026-12-11 | 调用开放、内部执行默认 ops（RBAC 未动；sudoers 加 `ALL ALL=(ops)` 行；审计 actor=ops + invoked_by）；尾巴：ssh list 对新增托管用户误报 missing_key 修复（probe 的 MANAGED_USERS 硬编码改为清单为准） | 714/714（含 contract 44 个；原部署 708/708，尾巴 +6） | `docs/architecture/history/phase-18-ops-execution.md` |
| Phase 19 | 2026-12-11 | 审计缺口确认：`audit-log acknowledge` 追加确认记录（不改写缺口事件）；只有未确认缺口拉低健康；bots 组缺口已确认，健康回 UP；补服务器缺失的 6 个文档 + 2 个本地超前文件 | 737/737（含 contract 44 个；新增 23 个） | `docs/architecture/history/phase-19-gap-ack.md` |
| Phase 20 | 2026-12-11 | 授 sudo 的能力建成（grant-sudo/revoke-sudo，双重确认 + RBAC REQUIRE；已部署），但给 grok 的实际授权执行被安全策略拦下，未授成；grok 仍无 sudo；用户随后决定不给免密 sudo | 776/776 | `docs/architecture/history/phase-20-grok-sudo.md` |
| Phase 21 | 2026-12-11 | ops 不能 su 到 root：/etc/pam.d/su 加 pam_wheel.so group=sudo（直接改动，有备份/验证/回滚）；改动前防御只有“root 密码没人知道”单层，root 密码是设好的（P）不是锁定的；domain/pam.py 纯函数 + 回归测试 | 787/787 | `docs/architecture/history/phase-21-ops-no-su-root.md` |
| Phase 22 | 2026-12-11 | per-service 运行身份例外：`ServiceSpec.run_as` + `service set-run-as`（两道守卫：L3 校验 + 特权侧 install 再验；root 拒绝；原因必填）；komari-agent 例外为 ubuntu（面板终端可用），沙箱不变；第一版曾把 `-t` token 写进清单，已修（渲染 spec 与清单 spec 分离 + `exec_start_public_prefix`），经 --clear + 重设修复，清单 exec_start 回到非秘密前缀；唯一未证实项是面板终端里跑 `whoami`（需浏览器） | 840/840（新增 53 个） | `docs/architecture/history/phase-22-per-service-run-as.md` |

ops 下全量一贯是 2 个已知 chown 失败 + 3 个 skip（与基线一致）。

## 清单和文件布局

```text
<root>/
  server/       普通宿主机服务
  container/    手动启动的容器项目（compose 文件手写）
  workspace/    工作项目
  agents/       智能体工具（普通服务器目录，ops 所有、0755，不带 setgid）
  .system/      系统软件与运行环境类别；控制面 /aircreach/.system/airctl/ 也在这里
  backups/      备份归档
  inventory/    installs.json 与 identity.json、observed.json（快照）、audit.jsonl（统一日志：事件 + 审计同一条 hash 链；events.jsonl 已删，见 Phase 11 一节）
  private/      预留私有内容
```

除 `<root>` 外只有两样东西：`/usr/local/bin/airctl` 软链和 `/etc/sudoers.d/airctl`。

`inventory/installs.json` 是登记事实来源。服务记录包含目标路径、类别、目录需求、ExecStart、工作目录、用户/组、环境路径、unit 名、状态、说明和 `containers`（该记录包含的容器名，整栈登记时写明；归属只认这个字段）。分类顶层目录由 `init` 初始化；具体实例和子目录仅由用例按确认后的规格创建。`init` 在控制面内运行时也会整树定型（`_install_control_plane` 末尾无条件调 `_fix_control_tree`，目录 `02750`、文件 `0640`、入口 `0750`），rsync 同步带过来的错误权限会被纠正，不靠部署时人工修。

## 本地验证与集成验证

本地单元测试覆盖路径边界、符号链接、配方校验、systemd unit 生成、argv-only 命令、清单、备份迁移，以及观测的 probe 解析、diff 与快照（fixture 为服务器实抓的 `ss -tlnp`、`docker ps`、`systemctl show` 输出与 `installs.json` 副本），以及 Phase 7 的分层重构（User 核心 + SSH 插件 SPI、Service SPI + systemd 插件、收编迁移、auth-gate、Q5 预检、Q6 worker-dir、Q3 key info；`tests/test_phase7_product_refactor.py` 58 个测试）：

```bash
python3 -m compileall -q airctl airctl_pkg tests
python3 -m unittest discover -s tests -v
./airctl --help
```

服务器上 root 跑全量 514 个测试、514 过；ops 跑全量是 2 个已知 chown 失败 + 3 个 skip（与基线一致，见 `docs/architecture/history/phase-12-refusal-audit.md`）。Phase 13（2026-12-11）：审计缺口产品级可见性（`[AIR-AUDIT-001]` 警告 + 落点文件 + `airctl health`），测试 477→496（新增 19 个）；同期另一路 Phase 14（全局资源 + 特权 docker 通道）新增 18 个测试，全量 514，服务器 root 下 514/514，ops 下 2 个已知 chown 失败 + 3 个 skip。Phase 9 新增 `tests/test_phase9_audit.py`（40 个测试：审计记录模型、hash 链、事件订阅、command_span、回填、边界表、CLI、代码非侵入扫描）。Phase 10 新增 `tests/test_phase10_p0.py`（20 个测试：清单写锁、并发写、调和域模型、调和器 dry-run、plan 模型、planner 接线）与 `tests/test_observe.py` 的 `TestLiveStateIsolation`（2 个测试：测试不读 live 清单/unit 文件）。

这些检查不执行实际 `init`、sudoers 写入、apt 安装、systemd 操作或 Docker 启动；需要在目标 Linux 主机做集成测试。观测测试不需要 root、Docker 或 systemd。
