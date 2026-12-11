# systemd 模块

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §4，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 4. systemd 模块设计

### 4.1 管辖范围与 unit 三分类

| 类别 | 定义 | airctl 能做什么 |
|---|---|---|
| **托管（managed）** | `airctl-<name>.service`，由 airctl 的 systemd adapter 生成、安装、启停、删除 | 全生命周期：安装、启用、启动、停止、重启、状态、移除、日志 |
| **外部/自装（external）** | 软件自己建的 unit，如 `1panel-core.service`、`1panel-agent.service`、`komari-agent.service` | 只登记（清单 `service_unit` 字段记名）、观测（ActiveState、MainPID）、审计（是否还在、有没有被改过）；**不启停、不删除、不重写** |
| **系统自带（system）** | 发行版 / 云镜像自带的 unit，如 `sshd`、`containerd`、`systemd-resolved` | 只观测：是否在跑、监听端口是否符合 `known_services.py` 的 `(进程名, 端口)` 表；其余不管 |

三分类的判定只看两点：unit 文件名是否 `airctl-*.service`，以及清单里 `service_unit` 是否指向它。**不凭 ExecStart 路径猜**（komari-agent 的 ExecStart 就在 `/aircreach` 里，但它不是 airctl 托管的）。

### 4.2 数据模型

复用现有 `InstallRecord` / `ServiceSpec`，只做加法（见 §5.1）。unit 层面的记录：

```json
{
  "name": "cursor",
  "kind": "agents",
  "service_unit": "airctl-cursor.service",
  "unit_origin": "managed",
  "exec_start": [".../cursor", "worker", "start", "..."],
  "restart": "always",
  "working_directory": ".",
  "user": "ops",
  "group": "ops",
  "environment_paths": {"HOME": "home", "XDG_DATA_HOME": "data"},
  "health": {
    "type": "process",
    "check": "systemctl is-active airctl-cursor.service",
    "port": null
  },
  "unit_hash": "<sha256 of rendered unit file, for drift detection>",
  "installed_at": "2026-12-10T...",
  "last_start_at": null
}
```

- `unit_origin`：`managed` / `external` / `system`。外部 unit 的记录里 `exec_start`、`restart`、`working_directory` 等字段**留空**——airctl 不解析、不复写外部 unit 的内容，只记“它存在、叫这个名字、在跑/没在跑”。解析外部 unit 的 ExecStart 会把敏感参数（例如 token）抄进清单，明确禁止。
- `health.type`：`process`（只看进程在不在，默认）/ `port`（看申报端口是否在监听）/ `http`（将来扩展，看健康检查端点；本期不做，只留字段）。
- `unit_hash`：托管 unit 渲染后的 sha256；`status` 时把磁盘上的 unit 文件 hash 和清单里的比，不一致 → `unit_changed` drift（对应 §2.3 第 4 条“changed on disk”问题）。

### 4.3 生命周期状态机

托管 unit（`airctl-*.service`）的完整状态机：

```
                ┌──────────────┐
                │  discover    │  发现：清单里有 ExecStart 的记录，或外部 unit 被认领
                └──────┬───────┘
                       │ 登记（已有 ExecStart + restart 策略）
                       ▼
                ┌──────────────┐
                │  registered  │  已登记，未安装 unit
                └──────┬───────┘
                       │ airctl service install（渲染 → 校验 → 写 unit → daemon-reload → enable --now）
                       ▼
                ┌──────────────┐
                │  installed   │  unit 已装、已启用、已启动
                └──────┬───────┘
                       │ 监控：is-active、MainPID、端口、日志
                       ▼
                ┌──────────────┐
                │  running     │  在跑（ActiveState=active）
                └──────┬───────┘
              ┌────────┼────────┐
              ▼        ▼        ▼
        ┌─────────┐ ┌──────┐ ┌─────────┐
        │ restart │ │ stop │ │ 漂移/失败 │
        │（手动或 │ │（保留│ │ 重启策略 │
        │ 策略触发）│ │ unit）│ │ 接管，见下│
        └────┬────┘ └──┬───┘ └────┬────┘
             │         │          │
             ▼         ▼          ▼
        ┌─────────┐ ┌──────┐ ┌─────────┐
        │ running │ │stopped│ │ running │
        └─────────┘ └──────┘ │（策略重拉）│
                             └─────────┘
                       ┌──────────────┐
                       │  remove      │  disable --now → 删 unit → daemon-reload → 清单 service_unit 置空
                       └──────────────┘
```

- **外部 unit 的状态机只有三态**：`discovered`（在磁盘上发现）→ `registered`（清单记了名）→ `gone`（磁盘上没了，报 `missing_unit` drift）。没有 install / start / stop / remove——airctl 不碰它们。
- **失败与重启策略**（`restart` 字段，`ServiceSpec` / `InstallRecord` 已有，见 §5.1）：
  - `on-failure`（默认）：进程异常退出（非 0）才重拉。适用于普通服务（komari-agent 这类、一次性的任务）。
  - `always`：任何退出都重拉，**包括正常退出 exit 0**。适用于常驻 worker：Cursor worker 被释放、空闲超时、agent 归档时都是正常退出，`on-failure` 不会重拉，服务就悄悄停了。worker 必须用 `always`，并配合 `--idle-release-timeout 0`（不让它因空闲自己退出）。
  - 选错策略的后果要写进确认提示里：`always` + 认证失败 = 无限重拉（Cursor 未登录时就是这个情况），所以 `install` 之前必须先过认证检查（见 §4.4）。
- **停止与删除的区别**：`stop` 保留 unit（可再启动）；`remove` 删 unit 文件 + `daemon-reload` + 清单 `service_unit` 置空 + 状态回 `installed`（服务记录本身不删）。删服务目录是 `uninstall` / 备份模块的事，不在这里做。

### 4.4 关键设计点

**（a）安装流程——现有流程已基本正确，只补三处。**

现有 `dispatch_as_root` 的 install 流程（渲染 → 校验目标/身份/目录 → 原子写 unit → `daemon-reload` → `enable --now` → 失败恢复旧 unit）保留，在此基础上补：

1. **认证前置检查**：要装的服务如果依赖外部认证（Cursor worker 依赖登录态 / API key），`install` 之前先跑一次“认证检查”（例如 `cursor status` 返回已登录，或 token 文件存在且可读）。不通过则拒绝安装，并明确告诉用户“先登录，再装”，不装一个注定起不来、又在 `Restart=always` 下死循环的服务。
2. **渲染后留档**：把渲染出的 unit 文本和它的 sha256 一起写进备份目录，并把 sha256 记进清单 `unit_hash`，供 `status` 做 drift 对照。
3. **健康检查**：`enable --now` 成功后，等 5 秒再读 `systemctl is-active` 和 MainPID；不是 `active` 就把 `journalctl -u <unit> --no-pager -n 50` 的**脱敏后**尾部打印出来（token、密钥类行要过滤，见 §4.4（d）），不只报“启动失败”四个字。

**（b）`ReadWritePaths` 与加固项——按服务定，不一刀切。**

- 现有渲染固定 `ProtectSystem=strict`、`ProtectHome=yes`、`ReadWritePaths = target.parent.parent`（对 `/aircreach/agents/cursor` 就是 `/aircreach`）。对 Cursor worker 这正好盖住 cursor 树和 `--worker-dir /aircreach/workspace`，不用改。
- 但**不能把这个默认值当成通用真理**：如果将来某个服务的 `--worker-dir` 在 `/aircreach` 之外（例如 `/srv/data`），默认 `ReadWritePaths` 就盖不住。设计上：`ReadWritePaths` 从“服务根 + 显式声明的工作目录/数据目录”推导，超出 `/aircreach` 的路径必须在确认提示里单独列出来、用户明确同意才写进 unit，不静默放宽。
- 其余加固项（`NoNewPrivileges=yes`、`PrivateDevices=yes`、`ProtectKernelTunables/Modules/ControlGroups=yes`、`RestrictSUIDSGID=yes`、`LockPersonality=yes`、`RestrictNamespaces=yes`、`CapabilityBoundingSet=`（空）、`UMask=0007`）保持现有值，不因某个服务“不方便”就放宽；真需要放宽的，走开放问题，不在代码里留后门。

**（c）外部 unit 的认领规则——只记名，不接管。**

- `audit` / `status` 发现磁盘上有、清单里没有的 unit 时，按三分类处理：
  - `airctl-*.service` 但清单里没有 → `unregistered_unit`（error）：这是 airctl 自己建的、清单丢了，必须处理（重新登记或删除）。
  - 外部 unit（1panel、komari-agent 这类）但清单里没有 → `unregistered_external_unit`（info）：只提示“发现一个外部 unit，要不要登记为 external”，默认不自动登记。
  - 系统自带 unit → 不报，`known_services.py` 的表认领端口即可。
- **外部 unit 永远不能被“收编”为托管 unit**：`airctl service install` 只接受清单里 `unit_origin=managed` 的记录；外部 unit 想走 airctl 管理，必须先由用户确认“删掉原 unit、按 airctl 模板重建”，这是一个显式的迁移操作，不是静默收编（开放问题 Q4）。

**（d）日志与敏感信息。**

- 日志只通过 `journalctl -u <unit>` 读，不直接读 `/var/log` 下的文件。
- 打印日志前过一遍脱敏：含 `token=`、`-t <值>`、`api_key`、`password`、`secret` 的行只显示“[已脱敏]”，不打印值。komari-agent 的 ExecStart token 是现成的例子——设计文档、清单、日志输出里一律不出现原文。
- 观测快照（`observed.json`）里不存 ExecStart 全文（外部 unit 的更不存），只存 unit 名、ActiveState、MainPID、端口。

### 4.5 观测 / 审计 / drift（与现有 `status` / `audit` 的衔接）

在现有 drift kind（`unregistered_dir`、`missing_dir`、`port_mismatch`、`unknown_listener`、`unattributed_listener`、`unregistered_container`、`undeclared_port`）基础上，新增：

| drift kind | 严重度 | 含义 |
|---|---|---|
| `unregistered_unit` | error | 磁盘上有 `airctl-*.service`，清单里没有 |
| `unregistered_external_unit` | info | 磁盘上有外部 unit，清单里没有（提示登记，不强制） |
| `missing_unit` | error | 清单里记了 unit，磁盘上没有 unit 文件 |
| `unit_changed` | warn | 磁盘上的 unit 文件 hash 与清单 `unit_hash` 不一致（含“changed on disk 未 daemon-reload”的情况） |
| `unit_not_loaded` | warn | unit 文件存在，但 `systemctl show` 读到的 LoadState 不是 `loaded` |
| `unit_inactive` | warn | 清单状态是 `active`，但 ActiveState 不是 `active`（服务停了） |
| `restart_loop` | error | 短时间内反复重启（`journalctl` / `systemctl show` 的 `NRestarts` 计数在窗口期内超过阈值，例如 10 分钟 5 次）——对应“认证失败 + Restart=always”的死循环，必须报出来，不让它悄悄烧 CPU |

- `systemd_probe` 需要扩展：现在只读 `MainPID,ActiveState`；扩展到 `LoadState,ActiveState,SubState,FragmentPath,NRestarts`（`systemctl show` 一次读全，不多次调用）。
- `audit.scan_strays` 现有逻辑保留（`airctl-*.service` 是否都在清单里），再加“清单里记了 unit 但磁盘上没有”的反向检查。
- `status` 输出里，unit 状态文案从现在的 `active` / `未配置` 两档，扩展为：`active` / `inactive` / `failed` / `未配置` / `外部（只读）` / `未加载`，不把“外部 unit 在跑”写成“未配置”。

### 4.6 CLI 形状（设计，不实现）

```text
airctl service install <name> [--yes]     # 已有：渲染 → 校验 → 写 unit → daemon-reload → enable --now
airctl service start <name>               # 已有
airctl service stop <name>                # 已有
airctl service restart <name>             # 已有
airctl service status <name>              # 已有：扩展输出（LoadState/ActiveState/SubState/重启次数/最近日志尾部脱敏）
airctl service remove <name> [--yes]      # 已有：disable --now → 删 unit → daemon-reload → 清单置空
airctl service list                       # 新增：列出全部 unit 及其三分类、状态、来源
airctl service logs <name> [-n 50]        # 新增：journalctl -u <unit>（脱敏后输出）
airctl systemd discover                   # 新增：只读扫描全部 unit 文件并分类（不改清单）
```

- `service` 子命令只对 `unit_origin=managed` 的记录生效；对外部 unit 跑 `service start/stop/remove` 时，明确拒绝并提示“这是外部 unit，airctl 不管理”，不静默执行 `systemctl`。
- `sshd` 本身的启停/重载：`airctl service` **不直接管理 sshd**（sshd 是系统自带 unit，见 §4.1）。sshd 配置变更后的 `reload` 走 SSH 模块的 `sshd.config` 特权 action（见 §3.4（b）），不走通用 service 命令，避免误操作把自己锁在门外。
