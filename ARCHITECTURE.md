# airctl 架构设计

> 一句话：**分层、单向依赖、声明驱动**。上层只调下层，下层不知道上层的存在；
> 所有安装都是「分析 → 确认 → 执行 → 登记」四步；权限默认 ops，system 才提权。

## 分层图

```
┌─────────────────────────────────────────────────────────────────┐
│ Layer 3  interfaces/  界面层：怎么跟人交互                       │
│   cli.py      命令行解析与分发（只做解析，不做业务）               │
│   wizard.py   引导式安装：问类别、名字、目录、端口                │
│   api.py      预留：网页服务，调同一套 services，不用重写逻辑       │
├─────────────────────────────────────────────────────────────────┤
│ Layer 2  services/    服务层：把事办成                           │
│   installer.py   安装：compose / apt / binary（分析→确认→执行→登记）│
│   scaffolder.py  建骨架：按类别声明建目录                         │
│   lifecycle.py   生命周期：init / uninstall                       │
├─────────────────────────────────────────────────────────────────┤
│ Layer 1  domain/      领域层：纯逻辑，不碰系统，可单测             │
│   context.py  上下文：root / user / group / command_name          │
│   kinds.py    类别声明：server / container / env / system / workspace│
│   manifest.py 安装清单：InstallRecord + 原子读写                  │
│   audit.py    审计规则：现实与清单对照，白名单                     │
├─────────────────────────────────────────────────────────────────┤
│ Layer 0  platform/    平台层：最小系统原语，无业务知识              │
│   shell.py    跑命令                                              │
│   fs.py       建目录、原子写文件、改权限                            │
│   users.py    查用户、建用户                                       │
│   privileges.py 权限：降权到 ops、提权到 root、判断是否已提权       │
│   config.py   读配置（纯 key: value 解析，不依赖 PyYAML）            │
└─────────────────────────────────────────────────────────────────┘
```

## 依赖规则

- 只能向下依赖：`interfaces → services → domain → platform`。
- `domain` 不 import `services` / `interfaces`；`platform` 不 import 任何 airctl 模块。
- 横向（同层之间）只通过显式参数传递，不用模块级全局变量串联。
  例外：`config.py` 只做纯解析，`context.py` 是唯一持有全局状态的地方，
  且只在程序入口（cli）构造一次，之后以参数传递。

## 核心模型

### Context（domain/context.py）
一次运行的全部输入：`root`（/aircreach）、`user`（ops）、`group`（ops）、
`command_name`（airctl，可配置）、`pkg_dir`（程序所在目录）。
派生路径：`inventory`、`manifest`（installs.yaml）。所有函数都接 `ctx`，不用全局变量。

### KindSpec（domain/kinds.py）
每个类别是一条声明，不是代码分支：

| 类别 | 目录 | 默认子目录 | 要 sudo |
|---|---|---|---|
| server | server/ | app, data, logs | 否 |
| container | container/ | data, logs | 否 |
| env | .system/env/ | — | 是 |
| system | .system/ | app, data, logs | 是 |
| workspace | workspace/ | data | 否 |

加新类别 = 加一行声明，不用改安装逻辑。

### InstallRecord（domain/manifest.py）
清单是唯一事实来源：每次安装成功才记一条（name / kind / type / 时间 / 目标目录 / 端口 / 路径）。
写入是原子的：写临时文件再 rename，只需目录写权限，
ops 写 root 建的清单文件也不会因文件权限被拒。

## 权限模型（platform/privileges.py）

```
任何用户跑 airctl
      │
      ├─ add / install（非 system）── 默认以 ops 执行
      │     ubuntu → sudo -u ops 重跑；root → setuid 降到 ops；ops → 直接跑
      │
      └─ system 模式（apt、system/env 类）── 先确认，再 sudo 提权
            提权状态用显式参数 --escalated 传递，不用环境变量
            （sudo 会清环境变量，靠环境变量传状态会丢，导致无限提权循环）
```

- ops 的 sudo 白名单只有 airctl 一个命令（/etc/sudoers.d/ops-airctl），
  所以提权只能发生在 airctl 内部，绕不过去。
- docker 那一步例外：ops 没有 docker 权限，`docker compose up` 单独走
  `sudo airctl _docker_up`（内部命令，只给 airctl 自己调），做完把数据目录改回 root:ops。

## 安装流程（services/installer.py）

```
分析 → 确认 → 执行 → 登记
```

- **分析**：compose 解析出镜像、端口、挂载卷，挂载到 /aircreach 外面直接拒绝；
  apt 先 `--dry-run` 列出要装的包，并提醒它天生写系统目录。
- **确认**：打印汇总，人点头才继续；拒绝就什么都不动。
- **执行**：建目录骨架 → 装本体 → 起服务。
- **登记**：写 manifest，审计时对照。

## 生命周期（services/lifecycle.py）

- `init`：建 ops 用户（没有才建）→ 建根目录骨架 → 配权限 → 写 sudo 白名单 → 建软链。
  可重复跑，是幂等的。
- `uninstall`：删软链 → 删 sudo 白名单 → 删程序目录。
  只动 airctl 自己的东西，/aircreach 其他内容和 ops 用户不动。
- 落在 /aircreach 外面的只有两处，都在生命周期内管理：
  `/usr/local/bin/airctl`（软链）、`/etc/sudoers.d/ops-airctl`（白名单）。

## 审计（domain/audit.py）

`audit` 把现实与清单对照：docker 容器、systemd 服务、/opt、/usr/local/bin，
凡是清单里没有的就报出来。系统自带的有白名单
（dbus/iptables/snap/oracle-cloud-agent/unified-monitoring-agent 等），
只报真正可疑的。

## 公共配置项（settings.py）

原来散在各模块的值（目录权限位、sudoers 路径、软链目录、白名单、清单头、
顶层骨架目录）全部抽到 `airctl_pkg/settings.py`，全项目唯一事实来源，
各层只读这里，不许各自再写一份。改一个值只改一处。

## 用到的设计模式

| 模式 | 落点 | 作用 |
|---|---|---|
| Template Method（模板方法） | `services/installer.py` 的 `BaseInstaller.install()` | 流程固定为分析→汇报→确认→提权→执行→登记，子类只填 `analyze` / `execute` |
| Strategy（策略） | Compose / Apt / Binary 三个安装器 | 三种安装方式可互换，调用方只认接口 |
| Factory + Registry（工厂 + 注册表） | `create_installer(type)` / `INSTALLERS` | 按类型造策略；加新方式只需注册一行 |
| Registry（注册表） | `domain/kinds.py` 的 `KINDS` | 类别是声明不是分支；加新类别加一行 |
| Facade（外观） | `interfaces/cli.py` | 唯一入口，后面四层对用户不可见 |
| Command（命令） | 每个子命令（init/add/install/...） | 一个子命令一个分发目标，互不干扰 |
| Dependency Injection（依赖注入） | `Context` | 入口构造一次，以参数注入各层；不用模块级全局变量串联 |
| Singleton（弱单例） | `Context` 每进程只构造一次 | 同一次运行的配置只有一个来源 |

反模式（刻意避开的）：
- 上帝模块：原来 `core.py` 一个文件管配置、用户、目录、清单、审计、提权，
  已按职责拆成 platform / domain / services 三层。
- 环境变量传状态：sudo 会清环境变量，提权状态必须用显式参数 `--escalated` 传
  （2026-12-09 实测：靠环境变量导致无限提权循环）。
- 清单手写解析到处复制：收进 `domain/manifest.py` 一个模块，写用原子替换。

## 扩展点

- 加新类别：在 `kinds.py` 加一行声明。
- 加新安装方式：在 `installer.py` 加一个 `install_*`，遵循分析→确认→执行→登记。
- 加网页：在 `interfaces/api.py` 里调 `services` 的函数，不碰 core 逻辑。
- 改命令名：`config.yaml` 的 `command_name`，改完重跑 `init` 换软链。

## 测试（tests/）

- `tests/test_domain.py`：纯逻辑单测，不用 root、不用联网、不用服务器，
  测清单解析/写入、类别声明、compose 分析。
- 集成测试在服务器上跑：`init` → `add` → `audit` → `uninstall` → `init`，
  全程有 `timeout` 保护，防止提权循环重演。
