# AirCLI 架构

AirCLI 的常规服务流程是：静态候选探测 → 展示规格 → 用户确认 → 创建实际需要的目录 →（可选）通过 systemd adapter 安装服务 → 写入清单。探测不是隔离试装或运行时路径观察，不能宣称发现软件会访问的全部路径；MVP 不执行任意安装脚本。服务目录不使用固定子目录模板。

## 模块边界

```text
interfaces/
  cli.py, wizard.py       参数解析、交互确认和用例分发

services/
  registration.py         探测结果、用户选择、创建、服务注册
  scaffolder.py           仅创建调用方明确给出的目录
  storage.py              服务目录备份、迁移、暂存与清单前置检查
  service_manager.py      已登记服务的统一安装与生命周期入口
  installer.py            apt、binary 与有限 Compose 安装流程
  lifecycle.py            init / uninstall 与受保护控制面安装

domain/
  context.py              一次运行的根目录、管理身份和命令名
  service_spec.py         DirectoryNeed、ServiceSpec、配方与静态候选探测
  kinds.py                类别到目标根目录的映射
  manifest.py             JSON 安装清单模型与原子读写
  validation.py, errors.py 输入验证与稳定错误码/结构化异常
  compose.py              Compose 初步分析和规范化 JSON 风险复核

platform/
  fs.py                   根内安全路径、拒绝链接、目录权限和原子操作
  shell.py                argv-only 子进程执行器，永远不启用 shell
  privileges.py           固定控制入口的权限路由
  privileged_ops.py       root helper 的有限 JSON action allowlist
  systemd.py              唯一的 unit 生成、安装、daemon-reload 和生命周期 adapter
  config.py, users.py     唯一配置读取与系统账户操作
```

界面层调用服务用例；服务层组合领域规则与平台原语。领域模型尽量保持无副作用，清单原子写入和上下文加载通过显式模块完成。`systemd.py` 是唯一可以生成/安装 unit 或调用 systemctl 的模块；安装器与服务管理层不得自行写 unit 或散落调用 systemctl。

## 单一配置与身份记录

运行配置只有 `/usr/local/lib/airctl/config.yaml` 一处，字段为：

```yaml
command_name: airctl
root: /aircreach
user: ops
group: ops
```

`settings.py` 给出默认值，初始化后的控制目录配置是唯一运行时配置来源；根目录中不再搜索第二份配置。`Context` 在命令入口构造一次，并传给后续用例。

`init` 创建或复用管理用户和组，由系统分配 UID/GID；写入 `inventory/identity.json` 供诊断。配置的管理用户和组不能是 root。目录树归 root 管理、管理组共享写入，默认目录模式 `02770`。不做服务间权限隔离。

## 服务规格与探测

`ServiceSpec` 描述实例名、类别目标、运行身份、目录需求、argv 启动命令、工作目录和可选 `environment_paths`。环境路径仅接受服务根目录内相对路径；系统默认 `HOME` 与 `TMPDIR` 为服务根目录 `.`，XDG 变量只有显式配置时才写入 unit。非点路径会作为 DirectoryNeed 出现在确认计划中，不从 `app/config/data/logs` 之类约定推导目录。

`probe_service(source, recipe)` 对已有源目录做静态、只读的候选扫描：

1. 列出有限深度内的候选目录与可执行文件；候选只供显示，不会自动创建。
2. 可读取标准配方 `airctl-service.json` 或用户指定配方，提取明确的 `directories`、`exec_start`、`working_directory` 和 `environment_paths`。
3. 对名称、相对路径、argv 与配方结构进行校验；拒绝路径穿越和符号链接探测源。
4. wizard 展示探测结果与目录清单，用户确认后才创建；配方声明的需求不会在没有提示的情况下被丢弃。
5. 没有目录需求时只创建实例根目录。工作目录在明确用于 systemd 服务时，也作为一项具体目录需求。

候选目录/可执行文件来自有限深度文件系统扫描；显式需求来自配方或用户输入。此流程不隔离安装软件、不运行任意安装脚本、不启动程序来观测文件访问，也不能发现全部安装/运行时路径。部署者必须核对并确认配方及目录需求；将来若加入动态观测，需要单独设计隔离执行和路径审计，不属于当前 MVP。apt 包安装是用户明确选择的系统级例外，可能运行包自带维护脚本；不会执行用户任意安装脚本。

`server` 是当前唯一可安装 systemd unit 的服务类别；`workspace`、`system` 和 `env` 可准备并登记目录，但不接受 `ExecStart`。容器分类保留在有限 Compose 安装器中，不属于本轮常规服务主路径。

## 路径、权限与提权边界

`platform/fs.py` 先把路径限制在配置根目录内，并拒绝路径上已有的符号链接组件。目录确保操作逐级执行，逐层检查真实目录并设置 root:管理组和 `02770`。迁移归一化还拒绝硬链接与特殊文件，并在逐项 chown 前封闭暂存树，避免把属主更改带到树外。

`platform/shell.py` 只接受参数数组并明确 `shell=False`。预期错误拥有稳定 `AIR-*` code、短安全消息和结构化 context；`CommandError` 内部保留退出码及原始输出供受控调用者诊断，但 CLI 不打印完整 argv/stdout/stderr。apt 包名、服务名、相对路径、用户/组和 systemd unit 名都在进入 root 操作前验证，root 端仍重新校验。

sudoers 只允许固定的无参数 `_privileged` 控制入口。调用方通过 stdin 传递 JSON `{ "action": ..., "payload": ... }`；`privileged_ops.py` 只分发有限 action（安全目录操作、迁移暂存归一化、apt、systemd，以及有限 Compose），不执行任意命令或用户 shell。普通 server unit 固定以配置的非 root 管理用户/组运行，并使用 `ProtectSystem=strict`；唯一可写树是配置的 AirCLI 根目录，不配置外部 `BindPaths`。

apt 是明确的系统级例外，软件包管理器可在 AirCLI 根目录外安装文件。Binary 下载目标位于选定类别的服务根目录，不自动执行下载内容。

## systemd 生命周期与环境

`services/service_manager.py` 将 `install`、start、stop、restart、status、remove 统一委派给 `SystemdAdapter`。`airctl service install NAME` 只从已登记的确认规格安装并启用/启动；迁移本身不调用它。adapter/root dispatcher 检查：

- action 和请求字段是否在 allowlist 内；
- unit 名是否符合 AirCLI 命名，已有 unit 是否是 root 拥有、不可由组/其他用户写入的 AirCLI unit；
- 安装目标是否恰为根目录中的 `server/<name>`；
- user/group 存在且不是 root UID/GID；
- 工作目录、规格目录和显式环境路径目录已存在且位于服务根内。

只有检查通过后才原子写入 unit、daemon-reload 并启用/启动。生命周期动作拒绝触碰不存在于 AirCLI systemd 目录中的同名系统 unit。

unit 明确将 `HOME` 与 `TMPDIR` 指向该实例根目录，防止默认落入共享管理用户家目录或系统临时目录；配置了 XDG 路径时逐项设为安全解析后的实例内绝对路径。未配置的 XDG 键保持 unset，由应用按 `HOME` 约定处理。AirCLI 不静默创建固定子目录。

## 备份与迁移

备份只处理清单登记的真实目录树，拒绝链接和特殊文件，写入 `backups/` 下的临时归档后原子改名。归档含 `payload/` 和版本化 `airctl-metadata.json`，元数据存登记记录及可用完整 ServiceSpec（目录、ExecStart、工作目录、身份、environment_paths）。备份不自动停服，是在线文件级拷贝，不提供应用一致性快照保证；活跃写入可能使归档中的文件互不一致。迁移可以接收现有目录或 AirCLI 备份归档：

- 拒绝已登记名称、已存在目标、越界归档成员、符号链接、硬链接和特殊文件；
- 先写入类别目录下的 `.airctl-migrate-<随机值>` 暂存目录；root helper 只允许归一化该格式的直接子目录；
- 检查并补齐配方及适用归档 ServiceSpec 中确认的目录需求，将目录归一为 `root:管理组` 和 `02770` 后原子改名；
- 执行前比对已确认的静态探测签名和归档元数据，源变化则拒绝继续；
- 用户确认后把适用的归档 ServiceSpec 按新名称、目标和当前管理身份重绑定写入清单，不恢复旧 unit 状态，也不自动停止源服务或创建/启动 systemd unit；如需启用，用户显式运行 `airctl service install NAME`。

## Compose（有限兼容）

Compose 安装先做初步静态检查；root helper 再调用 `docker compose config` 生成规范化 JSON，对展开后的配置复核。仅允许位于对应容器目录内的 bind mount；拒绝外部挂载、named volumes、特权容器、宿主机命名空间、设备映射、额外 capabilities、build 和未支持配置。执行时使用 root 私有的规范化快照，避免在校验与启动之间再次读取用户可改写的 Compose 文件。不能解析或不符合支持范围时失败，不降低校验标准。

## 清单和文件布局

```text
<root>/
  server/       普通宿主机服务
  container/    有限 Compose 项目
  workspace/    工作项目
  .system/      系统软件与运行环境类别
  backups/      备份归档
  inventory/    installs.json 与 identity.json
  private/      预留私有内容
```

`inventory/installs.json` 是登记事实来源。服务记录包含目标路径、类别、目录需求、ExecStart、工作目录、用户/组、环境路径、unit 名、状态和说明。分类顶层目录由 `init` 初始化；具体实例和子目录仅由用例按确认后的规格创建。

## 本地验证与集成验证

本地单元测试覆盖路径边界、符号链接、配方校验、systemd unit 生成、argv-only 命令、清单、备份迁移及有限 Compose 分析：

```bash
python3 -m compileall -q airctl airctl_pkg tests
python3 -m unittest discover -s tests -v
./airctl --help
```

这些检查不执行实际 `init`、sudoers 写入、apt 安装、systemd 操作或 Docker 启动；需要在目标 Linux 主机做集成测试。
