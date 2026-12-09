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
airctl service status worker
airctl backup --name worker
airctl migrate --source /mnt/old-worker --name restored --kind server
# 仅对迁移后尚未安装 unit 且含 ExecStart 的 server 执行：显式安装并启动
airctl service install restored

# 系统级 apt 包（明确例外）；binary 下载到对应服务根目录
airctl install --type apt --name htop
airctl install --type binary --name worker --url https://example.org/worker
```

`airctl add` 支持 `server`、`workspace`、`system`、`env` 目录类别；容器 Compose 仅保留有限支持，不是本轮主路径。systemd 目前只接入 `server`。其他类别可准备并登记目录，但不能用 `ExecStart` 创建服务。`--yes` 跳过交互确认，仅适合调用方已明确审阅完整参数的情形。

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

服务由配置的管理用户/组运行。systemd unit 由唯一的 `platform/systemd.py` adapter 生成、安装、daemon-reload 并控制；`airctl service install NAME` 是显式安装并启动已登记规格的入口。服务启用 `ProtectSystem=strict`，可写范围仅为 AirCLI 根目录，不提供外部 `BindPaths`，也不做服务间权限隔离。

## 根目录、配置与权限

- 默认根目录：`/aircreach`；默认管理身份：`ops:ops`。UID/GID 由系统分配并写入 `inventory/identity.json`，不使用固定数值。
- 目录由 root 管理、管理组共享写入，权限默认为 `02770`（含 setgid）。`init` 只创建分类、`backups`、`inventory`、`private` 等顶层目录，不创建每个服务的固定子目录。
- 唯一运行配置位于 `/usr/local/lib/airctl/config.yaml`。它包含 `root`、`user`、`group` 和 `command_name`；不会合并根目录内的第二份配置。
- 安装清单为根目录内的 `inventory/installs.json`。初始化另写入身份记录 `inventory/identity.json`。
- sudoers 只允许配置管理用户调用固定的 `airctl _privileged` 命令；root helper 通过 stdin 接受有限 JSON action，不接受任意命令或 shell 字符串。apt 是明确允许的系统级例外。

## 备份与迁移

`airctl backup --name NAME` 将已登记服务目录和登记元数据打包到根目录的 `backups/`。版本化 `airctl-metadata.json` 保存登记记录及可用的完整 `ServiceSpec`（包括目录、ExecStart、工作目录、运行身份和环境路径）。备份前拒绝符号链接和特殊文件。

备份和迁移都不会自动停止源服务。备份是在线文件级副本而非应用一致性快照；若服务写入期间文件互相关联，归档可能不一致。需要一致性时，操作者应自行协调服务写入后再备份。

`airctl migrate` 接受现有目录或 AirCLI `.tar.gz` 备份，拒绝越界路径、链接和特殊文件；迁移暂存树归一为 `root:<group>`，目录权限设为 `02770`，目标不覆盖已有目录或已登记名称。对含有效元数据的归档，CLI 会展示原登记和已确认规格；用户确认后，将 server 规格按新名称、目标和当前管理身份重绑定并写入清单。迁移仍只复制目录并准备清单，不创建或启动 unit；如需启用，之后显式运行 `airctl service install NAME`，该命令会安装、启用并启动服务。

## 安装类别与 Compose 限制

apt 安装由 root helper 执行，可能写入 `/usr`、`/etc`、`/var` 等 AirCLI 根目录外位置；包管理器可能执行软件包自带的维护脚本，这是明确的系统级例外。MVP 不会运行任意安装脚本。Binary 安装会下载 HTTPS 文件到所选类别的服务根目录，不自动运行它。Compose 仅支持有限的静态检查；root helper 还会请求 Docker Compose 输出解析后的 JSON，并再次拒绝外部 bind mount、named volume、特权容器、宿主机命名空间、设备映射、额外 capabilities 和 build 等配置。无法解析或不符合支持范围的配置会失败，不做绕过式执行。

预期错误以稳定 `AIR-*` 错误码和简短安全消息呈现。外部命令错误会保留结构化诊断上下文（如错误类型和退出码），CLI 不会把命令参数、原始 stdout/stderr 无差别打印到终端。

## 开发与测试

```bash
python3 -m compileall -q airctl airctl_pkg tests
python3 -m unittest discover -s tests -v
./airctl --help
```

这些测试不需要 root、systemd、apt 或 Docker。实际服务器上的 `init`、systemd 生命周期、apt 与 Compose 仍需在目标 Linux 环境做集成验证。

更完整的模块边界与数据流见 [ARCHITECTURE.md](ARCHITECTURE.md)。
