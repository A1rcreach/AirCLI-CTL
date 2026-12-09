# AirCLI-CTL / airctl

airctl 是单台 Linux 服务器的唯一安装入口：所有安装都走它，先分析、再确认、最后登记，装完的东西全部收进 `/aircreach`，装到外面的东西由审计抓出来。

> 名字可配置：`config.yaml` 的 `command_name`，改名就是换个软链。

## 它解决什么问题

- 装东西没有统一入口，apt、docker run、解压安装各装各的，机器越用越乱。
- 想知道机器上装了什么、装在哪，得满机器翻。
- 想限制安装行为，靠自觉记清单是软限制，一绕就过去。

airctl 的做法：

1. **唯一入口**：装任何东西都走 `airctl`，不能直接 apt / docker run / 解压安装。
2. **先分析再装**：compose 解析出挂载卷，挂到 `/aircreach` 外面直接拒绝；apt 先 `--dry-run` 列出要装的包。
3. **默认 ops 执行**：不管谁跑 airctl，内部默认以 `ops` 用户执行；只有 system 模式才确认后 sudo 提权。
4. **登记 + 审计**：装完记入安装清单，`audit` 把现实和清单对照，绕过安装的东西会被揪出来。

## 快速开始

```bash
# 初始化：建 ops 用户、建 /aircreach 骨架、配权限、建软链、写 sudo 白名单
sudo airctl init --root /aircreach

# 引导安装：问类别、名字、目录和端口，一步步装
airctl add

# 直接安装
airctl install --type compose --name uptime --file docker-compose.yml
airctl install --type apt --name htop
airctl install --type binary --name foo --url https://example.com/foo.tar.gz

# 查清单、审计、看配置
airctl list
sudo airctl audit
airctl config

# 卸载 airctl 自身（删软链、sudo 白名单、程序目录）
sudo airctl uninstall
```

## 目录结构

```
/aircreach/
├── server/      宿主机服务（ops 权限跑），一个服务一个文件夹：app / data / logs
├── container/   Docker 容器，一个容器一个文件夹：compose 文件、data、logs
├── workspace/   工作项目
├── .system/     系统级（只有 sudo 能改）：1panel、env（nvm/python/git）、airctl
├── backups/     备份
├── inventory/   清单与自查脚本（含 installs.yaml 安装清单）
└── private/     私有文件
```

`/aircreach` 归 root 所有、组 ops、权限 2770（setgid，新文件自动归 ops 组）；
`.system/` 是 root 所有、ops 只读，动它必须 sudo。

## 架构

分层、单向依赖，详见 [ARCHITECTURE.md](ARCHITECTURE.md)：

```
interfaces/  cli / wizard / api（预留网页层）
services/    installer / scaffolder / lifecycle
domain/      context / kinds / manifest / audit
platform/    shell / fs / users / privileges / config
```

公共配置项全部抽到 `airctl_pkg/settings.py`，全项目唯一事实来源。

用到的设计模式：Template Method + Strategy + Factory/Registry（安装器）、
Registry（类别声明）、Facade（cli）、Command（子命令）、
Dependency Injection（Context）、弱 Singleton（Context 每进程一个）。

## 权限模型

```
任何用户跑 airctl
  ├─ add / install（非 system）── 默认以 ops 执行
  │     ubuntu → sudo -u ops 重跑；root → setuid 降到 ops；ops → 直接跑
  └─ system 模式（apt、system/env 类）── 先确认，再 sudo 提权
```

ops 的 sudo 白名单只有 airctl 一个命令（`/etc/sudoers.d/ops-airctl`），
提权只能发生在 airctl 内部。落在 `/aircreach` 外面的只有两处，
都在生命周期内管理：`/usr/local/bin/airctl`（软链）、`/etc/sudoers.d/ops-airctl`（白名单）。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

domain 层单测，不用 root、不用联网、不用服务器。

## 要求

- Python 3.12+（系统自带，只用标准库，无第三方依赖）
- Ubuntu 24.04（在 Oracle Cloud Ampere A1 上开发和测试）
