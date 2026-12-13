# airctl 规格

本目录是 airctl 的规格：线协议与操作表（api.md）、命令树（cli.md）、两个库的 schema（schema.md）、验收场景（acceptance.md）和用到的 systemd D-Bus 接口（systemd-dbus.md）。总体结构与分层见 `docs/architecture/architecture.md`。操作表、命令树和 DDL 由代码生成并由测试保证一致；`tools/doccheck` 核对其余文字里的错误码、op、事件、unit 名和包路径，并要求每个 op 和错误码都写在 api.md 或 cli.md 里。已定决定 D1–D9 如下：

| # | 决定 |
|---|---|
| D1 | Go 1.27.3 |
| D2 | 两个进程：root 守护进程 `airctld`（`airctl daemon`）执行全部机器侧写；CTL 服务（`airctl ctl-service`，专用账号）持有账号、授权、通知与设置，账号请求都经它转发 |
| D3 | 客户端以调用者身份连 CTL 服务的 socket，SO_PEERCRED 认人；不经 sudo 跳转 |
| D4 | modernc.org/sqlite（纯 Go，`CGO_ENABLED=0`） |
| D5 | 守护进程常驻，socket 激活（`Accept=no`，`Type=notify`） |
| D6 | 路径解析只用 `openat2`（服务器内核 7.0.0-1020-oracle） |
| D7 | 审计链头哈希定期写 journald |
| D8 | CLI 用 cobra |
| D9 | 合并重复命令（bot→user --kind bot，列表合一），不留别名；apt 安装保留且仅管理员 |

文件：

- [cli.md](cli.md)：命令树、参数、退出码、输出
- [api.md](api.md)：线协议、操作表（角色）、错误码
- [schema.md](schema.md)：SQLite schema、journal 状态机
- [acceptance.md](acceptance.md)：威胁模型与验收场景清单（每条场景对应一个测试）
- [systemd-dbus.md](systemd-dbus.md)：D-Bus 接口清单（限 systemd 255 已有接口）
