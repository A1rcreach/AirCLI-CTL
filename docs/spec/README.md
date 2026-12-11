# airctl 规格

本目录是 Go 版 airctl 的规格，实现与验收测试都以它为准。上位文档是 `docs/architecture/architecture.md`（与本目录冲突时以它为准；本目录已在 P8 按它与现有代码重写，操作表与命令树由代码生成）。已定决定 D1–D9 如下：

| # | 决定 |
|---|---|
| D1 | Go 1.27.3 |
| D2 | 写用例全部在 root 守护进程 `airctld`（`airctl daemon`）执行 |
| D3 | 删除 `sudo -u ops` 跳转与 `ALL ALL=(ops) NOPASSWD: airctl`；客户端以调用者身份直连 socket，SO_PEERCRED 认人 |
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
