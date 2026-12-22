# 自有 systemd unit

本文记录当前代码事实：`config.json` 的 `units` 段是期望名；`<root>/.airctl/etc/installed.json` 是上一次成功 `admin install` 真正放到机器上的已落地名。默认名保持：

| 角色 | 配置键 | 默认名 |
|---|---|---|
| 控制服务 | `units.control` | `airctl.service` |
| 主机代理 | `units.agent` | `airctld.service` |
| 主机代理 socket | `units.agent_socket` | `airctld.socket` |
| 网关 HTTP socket | `units.gateway_http` | `airctl-http.socket` |
| 网关 HTTPS socket | `units.gateway_https` | `airctl-https.socket` |

`units` 整段可省略，也可只写要改的键。空的 `control`、`agent`、`gateway_http`、`gateway_https` 取上表默认值。`units.agent_socket` 不预填：空值在解析时按已补全的 `units.agent` 去掉 `.service` 再加 `.socket` 推导；声明了就用配置值。默认的 `airctld.service` 因此得到 `airctld.socket`。五个自有名必须两两不同，也不得等于 `ssh_unit`、`runtimes.docker.engine_unit` 或 `runtimes.docker.socket_unit`。

没有 `config.json` 时，`admin install` 使用同一套默认并补全 `units`；安装成功后写回的配置含解析后的 `units`，并写下 `installed.json`。`installed.json` 与 `config.json` 一样是 root:root 0600，只由成功的 install 写入，uninstall 删除，rollback 随快照还原。没有 `web` 段时，配置里仍可有默认的 `units.control`，但安装不写、不启动控制服务 unit，已落地记录也不含控制服务；`airctl system config show` 的 `control_unit` 仍为空。有 `web` 段时，控制服务 unit 名取解析后的 `units.control`；线协议和 `system config show` 继续使用字段名 `control_unit`。无 `web.gateway_listen` 时，已落地记录不含两个网关 socket。

改自有 unit 名：改 `config.json` 的 `units`，再执行 `admin install`。install 比较已落地记录与这次期望名，停用并删除上次落地、这次不再需要的 unit 与 drop-in，再写入期望 unit。不扫描运行中的 unit 列表，不扫 `unit_dir` 猜测旧名，也不保留旧名别名。没有 `installed.json` 时，已落地集合视为空：首次安装，或本记录写下之前的机器；名字未改的升级仍按期望名写同一组文件。

`airctl daemon` 在存在 `installed.json` 时按已落地名保护 unit、定位 drop-in。期望 `units` 与已落地记录不一致则拒绝启动，须先执行 `admin install`。只改 `log.level` 这类与 unit 名无关的字段，仍可只重启 daemon。没有 `installed.json` 时，daemon 仍按 `config.json` 启动。

`admin uninstall` 拆除已落地集合；没有记录时仍按当前期望名拆除。成功后删除 `installed.json`。配置、数据和快照保留。

`units` 与路径字段 `socket` 不是一回事。`socket` 是 Unix 套接字路径，默认 `/run/airctl/api.sock`。主机代理 socket unit 的 `ListenStream=` 写这个路径，`Service=` 写解析后的 `units.agent`。

不要改的同名概念：

- CLI 命令 `airctl service` 管理的是登记的服务，不是控制服务 unit。
- Docker 标签 `airctl.service` 是容器上的服务名标签，不是 systemd unit 名。

本版本只认 `units`。带 `web.control_unit` 的配置会被拒绝；`airctl daemon`、`admin install`、`admin uninstall`、`admin rollback` 都读这份配置。已装机器上的 unit 文件名可以继续用当前默认名。
