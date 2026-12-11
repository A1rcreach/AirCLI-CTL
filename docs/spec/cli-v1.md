# CLI v1

一个二进制 `airctl`。除 `admin install|uninstall|rollback` 与隐藏的 `daemon`、`__privdrop` 外，所有命令都是**瘦客户端**：解析参数 → 发 API v1 请求 → 渲染结果。客户端不读写任何系统文件（`--recipe` 例外：读调用者自己能读的 JSON 配方，转成请求参数）。

全局参数：`--json`（机器可读输出，原样输出 API result）、`--socket PATH`（默认 `/run/airctl/api.sock`）。

退出码：0 成功；1 运行失败（AIR-INTERNAL、外部命令失败）；2 用法/校验错误（AIR-INVALID）；3 拒绝（AIR-DENIED）；4 不存在（AIR-NOTFOUND）；5 冲突（AIR-CONFLICT，含 CAS revision 过期）；6 守护进程不可用。

写命令一律需要 `--yes` 或交互确认（确认只是客户端交互，不进请求，不参与授权）。

## 命令树

```
airctl whoami                                   # 我是谁、角色
airctl status [--watch]                         # 托管服务 + live 状态 + 漂移；--watch 订阅事件流
airctl health                                   # 结构化计数（JSON）
airctl events [--since SEQ] [--follow]          # 单元状态变化、漂移、操作事件

airctl service create NAME --kind server|workspace|agents|container
                    --exec-start ARGV [--dir REL]... [--workdir REL]
                    [--env-path KEY=REL]... [--restart on-failure|always|no]
                    [--description TEXT] [--recipe FILE]
airctl service install|start|stop|restart|disable|uninstall NAME
airctl service delete NAME                      # 删记录（unit 未安装时），数据目录保留
airctl service list [--all]                     # 托管/登记服务；--all 附带全部 systemd service 单元及分类
airctl service status NAME
airctl service logs NAME [-n N]                 # 脱敏
airctl service unit NAME                        # unit 全文（仅管理员）
airctl service backup NAME                      # 以服务身份打包到 <root>/backups/NAME/
airctl service adopt UNIT --name NAME --kind K  # 收编外部 unit（仅管理员）
airctl service restore NAME                     # 还原收编前的原 unit（仅管理员）
airctl service register NAME --kind K --target PATH [--unit U] [--port P]... [--path P]... [--container C]... [--note T]   # 只登记不管理（仅管理员）；--port 进期望状态
airctl service set-desired NAME [--state running|stopped] [--enabled=BOOL] [--port P]... [--no-ports] [--depends-on X]... [--policy report|apply|auto]
                                                # 只改给出的字段；depends_on 只存不判定
airctl reconcile plan [NAME...]                 # 期望 vs 实际；管理员的输出带计划 ID
airctl reconcile apply PLAN-ID                  # 仅管理员；实际状态变了就拒绝
airctl service run-as approve NAME --user U --group G --reason TEXT    # 仅管理员
airctl service run-as revoke NAME
airctl service sandbox approve NAME --reason TEXT                      # NoNewPrivileges=no 例外，仅管理员
airctl service sandbox revoke NAME

airctl user create NAME [--kind human|bot]      # 仅管理员；bot 自动进 bots 组
airctl user list [--kind human|bot] [--group G]
airctl user show NAME
airctl user disable|enable|delete NAME          # 仅管理员
airctl user sudo grant|revoke NAME              # 仅管理员

airctl group create|delete NAME                 # 仅管理员
airctl group add-member|remove-member GROUP USER  # 仅管理员
airctl group list

airctl key list [USER]
airctl key add USER (--key "ssh-ed25519 …" | --key-file FILE) [--name N]   # 本人或管理员
airctl key disable|enable|revoke USER FINGERPRINT                         # 本人或管理员
airctl key rotate USER --old FINGERPRINT (--key … | --key-file FILE)      # 本人或管理员
airctl key generate USER [--name N]             # 仅管理员；私钥暂存在 root 状态目录
airctl key cleanup USER                         # 仅管理员；删除暂存私钥

airctl sshd show                                # 生效配置（白名单键）
airctl sshd set KEY VALUE                       # 仅管理员；白名单键；sshd -t 失败自动还原

airctl apt install PACKAGE                      # 仅管理员；以临时 systemd 单元运行

airctl audit list [--limit N]                   # 仅管理员
airctl audit verify                             # 仅管理员
airctl audit anchor                             # 仅管理员：立即把链头写 journald

airctl policy show                              # 仅管理员
airctl policy set-admin-groups G[,G…]           # 仅管理员


airctl admin install                            # 仅 uid 0，本地执行：建 ops、布局、装二进制与单元、启用 socket；也用于升级
airctl admin uninstall                          # 仅 uid 0：停用单元，保留数据
airctl admin rollback [--snapshot ID]           # 仅 uid 0：回到上一个 Go 发布物；首次安装之后回滚 = 卸载（数据保留）

airctl daemon                                   # 隐藏，由 systemd 启动
```

## 与 Python 版的差异（不保留别名，不导入旧数据）

| Python 版 | v1 |
|---|---|
| `bot add/list/show/remove/rotate/key-cleanup` | `user … --kind bot`、`key …` |
| `service list`、`service-list`、`systemd list`、`list` | `service list [--all]` |
| `user grant-sudo/revoke-sudo` | `user sudo grant/revoke` |
| `user rotate`、`ssh rotate` | `key rotate` |
| `ssh add/verify/disable/enable/revoke/list` | `key …`（verify 并入 `key list` 的 live 对照） |
| `ssh config` | `sshd show/set` |
| `audit`（未登记 unit 检查） | 并入 `status`（漂移）与 `service list --all` |
| `audit-log`、`events`、`alerts` | `audit list/verify`、`events` |
| `broker whoami/audit-verify` | `whoami`、`audit verify` |
| `add` | `service create` |
| `service set-run-as`、`set-no-new-privileges` | `service run-as …`、`service sandbox …` |
| `init`、`uninstall` | `admin install`、`admin uninstall` |

旧数据不提供导入命令，部署时按 `docs/operations/manual-migration.md` 手动迁移。

删除（不再提供）：`install --type binary`（任意 URL 下载执行，攻击面大于价值）、`migrate`、旧的 `plan`/`reconcile`（新的 `reconcile plan/apply` 见上，设计见 `ARCHITECTURE.md`）、`ssh export/migrate/adopt-all-users`、`config`。理由见 `docs/architecture/target-architecture.md` §1.3 D2/D4。
