# API v1

## 传输

- Unix 流 socket `/run/airctl/api.sock`，`0666`，由 `airctl.socket` 激活，`airctl.service` 常驻（`Accept=no`）。
- 身份：守护进程对每条连接取 `SO_PEERCRED`（uid、gid、pid），再从 `/etc/passwd`、`/etc/group` 推导用户名和组。请求里**没有**任何身份、根目录、确认字段。
- 帧：4 字节大端长度 + UTF-8 JSON，单帧上限 4 MiB；超限或非法 JSON 直接关闭连接（并审计 `AIR-INVALID`）。
- 一条连接可发多条请求，串行处理；空闲 60 秒关闭；每个 uid 同时最多 16 条连接。

```json
// 请求
{"v":1,"id":"c1","op":"service.install","params":{"name":"demo"}}
// 响应
{"id":"c1","ok":true,"result":{...}}
{"id":"c1","ok":false,"error":{"code":"AIR-DENIED","message":"…"}}
// 流式（events.follow / status.watch）：多条 ok 响应带 "more":true，最后一条 "more":false
```

- `params` 用 Go 类型严格解码：未知字段、缺必填字段、类型不符 → `AIR-INVALID`。
- `v` 不是 1 → `AIR-INVALID`。

## 角色

| 角色 | 判定 |
|---|---|
| admin | uid 0，或用户在 `policy.admin_users`，或属于 `policy.admin_groups`（默认 `["sudo"]`） |
| self | 请求的目标用户 = 调用者（仅 key.* 用） |
| anyone | 任何本地账户（包括 ops） |

默认拒绝：操作表里没有的 op → `AIR-INVALID`（未知操作），表里每个 op 恰好一条规则。守护进程启动时校验"操作表 = handler 表 = 规则表"，不一致拒绝启动。

## 操作表

| op | 角色 | params | 说明 |
|---|---|---|---|
| `system.whoami` | anyone | `{}` | 返回 uid、user、groups、role |
| `system.health` | anyone | `{}` | 计数：操作、失败、未完成、漂移、审计链状态 |
| `status.get` | anyone | `{}` | 服务 + live + 漂移字段名 + 监听端口 |
| `events.list` | anyone | `{since, limit, follow}` | follow=true 时流式 |
| `service.create` | anyone | spec 字段 | 只建记录与目录（目录 root:ops 2770） |
| `service.delete` | anyone* | `{name}` | unit 未安装才允许 |
| `service.install` | anyone* | `{name}` | 渲染 unit → 写 → Reload → Enable → Start → 核对 |
| `service.start` `stop` `restart` | anyone* | `{name}` | 经 D-Bus，等 job 结果 |
| `service.disable` | anyone* | `{name}` | DisableUnitFiles |
| `service.uninstall` | anyone* | `{name}` | 停止、禁用、删 unit，记录保留 |
| `service.list` | anyone | `{all}` | |
| `service.status` | anyone | `{name}` | |
| `service.logs` | anyone | `{name, lines}` | journalctl JSON，脱敏 |
| `service.unit` | admin | `{name}` | 全文 |
| `service.backup` | anyone* | `{name}` | 以服务运行身份降权打包 |
| `service.adopt` | admin | `{unit, name, kind}` | 备份原 unit（sha256 入库）后改为托管 |
| `service.restore` | admin | `{name}` | 只从库里登记的备份恢复，核对 sha256 |
| `service.register` | admin | `{name, kind, target, unit, ports, paths, containers, note}` | 只登记；`ports` 写入期望状态（只报告） |
| `service.set_desired` | anyone* | `{name, desired:{state, enabled, ports, depends_on, policy}}` | 改期望状态；`auto` 只允许普通 ops 服务，登记服务只能 `report` |
| `reconcile.plan` | anyone | `{services}` | 只读；返回 `{id, digest, created_at, expires_at, services:[{name, unit, origin, policy, drift:[{field, expected, actual, action, risk, permit, blocked}]}], drifted, executable}`；只有管理员的计划有 `id` |
| `reconcile.apply` | admin | `{plan_id}` | 计划单次使用、15 分钟过期；实际状态指纹变了 → `AIR-CONFLICT`；只执行 `permit` 为 apply/auto 且未 blocked 的动作；返回 `{plan_id, applied:[{service, op_id, actions}], message}` |
| `service.approve_run_as` | admin | `{name, user, group, reason}` | 绑定当前 spec 摘要 |
| `service.revoke_run_as` | admin | `{name}` | |
| `service.approve_sandbox` | admin | `{name, reason}` | |
| `service.revoke_sandbox` | admin | `{name}` | |
| `user.create` | admin | `{name, kind}` | |
| `user.delete` `disable` `enable` | admin | `{name}` | |
| `user.list` | anyone | `{kind, group}` | |
| `user.show` | anyone | `{name}` | |
| `user.grant_sudo` `revoke_sudo` | admin | `{name}` | |
| `group.create` `delete` | admin | `{name}` | 只能删 airctl 建的组 |
| `group.add_member` `remove_member` | admin | `{group, user}` | 只能改 airctl 建的组；特权组永拒 |
| `group.list` | anyone | `{}` | |
| `key.list` | anyone | `{user}` | live 指纹 + 库内状态 |
| `key.add` | self/admin | `{user, public_key, name}` | |
| `key.disable` `enable` `revoke` | self/admin | `{user, fingerprint}` | 只改 airctl 加的密钥；最后一把 active 保护 |
| `key.rotate` | self/admin | `{user, old_fingerprint, public_key}` | 先加后撤 |
| `key.generate` | admin | `{user, name}` | |
| `key.cleanup` | admin | `{user}` | |
| `sshd.show` | anyone | `{}` | |
| `sshd.set` | admin | `{key, value}` | |
| `apt.install` | admin | `{package}` | |
| `audit.list` | admin | `{limit}` | |
| `audit.verify` | admin | `{}` | |
| `audit.anchor` | admin | `{}` | |
| `policy.show` | admin | `{}` | |
| `policy.set_admin_groups` | admin | `{groups}` | |

`anyone*`：服务运行身份是默认的 ops，且没有沙箱例外时 anyone；带运行身份例外或沙箱例外、或 origin=external/adopted 的服务只允许 admin。这条规则在用例里按**库里的记录**判定，不看请求。

## 错误码

| code | 含义 | 退出码 |
|---|---|---|
| `AIR-INVALID` | 帧/参数/校验错误、未知操作 | 2 |
| `AIR-DENIED` | 授权拒绝 | 3 |
| `AIR-NOTFOUND` | 对象不存在 | 4 |
| `AIR-CONFLICT` | 已存在、revision 过期、状态不允许 | 5 |
| `AIR-UNSAFE` | 路径/符号链接/封死检查失败、特权身份 | 3 |
| `AIR-UNIT` | systemd job 失败（附 job result） | 1 |
| `AIR-EXEC` | 外部命令失败 | 1 |
| `AIR-INTERNAL` | 其他 | 1 |

每个请求（包括解析失败、拒绝）都写一条审计。
