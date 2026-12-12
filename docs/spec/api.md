# API

本文件描述线协议、操作表与错误码。操作表由代码生成：线协议部分来自 `internal/api/ops.go` 的 `api.Ops`，类别与效果来自各模块的 op 表（`module.OpDef`）；`internal/app/wiring` 的 `TestAPIDocMatchesOps` 保证本表与代码一致（`AIRCTL_WRITE_DOC=1` 重新生成）。

## 传输

- Unix 流 socket（默认 `/run/airctl/api.sock`，`0666`），由 `airctl.socket` 激活，`airctl.service` 常驻（`Accept=no`，`Type=notify`）。
- 身份：守护进程对每条连接取 `SO_PEERCRED`（uid、gid、pid），再经账户端口推导用户名与组。请求里**没有**身份、根目录、确认字段。
- 帧：4 字节大端长度 + UTF-8 JSON；超限或非法 JSON 直接关闭连接并审计。
- 一条连接可发多条请求，串行处理；空闲 60 秒关闭；每个 uid 同时最多 16 条连接。

```json
// 请求
{"id":"c1","op":"service.install","params":{"name":"demo"}}
// 响应
{"id":"c1","ok":true,"result":{}}
{"id":"c1","ok":false,"error":{"code":"AIR-DENIED","message":"…"}}
// 流式（system.events follow=true）：多条 ok 响应带 "more":true，最后一条 "more":false
```

- `params` 按 Go 类型严格解码：未知字段、缺必填字段、类型不符 → `AIR-INVALID`。
- 请求没有协议版本字段；客户端与守护进程是同一个二进制的两端（`/usr/local/bin/airctl`）。

## 授权

唯一的授权入口是 `app/dispatch.Dispatcher`：每个 op 在所属模块的 op 表里恰好声明一条类别（`access.Class`）和一种效果（`module.Effect`）。启动时 `app/wiring` 校验：每个 API op 恰好一个定义、类别与效果合法、只有入 journal 的 op 可以声明恢复器（没有声明的在崩溃后回滚），不一致拒绝启动。

| 类别 | 判定 |
|---|---|
| `public-read` | 任何本地账户；结果按资源可见范围裁剪（自己的 / 公开的），admin 全部可见 |
| `admin-only` | 主体角色为内置 `admin`（本机 root 固定为 `admin`） |
| `self-or-admin` | 资源属主（未指定目标时即调用者）或 admin |
| `service-op` | admin，或调用者所在组有匹配的 group grant（选择器 + op 列表）；数据库首次创建时播种 ops 组对普通服务的 start/stop/restart/backup 与 `monitor.check`（`install.OpsGrant`） |
| `internal-only` | 只由守护进程自己的后台循环发出（如 `reconcile.correct`） |

写操作分两种：

- **写（journal）**（`module.Journaled`）：有外部副作用，经 journal（planned → prepared → applied → committed/rolled_back）执行，由 dispatcher 串行化，崩溃后由该 op 的 Recoverer 收尾。
- **本地写**（`module.Local`）：只改本模块自己的记账表（`monitor.scan`、`notify.read`/`unread`/`read_all`），审计但不入 journal、不占写锁。

## 操作表

<!-- ops:begin -->
| op | 类别 | 效果 | params |
|---|---|---|---|
| `apt.install` | admin-only | 写（journal） | `{package}` |
| `audit.anchor` | admin-only |  | `{}` |
| `audit.list` | admin-only |  | `{limit}` |
| `audit.verify` | admin-only |  | `{}` |
| `gateway.apply` | admin-only | 写（journal） | `{}` |
| `gateway.restart` | admin-only | 写（journal） | `{}` |
| `gateway.site.delete` | admin-only | 写（journal） | `{name}` |
| `gateway.site.list` | public-read |  | `{}` |
| `gateway.site.set` | admin-only | 写（journal） | `{site}` |
| `gateway.status` | public-read |  | `{}` |
| `group.add_member` | admin-only | 写（journal） | `{group, user}` |
| `group.create` | admin-only | 写（journal） | `{name}` |
| `group.delete` | admin-only | 写（journal） | `{name}` |
| `group.list` | public-read |  | `{}` |
| `group.remove_member` | admin-only | 写（journal） | `{group, user}` |
| `identity.account.bind` | admin-only | 本地写 | `{name, host}` |
| `identity.account.create` | admin-only | 本地写 | `{name, role, host, note}` |
| `identity.account.delete` | admin-only | 本地写 | `{name}` |
| `identity.account.disable` | admin-only | 本地写 | `{name}` |
| `identity.account.enable` | admin-only | 本地写 | `{name}` |
| `identity.account.list` | admin-only |  | `{}` |
| `identity.account.set_role` | admin-only | 本地写 | `{name, role}` |
| `identity.account.unbind` | admin-only | 本地写 | `{name}` |
| `identity.login` | public-read | 本地写 敏感 | `{user, password, totp}` |
| `identity.logout` | public-read | 本地写 敏感 | `{token}` |
| `identity.oidc.authorize` | public-read | 本地写 | `{client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method}` |
| `identity.oidc.client.create` | admin-only | 本地写 | `{id, sign_alg, redirect_uris, account, public, note}` |
| `identity.oidc.client.delete` | admin-only | 本地写 | `{name}` |
| `identity.oidc.client.list` | admin-only |  | `{}` |
| `identity.oidc.discovery` | public-read |  | `{}` |
| `identity.oidc.jwks` | public-read |  | `{}` |
| `identity.oidc.key.list` | admin-only |  | `{alg}` |
| `identity.oidc.key.rotate` | admin-only | 本地写 | `{alg}` |
| `identity.oidc.token` | public-read | 本地写 敏感 | `{grant_type, code, redirect_uri, code_verifier, client_id, client_secret, scope}` |
| `identity.passwd` | self-or-admin | 本地写 敏感 | `{user, password}` |
| `identity.totp.begin` | public-read | 本地写 | `{}` |
| `identity.totp.confirm` | public-read | 本地写 敏感 | `{code}` |
| `identity.totp.disable` | self-or-admin | 本地写 敏感 | `{user, code}` |
| `identity.whoami` | public-read |  | `{}` |
| `monitor.check` | service-op |  | `{name, window_seconds}` |
| `monitor.findings` | admin-only |  | `{open}` |
| `monitor.items` | admin-only |  | `{category}` |
| `monitor.scan` | admin-only | 本地写 | `{}` |
| `notify.count` | public-read |  | `{}` |
| `notify.list` | public-read |  | `{unread_only, topic, severity, before_id, limit}` |
| `notify.read` | self-or-admin | 本地写 | `{ids}` |
| `notify.read_all` | self-or-admin | 本地写 | `{}` |
| `notify.unread` | self-or-admin | 本地写 | `{ids}` |
| `plan.query` | admin-only |  | `{idempotency_key}` |
| `policy.explain` | public-read |  | `{subject, op, resource}` |
| `policy.grant` | admin-only | 写（journal） | `{group, ops, services, kinds, allow_privileged, note}` |
| `policy.revoke` | admin-only | 写（journal） | `{id}` |
| `policy.role.create` | admin-only | 写（journal） | `{name, note}` |
| `policy.role.delete` | admin-only | 写（journal） | `{name}` |
| `policy.show` | admin-only |  | `{}` |
| `reconcile.apply` | service-op | 写（journal） | `{plan_id}` |
| `reconcile.correct` | internal-only | 写（journal） | `{name, actions}` |
| `reconcile.plan` | public-read |  | `{services}` |
| `reconcile.status` | public-read |  | `{services}` |
| `secret.delete` | admin-only | 写（journal） | `{name}` |
| `secret.list` | admin-only |  | `{}` |
| `secret.prune` | admin-only | 写（journal） | `{name}` |
| `secret.rotate` | admin-only | 写（journal） 敏感 | `{name, value, note}` |
| `secret.set` | admin-only | 写（journal） 敏感 | `{name, value, note}` |
| `secret.show` | admin-only |  | `{name}` |
| `service.adopt` | admin-only | 写（journal） | `{unit, name, kind}` |
| `service.backup` | service-op | 写（journal） | `{name}` |
| `service.builtin.list` | public-read |  | `{}` |
| `service.create` | service-op | 写（journal） | `{name, kind, description, backend, run, exec, unit, credentials, monitor, desired, depends_on}` |
| `service.delete` | service-op | 写（journal） | `{name}` |
| `service.disable` | service-op | 写（journal） | `{name}` |
| `service.enable` | service-op | 写（journal） | `{name}` |
| `service.install` | service-op | 写（journal） | `{name}` |
| `service.list` | public-read |  | `{all}` |
| `service.logs` | public-read |  | `{name, lines}` |
| `service.register` | admin-only | 写（journal） | `{name, kind, backend, unit, run, ports, paths, containers, external_deps, note}` |
| `service.restart` | service-op | 写（journal） | `{name}` |
| `service.run_as.approve` | admin-only | 写（journal） | `{name, user, group, reason}` |
| `service.run_as.revoke` | admin-only | 写（journal） | `{name}` |
| `service.sandbox.approve` | admin-only | 写（journal） | `{name, reason}` |
| `service.sandbox.revoke` | admin-only | 写（journal） | `{name}` |
| `service.set_desired` | service-op | 写（journal） | `{name, desired}` |
| `service.show` | public-read |  | `{name}` |
| `service.start` | service-op | 写（journal） | `{name}` |
| `service.status` | public-read |  | `{name}` |
| `service.stop` | service-op | 写（journal） | `{name}` |
| `service.uninstall` | service-op | 写（journal） | `{name}` |
| `service.unit` | admin-only |  | `{name}` |
| `service.update` | service-op | 写（journal） | `{spec, revision}` |
| `sshd.set` | admin-only | 写（journal） | `{key, value}` |
| `sshd.show` | public-read |  | `{}` |
| `sshkey.add` | self-or-admin | 写（journal） | `{user, public_key, name}` |
| `sshkey.cleanup` | admin-only | 写（journal） | `{user}` |
| `sshkey.disable` | self-or-admin | 写（journal） | `{user, fingerprint}` |
| `sshkey.enable` | self-or-admin | 写（journal） | `{user, fingerprint}` |
| `sshkey.generate` | admin-only | 写（journal） | `{user, name}` |
| `sshkey.list` | self-or-admin |  | `{user}` |
| `sshkey.revoke` | self-or-admin | 写（journal） | `{user, fingerprint}` |
| `sshkey.rotate` | self-or-admin | 写（journal） | `{user, old_fingerprint, public_key}` |
| `system.ctl.restart` | admin-only | 写（journal） | `{}` |
| `system.events` | public-read | 流式 | `{since, limit, follow}` |
| `system.health` | public-read |  | `{}` |
| `system.link.rotate` | admin-only | 写（journal） | `{link}` |
| `system.link.status` | admin-only |  | `{link}` |
| `system.settings.set` | admin-only | 本地写 | `{key, value}` |
| `system.settings.show` | admin-only |  | `{}` |
| `system.status` | public-read |  | `{}` |
| `user.create` | admin-only | 写（journal） | `{name, kind}` |
| `user.delete` | admin-only | 写（journal） | `{name}` |
| `user.disable` | admin-only | 写（journal） | `{name}` |
| `user.enable` | admin-only | 写（journal） | `{name}` |
| `user.list` | public-read |  | `{kind, group}` |
| `user.show` | public-read |  | `{name}` |
| `user.sudo.grant` | admin-only | 写（journal） | `{name}` |
| `user.sudo.revoke` | admin-only | 写（journal） | `{name}` |
<!-- ops:end -->

敏感参数（`secret.set`/`secret.rotate` 的值）实现 `Redactor`，只有脱敏后的形式会被哈希、记日志或写入 journal。

## 错误码

| code | 含义 | 退出码 |
|---|---|---|
| `AIR-INVALID` | 帧/参数/校验错误、未知操作 | 2 |
| `AIR-DENIED` | 授权拒绝 | 3 |
| `AIR-UNSAFE` | 路径/符号链接/封死检查失败、特权身份 | 3 |
| `AIR-NOTFOUND` | 对象不存在 | 4 |
| `AIR-CONFLICT` | 已存在、revision 过期、状态不允许 | 5 |
| `AIR-UNIT` | systemd job 失败（附 job result） | 1 |
| `AIR-EXEC` | 外部命令失败 | 1 |
| `AIR-UNSUPPORTED` | 后端不支持该动作（如 nohup 后端只观测） | 1 |
| `AIR-INTERNAL` | 其他 | 1 |

守护进程不可用时 CLI 退出码为 6。每个请求（包括解析失败、拒绝）都写一条审计。
