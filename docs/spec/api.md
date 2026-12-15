# API

本文件描述线协议、操作表与错误码。操作表由代码生成：线协议部分来自 `internal/api/ops.go` 的 `api.Ops`，类别与效果来自各模块的 op 表（`module.OpDef`）；`internal/app/wiring` 的 `TestAPIDocMatchesOps` 保证本表与代码一致（`AIRCTL_WRITE_DOC=1` 重新生成）。

## 传输

- 守护进程：Unix 流 socket（默认 `/run/airctl/api.sock`，`0660 root:<CTL 服务账号的主组>`；组在安装时按 `web.delegate_user` 的 gid 解析，账号不存在则安装失败），由 `airctld.socket` 激活，`airctld.service` 常驻（`Accept=no`，`Type=notify`）。只有 root（机器侧请求）与 CTL 服务能连，其他用户得到 EACCES。
- CTL 服务：`/run/airctl-ctl/ctl.sock`（`0666`，按对端 uid 识别账号）。CLI 默认连它；root 的守护进程操作（非 `identity.`/`policy.`/`audit.authz.`/`notify.`/`setting.`/`system.config.`）直连 api.sock。守护进程连不上时 CTL 返回 `AIR-UNAVAILABLE`（HTTP 503）。
- 远程 CLI 入口在 CTL 服务（`remote_cli` 段：监听地址、入口证书包 `root:<CTL 组> 0640`、会话有效期；准入是双向 TLS）。
- 身份：两个进程都对每条连接取 `SO_PEERCRED`（uid、gid、pid）。CTL 服务按 uid 认出账号；守护进程只认本机 root 与 CTL 服务（链路），账号请求的身份与授权结果由 CTL 带来（`acting`）。请求里**没有**身份、根目录、确认字段。
- 帧：4 字节大端长度 + UTF-8 JSON；超限或非法 JSON 直接关闭连接并审计。
- 一条连接可发多条请求，串行处理；空闲 60 秒关闭；对端挂断时，进行中的读（如 events.fetch 的长等待、流）立即结束并让出连接名额，写照常做完；每个 uid 同时最多 16 条连接。

```json
// 请求
{"id":"c1","op":"service.install","params":{"name":"demo"}}
// 响应
{"id":"c1","ok":true,"result":{}}
{"id":"c1","ok":false,"error":{"code":"AIR-DENIED","message":"…"}}
// 流式（system.events follow=true）：多条 ok 响应带 "more":true，最后一条 "more":false
```

- CTL 服务的成功响应带 `"authz_revision"`：读和流式消息是授权判断所用的授权版本号，写是处理完成后的版本号（不旧于这次写自己的变更）；错误响应和守护进程自己的响应不带。流在调用方失去权限后以 `AIR-DENIED` 结束。
- HTTP 入口（`/api/...`）的每个应答，成功或错误，都是信封 `{"result": …, "authz_revision": n}` 或 `{"error": {"code", "message", "request_id"}, "authz_revision": n}`（`code` 是稳定的错误码 `AIR-*`，客户端按它分支，`message` 只给人看、不带代码前缀；内部错误的 message 不含细节）；`n` 是应答时的当前授权版本号（读不到为 0），客户端见它增长就重新取 `policy.capabilities`。令牌无效（过期、登出、会话被撤销）一律 401。
- 推送：`GET /api/events` 是合并事件流（`system.events` follow，与 `airctl events --follow` 同一条流、同样授权与审计）的 server-sent events：每个事件一条消息，`id` 为事件 seq、`data` 为 `api.Event` 的 JSON；EventSource 不能带头，契约指纹放查询参数 `?contract=`；断线重连带 `Last-Event-ID`（或 `?since=`）从该 seq 之后续传（最多 1000 条，丢得更多的页面自行重读），不带则从下一个新事件开始；空闲时每 25 秒一行注释保活；流打开之前的拒绝照常回 JSON 信封。服务的运行态变化是事件 `service.phase_changed`（data `{"phase","previous"}`），漂移是 `reconcile.drift`/`reconcile.converged`。
- `/api/` 之外的 GET/HEAD 是网页控制台本身（`modules.md` §7.10）：存在的产物文件照原样提供，浏览器要页面的路径得到 `index.html`，其余 404。
- 契约：`GET /api/contract`（无需登录）应答 `{"fingerprint", "contract"}`（信封的 `authz_revision` 固定为 0），按指纹可缓存：`ETag` 就是带引号的指纹、`Cache-Control: no-cache`，带 `If-None-Match` 且相同时 304、无正文（浏览器默认的 fetch 就会自己复用缓存）；`contract` 是 `tools/apigen` 从代码生成的 `internal/contract/contract.json`（全部 op 的类别、效果、确认档、资源、是否流式/敏感、参数与结果结构，错误码、原因词、设置项），`fingerprint` 是它的 sha256（十六进制；内容哈希，不是版本号）。已登录账号经网页的每个请求（会话 cookie）必须带头 `X-AirCreach-Contract: <指纹>`，缺少或不同 → 409 `AIR-CONTRACT`（专用错误码，在解析参数之前判定，审计为 `invalid`）；登录、登出、OIDC 端点与 Bearer 令牌、CLI 不带。每个 op 的结果必须是操作表声明的结果类型（流式 op 的每条消息同样），不符是 `AIR-INTERNAL`。
- 可预览的写（`policy.role.edit/reset/rollback`、`identity.account.role.add/remove`）接受 `"dry_run": true`：照常检查，返回同样的结果（`dry_run: true`），但什么都不写，审计 result 的 outcome 为 `dry-run`。`policy.explain` 的 `decision` 带 `reason_code`（固定词）、`roles`（所持角色版本）与 `authz_revision`；`audit.authz.list` 的记录同样带这三项。结果里的 `change` 是 `{added, removed, admin, accounts}`：`added`/`removed` 是按选择器分组的规则，`accounts` 是受影响的账号数。

- `params` 按 Go 类型严格解码：未知字段、缺必填字段、类型不符 → `AIR-INVALID`。
- 请求没有协议版本字段；客户端与守护进程是同一个二进制的两端（`/usr/local/bin/airctl`）。

## 授权

账号请求的授权只在 CTL 服务（`control/app/authz`，由 `control/app/dispatch` 调用一次）；守护进程的 `app/dispatch.Decide` 只认本机 root 与 CTL 链路（账号请求用 CTL 带来的 `acting.grant`）。每个 op 在所属模块的 op 表里恰好声明一条类别（`access.Class`）和一种效果（`module.Effect`）。启动时 `app/wiring` 校验：每个 API op 恰好一个定义、类别与效果合法、只有入 journal 的 op 可以声明恢复器（没有声明的在崩溃后回滚），不一致拒绝启动。

| 类别 | 判定 |
|---|---|
| `entry` | 入口在认出账号之前的表单（登录、登出、OIDC 发现/JWKS/令牌端点），匿名也可以 |
| `self` | 只作用于调用者自己的操作；任何已登录账号都可以（包括没有角色的账号），永远不能放进角色 |
| `public-read` | 持有任一角色的账号；结果按资源可见范围裁剪（自己的 / 公开的），admin 全部可见 |
| `admin-only` | 主体的角色里有内置 `admin`（本机 root 固定为 `admin`） |
| `self-or-admin` | 资源属主（未指定目标时即调用者）或 admin |
| `service-op` | admin，或调用者任一自定义角色有匹配的权限（选择器 + op 列表，多个角色取并集）；不预置任何自定义角色 |
| `link-only` | 只由 CTL 服务经链路发出，从不代账号 |

写操作分两种：

- **写（journal）**（`module.Journaled`）：有外部副作用，经 journal（planned → prepared → applied → committed/rolled_back）执行，由 dispatcher 串行化，崩溃后由该 op 的 Recoverer 收尾。
- **本地写**（`module.Local`）：只改本模块自己的记账表（`monitor.scan`、`notify.read`/`unread`/`read_all`），审计但不入 journal、不占写锁。

## 操作表

### 守护进程操作（api.sock；业务请求经 CTL 服务转发）

<!-- ops:begin -->
| op | 类别 | 效果 | params |
|---|---|---|---|
| `apt.install` | admin-only | 写（journal） | `{package}` |
| `audit.exec.flush` | admin-only |  | `{}` |
| `audit.exec.list` | admin-only |  | `{kind, subject, op, outcome, target, via, request_id, since, until, cursor, limit}` |
| `audit.exec.verify` | admin-only |  | `{}` |
| `events.ack` | link-only | 本地写 | `{through}` |
| `events.fetch` | link-only |  | `{since, limit, wait_ms}` |
| `ext.start` | link-only | 写（journal） | `{runtime, name, service, params, credential}` |
| `monitor.check` | service-op |  | `{name, window_seconds}` |
| `monitor.items` | admin-only |  | `{category}` |
| `monitor.scan` | admin-only | 本地写 | `{}` |
| `plan.apply` | link-only | 写（journal） 敏感 | `{request_id, idempotency_key, subject, target, revision, steps}` |
| `plan.query` | admin-only |  | `{idempotency_key}` |
| `state.accounts` | link-only |  | `{}` |
| `state.authkeys` | link-only |  | `{user}` |
| `state.candidates` | link-only |  | `{}` |
| `state.docker.inventory` | link-only |  | `{}` |
| `state.ext` | link-only |  | `{runtime, name, service, params, credential}` |
| `state.ext.task` | link-only |  | `{op_id}` |
| `state.host` | link-only |  | `{}` |
| `state.logs` | link-only |  | `{service, tail, since, cursor}` |
| `state.object` | link-only |  | `{ref}` |
| `state.owned` | link-only |  | `{}` |
| `state.process` | link-only |  | `{process, env}` |
| `state.runtimes` | link-only |  | `{}` |
| `state.service` | link-only |  | `{names, artifacts}` |
| `state.sshd` | link-only |  | `{}` |
| `state.stats` | link-only |  | `{service}` |
| `state.units` | link-only |  | `{units}` |
| `system.cert.keygen` | link-only |  | `{name, domains}` |
| `system.cert.place` | link-only | 写（journal） | `{target, chain, key}` |
| `system.cert.prune` | link-only | 写（journal） | `{keep}` |
| `system.ctl.rekey` | admin-only | 写（journal） | `{}` |
| `system.ctl.rekey.promote` | link-only | 写（journal） | `{}` |
| `system.ctl.restart` | admin-only | 写（journal） | `{}` |
| `system.daemon.settings` | admin-only |  | `{}` |
| `system.health` | public-read |  | `{}` |
| `system.link.certs` | link-only |  | `{}` |
| `system.remote.verify` | link-only |  | `{serial, common_name}` |
<!-- ops:end -->

另有两个守护进程内部操作只对 CTL 服务链路开放、不进上表：`access.describe`（返回某个守护进程操作的类别与资源，供 CTL 授权）、`access.classes`（列出全部守护进程操作的类别，供 CTL 校验策略授权）。

### 控制面操作（ctl.sock，CTL 服务自己执行）

身份、策略、通知收件箱和设置归控制面（`api.Op.Control`：前缀 `identity.`、`policy.`、`notify.`、`setting.` 和 `system.config.`）。效果“写”是 ctl.db 内的事务写，不经守护进程 journal；效果“自助”只写调用者自己的数据（自己的设置、通知已读），不要确认，只读模式也放行。

<!-- ctl-ops:begin -->
| op | 类别 | 效果 | params |
|---|---|---|---|
| `audit.authz.list` | admin-only |  | `{kind, subject, op, outcome, target, via, request_id, since, until, cursor, limit}` |
| `audit.authz.verify` | admin-only |  | `{}` |
| `cert.acme` | admin-only | 写 | `{name, domains}` |
| `cert.delete` | admin-only | 写 | `{name}` |
| `cert.import` | admin-only | 写 敏感 | `{name, chain, key}` |
| `cert.link.list` | admin-only |  | `{}` |
| `cert.link.revoke` | admin-only | 写 | `{link, serial, reason}` |
| `cert.list` | public-read |  | `{}` |
| `cert.remote.issue` | admin-only | 写 | `{name, csr}` |
| `cert.remote.list` | admin-only |  | `{}` |
| `cert.remote.revoke` | admin-only | 写 | `{name, reason}` |
| `cert.renew` | link-only | 写 | `{name}` |
| `cert.show` | public-read |  | `{name}` |
| `gateway.apply` | admin-only | 写 | `{}` |
| `gateway.site.delete` | admin-only | 写 | `{name}` |
| `gateway.site.list` | public-read |  | `{}` |
| `gateway.site.set` | admin-only | 写 | `{site}` |
| `gateway.status` | public-read |  | `{}` |
| `group.add_member` | admin-only | 写 | `{group, user}` |
| `group.create` | admin-only | 写 | `{name}` |
| `group.delete` | admin-only | 写 | `{name}` |
| `group.list` | public-read |  | `{}` |
| `group.remove_member` | admin-only | 写 | `{group, user}` |
| `identity.account.bind` | admin-only | 写 | `{name, host}` |
| `identity.account.create` | admin-only | 写 | `{name, roles, host, note}` |
| `identity.account.delete` | admin-only | 写 | `{name}` |
| `identity.account.disable` | admin-only | 写 | `{name}` |
| `identity.account.enable` | admin-only | 写 | `{name}` |
| `identity.account.list` | admin-only |  | `{}` |
| `identity.account.role.add` | admin-only | 写 | `{name, role, dry_run}` |
| `identity.account.role.remove` | admin-only | 写 | `{name, role, dry_run}` |
| `identity.account.unbind` | admin-only | 写 | `{name}` |
| `identity.login` | entry | 写 敏感 | `{user, password, totp}` |
| `identity.logout` | entry | 写 敏感 | `{token}` |
| `identity.oidc.authorize` | self | 写 | `{client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method}` |
| `identity.oidc.client.create` | admin-only | 写 | `{id, sign_alg, redirect_uris, account, public, note}` |
| `identity.oidc.client.delete` | admin-only | 写 | `{name}` |
| `identity.oidc.client.list` | admin-only |  | `{}` |
| `identity.oidc.discovery` | entry |  | `{}` |
| `identity.oidc.jwks` | entry |  | `{}` |
| `identity.oidc.key.list` | admin-only |  | `{alg}` |
| `identity.oidc.key.rotate` | admin-only | 写 | `{alg}` |
| `identity.oidc.token` | entry | 写 敏感 | `{grant_type, code, redirect_uri, code_verifier, client_id, client_secret, scope}` |
| `identity.passwd` | self-or-admin | 写 敏感 | `{user, password}` |
| `identity.session.list` | self-or-admin |  | `{user}` |
| `identity.session.revoke` | self-or-admin | 写 | `{id}` |
| `identity.session.revoke_all` | admin-only | 写 | `{user}` |
| `identity.totp.begin` | self | 写 | `{}` |
| `identity.totp.confirm` | self | 写 敏感 | `{code}` |
| `identity.totp.disable` | self-or-admin | 写 敏感 | `{user, code}` |
| `identity.whoami` | self |  | `{}` |
| `monitor.findings` | admin-only |  | `{open}` |
| `notify.count` | self |  | `{}` |
| `notify.list` | self |  | `{unread_only, topic, severity, before_id, limit}` |
| `notify.read` | self-or-admin | 自助 | `{ids}` |
| `notify.read_all` | self-or-admin | 自助 | `{}` |
| `notify.unread` | self-or-admin | 自助 | `{ids}` |
| `policy.capabilities` | self |  | `{}` |
| `policy.check` | self |  | `{items}` |
| `policy.explain` | self |  | `{subject, op, resource}` |
| `policy.factory.dismiss` | admin-only | 写 | `{digest}` |
| `policy.factory.show` | admin-only |  | `{}` |
| `policy.role.create` | admin-only | 写 | `{name, note, rules}` |
| `policy.role.delete` | admin-only | 写 | `{name}` |
| `policy.role.edit` | admin-only | 写 | `{name, expect_version, rules, dry_run}` |
| `policy.role.history` | admin-only |  | `{name}` |
| `policy.role.reset` | admin-only | 写 | `{name, expect_version, dry_run}` |
| `policy.role.rollback` | admin-only | 写 | `{name, to, expect_version, dry_run}` |
| `policy.role.show` | admin-only |  | `{name}` |
| `policy.show` | admin-only |  | `{}` |
| `reconcile.apply` | service-op | 写 | `{plan_id}` |
| `reconcile.correct` | link-only | 写 | `{service, actions}` |
| `reconcile.plan` | public-read |  | `{services}` |
| `reconcile.status` | public-read |  | `{services}` |
| `runtime.docker.inventory` | admin-only |  | `{}` |
| `runtime.ext.docker.df` | admin-only |  | `{}` |
| `runtime.ext.docker.image.prune` | admin-only | 写 | `{}` |
| `runtime.ext.docker.image.pull` | admin-only | 写 | `{image, auth}` |
| `runtime.ext.docker.image.remove` | admin-only | 写 | `{image, force}` |
| `runtime.ext.docker.image.tag` | admin-only | 写 | `{image, tag}` |
| `runtime.ext.task` | admin-only |  | `{op_id}` |
| `runtime.list` | public-read |  | `{}` |
| `runtime.start` | admin-only | 写 | `{runtime}` |
| `secret.delete` | admin-only | 写 | `{name}` |
| `secret.list` | admin-only |  | `{}` |
| `secret.prune` | admin-only | 写 | `{name}` |
| `secret.rotate` | admin-only | 写 敏感 | `{name, value, note}` |
| `secret.set` | admin-only | 写 敏感 | `{name, value, note}` |
| `secret.show` | admin-only |  | `{name}` |
| `service.adopt` | admin-only | 写 | `{source, ref, process, env, name, kind, dry_run, preview}` |
| `service.backup` | service-op | 写 | `{name}` |
| `service.builtin.list` | public-read |  | `{}` |
| `service.candidates` | admin-only |  | `{}` |
| `service.create` | service-op | 写 | `{name, kind, description, runtime, monitor, desired, depends_on}` |
| `service.delete` | service-op | 写 | `{name}` |
| `service.disable` | service-op | 写 | `{name}` |
| `service.enable` | service-op | 写 | `{name}` |
| `service.export` | public-read |  | `{name}` |
| `service.ext.docker.kill` | service-op | 写 | `{name, signal}` |
| `service.ext.docker.logs.clear` | service-op | 写 | `{name}` |
| `service.ext.docker.logs.export` | public-read |  | `{name}` |
| `service.ext.docker.pause` | service-op | 写 | `{name}` |
| `service.ext.docker.purge` | admin-only | 写 | `{name, force}` |
| `service.ext.docker.recreate` | service-op | 写 | `{name, image}` |
| `service.ext.docker.remove` | service-op | 写 | `{name, force}` |
| `service.ext.docker.top` | public-read |  | `{name}` |
| `service.ext.docker.unpause` | service-op | 写 | `{name}` |
| `service.ext.kube.history` | public-read |  | `{name}` |
| `service.ext.kube.hpa` | public-read |  | `{name}` |
| `service.ext.kube.pods` | public-read |  | `{name}` |
| `service.ext.kube.related` | public-read |  | `{name}` |
| `service.ext.kube.rollout.undo` | admin-only | 写 | `{name, revision}` |
| `service.ext.kube.scale` | service-op | 写 | `{name, replicas}` |
| `service.install` | service-op | 写 | `{name}` |
| `service.list` | public-read |  | `{}` |
| `service.logs` | public-read |  | `{name, tail, since, cursor}` |
| `service.redeliver` | link-only | 写 | `{service, secret}` |
| `service.register` | admin-only | 写 | `{name, kind, ref, run, ports, paths, external_deps, note}` |
| `service.reload` | service-op | 写 | `{name}` |
| `service.restart` | service-op | 写 | `{name}` |
| `service.run_as.approve` | admin-only | 写 | `{name, user, group, reason}` |
| `service.run_as.revoke` | admin-only | 写 | `{name}` |
| `service.sandbox.approve` | admin-only | 写 | `{name, reason}` |
| `service.sandbox.revoke` | admin-only | 写 | `{name}` |
| `service.set_desired` | service-op | 写 | `{name, desired}` |
| `service.show` | public-read |  | `{name}` |
| `service.start` | service-op | 写 | `{name}` |
| `service.stats` | public-read |  | `{name}` |
| `service.status` | public-read |  | `{name}` |
| `service.stop` | service-op | 写 | `{name}` |
| `service.uninstall` | service-op | 写 | `{name, restart}` |
| `service.unit` | admin-only |  | `{name}` |
| `service.update` | service-op | 写 | `{spec, revision}` |
| `setting.catalog` | self |  | `{digest}` |
| `setting.policy.clear` | admin-only | 写 | `{key}` |
| `setting.policy.set` | admin-only | 写 | `{key, lock, floor}` |
| `setting.reset` | self | 自助 | `{keys}` |
| `setting.set` | self | 自助 | `{key, value}` |
| `setting.show` | self |  | `{}` |
| `setting.system.set` | admin-only | 写 | `{key, value}` |
| `setting.system.show` | admin-only |  | `{}` |
| `sshd.set` | admin-only | 写 | `{key, value}` |
| `sshd.show` | public-read |  | `{}` |
| `sshkey.add` | self-or-admin | 写 | `{user, public_key, name}` |
| `sshkey.cleanup` | admin-only | 写 | `{user}` |
| `sshkey.disable` | self-or-admin | 写 | `{user, fingerprint}` |
| `sshkey.enable` | self-or-admin | 写 | `{user, fingerprint}` |
| `sshkey.generate` | admin-only | 写 | `{user, name}` |
| `sshkey.list` | self-or-admin |  | `{user}` |
| `sshkey.revoke` | self-or-admin | 写 | `{user, fingerprint}` |
| `sshkey.rotate` | self-or-admin | 写 | `{user, old_fingerprint, public_key}` |
| `system.config.show` | admin-only |  | `{}` |
| `system.events` | public-read | 流式 | `{since, before, limit, follow}` |
| `system.status` | public-read |  | `{}` |
| `user.create` | admin-only | 写 | `{name, kind}` |
| `user.delete` | admin-only | 写 | `{name}` |
| `user.disable` | admin-only | 写 | `{name}` |
| `user.enable` | admin-only | 写 | `{name}` |
| `user.list` | public-read |  | `{kind, group}` |
| `user.show` | public-read |  | `{name}` |
| `user.sudo.grant` | admin-only | 写 | `{name}` |
| `user.sudo.revoke` | admin-only | 写 | `{name}` |
<!-- ctl-ops:end -->

#### 设置（`setting.*`）

设置项由各模块声明（`module.Configurer`），CTL 服务启动时汇成一张登记表（`control/domain/setting`），声明有误（重复键、缺文案、默认值不合法）服务不启动。值一律是规范 JSON；有效值 = 管理员策略（锁定值 > 底线）> 个人值 > 系统值 > 默认值。

| op | 参数 | 结果 |
|---|---|---|
| `setting.catalog` | `{digest?}` | `{digest, unchanged, items?, categories?}`；`digest` 与客户端持有的相同时 `unchanged=true` 且不带目录。`items` 每项 `{key, scope(user/system), kind(int/bool/enum/list), default, min?, max?, step?, values?, pattern?, max_items?, category, order, security, lockable, floor, public, text{locale:{title, help, values?}}}`；`categories` 为 `{分类:{locale:名称}}` |
| `setting.show` | `{}` | `{account, catalog_digest, revision, values, policies{key:{lock?, floor?, updated_by, updated_at}}, effective, system_effective}`；`revision` 是账号的设置修订号，每次自助操作加一 |
| `setting.set` | `{key, value}` | `{revision, effective}`；只接受 user 范围的项，锁定的项与低于底线的值 `AIR-INVALID`；没有账号的调用者（本机 root）`AIR-INVALID` |
| `setting.reset` | `{keys}` | 同 `setting.set`；`keys` 为空即全部重置 |
| `setting.system.show` | `{}` | `{items:[{key, current, default, updated_by?, updated_at?}]}` |
| `setting.system.set` | `{key, value}` | 一项 `items` 元素；网页上按住确认 |
| `setting.policy.set` | `{key, lock?, floor?}` | `{key, lock?, floor?, updated_by, updated_at}`；只对 `lockable`/`floor` 的项；网页上按住确认 |
| `setting.policy.clear` | `{key}` | 去掉该项的策略；网页上按住确认 |
| `system.config.show` | `{}` | `{daemon, ctl, links}`：守护进程与 CTL 服务来自配置文件的设置和各链路证书代数，不含密钥材料 |

`list` 项要么有 `values`（元素取自其中，不重复），要么有 `pattern`（每个元素整体匹配的正则，不重复），并有 `max_items`。插件项由 `plugin` 模块声明（类别 `plugins`，两个范围都有）：个人项 `plugin.risk_detail`、`plugin.notify_events`，系统项 `plugin.allow_forms`/`allow_popups`/`allow_external_origins`/`allow_inspector`（Public，每个账号的 `system_effective` 都带）与 `plugin.rules`。

全部 `setting.*` 调用都进 CTL 审计。

#### 能做什么（`policy.capabilities` / `policy.check`）

两者与 `policy.explain` 走同一条判定路径（`control/app/dispatch.AccessModule`，类别与目标取自 dispatcher 自己的 op 表和资源加载器，授权数据取自一次读事务的 `authz.Snapshot`），不存在第二条判定。

| op | 参数 | 结果 |
|---|---|---|
| `policy.capabilities` | `{}` | `{authz_revision, subject{account, roles}, web_read_only, ops{op: verdict}}`：表里每个 op 一条，按“不指定资源”判定（CTL 操作用零参数跑资源加载器，守护进程操作用操作表声明的资源种类和守护进程报告的类别；`access.describe`/`access.classes` 只有 CTL 服务能发，为 link-only） |
| `policy.check` | `{items:[{op, resource}]}` | `{authz_revision, results:[verdict]}`，与 `items` 一一对应、同一个快照；`resource` 为空时与 capabilities 的那一条相同，非空时填进该 op 的资源字段（`api.Target.Field`，点分路径）后按真实请求判定。最多 `200` 项；未知 op、给不指定资源的 op 传资源 → 整个请求 `AIR-INVALID`，消息带项序号 |

`verdict` 为 `{allow, reason_code?, effect, confirm}`：`reason_code` 只在拒绝时出现（与审计、explain 同一套固定词）；`effect` 是 `read`（不改任何东西）、`write`（改系统或其记录，有确认档，只读模式拒绝）或 `self_service`（只改调用者自己的界面设置或阅读状态，不要确认，只读模式放行；如 `setting.set`/`setting.reset`）；`confirm` 是网页确认档 `none`/`click`/`hold`。link-only 的 op 对任何账号（包括 admin）都是 `class-link-only`。守护进程连不上时 capabilities 返回 `AIR-UNAVAILABLE`。

每个 op 的目标在 `api.Ops` 里声明（`Spec.Resource = api.Target{Kind, Field}`，零值 = 不针对任何资源）。启动时两边都校验：模块定义加载 `NoResource` 当且仅当操作表的目标种类为 `none`；CTL 操作的确认档只在模块定义里声明，操作表里出现即拒绝启动。

#### 登录会话（`identity.session.*`）

网页登录和远程 CLI 的令牌各是一个会话（表 `identity_sessions`：令牌只存 SHA-256，另有不透明的 `id`）。

| op | 参数 | 结果 |
|---|---|---|
| `identity.session.list` | `{user?}` | `{sessions:[{id, user, via, created_at, last_seen_at, expires_at, current}]}`，新的在前；`user` 空即自己，看别人的要 admin；结果里没有令牌 |
| `identity.session.revoke` | `{id}` | 结束该会话：它的令牌从下一个请求起被拒（HTTP 401）；自己的或 admin；网页上点击确认；不存在 → `AIR-NOTFOUND` |

`last_seen_at` 至多每 60 秒更新一次。删除账号同时结束它的全部会话。

#### 审计查询（`audit.authz.list` / `audit.exec.list`）

两层审计用同一个查询 `{kind?, subject?, op?, outcome?, since?, until?, cursor?, limit?}`，在服务端过滤，新的在前：`kind` 为 `intent`/`result`（阶段）；`subject` 是账号；`op` 以 `.` 结尾时按前缀匹配，否则精确匹配；`outcome` 匹配 decision 或 outcome；时间为 unix 秒，`since <= ts < until`。`limit` 为 1..500，缺省 100。结果为 `{records, next_cursor?}`；带 `next_cursor` 取下一页，翻页期间新写入的记录不会混进来，也不会重复；游标只对产生它的那组过滤条件有效，换条件或游标损坏 → `AIR-INVALID`（去掉游标重新开始）。查询哪一层由 op 决定，没有 `layer` 参数。

#### 出厂模板变化（`policy.factory.*`）

CTL 服务启动时发现 `user` 出厂模板的摘要与 `policy_factory` 记下的不同，就记一条待定提示（`pending`）并给管理员发去重通知（键 `policy.factory.user:<摘要>`），写事件 `policy.factory_changed`（`{digest, state, by}`）。`policy.factory.show` 返回 `{digest, version, current_version, added, dropped, state, decided_by?, decided_at?}`；`policy.factory.dismiss` `{digest}` 忽略（`dismissed`），`policy role reset user` 采用（`adopted`，与重置同一个事务）。决定后通知随即结束（`resolved_at`）；决定已提交而通知未结束时，下一次启动补上。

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
| `AIR-UNSUPPORTED` | 服务现在不支持该动作（相位不允许、unit 没有 ExecReload=、没有资源计数；消息带原因） | 1 |
| `AIR-UNAVAILABLE` | CTL 服务连不上守护进程（Web 返回 503） | 6 |
| `AIR-INTERRUPTED` | 请求执行中 CTL 服务停止；重启后补写的审计结果用它（plan 已回滚或没送到守护进程），客户端不会收到（Web 若收到按 500） | 1 |
| `AIR-INTERNAL` | 其他 | 1 |

守护进程不可用时 CLI 退出码为 6。每个请求（包括解析失败、拒绝）都写一条审计。


## 链路证书：`cert.link.*` / `cert.remote.*` / `system.link.certs`

- `LinkCert`：`{link, generation, serial, not_after, revoked_at?, fingerprint, certificate}`。link 为 `ctl`、`remote`（远程入口的服务端证书）或 `remote/<名字>`；serial 是小写十六进制；fingerprint 是证书 DER 的 SHA-256；certificate 是证书加 CA 证书（PEM），从不含私钥。
- `system.link.certs`（守护进程，仅链路）返回链路 CA 的全部记录 `{certs:[LinkCert]}`；CTL 的 `cert.link.list` 只留 ctl，`cert.remote.list` 只留 `remote/<名字>`。
- `cert.link.revoke` `{link, serial, reason}` → `{op_id, revoked: LinkCert, current: LinkCert}`：按住确认；link 只接受 `ctl`（`remote` 为 AIR-INVALID 并说明原因：客户端不查服务端证书吊销，入口证书只活 24 小时），ctl 链路未配置为 AIR-NOTFOUND，serial 不是当前那张为 AIR-CONFLICT，reason 1..200 字符且无控制字符。吊销与换发是同一计划步骤（意图 `linkca.issue`，目标 `ctl`）。
- `cert.remote.revoke` `{name, reason}`：按住确认，提交后写 `cert.remote_revoked`。
- 事件 `cert.link_revoked` / `cert.link_revoke_failed` / `cert.remote_revoked` 的 data 都是 `{request_id, op_id?, by, via?, link, serial, fingerprint, generation, new_serial?, new_fingerprint?, new_generation?, reason, code?}`；new_* 只在 `cert.link_revoked`，code 只在 `cert.link_revoke_failed`。成功吊销 ctl 证书还会通知所有管理员（topic `cert.link_revoked`）。
- 吊销立即生效：守护进程对用该证书建立的链路连接在下一个请求帧（或流式中间帧）前复查，回 AIR-DENIED（certificate revoked）并断开；远程 CLI 入口每个请求前复查 `system.remote.verify`。

## 证书落位：`system.cert.place` / `system.cert.prune`

CTL 服务与守护进程之间唯一的证书落位契约（只接受 CTL 链路，LinkOnly；守护进程 journal 记录，Journaled；没有 CLI 命令）。守护进程侧实现 `internal/app/placement`，CTL 侧调用者 `control/app/gateway`。

- `system.cert.place {target, chain, key: {cert, fingerprint}}` → `{chain, key, fingerprint}`
  - `target`：`<placement root>/<name>`，不带扩展名；落位根目录来自守护进程配置 `placement.root`（`state.host` 的 `placement_root`），名字 `[a-z0-9][a-z0-9_-]{0,63}`。CTL 用 `<证书名>-<证书链 sha256 前 16 位>`，换证书就换目标。
  - `chain`：PEM 证书链，叶子在前，至多 64 KiB。
  - `key`：封存私钥的引用：证书名与叶子公钥（PKIX DER）的 sha256（十六进制）。守护进程在该证书的当前私钥与上一代私钥里按指纹找，自己解封；私钥明文不在请求、回复、日志与审计里。
  - 写 `<target>.key` 与 `<target>.crt`：各自 `.tmp`（独占创建、fsync）后原子 rename，再 fsync 目录；目录 0700、文件 0600，属 CTL 服务账号（守护进程配置 `web.delegate_user`）。
  - 回复：两个文件的路径与叶子证书 DER 的 sha256；CTL 核对它等于自己算的指纹。
  - 错误：目标不在根下或名字不合规、链与引用不符 `AIR-INVALID`；引用的私钥不存在、根目录的上级（CTL 服务的运行目录）不存在 `AIR-NOTFOUND`；没有配置 `placement` `AIR-UNSUPPORTED`。
- `system.cert.prune {keep: [target…]}` → `{removed: [path…]}`：删除落位根目录下目标不在 `keep` 里的 `.crt`/`.key` 和所有残留 `.tmp`；根目录不存在时返回空列表。守护进程不做别的引用检查。
