# API

本文件描述线协议、操作表与错误码。操作表由代码生成：线协议部分来自 `internal/api/ops.go` 的 `api.Ops`，类别与效果来自各模块的 op 表（`module.OpDef`）；`internal/app/wiring` 的 `TestAPIDocMatchesOps` 保证本表与代码一致（`AIRCTL_WRITE_DOC=1` 重新生成）。

## 传输

- 主机代理：Unix 流 socket（默认 `/run/airctl/api.sock`，`0660 root:<控制服务账号的主组>`；组在安装时按 `web.delegate_user` 的 gid 解析，账号不存在则安装失败），由默认的 `airctld.socket` 激活，`airctld.service` 常驻（`Accept=no`，`Type=notify`；unit 名可被 `units.agent_socket` / `units.agent` 覆盖）。只有 root（机器侧请求）与控制服务能连，其他用户得到 EACCES。
- 控制服务：`/run/airctl-ctl/ctl.sock`（`0666`，按对端 uid 识别账号）。CLI 默认连它；root 的主机代理操作（非 `identity.`/`policy.`/`audit.authz.`/`notify.`/`setting.`/`system.config.`）直连 api.sock。主机代理连不上时控制服务返回 `AIR-UNAVAILABLE`（HTTP 503）。
- 远程 CLI 入口在控制服务（`remote_cli` 段：监听地址、入口证书包 `root:<控制服务组> 0640`、会话有效期；准入是双向 TLS）。
- 身份：两个进程都对每条连接取 `SO_PEERCRED`（uid、gid、pid）。控制服务按 uid 认出账号；主机代理只认本机 root 与控制服务（内部通道），账号请求的身份与授权结果由控制服务带来（`acting`）。请求里**没有**身份、根目录、确认字段。
- 帧：4 字节大端长度 + UTF-8 JSON；超限或非法 JSON 直接关闭连接并审计。
- 会话（操作表里标 Session 的 op，目前只有 `service.ext.docker.exec` 与链路上的 `session.exec`）：请求之后，客户端在同一条连接上发 `{"id","op":"session.input","params":{"data","rows","cols","eof"}}` 帧（`data` 是 base64，单帧最多 32 KiB；`rows`/`cols` 改终端大小；`eof` 关闭标准输入），服务端以 `"more":true` 的响应送 `ExecFrame`（第一条带 `container`，之后是 `data`/`stderr`），最后一条 `"more":false` 带 `ended`（exited|client|idle|limit）、`exit` 与双向字节数。会话里出现别的 op 或连接断开即结束（client）；会话独占连接，结束后服务端关闭它。会话之外的 `session.input` 是 `AIR-DENIED`（原因词 `outside-session`，审计 deny）。CLI 的本地与远程入口和网页的会话通道（下一条）承载会话；`POST /api/op/…` 拒绝流式 op。
- 一条连接可发多条请求，串行处理；空闲 60 秒关闭；对端挂断时，进行中的读（如 events.fetch 的长等待、流）立即结束并让出连接名额，写照常做完；每个 uid 同时最多 16 条连接。

```json
// 请求
{"id":"c1","op":"service.install","params":{"name":"demo"}}
// 响应
{"id":"c1","ok":true,"result":{"op_id":"op-1","text":{"key":"result.service.lifecycle","args":{"verb":"start","name":"demo","phase":"running"}}}}
{"id":"c1","ok":false,"error":{"code":"AIR-UNAVAILABLE","text":{"key":"err.detail.node.offline","args":{"node":"edge-1"}}}}
// 流式（system.events follow=true）：多条 ok 响应带 "more":true，最后一条 "more":false
```

- 控制服务的成功响应带 `"authz_revision"`：读和流式消息是授权判断所用的授权版本号，写是处理完成后的版本号（不旧于这次写自己的变更）；错误响应和主机代理自己的响应不带。流在调用方失去权限后以 `AIR-DENIED` 结束。
- HTTP 入口（`/api/...`）的每个应答，成功或错误，都是信封 `{"result": …, "authz_revision": n}` 或 `{"error": {"code", "text", "request_id"}, "authz_revision": n}`（`code` 是稳定的错误码 `AIR-*`，客户端按它分支；`text` 是 `{key, args}`，`key` 为目录的 `err.detail.*`，读者按自己的语言渲染；`AIR-INTERNAL` 的 `text` 是 `err.detail.internal`，诊断句留在日志与审计）；`n` 是应答时的当前授权版本号（读不到为 0），客户端见它增长就重新取 `access.capabilities`。令牌无效（过期、登出、会话被撤销）一律 401。
- 网页会话通道：`GET /api/session/channel` 升级为 WebSocket（RFC 6455，`Sec-WebSocket-Protocol: airctl.session` 必须提供，服务端回同一个），承载会话 op（目前只有 `service.ext.docker.exec`），与 CLI 连接是同一个会话：同一套授权（管理员、critical）、同一份审计（intent 打开、result 关闭）、同一种帧。升级之前：`Origin` 必须是 `https://<请求的 Host>`（否则 403 `AIR-DENIED`），登录凭据是会话 cookie，或 `Authorization: Bearer` 提交的控制台会话令牌或 `actl_` 作用域 API 令牌（否则 401），握手不合规 400 `AIR-INVALID`，都是 JSON 信封。升级之后每条文本消息是一帧 JSON：客户端第一条是会话请求 `{"id","op","params","confirm","contract","node_id"}`（浏览器的 WebSocket 不能带头，确认与契约指纹放在消息里，规则同 `X-AirCreach-Confirm`/`X-AirCreach-Contract`；`node_id` 把会话送到该节点，Hub 先按该节点上的事实授权再转发），10 秒内不到则关闭 1008；之后是 `session.input` 帧（与 CLI 相同，`rows`/`cols` 同时给出即改终端大小）；服务端每条响应一条消息（`api.Response`：`{"id","ok","result","more","error":{"code","text"},"request_id","authz_revision"}`），最后一条 `"more":false` 之后以 1000 关闭。第一条消息不是会话 op、或带 `token`/`via`/`acting` → `AIR-INVALID` 后 1000；第一条就是 `session.input` → 分派器按会话外拒绝（`AIR-DENIED`，`outside-session`，审计 deny）。会话归属于这条连接：没有可以从别的连接接上的会话 id，别的连接（任何账号）发的 `session.input` 都在会话之外。每条输入帧与每 25 秒一次的保活（服务端发 ping）都重新核对登录凭据，失效（过期、登出、撤销）即以 1008 关闭，会话按 `client` 结束。限制：客户端单条消息（含分片重组）≤ 64 KiB（超过 1009），只收文本消息（二进制 1003，非 UTF-8 1007，协议错误 1002）；服务端单条消息写不出去超过 10 秒（控制台不读）即断开，会话按 `client` 结束；输入不排队（控制台发得比会话转发快时由它自己的连接限速）；空闲 30 分钟、最长 8 小时由会话本身限定（`idle`/`limit`）。关闭原因是消息目录键：`reason.session.open_timeout`、`reason.session.signed_out`、`reason.session.protocol`、`reason.session.binary`、`reason.session.not_utf8`、`reason.session.too_big`。契约常量 `SessionChannelPath`、`SessionProtocol` 给出路径与子协议。
- 推送：`GET /api/events` 是合并事件流（`system.events` follow，与 `airctl events --follow` 同一条流、同样授权与审计）的 server-sent events：每个事件一条消息，`id` 为事件 seq、`data` 为 `api.Event` 的 JSON；EventSource 不能带头，契约指纹放查询参数 `?contract=`；断线重连带 `Last-Event-ID`（或 `?since=`）从该 seq 之后续传（最多 1000 条，丢得更多的页面自行重读），不带则从下一个新事件开始；空闲时每 25 秒一行注释保活；流打开之前的拒绝照常回 JSON 信封。服务的运行态变化是事件 `service.phase_changed`（data `{"phase","previous"}`），漂移是 `service.drifted`/`service.converged`。
- 控制面 HTTP：`POST /api/op/{op}`、`GET /api/session`、`GET /api/events` 与会话通道接受 `airctl_session` cookie，或 `Authorization: Bearer` 提交的控制台会话令牌或 `actl_` 作用域 API 令牌。业务 SSO 会话 cookie 为 `airctl_sso_session`。OIDC 访问令牌用于 `/sso/oidc/userinfo`。
- `/sso/*` 是业务单点登录与 OIDC HTTP。其余非 `/api/` 的 GET/HEAD 是网页控制台本身（`modules.md` §7.10）：存在的产物文件照原样提供，浏览器要页面的路径得到 `index.html`，其余 404。
- 契约：`GET /api/contract`（无需登录）应答 `{"fingerprint", "contract"}`（信封的 `authz_revision` 固定为 0），按指纹可缓存：`ETag` 就是带引号的指纹、`Cache-Control: no-cache`，带 `If-None-Match` 且相同时 304、无正文（浏览器默认的 fetch 就会自己复用缓存）；`contract` 是 `tools/apigen` 从代码生成的 `internal/contract/contract.json`（全部 op 的类别、效果、确认档、资源、是否流式/敏感、参数与结果结构，错误码、原因词、设置项），`fingerprint` 是它的 sha256（十六进制；内容哈希，不是版本号）。已登录账号经网页的每个请求（会话 cookie）必须带头 `X-AirCreach-Contract: <指纹>`，缺少或不同 → 409 `AIR-CONTRACT`（专用错误码，在解析参数之前判定，审计为 `invalid`）；登录、登出、以 `Authorization: Bearer` 提交的请求与 CLI 不带。每个 op 的结果必须是操作表声明的结果类型（流式 op 的每条消息同样），不符是 `AIR-INTERNAL`。
- 可预览的写（`access.role.edit/reset/rollback`、`access.grant.create/revoke`）接受 `"dry_run": true`：照常检查，返回同样的结果（`dry_run: true`），但什么都不写，审计 result 的 outcome 为 `dry-run`。`access.explain` 的 `decision` 带 `reason_code`（固定词）、`roles`（所持角色版本）与 `authz_revision`；解释结果不含给人看的英文 `detail`，读者按 `reason_code` 渲染目录 `reason.<code>`。`audit.authz.list` 的记录同样带这三项。结果里的 `change` 是 `{added, removed, admin, accounts}`：`added`/`removed` 是按条件分组的规则，`accounts` 是受影响的账号数。
- 给人看的状态原因是 `api.Text`（`{key, args}`），读者按自己的语言渲染：`Support.reason`、`ServiceInfo.reason`、`RuntimeStatus.reason`、`RuntimeStatus.unsupported` 的值、`CandidateRuntime.error`、`ServiceObservation.reason` / `error`、`StateObjectResult.reason`、`Collected.error`。空键表示没有这句话。

- `params` 按 Go 类型严格解码：未知字段、缺必填字段、类型不符 → `AIR-INVALID`。
- 请求没有协议版本字段；客户端与主机代理是同一个二进制的两端（`/usr/local/bin/airctl`）。

## 授权

账号请求的授权只在控制服务（`control/app/authz`，由 `control/app/dispatch` 调用一次）；主机代理的 `app/dispatch.Decide` 只认本机 root 与控制服务内部通道（账号请求用控制服务带来的 `acting.grant`）。每个 op 在所属模块的 op 表里恰好声明一份授权元数据（`OpMeta{Mode, OwnerRelation, ExplicitOnly}`）和一种效果（`module.Effect`）。启动时 `app/wiring` 校验：每个 API op 恰好一个定义、模式与效果合法、只有入 journal 的 op 可以声明恢复器（没有声明的在崩溃后回滚），不一致拒绝启动。

一次判定覆盖入口、列表项、流重判和权限事实。`X-AirCreach-Node`（会话通道用首帧 `node_id`，CLI 用 `--node` 写入 `node_id`）只作用于节点本地操作：Hub 向该节点取授权元数据与事实（`node.describe`，可一次批量取多个操作），按该节点上的具名资源授权，再转发。Hub 全局操作即使带了节点也留在 Hub。列表在 Hub 上按同一判定逐项过滤。Spoke 以 `system:node-tunnel` 准入 Hub 已授权的请求，处理函数使用 `Acting` 里的账号，不按账号重判。事实加载失败则拒绝。权限事实的节点与随后真实请求的执行节点相同。

| 模式 | 判定 |
|---|---|
| `anonymous` | 入口在认出账号之前的表单（登录、登出），匿名也可以 |
| `self` | 只作用于调用者自己的操作；任何已登录账号都可以（包括没有角色的账号），永远不能放进角色 |
| `authorized` | 由有效授予判定。未标 `ExplicitOnly` 的操作可被前缀通配覆盖；标了 `ExplicitOnly` 的操作必须由规则按名字列出。声明了 `OwnerRelation` 时，属主可在没有授予时通过，除非另有拒绝规则命中 |
| `internal` | 只由控制服务经内部通道发出，从不代账号 |

写操作分两种：

- **写（journal）**（`module.Journaled`）：有外部副作用，经 journal（planned → prepared → applied → committed/rolled_back）执行，由 dispatcher 串行化，崩溃后由该 op 的 Recoverer 收尾。
- **本地写**（`module.Local`）：只改本模块自己的记账表（`service.monitor.scan`、`service.discovery.config.set`、`notify.read`/`unread`/`read_all`），审计但不入 journal、不占写锁。

## 操作表

### 主机代理操作（api.sock；业务请求经控制服务转发）

<!-- ops:begin -->
| op | 类别 | 效果 | params |
|---|---|---|---|
| `apt.install` | authorized | 写（journal） | `{package}` |
| `audit.exec.flush` | authorized |  | `{}` |
| `audit.exec.list` | authorized |  | `{kind, account, op, outcome, target, via, request_id, since, until, cursor, limit}` |
| `audit.exec.verify` | authorized |  | `{}` |
| `events.ack` | internal | 本地写 | `{through}` |
| `events.fetch` | internal |  | `{since, limit, wait_ms}` |
| `ext.start` | internal | 写（journal） | `{runtime, name, service, params, credential}` |
| `plan.apply` | internal | 写（journal） 敏感 | `{request_id, idempotency_key, subject, target, revision, steps}` |
| `plan.query` | authorized |  | `{idempotency_key}` |
| `service.discovery.config.get` | authorized |  | `{}` |
| `service.discovery.config.set` | authorized | 本地写 | `{roots}` |
| `service.discovery.items` | authorized |  | `{category, root}` |
| `service.monitor.check` | authorized |  | `{name, window_seconds}` |
| `service.monitor.observe` | authorized |  | `{path}` |
| `service.monitor.scan` | authorized | 本地写 | `{all, roots, runtimes, path}` |
| `session.exec` | internal | 流式 | `{session, service, cmd, user, tty, rows, cols}` |
| `state.accounts` | internal |  | `{}` |
| `state.authkeys` | internal |  | `{host_user}` |
| `state.backup.stream` | internal | 流式 | `{source_kind, service_name, mounts, paths}` |
| `state.candidates` | internal |  | `{}` |
| `state.collect` | internal |  | `{services, sample}` |
| `state.docker.inventory` | internal |  | `{}` |
| `state.ext` | internal |  | `{runtime, name, service, params, credential}` |
| `state.ext.task` | internal |  | `{op_id}` |
| `state.host` | internal |  | `{}` |
| `state.host.telemetry` | internal | 流式 | `{interval_ms}` |
| `state.host.top` | internal |  | `{limit}` |
| `state.logs` | internal |  | `{service, tail, since, cursor}` |
| `state.object` | internal |  | `{ref}` |
| `state.owned` | internal |  | `{}` |
| `state.process` | internal |  | `{process, env}` |
| `state.restore.stream` | internal | 写（journal） 流式 | `{source_kind, service_name, mounts, create}` |
| `state.roots` | internal |  | `{}` |
| `state.runtimes` | internal |  | `{}` |
| `state.service` | internal |  | `{names, artifacts}` |
| `state.sshd` | internal |  | `{}` |
| `state.stats` | internal |  | `{service}` |
| `state.units` | internal |  | `{units}` |
| `system.agent.settings` | authorized |  | `{}` |
| `system.cert.keygen` | internal |  | `{name, domains}` |
| `system.cert.place` | internal | 写（journal） | `{target, chain, key}` |
| `system.cert.prune` | internal | 写（journal） | `{keep}` |
| `system.channel.certs` | internal |  | `{}` |
| `system.control.rekey` | authorized | 写（journal） | `{}` |
| `system.control.rekey.promote` | internal | 写（journal） | `{}` |
| `system.control.restart` | authorized | 写（journal） | `{}` |
| `system.health` | authorized |  | `{}` |
| `system.remote.verify` | internal |  | `{serial, common_name}` |
<!-- ops:end -->

另有一个主机代理内部操作只对控制服务内部通道开放、不进上表：`state.target`（仅返回某个本机主机代理操作的资源事实，供 Hub `Decide`；授权元数据统一取契约表 `api.Spec.Meta`）。远端节点本地操作的事实走节点隧道 `StreamDescribe`。

### 控制面操作（ctl.sock，控制服务自己执行）

身份、策略、通知收件箱和设置归控制面（`api.Op.Control`：前缀 `identity.`、`policy.`、`notify.`、`setting.` 和 `system.config.`）。效果“写”是 ctl.db 内的事务写，不经主机代理 journal；效果“自助”只写调用者自己的数据（自己的设置、通知已读），不要确认，只读模式也放行。

<!-- ctl-ops:begin -->
| op | 类别 | 效果 | params |
|---|---|---|---|
| `access.capabilities` | self |  | `{node_id}` |
| `access.check` | self |  | `{items}` |
| `access.explain` | authorized |  | `{account, op, resource, node_id, params}` |
| `access.grant.create` | authorized | 写 | `{account, source, role, rules, not_before, not_after, dry_run}` |
| `access.grant.list` | authorized |  | `{account}` |
| `access.grant.revoke` | authorized | 写 | `{id, dry_run}` |
| `access.role.create` | authorized | 写 | `{name, note, rules}` |
| `access.role.delete` | authorized | 写 | `{name}` |
| `access.role.edit` | authorized | 写 | `{name, expect_version, rules, dry_run}` |
| `access.role.history` | authorized |  | `{name}` |
| `access.role.reset` | authorized | 写 | `{name, expect_version, dry_run}` |
| `access.role.rollback` | authorized | 写 | `{name, to, expect_version, dry_run}` |
| `access.role.show` | authorized |  | `{name}` |
| `access.show` | authorized |  | `{}` |
| `access.template.dismiss` | authorized | 写 | `{digest}` |
| `access.template.show` | authorized |  | `{}` |
| `audit.authz.list` | authorized |  | `{kind, account, op, outcome, target, via, request_id, since, until, cursor, limit}` |
| `audit.authz.verify` | authorized |  | `{}` |
| `backup.policy.create` | authorized | 写 | `{name, source_kind, node_id, source_spec, target_id, schedule_expr, timezone, misfire_policy, retention, verify_schedule_expr, restore_drill_days, failure_alert_threshold, enabled}` |
| `backup.policy.delete` | authorized | 写 | `{id}` |
| `backup.policy.disable` | authorized | 写 | `{id}` |
| `backup.policy.enable` | authorized | 写 | `{id}` |
| `backup.policy.list` | authorized |  | `{}` |
| `backup.policy.preview` | authorized |  | `{id}` |
| `backup.policy.show` | authorized |  | `{id}` |
| `backup.policy.update` | authorized | 写 | `{id, name, source_spec, target_id, schedule_expr, timezone, misfire_policy, retention, verify_schedule_expr, restore_drill_days, failure_alert_threshold, enabled}` |
| `backup.recovery_key.confirm` | authorized | 写 | `{pending_id, code}` |
| `backup.recovery_key.init` | authorized | 写 | `{format, pub_x25519_b64}` |
| `backup.recovery_key.rotate` | authorized | 写 | `{format, pub_x25519_b64}` |
| `backup.recovery_key.status` | authorized |  | `{}` |
| `backup.run.cancel` | authorized | 写 | `{id}` |
| `backup.run.list` | authorized |  | `{policy_id, limit}` |
| `backup.run.show` | authorized |  | `{id}` |
| `backup.run.start` | authorized | 写 | `{policy_id}` |
| `backup.snapshot.delete` | authorized | 写 | `{id}` |
| `backup.snapshot.drill.report` | authorized | 写 | `{id, passed, detail}` |
| `backup.snapshot.list` | authorized |  | `{policy_id, include_deleted}` |
| `backup.snapshot.pin` | authorized | 写 | `{id}` |
| `backup.snapshot.show` | authorized |  | `{id}` |
| `backup.snapshot.unpin` | authorized | 写 | `{id}` |
| `backup.snapshot.verify` | authorized | 写 | `{id}` |
| `backup.status` | authorized |  | `{}` |
| `backup.target.create` | authorized | 写 敏感 | `{name, kind, node_id, config, secret, generate_target_key, transfer_mode, network_scope, conditional_create, retention_lock, enabled}` |
| `backup.target.delete` | authorized | 写 | `{id}` |
| `backup.target.list` | authorized |  | `{}` |
| `backup.target.probe` | authorized | 写 | `{id}` |
| `backup.target.show` | authorized |  | `{id}` |
| `backup.target.update` | authorized | 写 敏感 | `{id, name, config, secret_action, secret, transfer_mode, network_scope, conditional_create, retention_lock, enabled}` |
| `cert.acme` | authorized | 写 | `{name, domains}` |
| `cert.channel.list` | authorized |  | `{}` |
| `cert.channel.revoke` | authorized | 写 | `{channel, serial, reason}` |
| `cert.delete` | authorized | 写 | `{name}` |
| `cert.import` | authorized | 写 敏感 | `{name, chain, key}` |
| `cert.list` | authorized |  | `{}` |
| `cert.remote_cli.issue` | authorized | 写 | `{name, csr}` |
| `cert.remote_cli.list` | authorized |  | `{}` |
| `cert.remote_cli.revoke` | authorized | 写 | `{name, reason}` |
| `cert.renew` | internal | 写 | `{name}` |
| `cert.show` | authorized |  | `{name}` |
| `gateway.apply` | authorized | 写 | `{expect_revision, expect_sha256, note}` |
| `gateway.history` | authorized |  | `{before_revision, limit}` |
| `gateway.preview` | authorized |  | `{sites, rollback_revision}` |
| `gateway.rollback` | authorized | 写 | `{target_revision, expect_revision, expect_sha256, note}` |
| `gateway.show` | authorized |  | `{revision}` |
| `gateway.site.delete` | authorized | 写 | `{name}` |
| `gateway.site.list` | authorized |  | `{}` |
| `gateway.site.set` | authorized | 写 | `{site}` |
| `gateway.status` | authorized |  | `{}` |
| `group.create` | authorized | 写 | `{name}` |
| `group.delete` | authorized | 写 | `{name}` |
| `group.list` | authorized |  | `{}` |
| `group.member.add` | authorized | 写 | `{group, host_user}` |
| `group.member.remove` | authorized | 写 | `{group, host_user}` |
| `host_user.create` | authorized | 写 | `{name, kind}` |
| `host_user.delete` | authorized | 写 | `{name}` |
| `host_user.disable` | authorized | 写 | `{name}` |
| `host_user.enable` | authorized | 写 | `{name}` |
| `host_user.list` | authorized |  | `{kind, group}` |
| `host_user.show` | authorized |  | `{name}` |
| `host_user.sudo.grant` | authorized | 写 | `{name}` |
| `host_user.sudo.revoke` | authorized | 写 | `{name}` |
| `identity.account.attr.list` | authorized |  | `{name}` |
| `identity.account.attr.set` | authorized | 写 | `{name, key, value}` |
| `identity.account.bind` | authorized | 写 | `{name, host}` |
| `identity.account.create` | authorized | 写 | `{name, note}` |
| `identity.account.delete` | authorized | 写 | `{name}` |
| `identity.account.disable` | authorized | 写 | `{name}` |
| `identity.account.enable` | authorized | 写 | `{name}` |
| `identity.account.list` | authorized |  | `{}` |
| `identity.account.unbind` | authorized | 写 | `{name}` |
| `identity.group.create` | authorized | 写 | `{name, note}` |
| `identity.group.delete` | authorized | 写 | `{name}` |
| `identity.group.list` | authorized |  | `{}` |
| `identity.group.member.add` | authorized | 写 | `{group, account}` |
| `identity.group.member.remove` | authorized | 写 | `{group, account}` |
| `identity.login` | anonymous | 写 敏感 | `{account, password, totp}` |
| `identity.logout` | anonymous | 写 敏感 | `{token}` |
| `identity.passwd` | authorized | 写 敏感 | `{account, password}` |
| `identity.session.list` | authorized |  | `{account}` |
| `identity.session.revoke` | authorized | 写 | `{id}` |
| `identity.session.revoke_all` | authorized | 写 | `{account}` |
| `identity.token.create` | self | 写 | `{name, ops, nodes, services, expires_in_seconds}` |
| `identity.token.list` | authorized |  | `{account}` |
| `identity.token.revoke` | authorized | 写 | `{id}` |
| `identity.totp.begin` | self | 写 | `{}` |
| `identity.totp.confirm` | self | 写 敏感 | `{code}` |
| `identity.totp.disable` | authorized | 写 敏感 | `{account, code}` |
| `identity.whoami` | self |  | `{}` |
| `jit.grant.list` | authorized |  | `{node_id}` |
| `jit.grant.request` | authorized | 写 | `{node_id, host_user, reason, ttl_seconds}` |
| `jit.grant.revoke` | authorized | 写 | `{id}` |
| `node.describe` | internal |  | `{op, params, many}` |
| `node.desired.ack` | internal | 写 | `{node_id, generation, ok, error}` |
| `node.desired.get` | internal |  | `{node_id}` |
| `node.desired.submit` | authorized | 写 | `{node_id, intents_json, ttl_sec}` |
| `node.enroll` | authorized | 写 敏感 | `{hub_endpoint, ca_fingerprint, token, name, labels}` |
| `node.host_capabilities.report` | internal | 写 | `{node_id, host_capabilities_json}` |
| `node.hub.disable` | authorized | 写 | `{}` |
| `node.hub.enable` | authorized | 写 | `{heartbeat_sec, offline_sec, listen}` |
| `node.hub.status` | authorized |  | `{}` |
| `node.inventory.report` | internal | 写 | `{node_id, inventory_json}` |
| `node.join` | internal | 写 敏感 | `{token, name, public_key, labels}` |
| `node.labels.set` | authorized | 写 | `{id, labels}` |
| `node.leave` | authorized | 写 | `{id}` |
| `node.list` | authorized |  | `{}` |
| `node.rename` | authorized | 写 | `{id, name}` |
| `node.restore.cancel` | authorized | 写 | `{id}` |
| `node.restore.create` | authorized | 写 | `{source_node_id, target_node_id, service_name, archive, content_sha256, remaps}` |
| `node.restore.list` | authorized |  | `{}` |
| `node.restore.show` | authorized |  | `{id}` |
| `node.revoke` | authorized | 写 | `{id}` |
| `node.session.backup.grant` | internal | 敏感 | `{node_id, run_id, kind}` |
| `node.session.backup.report` | internal | 写 | `{node_id, run_id, kind, phase, relay_token, snapshot_id, object_key, manifest_key, header_sha256, payload_sha256, manifest_sha256, prev_manifest_sha256, ciphertext_sha256, ciphertext_bytes, error_code, error_detail}` |
| `node.session.heartbeat` | internal | 写 | `{node_id, applied_generation}` |
| `node.session.notify.report` | internal | 写 | `{node_id, spoke_epoch, hub_epoch, snapshot_id, snapshot_done, is_snapshot, lag_estimate, states, events, overflow}` |
| `node.session.work.report` | internal | 写 | `{node_id, work_id, job_id, kind, ok, error, payload_json, payload_sha256, chunk_index, chunk_total}` |
| `node.show` | authorized |  | `{id}` |
| `node.sync.cancel` | authorized | 写 | `{id}` |
| `node.sync.create` | authorized | 写 | `{source_node_id, targets, objects, conflict}` |
| `node.sync.list` | authorized |  | `{}` |
| `node.sync.show` | authorized |  | `{id}` |
| `node.telemetry.latest` | authorized |  | `{}` |
| `node.telemetry.series` | authorized |  | `{node_id, since, until}` |
| `node.telemetry.stream` | authorized | 流式 | `{node_id}` |
| `node.telemetry.top` | authorized |  | `{node_id, limit}` |
| `node.telemetry.traffic` | authorized |  | `{month}` |
| `node.token.create` | authorized | 写 | `{kind, label, expires_in, uses}` |
| `node.token.list` | authorized |  | `{}` |
| `node.token.revoke` | authorized | 写 | `{id}` |
| `notify.channel.create` | authorized | 写 敏感 | `{name, kind, disabled, config, secret}` |
| `notify.channel.delete` | authorized | 写 | `{id}` |
| `notify.channel.get` | authorized |  | `{id}` |
| `notify.channel.list` | authorized |  | `{}` |
| `notify.channel.test` | authorized | 写 | `{id}` |
| `notify.channel.update` | authorized | 写 敏感 | `{id, name, state, config, secret}` |
| `notify.count` | self |  | `{}` |
| `notify.delivery.discard` | authorized | 写 | `{ids, reason}` |
| `notify.delivery.get` | authorized |  | `{id}` |
| `notify.delivery.list` | authorized |  | `{state, channel_id, group_key, topic, cursor, limit}` |
| `notify.delivery.replay` | authorized | 写 | `{ids, reason}` |
| `notify.inhibit.create` | authorized | 写 | `{name, enabled, source_matchers, target_matchers, equal_labels}` |
| `notify.inhibit.delete` | authorized | 写 | `{id}` |
| `notify.inhibit.get` | authorized |  | `{id}` |
| `notify.inhibit.list` | authorized |  | `{}` |
| `notify.inhibit.update` | authorized | 写 | `{id, name, enabled, source_matchers, target_matchers, equal_labels}` |
| `notify.list` | self |  | `{unread_only, topic, severity, before_id, limit}` |
| `notify.pipeline.status` | authorized |  | `{}` |
| `notify.read` | authorized | 自助 | `{ids}` |
| `notify.read_all` | authorized | 自助 | `{}` |
| `notify.route.create` | authorized | 写 | `{name, priority, enabled, matchers, channel_ids, continue_chain, group_by, group_wait_sec, repeat_interval_sec, escalate_after_sec, escalate_channel_ids}` |
| `notify.route.delete` | authorized | 写 | `{id}` |
| `notify.route.get` | authorized |  | `{id}` |
| `notify.route.list` | authorized |  | `{}` |
| `notify.route.preview` | authorized |  | `{labels, fingerprint}` |
| `notify.route.update` | authorized | 写 | `{id, name, priority, enabled, matchers, channel_ids, continue_chain, group_by, group_wait_sec, repeat_interval_sec, escalate_after_sec, escalate_channel_ids}` |
| `notify.silence.create` | authorized | 写 | `{matchers, starts_at, ends_at, comment}` |
| `notify.silence.delete` | authorized | 写 | `{id}` |
| `notify.silence.get` | authorized |  | `{id}` |
| `notify.silence.list` | authorized |  | `{}` |
| `notify.silence.update` | authorized | 写 | `{id, matchers, starts_at, ends_at, comment}` |
| `notify.unread` | authorized | 自助 | `{ids}` |
| `reconcile.apply` | authorized | 写 | `{plan_id}` |
| `reconcile.correct` | internal | 写 | `{service, actions}` |
| `reconcile.plan` | authorized |  | `{services}` |
| `reconcile.status` | authorized |  | `{services}` |
| `runtime.docker.inventory` | authorized |  | `{}` |
| `runtime.ext.docker.df` | authorized |  | `{}` |
| `runtime.ext.docker.engine.preview` | authorized |  | `{live_restore, log_driver, log_max_size, log_max_file, max_concurrent_downloads, max_concurrent_uploads, shutdown_timeout, registry_mirrors, dns, debug}` |
| `runtime.ext.docker.engine.set` | authorized | 写 | `{live_restore, log_driver, log_max_size, log_max_file, max_concurrent_downloads, max_concurrent_uploads, shutdown_timeout, registry_mirrors, dns, debug}` |
| `runtime.ext.docker.engine.show` | authorized |  | `{}` |
| `runtime.ext.docker.image.prune` | authorized | 写 | `{}` |
| `runtime.ext.docker.image.pull` | authorized | 写 | `{image, auth}` |
| `runtime.ext.docker.image.remove` | authorized | 写 | `{image, force}` |
| `runtime.ext.docker.image.tag` | authorized | 写 | `{image, tag}` |
| `runtime.ext.docker.network.create` | authorized | 写 | `{network, driver, internal, subnet, gateway, parent}` |
| `runtime.ext.docker.network.remove` | authorized | 写 | `{network}` |
| `runtime.ext.docker.volume.create` | authorized | 写 | `{volume}` |
| `runtime.ext.docker.volume.remove` | authorized | 写 | `{volume}` |
| `runtime.ext.task` | authorized |  | `{op_id}` |
| `runtime.list` | authorized |  | `{}` |
| `runtime.start` | authorized | 写 | `{runtime}` |
| `secret.delete` | authorized | 写 | `{name}` |
| `secret.list` | authorized |  | `{}` |
| `secret.prune` | authorized | 写 | `{name}` |
| `secret.rotate` | authorized | 写 敏感 | `{name, value, note}` |
| `secret.set` | authorized | 写 敏感 | `{name, value, note}` |
| `secret.show` | authorized |  | `{name}` |
| `service.adopt` | authorized | 写 | `{source, ref, process, env, name, home, group, dry_run, preview}` |
| `service.backup` | authorized | 写 | `{name, policy_id, mounts}` |
| `service.builtin.list` | authorized |  | `{}` |
| `service.candidates` | authorized |  | `{}` |
| `service.compose.history` | authorized |  | `{name, path, before_revision, limit}` |
| `service.compose.import` | authorized | 写 | `{name, note}` |
| `service.compose.preview` | authorized |  | `{name, path, text}` |
| `service.compose.set` | authorized | 写 | `{name, path, text, expect_revision, expect_sha256, note}` |
| `service.compose.show` | authorized |  | `{name, revision}` |
| `service.create` | authorized | 写 | `{name, home, group, description, runtime, listen_ports, desired, depends_on, monitor}` |
| `service.delete` | authorized | 写 | `{name}` |
| `service.desired_state.set` | authorized | 写 | `{name, desired}` |
| `service.disable` | authorized | 写 | `{name}` |
| `service.discovery.ignore` | authorized | 写 | `{key, unignore}` |
| `service.discovery.pending` | authorized |  | `{}` |
| `service.discovery.run` | authorized | 写 | `{}` |
| `service.discovery.sync` | internal | 写 | `{action, service, object, revision}` |
| `service.enable` | authorized | 写 | `{name}` |
| `service.export` | authorized |  | `{name}` |
| `service.ext.docker.compose.down` | authorized | 写 | `{name}` |
| `service.ext.docker.compose.files` | authorized |  | `{name}` |
| `service.ext.docker.compose.pull` | authorized | 写 | `{name}` |
| `service.ext.docker.compose.rebuild` | authorized | 写 | `{name}` |
| `service.ext.docker.compose.show` | authorized |  | `{name}` |
| `service.ext.docker.compose.up` | authorized | 写 | `{name}` |
| `service.ext.docker.exec` | authorized | 写 流式 | `{name, cmd, user, tty, rows, cols}` |
| `service.ext.docker.image.check` | authorized |  | `{name}` |
| `service.ext.docker.kill` | authorized | 写 | `{name, signal}` |
| `service.ext.docker.logs.clear` | authorized | 写 | `{name}` |
| `service.ext.docker.logs.export` | authorized |  | `{name}` |
| `service.ext.docker.network.connect` | authorized | 写 | `{name, network, aliases}` |
| `service.ext.docker.network.disconnect` | authorized | 写 | `{name, network}` |
| `service.ext.docker.pause` | authorized | 写 | `{name}` |
| `service.ext.docker.purge` | authorized | 写 | `{name, force}` |
| `service.ext.docker.recreate` | authorized | 写 | `{name, image}` |
| `service.ext.docker.remove` | authorized | 写 | `{name, force}` |
| `service.ext.docker.top` | authorized |  | `{name}` |
| `service.ext.docker.unpause` | authorized | 写 | `{name}` |
| `service.ext.kube.history` | authorized |  | `{name}` |
| `service.ext.kube.hpa` | authorized |  | `{name}` |
| `service.ext.kube.pods` | authorized |  | `{name}` |
| `service.ext.kube.related` | authorized |  | `{name}` |
| `service.ext.kube.rollout.undo` | authorized | 写 | `{name, revision}` |
| `service.ext.kube.scale` | authorized | 写 | `{name, replicas}` |
| `service.install` | authorized | 写 | `{name}` |
| `service.list` | authorized |  | `{}` |
| `service.logs` | authorized |  | `{name, tail, since, cursor}` |
| `service.monitor.alerts` | authorized |  | `{}` |
| `service.monitor.catalog` | authorized |  | `{}` |
| `service.monitor.findings` | authorized |  | `{open}` |
| `service.monitor.query` | authorized |  | `{name, metrics, since, until, last_seconds, step_seconds, agg}` |
| `service.redeliver` | internal | 写 | `{service, secret}` |
| `service.register` | authorized | 写 | `{name, ref, run, ports, paths, external_deps, note}` |
| `service.reload` | authorized | 写 | `{name}` |
| `service.restart` | authorized | 写 | `{name}` |
| `service.restore` | authorized | 写 | `{name, snapshot_id, mounts, remaps}` |
| `service.run_as.grant` | authorized | 写 | `{name, user, group, reason}` |
| `service.run_as.revoke` | authorized | 写 | `{name}` |
| `service.sandbox.grant` | authorized | 写 | `{name, reason}` |
| `service.sandbox.revoke` | authorized | 写 | `{name}` |
| `service.show` | authorized |  | `{name}` |
| `service.start` | authorized | 写 | `{name}` |
| `service.stats` | authorized |  | `{name}` |
| `service.status` | authorized |  | `{name}` |
| `service.stop` | authorized | 写 | `{name}` |
| `service.template.list` | authorized |  | `{}` |
| `service.uninstall` | authorized | 写 | `{name, restart}` |
| `service.unit` | authorized |  | `{name}` |
| `service.unit.apply` | authorized | 写 | `{name, expect_revision, expect_sha256, note}` |
| `service.unit.history` | authorized |  | `{name, path, before_revision, limit}` |
| `service.unit.preview` | authorized |  | `{name, spec, rollback_revision}` |
| `service.unit.show` | authorized |  | `{name, revision}` |
| `service.update` | authorized | 写 | `{spec, monitor, revision}` |
| `setting.catalog` | self |  | `{digest}` |
| `setting.lock.clear` | authorized | 写 | `{key}` |
| `setting.lock.set` | authorized | 写 | `{key, lock, floor}` |
| `setting.reset` | self | 自助 | `{keys}` |
| `setting.set` | self | 自助 | `{key, value}` |
| `setting.show` | self |  | `{}` |
| `setting.system.set` | authorized | 写 | `{key, value}` |
| `setting.system.show` | authorized |  | `{}` |
| `sshd.set` | authorized | 写 | `{key, value}` |
| `sshd.show` | authorized |  | `{}` |
| `sshkey.add` | authorized | 写 | `{host_user, public_key, name}` |
| `sshkey.disable` | authorized | 写 | `{host_user, fingerprint}` |
| `sshkey.enable` | authorized | 写 | `{host_user, fingerprint}` |
| `sshkey.generate` | authorized | 写 | `{host_user, name}` |
| `sshkey.list` | authorized |  | `{host_user}` |
| `sshkey.prune` | authorized | 写 | `{host_user}` |
| `sshkey.revoke` | authorized | 写 | `{host_user, fingerprint}` |
| `sshkey.rotate` | authorized | 写 | `{host_user, old_fingerprint, public_key}` |
| `sso.account.create` | authorized | 写 敏感 | `{username, display_name, email, password, groups}` |
| `sso.account.delete` | authorized | 写 | `{name}` |
| `sso.account.groups.set` | authorized | 写 | `{username, groups}` |
| `sso.account.list` | authorized |  | `{}` |
| `sso.key.rotate` | authorized | 写 | `{}` |
| `sso.oidc.client.create` | authorized | 写 | `{id, sign_alg, redirect_uris, public, note}` |
| `sso.oidc.client.delete` | authorized | 写 | `{name}` |
| `sso.oidc.client.list` | authorized |  | `{}` |
| `sso.oidc.key.list` | authorized |  | `{alg}` |
| `sso.oidc.key.rotate` | authorized | 写 | `{alg}` |
| `sso.session.list` | authorized |  | `{}` |
| `sso.session.revoke` | authorized | 写 | `{id_hash}` |
| `system.config.show` | authorized |  | `{}` |
| `system.events` | authorized | 流式 | `{since, before, limit, follow}` |
| `system.status` | authorized |  | `{}` |
<!-- ctl-ops:end -->

#### 设置（`setting.*`）

设置项由各模块声明（`module.Configurer`），控制服务启动时汇成一张登记表（`control/domain/setting`），声明有误（重复键、缺文案、默认值不合法）服务不启动。值一律是规范 JSON；有效值 = 管理员策略（锁定值 > 底线）> 个人值 > 系统值 > 默认值。

| op | 参数 | 结果 |
|---|---|---|
| `setting.catalog` | `{digest?}` | `{digest, unchanged, items?, categories?}`；`digest` 与客户端持有的相同时 `unchanged=true` 且不带目录。`items` 每项 `{key, scope(account/system), kind(int/bool/enum/list), default, min?, max?, step?, values?, pattern?, max_items?, category, order, security, lockable, floor, public, text{locale:{title, help, values?}}}`；`categories` 为 `{分类:{locale:名称}}` |
| `setting.show` | `{}` | `{account, catalog_digest, revision, values, policies{key:{lock?, floor?, updated_by, updated_at}}, effective, system_effective}`；`revision` 是账号的设置修订号，每次自助操作加一 |
| `setting.set` | `{key, value}` | `{revision, effective}`；只接受 account 范围的项，锁定的项与低于底线的值 `AIR-INVALID`；没有账号的调用者（本机 root）`AIR-INVALID` |
| `setting.reset` | `{keys}` | 同 `setting.set`；`keys` 为空即全部重置 |
| `setting.system.show` | `{}` | `{items:[{key, current, default, updated_by?, updated_at?}]}` |
| `setting.system.set` | `{key, value}` | 一项 `items` 元素；网页上按住确认 |
| `setting.lock.set` | `{key, lock?, floor?}` | `{key, lock?, floor?, updated_by, updated_at}`；只对 `lockable`/`floor` 的项；网页上按住确认 |
| `setting.lock.clear` | `{key}` | 去掉该项的策略；网页上按住确认 |
| `system.config.show` | `{}` | `{agent, control, channels}`：主机代理与控制服务来自配置文件的设置和各内部通道证书代数，不含密钥材料 |

`list` 项要么有 `values`（元素取自其中，不重复），要么有 `pattern`（每个元素整体匹配的正则，不重复），并有 `max_items`。插件项由 `plugin` 模块声明（类别 `plugins`，两个范围都有）：个人项 `plugin.risk_detail`、`plugin.notify_events`，系统项 `plugin.allow_forms`/`allow_popups`/`allow_external_origins`/`allow_inspector`（Public，每个账号的 `system_effective` 都带）与 `plugin.rules`。

全部 `setting.*` 调用都进控制服务审计。

#### 能做什么（`access.capabilities` / `access.check`）

两者与 `access.explain` 走同一条判定路径（`control/app/dispatch` 的同一次判定：目标节点上的事实、`authz.Snapshot`、集合形状、令牌范围），不存在第二条判定。

| op | 参数 | 结果 |
|---|---|---|
| `access.capabilities` | `{node?}` | `{authz_revision, caller{account, roles}, web_read_only, ops{op: verdict}}`：表里每个 op 一条，按“不指定资源”判定。`node` 是这些判定所对的节点；空则为本机。控制服务操作用该节点上的零参数资源加载器，主机代理操作用该节点主机代理报告的类别 |
| `access.check` | `{items:[{op, resource, node?}]}` | `{authz_revision, results:[verdict]}`，与 `items` 一一对应、同一个快照；`resource` 为空时与 capabilities 的那一条相同，非空时填进该 op 的资源字段（`api.Target.Field`，点分路径）后按真实请求判定。`node` 与随后真实请求的目标节点相同。最多 `200` 项；未知 op、给不指定资源的 op 传资源 → 整个请求 `AIR-INVALID`，消息带项序号 |

`verdict` 为 `{allow, reason_code?, effect, confirm}`：`reason_code` 只在拒绝时出现（与审计、explain 同一套固定词）；`effect` 是 `read`（不改任何东西）、`write`（改系统或其记录，有确认档，只读模式拒绝）或 `self_service`（只改调用者自己的界面设置或阅读状态，不要确认，只读模式放行；如 `setting.set`/`setting.reset`）；`confirm` 是网页确认档 `none`/`standard`/`critical`。internal 的 op 对任何账号（包括 admin）都是 `internal-only`。主机代理连不上时 capabilities 返回 `AIR-UNAVAILABLE`。

每个 op 的目标在 `api.Ops` 里声明（`Spec.Resource = api.Target{Kind, Field}`，零值 = 不针对任何资源）。启动时两边都校验：模块定义加载 `NoResource` 当且仅当操作表的目标种类为 `none`；控制服务操作的确认档只在模块定义里声明，操作表里出现即拒绝启动。

#### 登录会话（`identity.session.*`）

网页登录和远程 CLI 的令牌各是一个会话（表 `identity_sessions`：令牌只存 SHA-256，另有不透明的 `id`）。

| op | 参数 | 结果 |
|---|---|---|
| `identity.session.list` | `{account?}` | `{sessions:[{id, account, via, created_at, last_seen_at, expires_at, current}]}`，新的在前；`account` 空即自己，看别人的要 admin；结果里没有令牌 |
| `identity.session.revoke` | `{id}` | 结束该会话：它的令牌从下一个请求起被拒（HTTP 401）；自己的或 admin；网页上点击确认；不存在 → `AIR-NOT-FOUND` |

`last_seen_at` 至多每 60 秒更新一次。删除账号同时结束它的全部会话。

#### 审计查询（`audit.authz.list` / `audit.exec.list`）

两层审计用同一个查询 `{kind?, account?, op?, outcome?, since?, until?, cursor?, limit?}`，在服务端过滤，新的在前：`kind` 为 `intent`/`result`（阶段）；`account` 是账号；`op` 以 `.` 结尾时按前缀匹配，否则精确匹配；`outcome` 匹配 decision 或 outcome；时间为 unix 秒，`since <= ts < until`。`limit` 为 1..500，缺省 100。结果为 `{records, next_cursor?}`；带 `next_cursor` 取下一页，翻页期间新写入的记录不会混进来，也不会重复；游标只对产生它的那组过滤条件有效，换条件或游标损坏 → `AIR-INVALID`（去掉游标重新开始）。查询哪一层由 op 决定，没有 `layer` 参数。

#### 预置模板变化（`access.template.*`）

控制服务启动时发现 `member` 预置模板的摘要与 `access_template` 记下的不同，就记一条待定提示（`pending`）并给管理员发去重通知（键 `access.template.member:<摘要>`），写事件 `access.template_changed`（`{digest, state, by}`）。`access.template.show` 返回 `{digest, version, current_version, added, dropped, state, decided_by?, decided_at?}`；`access.template.dismiss` `{digest}` 忽略（`dismissed`），`access role reset member` 采用（`adopted`，与重置同一个事务）。决定后通知随即结束（`resolved_at`）；决定已提交而通知未结束时，下一次启动补上。

敏感参数（`secret.set`/`secret.rotate` 的值等）经 `api.Document` 投影后才会被哈希、记日志或写入 journal。

#### 控制面 API 令牌（`identity.token.*`）

- `identity.token.create` `{name, ops, nodes, services, expires_in_seconds}`：为当前已登录账号签发受限范围的 API 令牌。明文以 `actl_` 开头，仅在创建响应中返回一次，服务端仅存 SHA-256 摘要。调用 `/api/op/*` 时以 `Authorization: Bearer` 提交该令牌。`ops` 接受与角色规则相同的前缀通配（`service.*`）。`nodes` 只匹配请求执行节点。`services` 收敛服务范围。
- `identity.token.list` `{account?}`：目标是该账号的 session 资源。列出令牌元数据与最近使用时间；查看他人令牌须持有覆盖该属主的授予。
- `identity.token.revoke` `{id}`：目标是该令牌的 session 资源（属主为令牌所属账号）。普通账号可吊销自己的令牌；吊销他人令牌须持有覆盖该属主的授予。立即吊销后，后续请求返回 401。
- 列表结果按项过滤：每一项用对应读操作的事实再判一次，并套上令牌范围，未覆盖的项不出现。集合由操作定义的 `Items` 识别，`system.status` 与 `reconcile.plan` 同样打开。只持有对应读操作时，集合仍可打开，打开后的行由过滤决定。令牌写了 `nodes` 或 `services` 而请求给不出对应目标时拒绝。

#### 业务域单点登录与 OIDC（`sso.*`）

控制面提供与控制台账号体系分域的业务身份认证（`sso_accounts`、`sso_sessions`、`sso_oidc_*`），仅管理员可管理：
- 账号与会话：`sso.account.create`/`list`/`delete`、`sso.account.groups.set`、`sso.session.list`/`revoke`；
- 前向认证签名密钥与 OIDC 客户端：`sso.key.rotate` 轮换 Ed25519 票据签名密钥；`sso.oidc.client.create`/`list`/`delete` 与 `sso.oidc.key.list`/`rotate` 管理 OIDC 依赖方与签名密钥（支持 `EdDSA`/`ES256`/`RS256`）。
- 业务 HTTP：`/sso/login`、`/sso/logout`、`/sso/ticket`、`/sso/forward-auth`，会话 cookie 为 `airctl_sso_session`。
- OIDC HTTP：`/sso/oidc/.well-known/openid-configuration`、`/sso/oidc/jwks`、`/sso/oidc/authorize`、`/sso/oidc/token`、`/sso/oidc/userinfo`。授权码流程要求 PKCE S256。未持有 `airctl_sso_session` 的授权请求转到 `/sso/login?rd=`。OIDC 访问令牌以 `Authorization: Bearer` 提交给 `/sso/oidc/userinfo`，返回 `sub`、`preferred_username`、`name`、`email` 与 `groups`。`/api/op/*` 接受控制台会话令牌或 `actl_` 作用域 API 令牌。issuer 取控制服务配置 `oidc_issuer`；该值为空时 OIDC 提供方关闭。

#### 节点实时遥测与月度流量（`node.telemetry.*`）

- `node.telemetry.latest` `{}`：返回各在线节点的最新实时采样（CPU、负载、内存、交换分区、磁盘、网络瞬时速率及运行时间）。
- `node.telemetry.series` `{node_id, since?}`：返回指定节点的环形缓冲实时序列或 1 分钟持久化聚合序列。
- `node.telemetry.traffic` `{month?}`：返回各节点按自然月（`YYYY-MM`）统计的累计入站/出站流量。

#### 临时特权授予（`jit.grant.*`）

- `jit.grant.request` `{node_id, host_user, reason, ttl_seconds}`：管理员为目标节点上的主机用户申请有严格时间上限（TTL）的临时提权授权（高危确认）。
- `jit.grant.list` `{node_id?}`：列出指定节点或全部节点的当前与历史授权记录。
- `jit.grant.revoke` `{id}`：立即提前吊销处于生效中的授权记录；到期授权由后台巡检自动失效回收。

## 错误码

| code | 含义 | 退出码 |
|---|---|---|
| `AIR-INVALID` | 帧/参数/校验错误、未知操作 | 2 |
| `AIR-DENIED` | 授权拒绝 | 3 |
| `AIR-SAFETY-CHECK` | 路径/符号链接/封死检查失败、特权身份 | 3 |
| `AIR-NOT-FOUND` | 对象不存在 | 4 |
| `AIR-CONFLICT` | 已存在、revision 过期、状态不允许 | 5 |
| `AIR-SERVICE-FAILED` | systemd job 失败（附 job result） | 1 |
| `AIR-COMMAND-FAILED` | 外部命令失败 | 1 |
| `AIR-UNSUPPORTED` | 服务现在不支持该动作（相位不允许、unit 没有 ExecReload=、没有资源计数；消息带原因） | 1 |
| `AIR-UNAVAILABLE` | 控制服务连不上主机代理（Web 返回 503） | 6 |
| `AIR-INTERRUPTED` | 请求执行中控制服务停止；重启后补写的审计结果用它（plan 已回滚或没送到主机代理），客户端不会收到（Web 若收到按 500） | 1 |
| `AIR-INTERNAL` | 其他 | 1 |

主机代理不可用时 CLI 退出码为 6。每个请求（包括解析失败、拒绝）都写一条审计。


## 内部通道证书：`cert.channel.*` / `cert.remote_cli.*` / `system.channel.certs`

- `ChannelCert`：`{channel, generation, serial, not_after, revoked_at?, fingerprint, certificate}`。channel 为 `ctl`、`remote`（远程入口的服务端证书）或 `remote/<名字>`；serial 是小写十六进制；fingerprint 是证书 DER 的 SHA-256；certificate 是证书加 CA 证书（PEM），从不含私钥。
- `system.channel.certs`（主机代理，仅内部通道）返回内部通道 CA 的全部记录 `{certs:[ChannelCert]}`；控制服务的 `cert.channel.list` 只留 ctl，`cert.remote_cli.list` 只留 `remote/<名字>`。
- `cert.channel.revoke` `{channel, serial, reason}` → `{op_id, revoked: ChannelCert, current: ChannelCert}`：按住确认；channel 只接受 `ctl`（`remote` 为 AIR-INVALID 并说明原因：客户端不查服务端证书吊销，入口证书只活 24 小时），ctl 内部通道未配置为 AIR-NOT-FOUND，serial 不是当前那张为 AIR-CONFLICT，reason 1..200 字符且无控制字符。吊销与换发是同一计划步骤（意图 `linkca.issue`，目标 `ctl`）。
- `cert.remote_cli.revoke` `{name, reason}`：按住确认，提交后写 `cert.remote_cli_revoked`。
- 事件 `cert.channel_revoked` / `cert.channel_revoke_failed` / `cert.remote_cli_revoked` 的 data 都是 `{request_id, op_id?, by, via?, channel, serial, fingerprint, generation, new_serial?, new_fingerprint?, new_generation?, reason, code?}`；new_* 只在 `cert.channel_revoked`，code 只在 `cert.channel_revoke_failed`。成功吊销 ctl 证书还会通知所有管理员（topic `cert.channel_revoked`）。
- 吊销立即生效：主机代理对用该证书建立的内部通道连接在下一个请求帧（或流式中间帧）前复查，回 AIR-DENIED（certificate revoked）并断开；远程 CLI 入口每个请求前复查 `system.remote.verify`。

## 证书落位：`system.cert.place` / `system.cert.prune`

控制服务与主机代理之间唯一的证书落位契约（只接受控制服务内部通道，Internal；主机代理 journal 记录，Journaled；没有 CLI 命令）。主机代理侧实现 `internal/app/placement`，控制服务侧调用者 `control/app/gateway`。

- `system.cert.place {target, chain, key: {cert, fingerprint}}` → `{chain, key, fingerprint}`
  - `target`：`<placement root>/<name>`，不带扩展名；落位根目录来自主机代理配置 `placement.root`（`state.host` 的 `placement_root`），名字 `[a-z0-9][a-z0-9_-]{0,63}`。控制服务用 `<证书名>-<证书链 sha256 前 16 位>`，换证书就换目标。
  - `chain`：PEM 证书链，叶子在前，至多 64 KiB。
  - `key`：封存私钥的引用：证书名与叶子公钥（PKIX DER）的 sha256（十六进制）。主机代理在该证书的当前私钥与上一代私钥里按指纹找，自己解封；私钥明文不在请求、回复、日志与审计里。
  - 写 `<target>.key` 与 `<target>.crt`：各自 `.tmp`（独占创建、fsync）后原子 rename，再 fsync 目录；目录 0700、文件 0600，属控制服务账号（主机代理配置 `web.delegate_user`）。
  - 回复：两个文件的路径与叶子证书 DER 的 sha256；控制服务核对它等于自己算的指纹。
  - 错误：目标不在根下或名字不合规、链与引用不符 `AIR-INVALID`；引用的私钥不存在、根目录的上级（控制服务的运行目录）不存在 `AIR-NOT-FOUND`；没有配置 `placement` `AIR-UNSUPPORTED`。
- `system.cert.prune {keep: [genDir…]}` → `{removed: [path…]}`：按精确代次目录（`<target>.gen-<fp[:12]>`）保留，删除落位根目录下不在 `keep` 里的历史代次目录（含明文私钥）和所有残留 `.tmp`；根目录不存在时返回空列表。主机代理不做别的引用检查。
