# 网页控制台与前后端接口契约（webui / contract）

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md)

---

## 13. 网页控制台（webui）

> 网页控制台后端托管（`internal/webui`、`internal/control/server`）及前后端接口契约已实现；插件扩展（`plugin.*`、沙箱 iframe）仍未实现。前端路由、主题与组件细节以 AirCLI-Web 设计文档为准。

### 13.1 职责与架构位置

网页控制台与 CLI 同为控制服务的前端入口：浏览器中的 React 单页应用（`AirCLI-Web`）通过网关接入控制服务（`internal/control/server`），由控制服务统一完成登录鉴权、RBAC 授权求值与审计后，向主机代理下发操作计划；控制台不直接接触数据库，也不在前端做安全裁决。

### 13.2 总体结构

```text
浏览器（React SPA，由 tools/websync 同步并嵌入 internal/webui/site）
   │ HTTPS（经 Caddy 网关终止 TLS 并反向代理）
   ▼
airctl ctl-service（internal/control/server：登录、契约检查、RBAC 授权、op 翻译、SSE/WS）
   │ 内部通道（/run/airctl/api.sock 或 mTLS）
   ▼
airctld（主机代理）→ dispatch → 计划执行与主机观测
```

两个仓库：
- `AirCLI-CTL`（Go）：主机代理、CLI、控制服务及嵌入的构建产物 `internal/webui/site/`。
- `AirCLI-Web`（独立前端仓库）：React + TypeScript + Vite + Tailwind + TanStack Router/Query + ECharts + Motion。路由、外壳、主题与页面交互见该仓库的设计文档。

Go 侧包：

| 包 | 内容 |
|---|---|
| `internal/webui` | 嵌入 `site/` 构建产物；没有产物时只提供占位页 |
| `internal/control/server` | 控制服务：控制台登录与会话、契约、`POST /api/op/{op}`、SSE、会话 WebSocket、业务 SSO/OIDC HTTP、静态托管 |

前端按 URL 作用域分为全局、单机工作区（`/hosts/$hostId`）与平台治理（`/governance`）。页面与导航清单见 AirCLI-Web 的页面与外壳设计文档。`gateway.apply` 已实现：站点增删改只改 ctl.db，应用到网关时落位证书并加载配置。

### 13.3 控制服务（`internal/control/server`，Go）

控制服务是网页控制台的 HTTP 服务进程，是**翻译器**，不是 API 设计：

| 路由 | 说明 |
|---|---|
| `POST /api/login` | 登录；成功后会话令牌写入 `airctl_session` cookie |
| `POST /api/logout` | 退出并删除会话 |
| `POST /api/op/{op}` | 请求体是 op 的 params（JSON），响应 `{"result": …}` 或 `{"error": {"code","text","request_id"}}`。错误的 `text` 是 `{key, args}`，`key` 为具体的 `err.detail.*`。成功回执里给人看的句子是 `text`（`result.*`）。`{op}` 必须在生成的白名单里（`api.Ops` 中除 `Internal` 类以外的全部）；用 `api.DecodeStrict` 解码，未知字段 400 |
| `GET /api/events` | 推送：合并事件流（`system.events` follow）的 `text/event-stream`，每个事件一条消息（`id` = seq），`?contract=` 带指纹，`Last-Event-ID` 续传，客户端断开即取消；其他流式 op 不经网页 |
| `GET /api/session/channel` | 会话通道：WebSocket（子协议 `airctl.session`），承载会话 op（`service.ext.docker.exec`），帧与 CLI 连接相同（见 docs/spec/api.md 传输段） |
| `GET /api/session` | 当前身份（`identity.whoami`） |
| `GET /api/contract` | 契约指纹与契约（§14.1），无需登录；`ETag` = 指纹、`no-cache`，`If-None-Match` 命中 304 |
| `/sso/*` | 业务单点登录与 OIDC，见 §18。与控制台会话、`/api/op/*` 分属两套身份 |
| `/plugin-assets/` | 预留给插件资源；当前不回落到控制台页面，缺失即 404 |
| 其它 `GET`/`HEAD` | 嵌入的 SPA 静态资源；浏览器请求的页面路径回落到 `index.html`（客户端路由）。`/assets/` 缺失文件不回落 |

要点：
- 路由表由 `api.Ops` 生成（同一个来源也生成前端的 TS 类型，§14.1），所以 CLI、控制服务、前端三处不会各写一份。读 op 也用 `POST`（避免缓存、统一 CSRF 规则）。
- 错误映射（一处）：`AIR-INVALID` → 400、`AIR-DENIED` → 403、`AIR-NOT-FOUND` → 404、`AIR-CONFLICT`/`AIR-CONTRACT` → 409、`AIR-SAFETY-CHECK` → 422、`AIR-UNSUPPORTED` → 501、`AIR-SERVICE-FAILED`/`AIR-COMMAND-FAILED` → 502、`AIR-INTERNAL` → 500、主机代理不可用 → 503。
- 安全：只接受同源请求；所有 `POST` 要求自定义头 `X-AirCreach-Request: 1`（强制预检）和 `Content-Type: application/json`；校验 `Host`（本地模式只接受 `127.0.0.1:<port>`，网关模式是配置的 `web.allowed_hosts`，防 DNS 重绑定）；请求体上限 1 MiB。默认响应带 `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。控制台页面另带 `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`。
- 控制服务不缓存、不持久化任何东西（密钥值只在请求内存里经过，敏感 op 的参数已由主机代理按 `Sensitive` 规则处理）。

### 13.4 认证与身份

主机代理认人只有两种依据：直连时是 SO_PEERCRED；经控制服务时是控制服务连接（内部通道已被 `daemon.Admission` 验证）加每个请求里的委托令牌。

**控制服务（`airctl ctl-service`，systemd 以专用账号运行，配置 `<root>/.airctl/etc/ctl-service.json`）**：浏览器经内置网关模块（Caddy 适配器渲染的反向代理）访问控制服务。网关与 Caddy 不持有控制台会话凭据。

- **登录**：`POST /api/login` → 控制服务以无令牌请求调用 `identity.login`；主机代理只接受控制服务账号（`web.delegate_user`）的这个请求，用 argon2id 校验 `identity_accounts` 里的口令（绑定了 TOTP 时用主密钥解开封存的密钥同时校验验证码；连续失败次数与锁定时长来自系统设置 `identity.login.max_failures`、`identity.login.lock_seconds`，默认 5 次、15 分钟），签发随机令牌（库里只存 sha256，绑定账号名与过期时间）。令牌放进 `airctl_session` cookie（HttpOnly、Secure、SameSite=Strict），不出现在响应体里。
- **每个请求**：控制服务把 cookie 里的令牌放进 `api.Request.token`，`via=web`，确认头 `X-AirCreach-Confirm` 原样放进 `confirm`。非浏览器客户端用 `Authorization: Bearer` 提交控制台会话令牌或 `actl_` 作用域 API 令牌。控制服务按令牌逐请求解析主体（`identity.Bearer`）：令牌存在、未过期、被代表的账号存在且未停用，否则 `AIR-DENIED`。授权按该账号的角色求值：网页用户和他在 CLI 上的权限完全相同，root 级操作也可在网页上做，用 `critical` 档确认。
- **确认档**：主机代理的操作不在定义里标档，而由操作表 `api.Ops` 的 `Spec.Confirm` 导出：`critical`（按住确认，高风险）或 `standard`（点击加确认气泡）。控制服务转发这些操作时按导出的档位检查网页请求的 `confirm`（必须等于 `"<档>:<op>"`）和只读模式，主机代理分派器不再检查。装配检查强制：账号能发的写操作（非 `internal`）必须有档；读操作和 `internal` 写操作（如 `plan.apply`，确认已在控制服务的业务操作上完成）必须没有。
- **退出与吊销**：`POST /api/logout` 调 `identity.logout` 删除会话；`identity.passwd` 改口令后该账号全部会话失效；`identity.account.disable`、`identity.account.delete` 在同一事务里删除该账号的全部会话。
- **上限**：委托连接总数 16（`daemon.MaxDelegate`），每个被代表用户另有并发上限；`web.read_only` 为真时（只用于内部测试）委托连接上的写操作一律拒绝并审计。
- **控制面凭证**：`/api/op/*`、`/api/session`、`/api/events` 与会话通道只接受控制台会话令牌或 `actl_` 作用域 API 令牌。业务 SSO 会话与 OIDC 访问令牌只用于 §18 的业务端点。
- 审计记录 `delegate`（控制服务账号）与 `via`；`via` 对任何连接都只是标注，不改变授权。

**控制服务 → 主机代理的内部通道**（同一抽象：主机代理侧 `daemon.Admission` 验证，控制服务侧 `server.Link` 出示）：

| 模式 | 主机代理配置 `web.channel` | 控制服务配置 `agent` | 校验 |
|---|---|---|---|
| unix（默认） | `{"mode":"unix"}` | `{"mode":"unix","socket":"/run/airctl/api.sock"}` | SO_PEERCRED 认出控制服务账号 |
| tcp（双向 TLS） | `{"mode":"tcp","listen":"0.0.0.0:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"}` | `{"mode":"tcp","addr":"ctl-host:7443","cert_file":"/aircreach/.airctl/secrets/channels/link.pem"}` | TLS 1.3 双向认证：客户端证书须由主机代理的内部通道 CA 签发、CN 为 `aircontrol-service-ctl`、序列号是该内部通道当前未吊销的那张；主机代理证书按名字 `airctld` 校验 |

传输必须显式选择；选 tcp 必须写 `cert_file`（`<root>/.airctl/secrets/channels` 下），可以监听任意地址。认证只有两种：unix 靠内核，tcp 靠双向 TLS，没有共享密钥。

**内部通道 CA**（`internal/app/linkca`，只在主机代理）：

- **材料**：`<root>/.airctl/secrets/linkca/` 下 `ca.pem`（CA 证书，ECDSA P-256，十年）、`ca.key.cred`（CA 私钥，经 systemd-creds 封存；只有 `linkca` 调用 `spi.Creds.Open`，archtest 规则 `creds-open`）、`issued.json`（签发与吊销记录，root 0600）。签发记录不进 airctl.db：恢复数据库不能把吊销的证书恢复成有效。
- **客户端证书包**：`cert_file` 是一个文件，依次为客户端证书、`EC PRIVATE KEY`、CA 证书，root:<控制服务组> 0640，原子写，证书与私钥不会错配；必须在 `<root>/.airctl/secrets/channels` 下（root:<控制服务组> 0750，控制服务只读）。启动时没有包或 7 天内到期就签发（90 天有效），之后每小时检查一次续期。控制服务每次拨号重新读包，轮换与续期对下一次拨号生效。
- **续期与吊销**：证书只经 `Link.Rotate` 一个入口更换，它持有一把锁，比对“当前序列号仍是预期的那张”后签发下一张并吊销之前的全部。每小时的续期（`Link.Renewals` → `Ensure`）在到期前 7 天调用它；管理员发现证书包泄露时用 `airctl cert channel revoke ctl --serial HEX --reason TEXT`（op `cert.channel.revoke`，仅管理员、按住确认、只读模式拒绝）：控制服务的 cert 模块经 `Planner.Change` 发一步计划（意图 `linkca.issue`，目标 `ctl`，expect 为被吊销的序列号，不带载荷），主机代理在同一把锁里先登记撤销（备份 `issued.json` 与证书包），再生成新私钥、签发并原子写新证书包；吊销即换发，控制服务内部通道不会没有证书，控制服务下次拨号读新包。计划提交后 Finisher 写事件 `cert.channel_revoked`（`{request_id, op_id, by, via, link, serial, fingerprint, generation, new_serial, new_fingerprint, new_generation, reason}`）并通知管理员（去重键 `cert.channel_revoked:<serial>`）；请求合法但没吊销成（序列号不是当前、计划失败或回滚）发 `cert.channel_revoke_failed`（带 code）。`airctl cert channel list`（`cert.channel.list`）列出 ctl 的全部证书与指纹。`system.config.show` 里各内部通道的 `current` 是证书的签发代数。
- **吊销立即生效**：准入时主机代理把对端证书记进连接（`access.Peer.Cert{Link, Serial}`），之后每读到一个请求帧、每写一个流式中间帧之前都再问一次 `CA.Valid`（与握手同一个判断）；无效就回 `AIR-DENIED`（certificate revoked）并关闭连接。已经在处理的请求照常收到最终回复（吊销请求本身多半就在被吊销的连接上），`system.events` 流在下一帧结束。`issued.json` 的读取按文件身份（设备、inode、大小、mtime 纳秒）缓存，文件被原子替换或被计划撤销恢复后下一次查询重新读；来源仍然只有这个文件。
- **服务端证书**：只在内存里，30 天有效，到期前 7 天换新。
- 带明文的 plan 仍然只走本机 unix 内部通道：双向 TLS 内部通道的 `Private()` 为 false，主机代理对任何 TCP 对端都拒绝。

**系统分区**：主机代理与控制服务来自配置文件的设置归在 system 组：`airctl system config show`（op `system.config.show`，仅管理员）按分区列出主机代理（root、socket、unit 目录、对账间隔、远程 CLI 监听与会话期）、控制服务（unit、委托账号、会话期、只读开关、内部通道方式与监听、业务 SSO 的 OIDC issuer，配置键 `oidc_issuer`）和各已配置内部通道的证书代数；不含任何密钥材料。同组还有 `system control restart`。改它们是改配置文件并重启主机代理。可在运行时改的设置全部走 `setting.*`（`airctl setting`，见 §7 `control/app/setting`），例如 `airctl setting system set sso.oidc.rotation_grace_seconds 1800`（仅管理员、网页上按住确认）。
**远程 CLI**（另一台机器上的 airctl）：入口在控制服务。控制服务配置 `remote_cli` 段 `{"listen":"0.0.0.0:7445","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem","session_ttl_seconds":28800}` 后多开一个 TCP 监听（`control/server.Remote`），准入是双向 TLS（见下）。主机代理配置的 `remote_cli` 段只剩 `cert_file`（内部通道 CA 签发与续期入口证书包用，要求有 `web` 段）。准入后每个请求必须 `via=remote-cli`、不带确认与代理身份；不带令牌只能登录（`identity.login`），带令牌按会话解析为该账号（`Delegate=remote-cli`），授权与本机 CLI 相同，主机代理操作照常经内部通道转发。会话有效期取控制服务的 `remote_cli.session_ttl_seconds`。客户端：`airctl --remote 主机:7445 --remote-cert ~/.config/airctl/remote.pem --remote-cert-key ~/.config/airctl/remote.key identity login 账号`（也可用环境变量 `AIRCTL_REMOTE`、`AIRCTL_REMOTE_CERT`、`AIRCTL_REMOTE_CERT_KEY`），令牌存 `~/.config/airctl/session`（`0600`，不打印）；`identity logout` 删除会话与令牌文件。

**远程 CLI 的信任方式（双向 TLS）**：

| 主机代理 `remote_cli` | 控制服务 `remote_cli` | 客户端 |
|---|---|---|
| `{"cert_file":"/aircreach/.airctl/secrets/channels/remote.pem"}` | `{"listen":"0.0.0.0:7445","cert_file":"/aircreach/.airctl/secrets/channels/remote.pem",...}`，任意地址 | `--remote-cert-key` 自己的私钥（0600）+ `--remote-cert` 内部通道 CA 签的证书 |

- 主机代理的内部通道 CA 给入口签服务端证书包（名字 `airctl-remote`，root:<控制服务组> 0640）。客户端不查服务端证书的吊销，所以入口证书是短证书：有效期 24 小时，主机代理每小时检查一次，剩不到 12 小时就换新。换新不吊销旧证书，**入口私钥泄露后的暴露窗口最长 24 小时**（到旧证书自然过期为止）。控制服务每次握手重读这个包。
- 远端主机：`airctl cert remote-cli request --key FILE` 在本机生成 ECDSA P-256 私钥（0600，已存在就沿用）并打印证书请求；私钥从不离开远端主机。
- 管理员：`airctl cert remote-cli issue NAME --csr FILE [--out FILE]`（op `cert.remote_cli.issue`，仅管理员，点击确认）由控制服务的 cert 模块发 plan（意图 `linkca.issue`，目标 `remote/<NAME>`，expect 为当前证书序列号），主机代理签发 90 天的证书（CN `airctl-remote-<NAME>`）并吊销同名旧证书；`cert remote-cli revoke NAME --reason TEXT`（`cert.remote_cli.revoke`，按住确认，经 `Planner.Change` 发意图 `linkca.revoke`，提交后写事件 `cert.remote_cli_revoked`，形状同 `cert.channel_revoked`、没有 new_*）；`cert remote-cli list`（`cert.remote_cli.list`）。签发记录只在主机代理的 `<root>/.airctl/secrets/linkca/issued.json`，plan 的撤销步骤是这个文件的备份；ctl.db 不存证书。
- 准入：TLS 1.3，客户端证书须由内部通道 CA 签发；控制服务在握手时和之后每个请求之前都经内部通道问主机代理 `system.remote.verify`（仅内部通道），序列号必须是该名字当前未吊销、未过期的那张。吊销从下一个请求起生效：已建立的连接下一个请求得到 `AIR-DENIED` 并被关闭；主机代理不可达时拒绝。
- 会话与之前一样：连接准入之后仍要 `identity login --remote` 拿会话令牌，证书只决定能不能连上。

**重启控制服务（先回执后重启）**：`airctl system control restart`（op `system.control.restart`，仅管理员，按住确认）重启 `units.control` 指定的 unit。网页上的这个请求本身经控制服务到达，先重启就收不到回复，所以顺序固定为：journal 操作提交（这就是回执，回复里带 op id）→ 回复发出 → 再经 D-Bus 重启 unit。"回复之后再做"由分派器的 `module.Receipt{Result, Then}` 统一提供：处理函数返回回执与后续动作，分派器先发 Result，再在后台（脱离请求的 context）执行 Then；重启本身是 `module.SelfRestart`（网关重启用同一个）。重启结果发事件 `control.restarted` 或 `control.restart_failed`，失败同时通知管理员。崩溃恢复：提交前崩溃一律回滚（尚未重启任何东西）；回执之后、重启之前崩溃，启动恢复时补发 `control.restart_failed` 并通知管理员，控制服务照旧运行，需再执行一次 `airctl system control restart`（见上文“回执之后的工作”）。

**谁负责什么**：凭据模块（`app/secret`）只存取 `secret://` 引用的值并交付给服务；内部通道证书由主机代理的内部通道 CA 签发与续期，出示在控制服务，验证在主机代理；`__credexec` 只是凭据交付链的最后一步（服务启动时把 `$CREDENTIALS_DIRECTORY` 里的凭据按 `env:`/`arg:` 注入目标程序后 `execve`），不参与认证；身份模块管口令、令牌与主体解析。

### 13.5 插件扩展点（未实现）

网页插件宿主（`plugin.*`、沙箱 iframe、权限清单）尚未实现。静态托管为插件资源预留前缀 `/plugin-assets/`：该前缀下的请求不回落到控制台页面。

### 13.6 前端

控制台信息架构、三态外壳、五套主题与页面交互以网页控制台仓库的设计文档为准。界面词条按键的第一段分册，合并入口以 `zh-CN` 为键源、`en` 对齐。后端给人看的文字（通知、原因、权限说明、错误详情 `err.detail.*`、成功回执与采纳说明、候选原因 `result.*`、能力与运行时原因、设置项文案）由 `internal/i18n` 提供：源文件按语言目录和产品模块分册，启动时合并成每语言一份目录。契约 `messages` 与 `setting.catalog` 把键交给读者，读者按界面语言渲染。CLI 的确认提示、表头和状态行同样走 `cli.*`。

### 13.7 构建与两个仓库如何保持一致

- Node 只在**构建时**使用：AirCLI-Web 自己构建出 `dist/`，`tools/websync` 核对指纹后放进 `internal/webui/site/`，再 `go build`（现行做法见 §7.10）。
- `internal/webui/site/` 不提交构建产物，没有产物时二进制只带占位页，这样没有 Node 的环境也能 `go build`、`go test`。
- 对齐靠两样东西：
  1. **固定提交**：airctl 记录的子模块提交就是出货的前端，一对一；
  2. **契约指纹**：op 表生成的 TS 类型与内容指纹（§14.1）——后端改了 op 的参数，前端换上新的 `contract.ts` 后编译就会在不匹配处失败；连接时与每个请求都校验指纹。
- 改一个 op 的工作流：改 Go → `go run ./tools/apigen`（写 `internal/contract/`）→ 前端复制 `contract.ts` 并修类型错误 → 提交前端 → 更新子模块指针 → `scripts/check.sh` 与前端的构建都通过。

### 13.8 依赖规则与验收标准

- 依赖：`internal/webui` 只提供嵌入静态资源；控制服务不 import 数据库驱动以外的业务实现细节由既有分层规则约束。前端代码不直接发请求到控制服务以外的地方（页面 CSP 的 `connect-src 'self'` 兜底）。
- 验收：
  1. 控制服务：每个错误码的 HTTP 映射有用例；未带 CSRF 头的 `POST` 被拒；错误的 `Host` 被拒；流式 op 断开即取消。
  2. 授权不被绕过：同一用户经网页与经 CLI 对同一 op 得到相同的允许/拒绝。
  3. 静态托管：浏览器请求的页面路径回落 `index.html`；`/assets/` 与 `/plugin-assets/` 不回落。
  4. 前端验收见 AirCLI-Web 的 `npm run check` 与该仓库的设计文档。

---

### 13.9 SSE 流协议三态帧（`internal/control/server/sse.go`）

控制服务向前端推送实时流（事件流、遥测流等）统一使用强类型三态帧 `Frame[T]`：
- `data`（`FrameData`）：携带业务 JSON 载荷，可选 `id` 与 `event` 字段；
- `done`（`FrameDone`）：流正常收敛终态；
- `error`（`FrameError`）：在响应头已刷出后发生错误时发送结构化 `ErrorFramePayload`（`code`、`detail`、`request_id`）终态帧，前端据此显式进入错误态而不断线静默吞错。

---

## 14. 前后端接口契约

### 14.1 契约自动生成，指纹不一致就拒绝

开发阶段没有任何版本号，所以"兼容"不存在，要做的是**让不一致在最早的地方失败**。

**契约是什么**：全部 op 的名字、策略类别、效果（`read` / `write` / `self_service`，与 `access.capabilities` 同一规则）、确认档、资源（种类与参数字段）、是否流式、是否敏感、参数与结果的结构、全量请求/响应信封与会话类型（`Envelopes`、`Plane`、`Session`），以及错误码、原因词（`policy.ReasonCodes`）和设置项（键、范围、种类、默认值、取值约束）。唯一来源是代码：`api.Ops`（参数与结果类型）加两个平面的 op 表（类别、效果、确认档）与设置目录。

**结果类型**：`api.Spec.Result` 是结果的 `reflect.Type`（`res[T]()`）；两个分派器把每个 handler 的结果（流式 op 的每条消息）交给 `Spec.Conforms` 核对，不符就以 `AIR-INTERNAL` 失败，不把错误的形状发出去；缺结果类型的 op 是装配错误（`wiring.tables` / `complete`，有反例测试）。

**生成器** `tools/apigen`（开发工具，`go run ./tools/apigen`）：用主机代理 `wiring.Build`（空依赖）与控制面 `ctlwiring.Inspect` 取 op 表与设置目录，反射把 Go 类型转成结构描述（字符串、整数、数字、布尔、数组、映射、未知、引用、匿名对象；字段名取 JSON tag，`omitempty` 或指针即可选，嵌入结构展开，`[]byte` 与 `time.Time` 为字符串，`json.RawMessage` 为未知；命名结构体只在 `types` 里出现一次），写出 `internal/contract/contract.json`（键与列表排序，同一输入同一字节）、`contract.ts`（指纹常量、错误码/原因词/设置键/op 名的联合类型、全部结构体的 interface、`OpParams` / `OpResults` 映射、`ops` 与 `settings` 常量表）与 `internal/api/opmeta_gen.go`（非控制面 op 的静态授权元数据表）。它的测试（`TestCurrent`）在提交的生成物与代码不一致时失败（`go test ./...` 与 `scripts/check.sh` 都跑），另有类型转换表、指纹随内容变化、缺结果类型拒绝的测试。

**契约里的文案（`messages`）**：收录 `notify.*`、`reason.*`、`trace.*`、`err.detail.*`、`result.*`。每项 `{key, params, text}`，`params` 是 `[{name, kind}]`（按名字排序），`kind` 来自目录文本里的 `{name:kind}` 写法：`text`（默认）、`time`（UTC 的 RFC3339 字符串，由 `api.TimeArg` 生成）、`duration`（整数秒，由 `api.DurationArg` 生成）。前端看到 `time` 就按用户时区格式化，看到 `duration` 就按用户语言格式化时长；`contract.ts` 的 `MessageParamKind` 是这三个词的联合类型。错误信封的 `text` 使用其中的 `err.detail.*`；成功回执、采纳说明与候选原因使用其中的 `result.*`。能力拒绝、服务阶段原因、运行时未就绪原因、候选列举失败同样是 `{key, args}`，键落在 `err.detail.*`。

**指纹** = `contract.json` 字节的 sha256（十六进制），`internal/contract` 嵌入 `contract.json` 并算出 `contract.Fingerprint`。指纹是内容的哈希，不是有序的版本号：只有"一样"和"不一样"。

**检查点（全部是拒绝，不降级）**：
1. **后端提交时**：生成物与代码一致（上面的测试）。
2. **页面连接时**：`GET /api/contract`（无需登录）应答 `{fingerprint, contract}`；SPA 与自己编进去的指纹比较，不一致就整页提示"前后端不匹配，请刷新"，不发任何 op。
3. **每个请求**：已登录账号经网页的请求（`Via` 为 `web` 或 `web:*`）必须带头 `X-AirCreach-Contract: <指纹>`，控制服务分派器在解析参数之前比较（`dispatch.Dispatcher.Contract`，装配时取 `contract.Fingerprint`），缺少或不同 → 409 `AIR-CONTRACT`（专用错误码，信封 `error.code`；前端按代码判断，不再匹配文字），审计 intent 为 `invalid`。这一条专门对付"升级之后，浏览器里还开着旧页面"（见 [roadmap.md](../roadmap.md)）。登录、登出（还没有账号，用户的明确动作）、以 `Authorization: Bearer` 提交的请求与 CLI 不带。

不变量：生成物不手改；前端仓库把 `contract.ts` 复制到自己的 `src/contract/` 后编译，后端不读前端仓库。

---

