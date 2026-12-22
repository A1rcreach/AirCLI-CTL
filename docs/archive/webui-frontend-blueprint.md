## 13. 网页控制台（webui）

> 网页控制台后端托管（`internal/webui`、`internal/control/server`）及前后端接口契约已实现；插件扩展（`plugin.*`、沙箱 iframe）仍处于规划阶段。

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
- `AirCLI-Web`（独立前端仓库）：React + TypeScript + Vite + Tailwind + TanStack Router/Query + ECharts + Motion 源码与设计规范。

Go 侧包（L6，`internal/webui` 前缀；实现时 `layers.go` 的 `internal/webui` 行需要把 `internal/webui` 自己加进允许列表，使子包可以互相引用，仍只能依赖 `api`、`apiclient`）：

| 包 | 内容 |
|---|---|
| `internal/webui` | 服务装配：监听、模式选择（本地/网关）、路由、安全头 |
| `internal/control/server` | 控制服务：HTTP ↔ op 的翻译：路由表由 `api.Ops` 生成，不手写；错误映射；SSE 流 |
| internal/webui auth（规划） | 两种身份模式（§13.7）；会话与 CSRF |
| internal/webui plugin（规划） | 插件宿主：读清单与资源目录、CSP、资产服务、白名单检查 |
| internal/webui assets（规划） | `//go:embed all:dist`：前端构建产物 |

前端页面包（在 `AirCLI-Web` 里，一个页面包 = 一个路由级代码分割单元）：

| 页面包 | 主要 op | 说明 |
|---|---|---|
| `service` | service.list、service.show、service.status、service.logs、service.create、service.update、service.delete、service.install、service.uninstall、service.start、service.stop、service.restart、service.enable、service.disable、service.desired_state.set；reconcile.plan、reconcile.apply、reconcile.status | 服务目录、详情、生命周期、漂移 |
| `secret` | `secret.list/show/set/rotate/delete/prune` | 只有元数据；值只在表单提交时出现，提交后立即清空 |
| `monitor` | `service.discovery.items`、`service.monitor.findings/scan/check`、`system.health/events`；审计、备份、指标的查看页暂作为它的子路由 | 监管与观测 |
| `notify` | `notify.list/count/read/unread/read_all` | 取代现有通知页 |
| `gateway` | gateway.site.*、gateway.route.*、gateway.render、gateway.apply（规划，见 architecture.md §13.2） | 网关的数据模型（站点、路由、上游）与网关程序的驱动在控制服务（`control/app/gateway`、`control/port.Gateway`）；主机代理只运行 unit 并落位证书文件。站点只引用证书名（证书模块，`architecture.md` §13.3） |
| `auth` | `identity.whoami`、`access.show/explain`、`host_user.list/show`、`group.list`、`sshkey.list` | 当前身份、权限解释、账号与密钥；策略的写操作不在网页上做（§13.7 的 `AdminConsole`） |

### 13.3 技术栈

| 项 | 选择 | 理由 |
|---|---|---|
| 语言与构建 | React + TypeScript + Vite | 用户已定；Vite 的产物是静态文件，可以 `embed` |
| 组件基础 | Radix（按组件分包引入）+ Tailwind | Radix 只提供无样式的行为与可访问性；Tailwind 只在构建时存在，它的主题全部映射到 CSS 变量 |
| 组件库 | 自研，抽成独立包 `@aircreach/ui`（`packages/ui`） | 视觉统一、可单独测试；页面包只能用它，不直接写颜色 |
| 路由 | TanStack Router（`@tanstack/react-router` 文件式路由，`@tanstack/router-plugin` 生成带类型的路由树并自动拆包；history 模式，base 为 `/`） | 路径参数与搜索参数都受类型检查，按滚动区恢复位置；只有 `src/routing/` 引用它，对外接口不出现 TanStack 类型，可整体替换 |
| 数据 | 自写的小钩子 `useOp(op, params)`（缓存、失败重试、请求去重，约 150 行） | 不引入大型状态库；需要时再评估 |
| 虚拟列表 | 小型库（如 `@tanstack/react-virtual`）或自写 | 只此一处需要 |
| 动画 | 不引入任何动画库 | CSS 变量 + `transition`/`@keyframes`/Web Animations API 足够（§13.6） |
| 国际化 | 自写 30 行 `t(key, args)`，目录来自桥（§13.9） | 不引入 `i18next` |
| 图标 | 内联 SVG 精灵 | 不用图标字体 |

前端仓库的目标布局（现有脚手架是单包，迁移是前端仓库自己的任务）：

```
AirCLI-Web/
  packages/ui/             @aircreach/ui：组件库 + tokens + themes（dark、light、glass）
  apps/console/            SPA：shell、pages/{service,secret,monitor,notify,gateway,auth}、plugin-host、i18n、contract/
  apps/gallery/            组件画廊（视觉回归用，不用 Storybook）
  docs/design/             dark-theme.md、brand.md、本章对应的前端设计
  scripts/                 budget.mjs（体积预算）、contrast.py、lint-tokens.mjs
```

### 13.4 视觉系统

视觉与品牌的完整设计在前端仓库（`dark-theme.md`：背景层级、文字灰阶、边框、毛玻璃、渐变与噪点、三套主题、对比度、布局原则；`brand.md`：航迹青、破晓杏、标志、字体、品牌母题）。本章只定与架构相关的约束：

1. **一切视觉属性都是 CSS 变量**：颜色、间距、圆角、字体、模糊、渐变、噪点、动效时长与缓动。组件的 CSS 里不出现颜色字面量、不出现硬编码的 `px` 间距（`scripts/lint-tokens.mjs` 与 stylelint 规则在 CI 里扫 `packages/ui` 与 `apps/console`，违规即失败；tokens 文件本身除外）。
2. **三层令牌**：原始值（`--raw-*`）→ 语义变量（`--color-*`、`--shadow-*`、`--material-*`、`--space-*`、`--radius-*`、`--font-*`、`--motion-*`）→ 组件变量（`--button-*`、`--card-*` 等，默认指向语义变量）。组件只读后两层；原始值只出现在主题块内部。
3. **主题 = 只换变量值**：根元素 `data-theme="dark|light|glass"`，每套主题是一个 CSS 文件，覆盖原始值与少量语义/材质变量；布局、尺寸、动效曲线不随主题变（主题不改 DOM 与结构）。内置三套：`dark`（黑色系，默认与主推）、`light`、`glass`（毛玻璃 + 渐变光晕 + 噪点的高端主题）。主题选择存在 `localStorage`，首屏前由内联极小脚本设置，避免闪烁；默认固定为 dark（不跟随系统配色）。
4. **减少动效**：`@media (prefers-reduced-motion: reduce)` 把 `--motion-duration-*` 置为接近 0，关闭航迹描线、光晕漂移等装饰动画；界面里另有一个手动开关，写入同一个变量。
5. **品牌**：品牌色、渐变、航迹线与节点、等高线背景都是变量（`--brand-*`），出现在登录页、概览页顶部、空状态与加载动画；字体 Sora、IBM Plex Sans、JetBrains Mono，自托管子集化的 `woff2`。
6. **效果**：微交互、过渡、玻璃拟态都用变量表达——如 `--material-glass-bg/-blur/-border`、`--motion-duration-fast/-base/-slow`、`--motion-ease-standard/-emphasized`；不引入重型动画库。毛玻璃只用在顶栏、侧栏与浮层，不叠在大面积内容上（`backdrop-filter` 有成本，且低端设备上降级为不透明底，用 `@supports` 与一个 `--material-glass-enabled` 开关控制）。

### 13.5 布局原则

只在合适的地方使用，不是教条：
- **视口固定的应用外壳**：`html, body, #root { height: 100%; overflow: hidden }`；外壳是网格（侧栏、列表、详情，窄屏依次收起为抽屉直至单栏）。
- **组件有固定的外框尺寸，内部分区各自滚动**：每个滚动区域是 `overflow: auto` 的独立容器（弹性布局里祖先链上写 `min-height: 0`），滚动条按主题定制；整页不出现"瀑布式"一直往下滚。
- 例外：日志、长文本、文档类内容在**自己的滚动区**里滚动；确实适合整页流式的页面（登录页、错误页）可以整页滚。
- 因为列表在固定高度的容器里，长列表必须虚拟化（§13.10）。

### 13.6 控制服务（`internal/control/server`，Go）

控制服务是网页控制台的 HTTP 服务进程，是**翻译器**，不是 API 设计：

| 路由 | 说明 |
|---|---|
| `POST /api/op/{op}` | 请求体是 op 的 params（JSON），响应 `{"result": …}` 或 `{"error": {"code","message","request_id"}}`。`{op}` 必须在生成的白名单里（`api.Ops` 中除 `Internal` 类以外的全部）；用 `api.DecodeStrict` 解码，未知字段 400 |
| `GET /api/events` | 推送：合并事件流（`system.events` follow）的 `text/event-stream`，每个事件一条消息（`id` = seq），`?contract=` 带指纹，`Last-Event-ID` 续传，客户端断开即取消；其他流式 op 不经网页 |
| `GET /api/session/channel` | 会话通道：WebSocket（子协议 `airctl.session`），承载会话 op（`service.ext.docker.exec`），帧与 CLI 连接相同（见 docs/spec/api.md 传输段） |
| `GET /api/session` | 当前身份（`identity.whoami`）、环境、语言、已启用的插件列表 |
| `GET /api/contract` | 契约指纹与契约（§14.1），无需登录；`ETag` = 指纹、`no-cache`，`If-None-Match` 命中 304 |
| `GET /api/i18n/{lang}` | 消息目录（§13.9） |
| `GET /plugins/{id}/…` | 插件资源（§13.8） |
| 其它 `GET` | 嵌入的 SPA 静态资源；未知路径回落到 `index.html`（客户端路由） |

要点：
- 路由表由 `api.Ops` 生成（同一个来源也生成前端的 TS 类型，§14.1），所以 CLI、控制服务、前端三处不会各写一份。读 op 也用 `POST`（避免缓存、统一 CSRF 规则）。
- 错误映射（一处）：`AIR-INVALID` → 400、`AIR-DENIED` → 403、`AIR-NOT-FOUND` → 404、`AIR-CONFLICT`/`AIR-CONTRACT` → 409、`AIR-SAFETY-CHECK` → 422、`AIR-UNSUPPORTED` → 501、`AIR-SERVICE-FAILED`/`AIR-COMMAND-FAILED` → 502、`AIR-INTERNAL` → 500、主机代理不可用 → 503。
- 安全：只接受同源请求；所有 `POST` 要求自定义头 `X-AirCreach-Request: 1`（强制预检）和 `Content-Type: application/json`；校验 `Host`（本地模式只接受 `127.0.0.1:<port>`，网关模式是配置的 `web.allowed_hosts`，防 DNS 重绑定）；请求体上限 1 MiB（插件安装不走网页）；响应带 `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。
- 控制服务不缓存、不持久化任何东西（密钥值只在请求内存里经过，敏感 op 的参数已由主机代理按 `Sensitive` 规则处理）。

### 13.7 认证与身份

主机代理认人只有两种依据：直连时是 SO_PEERCRED；经控制服务时是控制服务连接（内部通道已被 `daemon.Admission` 验证）加每个请求里的委托令牌。

**控制服务（`airctl ctl-service`，systemd 以专用账号运行，配置 `<root>/.airctl/etc/ctl-service.json`）**：浏览器经内置网关模块（Caddy 适配器渲染的反向代理）访问控制服务。网关与 Caddy 不持有控制台会话凭据。

- **登录**：`POST /api/login` → 控制服务以无令牌请求调用 `identity.login`；主机代理只接受控制服务账号（`web.delegate_user`）的这个请求，用 argon2id 校验 `identity_accounts` 里的口令（绑定了 TOTP 时用主密钥解开封存的密钥同时校验验证码；连续失败次数与锁定时长来自系统设置 `identity.login.max_failures`、`identity.login.lock_seconds`，默认 5 次、15 分钟），签发随机令牌（库里只存 sha256，绑定账号名与过期时间）。令牌放进 `airctl_session` cookie（HttpOnly、Secure、SameSite=Strict），不出现在响应体里。
- **每个请求**：控制服务把 cookie 里的令牌放进 `api.Request.token`，`via=web`，确认头 `X-AirCreach-Confirm` 原样放进 `confirm`。控制服务按令牌逐请求解析主体（`identity.Bearer`）：令牌存在、未过期、被代表的账号存在且未停用，否则 `AIR-DENIED`。授权按该账号的角色求值：网页用户和他在 CLI 上的权限完全相同，root 级操作也可在网页上做，用 `critical` 档确认。
- **确认档**：主机代理的操作不在定义里标档，而由操作表 `api.Ops` 的 `Spec.Confirm` 导出：`critical`（按住确认，高风险）或 `standard`（点击加确认气泡）。控制服务转发这些操作时按导出的档位检查网页请求的 `confirm`（必须等于 `"<档>:<op>"`）和只读模式，主机代理分派器不再检查。装配检查强制：账号能发的写操作（非 `internal`）必须有档；读操作和 `internal` 写操作（如 `plan.apply`，确认已在控制服务的业务操作上完成）必须没有。
- **退出与吊销**：`POST /api/logout` 调 `identity.logout` 删除会话；`identity.passwd` 改口令后该账号全部会话失效；`identity.account.disable`、`identity.account.delete` 在同一事务里删除该账号的全部会话。
- **上限**：委托连接总数 16（`daemon.MaxDelegate`），每个被代表用户另有并发上限；`web.read_only` 为真时（只用于内部测试）委托连接上的写操作一律拒绝并审计。
- **OIDC**：控制服务额外提供 `/.well-known/openid-configuration`、`/oidc/jwks`（转发只读操作，按协议原样输出 JSON）、`/oidc/authorize`（302 到控制台同意页 `/console/oidc/authorize`）、`/oidc/token`（表单请求，`client_secret_basic` 或 `client_secret_post`；拒绝时按 RFC 6749 返回 `{"error":"invalid_client|invalid_grant|..."}`）。带 `Authorization: Bearer <访问令牌>` 的 `/api/op/*` 请求以 `via=oidc` 转发，与 cookie 会话走同一个 `Bearer`。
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

**系统分区**：主机代理与控制服务来自配置文件的设置归在 system 组：`airctl system config show`（op `system.config.show`，仅管理员）按分区列出主机代理（root、socket、unit 目录、对账间隔、远程 CLI 监听与会话期）、控制服务（unit、委托账号、会话期、只读开关、内部通道方式与监听、OIDC issuer）和各已配置内部通道的证书代数；不含任何密钥材料。同组还有 `system control restart`。改它们是改配置文件并重启主机代理。可在运行时改的设置全部走 `setting.*`（`airctl setting`，见 §7 `control/app/setting`），例如 `airctl setting system set sso.oidc.rotation_grace_seconds 1800`（仅管理员、网页上按住确认）。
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

### 13.8 插件扩展点

目标：别人发布的插件可以在受限范围内扩展界面，但不能拿到宿主页面的权限。（参考上游 komari 的做法与它的缺点：主题与插件都与宿主同源、JS 全权限、iframe 同时开了同源与脚本，沙箱形同虚设；这里反过来设计。）

**形态**：插件是一个目录（静态 HTML/JS/CSS），在宿主页面的**沙箱 iframe** 里运行。

| 项 | 规定 |
|---|---|
| iframe | `sandbox="allow-scripts"`，**不带** `allow-same-origin`（插件是不透明源，读不到 cookie、`localStorage`，也碰不到宿主 DOM）；不带 `allow-forms`、`allow-popups`、`allow-modals`、`allow-top-navigation` |
| 插件路径 | `/plugins/<id>/…`，每个响应带 `Content-Security-Policy: sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'`（`sandbox` 指令使直接打开该 URL 也在沙箱里；`connect-src 'none'` 使插件不能自己发网络请求）；资源另带 `Access-Control-Allow-Origin: *` 与 `Cross-Origin-Resource-Policy: cross-origin`，因为不透明源加载模块脚本需要 CORS |
| 清单 `manifest.json` | `id`（小写短名）、`name`（按语言）、`entry`、`mounts`（挂载点列表）、`ops`（允许调用的 op 白名单，精确名字，无通配）。**没有版本字段**；内容摘要由安装时计算并记录 |
| 挂载点 | 只开放三个：sidebar page（侧栏里的一个页面）、overview card（概览页的卡片，固定高度）、notify detail（通知详情的附加区） |
| 通信 | 只有 `postMessage`。插件 → 宿主：`{type:"op", id, op, params}`；宿主 → 插件：`{type:"result"|"error", id, …}`、`{type:"theme", vars}`（把当前主题的 CSS 变量发给插件，iframe 不继承）、`{type:"locale", lang}`、`{type:"resize"}` 请求 |
| 宿主校验 | 消息的 `event.source` 必须是该插件 iframe 的 `contentWindow`；`op` 必须在清单白名单内；参数 ≤ 256 KiB；每插件 20 次/秒；不支持流式 op |
| 执行 | 宿主以**当前登录用户**的会话调 `POST /api/op/{op}`，带头 `X-AirCreach-Plugin: <id>`；桥再次校验"插件已启用且该 op 在其白名单内"，把 `via` 设成 `web:plugin:<id>`；主机代理照常按该用户本人的权限求值，写操作审计里带插件 id |
| 不能进白名单的 op | `AdminConsole` 类（§13.7）；安装时清单含这类 op 直接拒绝 |

**注册、发现、加载流程**：
1. 管理员在本机运行 `airctl plugin install DIR`：CLI 把目录打成压缩包（≤ 2 MiB，受 4 MiB 帧上限约束），发 `plugin.install`（`AdminConsole`，journal 型）；主机代理校验清单、拒绝路径穿越与未知字段、计算内容摘要，解到 `<root>/.system/plugins/<id>/`（root:root 0755，桥以只读方式读取），写 `plugins` 表，**默认未启用**。
2. `airctl plugin enable ID`：启用（`AdminConsole`）；摘要与记录不一致拒绝。`disable`、`remove` 同理。**安装与启用只能由管理员在本机命令行做，网页上没有上传入口。**
3. SPA 启动时 `GET /api/session` 带回已启用插件及挂载点；侧栏/概览按挂载点创建 iframe，`src=/plugins/<id>/<entry>`。
4. 桥启动时和每次插件列表变化时，对已启用插件的文件重新计算摘要，不一致则该插件不提供服务并发 `warning` 通知。

**daemon 侧模块 `app/plugin`（L4.1）**：

```go
var Contract = module.Contract{
	Module:   "plugin",
	Owns:     []string{"PluginRepo"},
	Requires: []module.Name{"notify.notifier"},
	Provides: []module.Name{"plugin.registry"},
	Emits:    []string{"plugin"},
}
```

| op | 类别 | 效果 | 资源 | 说明 |
|---|---|---|---|---|
| `plugin.install` | AdminConsole | Journaled | plugin | 参数含压缩包；`Sensitive` 否，但审计只记摘要 |
| `plugin.remove` | AdminConsole | Journaled | plugin | 删除文件与记录 |
| `plugin.enable`、`plugin.disable` | AdminConsole | Local | plugin | 只改 `plugins` 表 |
| `plugin.list`、`plugin.show` | RoleRead | Read | none / plugin | 普通用户只看到已启用的（桥用它生成会话里的插件列表） |

`domain/access` 增加资源种类 `Plugin`。CLI：`airctl plugin install DIR | list | show ID | enable ID | disable ID | remove ID`。

```sql
CREATE TABLE plugins(
  id TEXT PRIMARY KEY,
  manifest TEXT NOT NULL,           -- 清单 JSON（已校验）
  digest TEXT NOT NULL,             -- 目录内容摘要（sha256）
  enabled INTEGER NOT NULL DEFAULT 0,
  installed_by TEXT NOT NULL, installed_at INTEGER NOT NULL,
  enabled_by TEXT NOT NULL DEFAULT '', enabled_at INTEGER NOT NULL DEFAULT 0);
```

### 13.9 国际化

网页、CLI、站内通知**共用同一个消息目录**（Go 侧的嵌入式文件，至少 `zh-CN` 与 `en`；这是基础框架里 i18n 任务的产物，本规划只依赖它的键空间约定）：
- 键空间：`err.*`（错误码对应的文案）、`cli.*`、`notify.*`、`web.*`（只有网页用）。
- 前端**不自带目录副本**：运行时 `GET /api/i18n/{lang}` 取桥从嵌入目录输出的 JSON（`ETag` 是内容哈希，浏览器缓存），所以目录只有一个来源，不会漂移。
- 要求通知存"键 + 参数"而不是渲染后的文本，这样每个读者按自己的语言显示；这是对通知模块的约束，由 i18n 任务落实。
- 语言选择：用户设置（`localStorage`）→ `Accept-Language` → `zh-CN`；缺键时回落到 `en`，再缺则显示键名并在开发构建里报警。
- CI 检查：前端源码里出现的每个 `t("web.…")` 键都必须存在于目录（扫描脚本读取桥的 `/api/i18n`）。

### 13.10 性能

目标值（在 CI 里用 `scripts/budget.mjs` 对 `dist/` 做体积预算，超出即构建失败；时间类指标作为手动/定期的度量目标）：

| 项 | 目标 |
|---|---|
| 首屏 JS（外壳 + 首页路由，gzip） | ≤ 120 KiB |
| 首屏 CSS（gzip） | ≤ 25 KiB |
| 单个路由分片（gzip） | ≤ 60 KiB |
| 字体 | 首屏只预加载展示字体与一个正文字重，合计 ≤ 80 KiB（子集化 `woff2`），`font-display: swap` |
| 嵌入的 `dist/` 总大小 | ≤ 2 MiB（直接增加二进制体积） |
| LCP / INP / CLS | ≤ 1.5 s（回环或局域网，冷缓存、普通笔记本）/ ≤ 200 ms / ≤ 0.05 |

手段：
- **路由级代码分割**：每个页面包是一个 `lazy` 路由；悬停导航项时预取。
- **虚拟列表**：服务、通知、审计、日志等长列表只渲染可见行加上下各 10 行；固定行高（或带测量缓存）；目标是 1 万行保持 60 fps。
- **骨架屏**：数据 150 ms 内到则不显示；显示了至少停留 300 ms，避免闪烁；骨架与真实布局同尺寸，CLS 为 0。
- **图片懒加载**：`loading="lazy"` 加 `decoding="async"`，并预留固定宽高比的盒子。品牌图形尽量用内联 SVG/CSS（航迹、等高线），不用位图。
- 数据：同一 op+参数的并发请求去重；列表轮询在标签页不可见时暂停。

### 13.11 构建与两个仓库如何保持一致（不设版本兼容层）

- Node 只在**构建时**使用：AirCLI-Web 自己构建出 `dist/`，`tools/websync` 核对指纹后放进 `internal/webui/site/`，再 `go build`（现行做法见 §7.10）。
- `internal/webui/site/` 不提交构建产物，没有产物时二进制只带占位页，这样没有 Node 的环境也能 `go build`、`go test`。
- 对齐靠两样东西，都不是版本号：
  1. **固定提交**：airctl 记录的子模块提交就是出货的前端，一对一；
  2. **契约指纹**：op 表生成的 TS 类型与内容指纹（§14.1）——后端改了 op 的参数，前端换上新的 `contract.ts` 后编译就会在不匹配处失败，改完才能再固定新提交；连接时与每个请求都校验指纹。
- 改一个 op 的工作流：改 Go → `go run ./tools/apigen`（写 `internal/contract/`）→ 前端复制 `contract.ts` 并修类型错误 → 提交前端 → 更新子模块指针 → `scripts/check.sh` 与前端的构建都通过。
- 开发期可以不嵌入：配置里的 `dev.web_assets_dir`（开发开关，prod/staging 拒绝）让桥直接从磁盘目录或 Vite 的构建输出提供静态资源，便于热更新。

### 13.12 依赖规则与验收标准

- 依赖：`internal/webui/*` 只 import `api`、`apiclient`、标准库（archtest 保证，不得 import `app/*`、`domain/*`）；不 import 任何数据库驱动；前端代码不直接发请求到桥以外的地方（CSP 的 `connect-src 'self'` 兜底）。
- 验收：
  1. 桥：路由表与 `api.Ops` 一致（增删 op 自动变化）；每个错误码的 HTTP 映射有用例；未带 CSRF 头的 `POST` 被拒；错误的 `Host` 被拒；流式 op 断开即取消。
  2. 网关模式：没有证明头、不在回环/unix socket、`Remote-User` 不对应账号，三种情况都得 403；伪造 `as` 的非委托连接得 `AIR-DENIED`；委托连接下 `AdminConsole` 类 op 被拒（对全部此类 op 做表驱动）。
  3. 授权不被绕过：同一用户经网页与经 CLI 对同一 op 得到相同的允许/拒绝（world 测试里用同一份策略数据对照）。
  4. 插件：iframe 的 `sandbox` 属性与响应头 CSP 的快照测试；白名单外的 op 在宿主与桥两处都被拒；插件写操作的审计带 `web:plugin:<id>`；目录被改动后不再提供服务。
  5. 前端：令牌 lint 通过（组件里没有颜色字面量）；三套主题的对比度脚本通过；`prefers-reduced-motion` 下装饰动画关闭；体积预算通过；`t()` 键扫描通过。
  6. archtest：`internal/webui` 的子包依赖规则；`layers.go` 对应行已更新。

---

