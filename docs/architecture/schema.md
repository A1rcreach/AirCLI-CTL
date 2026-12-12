# airctl 架构：SQLite schema、API op 表、CLI 命令面

> 总纲见 `architecture.md`，模块细节见 `modules.md`。
> 这是**全新库**：不从旧库升级、不带迁移代码，也没有 schema 版本号或迁移表。旧数据在部署时按手动迁移清单重建。
> §1–§3 描述当前代码；§4 是规划中的 schema、op 与 CLI 变更（尚未实现，实现时合并进 §1–§3）。

## 1. SQLite schema

位置不变：`/aircreach/.system/state/airctl.db`（root 0600，目录 0700，WAL，`foreign_keys=ON`）。只有 `adapter/sqlite` 能打开它。

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);           -- instance_id

-- 策略 ------------------------------------------------------------------
CREATE TABLE policy_roles(name TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE policy_permissions(
  id INTEGER PRIMARY KEY,
  role TEXT NOT NULL REFERENCES policy_roles(name) ON DELETE CASCADE,
  ops TEXT NOT NULL,
  selector TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX policy_permissions_role ON policy_permissions(role);

-- 服务 ------------------------------------------------------------------
CREATE TABLE services(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  backend TEXT NOT NULL CHECK(backend IN ('systemd','nohup')),
  spec TEXT NOT NULL,                -- spec 契约 JSON；不可能含秘密（只有 secret:// 引用）
  revision INTEGER NOT NULL,         -- CAS，不是版本号
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE approvals(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('run_as','sandbox')),
  spec_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  approved_by_uid INTEGER NOT NULL, approved_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(service, kind));
CREATE TABLE drift_state(
  service TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  drift TEXT NOT NULL,               -- JSON []DriftItem
  since INTEGER NOT NULL, checked_at INTEGER NOT NULL);

-- 秘密（只有引用与元数据） ------------------------------------------------
CREATE TABLE secrets(
  name TEXT PRIMARY KEY,             -- secret://<name> 中的 name
  current INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE secret_versions(
  name TEXT NOT NULL REFERENCES secrets(name) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  path TEXT NOT NULL,                -- state/secrets/<name>/<N>.cred
  cipher_sha256 TEXT NOT NULL,       -- 密文摘要
  state TEXT NOT NULL CHECK(state IN ('active','retiring','retired')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(name, version));
CREATE TABLE secret_bindings(        -- 由 services 写入时同步维护（同一事务）
  secret TEXT NOT NULL REFERENCES secrets(name),
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  credential TEXT NOT NULL,
  PRIMARY KEY(secret, service, credential));

-- 账号与密钥（与旧库同义） --------------------------------------------------
CREATE TABLE groups(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE users(name TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('human','bot','system')), created_at INTEGER NOT NULL);
CREATE TABLE sshkeys(user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(user, fingerprint));

-- 监控 ------------------------------------------------------------------
CREATE TABLE monitor_items(
  path TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL CHECK(category IN ('registered','unregistered','system','ignored')),
  service TEXT NOT NULL DEFAULT '',
  uid INTEGER NOT NULL, gid INTEGER NOT NULL, mode INTEGER NOT NULL, is_dir INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  gone_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE monitor_findings(
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,                 -- 去重键
  kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warn')),
  declared INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX monitor_findings_open ON monitor_findings(key) WHERE resolved_at = 0;
CREATE TABLE monitor_scans(
  id INTEGER PRIMARY KEY,
  mode TEXT NOT NULL CHECK(mode IN ('full','incremental','check')),
  started_at INTEGER NOT NULL, finished_at INTEGER NOT NULL DEFAULT 0,
  complete INTEGER NOT NULL DEFAULT 0,
  entries INTEGER NOT NULL DEFAULT 0, findings INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '');

-- 通知 ------------------------------------------------------------------
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warn','error')),
  subject TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL,
  audience_kind TEXT NOT NULL CHECK(audience_kind IN ('admins','user','group')),
  audience TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_at INTEGER NOT NULL);
CREATE INDEX notifications_aud ON notifications(audience_kind, audience, id);
CREATE UNIQUE INDEX notifications_dedupe ON notifications(dedupe_key) WHERE dedupe_key <> '';
CREATE TABLE notification_reads(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  user TEXT NOT NULL,
  read_at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, user));
CREATE TABLE notification_deliveries(  -- 非 inbox 通道的投递记录（首版恒空）
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  channel TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, channel));

-- journal / 审计 / 事件 ----------------------------------------------------
CREATE TABLE operations(id TEXT PRIMARY KEY,
  idem_key TEXT NOT NULL DEFAULT '',                -- CTL 服务 plan 的幂等键；守护进程自己发起的操作为空
  type TEXT NOT NULL, subject TEXT NOT NULL,
  state TEXT NOT NULL, plan TEXT NOT NULL,          -- 敏感 op 只存 Redacted 计划
  undo TEXT NOT NULL DEFAULT '[]',
  staging TEXT NOT NULL DEFAULT '',                 -- state/staging/<id>（Begin 后才创建）
  principal_uid INTEGER NOT NULL, principal TEXT NOT NULL, -- "user" 或 "internal:reconciler"
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX operations_state ON operations(state);
CREATE UNIQUE INDEX operations_idem_key ON operations(idem_key) WHERE idem_key <> '';  -- 同一个键只建一个操作（plan.query 按它查）
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, user TEXT NOT NULL, op TEXT NOT NULL,
  request_sha256 TEXT NOT NULL,                     -- 敏感 op：Redacted 请求的摘要
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL,
  outcome TEXT NOT NULL, code TEXT NOT NULL, op_id TEXT NOT NULL,
  request_id TEXT NOT NULL,                         -- 分派器生成的请求 ID（日志、响应同一个）
  delegate TEXT NOT NULL,                           -- 代为执行的委托账号；直连为空
  via TEXT NOT NULL,                                -- 请求自报的渠道（web）；只作标注
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id);
-- 身份（app/identity）------------------------------------------------------
CREATE TABLE identity_accounts(user TEXT PRIMARY KEY, role TEXT NOT NULL,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE INDEX identity_accounts_role ON identity_accounts(role);
                                   -- hash：argon2id PHC 串；user 必须是主机账号
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, user TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                                   -- 只存令牌 sha256；账号删除/停用、改口令、退出时删除；过期由清扫删除
CREATE INDEX identity_sessions_user ON identity_sessions(user);
CREATE TABLE identity_oidc_keys(id TEXT PRIMARY KEY, alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')),
  sealed BLOB NOT NULL, public BLOB NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NOT NULL DEFAULT 0);
                                   -- sealed：PKCS #8 私钥经 systemd-creds 加密；public：PKIX 公钥
                                   -- retired_at=0 为该算法的当前密钥；换下后继续验证到 retired_at + oidc.key_grace_seconds（读取时计算，不落库），之后由清扫删除
CREATE TABLE identity_oidc_clients(id TEXT PRIMARY KEY, sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')),
  secret_sha256 TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL, account TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
                                   -- secret_sha256 空 = 公开客户端；account = client credentials 令牌代表的账号
CREATE TABLE identity_oidc_codes(code_sha256 TEXT PRIMARY KEY, client TEXT NOT NULL, account TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
                                   -- 授权码只存 sha256，兑换即删除；过期由清扫删除
-- 运行时设置（app/settings）------------------------------------------------
CREATE TABLE settings(key TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
                                   -- 只存被管理员改过的项；键、默认值与取值范围由 domain/setting 登记，没有行即用默认值
-- 网关（app/gateway）-------------------------------------------------------
CREATE TABLE gateway_sites(name TEXT PRIMARY KEY, site TEXT NOT NULL, updated_at INTEGER NOT NULL);
                                   -- site：domain/gateway.Site 的 JSON（hosts、cert、routes）；不含任何凭证
CREATE TABLE events(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
  subject TEXT NOT NULL, data TEXT NOT NULL);
```

旧库 → 现库对照（只给手动迁移参考，没有代码）：`unit_backups` 删除（unit 改为 drop-in，不再保存原文）；`services.unit/state/unit_digest` → spec 内 `unit.name` + `installed` + `artifact_digest`；`approvals.user/grp` 删除（身份就在 spec 里，批准绑定 spec 摘要）；新增 `policy_roles`、`policy_permissions`、`drift_state`、`secrets*`、`monitor_*`、`notification*`；`audit` 新增 `rule`；`operations` 新增 `staging`、`principal`。

文件布局新增：`state/secrets/`（0700）、`state/secrets/<name>/<N>.cred`（0600）、`state/staging/<op_id>/`（0700，提交或回滚后删除）。

### 1.x CTL 服务自有库 `ctl.db`

CTL 服务（控制面）的库在 `/var/lib/airctl/ctl.db`（`internal/control/adapter/sqlite`）。目录由 `airctl.service` 的 `StateDirectory=airctl` 建立，必须是 0700，库文件 0600，否则拒绝打开（`AIR-UNSAFE`）。打开参数与守护进程库相同（WAL、`synchronous(FULL)`、外键、单连接写），没有 schema 版本和迁移。表：`meta`、`identity_accounts`（不再有 `role` 列）、`identity_sessions`、`identity_oidc_keys`、`identity_oidc_clients`、`identity_oidc_codes`、`policy_roles`（`builtin`、`current_version`）、`policy_role_versions`（角色规则的不可变版本）、`policy_assignments`（账号 × 角色）、`services`（完整规格）、`approvals`、`secrets`、`secret_versions`、`secret_bindings`、`host_users`、`host_groups`（主机账号与组的业务标签）、`sshkeys`、`gateway_sites`、`monitor_findings`、`notifications`、`notification_reads`、`notification_deliveries`、`settings`、`audit`（每个请求一条 `intent` 与一条 `result`，`exec_seq` 对上守护进程的 `exec_log`）、`event_cursor`（从守护进程发件箱取件的游标）。DDL 以 `internal/control/adapter/sqlite/sqlite.go` 为准。

## 2. API op 表

类别列即各模块 op 表里声明的 `access.Class`；★ = 新增 op；S = Sensitive；W = 写；资源列是资源载入器载入的东西。权威的 op/类别/效果表是 `docs/spec/api.md`（由测试与代码核对）。

| op | 类别 | W | S | 资源 |
|---|---|---|---|---|
| system.whoami / system.health / system.status / system.events | PublicRead | | | none |
| service.create ★语义变更 | ServiceOp | W | | service（Proposed） |
| service.update ★ | ServiceOp | W | | service（现有 + Proposed） |
| service.delete / install / uninstall / start / stop / restart / enable ★ / disable | ServiceOp | W | | service |
| service.list / show ★ / status / logs | PublicRead（Scope 裁剪） | | | service 或 none |
| service.unit | AdminOnly | | | service |
| service.backup | ServiceOp | W | | service |
| service.adopt / register | AdminOnly（不可下放） | W | | service |
| service.run_as.approve / run_as.revoke / sandbox.approve / sandbox.revoke（`app/service/approval`） | AdminOnly（不可下放） | W | | service |
| service.set_desired | ServiceOp（Proposed 的 policy=auto 要求 Plain） | W | | service |
| reconcile.plan | PublicRead（只有能 apply 的主体拿到 plan id） | | | none/service |
| reconcile.apply | ServiceOp（对计划里每个服务都要命中） | W | | 计划内服务集合 |
| reconcile.status ★ | PublicRead | | | none |
| reconcile.correct ★ | InternalOnly | W | | service |
| monitor.items ★ / monitor.findings ★ | AdminOnly | | | none |
| monitor.scan ★ | AdminOnly | W（只写 monitor_*） | | none |
| monitor.check ★ | ServiceOp | | | service |
| secret.set ★ / secret.rotate ★ | AdminOnly（不可下放） | W | S | secret |
| secret.list ★ / secret.show ★ | AdminOnly | | | secret |
| secret.delete ★ / secret.prune ★ | AdminOnly（不可下放） | W | | secret |
| notify.list ★ / notify.count ★ | PublicRead（Scope=own/full） | | | none |
| notify.read ★ / notify.unread ★ / notify.read_all ★ | SelfOrAdmin（Owner=调用者） | W（只写 notification_reads） | | notification |
| user.* / group.* | AdminOnly（list/show 为 PublicRead） | W | | user/group |
| sshkey.list | SelfOrAdmin | | | sshkey |
| sshkey.add / disable / enable / revoke / rotate | SelfOrAdmin | W | | sshkey |
| sshkey.generate / sshkey.cleanup | AdminOnly | W | | user |
| sshd.show / sshd.set | PublicRead / AdminOnly | | | system |
| apt.install | AdminOnly | W | | system |
| audit.exec.list / verify / anchor | AdminOnly | | | system |
| policy.show / role.create / role.delete ★ | AdminOnly（不可下放） | W | | system |
| identity.account.list / create / delete / disable / enable / set_role / bind / unbind | AdminOnly（Local；delete、disable、set_role、bind、unbind 为 hold，其余 click；delete、disable 同时吊销会话） | | | account |
| policy.grant ★ / policy.revoke ★ | AdminOnly（不可下放） | W | | system |
| identity.whoami | PublicRead | | | 任意 |
| identity.login / identity.logout | 只接受 CTL 服务账号的连接（Local，click） | | | system |
| identity.passwd | SelfOrAdmin（Local，click；改后该用户会话全部失效） | | | user |
| gateway.site.list | PublicRead | | | system |
| gateway.site.set | AdminOnly（click） | W | | system |
| gateway.site.delete / gateway.apply | AdminOnly（hold；apply 经 Caddy 管理接口校验并热加载） | W | | system |
| policy.explain ★ | PublicRead（只能解释自己；admin 可 `--subject`） | | | 任意 |

`notify.read`/`unread`/`read_all` 与 `monitor.scan` 的效果是 `module.Local`：只写自己的表，不进 journal（没有外部副作用），不占 journal 写锁（依赖存储的单写者），照样审计。

## 3. CLI 命令面（新增/变化部分）

```
airctl service create NAME --kind K [--backend systemd] --exec ARG... [--workdir D] [--env K=V]... [--env-path K=REL]...
                           [--run-user U --run-group G] [--restart R] [--rw-path REL]... [--hardening strict|relaxed]
                           [--credential NAME=secret://REF[,deliver=file|env:KEY|arg:N]]...
                           [--monitor-path P]... [--port N]... [--container C]... [--external-dep P]...
                           [--depends-on NAME]...           # 预留：只存储展示
airctl service update NAME --from-file spec.json            # 整体替换（CAS）
airctl service show NAME [--json]                           # 契约 + Facts + 漂移摘要
airctl service set-desired NAME [--state running|stopped] [--enabled true|false] [--policy report|apply|auto]
airctl reconcile plan [NAME...] | apply PLAN_ID | status
airctl monitor items [--unregistered|--registered] | findings [--open] | scan | check NAME
airctl secret set NAME [--from-stdin] | rotate NAME [--from-stdin] | list | show NAME | delete NAME | prune NAME
airctl notify list [--unread] [--topic T] [--severity S] | read ID...|--all | unread ID... | count
airctl policy show | role create NAME | role delete NAME | grant ROLE --ops OP... [--service N]... [--kind K]... [--allow-privileged]
             | revoke ID | explain [--as USER] OP [RESOURCE]
airctl ui [--port N]                                        # 本地通知页（无特权，127.0.0.1）
airctl user create NAME --kind human|bot|system
```

退出码：0 成功；1 业务失败/warn（`monitor check` 的 warn）；2 拒绝或 fail（`monitor check` 的 fail）；3 连接/协议错误。

## 4. 规划中的变更（尚未实现）

### 4.1 表改名：`ssh_keys` → `sshkeys`

术语表（`architecture.md` §10）里这个概念叫 `sshkey`（包、op 前缀、CLI、资源种类），表名却是 `ssh_keys`，是唯一没跟上的地方。改名为 `sshkeys`（表名保持"复数名词"的写法，与 `services`、`secrets`、`approvals` 一致）。列、主键、语义不变；`docs/spec/schema.md`、`docs/operations/manual-migration.md` 与 `adapter/sqlite` 里的 SQL 一并改。**已完成**（代码与本文 §1 的 DDL 都已是 `sshkeys`；已有库的手动 SQL 见 `manual-migration.md` §7.3）。

### 4.2 `audit` 表（详见 `modules.md` §9.6）

新增列 `phase`、`ref_seq`、`request_id`、`via`、`module`、`object_kind`、`object`；`user` 改名 `actor`；`outcome` 增加 `pending`（意图记录）；新增 6 个索引（`ts`、`module+ts`、`op+ts`、`object_kind+object+ts`、`actor+ts`、`request_id`）和一个部分索引（`ref_seq != 0`）。

### 4.3 `meta` 表

新增一行 `environment`（`dev`/`staging`/`prod`），库首次创建时写入；之后每次启动与配置的环境核对，不一致拒绝启动（`modules.md` §12.5）。

### 4.4 没有新表的能力

备份（文件在 `<state>/db-backups/`，登记簿是目录本身）、指标（内存）、环境（配置文件）都不加表。文件布局新增：`state/db-backups/`（0700）、`state/db-backups/pre-restore-<UTC 时间>/`、`state/restored.json`（恢复标记，下次启动消费后删除）。

### 4.5 新增与变化的 op

| op | 类别 | W | 资源 | 说明 |
|---|---|---|---|---|
| `audit.exec.list` | AdminOnly | | system | 参数增加 `from`、`to`、`module`、`op`、`object`、`actor`、`result`、`request_id`、`before_seq`、`limit` |
| `audit.exec.show` ★ | AdminOnly | | system | 一条记录及配对的意图/结果 |
| `backup.create` ★ | AdminOnly | 本地写 | system | 立即备份 |
| `backup.list` ★ | AdminOnly | | system | |
| `backup.show` ★、`backup.verify` ★ | AdminOnly | | backup | |
| `backup.prune` ★ | AdminOnly | 本地写 | system | `dry_run` 只列出 |
| `metrics.show` ★ | AdminOnly | | system | 指标族 JSON；`text=true` 返回文本 |
| `system.status` / `system.whoami` | PublicRead | | none | 结果增加 `environment`、`release` |

资源种类新增 `backup`。写 op 全部走 §9 的"先意图后结果"。

### 4.6 新增的 CLI

```
airctl audit exec list [--since D|RFC3339] [--until RFC3339] [--module M] [--op OP] [--object NAME|KIND:NAME]
                  [--actor U] [--result ok|error|denied|invalid] [--request-id ID] [--before SEQ] [--limit N]
airctl audit exec show SEQ
airctl backup create [--note TEXT] | list | show ID | verify ID | prune [--dry-run]
airctl metrics [--text]
airctl admin restore (ID | --file PATH) [--force] [--discard-unfinished] [--start] [--stop]
airctl admin config show [--sources]
airctl daemon --env ENV [--config-dir DIR]        # 隐藏命令；--listen 删除，改用配置的 dev.socket
```

### 4.7 网页前端带来的变化（详见 `modules.md` §13）

- 线协议：`Request` 增加可选字段 `as`（委托连接代表的主机用户）与 `via`（渠道标注）；`Response` 增加可选 `request_id`。
- 策略类别新增 `AdminConsole`：管理员专用，且只能经非委托的直连；`policy.role.create/role.delete/grant/revoke`、`identity.account.*` 写操作、`user.sudo.grant/revoke`、`sshd.set`、`service.run_as.approve`、`service.sandbox.approve` 与全部 `plugin.*` 写 op 归入此类（实现时这些 op 的类别从 `AdminOnly` 改为 `AdminConsole`）。
- 新增 op（`plugin.*`，模块 `app/plugin`）：

| op | 类别 | W | 资源 | 说明 |
|---|---|---|---|---|
| `plugin.install` ★ | AdminConsole | W（journal） | plugin | 参数含压缩包（≤ 2 MiB） |
| `plugin.remove` ★ | AdminConsole | W（journal） | plugin | |
| `plugin.enable` ★、`plugin.disable` ★ | AdminConsole | 本地写 | plugin | |
| `plugin.list` ★、`plugin.show` ★ | PublicRead | | none / plugin | 普通用户只看到已启用的 |

- 新表：

```sql
CREATE TABLE plugins(
  id TEXT PRIMARY KEY,
  manifest TEXT NOT NULL,
  digest TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  installed_by TEXT NOT NULL, installed_at INTEGER NOT NULL,
  enabled_by TEXT NOT NULL DEFAULT '', enabled_at INTEGER NOT NULL DEFAULT 0);
```

- 文件布局新增：`<root>/.system/plugins/<id>/`（root:root 0755，桥只读）。
- 新增 CLI：

```
airctl plugin install DIR | list | show ID | enable ID | disable ID | remove ID
airctl ui                                  # 本地模式：现在提供完整的网页控制台
airctl web [--env ENV]                     # 网关模式：由 airctl-web.service 以专用账号运行
```

- 配置新增 `web` 段：`enabled`、`listen`（回环地址或 `unix:/path`）、`allowed_hosts`、`delegate_user`；开发开关 `dev.web_assets_dir`。

### 4.8 接口契约、升级、多机带来的变化（详见 `modules.md` §14–§16）

- `api.Spec` 增加 `Result func() any`（结果类型的零值指针），契约生成器据此输出结果类型；`system.status` 结果增加 `contract`（契约指纹）。
- `meta` 表在 `environment` 之外再记一行 `host`（`host.id`），启动时与配置核对。
- 预留（现在不建）：审计表增加 `host` 列；`meta` 增加 `schema_fingerprint`（DDL 内容哈希，用于正式发布后的数据库迁移判断）。
- 新增 CLI：

```
airctl admin upgrade [--allow-socket-restart] [--prune]     # 由新版本的二进制执行；admin install 只做首次安装
airctl daemon --check                                        # 隐藏：影子运行预检
```

- 配置新增：`host.id`；`contract.degrade`（预留，开发阶段不允许开启）；`peers`（预留，非空拒绝启动）。

