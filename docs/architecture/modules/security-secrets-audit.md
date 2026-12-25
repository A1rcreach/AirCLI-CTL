# 密钥、两层审计、业务 SSO/OIDC 与防火墙

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md)

---

## 5. 密钥（secret）

### 5.1 职责

- ctl.db 只存 `secret://<name>` 引用和元数据，**永不**存明文；
- 真值由主机代理用 systemd-creds 加密后单独落盘（`<root>/.airctl/secrets/services/<name>/<v>.cred`）；
- 服务通过 systemd `LoadCredentialEncrypted=` 拿到明文（systemd 启动服务时解密到服务私有的 `$CREDENTIALS_DIRECTORY`）；
- 秘密**永不**出现在 unit 文件、审计、API 响应、事件、通知、journal 计划、日志里；
- 轮换（rotate）是一等操作，轮换后的重投递见 §4.4。

### 5.2 层与包

| 包 | 层 |
|---|---|
| `internal/secretref` | L0（两面共用）：引用语法、名称校验、版本路径 |
| `internal/control/domain/secret` | 控制面 L1：备注的边界 |
| `internal/control/app/secret` | 控制面 L4.1：元数据、版本、绑定与重投递队列（ctl.db `secrets`、`secret_versions`、`secret_bindings`、`secret_redeliveries`） |
| `internal/app/plan`（`Secrets` 执行器：`secret.version.seal`、`secret.version.remove`） | 主机代理 L4.1 |
| `internal/spi`（`Creds`）、`internal/host/creds` | SPI / host：经 `execx` 调 `systemd-creds encrypt`，固定 argv，明文只走 stdin |
| `cmd/airctl` 的隐藏命令 `__credexec` | 读 `$CREDENTIALS_DIRECTORY/<name>`，按 `env:`/`arg:` 注入后 `execve` 目标（无 shell） |

### 5.3 关键接口

```go
// internal/secretref
type Ref struct{ Name string } // secret://<name>，例如 komari-agent/token
func Parse(s string) (Ref, error)
func ValidName(name string) error
func VersionPath(stateDir string, r Ref, v int) string // <root>/.airctl/secrets/services/<name>/<v>.cred

// internal/spi
type Creds interface {
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, error)
	Check(ctx context.Context, ciphertext []byte) error  // 证明能解密，不返回值
	Open(ctx context.Context, ciphertext []byte) ([]byte, error) // 只有 app/linkca 调用（archtest creds-open）
	KeyMode() string
}

// internal/control/port
type SecretRepo interface {
	GetSecret(name string) (SecretMeta, error)
	ListSecrets() ([]SecretMeta, error)
	PutSecret(m SecretMeta, expect int64) error
	DeleteSecret(name string, expect int64) error
	PutVersion(v SecretVersion) error
	ListVersions(name string) ([]SecretVersion, error)
	Bindings(name string) ([]SecretBinding, error) // 服务、凭据名、已投递版本
	PutRedelivery(r Redelivery) error
	DeleteRedelivery(r Redelivery) error
	// …
}

// internal/api
// Sensitive op 的参数：字段带 audit:"keep"/audit:"drop"，tools/redactgen 生成投影；审计哈希、journal、日志只用 api.Document 的结果
```

### 5.4 流程

秘密操作一律为 `authorized`，可由 `secret.*` 按家族授予，不进入 `member` 内置模板：`secret.set`、`secret.rotate`（写，standard，Sensitive）、`secret.list`、`secret.show`（读，只有元数据）、`secret.delete`、`secret.prune`（写，critical）。

**设置（`secret.set`）**：CLI 从 TTY 无回显读取（或 `--from-stdin`）；审计哈希按 `Redacted()` 求；控制服务发一个 `secret.version.seal` 步骤（版本 1，值内联在 plan 里），plan 提交后写 `secrets`、`secret_versions` 并发 `secret.set` 事件。主机代理写 journal 与审计前由 `Plan.Redacted` 去掉值。

**绑定**：服务契约的 `Credentials[i].Ref` 写 `secret://…`；install 时服务模块读当前版本，用 `secretref.VersionPath` 推出路径渲染 `LoadCredentialEncrypted=`，并把每个凭据投递的版本记进 `secret_bindings`。引用不存在的 secret 在 install 时 `AIR-NOT-FOUND`。

**`env:`/`arg:` 交付**：渲染为 `ExecStart=<airctl> __credexec --env KOMARI_TOKEN=token -- <argv…>`，明文只在被启动进程的内存里。

**轮换（`secret.rotate`）**：CAS 写元数据，旧的 active 版本标 retiring，新版本 active，发 seal 步骤；同一事务里给每个绑定服务写一条待重投递记录（`secret_redeliveries`），提交后由服务模块的重投递循环逐条作为独立请求投递。重投递失败不算轮换失败：旧版本保持投递，prune 保留它。

**清理（`secret.prune`）**：只删没有任何绑定还记录为已投递的 retiring 版本；只剩在用版本时 `AIR-CONFLICT`。主机代理底线：被任何 unit drop-in 引用的版本文件拒绝删除。删除前密文存进 journal 备份，可回滚。

**删除（`secret.delete`）**：有绑定服务则 `AIR-CONFLICT`；否则每个未 retired 的版本发一个 `secret.version.remove` 步骤，提交后删记录。

### 5.5 依赖规则

- 加密只在主机代理：`spi.Creds.Encrypt` 的调用方是 `app/plan` 的执行器（secret 版本、`cred.seal`、站点私钥）和 `app/linkca`；`Open` 只给 `app/linkca`。控制服务没有任何 `spi` 接口。
- `host/creds` 经 `execx` 调用 systemd-creds，argv 固定，明文写 stdin，环境变量白名单为空。
- 任何 API 结果类型不得有名为 `Value`/`Plaintext`/`Token` 的字段（`api` 包反射测试）。

### 5.6 验收标准

1. **秘密不出现扫描**：用随机 32 字节高熵测试值跑 set → bind → install → rotate → uninstall → delete 全流程，之后在以下位置做字节级搜索都找不到该值（也找不到其 base64/hex）：`airctl.db`（含 WAL）、`.airctl/{data,secrets,backups,tmp}` 下除 `.cred` 外的全部文件、`/etc/systemd/system/*`、主机代理 journald 输出、审计表、事件表、通知表、全部 API 响应、崩溃套件留下的 journal 计划。`[harness]`
2. `.cred` 文件：0600 root，目录 0700；`systemd-creds decrypt` 能还原；服务内 `$CREDENTIALS_DIRECTORY/token` 内容等于测试值，服务以外的用户读不到。`[harness]`
3. 审计 `request_sha256` 对同一请求、不同秘密值相同（证明哈希不含明文）。
4. `services.spec` 写入含明文的 `env` 秘密 → `AIR-SAFETY-CHECK`；直接改库塞入明文后主机代理启动自检报错并拒绝启动该服务的任何写 op。
5. 轮换崩溃套件：每个 journal 状态点 kill -9，恢复后要么全在旧版本、要么全在新版本，服务 active。
6. 孤儿清扫：在 `Begin` 之前注入崩溃（测试钩子先写 staging 文件）→ 重启后 staging 被清空，并记一条事件。
7. `secret.list` 只返回元数据（名字、当前版本、绑定服务、时间），无任何值字段。

---

---

## 9. 两层审计（exec_log 与控制服务 audit）

审计分两层，各在自己的进程和库里，**两层都是写不进就拒绝**（读和写都一样）：主机代理的 `exec_log` 记"机器上执行了什么"，控制服务的 `audit` 记"谁凭什么规则请求了什么"。两层用 `exec_seq` 串起来：控制服务的结果记录带上主机代理为这个 plan 写的结果记录的 seq。

### 9.1 主机代理：exec_log（`internal/app/audit`，airctl.db）

- **每个请求两条记录**：分派器（`app/dispatch`）在处理器运行之前写一条意图记录（`phase=intent`），运行之后写一条结果记录（`phase=result`），两条同一个 `request_id`。意图写不进，请求以 `AIR-INTERNAL` 拒绝，处理器不运行（`TestExecLogFailureRefusesAll`，读 `state.*` 也一样）。处理器之前就被拒绝的请求（参数错误、未授权、未确认、TCP 上的明文……）在一个事务里写意图和结果；写不进则回复 `AIR-INTERNAL`，请求照样不执行。`state.target` 这类不改机器的应答在回复之前写这一对记录，写不进就不回复结果。
- **内容**：时间、阶段、调用者（uid、pid、用户、委托、via）、op、请求 sha256、决定与规则、结果（ok/error、错误码、原因）、journal 操作 id、链哈希。Journaled 操作（`plan.apply` 等）的意图记录在 `body` 里保存去掉敏感字段的请求（`Plan.Redacted`：secret 版本的明文不进库），结果记录保存回复：plan 的状态和各步骤的结果（`api.StepResult`：意图、目标、写下的机器对象）。读操作的 `body` 为空。
- **结果写失败**：已经执行的不能撤回。分派器把失败报给调用者（"已执行但结果没写进，下次启动补结算"），不只记日志。
- **启动补结算**：journal 恢复之后，`Module.Settle` 用专门查询 `OpenIntents`（索引 `(request_id, phase)`，只取没有结果的意图）找出崩溃留下的请求：`plan.apply` 按意图里的幂等键查 journal 操作，已提交写 ok（带 op id），否则写 `AIR-INTERRUPTED`；其它请求一律 `AIR-INTERRUPTED`（`TestSettleOpenIntents`；崩溃套件在每个 plan.apply 用例恢复后检查补结算的结果与 journal 状态一致，且没有悬空的 plan 意图）。
- **哈希链**：每条记录的哈希覆盖上一条的哈希和本条全部字段（含阶段与 body）；`audit.exec.verify` 校验整条链并定位第一条坏记录。
- **送到 journald**：`Module.Sync` 从持久化的位置（meta `exec_log.journald_seq`）起把每条记录写进 journald（`MESSAGE_ID=airctl-exec-log`，字段 `AIRCTL_EXEC_SEQ`、`AIRCTL_EXEC_PHASE`、`AIRCTL_EXEC_REQUEST`、`AIRCTL_EXEC_HASH`），送出后才推进位置，所以至少送达一次（重复的按 seq 识别）。启动时、每 10 秒（`audit.SyncEvery`）、关闭时各同步一次；`audit.exec.flush` 立即同步。journald 写不进只告警，下次从同一位置接着送，不拒绝操作（`TestSyncToJournaldAtLeastOnce`）。

### 9.2 控制服务：audit（`internal/control/app/audit`，ctl.db）

- **每个请求两条记录**：控制面分派在授权判定之后、处理器之前写意图（决定、规则、原因、资源），之后写结果（ok/error、错误码、`exec_seq`）。被拒绝的请求同样一条意图一条结果。意图写不进以 `AIR-INTERNAL` 拒绝，读写都一样，什么也不改（`TestCTLAuditFailureRefuses`）；结果写不进时把失败报给调用者。每个请求恰好一条意图加一条结果（`TestWriteOpsAudited`）。控制服务自己发起的动作（证书续期、自动纠正、密钥轮换后的重投递）是内部主体经 `Dispatch` 发的普通请求，写同样的两条记录：actor 为主体名、via 为 `internal`、`reason_code` 写明用途（`auto-renew`、`auto-correct`、`secret-rotated`）。
- **补结算**：控制服务启动时和之后每轮 Settle，用专门查询 `OpenIntents(upTo)`（索引 `(request_id, phase)`）取出 upTo（启动时的链头）以内没有结果的意图，按 `plan.query` 的状态补写：committed → ok（带 exec_seq），rolled_back → `AIR-INTERRUPTED`，仍在恢复的留到下一轮；主机代理没收到 plan 时看控制服务自己有没有提交：分派器把请求放进处理函数的 context（`port.WithRequest`）；本地请求只能有一个 ctl.db 写事务（第二次 `Write` → `AIR-INTERNAL`，要分步的走 plan，`Plan()` 必须在任何写之前），这个事务里同时写一行 `request_commits(request_id, kind, reason)`（写入结果记录时同一事务删掉）；处理函数用 `port.CommitWith(err)` 提交并返回业务错误时，kind 与 reason 记下该错误。有标记且没有等待 plan 的 `plan_pending` → 按 kind 补 ok（无 exec_seq）或对应错误码，否则 `AIR-INTERRUPTED`。业务事件在同一事务里 `events.Log.Append`，提交后 `Published`。对所有控制服务本地写统一生效。不再每次扫描整条审计链。
- **查询**：`audit.authz.list`、`audit.authz.verify`（authorized），哈希链与主机代理相同的规则。两层的记录都带 `target`（请求所针对的对象 `kind:name`，无名对象只有 kind，无对象为空；主机代理的 plan.apply 记控制服务请求的对象，由 plan 的 `target` 带来），执行层另带 `delegate`、`via`；两个 list 在服务端按 `kind`、`subject`、`op`（可前缀）、`outcome`、`target`（精确）、`via`（入口；`web` 也匹配 `web:<插件>`）、`request_id` 与时间范围过滤，游标绑定全部过滤条件。

### 9.3 op 与 CLI

| op | 层 | 类别 | 说明 |
|---|---|---|---|
| `audit.exec.list` | 主机代理 | authorized / Read | 最近的 exec_log 记录（含阶段、request_id） |
| `audit.exec.verify` | 主机代理 | authorized / Read | 校验 exec_log 哈希链 |
| `audit.exec.flush` | 主机代理 | authorized / Read | 立即把未送出的记录写进 journald |
| `audit.authz.list`、`audit.authz.verify` | 控制服务 | authorized / Read | 控制服务审计的查询与校验 |

`airctl audit exec list|verify|flush`，`airctl audit authz list|verify`。

### 9.4 数据模型

- airctl.db `exec_log`：`seq`、`ts`、`phase`（intent/result）、`uid`、`pid`、`account`、`op`、`target`、`request_sha256`、`decision`、`rule`、`reason_code`、`detail`、`outcome`、`code`、`op_id`、`request_id`、`delegate`、`via`、`body`、`prev_hash`、`hash`；索引 `exec_log_request(request_id, phase)`。journald 位置存在 `meta`。
- ctl.db `audit`：`seq`、`ts`、`phase`、`request_id`、`account`、`via`、`op`、`target`、`request_sha256`、`decision`、`rule`、`reason_code`、`detail`、`outcome`、`code`、`exec_seq`、`roles`、`authz_revision`、`prev_hash`、`hash`；索引 `audit_request(request_id, phase)`。

### 9.5 依赖规则与验收

- 只有两层的分派器写审计；用例模块不直接写。exec_log 的记录器是 `app/audit`（`Provides audit.recorder`），控制服务的是 `control/app/audit.Log`。
- 验收：`TestExecLogFailureRefusesAll`、`TestSettleOpenIntents`、`TestSyncToJournaldAtLeastOnce`、`TestCTLAuditFailureRefuses`、`TestCTLStoreAuditFailureRefuses`、`TestWriteOpsAudited`、`TestSEC_AUD_TamperEvidentChain`（篡改定位、记录进 journald）、`TestSEC_AUD_AuthorizationChain`、崩溃套件的补结算检查。

补充（哈希链校验语义）：主机代理与控制面均使用 `internal/primitive/hashchain` 的 `Verifier` 以 O(1) 内存流式校验审计链，维护显式 `broken` 状态——一旦遇到首条损坏记录（`Seq` 断号或非 1 起始、`Prev` 不匹配、重算哈希不匹配）即锁死失败态并记录首条 `badSeq`，防止后续记录覆盖或掩盖断裂点。

---

## 18. 业务单点登录与 OIDC（sso）

- **职责**：为托管业务应用提供独立身份域。实现位于 `control/app/sso`、`control/domain/{sso,oidc}`、`control/server/sso.go`。业务账号、会话、前向认证票据与 OIDC 提供方都在这一域。
- **两套身份**：控制台账号在 `identity_accounts`，会话 cookie 为 `airctl_session`，API 令牌前缀为 `actl_`。业务账号在 `sso_accounts`，会话 cookie 为 `airctl_sso_session`。控制台登录、控制台会话与 `/api/op/*` 只认控制台身份。业务会话与 OIDC 访问令牌只用于本节列名的业务端点。
- **业务 HTTP**：`/sso/login`、`/sso/logout`、`/sso/ticket`、`/sso/forward-auth`。前向认证使用 Ed25519 票据签名。
- **OIDC HTTP**：`/sso/oidc/.well-known/openid-configuration`、`/sso/oidc/jwks`、`/sso/oidc/authorize`、`/sso/oidc/token`、`/sso/oidc/userinfo`。授权码流程要求 PKCE S256。未持有 `airctl_sso_session` 的授权请求转到 `/sso/login?rd=` 并带回原授权地址。访问令牌以 `Authorization: Bearer` 提交给 `/sso/oidc/userinfo`，返回 `sub`、`preferred_username`、`name`、`email` 与 `groups`。
- **签名与配置**：签名算法为 `EdDSA`、`ES256`、`RS256`，按算法轮换。宽限期由系统设置 `sso.oidc.rotation_grace_seconds` 决定。issuer 取控制服务配置 `oidc_issuer`；该值为空时 OIDC 提供方关闭。
- **管理**：管理员通过 `sso.account.*`、`sso.session.*`、`sso.key.rotate`、`sso.oidc.client.list/create/delete`、`sso.oidc.key.list/rotate` 管理本域。控制台页面为 `/governance/sso/users`、`/governance/sso/oidc`、`/governance/sso/tickets`。CLI 为 `airctl sso`。
- **密钥**：OIDC 签名私钥与前向认证票据私钥经控制服务主密钥 AES-256-GCM 封存，附加认证数据绑定表名、行主键与用途（`port.Binding`，含 `Table`、`Row`、`Purpose`；其中 `sso_oidc_keys` 的用途取算法列 `alg`，其余封存列为固定用途字面量，由 `internal/archtest` `sealed` 规则校验注册于 `port.SealedColumns`）。

---

---

## 19. 主机防火墙（nftables）

- **主机防火墙（`internal/host/nftables`、`internal/control/domain/firewall`）**：通过固定参数执行 `nft` 管理主机侧受控防火墙规则。
