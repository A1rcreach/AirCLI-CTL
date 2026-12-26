# 通知外送与声明式加密备份（notify / backup）

> 返回总索引：[模块设计索引](../modules.md) · 系统总纲：[architecture.md](../architecture.md)

---

## 6. 通知模块（notify）

### 6.1 职责

给人看的收件箱，在控制服务。生产者（reconcile、monitor、secret、cert、gateway、service 的重投递、policy 的预置模板检查、telemetry 告警）交草稿；通知存 ctl.db、按受众投递到已启用的**通道**。首个通道是收件箱本身（已读/未读按账号记录），账号经 API、CLI 和网页控制台查看与标记；外发通道已完整支持四种适配器：`webhook`（`control/adapter/webhook`）、`slack`（`control/adapter/slack`）、`telegram`（`control/adapter/telegram`）与 `smtp`（`control/adapter/smtp`），由统一管道负责路由、静默、抑制、熔断、重试与死信队列。

主机代理的模块也能产生通知：主机代理的 `module.Notifier` 把草稿作为 `notify.drafted` 事件写进发件箱，控制服务的读取器（§7.9）把它交给收件箱（每个事件键只入库一次）。

### 6.2 层与包

| 包 | 层 |
|---|---|
| `internal/control/domain/notify` | 控制面 L1：草稿、受众、校验 |
| `internal/api` 的 `NotifyDraft` | 主机代理送来的草稿的线格式（事件 `notify.drafted` 的数据，带 json 名）；控制服务的 feed 转成 `control/domain/notify.Draft` 后由收件箱校验，主机代理没有自己的通知模型 |
| `internal/control/port`（`NotificationRepo`、`ChannelSender`） | 控制面端口 |
| `internal/control/app/notify` | 控制面 L4.1：用例、收件箱、通道投递、清理 |
| `internal/control/adapter/webhook` | Webhook 外发通道实现（`netguard` + `tmpl` + HMAC） |
| `internal/cli`（`notify` 命令组）、`internal/control/server`（网页控制台的通知页） | 客户端 |

### 6.3 关键接口

```go
// internal/control/domain/notify
type Severity string     // info|warn|error
type AudienceKind string // admins|account|role
type Audience struct{ Kind AudienceKind; Value string } // 账号名或角色名；admins 为空
type Draft struct {
	Topic     string // "service.drifted"、"monitor.external_dep"、"secret-redeliver-failed" 一类
	Severity  Severity
	Subject   string
	Title     Text // notify.* 目录键与占位符参数
	Body      Text // 键为空表示没有正文
	Audience  Audience
	DedupeKey string // 空 = 不合并
}
type Notification struct {
	ID int64
	Draft
	Count             int
	CreatedAt, LastAt int64
	EventKey          string
}

// internal/control/port
type NotifyChannel interface {
	ID() string // "inbox" | "email"
	Deliver(ctx context.Context, n notify.Notification, to []Recipient) error
}
type NotifyReader struct{ User string; Roles []string; Admin bool }
type NotificationRepo interface {
	UpsertNotification(n notify.Notification) (notify.Notification, bool, error)
	ListNotifications(r NotifyReader, f NotifyFilter) ([]NotifyView, error)
	CountNotifications(r NotifyReader) (total, unread int64, err error)
	MarkRead(r NotifyReader, ids []int64, at int64) (int64, error)
	MarkUnread(r NotifyReader, ids []int64) (int64, error)
	MarkAllRead(r NotifyReader, at int64) (int64, error)
	RecordDelivery(id int64, channel, state, errText string, at int64) error
	PruneNotifications(before int64) (int64, error)
}
```

`control/app/notify.Module.Notify(ctx, draft, eventKey)`：校验 → 去重入库 → 新的才按受众展开收件人（`Members` 由身份模块提供：role 受众是持有该角色的账号，admins 是持有 admin 的账号）并投递到已启用的通道；通道失败记 `RecordDelivery` 和日志，不发事件，不影响生产者。`Prune` 按 `Retention`（90 天）清理，`Run` 每天跑一次。

可见性：账号看到受众为 `account=<自己>` 或 `role∈自己的角色` 的通知；admin 另外看到 `admins` 受众的通知。已读/未读按“账号 × 通知”记录，一个人标已读不影响别人。

### 6.4 API / CLI / 页面

- op：`notify.list {unread_only, topic, severity, before_id, limit}`、`notify.count`（`self`，读）；`notify.read {ids}`、`notify.unread {ids}`、`notify.read_all`（`authorized` 且 `OwnerRelation`，本地写）。生产通知没有外部 op。
- CLI：`airctl notify list [--unread] [--topic T] [--json]`、`airctl notify read ID…|--all`、`airctl notify unread ID…`、`airctl notify count`。
- 页面：通知页在控制服务的网页控制台（`internal/control/server`）里。

### 6.5 数据模型

ctl.db `notifications`、`notification_reads`、`notification_events`（每个事件键只记一次）与投递记录，见 `docs/spec/schema.md`。

### 6.6 依赖规则

- 生产者只依赖 `module.Notifier`（各自进程的那一个）；`control/app/notify` 不 import 任何生产者模块。
- 外发通道通过 `notify.channel.*` 在控制服务持久化配置（`kind` + `config` + 写只读加密 `secret`），组合根注入四类 `port.ChannelSender`（`webhook` / `slack` / `telegram` / `smtp`）与多语言目录渲染器。
- 通知内容不得含秘密：`Draft.Validate` 拒绝看起来带着秘密的文本。

### 6.7 验收标准

1. 生产一条 `admins` 受众通知：admin A、admin B 都看到未读；A 标已读后 A 的 `notify.count` 未读 -1，B 不变。
2. 普通用户 U 看不到 `admins` 受众通知；`notify.read` 传入该 ID → 影响行数 0（不报错，不泄露存在性）。
3. 去重：同 DedupeKey 连续 Notify 50 次 → 1 行，`count=50`；已读后再次 Notify → 重新变未读。
4. 外发通道配置或密文校验失败（非法 URL、缺失必填凭据等）→ 创建/更新阶段即以 `AIR-INVALID` 拒绝，且通道故障永不阻塞业务生产者。
5. CLI `notify list --json` 输出与 `notify.list` 响应一致；`notify read --all` 后 `count` 未读为 0。
7. 通道 Deliver 失败（假通道返回错误）→ 通知仍入库，生产者调用不返回错误；投递失败只记日志（不发事件）。

---

### 6.8 Webhook 外发通道

- **Webhook 外发通道（`internal/control/adapter/webhook`）**：在 `notify` 模块站内收件箱基础上，支持在控制服务配置中声明 Webhook 目标。每条配置 `locale`（`zh-CN` 或 `en`，缺省 `en`）。组合根注入该语言的 `Translate`；未注入则拒绝投递。通用 JSON 带渲染后的标题与正文，并保留 `title_key`、`body_key` 与参数。

---

## 10. 定时备份（backup）

### 10.1 职责

控制面声明式加密定时备份模块（`internal/control/app/backup`），严格遵循 opt-in 原则：未启用任何策略时保持 `dormant`，零后台 goroutine、零定时器、零 SQLite 轮询；有启用策略时进入 `active`。覆盖：
- **Hub 控制面自备份**（`hub_control`）：离线一致快照 `ctl.db` 与主密钥元数据，按恢复密钥（X25519 公钥信封）打包为 ACBK 流式加密归档。
- **服务备份与恢复**（`service_docker` / `service_systemd_dir`）：本机或远端 Spoke（支持 `direct` 直传与 `hub_relay` 经 Hub 中继，`hub_relay` 模式下外部目标凭据永不下发 Spoke）。
- **目标管理与探测**（`filesystem` / `s3` / `sftp`）、**恢复密钥仪式**（init / rotate / confirm）、**GFS + count + age 保留策略与 GC**、**密文完整性校验与恢复演练回报**。

### 10.2 层与包

| 层 | 包 | 职责 |
|---|---|---|
| L0 纯原语 | `primitive/{aeadstream,keyset,schedule,sigv4}` | 流式 AEAD 分块加解密、恢复密钥编解码、五段 cron 与 IANA DST 调度、S3 请求签名 |
| L1 领域 | `control/domain/backup` | 策略/目标/运行/快照/租约模型、校验规则、状态机、GFS 保留求值 |
| L2 端口 | `control/port`（`BackupRepo`、`BlobStore`、`BackupCodec`、`RecoveryKeyCodec`、`BackupNodeBridge`、`ServiceBackupRunner`、`MetricsCollector`） | 存储、对象存储、ACBK 编解码、节点桥接与指标采集契约 |
| L3b 适配器 | `control/adapter/{backupfmt,blobstore,sqlite}` | ACBK 容器编解码、Filesystem/S3/SFTP 对象存储实现、SQLite 持久化 |
| L4.1 用例 | `control/app/backup` | 模块装配（`module.go`）、最小依赖服务切片（`targets.go` / `policies.go` / `recovery.go` / `runs_snapshots.go`）、Spoke 编排与策略管线（`spoke_registry.go` / `spoke_backup.go` / `spoke_restore.go`）、本地/远端对称路由（`service_router.go`）、调度激活（`activator.go`）、校验与 GC（`verify.go` / `gc.go`） |

### 10.3 Contract、op 与数据表

- **Contract**：`name: "backup"`；拥有表 `backup_recovery_keys`、`backup_targets`、`backup_policies`、`backup_runs`、`backup_snapshots`、`backup_leases`；提供 `backup.module`，实现 `port.MetricsCollector`（导出 `aircreach_backup_*` 指标）。
- **op 家族**：`backup.status`、`backup.target.*`、`backup.recovery_key.*`、`backup.policy.*`、`backup.run.*`、`backup.snapshot.*`（完整签名见 `docs/spec/api.md`）。

---

- **对象存储能力位与独占创建（fail-closed）**：每个 `port.BlobStore` 实现通过 `Capabilities()` 如实上报 `AtomicCreateOnly`（例如 `s3.Store` 在检测到 `ConditionalUnsupported` 时上报 `false`，`sftp.Store` 上报 `false`）。`s3` / `sftp` 的 `PutStream` 与四条业务上传入口均统一经 `port.CheckCreateOnly` 执行 fail-closed 拦截，彻底移除非原子 `Head+Put` / `stat+rename` 回退分支；SFTP 的 `List` / `ListIncompleteUploads` 按 `fxpStatus` 显式区分空目录/EOF 与真实瞬态/永久错误（`port.ErrBlobTransient` / `port.ErrBlobPermanent`），不吞目录错误。
