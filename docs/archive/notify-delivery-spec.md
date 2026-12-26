# AirCreach 通知与告警外送平台化架构蓝图（Phase 1.1 · v2.1 终稿）

> 状态：设计已定稿（v2.1），按四批增量交付（Batch 1 → Batch 4）。本文档保留在 `docs/todo/` 作为工程蓝图，不随代码提交。

---

## 一、设计总原则

1. **架构级沉淀，不打补丁**：通用能力下沉到平台原语层（`internal/primitive/*`）与公共前端层，不藏在 `notify` 私有包里。
2. **严格零兼容（Zero Backward Compatibility）**：一次性删除静态 `webhooks[]` / `notify_channels`、旧 adapter/channel/、旧 port.NotifyChannel / port.Recipient / port.NotificationDelivery、旧 `notification_deliveries` 表，以及四个历史堆叠的 `Notifier` 变体接口。**明确保留** `internal/control/adapter/acme/dns01.go` 中的 `WebhookDNS01`（属 ACME DNS-01 挑战，非通知通道）。
3. **Go 1.27.3 / TypeScript 5.9 强类型**：使用泛型 `SealJSON[T]` / `OpenJSON[T]`、密封接口 `ChannelConfig`、`matcher.Rule[T]`、`KeyedLimiter[K]`、`KeyedBreaker[K]`、`slices`/`cmp`/`maps`；明确**不用** `iter.Seq`（直接返回切片/结构体更清晰）与 `unique.Handle[string]`。
4. **宿主机与安全红线**：
   - 不直接调用 `time.Now()`（统一经 `clock` / `Env.Now()`）。
   - 仅 `internal/primitive/ids` 可导入 `crypto/rand`。
   - 外部命令仅经 `execx`，绝不调用 `sh -c`。
   - SQLite 单写锁纪律：`Sealer.Open`、模板渲染（`tmpl`）、网络外送（`netguard`）**严禁进入 `Store.Write` 写事务**。

---

## 二、平台级公共沉淀与分层重构

### 2.1 新增与整合的后端原语（`internal/primitive/*`）

| 原语包 | 定位 | 核心能力 | 未来复用方 |
|---|---|---|---|
| `internal/primitive/netguard` | L3a 宿主机/网络原语 | SSRF 防护 HTTP Client 与 Raw TCP/TLS Dialer | Webhook/Slack/Telegram/SMTP、S3 备份、外部审批回调、OIDC、健康探测 |
| `internal/primitive/resilience` | L0 纯逻辑原语（整合删除旧 primitive/retry） | 确定性抖动指数退避 `Backoff` + `ParseRetryAfter`；`KeyedLimiter[K comparable]`（`MaxKeys` + 空闲/LRU 淘汰）；`KeyedBreaker[K comparable]`（`closed`/`open`/`half_open` 探测）；升级版 `Retry` | 渠道外送、Spoke 重连、宿主机代理重试、S3/OIDC/JIT 限流与熔断 |
| `internal/primitive/matcher` | L0 纯逻辑原语 | 预编译 RE2 `Matcher`（`=` / `!=` / `=~` / `!~`）、`Labels`、`Rule[T any]`、`Evaluate[T any]`（`FirstMatch` / `AllMatch` / `ContinueChain`） | 路由、静默、抑制、日志过滤、备份保留策略、防火墙规则 |
| `internal/primitive/tmpl` | L0 纯逻辑原语 | 白名单占位符 AST 模板 `{{ .field }}`（零 SSTI、无循环/函数执行）；四种转义器 `JSON` / `SlackMrkdwn` / `TelegramHTML` / `PlainText`；头部防 CRLF 注入助手 `RejectCRLF` | Webhook/Slack/Telegram/SMTP 渲染、后续通用消息模板 |

- **关于 `air-kit` 的边界判断**：`air-kit` 保持零依赖跨项目基础库定位，当前阶段不上移；待第二个仓库确有复用需求时再提取 `resilience`/`matcher`/`tmpl` 中的纯逻辑部分。

### 2.2 `internal/archtest/layers.go` 分层清理

- 明确区分 **L0 纯逻辑原语**（无 OS/网络/文件系统/时钟 I/O，如 `redact`、`hashchain`、`membership`、`sha256hex`、`jsonstrict`、`resilience`、`matcher`、`tmpl`）与 **L3a 宿主机/运行时原语**（`procfs`、`sysfs`、`dbusx`、`pidfd`、`inotify`、`execx`、`fsx`、`netguard`、`sqliteopen` 等）。
- L1 领域层与 L4.1 用例模块仅允许依赖 L0 纯原语（及受控的 `clock`/`ids`/`periodic`），彻底禁止直接接触 `net`/`os`/`database/sql` 或宿主机原语。

### 2.3 `internal/control/port/sealed.go`

- 提供泛型 `SealJSON[T any](s Sealer, b Binding, v T) ([]byte, error)` 与 `OpenJSON[T any](s Sealer, b Binding, sealed []byte) (T, error)`（精准放在 `port`，避免原语层反向依赖 `port`）。
- 在 `port.SealedColumns` 注册字面量表列：`{Table: "notify_channels", Key: "id", Column: "secret_sealed", Purpose: "notify-channel-secret"}`。
- 所有调用点传入字面量 `port.Binding{Table: "notify_channels", Row: id, Purpose: "notify-channel-secret"}`，天然满足 `archtest/sealed.go` 静态守卫与主密钥轮换重加密。

---

## 三、Hub 告警信号内核与外送流水线

### 3.1 四合一 `Notifier` 契约

- 删除 `internal/control/app/module/module.go` 中四个历史堆叠接口（`Notifier`、`RemindableNotifier`、`ResolvableNotifier`、`FindingNotifier`），统一为单一接口：
  ```go
  type Notifier interface {
      Emit(ctx context.Context, sig notify.AlertSignal) error
  }
  ```
- `notify.AlertSignal` 统一携带：`Origin`（`local`/`spoke`/`system`）、`NodeID`、`Topic`、`Severity`（`info`/`warning`/`error`/`critical`）、`State`（`firing`/`resolved`）、`Fingerprint`、`DedupeKey`、`EventKey`、`Subject`、`Title`、`Body`、`Audience`、`Labels`、`OccurredAt`、`Remind`。
- 全仓库所有调用方一次性零兼容迁移。

### 3.2 `critical` 严重级别与 Sentinel 生产者修复

- 修复全部 4 处后端硬编码缺失 `critical`：
  1. `internal/control/domain/notify/notify.go`：新增 `Critical Severity = "critical"` 并放行 `Validate()`；同步 `internal/api/events.go` 增加 `NotifyCritical = "critical"`。
  2. `internal/control/app/notify/settings.go`：`notify.toast_min_severity` 枚举补齐 `critical`。
  3. `internal/control/app/notify/module.go`：`m.list` 过滤放行 `critical`。
  4. `internal/control/adapter/sqlite/sqlite.go`：`notifications.severity` CHECK 约束补齐 `'critical'`。
  （前端 `NotificationRow.tsx` 与 `notifications/source.ts` 在 Batch 4 同步修复。）
- **Sentinel 生产者重构**（`internal/control/app/telemetry/alert.go` + `internal/control/app/wiring/build.go`）：
  - 废除旧 `topic+":"+nodeID` 永久事件键（该键曾导致同一节点同一指标首次触发后永久被去重吞掉）。
  - 改为标准 `AlertSignal`：保留原始 `critical` 级别；稳定指纹 `sentinel:<nodeID>:<ruleKey>`；故障触发发 `State: Firing`，恢复时发同指纹 `State: Resolved` 关闭原告警并允许后续再次触发。

### 3.3 Hub SQLite Schema（Batch 1）与单写锁纪律

> 说明：开发期 `sqlmigrate` 执行强表结构校验，Batch 1/2 直接演进主 Schema 并重建开发库，不留废弃迁移脚本。

Batch 1 核心表（替代旧 `notification_deliveries`）：
1. `notify_channels`：`id`、`name`（UNIQUE）、`kind`（`webhook`，Batch 3 扩展 `slack`/`telegram`/`smtp`）、`enabled`、`config_json`、`secret_sealed`（`BLOB`，已注册 `SealedColumns`）、`created_at`、`updated_at`。
2. `notify_signals`：活跃与历史信号表（`id`、`origin`、`node_id`、`topic`、`severity`、`state`、`fingerprint`、`dedupe_key`、`subject`、`title_json`、`body_json`、`labels_json`、`occurred_at`、`received_at`、`resolved_at`、`repeat_count`、`flap_count`）。
   - **基数上限保护**：单节点活跃 firing 信号上限 **2,048**，Hub 全局活跃 firing 信号上限 **10,000**；超限时拒绝新增并记录限额计数。
   - **权威时钟**：Hub 一切分组、重试、静默、升级调度均以 `received_at`（`Env.Now()`）为准；`occurred_at` 仅作展示。
3. `notify_groups`：告警分组表（`id`、`group_key` UNIQUE、`state`、`group_wait_until`、`last_sent_at`、`repeat_interval_sec`、`created_at`、`updated_at`）。
   - **瞬态吸收**：若分组内某信号在首次外送前已收到 `resolved`（未发过 `firing`），静默吸收不产生无效噪声。
4. `notify_deliveries`：投递 Outbox 表（`id`、`channel_id`、`signal_id`、`group_key`、`state` [`queued`|`leased`|`sent`|`failed`|`dead`|`cancelled`]、`attempt`、`next_attempt_at`、`lease_token`、`lease_until`、`last_error`、`created_at`、`updated_at`）。
5. `notify_delivery_attempts`：每次尝试的审计日志（`id`、`delivery_id`、`attempt`、`outcome`、`status_code`、`error`、`latency_ms`、`at`）。

### 3.4 Worker 不变量与防自激环

- **租约原子认领与写回**：
  - 认领时生成新 `lease_token`（经 `Env.IDs`）与 `lease_until`。
  - 写事务外执行：`Sealer.Open` → `tmpl` 渲染 → `netguard` 外送。
  - 结果写回强制 `UPDATE notify_deliveries SET ... WHERE id = ? AND lease_token = ?` 并校验 `RowsAffected == 1`，防止租约过期后慢请求覆写新 worker 状态。
- **渠道删除/禁用即取消**：认领或刷新时发现渠道不存在或已禁用，直接转入 `cancelled`，彻底杜绝旧代码的无限重试死循环。
- **TOCTOU 二次求值**（Batch 3 完整启用静默/抑制后同步生效）：在分组刷新与投递认领前二次校验 `Silence` 与 `Inhibit`，防止延迟静默或晚到的 `node.offline` 漏抑制。
- **弹性保护**：`resilience.KeyedBreaker`（按渠道 ID 熔断）、`resilience.KeyedLimiter`（按渠道 ID 限流 + `test` 端点限流）、`resilience.Backoff` + `ParseRetryAfter`（指数退避并尊重上游 `Retry-After`），超过最大重试次数进入 `dead`（DLQ）。
- **防自激环（Anti-Loop）**：`notify.delivery.dead` 与 `notify.spoke.abuse` 仅写入收件箱，绝不进入外送 Outbox。

### 3.5 Webhook 适配器（Batch 1）

- 密封接口 `ChannelConfig`（Batch 1 实现 `WebhookConfig`，Batch 3 无缝扩展 `SlackConfig`/`TelegramConfig`/`SMTPConfig`）。
- 凭据经 `port.SealJSON`/`OpenJSON` 加密存储（写只进不出，更新时留空不清空原密钥）。
- 使用 `netguard` 发请求、`tmpl`（`JSON` 转义）渲染负载。
- **带时间戳 HMAC-SHA256 签名**：请求头附带 `X-AirCreach-Timestamp`（Unix 秒）与 `X-AirCreach-Signature: sha256=<hex>`，签名原文为 `<timestamp>.<raw_body>`，防重放与篡改。

### 3.6 可观测性（`/metrics` 与 `notify.pipeline.status`）

- 回环 `/metrics`（`internal/control/server/metrics.go`）新增**有界基数**指标（严禁 `channel_name`/`channel_id`/`node_id` 高基数标签，不用 `iter.Seq`）：
  - `airctl_notify_queue_depth{state="..."}`（gauge）
  - `airctl_notify_dead`（gauge）
  - `airctl_notify_deliveries_total{kind="...",outcome="..."}`（counter）
  - `airctl_notify_circuit_state{kind="..."}`（gauge：0=closed, 1=half_open, 2=open）
  - `airctl_notify_signals_total{origin="..."}`（counter）
- 新增只读 RPC `notify.pipeline.status`：返回各状态队列深度、死信数、活跃 firing 信号数、按渠道类型汇总与熔断摘要。

---

## 四、安全红线细则

1. **`netguard` SSRF 防护**：
   - 解析 IP 后必调 `netip.Addr.Unmap()` 还原 IPv4-mapped IPv6。
   - 拒绝 `addr.Zone() != ""`（如 `fe80::1%eth0`）。
   - 拒绝非公网地址段：`unspecified`、`loopback`、`private`、`link-local unicast/multicast`、`multicast`、CGNAT `100.64.0.0/10`、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4`、NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`、6to4 `2002::/16`（若内嵌 IPv4 非公网）。
   - `DialContext` 钉死已校验 IP，杜绝 DNS Rebinding。
   - 禁用代理（`Proxy: nil`）、禁止自动重定向（`http.ErrUseLastResponse`）、严格拨号/TLS/首字节/总超时、响应体排空上限 **4 KiB**。
2. **SMTP 安全（Batch 3）**：拒绝/剥离 `\r\n` 防 CRLF 头注入，非 ASCII 头使用 RFC 2047 编码，TLS 默认 fail-closed。
3. **只写密钥语义**：所有渠道密钥通过 `Sealer` 加密落库，列表/详情接口仅返回 `has_secret: bool`，永不回显明文。

---

## 五、Spoke → Hub 双层状态折叠上送（Batch 2 范围）

- **3 张极简前向表**（砍去冗余 5 表方案）：
  1. `notify_forward_active`：按 `fingerprint` 唯一；上限 **512** 独立指纹；`firing → firing` 仅递增 `repeat_count`（不分配新 `state_seq`，持续活跃 ≥5 分钟可低频搭便车刷回）；抖动累加 `flap_count`；`resolved` 保留 **1 小时**抑制重复关闭；记录 `acked_state`（`none`|`firing`|`resolved`）。
  2. `notify_forward_events`：无指纹一次性事件有界环，上限 **1,000 条 / 2 MiB**。
  3. `notify_forward_meta`：单行存 `spoke_epoch`（随机持久化，防 Spoke 回滚/重建导致 `seq` 归零被 Hub 吞掉）、`hub_epoch`、`state_seq`、`event_seq` 与溢出统计。
- **两层合计硬上限 4 MiB** + **生产者按主题限额**（每 10 分钟 60 次状态变更）。任何超限或淘汰触发永不淘汰的合成 `critical` 信号 notify.spoke.overflow（默认按 `topic` 分组防百节点同时溢出炸屏；停止溢出 30 分钟后自动 resolved）。
- **断网未确认瞬态处理**：`acked_state == none` 时发生 `firing → resolved`，低优在边缘吸收；`error`/`critical` 携带 `first_fired_at`/`last_resolved_at`/`flap_count` 作为已关闭历史事件上报，不拉响实时告警。
- **协议与防竞态**：
  - node.session.notify.report（`ModeInternal`，`SessionCall` 用 mTLS CN 强覆盖 `node_id`，单批 ≤100 条 / 256 KiB）。
  - 拆分 `state_seq` 与 `event_seq` 并返回 `rejected_seqs[]`，杜绝队头阻塞。
  - Hub 库重建或 `spoke_epoch` 变化时触发快照拉取：使用键集游标 `WHERE state='firing' AND fingerprint > ? ORDER BY fingerprint LIMIT 100` + `snapshot_id`，零 `OFFSET` 竞态。
  - `SpokeLoop` 严格仅在 `mode == dn.HubSpoke`（`!isLocal`）启用，避免 Hub 本机自发自收双写。
  - notify.report 在**同一写事务内**检查 `n.Status != StatusRevoked` 堵住与 `node.revoke` 竞态；`revoke`/`leave` 联动关告警、清游标与 3 张 forward 表。
  - `spoke.go` 重连循环接入 `resilience.Backoff`。

---

## 六、Batch 3 & Batch 4 范围概要

### Batch 3（路由、静默、抑制、多渠道与全套 CLI）
- 基于 `matcher.Rule[Route]` 的路由与 Dry-Run 预览、静默规则（`notify_silences`）、抑制规则（`notify_inhibits`，如 `node.offline` 抑制子节点告警）并在刷新与认领前二次求值。
- 新增 Slack、Telegram、SMTP（防 CRLF + RFC 2047 + TLS fail-closed）渠道适配器。
- 一级升级策略（`Escalation`）。
- DLQ 重放/放弃（单批上限 ≤100 条）、`test` 接口严格限流。
- 全套 CLI 命令（密钥统一通过 `--credential-stdin` 输入，不走命令行参数）。

### Batch 4（Web 前端公共组件、治理页与契约同步）
- Web 公共层：
  - `src/primitive/status/registry.ts`（`SEVERITY_TONE`、`DELIVERY_STATE_TONE`、`TOPIC_CATEGORY_KEY`，`satisfies Record<...>` 校验，同步修 `NotificationRow.tsx` 与 `notifications/source.ts` 缺 `critical`）。
  - `WriteOnlySecretField`、`MatcherEditor`、`AttemptTimeline`。
  - 直接复用 `DataTable<T>` + 轻量 `CursorPager`（不做多余 `CursorTable<T>` 包装）；不使用与 `BackendText` 冲突的 `\`notify.${string}.title\`` 模板字面量。
- 新增治理页 `/governance/alert-delivery`（4 个标签页，避开已删除的 `/governance/notifications`）。
- 收件箱补齐 `node` 标识与 `critical` 视觉级别、运行契约同步与文档/架构图更新。

---

## 七、零兼容删除清单（Batch 1 执行）

- `internal/control/server/config.go`：删除 `NotifyChannels`、`Webhooks`、`WebhookConfig` 及其校验逻辑。
- `cmd/airctl/control.go`：删除 `channels(...)` 构建函数及静态渠道接线。
- internal/control/adapter/channel/：整体删除旧静态 `webhook` 与占位 `email` 包。
- `internal/control/port/notify.go`：删除旧 `NotifyChannel`、`Recipient`、`NotificationDelivery` 及旧投递仓库方法。
- `internal/control/app/wiring/build.go` 与 `internal/testkit/world/world.go`：删除 notify.channels 依赖与静态渠道注入。
- `internal/control/adapter/sqlite/sqlite.go` & `notify.go`：删除旧 `notification_deliveries` 表及旧方法。
- `internal/control/app/module/module.go`：删除 `RemindableNotifier`、`ResolvableNotifier`、`FindingNotifier`。
- **保留不动**：`internal/control/adapter/acme/dns01.go` 中的 `WebhookDNS01`。

---

## 八、四批交付路线图

1. **Batch 1（本批）**：`netguard` + `resilience`（合并删 `retry`）+ `matcher` + `tmpl` + `layers.go` 分层 + `port/sealed.go` + 单一 `Notifier` + `critical`/Sentinel 修复 + Hub 新 Schema/Outbox/分组/Worker/死信 + HMAC Webhook 适配器 + 渠道 CRUD/测试 + `/metrics` + `notify.pipeline.status` + 零兼容清理。
2. **Batch 2**：Spoke→Hub 双层状态折叠 3 表、`spoke_epoch`/`hub_epoch`、`acked_state`、`state_seq`/`event_seq` + `rejected_seqs[]`、键集快照、`!isLocal` 门控、notify.spoke.overflow、撤销/离开联动、`spoke.go` 接 `resilience.Backoff` 与全故障矩阵测试。
3. **Batch 3**：路由与预览、静默、抑制、Slack/Telegram/SMTP、一级升级、DLQ 重放/放弃、全套 CLI。
4. **Batch 4**：Web 公共组件、`/governance/alert-delivery` 4 标签页、收件箱 `node`/`critical`、契约同步与文档/架构图。
