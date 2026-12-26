# AirCreach 声明式定时任务与异地加密备份架构规格（Phase 1.2 · 定稿 · 规划（未实现））

> 状态：四项关键取舍已由朱 用才拍板，本文为定稿规格，按五批增量交付（Batch 1 → Batch 5）。本文档保留在 `docs/todo/` 作为工程蓝图，不随代码提交。
> 基线：`AirCLI-CTL` HEAD `6e723e9a`，`AirCLI-Web` HEAD `62b730b`。文中路径、类型与行号均以该基线实读为准。
> 品牌：AirCreach（`airctl` 仅为 CLI 名）；遥测模块为 Sentinel。

---

## 〇、已拍板决策（定稿，无待定项）

| # | 决策 | 定稿结论 |
|---|---|---|
| D1 | 压缩算法 | 唯一采用纯 Go、无 CGO 的 `github.com/klauspost/compress/zstd`（当前最新 `v1.21.0`，BSD-3-Clause）。`ACBK v1` Header 固定 `"compression": "zstd"`。**不存在 `gzip` 分支、不做双路读取。** |
| D2 | `service.backup/restore` | Batch 3 直接收编为统一 `ACBK v1` 引擎的手动入口；宿主机本地产物扩展名由 `.tar.gz` 改为 `.acbk`。**不保留裸 `.tar.gz` 读写分支。** |
| D3 | 离线 Recovery Key 载体 | 同时支持 `airk1…` Bech32 文本/文件与 **24 词 BIP-39 英文助记词**（256-bit 私钥种子 + 8-bit SHA-256 校验和），并支持**可选 Argon2id 口令二次保护**。Hub 永不保存 Recovery 私钥或口令。 |
| D4 | 自动演练密码学边界 | **Hub 永不存 Recovery 私钥。** Hub 自动周期校验只做密文侧完整性（晋升 `verified_integrity`）；端到端私钥解密 + 隔离沙箱库校验由 CLI 显式提供 Recovery Key 触发（晋升 `verified_restore`）。 |

---

## 一、设计总原则

1. **架构级沉淀，不打补丁**：通用能力下沉 `internal/primitive/*`（后端）与 `src/primitive/*`（前端）；不新增 `common`/`utils`。
2. **严格零向后兼容、零类兼容特例**，逐条落实：
   - 无旧字段兜底、无别名、无垫片；新增配置字段一律**必填、无隐式默认值**（与 `internal/control/server/config.go:28` “Modes have no defaults.” 同一纪律）。
   - `transfer_mode` 是目标的显式属性；`direct` 失败**绝不**静默改走 `hub_relay`，反之亦然。
   - 不保留 `gzip`、裸 `.tar.gz`、`.remaps.json` 旁路文件等旧格式分支。
   - 正交概念用正交字段/类型表达：运行结果 `backup_runs.state` 与校验结果 `backup_snapshots.verify_state` 分列两表两字段；激活态 `Dormant/Active` 与健康态分离。
3. **默认不开启（Opt-in）**：安装/升级后无目标、无策略、无 Recovery Key、无 Hub 自备份；新建目标与策略 `enabled = 0`；未启用时零后台资源、零告警噪音（详见第三节）。
4. **Go 1.27.3 / TypeScript 5.9 强类型**：泛型状态机、泛型保留裁决、密封接口 + 类型开关、`iter.Seq2` 流式列举；TS 判别联合 + 穷尽 `switch` + `satisfies` + `assertNever`。
5. **宿主机与安全红线**：
   - 不直接调用 `time.Now()`（`internal/archtest/archtest.go:391-392` clock 规则），统一经 `clock.Clock` / `Env.Now()`。
   - 仅 `internal/primitive/ids` 可导入 `crypto/rand`（`archtest.go:295-296` ids 规则）；DEK、X25519 种子、salt、nonce 前缀一律取 `ids.IDs.Secret(n)`（`internal/primitive/ids/ids.go:42-46`）。
   - systemd 仅 D-Bus；Docker 仅 Engine API unix socket；外部命令仅 `execx`，绝不 `sh -c`。备份引擎**不调用任何外部二进制**。
   - SQLite 单写锁纪律：`Sealer.Open`、压缩/加密、网络 I/O **严禁进入 `Store.Write` 写事务**。
6. **测试策略**：批次开发中途只跑受影响包单测；`bash scripts/check.sh` 与前端 `npm run check && npm run build && node scripts/check-dist.mjs` 仅在批次边界跑。

---

## 二、核心定位、范围与 Non-Goals

### 2.1 定位

平台级、零外部二进制依赖的**声明式备份、校验与离线灾备体系**：

1. **Hub 控制面自备份与裸机离线恢复**：`ctl.db` 一致热快照 + `ctl-service.json` + `ctl-master` 的非对称 Recovery 信封 + `audit` 哈希链锚点。
2. **节点服务备份**：Docker 容器（配置 + 挂载数据）与 systemd 服务目录，统一 `ACBK v1`，支持异地目标与保留策略。
3. **惰性事件驱动持久化调度器**与**两阶段验证**（`succeeded` → `verified_integrity` → `verified_restore`）。

### 2.2 现有实现盘点（重构对象）

| 位置 | 现状 | 处置 |
|---|---|---|
| `internal/control/app/service/lifecycle.go:406-436` | `service.backup` 分派：Docker 走 `backupContainer`，systemd 服务目录走 `api.IntentServiceBackup` | Batch 3 改为统一引擎手动入口 |
| `internal/control/app/service/backup.go:34-57` | 生成 `<name>-<UTC>.tar.gz`，计划步骤 `api.ExtDockerBackup` 写入宿主 `ServiceBackups` | 收编为 `service_docker` 源 |
| `internal/app/plan/services.go:295` | systemd 服务目录打包为 `.tar.gz` | 收编为 `service_systemd_dir` 源 |
| `internal/host/docker/backup.go:183-230` | Docker Engine API 读容器，`archive/tar` + `compress/gzip` 写 `.partial` 后 `Rename` | 改为输出**确定性 tar**（不压缩、不加密），由控制面流式接管 |
| `internal/api/extbackup.go:19-20` | `BackupMaxMount = 4 GiB`、`BackupMaxMounts = 16` | 挂载数上限保留；单挂载 4 GiB 上限取消（流式直传目标，不再受本地暂存限制） |
| `internal/control/app/node/restore_transfer.go:16-70` | `StreamBlob (0x05)` 零缓冲跨节点中继 | 复用为 `hub_relay` 传输通道 |
| `internal/control/adapter/sqlite/sqlite.go:716-718`、`internal/primitive/sqliteopen/open.go:128-152` | `DB.Snapshot` → `VACUUM INTO` + `0600` + 原子 `Rename` | 直接作为 Hub 自备份一致快照原语 |
| `internal/primitive/sqlmigrate/migrate.go:1-7` | **无前向迁移**：schema 不匹配即拒绝打开 | 新增 6 表直接并入当前 schema；恢复时校验快照 schema 身份（见 9.4） |
| `internal/control/domain/timer/timer.go:13-44`、`internal/host/systemd/timer.go` | 宿主机 systemd timer 白名单治理（任意命令） | **不动**，与备份调度正交 |

### 2.3 Non-Goals

- 不做通用任意脚本/Cron 平台（宿主机 timer 仍归既有白名单治理）。
- 不做分布式文件系统、块级复制、秒级 WAL 流式 CDC（Litestream 类）。
- 不做跨快照内容去重仓库（避免全局索引损坏连坐全部历史快照）。
- 不备份宿主机代理自身状态：宿主 `airctl.db` 与链路 CA（`internal/domain/layout/layout.go:214-215` `LinkCA()`，私钥由 `systemd-creds` 密封，见 `internal/app/linkca/linkca.go:1-7`）。整机丢失后由重装流程重建链路 CA 并重新配对控制链路；节点平台 CA（`node_platform_keys`）在 `ctl.db` 内，随 Hub 自备份。
- 不允许明文异地上传；不把明文 `ctl-master` 与密文放在同一目标的可读位置（它只存在于 Recovery 信封密文内）。

---

## 三、默认不开启（Opt-in）语义

### 3.1 配置默认值

- 新库中 `backup_targets`、`backup_policies`、`backup_recovery_keys` 均为空；无种子数据。
- `backup_targets.enabled`、`backup_policies.enabled` 建表即 `DEFAULT 0`；创建接口的 `enabled` 字段必填，由调用方显式给出。
- 不存在默认本地目录目标、默认计划、默认 Hub 自备份。

### 3.2 激活计数

```
enabled_count = COUNT(policies p JOIN targets t ON t.id = p.target_id
                      WHERE p.enabled = 1 AND t.enabled = 1)
inflight      = 正在执行的 run / verify / restore / probe 数（含手动触发）
```

### 3.3 调度器生命周期状态机（`internal/control/app/backup/activator.go`）

| 状态 | 含义 | 持有资源 |
|---|---|---|
| `Dormant` | 未激活 | 仅一个互斥锁与状态字段；**0 goroutine、0 timer、0 SQLite 轮询、0 临时文件、0 出站连接** |
| `Active` | 已激活 | 1 个调度 goroutine、1 个可重置 `time.Timer`、1 个容量 1 的 `wakeCh` |
| `Draining` | 正在停止，等待在飞任务收尾 | 同 `Active`，不再派发新的计划任务 |

迁移（全部在同一互斥锁内判定）：

| 当前 | 事件 | 下一个 | 动作 |
|---|---|---|---|
| `Dormant` | 服务启动时 `enabled_count ≥ 1` | `Active` | 启动前先把遗留 `pending`/`running` 运行标为 `interrupted`，再拉起调度循环 |
| `Dormant` | 服务启动时 `enabled_count = 0` | `Dormant` | 启动时执行单条轻量查询（同时取 `enabled_count` 与 `EXISTS(SELECT 1 FROM backup_runs WHERE state IN ('pending','running'))`）；若无孤儿直接保持 `Dormant`，若有上次手动运行遗留孤儿则同步回收租约并置 `interrupted` 后回 `Dormant`，**0 goroutine、0 循环** |
| `Dormant` | 策略/目标启用使 `enabled_count` 由 0 变 ≥1 | `Active` | 拉起调度循环 |
| `Dormant` | 显式 `backup.run` / `backup.verify` / `backup.restore` | `Active` | 拉起；任务结束后若 `enabled_count = 0` 且 `inflight = 0` 回到 `Dormant`（`backup.target.probe` 为纯同步 RPC，**不**唤醒调度器） |
| `Active` | `enabled_count` 变为 0 且 `inflight = 0` | `Dormant` | 停止 timer、退出 goroutine |
| `Active` | `enabled_count` 变为 0 但仍有 `inflight` | `Draining` | 在飞任务自然结束或被取消 |
| `Draining` | `inflight = 0` 且 `enabled_count = 0` | `Dormant` | 释放资源 |
| `Draining` | `enabled_count` 回到 ≥1 | `Active` | 继续派发 |

- 激活器在启动时只执行一次轻量查询（`enabled_count` + `EXISTS(SELECT 1 FROM backup_runs WHERE state IN ('pending','running'))`）；之后计数只在策略/目标写操作提交后由写路径通知更新，不轮询。
- 调度循环等待方式：`next_due = MIN(next_run_at, next_verify_at)`，`wait = clamp(next_due - now, 0, 60s)`，以 `Timer` + `wakeCh` 等待。60 秒上限分段重算墙钟，抵御 NTP 跳变与休眠唤醒；策略变更经 `wakeCh` 立即重算。

### 3.4 健康与告警语义

`backup.status` 返回正交两层：

```
activation: "dormant" | "active"
health:     null                         // activation = dormant
          | "healthy" | "unverified" | "degraded"   // activation = active
```

- `Dormant`：前端显示中性「未启用」，无红点、无徽标计数；`module.Notifier` 不发任何备份信号；`/metrics` 只输出 `aircreach_backup_activation 0`，不输出失败/超期指标。
- `Active`：
  - `unverified`：存在 `succeeded` 但尚无任何 `verified_*` 快照，或距上次 `verified_restore` 超过策略 `restore_drill_days`；
  - `degraded`：连续失败 ≥ 阈值、最近一次 `verify_failed`、目标不可达、漏跑被跳过。
- 停用最后一个策略后，该策略此前发出的 firing 信号由备份模块发出对应 `resolved`，不留悬挂告警。

### 3.5 与 Hub 自备份、`RepeatIntervalSec` 的关系

- **Hub 自备份**就是一条 `source_kind = 'hub_control'` 的策略，同样默认 `enabled = 0`，并额外要求已初始化 Recovery Key（否则启用被拒绝）。它不因“是 Hub”而享有任何隐式启用。
- **`RepeatIntervalSec`**（`internal/control/domain/notify/policy.go:28`，校验 `0..604800` 于 :49-50）属于 notify 的信号状态机，由 notify 自己的 worker（`internal/control/app/notify/module.go:481-498`，`wakeCh` + 轮询 ticker）驱动。**不并入备份调度器**：合并会让“备份未启用即零 goroutine”依赖通知模块是否配置了重复提醒。两者只共享设计原语（`resilience`、租约、事件唤醒）。Batch 4 在 `notify` 内独立补齐重复提醒（例如在 `ProcessEscalations` 旁新增 `ProcessRepeats`），与备份激活器互不引用。

---

## 四、`ACBK v1` 备份容器格式

### 4.1 选型结论

自研确定性单文件格式 `ACBK v1`，不调用 `restic`/`kopia` CLI，不做混合策略：

- **零外部二进制**：不依赖宿主机安装、版本与输出解析。
- **单文件自包含**：每个快照独立可解密，不依赖全局去重索引；裸机只需 `airctl backup restore-hub` + 离线 Recovery Key。
- **抗损坏**：单快照损坏不影响其他快照；清单哈希链可发现删除与替换。

### 4.2 字节布局

```
offset 0      : magic "ACBK" (4B) || format_version 0x01 (1B)
offset 5      : header_len uint32 BE (4B)，上限 64 KiB
offset 9      : header  规范化 JSON（UTF-8，键按字典序，无多余空白）
              : STREAM 密文块序列：每块 = 密文(≤65536B) || Poly1305 tag(16B)；末块可短
              : （不写单独的尾部长度字段；结束由末块标志判定，见 4.4）
```

同目录并列清单对象 `<snapshot_id>.manifest.json`（明文，仅含非敏感元数据，自身 SHA-256 进入链）。

### 4.3 Header 字段（全部必填，缺失即拒绝）

| 字段 | 类型 | 说明 |
|---|---|---|
| `format` | `"acbk"` | 固定 |
| `version` | `1` | 固定；其他值拒绝 |
| `snapshot_id` | string | `ids.IDs.New()` |
| `policy_id` | string | 所属策略 |
| `source_kind` | `"hub_control"` \| `"service_docker"` \| `"service_systemd_dir"` | 正交源类型 |
| `node_id` | string \| null | `hub_control` 为 `null` |
| `created_at` | int64 | Unix 秒（`Env.Now()`） |
| `compression` | `"zstd"` | 固定；其他值拒绝（D1） |
| `aead` | `"xchacha20poly1305"` | 固定 |
| `chunk_size` | `65536` | 固定 |
| `stream_salt` | base64 | 16B，HKDF salt |
| `nonce_prefix` | base64 | 16B，STREAM nonce 前缀 |
| `installation_id` | string | 建库时写入 `meta` 的安装标识（`restore-hub` 后原值保留） |
| `schema_identity` | string \| null | 仅 `hub_control`：快照库 `sqlite_master` 规范化摘要 + `user_version` |
| `audit_anchor` | `{seq, hash}` \| null | 仅 `hub_control`：快照内 `audit` 链尾 |
| `envelopes` | array | 见 4.5 |

Header 由 `internal/primitive/jsonstrict` 严格解码（未知字段拒绝）。

### 4.4 压缩与分块 AEAD 管线

写入方向（全部 `io.Pipe` 串联，热路径缓冲来自 `sync.Pool`）：

```
SourceProvider ─tar─▶ zstd.Encoder ─▶ aeadstream.Writer ─▶ sha256(密文计数) ─▶ BlobStore.PutStream
```

1. **zstd（D1）**：
   - 编码：`zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(8<<20))`。并发度固定 1（同步压缩，内存可预测，单流约十余 MiB 量级）；**不使用 `WithEncoderPadding`**（该选项的填充内容取自 `crypto/rand.Reader`，且会改变长度语义）。
   - 解码：`zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(8<<20), zstd.WithDecoderMaxMemory(64<<20))`。窗口与内存上限防止恶意帧声明超大窗口耗尽内存。
   - 编码器/解码器实例按运行创建并 `Close()`，不跨运行共享。
2. **密钥派生**：每次运行生成随机 32B `DEK`；`stream_key = HKDF-SHA256(DEK, stream_salt, "aircreach/acbk/stream")`（info 字符串不带 `/v1/`，遵守 `archtest` `versionMarker` 规范）。
3. **STREAM 构造**（XChaCha20-Poly1305，24B nonce）：
   - `nonce_i = nonce_prefix(16B) || uint56_BE(i)(7B) || final(1B)`；非末块 `final = 0x00`，末块 `final = 0x01`。
   - 块序号上限 `2^56 - 1`，超出即失败。
   - AAD：第 0 块 `AAD = SHA256(magic || version || header_len || header)`；其余块 `AAD = SHA256(header_digest || uint64_BE(i))`。
   - 读取端规则：只有解密出 `final = 0x01` 的块才算正常结束；若流在非末块后 EOF、末块之后仍有字节、任一块认证失败，一律 `verify_failed`/`restore_failed`。由此防御**截断、重排、拼接与尾部追加**。
   - 明文为空时写一个 0 长度末块。

### 4.5 密钥信封（`envelopes[]`）

每个信封是一个判别联合，`kind` 决定字段：

```json
{"kind": "recovery_x25519", "recipient_fp": "<hex16>", "eph_pub": "<b64>", "nonce": "<b64>", "sealed": "<b64>"}
{"kind": "target_key",      "key_fp": "<hex16>",       "nonce": "<b64>", "sealed": "<b64>"}
```

- **`recovery_x25519`**（仅 `hub_control`，必须且仅有一个）：ECIES——临时 X25519 密钥对（`ids.Secret(32)`）→ `shared = X25519(eph_priv, recovery_pub)` → `wrap_key = HKDF-SHA256(shared, eph_pub || recovery_pub, "aircreach/acbk/recovery-envelope")` → XChaCha20-Poly1305 封装明文 `{"dek":…, "ctl_master":…, "master_key_id":…}`，AAD = header 去掉 `envelopes` 后的摘要。
- **`target_key`**（服务类源，必须且仅有一个）：目标持有随机 32B `TargetKey`，以 `port.SealJSON` 密封存于 `backup_targets.target_key_sealed`；`wrap_key = HKDF-SHA256(TargetKey, stream_salt, "aircreach/acbk/target-envelope")`，封装 `{"dek":…}`。
- 服务快照**不**封装 `ctl-master`；Hub 快照**不**使用 `target_key`。两者由 `source_kind` 与 CHECK 约束共同保证，无交叉兜底。

### 4.6 清单与清单哈希链

```json
{"snapshot_id":"…","policy_id":"…","object_key":"…","header_sha256":"…",
 "payload_sha256":"<明文 tar 流 SHA-256，流式上传结束后写入，避免前置 Header 因果矛盾>",
 "ciphertext_sha256":"…","ciphertext_bytes":123,
 "created_at":0,"prev_manifest_sha256":"<上一清单摘要；链首为 hashchain.Genesis>"}
```

- 链按 `(target_id, policy_id)` 维度维护；`prev_manifest_sha256` 复用 `internal/primitive/hashchain` 的链接思想（`hashchain.Hash(prev, canonical)`）。`payload_sha256` 在单遍 `io.Pipe` 流式加密上传结束后写入清单（而非前置 Header），解密演练时核对。
- **删除原子序与墓碑锚点截断**：保留策略裁剪快照时严格按序执行：① 先删 `.acbk` 对象（若返回 `ErrLocked` 立即中止，**不**写墓碑、保留该快照并记 `retention_blocked`）；② 写入墓碑 `tombstones/<snapshot_id>.json`（含被删清单摘要、原因与前驱摘要）；③ 删除 `.manifest.json`。为防止墓碑无限增长，每完成一次 `verified_integrity`（或策略显式滚动检查点）可在 `backup_policies` 记录 `chain_anchor_sha256`（最旧存活清单的前驱锚点），校验时从锚点向链尾验证，旧于锚点的历史墓碑允许 GC 清理。

### 4.7 对象键布局

```
<prefix>/<installation_id>/<policy_id>/snapshots/<created_at UTC>-<snapshot_id>.acbk
<prefix>/<installation_id>/<policy_id>/manifests/<created_at UTC>-<snapshot_id>.manifest.json
<prefix>/<installation_id>/<policy_id>/tombstones/<snapshot_id>.json
<prefix>/<installation_id>/.probe/<random>            # 目标探测，结束后删除
```

键中含随机 `snapshot_id`，正常情况下永不重名；条件写用于兜底防覆盖（见 6.3）。

---

## 五、离线 Recovery Key（D3）

### 5.1 密钥材料

- 生成：`seed = ids.Secret(32)`（256-bit）；X25519 私钥即该种子（按 RFC 7748 钳位由标准库 `crypto/ecdh` 的 X25519 实现处理）；`recovery_pub = X25519(seed, basepoint)`。
- 指纹：`fp = hex(SHA256("aircreach-recovery-fp" || recovery_pub))[:16]`。
- Hub 只持久化 `pub_x25519` 与 `fp`（`backup_recovery_keys`）；种子在导出完成后立即 `clear`。

### 5.2 载体一：`airk1…` Bech32

- HRP `airk`，Bech32（BIP-173，非 Bech32m）编码；数据部分为 `0x01`（载体版本）`|| seed(32B)` 转 5-bit 分组。
- 自实现 `internal/primitive/recoverykey/bech32.go`（约 120 行，零依赖），校验和要求 HRP 与字符集合法。

### 5.3 载体二：24 词 BIP-39 英文助记词

- 映射：`ENT = seed(256 bit)`；`CS = SHA256(ENT)[0]` 的高 8 bit；`ENT || CS = 264 bit = 24 × 11 bit`，每 11 bit 索引英文词表。
- 解码时重算校验和，不一致即拒绝（校验和只能发现错误，不能定位是哪个词）。
- **词表自包含、零外部依赖**：将 BIP-39 官方英文 2048 词表（`bitcoin/bips`，MIT 许可）以 Go 源文件 `internal/primitive/recoverykey/bip39_english.go` 内嵌（2048 个互异小写 ASCII 词，前 4 字母唯一），附词表 SHA-256 常量并在单测中校验，防止误改。不引入任何钱包 SDK。
- 输入规范化：去首尾空白、折叠连续空白、转小写；不做任何拼写纠错或近义词替换。

### 5.4 可选 Argon2id 口令二次保护（封装层）

两种载体都可再包一层口令封装，得到**受保护载体**：

```
airkp1:<base64url_nopad( 0x01 || m_kib uint32 BE || t uint32 BE || p uint8 || salt(16B) || nonce(24B) || sealed(48B) )>
```
（载荷总长 `1 + 4 + 4 + 1 + 16 + 24 + 48 = 98B`，其中 `sealed` = 32B 种子密文 + 16B Poly1305 tag = 48B；98B 转 Bech32 达 169 字符会超出 BIP-173 的 90 字符上限，因此 `airk1…` 保留合法 64 字符 BIP-173 Bech32，口令封装体采用 `airkp1:<base64url>`，AEAD tag 已提供 128-bit 完整性校验。）

- KDF：`golang.org/x/crypto/argon2.IDKey(passphrase, salt, t=3, m=64*1024 KiB, p=2, 32)`，版本 `argon2.Version = 0x13`，与既有口令哈希 `internal/control/adapter/argon2id/argon2id.go`（RFC 9106 第二推荐参数）一致。
- 参数写入封装头，解码时校验上限（`m ≤ 1 GiB`、`t ≤ 16`、`p ≤ 8`），防止恶意头部触发内存耗尽。
- `salt = ids.Secret(16)`，`nonce = ids.Secret(24)`；AEAD 为 XChaCha20-Poly1305，AAD = 封装头中版本与 KDF 参数。
- 口令经文件或终端无回显输入，绝不作为命令行参数。
- **解包时机**：仅在导出确认、导入、`restore-hub`、`verify --recovery-key-file` 时于本机进程内解包。Hub 服务端从不接收、保存口令或私钥；Web 端不提供在线解密恢复。

### 5.5 初始化与轮换仪式

1. `airctl backup recovery-key init [--protect-passphrase-file F] [--format bech32|mnemonic]`：生成种子 → 输出载体（文件 `0600` 或 stdout）→ 要求操作者回输载体的**确认码**（`fp` 后 8 位）→ 确认后写入 `backup_recovery_keys`（仅公钥）。未确认前不落库。
2. `rotate`：生成新密钥并完成同样确认；旧公钥标记 `active = 0`。**已有快照仍由旧私钥解开**，因此轮换结果中列出仍依赖旧密钥的快照数；策略可随后重跑以产生新密钥快照。
3. Web 端提供同等仪式（见第十六节）：**优先推荐**浏览器本地经 WebCrypto 生成 X25519 密钥对、导出离线载体并仅上报公钥与指纹；若需服务端辅助生成（如无 WebCrypto 场景），必须明确注明瞬时内存生成边界——载体经一次性响应（`Cache-Control: no-store`）返回后立即 `clear`、不写日志，且安全边界受限于请求瞬间的 Hub 内存信任。

---

## 六、目标存储抽象与后端

### 6.1 端口（`internal/control/port/blobstore.go`）

```go
type BlobStore interface {
    PutStream(ctx context.Context, key string, r io.Reader, opts PutOptions) (ObjectMeta, error)
    GetStream(ctx context.Context, key string) (io.ReadCloser, ObjectMeta, error)
    Head(ctx context.Context, key string) (meta ObjectMeta, found bool, err error)
    List(ctx context.Context, prefix string) iter.Seq2[ObjectMeta, error]
    Delete(ctx context.Context, key string) error
    ListIncompleteUploads(ctx context.Context, prefix string) ([]IncompleteUpload, error)
    AbortUpload(ctx context.Context, u IncompleteUpload) error
    Probe(ctx context.Context) (ProbeReport, error)
}

type PutOptions struct {
    CreateOnly bool       // 防覆盖：条件创建
    Retention  *Retention // 目标声明的保留锁；nil 表示不附加
}

type StoreMiddleware func(BlobStore) BlobStore
```

- 组合顺序固定：`Chain(raw, WithIntegrity(), WithResilience(), WithMetrics())`。
  - `WithIntegrity`：写入时同步计算 SHA-256 与字节数并写入返回的 `ObjectMeta`；读取时在 EOF 处核对调用方给出的期望摘要。
  - `WithResilience`：按目标 ID 取 `resilience.KeyedBreaker[string]` 与 `resilience.KeyedLimiter[string]`；可重试错误按 `resilience.BackoffConfig.Delay` 退避，并尊重 `resilience.ParseRetryAfter`。
  - `WithMetrics`：字节、耗时、错误分类计数，仅在 `Active` 时有样本。
- 错误分类为代数式：`ErrTransient`（网络、5xx、429、超时）、`ErrPermanent`（401/403、桶不存在、Host Key 不匹配）、`ErrPrecondition`（412/409 条件写失败）、`ErrLocked`（保留锁阻止删除）、`ErrCorrupt`（摘要不符）。分类决定是否重试，调用方以 `errors.Is` 判别。
- `List` 采用 `iter.Seq2`：列举分页天然是拉取式流，调用方可提前 `break`，无需一次性装载全部对象。

### 6.2 后端实现（均位于 `internal/control/adapter/blobstore/`）

| 后端 | 实现 | 说明 |
|---|---|---|
| `s3` | `internal/primitive/sigv4` + `netguard` HTTP 客户端 | 覆盖 AWS S3、Cloudflare R2、MinIO；`addressing`（`virtual`/`path`）与 `region` 必填（R2 填 `auto`） |
| `sftp` | `internal/control/adapter/blobstore/sftp`（Batch 2 落地，基于 `golang.org/x/crypto/ssh`） | 最小 SFTP 协议：`open/write/read/stat/readdir/rename/remove/mkdir`；`fsync@openssh.com` 按服务端扩展协商使用（不支持时显式降级为 close 校验），`SSH_FXP_RENAME` 遇跨服务端覆盖语义差异时先 `stat` 判重 |
| `filesystem` | `internal/primitive/fsx` | 显式本地/挂载目录目标（例如 NAS 挂载点）；D2 收编后 `service.backup` 的本地落盘也必须指向一个显式创建的 `filesystem` 目标 |

- **上传策略**：已知长度且 < 8 MiB 用单次 `PutObject`；其余一律 Multipart（分片 8 MiB，单分片最多重试 3 次）。由于加密流长度事先未知，服务/Hub 备份默认走 Multipart。
- **S3 签名**：分片与单次上传均带已知长度，使用 `x-amz-content-sha256 = SHA256(body)`，不使用 chunked streaming 签名，实现简单且可校验。
- **Multipart 清理**：失败或 `ctx` 取消时调用 `AbortMultipartUpload`；进程崩溃遗留的分片由 GC 通过 `ListIncompleteUploads` 清理（只清理本 `installation_id` 前缀、且早于 24 小时的上传）。
- **SFTP 原子提交**：写入 `.<name>.part-<run_id>`，若服务端宣告 `fsync@openssh.com` 则执行远程 `fsync`（否则依赖 close 状态并在目标探测报告中注明），再执行 `rename`；遇 `SSH_FXP_RENAME` 已存在冲突返回 `ErrPrecondition`。
- **filesystem 原子提交**：使用 `fsx.Dir.OpenCreateExcl` 流式写入同目录临时文件 → `Sync` → `Close` → `Rename` → 目录 `Fsync`，目录逐级 `openat` 打开，拒绝符号链接与路径穿越。
- **SFTP Host Key Pinning**：目标配置必填 `host_key_pins`（SHA-256 指纹列表），`ssh.ClientConfig.HostKeyCallback` 只接受命中项；不提供“接受任意主机密钥”选项。认证方式为显式判别：`{"auth":"private_key","private_key":…,"passphrase":…}` 或 `{"auth":"password","password":…}`。

### 6.3 条件写防覆盖：三家实际支持差异（已核实）

| 操作 | AWS S3 | Cloudflare R2 | MinIO |
|---|---|---|---|
| `PutObject` + `If-None-Match: *` | 支持；已存在返回 `412 Precondition Failed`；并发删除竞争可返回 `409 Conflict` | 支持 | 支持 `*`（社区版 2024 年起；更早版本只接受具体 ETag，见 minio/minio#20346） |
| `CompleteMultipartUpload` + `If-None-Match: *` | 支持（官方文档明确列出） | 支持（R2 S3 API 兼容表列出 `CompleteMultipartUpload` 的条件头） | 社区版自 `RELEASE.2025-09-07`（提交 #21567）起在完成阶段检查条件头；更早版本会**忽略**该头 |
| `CreateMultipartUpload` + 条件头 | 不支持 | 支持，但**条件在发起时评估，不会保留到完成时重新评估** | AIStor 文档列为支持 |

由此确定的精确策略：

1. 条件头**只**放在 `PutObject` 与 `CompleteMultipartUpload` 上；**绝不**依赖 `CreateMultipartUpload` 上的条件头，也**不在** Multipart 阶段构造虚假的 `x-amz-meta-*` 摘要比对。Multipart 返回 `412` 直接视为不可重试冲突（`ErrPrecondition`）。
2. 目标配置必填 `conditional_create`：`"required"` 或 `"unsupported"`，由操作者按目标声明，无默认值。
3. `backup.target.probe` 做能力实测：写入探测对象 → 以 `If-None-Match: *` 再次 `PutObject` 同一键 → 再用 Multipart 完成同一键；两次都必须得到 `412`（或 `409`）才算支持。
   - 声明 `required` 但实测不支持 → 探测失败，目标不可启用（防止“以为有防覆盖，实际被静默覆盖/忽略”）。
   - 声明 `unsupported` → 探测记录该事实；写入前先 `Head` 确认键不存在，键含随机 `snapshot_id`，覆盖概率可忽略但不具备原子保证，界面以中性说明展示。
4. `412` 处理：`Head` 已有对象；若其 `ciphertext_sha256` 元数据与本次一致，视为本次重试已成功（幂等）；否则本次运行 `failed`，错误码 `object_exists_mismatch`，绝不覆盖。
5. `409` 处理：按 AWS 说明，`PutObject` 可重试；`CompleteMultipartUpload` 必须重新发起整个 Multipart。

### 6.4 保留锁（防勒索）

- 目标配置必填 `retention_lock`：`{"mode":"none"}` | `{"mode":"s3_object_lock","lock_mode":"governance"|"compliance","days":N}` | `{"mode":"provider_managed"}`。
- `s3_object_lock`：AWS S3 与 MinIO 在 `PutObject`/`CreateMultipartUpload` 附带 `x-amz-object-lock-mode` 与 `x-amz-object-lock-retain-until-date`；桶必须在创建时启用 Object Lock，探测阶段校验。
- `provider_managed`：Cloudflare R2 的 Bucket Locks 是按前缀配置的桶级规则，不接受逐对象锁头；R2 文档说明锁定检查先于条件判断，被锁对象的删除/覆盖返回 `ObjectLockedByBucketPolicy`。此时 AirCreach 不发送锁头，只在删除被拒时归类为 `ErrLocked`。
- 删除遇到 `ErrLocked`：记录 `retention_blocked`，保留该快照，不影响新备份结果。

### 6.5 `netguard` 与内网目标

- `internal/primitive/netguard` 当前拒绝一切非公网地址（`netguard.go:1-6`），配置仅有测试用途的 `AllowLoopback`（:81-82）。
- 增量 1：`Config` 新增 `AllowPrivate bool`（零值 `false`，即维持现有行为）。目标配置必填 `network_scope`：`"public"` 或 `"private_allowed"`；后者映射为 `AllowPrivate = true`，用于内网 MinIO/NAS，并在创建/修改时写审计。
- 增量 2：`Config` 新增 `StreamBody bool`（零值 `false`，维持既有 15s `RequestTimeout`）。当 `StreamBody = true` 时，`http.Client.Timeout = 0`（避免默认 15s 总超时掐断大文件流式上传/下载），仍保留 `DialTimeout`、`TLSHandshakeTimeout` 与 `ResponseHeaderTimeout`，流总时长由调用方 `ctx` 控制。
- 即使 `AllowPrivate = true`，仍拒绝回环（`127.0.0.0/8`、`::1`、`0.0.0.0/8`）、链路本地与云元数据段（`169.254.0.0/16`、`fe80::/10`）、组播与未指定地址；解析后固定 IP 的防 DNS 重绑定逻辑不变。
- SFTP 的 TCP 拨号同样经 `Guard.DialContext`。

---

## 七、平台级公共层沉淀与分层更新

### 7.1 新增后端原语（宁缺毋滥，Batch 1 仅沉淀真正跨模块公共原语）

| 包 | 层级 | 依赖 | 职责 |
|---|---|---|---|
| `internal/primitive/schedule` | L0 纯 | 标准库 `time`（仅时区计算，不读当前时间） | 5 段 cron + 宏（`@hourly/@daily/@weekly/@monthly`）+ IANA 时区；`Parse`、`Next(after)`、`Missed(last, now, limit)`；DST 春季跳空跳过不存在时刻，秋季重复小时确定性触发一次 |
| `internal/primitive/sigv4` | L0 纯 | `crypto/hmac`、`crypto/sha256` | AWS 请求规范化与签名、`Authorization` 头生成（支持 `UNSIGNED-PAYLOAD` 与预计算摘要，绝不静默缓冲流） |
| `internal/primitive/aeadstream` | L0 纯 | `golang.org/x/crypto/chacha20poly1305`、`crypto/hkdf`、`crypto/sha256` | STREAM 分块 AEAD `Writer`/`Reader`（调用方显式注入 `salt`/`noncePrefix`/`info`，零 `crypto/rand`、零业务耦合） |
| `internal/primitive/netguard`（增量） | L3a | 标准库 | 新增 `AllowPrivate`（仍硬拒回环/链路本地/元数据段）与 `StreamBody`（无总超时、保留握手与响应头超时） |
| `internal/primitive/fsx`（增量） | L3a | `golang.org/x/sys/unix` | 新增 `Dir.OpenCreateExcl(name, mode)`（`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`，失败自动 unlink） |

**留守 `backup` 专属域（Batch 2 落地，不过早上提）与砍掉项**：
- **砍掉** `internal/primitive/statemachine`：运行/校验状态机仅 7 个状态，在 `internal/control/domain/backup` 用 ~20 行 `switch` 更清晰直接。
- **留守 `backup` 域**（Batch 2，有第二个真实调用方再考虑上提）：`retention`（`internal/control/domain/backup`）、`acbk` 与 `recoverykey`（`internal/control/adapter/backupfmt` 或 `internal/control/adapter/blobstore`）、`sftpclient`（`internal/control/adapter/blobstore/sftp`）。
- 顺手修复 `internal/control/adapter/argon2id/argon2id.go:62` 漏检 `Threads == 0 || Threads > 8`。
- 说明：Phase 1.1 规格曾写“不用 `iter.Seq`”；本期在 `BlobStore.List` 使用 `iter.Seq2`，理由是分页列举是惰性流，提前终止可省请求。其余接口仍直接返回切片。

### 7.2 `internal/archtest/layers.go` 与 `archtest.go` 约束与更新清单

1. **Batch 1**：`PurePrimitives`（:33-42）追加 `internal/primitive/schedule`、`internal/primitive/sigv4`、`internal/primitive/aeadstream`，并在 L0 纯原语行追加对应 3 行（Level 0, Sub 3，Allow 为 `nil`）；`internal/archtest/archtest.go` `thirdParty`（:43-54）追加 `"golang.org/x/crypto/chacha20poly1305": {"internal/primitive/aeadstream"}`。**Batch 1 不引入 `klauspost/compress` 到 `go.mod`**（留待 Batch 2 使用时引入）。
2. **`versionMarker` 正则硬约束**（`archtest.go:167`）：禁止代码注释、标识符与字符串字面量中出现 `[vV][0-9]+` 或 `[a-z]V[0-9]+`（如 `v1`、`SigV4`、`ACBK v1`、`SFTP v3`、`SignV4`）；HKDF info 去掉 `/v1/`，代码与注释一律避让。
3. **L3a 与 CLI 分层真实约束**：
   - `layers.go:90` 的默认 L3a 行（`internal/primitive`）仅放行 `internal/fault`（不含 `PurePrimitives`），新增子包若需引用其他原语必须显式单列；
   - `layers.go:133` 禁止 `internal/cli` 导入适配器与存储/加密实现，因此离线灾备命令（`airctl backup restore-hub`、`verify`、`recovery-key convert`）**必须落点于 `cmd/airctl` 组合根**（`layers.go` RootLevel），并复用从 `identity/rekey.go:66` 抽出的 `ResealAll`。
4. **Batch 2**：`go.mod` 引入 `github.com/klauspost/compress`，并在 `thirdParty` 中为实际落点包登记 `klauspost/compress`、`x/crypto/argon2`、`x/crypto/ssh`。

### 7.3 `port.SealedColumns` 更新（`internal/control/port/sealer.go:49-59`）

追加两列：

```go
{Table: "backup_targets", Key: "id", Column: "secret_sealed",     Purpose: "backup-target-secret"},
{Table: "backup_targets", Key: "id", Column: "target_key_sealed", Purpose: "backup-target-key"},
```

`internal/archtest/sealed.go:82-85` 会强制所有 `Binding` 的表已注册，因此主密钥轮换（`internal/control/app/identity/rekey.go:47-53` 启动时重封全部注册列）自动覆盖备份凭据。

### 7.4 前端原语

- `src/primitive/schedule/`：cron 语法校验、语义化描述、未来 5 次触发时间预览（与后端同一语法子集，附对照测试向量）。
- GFS 槽位模拟纯函数留守 `src/modules/backups/`（仅备份页面使用，不过早上提至 `src/primitive/`）。
- `src/primitive/storage/keys.ts`：本期页面状态全部走 URL search（`?tab=`），**不新增** `STORAGE_KEYS`；若后续需要本地偏好，必须登记并使用 `aircli.` 前缀。

### 7.5 `air-kit`

`/workspace/programs/air-kit` 仅含 `go/authz`，与备份无关；本期不上移任何原语。

---

## 八、统一调度抽象

### 8.1 选型：Hub 侧嵌入式持久化惰性调度器

| 方案 | 判断 |
|---|---|
| Hub 持久化调度器（`ctl.db`） | **采用**。策略、`next_run_at`、漏跑策略、租约、历史在同一事务源内；无宿主机文件；天然支持 `Dormant` 零开销 |
| Spoke 本地调度 | 不采用。会形成 Hub 策略与 Spoke 本地计划两个真相源，断链期间难以审计 |
| systemd timer（D-Bus 创建 transient/persistent unit） | 不采用。计划散落到宿主机 unit 文件，需对账；且 Spoke 宿主机上的 timer 不受 Hub 策略事务约束 |

### 8.2 调度语义

- 计划：`schedule_expr` + `timezone`（均必填）；下次触发由 `schedule.Next(now)` 计算并持久化到 `next_run_at`。
- 漏跑：服务停机或时钟前跳导致错过触发点时，按必填 `misfire_policy`：
  - `skip`：记录一次 `trigger_kind = 'scheduled'`、`state = 'skipped'` 的运行，发 `backup.misfire.skipped`，推进到下一个未来触发点；
  - `run_once`：只补跑一次，然后推进到下一个未来触发点。
  - 两者都**不会**逐个补跑所有错过的触发点。
- 时钟回拨：`next_run_at` 不因回拨而提前触发；同一计划触发点在 `backup_runs` 上有唯一约束（`policy_id, scheduled_for`），重复唤醒不会重复执行。
- 并发：同一策略同一时刻只允许一个运行，由 `backup_leases` 保证；手动与计划撞车时后者返回 `fault.Conflict`。
- 抖动：无。触发时刻精确，避免为“分散负载”引入不可预测行为；多策略同一时刻到期时按 `policy_id` 顺序串行派发，受全局并发上限（默认实现常量，非用户配置）限制。

### 8.3 校验计划

`verify_schedule_expr` 为 `string | null`：`null` 表示不做自动完整性校验；非空时同样计算 `next_verify_at`，触发 `trigger_kind = 'verify'` 的运行，对最新 `succeeded` 快照执行密文侧校验。

---

## 九、Hub 控制面自备份与离线灾备恢复

### 9.1 Hub 状态分布

| 数据 | 位置 | 备份方式 |
|---|---|---|
| 业务数据、RBAC、`node_hub`（节点私钥、Hub 服务端私钥，密封列）、`node_platform_keys`（节点平台 CA 私钥，密封列）、`sso_*`、`notify_channels.secret_sealed`、`audit` 链 | `<root>/.airctl/data/control/ctl.db`（`layout.go:190`），WAL 模式 | `VACUUM INTO` 一致快照 |
| `ctl-master` 32B 主密钥 | `systemd-creds` 加密凭据，启动时解密到 `$CREDENTIALS_DIRECTORY`（`masterkey.go:1-8, 43-53`） | 仅以 Recovery 信封密文形式随快照保存 |
| 控制面配置 | `etc/ctl-service.json`（`layout.go:19, 164`） | 原样打包 |
| 宿主代理 `airctl.db`、链路 CA | 宿主侧 | 不在本期范围（见 2.3） |

`ctl.db` 中的密封列由 `ctl-master` 加密；新机器的 `systemd-creds` 无法解开旧机器的凭据文件，因此 `ctl-master` 必须随备份以 Recovery 信封保存。

### 9.2 Hub 自备份流水线（过程函数 + 逆序回滚栈）

采用清晰过程函数配合 `var rollbacks []func()` 逆序回滚栈（不引入过度泛化的 `Stage[S]` 接口）：

1. **Preflight**：Recovery Key 已激活；目标已启用；临时目录 `statfs` 可用空间 ≥ `2.5 × (ctl.db + wal)`；获取 `backup_leases`。
2. **Snapshot**：`DB.Snapshot(ctx, tmp)` 生成无 WAL 的一致副本。
3. **LocalVerify**：对副本执行 `PRAGMA integrity_check`、`PRAGMA foreign_key_check`、schema 身份比对、`audit` 链校验（`internal/control/app/audit/audit.go:80-93` 的逐条 `prev_hash`/`hash` 校验逻辑），读取副本 `meta.master_key_id` 与 `meta.installation_id`，记录 `audit_anchor` 与 `schema_identity`。任一失败则不上传。
4. **Seal**：由于 `masterkey.Load` 加载后立即清零原始字节，且主密钥轮换未 `promote` 期间 `ctl-master` 与 `ctl-master-next` 可能并存，按副本 `meta.master_key_id` 到 `$CREDENTIALS_DIRECTORY` 精确匹配 `ctl-master` 或 `ctl-master-next`（派生 `ID()` 核对一致，不一致或处于未完成轮换窗口则直接拒绝本次自备份）；生成 `DEK` 并封装 `recovery_x25519` 信封后立即 `clear` 主密钥原始字节。
5. **Stream**：`tar(ctl.db, ctl-service.json, audit-anchor.json)`（边读边算 `payload_sha256`）→ zstd → `aeadstream` → `PutStream`（条件创建）。
6. **Commit**：回读 `Head` 核对长度；写入含 `payload_sha256` 的清单对象；同一写事务内将运行置 `succeeded`、插入 `backup_snapshots`（`verify_state = 'unverified'`）、更新链尾。
7. **Retain**：执行保留裁决与删除（见第十二节）。

任一步失败：逆序执行 `rollbacks`（中止 Multipart、删除本地临时文件），运行置 `failed` 并记录分类错误码。

### 9.3 威胁模型（精确表述）

- **防护目标**：即使 `ctl.db` 与对象存储桶**同时泄露**，攻击者没有离线 Recovery 私钥，就无法解密任何历史 Hub 备份密文，也无法取得其中封装的 `ctl-master`。原因：`ctl.db` 只保存 Recovery 公钥；`DEK` 与 `ctl-master` 只存在于 X25519 信封密文中。
- **不在防护范围**：若 Hub 宿主机 root 在运行期间被完全控制，攻击者可以直接读取进程内存或由 `systemd-creds` 解密出的活体 `ctl-master`，进而读取当前 `ctl.db` 中的秘密。本设计不声称在这种情况下仍能保护**当前**数据；它保证的是：root 权限本身拿不到离线保管的 Recovery 私钥，因此无法解密 Recovery 私钥离线保管期间产生的历史备份；但在 root 持续控制期间，攻击者可以替换 Hub 保存的 Recovery 公钥，使此后新产生的备份改由攻击者持有的密钥封装——因此 Recovery 公钥指纹应在初始化后离线记录，并在恢复或演练时核对。
- 服务类快照的 `TargetKey` 以 `ctl-master` 密封存于 `ctl.db`。仅 `ctl.db` 与桶同时泄露、而 `ctl-master` 未泄露时，服务类快照同样无法解密；但 `ctl-master` 一旦泄露（例如宿主机 root 被完全控制），`TargetKey` 即可解封，服务类快照随之可解密。需要与 Hub 同等级离线保密的服务策略，可在后续阶段增加可选的 Recovery 信封，本期不做。

### 9.4 裸机离线恢复：`airctl backup restore-hub`

该命令是**本地离线命令**，不经过运行中的控制服务：

1. 输入：`--from <target-uri>` + 目标访问凭据（文件/环境）+ Recovery Key（`--recovery-key-file`、`--recovery-key-stdin`，或 `--mnemonic-stdin`；受口令保护时另给 `--passphrase-file`）。私钥与口令不接受命令行明文参数。
2. 选择快照：`--snapshot <id>` 必填，或显式 `--latest-verified`（取最新 `verified_*`；二者必须择一）。
3. 下载并解密：校验 Header、每块 tag、末块标志、`payload_sha256`。
4. 校验解出的库：`PRAGMA integrity_check`、`foreign_key_check`、`audit` 链校验并比对 `audit_anchor`。
5. **schema 身份**：`sqlmigrate` 无前向迁移（`migrate.go:1-7`），快照 `schema_identity` 必须与当前二进制的 schema 完全一致，否则拒绝并提示使用生成该快照的 AirCreach 版本。
6. **目标必须为空**：目标 `ctl.db` 路径存在且非空即拒绝；覆盖需显式 `--replace-existing` 并输入确认短语。
7. **主密钥重生**：为目标机器生成新的 `ctl-master`，通过 `systemd-creds encrypt` 生成新机器凭据（由安装流程落位）；恢复进程用信封中的旧 `ctl-master` 打开 `port.SealedColumns` 全部注册列，再用新 `ctl-master` 重封，并更新 `meta.master_key_id`。该重封逻辑与启动时轮换重封（`rekey.go` 的 `reseal`）共用同一实现。
8. 恢复后的 `audit` 链追加一条 `backup.restore_hub` 记录，写明来源快照与锚点。
9. 启动控制服务；节点通过既有节点 CA 继续信任 Hub（节点平台 CA 在 `ctl.db` 内）。

### 9.5 两阶段验证（D4）

```
backup_runs.state:        pending → running → succeeded | failed | cancelled | interrupted | skipped
backup_snapshots.verify_state: unverified → verified_integrity → verified_restore
                               unverified | verified_integrity | verified_restore → verify_failed
                               verify_failed → verified_integrity（重新校验通过）
```

- **自动完整性校验**（Hub，无需私钥；由 `verify_schedule_expr` 或手动 `backup.snapshot.verify` 触发）：对象存在、`Content-Length` 等于 `ciphertext_bytes`、Header 可解析且字段合法、全量下载计算 `ciphertext_sha256` 一致、清单自身摘要一致、清单链（含墓碑）连续。通过则晋升 `verified_integrity`。
- **恢复演练**（需要 Recovery Key，仅 CLI）：`airctl backup verify <snapshot> --recovery-key-file F [--passphrase-file P]`，或服务快照用目标密钥。流程：解密到隔离临时目录 → 解包 → 对沙箱库执行 `integrity_check`、`foreign_key_check`、schema 身份、`audit` 链校验 → 清理临时目录。通过后由 CLI 调用 `backup.snapshot.drill.report` 记录 `verified_restore`。离线 `restore-hub --drill-only` 可在无 Hub 的情况下完成同样校验并输出报告。
- Hub 永远不保存 Recovery 私钥，因此不会在后台自动完成 `verified_restore`。

---

## 十、Spoke 侧备份与 Hub/Spoke 协议

### 10.1 协议（正交字段，零类兼容）

- 沿用 `ModeInternal` mTLS 节点会话 `SessionCall`（`internal/control/app/node/session.go:15-51`）。
- `internal/control/domain/node/work.go` 的 `WorkKind` 新增：`WorkBackupRun = "backup.run"`、`WorkBackupRestore = "backup.restore"`。工作项仍经心跳结果 `NodeHeartbeatResult.Work` 下发。
- `SessionCall` 新增两个正交操作：
  - `node.session.backup.grant`：Spoke 领取本次运行的目标访问配置（见 10.2）；
  - `node.session.backup.report`（`OpNodeBackupReport`）：上报阶段、字节数、密文摘要、清单摘要、错误分类。
- 工作项载荷只包含 `run_id`、`snapshot_id`、源描述、`transfer_mode`，**不含任何凭据**，因此不会随 `node_sync_jobs.payload_json` 一类字段落库。

### 10.2 凭据下发

- Spoke 在开始运行时调用 `backup.grant`；Hub 校验该 `run_id` 属于该节点且处于 `running`，打开 `secret_sealed`/`target_key_sealed`，经 mTLS 会话返回。
- Spoke 仅在内存持有，运行结束 `clear`；不写 Spoke 本地库、不写日志。
- 授权一次性：同一 `run_id` 重复领取只在运行仍为 `running` 时允许（用于 Spoke 重启后续传），并计入审计。

### 10.3 传输模式（`backup_targets.transfer_mode`，必填，无回退）

| 模式 | 路径 | 适用 |
|---|---|---|
| `direct` | Spoke 控制面从本机宿主代理流式读取确定性 tar → zstd → 加密 → 直接上传目标 | Spoke 能访问目标；Hub 不承担备份带宽 |
| `hub_relay` | Spoke 在本地完成 zstd + 加密并准备密文流，**Hub 主动经既有 `StreamBlob (0x05)` 拉取**（沿用现有拉模式、天然传播取消），通过 `io.Pipe` 直写 `BlobStore.PutStream` | Spoke 无到目标的网络出口 |

- `direct` 失败即本次失败，不会改走 `hub_relay`；`hub_relay` 亦然。
- **横向破坏面隔离**：领域层硬性禁止 `hub_control` 策略与任何 `direct` 模式 Spoke 策略共用同一 `backup_target`（防止单台 Spoke 失守后拿目标凭据枚举或删改 Hub 快照）。若多台 `direct` Spoke 共用同一目标，诚实告知共享写半径，建议配合 Object Lock 或分目标隔离。
- `hub_relay` 中 Hub 只接触密文；但 Hub 为写目标而持有目标凭据，这是 Hub 本身的权限，不扩大 Spoke 权限。
- `filesystem` 目标在 Spoke 策略中只允许 `hub_relay`（写 Hub 本机目录）或指向 Spoke 本机挂载点的 `direct`，由目标的 `node_id` 归属字段显式指定。

### 10.4 宿主代理侧改造（Batch 3）

- 新增内部链接操作 `state.backup.stream`：宿主代理按源生成**确定性 tar**（固定条目顺序、头部 `mtime` 取源的稳定值），直接写入链接流，不落地 `.tar.gz`。Docker 数据经 Engine API 读取，文件树经 `fsx` 逐级打开、不跟随符号链接。
- 恢复方向新增 `state.restore.stream`：宿主代理接收 tar 流并按既有恢复语义写入（本地恢复 / 带 remap 的跨节点恢复）。
- 删除旧的本地 `.tar.gz` 写入、`.remaps.json` 旁路（`internal/app/observe/backup.go:66`）与 `backup.list` 本地列举；remaps 改为快照清单中的显式字段。

---

## 十一、运行状态机、并发与崩溃恢复

### 11.1 运行状态机

在 `internal/control/domain/backup` 内直接以 ~20 行确定性 `TransitionRun(from RunState, ev RunEvent) (RunState, error)` `switch` 表达（不抽象通用状态机原语）：合法迁移为 `pending → running|cancelled|skipped`、`running → succeeded|failed|cancelled|interrupted`，终态（`succeeded|failed|cancelled|interrupted|skipped`）拒绝一切迁移。所有状态写入都经该函数校验；非法迁移返回结构化错误并记日志，不静默改写。

### 11.2 租约

- `backup_leases`：每个策略一行，`lease_token` 由 `ids.IDs.Token()` 生成，`leased_until = now + 120s`；运行期间每 30s 续租。
- 结果写回带 `WHERE lease_token = ?` 并检查影响行数，防止过期持有者覆盖新运行结果（与 notify 投递租约同一模式）。
- 取消：`backup.run.cancel` 设置取消标记并取消该运行的 `context`；上传中的 Multipart 被中止。

### 11.3 启动恢复

启动时执行单条轻量查询同时获取 `enabled_count` 与 `EXISTS(SELECT 1 FROM backup_runs WHERE state IN ('pending','running'))`；默认安装（从未使用备份）下两者皆为 0，直接保持 `Dormant`（0 goroutine）；若上次手动运行崩溃遗留孤儿则同步回收租约、置 `interrupted` 后回 `Dormant`：

1. 将租约已过期且状态为 `running`/`pending` 的运行置 `interrupted`；
2. 为这些运行登记待清理项（Multipart upload id、SFTP/filesystem 临时文件）；
3. 清理在激活后由 GC 执行。

---

## 十二、保留策略、防误删与故障矩阵

### 12.1 保留裁决（`internal/primitive/retention`）

```go
type Item interface {
    RetentionID() string
    CreatedAt() time.Time
    Verified() bool   // verified_integrity 或 verified_restore
    Pinned() bool     // 人工固定
}

type Policy struct {
    KeepLast   int  // ≥ 1
    Hourly     int
    Daily      int
    Weekly     int
    Monthly    int
    Yearly     int
    MaxAgeDays int  // 0 表示不按年龄删除
    MinKeep    int  // ≥ 1
    Location   *time.Location
}

type Decision[T Item] struct {
    Keep   []T
    Delete []T
    Anchor string // 受保护的最新已校验快照 ID，可为空
}

func Evaluate[T Item](items []T, now time.Time, p Policy) (Decision[T], error)
```

规则：

1. 按时间倒序，前 `KeepLast` 个保留；
2. GFS：每个周期粒度按 `Location` 划分时间桶，每个桶保留最新一个，各粒度最多保留对应数量的桶；
3. `MaxAgeDays > 0` 时，超过年龄且未被上述规则保留的快照进入候选删除；
4. 保护：`Pinned` 永不删除；最新一个 `Verified()` 快照为锚点永不自动删除；最终保留数少于 `MinKeep` 时，从最新开始回补保留；
5. 只有在本次备份 `succeeded` 之后才执行裁决与删除，绝不“先删后备”；
6. `Policy` 校验拒绝 `KeepLast < 1` 或 `MinKeep < 1`。

### 12.2 防勒索

- 条件创建防止覆盖（6.3）；
- 目标保留锁防止提前删除（6.4）；
- 建议目标凭据只授予 `Put/Get/List`，删除权限单独授予给保留任务使用的凭据（文档建议，不强制）；
- 清单链 + 墓碑可发现外部删除。

### 12.3 全量故障矩阵

| 场景 | 行为 |
|---|---|
| 网络抖动、5xx、429 | `ErrTransient`：分片级重试（≤3），整体按退避重试；熔断打开时本次运行 `failed`，错误码 `target_unavailable` |
| 凭据错误、403、Host Key 不匹配 | `ErrPermanent`：不重试，运行 `failed`；连续失败计数 +1；发 `backup.target.unreachable` |
| 条件写 412 | 见 6.3 第 4 条：幂等成功或 `object_exists_mismatch` |
| 条件写 409 | `PutObject` 重试；Multipart 重新发起 |
| 目标只读 / 保留锁阻止删除 | 新备份照常；删除记 `retention_blocked` |
| 临时目录空间不足 | Preflight 拒绝启动，错误码 `insufficient_space` |
| Hub 重启 | 启动恢复将过期运行置 `interrupted`，登记清理；调度按 `misfire_policy` 处理错过的触发点 |
| Spoke 断链 | Hub 不为离线 Spoke 派发；到期触发点在 Spoke 恢复后按 `misfire_policy` 处理；运行中断链超过租约即 `interrupted` |
| Spoke `direct` 上传失败 | 本次失败，不改走 `hub_relay` |
| 时钟前跳 | 分段等待后重算；漏跑按 `misfire_policy`，不爆发补跑 |
| 时钟回拨 | 不提前触发；唯一约束防重复 |
| 密文损坏、截断、重排、尾部追加 | AEAD/末块校验失败 → `verify_failed` 或恢复失败，发 `backup.verify.failed` |
| 清单链断裂且无墓碑 | `verify_failed`，提示疑似外部删除 |
| 恢复目标库非空 | `restore-hub` 拒绝，除非 `--replace-existing` + 确认短语 |
| 快照 schema 与当前二进制不一致 | 拒绝恢复，提示使用对应版本 |
| Recovery Key 错误 / 助记词校验和不符 / 口令错误 | 立即失败，不输出部分明文 |
| 手动与计划撞车 | 后到者 `fault.Conflict` |
| 停用策略时仍有运行 | 进入 `Draining`，运行完成或取消后回到 `Dormant` |

---

## 十三、安全边界、审计与通知

- **凭据只写不回显**：目标秘密经 `port.SealJSON` 密封；读取接口只返回 `secret_set: true/false`；更新时秘密字段缺省表示不变，由显式 `secret_action: "keep" | "replace"` 表达，不用空字符串暗示。
- **路径安全**：`filesystem` 目标路径必须为绝对路径，经 `fsx` 打开且拒绝符号链接；对象键由系统生成，用户输入的 `prefix` 只允许 `[A-Za-z0-9._/-]`，禁止 `..`、前导 `/` 与空段。
- **SSRF**：见 6.5；SFTP Host Key 固定见 6.2。
- **脱敏**：错误详情、日志、审计正文经 `internal/primitive/redact`；Recovery Key、口令、目标秘密不进入任何日志。
- **审计**：以下操作写入 `audit` 哈希链：目标/策略创建、修改、启停、删除；Recovery Key 初始化与轮换；手动运行、取消；校验与演练结果登记；快照删除与固定；`restore-hub`（恢复后的库）；`network_scope = private_allowed` 的设置。
- **通知**：经 `module.Notifier.Emit`（`internal/control/app/module/module.go:400-403`）发送，仅在策略处于启用状态时：
  - `backup.run.failed`、`backup.run.consecutive_failed`（阈值由策略字段 `failure_alert_threshold` 必填给出）；
  - `backup.verify.failed`；
  - `backup.misfire.skipped`；
  - `backup.target.unreachable`；
  - `backup.restore_drill.overdue`。
  信号恢复条件满足时发送对应 `resolved`。

---

## 十四、Schema（`ctl.db`）

新增 6 张表直接并入 `internal/control/adapter/sqlite/sqlite.go:27` 的当前 `schema` 常量。由于 `sqlmigrate` 只接受完全一致的当前 schema，开发期已有库需重建（符合零兼容纪律）。

```sql
CREATE TABLE backup_recovery_keys(
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  pub_x25519 BLOB NOT NULL CHECK(length(pub_x25519) = 32),
  active INTEGER NOT NULL CHECK(active IN (0, 1)),
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  retired_at INTEGER);
CREATE UNIQUE INDEX backup_recovery_keys_active ON backup_recovery_keys(active) WHERE active = 1;

CREATE TABLE backup_targets(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK(kind IN ('s3', 'sftp', 'filesystem')),
  node_id TEXT REFERENCES nodes(id) ON DELETE RESTRICT,          -- filesystem 目标所在节点；NULL 表示 Hub 本机
  config_json TEXT NOT NULL,                                     -- 非密配置，按 kind 判别，jsonstrict 解码
  secret_sealed BLOB,                                            -- s3/sftp 必有；filesystem 必为 NULL
  target_key_sealed BLOB,                                        -- 服务类快照的 TargetKey；仅 Hub 自备份目标可为 NULL
  transfer_mode TEXT NOT NULL CHECK(transfer_mode IN ('direct', 'hub_relay')),
  network_scope TEXT NOT NULL CHECK(network_scope IN ('public', 'private_allowed')),
  conditional_create TEXT NOT NULL CHECK(conditional_create IN ('required', 'unsupported')),
  retention_lock_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
  probe_state TEXT NOT NULL DEFAULT 'unprobed' CHECK(probe_state IN ('unprobed', 'passed', 'failed')),
  probe_detail TEXT NOT NULL DEFAULT '',
  probed_at INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((kind = 'filesystem') = (secret_sealed IS NULL)),
  CHECK(kind = 'filesystem' OR node_id IS NULL));

CREATE TABLE backup_policies(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('hub_control', 'service_docker', 'service_systemd_dir')),
  node_id TEXT REFERENCES nodes(id) ON DELETE RESTRICT,
  source_spec_json TEXT NOT NULL,
  target_id TEXT NOT NULL REFERENCES backup_targets(id) ON DELETE RESTRICT,
  schedule_expr TEXT NOT NULL,
  timezone TEXT NOT NULL,
  misfire_policy TEXT NOT NULL CHECK(misfire_policy IN ('skip', 'run_once')),
  retention_json TEXT NOT NULL,
  verify_schedule_expr TEXT,                                     -- NULL = 不做自动完整性校验
  restore_drill_days INTEGER NOT NULL CHECK(restore_drill_days >= 0), -- 0 = 不提醒演练超期
  failure_alert_threshold INTEGER NOT NULL CHECK(failure_alert_threshold >= 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
  next_run_at INTEGER,
  next_verify_at INTEGER,
  last_run_at INTEGER,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  chain_head_sha256 TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((source_kind = 'hub_control') = (node_id IS NULL)));
CREATE INDEX backup_policies_due ON backup_policies(enabled, next_run_at);
CREATE UNIQUE INDEX backup_policies_hub_control ON backup_policies(source_kind) WHERE source_kind = 'hub_control';

CREATE TABLE backup_runs(
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES backup_policies(id) ON DELETE SET NULL,
  policy_name TEXT NOT NULL,
  node_id TEXT,
  trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('scheduled', 'manual', 'verify')),
  scheduled_for INTEGER,
  state TEXT NOT NULL CHECK(state IN ('pending', 'running', 'succeeded', 'failed', 'cancelled', 'interrupted', 'skipped')),
  cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0, 1)),
  lease_token TEXT NOT NULL DEFAULT '',
  started_at INTEGER, finished_at INTEGER,
  bytes_written INTEGER NOT NULL DEFAULT 0,
  error_code TEXT NOT NULL DEFAULT '',
  error_detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL);
CREATE INDEX backup_runs_policy ON backup_runs(policy_id, created_at DESC);
CREATE INDEX backup_runs_state ON backup_runs(state);
CREATE UNIQUE INDEX backup_runs_scheduled_once ON backup_runs(policy_id, scheduled_for)
  WHERE trigger_kind = 'scheduled' AND scheduled_for IS NOT NULL;

CREATE TABLE backup_snapshots(
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES backup_policies(id) ON DELETE RESTRICT, -- 仍有存活快照时不可直接删策略，须先显式清理/归档快照，避免产生孤儿快照永久锁死 target
  target_id TEXT NOT NULL REFERENCES backup_targets(id) ON DELETE RESTRICT,
  run_id TEXT NOT NULL REFERENCES backup_runs(id) ON DELETE RESTRICT,
  object_key TEXT NOT NULL,
  manifest_key TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  prev_manifest_sha256 TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes > 0),
  envelope_kind TEXT NOT NULL CHECK(envelope_kind IN ('recovery_x25519', 'target_key')),
  recovery_key_fp TEXT,
  verify_state TEXT NOT NULL DEFAULT 'unverified'
    CHECK(verify_state IN ('unverified', 'verified_integrity', 'verified_restore', 'verify_failed')),
  verified_at INTEGER,
  pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0, 1)),
  created_at INTEGER NOT NULL,
  deleted_at INTEGER,
  tombstone_key TEXT,
  UNIQUE(target_id, object_key),
  CHECK((envelope_kind = 'recovery_x25519') = (recovery_key_fp IS NOT NULL)));
CREATE INDEX backup_snapshots_policy ON backup_snapshots(policy_id, created_at DESC) WHERE deleted_at IS NULL;

CREATE TABLE backup_leases(
  policy_id TEXT PRIMARY KEY REFERENCES backup_policies(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL UNIQUE REFERENCES backup_runs(id) ON DELETE CASCADE,
  lease_token TEXT NOT NULL,
  leased_until INTEGER NOT NULL);
```

不变量：

1. 同一时刻至多一个激活的 Recovery Key（部分唯一索引）。
2. Hub 自备份策略至多一条（部分唯一索引）。
3. `hub_control` 策略的快照 `envelope_kind = 'recovery_x25519'`；启用 `hub_control` 策略要求存在激活 Recovery Key，且其目标 `target_key_sealed` 可为空。
4. 服务类策略启用要求目标持有 `target_key_sealed`。
5. 目标仍被策略或未删除快照引用时不可删除（`ON DELETE RESTRICT`）；策略仍持有存活快照时亦不可直接删除，防止产生孤儿快照锁死目标。
6. `meta.installation_id` 在库初始化时写入一次，`restore-hub` 恢复后原值保留。
6. 同一计划触发点至多产生一次计划运行。
7. `deleted_at` 非空的快照必须有 `tombstone_key`。

---

## 十五、API 契约与 CLI

### 15.1 操作（`internal/api`，由 `tools/apigen` 生成契约与 TS 类型）

| 操作 | 权限 | 说明 |
|---|---|---|
| `backup.status` | 读 | `activation` + `health` + 汇总计数 |
| `backup.target.list/show/create/update/delete` | 读 / 管理 | 秘密只写 |
| `backup.target.probe` | 管理 | 连通性、条件写能力、保留锁配置、Host Key |
| `backup.recovery_key.status/init/confirm/rotate` | 管理 | `init` 返回一次性载体；`confirm` 校验确认码后落库 |
| `backup.policy.list/show/create/update/enable/disable/delete` | 读 / 管理 | |
| `backup.policy.preview` | 读 | 未来 5 次触发 + 保留模拟 |
| `backup.run.start/cancel/list/show` | 管理 / 读 | `start` 为手动触发 |
| `backup.snapshot.list/show/verify/pin/unpin/delete` | 读 / 管理 | `verify` 为密文侧完整性校验 |
| `backup.snapshot.drill.report` | 管理 | CLI 演练结果登记 |
| `node.session.backup.grant`、`node.session.backup.report` | `ModeInternal`（节点会话） | 见 10.1 |
| `state.backup.stream`、`state.restore.stream` | `ModeInternal`（控制↔宿主链接） | 见 10.4 |

`service.backup` / `service.restore` 保留操作名，参数改为：

```go
type ServiceBackupParams struct {
    Name     string   `json:"name"`
    PolicyID string   `json:"policy_id"` // 必填：手动运行该服务对应的备份策略（决定目标）
    Mounts   []string `json:"mounts"`    // 必填数组；空数组表示全部挂载
}
type ServiceRestoreParams struct {
    Name       string             `json:"name"`
    SnapshotID string             `json:"snapshot_id"`
    Mounts     []string           `json:"mounts"`
    Remaps     []NodeRestoreRemap `json:"remaps"`
}
```

旧的按文件名 `Archive` 恢复与 sidecar 读取一并删除。

### 15.2 CLI 命令树

```
airctl backup status
airctl backup target   list | show ID | create --file F | update ID --file F | delete ID | probe ID
airctl backup recovery-key status | init [--format bech32|mnemonic] [--out FILE] [--protect-passphrase-file F]
                       | confirm --code CODE | rotate [同上]
airctl backup policy   list | show ID | create --file F | update ID --file F | enable ID | disable ID | delete ID | preview ID
airctl backup run      start POLICY [--wait] | cancel RUN | list [--policy ID] | show RUN
airctl backup snapshot list [--policy ID] | show ID | verify ID | pin ID | unpin ID | delete ID
airctl backup verify   ID (--recovery-key-file F | --recovery-key-stdin | --mnemonic-stdin) [--passphrase-file F]
airctl backup restore-hub --from URI (--snapshot ID | --latest-verified)
                       (--recovery-key-file F | --recovery-key-stdin | --mnemonic-stdin) [--passphrase-file F]
                       [--target-db PATH] [--replace-existing] [--drill-only]
airctl service backup  NAME --policy POLICY [--mount PATH]...
airctl service restore NAME --snapshot ID [--mount PATH]...
```

`recovery-key init` 的 `--format` 只决定输出载体形式，两种载体表示同一个种子，可互相转换：`airctl backup recovery-key convert`（本地命令）。

### 15.3 TypeScript 契约

- 目标配置：`type BackupTargetConfig = { kind: "s3"; … } | { kind: "sftp"; auth: SftpAuth; … } | { kind: "filesystem"; … }`；
- 状态：`type BackupStatus = { activation: "dormant"; health: null } | { activation: "active"; health: "healthy" | "unverified" | "degraded" }`；
- 运行与校验状态分别为字面量联合；
- 所有解码入口对未知枚举值抛错，渲染处用穷尽 `switch` + `assertNever`；常量数组用 `satisfies`。

---

## 十六、前端信息架构（`AirCLI-Web` `/governance/backups`）

### 16.1 路由与导航

- 新增 `src/routing/routes/_shell/governance/backups.tsx`，写法对齐 `alert-delivery.tsx`：`validateSearch` 解析 `tab`，切换时 `navigate({ search: { tab }, replace: true })`。
- `src/modules/registry.ts` 的 `platform` 治理组（现含 `jit`、`audit`、`alert-delivery`、`settings`）追加 `{ id: "backups", path: "/governance/backups", …, requires: "backup.status" }`。
- 模块目录 `src/modules/backups/`：`BackupsPage.tsx`、`OverviewTab.tsx`、`PoliciesTab.tsx`、`TargetsTab.tsx`、`SnapshotsTab.tsx`、`search.ts`、`model.ts`、`source.ts`、`manifest.ts`，结构对齐 `src/modules/alert-delivery/`。
- 懒加载：整个模块为独立 chunk，不进入首屏静态闭包，受 `scripts/check-dist.mjs` 体积守卫约束。

### 16.2 四个 Tab

1. **总览与 Hub 自备份**
   - `Dormant`：中性「未启用」说明（“默认关闭，不占用后台资源”）+「开始配置」入口；不出现警示色。
   - Recovery Key 未初始化时，引导一次性仪式：选择载体（`airk1` 文本 / 24 词助记词）→ 可选口令保护 → 下载/抄写 → 输入确认码 → 完成。页面明确提示“私钥只展示这一次，Hub 不保存”。
   - `Active`：4 列紧凑 KPI（启用策略数、最近成功、最新已校验快照、异地占用），数字保持主墨色。
2. **备份策略**：列表 + 启停开关；编辑抽屉内嵌 `src/primitive/schedule` 未来 5 次预览与 `src/primitive/retention` 保留模拟；漏跑策略为二选一分段控件。
3. **存储目标**：按 `kind` 判别的表单；秘密字段复用 `src/components/composite/WriteOnlySecretField.tsx` 与 `shouldSendSecret`（`write-only-secret.ts`）；SFTP 显示 Host Key 指纹输入；「探测」按钮展示条件写能力实测结果与保留锁配置。
4. **快照与演练**：快照表，校验状态用小型中性徽标区分「已上传」「完整性已验」「恢复已演练」「校验失败」（仅失败使用语义色的小圆点）；清单链指纹用 `HashText`；提供「完整性校验」「固定」「删除」；恢复演练与 `restore-hub` 只生成 CLI 命令供复制，不在浏览器中接收 Recovery 私钥。

### 16.3 审美约束（`aircreach-cinematic-ui-craft`）

- 颜色全部走语义 CSS 变量；不在卡片上做彩色径向晕染；KPI 数字不用彩色。
- 不出现框套框：Tab 内容以留白与发丝分隔线组织；Tab 胶囊沿用 `layoutId="backups-tab-pill"` 弹簧滑动。
- 进度使用 2.5px 极细进度条；运行中状态点轻柔呼吸，`Dormant` 完全静止；尊重 `[data-motion="reduce"]` 与 `prefers-reduced-motion`。
- 交付前在 1440×900 下检查暗色、浅色与液态玻璃三种外观。

---
## 十七、属性测试与不变量清单

| 对象 | 不变量 | 方法 |
|---|---|---|
| `aeadstream` | 任意明文分块方式下，解密结果等于原文 | 随机长度（0、1、65535、65536、65537、多块）往返 |
| `aeadstream` | 截断任意字节、删除/交换任意块、末尾追加字节、修改 Header 任一字节，解密必失败 | 变异测试 + Go fuzz |
| `acbk` | Header 非规范 JSON、未知字段、`compression != "zstd"`、`version != 1` 一律拒绝 | 表驱动 + fuzz |
| `acbk` | zstd 解码超过窗口/内存上限的恶意帧被拒绝 | 构造大窗口帧头 |
| `schedule` | `Next(t) > t`；`Prev(Next(t)) ≤ t < Next(t)` 的单调性；DST 前后不重复、不遗漏 | 多时区（含 `America/New_York`、`Europe/Berlin`、`Australia/Lord_Howe`）属性测试 |
| `schedule` | `Missed` 返回的漏跑集合与逐次 `Next` 枚举一致 | 属性测试 |
| `retention` | 删除集与保留集互斥且并为全集；保留数 ≥ `MinKeep`；最新已校验快照与 pinned 永不在删除集；输入顺序无关；重复执行幂等 | 随机快照集合属性测试 |
| `statemachine` | 终态无出边；所有迁移目标都在状态集合中；非法迁移返回错误且状态不变 | 构造期校验 + 表驱动 |
| `recoverykey` | Bech32、助记词与种子三者往返一致；助记词改任一词或交换相邻词，校验失败概率符合 8-bit 校验和；Argon2id 封装错误口令必失败 | 往返 + 变异；BIP-39 官方向量 |
| `sigv4` | 与 AWS 官方 SigV4 测试套件示例一致 | 官方向量 |
| 激活器 | `enabled_count = 0` 且无在飞任务时，调度 goroutine 数为 0、无活动 timer（通过注入的计数器/时钟断言） | 状态机遍历测试 |
| 激活器 | 任意启停/手动触发序列后，状态与 `enabled_count`、`inflight` 的定义一致 | 随机操作序列模型测试 |
| 条件写 | 目标已存在同键对象时，`required` 目标绝不覆盖原对象 | 本地 S3 兼容测试服务（`httptest`）模拟三家行为，含忽略条件头的旧 MinIO 行为 |
| 租约 | 过期持有者无法写回结果 | 并发测试（`-race`） |
| 恢复 | 恢复后 `meta.master_key_id` 为新密钥 ID，所有注册密封列可用新 `ctl-master` 打开、旧密钥打不开 | 集成测试 |

---

## 十八、分批实施计划

### Batch 1 — 平台原语（精简版，零未用依赖）

- 新增 `internal/primitive/{schedule, sigv4, aeadstream}`；扩展 `netguard`（`AllowPrivate` + `StreamBody`）与 `fsx`（`Dir.OpenCreateExcl`）；顺手修复 `internal/control/adapter/argon2id/argon2id.go:62` 漏检 `Threads == 0 || Threads > 8`。
- 不引入 `klauspost/compress` 到 `go.mod`；更新 `internal/archtest/layers.go`（`PurePrimitives` + 3 行 L0）与 `archtest.go` `thirdParty`（`chacha20poly1305`）。
- 开发中途测试：`go test -race ./internal/primitive/schedule/... ./internal/primitive/sigv4/... ./internal/primitive/aeadstream/... ./internal/primitive/netguard/... ./internal/primitive/fsx/... ./internal/control/adapter/argon2id/... ./internal/archtest/...`。
- 批次边界：`bash scripts/check.sh`；确认 0 violations / 0 unassigned。

### Batch 2 — Hub 存储、惰性调度器、Hub 自备份与离线恢复

- 引入 `github.com/klauspost/compress`；落地备份专属 `acbk`、`recoverykey`、`sftp` 与域内 `retention` / 20 行状态机 `switch`。
- 6 张表并入 schema（含 `meta.installation_id`）；`port.SealedColumns` 追加两列；`internal/control/port/blobstore.go`；`internal/control/adapter/blobstore/{s3, sftp, filesystem}` 与中间件。
- `internal/control/domain/backup`（策略、目标、状态类型与校验，含 `hub_control` 与 `direct` Spoke 目标隔离）；`internal/control/app/backup`（激活器、调度循环、过程流水线 + 逆序回滚、校验、保留、GC）。
- Recovery Key 初始化/确认/轮换；离线命令 `airctl backup restore-hub` / `verify` / `recovery-key convert` 落点于 `cmd/airctl` 组合根；主密钥重生复用从 `identity/rekey.go:66` 抽出的 `ResealAll`。
- API 与 CLI（Hub 部分）；契约生成（`tools/apigen`）。
- 开发中途测试：`go test -race ./internal/control/domain/backup ./internal/control/app/backup ./internal/control/adapter/blobstore/... ./internal/control/adapter/sqlite ./internal/cli ./internal/archtest`。
- 批次边界：`bash scripts/check.sh`。
- 验收：默认安装启动后备份模块 goroutine 为 0；Hub 自备份 → 密文校验 → CLI 演练 → 裸机恢复 → 新主密钥重封全链路通过。

### Batch 3 — Spoke 协议与 `service.backup/restore` 收编（D2）

- `WorkBackupRun`/`WorkBackupRestore`、`node.session.backup.grant`/`report`、`direct` 与 `hub_relay`。
- 宿主代理 `state.backup.stream`/`state.restore.stream`；删除宿主侧 `.tar.gz` 写入、`.remaps.json` sidecar、`backup.list` 本地列举与 `archiveFileName` 的 `.tar.gz` 校验。
- `service.backup`/`service.restore` 改为统一引擎手动入口（15.1）。
- 开发中途测试：`go test -race ./internal/control/app/node ./internal/control/app/service ./internal/app/observe ./internal/app/plan ./internal/host/docker ./internal/api`。
- 批次边界：`bash scripts/check.sh`。

### Batch 4 — 校验计划、保留 GC、通知联动，以及 notify 重复提醒

- `verify_schedule_expr` 调度、清单链与墓碑校验、保留删除与 `retention_blocked`、`module.Notifier` 信号与 `resolved`、审计接入、`/metrics` 指标。
- 在 `internal/control/app/notify` 内独立补齐 `RepeatIntervalSec` 周期重复提醒，与备份模块无相互引用。
- `tools/websync` 同步前端契约。
- 开发中途测试：`go test -race ./internal/control/app/backup ./internal/control/app/notify ./internal/control/app/audit`。
- 批次边界：`bash scripts/check.sh`。

### Batch 5 — `AirCLI-Web` `/governance/backups`

- `src/primitive/{schedule, retention}`；`src/modules/backups/*` 四 Tab；Recovery Key 仪式；`WriteOnlySecretField` 复用；中英文文案。
- 开发中途测试：`npx vitest run src/modules/backups src/primitive/schedule src/primitive/retention`。
- 批次边界：`npm run check && npm run build && node scripts/check-dist.mjs`；1440×900 三外观审美审查。

---

## 十九、零类兼容核对清单

- [ ] `ACBK v1` 只接受 `compression: "zstd"`，代码中不存在 `gzip` 读写路径。
- [ ] 宿主侧不再产生或读取 `.tar.gz` 服务归档，不存在 `.remaps.json` sidecar。
- [ ] `transfer_mode` 必填，无 `direct → hub_relay` 静默回退。
- [ ] 目标与策略的 `enabled`、`misfire_policy`、`timezone`、`network_scope`、`conditional_create`、`retention_lock`、`transfer_mode`、`failure_alert_threshold`、`restore_drill_days` 均由调用方显式给出。
- [ ] 秘密更新用 `secret_action` 显式表达，不用空串暗示。
- [ ] 运行状态与校验状态分列两表，不用一个字段混合表达。
- [ ] `Dormant` 与健康态分层表达，未启用不映射为任何异常健康值。

---

## 二十、Batch 1 开工清单（精简版）

1. 新建 `internal/primitive/schedule`（5 段 cron + 宏 + IANA 时区 + DST 春季跳空/秋季回拨 + `Missed` 有界），补齐边界单测。
2. 新建 `internal/primitive/sigv4`（纯标准库 AWS 请求签名，严格避让 `archtest` `versionMarker` 正则），导入 AWS 官方测试向量。
3. 新建 `internal/primitive/aeadstream`（64 KiB 分块 XChaCha20-Poly1305 STREAM，调用方显式注入 `salt`/`noncePrefix`/`info`，`sync.Pool` 复用），补齐 0B / 64KiB / 64KiB+1 / 截断 / 尾部追加 / 重排 / 位翻转单测。
4. 扩展 `internal/primitive/netguard`：`Config.AllowPrivate`（仍硬拒回环/链路本地/元数据段）与 `Config.StreamBody`（无总超时、保留握手与响应头超时），补齐单测。
5. 扩展 `internal/primitive/fsx`：`Dir.OpenCreateExcl(name, mode)`（安全单段名校验含 `\x00`、`O_EXCL|O_NOFOLLOW`、失败自动 unlink），补齐单测。
6. 顺手修复 `internal/control/adapter/argon2id/argon2id.go:62` 漏检 `Threads == 0 || Threads > 8` 并补单测。
7. 更新 `internal/archtest/layers.go`（`PurePrimitives` + 3 行 L0）与 `internal/archtest/archtest.go` `thirdParty`（`chacha20poly1305`）。
8. 跑受影响包单测；批次边界跑 `bash scripts/check.sh` 并核查架构图。
