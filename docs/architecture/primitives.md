# 基础原语与跨模块不变量

> 返回总纲：[architecture.md](./architecture.md) · 模块设计：[modules.md](./modules.md) · 存储边界：[schema.md](./schema.md)

AirCreach 不设杂物袋式 `common`/`utils` 包，领域无关的通用机制统一沉淀在 `internal/primitive/*`（L0 纯原语或 L3a 系统原语），供主机代理与控制服务复用，并由 `internal/archtest` 守卫边界。

## 1. 核心新原语清单

| 原语包 | 职责与保障 | 典型生产调用链 |
|---|---|---|
| `internal/primitive/atomicfs` | 原子落盘发布（独占临时文件写 + `fsync` + 父目录 `SyncDir` + 单次 `rename` + 失败清理）与通用 `stage → verify → commit → compensate` 仪式原语 | 主机代理配置/证书/快照落盘、控制面备份归档与状态文件发布 |
| `internal/primitive/bounded` | 对 `io.Reader` 施加硬字节上限，按 `max+1` 读取并在超限时显式返回 `ErrLimitExceeded`，杜绝静默截断 | HTTP/内部通道载荷读取、外部响应与日志流有界读取 |
| `internal/primitive/cursor` | 面向时间序事件/日志流的不透明分页游标；支持同纳秒多条记录的稳定推进，解码强制格式、边界与规范往返校验，零旧游标兼容 | Kubernetes Pod 日志分页、事件与流式查询分页 |
| `internal/primitive/flock` | 基于 `flock(2)` 的非阻塞独占建议文件锁（`TryLock`），冲突即返回 `ErrLocked` 且不改动同目录文件 | 单实例/独占目录操作保护与本地文件级互斥 |
| `internal/primitive/genguard` | 单调递增代次守卫（`Guard`），串行化状态切换并拒绝来自旧代次的迟到异步回调（如延迟回滚定时器） | 网关/证书代次切换、状态机防迟到回调覆盖 |
| `internal/primitive/lease` | 通用并发安全租约状态机（`Pending → Active → Revoking → Revoked | Expired`），所有时间戳由调用方显式注入；`PurgeExpired` 保护 `StateRevoking` 不被提前清除 | `control/app/jit` 临时提权租约、`control/app/backup` 分布式任务租约 |
| `internal/primitive/outbox` | 领域无关的事务性发件箱中继原语：统一瞬态/永久错误分类真相源、确定性指数退避、租约围栏、无队头阻塞的有界批量认领与对称停机；不直接碰时钟/网络/磁盘 | 主机代理与控制面异步事件与任务通知投递 |
| `internal/primitive/registry` | 泛型、拒绝重复键、保持确定性插入顺序且读并发安全的键值注册表（`New` / `MustNew`） | 模块/后端/处理器静态注册表 |

## 2. 既有关键基础设施原语

| 原语包 | 职责 |
|---|---|
| `internal/primitive/hashchain` | 审计哈希链与 O(1) 内存流式校验器 `Verifier`；内置显式 `broken` 状态，首条断链或 `Seq` 异常即锁死失败态并记录 `badSeq` |
| `internal/primitive/sqlmigrate` | 零迁移 schema 身份守卫（`Require` / `Stamp`）：核对 `PRAGMA user_version` 与 `sqlite_master` 用户对象，戳不符或漂移即 fail-loud 拒绝打开；内置参考 schema 解析缓存以加速测试 |
| `internal/primitive/sqliteopen` | 统一 SQLite 连接打开与 PRAGMA 配置（WAL、`foreign_keys=ON`、`recursive_triggers=ON`、`busy_timeout=5000`） |
| `internal/primitive/clock` / `internal/primitive/ids` | 全仓唯一时间源（`clock.Clock`）与唯一随机/有序 ID 源（`ids.IDs`），由 `archtest` `clock`/`ids` 规则强制 |
| `internal/primitive/redact` | 与 `tools/redactgen` 配合按字段标签投影敏感审计载荷 |
| `internal/primitive/fsx` / `internal/primitive/execx` / `internal/primitive/dbusx` | `openat2` 安全路径解析、无 shell 固定 argv 执行封装、systemd D-Bus 传输封装 |

## 3. 跨模块核心语义不变量

1. **声明式操作元数据**：所有操作在 `internal/api` 中声明正交的 `api.Plane`（`PlaneControl` / `PlaneHost`）、`api.Locality`（`LocalityHubGlobal` / `LocalityNodeLocal`）、`api.Effect`（`read` / `write` / `self_service`）与 `api.OpMeta`；`tools/apigen` 据此生成 `internal/contract/contract.json` 与 `internal/contract/contract.ts`（含全量 `Envelopes`、`Plane`、`Session` 定义与 SHA-256 契约指纹）。
2. **零隐性兼容**：
   - `internal/app/task` 以主机代理 SQLite `task_outcomes` 表为唯一终态真相源，启动前校验 `Store != nil`，无旧磁盘 `end` 文件回退或 `Store == nil` 降级路径；
   - `internal/primitive/sqlmigrate` 拒绝任何未对齐的 schema 戳或结构漂移，不做前向兼容迁移；
   - `internal/primitive/cursor` 拒绝任何非法或非规范编码的游标。
3. **对象存储能力位 fail-closed**：`port.BlobStore` 通过 `Capabilities().AtomicCreateOnly` 如实声明原子独占创建能力；`s3`（遇到 `ConditionalUnsupported` 时）与 `sftp` 均经 `port.CheckCreateOnly` 在适配器与业务入口双重拦截非原子 `CreateOnly` 写入，不保留非原子回退。
4. **ACME 三阶段持久化意图**：`internal/control/app/cert/acme.go` 先封存私钥并持久化本地唯一待定记录，再向远端 ACME 目录注册，最后回填确认 KID，避免并发注册孤儿与私钥丢失。
5. **SSE 三态协议帧**：`internal/control/server/sse.go` 统一使用 `Frame[T]`（`data` / `done` / `error`），流头刷出后的错误以结构化 `ErrorFramePayload` 显式送达前端。
6. **Kubernetes 日志分页与停滞告警**：`internal/host/kube/logs.go` 仅在 tail 模式透传 `limitBytes`，forward 模式本地执行 `MaxBytes` 防止超长首行截断，并在单秒日志超过 4 MiB 导致游标停滞时记录 `Warn`。
7. **主密钥封存绑定守卫**：`internal/control/adapter/masterkey` 在 `Seal`/`Open` 运行时拒绝空 `Table` 或 `Purpose`；`internal/archtest/sealed.go` 在静态期以 AST 校验全仓所有 `port.Binding` 均为带键字面量、`(Table, Purpose)` 注册于 `port.SealedColumns`，拦截无键位置字面量、空字段、跨文件类型别名与事后赋值绕过。
