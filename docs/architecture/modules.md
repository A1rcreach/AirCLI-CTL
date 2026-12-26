# airctl 架构：模块设计

> 本文是各业务模块设计的总索引，所有子文档均描述**当前代码事实**；包名、op 名与装配方式见 [architecture.md](./architecture.md)（§2.4 模块契约、§8 术语表、§9 目录树），基础原语与跨模块不变量见 [primitives.md](./primitives.md)，未实现演进设计统一收拢于 [roadmap.md](./roadmap.md)。

## 模块文档导航

| 文档 | 覆盖模块与原章节 | 核心职责 |
|---|---|---|
| [modules/service-policy.md](./modules/service-policy.md) | `service`（§1，含 §1.3 `ServiceSpec`）、`policy`（§2） | 服务契约、drop-in 渲染、扩展操作、控制面单一策略入口 |
| [modules/monitor-reconcile.md](./modules/monitor-reconcile.md) | `monitor`（§3）、`reconcile`（§4） | inotify + 定时扫描只读目录监控、期望状态核对与自动纠正 |
| [modules/security-secrets-audit.md](./modules/security-secrets-audit.md) | `secret`（§5）、两层审计（§9）、`sso`（§18）、`nftables`（§19） | 凭据轮换与封存、`exec_log`/`audit` 哈希链、业务 SSO/OIDC、主机防火墙 |
| [modules/notify-backup.md](./modules/notify-backup.md) | `notify` / `webhook`（§6）、`backup`（§10） | 站内收件箱与多渠道外送、声明式定时加密备份与对象存储 fail-closed 能力位 |
| [modules/platform-core.md](./modules/platform-core.md) | 核心模块（§7）、`host`/`adapter` 实现清单（§8）、`node`/`telemetry`/`jit`（§17） | `api`、`identity`、`journal`、`task`（`task_outcomes`）、`gateway`/`cert`（ACME 三阶段）、`events`/`feed`、多节点联邦、Sentinel 遥测与 JIT |
| [modules/webui-contract.md](./modules/webui-contract.md) | `webui`（§13）、前后端契约（§14） | 嵌入式控制台托管、SSE 三态 `Frame[T]`、`tools/apigen` 与契约指纹守卫 |
| [roadmap.md](./roadmap.md) | 规划（未实现）：§11 `metrics`、§12 `config`、§15 `upgrade`、§16 文档站 | 尚未落地的后续演进设计 |

> 代码注释中对 `modules.md §1.3`（`ServiceSpec`）的引用对应 [modules/service-policy.md](./modules/service-policy.md) 的 §1.3 节。
