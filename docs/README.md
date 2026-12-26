# AirCLI-CTL（airctl）文档中心

本目录收拢 AirCreach 后端（控制面 `airctl ctl-service` 与主机代理 `airctld`）的现行架构设计、协议与数据规格、运维与测试指南及历史归档。所有活文档（`docs/archive/` 以外）均由 `tools/doccheck` 与 `internal/archtest` 自动校验与代码、契约保持一致。

## 按角色快速导航

- **开发者**：先读仓库根目录 [ARCHITECTURE.md](../ARCHITECTURE.md) → [架构总纲](./architecture/architecture.md) → [基础原语与核心不变量](./architecture/primitives.md) → [模块设计索引](./architecture/modules.md) → [测试架构与耗时优化](./operations/testing.md)。
- **运维与部署**：先读仓库根目录 [README.md](../README.md) → [自有 systemd unit 说明](./operations/units.md) → [手动迁移与重建清单](./operations/manual-migration.md) → [CLI 规格](./spec/cli.md)。
- **架构与安全审查**：核对 [架构总纲 §2.3 archtest 守卫](./architecture/architecture.md) → [主机代理 SPI 层](./architecture/daemon-spi.md) → [存储架构与数据边界](./architecture/schema.md) → [API 线协议与操作表](./spec/api.md) → [验收与安全回归清单](./spec/acceptance.md)。

## 目录总览

| 目录 / 文件 | 定位 | 校验守卫 |
|---|---|---|
| [architecture/architecture.md](./architecture/architecture.md) | 系统架构总纲：进程模型、分层表、装配契约、横切约定、术语表与目录树 | `tools/doccheck`、`archtest` `version` |
| [architecture/primitives.md](./architecture/primitives.md) | L0/L3a 基础原语清单与跨模块语义不变量 | `tools/doccheck`、`archtest` `version` |
| [architecture/modules.md](./architecture/modules.md) | 各业务模块设计导航（拆分于 `architecture/modules/`） | `tools/doccheck`、`archtest` `version` |
| [architecture/daemon-spi.md](./architecture/daemon-spi.md) | 主机代理 SPI 边界、原语清单、10 张表归属与内部通道意图协议 | `tools/doccheck`、`archtest` `version` |
| [architecture/schema.md](./architecture/schema.md) | 双库（`airctl.db` / `ctl.db`）隔离边界、封存与双层审计链 | `tools/doccheck`、`archtest` `version` |
| [architecture/roadmap.md](./architecture/roadmap.md) | 尚未落地的后续演进设计（全部标注“规划（未实现）”） | `tools/doccheck`（仅核错误码与 unit） |
| [architecture/graph/README.md](./architecture/graph/README.md) | 代码生成的 3D 依赖分层图（`tools/archgraph`） | `go test ./tools/archgraph` |
| [spec/README.md](./spec/README.md) | 权威规格：API 操作表、CLI 命令树、双库 DDL、验收清单、systemd D-Bus 接口 | `tools/doccheck`、`archtest` `version`、各 `doc_test.go` |
| [operations/units.md](./operations/units.md) | 自有 systemd unit 名与 `units` 配置收敛规则 | `tools/doccheck` |
| [operations/testing.md](./operations/testing.md) | 测试架构、`scripts/check.sh` 调度与耗时优化规范 | `tools/doccheck` |
| [operations/manual-migration.md](./operations/manual-migration.md) | 历史版本手工重建与迁移步骤 | `tools/doccheck`（错误码） |
| [todo/remaining.md](./todo/remaining.md) | 跨仓待联调与外部环境实测项 | `tools/doccheck` |
| [archive/README.md](./archive/README.md) | 历史归档与早期 ADR（不描述当前实现） | 不参与活文档校验 |

## 自动化一致性保证

- `go test ./tools/doccheck`：校验所有活文档中的错误码（`AIR-*`）、op/事件/配置键、airctl unit 名、包/仓库路径、限定导出名，以及相对 Markdown 链接零断链。
- `go test ./internal/archtest`：校验分层依赖、纯度、封存列注册（`sealed`）、上下文边界（`bounded-bg-context`）、临时目录禁用（`no-os-tempdir`）以及 `docs/architecture` 与 `docs/spec` 零版本化标记（`version`）。
- `go test ./tools/archgraph`：校验 `docs/architecture/graph/graph.json` 与当前包依赖图一致。
- `go test ./internal/app/wiring ./internal/control/app/wiring ./cmd/airctl ./internal/adapter/sqlite ./internal/control/adapter/sqlite`：校验 `docs/spec/api.md`、`docs/spec/cli.md`、`docs/spec/schema.md` 中由代码生成的区块与实现字节一致。
