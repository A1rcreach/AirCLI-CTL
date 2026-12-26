# 测试架构与耗时优化指南

> 返回文档中心：[docs/README.md](../README.md) · 架构总纲：[architecture.md](../architecture/architecture.md)

## 1. 一键全量守卫：`scripts/check.sh`

本地与 CI 统一通过仓库根目录的 `scripts/check.sh` 执行完整静态检查与全仓竞态测试（无需 root）：

```sh
./scripts/check.sh
```

脚本分为两个阶段：

1. **并行静态检查阶段**：
   - `gofmt -l cmd internal test tools` 格式零差异检查；
   - 7 项只读静态检查并行执行：`go vet ./...`（默认 / `-tags crashtest` / `-tags harness`）、`go run ./tools/redactgen -check`、`staticcheck ./...`（默认 / `-tags harness` / `-tags crashtest`）。任一失败立即汇总输出并退出。
2. **LPT（最长包优先）全仓竞态测试阶段**：
   - 保持完整 `go test -race -count=1`（保留全部竞态检测与 `checkptr` 校验，不做降级）；
   - 优先在 `t=0` 启动五个最耗时重包：`test/e2e`、`cmd/airctl`、`internal/control/app/backup`、`internal/control/adapter/sqlite`、`internal/archtest`，随后调度其余全部包，消除末尾长尾空等。

## 2. 架构级耗时优化措施

在保持 159 个 Go 包、`-race` 与全部真实回归断言零弱化的前提下，`scripts/check.sh` 总耗时从基线约 **221 秒** 降至约 **136 秒**，核心优化如下：

| 优化项 | 所在位置 | 原理与收益 |
|---|---|---|
| 参考 schema 解析缓存 | `internal/primitive/sqlmigrate` | 缓存参考 DDL 解析出的对象集合，避免每次新建测试库重复全量建表解析 |
| `archtest` 全仓并行扫描 | `internal/archtest` | 按 CPU 核数并发解析与校验全仓 Go AST，大幅缩短架构守卫耗时 |
| SQLite 包内模板库复用 | `internal/control/adapter/sqlite`、`test/e2e` | 包初始化阶段构建只读模板库，各用例快速复制独立副本而非反复从零执行 85 张表 DDL |
| 重包安全并行化 | `internal/control/app/backup`、`cmd/airctl` 等 | 为无共享状态的用例启用 `t.Parallel()`，严格排除会修改包级全局变量的用例以防竞态 |
| 并行静态检查 + LPT 调度 | `scripts/check.sh` | 7 项静态检查并发执行，重测包在 `t=0` 提前发车与轻包重叠 |

## 3. 测试编写纪律

- **拒绝脆弱休眠轮询**：异步收敛等待统一使用带超时上限的轮询辅助（如 `wait.Eventually`）而非裸 `time.Sleep`，避免高负载机器下偶发抖动。
- **严格隔离并发状态**：调用 `t.Parallel()` 的测试禁止修改包级全局变量、共享环境变量或未隔离的临时路径；临时目录一律使用 `t.TempDir()`（生产代码由 `archtest` `no-os-tempdir` 规则禁止 `os.TempDir`）。
- **真实边界与反向样本**：每条架构守卫或安全修复都须配正反样本（例如 `internal/archtest/testdata/good` 与 `internal/archtest/testdata/bad`），验证常见绕过写法确实被拦下。
- **测试分层**：普通单测与集成测试不依赖 `internal/testkit/world`（`archtest` `world-layer` 守卫）；端到端与验收测试位于 `test/e2e` 与 `test/acceptance`。

## 4. 常用定向验证命令

```sh
# 文档、架构与依赖图守卫（秒级反馈）
go test -race ./internal/archtest ./tools/doccheck ./tools/archgraph

# 规格生成区块与前后端契约一致性
go test -race ./internal/contract ./tools/apigen ./internal/app/wiring ./internal/control/app/wiring ./cmd/airctl ./internal/adapter/sqlite ./internal/control/adapter/sqlite

# 崩溃恢复专项测试（需 crashtest 标签）
go test -race -tags crashtest ./test/e2e/...
```
