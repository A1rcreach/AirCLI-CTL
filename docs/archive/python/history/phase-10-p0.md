# Phase 10 落地记录：P0 精修 R-01–R-04

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §11（§11.1–§11.4） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 11.5 落地记录（2026-12-10/11 实施完成）

**备份：** `/aircreach/backups/2026-12-10-airctl-phase10-p0/`
（`airctl/` 完整复制、`installs.json` md5 `65cd9bec…`、
`observed.json` `84fa896a…`、`events.jsonl` `6b989d19…`、
`audit.jsonl` `7d4e78e7…`）。

**新增 / 改动：**

| 文件 | 性质 |
|---|---|
| `airctl_pkg/platform/locking.py` | 新增：`manifest_lock`（R-02） |
| `airctl_pkg/platform/manifest_store.py` | 写路径包 `manifest_lock`（R-02） |
| `airctl_pkg/services/observer.py` | `write_snapshot` 包 `manifest_lock`（R-02） |
| `airctl_pkg/domain/reconcile.py` | 新增：调和纯函数 + `RetryQueue`（R-03） |
| `airctl_pkg/services/reconciler.py` | 新增：调和器，dry-run only（R-03） |
| `airctl_pkg/domain/plan.py` | 新增：`Plan` 模型与 hash 校验（R-04） |
| `airctl_pkg/services/planner.py` | 新增：plan 生成与 live 摘要（R-04） |
| `airctl_pkg/services/ssh_keys.py`、`sshd_config.py`、`service_manager.py` | 接 plan：执行前打印 plan、apply 前验 live_hash；`--plan` 只打印（R-04） |
| `airctl_pkg/interfaces/cli.py` | 加 `reconcile`（`--dry-run` / `--apply` 拒绝）与 `plan` 命令；`main()` 的 plan 判据（`--plan` 的运行不进审计） |
| `airctl_pkg/settings.py` | 加 `MANIFEST_LOCK_TIMEOUT_S`（10s） |
| `tests/test_phase10_p0.py` | 新增 20 个测试（R-02 / R-03 / R-04） |
| `tests/test_observe.py` | `TestAuditUnifiedAttribution` 去 live 化 + 新增 `TestLiveStateIsolation` 2 个测试（R-01） |
| `ARCHITECTURE.md` / `README.md` / 本文档 | 同步 §11（见下） |

**测试：** 450 个（基线 428；Phase 10 新增 22 个：`tests/test_phase10_p0.py`
20 个 + `TestLiveStateIsolation` 2 个）；`compileall` 通过。服务器
root 下 450/450——Phase 8/9 的 2 个 scan_strays 失败已被 R-01 修掉，
不再是基线的一部分；ops 下 2 个已知 chown 失败 + 3 个 skip，与基线一致。

**live 验证（2026-12-11，服务器实测，只读探针，未改任何状态）：**

- `airctl reconcile --dry-run`：exit 0——已是期望状态（1）：komari-agent；
  动作集为空；跳过 6 项（komari / docker-compose-plugin / gateway /
  muse-character-studio / cursor 未登记 service_unit、1panel 是 external
  unit，只观测、不碰）。
- `airctl reconcile --apply`：exit 2，`[AIR-SERVICE-001]` 明确拒绝执行模式。
- `airctl plan ssh config set ClientAliveInterval 0`：exit 0——noop plan
  （`changed=false`，drop-in 里已经是 0），hash `36a7bd5d…`。
- 上述探针后密钥、sshd 配置、清单 md5 与基线一致：`authorized_keys`
  `581c882e…`、`sshd_config` `0a12ef5c…`、`99-airctl.conf` `20eaa8b3…`、
  `installs.json` `65cd9bec…`。
