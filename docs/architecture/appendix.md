# 附录：代码位置与敏感信息说明

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` 附录 A–B，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 附录 A：本文引用的现有代码位置（实现时对照）

| 概念 | 位置 |
|---|---|
| 类别与 systemd 资格 | `airctl_pkg/domain/kinds.py`：`KindSpec.systemd`、`supports_systemd(kind)` |
| 清单模型 | `airctl_pkg/domain/manifest.py`：`InstallRecord`（`service_unit`、`restart`、`status`）、`load_manifest` / `save_manifest` / `record` |
| 服务规格 | `airctl_pkg/domain/service_spec.py`：`ServiceSpec`（`restart` 校验 `on-failure` / `always`）、`unit_name` 属性（`airctl-<name>.service`） |
| unit 生成/安装/回滚 | `airctl_pkg/platform/systemd.py`：`render_unit`、`dispatch_as_root`、`SystemdAdapter`、`_safe_unit_path`、`_write_unit` |
| 服务统一入口 | `airctl_pkg/services/service_manager.py`：`install/start/stop/restart/status/remove` |
| 特权 helper | `airctl_pkg/platform/privileged_ops.py`：`dispatch()`（现有 action：`fs.ensure_dirs`、`fs.normalize_tree`、`systemd`、`apt.install`、`net.listen`；Phase 14 起另有只读 `docker.list_containers`（只接受 `root`，固定 `docker ps -a` + `docker inspect -f`，只返回名/镜像/状态/端口/PID，不取 Env/挂载/完整配置）与 `docker.inspect_container`（只接受 `name` 与 `root`，名字过 `_DOCKER_NAME_RE` 白名单后作单个 argv 元素传，不进 shell）；Phase 8 起每个 payload 显式带 `root`，`validate_privileged_root()` 在分发前校验，测试专用 `dispatch_in_process()`，见 §9.9；设计见 §14） |
| 观测编排 | `airctl_pkg/services/observer.py`（唯一编排点）、`airctl_pkg/domain/observed.py`（`ServiceState`、`DriftItem`、diff 纯函数） |
| 审计（直接检查，Phase 1/7） | `airctl_pkg/services/audit_service.py`：`scan_strays`（unit stray、根外路径认领）；`airctl_pkg/domain/audit.py` 只剩纯函数 |
| 审计（审计日志，Phase 9；Phase 11 起是统一日志上的投影） | `airctl_pkg/audit/domain/audit_record.py`（AuditRecord；Phase 11 起不再自带 hash 纯函数，链由统一日志持有，`record_hash` 即 `entry_hash`）、`airctl_pkg/audit/services/audit_service.py`（AuditRecorder：订阅 + command_span + 回填）、`airctl_pkg/audit/boundary.py`（AUDITED_COMMANDS 接线表）；`airctl_pkg/audit/infrastructure/audit_log.py` 已删（Phase 11 R-05）；常量见 `airctl_pkg/settings.py`（`AUDIT_*`）；测试见 `tests/test_phase9_audit.py`；设计见本文 §10、§12 |
| 统一日志（Phase 11 R-05） | `airctl_pkg/log/domain/log_entry.py`（`LogEntry`：entry_kind event/audit、seq/prev_hash/entry_hash、origin 迁移标记）、`airctl_pkg/log/infrastructure/unified_log.py`（`UnifiedLog`，append-only，复用清单写锁 `inventory/installs.json.lock`）、`airctl_pkg/log/services/migration.py`（`migrate_legacy_logs`，37+4=41+1 标记=42）；常量见 `airctl_pkg/settings.py`（`LOG_*`）；测试见 `tests/test_phase11_r05.py`；设计见本文 §12 |
| probe | `airctl_pkg/platform/probes/systemd_probe.py`（`MainPID,ActiveState`）、`net_probe.py`（`ss -tlnp`）、`fs_probe.py`、`docker_probe.py` |
| 已知系统服务表 | `airctl_pkg/domain/known_services.py`：`(sshd, 22)`、`(systemd-resolve, 53)`、`(rpcbind, 111)`、`(containerd, 33021)` |
| 用户原语 | `airctl_pkg/platform/users.py`：`ensure_user`（`passwd --lock`，无 shell 创建账户） |
| 配置与常量 | `airctl_pkg/settings.py`：`SYSTEMD_UNIT_DIR=/etc/systemd/system`、`MANIFEST_VERSION=1`、`DIR_MODE_*` |
| 清单写锁（Phase 10 R-02） | `airctl_pkg/platform/locking.py`：`manifest_lock`（`fcntl.flock` 排他锁 + 非阻塞轮询，超时 10s；锁文件 `inventory/installs.json.lock`）；`airctl_pkg/platform/manifest_store.py` 全部写路径与 `airctl_pkg/services/observer.py::write_snapshot` 包在同一把锁里；常量见 `airctl_pkg/settings.py`（`MANIFEST_LOCK_TIMEOUT_S`）；测试见 `tests/test_phase10_p0.py`；设计见本文 §11.2 |
| 调和器（Phase 10 R-03） | `airctl_pkg/domain/reconcile.py`（`compute_actions` 纯函数 + `RetryQueue`）与 `airctl_pkg/services/reconciler.py`（dry-run only，`--apply` 拒绝）；测试见 `tests/test_phase10_p0.py`；设计见本文 §11.3 |
| plan/apply 分离（Phase 10 R-04） | `airctl_pkg/domain/plan.py`（`Plan` + 内容 hash + `verify_hash` / `verify_live`）与 `airctl_pkg/services/planner.py`（各命令专属 plan 生成与 live 摘要）；测试见 `tests/test_phase10_p0.py`；设计见本文 §11.4 |
| CLI 入口 | `airctl_pkg/interfaces/cli.py`：`service` / `add` / `install` / `migrate` / `backup` / `audit` / `status` / `list` / `config` 子命令；Phase 6 起另有 `events list/show`、`alerts list`（只读）；Phase 9 起另有 `audit-log list/show/verify/backfill`（只读/回填），`main()` 里是审计接线的唯一位置（装记录器 + `command_span` 包分发）；Phase 10 起另有 `reconcile [--dry-run]`（`--apply` 拒绝）与 `plan <写命令…>`（只打印 plan）；Phase 11 起 `events` / `audit-log` 读统一日志，`events show` / `audit-log show` 打出迁移 origin |
| 事件框架（Phase 6；Phase 11 起事件是统一日志上的投影） | `airctl_pkg/events/domain/events.py`（Event 模型与秘密校验）、`airctl_pkg/events/infrastructure/event_bus.py`（EventBus）、`airctl_pkg/events/services/event_projection.py`（告警投影、drift→event 映射）、`airctl_pkg/events/services/emitter.py`（发布入口，经 `UnifiedLog.append` 写统一日志）；`airctl_pkg/events/infrastructure/event_log.py` 已删（Phase 11 R-05），`inventory/events.jsonl` 已删；常量见 `airctl_pkg/settings.py`（`EVENT_*`）；测试见 `tests/test_phase6_events.py`；设计见本文 §12 |
| 现有架构文档（需同步更新） | `/aircreach/.system/airctl/ARCHITECTURE.md`、`README.md` |

## 附录 B：本文未包含的敏感信息（刻意不写）

- 任何私钥、密码、token 原文（包括 komari-agent unit 里 ExecStart 带的 token、Muse 私钥）。
- `authorized_keys` 的公钥全文（清单里可以存，本文档里不抄）。
- 服务器上其他用户的密钥指纹（除已公开的 Muse 密钥指纹外，本文只写“2 把密钥”这个数量）。
