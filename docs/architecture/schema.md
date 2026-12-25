# 存储架构与数据边界

AirCreach 采用双进程、双数据库隔离架构，主机代理（`airctld`）与控制服务（`airctl.service`）各自持有独立的 SQLite 数据库，互不跨进程直接访问对方的数据库文件。

> 完整的 DDL 定义、索引与字段约束见规格文档：[docs/spec/schema.md](../spec/schema.md)。

## 1. 数据库职责与隔离边界

| 数据库 | 所属进程 | 路径与权限 | 职责范围 |
|---|---|---|---|
| `airctl.db`（10 张表） | 主机代理（`airctld`） | `<root>/.airctl/data/host/airctl.db`（`root:root 0600`，目录 `0700`） | 机器侧事实与执行记录：`meta`、`services`（机器注册表）、`fs_items` / `fs_scans`（只读目录监控）、`operations`（journal 事务日志）、`exec_log`（执行审计哈希链）、`owned`（托管对象台账）、`events`（机器侧事件表）、`task_outcomes`（长任务终态唯一真相源）、`outbox`（事务性发件箱中继）。 |
| `ctl.db`（85 张表） | 控制服务（`airctl.service`） | `<root>/.airctl/data/control/ctl.db`（`<ctl>:<ctl> 0600`，目录 `0700`） | 控制面业务与治理数据：控制台账号与会话（`identity_*`）、授权角色与版本（`access_*`）、业务单点登录与 OIDC（`sso_*`）、JIT 临时提权（`jit_grants`）、多节点目录与遥测聚合（`node_*`、`nodes`、`telemetry_*`）、服务完整契约与审批（`services`、`service_grants`、`config_versions`、`reconcile_drift`、`request_commits`、`plan_pending`）、主机用户与组的创建痕迹（`host_users`、`host_groups`）、SSH 密钥元数据（`sshkeys`）、密钥与证书元数据（`secrets*`、`certs`、`acme_accounts`）、网关站点（`gateway_*`）、发现与告警（`monitor_*`、`discovery_*`）、站内通知与多渠道外送（`notifications*`、`notify_*`）、声明式定时加密备份（`backup_*`）、系统设置（`settings*`、`setting_policies`）、授权审计链（`audit`）、合并事件流（`event_cursor`、`event_stream`）及控制面发件箱（`ctl_outbox`）。主机用户权威是该节点 daemon 现场。 |

## 2. 事务、审计与迁移机制

- **WAL 与外键约束**：两库均使用纯 Go 驱动 `modernc.org/sqlite`（`CGO_ENABLED=0`），经 `internal/primitive/sqliteopen` 统一启用 WAL 模式、`foreign_keys=ON`、`recursive_triggers=ON` 与 `busy_timeout=5000`。
- **单一 schema 身份（零兼容）**：两库均通过 `internal/primitive/sqlmigrate` 的 `Require`/`Stamp` 核对 `PRAGMA user_version`（主机代理与控制面当前均为 stamp `1`），打开时再比对当前 `sqlite_master` 用户对象。戳不符或结构漂移即 fail-loud 拒绝打开，**不做**前向迁移；从早期部署重建请参见 [manual-migration.md](../operations/manual-migration.md)。历史迁移记录见 [dev-migrations.md](../archive/dev-migrations.md)。
- **主密钥加密封存与守卫**：控制服务敏感私钥与凭据（注册于 `port.SealedColumns`，共 11 个封存列，含 TOTP、ACME 账户、节点平台密钥、SSO/OIDC 签名私钥、通知渠道密文、备份目标密文等）使用控制服务主密钥（经 systemd-creds 封存交付）在写入 `ctl.db` 前执行 AES-256-GCM 加密，附加认证数据严格绑定表名、行主键与用途（`port.Binding`，运行时拒绝空 `Table` 或 `Purpose`；静态期由 `internal/archtest` `sealed` 规则校验所有构造均注册于 `port.SealedColumns`）。主机侧服务凭据与站点私钥密文存储在 `<root>/.airctl/secrets/` 下，由主机代理独占读取。
- **双层防篡改审计链**：Hub 的 `ctl.db` `audit` 表记录账号请求的授权意图与结果；执行记录在动手的那一侧（目标节点 `airctl.db` 的 `exec_log`）。两者均使用 `internal/primitive/hashchain` 通过 SHA-256 哈希链串联，由 `Verifier` 以 O(1) 内存流式校验（显式 `broken` 状态锁死首条损坏点）并定期向 journald 锚定。

## 3. 规格与命令行参考

- 线协议与操作表：[docs/spec/api.md](../spec/api.md)
- CLI 命令树与退出码：[docs/spec/cli.md](../spec/cli.md)
- 完整 DDL 与状态机：[docs/spec/schema.md](../spec/schema.md)
- 验收与回归场景：[docs/spec/acceptance.md](../spec/acceptance.md)
