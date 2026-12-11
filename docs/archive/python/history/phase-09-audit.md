# Phase 9 落地记录：审计模块

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §10（§10.1–§10.8） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 10.9 落地记录（2026-12-10 实施完成）

**备份：** `/aircreach/backups/2026-12-10-airctl-phase9-audit/`
（`airctl/` 完整复制、`installs.json` md5 `65cd9bec…`、
`observed.json` `ec2f7231…`、`events.jsonl` `26ab3282…`、
设计文档备份时 md5 `7bec2cdd…`；`diff -r` 树一致）。

**新增 / 改动：**

| 文件 | 性质 |
|---|---|
| `airctl_pkg/audit/__init__.py` | 新增：包说明（非侵入边界） |
| `airctl_pkg/audit/domain/audit_record.py` | 新增：AuditRecord 模型、秘密校验、hash 链纯函数 |
| `airctl_pkg/audit/infrastructure/audit_log.py` | 新增：append-only JSONL、轮换、查询、verify |
| `airctl_pkg/audit/services/audit_service.py` | 新增：AuditRecorder（订阅 + command_span + 回填 + gap） |
| `airctl_pkg/audit/boundary.py` | 新增：AUDITED_COMMANDS 接线表（AOP pointcut 的显式版） |
| `airctl_pkg/settings.py` | 加 `AUDIT_SCHEMA_VERSION` / `AUDIT_LOG_NAME` / `AUDIT_LOG_MAX_BYTES` |
| `airctl_pkg/interfaces/cli.py` | 加 `audit-log list/show/verify/backfill`、`audit` 末尾摘要、`main()` 的接线（装记录器 + 包 span）；`_privileged` 路径未动 |
| `tests/test_phase9_audit.py` | 新增 40 个测试 |
| `ARCHITECTURE.md` / `README.md` / 本文档 | 同步 §10（见下） |

**未动（Phase 8 并行，明确避让）：** `platform/privileged_ops.py`
与 `_privileged` 入口、特权协议——审计不新增特权 action，
不读特权路径；业务文件（`services/ssh_keys.py`、
`service_manager.py`、`sshd_config.py`、`service_adoption.py`、
`registration.py`、`installer.py`、`user.py`）零改动
（grep 证明见测试与本节报告）。

**测试：** 本地 428 个（基线 388；Phase 9 新增 40 个：
记录模型 6、hash 链与日志 9、订阅 6、command_span 5、回填 3、
边界表 2、CLI 5、代码非侵入 4）；`compileall` 通过。服务器
root 下 428 个、426 过（2 个是 komari-agent 收编后已失败的
scan_strays 测试，Phase 8 已有，与本期无关）；ops 下与基线一致
（2 个 scan_strays 失败 + 2 个已知 chown 错误 + 3 个 skip）。

**live 验证（2026-12-10～2026-12-11，服务器实测；本节 2026-12-11 已按实测重写，只写已验证的事实）：**

- `airctl audit-log verify`：回填后 3 条记录（seq 1～3），hash 链通过，缺口 0；拒绝探针后 4 条记录（seq 1～4），hash 链通过，缺口 0。
- 回填：事件日志 **26 条**（窗口 2026-12-10T17:43:17+00:00 ～ 2026-12-11T00:27:42+00:00）→ 写操作 2 条（komari 收编的 unit_remove / unit_install）+ 标记 1 条，共 3 条审计记录；重跑新增 0 条（单测验证幂等）。
- 抛弃式测试密钥 add/revoke 循环：**在 Phase 9 服务器上没有发生**。Phase 9 执行方在循环中途被安全拦截打断，未能验证后续步骤；父 agent 随后核查：`authorized_keys` md5 仍为基线 `581c882e…`、grep audit-probe = 0、只有预期的 2 把密钥、服务器上无探针文件、审计日志里无该探针的 `ssh.key_add` 记录；本地 /tmp 的探针密钥对已由父 agent 删除。本节旧版所写的“循环完成、md5 回到基线、清单多一条 revoked 记录”与事实不符，已删除。注：add→revoke 循环本身在 Phase 2 已用抛弃式密钥实测通过，但那不是 Phase 9 的证据。
- 拒绝探针（2026-12-11 补验）：`airctl ssh config set PasswordAuthentication yes --yes` 被拒，exit 2。拒绝出自 Q5 改前锁定检测：`find_pinning_file` 对 `yes` 返回 `60-cloudimg-settings.conf` 锁定为 `no`，且本次拒绝未新建任何备份目录（证明拒绝发生在写之前）；审计记录 #4 `[refused] ssh.sshd_config_set PasswordAuthentication`（actor ops，source cli），hash 链通过；`sshd_config` `0a12ef5c…`、`99-airctl.conf` `20eaa8b3…`、`authorized_keys` `581c882e…` 均未变。**已知缺口**：CLI 与审计记录的 reason 只显示通用 safe_message `[AIR-INPUT-001] 输入无效。`，未点名锁定文件——锁定文件名在 ValidationError 的 message 里，但 CLI main 只打印 safe_message，`command_span` 的 reason 同样只取 safe_message。需后续加一个 safe_detail 通道，Phase 9 未做。
- 审计写失败模拟（2026-12-11 补验，临时目录 staging，非 live 日志）：在 `/tmp/airctl-audit-staging-probe/inventory` 里复制审计日志并 chmod 444，用 staging ctx 跑 AuditRecorder：业务函数返回 42 不变，gap 0→1；业务抛 `ValueError("boom")` 原样重抛，gap 1→2；staging 审计文件 md5 不变（4 行）；staging 目录随后已删除。live 审计日志仍为 4 条记录，verify 通过。
- `airctl audit`（2026-12-11 补验，以 ops 身份）：含义未变——先跑 stray/drift 直接检查（14 个问题：3 项 `unregistered_external_unit` + 11 项 `unit_changed`，均为 `NeedDaemonReload=yes`），再列事件（日志 26 条，待处理告警 11 个），末尾一节审计日志摘要（4 条记录，hash 链通过）；exit 0。注：ops 下 Docker 检查被跳过（无 Docker 权限），与 Phase 1 基线一致。
