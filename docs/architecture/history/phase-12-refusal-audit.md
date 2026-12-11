# Phase 12 落地记录：拒绝审计丢失的根因修复

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §12.7，Phase 15 拆分时原文搬运，未改内容。

### 12.7 Phase 12：拒绝审计丢失的根因修复（2026-12-11）

**Bug（父代理 live 拒绝探针 2026-12-11 ~04:17 UTC 发现，本地复现后修
复）：** `airctl ssh config set PasswordAuthentication yes --yes` 被拒绝
（exit 2，CLI 正确打印 safe_detail“锁定文件：
60-cloudimg-settings.conf…”），但统一日志不增加：`audit.jsonl` 停在 42
行，`audit-log list` 停在 4 条。Phase 9 时同一拒绝能记成审计记录 #4；
R-05 合并后丢了。

**根因（不在接线，不在 span 语义，在锁文件的打开模式）：** 接线是对的
——`AUDITED_COMMANDS` 有 `("ssh", "config", "set")`，`command_span` 包住
分发（含拒绝），`finally` 里补记 refused；root 下跑同一探针确实记上了
（seq 43）。丢只丢在非 root 下：R-05 让追加复用清单写锁，而 `file_lock`
用 `os.open(O_RDWR|O_CREAT, 0o660)` 打开锁文件；迁移时的 root 运行创建了
`inventory/installs.json.lock`，mode 被 umask 022 偷改成 0640（root:ops）。
ubuntu 与 ops（组 ops 只有读权限）`O_RDWR` 打不开 →
`UnifiedLog.append` 抛 `PermissionError` → `command_span` 的
best-effort 只计 gap，而 gap 补记（`airctl.audit_gap` 事件）走同一把锁、
同样失败被吞掉——拒绝记录与缺口事件双双静默丢失。`audit.jsonl` 本身是
0664，ubuntu/ops 本来写得上；堵住的只是锁文件。影响不止拒绝审计：同一
把锁卡住一切非 root 的统一日志追加（事件也一样写不上）。

**修复（`airctl_pkg/platform/locking.py::file_lock`，无兼容层）：**（1）
`O_RDWR` 打不开时退回 `O_RDONLY` 只做加锁——Linux 上 `flock` 的排他性只
认 inode，与打开模式无关，`O_RDONLY` 的 fd 拿到的 `LOCK_EX` 照样与
`O_RDWR` 的持有者互斥（live 实测 + 测试断言）；文件不存在时 `O_RDONLY`
报 `FileNotFoundError`，此时仍抛原始 `PermissionError`，不静默放行。
（2）打开成功后 `fchmod 0660`（best-effort）：新建锁文件的模式不再被
umask 偷改；非属主时 `fchmod` 报 EPERM，忽略。另把 live 锁文件 `chmod
664`（root:ops，组可写）。持有者信息写入（`ftruncate` + `write`）在只读
fd 上报 OSError，本来就被 `try/except OSError: pass` 兜住，不用改。

**附带修复（`airctl_pkg/interfaces/cli.py::cmd_ssh_add`）：** 做 Phase 12
live 成功写验证时发现 `ssh add` 经 CLI 一直不可用——`UserService.add_key`
不收 ctx（ctx 在 `self.ctx` 里，Phase 7 重构时改的签名），但
`cmd_ssh_add` 多传了一个 `ctx`，`purpose` 顶掉 `name` 形参再与 `name=`
关键字冲突（`TypeError` → `AIR-INTERNAL-001`）。只改这一处调用点；其余
`UserService(ctx).<方法>` 调用点都已核对无此问题。单元测试从不走 CLI 的
`ssh add`，所以一直没抓到。顺带验证了 failure 分支：修前 `ssh add` 的
`TypeError` 也被记成审计记录 #47（outcome=failure），不是静默丢失。

**分发前拒绝不在审计范围（明确记为 out of scope）：** `argparse` 用法错
误、Context 引导失败这类分发前拒绝没有 span——`AuditAction` 与 recorder
都只在成功解析出一条写命令后才存在；用法错误不是一次被审计的写操作，记
它会把“打错命令”与“拒绝一次写操作”混为一谈。`command_span` 覆盖从分发
起的一切（含 `ensure_ops_context` 的拒绝），只覆盖不到解析与引导。测试
`test_pre_dispatch_refusal_is_out_of_scope` 把这条边界钉住。

**回归测试（`tests/test_phase12_refusal_audit.py`，10 个）：** `file_lock`
模式退路（只读锁文件仍能加排他锁、竞争者超时；`O_RDWR` 被拒时退回只读
fd；锁文件模式被治愈成 0660；文件不存在且目录不可写时仍抛原始
`PermissionError`）、审计缝（锁打不开时拒绝带 safe_detail 仍进审计且 gap
为 0；成功也补记；只读模式锁文件同理）、CLI 路径（`ssh config set Port
abc --yes` 经 `main()` 返回 2 且有一条 refused 记录；分发前拒绝 out of
scope）、`cmd_ssh_add` 接线（不传 ctx）。`os.open` 的 mock 让 root 身份下
也能复现“锁文件打不开”的分支；对修前代码跑同一套测试，4 个失败（正是
退路相关的 4 个），修后 10/10。

**备份：** `/aircreach/backups/2026-12-10-airctl-phase12-refusal-audit/`
（`airctl/` 完整复制、`installs.json` md5 `65cd9bec…`、
`observed.json`、`audit.jsonl` 42 行 md5 `655aa8e3…`——修前状态）。

**测试：** 477 个（基线 467；Phase 12 新增 10 个）；`compileall` 通过。
服务器 root 下 477/477；ops 下 2 个已知 chown 失败 + 3 个 skip，与基线
一致。

**live 验证（2026-12-11 04:18–04:25 UTC，服务器实测）：**

- 拒绝探针：root 04:18:48 记 seq 43；修后 ubuntu 04:21:25 记 seq 44、
  ops 04:21:26 记 seq 45（修前这两路都不记）；随后把锁文件临时改回
  0640、只靠代码退路再探一次，ubuntu 仍记 seq 46——证明修复在代码里，
  不只在 chmod 里；最后把锁文件留在 664。
- 成功写（Phase 2 式 throwaway 往返）：加一把临时 key
  （`airctl-phase12-throwaway`，指纹 `SHA256:WZC2wGm2…`）→ 审计 #48
  success（来源 event）；吊销 → 审计 #50 success（来源 event）；
  `authorized_keys` md5 回到 `581c882e…`，与操作前一致。
- 终态：`audit.jsonl` 51 行（seq 1–51），`audit-log verify` hash 链通过，
  缺口事件 0 条；`reconcile --dry-run` 仍是期望状态；`sshd_config`
  `0a12ef5c…`、`99-airctl.conf` `20eaa8b3…`、`installs.json`
  `65cd9bec…`，与基线一致。

**下阶段（P1，待排期）：** R-05 延期项的收尾——`audit-log verify` 的缺口
事件数目前只读整条链的事件投影；`events.jsonl` 的旧轮换文件（如有）核对
后清理；审计写失败的可见性：best-effort 下 gap 补记与主写走同一把锁，
同因失败时仍静默（本次根因就是这么丢的），是否给 `command_span` 的
append 失败加一条 stderr 警告，需用户定（改 CLI 输出契约，不宜擅自加）。
