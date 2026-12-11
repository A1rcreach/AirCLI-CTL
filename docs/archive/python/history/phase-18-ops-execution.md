# Phase 18 落地记录：调用开放、内部执行默认 ops

> 日期：2026-12-11。任务：落实用户的设计决定——“谁都能吊起 ctl，
> 但是默认内部执行的一定是 ops，除非内部特权通道”。
> 决定全文见 `decisions/adr-010-invocation-open-execution-ops.md`；
> 模块设计见 `modules/ops-execution.md`。

## 1. 根因（已核实）

`interfaces/cli.py::_dispatch` 只在 `add` / `install`（且非提权上下文）
上调 `platform/privileges.py::ensure_ops_context`。其余命令（`ssh list`、
`user add`、`user group`、`status`、`health` 等）以调用方身份（ubuntu）
跑，然后 `request_privileged()` 跑 `sudo <entry> _privileged`，sudo 把
`SUDO_USER=ubuntu` 记进 helper 进程，RBAC（ALLOW 只有 `system` / `ops`）
正确拒绝。`ensure_ops_context` 本身的机制是对的（root 降级到 ops；ops
直通；他人经 `sudo -u ops <entry> *argv` 重执行，嵌套 sudo 让 helper
看到的 `SUDO_USER=ops`），只是调用范围太窄。

把 ubuntu 加进 ALLOW_RULES 是错误方向（Phase 17 已试过，被安全策略拒绝，
不再试）：RBAC 是特权边界的 enforcement，修的是调用身份。

## 2. 改了什么

| 层 | 文件 | 内容 |
|---|---|---|
| L4 | `airctl_pkg/interfaces/cli.py` | `main()`：解析后、`_privileged` 分流后、审计记录器安装前做身份切换；新增 `_is_ops_execution_exception()`（例外：`init` / `uninstall` / 提权上下文命令）；`_dispatch()` 不再调 `ensure_ops_context`；只在真实 CLI 入口（`argv is None`）时切换，编程式 `main(argv)` 不切换；`audit-log list` 一行摘要显示 invoked_by |
| L1 | `airctl_pkg/platform/privileges.py` | `ensure_ops_context` 加注释：它是 Phase 18 的身份切换点，`SUDO_USER` 在重执行后是原始调用方（审计 invoked_by 的来源，永不参与权限判断） |
| L3 | `airctl_pkg/services/lifecycle.py` | `_install_sudoers` 写两行：`ops … _privileged`（旧）+ `ALL ALL=(ops) NOPASSWD: <CONTROL_ENTRY>`（新，任何人以 ops 跑固定入口；`init` 安装/修复，`visudo -cf` 校验） |
| L2 | `airctl_pkg/audit/domain/audit_record.py` | `AuditRecord` 加 `invoked_by: str = ""`（仅注释；回填留空，不编造；旧记录读回 `""`） |
| L2 | `airctl_pkg/log/domain/log_entry.py` | `LogEntry` 加 `invoked_by`（扁平并集 schema：`from_record("audit")` 与 `audit_dict()` 映射；事件条目带它直接拒绝）；`compute_entry_hash` 排除 `invoked_by`（部署时现找的 hash 链兼容 bug，见 §4.1）；`SUBJECT_TYPES` 补 `"group"`（§4.2） |
| L2 | `airctl_pkg/audit/domain/audit_record.py` | `AuditRecord` 加 `invoked_by`；`SUBJECT_TYPES` 补 `"group"`（§4.2） |
| L3 | `airctl_pkg/audit/services/audit_service.py` | `invoked_by_from_environment()`（`SUDO_USER` → 当前用户 → `"unknown"`）；`AuditRecorder` 构造时取一次；事件订阅与 `command_span` 都盖章；`command_span` 遇 SystemExit 不记（重执行信号，不是命令结果） |
| L1 | `airctl_pkg/platform/probes/ssh_probe.py` | Phase 17 遗留：`_read_keys_direct` 兜底守卫（`is_dir` / `is_file` / `stat` / `read_text` 包 `try/except OSError`）同批部署 |
| 测试 | `tests/test_phase18_ops_execution.py` | 31 个：RBAC 不变（无 ubuntu）、ensure 三路、例外表（真实解析）、main 路由（真实入口切 / 编程式不切 / `_privileged` 不切 / 切换失败分发前不审计）、审计 invoked_by（span 与事件两路、SystemExit 不记、回填不编造）、probe 守卫回归、sudoers 两行 |

RBAC（`domain/rbac.py`）**未动**：ALLOW_RULES 仍只有 `system` 与 `ops`，
测试断言守住。

## 4. 部署时现找的两个 bug

### 4.1 invoked_by 与 hash 链

第一版部署后，`airctl health` 变 DOWN、`audit-log verify` 56 条记录全报
“entry_hash 与记录内容对不上”。根因：`UnifiedLog.append` 按写时模型
的 `to_dict()` 算 hash，`verify_chain` 按现在模型的 `to_dict()` 重算；
旧行写时还没有 `invoked_by` 字段，重算必然对不上。修复是把
`invoked_by` 排除出 `compute_entry_hash`（它是调用方自述的注释，
可伪造、不可信，不进防篡改的 hash；其余字段照常全覆盖），旧记录与
新记录用同一规则校验。修复后重新部署并重跑：`health` 回到 UP、
`audit-log verify` 通过。回归测试见 `tests/test_phase18_ops_execution.py`
的 `TestOldLogLinesStillVerify`（手写旧格式行照常验过；改 `invoked_by`
不断链、改 `actor` 断链）。部署期间没有新审计记录写入 live 日志
（`init` / 读命令不审计，测试用临时根），live 日志仍是旧格式的 56 条。

### 4.2 用户组写命令的审计记录全丢（Phase 17 遗留）

创建 `bots` 组时当场冒出一条 `[AIR-AUDIT-001]`：`user.group_create` 的
审计记录写失败，原因是 `audit/boundary.py` 把四个组命令审成
subject_type `"group"`，但 `AuditRecord` 与 `LogEntry` 的
`SUBJECT_TYPES` 里没有 `"group"`（Phase 17 只改了边界表，漏了两处
模型）。组本身建成功了（gid 1003），丢的只是这一条审计记录——缺口
事件已按 Phase 13 的设计记进统一日志（`airctl.audit_gap`），不是
静默丢失。修复：两处 `SUBJECT_TYPES` 都加上 `"group"`；回归测试
`tests/test_phase18_ops_execution.py::TestGroupSubjectTypeAudited`
（模型与日志两层都认 `"group"`；`command_span` 写组记录成功、0 缺口）。
此后 `user add --group bots` 的 `group_member_add` 审计正常。

## 5. 部署与验证

- 备份：`/aircreach/backups/2026-12-11-airctl-phase18-ops-execution/`。
  尾巴（ssh list 误报修复）另有
  `/aircreach/backups/2026-12-11-airctl-phase18-ssh-list-managed-users/`（airctl-tree
  + installs.json / observed.json / audit.jsonl，md5 核对一致，`diff -r`
  除 `__pycache__` 外无差异）。
- 部署方式：逐文件 scp + `sudo cp`（还原 root:ops 0640），md5 逐个核对；
  服务器树与本地树全量 128 个文件 md5 一致。本期改动的文件（服务器 md5）：
  `interfaces/cli.py` `5753bbca…`、`platform/privileges.py` `a325f54b…`、
  `audit/domain/audit_record.py` `d10d1f0…`、`log/domain/log_entry.py`
  `b284fb44…`、`audit/services/audit_service.py` `e8598dcc…`、
  `services/lifecycle.py` `b2cf1912…`、
  `tests/test_phase18_ops_execution.py` `b7ca8872…`。
  尾巴 3 个文件：`platform/probes/ssh_probe.py` `3faa9e63…`、
  `services/ssh_discovery.py` `5abf78b8…`、
  `tests/test_phase18_ssh_list_managed_users.py` `64818cb5…`。
- 服务器 root 全量测试：原部署 708/708（含 `tests/contract/` 的 44 个）；
  尾巴后 714/714（670 + 44 contract），`sudo env -u SUDO_USER` 跑——
  带 `SUDO_USER` 跑会多出 RBAC 失败（Phase 18 的教训：套件必须去掉
  `SUDO_USER` 跑）。本地 670 个里 1 失败 + 1 错误是本机无 ops 用户的
  环境原因（test_phase8 的两个用例），服务器上全过。
- `sudo airctl init` 重装后的 sudoers（`visudo -c`：`/etc/sudoers.d/airctl`
  parsed OK）：两行——`ops ALL=(root) NOPASSWD: /aircreach/.system/airctl/airctl _privileged`
  与 `ALL ALL=(ops) NOPASSWD: /aircreach/.system/airctl/airctl`。
- ubuntu 身份探针：`ssh list`（grok / cue 各 1 把密钥；初版误报 missing_key，
  见下）、`status`（SSH 小节 grok / cue 各 1 把；drift 5 项与 Phase 14 基线
  一致，无 SSH 项）、`audit-log verify`（65 条，hash 链通过，缺口 1 条）。
- `health`：**DEGRADED，不是部署失败**。Phase 13 的设计是任一缺口就把
  `audit_gaps` 置 degraded、总体置 DEGRADED；bots 组创建时丢的 group 审计
  记录是永久缺口（2026-12-11T06:26:31+00:00），所以现有设计下 health
  回不到 UP。Phase 18 报告里的“health UP”是缺口出现之前测的。恢复 UP
  需要缺口确认 / 关闭语义（未设计，待用户决定），本期不改 health 的
  判定、不伪造干净结果。
- bots 组与 grok / cue：bots 组 gid 1003；grok uid 1003、cue uid 1004，
  各 1 把 active 密钥（grok `SHA256:ESP6sJaZxpIWfjyERNXaiku8IHc0oLIGZOXr80E+Ci4`、
  cue `SHA256:UR43V/cPVlDp3Su7Gkl6hNvcFZe/M9I+sHF54W4jo7s`）。
  私钥已取回本地 `phase18/bot-keys/`（0600），指纹核对一致后
  `key-cleanup` 删了服务器暂存副本（两个 staging 目录已空）。
  登录探针：`ssh -i <key> grok@129.203.149.13 'id; whoami'` →
  `uid=1003(grok) gid=1004(grok) groups=1004(grok),1003(bots)` / `grok`；
  cue → `uid=1004(cue) gid=1005(cue) groups=1005(cue),1003(bots)` / `cue`。
- 审计 actor / invoked_by 核对（`audit-log list`）：#58 / #60 / #61 / #63 /
  #64 / #65（grok / cue 的 key_add、user.create、key_cleanup）均为
  actor ops、调用方 ubuntu。

### 5.1 尾巴：ssh list 对新增托管用户误报 missing_key

现象：`sudo cat` + `ssh-keygen -l` 证实两把密钥都在
`/home/grok/.ssh/authorized_keys` 与 `/home/cue/.ssh/authorized_keys`
里，指纹与清单一致，登录探针也通，但 `airctl ssh list`（ubuntu 与 root
身份都一样）报两条 `missing_key`，grok / cue 名下不显示任何密钥。

根因（已用区分探针证实，不是假设）：特权 helper 的 `ssh.read_keys`
对 grok / cue 返回正常（readable，key_count=1，指纹一致）——特权读
没坏；root 身份也照样误报——直接读兜底的权限问题也不是原因（root
什么都能读）。真正的原因是 probe 的 `MANAGED_USERS` 硬编码只认四名
老用户（ubuntu / root / opc / ops）：Phase 17 新建 grok / cue 后，
`_collect_user_keys` 仍按旧名单判定 managed=False，指纹读到了也被
丢掉，`ssh_discovery` 的快照与 `diff_ssh` 随后都按“没有 key”算，
于是误报 missing_key。Phase 17 把写侧（`privileged_ops._ssh_managed_home`）
通用化成了“清单 login_allowed 用户”，但读侧的 probe 名单没跟着改。

修复（通用，不针对 bot）：托管用户以清单为准。
`services/ssh_discovery.discover` 先读清单 ssh 段算出 managed_names
传给 probe；probe 只在没传名单时用 `MANAGED_USERS` 作启动兜底——
probe 自己仍不读清单、不维护用户名单。RBAC 未动，特权 helper 的
allowlist 未动。回归测试 `tests/test_phase18_ssh_list_managed_users.py`
（6 个：probe 按调用方名单留 / 丢指纹、discover 传名单、无清单时兜底、
diff 对照正反例）。部署后 `airctl ssh list`（ubuntu）grok / cue 各显示
1 把 active 密钥，missing_key 计数 0；`status` 的 SSH 小节同样正常，
drift 仍是基线的 5 项。
