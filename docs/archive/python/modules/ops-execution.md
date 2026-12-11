# 调用身份与内部执行身份（Phase 18）

> 决定见 `../decisions/adr-010-invocation-open-execution-ops.md`；
> 落地记录见 `../history/phase-18-ops-execution.md`。

## 1. 规则（一句话）

**谁都能吊起 ctl，但默认内部执行的一定是 ops；只有内部特权通道例外。**

- **调用（invocation）开放**：任何本地用户（ubuntu、root、grok、cue、以后任何用户）都能跑 `airctl ...`。登录本身仍由 SSH / 系统认证守门，airctl 不再设调用白名单。
- **内部执行（execution）默认 ops**：调用进来后，CLI 在分发前把身份切换到管理用户 ops——清单读写、审计写、特权 helper 调用都以 ops 身份发生。
- **例外只有三类**（`interfaces/cli.py::_is_ops_execution_exception`）：
  1. `_privileged` 内部入口：特权 helper 本身，以 root 跑，是唯一的 root 写入口；
  2. `init` / `uninstall`：建管理用户、控制面与 sudoers 规则，必须以 root 跑，自身调 `require_root()`；
  3. 提权上下文命令：`system` / `env` 类的 `add` / `install` 与 `apt install`（`_needs_sudo_context()` 为真），走已有的 root 提权路径。
- **RBAC 不变**：`domain/rbac.py` 的 ALLOW_RULES 仍只有 `system` 与 `ops`——那是特权边界上的正确 enforcement，不是 bug。Phase 18 不放宽它，而是让 helper 看到的 actor 变成 ops（重执行后 `SUDO_USER=ops`）。

## 2. 机制：`ensure_ops_context`（L1，`platform/privileges.py`）

已有的函数，只扩大调用范围（以前只在 `add` / `install` 上调）：

| 调用方身份 | 行为 |
|---|---|
| root | 本进程内降级到 ops（`drop_to_ops`：setgroups/setgid/setuid）；管理用户不存在报 `PermissionBoundaryError` |
| ops | 直接跑，不做任何事 |
| 其他用户 | `sudo -u ops <entry> *argv` 重新执行一次，父进程以子进程的退出码退出（`SystemExit`）；子进程里已是 ops，不再重执行 |

重执行依赖一条新的 sudoers 规则（见 §3），否则非 sudo 用户（如 grok）调 `sudo -u ops` 会被拒，调用开放就是假的。

## 3. sudoers：两行规则（`services/lifecycle.py::_install_sudoers`）

`airctl init` 每次都重写 `/etc/sudoers.d/airctl`（临时文件 + `visudo -cf` 校验 + 原子替换，目标是符号链接直接拒绝），内容：

```
ops ALL=(root) NOPASSWD: /aircreach/.system/airctl/airctl _privileged
ALL ALL=(ops) NOPASSWD: /aircreach/.system/airctl/airctl
```

- 第 1 行（旧）：管理用户以 root 跑唯一的 `_privileged` helper。
- 第 2 行（Phase 18 新增）：任何本地用户都能以 ops 身份跑**固定的 airctl 入口**（NOPASSWD）。只放行这一个固定入口、只以 ops 身份跑，不给其它命令、不给 root。`_privileged` 即使这样调也会在入口内被 `require_root()` 拦住（ops 不是 root）。
- **风险写明**：任何能登录本机的用户都能以 ops 身份执行 airctl 的全部命令——这正是设计（“谁都能吊起 ctl，内部默认 ops”），不是漏洞。ops 的能力边界是 airctl 自身的检查 + 特权 helper 的 RBAC 与 action allowlist：没有直接 root、没有 shell、没有 docker 组（docker 组约等于 root，Phase 14 已决议不加）。

## 4. 切换点：`main()`（L4，`interfaces/cli.py`）

顺序（Phase 18 调整后）：

1. 解析参数（argparse 用法错误在这里出，是分发前失败，不进审计——与 Phase 12 的 `test_pre_dispatch_refusal_is_out_of_scope` 一致）；
2. `_privileged` 内部入口分流（`require_root()`，不切换）；
3. **身份切换**（`ensure_ops_context`），在审计记录器安装**之前**：重执行的父进程直接以子进程退出码退出，不进 `command_span`、不写审计记录——子进程（ops）自己装记录器、自己记；否则父进程会在 span 里把一次成功的重执行记成 failure（SystemExit）。切换失败（`PermissionBoundaryError`，如入口缺失、管理用户未初始化）是分发前失败，与用法错误同类，不进审计；
4. 装审计记录器 + `command_span` 包住分发；
5. 分发执行。

**只在真实 CLI 入口切换**：`main(argv=None)`（取 `sys.argv`）时切换；编程式 `main(argv)` 调用在进程内跑，调用方自负身份责任。原因：单进程测试套件以 root 跑，进程内降级（setuid）会永久改变测试进程的身份；真实入口的进程切换身份才是安全的。`tests/test_phase18_ops_execution.py` 用 mock 覆盖两条路。

读命令也切换：`status` / `ssh list` / `health` / `plan` / `audit-log` / `events` 同样读清单、调 helper，所以同样以 ops 执行——这正是 Phase 17 阻塞的根因（ubuntu 跑 `ssh list` 调 helper 时 `SUDO_USER=ubuntu`，RBAC 拒绝）。

## 5. 审计：actor 与 invoked_by

- **actor**：内部执行者，恒为 `ops`（记录器取 `ctx.user`，切换后已是 ops）。权限判断只认 actor（经特权 helper 的 `SUDO_USER`）。
- **invoked_by**（Phase 18 新增，`AuditRecord` / `LogEntry` 字段）：原始调用方（如 ubuntu / grok），仅注释。来源：记录器构造时取一次 `SUDO_USER`（sudo 重执行时由 sudo 填成原始调用方），没有则取当前有效用户名，取不到写 `unknown`。环境变量可伪造，所以 **invoked_by 永不参与任何权限判断**。
- 两条写路径都盖章：事件订阅（`_on_event`，`record_from_event` 之后 replace）与边界包装器（`command_span`）。
- **回填不编造**：旧事件没有 invoked_by，回填的记录留空（`""`），不猜一个。
- **hash 链兼容（部署时现找的 bug）**：`invoked_by` 不进 `entry_hash`。
  第一版部署后 `health` 变 DOWN、`audit-log verify` 56 条全报“hash
  对不上”：`append` 按写时模型的 `to_dict()` 算 hash，`verify` 按
  现在模型的 `to_dict()` 重算，旧行没有 `invoked_by` 字段，重算必然
  对不上。修复：`log_entry.py::compute_entry_hash` 排除 `invoked_by`
  （它本来就是调用方自述的注释、可伪造、不可信，不进防篡改的 hash；
  其余字段照常全覆盖）。旧记录与新记录用同一规则校验，链不断；
  回归测试 `TestOldLogLinesStillVerify`：手写旧格式行照常验过，
  改 `invoked_by` 不断链、改 `actor` 断链。
- **SystemExit 不记**：`command_span` 遇到 SystemExit 不写审计记录、原样重抛——它是进程级控制流（重执行信号），不是命令的成功/拒绝/失败。否则父进程会把重执行记成一条假 success 或假 failure。
- 旧记录兼容：`AuditRecord.from_dict` 与 `LogEntry.from_dict` 都只认已知字段、缺失的 invoked_by 读回 `""`；`LogEntry` 是扁平并集 schema，`from_record("audit")` 与 `audit_dict()` 都已映射 invoked_by；事件条目带 invoked_by 直接拒绝（并集纪律）。
- `audit-log list` 的一行摘要在有 invoked_by 时显示“调用方 X”；`audit-log show` 的完整 JSON 本来就含全部字段。

## 6. Phase 17 遗留（同批部署）

`platform/probes/ssh_probe.py::_read_keys_direct` 的兜底守卫（`is_dir()` / `is_file()` / `stat` / `read_text` 包进 `try/except OSError`，读不到报不存在/不可读，不炸掉整个发现）本来已在本地、未上服务器；Phase 18 同批推上服务器，并补了回归测试（`tests/test_phase18_ops_execution.py::TestProbeGuardRegression`：不可 stat 的家目录返回不存在、不抛错；特权读失败时 `_collect_user_keys` 照常降级）。

## 7. 不做的事

- 不改 RBAC（见 §1）；不给任何用户加 docker 组（Phase 14 已决议）；不给 bot 用户 sudo（Phase 17 的用户组设计不变）。
- 不做“调用方白名单”：调用开放是设计，不是待修的缺口。
- `invoked_by` 不参与权限判断（见 §5）；`SUDO_USER` 在特权 helper 里仍是 RBAC actor 的唯一来源（`domain/rbac.py::actor_from_environment`），与 invoked_by 是两条线。
