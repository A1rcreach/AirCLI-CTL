# Phase 22 落地记录：per-service 运行身份例外（komari-agent 改 ubuntu）

> 日期：2026-12-11。任务：用户批准 A 方案（“按 A 方案做，现在就改”）——
> airctl 加 per-service 运行身份例外，komari-agent 改为 ubuntu 运行，
> 让 Komari 面板终端可用。决定见
> `decisions/adr-013-per-service-run-as.md`，测试文件
> `tests/test_phase22_per_service_run_as.py`（53 个：50 个本地 +
> 3 个线上回归）。

## 1. 背景与基线（改动前）

Komari 面板终端继承 agent 进程用户；agent 以 ops 跑，终端是 ops，
无 sudo、切不了用户。Komari 无配置项可指定终端用户，唯一不改
Komari 代码的办法是改 unit 的 `User=`；airctl 的 install 守卫
拒绝任何非 ops 身份。

改动前基线（2026-12-11，服务器实查，与 Phase 21 结束时一致）：

| 检查 | 结果 |
|---|---|
| 清单 md5 | installs.json `74349bb157ddc5f3b968e3d43c5c8c62`、observed.json `a1fe68e219cef27a990603adba4502b3`、audit.jsonl `5db40362b1fbce09362a1f42b0a1ad42` |
| 服务器文件 vs 本地 | 除本期 10 个文件外，0 个差异（本地多出的只是 `new-docs/` 镜像树、旧文档与脚本） |
| komari-agent | unit `airctl-komari-agent.service`，User=ops，MainPID 343508，active，generation 1，unit_hash `7b478808…`，清单 exec_start 是 live argv 的非秘密前缀（3 项），`exec_start_has_secret=true` |
| health / 审计 | UP，审计 66 条记录，缺口 1 条（已确认，Phase 19） |
| 备份 | `/aircreach/backups/2026-12-11-airctl-phase22-komari-ubuntu/`（airctl 整树 + installs/observed/audit.jsonl + komari unit + agent 配置目录，md5 核对通过；komari unit md5 `7626c5c1139c0b45b9293298192442e2`） |

## 2. 机制：例外长什么样

`ServiceSpec` 增加可选字段 `run_as: {user, group, reason,
approved_by}`（冻结 dataclass；user/group 复用 `validate_user_name`，
reason 为 1–500 字非空单行；`__post_init__` 强制例外 user/group
与规格逐字一致）。无例外时 `as_dict()` **不写 `run_as` 键**——
清单 generation 是原始 dict 比对，写出 `"run_as": None` 会让全部
旧记录下次保存时 generation 全 +1（Phase 16 R-06）。

守卫（两道，见 ADR-013 规则 2–3）：

- L3 `services/service_run_as.py::set_service_run_as`：校验链
  `service.set_run_as`（服务名、例外用户、例外组、原因）→ 用户/组
  真实存在、非 root、与管理用户/组不同、不重复（已是该身份时
  拒绝，改原因请先清除再设置）→ `--yes` 缺失时
  `ConfirmationError` 拒绝（CLI 打印“操作未获确认”+“请确认后
  用 --yes 重新执行”）。
- 特权侧 `plugins/systemd.py::validate_run_as`：install 分支的
  原硬拒绝改为调它——规格等于管理用户/组且无例外则通过；非 ops
  身份时要求例外存在、与规格一致、原因非空、用户/组存在、
  UID/GID 均非 0；无例外时保持原 `UnsafePathError`。

流程（已装托管 unit 的服务）：读 live unit → 核对清单 exec_start
是 live argv 的非秘密前缀（对不上就拒绝，不猜）→ 用 live argv
（完整，含秘密，只在内存里）+ 例外身份重渲染 unit → 重启（新
User 只在新进程上生效，核对 active 与 MainPID 变化）→ 更新清单
→ 发 `service.run_as_set` 事件；审计接线只在 CLI 边界
（`("service", "set-run-as") → ("service.run_as_set", "service",
"name")`）。未装 unit 的服务只写清单（下次 install 时生效）。

**两个 spec 的分工（本期修过的 bug，见 §4）：** 渲染用的 spec
（exec_start 是完整 live argv）只进插件，永不进清单；清单用的
spec 是旧 spec 只换 user/group/run_as，exec_start 写为 live argv
的非秘密前缀（`domain/systemd_units.py::exec_start_public_prefix`，
与 `exec_start_has_secret` 同一套旗标表，从第一个秘密元素处截断）。
补偿（重启/保存失败时）用旧身份的**渲染 spec**重装 + 重启。

可见性：`airctl status` 与 `airctl list` 显示“运行身份：ubuntu
（例外，见清单 run_as）”；`domain/observed.py::ServiceState`
加 `run_as` 字段，进 observed.json 快照。

命令：`airctl service set-run-as komari-agent --user ubuntu
--group ubuntu --reason <原因> --yes`；清除是 `--clear --reason
<原因> --yes`（恢复 ops，同样重渲染 + 重启）。

## 3. 线上应用与验证（改动后，全部线上实测）

| 探针 | 结果 |
|---|---|
| 第一次 set-run-as（--yes） | 成功：re-rendered，ops/MainPID 343508 → ubuntu/MainPID 584677，active，unit_hash `98f2e37b…` |
| unit 文件 | `User=ubuntu`、`Group=ubuntu`；`ProtectSystem=strict`、`ProtectHome=yes`、`ReadWritePaths=/aircreach`、`NoNewPrivileges=yes`、`Restart=always` 均不变 |
| 进程 | PID 584677（后为 586526，见 §4）ubuntu:ubuntu，Uid 1001，active/running |
| agent 上报 | 日志 `Basic info uploaded successfully`、`WebSocket connected using v2 protocol`（agent 1.6.20）——仍在向面板上报 |
| `airctl status` | komari-agent 显示“运行身份：ubuntu（例外，见清单 run_as）”；差异 5 项，全部是基线（telegram-bot 未登记目录、gateway 端口 2019 未申报、1panel-agent 与 2 个 snap oracle 外部 unit 未登记），无新增 Komari 差异 |
| `airctl health` | UP：hash 链通过（78 条记录），缺口 1 条（已确认 1、未确认 0），清单 7 条服务记录 |
| `airctl audit-log verify` | 链通过；缺口 1 条已确认 |
| 审计记录 | `service.run_as_set`：actor=ops，invoked_by=ubuntu，subject=komari-agent，outcome=success（seq 77）；audit.jsonl 里 `exec_start` 出现 0 次——无秘密进审计 |
| `sudo -u ubuntu sudo -n true` | 通过（终端内 `sudo -u <user> -i` 可用） |
| grok/cue SSH 登录探针 | 通：`uid=1003(grok)`、`uid=1004(cue)`，均在 bots 组 |
| 其他服务 | cursor 仍是 ops（installed）；komari-agent 是唯一带例外的服务 |
| 服务器全量测试 | **840/840**（787 基线 + 本期 53 个；`sudo env -u SUDO_USER python3 -m unittest discover -s tests`，以 root 跑） |

本地全量：840 个，2 个已知 Phase 8 环境项失败（本机无 ops/ubuntu
用户，与 phase21 基线完全一致），其余全过；本期 53 个本地 50 个
全过、3 个线上回归跳过（本机自动跳过）。

## 4. 本期修过的 bug：第一版把 token 写进了清单

第一次 set-run-as 成功后，核对清单时发现：komari-agent 的清单
`exec_start` 从 3 项（非秘密前缀）变成了 5 项，含 `-t` 及其取值。
原因：第一版把渲染 spec（exec_start 是完整 live argv）整体写进
了清单，违反了“秘密永不进清单”的硬规则。token 只进了服务器上
的 installs.json（及本次核对的命令输出），未进审计（audit.jsonl
里 `exec_start` 出现 0 次）、事件、文档或报告；本记录不复述它。

修复（代码 + 测试，见 `exec_start_public_prefix` 与 §2 的两个
spec 分工；测试新增 `test_manifest_keeps_public_prefix_when_live_has_secret`
与补偿带完整 argv 的断言）：

- 渲染 spec 只进插件，清单 spec 的 exec_start 写为 live argv 的
  非秘密前缀；补偿改用旧身份的渲染 spec（完整 argv，只在内存里），
  不用清单前缀 spec（否则装出来的 unit 丢 `-t`，agent 连不上）。
- 修复后用公开命令 remediation，不手改 installs.json：先
  `--clear --yes`（恢复 ops；此次重渲染的 unit hash `7b478808…`
  与改动前基线完全一致，证明重渲染还原了原 unit；清单 exec_start
  回到 3 项、无 `-t`），再重新 `--user ubuntu --yes` 设例外
  （MainPID 586246 → 586526，active，unit_hash 回到 `98f2e37b…`，
  与第一次一致，渲染是确定性的）。清单 generation：1 → 2（第一次
  设）→ 3（清除）→ 4（重设）；审计 66 → 77 条记录（重设时）。

教训：渲染输入与清单写入必须是两个 spec；“清单 exec_start 不动”
不能只写在注释里，要由 `exec_start_public_prefix` 强制。

## 5. 其余说明

- `--yes` 拒绝的报错第一版是 `ServiceManagerError`（CLI 只打印
  “服务管理操作失败”，不提示 --yes）；已改为 `ConfirmationError`
  + `safe_detail="请确认后用 --yes 重新执行。"`，与 ssh/sshd/user
  模块的确认拒绝同款。
- agent 日志有一条 warn：`could not maintain MOTD warning: open
  /etc/.komari-motd-…: read-only file system`——这是
  ProtectSystem=strict 挡住了 agent 写 /etc 的尝试；改动前 ops
  身份下同样被挡（沙箱未变），不影响上报，是良性警告，不是回归。
- **唯一未证实项：面板终端里跑 `whoami`。** 进程用户 + unit +
  agent 上报是机制证据；最强的证明（在面板终端里跑 `whoami`
  看到 ubuntu）需要浏览器会话，子代理没有浏览器能力，留给用户
  在面板里核对。
- 未动：Komari 代码、PAM、sudoers、SSH 配置、用户/组管理（未新建
  用户、未授 sudo）、其他服务、grok/cue。

## 6. 改动的文件

| 文件 | 改动 |
|---|---|
| `airctl_pkg/domain/service_spec.py` | `RunAsException`（冻结 dataclass）+ `ServiceSpec.run_as` 字段；无例外时 `as_dict()` 不写 `run_as` 键；`from_dict()` 严格未知键 |
| `airctl_pkg/domain/systemd_units.py` | 新增 `exec_start_public_prefix`（与 `exec_start_has_secret` 同一套旗标表） |
| `airctl_pkg/domain/validation_chain.py` | 新增 `GROUP_NAME`、`REASON` 步骤与 `"service.set_run_as"` 链 |
| `airctl_pkg/domain/observed.py` | `ServiceState` 加 `run_as` 字段 |
| `airctl_pkg/plugins/systemd.py` | 新增 `validate_run_as`；install 分支的硬拒绝改为调它 |
| `airctl_pkg/services/service_run_as.py`（新增） | L3：`set_service_run_as`（重渲染/清单-only 两分支、`--yes` 确认、补偿、事件） |
| `airctl_pkg/services/service_manager.py` | `install()` 构建规格时透传 `run_as` |
| `airctl_pkg/services/listing.py` | `list_services` 标注例外 |
| `airctl_pkg/interfaces/cli.py` | `service set-run-as` 子命令（`--user/--group/--reason/--clear/--yes`）；`cmd_status` 显示例外 |
| `airctl_pkg/audit/boundary.py` | `("service", "set-run-as") → ("service.run_as_set", "service", "name")` |
| `tests/test_phase22_per_service_run_as.py`（新增） | 53 个（见 §3） |

部署：10 个代码文件逐个 scp + sudo cp、md5 一致；文档见
`deploy_docs_phase22.sh`。备份路径见 §1。
