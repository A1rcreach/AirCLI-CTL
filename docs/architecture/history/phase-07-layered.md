# Phase 7 落地记录：分层产品重构

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §9（§9.1–§9.8） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 9.8 Phase 7 落地记录（2026-12-10 实施完成）

**备份：** `/aircreach/backups/2026-12-10-airctl-phase7-product-refactor/`
（`airctl/` 完整复制、`installs.json` md5 `aaff05da…`、`observed.json`
`4fbf1403…`、`events.jsonl` `b549fea9…`、设计文档备份时 md5 `a4d94f42…`）。

**模块移动清单（L2→L1→L3→L4 顺序实施，每层测过才进下一层）：**

| 层 | 新增 | 移动 / 改名 | 删除 |
|---|---|---|---|
| L2 | `domain/user.py`（UserRecord、UserSection、策略表、AuthPlugin、AuthCredential、插件注册表）、`domain/service.py`（LifecycleBackend、状态机、worker-dir 纯函数、`validate_environment`） | `domain/ssh.py` 瘦身（策略表与用户模型移出；新增 `parse_sshd_conf_pinned`、`find_pinning_file`、`key_info_display`）；`domain/service_spec.py` 加 `auth_check`、`worker_dir`、`environment`；`domain/manifest.py` 的 `InstallRecord` 加 `worker_dir`、`environment`、`exec_start_has_secret`；`domain/context.py` 纯化（`build_context` 移到 L3）；`domain/audit.py` 纯化（`scan_strays`/`docker_available` 移到 L3）；`domain/systemd_units.py` 加 `parse_unit_service_section`、`exec_start_has_secret`（收编解析与秘密启发式） | — |
| L1 | `plugins/__init__.py`（组合根：`default_auth_plugin`、`default_lifecycle_backend`）、`plugins/ssh.py`（SshAuthPlugin）、`plugins/systemd.py`（SystemdBackend，含 `read_unit`、`show_unit`、`remove_external`）、`platform/manifest_store.py`（清单 I/O）、`platform/probes/service_probe.py`（配方探测，新增 `auth_check`/`worker_dir`） | `platform/systemd.py` → `plugins/systemd.py`（SystemdAdapter 改名 SystemdBackend）；`platform/privileged_ops.py` 新增只读 `sshd.pins`、systemd allowlist 扩展 `unit`/`backup_name` | `platform/systemd.py`（旧 import 路径已不存在，测试守住） |
| L3 | `services/bootstrap.py`（`build_context`）、`services/audit_service.py`、`services/service_auth.py`（auth-gate 唯一实现）、`services/service_adoption.py`（`adopt_external_unit`）、`services/user.py`（UserService 门面）、`services/listing.py`（`list_services`/`records`） | `services/service_manager.py` 只依赖 LifecycleBackend（构造注入 + 结构检查，见下）；`services/registration.py`（gate 先行、`requires_sudo_context`/`enforce_sudo_context`/`list_kinds`/`supports_systemd`、归档恢复辅助进 `services/storage.py`）；`services/ssh_keys.py` 与 `services/sshd_config.py` 经插件调特权（不再直接拼 `ssh.*`/`sshd.*` 请求；Q3 的 key info 行、Q5 预检在此层） | — |
| L4 | CLI 新增 `service adopt <name> [--yes]`、`add --auth-check <argv> --worker-dir <路径>` | `interfaces/cli.py` 只调 L3 门面（ssh 经 UserService、list 经 listing、migrate 的归档恢复经 storage）；`interfaces/wizard.py` 透传 auth_check/worker_dir、确认摘要列出两者 | CLI 直接读 `domain/*` 的 import 全部清除（只剩 `domain.errors` 错误类型） |

**实施中追加的自主决定（§9.7 之外，实施时发现才定）：**

1. **后端结构检查不用 `isinstance(obj, LifecycleBackend)`。** runtime_checkable
   Protocol 的 isinstance 对 `Mock` 测试替身返回 False；改用 L2 的
   `is_lifecycle_backend()`（方法都在且可调用的鸭子类型检查）。测试替身仍被
   挡在门外的是缺方法的对象，不是 Mock。
2. **收编核对旧 unit 状态要一个新只读 action。** `status` 只认
   `airctl-<name>.service`，收编前的旧 unit 不走这条路；新增
   `SystemdBackend.show_unit(unit)` + 特权 `show_unit`（只读 `systemctl show`）。
3. **`requires_sudo_context` 与 `enforce_sudo_context` 是两个函数。**
   前者只回答“该类别要不要 sudo”（bool，CLI 分发前用）；后者才做“现在不是
   root 就拒绝”（向导用）。第一版把两者合在一个函数里，`test_cli_needs_sudo_context`
   在 ops 下多出 1 个错误，拆开后恢复到已知的 2 个 chown 失败 + 3 个 skip。
4. **解析 bug：`parse_unit_service_section` 的 WorkingDirectory 键名。**
   第一版写成 `workingdirectory`（无下划线），收编读 `working_directory` 拿
   到空值而拒绝；已修正为显式映射（测试守住）。
5. **特权边界的测试隔离缺口（Phase 7 已定位，Phase 8 已根治，见 §9.9）。**
   非 root 下 `create_skeleton` 走特权 helper，而 helper 永远按真实根目录
   解析相对路径；新测试 `test_apply_with_passing_auth_check_reaches_install`
   在 ops 下跑时把空目录 `/aircreach/server/worker` 建到了真实树上（已删除；
   清单未动，md5 不变）。生产不受影响（真实运行的 ctx.root 永远是
   `/aircreach`），Phase 7 临时把骨架创建桩在临时 ctx 内。根治（Phase 8）：
   每个特权请求 payload 显式带调用方根目录，root 侧校验与配置根一致——
   改特权协议，不留旧协议兼容；该测试改走测试专用 in-process 入口，
   骨架真实建在临时 ctx 内。
6. **推送时 rsync 改了控制面整树的属组与权限**（root:nogroup，文件 600/660），
   导致 ops 进不去、ops 测试跑不起来。已按备份恢复为 root:ops、目录 2750、
   文件 640、入口 750，并核对过 md5。教训：以后推送用 `--no-owner --no-group`
   或推送后立即按备份定型权限。
7. **预先存在的秘密泄露已清除。** `tests/test_phase3_systemd_lifecycle.py`
   的 `test_token_lines_redacted` 原来放的是 live komari-agent 的真实 `-t`
   参数值（明文）；已换成明显是假的测试值，测试仍验证 `-t <值>` 脱敏模式。
   真实 token 值永不进测试、文档、日志、事件与报告（本节也不写）。

**测试：** 本地 360/360（基线 302；Phase 7 新增 58 个测试：
`tests/test_phase7_product_refactor.py` 58 个——L2 26、L1 10、L3 22）。
服务器 root 下 360/360，`compileall` 通过；ops 下 360 个测试、
2 个已知 chown 失败（`test_fix_control_tree_shapes_wrong_modes`、
`test_install_control_plane_in_place_shapes_tree`，Phase 6 已有）+
3 个 skip，与基线一致。

**komari-agent 收编（2026-12-10 18:31 UTC，`airctl service adopt komari-agent --yes`）：**

- 收编前：`komari-agent.service` active，MainPID 19836，NRestarts 0，
  unit 文件 md5 `efe117ce…`；收编后：`airctl-komari-agent.service` active，
  MainPID 343508（重启是预期的，PID 变了），NRestarts 0，SubState running。
- 旧 unit 已备份到 `/aircreach/backups/2026-12-10-183137-systemd-adopt-komari-agent/komari-agent.service.orig`，
  md5 与原文件一致（`efe117ce…`）；旧 unit LoadState=not-found。
- 新 unit 与 live 一致：User=ops、Group=ops、WorkingDirectory=
  `/aircreach/server/komari-agent`、Restart=always、Environment
  `GODEBUG=disablethp=1` 原样保留；ExecStart 取自 live unit 全文
  （含秘密参数，只在内存与 unit 文件里）。
- 清单：`service_unit` → `airctl-komari-agent.service`、`unit_origin`
  external→managed、`unit_hash` → `7b478808…`、`restart` on-failure→always、
  `environment={"GODEBUG": "disablethp=1"}`、`exec_start_has_secret=true`、
  `status` → active；清单 `exec_start` 不动（仍是非秘密前缀）。
- 事件：`systemd.unit_removed`（18:31:37）与 `systemd.unit_installed`
  （18:31:38），payload 只含 unit 名与 active_state。
- 1panel 未动：`1panel-core.service` md5 `021a543c…`、`1panel-agent.service`
  md5 `7275aef4…`，与收编前一致。

**缺口关闭的 live 验证（2026-12-10 18:3x UTC）：**

- auth-gate：`airctl add --kind server --name phase7-gate-probe
  --exec-start "/bin/sleep infinity" --auth-check "/bin/false" --yes`
  被拒（exit 2），确认摘要已打印 auth_check 与 worker-dir；目标目录、
  unit、清单记录均未创建（清单仍 7 条）。
- Q5：`airctl ssh config set PasswordAuthentication yes --yes` 被拒
  （exit 2，`AIR-INPUT-001`），`99-airctl.conf` md5 不变（`20eaa8b3…`），
  `sshd_config` md5 不变（`0a12ef5c…`）。
- Q3：`airctl ssh list` 每把已登记的 key 另起一行
  `added_at=<时间> origin=<来源> status=<状态> last_seen=unknown（sshd
  LogLevel 不是 VERBOSE）`（4 个用户全列出）。
- Q6：cursor 记录显式写上 `worker_dir=/aircreach/workspace`（其余 6 条
  记录同时带上新字段默认值 `worker_dir=""`、`environment={}`、
  `exec_start_has_secret=false`——清单 schema 随 Phase 7 升级）；
  `installs.json` md5 由 `aaff05da…` 变为 `eb2db25b…`，仅此一处改动。

**live md5 对照（收编后复核，全部与基线一致，除注明项）：**
ubuntu `authorized_keys` `581c882e…`、root `6e672f51…`、opc `df6cad81…`、
`sshd_config` `0a12ef5c…`、`60-cloudimg-settings.conf` `72d6b267…`、
`99-airctl.conf` `20eaa8b3…`、1panel-core `021a543c…`、1panel-agent
`7275aef4…`；`/aircreach/agents` 0755 ops:ops（无 setgid）；无 Cursor
worker unit；`airctl list` 仍 7 条服务（komari-agent 现为 active/托管，
cursor 仍 installed/无 unit）；`airctl status` drift 7 项（基线 5 项 +
2 项 `unattributed_listener`：docker-proxy 9091/3000，ubuntu 无 Docker
权限、无法确认归属，环境因素，与重构无关）。
