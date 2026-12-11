# Phase 16 落地记录：P1 精修 R-06–R-12

> 来源：精修文档 `docs/ARCHITECTURE-refinement.md` §3 的 P1 七项（R-06–R-12）+ 代码注释 §13→§14 一处修正。2026-12-11 完成（本地验证；服务器 live 验证待 SSH 恢复后补，见末尾）。

## R-06 spec/status 分离 + generation（精修行 2）

- `domain/manifest.py`：`InstallRecord` 拆成 `spec: ServiceSpec` + `status: ServiceStatus` 两段；`ServiceStatus` 含 state（校验生命周期值）、service_unit、unit_origin、unit_hash、health、note、exec_start_has_secret、generation（≥1）、observed_generation（0..generation）、conditions。`from_dict` 严格：旧扁平记录与未知键一律报 `ManifestError`，不自动迁移、不静默默认。
- `domain/service_spec.py`：spec 段新增 `ports` / `paths` / `containers`（校验：端口是 1..65535 的数字串，路径/容器名非空、无控制字符/空白）；`user`/`group` 允许为空（komari-agent、gateway 等非 systemd 记录没有运行身份）；`from_dict` 严格（未知键报 `ValidationError`）。
- `platform/manifest_store.py`：新增 `save_spec`（spec 变了 generation +1，不变则保持）与 `save_status`（部分合并；拒绝任何 spec 字段与 `generation` 键）；`save_manifest` 按 stored spec 比对自动 bump generation。
- `domain/observed.py` + `services/observer.py`：新增 `spec_not_applied` drift（generation ≠ observed_generation 时 warn）；observer 在无其他 drift 时把 `observed_generation` 追上 generation（只写 status 段）。
- 偏差记录：精修说 `spec: ServiceSpec`，但 live 非 systemd 记录的 `user`/`group` 为空——以“ServiceSpec 允许空 user/group”解决，未另发明 spec 类型。部署时 live `installs.json`（7 条记录）须用一次性脚本转成新嵌套格式（代码里不留兼容层）；转之前先验证每条 live 记录都能按新模型加载，任一条失败都是停下来报告的决策点，不是静默修掉。

## R-07 SPI 契约测试 + 架构测试（精修行 8）

- `tests/test_architecture.py`（9 个）：stdlib ast 扫描——domain 不得 import platform/services/interfaces/plugins 或 *.infrastructure/*.services；services 不得调内置 `open()` / subprocess / os.system/os.popen；plugins 之间不得互相 import（`plugins/__init__.py` 组合根除外）。含负向对照（故意写坏的 import 能被扫出来）。扫描发现的唯一违规是 `services/health.py` 的 `open()`，已改成 `platform.fs.safe_path().read_text()` + `json.loads`（保持“可读 + 可解析 JSON”语义，不用 `load_manifest`，否则 3 个 Phase 13 health 测试会坏）。
- `tests/contract/test_auth_plugin_contract.py`（AuthPlugin 契约）：同一套用例跑两遍——内存 fake（`InMemoryAuthPlugin`，用 domain/ssh 纯函数做同一校验）与真实 `SshAuthPlugin`（门控：须 root + 本机有 sshd，否则 skip）。覆盖读形状（list/read/pins/sshd/drop-in）与写拒绝一致性（非托管用户、非法行、空列表、重复指纹、禁区/未知 sshd 设置）。写成功回放只在 fake 上跑，不碰真实 authorized_keys / sshd 配置。
- `tests/contract/test_lifecycle_backend_contract.py`（LifecycleBackend 契约）：同一套用例跑两遍——内存 fake（状态机）与真实 `SystemdBackend`（throwaway 服务 `airctl-contract-test`，随测随删；门控：systemd 是 PID 1 + ops 存在 + root，否则 skip）。覆盖 install→active、start/stop/restart 转换、disable、logs 形状、remove 后 status 报错、非法名、logs 行数越界、无 ExecStart 安装、job-mode 接受/拒绝。

## R-08 事务边界（精修行 9）

- `services/transaction.py`：`@transactional` 装饰器 + `Transaction`（补偿注册表）+ `current_transaction()`。嵌套默认 REQUIRED（加入外层），`requires_new=True` 另开独立事务；失败时补偿倒序执行，某个补偿失败不中断其余，最后以 `TransactionRollbackError`（原始错误 + 全部补偿失败）报出，不静默吞一半；补偿须幂等。
- 试点：`ssh_keys.rotate_key`（第 3 步吊销旧 key 失败时补偿吊销新 key，回到“只有旧 key”）、`service_adoption.adopt_external_unit`（安装/清单保存失败时倒序回滚：删新装的托管 unit → 从备份恢复旧 unit，收编前 active 时重新 enable --now；新增 `SystemdBackend.restore_external` + 特权 `restore_external` 动作，备份一致时视为已恢复，补偿幂等）、`service_manager.install`（verify/清单保存失败时删刚装的 unit，替代手写回滚）、`sshd_config.set_config`（清单保存失败时把 drop-in 滚回改前值，替代手写回滚）。

## R-09 最小 RBAC（精修行 4）

- `domain/rbac.py`（纯函数 + 静态规则表）：actor 从 `SUDO_USER` 来（没有就是直接 root，记 "system"）；ALLOW 规则：system 全允许，ops 可调全部特权动作；REQUIRE 规则：`--confirm-root` 收敛成一条——subject=root 的 `ssh.authorized_keys` 写必须带 `confirm_root` 断言（REQUIRE 不分 actor，直接 root 也要带）。未知 actor 不匹配任何 ALLOW → 默认拒绝（fail-closed）。
- 接线：`platform/privileged_ops.py::_dispatch` 在 `validate_privileged_root` 之后、任何 action 的 admission 校验之前过 RBAC；拒绝时 admission 根本没跑（测试用非法 payload 证明：RBAC 拒绝是 `PermissionBoundaryError`，不是 admission 的 `ValidationError`）。
- 断言贯通：`ssh_keys._rewrite_authorized_keys` → `plugins/ssh.py::write_key_lines` → payload（`confirm_root` 键；回滚写同样带，否则 RBAC 连回滚都拦住）；`add_key` 新增 `confirm_root` 参数，CLI `ssh add` 新增 `--confirm-root`；`set_key_status` / `rotate_key` 传已有的 flag。注意：RBAC 规则覆盖全部 root-subject 写（含 enable），L3 的 set_key_status 原先只对 disable/revoke 要求 `--confirm-root`，现在 enable root 密钥也要带（收紧，有意为之）。

## R-10 api 驱动端口（精修行 10 + 行 15）

- `interfaces/api.py` 重写为驱动端口：`health`（Phase 13 已有，共用 `collect_health`）、`info`、`list_services`、`ssh_list`、`events_list` 全部调 L3 用例；新增 `services/info.py::collect_info`（config 的 L3 投影，原先没有对应的 L3 函数）。
- CLI 变薄壳：`cmd_health` → `api.health`，`cmd_config` → `api.info`，`cmd_list` → `api.list_services`，`cmd_ssh_list` → `api.ssh_list`，`cmd_events_list` → `api.events_list`（`--since` 字符串解析仍留在 CLI，过滤逻辑进了 api）。`available_operations()` 无调用方，原样保留，未动。
- 契约测试 `TestR10CliApiAgreement`：同一份数据经 CLI 与经 api 跑，结果一致（health 的 JSON 逐字相等；list/ssh_list 的行逐行相等；events 的过滤条数与 kind 一致；空事件与非法 --since 的行为一致）。

## R-11 校验链（精修行 17）

- `domain/validation_chain.py`：校验器注册表 + 顺序执行 + 结构化错误 `ChainValidationError`（`ValidationError` 子类，带 validator / reason / fix；message 固定格式 `校验失败 [<validator>]：<reason>`）。步骤是共用的纯函数，链是每条写命令的步骤顺序；`run_chain` 返回 {步骤名: 校验后的值}，第一个失败即停。
- 共用步骤：`user_name` / `public_key_line` / `authorized_keys_lines` / `fingerprint` / `key_status` / `sshd_setting`（L3 单条与 helper 全量共用同一个步骤对象）/ `backup_name` / `instance_name`。L3 链：`ssh.add_key`、`ssh.set_key_status`、`ssh.rotate`、`sshd.config_set`、`service.install`、`service.adopt`；helper 链：`ssh.authorized_keys`、`sshd.config`。
- 配套抽取：`domain/ssh.py::validate_sshd_setting_name`（从 `validate_sshd_setting` 抽出名校验，None 值删项时只校验名）；`domain/validation.py::validate_backup_name` + `BACKUP_NAME_PATTERN`（备份名正则从 platform 收到 domain，特权 helper 与校验链共用；`privileged_ops._BACKUP_NAME_RE` 保留为别名供测试引用）。
- 效果：helper 的 `ssh.authorized_keys` / `sshd.config` 的 inline 校验全部改调链（禁区/非托管的错误现在与 L3 逐字相同——以前 helper 的禁区消息比 L3 短一句）；`tests/contract` 的 fake 也改调同一函数，保持 fake/real 一致。
- 校验对等测试 `TestR11ChainParity`：同一条非法输入（未知 sshd 设置、禁区设置、非法用户名、非法公钥行、非法备份名）在 L3 与 helper 被拒的 validator 与 reason 完全一致。

## R-12 渲染后校验 + job 模式（精修行 12）

- `plugins/systemd.py::verify_unit_text`：渲染后、`_write_unit` 之前跑 `systemd-analyze verify`（临时 unit 文件；exit != 0 即拒绝，stderr 尾部 ≤2000 字符进错误；工具跑不起来也 loud 失败）。先实测定性：合法渲染 exit 0 静默；引号 `WorkingDirectory="/tmp/x"` 与缺失 ExecStart 二进制 exit 1；非法 Restart 值只警告 exit 0——因此只按 exit 码判定。
- `domain/service.py`：`JOB_MODES = ("replace", "fail")` + `validate_job_mode`；`LifecycleBackend` 的 start/stop/restart 签名加 `mode="replace"`。`services/service_manager.py` 与 `platform/privileged_ops.py`（systemd 动作允许 `mode` 键）贯通；CLI `service start|stop|restart` 加 `--mode {replace,fail}`（默认 replace）；dispatch 返回 `{"unit","state","mode","job_result": "done"|"failed"|"timeout"}`（timeout 由 shell 超时错映射，非零 exit 为 failed，stderr 尾部 ≤1000 字符）。

## 附带修正

- `domain/observed.py:352` 的 `privileged_reads` 注释“见设计 §13”改为 §14。注意：Phase 14 落地记录里把这个引用误记在 `docker_probe.py` 名下，实查 `docker_probe.py` 全文并无 §13 字样，错的是 `observed.py` 这一处；`docker_probe.py` 本身已是 Phase 14 的正确表述，未动。其他 §13 引用（审计缺口，Phase 13）全部正确，未动。

## 测试

- 本期新增 106 个（514 → 620）：`tests/test_phase16_p1.py` 53 个（R-06 7、R-12 6、R-08 12、R-09 12、R-10 7、R-11 9）、`tests/test_architecture.py` 9 个、`tests/contract/` 44 个（AuthPlugin 26、LifecycleBackend 18，含 fake 与 real 两套）。
- 本地（本机 root，Python 3.12.3，`python3 -m unittest discover -s tests`）：**620 个，618 过；2 个失败是环境相关、与本期无关的已知项**（Phase 8 的两个：`/aircreach` 不存在，`test_authorized_keys_backup_resolves_under_validated_root` 与 `test_systemd_install_target_resolves_against_validated_root`；服务器上有 `/aircreach`，应通过）；21 个 skip 全是真实适配器契约测试的 staging 门（本地无 sshd / 无 ops 用户），服务器上应跑。
- 另：与本期无关的并发工作（见“并发”一节）的测试文件同期落在本树，其 9 个 bot 别名测试目前失败（`bot` 子命令尚未落地），不计入本期数字。

## 并发：两次碰撞（本树同期有三路工作）

- **第一次（文档重组，另一路 Phase 15，2026-12-11 05:03–05:09 UTC 已落地服务器）：** 设计文档由单文件拆为 `docs/architecture/` 模块集，`docs/ARCHITECTURE-ssh-systemd.md` 变为 ~7KB 入口索引（md5 `63cdbfe372f04557055a786875e5a5d0`）。本期因此由 Phase 15 改号 Phase 16；本地的陈旧单文件副本已按新 `new-docs/` 同步（`ARCHITECTURE.md` / `README.md` / `docs/ARCHITECTURE-ssh-systemd.md` / `docs/architecture/` 与服务器当前状态 md5 一致）；本期文档按重组后的新结构写（本文件即其一）。重组只动了文档，未碰本期代码；本期未推过任何东西，未覆盖任何重组文件。
- **第二次（用户组子模块，2026-12-11 05:26 UTC 起陆续落在本树）：** 通用用户创建与用户组（Grok / Cue bot 用户），改了 `domain/user.py`、`platform/users.py`、`platform/privileged_ops.py`（`_ssh_managed_home(ctx, user)` 签名变化、`user.*` / `group.*` 动作），测试文件 `tests/test_phase17_user_group.py` 随后落地。本期未动其代码；仅为恢复套件绿色、把 2 个既有测试的调用跟进新签名（`tests/test_phase5_ssh_all_users.py` 两处，加注说明）。**编号冲突已解决（2026-12-11，parent 裁决，用户信任授权）：** 两路原都称 Phase 16；P1 保留 Phase 16（先到、且由 Phase 15 改号而来），用户组改为 **Phase 17**（按时间顺序 + P1 是精修批、用户组是新功能）。另纠正旧文：`bot` 子命令其后已落地，9 个 bot 别名测试现已通过（本地全量 673 个仅剩 2 个 Phase 8 环境失败，见 Phase 17 落地记录）。

## 服务器 live 验证（待补）

- SSH 自 2026-12-11 05:16 UTC 起一直不可用（`kex_exchange_identification: Connection reset by peer`，egress 限制 `read_only_preparation`），本期至今未备份、未推送、未在服务器上跑过任何验证。SSH 恢复后按顺序做：(1) 备份到 `/aircreach/backups/2026-12-11-airctl-phase16-p1/`（整棵 airctl 树 + installs.json + observed.json + audit.jsonl，验 md5）；(2) 逐文件推送（scp + sudo cp 或无 `--delete` 的 rsync，每推一个验 md5）；(3) live `installs.json`（7 条记录）一次性转嵌套格式并验证加载；(4) 服务器 root + ops 跑全量（真实适配器契约测试应跑）；(5) live 探针：`airctl status` / `airctl health` / `audit-log verify` + 每项探针（spec-only 写不改 spec md5、spec 改 generation +1、非法 unit 渲染写盘前拒绝、ops actor 无 confirm_root 写 root 密钥被 RBAC 拒、CLI 与 api health 一致）+ 终态 md5（authorized_keys / sshd_config / 99-airctl.conf / installs.json / audit.jsonl 行数 + 链验证）。
