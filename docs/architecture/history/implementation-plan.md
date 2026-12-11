# 分阶段实施计划（原文 §6）

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §6，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 6. 分阶段实施计划

| 阶段 | 内容 | 交付物 | 不做 |
|---|---|---|---|
| **Phase 1：只读发现 / 状态 / 审计** | SSH：读用户、`authorized_keys` 指纹、`sshd -T` 生效配置，写进清单 `ssh` 段（`added_by=external`，只记录、不改文件）；systemd：`systemd discover` 扫描全部 unit 并三分类，`status` 扩展 unit 状态文案与 7 个新 drift kind，`systemd_probe` 扩展到 `LoadState/SubState/NRestarts` | `airctl ssh list`、`airctl ssh config show`、`airctl service list`、`airctl systemd discover` 可用；`status` 能报 SSH 与 unit 的 drift | 不写任何文件、不改配置、不装 unit |
| **Phase 2：SSH 密钥生命周期** | 特权 action `ssh.read_keys` / `ssh.authorized_keys`；`ssh add/verify/disable/enable/revoke/rotate`；唯一-key 保护；每次写操作备份 + 校验；`status` 核对文件与清单 | 密钥的完整状态机可用；Muse 密钥从 `external` 改为正式登记（`added_by=user-paste`，状态 `active`） | 不改 `sshd_config`（那是 Phase 4）；root / opc 的 key 当时只记数量（Phase 5 改正，见下） |
| **Phase 3：systemd 生命周期（server + agents）** | 认证前置检查（Cursor worker 这类）；`restart` 策略按服务选（worker 用 `always`）；安装时渲染留档 + `unit_hash`；`service logs`（脱敏）；`restart_loop` 检测；外部 unit 只登记、不接管 | `airctl service install/start/stop/restart/status/remove/logs` 对托管 unit 全可用；Cursor worker 在登录完成后可安装并验证 | 不收编外部 unit（见 Q4）；`ReadWritePaths` 超出 `/aircreach` 的服务要单独确认 |
| **Phase 4：sshd 配置 + 迁移** | 特权 action `sshd.config` / `sshd.reload` / `sshd.test`；drop-in 文件 `99-airctl.conf`；`sshd config set`（只限 §3.4（b）的托管项）；`sshd -t` → reload → 再校验；SSH 一键迁移（清单 `ssh` 段重放） | `airctl ssh config set` 可用；新服务器上可从清单重建全部 `active` 密钥 | 不碰禁区设置（`AuthorizedKeysFile` 等）；迁移不迁私钥、不迁 `disabled` / `revoked` 的 key |

- Phase 4 已完成（2026-12-10）：`sshd.config` 的 payload 实际采用 `{settings: {…}, backup_name}`（单值合并式，null 表示删项），另有只读 `sshd.read_config`；`reload` 实际是 `systemctl reload ssh`（`ssh.service`，`sshd.service` 是其别名）；drop-in 为 0644（与本体一致，否则非 root 观测算出的 hash 会与 root 侧不一致造成假 drift，实测发现并修复，probe 改为直接用特权返回的 hash）；CLI 实际为 `ssh config set <设置> <值>`（位置参数，单次一个设置），另有 `config test`、`ssh export`（json / script）、`ssh migrate`（本机暂存家目录重放，拒绝写真实家目录）；重放保留目标已有 key；等值验证（ClientAliveInterval 0）全流程通过，未改任何生效值，`config show` / `status` 无 sshd 差异；测试 237 个（基线 198 + Phase 4 新增 39）root 全过，ops 下仍是已知的 2 个 chown 失败。

- Phase 5 已完成（2026-12-10，全用户模型）：改正 Phase 1–2 的“root / opc 已知但不管”——每个登录用户都有清单记录（`managed` 恒为 `true`），区别只在 `login_allowed` / `policy`（见 §3.6）；root / opc 的 key 按 origin=external 补登记（`airctl ssh adopt-all-users`，只写清单）；`ssh add` 对 root / opc 同样可用（特权 helper 可写用户扩展为 ubuntu / root / opc，家目录白名单 root → `/root`）；最后-key 保护是 per user，root 另有最严规则（已验证替代密钥 + `--confirm-root`）；新增所有权边界（§3.7）：airctl 只改自己创建的 key，user-paste / external 的 key 只读。实施中发现 root / opc 的 `aircreach-tokyo` key 行带 options 前缀（云镜像强制 command），严格的裸 key 解析会在读路径上崩掉——已改正为原样登记、原样渲染（`options` 字段，见 §3.2），`add` 仍只接受裸公钥行。测试 273 个（基线 237 + Phase 5 新增 36）root 全过，ops 下仍是已知的 2 个 chown 失败 + 3 个跳过；未改任何 `authorized_keys` 文件、未改 sshd 配置、未动 unit。

- Phase 6 已完成（2026-12-10，事件驱动基础框架）：只建基础能力，不强制各模块走事件（见 §8.1 决策规则）。新增 `airctl_pkg/events/` 包：`domain/events.py`（Event 模型，含秘密拒绝校验）、`infrastructure/event_bus.py`（同步进程内 Pub-Sub）、`infrastructure/event_log.py`（append-only JSONL 日志 `inventory/events.jsonl`，fsync 写、按大小轮换、永不原地改写）、`services/event_projection.py`（告警投影：去重、restart_loop 计数规则、drift→event 映射）、`services/emitter.py`（发布入口：写命令成功后记一笔事件；observer 只对新出现/已消失的 drift 发事件）。`status` / `audit` 的直接探测路径保持权威、输出含义不变；告警投影只消费事件（`airctl alerts list`），快照新增派生 `events` 段（日志条数 + 待处理告警）。CLI 新增只读命令 `airctl events list/show`、`airctl alerts list`，无删除事件命令。测试 302 个（基线 273 + Phase 6 新增 29）root 全过，ops 下仍是已知的 2 个 chown 失败 + 3 个跳过；未改任何 `authorized_keys` 文件、未改 sshd 配置、未动 unit、未改清单（`installs.json` md5 不变）。

- 每个阶段结束的标准：单元测试全过 + 服务器上实测验证通过 + 文档同步更新，三者缺一不可；不赶进度、不把两个阶段的改动混进一次提交。
- Phase 2 和 Phase 3 的顺序可换（先做哪个取决于用户先遇到哪个需求），但 Phase 1 必须最先做——没有只读的基线，写操作就是盲写。
