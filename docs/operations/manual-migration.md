# 部署时手动迁移清单（Python 版 → Go 版）

Go 版**不读取、不导入**任何旧数据，也不认识旧版的任何文件。本清单只是操作说明：维护窗口里由管理员按步骤手动迁移。步骤中凡是能用 `airctl` 命令完成的都用命令（走授权、journal 和审计链）；只有少数"把已有对象登记为 airctl 管理"的动作没有命令，用 `sqlite3` 在主机代理停止时直接写库，并在之后补一条审计锚点。

> 前提：服务器 systemd ≥ 255；已备份整个 `/aircreach/.system/state`、`/aircreach/inventory`、`/etc/sudoers.d`、`/etc/systemd/system/airctl-broker*`。全程以 root 执行。库 schema 核 stamp `1` 并比对当前 `sqlite_master`，戳不符或结构漂移即拒绝打开，不做自动改表（早期开发阶段历史记录见 `docs/archive/dev-migrations.md`）。

## 1. 旧数据在哪里，对应新库的哪张表

| 旧位置（服务器） | 内容 | 新位置 | 迁移方式 |
|---|---|---|---|
| `/aircreach/inventory/installs.json` → `services[]` | 服务清单（name/kind/type/spec/status） | 表 `services` | 按服务类型逐个用命令重建，见 §3 |
| `/aircreach/.system/state/approvals.json` → `run_as` / `sandbox` | 运行身份、沙箱例外批准 | 表 `service_grants`（绑定 spec 摘要） | 重建服务后重新 `service run-as grant NAME --user U --group G --reason …`（`--user`/`--group` 必须与契约的运行身份一致）/ `sandbox grant NAME --reason …`（旧批准绑定的是旧 spec，不能沿用） |
| `/aircreach/.system/state/policy.json` | 管理组 / 管理用户 | 无（管理员是持有内置角色 `admin` 的账号） | 为每个管理员 `airctl identity account create NAME --role admin --host 主机账号`（root 本身无需账号） |
| （旧版无对应：任何本地用户都能操作普通服务） | 谁能操作哪些服务 | 表 `access_roles`、`access_role_versions`（在控制服务的 ctl.db；只预置内置 `admin` 与 `member`） | 先 `airctl access role create R --rules FILE`（规则 JSON），再 `airctl identity account create NAME --role R --role member --host 主机账号`，见 §3.1 |
| `/aircreach/.system/state/groups.json` | airctl 建的组（允许加减成员） | 表 `host_groups`（控制服务的 ctl.db） | 组已存在于 /etc/group，只需登记，见 §4 |
| `/aircreach/.system/state/unit-backups.json` + `state/backups/<b>/<unit>.orig` | 收编外部 unit 时的原文备份 | 无对应表（新版收编时自己备份） | 先在旧版 `restore` 回原文，再在新版 `service adopt` 重新收编，见 §3 |
| 旧 spec / 旧 unit 里的明文 token、密码 | 服务密钥 | 表 `secrets`、`secret_versions`、`secret_bindings` + `<root>/.airctl/secrets/services/<name>/<N>.cred`（systemd-creds 加密，0600 root） | 不迁移明文：`airctl secret set`（能换新值的先换新值，如 komari-agent），见 §3 与 §3.2 |
| `/aircreach/.system/state/keys/<b>/id_ed25519` | 生成后暂存的私钥 | `<root>/.airctl/secrets/keys/<user>/` | 不迁移：确认私钥已交付后删除；需要的话新版 `sshkey generate` 重新生成 |
| `/aircreach/.system/state/audit.jsonl`、`/aircreach/inventory/audit.jsonl`、`audit-gaps.jsonl`、`events.jsonl` | 旧审计链与事件 | 表 `audit`（ctl.db）、`exec_log` / `events`（airctl.db；新链从 seq 1 开始） | 不迁移：归档为只读文件（`/root/migration/legacy-audit-<日期>/`），新链独立 |
| `~user/.ssh/authorized_keys` 里旧版加的密钥 | 托管密钥 | 表 `sshkeys` | 新版把未登记的密钥显示为 external（只读）；需要托管的：先从 authorized_keys 删掉该行，再 `sshkey add`（文件里已有同一把时 `sshkey add` 会报 AIR-CONFLICT），见 §4 |
| `/etc/sudoers.d/airctl-<user>` | 用户 sudo 授权 drop-in | 同名文件（新版沿用 `airctl-<user>` 命名） | 无需改文件；`airctl host-user sudo revoke/grant` 可直接管理 |
| `/aircreach/inventory/identity.json`、`observed.json` | ops 身份、探测快照 | 无（新版从 `<root>/.airctl/etc/config.json` 读 ops，live 状态实时查） | 不迁移，归档后删除 |
| `/aircreach/.system/airctl/`、`/usr/local/bin/airctl` 软链 | 旧控制程序 | `<root>/.airctl/bin/airctl-<版本>` + 软链 | `admin install` 会把软链改指新二进制；旧目录在观察期结束后手动删除 |
| `/etc/sudoers.d/airctl`（`ALL ALL=(ops) NOPASSWD`）、`/etc/sudoers.d/ops-airctl`（旧版） | 旧提权规则 | 无（D3：不再有任何 airctl sudoers 规则） | 手动删除，见 §2 |
| `/etc/systemd/system/airctl-broker.socket`、`airctl-broker@.service` | 旧 broker | `airctld.socket` + `airctld.service` | 手动停用并删除，见 §2 |

## 2. 停旧版、装新版

1. 只读预检：`busctl introspect org.freedesktop.systemd1 /org/freedesktop/systemd1` 确认 `docs/spec/systemd-dbus.md` 列的成员都在；`sha256sum -c airctl-<ver>-linux-amd64.sha256`。
2. 冻结变更：通知用户窗口期内不要运行 airctl。
3. 导出旧数据的只读副本：`airctl list --json > /root/migration/services.json`（旧版命令），并复制 §1 表里全部文件到 `/root/migration/`。
4. 停旧 broker：`systemctl disable --now airctl-broker.socket`，确认没有 `airctl-broker@*.service` 实例在跑。
5. 删除旧规则与单元：`rm /etc/sudoers.d/airctl /etc/sudoers.d/ops-airctl`（存在才删），`visudo -c`；`rm /etc/systemd/system/airctl-broker.socket /etc/systemd/system/airctl-broker@.service`；`systemctl daemon-reload`。
6. 安装：`./airctl-<ver>-linux-amd64 admin install`。该命令会创建（或复用）`ops` 账号、将 `/aircreach` 布局调整为新版权限（根 `0755`、服务目录受管约束、`.airctl` 整棵树按 `domain/layout.Tree` 配置属主与权限）、安装 `airctld.{socket,service}` 及 `airctl.service` 并启动。控制服务首次启动时初始化数据库并写入内置角色 `admin` 与 `member`（不预置自定义角色或主机组授权）。安装前会对受影响路径创建快照（`<root>/.airctl/backups/installs/`），可通过 `airctl admin rollback` 还原。
7. 冒烟验证：普通账号 `airctl identity whoami`（无角色或持 `member`）、管理员 `airctl identity whoami`（`admin`）、`airctl audit exec verify`、`airctl access show`（确认内置角色 `admin`、`member` 就绪）。

## 3. 重建服务（按 installs.json 的 type 分三类）

| 旧 `type` / 状态 | 新做法 |
|---|---|
| 普通托管服务（type 不以 `-manual` 结尾，unit = `<name>.service`，由旧版生成） | `airctl service create NAME --kind K --exec …（逐个参数）--rw-path … --workdir … --env-path K=REL … --restart … [--port P]… [--monitor-path P]…`（也可写成 JSON 契约用 `--from-file`），然后 `airctl service install NAME`。因为 unit 已存在，create 需要管理员执行；install 会因"unit 已存在且未收编"被拒——先 `airctl service adopt NAME.service --name NAME --kind K`（先显示将记录的契约再确认；`--dry-run` 只显示）再 install。安装后对比新旧 unit（`airctl service unit NAME`）确认差异只在加固项。 |
| 有运行身份 / 沙箱例外的服务 | 运行身份写进契约：create 时加 `--run-user U --run-group G`（沙箱例外：`--hardening relaxed`）；这样的契约不是普通服务，只有管理员或带 `--allow-privileged` 授权的组能创建。install 前：把服务目录改为 root 所有、组/他人不可写（M2），然后 `airctl service run-as grant NAME --user U --group G --reason …`（身份必须与契约一致）或 `sandbox grant NAME --reason …`。旧批准不沿用。 |
| 旧 spec 的 `environment` 里有密钥（token/password 等）的服务 | 新契约拒绝明文密钥（AIR-SAFETY-CHECK，且不回显值）。先把密钥存成 secret：`airctl secret set NAME`（终端无回显输入；脚本用 `--from-stdin --yes`（stdin 承载值，确认只能用 `--yes`），绝不放命令行参数），再在 create 时去掉这些变量、改为 `--credential CRED=<secret 引用>,deliver=env:KEY`（或 `file` / `arg:N`）。install 时 unit 只写 `LoadCredentialEncrypted=`，值由 systemd 解密进服务私有的 `$CREDENTIALS_DIRECTORY`；env/arg 交付经 `airctl __credexec` 启动器注入（无 shell）。轮换：`airctl secret rotate NAME`（自动重渲染并重启所有绑定且已安装的服务），确认后 `airctl secret prune NAME` 删除旧版本。 |
| `*-manual`（手工部署，如 komari compose、komari-agent 二进制） | `airctl service register NAME --unit U [--port P]… --monitor-path PATH… [--external-dep P]… [--run-user U --run-group G] --note "…"`（只登记不管理；compose 起的容器各自登记成一个服务：`airctl service register NAME --container C`；旧 `target` 写成第一个 `--monitor-path`；每个登记都要有 unit：靠 nohup/screen 跑、没有 unit 的进程先写成一个 unit 再登记，或不登记、只靠监控模块的路径与端口扫描） |
| 旧版收编过的外部 unit（`unit_origin = adopted`） | 新版没有旧备份：先用旧副本里的 `state/backups/<b>/<unit>.orig` 手工还原原文（`cp` + `daemon-reload`），再走"普通托管服务"那一行的 adopt 流程，让新版重新备份原文 |

每个服务做完后：`airctl service status NAME` 无 drift（`airctl reconcile plan NAME` 没有偏差项；`airctl reconcile status` 显示主机代理循环最近一次保存的漂移，控制服务的表 `reconcile_drift` 不用动，首轮循环自动写入）；需要的话用 `airctl service desired-state set NAME --policy apply|auto` 补上策略（默认 report；`auto` 只对普通服务有效，否则 AIR-INVALID）；端口等监控范围属于契约，用 `airctl service show NAME --json` 取出 `spec`、修改后 `airctl service update NAME --from-file spec.json`；`airctl service candidates` 里不再出现已登记的旧 unit。

### 3.1 服务操作授权（策略收紧）

旧版中任何本地用户都能创建、安装、启停"普通服务"。新版只有一个授权入口：默认只有管理员（root 与持有 `admin` 角色的账号）能操作服务；不预置任何自定义角色。要让运维人员对**普通服务**（托管、以 ops 身份运行、非 system 类、无例外批准）执行 `service.start/stop/restart/backup` 与 `monitor.check`，由管理员建角色并授权。

1. 列出旧版实际在用服务操作的人/组（旧审计 `audit.jsonl` 中 `op` 以 `service.` 开头的记录）。
2. 按需为运维组创建自定义角色，规则以 JSON 文件提供，例如 `[{"ops":["service.*"],"selector":{"plain_only":true}}]`，再执行 `airctl access role create devs --rules devs.json --note "普通服务运维"`；如需限定特定服务，可在选择器中指定 `"names":["a","b"]` 或 `"homes":[...]`。公开读权限由内置角色 `member` 提供，账号可同时授予 `member`。
3. 用 `airctl access explain --account ACCOUNT OP SERVICE` 逐个核对决定与规则；`airctl access role show R` 查看生效版本，`airctl access role edit R --expect-version N --rules FILE` 修改，`airctl access role rollback R --to M --expect-version N` 回退。
4. 旧 ops sudoers 规则不再需要（见 §2 第 5 步），运维人员通过绑定了主机账号、持有管理员所建自定义角色的账号操作服务；主机用户组不再参与授权。

### 3.2 komari-agent（专用账号 + 新 token）

komari-agent 从 1.1.33 起支持环境变量 `AGENT_TOKEN`（也支持 JSON 配置文件），因此 token 用 `deliver=env:AGENT_TOKEN` 交付，不再出现在 argv / `/proc/<pid>/cmdline`。先确认服务器上的版本：`/path/to/komari-agent --help | grep -i AGENT_TOKEN`（或看版本号 ≥ 1.1.33）；低于该版本先升级 agent。

1. 专用系统账号：`airctl host-user create komari-agent --kind system`（nologin，主组 `komari-agent`）。
2. 在 komari 面板里为本节点**重新生成 token**，旧 token 作废（旧 token 明文曾在旧 unit 的 argv 里）。
3. `airctl secret set komari-agent/token --note "komari 面板节点 token"`（终端无回显输入新 token）。
4. 旧登记/旧 unit：`airctl service register` 过的 komari-agent 先 `airctl service delete komari-agent`；旧 unit 停用：`systemctl disable --now komari-agent.service`。
5. 重建：`airctl service create komari-agent --run-user komari-agent --run-group komari-agent --exec /aircreach/services/komari-agent/komari-agent --exec=-e --exec https://<面板地址> --credential token=<komari-agent/token 的引用>,deliver=env:AGENT_TOKEN --note "komari 监控 agent"`；把 `/aircreach/services/komari-agent` 改为 root 所有、组/他人不可写；`airctl service run-as grant komari-agent --user komari-agent --group komari-agent --reason "komari agent 专用账号"`；`airctl service install komari-agent`。
6. 销毁旧材料：旧 unit 文件与旧收编原文备份（含旧 token 明文）用 `shred -u` 删除；确认 `rg -F '<旧 token 前 8 位>' /etc/systemd /aircreach/.system/state` 与 `journalctl | rg -F …` 都找不到。
7. `airctl service status komari-agent` active、`airctl reconcile plan komari-agent` 无偏差、`airctl monitor check komari-agent` 通过、面板上节点在线。

### 3.3 监控基线（只读，无迁移数据）

监控没有旧数据可迁。新版启动后立即做一次全量扫描，之后每 10 分钟一次，`/aircreach` 两层内的变化由 inotify 实时触发增量扫描。

1. 全部服务重建完成后：`airctl monitor scan --all`，再 `airctl monitor items --external` 与 `airctl monitor findings --open`。
2. 对每个未登记条目二选一：属于某个服务 → 在该服务的 `--monitor-path` 里声明（或用 `service register` 登记）；确属遗留 → 由人工处理（监控只报告，从不删除或修改）。
3. 对 `external_dep` 发现：服务确实需要的外部路径用 `--external-dep` 声明（之后标 declared、不再 warn）；不该有的依赖交给服务负责人。
4. 每个服务部署后跑 `airctl monitor check NAME`：退出码 0 通过、1 警告、2 失败。

### 3.4 通知（无迁移数据）

旧版的告警（`alerts`、`airctl.audit_gap` 规则）不迁移。新版的收件箱就是表 `notifications`：监控发现（warn 及以上）、通道投递失败、启动时的 journal 恢复结果都会通知管理员。

1. 管理员 `airctl notify list --unread`、`airctl notify read --all`；`airctl identity whoami` 显示未读数。
2. 浏览器查看：通过控制服务托管的网页控制台访问（域名与网关配置详见网关章节）。
3. 外发通道在控制服务配置 `<root>/.airctl/etc/ctl-service.json` 中配置：当前支持 `webhooks` 外发告警通道；`email` 通道尚未实现，未启用时请保持为空。

## 4. 没有命令的登记动作（直接写库）

只有这些动作需要直接写库：把**已经在操作系统里的**组/用户登记为 airctl 管理（`host-user create` / `group create` 会在机器上新建账号，已有的账号不能用这两条）。账号、角色和权限都有命令，不要直接写 `identity_accounts` / `access_roles` / `access_role_versions` / `access_assignments` 表。

1. 停控制服务和主机代理：`systemctl stop airctl.service airctld.socket airctld.service`
2. 备份：`cp /aircreach/.airctl/data/control/ctl.db /root/migration/ctl.db.before-manual`
3. 按需执行（`sqlite3 /aircreach/.airctl/data/control/ctl.db`）：
   - 组（来自 groups.json，组必须已在 /etc/group）：`INSERT INTO host_groups(name, created_at) VALUES('''<组>'', strftime('''%s''',''now''));`
   - 旧版创建的登录用户 / bot（bot = bots 组成员）：`INSERT INTO host_users(name, kind, created_at) VALUES('''<用户>'', ''human''|''bot''|''system'', strftime('''%s''',''now''));`
4. 恢复文件权限与属主：`chmod 600 /aircreach/.airctl/data/control/ctl.db; chown <ctl>:<ctl> /aircreach/.airctl/data/control/ctl.db`（`<ctl>` 为控制服务运行账号及主组，即 `web.delegate_user`，切勿设为 `root:root`）；`chmod 600 <root>/.airctl/etc/config.json; chown root:root <root>/.airctl/etc/config.json`。先启动主机代理再启动控制服务：`systemctl start airctld.socket airctld.service airctl.service`。
5. `airctl audit exec flush`，并在维护记录里写明直接写库的时间和内容（这几条不在审计链里）。

托管密钥：对每个要托管的密钥，保持另一个 SSH 会话不断开，先从 `~USER/.ssh/authorized_keys` 删掉该行，再执行 `airctl sshkey add USER --key "<原行>" --name <名>`（文件里已有同一把时 `sshkey add` 会报 AIR-CONFLICT，不会重复写）。

## 5. 回滚

- 新版内部回滚：`airctl admin rollback`（回到上一个 Go 发布物；首次安装后回滚 = 卸载，数据保留）。
- 回到 Python 版：新版不负责。按 §2 的反向手动操作：`airctl admin uninstall`，从 `/root/migration/` 放回 `/etc/sudoers.d/airctl`、两个 broker 单元和 `/usr/local/bin/airctl` 软链，`systemctl daemon-reload && systemctl enable --now airctl-broker.socket`。`admin install` 改过的目录权限（`.system` 0755 等）需按旧值手动改回（旧值：根 3771、分类目录 2770、`.system` 2711）。

## 6. 观察期结束后的清理

删除 `/aircreach/.system/airctl/`、旧 state 下的 `*.json`、`backups/`、`keys/`、`audit.jsonl`（已归档），`/aircreach/inventory/` 中旧版文件（已归档）。

