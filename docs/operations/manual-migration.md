# 部署时手动迁移清单（Python 版 → Go 版）

Go 版**不读取、不导入**任何旧数据，也不认识旧版的任何文件。本清单只是操作说明：维护窗口里由管理员按步骤手动迁移。步骤中凡是能用 `airctl` 命令完成的都用命令（走授权、journal 和审计链）；只有少数"把已有对象登记为 airctl 管理"的动作没有命令，用 `sqlite3` 在主机代理停止时直接写库，并在之后补一条审计锚点。

> 前提：服务器 systemd 255；已备份整个 `/aircreach/.system/state`、`/aircreach/inventory`、`/etc/sudoers.d`、`/etc/systemd/system/airctl-broker*`。全程以 root 执行。

## 1. 旧数据在哪里，对应新库的哪张表

| 旧位置（服务器） | 内容 | 新位置 | 迁移方式 |
|---|---|---|---|
| `/aircreach/inventory/installs.json` → `services[]` | 服务清单（name/kind/type/spec/status） | 表 `services` | 按服务类型逐个用命令重建，见 §3 |
| `/aircreach/.system/state/approvals.json` → `run_as` / `sandbox` | 运行身份、沙箱例外批准 | 表 `approvals`（绑定 spec 摘要） | 重建服务后重新 `service run-as grant` / `sandbox grant`（旧批准绑定的是旧 spec，不能沿用） |
| `/aircreach/.system/state/policy.json` | 管理组 / 管理用户 | 无（管理员是持有内置角色 `admin` 的账号） | 为每个管理员 `airctl identity account create NAME --role admin --host 主机账号`（root 本身无需账号） |
| （旧版无对应：任何本地用户都能操作普通服务） | 谁能操作哪些服务 | 表 `policy_roles`、`policy_role_versions`（在控制服务的 ctl.db；只预置内置 `admin` 与 `member`） | 先 `airctl access role create R --rules FILE`（规则 JSON），再 `airctl identity account create NAME --role R --role member --host 主机账号`，见 §3.1 |
| `/aircreach/.system/state/groups.json` | airctl 建的组（允许加减成员） | 表 `groups` | 组已存在于 /etc/group，只需登记，见 §4 |
| `/aircreach/.system/state/unit-backups.json` + `state/backups/<b>/<unit>.orig` | 收编外部 unit 时的原文备份 | 表 `artifact_originals` + `state/unit-backups/` | 先在旧版 `restore` 回原文，再在新版 `service adopt` 重新收编（新版自己备份并记 sha256），见 §3 |
| 旧 spec / 旧 unit 里的明文 token、密码 | 服务密钥 | 表 `secrets`、`secret_versions`、`secret_bindings` + `state/secrets/<name>/<N>.cred`（systemd-creds 加密，0600 root） | 不迁移明文：`airctl secret set`（能换新值的先换新值，如 komari-agent），见 §3 与 §3.2 |
| `/aircreach/.system/state/keys/<b>/id_ed25519` | 生成后暂存的私钥 | `state/generated-keys/<user>/` | 不迁移：确认私钥已交付后删除；需要的话新版 `sshkey generate` 重新生成 |
| `/aircreach/.system/state/audit.jsonl`、`/aircreach/inventory/audit.jsonl`、`audit-gaps.jsonl`、`events.jsonl` | 旧审计链与事件 | 表 `audit`、`events`（新链从 seq 1 开始） | 不迁移：归档为只读文件（`/aircreach/backups/legacy-audit-<日期>/`），新链独立 |
| `~user/.ssh/authorized_keys` 里旧版加的密钥 | 托管密钥 | 表 `sshkeys` | 新版把未登记的密钥显示为 external（只读）；需要托管的：先从 authorized_keys 删掉该行，再 `sshkey add`（文件里已有同一把时 `sshkey add` 会报 AIR-CONFLICT），见 §4 |
| `/etc/sudoers.d/airctl-<user>` | 用户 sudo 授权 drop-in | 同名文件（新版沿用 `airctl-<user>` 命名） | 无需改文件；`user sudo revoke/grant` 可直接管理 |
| `/aircreach/inventory/identity.json`、`observed.json` | ops 身份、探测快照 | 无（新版从 `/etc/airctl/config.json` 读 ops，live 状态实时查） | 不迁移，归档后删除 |
| `/aircreach/.system/airctl/`、`/usr/local/bin/airctl` 软链 | 旧控制程序 | `/usr/local/lib/airctl/airctl-<版本>` + 软链 | `admin install` 会把软链改指新二进制；旧目录在观察期结束后手动删除 |
| `/etc/sudoers.d/airctl`（`ALL ALL=(ops) NOPASSWD`）、`/etc/sudoers.d/ops-airctl`（旧版） | 旧提权规则 | 无（D3：不再有任何 airctl sudoers 规则） | 手动删除，见 §2 |
| `/etc/systemd/system/airctl-broker.socket`、`airctl-broker@.service` | 旧 broker | `airctld.socket` + `airctld.service` | 手动停用并删除，见 §2 |

## 2. 停旧版、装新版

1. 只读预检：`busctl introspect org.freedesktop.systemd1 /org/freedesktop/systemd1` 确认 `docs/spec/systemd-dbus.md` 列的成员都在；`sha256sum -c airctl-<ver>-linux-amd64.sha256`。
2. 冻结变更：通知用户窗口期内不要运行 airctl。
3. 导出旧数据的只读副本：`airctl list --json > /root/migration/services.json`（旧版命令），并复制 §1 表里全部文件到 `/root/migration/`。
4. 停旧 broker：`systemctl disable --now airctl-broker.socket`，确认没有 `airctl-broker@*.service` 实例在跑。
5. 删除旧规则与单元：`rm /etc/sudoers.d/airctl /etc/sudoers.d/ops-airctl`（存在才删），`visudo -c`；`rm /etc/systemd/system/airctl-broker.socket /etc/systemd/system/airctl-broker@.service`；`systemctl daemon-reload`。
6. 安装：`./airctl-<ver>-linux-amd64 admin install`。它会建（或复用）ops、把 `/aircreach` 布局定型到新权限（根 3771、分类目录 3770 root:ops、`.system` 0755、`state` 与 `state/secrets` 0700）、装单元并启动，最后打印 health。主机代理第一次启动时建库并播种管理组 `sudo` 与 `ops` 组的服务操作授权。安装前会对将被改动的每个路径做快照（`state/releases/`），`airctl admin rollback` 可逐字节还原。
7. 冒烟：普通用户 `airctl identity whoami`（角色 anyone）、管理员 `airctl identity whoami`（admin）、`airctl audit exec verify`、`airctl access show`（应有 `ops` 组的种子授权）。

## 3. 重建服务（按 installs.json 的 type 分三类）

| 旧 `type` / 状态 | 新做法 |
|---|---|
| 普通托管服务（type 不以 `-manual` 结尾，unit = `<name>.service`，由旧版生成） | `airctl service create NAME --kind K --exec …（逐个参数）--rw-path … --workdir … --env-path K=REL … --restart … [--port P]… [--monitor-path P]…`（也可写成 JSON 契约用 `--from-file`），然后 `airctl service install NAME`。因为 unit 已存在，create 需要管理员执行；install 会因"unit 已存在且未收编"被拒——先 `airctl service adopt NAME.service --name NAME --kind K`（先显示将记录的契约再确认；`--dry-run` 只显示）再 install。安装后对比新旧 unit（`airctl service unit NAME`）确认差异只在加固项。 |
| 有运行身份 / 沙箱例外的服务 | 运行身份写进契约：create 时加 `--run-user U --run-group G`（沙箱例外：`--hardening relaxed`）；这样的契约不是普通服务，只有管理员或带 `--allow-privileged` 授权的组能创建。install 前：把服务目录改为 root 所有、组/他人不可写（M2），然后 `airctl service run-as grant NAME --user U --group G --reason …`（身份必须与契约一致）或 `sandbox grant NAME --reason …`。旧批准不沿用。 |
| 旧 spec 的 `environment` 里有密钥（token/password 等）的服务 | 新契约拒绝明文密钥（AIR-SAFETY-CHECK，且不回显值）。先把密钥存成 secret：`airctl secret set NAME`（终端无回显输入；脚本用 `--from-stdin --yes`（stdin 承载值，确认只能用 `--yes`），绝不放命令行参数），再在 create 时去掉这些变量、改为 `--credential CRED=<secret 引用>,deliver=env:KEY`（或 `file` / `arg:N`）。install 时 unit 只写 `LoadCredentialEncrypted=`，值由 systemd 解密进服务私有的 `$CREDENTIALS_DIRECTORY`；env/arg 交付经 `airctl __credexec` 启动器注入（无 shell）。轮换：`airctl secret rotate NAME`（自动重渲染并重启所有绑定且已安装的服务），确认后 `airctl secret prune NAME` 删除旧版本。 |
| `*-manual`（手工部署，如 komari compose、komari-agent 二进制） | `airctl service register NAME --kind K --unit U [--port P]… --monitor-path PATH… [--external-dep P]… [--run-user U --run-group G] --note "…"`（只登记不管理；compose 起的容器各自登记成一个服务：`airctl service register NAME --kind container --container C`；旧 `target` 写成第一个 `--monitor-path`；每个登记都要有 unit：靠 nohup/screen 跑、没有 unit 的进程先写成一个 unit 再登记，或不登记、只靠监控模块的路径与端口扫描） |
| 旧版收编过的外部 unit（`unit_origin = adopted`） | 新版没有旧备份：先用旧副本里的 `state/backups/<b>/<unit>.orig` 手工还原原文（`cp` + `daemon-reload`），再走"普通托管服务"那一行的 adopt 流程，让新版重新备份原文 |

每个服务做完后：`airctl service status NAME` 无 drift（`airctl reconcile plan NAME` 没有偏差项；`airctl reconcile status` 显示主机代理循环最近一次保存的漂移，表 `drift_state` 无需迁移，首轮循环自动写入）；需要的话用 `airctl service desired-state set NAME --policy apply|auto` 补上策略（默认 report；`auto` 只对普通服务有效，否则 AIR-INVALID）；端口等监控范围属于契约，用 `airctl service show NAME --json` 取出 `spec`、修改后 `airctl service update NAME --from-file spec.json`；`airctl service candidates` 里不再出现已登记的旧 unit。

### 3.1 服务操作授权（策略收紧）

旧版中任何本地用户都能创建、安装、启停"普通服务"。新版只有一个授权入口：默认只有管理员（root 与持有 `admin` 角色的账号）能操作服务；不预置任何自定义角色。要让运维人员对**普通服务**（托管、以 ops 身份运行、非 system 类、无例外批准）执行 `service.start/stop/restart/backup` 与 `monitor.check`，由管理员建角色并授权。

1. 列出旧版实际在用服务操作的人/组（旧审计 `audit.jsonl` 中 `op` 以 `service.` 开头的记录）。
2. 为每个需要的组建角色，规则写在 JSON 文件里，例如 `[{"ops":["service.*"],"selector":{"kinds":["server","workspace"],"plain_only":true}}]`，再 `airctl access role create devs --rules devs.json --note "旧版普通服务操作"`；只给特定服务在选择器里写 `"names":["a","b"]`；需要覆盖非普通服务时才去掉 `plain_only`（慎用）。公开读由内置角色 `user` 提供，账号同时挂上 `user`。
3. 用 `airctl access explain --subject USER OP SERVICE` 逐个核对决定与规则；`airctl access role show R` 查看生效版本，`airctl access role edit R --expect-version N --rules FILE` 修改，`airctl access role rollback R --to M --expect-version N` 回退。
4. 旧 ops sudoers 规则不再需要（见 §2 第 5 步），运维人员通过绑定了主机账号、持有管理员所建自定义角色的账号操作服务；主机用户组不再参与授权。

### 3.2 komari-agent（专用账号 + 新 token）

komari-agent 从 1.1.33 起支持环境变量 `AGENT_TOKEN`（也支持 JSON 配置文件），因此 token 用 `deliver=env:AGENT_TOKEN` 交付，不再出现在 argv / `/proc/<pid>/cmdline`。先确认服务器上的版本：`/path/to/komari-agent --help | grep -i AGENT_TOKEN`（或看版本号 ≥ 1.1.33）；低于该版本先升级 agent。

1. 专用系统账号：`airctl host-user create komari-agent --kind system`（nologin，主组 `komari-agent`）。
2. 在 komari 面板里为本节点**重新生成 token**，旧 token 作废（旧 token 明文曾在旧 unit 的 argv 里）。
3. `airctl secret set komari-agent/token --note "komari 面板节点 token"`（终端无回显输入新 token）。
4. 旧登记/旧 unit：`airctl service register` 过的 komari-agent 先 `airctl service delete komari-agent`；旧 unit 停用：`systemctl disable --now komari-agent.service`。
5. 重建：`airctl service create komari-agent --kind agents --run-user komari-agent --run-group komari-agent --exec /aircreach/agents/komari-agent/komari-agent --exec=-e --exec https://<面板地址> --credential token=<komari-agent/token 的引用>,deliver=env:AGENT_TOKEN --note "komari 监控 agent"`；把 `/aircreach/agents/komari-agent` 改为 root 所有、组/他人不可写；`airctl service run-as grant komari-agent --user komari-agent --group komari-agent --reason "komari agent 专用账号"`；`airctl service install komari-agent`。
6. 销毁旧材料：旧 unit 文件与旧收编原文备份（含旧 token 明文）用 `shred -u` 删除；确认 `rg -F '<旧 token 前 8 位>' /etc/systemd /aircreach/.system/state` 与 `journalctl | rg -F …` 都找不到。
7. `airctl service status komari-agent` active、`airctl reconcile plan komari-agent` 无偏差、`airctl monitor check komari-agent` 通过、面板上节点在线。

### 3.3 监控基线（只读，无迁移数据）

监控没有旧数据可迁。新版启动后立即做一次全量扫描，之后每 10 分钟一次，`/aircreach` 两层内的变化由 inotify 实时触发增量扫描。

1. 全部服务重建完成后：`airctl monitor scan`，再 `airctl monitor items --external` 与 `airctl monitor findings --open`。
2. 对每个未登记条目二选一：属于某个服务 → 在该服务的 `--monitor-path` 里声明（或用 `service register` 登记）；确属遗留 → 由人工处理（监控只报告，从不删除或修改）。
3. 对 `external_dep` 发现：服务确实需要的外部路径用 `--external-dep` 声明（之后标 declared、不再 warn）；不该有的依赖交给服务负责人。
4. 每个服务部署后跑 `airctl monitor check NAME`：退出码 0 通过、1 警告、2 失败。

### 3.4 通知（无迁移数据）

旧版的告警（`alerts`、`airctl.audit_gap` 规则）不迁移。新版的收件箱就是表 `notifications`：监控发现（warn 及以上）、通道投递失败、启动时的 journal 恢复结果都会通知管理员。

1. 管理员 `airctl notify list --unread`、`airctl notify read --all`；`airctl identity whoami` 显示未读数。
2. 浏览器查看：经控制服务的网页控制台（域名与网关见网关一节）；`airctl ui` 已删除。
3. 外发通道在控制服务配置 `/etc/airctl/ctl-service.json` 的 `notify_channels` 配置；目前没有可用的外发通道（`email` 未实现，配置了控制服务会拒绝启动），保持为空。

## 4. 没有命令的登记动作（直接写库）

只有这些动作需要直接写库：把**已存在的**组/用户登记为 airctl 管理。（账号、角色和权限都有命令，不要直接写 `identity_accounts` / `policy_roles` / `policy_role_versions` 表。）

1. `systemctl stop airctld.socket airctld.service`
2. `cp /aircreach/.system/state/airctl.db /root/migration/airctl.db.before-manual`
3. 按需执行（`sqlite3 /aircreach/.system/state/airctl.db`）：
   - 组（来自 groups.json，组必须已在 /etc/group）：`INSERT INTO groups(name, created_at) VALUES('<组>', strftime('%s','now'));`
   - 旧版创建的登录用户 / bot（bot = bots 组成员）：`INSERT INTO users(name, kind, created_at) VALUES('<用户>', 'human'|'bot', strftime('%s','now'));`
4. `chmod 600 airctl.db; chown root:root airctl.db`；`chmod 600 /etc/airctl/config.json; chown root:root /etc/airctl/config.json`（不是 root 独占时主机代理拒绝启动），`systemctl start airctl.socket`
5. `airctl audit exec flush`，并在维护记录里写明直接写库的时间和内容（这几条不在审计链里）。

托管密钥：对每个要托管的密钥，保持另一个 SSH 会话不断开，先从 `~USER/.ssh/authorized_keys` 删掉该行，再执行 `airctl sshkey add USER --key "<原行>" --name <名>`（文件里已有同一把时 `sshkey add` 会报 AIR-CONFLICT，不会重复写）。

## 5. 回滚

- 新版内部回滚：`airctl admin rollback`（回到上一个 Go 发布物；首次安装后回滚 = 卸载，数据保留）。
- 回到 Python 版：新版不负责。按 §2 的反向手动操作：`airctl admin uninstall`，从 `/root/migration/` 放回 `/etc/sudoers.d/airctl`、两个 broker 单元和 `/usr/local/bin/airctl` 软链，`systemctl daemon-reload && systemctl enable --now airctl-broker.socket`。`admin install` 改过的目录权限（`.system` 0755 等）需按旧值手动改回（旧值：根 3771、分类目录 2770、`.system` 2711）。

## 6. 观察期结束后的清理

删除 `/aircreach/.system/airctl/`、旧 state 下的 `*.json`、`backups/`、`keys/`、`audit.jsonl`（已归档），`/aircreach/inventory/` 中旧版文件（已归档）。

## 7. 开发期 schema 变更（只针对已经存在的 Go 版数据库）

主机代理不做迁移，也不认识旧表结构。若某台机器上已有 Go 版数据库（测试机、预演环境），升级到包含下列变更的二进制前，先停主机代理、备份 `state/airctl.db`，再用 `sqlite3` 手动执行对应 SQL。生产服务器若还没装过 Go 版，跳过本节。

### 7.1 审计记录增加 `request_id`、`delegate`、`via`

审计哈希覆盖全部字段，新增字段后旧记录的哈希无法再校验，所以旧链归档、新链从 seq 1 重新开始（与 §1 对旧审计链的处理一致）：

```sql
-- 先导出归档：sqlite3 -json airctl.db 'SELECT * FROM audit ORDER BY seq' > /aircreach/backups/audit-<日期>.json
DROP TABLE audit;
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, user TEXT NOT NULL, op TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id);
```

`delegate` 是代为执行的委托账号（直连为空），`via` 是请求自报的渠道（如 `web`）。两列同样进入哈希，所以已经按旧表建过的库也要再归档、重建一次（同一段 SQL）。

### 7.2 新增身份表与网关表

网页登录的口令与会话存在身份模块自己的两张表里，网关站点存在网关模块的表里。已有的库手动建表：

```sql
-- 身份（app/identity）------------------------------------------------------
CREATE TABLE identity_accounts(user TEXT PRIMARY KEY, role TEXT NOT NULL,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE INDEX identity_accounts_role ON identity_accounts(role);
                                   -- hash：argon2id PHC 串；user 必须是主机账号
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, user TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                                   -- 只存令牌 sha256；账号删除/停用、改口令、退出时删除；过期由清扫删除
CREATE INDEX identity_sessions_user ON identity_sessions(user);
-- 网关（app/gateway）-------------------------------------------------------
CREATE TABLE gateway_sites(name TEXT PRIMARY KEY, site TEXT NOT NULL, updated_at INTEGER NOT NULL);
                                   -- site：domain/gateway.Site 的 JSON（hosts、cert、routes）；不含任何凭证
```

建表后用 `airctl identity account create NAME --role ROLE [--host 主机账号]` 建账号，再用 `airctl identity passwd NAME` 为需要网页登录的账号设口令（至少 12 个字符；口令从终端读取，不回显，或 `--from-stdin`）。主机代理配置加 `web` 段（`delegate_user`、`session_ttl_seconds`、`read_only`、`link`），控制服务的配置写在 `/etc/airctl/ctl-service.json`。

选 TCP 内部通道时，两份配置里只写 `cert_file`（见 7.11）；早先按 `secret_file`、`key_file` 交付的共享密钥不再被接受，从两份配置里删掉这些字段与对应的 systemd 凭据交付，重启主机代理与控制服务各一次。

网关：Caddy 是控制服务的子进程（经 `airctl sandbox-exec` 进入 Landlock 沙箱），由控制服务驱动：控制服务渲染站点、请主机代理落位证书，再经这一代 Caddy 自己的管理套接字校验、加载并做健康检查。见 7.9。

### 7.3 表 `ssh_keys` 改名 `sshkeys`

列、主键和数据都不变，只改表名（索引随表一起改名）：

```sql
ALTER TABLE ssh_keys RENAME TO sshkeys;
```

### 7.4 systemd unit 改为 drop-in，删除表 `artifact_originals`

airctl 不再在 `/etc/systemd/system` 下写整份 unit，也不再保存被收编 unit 的原文；`service restore` 操作已删除（收编服务 `service uninstall` 即删除 airctl 的 drop-in，厂商 unit 原样生效；是否立刻以厂商配置重启由 `--restart`/`--no-restart` 选择）。已有 Go 版数据库和主机按下面手工处理（root，主机代理停止时）：

1. 记下仍处于收编状态的服务：`sqlite3 /aircreach/.system/state/airctl.db "SELECT service, unit, path FROM artifact_originals;"`
2. 对每个收编服务，把旧版写进 `/etc/systemd/system/<unit>` 的整份 unit 换回厂商原文：`path` 在 `/lib/systemd/system` 或 `/usr/lib/systemd/system` 下的，直接 `rm /etc/systemd/system/<unit>`；其他的用 `/aircreach/.system/state/unit-backups/<服务名>-<sha256 前 16 位>.service` 覆盖回 `/etc/systemd/system/<unit>`（先 `sha256sum` 核对与表里 `sha256` 一致）。
3. 对 airctl 原生服务，旧版的整份 unit `/etc/systemd/system/<服务名>.service` 首行是 `# Managed by airctl`；删除它即可，新版下一次 `service install` 会写底座 unit 与 `<服务名>.service.d/50-airctl.conf`。
4. 删表与旧备份目录：`sqlite3 /aircreach/.system/state/airctl.db "DROP TABLE artifact_originals;"`，`rm -r /aircreach/.system/state/unit-backups`。
5. `systemctl daemon-reload`，启动新版主机代理，对每个已安装的服务执行 `airctl service install NAME` 重新落地为 drop-in（收编服务需先重新 `airctl service adopt`）。之后 `airctl reconcile plan` 应无 `unit.file` 漂移。

### 7.5 独立账号库与角色：重建 `identity_accounts`，`policy`/`policy_grants` 改为 `policy_roles`/`policy_role_versions`

账号不再依赖主机账号、`ops` 组或 uid 规则；管理员名单与组授权换成角色。旧表里没有角色信息，按人工决定迁移（root，主机代理停止时）：

1. 记下旧数据：`sqlite3 /aircreach/.system/state/airctl.db "SELECT value FROM policy; SELECT grp, ops, selector, note FROM policy_grants; SELECT user FROM identity_accounts;"`
2. 删除旧表并建新表：

```sql
DROP TABLE policy;
DROP TABLE policy_grants;
ALTER TABLE identity_accounts RENAME TO identity_accounts_old;
CREATE TABLE identity_accounts(user TEXT PRIMARY KEY, role TEXT NOT NULL,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE INDEX identity_accounts_role ON identity_accounts(role);
-- policy_roles（含内置行 admin、user）与 policy_role_versions（user 第 1 版为预置模板）
-- 由新版控制服务新建 ctl.db 时创建，不在这里手写
CREATE TABLE policy_assignments(
  account TEXT NOT NULL REFERENCES identity_accounts(user) ON DELETE CASCADE,
  role TEXT NOT NULL,
  PRIMARY KEY(account, role));
CREATE INDEX policy_assignments_role ON policy_assignments(role);
-- 保留已有口令，不带旧的明文 TOTP 密钥（新库只存主密钥封存的密文，
-- 明文值会被拒绝）：已绑定 TOTP 的账号迁移后用 identity totp begin/confirm 重新绑定。
-- 账号名沿用旧用户名，角色先给 user，暂不绑定主机账号
INSERT INTO identity_accounts(user,hash,created_at,updated_at)
  SELECT user,hash,updated_at,updated_at FROM identity_accounts_old;
INSERT INTO policy_assignments(account,role) SELECT user,'user' FROM identity_accounts_old;
DROP TABLE identity_accounts_old;
DELETE FROM identity_sessions;
```

3. 启动新版主机代理后以 root 逐个调整：旧管理员 `airctl identity account role add NAME admin`；旧 `ops` 组成员先 `airctl access role create R --rules FILE` 再 `role add NAME R`；其余旧组授权同样各建一个带规则的角色再 `role add`；需要本机 CLI 的账号 `airctl identity account bind NAME 主机账号`（没有绑定账号的 uid 一律被拒，root 除外）。新的运维人员 `airctl identity account create NAME --role R --host 主机账号`（R 为管理员所建的自定义角色）。
4. `airctl identity account list` 核对；`airctl access explain --subject NAME OP 资源` 抽查。

### 7.6 OIDC 身份提供方：`identity_oidc_keys`、`identity_oidc_clients`、`identity_oidc_codes`（EdDSA、ES256、RS256）

已有数据库（root，主机代理停止时）执行。若库里已有这三张表（旧版只支持 EdDSA，密钥行是 Ed25519 种子、没有 `alg` 列），先 `DROP` 再建：旧密钥行的格式与新版不同，不迁移；客户端行丢失后需要用 `airctl identity oidc client create` 重新登记（机密客户端会得到新的密钥），授权码本来就只活 60 秒。已发出的旧令牌随旧密钥一起失效。

```sql
DROP TABLE IF EXISTS identity_oidc_keys;
DROP TABLE IF EXISTS identity_oidc_clients;
DROP TABLE IF EXISTS identity_oidc_codes;
CREATE TABLE identity_oidc_keys(id TEXT PRIMARY KEY, alg TEXT NOT NULL CHECK(alg IN ('EdDSA','ES256','RS256')),
  sealed BLOB NOT NULL, public BLOB NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE identity_oidc_clients(id TEXT PRIMARY KEY, sign_alg TEXT NOT NULL DEFAULT 'EdDSA' CHECK(sign_alg IN ('EdDSA','ES256','RS256')),
  secret_sha256 TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL, account TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE identity_oidc_codes(code_sha256 TEXT PRIMARY KEY, client TEXT NOT NULL, account TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
```

要启用时在 `/etc/airctl/config.json` 的 `web` 段加 `"oidc_issuer": "https://<控制台域名>"`（不带结尾斜杠），重启主机代理；启动时自动为 EdDSA、ES256、RS256 各生成一把签名密钥（经 systemd-creds 加密入库）。然后 `airctl identity oidc client create ID --redirect-uri URI`（网页应用）或 `--account 账号`（探针等服务，client credentials）登记客户端，可加 `--sign-alg EdDSA|ES256|RS256`（默认 EdDSA）；机密客户端的密钥只显示这一次。`airctl identity oidc key list [--alg A]` 查看密钥，`airctl identity oidc key rotate --alg A` 只轮换一种算法。

`airctl system settings` 命令已删除：配置文件部分改用 `airctl system config show`，运行时设置改用 `airctl setting`（见 7.6.1）。脚本里的调用要改。

### 7.6.1 设置表重建

设置改为各模块声明、值为规范 JSON，并新增个人值与管理员策略。ctl.db 的设置表不迁移，删掉重建（系统值回到默认，需要的话重新设置）。控制服务停止时（root）执行：

```sql
DROP TABLE IF EXISTS settings;
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE user_settings(account TEXT NOT NULL REFERENCES identity_accounts(user) ON DELETE CASCADE,
  key TEXT NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(account, key));
CREATE TABLE setting_policies(key TEXT PRIMARY KEY, lock TEXT, floor INTEGER,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL, CHECK(lock IS NOT NULL OR floor IS NOT NULL));
ALTER TABLE identity_accounts ADD COLUMN settings_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notifications ADD COLUMN resolved_at INTEGER NOT NULL DEFAULT 0;
CREATE TABLE policy_template(role TEXT PRIMARY KEY CHECK(role='user'), digest TEXT NOT NULL, version INTEGER NOT NULL,
  added TEXT NOT NULL, dropped TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','dismissed','adopted')),
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0);
DELETE FROM meta WHERE key = 'template_digest.user';
```

`policy_template` 为空时，控制服务下次启动按当前预置模板记一条待定提示并通知管理员，管理员用 `airctl access template show` 查看，`airctl access role reset user` 采用或 `airctl access template dismiss DIGEST` 忽略。

查看与修改设置：`airctl setting system show`、`airctl setting system set identity.oidc.rotation_grace_seconds 1800`（值是 JSON），立即生效，不需要重启。

### 7.6.2 `operations` 增加幂等键 `idem_key`

已有数据库（root，主机代理停止时，先确认 `airctl status` 没有未完成的操作）执行：

```sql
ALTER TABLE operations ADD COLUMN idem_key TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX operations_idem_key ON operations(idem_key) WHERE idem_key <> '';
```

这条语句只写在部署说明里，代码不做任何迁移；新库按新 DDL 直接建。

### 7.7 远程 CLI（可选，无 schema 变更）

要让其他机器上的 airctl 接入：主机代理配置 `/etc/airctl/config.json` 加 `"remote_cli": {"cert_file": "/etc/airctl/remote.pem"}`，控制服务配置加 `"remote_cli": {"listen": "0.0.0.0:7445", "cert_file": "/etc/airctl/remote.pem", "session_ttl_seconds": 28800}`，重启两者；入口的证书包由主机代理生成。每台远端主机生成私钥与证书请求（`airctl cert remote-cli-cli request --key ~/.config/airctl/remote.key > req.csr`），管理员签发（`airctl cert remote-cli-cli issue <名字> --csr req.csr --out remote.crt`）后，远程用户执行 `airctl --remote <地址>:7445 --remote-cert remote.crt --remote-cert-key ~/.config/airctl/remote.key identity login 账号`。账号须先有口令（`airctl identity passwd 账号`）。

### 7.8 `web.control_unit` 有默认值 `airctl.service`

控制服务的 unit 名默认 `airctl.service`；用别的名字时在 `web` 段写 `"control_unit": "<unit 名>"`。`airctl system control restart` 重启的就是这个 unit。

### 7.9 网关改为控制服务的子进程

airctl 不做迁移。升级前手工处理旧的网关安装：
- 停用并删除旧网关 unit（`systemctl disable --now airctl-gateway.service`，删掉 `/etc/systemd/system/airctl-gateway.service` 与 `airctl-gateway.service.d/`，`systemctl daemon-reload`），删掉旧的启动配置文件（主机代理配置原 `gateway.config` 指向的文件）。
- 主机代理配置：删掉整个 `gateway` 段；`placement` 段只留 `root`，改到控制服务运行目录下（`/run/airctl-ctl/certs`；落位文件属 `web.delegate_user`）；`web` 段加 `gateway_listen {"http":"0.0.0.0:80","https":"0.0.0.0:443"}`。
- 控制服务配置：`gateway` 段改为 `{"program":"/usr/bin/caddy"}`（可选 `dir`，默认 `/run/airctl-ctl/gateway`；可选 `grace_seconds`，升级时旧的一代收尾的秒数，1–300，默认 30），删掉 `admin_socket`、`tls_addr`；`listen` 删掉 `group`（控制台套接字 0600）。控制服务 unit 需要 `RuntimeDirectory=airctl-ctl`。
- 网关程序从 `/` 起的每一级目录和程序本身都必须 root 所有、组和其他人不可写，否则控制服务拒绝启动；内核没有 Landlock 时网关不会启动（`airctl gateway status` 显示原因）。
- 旧的网关账号（如 `caddy`）与网关组（如 `airctl-gateway`）不再使用，控制服务账号不再需要入组，可以手工删掉。
- 执行 `airctl admin install`（写 `airctl-http.socket`、`airctl-https.socket` 与控制服务 unit 的 drop-in `airctl-gateway.conf`），再重启控制服务，最后 `airctl gateway apply --yes`。

### 7.10 主机代理 unit 改名为 `airctld.socket`/`airctld.service`

airctl 不做改名迁移。升级前手工停用并删除旧的 `/etc/systemd/system/airctl.socket`、`airctl.service`（`systemctl disable --now airctl.socket airctl.service` 后删除两个文件、`systemctl daemon-reload`），再执行 `airctl admin install` 写入 `airctld.socket`/`airctld.service`；之后 `airctl.service` 这个名字归控制服务。

### 7.11 控制服务内部通道用双向 TLS（可选，无 schema 变更）

要让控制服务经非回环地址连到主机代理：主机代理配置 `web.channel` 写 `{"mode":"tcp","listen":"<地址:端口>","cert_file":"/etc/airctl/link.pem"}`，控制服务配置 `agent` 写 `{"mode":"tcp","addr":"<主机代理主机:端口>","cert_file":"/etc/airctl/link.pem"}`（两份配置都没有 `trust` 与 `key_file`）。不需要手工生成任何东西：主机代理启动时在 `<state>/linkca/` 建内部通道 CA（私钥经 systemd-creds 封存），并把控制服务的证书包写到 `cert_file`（root:<控制服务账号主组> 0640），到期前自动换新。控制服务在另一台机器时，把这个文件原样复制到那台机器的同一路径、同样属主与模式；证书换新后要重新复制，管理员用 `airctl cert channel revoke ctl --serial <当前序列号> --reason <原因>` 吊销并换发之后也要重新复制。

### 7.12 远程 CLI 只用双向 TLS（无 schema 变更）

两份配置的 `remote_cli` 都不再有 `trust` 与 `key_file`，认证只有双向 TLS（带着这两个字段启动会被拒绝）：主机代理配置 `"remote_cli":{"cert_file":"/etc/airctl/remote.pem"}`，控制服务配置 `"remote_cli":{"listen":"<地址:端口>","cert_file":"/etc/airctl/remote.pem","session_ttl_seconds":...}`，重启主机代理再重启控制服务；入口的证书包由主机代理生成。每台远端主机：`airctl cert remote-cli-cli request --key ~/.config/airctl/remote.key > req.csr`，把 req.csr 交给管理员；管理员 `airctl cert remote-cli-cli issue <名字> --csr req.csr --out remote.crt`，把 remote.crt（只含证书与 CA 证书，不含私钥）交回；远端以后用 `--remote <地址:端口> --remote-cert-key ~/.config/airctl/remote.key --remote-cert remote.crt`（或 `AIRCTL_REMOTE_CERT_KEY`/`AIRCTL_REMOTE_CERT`）。早先的共享内部通道密钥文件（`/etc/airctl/remote.key`、`link.key`）不再使用，可以删掉。

### 7.13 服务的运行时变体（S1）：重建两边的 `services` 表

服务契约的 `backend`、`run`、`exec`、`unit`、`credentials` 并进 `runtime` 变体（`{"kind":"systemd","systemd":{run, exec, unit, credentials}}`），nohup 后端删除，每个服务都要有 unit。airctl 不做迁移，升级前停掉控制服务和主机代理，按下面手工重建（root）：

1. 先处理没有 unit 的服务：旧版用 `--backend nohup` 或不带 `--unit` 登记的服务在新版不存在了。记下它们（`sqlite3 /aircreach/.system/state/ctl.db "SELECT name FROM services WHERE backend='nohup' OR json_extract(spec,'$.unit.name')='';"`），删掉（旧版 `airctl service delete NAME`），升级后用进程收养接管仍在跑的进程：`airctl service adopt --process PID --name NAME --kind K [--env VAR]…`（进程的工作目录须在服务目录内，先 `--dry-run` 看契约与交接说明，见 7.16）。
2. 控制服务的 `ctl.db`：
```sql
BEGIN;
CREATE TABLE services_new(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd')),
  spec TEXT NOT NULL,
  revision INTEGER NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
INSERT INTO services_new SELECT name, kind, origin, 'systemd',
  json_set(json_remove(spec, '$.backend', '$.run', '$.exec', '$.unit', '$.credentials'), '$.runtime',
    json_object('kind', 'systemd', 'systemd', json_object(
      'run', json(json_extract(spec, '$.run')), 'exec', json(json_extract(spec, '$.exec')),
      'unit', json(json_extract(spec, '$.unit')), 'credentials', json(json_extract(spec, '$.credentials'))))),
  revision, installed, artifact_digest, note, created_at, updated_at FROM services;
DROP TABLE services;
ALTER TABLE services_new RENAME TO services;
UPDATE services SET spec = json_set(spec, '$.desired.state', 'running') WHERE json_extract(spec, '$.desired.state') = '';
COMMIT;
```
3. 主机代理的 `airctl.db`：
```sql
BEGIN;
CREATE TABLE services_new(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd')),
  ref TEXT NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL,
  run_user TEXT NOT NULL DEFAULT '', run_group TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  monitor TEXT NOT NULL,
  dirs TEXT NOT NULL,
  updated_at INTEGER NOT NULL);
INSERT INTO services_new SELECT name, kind, origin, 'systemd', json_object('kind', 'systemd', 'systemd', json_object('unit', unit)),
  installed, revision, run_user, run_group, program, monitor, dirs, updated_at FROM services WHERE backend = 'systemd' AND unit != '';
DROP TABLE services;
ALTER TABLE services_new RENAME TO services;
COMMIT;
```
4. 启动主机代理和控制服务。契约摘要（`Digest`）的输入换了形状，旧的运行身份与沙箱批准全部失效：对每个有批准的服务重新 `airctl service run-as grant` / `sandbox grant`，再 `service install`。
5. 内部通道与 API 的变化（脚本要改）：生命周期意图从 `unit.start/stop/restart/enable/disable`（target 是 unit）换成 `service.start/stop/restart/reload/enable/disable`（target 是服务名）；`service list --all` 与 `state.units` 的 `all` 删除，改用 `service candidates`；`service create` 没有 `--backend`；`service register` 的 `--unit` 必填；`service adopt` 先 dry-run 再带 preview 提交（CLI 自动完成）；`service status` 的 `active_state/sub_state/file_state/n_restarts/backend/unit` 换成 `runtime/ref/phase/reason/native/capabilities`；`service logs` 返回 `{lines:[{at,text}], cursor, cut}`，带 `--cursor`/`--since` 翻页。

### 7.14 Docker 运行时（S2）：两边 `services` 表的 runtime 约束加 docker，监控范围去掉 containers

`services.runtime` 的 CHECK 改为 `IN ('systemd','docker')`；契约与登记里的 `monitor.containers` 删除（容器改为各自登记成 docker 服务）。airctl 不做迁移，升级前停掉控制服务和主机代理，按下面手工重建（root）：

1. 先记下用过 `--container` 的服务（`sqlite3 /aircreach/.system/state/ctl.db "SELECT name, json_extract(spec,'$.monitor.containers') FROM services WHERE json_array_length(json_extract(spec,'$.monitor.containers')) > 0;"`），升级后对每个容器 `airctl service register NAME --kind container --container C`。
2. 控制服务的 `ctl.db`（表结构与 7.13 相同，只改 CHECK）：
```sql
BEGIN;
CREATE TABLE services_new(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker')),
  spec TEXT NOT NULL,
  revision INTEGER NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  artifact_digest TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
INSERT INTO services_new SELECT name, kind, origin, runtime, json_remove(spec, '$.monitor.containers'),
  revision, installed, artifact_digest, note, created_at, updated_at FROM services;
DROP TABLE services;
ALTER TABLE services_new RENAME TO services;
COMMIT;
```
3. 主机代理的 `airctl.db`：
```sql
BEGIN;
CREATE TABLE services_new(
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(origin IN ('managed','adopted','registered')),
  runtime TEXT NOT NULL CHECK(runtime IN ('systemd','docker')),
  ref TEXT NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL,
  run_user TEXT NOT NULL DEFAULT '', run_group TEXT NOT NULL DEFAULT '',
  program TEXT NOT NULL DEFAULT '',
  monitor TEXT NOT NULL,
  dirs TEXT NOT NULL,
  updated_at INTEGER NOT NULL);
INSERT INTO services_new SELECT name, kind, origin, runtime, ref, installed, revision, run_user, run_group, program,
  json_remove(monitor, '$.containers'), dirs, updated_at FROM services;
DROP TABLE services;
ALTER TABLE services_new RENAME TO services;
COMMIT;
```
4. 主机代理配置可选新段 `"runtimes": {"docker": {"socket": "/var/run/docker.sock"}}`（缺省就是这个路径；只管 rootful Docker）。
5. 内部通道与 API 的变化（脚本要改）：`state.host` 不再带 `runtimes`，改读 `state.runtimes`（每次现探测）；新 op `runtime.list`、`runtime.start`、`runtime.docker.inventory`（CLI `airctl runtime list|start RUNTIME|docker inventory`）；`service create` 与 `service register` 的 `--container`（监控范围）删除，`service register --container C` 改为登记容器本身（与 `--unit` 二选一）；`native.docker.restart_policy` 叫 `restart`；角色 member 的预置模板加了 `runtime.list`（管理员会收到预置模板变化的提示）。


### 7.15 收养容器（S3）：容器契约加 `restart`，新内部通道操作 `state.object`

表结构不变。S2 登记的容器服务，契约 `runtime.docker` 里没有 `restart`（登记时读到的重启策略，reconcile 拿它比对）。airctl 不做迁移，升级后对每个容器服务手工重建：

1. 列出它们：`airctl service list --json` 里 `runtime=docker` 的服务；
2. 逐个 `airctl service delete NAME`（只忘记登记，容器不动），再 `airctl service register NAME --kind container --container C`，控制服务重新读 ID 与重启策略；
3. 要让 airctl 启停的容器改用收养：`airctl service adopt --container C --name NAME --kind K`（先给出契约与期望运行态，确认后提交），不需要先 `service create`。

内部通道与 API 的变化（脚本要改）：新的内部通道只读 `state.object`（参数 `ref`，读未登记对象的相位、原生状态与能力）；`service.adopt` 的 `source` 多了 `container`（`ref.kind=docker`，`ref.docker.name` 是容器名）；容器服务的 `service.start/stop/restart` 步骤的 `expect` 必须是登记的容器 ID；`state.service` 的结果多了 `replaced`。

### 7.16 进程收养（S4）：新意图 process.stop、新内部通道只读 state.process

表结构不变，无迁移。新东西：

- 内部通道只读 `state.process`；`state.candidates` 多了 `source=process` 的候选（`ref` 为空，`process` 带快照）；
- plan 意图 `process.stop`（只由 `service.adopt source=process` 发出）；主机代理回滚时以临时单元 `airctl-respawn-<服务>-<pid>.service` 拉起原进程——看到这种单元在跑，说明一次交接回滚了，原进程现在由它跑，确认后可 `systemctl stop` 它再重新收养；
- `service.adopt` 参数多了 `process`、`env`，结果多了 `process`、`unit`、`notes`；
- 仅登记的服务（以及未 install 的 managed 服务）在 `service status/list/show` 里的 `capabilities.ops` 现在一律 `ok=false`（原因写明），脚本若按 capabilities 判断能否启停，结果与真正调用一致了。


### 7.17 Kubernetes 运行时（S6）：两边 `services` 表的 runtime 约束加 kube

`services.runtime` 的 CHECK 改为 `IN ('systemd','docker','kube')`，表结构与数据都不变。airctl 不做迁移，升级前停掉控制服务和主机代理，按 7.14 第 2、3 步的 SQL 重建两边的 `services` 表（root），只把 CHECK 写成 `CHECK(runtime IN ('systemd','docker','kube'))`、INSERT 原样拷贝各列（不再 `json_remove`）。

1. 主机代理配置可选新段 `"runtimes": {"kube": {"kubeconfig": "/etc/rancher/k3s/k3s.yaml", "namespaces": ["default"], "allow_remote": false}}`：`kubeconfig` 缺省依次找 k3s、RKE2、k0s、MicroK8s、kubeadm 的位置；文件必须属 root 且组与其他人不可写；用 exec 凭据程序、tokenFile 或 basic auth 的 kubeconfig 不支持，要给 airctl 一份带 token 或客户端证书的；`namespaces` 空 = 除系统 namespace 外全部；指向非本机 API 要 `allow_remote` 且必须配置 `kubeconfig`。
2. 收养或登记工作负载：`airctl service adopt --workload NS/KIND/NAME --name N --kind K`（先给出契约，确认后提交）或 `airctl service register N --kind K --workload NS/KIND/NAME`；Argo CD 或其他 GitOps 工具管理的只能登记。
3. 内部通道与 API 的变化（脚本要改）：`RuntimeRef`/`RuntimeSpec`/`native` 多了 `kube`；`service.adopt` 的 `source` 多了 `workload`；候选多了 `source=workload` 与 `observed`；样本多了 `cpu_rate`（纳核，没有时为 -1，systemd 与 docker 一律 -1）；新扩展操作 `service.ext.kube.scale|pods|related|hpa|history|rollout.undo`；角色 member 的预置模板加了四个 kube 只读扩展（管理员会收到预置模板变化的提示）；漂移字段多了 `workload`、`workload.id`、`replicas`。


### 7.18 S6 后补齐（B-1）：两条审计链加 `target`，`reconcile_drift` 加运行相位

两条审计链的哈希都覆盖全部字段，新增 `target`（请求所针对的对象，如 `service:web`）后旧记录无法再按新字段校验，所以和 §7.1 一样：旧链归档、新链从 seq 1 重新开始。`reconcile_drift` 是上一轮对账的结果，可以直接删表重建，下一轮对账会重新填写（升级后第一轮会把现存漂移再通报一次）。airctl 不做迁移，按下面手工执行（root）：

1. 升级前确认没有未结束的请求：`airctl health` 的 `unfinished` 为 0；然后 `airctl audit exec flush`，把执行审计送进 journald。
2. 停控制服务和主机代理，备份两边数据库：`cp /aircreach/.system/state/ctl.db /root/migration/ctl.db.before-b1`，`cp /aircreach/.system/state/airctl.db /root/migration/airctl.db.before-b1`。
3. 导出两条旧链：
   - `sqlite3 -json /aircreach/.system/state/ctl.db 'SELECT * FROM audit ORDER BY seq' > /aircreach/backups/authz-audit-<日期>.json`
   - `sqlite3 -json /aircreach/.system/state/airctl.db 'SELECT * FROM exec_log ORDER BY seq' > /aircreach/backups/exec-log-<日期>.json`
4. 控制服务的 `ctl.db`：
```sql
BEGIN;
DROP TABLE audit;
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('intent','result')),
  request_id TEXT NOT NULL, user TEXT NOT NULL, via TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  exec_seq INTEGER NOT NULL DEFAULT 0,
  reason_code TEXT NOT NULL, roles TEXT NOT NULL, authz_revision INTEGER NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id, phase);
CREATE INDEX audit_target ON audit(target, seq);
DELETE FROM request_commits;
DROP TABLE reconcile_drift;
CREATE TABLE reconcile_drift(
  service TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  drift TEXT NOT NULL,
  since INTEGER NOT NULL, checked_at INTEGER NOT NULL,
  phase TEXT NOT NULL, phase_since INTEGER NOT NULL);
COMMIT;
```
   （`request_commits` 只记录还没写审计结果的本地写；第 1 步之后应当为空，这里清掉是保证它不指向旧链的请求。）
5. 主机代理的 `airctl.db`（journald 位置一并归零，否则新链的前若干条不会送进 journald）：
```sql
BEGIN;
DROP TABLE exec_log;
CREATE TABLE exec_log(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('intent','result')), uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, user TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX exec_log_request ON exec_log(request_id, phase);
CREATE INDEX exec_log_target ON exec_log(target, seq);
DELETE FROM meta WHERE key='exec_log.journald_seq';
COMMIT;
```
6. 两个库 `chmod 600`、属 root，先起主机代理再起控制服务；`airctl audit exec verify` 与 `airctl audit authz verify` 都应为 `chain intact`。旧链的 `exec_seq` 只在归档文件里对得上。
7. 证书 `kind`（叶子证书的密钥：`ecdsa-p256`、`rsa-2048`、`ed25519`……）读时从证书链算出，`certs` 表不变；会话的“全部吊销”（`identity.session.revoke_all`）也不改表。
8. 内部通道与 API 的变化（脚本要改）：
   - 审计记录多了 `target`，执行审计（`audit.exec.list`）多了 `delegate`、`via`；两个 list 的查询多了 `target`（精确）、`via`（渠道，`web` 也匹配 `web:<插件>`）、`request_id`；CLI `airctl audit authz|exec list` 多了 `--target`、`--via`、`--request-id`，表格多一列 TARGET。
   - 主机代理收到的计划（`plan.apply`）多了可选的 `target`（控制服务请求的对象），执行审计按它记录对象。
   - 网页错误信封 `error` 多了稳定的 `code`，`message` 不再以错误码开头；契约不一致改为新代码 `AIR-CONTRACT`（仍是 409），CLI 退出码 5。
   - `GET /api/contract` 带 `ETag`（指纹）与 `Cache-Control: no-cache`，`If-None-Match` 命中时 304；它的 `authz_revision` 固定为 0。
   - 新的 `GET /api/events`：合并事件流（与 `airctl events --follow` 相同）的 server-sent events。
   - `service.adopt` 的网页确认档改为 critical；新操作 `identity.session.revoke_all`（管理员，critical）；新事件 `service.phase_changed`。

### 7.19 命名产品化（N-1）：角色 member、审计 detail/reason_code、通知文本键、监控类别，删表重建相关表

N-1 统一了对外名字（操作、事件、通知主题、原因码、类别、入口、JSON 字段），没有兼容层：旧名字的请求一律是未知操作。凡是值或列名落在库里的表一律先归档、再删表按新 DDL 重建，不写迁移（不用 `ALTER TABLE … RENAME`，也不把旧行改写后搬进新表）。两条审计链的哈希覆盖改名的列（`user`→`account`，`reason`→`reason_code`+`detail`），和 §7.18 一样旧链归档、新链从 seq 1 开始。通知的标题和正文改为文本键（JSON `{key, args}`），旧通知无法转换，收件箱清空。事件流的来源改为 `agent`/`control`，事件名也改了，事件流清空（只影响 `events --follow` 的断点续传）。

1. 升级前确认没有未结束的请求：`airctl health` 的 `unfinished` 为 0；`airctl audit exec flush`。
2. 停控制服务和主机代理，备份两边数据库：`cp /aircreach/.system/state/ctl.db /root/migration/ctl.db.before-n1`，`cp /aircreach/.system/state/airctl.db /root/migration/airctl.db.before-n1`。
3. 归档要保留的数据（之后删表，旧内容只能从这些文件找回）：
   - `sqlite3 -json /aircreach/.system/state/ctl.db 'SELECT * FROM audit ORDER BY seq' > /aircreach/backups/authz-audit-<日期>.json`
   - `sqlite3 -json /aircreach/.system/state/airctl.db 'SELECT * FROM exec_log ORDER BY seq' > /aircreach/backups/exec-log-<日期>.json`
   - `for t in policy_roles policy_role_versions policy_assignments; do sqlite3 -json /aircreach/.system/state/ctl.db "SELECT * FROM $t" > /aircreach/backups/n1-$t-<日期>.json; done`
   - `chmod 600 /aircreach/backups/*-<日期>.json`
4. 控制服务的 `ctl.db`：授权三张表、旧的预置模板表、审计、通知、监控发现和事件流删表，按新 DDL 重建。内置角色 `admin`、`member`、`member` 的第 1 版和预置模板记录按全新安装时写入的内容补回；自定义角色和角色分配在第 6 步用命令按归档重建；`notify.toast_min_severity` 的旧值 `warn` 删除，回到默认值，需要时由本人或管理员重新设置：
```sql
PRAGMA foreign_keys=OFF;
BEGIN;
DROP TABLE policy_assignments;
DROP TABLE policy_role_versions;
DROP TABLE policy_roles;
DROP TABLE policy_factory;
CREATE TABLE policy_roles(name TEXT PRIMARY KEY, builtin INTEGER NOT NULL DEFAULT 0 CHECK(builtin IN (0,1)),
  note TEXT NOT NULL DEFAULT '', current_version INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  CHECK((name = 'admin') = (current_version IS NULL)));
CREATE TABLE policy_role_versions(
  role TEXT NOT NULL REFERENCES policy_roles(name) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK(version > 0),
  rules TEXT NOT NULL,
  digest TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('managed','edit','reset','rollback')),
  template_digest TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(role, version));
CREATE TRIGGER policy_role_versions_immutable BEFORE UPDATE ON policy_role_versions
  BEGIN SELECT RAISE(ABORT, 'role versions are immutable'); END;
CREATE TABLE policy_assignments(
  account TEXT NOT NULL REFERENCES identity_accounts(user) ON DELETE CASCADE,
  role TEXT NOT NULL REFERENCES policy_roles(name),
  PRIMARY KEY(account, role));
CREATE INDEX policy_assignments_role ON policy_assignments(role);
CREATE TRIGGER authz_role_created AFTER INSERT ON policy_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_role_deleted AFTER DELETE ON policy_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_version_published AFTER INSERT ON policy_role_versions
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_assigned AFTER INSERT ON policy_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_unassigned AFTER DELETE ON policy_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TABLE policy_template(role TEXT PRIMARY KEY CHECK(role='member'), digest TEXT NOT NULL, version INTEGER NOT NULL,
  added TEXT NOT NULL, dropped TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','dismissed','adopted')),
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0);
INSERT INTO policy_roles(name,builtin,note,current_version,created_by,created_at) VALUES('admin',1,'everything',NULL,'airctl',0);
INSERT INTO policy_roles(name,builtin,note,current_version,created_by,created_at) VALUES('member',1,'the default role: everyday reads',1,'airctl',0);
INSERT INTO policy_role_versions(role,version,rules,digest,source,template_digest,created_by,created_at) VALUES('member',1,'[{"ops":["cert.list","cert.show","gateway.site.list","gateway.status","group.list","host_user.list","host_user.show","reconcile.plan","reconcile.status","runtime.list","service.builtin.list","service.export","service.ext.docker.logs.export","service.ext.docker.top","service.ext.kube.history","service.ext.kube.hpa","service.ext.kube.pods","service.ext.kube.related","service.list","service.logs","service.show","service.stats","service.status","sshd.show","system.events","system.health","system.status"],"selector":{"names":[],"kinds":[],"plain_only":false}}]','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742','managed','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742','airctl',0);
INSERT INTO policy_template(role,digest,version,added,dropped,state,decided_by,decided_at) VALUES('member','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742',1,'[]','[]','adopted','airctl',0);
DROP TABLE audit;
CREATE TABLE audit(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('intent','result')),
  request_id TEXT NOT NULL, account TEXT NOT NULL, via TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  exec_seq INTEGER NOT NULL DEFAULT 0,
  reason_code TEXT NOT NULL, roles TEXT NOT NULL, authz_revision INTEGER NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_request ON audit(request_id, phase);
CREATE INDEX audit_target ON audit(target, seq);
DELETE FROM request_commits;
DROP TABLE notification_deliveries;
DROP TABLE notification_events;
DROP TABLE notification_reads;
DROP TABLE notifications;
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  topic TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','error')),
  subject TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, -- JSON {key, args}
  audience_kind TEXT NOT NULL CHECK(audience_kind IN ('admins','account','role')),
  audience TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX notifications_aud ON notifications(audience_kind, audience, id);
CREATE UNIQUE INDEX notifications_dedupe ON notifications(dedupe_key) WHERE dedupe_key <> '';
CREATE TABLE notification_events(event_key TEXT PRIMARY KEY,
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE);
CREATE TABLE notification_reads(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  account TEXT NOT NULL,
  read_at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, account));
CREATE TABLE notification_deliveries(
  notification_id INTEGER NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
  channel TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
  PRIMARY KEY(notification_id, channel));
DROP TABLE monitor_findings;
CREATE TABLE monitor_findings(
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,
  kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning')),
  declared INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX monitor_findings_open ON monitor_findings(key) WHERE resolved_at = 0;
DROP TABLE event_stream;
CREATE TABLE event_stream(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL CHECK(source IN ('agent','control')),
  source_seq INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL);
CREATE UNIQUE INDEX event_stream_agent ON event_stream(source_seq) WHERE source='agent';
DELETE FROM user_settings WHERE key='notify.toast_min_severity' AND value IN ('warn','"warn"');
DELETE FROM setting_policies WHERE key='notify.toast_min_severity' AND lock IN ('warn','"warn"');
COMMIT;
PRAGMA foreign_keys=ON;
PRAGMA foreign_key_check;
```
   `foreign_key_check` 必须没有输出。监控发现表重建为空，下一次扫描按新类别重新记录。
5. 主机代理的 `airctl.db`（执行审计删表重建，journald 位置归零；`fs_items` 删表重建为空，下一次扫描按新类别 `service`/`external` 重新登记）：
```sql
BEGIN;
DROP TABLE exec_log;
CREATE TABLE exec_log(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('intent','result')), uid INTEGER NOT NULL,
  pid INTEGER NOT NULL, account TEXT NOT NULL, op TEXT NOT NULL, target TEXT NOT NULL, request_sha256 TEXT NOT NULL,
  decision TEXT NOT NULL, rule TEXT NOT NULL, reason_code TEXT NOT NULL, detail TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT NOT NULL,
  op_id TEXT NOT NULL, request_id TEXT NOT NULL, delegate TEXT NOT NULL, via TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX exec_log_request ON exec_log(request_id, phase);
CREATE INDEX exec_log_target ON exec_log(target, seq);
DELETE FROM meta WHERE key='exec_log.journald_seq';
DROP TABLE fs_items;
CREATE TABLE fs_items(
  path TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL CHECK(category IN ('service','external','system','ignored')),
  service TEXT NOT NULL DEFAULT '',
  uid INTEGER NOT NULL, gid INTEGER NOT NULL, mode INTEGER NOT NULL, is_dir INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  gone_at INTEGER NOT NULL DEFAULT 0);
COMMIT;
```
6. 两个库 `chmod 600`、属 root，先起主机代理再起控制服务。检查：`airctl audit exec verify` 与 `airctl audit authz verify` 都是 `chain intact`。然后以 root 按第 3 步的归档重建授权（root 在本机套接字上总是管理员）：
   - 自定义角色：`n1-policy_roles-<日期>.json` 中 `builtin` 为 0 的每个角色，取 `n1-policy_role_versions-<日期>.json` 中 `version` 等于其 `current_version` 的那一行的 `rules`，按下表把旧操作名换成新名字后存成文件，`airctl access role create <名字> --note '<note>' --rules <文件>`。历史版本不保留，新角色从第 1 版开始。
   - 角色分配：`n1-policy_assignments-<日期>.json` 的每一行 `airctl identity account role add <account> <role>`，`role` 为 `user` 的写 `member`。管理员的 `admin` 分配也在其中，先补回。
   - 核对：`airctl access role list` 有 `admin`、`member` 和原有自定义角色，`airctl access role show <名字>` 的规则与归档逐条对应；`airctl access show <账号>` 抽查几个账号。

   | 旧操作名 | 新操作名 |
   |---|---|
   | `access.classes` | `state.classes` |
   | `access.describe` | `state.target` |
   | `cert.link.list` | `cert.channel.list` |
   | `cert.link.revoke` | `cert.channel.revoke` |
   | `cert.remote.issue` | `cert.remote_cli.issue` |
   | `cert.remote.list` | `cert.remote_cli.list` |
   | `cert.remote.revoke` | `cert.remote_cli.revoke` |
   | `group.add_member` | `group.member.add` |
   | `group.remove_member` | `group.member.remove` |
   | `policy.capabilities` | `access.capabilities` |
   | `policy.check` | `access.check` |
   | `policy.explain` | `access.explain` |
   | `policy.factory.dismiss` | `access.template.dismiss` |
   | `policy.factory.show` | `access.template.show` |
   | `policy.role.create` | `access.role.create` |
   | `policy.role.delete` | `access.role.delete` |
   | `policy.role.edit` | `access.role.edit` |
   | `policy.role.history` | `access.role.history` |
   | `policy.role.reset` | `access.role.reset` |
   | `policy.role.rollback` | `access.role.rollback` |
   | `policy.role.show` | `access.role.show` |
   | `policy.show` | `access.show` |
   | `service.run_as.approve` | `service.run_as.grant` |
   | `service.sandbox.approve` | `service.sandbox.grant` |
   | `service.set_desired` | `service.desired_state.set` |
   | `setting.policy.clear` | `setting.lock.clear` |
   | `setting.policy.set` | `setting.lock.set` |
   | `sshkey.cleanup` | `sshkey.prune` |
   | `system.ctl.rekey` | `system.control.rekey` |
   | `system.ctl.rekey.promote` | `system.control.rekey.promote` |
   | `system.ctl.restart` | `system.control.restart` |
   | `system.daemon.settings` | `system.agent.settings` |
   | `user.create` | `host_user.create` |
   | `user.delete` | `host_user.delete` |
   | `user.disable` | `host_user.disable` |
   | `user.enable` | `host_user.enable` |
   | `user.list` | `host_user.list` |
   | `user.show` | `host_user.show` |
   | `user.sudo.grant` | `host_user.sudo.grant` |
   | `user.sudo.revoke` | `host_user.sudo.revoke` |

7. 调用内部通道或 API 的脚本按当前契约（`internal/contract/contract.json`）与 `docs/spec/cli.md` 改写，旧名字不再被接受：
   - 操作、事件、通知主题、错误码、原因码以契约为准；授权类操作在 `access.*`，主机用户在 `host_user.*`，内部通道证书在 `cert.channel.*`，远程 CLI 证书在 `cert.remote_cli.*`，控制服务自身在 `system.control.*`。
   - 审计记录：`account`、`reason_code`（固定词，可本地化，`reason.<code>` 文本见契约 `messages`）、`detail`（英文细节）；规则编号 `role/<名字>@<版本>` 或 `builtin/<名字>`；入口 `cli`、`remote-cli`、`web`、`system`。
   - 站点与证书操作的审计 `target` 记具体对象：`site:<站点名>`、`cert:<证书名>`、`channel_cert:<链路>`、`remote_cli_cert:<远端名>`（列表类只记种类）。
   - 通知的 `title`/`body` 是 `{key, args}`，文本见契约 `messages`；严重级别 `info`/`warning`/`error`；事件流来源 `agent`/`control`。
   - 扩展参数可带 `max` 与 `from`（取值来源）：`service.ext.kube.scale` 的 `replicas` 为 1–1000，`service.ext.kube.rollout.undo` 的 `revision` 取自 `history` 结果的 `revisions[].revision`。

### 7.20 名字收尾（N-2）：通道、账号、授予、访问；结构变了的表删掉按新 DDL 重建，配置键改名

N-2 把还留在契约、API、文档里的旧名字统一了：内部通道证书的字段 `link`→`channel`、审计查询与 `access.explain` 的参数 `subject`→`account`、服务例外 `approvals`→`grants`、会话与账号表的 `user` 列→`account`、`policy_*` 表→`access_*`。没有兼容层：旧配置键、旧命令参数、旧环境变量一律被拒绝。库里结构变了的表（账号、会话、SSH 公钥记录、授权四张表、服务例外、个人设置）和 §7.19 一样先归档、再删表按新 DDL 重建，不写迁移（不用 `ALTER TABLE … RENAME`）；表里的内容在启动后用命令按归档重建。事件流同样删表重建（只影响 `events --follow` 的断点续传）。审计链的表结构不变，照 §7.19 的方式归档后原样保留。主机代理的 `airctl.db` 结构不变，不动（旧事件里的 `link` 键作为历史记录原样保留）。

1. 升级前确认没有未结束的请求：`airctl health` 的 `unfinished` 为 0；`airctl audit exec flush`。
2. 停控制服务和主机代理，备份两边数据库：`cp /aircreach/.system/state/ctl.db /root/migration/ctl.db.before-n2`，`cp /aircreach/.system/state/airctl.db /root/migration/airctl.db.before-n2`。
3. 归档要保留的数据（之后删表，旧内容只能从这些文件找回；账号表的归档含口令哈希和密封的 TOTP 种子，只留给 root）：
   - `sqlite3 -json /aircreach/.system/state/ctl.db 'SELECT * FROM audit ORDER BY seq' > /aircreach/backups/authz-audit-<日期>.json`
   - `sqlite3 -json /aircreach/.system/state/airctl.db 'SELECT * FROM exec_log ORDER BY seq' > /aircreach/backups/exec-log-<日期>.json`
   - `for t in identity_accounts sshkeys policy_roles policy_role_versions policy_assignments approvals user_settings; do sqlite3 -json /aircreach/.system/state/ctl.db "SELECT * FROM $t" > /aircreach/backups/n2-$t-<日期>.json; done`
   - `chmod 600 /aircreach/backups/*-<日期>.json`
4. 控制服务的 `ctl.db`：删表，按新 DDL 重建；内置角色 `admin`、`member`、`member` 的第 1 版和预置模板记录按全新安装时写入的内容补回；待定的预置模板通知（去重键以 `access.template.user:` 开头）随旧模板表一起删除：
```sql
PRAGMA foreign_keys=OFF;
BEGIN;
DROP TABLE identity_sessions;
DROP TABLE identity_accounts;
DROP TABLE sshkeys;
DROP TABLE policy_assignments;
DROP TABLE policy_role_versions;
DROP TABLE policy_roles;
DROP TABLE policy_template;
DROP TABLE approvals;
DROP TABLE user_settings;
DROP TABLE event_stream;
CREATE TABLE identity_accounts(account TEXT PRIMARY KEY,
  host_user TEXT, host_uid INTEGER UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  settings_revision INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  CHECK((host_user IS NULL) = (host_uid IS NULL)));
CREATE TABLE identity_sessions(token_sha256 TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, account TEXT NOT NULL,
  via TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX identity_sessions_account ON identity_sessions(account);
CREATE TABLE access_roles(name TEXT PRIMARY KEY, builtin INTEGER NOT NULL DEFAULT 0 CHECK(builtin IN (0,1)),
  note TEXT NOT NULL DEFAULT '', current_version INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  CHECK((name = 'admin') = (current_version IS NULL)));
CREATE TABLE access_role_versions(
  role TEXT NOT NULL REFERENCES access_roles(name) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK(version > 0),
  rules TEXT NOT NULL,
  digest TEXT NOT NULL,
  source TEXT NOT NULL CHECK(source IN ('managed','edit','reset','rollback')),
  template_digest TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(role, version));
CREATE TRIGGER access_role_versions_immutable BEFORE UPDATE ON access_role_versions
  BEGIN SELECT RAISE(ABORT, 'role versions are immutable'); END;
CREATE TABLE access_assignments(
  account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  role TEXT NOT NULL REFERENCES access_roles(name),
  PRIMARY KEY(account, role));
CREATE INDEX access_assignments_role ON access_assignments(role);
CREATE TRIGGER authz_role_created AFTER INSERT ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_role_deleted AFTER DELETE ON access_roles
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_version_published AFTER INSERT ON access_role_versions
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_assigned AFTER INSERT ON access_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_unassigned AFTER DELETE ON access_assignments
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_changed AFTER UPDATE ON identity_accounts
  WHEN OLD.disabled IS NOT NEW.disabled OR OLD.host_user IS NOT NEW.host_user
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TRIGGER authz_account_deleted AFTER DELETE ON identity_accounts
  BEGIN UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='authz_revision'; END;
CREATE TABLE service_grants(
  service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('run_as','sandbox')),
  spec_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  granted_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(service, kind));
CREATE TABLE sshkeys(host_user TEXT NOT NULL, fingerprint TEXT NOT NULL, name TEXT NOT NULL,
  public_key TEXT NOT NULL, status TEXT NOT NULL, added_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(host_user, fingerprint));
CREATE TABLE access_template(role TEXT PRIMARY KEY CHECK(role='member'), digest TEXT NOT NULL, version INTEGER NOT NULL,
  added TEXT NOT NULL, dropped TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','dismissed','adopted')),
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE account_settings(account TEXT NOT NULL REFERENCES identity_accounts(account) ON DELETE CASCADE,
  key TEXT NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(account, key));
CREATE TABLE event_stream(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL CHECK(source IN ('agent','control')),
  source_seq INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL);
CREATE UNIQUE INDEX event_stream_agent ON event_stream(source_seq) WHERE source='agent';
INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES('admin',1,'everything',NULL,'airctl',0);
INSERT INTO access_roles(name,builtin,note,current_version,created_by,created_at) VALUES('member',1,'the default role: everyday reads',1,'airctl',0);
INSERT INTO access_role_versions(role,version,rules,digest,source,template_digest,created_by,created_at) VALUES('member',1,'[{"ops":["cert.list","cert.show","gateway.site.list","gateway.status","group.list","host_user.list","host_user.show","reconcile.plan","reconcile.status","runtime.list","service.builtin.list","service.export","service.ext.docker.logs.export","service.ext.docker.top","service.ext.kube.history","service.ext.kube.hpa","service.ext.kube.pods","service.ext.kube.related","service.list","service.logs","service.show","service.stats","service.status","sshd.show","system.events","system.health","system.status"],"selector":{"names":[],"kinds":[],"plain_only":false}}]','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742','managed','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742','airctl',0);
INSERT INTO access_template(role,digest,version,added,dropped,state,decided_by,decided_at) VALUES('member','d940bf087fc41fa553a19556aeb2e1a9ce3c242d1e2a327746b9d5e33670d742',1,'[]','[]','adopted','airctl',0);
DELETE FROM notification_events WHERE notification_id IN (SELECT id FROM notifications WHERE dedupe_key LIKE 'access.template.user:%');
DELETE FROM notification_reads WHERE notification_id IN (SELECT id FROM notifications WHERE dedupe_key LIKE 'access.template.user:%');
DELETE FROM notification_deliveries WHERE notification_id IN (SELECT id FROM notifications WHERE dedupe_key LIKE 'access.template.user:%');
DELETE FROM notifications WHERE dedupe_key LIKE 'access.template.user:%';
COMMIT;
PRAGMA foreign_keys=ON;
PRAGMA foreign_key_check;
```
   `foreign_key_check` 必须没有输出。
5. 配置键直接改名，不留别名（带旧键启动会被严格解码拒绝）：
   - 主机代理 `/etc/airctl/config.json`：`web.link` → `web.channel`（内容不变：`{"mode":"unix"}` 或 `{"mode":"tcp","listen":"…","cert_file":"…"}`），`web.ctl_unit` → `web.control_unit`。
   - 控制服务 `/etc/airctl/ctl-service.json`：`daemon` → `agent`（内容不变）。
   - 证书文件名 `/etc/airctl/link.pem`、`<state>/linkca/` 目录和 `issued.json` 的内容不变，不需要动。
6. 远程 CLI 的调用方：命令行参数 `--link-cert`、`--link-cert-key` 改为 `--remote-cert`、`--remote-cert-key`，环境变量 `AIRCTL_LINK_CERT`、`AIRCTL_LINK_CERT_KEY` 改为 `AIRCTL_REMOTE_CERT`、`AIRCTL_REMOTE_CERT_KEY`；审计查询参数 `--subject` 改为 `--account`（`airctl audit authz list|exec list`、`airctl access explain`）。旧脚本和远程机器的环境文件要同步改。
7. 先起主机代理再起控制服务，以 root 按第 3 步的归档重建（root 在本机套接字上总是管理员；账号名一律沿用原名，审计、通知等按账号名记录的内容才能对上）：
   - 账号：`n2-identity_accounts-<日期>.json` 的每一行 `airctl identity account create <user> [--host <host_user>] [--note '<note>']`（旧表的账号列名是 `user`），`disabled` 为 1 的再 `airctl identity account disable <user>`。口令不能从归档恢复：需要网页登录的账号用 `airctl identity passwd <user>` 重新设置；绑定过 TOTP 的账号由本人 `airctl identity totp begin`/`confirm` 重新绑定。旧会话全部失效，所有人重新登录。
   - 自定义角色：`n2-policy_roles-<日期>.json` 中 `builtin` 为 0 的每个角色，取 `n2-policy_role_versions-<日期>.json` 中 `version` 等于其 `current_version` 的那一行的 `rules` 存成文件（N-2 没有改操作名，规则原样可用），`airctl access role create <名字> --note '<note>' --rules <文件>`。历史版本不保留，新角色从第 1 版开始。
   - 角色分配：`n2-policy_assignments-<日期>.json` 的每一行 `airctl identity account role add <account> <role>`，管理员的 `admin` 分配先补回。
   - 服务例外：`n2-approvals-<日期>.json` 的每一行，`kind` 为 `run_as` 的 `airctl service run-as grant <service> --reason '<reason>'`，为 `sandbox` 的 `airctl service sandbox grant <service> --reason '<reason>'`（参数见 `docs/spec/cli.md`）。补回之前，依赖例外的服务在调和时会报缺少授予。
   - SSH 公钥记录：`n2-sshkeys-<日期>.json` 中 `status` 为 `active` 的每一行 `airctl sshkey add <user> --name '<name>' --key '<public_key>'`（旧表的列 `user` 是主机用户）。
   - 个人设置：`n2-user_settings-<日期>.json` 只能由各账号登录后用 `airctl setting set <key> <value>` 自己恢复。
8. 核对：`airctl system config show` 的 `channels` 有内部通道的证书代数；`airctl cert channel list` 能列出 `ctl`；`airctl identity account list`、`airctl access role list` 与归档一致；`airctl access template show` 没有待定提示；`airctl identity session list`、`airctl sshkey list` 不报错；`airctl service show <名字>` 的 `grants` 与归档的例外一致。
