# 共享设计：清单、特权 helper、备份、观测、测试

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §5，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 5. 共享设计（两个模块的底座）

### 5.1 清单 schema 扩展（显式列出，全部带默认值，老记录能直接读）

清单版本**不升级**（仍为 `version: 1`；开发阶段不做兼容层，新字段一律带默认值，老记录缺失时按默认值读）。

**（a）顶层新增 `ssh` 段**（结构见 §3.2）：

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `ssh.users[]` | list | `[]` | 登录用户及密钥 |
| `ssh.users[].managed` | bool | `false` | 是否由 airctl 管理（全用户模型下恒为 `true`，见 §3.6） |
| `ssh.users[].login_allowed` | bool | `true` | 该用户是否可 SSH 登录（`ops: false`，其余 `true`） |
| `ssh.users[].policy` | string | `""` | 该用户的管理策略备注（见 §3.6 策略表） |
| `ssh.users[].keys[].status` | string | `"active"` | `active` / `disabled` / `revoked` |
| `ssh.users[].keys[].options` | string | `""` | authorized_keys 行的 options 前缀原文（Phase 5 加；airctl 不创建，只原样登记、原样渲染） |
| `ssh.users[].keys[].added_by` | string | `"external"` | `user-paste` / `airctl` / `external` |
| `ssh.sshd` | object | `{}` | 生效配置快照 + `config_hash` |
| `ssh.sshd.config_hash` | string | `""` | 生效配置的 sha256，供 drift 对照 |

**（b）`InstallRecord` 新增字段**：

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `unit_origin` | string | `""` | `managed` / `external` / `system`；空表示“未登记 unit”（与现有 `service_unit=""` 一致） |
| `unit_hash` | string | `""` | 托管 unit 渲染后的 sha256；外部 unit 留空 |
| `health` | object | `{}` | `{"type": "process"}`；`port` / `http` 将来扩展 |

**（c）已有的、不需要再加的字段**：`service_unit`（记 unit 名，外部 unit 也用它）、`restart`（`on-failure` / `always`，2026-12-10 已加）、`exec_start`、`working_directory`、`user`、`group`、`environment_paths`、`ports`、`paths`、`containers`、`status`、`note`。**不加** `ssh_private_key`、`api_key`、`token` 之类字段——这类东西永远不进清单。

### 5.2 特权 helper allowlist 扩展

在 `platform/privileged_ops.py` 的 `dispatch()` 里新增 action（每个 action 的 payload 字段固定、多一个少一个都拒绝；root 侧重新校验）。

**特权协议（Phase 8，显式 root）**：请求信封仍是 `{action, payload}`，但每个 payload 必须含 `root` 字段（字符串，调用方声明的根目录）。客户端唯一拼请求的地方是 `platform/privileges.py::request_privileged`，它总从 `Context.root` 取值写入 payload（调用方 payload 里即使已有 root 也一律被覆盖）；systemd 的内层请求由 `plugins/systemd.py::SystemdBackend._request` 同样带一份 `root`，`dispatch_as_root` 再校验一次。root 侧 `dispatch()` 在分发任何 action 之前调 `validate_privileged_root()`：缺失/非字符串/相对路径/含控制字符/本身或任一组件是符号链接/不是真实目录/与 helper 自身配置的根（生产上即 helper 读到的 `config.yaml` 的 root）不一致，一律在任何写操作之前拒绝；校验通过后把 `ctx.root` 换成校验过的 root，此后全部路径解析（`fs.ensure_dirs` / `fs.normalize_tree` 的目标、`ssh.authorized_keys` 与 `sshd.config` 的备份目录、`systemd` 的安装目标与收编备份目录）都以它为准。旧请求（不带 `root`）直接拒绝，不留兼容层、不静默默认。测试专用入口 `dispatch_in_process()` 与 `dispatch()` 是同一套分发与校验逻辑，只是不要求 euid==0，供单元测试用临时配置根调用（不走 sudo、不碰真实树）；它永不接 CLI，生产代码禁止调用（测试扫源码守住）。

| action | payload | 作用 |
|---|---|---|
| `ssh.read_keys` | `{user, root}` | 只读：读某用户的 `authorized_keys`，返回指纹列表（**不返回公钥全文以外的任何东西，不返回私钥**） |
| `ssh.authorized_keys` | `{user, keys: [公钥行], backup_name, root}` | 写：全量重写 `authorized_keys`（先备份、原子写、校验权限 0700/0600、校验指纹） |
| `sshd.config` | `{settings: {<设置>: <值字符串 \| null>}, backup_name, root}` | 写：把给定设置合并进 `sshd_config.d/99-airctl.conf`（null 表示删掉该项），`sshd -t` 校验，失败回滚并拒绝；通过后 reload 并 `sshd -T` 再校验生效值 |
| `sshd.reload` | `{root}` | 执行 `systemctl reload ssh`（不接受参数；reload 不是 restart） |
| `sshd.read_config` | `{root}` | 只读：读 `99-airctl.conf` 的存在性、全文与解析后的托管设置 |
| `sshd.test` | `{root}` | 只读：跑 `sshd -t` 和 `sshd -T`，返回校验结果与生效配置 |
| `systemd` | 已有 | 不变：`install/start/stop/restart/status/remove`，仍走 `dispatch_as_root`；只补 §4.4（a）的认证前置检查（在服务层做，不在 helper 里加新 action） |

- **不新增的 action**：不加 `ssh.write_private_key`、不加任意 shell、不加 `systemctl` 的通用透传。sshd 的 `restart` 不提供，只提供 `reload`。
- sudoers 不变：仍只有 `ops ALL=(root) NOPASSWD: /aircreach/.system/airctl/airctl _privileged` 这一条；新 action 不需要新 sudoers 规则。

### 5.3 备份 / 恢复

- **SSH 写操作**：备份 `authorized_keys` 旧文件 + 清单 `ssh` 段快照 → `/aircreach/backups/<日期>-ssh-<操作>/`；恢复 = 用备份文件全量重写 + 校验指纹 + `sshd -t`。
- **systemd 写操作**：沿用现有备份机制（`storage.backup_service`，`backups/` 下归档 + `airctl-metadata.json`），再加：安装 unit 时把渲染出的 unit 文本和 sha256 一起存进备份目录；`remove` 时先备份 unit 文件再删除。
- **恢复的原则**：恢复不自动重启服务、不自动重载 sshd；恢复完只校验状态，启动/重载由用户显式确认后做。

### 5.4 观测快照扩展（`observed.json`）

在现有快照（`version`、`services`、`drift`、`system_services`、`degraded`）基础上加两段，不改现有字段：

```json
{
  "ssh": {
    "users": [{"name": "ubuntu", "keys": 2, "fingerprints": ["SHA256:...", "SHA256:..."]}],
    "sshd": {"port": 22, "active": true, "config_hash": "..."},
    "drift": ["<ssh 相关的 drift kind>"]
  },
  "units": [
    {"unit": "airctl-cursor.service", "origin": "managed", "active_state": "inactive", "load_state": "not-found"},
    {"unit": "1panel-core.service", "origin": "external", "active_state": "active"},
    {"unit": "sshd.service", "origin": "system", "active_state": "active"}
  ]
}
```

- 快照里**不存公钥全文、不存 ExecStart 全文、不存 token**；只存指纹、unit 名、状态。
- `airctl status` 的输出顺序：服务对照 → SSH 对照 → unit 对照 → drift → 系统服务 → 降级说明。SSH / unit 各自有小节，不混进服务列表里。

### 5.5 测试策略

| 层 | 内容 | 备注 |
|---|---|---|
| 单元测试（`tests/`，不需 root） | 公钥格式校验、指纹计算、sshd 配置解析（`sshd -T` 文本的纯函数解析）、unit 渲染（`restart=always` / `on-failure` 两种）、drift diff 纯函数（新增的 7 个 drift kind）、`unit_origin` 三分类判定、唯一-key 保护逻辑 | 沿用现有模式：probe 解析是纯函数 + 薄执行层；fixture 用服务器实抓的 `sshd -T`、`systemctl show`、`systemctl list-unit-files` 输出 |
| 集成验证（服务器上，手动） | `airctl ssh list` 与 `ssh-keygen -l` 对照；改配置前 `sshd -t` 通过、改后 `sshd -T` 生效值对上；`airctl service install` 失败时 unit 文件恢复、清单不变；`Restart=always` + 认证失败时 `restart_loop` drift 能报出来 | 集成测试不自动跑 `sshd restart`、不删真实密钥；破坏性操作（revoke 唯一 key、remove unit）只在测试用户/测试 unit 上做 |
| 回归基线 | 现有 113 个单元测试（root 下）必须全过；ops 下已知的 2 个控制面 chown 测试失败是既有问题，不由本设计引入、也不由本设计修复 | 每次改动后跑 `python3 -m compileall -q airctl airctl_pkg tests` + `python3 -m unittest discover -s tests -v` |
| 特权边界隔离（Phase 8） | `dispatch_in_process`（测试专用入口，同一份 helper 代码、临时配置根、不走 sudo）：root 校验 12 例（缺失/非字符串/相对/控制字符/链接本体/链接组件/非目录/不存在/不一致/正确/尾斜杠与 `.` 形式/配置根本身是链接）；每个 action 的缺 root 与 root 不一致都在写前拒绝；`fs.ensure_dirs` / `fs.normalize_tree` 在临时根内真实写、且只写在临时根内；`ssh.authorized_keys` 与 `sshd.config` 的备份目录落在校验过的 root 下；systemd 安装目标与收编备份目录同样随校验过的 root；`request_privileged` 客户端带 root 且覆盖调用方拼入的 root；生产代码永不调用 `dispatch_in_process`（源码扫描测试守住）。全量跑前后对真实树做快照 diff（除部署文件本身与运行中服务的 sqlite shm/wal 外零差异） | `tests/test_phase8_privileged_root.py`（28 个测试）；`test_apply_with_passing_auth_check_reaches_install` 不再桩掉骨架创建，改走 in-process 特权传输，骨架真实建在临时 ctx 内 |

### 5.6 文档同步

- 本设计落地时，**同步更新**服务器上的 `ARCHITECTURE.md` 和 `README.md`：把“systemd 只接入 server”改成“server/agents（`supports_systemd`）”、把 fs_probe 的扫描范围补上 `agents`、把 unit 三分类和 SSH 模块写进去。**不另立第三份说法**；本文（`docs/ARCHITECTURE-ssh-systemd.md`）是设计过程文档，落地的权威描述仍在 `ARCHITECTURE.md` 里。
- `inventory/SERVER.md` 里关于 SSH（“仅密钥登录，用户 ubuntu，端口 22”）和 systemd（各服务的 unit 位置）的段落，在模块落地后按实测更新，不提前改。
