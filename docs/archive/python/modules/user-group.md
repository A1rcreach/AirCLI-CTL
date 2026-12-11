# 用户与用户组模块

> Phase 17（2026-12-11）：用户模块的子模块。Grok / Cue 是用户，不是 bot
> 模块；bots 是用户组的一个实例，不是特殊类型。落地记录见
> `history/phase-17-user-group.md`，决定见
> `decisions/adr-009-bot-is-not-a-module.md`。

## 1. 管辖范围

| 管 | 不管（明确排除） |
|---|---|
| 通用登录用户的创建 / 删除 / 禁用 / 启用（`airctl user …`） | 用户密码（不设、不改、不存；新建用户一律 `passwd -l` 锁定） |
| 通用用户组的创建 / 删除 / 加成员 / 移成员（`airctl user group …`） | root 等价组（sudo / docker / adm）：不建、不加人（见 §5） |
| 用户与组的清单登记（`installs.json` 的 `ssh` 段与 `user_groups` 段） | 他人密钥的擅自改动（所有权边界，见 §6） |
| 密钥生成 staging 与取走后的清理（`ssh.generate_key` + `key-cleanup`） | 命令/目录级细粒度授权（不在本期做，不假装已做，见 §7） |
| `airctl bot …` 薄别名（L4，只拼通用操作） | bot 专属的 L0/L1/L2/L3 模块（不存在，见 ADR-009） |

## 2. 分层归属（L0–L4）

- **L2 领域层**（`domain/user.py`）：`validate_new_login_user`（新建登录用户
  规格纯函数）、`validate_group_name`、`UserGroupRecord`、
  `UserGroupsSection`、`RESERVED_USER_NAMES` / `RESERVED_GROUP_NAMES` /
  `LOGIN_SHELLS`。全部通用，不含 bot 概念。
- **L1 适配器**：`platform/manifest_store.py` 的 `load/save_user_groups_section`
  （清单顶层 `user_groups` 段，与 `ssh` 段平行）；`platform/users.py` 的
  特权客户端（`create_login_user` 等，只拼请求，不直接跑命令）；
  `platform/privileged_ops.py` 的 `user.*` / `group.*` 白名单动作与
  `ssh.generate_key`；`plugins/ssh.py` 的 `generate_keypair`（SSH 插件的
  通用能力，不是 bot 能力）。
- **L3 用例层**（`services/user.py`，UserService）：`create_user` /
  `delete_user` / `set_user_shell` / `create_group` / `delete_group` /
  `add_group_member` / `remove_group_member` / `list_users` / `show_user` /
  `rotate_user_key` / `cleanup_staged_key`。全部通用，方法签名里没有 bot。
- **L4 接口层**（`interfaces/cli.py`）：`user …` 通用命令；`bot …` 只是薄别名，
  每个 handler 几行，只调 UserService 的通用方法。

## 3. 数据模型

清单新增顶层段 `user_groups`（与 `services`、`ssh` 平行）：

```json
{
  "version": 1,
  "services": [ "..." ],
  "ssh": { "users": [ "..." ] },
  "user_groups": {
    "groups": [
      {
        "name": "bots",
        "members": ["cue", "grok"],
        "created_at": "2026-12-11T05:40:00+00:00",
        "note": "bot 用户组：Grok / Cue 等 bot 用户。"
      }
    ]
  }
}
```

- 组记录只含公开信息：组名、成员用户名、创建时间、备注。密钥、私钥、密码、
  token 不进组记录。
- 组成员关系双边同步：清单 `user_groups` + 真实 Linux 组（`groupadd` /
  `usermod -aG` / `gpasswd -d` / `groupdel`）。`show` 命令对照两者，不一致
  就明说。
- 用户记录复用 `ssh` 段的 `UserRecord`（`login_allowed` / `policy` / `keys`）：
  新建用户进 `ssh` 段，`login_allowed=true`，`policy` 由调用方给（bot 用户的
  policy 文本是数据值，不是模型字段）。

## 4. 用户创建：默认是什么

`useradd -m -s /bin/bash`，然后 `passwd -l` 锁密码；建完逐项验：

- uid ≥ 1000（系统用户不建）；
- 家目录恰好是 `/home/<name>`；
- shell 在 `/bin/bash` / `/usr/sbin/nologin` 白名单里；
- shadow 密码字段以 `!` 开头（已锁定，只允许密钥登录）；
- 附加组只有主组自己——**不加 sudo、不加 docker**（Phase 14 规则：默认不提权）。

保留用户（root / ubuntu / opc / ops）永不由 `user add` 创建、删除、改 shell。
新建用户的 shell 只接受上述两种；`disable` / `enable` 就是在这两者之间切换，
密钥原样保留在文件里，只是 shell 不让登录。

## 5. 用户组：通用机制，bots 只是第一个实例

- 组名与用户名同一条校验规则；保留组（root / sudo / docker / adm / ops /
  ubuntu / opc）永不创建、删除、加人——其中 sudo / docker / adm 是 root 等价组。
- `group.add_member` / `remove_member` 在 root 侧对 sudo / docker / root / adm
  再拒一次（defense in depth：即使组名绕过 domain 校验，也加不进去）。
- 删组只删空组；有成员时拒绝，先移出成员再删组。
- 组的权限来自成员各自的 `UserRecord`（`login_allowed` / `policy`），组本身
  不带权限、不带 sudo、不带 docker。

## 6. 密钥与所有权边界

- 密钥生命周期复用 SSH 插件的现有原语（`ssh_keys.add_key` / `set_key_status` /
  `rotate_key`，plan/confirm/最后-key 保护/回滚全套不变），不复制密钥逻辑。
- `ssh.authorized_keys` 的 root 侧 allowlist 通用化为：老三用户
  （ubuntu / root / opc）+ 清单 `ssh` 段里 `login_allowed` 的托管登录用户
  （例如新建的 grok / cue）。ops 仍拒绝（`login_allowed=false`）。
- 所有权边界不变：`delete_user` / `rotate` 在用户身上只要还有一把非 airctl
  创建的密钥（active/disabled），就拒绝——`userdel -r` 会删掉它的
  `authorized_keys`，airctl 不删别人的密钥。`bot remove` 是删账户，不是吊销
  密钥：账户都没了，最后-key 保护不适用（没什么可登录的了），这一点在
  `delete_user` 里明确写出，不静默绕过保护。
- `--generate-key` 现场生成一对 Ed25519：私钥只落在备份目录的 staging 文件
  （`0640 root:ops`，`user@aircreach` 注释），返回值里只有公钥行、指纹与路径，
  私钥原文永不进返回值、清单、审计、事件、文档。取走后用
  `user key-cleanup --name <name> --backup-name <name>` 删服务器副本
  （删前核对 `.pub` 注释是 `<name>@aircreach`，不删别人的 staging 密钥）。
- `rotate --generate-key`：先加新密钥并验证，再吊销旧密钥（复用
  `ssh_keys.rotate_key` 的事务补偿：吊销失败时把新密钥吊销掉，不留一半状态）。

## 7. 范围（scope）：执行了什么，没执行什么

- **已执行**：用户隔离——每个 bot 是独立的 Linux 用户，无密码、无 sudo、
  无 docker，只能进自己的家目录（Unix 权限：别的用户的家目录默认 0755
  可读、文件默认 0640/0600，见下）；`scope` 字段只记 `"home-only"`，不接受
  别的值。
- **没执行、不假装**：命令白名单、目录白名单、chroot、SELinux/AppArmor、
  `authorized_keys` 的 `command=` / `from=` 限制。bot 用户目前能跑
  `/bin/bash` 下的任何命令、能读系统上默认可读的文件（包括别人的家目录里
  权限放开的文件）。需要收紧时再立项，不在本期把 `"home-only"` 写成
  强制执行。
- **已知缺口**：新建用户的家目录是 `useradd -m` 的默认权限（0755），即别的
  用户能列出目录名、读到权限放开的文件；收紧家目录权限（例如 0700）是
  后续可选动作，本期不改默认值（改了会影响现有用户的默认行为判断）。

## 8. CLI 形状

```text
airctl user add --name <name> [--shell /bin/bash|/usr/sbin/nologin]
                [--group <已存在的组>] [--policy <文本>]
                [--pubkey <公钥行> | --generate-key] [--purpose <文本>] [--yes]
airctl user list [--group <组>]
airctl user show <name>
airctl user disable|enable <name> [--yes]
airctl user remove <name> [--yes]
airctl user rotate <name> [--old <指纹>] [--new <公钥行> | --generate-key]
                [--purpose <文本>] [--yes]
airctl user key-cleanup --name <name> --backup-name <备份名> [--yes]
airctl user group create --name <组> [--note <文本>] [--yes]
airctl user group list
airctl user group show <组>
airctl user group add-member --group <组> --user <用户> [--yes]
airctl user group remove-member --group <组> --user <用户> [--yes]
airctl user group delete --name <组> [--yes]

airctl bot add --name <name> [--pubkey <公钥行> | --generate-key] [--yes]
airctl bot list
airctl bot show <name>
airctl bot disable|enable <name> [--yes]
airctl bot remove <name> [--yes]
airctl bot rotate <name> [--old <指纹>] [--new <公钥行> | --generate-key] [--yes]
airctl bot key-cleanup --name <name> --backup-name <备份名> [--yes]
```

`bot …` 是 `user/group …` 的薄别名：`bot add` = 建 `bots` 组（没有就建）→
建用户（policy 为 bot 文本）→ 进 `bots` 组 → 挂第一把密钥（purpose
`bot:<name>`）；其余命令一一对应通用操作。审计上 `bot add` 记成
`user.create`（见 `audit/boundary.py`），不另立 bot 审计动作。

## 9. 测试

`tests/test_phase17_user_group.py`（53 个）：L2 校验与组模型、清单段
round-trip；L1 特权动作（argv 固定、无 shell、保留用户/组与 root 等价组
拒绝、私钥不进返回值、`_ssh_managed_home` 的清单 allowlist）；L3 通用用例
（建/删/禁/启、加/移成员、轮换、staging 清理、所有权边界、清单与统一日志
里无私钥）；L4 bot 别名只调通用方法（fake UserService 录调用）与审计接线；
源码扫描守住低层无 bot 标识（无 bot 文件/类/函数、L3 不硬编码 `bots` 组）。
