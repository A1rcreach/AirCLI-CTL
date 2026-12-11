# Phase 17 落地记录：用户与用户组（bot 管理）

> 日期：2026-12-11。任务：给 airctl 加 bot 账号/密钥管理，然后用它创建
> Grok 与 Cue。用户原话：`Grok 和 Cue 你要不先把这个管理功能给到 airctl？
> 再通过 ctl 操作？`
>
> **命名说明**：同期另一路在同一树里做了 Phase 16 P1 精修（R-06–R-12，
> `tests/test_phase16_p1.py`），本期原称 Phase 16，与 P1 撞号。
> 2026-12-11 改号决议（parent 裁决，用户信任授权）：P1 保留 Phase 16
> （先到、且由 Phase 15 改号而来），本期改为 **Phase 17**（用户与用户组）。
> 理由：按时间顺序 + P1 是精修批、用户组是新功能。测试文件
> `tests/test_phase17_user_group.py`（53 个，实测数；旧文 52 有误）。

## 1. 架构纠正（用户原话，2026-12-11 00:24 EST）

> `不是 bot 的模块啊，他是用户模块以及他的子模块用户组，而且就算专门弄了一个
> 也不该放到这个底层，应该使用通用层构建上层业务才对`

原始任务单写的是 "bot 模块"；用户纠正后：

1. **没有 bot 模块。** Grok / Cue 是用户；bot 管理是用户模块 + 子模块
   用户组（bots 组只是第一个组实例）。
2. 即使有 bot 专属的东西也不进底层（L0 / L1 / L2），只做上层业务：通用
   用户原语 + 通用用户组原语（L2 领域、L3 编排）做实事；bot 概念只是
   L3/L4 的薄 facade。
3. CLI 首选用户/组拼写（`airctl user add --group bots --name grok`、
   `airctl user group …`、`airctl user list --group bots`）；`bot` 拼写
   保留为调通用 L3 操作的 L4 薄别名，L1/L2 零 bot 逻辑。
4. 测试文件改名 `test_phase17_user_group.py`（测通用用户组子模块，
   不是 bot 模块）。

决定全文见 `decisions/adr-009-bot-is-not-a-module.md`。

## 2. 改了什么

| 层 | 文件 | 内容 |
|---|---|---|
| L2 | `airctl_pkg/domain/user.py` | `RESERVED_USER_NAMES` / `RESERVED_GROUP_NAMES` / `LOGIN_SHELLS`；`validate_new_login_user`（家目录只能是 `/home/<name>`）；`validate_group_name`；`UserGroupRecord` / `UserGroupsSection` |
| L1 | `airctl_pkg/platform/manifest_store.py` | `load/save_user_groups_section`（顶层 `user_groups` 段，与 `ssh` 段平行，同写锁） |
| L1 | `airctl_pkg/platform/privileged_ops.py` | `_ssh_managed_home` 通用化（老三用户 + 清单 `ssh` 段里 `login_allowed` 的托管登录用户；ops 仍拒绝）；白名单动作 `user.create/delete/set_shell`、`group.create/delete/add_member/remove_member`、`ssh.generate_key` |
| L1 | `airctl_pkg/platform/users.py` | 特权客户端 `create_login_user` / `delete_login_user` / `set_login_shell` / `create_group` / `delete_group` / `add_group_member` / `remove_group_member` |
| L1 | `airctl_pkg/plugins/ssh.py` | `SshAuthPlugin.generate_keypair`（通用能力，调 `ssh.generate_key`） |
| L3 | `airctl_pkg/services/user.py` | `UserService`：`create_user` / `delete_user` / `set_user_shell` / `create_group` / `delete_group` / `add_group_member` / `remove_group_member` / `list_groups` / `show_group` / `list_users` / `show_user` / `rotate_user_key` / `cleanup_staged_key` / `generate_keypair` |
| L4 | `airctl_pkg/audit/boundary.py` | `AUDITED_COMMANDS` 增加 user/bot 条目；`_command_path` 支持 `user`（含 `group` 子命令）与 `bot` |
| L4 | `airctl_pkg/interfaces/cli.py` | `user …` 命令树 + `bot …` 薄别名树（parser 与 handlers） |
| 测试 | `tests/test_phase17_user_group.py` | 53 个（见 `modules/user-group.md` §9） |

## 3. 部署与验证

（部署后填：逐文件 scp + sudo cp 的 md5、服务器 root 全量测试数、
`airctl user group create --name bots`、`airctl user add --name grok/cue
--group bots --generate-key`、SSH 登录探针、`health` 与 `audit-log verify`
的结果。私钥只记路径与公钥指纹，永不记内容。）
