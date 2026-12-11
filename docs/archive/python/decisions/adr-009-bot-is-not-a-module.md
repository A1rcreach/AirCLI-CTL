# ADR-009：bot 不是模块——用户模块 + 用户组子模块，bot 是上层业务

> 日期：2026-12-11。来源：用户在用户组任务中的架构纠正（当时称 Phase 16，
> 后改号 Phase 17；原话见
> `history/phase-17-user-group.md` §1）。

## 决定

1. **没有 bot 模块。** Grok 与 Cue 是用户（Linux 用户 `grok` / `cue`）；
   bot 管理是用户模块的功能，bots 是用户组子模块的第一个组实例。
   不创建 `domain/bot.py`、`plugins/bot.py`、`services/bot*` 或任何
   低层 bot 模块。
2. **即使有 bot 专属的东西也不进底层。** L0（平台）/ L1（适配器、插件）/
   L2（领域核心）只放通用原语：用户创建/删除/禁启、用户组创建/成员管理、
   SSH 密钥生命周期。bot 概念只出现在 L3/L4 的薄 facade 里
   （`bot …` CLI 别名、`bot:<name>` purpose 文本、bots 组名、policy 文本），
   且 facade 只拼通用操作，不含任何 bot 逻辑。
3. **CLI 首选用户/组拼写**：`airctl user add --group bots --name grok`、
   `airctl user group …`、`airctl user list --group bots`。`bot …` 只作
   薄别名保留，审计上记成通用动作（`user.create` 等），不另立 bot 审计动作。

## 为什么

- bot 与普通登录用户的区别只是策略（无密码、无 sudo、无 docker、进 bots 组），
  不是类型；把策略写成模块会在底层造出一个永远只有一个实例的假抽象，
  以后每加一种用户（例如 CI 用户、备份用户）都要再造一个模块。
- 通用用户组机制可复用：任何用户都能分组，bots 只是第一个组；
  组本身不带权限、不带 sudo、不带 docker，权限仍来自各用户的记录。
- 低层零 bot 逻辑，意味着以后 bot 策略变了（例如收紧家目录权限、加
  `authorized_keys` 限制）只改 L3/L4 的 facade 与 policy 文本，
  不动 L0–L2。

## 守住的方法

- `tests/test_phase17_user_group.py` 里有源码扫描测试：无 `*bot*.py` 文件、
  无 `def/class …Bot…`、无 bot import、`services/user.py` 里无硬编码
  `"bots"` 调用；bot 别名测试用 fake UserService 录调用，证明别名只调
  通用方法。
- 保留组与 root 等价组（sudo / docker / adm）的拒绝在 L2（domain 校验）
  与 L1（root 侧白名单动作）各做一次，defense in depth。

## 后果

- Grok / Cue 的创建走通用命令（`airctl user add --name grok --group bots
  --generate-key --purpose bot:grok --yes`）；`airctl bot add` 只是同义词，
  验证别名用。
- 以后新增用户类型时：加 policy 文本 +（可选）加组，不加模块、不加层。
