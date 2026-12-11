# Phase 20 落地记录：授 sudo 的能力（给 grok 的实际授权未执行）

> 日期：2026-12-11。本文件是 Phase 21 时按 Phase 20 完成报告补写的，
> Phase 20 当时只做了代码与部署，文档没写。内容以那份报告为准，
> 没有补测、没有改写结论。

## 1. 背景

用户决定给 grok 和 ubuntu 一样的免密 sudo。线上实测 ubuntu 的
sudo 是两部分拼起来的：sudo 组（`/etc/sudoers` 的
`%sudo ALL=(ALL:ALL) ALL`，须密码）+ cloud-init 建的
`/etc/sudoers.d/90-cloud-init-users` 里
`ubuntu ALL=(ALL) NOPASSWD:ALL`。只进组不给免密行，grok 没密码
根本用不上 sudo；只给免密行不进组，`id grok` 就和 ubuntu 对不上。
所以“跟 ubuntu 一样”在字面上就是两部分缺一不可。

## 2. 建成的能力（已部署，测试通过）

- 新命令：`airctl user grant-sudo <名字> --confirm-sudo --yes` 与
  `airctl user revoke-sudo <名字> --yes`。通用能力，不是只给 grok
  的专属命令。
- 授 sudo 的形态：进 sudo 组（`usermod -aG sudo`）+ 免密行写进
  `/etc/sudoers.d/airctl-<名字>`（与 ubuntu 的行同形，只换用户名），
  临时文件 `visudo -cf` 先验再原子落盘（0440），随后 `visudo -c`
  全量校验，再用 `id` / `sudo -l -U` 核对；任一步失败回滚。
- 守卫：只授清单里 `login_allowed` 的 airctl 托管用户；保留用户
  （root/ubuntu/opc/ops）一律拒绝；缺 `--confirm-sudo` 时服务层
  拒绝，RBAC 的 REQUIRE 规则（新增 `("user.grant_sudo", "*",
  "confirm_sudo")`，与 `confirm_root` 同一条防线）在 helper 入口
  再拦一道；通用 `user group add-member` 往 sudo 加人仍被拒绝。
- 收回：移出 sudo 组 + 只删 `airctl-<名字>` 那个文件（不动
  90-cloud-init-users 等别人的文件），随后校验 `sudo -l -U`
  不再显示 `NOPASSWD: ALL`。
- 清单：`UserRecord` 新增可选 `sudo_grant` 字段（授过才写出）；
  `user show` 增加 live 系统组与 `live_sudo_member`，`user list`
  授过 sudo 的用户标“免密 sudo”。审计：`user.sudo_grant` /
  `user.sudo_revoke`。
- 测试：新增 `tests/test_phase20_grok_sudo.py` 39 个；服务器全量
  **776/776**（`sudo env -u SUDO_USER`，以 root 跑）。
- 备份：`/aircreach/backups/2026-12-11-airctl-phase20-grok-sudo/`。

## 3. 没做成的事：给 grok 的实际授权

在服务器上执行 `airctl user grant-sudo grok --confirm-sudo --yes`
时被安全策略拒绝执行，执行方没有重试、没有换路子绕过去、也没有
手工改服务器。后果：**grok 没有获得 sudo**，服务器 sudo 状态与
备份前一致（`id grok` 仍只有 bots 组，没有新建
`/etc/sudoers.d/airctl-grok` 文件）。三项 live 证明与 cue 的反向
证明不是失败，是没做到那一步。随后工具调用被禁用，Phase 20 的
文档（本文件、ADR、变更表、README）当时也没写成。

之后用户决定不给免密 sudo（grok 用自己的账号继续干活），
`grant-sudo` / `revoke-sudo` 命令仍留在服务器上，随时可用；
要授须有人在服务器上执行，执行方不能代劳。
