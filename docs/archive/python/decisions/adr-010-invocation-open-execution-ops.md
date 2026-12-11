# ADR-010：调用开放、内部执行默认 ops（Phase 18）

> 日期：2026-12-11。状态：已决定（用户原话，2026-12-11 01:10 EST）。
> 落地：`docs/architecture/history/phase-18-ops-execution.md`；
> 模块设计：`docs/architecture/modules/ops-execution.md`。

## 背景

Phase 17（用户组）完成后卡住了：CLI 正常以 ubuntu 跑，`airctl ssh list`
调特权 helper 时 `SUDO_USER=ubuntu`，P1 的 RBAC（ALLOW 只有 `system` /
`ops`）正确地拒绝了。Phase 17 的执行方曾想把 ubuntu 加进 ALLOW_RULES，
那次编辑被安全策略拒绝——方向本身也是错的。

用户原话：

> `正常设计是谁都能吊起 ctl，但是默认内部执行的一定是 ops，懂我意思吗？
> 除非内部特权通道`

## 决定

1. **调用开放**：任何本地用户都能吊起 `airctl`。不设调用白名单。
2. **内部执行默认 ops**：调用进来后，CLI 在分发前把身份切换到管理用户
   ops——清单读写、审计写、特权 helper 调用都以 ops 身份发生。
3. **例外只有内部特权通道**：`_privileged` helper 本身（以 root 跑，
   唯一的 root 写入口），以及必须以 root 跑的 `init` / `uninstall` 与
   提权上下文命令（`system` / `env` add/install、apt install）。
4. **RBAC 不变**：`domain/rbac.py` 的 ALLOW_RULES 仍只有 `system` 与
   `ops`。那是特权边界上的正确 enforcement；修的是调用身份，让 helper
   看到的 actor 变成 ops，而不是放宽规则。
5. **审计分两层**：actor = 内部执行者（ops），invoked_by = 原始调用方
   （仅注释，取自 `SUDO_USER` / 当前用户，环境变量可伪造，永不参与
   任何权限判断）。

## 后果

- 正面：ubuntu / grok / cue / 以后任何用户都能直接跑 `airctl`，不用
  `sudo -u ops` 包一层；Grok / Cue 的创建（Phase 17 未完成的部分）
  可以直接以 ubuntu 身份走 ctl 完成。
- 风险（写明，不是漏洞）：任何能登录本机的用户都能以 ops 身份执行
  airctl 的全部命令。ops 的能力边界是 airctl 自身的检查 + 特权
  helper 的 RBAC 与 action allowlist；没有直接 root、没有 shell、
  没有 docker 组。登录本身仍由 SSH / 系统认证守门。
- 为让“任何人都能调 `sudo -u ops airctl`”真实成立，`init` 在
  `/etc/sudoers.d/airctl` 里加一行：`ALL ALL=(ops) NOPASSWD:
  /aircreach/.system/airctl/airctl`（只放行固定入口、只以 ops 身份）。
  该规则由 `init` 安装/修复，不靠手工改 `/etc`。
- 身份切换只发生在真实 CLI 入口（`main(argv=None)`）；编程式
  `main(argv)` 调用不切换，调用方自负身份责任（单进程测试套件
  以 root 跑，进程内降级会永久改变测试进程的身份）。
- 切换失败（入口缺失、管理用户未初始化）是分发前失败，与 argparse
  用法错误同类，不进审计；重执行的父进程不写审计记录（子进程自己记），
  `command_span` 遇到 SystemExit 不记。
