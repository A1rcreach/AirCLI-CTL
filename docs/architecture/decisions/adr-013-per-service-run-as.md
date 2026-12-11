# ADR-013：per-service 运行身份例外（komari-agent 改 ubuntu）

> 日期：2026-12-11（Phase 22）。状态：已决定、已落地。
> 背景：Komari 面板终端继承 agent 进程用户。agent 以 ops 跑
> （unit `airctl-komari-agent.service`，User=ops），终端就是
> ops：无 sudo、切不了用户、写不出 /aircreach 以外，基本不可用。
> Komari 没有任何配置项能指定终端用户（flags/config 已按上游
> 文档核对过：只有 endpoint/token/interval/过滤/disable-web-ssh
> 等），不改 Komari 代码的唯一办法是改 unit 的 `User=`。
> 而 airctl 的 install 守卫一直拒绝任何非管理用户/组的身份。

## 决定

加一个**显式的、按服务登记的**运行身份例外，不动默认规则：

- `ServiceSpec` 增加可选字段 `run_as: {user, group, reason,
  approved_by}`；没有例外的服务仍渲染为管理用户/组，install
  仍拒绝任何其他身份。
- 例外只对**登记了它的那个服务**生效，由 `airctl service
  set-run-as <name> --user <u> --group <g> --reason <原因>
  --yes` 授予（或 `--clear` 清除）；重渲染 unit + 重启服务，
  清单、审计、`airctl status` 里都看得见。
- 第一个实例：komari-agent 例外为 ubuntu/ubuntu（面板操作员
  账号），原因记在清单里。

## 规则

1. **默认规则不变。** 无例外的服务仍是 ops；install 守卫
   （`plugins/systemd.py::validate_run_as`）仍拒绝无例外
   的非 ops 身份。例外是白名单，不是放宽。
2. **例外身份不能是 root。** 用户/组必须真实存在（pwd/grp），
   UID/GID 均不能为 0；原因必填（1–500 字单行）；例外 user/
   group 必须与规格 user/group 逐字一致；管理用户/组身份
   不能带例外（带了就是配置错误，拒绝）。
3. **两道校验。** L3 的 set-run-as 验一遍（存在性、非 root、
   不重复、原因），特权侧 install 再验一遍（对着 JSON 过
   来的 spec，见 Phase 8 的“特权侧不信任调用方”）。
4. **秘密只活在 unit 里。** 渲染用的 spec（exec_start 是完整
   live argv，含 `-t` 等秘密参数）只进插件，永不进清单；
   清单用的 spec 的 exec_start 写为 live argv 的非秘密前缀
   （`exec_start_public_prefix`，按 `exec_start_has_secret`
   同一套旗标表从第一个秘密元素处截断）。补偿（重启/保存
   失败时恢复旧身份）必须用旧身份的**渲染 spec**（完整
   argv，只在内存里）重装——用清单前缀 spec 补偿会丢秘密
   参数，装出来的 unit 无法工作。
5. **沙箱不动。** `ProtectSystem=strict`、`ProtectHome=yes`、
   `ReadWritePaths=/aircreach`、`NoNewPrivileges=yes` 按原
   样渲染；只改运行身份，不改沙箱。
6. **可见、可审计。** 例外记进清单 `spec.run_as`（含原因与
   approved_by）；`airctl status` 与 `airctl list` 显示
   “运行身份：ubuntu（例外）”；授予/清除进审计
   （`service.run_as_set`，actor=ops，invoked_by=原始调用方）。
   `--yes` 缺失时拒绝（`ConfirmationError`，CLI 打印
   “操作未获确认”+“请确认后用 --yes 重新执行”），因为重
   渲染会重启服务、MainPID 会变。
7. **不碰别的。** 不改 Komari 代码，不动 PAM、sudoers、SSH
   配置，不新建用户、不授 sudo，不动其他服务。

## 权衡（如实说）

- agent 进程本身现在以 ubuntu 跑（身份从 ops 放宽到 ubuntu）；
  面板终端经 ubuntu 的免密 sudo 等价于 root，唯一的门是
  Authelia OIDC 面板访问。这是用户批准的 A 方案的固有代价，
  不是实现引入的：终端要能切用户，就必须给它一个能 sudo
  的身份。
- 缓解：例外只 allowlist 到 komari-agent 一个服务；其他服务
  仍是 ops；例外可见、可审计、可清除（`--clear` 恢复 ops）；
  沙箱（第 5 条）未变；agent 的 MOTD 写 /etc 仍被
  ProtectSystem 挡（日志里只有一条 warn，不影响上报）。
- 如果以后面板访问控制收紧或 ubuntu 的 sudo 变化，这个例
  外应重评——清除它只需一条命令，不动别的。
