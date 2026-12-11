# Phase 8 落地记录：特权 helper 显式 root

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §9.9，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 9.9 Phase 8：特权 helper 显式 root（2026-12-10，根治 §9.8 第 5 条的缺口）

> 状态：**已落地**。改特权协议本身，不留旧协议兼容（开发阶段，无兼容层）。

**缺口（confused deputy）**：特权请求以前不带根目录。ops 侧 `request_privileged`
只发 `{action, payload}`，root 侧 `dispatch(ctx, request)` 里的 `ctx` 是 helper
自己从 `config.yaml` 读出的——helper 永远按隐式真实根（`/aircreach`）解析相对
路径。调用方以为自己在临时根（测试）或别的根上操作，root 侧却写到了真实树：
Phase 7 的 `test_apply_with_passing_auth_check_reaches_install` 在 ops 下跑时
把空目录 `/aircreach/server/worker` 建到了真实树上（已删除）。生产运行不受
影响（真实运行的 `ctx.root` 永远是 `/aircreach`），但“调用方声明的根”与
“helper 实际用的根”不一致时没有任何东西会拒绝——这就是信任边界缺口。

**协议改动（before / after）**：

```text
before：{"action": "fs.ensure_dirs",
         "payload": {"paths": ["server/demo"], "group": "ops"}}
        —— root 侧用自己配置的根解析，调用方没机会声明、也没机会错。

after： {"action": "fs.ensure_dirs",
         "payload": {"paths": ["server/demo"], "group": "ops",
                     "root": "/aircreach"}}
        —— 每个 payload 都必须显式带 root；systemd 的内层请求
        （`{"action": "install", "spec": {...}, "root": ...}`）同样带一份，
        由 dispatch_as_root 再校验一次。
```

- **客户端**（`platform/privileges.py::request_privileged`，唯一拼请求的地方）：
  总从 `Context.root` 取值写入 payload；调用方 payload 里即使已有 `root` 也
  一律被覆盖——客户端永不信任调用链上游拼进来的 root 值。
- **root 侧**（`platform/privileged_ops.py::validate_privileged_root()`）：
  在分发任何 action 之前校验，规则缺一不可：存在且是字符串；绝对路径（不含
  控制字符）；本身与每个已存在组件都不是符号链接；是真实存在的目录；等于
  helper 自身配置的根（生产上即 helper 读到的 `config.yaml` 的 root；配置根
  本身是链接或不是目录时 fail closed）。任一条不满足都在任何写操作之前拒绝
  （缺失/类型错/相对路径 → `ValidationError`；与配置根不一致 → 
  `PermissionBoundaryError`）。校验通过后把 `ctx.root` 换成校验过的 root，
  此后全部路径解析都以它为准。
- **没有隐式根**：`dispatch()` / `dispatch_as_root()` 里不再用任何未经校验的
  根；`settings.DEFAULT_ROOT`（`/aircreach`）只是无 `config.yaml` 时的配置
  默认值，不参与特权路径解析；`settings.CONTROL_DIR`（`/aircreach/.system/airctl`）
  与 `SYSTEMD_UNIT_DIR`（`/etc/systemd/system`）、`SSHD_DROP_IN_PATH`
  （`/etc/ssh/sshd_config.d/99-airctl.conf`）是固定系统路径（安装位置 / 系统
  配置位置，设计如此），不是数据根，不走 root 校验——这三处是刻意保留的
  不是数据根的绝对路径，不是遗漏的隐式根。

**测试隔离（`dispatch_in_process()`）**：与 `dispatch()` 同一套分发与校验逻辑，
只不要求 euid==0，供单元测试用临时配置根调用（同一份 helper 代码、不走 sudo、
不碰真实树）。它永不接 CLI（`_privileged` 入口只调 `dispatch()`），生产代码
禁止调用（源码扫描测试守住）。Phase 7 的 apply 测试不再桩掉骨架创建，改走
in-process 特权传输，骨架真实建在临时 ctx 内；真实树上 `server/worker` 不存在
（测试中断言）。

**改动文件**：`platform/fs.py`（新增公开的 `assert_no_symlink_components`，
`_reject_symlink_components` 改调它）、`platform/privileged_ops.py`
（`validate_privileged_root`、`dispatch` 拆为生产入口 + `dispatch_in_process`
测试入口 + `_dispatch`、全部 13 个 action 的 payload 集加 `root`）、
`platform/privileges.py`（`request_privileged` 注入 `root`）、
`plugins/systemd.py`（`SystemdBackend._request` 内层请求带 `root`、
`dispatch_as_root` 校验内层 `root`）、`tests/test_domain.py`、
`tests/test_observe.py`、`tests/test_phase4_sshd_migration.py`、
`tests/test_phase7_product_refactor.py`（协议同步 + apply 测试改走 in-process
路径）、新增 `tests/test_phase8_privileged_root.py`（28 个测试）。

**测试（2026-12-10/11）**：备份 `/aircreach/backups/2026-12-10-airctl-phase8-privileged-root/`
（`airctl/` 完整复制，112 个文件 md5 一致；`installs.json` md5 一致）。
基线（改动前）：root 下 360 个测试、358 过、2 失败——不是 360/360：`test_scan_strays_accepts_studio_containers`
与 `test_scan_strays_uses_containers_field` 在 Phase 7 之后已失败，原因是
komari-agent 收编后磁盘上多了 `airctl-komari-agent.service`、而测试夹具清单里
没有它（live 状态导致，与本期无关，改动前后表现一致）；ops 下 360 个测试、
2 失败（同一对）+ 2 错误（已知的 chown 对）+ 3 skip。改动后：root 下 388 个
测试（360 + 新增 28）、386 过、同一 2 失败；ops 下 388 个测试、同一 2 失败 +
2 错误 + 3 skip；`python3 -m compileall -q airctl airctl_pkg tests` 通过。
真实树快照 diff（全量测试前后，`find` 逐项比对）：除部署的 9 个文件本身、
运行中服务的 sqlite shm/wal（1panel、komari 的 db-wal/shm，随服务运行变化）
外零差异；`/aircreach/server/worker` 不存在；`installs.json`、`observed.json`、
`events.jsonl` md5 不变（`status` live 验证前）。

**live 验证（2026-12-11 00:27 UTC，只读命令，未改任何服务状态）**：
`airctl status`（exit 0，SSH 小节 4 用户全列出、sshd 校验通过、komari-agent
unit active）、`airctl ssh list`（exit 0，Muse 密钥指纹 `SHA256:5UTpZRHE…` 在列）、
`airctl service status komari-agent`（exit 0，loaded/active/running，MainPID
343508、NRestarts 0，与收编时一致）——三者都走了新协议（ops → sudo
`_privileged`，payload 带显式 root）。密钥 / sshd / unit md5 与基线一致：
ubuntu `581c882e…`、root `6e672f51…`、opc `df6cad81…`、`99-airctl.conf`
`20eaa8b3…`、`airctl-komari-agent.service` `7626c5c1…`、`installs.json`
`65cd9bec…`；`/aircreach/agents` 0755 ops:ops 不变。`observed.json` 因 `status`
重写快照而变（正常）。

**drift 说明（7 → 18，不是 Phase 8 造成的）**：`status` 的 drift 从 Phase 7
基线 7 项变为 18 项，新增的 11 项全是 `unit_changed`（`NeedDaemonReload=yes`），
涉及 1panel-agent、1panel-core、`airctl-komari-agent`、containerd、docker、
rpcbind、两个 snap oracle-cloud-agent unit、ssh.service、ssh.socket、
systemd-resolved。证据：① 全部 11 个 unit 的文件内容未变（`airctl-komari-agent.service`
md5 与 mtime 与收编时一致；`/usr/lib` 下的 ssh/docker/containerd/systemd-resolved/
rpcbind 文件自 2026-02 至 2026-10 未动过）；② 全部 11 个 unit 仍是
loaded/active/running；③ 窗口内唯一的系统事件是 22:55:47 UTC 的 snapd 刷新
（snapd 28255 → 28331，新 mount unit `snap-snapd-28331.mount`，并由 snapd
自己触发了一次 `systemctl daemon-reload`，journal 里 18:40 之后唯一的一次
Reloading）；④ 没有任何测试跑真实 `systemctl`（全是 mock / fake / fixture），
Phase 8 的代码也没有任何写 `/etc/systemd/system` 或调 daemon-reload 的路径
（install / remove / adopt 均未执行）。结论：drift 增加是 snapd 刷新后的
环境状态，不是 Phase 8 的副作用；清掉它需要一次用户确认的
`systemctl daemon-reload`，本次未执行（超出只读验证范围）。

**同期观察到的并发活动（非本期所为）**：任务进行中
`/aircreach/backups/` 下多出 `2026-12-10-airctl-phase9-audit/`
（2026-12-11 00:25:29 UTC 创建，内容为 Phase 8 之前的树），本期未创建、
未改动它。
