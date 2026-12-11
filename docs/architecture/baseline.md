# 现状基线（2026-12-10 实测）

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §2，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 2. 现状基线（2026-12-10 实测，本文的出发点）

### 2.1 SSH 现状

| 项目 | 实测值 |
|---|---|
| 端口 | 22（`sshd -T`：`port 22`） |
| 密码登录 | 关闭：`PasswordAuthentication no`，`KbdInteractiveAuthentication no` |
| 公钥登录 | 开启：`PubkeyAuthentication yes` |
| root 登录 | `PermitRootLogin without-password` —— 即 root 只能用密钥登录，不能用密码（**不是**禁止 root 登录；见 §7 开放问题 Q1） |
| 严格模式 | `StrictModes yes`（`.ssh` 0700、`authorized_keys` 0600 才被接受） |
| `sshd_config` 本体 | 只有 `Include /etc/ssh/sshd_config.d/*.conf`、`KbdInteractiveAuthentication no`、`UsePAM yes`、`X11Forwarding yes` 等少量显式项；其余为 OpenSSH 默认值 |
| `sshd_config.d/` | 仅 `60-cloudimg-settings.conf`，内容只有 `PasswordAuthentication no` |
| 登录用户 | `ubuntu`（uid 1001，`/home/ubuntu`，在 `ops` 组里，有免密 sudo）；`opc`（uid 1000，Oracle 云镜像默认用户，`/home/opc/.ssh/authorized_keys` 存在，遗留用户：密钥登记在清单里，origin=external，不清理、不禁用，等用户决定，见 §3.6 / Q8）；`ops`（uid 1002，家目录就是 `/aircreach` 本身）；`root`（uid 0，`/root/.ssh/authorized_keys` 存在，2 把密钥，均已登记，见 §3.6 / Q1） |
| `/home/ubuntu/.ssh/authorized_keys` | 0600，`ubuntu:ubuntu`，200 字节，**2 把密钥**：`aircreach-tokyo`（用户自己的）和 `muse-aircreach-ubuntu`（Muse 专用 Ed25519，指纹见下） |
| `/home/ops/.ssh` | **不存在**。ops 是管理用户，不是登录用户；它的“家”就是 `/aircreach`，没有 `.ssh` 目录（见 §3.4 设计要点） |
| Muse 密钥 | 私钥只在 Muse 本机 `~/.ssh/muse-aircreach-ubuntu`（0600），**永不进聊天、内存、日志、清单、备份**；公钥指纹 `SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg`；2026-12-10 由用户本人粘贴进 `authorized_keys`，只改了这一个文件，权限本来就是 0700/0600 |
| ufw / fail2ban | 均未安装 |
| 观测现状 | `airctl status` 已把 sshd 认作系统服务：`(sshd, 22)` 同时对上才认领，进快照的 `system_services`，只说明、不算 drift |

### 2.2 systemd 现状

| 项目 | 实测值 |
|---|---|
| airctl 托管的 unit | **0 个**。`/etc/systemd/system/airctl-*.service` 不存在 |
| 外部/自装 unit | `1panel-core.service`、`1panel-agent.service`（1panel 自己装的）、`komari-agent.service`（komari-agent 的安装/迁移留下的）。airctl 清单只记录了它们的 unit 名（`service_unit` 字段），**没有创建、没有管理** |
| 系统自带 unit | 约 59 个 unit 文件；`sshd`、`systemd-resolved`、`rpcbind`、`containerd` 等由 `known_services.py` 的 `(进程名, 端口)` 表认领 |
| airctl systemd 能力（已实现） | `platform/systemd.py` 是唯一能生成/安装 unit、调 `daemon-reload`、启停服务的模块；`services/service_manager.py` 是统一入口；`KindSpec.systemd` 字段 + `supports_systemd(kind)` 是唯一判断依据，目前只有 `server` 与 `agents` 为 `True`；`ServiceSpec` / `InstallRecord` 有 `restart` 字段（`on-failure` / `always`，默认 `on-failure`） |
| unit 渲染（已实现） | `render_unit()`：`User`/`Group` 为管理用户组（禁止 root UID/GID）、`HOME`/`TMPDIR`/XDG 指向服务根内、`ProtectSystem=strict`、`ProtectHome=yes`、`ReadWritePaths` 默认取 `target.parent.parent`、固定 `RestartSec=3s`、`UMask=0007`、`NoNewPrivileges=yes` 等加固项；安装时先写 unit 再 `daemon-reload` + `enable --now`，失败则恢复旧 unit 文件并重新 `daemon-reload`（已有回滚） |
| Cursor worker（待装） | 清单里已登记 ExecStart（`cursor worker start --worker-dir /aircreach/workspace --data-dir /aircreach/agents/cursor/data --name Aircreach-Tokyo-Server --idle-release-timeout 0 --wait`）、`restart=always`，但 `service_unit=""`、状态 `installed`，**unit 未安装**——卡在 Cursor 未登录、无 API key；现在装只会认证失败并在 `Restart=always` 下反复重拉 |
| 观测现状 | `systemd_probe` 只解析 `systemctl show <unit> -p MainPID,ActiveState`；`audit.scan_strays` 检查 `airctl-*.service` 是否都在清单里；`status` 里 unit 状态只有 `active` / `未配置` 两种文案，粒度较粗 |

### 2.3 与本文上下文不符的发现（实测纠正）

1. **服务器上的 `ARCHITECTURE.md` / `README.md` 已过期**：仍写“systemd 目前只接入 server”“fs_probe 只扫 server/container/workspace/.system”，与 2026-12-10 加的 `agents` 类和 `supports_systemd()` 不一致。**实现本设计时须同步更新这两份文档**，不另立第三份说法。
2. **`/home/ops/.ssh` 不存在**：不能假设“每个用户都有 `~/.ssh/authorized_keys`”。SSH 模块必须先处理“用户家目录就是 `/aircreach`”这种特殊情况（见 §3.4）。
3. **`/home/opc/.ssh/authorized_keys` 存在**（260 字节，旧 `FULL.md` 记录）：opc 是云镜像遗留用户。**全用户模型（§3.6）：它和其他用户一样登记在清单里**，密钥按 origin=external 记录指纹与公钥；不静默忽略、不擅自清理、不禁用——清理与否等用户决定（Q8）。
4. **`systemctl cat` 对 1panel / komari-agent 报“changed on disk, loaded version outdated”**：unit 文件在磁盘上改过、systemd 尚未 `daemon-reload`。systemd 模块的观测要把“磁盘与已加载不一致”当作一种 drift（见 §4.5），不能只看 ActiveState。
5. **komari-agent 的 unit 里 ExecStart 带有敏感 token**：本文和任何设计文档、清单、日志里**一律不抄录 token 原文**；观测只记录“ExecStart 存在 / 含敏感参数（已脱敏）”，不记录参数值。
