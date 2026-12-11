# 原则：目标、非目标与决定性原则

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §0–§1，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 0. 结论先行（给没时间读全文的人）

1. **SSH 和 systemd 是两个独立模块，共用同一套底座。** 底座 = 清单（`inventory/installs.json`，唯一事实来源）+ 特权 helper（唯一 root 写入口）+ 观测/审计（`airctl status` / `airctl audit`）+ 备份。两个模块不互相调用，只通过清单和观测快照交换状态。
2. **SSH 模块管“谁能进来”**：用户、公钥、sshd 配置。私钥永远不进 airctl、不进清单、不进日志。
3. **systemd 模块管“什么在跑”**：分三类 unit —— airctl 托管的（`airctl-<name>.service`）、外部/自装的（软件自己建的，如 1panel、komari-agent）、系统自带的（sshd、containerd 等）。三类只能登记、观测、审计，**只有第一类能被 airctl 安装/启停/删除**。
4. **安装模块明确搁置。** 安装任意软件千奇百怪，无法用一个配方框住；本文不设计安装模块。SSH / systemd 模块只接管“已经存在的东西”和“airctl 自己生成的 unit”，不解决“怎么把软件装进来”。
5. **实现顺序：先只读（发现/状态/审计），再写 SSH 密钥，最后写 systemd 生命周期，sshd 配置和一键迁移放最后。** 每一步都能独立验证、独立回滚。

---

## 1. 目标、非目标、决定性原则

### 1.1 目标

- 把目前散落在各处的服务器管理操作收进 airctl：SSH 密钥是谁贴的、sshd 现在是什么配置、哪个 unit 是谁建的、哪个在跑、哪个漂移了，全部能在 `airctl status` / `airctl list` / `airctl audit` 里看到，并以清单为准。
- 每个写操作都可验证、可回滚、可审计：改之前备份，改之后校验，失败恢复原状。
- 后面做可视化时，不用再去扫文件系统：读清单 + 观测快照（`inventory/observed.json`）就够。

### 1.2 非目标（明确不做）

| 不做 | 原因 |
|---|---|
| 通用软件安装模块 | 用户已决定搁置：安装方式千奇百怪，无法收进一个配方；`airctl install --type apt/binary` 保持现状，不扩展 |
| 网关 / Caddy / Authelia 配置 | 属于 gateway 服务自己的配置，不属于 SSH / systemd 模块 |
| Docker / Compose 的启动管理 | airctl 只登记容器目录和审计，不自动启停容器（现有原则不变） |
| 防火墙（ufw / 安全组） | 服务器上 ufw 未安装；Oracle 安全组在云控制台，不在主机上管理 |
| fail2ban / 入侵检测 | 未安装；如将来要，先单独设计，不塞进 SSH 模块 |
| 用户密码管理 | SSH 只走密钥；密码登录已关闭（见 §3.1），不给密码留后门 |
| v1 兼容 / 迁移代码 | 开发阶段不保留向后兼容（现有原则）：清单格式、命令、提权机制变了就直接断掉，旧东西删掉，不写兼容层 |

### 1.3 决定性原则（每处边界有争议时，按这条判）

> **清单是唯一事实来源；特权 helper 是唯一 root 写入口；其他一切都是只读观测。**

具体化为五条硬规则，任何新代码违反其中一条即不接受：

1. **清单唯一**：一个东西是否“被 airctl 管”，只看清单里有没有它。文件在、清单不在 = 漂移（`unregistered_*`）；清单在、文件不在 = 缺失（`missing_*`）。不凭文件名、端口、进程名猜归属。
2. **root 写唯一**：任何要 root 才能改的东西（`/etc/ssh/`、`/home/*/.ssh/authorized_keys`、`/etc/systemd/system/`、daemon-reload），只能走 `airctl _privileged` 里的固定 action allowlist；ops 直接跑的 airctl 命令不直接写这些位置。root 侧收到请求后**重新校验**全部输入，不信任调用方。**每个特权请求必须显式带 `root`**（Phase 8，见 §9.9）：调用方在 payload 里声明自己以为在操作的根目录，root 侧在分发任何 action 之前校验它（绝对路径、真实目录、无符号链接组件、等于 helper 自身配置的根），缺失或不一致一律拒绝，不静默用自己的根替调用方做事。没有隐式根、没有硬编码根、没有旧协议兼容。
3. **领域模型无副作用**：`domain/` 里的模型、校验、纯函数 diff 不碰 I/O、不读进程身份；副作用只发生在 `platform/` 的 adapter 和 `services/` 的用例层。
4. **写之前备份，写之后校验，失败回滚**：改 `authorized_keys`、改 `sshd_config`、装 unit，三者都一样。备份放在 `/aircreach/backups/<日期>-<模块>-<操作>/`，含改前文件副本 + 清单副本 + md5。
5. **不静默降级**：看不到完整信息时（例如非 root 跑 `ss` 拿不到全量 PID、无 Docker 权限），必须在输出里明说“未检查/不完整”，不把未知当成正常。
