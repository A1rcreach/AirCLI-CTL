# AirCLI-CTL（airctl）

单台服务器的服务、账户、SSH 密钥、sshd 配置、服务密钥（systemd 加密凭据）管理，加上只读的目录监控与站内通知。一个静态 Go 二进制：

- `airctl …`：瘦客户端。任何本地用户直接运行，不经 sudo；连 `/run/airctl/api.sock`，身份由内核 SO_PEERCRED 给出。
- `airctl daemon`（airctld）：root 主机代理，由 systemd socket 激活并常驻。全部业务都在这里执行：默认拒绝的授权、操作日志（journal，崩溃可恢复）、防篡改审计链、通过 D-Bus 管理 systemd。
- `airctl admin install|uninstall|rollback`：本地 root 执行的发布工具。
- `airctl ui`：以调用者身份在 127.0.0.1 上打开收件箱页面（一次性登录链接）。

## 构建与发布

```sh
scripts/build-release.sh 1.0.0          # → release-artifacts/airctl-1.0.0-linux-amd64 + .sha256（CGO_ENABLED=0，静态）
sudo ./airctl-1.0.0-linux-amd64 admin install   # 全新初始化或升级
sudo airctl admin install --gateway-http :8080 --gateway-https :320 --admin-user aircreach   # 开启网关模块（端口任意）并指定初始管理员名
sudo airctl admin rollback              # 回到上一个 Go 发布物；首次安装后回滚 = 卸载（数据保留）
sudo airctl admin uninstall             # 停用并删除单元与命令链接，数据保留
```

`admin install` 做的事：校验版本与配置 → 快照即将改动的文件（`state/releases/<id>/`）→ 必要时创建 ops 用户/组 → 定型 `/aircreach` 布局权限（含 `state/secrets` 0700）→ 安装 `<root>/.airctl/bin/airctl-<版本>` 并原子切换 `/usr/local/bin/airctl` 链接 → 写 `<root>/.airctl/etc/config.json`（已有则沿用）→ 写 `airctld.socket`/`airctld.service`、daemon-reload、enable、启动 → 等主机代理应答并打印 health。

网关模块（`web.gateway_listen`，或 `--gateway-http`/`--gateway-https`，`host:port` 或 `:port`）开启时，`admin install` 在改动主机之前先把 AirCreach 内置网关程序装到 root 专属目录 `<root>/.airctl/libexec/`：按本机架构（linux/amd64、linux/arm64）从官方发布页下载，核对本版本钉住的 SHA-512/SHA-256 后原子替换，已是该构建则不动；不需要也不会去碰系统里另装的任何网关或 Web 服务器。内网或离线主机用 `--gateway-source URL|DIR`（镜像或放着同名归档的目录，仍核对摘要）或 `--gateway-program FILE`（自己提供的程序，不下载）。

AirCreach 自己的一切都收在根下的 `<root>/.airctl`（默认根 `/aircreach`，`--root` 可改）：

| 路径 | 内容 |
|---|---|
| `<root>/.airctl/bin/airctl-<版本>` | 各发布的二进制（unit 直接启动版本文件） |
| `<root>/.airctl/etc/` | `config.json`（主机代理，root 0600）、`ctl-service.json`（控制服务，root:<控制服务组> 0640）、内部通道证书包 |
| `<root>/.airctl/libexec/gateway` | AirCreach 管理的内置网关程序 |
| `<root>/.airctl/state/` | `airctl.db`、`admin-initial-password`、journal、secrets、creds、发布快照（root 0700） |
| `<root>/.airctl/control/` | 控制服务的 `data/ctl.db` 与 `channels/` |

根外只有操作系统要求的入口：`/etc/systemd/system` 下的 unit 与 drop-in、`/run/airctl`、`/run/airctl-ctl` 运行时套接字、命令链接 `/usr/local/bin/airctl`。行为监控从不把 `<root>/.airctl` 与 `<root>/backups`、AirCreach 自己的 unit 和监听报告为发现。

控制服务运行后，空账号库得到唯一的初始管理员（默认 `admin`，`--admin-user` 指定）：随机密码写进 `<root>/.airctl/state/admin-initial-password`（root 0600，输出里只有路径），或用 `--admin-password-stdin` 自己给；已有账号时不建、不改密码。

没有任何 airctl 相关的 sudoers 规则；不导入 Python 版数据（部署时手动迁移：`docs/operations/manual-migration.md`）。

## 常用命令

完整命令树见 `docs/spec/cli.md`。写命令需要 `--yes` 或交互确认；`--json` 输出原始 API 结果。退出码：0 成功、1 失败、2 参数错误、3 拒绝、4 不存在、5 冲突、6 主机代理不可用。

```sh
airctl identity whoami
airctl service create web --kind server --exec /aircreach/server/web/run --rw-path data --yes
airctl service install web --yes
airctl status
airctl sshkey add "$USER" --key-file ~/.ssh/id_ed25519.pub --yes
airctl monitor check web            # 0 通过、1 警告、2 失败
airctl notify list --unread
sudo airctl audit exec verify
```

## 开发与测试

```sh
scripts/check.sh          # gofmt、go vet（含 crashtest/harness 标签）、staticcheck、go test -race（无需 root）
scripts/harness-test.sh   # 真实 systemd 的命名空间 harness 里跑适配器测试、验收套件、kill -9 崩溃套件（需要免密 sudo）
```

harness（`test/harness/`）在独立的 cgroup 和 PID/mount/net/uts/ipc/cgroup 命名空间里以 PID 1 启动真实 systemd；整个根文件系统是以 tmpfs 为上层的 overlay，只有仓库以只读方式可见，测试不会写到宿主机。

## 文档

- `ARCHITECTURE.md`：当前架构速览（模块、依赖规则、安全模型）。
- `docs/architecture/architecture.md`、`modules.md`、`schema.md`：分层、模块、表结构/API/CLI、实施阶段。
- `docs/spec/`：CLI、API、SQLite schema、systemd D-Bus 接口清单（限 systemd 255）、验收场景。
- `docs/operations/manual-migration.md`：从 Python 版手动迁移的清单。
- `docs/archive/python/`：Python 版的历史文档（不描述当前实现）。
