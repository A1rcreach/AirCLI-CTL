# AirCLI-CTL（airctl）

AirCreach 基础设施控制面与主机代理平台，采用静态 Go 单二进制构建（`CGO_ENABLED=0`），提供单机与多节点受控运维、Systemd、Docker/Compose 与 Kubernetes 服务托管及收养、内置 Caddy 网关与 ACME 证书自动化、独立业务单点登录（SSO/OIDC）、JIT 临时提权、受限 API 令牌、目录监控与站内/Webhook 告警，以及双层防篡改哈希链审计。

## 进程模型与入口

一个静态二进制 `airctl` 按运行角色承担不同职责：

- `airctl …`：无特权瘦客户端。本地用户直接执行，无需 sudo，默认连接控制服务套接字 `/run/airctl-ctl/ctl.sock`；支持通过 `--remote` 以双向 TLS（mTLS）连接远程控制服务；root 用户的机器侧操作直连主机代理 `/run/airctl/api.sock`。对端身份完全由内核 `SO_PEERCRED` 或 mTLS 证书确定。
- `airctl ctl-service`（`airctl.service`）：以专用非特权账号运行的控制服务。持有控制面数据库 `ctl.db`，负责控制台账号与认证（密码、TOTP、Scoped API Token）、RBAC 授权求值与审计链、服务契约与对账（reconcile）、加密凭据编排、Caddy 网关子进程监督与证书自动续期、多节点 Hub 调度与遥测聚合、业务域 SSO/OIDC、JIT 临时授权、通知与系统设置，并托管嵌入式网页控制台（AirCLI-Web）。
- `airctl daemon`（`airctld.service` / `airctld.socket`）：root 主机代理，由 systemd socket 激活并常驻。负责所有主机侧执行：基于操作日志（journal，崩溃可恢复）的原子计划执行（`plan.apply`）、执行审计链（`exec_log`）与 journald 锚定、通过 D-Bus 管理 systemd、Docker Engine API 运维、Kubernetes REST API 运维、nftables 防火墙、只读目录监控与 `systemd-creds` 密文封存。
- `airctl admin <subcommand>`：本地 root 维护工具，提供 `install`、`uninstall`、`rollback`、`doctor`、`backup`、`restore`。

## 构建与部署

```sh
scripts/build-release.sh 1.0.0          # 生成静态产物 release-artifacts/airctl-1.0.0-linux-amd64 及 .sha256
sudo ./airctl-1.0.0-linux-amd64 admin install   # 全新初始化或升级
sudo airctl admin install --gateway-http :8080 --gateway-https :320 --admin-user aircreach   # 开启内置网关并指定初始管理员
sudo airctl admin doctor                # 检查主机内核特性、套接字、SQLite 完整性与依赖工具
sudo airctl admin backup --out /root/ctl-backup.bkp --passphrase-file /root/bkp.pass        # 创建 AES-256-GCM 加密备份
sudo airctl admin rollback              # 回滚至上一版 Go 发布物；首次安装后回滚等效于卸载（数据保留）
sudo airctl admin uninstall             # 停用并移除 systemd unit 与命令链接，保留数据目录
```

`admin install` 执行流程：校验配置与参数 → 快照即将修改的系统路径（`<root>/.airctl/backups/installs/<id>/`）→ 按需创建 `ops` 与控制服务专用账号/组 → 锁定 `<root>/.airctl` 目录树属主与权限（`domain/layout.Tree`）→ 部署 `<root>/.airctl/bin/airctl-<版本>` 并原子更新 `/usr/local/bin/airctl` → 写入 `<root>/.airctl/etc/config.json` 与 `ctl-service.json`（已有配置时保留）→ 按解析后的 `units` 安装并启动主机代理（默认 `airctld.socket` / `airctld.service`）、控制服务（默认 `airctl.service`）及网关 socket（默认 `airctl-http.socket`、`airctl-https.socket`）→ 执行健康检查并按需初始化唯一初始管理员密码。自有 unit 名见 [docs/operations/units.md](docs/operations/units.md)。

启用网关模块（`web.gateway_listen` 或 `--gateway-http` / `--gateway-https`）时，`admin install` 在变更主机状态前先将内置网关程序按架构（`linux/amd64`、`linux/arm64`）安装到 root 专属目录 `<root>/.airctl/programs/`，并校验固定的 SHA-512/SHA-256 摘要；内网或离线环境可通过 `--gateway-source URL|DIR`（镜像或本地目录，仍校验摘要）或 `--gateway-program FILE`（使用自定义二进制）部署。

## 自有目录布局

AirCreach 全部自有文件收拢于 `<root>/.airctl`（默认根 `/aircreach`，可通过 `--root` 指定），目录权限与进程边界严格隔离：

```text
<root>/.airctl                 root:root   0755  AirCreach 自有根目录
  bin/                         root:root   0755  airctl-<版本>（0755）
  etc/                         root:root   0751  config.json（root:root 0600）、ctl-service.json（root:<控制服务组> 0640）
  programs/                    root:root   0755  受管外部程序：gateway（0755）
  data/                        root:root   0711  仅可穿越：按进程身份隔离数据目录
    host/                      root:root   0700  主机代理：airctl.db（0600）、tasks/
    control/                   <ctl>:<ctl> 0700  控制服务：ctl.db（0600），控制服务唯一可写路径
  secrets/                     root:root   0711  仅可穿越：密钥与凭据材料
    services/                  root:root   0700  服务密钥 <名>/<版本>.cred
    creds/                     root:root   0700  主机代理封存凭据 <属主>/<名>.cred（含控制服务主密钥）
    certs/                     root:root   0700  站点证书 <名>/{key.cred,chain.pem}
    keys/                      root:root   0700  生成的 SSH 密钥对 <用户>/
    linkca/                    root:root   0700  内部通道 CA 材料
    channels/                  root:<ctl>  0750  链路 CA 签发的通道证书包（0640，控制服务只读）
    admin-initial-password     root:root   0600  首次安装生成的初始管理员密码（读取后即删除）
  backups/                     root:root   0711  仅可穿越：全部备份与回滚材料
    services/                  root:ops    2750  服务归档 <服务>/<归档>（root:ops 0640）
    operations/                root:root   0700  操作前撤销材料 <操作 ID>/
    installs/                  root:root   0700  安装快照（用于 admin rollback）
  tmp/                         root:root   0700  主机代理临时工作目录
```

根目录之外仅保留操作系统所需的系统级入口：`/etc/systemd/system` 下的单元及 drop-in、`/run/airctl` 与 `/run/airctl-ctl` 运行时套接字、命令链接 `/usr/local/bin/airctl`，以及按需生成的 `/etc/sudoers.d/airctl-<用户>` 和 `/etc/ssh/sshd_config.d/10-airctl.conf`。

控制服务首次启动且账号库为空时，将创建唯一初始管理员（默认名称 `admin`，可通过 `--admin-user` 指定），随机密码写入 `<root>/.airctl/secrets/admin-initial-password`（或通过 `--admin-password-stdin` 传入）；账号库非空时不重复创建或重置密码。系统不配置任何面向 `airctl` 的 sudoers 提权规则；从旧版 Python 实现部署迁移请参见 [docs/operations/manual-migration.md](docs/operations/manual-migration.md)。

## 常用命令

完整命令树、参数与退出码请参见 [docs/spec/cli.md](docs/spec/cli.md)。所有变更类命令默认要求交互确认或显式传入 `--yes`；`--json` 输出标准 API JSON 结果。标准退出码：`0` 成功、`1` 运行失败、`2` 参数或校验错误、`3` 权限拒绝或安全拦截、`4` 对象不存在、`5` 状态或版本冲突、`6` 守护进程不可用。

```sh
airctl identity whoami
airctl service create web --exec /aircreach/services/web/run --rw-path data --yes
airctl service install web --yes
airctl status
airctl sshkey add "$USER" --key-file ~/.ssh/id_ed25519.pub --yes
airctl service monitor check web    # 退出码：0 通过、1 警告、2 失败
airctl notify list --unread
airctl node list
sudo airctl audit exec verify
```

## 开发与测试

```sh
scripts/check-fast.sh     # 秒级本地反馈：gofmt + L1 架构守卫（internal/archtest）+ L2 全仓单元测试（跳过 test/e2e）
scripts/check.sh          # 全量静态检查与 L1+L2+L3 测试：gofmt、并行 go vet/staticcheck/redactgen 与全量 go test -race（含 test/e2e，无需 root）
scripts/harness-test.sh   # L4 真机验收：在独立命名空间真实 systemd 环境中运行适配器契约测试、test/acceptance 验收套件及崩溃恢复测试（需免密 sudo）
```

验收 harness（`test/harness/`）在隔离的 PID/mount/net/uts/ipc/cgroup 命名空间中以 PID 1 启动真实 systemd；根文件系统采用以 tmpfs 为上层的 overlay 挂载，仓库以只读方式挂载，测试全程不会污染宿主机。

## 文档索引

- [ARCHITECTURE.md](ARCHITECTURE.md)：当前架构总览（双面进程模型、分层依赖规则与安全边界）。
- [docs/README.md](docs/README.md)：文档中心总导航。
- [docs/architecture/architecture.md](docs/architecture/architecture.md)、[primitives.md](docs/architecture/primitives.md)、[modules.md](docs/architecture/modules.md)、[schema.md](docs/architecture/schema.md)、[daemon-spi.md](docs/architecture/daemon-spi.md)：系统架构总纲、基础原语、各业务模块设计、存储边界与主机 SPI 协议。
- [docs/operations/testing.md](docs/operations/testing.md)、[units.md](docs/operations/units.md)：测试架构与耗时优化指南、自有 systemd unit 说明。
- [docs/spec/](docs/spec/README.md)：CLI 命令树（[cli.md](docs/spec/cli.md)）、线协议与操作表（[api.md](docs/spec/api.md)）、SQLite DDL（[schema.md](docs/spec/schema.md)）、systemd D-Bus 接口清单（[systemd-dbus.md](docs/spec/systemd-dbus.md)）及验收场景清单（[acceptance.md](docs/spec/acceptance.md)）。
- [docs/operations/units.md](docs/operations/units.md)：自有 systemd unit 名、`units` 配置与默认名。
- [docs/operations/manual-migration.md](docs/operations/manual-migration.md)：从 Python 版手动部署迁移的操作手册。
- [docs/archive/](docs/archive/README.md)：历史参考，不描述当前实现。含早期 Python 版文档、[dev-migrations.md](docs/archive/dev-migrations.md) 与 [refactor-plan.md](docs/archive/refactor-plan.md)。
