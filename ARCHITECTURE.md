# 架构速览（Go 版）

详细分析和决定见 `docs/architecture/target-architecture.md`；接口契约见 `docs/spec/`。

## 进程与信任边界

```
任何本地用户 ── airctl（客户端，无特权）
                    │ unix socket /run/airctl/api.sock（0666），SO_PEERCRED → uid/gid/pid
                    ▼
            airctld（root，systemd socket 激活，常驻）
              ├─ daemon：帧协议、严格解码（未知字段 = AIR-INVALID）、身份解析、默认拒绝授权、审计出口
              ├─ app：用例模块（service/account/keys/sshd/system/identity/auditlog），journal 包住每个写操作
              ├─ store：SQLite（root 0600，目录 0700），一个事务内提交状态 + 审计
              └─ platform：D-Bus systemd、openat2 文件系统、降权子进程（写家目录、打包备份）、固定 argv 的外部命令
```

- 身份只来自 SO_PEERCRED；角色 = admin（uid 0、策略里的管理组/管理用户）、self、anyone。规则表与操作表在启动时互相校验。
- 需要以用户身份触碰的文件（`~/.ssh/authorized_keys`、服务目录打包）在 `__privdrop` 子进程里完成：setuid/setgid 到目标用户，拒绝 uid/gid 0，路径用 openat2 `RESOLVE_NO_SYMLINKS` 逐级打开。
- 运行身份 / 沙箱例外的批准绑定服务 spec 的摘要；spec 一改，批准失效。
- 审计链：每个请求（含拒绝）一条记录，hash 串联；每小时（以及 `audit anchor`）把链头写进 journald。

## 模块与依赖规则（`internal/archtest` 强制）

| 层 | 可以依赖 |
|---|---|
| `cmd/airctl`（组合根：配置、接线、admin 命令） | 全部 internal |
| `internal/cli`（命令树） | api、apiclient |
| `internal/daemon` | api、authz、app、domain/audit |
| `internal/app/modules`（唯一知道全部模块的地方） | api、authz、domain、app/* |
| `internal/app/<模块>` | api、authz、domain、app/ports、app/journal、app/kit（模块之间互不引用） |
| `internal/store` | app/ports、domain |
| `internal/platform/*`（适配器） | domain、app/ports、fsx、execx |
| `internal/release` | platform、store、domain、app/ports |
| `internal/domain/*` | 只依赖 domain |

另外：`os/exec` 只允许在 `platform/execx` 和测试支撑代码里；代码和测试里禁止出现 `systemctl` 字符串与 `sh -c` 形式的命令。

## 写操作的生命周期（journal）

`Begin`（planned，记录计划）→ 每个副作用之前先持久化对应的撤销步骤 → `Prepared` → 执行副作用 → `Applied` → `Commit`（库的改动与状态在同一事务）。守护进程启动时先恢复未完成的操作：多数类型按记录的撤销步骤逆序回滚；不可逆的类型（删用户、删组、清私钥、apt install）检查 live 状态后补提交或回滚。`crashtest` 构建在每个状态点可以 `kill -9` 自己，验收套件对每个写操作 × 每个状态点都跑一遍。

## systemd

只通过 D-Bus（godbus），只用 systemd 255 已有的接口（清单：`docs/spec/systemd-dbus.md`）：作业用 JobRemoved 信号关联结果，状态变化用 PropertiesChanged 订阅，apt 在 `StartTransientUnit` 的临时单元里运行。

## 布局

`/aircreach`：根 3771 root:ops；分类目录（server/workspace/agents/container/system）3770 root:ops；服务目录 2770；归档 `backups/` 2750、归档文件 0640 root:ops；`.system` 0755；`.system/state` 0700（数据库、journal 撤销材料、收编 unit 备份、生成的私钥、发布快照）。

外部文件：`/usr/local/lib/airctl/airctl-<版本>`、`/usr/local/bin/airctl` 链接、`/etc/airctl/config.json`、`/etc/systemd/system/airctl.{socket,service}`；按需 `/etc/sudoers.d/airctl-<用户>`（用户 sudo 授权，visudo 校验）、`/etc/ssh/sshd_config.d/10-airctl.conf`。
