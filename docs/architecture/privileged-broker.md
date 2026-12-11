# 特权 broker（2026-12-11）

取代 `_privileged` root helper、`platform/privileged_ops.py`、`domain/rbac.py`，
以及 payload 里的 `confirm_root` / `confirm_sudo` 与自报的 `run_as` / `sandbox`
批准。开发阶段不保留任何兼容路径。面向人读的版本（含图和迁移计划）在设计 Page。

## 硬要求

`ALL ALL=(ops) NOPASSWD: airctl` 保留（任何本地账户都能以 ops 运行 airctl）的前提下：
非特权调用方永远不能拿到 root、不能以别的用户身份行事、不能逃出 /aircreach。

推论：**ops = anyone**。任何“ops 可写”“ops 可声明”的东西都不能当授权依据。

## 信任边界

```
调用方（任意 uid）── connect ──▶ /run/airctl/broker.sock (0666, systemd Accept=yes)
   │  SO_PEERCRED 在 connect 时由内核记下 uid/pid                 │
   │ sudo -C 4 -u ops <entry> …（fd 3 = 这条连接）                ▼
   ▼                                                       root: python3 -I -B <entry> _broker
ops 子进程：PR_SET_DUMPABLE=0 → 收养 fd 3                   （每连接一个进程，fd 0 = 连接）
  （对端路径 = broker.sock 且对端 uid = 0 才收养）            schema → 授权 → handler → 审计
```

- 只有 yama `ptrace_scope ≥ 1` 时客户端才交出 fd 3（ops 子进程 exec 后到关掉 dumpable
  之间，同 uid 进程可以 ptrace 取 fd）。否则子进程以 ops 自己的身份连接 = anyone。
- 收养失败（伪造的 socketpair、假 broker）→ 关掉，以 ops 身份重连，拿不到任何额外权限。
- root 进程以原始身份直连（init/uninstall、`sudo airctl`）时在进程内走同一个 `Broker`。

## 模块（`airctl_pkg/broker/`）

| 模块 | 职责 | 依赖 |
|---|---|---|
| `identity` | SO_PEERCRED → `Caller(uid,gid,pid,user,groups)` | 账户库 |
| `policy` | 角色（admin/self/anyone）+ 每个 action 一条规则，默认拒绝；纯函数 | — |
| `schema` | 每个 action 的精确字段 schema（多/少一个字段都拒绝） | domain.validation |
| `protocol` | 一行一帧 JSON，4 MiB 上限；错误按 domain.errors 类型还原 | domain.errors |
| `safefs` | 全程 fd：逐段 `O_NOFOLLOW`、`mkdirat`+`fchown/fchmod`、`O_EXCL`、nlink==1、`assert_trusted`、`assert_sealed_chain` | — |
| `privdrop` | fork → setgroups/setresgid/setresuid 到目标用户 → 只留结果管道 → 执行函数 | protocol |
| `state` | root 0700 的 `.system/state`：policy、approvals、groups、unit-backups、backups/、keys/、audit | safefs |
| `audit` | 每个请求一条记录（含拒绝），sha256 链 | state |
| `accounts` | 读 `/etc/shadow` 判断锁定（替代 Python 3.13 删除的 `spwd`） | safefs |
| `deploy` | sudoers / socket / service unit 渲染、控制面封死检查、托管组播种 | safefs |
| `server` | `Broker.handle`、`serve_connection`、`serve_socket_activated`（启动自检） | 以上全部 |
| `client` | connect / verify_server / adopt_inherited / establish / handoff_fd / request | identity, protocol |
| `actions/*` | fs、ssh、sshd、account、system（apt/net/docker）、systemd、policy | safefs, privdrop, state |

L3（services）和插件只调用 `broker_client.request(ctx, action, payload)`；broker 内部的
任何东西都不被 L3 引用。`server._check_tables()` 保证 handlers / schemas / rules 三张表一致。

## 授权

- admin：uid 0；或在 `policy.json` 的 `admin_groups`（默认 `sudo`）/ `admin_users` 里。
  `policy.json` 只在 root 0700 状态目录。
- self：只用于读写自己的 `authorized_keys`。
- anyone：只读观测、`fs.ensure_dirs`（.system 子树除外）、ops 身份服务的 systemd
  安装/启停。ops 没有额外权限。
- 仅管理员：授/收 sudo、用户与组、sshd、apt、写他人（含 root）密钥、生成密钥、
  `systemd.read_unit`、`restore_external` / `remove_external`、批准记录、审计校验，
  以及安装/覆盖/删除以非 ops 身份或沙箱例外运行的 unit。

## 文件系统

- 根目录 `03771`：sticky 让 ops 无法改名替换 root 的 `.system`（C6）；other 只能穿过。
- `.system` `02751`；控制面 `02755` / `0644` / 入口 `0755`（只有 root 可写）；
  `.system/state` root `0700`。
- broker 启动时与 init 装 unit 前都 `assert_control_plane_sealed(入口, 状态目录, 解释器)`。
- 家目录 I/O 全在 privdrop 子进程里，以目标用户身份；root 自己的家由 root 做。
- 备份只写 `.system/state/backups/<name>/`，文件 `O_EXCL`。

## systemd

- unit 只由模板渲染；只写 `/etc/systemd/system/airctl-<name>.service`。
- 运行身份默认 ops。其他身份需要：调用方是管理员 + 状态里有批准记录 + 记录的
  `spec_sha256` 与当前规格一致 + 身份不是 uid/gid 0、不属于特权组、不是 root/ubuntu/opc/ops
  + ExecStart 二进制与整个服务目录封死（无组/他人写、无链接、无 setuid）。
- 沙箱例外（`NoNewPrivileges=no`）只从批准记录渲染，且只有管理员能安装。
- `restore_external` 只从 `remove_external` 记下的 root 备份恢复，校验 sha256。
- ExecStart 含秘密参数的 unit 以 `0600` 写；全文只给管理员，hash 谁都能取。

## 发现 → 修复

| 发现 | 修复 | 测试 |
|---|---|---|
| C1 调用方不鉴权、确认是布尔 | SO_PEERCRED + 角色；schema 拒绝 confirm_*；CLI 删 flag | `TestC1*`、namespace S1–S12 |
| C2 restore_external 装 ops 文件 | 只从 root 记录恢复 + sha256 | `TestC2*` |
| C3 备份目录 chown 跟链接 | 备份在 root 0700 状态目录，fd + O_EXCL | `TestC3*` |
| C4 `~/.ssh` 链接 | privdrop + O_NOFOLLOW | `TestC4*`、namespace |
| C5 清单投毒混入密钥（新） | 请求声明 add/remove 指纹，broker 核对差集 | `TestC5*` |
| C6 `.system` 可被改名替换（新） | 根目录 sticky + 封死自检 | phase8 `TestSealedControlPlane`、namespace |
| H1 自报 run_as/sandbox | 只认状态批准 + spec 摘要 + 管理员 | `TestH1*` |
| H2 清单当授权依据 | broker 不读清单（remove_external 核对除外，仅管理员） | `TestH2*` |
| H3 组黑名单不全 | 只允许 airctl 建的组（状态记录），特权组永拒 | `TestH3*` |
| M1 ensure_dir TOCTOU | 全程 fd | `TestM1*` |
| M2 例外服务二进制 ops 可写 | 封死链 + 封死树 | `TestM2*` |
| M3 token 在 0644 unit | 0600 + 全文仅管理员 + 日志脱敏 | `TestM3*` |
| L1 normalize 封闭 | 先收 root:root 0700 再遍历 | `TestL1*` |

## 测试

- `python3 -m unittest discover -s tests -p 'test_*.py'`（非 root）。
- `tests/integration/run_root_namespace.sh`：root + 私有挂载命名空间（见 README）。
- 未覆盖：真实 systemd socket 激活与 systemctl、useradd/usermod/visudo 写系统、真实 yama。
