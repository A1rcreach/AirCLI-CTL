# SSH 模块

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §3，Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 3. SSH 模块设计

### 3.1 管辖范围

| 管 | 不管（明确排除） |
|---|---|
| 登录用户清单（哪些用户存在、家目录、shell、是否锁定） | 用户密码（不设、不改、不存） |
| 每个登录用户的 `authorized_keys`（公钥、指纹、元数据） | 私钥的任何形式（生成、存储、传输、备份一律不做） |
| 每个登录用户的策略（`login_allowed` / `policy`，见 §3.6） | 防火墙 / 安全组（云控制台的事） |
| `sshd_config` 及其 `sshd_config.d/*.conf`（读、校验、受控改、重载） | fail2ban / 入侵检测（未安装，另案设计） |
| sshd 服务本身的状态（是否在跑、监听 22 与否）——但**启停 sshd 走 systemd 模块**，SSH 模块只观测 | 用户密码登录（已关闭，不给密码留后门） |
| SSH 密钥的登记、轮换、吊销、迁移 | 他人密钥的擅自改动（见 §3.7 所有权边界：只动 airctl 自己创建的 key） |

### 3.2 数据模型

新增清单段 `ssh`（与 `services` 平行，不混进服务记录里；见 §5.1 的 schema 扩展）。每条密钥记录只存**公开信息**：

```json
{
  "version": 1,
  "ssh": {
    "users": [
      {
        "name": "ubuntu",
        "uid": 1001,
        "home": "/home/ubuntu",
        "shell": "/bin/bash",
        "managed": true,
        "login_allowed": true,
        "policy": "登录用户：Muse 直连 SSH；密钥生命周期全托管。",
        "keys": [
          {
            "name": "muse-aircreach-ubuntu",
            "fingerprint": "SHA256:5UTpZRHE5sncGSh8fAGNhvXNWmdrXIv/obN0PUJn2Hg",
            "type": "ssh-ed25519",
            "comment": "muse-aircreach-ubuntu",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOKljA6/L2GJ5vCx4nmKDEG2v7TEAyEFqGmOGKa6Jw2R muse-aircreach-ubuntu",
            "added_at": "2026-12-10T12:53:00+00:00",
            "added_by": "user-paste",
            "purpose": "Muse 直连 SSH（airctl 管理）",
            "status": "active",
            "expires_at": null,
            "last_seen_at": "2026-12-10T13:00:00+00:00",
            "last_seen_from": "198.19.0.1"
          }
        ]
      }
    ],
    "sshd": {
      "port": 22,
      "permit_root_login": "without-password",
      "password_authentication": false,
      "pubkey_authentication": true,
      "config_source": "/etc/ssh/sshd_config + /etc/ssh/sshd_config.d/60-cloudimg-settings.conf",
      "config_hash": "<sha256 of effective config, for drift detection>",
      "last_checked_at": "2026-12-10T13:00:00+00:00"
    }
  }
}
```

字段规则：

- 每个登录用户都有记录（全用户模型，见 §3.6）：`managed` 对所有用户都是 `true`——没有用户是永久“不管”的。`login_allowed`（该用户是否可 SSH 登录）与 `policy`（管理策略备注）说明每个用户的不同：ops 不登录、opc 是遗留、root 最严规则。
- `fingerprint` 是主键（同一用户下唯一）。`public_key` 是公钥**全文**——公钥本身就是公开的，可以存；但**私钥、密码、token 一律不存**，字段都不留。
- `status`：`active`（在用）/ `disabled`（已禁用但保留在文件里，行首加 `#` 注释掉，不删除原文）/ `revoked`（已从文件移除，记录保留在清单历史里备查）。
- `added_by`：`user-paste`（用户自己贴的，如 Muse 密钥）/ `airctl`（airctl 经特权 helper 写入的）/ `external`（发现时已存在、来源不明，如 opc 或旧密钥）。来源不明的一律标 `external`，不冒充是 airctl 加的。**`added_by` 是 KEY 级别的来源，不是 USER 级别的排除**：它决定这把 key 能不能被 airctl 改（见 §3.7 所有权边界），不决定这个用户管不管——root / opc 的 key 是 external，但用户本身是托管的。
- `options`：authorized_keys 行的 options 前缀原文（无则 `""`）。airctl **不创建**带 options 的 key（`add` 只接受裸公钥行），但发现时已存在的 options 行**原样登记、原样渲染**：root / opc 的 `aircreach-tokyo` key 行就带 options 前缀（`no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo ...;exit 142"`，云镜像的强制限制，引号里含空格）。改写时剥掉 options 会改变这把 key 的安全属性，所以全量重写必须把原行全文写回去；解析时按 keytype 定位 options 前缀，不按空白切分（引号里的空格会切错）。
- `last_seen_at` / `last_seen_from`：只从 sshd 日志 / `lastlog` / 观测时读到的已建立连接里取，**不主动追踪用户行为**；没有就留空，不编造。
- `expires_at`：可选；到期后 `status` 只报 drift，不自动删（删密钥是破坏性操作，必须用户确认）。

### 3.3 生命周期状态机

```
                ┌──────────────┐
                │  propose     │  提出：公钥 + 用户 + 用途（CLI 输入，不写文件）
                └──────┬───────┘
                       │ 用户确认
                       ▼
                ┌──────────────┐
                │  add         │  特权 helper 原子写入 authorized_keys（先备份）
                └──────┬───────┘
                       │ 校验：指纹对得上 + 权限 0700/0600 + 行数符合预期
                       ▼
                ┌──────────────┐
                │  verify      │  实际登录验证（ssh -i 测试或用户确认已登录）
                └──────┬───────┘
                       │ 通过 → active
                       ▼
                ┌──────────────┐
                │  active      │  在用：status 定期核对文件与清单是否一致
                └──────┬───────┘
                       │ 轮换 / 禁用 / 吊销（均需用户确认）
              ┌────────┼────────┐
              ▼        ▼        ▼
        ┌─────────┐ ┌────────┐ ┌─────────┐
        │ rotate  │ │disable │ │ revoke  │
        │ 新 key  │ │行首加 # │ │从文件移除│
        │ 加进来，│ │保留原文 │ │记录留清单│
        │ 旧 key  │ │        │ │历史备查 │
        │ 标过期  │ │        │ │         │
        └────┬────┘ └───┬────┘ └────┬────┘
             │          │           │
             ▼          ▼           ▼
        ┌─────────┐ ┌────────┐ ┌─────────┐
        │ active  │ │disabled│ │ revoked │
        │（新）   │ │（可恢复）│ │（终态）  │
        └─────────┘ └────────┘ └─────────┘
```

- **rotate（轮换）**：先加新 key、验证新 key 能登录，再把旧 key 标 `disabled` / `revoked`。任何时候不断掉唯一可用的登录 key——**操作前检查**：如果这是该用户唯一一把 `active` key，吊销/禁用必须先有替代 key 已验证通过，否则拒绝。**保护是 PER USER 的**：只看该用户自己的 active 密钥数，别的用户有多少把 key 与此无关；root 也一样受保护，而且更严（见 §3.6）。
- **所有权边界**：disable / enable / revoke / rotate 旧 key 只对 airctl 自己创建的 key（`added_by=airctl`）生效；`user-paste` / `external` 的 key 对 airctl 是只读的——只登记、只观测，不改文件（见 §3.7）。
- **disable（禁用）**：行首加 `#`，原文保留，可一键恢复；用于“先停用、确认没影响再删”。
- **revoke（吊销）**：从文件移除；清单记录保留（状态 `revoked`），不删历史。
- **remove（删除记录）**：只删清单里的历史记录，不碰文件；文件里的 key 只能通过 revoke 移除。两个动作不混在一起。
- **漂移**：文件里有、清单里没有的 key → `unregistered_key`（warn）；清单里有、文件里没有的 → `missing_key`（error）；指纹对得上但公钥文本被改过 → `key_changed`（error）；权限不是 0700/0600 → `ssh_perms`（error）。全部进 `status` 的 drift，不自动修复。

### 3.4 关键设计点

**（a）`authorized_keys` 怎么写——特权 helper 是唯一写入口。**

- 新增特权 action：`ssh.authorized_keys`（写）和 `ssh.read_keys`（读）。写请求的 payload 只能是 `{user, keys: [完整公钥行列表]}`——**全量重写，不做行级追加拼接**。理由：追加（append）看似安全，实则无法处理“吊销某一把、禁用某一把”；全量重写 + 改前备份 + 改后校验，才是可验证的。文件写操作本身是原子的（写临时文件 → `fsync` → `os.replace` → 再校验一次）。
- root 侧重新校验：用户名在可写列表里（`ubuntu` / `root` / `opc`，见 §3.6；`ops` 不作 SSH 登录，不可写）；每行公钥格式合法（`ssh-keygen -l -f` 能读出指纹；带 options 前缀的行按原行全文校验、原样写回，不剥 options）；家目录路径在白名单内（`root` 是 `/root`，其余是 `/home/<user>`）；写完后 `stat` 校验 `.ssh` 0700、`authorized_keys` 0600、属主正确，不对就回滚备份。**root 的写操作走同一条全量重写路径**，不另开后门；root 的额外限制在服务层（最严规则，见 §3.6），不在 helper 里区别对待——helper 只保证“写得对”，服务层保证“该不该写”。
- **ops 用户的特殊情况**：ops 家目录是 `/aircreach` 本身，没有 `.ssh`。设计上分两条路，默认走第一条：
  1. ops **不作为 SSH 登录用户**：SSH 登录只用 `ubuntu`（再 `sudo -u ops` 干活），ops 的 key 不登记、不写文件。这是当前实际做法，保持现状。清单里 ops 仍有记录（`login_allowed=false`，见 §3.6），记录本身不是“不管”，只是策略为不登录。
  2. 如将来 ops 必须能直接 SSH 登录，再单独决定家目录方案（` /aircreach/.ssh` 会污染根目录，不可接受；备选是给 ops 一个独立家目录或 `AuthorizedKeysFile` 指向别处）——**本文不预设结论，列为开放问题 Q2**。
- 备份：每次写之前，把 `authorized_keys` 旧文件 + 清单 `ssh` 段快照一起拷进 `/aircreach/backups/<日期>-ssh-keys/`，文件名含时间戳和操作名。

**（b）`sshd_config` 怎么管——管得少、测了再重载。**

- 分三类设置，权限不同：
  - **托管（airctl 可改）**：`Port`、`PermitRootLogin`、`PasswordAuthentication`、`PubkeyAuthentication`、`MaxAuthTries`、`LoginGraceTime`、`ClientAliveInterval`。改这些必须走 `sshd.config` 特权 action，且只改 `sshd_config.d/` 下 airctl 自己的 drop-in 文件（例如 `99-airctl.conf`），**不直接改 `/etc/ssh/sshd_config` 本体**，不碰云镜像的 `60-cloudimg-settings.conf`。这样回滚就是删一个文件。
  - **只读观测**：其余所有生效设置（`sshd -T` 输出）。`status` 把生效值和清单里记录的期望值对照，不一致就报 drift；airctl 不改它们。
  - **禁区**：`AuthorizedKeysFile`、`AuthorizedKeysCommand`、`HostKey`、`PermitTunnel`、`PermitUserEnvironment`——airctl 不碰，改了可能把自己锁在门外或引入命令执行。
- 改配置的流程（缺一不可）：写 drop-in → `sshd -t` 校验 → 校验失败则删除 drop-in、拒绝继续 → 校验通过后 `systemctl reload ssh`（**reload，不是 restart**，不断已建立的连接；本机 sshd 跑在 `ssh.service` 下，ExecReload 是 `sshd -t` + `kill -HUP`）→ `sshd -T` 再读一次生效值，和期望值对上才算成功 → 写入清单 `sshd.config_hash`。
- 回滚：删 drop-in → `sshd -t` → `reload` → 再读生效值。任何一步失败都停在“配置未变”的安全状态，不继续往下走。

**（c）登录验证——不替用户编造“已验证”。**

- `verify` 分两档：① **实测**：用对应私钥 `ssh -i <key> -o BatchMode=yes ubuntu@127.0.0.1 true`（或从 Muse 侧直连）返回 0；② **用户确认**：用户自己登录成功后口头确认。① 优先；① 做不到时用 ②，但状态里要写明是“用户确认”，不是“实测通过”。
- 私钥在哪里，验证就在哪里发起：Muse 的私钥只在 Muse 本机，验证只能由 Muse 发起或由用户自己发起；**私钥不传到服务器上**，airctl 不提供“把私钥传上来我帮你验”的路径。
- 密码、一次性验证码不在聊天里出现；API key / token 同理（见 §1.3 原则 5 和既有安全规则）。

**（d）一键迁移——清单就是迁移包。**

- 迁到新服务器时，airctl 从清单 `ssh` 段读出每个用户的公钥全文 + 元数据，在新服务器上按同一流程重写 `authorized_keys`（特权 helper、全量重写、备份、校验）。私钥不参与迁移——新服务器上的登录方用自己原来的私钥登录，不需要把私钥拷过去。
- 迁移前检查：目标用户存在、家目录存在、旧服务器上该 key 状态是 `active`（`disabled` / `revoked` 的不迁）。

### 3.5 CLI 形状（设计，不实现）

```text
airctl ssh list                        # 列出用户与密钥（只显示指纹、注释、状态，不打印公钥全文）
airctl ssh show <user>                 # 某用户的密钥明细
airctl ssh adopt-all-users             # 把已有 ssh 段升级到全用户模型（只写清单，不改文件）
airctl ssh add --user ubuntu --key-file <pubkey> --name <name> --purpose <用途>
airctl ssh verify --user ubuntu --name <name>
airctl ssh disable --user ubuntu --name <name>
airctl ssh enable --user ubuntu --name <name>
airctl ssh revoke --user ubuntu --name <name> [--yes]
airctl ssh rotate --user ubuntu --old <name> --key-file <new-pubkey> --name <new-name>
airctl ssh revoke <指纹> [--yes] [--confirm-root]   # root 的吊销/禁用另须 --confirm-root
airctl ssh config show                # 生效的 sshd 配置（sshd -T 的托管项 + 只读项）
airctl ssh config set --port 22 --permit-root-login without-password [--yes]
airctl ssh status                      # SSH 部分的状态与 drift（并入 airctl status）
```

- `--yes` 只跳过“已审阅参数”的确认，不跳过安全检查（唯一 key 保护、格式校验、`sshd -t`）。
- 所有写操作默认先打印“将要改什么、备份到哪里”，用户确认后才执行；`--yes` 时仍打印，不静默。

---

### 3.6 全用户模型：每用户策略表（Phase 5 改正）

Phase 1–2 把 root / opc 记为“已知但不管、只记数量”，那只是保守起步，不是设计。本节改正：**服务器上每个登录用户都有清单记录，`managed` 恒为 `true`，没有用户是永久“不管”的**。用户的区别只在 `login_allowed` / `policy`，key 的区别只在 `added_by`（KEY 级别的来源，见 §3.7）。发现新用户时先记录、策略待确认，不静默排除。

| 用户 | uid | 家目录 | `login_allowed` | 策略（`policy`） |
|---|---|---|---|---|
| `ubuntu` | 1001 | `/home/ubuntu` | yes | 登录用户：Muse 直连 SSH；密钥生命周期全托管。 |
| `ops` | 1002 | `/aircreach` | **no** | 管理用户，不作 SSH 登录：无 `.ssh`；登录保持关闭，除非用户明确决定（Q2）。`airctl ssh add --user ops` 拒绝；特权 helper 也拒绝写 ops 的 key。 |
| `opc` | 1000 | `/home/opc` | yes | Oracle 镜像遗留用户：密钥已登记（origin=external），不清理、不禁用，等用户决定（Q8）。`add` 可用（新 key 是 airctl 创建的）；已登记的遗留 key 只读（§3.7）。 |
| `root` | 0 | `/root` | yes | 仅密钥登录（`PermitRootLogin without-password`）：**最严规则**——吊销/禁用须有一把已验证在 live 文件里的替代密钥（不只在清单里），并且调用方显式确认（`--confirm-root`），两者缺一不可；`PermitRootLogin` 改动待用户决定（Q1）。已登记的两把遗留 key 是 external，只读（§3.7）。注意：其中 `aircreach-tokyo` 那把带 options 前缀（强制 command，提示改登 ubuntu 后 exit 142），实际上登不进 root；真正能登 root 的是另一把 `root@aircreach-tokyo-server`。 |

实施要点：

- 发现（`ssh_probe`）：`MANAGED_USERS` 是全部四个用户；每个用户的指纹都存进清单与快照（只存指纹，不存公钥全文以外的东西）。
- 特权 helper（`privileged_ops._ssh_managed_home`）：可写用户是 `ubuntu` / `root` / `opc`；家目录白名单 `root` → `/root`、其余 → `/home/<user>`；`ops` 拒绝。写路径仍是全量重写 + 备份 + 校验，root 不另开后门。
- 清单迁移：已有 ssh 段用 `airctl ssh adopt-all-users` 升级（只写清单，不改任何 `authorized_keys` 文件）：root / opc 按 origin=external 补登记 live key，ubuntu 已有记录不动，ops 记为不登录。没有 ssh 段时 `seed` 直接按全用户模型种子化。
- `diff_ssh` 按用户分别对照（`unregistered_key` / `missing_key` 都是 per user）；`airctl ssh list` 与 `airctl status` 的 SSH 小节列出全部四个用户。
- 最后-key 保护是 PER USER 的（§3.3）：只看该用户自己的 active 密钥数。root 的最严规则是它之上的加严，不是替代。

### 3.7 密钥所有权边界：airctl 只改自己创建的 key

- airctl 可以完整走生命周期（add / disable / enable / revoke / rotate）的，只是它自己创建的 key（`added_by=airctl`）。
- 用户自己贴的（`user-paste`）与发现时已存在的（`external`）key，对 airctl 是**只读**的：登记指纹与公钥、观测 drift、导出迁移都可以，但 disable / enable / revoke / rotate 旧 key 一律拒绝，由密钥所有者手工处理。拒绝发生在任何写操作之前（rotate 在加新 key 之前就拒绝，不留“一半”的状态）。
- 这条边界与最后-key 保护是两道独立的检查：前者看 key 是谁创建的，后者看该用户还剩几把 active key。root 的两把遗留 key 是 external，所以今天 airctl 不能动它们；root 的最严规则（§3.6）管的是将来 airctl 给 root 创建的 key。
- 卸载清理（待用户决定）：airctl 创建的 key 在服务卸载时应随之吊销，但用户的登录 key 必须保留、不能把人锁在门外；本设计暂不含卸载时清理步骤，待用户决定后再补。
