# airctl 架构重构计划（控制面与数据面分离）

> 日期：2026-12-12　分支：`docs/refactor-plan`（基于 `1efde62`，本地，未推送）　状态：**计划，未实施**。
>
> 其中多项后来已经落地，现行事实以 `docs/architecture/` 与 `docs/spec/` 为准。本文只作历史参考，不描述当前实现。
>
> 本文分两层：
> - **设计决定层**（第 1–14 章）：重构后系统应当是什么样、为什么。每条决定都有编号（`D-…`），并且都落到执行层的任务上。
> - **执行任务层**（第 15–17 章）：可提交的代码修改任务（`T-…`、`P-…`），每个任务写明来源决定、文件范围、要删除的旧东西和验收标准；第 16 章是总排期。
>
> 十四个待决问题和七家授权调研结论**不是核对项，而是任务来源**：第 12 章写最终决定，第 3 章写授权设计，第 15 章把它们逐条转成任务。文末第 18 章是“设计决定 → 任务”对照表。
>
> 相关文档：`docs/architecture/daemon-spi.md`（主机代理 SPI 层，本计划第 5 章说明它在新架构中的位置以及要对它做的修改）、`architecture.md`、`modules.md`、`schema.md`、`docs/spec/*`、`docs/operations/manual-migration.md`。这些文档里与本计划冲突的段落，在对应任务里改写（第 15 章各任务的“文档”一项）。

---

## 0. 结论先行

1. **控制面与数据面分离。** 控制服务（`airctl.service`，专用账号运行）持有全部业务数据：账号、角色、OIDC、审计、完整服务配置、凭据元数据、SSH 公钥元数据、网关站点、监控结论、通知、系统设置；它做授权判断，把业务配置渲染成机器意图。主机代理（`airctld.service`，root）只管机器：执行意图、记账、恢复、观测。
2. **主机代理只剩 8 张表**：`meta`、`operations`、`owned`、`services`（瘦身）、`exec_log`、`events`、`fs_items`、`fs_scans`。其余业务表全部上移到控制服务自己的 SQLite。
3. **授权重写，判断只在控制服务。** 多角色取并集；`admin` 锁死；`user` 默认角色可改可重置（预置模板只读嵌入代码 + 数据库不可变版本 + 当前生效指针）；自定义角色自由；删除 `operator` 预置预置。借鉴 Zanzibar 的 zookie，用单调递增的授权版本号保证“撤销之后不会再按旧数据放行”。
4. **主机代理只接两种调用方**：经内部通道准入的控制服务，和本机 root（应急）。非 root 的本地 CLI 经控制服务的 unix socket。
5. **OIDC 三种签名算法**（EdDSA、ES256、RS256），每种算法的密钥独立管理和轮换，旧密钥验证宽限期可配（默认 10 分钟，最小 1 分钟，热生效）。
6. **TOTP 密钥加密存储**，锁定规则可配，锁定提示继续模糊。
7. **systemd 三统一**：有厂商原件就引用，没有就给底座 unit，改动只走 drop-in；只经 D-Bus。内置 unit 默认名：主机代理 `airctld.service`、控制服务 `airctl.service`、网关 `gateway-caddy.service`。
8. **卸载收编服务时，是否重启由操作者勾选**；CLI 一律 Y/N 确认，网页两档确认。
9. **不保留任何向后兼容**（第 13 章是硬性约束）。
10. **前端（AirCLI-Web）是并行轨道 P-1**，与后端互不阻塞（第 11 章、第 16 章）。

---

## 1. 新整体架构 <a id="d1"></a>

**D-1　控制面与数据面分离。**

| | 控制面：控制服务 | 数据面：主机代理 |
|---|---|---|
| systemd unit | `airctl.service`（专用账号，非 root） | `airctld.socket` + `airctld.service`（root，socket 激活） |
| 持有的数据 | 账号、会话、角色与角色版本、角色分配、OIDC 密钥与客户端、审计、完整服务配置、审批、凭据元数据、SSH 公钥元数据、网关站点、证书元数据、监控结论、通知、系统设置 | 8 张表（第 2 章）、内部通道 CA 与内部通道密钥文件 |
| 做的判断 | 认证、授权、确认档、只读模式、业务校验、渲染 | 内部通道准入、机器安全底线（daemon-spi.md 第 7.3 节）、幂等、期望摘要比对 |
| 对外 | HTTP（经网关）、本地 unix socket（非 root CLI）、远程 CLI 回环监听、OIDC 端点 | 内部通道（控制服务）、`api.sock`（本机 root） |
| 碰机器 | 从不直接碰 | 只经 SPI（第 5 章） |

为什么这样分：
- 现在主机代理既是 root 执行者又是业务数据库的唯一持有者，业务规则的每一处缺陷都离 root 只有一步。分离之后，控制服务被攻破最多只能在“机器安全底线”以内改服务，拿不到 root。
- 授权、审计、通知这些业务功能变化最快，放在非特权进程里，改起来不碰 root 代码。
- 主机代理的意图集合小而稳定，容易做崩溃测试和契约测试。

**D-1a　调用路径。**

| 调用方 | 走哪条路 | 身份 |
|---|---|---|
| 浏览器 | 网关（Caddy）→ 控制服务 HTTP | 会话 cookie → 账号 |
| 外部服务 | 网关 → 控制服务 `/api/op/*`（Bearer OIDC 访问令牌） | `sub` → 账号 |
| 本机非 root CLI | 控制服务的 unix socket（`/run/airctl-ctl/ctl.sock`，控制服务的运行目录，0666） | SO_PEERCRED uid → 绑定的账号；未绑定的 uid 拒绝 |
| 远程 CLI | 控制服务的 TCP 监听（双向 TLS，客户端证书由内部通道 CA 签发）→ `identity login` 换会话令牌 | 会话令牌 → 账号 |
| 本机 root CLI | 业务命令同样经控制服务 socket（root 固定映射为 `admin`）；应急命令 `airctl admin …` 直连主机代理 `api.sock` | 业务侧：`admin`；应急侧：`local-root` |
| 控制服务 | 内部通道：`api.sock`（SO_PEERCRED 认控制服务账号）或 TCP + 双向 TLS | `control-service` |

`api.sock` 的权限从 0666 收紧为 0660（属主 root，属组为控制服务账号的主组）：除 root 和控制服务以外，本机任何进程都连不上主机代理。

---

## 2. 数据划分 <a id="d2"></a>

**D-2　主机代理 8 张表，业务表全部上移到控制服务自有的 SQLite。**

### 2.1 主机代理的 8 张表

| 表 | 来源 | 内容 |
|---|---|---|
| `meta` | 保留（内容重写） | 库结构标识、机器 ID、内部通道 CA 公开证书指纹 |
| `operations` | 保留 | 机器操作日志：计划、撤销步骤、状态；启动时恢复 |
| `owned` | **新增** | 受管机器对象：`kind`（`dropin`、`base-unit`、`cred-file`、`cert-file`、`proxy-config`、`sshd-fragment`、`host-user`、`host-group`）、`path`、`service`、期望摘要、渲染内容、偏差状态与发现时间 |
| `services` | 保留，瘦身 | `name`、`backend`（`systemd`/`nohup`）、unit 名或 pidfile、`origin`（收编 `adopted` / 托管 `managed`）、已应用版本号（控制服务给的 `revision`，主机代理不解释） |
| `exec_log` | **新增**（取代主机代理侧的 `audit`） | 每个意图先写后执行，哈希链，写不进就拒绝；链头定期经 SPI `Anchor` 写进 journald |
| `events` | 保留，改为发件箱 | 操作提交、unit 状态变化、owned 偏差、扫描变化；控制服务带游标来取，确认后游标前移 |
| `fs_items` | 由 `monitor_items` 改名 | 文件系统扫描快照条目 |
| `fs_scans` | 由 `monitor_scans` 改名 | 扫描记录 |

不存在的东西：没有 `originals` 表（厂商 unit 从不改动，见第 6 章）；`authorized_keys` 用带标记的托管块，不存整份文件；内部通道 CA 是文件，不进库。

### 2.2 现有 28 张表逐一归属

现有表以 `internal/adapter/sqlite/sqlite.go` 为准：`1efde62` 有 27 张，主工作目录里进行中的 OIDC 提交新增了 `settings`，共 28 张。

| 现有表 | 去向 | 说明 |
|---|---|---|
| `meta` | 主机代理保留；控制服务另建自己的 `meta` | 两个库各有一份，内容不同（控制服务侧存 `authz_revision`、预置模板摘要等） |
| `operations` | 主机代理 | |
| `services` | **拆分**：主机代理留瘦身版；完整 spec、`kind`、`note`、制品摘要进控制服务的 `services` | |
| `events` | 主机代理（发件箱） | 控制服务不再有事件总线以外的事件表 |
| `monitor_items` | 主机代理，改名 `fs_items` | `category`、`service` 这类业务归类搬到控制服务的监控结论里算，主机代理只存机器事实 |
| `monitor_scans` | 主机代理，改名 `fs_scans` | |
| `identity_accounts` | 控制服务 | 删掉 `role` 列（改由 `access_assignments` 表示，见第 3 章） |
| `identity_sessions` | 控制服务 | |
| `identity_oidc_keys` | 控制服务 | 带 `alg` 列，私钥密文由控制服务主密钥加密（第 4 章） |
| `identity_oidc_clients` | 控制服务 | 带 `sign_alg` |
| `identity_oidc_codes` | 控制服务 | |
| `access_roles` | 控制服务，重建 | 加 `builtin`、`current_version` |
| `policy_permissions` | **删除**，由控制服务的 `access_role_versions` 取代 | 规则按不可变版本整体保存 |
| `service_grants` | 控制服务 | |
| `secrets`、`secret_versions`、`secret_bindings` | 控制服务（只存元数据） | 密文文件在机器上，由主机代理写，进 owned `cred-file` |
| `sshkeys` | 控制服务（元数据） | 机器上只有 authorized_keys 的托管块 |
| `gateway_sites` | 控制服务 | |
| `monitor_findings` | 控制服务 | 由控制服务根据 `events` 和 `fs_items` 得出 |
| `notifications`、`notification_reads`、`notification_deliveries` | 控制服务 | |
| `audit` | 控制服务 | 业务审计；主机代理侧是 `exec_log` |
| `setting` | 控制服务 | 设置（`airctl setting`），各模块声明自己的项，OIDC 宽限期、登录锁定规则都在这里 |
| `users`、`groups` | 拆分：机器上的存在由主机代理 owned（`host-user`、`host-group`）记；`kind`（human/bot/system）这类业务标签进控制服务的 `host_users`、`host_groups` | |
| `drift_state` | **删除** | 偏差由 owned 的偏差状态表示；“要不要纠正”由控制服务按服务配置决定 |

用户列出的“上移 20 张”是：`identity_*` 5 张、`policy_*` 2 张、完整 `services` 规格、`service_grants`、`secrets*` 3 张、`sshkeys`、`gateway_sites`、`monitor_findings`、`notifications*` 3 张、`audit`、控制服务自己的 `meta`。核实代码后另有 `settings`、`users`、`groups` 三张也归控制服务（部分），`drift_state` 删除，归属如上表。

### 2.3 控制服务自有库

- 路径 `/var/lib/airctl/ctl.db`，由 `airctl.service` 的 `StateDirectory=airctl` 建目录（0700，属主控制服务账号），库文件 0600。WAL、`synchronous(FULL)`、单连接写，与主机代理库相同的打开参数。
- 没有 schema 版本、没有迁移：新库按 DDL 直接建，旧库部署时手工处理。
- 新表（除上面上移的以外）：`access_role_versions`、`access_assignments`、`host_users`、`host_groups`、`event_cursor`（取件游标）、证书模块的 `certs`。

---

## 3. 授权模块重新设计 <a id="d3"></a>

**D-3　授权判断只在控制服务做，按本章设计重写。** 对应第 12 章的决定 1、2、3、6（确认档元数据），执行任务组见第 15.2 节（`T-20`～`T-29`）。

### 3.1 调研：七家怎么做 <a id="d3-1"></a>

调研分两轮：第一轮看五个维度（权限模型、多角色组合、默认角色、防提权与误操作、一致性与缓存）；第二轮专看“默认角色可改可重置”。第二轮的逐家结论原样来自本次通话里发出的调研卡片；第一轮的细节在本子任务里无法读取父会话，按各系统公开文档整理。

| 系统 | 权限模型 / 多角色 | 默认角色怎么重置 | 默认权限放在哪 | 防误操作 / 防提权 | 一致性、缓存 |
|---|---|---|---|---|---|
| Kubernetes RBAC | 只有允许规则，主体的权限是所有绑定的并集；聚合 ClusterRole 用标签把小角色合进大角色 | API 服务器每次启动补回默认 ClusterRole 缺的权限和默认 Binding 缺的主体，不删多出来的；注解 `rbac.authorization.kubernetes.io/autoupdate: "false"` 可关掉；`kubectl auth reconcile --remove-extra-permissions` 对齐清单 | 写在 API 服务器程序里 | 防提权：只能授出自己已有的权限，否则要有 `escalate`/`bind` 动词 | 授权器读 informer 缓存，撤销有短暂延迟 |
| AWS IAM | 显式拒绝优先，其次允许，默认拒绝；多策略合并求值 | 客户托管策略每改一次生成新版本（最多 5 个），把旧版本“设为默认版本”就是回滚，立即生效；没有“恢复预置”；内联策略无版本 | AWS 托管策略由 AWS 维护，用户只能挂不能改 | 策略模拟器（未挂上的策略也能测）、权限边界 | 最终一致，改动传播有延迟 |
| Google Cloud IAM | 角色是权限集合，允许策略绑定成员；多绑定取并集 | 预定义角色不能改，由 Google 更新；自定义角色无版本无重置，只能停用或删除后恢复（恢复期限本次未查到） | Google 维护，etag 固定为 `AA==` | 读到 etag 再写，对不上就失败（并发控制）；从预定义角色复制出的自定义角色与原角色从此无关 | 最终一致 |
| HashiCorp Vault | 策略按路径授能力，令牌上的多条策略取并集；`deny` 优先 | 没有重置：`default` 策略不能删但能随便改，Vault 永不覆盖；`root` 不能改不能删 | 程序里，初始化时写入，之后归用户 | 审计设备全部失败就拒绝请求；建令牌可 `-no-default-policy` | 策略即时生效 |
| Open Policy Agent | 没有内置角色，全看策略代码 | 没有回滚命令，让 bundle 服务器重新下发旧版本；bundle 带 revision；`persist` 只为离线启动 | 策略代码和数据，可进 Git、可签名 | 代码评审、测试、签名；决策日志记下 bundle revision | 每个决策可追溯到 bundle revision |
| Casbin | 模型文件 + 策略存储，`g` 规则做角色继承 | 无内置重置，自己换回默认策略再 `LoadPolicy()` | 模型文件和策略存储（CSV 或数据库） | 无内置保护；`EnforceEx` 返回命中的规则，可用来试判 | 内存中的策略，需要自己重新加载 |
| Zanzibar / SpiceDB / OpenFGA | 关系元组 + 命名空间配置，角色之间是关系包含（member 包含 viewer），不复制 | OpenFGA：授权模型不可变，每写一次得到新 ID，生产固定 ID，回滚就是把 ID 改回旧的（关系数据本身无版本）；SpiceDB `WriteSchema` 整体替换并挡住破坏类型安全的修改（有无内置历史本次未查到）；Zanzibar 有关系变更 changelog，论文未写配置怎么回滚 | 模型 / schema | OpenFGA 建议影子检查：新旧模型同时判断，对比后再切换 | **zookie**（见 3.3） |

### 3.2 借鉴清单 <a id="d3-2"></a>

| 借鉴 | 来源 | 在 airctl 里怎么用 | 落到任务 |
|---|---|---|---|
| 只有允许规则，多绑定取并集 | K8s RBAC、GCP IAM、Vault | 账号可挂多个角色，权限取并集；不做用户可配置的 deny | `T-20` |
| 默认角色由代码定义 | K8s RBAC（程序内默认）、AWS 托管策略、GCP 预定义角色 | `member` 的预置模板嵌入代码、只读；`admin` 完全在代码里、锁死 | `T-21`、`T-25` |
| 不可变版本 + 指针，“设为默认版本”即回滚 | AWS 客户托管策略版本、OpenFGA 不可变模型 ID | `access_role_versions` 只追加，`access_roles.current_version` 是指针 | `T-22` |
| 写入带版本号，对不上就拒绝 | GCP etag | 修改、重置、回滚都必须带 `--expect-version` | `T-22` |
| 默认变化时不偷偷改用户的配置 | Vault 永不覆盖（对照 K8s 启动补齐） | 升级带来新预置默认时只通知、不自动补 | `T-23` |
| 防提权：不能授出自己没有的权限 | K8s RBAC escalate 检查 | 改角色、分配角色前检查操作者自己是否持有这些权限 | `T-27` |
| 改前看差异、只试不写 | K8s `auth reconcile`、AWS 策略模拟器、OpenFGA 影子检查 | 差异预览、`--dry-run`、影响账号数 | `T-27` |
| 判定可解释 | Casbin `EnforceEx`、AWS 策略模拟器 | `policy explain` 返回命中的角色、角色版本和规则，或拒绝原因 | `T-28` |
| 决策记下所用的策略版本 | OPA 决策日志的 bundle revision | 审计每条记录 `authz_revision` 和命中的角色版本 | `T-28` |
| 角色之间“包含”而不是复制 | Zanzibar 关系包含、Casbin `g` 继承 | **不采用**：角色之间不做继承，权限并集已够用，继承会让“重置 user”影响到其他角色 | — |
| 一致性令牌 | Zanzibar zookie | 单调递增的授权版本号（3.3） | `T-26` |
| 审计失败就拒绝 | Vault 审计设备 | 两层审计都失败即拒绝（第 8.2 节） | `T-12`、`T-13` |

### 3.3 Zanzibar zookie 与 airctl 的授权版本号 <a id="d3-3"></a>

**它解决什么。** Zanzibar 论文里的“新敌人”问题：先把 Bob 从文档的可见列表里移除，再往文档里加新内容。如果检查权限时用的是撤销之前的旧快照，Bob 就会看到撤销之后才加的内容，也就是被误放行。根源是“判断所用的数据”可能比“刚刚完成的撤销”更旧。

**机制。** 写入关系（ACL 变更）时，Zanzibar 返回一个 zookie，里面编码了这次写入的全局时间戳。客户端把 zookie 和受保护的内容存在一起；之后检查权限时带上它，Zanzibar 保证用**不旧于该时间戳**的数据判断，否则等待或拒绝。这样既能用缓存和副本提速，又不会因为数据太旧而误放行。

**airctl 怎么借鉴。**
- 控制服务库的 `meta` 里有一个 `authz_revision`（64 位整数，只增不减）。ctl.db 的触发器在变更所在的**同一个事务里**把它加一：角色的创建和删除、角色版本的发布（创建、修改、重置、回滚）、角色分配的增减、账号停用、启用或删除、账号与主机账号的绑定和解绑。写在触发器里，任何写路径都不会漏；一次请求改了几行就加几，只保证单调。
- 每次授权判断都在一个读事务里读出当前 `authz_revision`、账号行（不存在或已停用直接拒绝）、账号的角色和这些角色的生效版本，用同一个快照求值。解析调用方时给出的角色不参与判断（解析在更早的事务里）；root 不是库里的账号，固定持有 `admin`。
- 每个成功回复的信封带 `authz_revision`：读和流用判断时的值；写操作用处理完成后重新读出的值，因此不旧于它自己的变更（变更授权数据的操作拿到的就是变更后的新值）。
- 审计每条记录带 `authz_revision` 和命中的角色版本（`user@7` 这种写法），事后能复现“当时按哪一版权限放行或拒绝”。

**单机单库 SQLite 下哪些天然满足、哪些要显式做。**

| 方面 | 天然满足吗 | 说明 |
|---|---|---|
| 判断时读到最新的授权数据 | 是 | 只有一个 SQLite 库、一个写连接；WAL 模式下，提交后开始的读事务一定看得到这次提交。不需要客户端回传 zookie |
| 一次判断内部的一致性 | 是，但要显式用一个读事务 | 角色、版本、分配必须在同一个读事务里读，否则可能拼出两个版本的混合体（`T-26` 的测试覆盖） |
| 网页会话 | **要显式做** | 会话里只存账号名，不存角色或权限；每个请求重新判断。禁止为了快把权限放进会话或 cookie |
| OIDC 访问令牌 | **要显式做** | 令牌里只有 `sub`，不放角色或权限声明；控制服务每次按 `sub` 重新判断，撤销立即生效 |
| 长连接（日志跟随、事件流） | **要显式做** | 连接建立时记下 `authz_revision`；每推一条消息前比较，版本变了就重新判断，不再有权限就断开 |
| 主机代理 | **要显式做** | 主机代理不做授权、不缓存任何授权结果；它只看内部通道调用方是 `control-service` 还是 `local-root` |
| 客户端的权限事实 | **要显式做** | 网页按 `access.capabilities` / `access.check` 决定显示与禁用，二者与 dispatcher 同一条判定路径、同一个快照；HTTP 入口每个应答（含错误）都带 `authz_revision`，客户端见它增长就重新取，不靠超时。显示只是提示，每个请求仍由 dispatcher 重新判断 |
| 授权缓存 | 不做 | 本机单库求值很便宜；缓存是“新敌人”问题的来源，所以不做（D-3 的“不做授权缓存”） |

### 3.4 角色模型 <a id="d3-4"></a>

| 角色 | 是什么 | 可改 | 可删 | 存在哪 |
|---|---|---|---|---|
| `admin` | 全部权限 | 否（锁死） | 否 | 只在代码里；库里 `access_roles` 有一行 `builtin=1` 只为外键和分配，没有版本行 |
| `user`（原 `member`） | 默认角色：预置内容是公开读和本人资源 | 是（按版本） | 否 | 预置模板在代码里；生效内容在 `access_role_versions` |
| 自定义角色 | 管理员自由创建 | 是（按版本） | 是（还有分配时拒绝） | `access_role_versions` |

- **删除 `operator` 预置预置**：建库时不再种任何自定义角色。需要运维角色时管理员自己建。
- **多角色并集**（第 12 章决定 2）：`access_assignments(account, role)`；一个账号可以挂多个角色，权限是它们当前生效版本的并集。没有任何角色的账号只有“本人资源”（`OwnerOrAdmin` 类的本人部分）。
- **操作类别**：`AdminOnly`（只有 `admin` 能做，任何其他角色——包括 `user` 和自定义角色——都不能加进去）、`Internal`（只由控制服务经内部通道使用，任何角色都不能加）、`ServiceOp`、`OwnerOrAdmin`、`Public`。往非 admin 角色里加 `AdminOnly` 或 `Internal` 操作的请求，直接以 `AIR-INVALID` 拒绝，代码里写死。
- **选择器只做精确匹配**：服务名列表、服务种类列表、`plain_only`；不支持通配符和正则。
- **不做用户可配置的 deny 规则。**

### 3.5 `member` 角色可改可重置：不可变版本 + 指针 <a id="d3-5"></a>

（第 12 章决定 3；任务 `T-21`、`T-22`。）

- **预置模板只读嵌入代码**：`control/domain/policy` 里定义 `user` 的预置规则和它的内容摘要（规则规范化 JSON 的 sha256）。不进数据库，不能被改。
- **数据库不可变版本**：`access_role_versions(role, version, rules, digest, source, template_digest, created_by, created_at)`，主键 `(role, version)`，只插入、从不更新或删除。`source` 取 `factory`（建库时）、`edit`、`reset`、`rollback`。
- **当前生效指针**：`access_roles.current_version`。
- **修改** = 追加一个新版本并把指针指过去；**重置** = 把预置内容发布为一个新版本（`source=reset`）；**回滚** = 把指针指回某个旧版本（同时追加一条 `source=rollback` 的版本记录，内容复制旧版本，保证“指针变化”本身也在版本历史里可见）。
- **并发**：修改、重置、回滚都必须带 `expect_version`（CLI `--expect-version N`，网页自动带上页面加载时的版本），和当前指针不符就 `AIR-CONFLICT`。
- 三种动作都增加 `authz_revision`，都写审计（旧版本号与摘要、新版本号与摘要、来源）。
- 命令：`airctl access role show NAME`、`access role history NAME`、`access role edit NAME --expect-version N …`、`access role reset user --expect-version N`、`access role rollback NAME --to M --expect-version N`，都支持 `--dry-run`。

### 3.6 升级带来新预置默认：只提示，不自动补 <a id="d3-6"></a>

（第 12 章决定 3；任务 `T-23`。）

- 控制服务启动时比较代码里 `user` 预置模板的摘要和 `access_template` 记下的摘要。不同就记一条待定提示并发一条通知（受众 `admins`，去重键 `access.template.user:<新摘要>`），内容是预置规则的差异（多了哪些操作、少了哪些操作），并提示可以用 `access role reset user` 采用新默认或 `access template dismiss` 忽略。
- **无论 `user` 当前是不是预置内容，都不自动改动生效版本。**
- 为什么不学 K8s 的启动补齐：K8s 补齐的前提是“默认角色的规则归系统管”，用户扩展走聚合的另一个角色；而 airctl 明确让管理员改 `user` 本身，自动补齐会悄悄放大权限（新操作在管理员不知情时进入所有账号），而且只补不删，管理员收紧过的权限也可能被补回来。
- 为什么不完全学 Vault 的永不覆盖：Vault 不告诉用户默认变了，管理员只能自己去比对。airctl 保留“永不覆盖”，再加上通知和差异，加上一键重置。

### 3.7 改前差异、dry-run、防提权 <a id="d3-7"></a>

（任务 `T-27`。）

- **差异预览**：修改、重置、回滚、角色分配之前，先算出新旧规则差异（多出和减少的操作 × 选择器），以及受影响的账号数。网页先展示差异再确认（高危，按住）；CLI 打印差异后 Y/N。
- **`--dry-run`**：只算差异和影响，不写库，不增加 `authz_revision`，写一条 `outcome=dry-run` 的审计。
- **防提权**：操作者要把某个权限放进角色或把某个角色分配给账号，自己必须已经持有这些权限（`admin` 自然满足）。不满足时返回 `AIR-DENIED`，拒绝原因写清缺哪些权限。

### 3.8 explain 与审计 <a id="d3-8"></a>

（任务 `T-28`。）

- `airctl access explain [--subject 账号] OP [资源]`：返回允许或拒绝、所用的 `authz_revision`、命中的角色和角色版本、命中的规则；拒绝时给出原因（`no-role`、`admin-required`、`out-of-scope`、`account-disabled` 等固定词）。网页的按钮可用状态也用它（第 11 章）。
- 审计每条记录新增 `authz_revision`、`roles`（命中的“角色@版本”列表）、`reason`（拒绝原因，固定词）。

### 3.9 授权放在哪：调用方与边界 <a id="d3-9"></a>

- 只有控制服务做授权判断（第 12 章决定 1）。主机代理只接受内部通道准入的控制服务（`control-service`）和本机 root（`local-root`），不认识账号和角色。
- 本机 CLI：root 的业务命令经控制服务 socket，固定映射为 `admin`（决定 4：root 不是账号，不能网页登录）；非 root 按 SO_PEERCRED 的 uid 找绑定账号，未绑定拒绝（决定 5）。
- 确认档（`none`/`standard`/`critical`）仍然写在操作表里，由控制服务校验（第 7 章）。

---

## 4. 身份：OIDC 与 TOTP <a id="d4"></a>

### 4.1 OIDC 三种签名算法 <a id="d4-1"></a>

**D-4　OIDC 签名支持 EdDSA（Ed25519）、ES256（P-256）、RS256（RSA 3072 位）。**（第 12 章决定 7；任务 `T-40`。）

- JWKS（`/oidc/jwks`）列出三种算法当前在用的密钥和仍在宽限期内的旧密钥，每把带 `kid`、`alg`、`use=sig`。发现文档的 `id_token_signing_alg_values_supported` 列出三种。
- 每个 OIDC 客户端登记时选签名算法（`sign_alg`，默认 EdDSA）；授权码流程和客户端凭据流程都按客户端的算法签名，验签按令牌头的 `kid` 找密钥并核对 `alg` 一致（拒绝 `none` 和算法不符）。
- **每种算法的密钥独立管理**：`identity_oidc_keys` 带 `alg`；`airctl identity oidc key rotate --alg ES256` 只轮换这一种。
- 令牌只带 `sub` 和 JWT 自身的声明，不带角色或权限：每个请求按账号当时的角色重新判断（3.3）。
- 实现在控制服务：表 `identity_oidc_keys.alg`、`identity_oidc_clients.sign_alg` 在 ctl.db，私钥用控制服务主密钥加密（4.3）。

### 4.2 轮换宽限期可配 <a id="d4-2"></a>

**D-5　旧签名密钥的验证宽限期可配。**（第 12 章决定 8；任务 `T-41`。）

- 系统设置 `identity.oidc.rotation_grace_seconds`：默认 600（10 分钟），最小 60（1 分钟），最大 86400。宽限期不落库：旧密钥按“换下时刻 + 当前设置值”判断是否仍可验证。
- 存在控制服务的 `settings` 表，与 `airctl setting system` 同一套；改动即时生效，不重启：清扫与 JWKS 每次都读当前设置（读事务内），不在启动时缓存。

### 4.3 控制服务主密钥与 systemd-creds <a id="d4-3"></a>

**D-6　OIDC 私钥和 TOTP 密钥用控制服务主密钥加密入库；主密钥是 systemd-creds 密文，启动时经 `LoadCredentialEncrypted` 解密交给控制服务。**

- 问题：OIDC 私钥和 TOTP 密钥上移到非 root 的控制服务后，控制服务不能直接用主机密钥做 systemd-creds 加解密（主机密钥只有 root 能读）；daemon-spi.md 也规定 `Creds.Open` 只给内部通道 CA 用。
- 方案：安装时主机代理生成 32 字节主密钥，经 `cred.seal` 意图（generate 来源，方案见 [15.12](#t-credseal)）封存为 `/aircreach/.airctl/secrets/creds/airctl/ctl-master.cred`（owned `cred-file`）；控制服务 unit（`web.control_unit`）的 drop-in `airctl-master-key.conf` 写 `LoadCredentialEncrypted=ctl-master:<该路径>`。systemd 在启动控制服务时解密，明文只出现在 `$CREDENTIALS_DIRECTORY`（只有该服务可读的内存文件系统）。
- 控制服务用主密钥做 AES-256-GCM 加密每条记录，附加数据是“表名 + 主键 + 算法”，防止把一条密文挪到另一行。
- 效果：只拿到 `ctl.db` 文件的人（包括备份泄露）解不开；本机 root 仍可用主机密钥解出主密钥——这是 systemd-creds 本身的边界，文档和验收里如实写明。
- 主密钥轮换 `airctl system control rekey`（管理员）分三步，每步可单独崩溃恢复：
  1. 主机代理操作 `system.control.rekey`：`cred.seal` generate 封存 `ctl-master-next`，drop-in 增加 `LoadCredentialEncrypted=ctl-master-next:<路径>`，D-Bus 重载；提交后先回执再重启控制服务。崩溃回滚删除新密文、恢复 drop-in 并重载。
  2. 控制服务启动时同时载入两把钥：`meta.master_key_id` 等于当前钥的 ID 时，先写审计意图（写不进就拒绝启动），再在一个写事务里按 `port.SealedColumns` 登记的全部封存列，用当前钥解开、用 next 钥重新封存，并把 ID 改为 next 钥的 ID，最后写审计结果（意图与结果都进哈希链）；ID 已等于 next 钥时跳过重新封存；随后经内部通道请求转正，转正前服务用 next 钥运行。
  3. 主机代理操作 `system.control.rekey.promote`（内部通道）：next 密文替换正式密文、删除 next 文件、drop-in 回到一行、重载，提交后先回执再重启控制服务；next 已不存在时直接回成功（幂等），由控制服务在启动时核对已载入的钥 ID 与 meta 一致，不一致拒绝启动。
- 钥 ID 是 `HKDF-SHA256(主密钥, 无盐, "airctl ctl master key id")` 的 16 字节，不是密钥哈希的前缀，也不是密钥本身。建库时在建 schema 的同一个事务里写入 `meta.master_key_id`（当前钥的 ID），启动时没有任何额外的写事务；记录的 ID 与载入的钥都对不上时拒绝启动。

### 4.4 TOTP <a id="d4-4"></a>

**D-7　TOTP 密钥加密存储，锁定规则可配，提示模糊。**（第 12 章决定 10；任务 `T-50`～`T-52`。）

- `identity_accounts.totp_secret`、`totp_pending` 存主密钥加密后的密文（4.3）。
- 系统设置 `identity.login.max_failures`（默认 5，范围 3～20）、`identity.login.lock_seconds`（默认 900，范围 60～86400），即时生效。
- 失败回答不分原因：口令错、验证码错、账号不存在（含停用、未设口令）、已锁定都回同一个 `AIR-DENIED` 和同一句话（"sign-in refused: wrong user name, password or code, or the account is locked for now"），不给解锁时间；每种失败都做恰好一次口令哈希校验（没有账号时对一个诱饵哈希校验；诱饵哈希在控制服务启动时由组合根生成，任何一次登录都不再额外做哈希），响应时间不泄露原因。真实原因只写进审计结果的 `reason_code`（`login-bad-password`、`login-bad-code`、`login-no-account`、`login-locked`，经 `fault.WithReason` 带给分发器）。已实现（T-52）：`TestLoginFailureIndistinguishable`、`TestLoginFailureAuditedWithReason`，harness `TestI_LoginLockoutAndTOTP` 核对锁定与不存在账号的回答一致、审计原因不同。
- 旧的明文 TOTP 密钥不迁移：部署时让已绑定 TOTP 的账号重新绑定（manual-migration.md 写操作步骤，仅作参考说明）。
- 已实现（T-50、T-51）：两列登记在 `port.SealedColumns`（绑定 `(identity_accounts, 账号, totp)`，rekey 自动覆盖）；`totp begin` 封存后入库、明文只在回答里出现一次，confirm、login、disable 解开校验后清零；`domain/identity.Lockout` 取代 `MaxFailures`、`LockFor` 两个常量，规则在每次失败时从设置现读。表结构不变（列本来就是 BLOB），没有迁移代码。测试：`TestTOTPSecretEncryptedAtRest`、`TestLockoutDefaults`、`TestLockoutConfigurableBounds`、`TestLockoutHotReload`、harness `TestI_LoginLockoutAndTOTP`（明文扫描）与 `TestSYS_CTLRekey`（轮换前绑定的 TOTP 轮换后仍能登录）。

---

## 5. SPI 层与新架构 <a id="d5"></a>

**D-8　主机代理碰机器只经 SPI；默认实现名为中性的 `host`。** 设计全文见 `docs/architecture/daemon-spi.md`（接口 `Exec`、`Files`、`AsUser`、`Units`、`UnitFiles`、`Backend`、`Processes`、`Ports`、`Accounts`、`Creds`、`Sshd`、`Proxy`、`TreeWatch`/`TreeScan`、`Containers`、`Packages`、`Anchor`，集合 `port.Set`；默认实现 `internal/host/*`；测试替身 `testkit/hostfake`；契约测试 `spi/spitest`；archtest 规则 `spi-imports`、`spi-neutral`、`spi-callers`、`creds-open`；只允许编译期组装或按配置在已编译实现中选择）。

和新架构的关系：
- SPI 是数据面最底下的一层：控制服务 → 内部通道 → 准入 → 分派 → `exec_log` → 意图处理器与协调（`operations`、`owned`、`events`）→ SPI → `host/*` → 原语 → 机器。
- **记账在 SPI 之上**：8 张表由分派层和协调层写，SPI 实现不 import 存储、不碰数据库。所以替换实现不会绕过 `exec_log` 和 `operations`。
- SPI 里没有任何业务名词，这正是控制面与数据面分离在代码层的体现。

**对 daemon-spi.md 做的修改**（任务 `T-90`，已完成）：
1. 第 0 节和全文：主机代理 unit 名写为 `airctld.socket`/`airctld.service`，控制服务为 `airctl.service`（第 6 章）。
2. 第 1 节分层图：补上“非 root 本地 CLI 经控制服务 socket”这条路径；`api.sock` 权限改为 0660（root:控制服务主组）。
3. 第 3.7 节 `Creds`：补充控制服务主密钥由 `cred.seal` 封存、经 `LoadCredentialEncrypted` 交付（第 4.3 节）；`Open` 仍只给 `app/linkca`。
4. 第 6.2 节表格最后一行：只读原语的 `exec_log` 写失败从“只记日志，不拦截”改为**拒绝**（第 8.2 节，审计两层都失败即拒绝）。
5. 第 7.2 节：`unit.dropin.remove` 的 `then` 明确取 `restart` 或 `none`，由控制服务按操作者的勾选传入（第 7.1 节）；内置服务的 unit 名有默认值（第 6.2 节）。
6. 第 8 节“会过时的现有段落”删除：文档只写当前代码的最终状态，各文档按 `T-92` 直接改写，不再在 daemon-spi.md 里列待改清单。

---

## 6. systemd 三统一与内置 unit <a id="d6"></a>

### 6.1 三统一原则

**D-9　有厂商原件就引用；没有就给底座 unit；改动只走 drop-in。**（第 12 章决定 11；任务 `T-60`。）

1. **有原件引用**：unit 已有厂商片段（`/usr/lib/systemd/system`、`/lib/systemd/system` 等）就不写整份 unit，原件一个字节都不碰。
2. **没原件给底座**：写最小底座 unit 到 `unit_dir`，首行 `# airctl base unit`，保留 `[Install] WantedBy=multi-user.target`（systemd 257 上只有 drop-in 没有片段时服务加载不起来）。
3. **改动只走 drop-in**：`<服务>.service.d/50-airctl.conf`；drop-in 里不加 `ExecReload`。
- 只经 D-Bus `org.freedesktop.systemd1` 管理和读取，不解析 `systemctl` 文本；外部程序只经 `execx` 固定 argv，不用 `sh -c`。
- 底座 unit 和 drop-in 都进 owned（`base-unit`、`dropin`），偏差由 owned 发现。
- 已核对（T-60）：主机代理 `unit.dropin.apply` 经 D-Bus 读 `FragmentPath` 决定是否写底座（厂商原件或管理员自己的 unit 文件都不写、不改），只写 `<unit>.d/50-airctl.conf`；控制面渲染不出 `ExecReload=`，主机代理底线（`machine.CheckDropIn` 白名单）也拒绝。测试：`TestVendorUnitUntouched`、`TestBaseUnitMarkerAndInstall`、`TestDropInOnlyPath`、`TestNoExecReloadInDropIn`（及 `TestPlanDropInFloor` 的 exec-reload 情形）；测试替身的 unit 目录加了厂商目录，按 systemd 的覆盖顺序报告 `FragmentPath`。

### 6.2 内置 unit 默认名

**D-10　内置 unit 有默认值，配置可覆盖。**（第 12 章决定 13；任务 `T-61`～`T-63`。）

| 角色 | 默认 unit | 配置项 | 说明 |
|---|---|---|---|
| 主机代理 | `airctld.socket`、`airctld.service` | 无（由 `admin install` 写入，固定名） | 由 `airctld.socket`/`airctl.service` 改名；与 README、代码注释里已经在用的进程名 `airctld` 一致 |
| 控制服务 | `airctl.service` | `web.control_unit`（默认 `airctl.service`） | 改名后不再与主机代理重名 |
| 网关 | `gateway-caddy.service` | `gateway.unit`（默认 `gateway-caddy.service`） | 按三统一：系统里没有这个名字的厂商原件，所以 airctl 写底座 unit（运行发行版的 caddy 程序，配置文件路径来自 `gateway.config`）再加 drop-in；发行版自带的 `caddy.service` 部署时手工停用 |

- 核实：`internal/app/install/units.go` 里 `SocketUnit = "airctld.socket"`、`ServiceUnit = "airctl.service"`，验收测试 `test/acceptance/a_release_test.go` 等直接写 `/etc/systemd/system/airctl.service`。若控制服务默认也叫 `airctl.service` 而主机代理不改名，两者冲突。按用户口径解读并已确认：主机代理改名为 `airctld`。
- `web.control_unit`、`gateway.unit` 从“必填、无默认、缺了拒绝启动”改为“有默认值”。
- 已实现（T-61、T-62）：`install.SocketUnit`/`ServiceUnit` 为 `airctld.socket`/`airctld.service`；`install.DefaultControlUnit`、`DefaultGatewayUnit` 在解析配置时补到缺省的 `web.control_unit`、`gateway.unit`；代码、harness、文档里的旧名全部替换，不留别名、不写迁移（manual-migration 7.6 只写手工步骤）。harness 配置不再写这两个字段，按默认名运行。
- 已实现（T-63）：网关是主机代理托管的固定组件，不是登记服务。配置项 `gateway.program`（默认 `/usr/bin/caddy`）与 `gateway.user`（默认 `caddy`）；底座 unit 由主机代理按本地配置渲染，ExecStart 在底座里；网关 drop-in 走 `machine.CheckGatewayDropIn`（只许加固项），通用 `CheckDropIn` 不变；程序可信性 `machine.CheckTrustedProgram`（整条目录链 root 所有、组和其他人不可写，符号链接解析后同样检查），主机代理启动时和每次写底座前检查。`gateway.install` 一个计划三步（`gateway.register`、`gateway.base`、`gateway.dropin`）；`gateway apply` 网关未安装时拒绝，第一次 apply 启动网关；`gateway restart` 是 `gateway.restart` 计划，主机代理沿用 `SelfRestart` 先回执再重启，回执格式同 `system control restart`。fakecaddy 是独立程序 `airctl-fakecaddy`，harness 把 `gateway.program` 指向它，由底座 unit 运行；测试经 Caddy 管理接口读当前配置。卸载留到第⑥步。（COD-37 把这一套整体删除：网关改为控制服务的子进程，见下面“gateway-child 批次”。）

---

## 7. 卸载与确认交互 <a id="d7"></a>

### 7.1 卸载收编服务：勾选式确认是否重启

**D-11**（第 12 章决定 12；任务 `T-70`。）

- 卸载收编服务 = 删除 airctl 的 drop-in、daemon-reload；**是否按厂商配置重启由操作者选择**，不再总是重启。
- 网页：卸载对话框里一个勾选框“卸载后按厂商配置重启服务”，**默认不勾**；对话框说明不重启时，正在运行的进程仍带着 airctl 的配置，直到下次重启。
- CLI：`airctl service uninstall NAME [--restart|--no-restart]`；两个参数都没给且在终端里，就问“卸载后按厂商配置重启服务？[y/N]”；不在终端里又没给参数，报错退出（不猜）。
- 托管服务（airctl 的底座 unit）卸载仍是停止、禁用、删除底座和 drop-in，没有勾选项。
- 控制服务把选择落成同一个 plan 的步骤：选重启且单元在运行时，`unit.dropin.remove` 之后接 `unit.restart`；不选就只有 `unit.dropin.remove`。API 参数 `service.uninstall {name, restart}`，收编服务缺 `restart` 为 `AIR-INVALID`，托管服务给 `restart: true` 为 `AIR-INVALID`。

### 7.2 确认：CLI 统一 Y/N，网页两档

**D-12**（第 12 章决定 6，用户当场确认；任务 `T-71`、`T-72`。）

- 网页：高危操作按住确认（`critical`），普通写操作点击加确认气泡（`standard`），读操作 `none`。网页请求必须带 `confirm = "<档>:<操作>"`，与操作表一致才执行。
- CLI（本地和远程）：所有写操作统一 `[y/N]`，`--yes` 跳过；不套用网页的两档，也不要求输入操作名。
- 只读模式 `web.read_only` 只对网页请求生效。
- 确认档与只读模式只在控制服务检查：控制服务自己的操作在定义里标档，主机代理的操作由操作表（`api.Spec.Confirm`）导出档位，转发前统一检查；主机代理分派器不再有确认档（`T-71`、`T-72`）。

---

## 8. 证书与审计 <a id="d8"></a>

### 8.1 证书模块的拆分

**D-13**（任务 `T-80`～`T-82`。）

| 部分 | 放在哪 | 理由 |
|---|---|---|
| 内部通道 CA、控制服务客户端证书签发与吊销、内部通道准入（双向 TLS 的服务端验证） | 主机代理（`app/linkca`） | 准入是主机代理的信任根，不能交给被它验证的一方 |
| 站点证书元数据（名字、域名、签发者、有效期、指纹）、ACME 账号与签发流程、到期提醒 | 控制服务（`control/app/cert`、表 `certs`） | 业务数据；到期提醒复用通知 |
| 站点私钥的生成与封存、证书链落盘、运行时明文落位 | 主机代理（只读请求 `system.cert.keygen`，内部通道请求 `system.cert.place`、`system.cert.prune`，意图 `cert.key.import`、`cert.install`、`cert.remove`） | 都是机器动作；私钥的唯一可信来源在主机代理 |
| 网关配置的渲染、加载、健康检查与回滚 | 控制服务（`control/port.Gateway`，Caddy 实现 `control/adapter/caddy`） | 主机代理不认识网关程序 |

- 站点私钥的唯一可信来源是主机代理用 systemd-creds（主机密钥）封存的文件 `<root>/.airctl/secrets/certs/<name>/key.cred`；`ctl.db`、审计、日志、plan 记录里都没有私钥。网关站点只按名字引用证书。
- ACME：私钥由主机代理生成（只读请求 `system.cert.keygen`，私钥只留在主机代理内存里，以一次性 handle 暂存，有 TTL 与条数上限，签发后由 `cert.install {handle}` 取出封存落盘），只把 CSR 返给控制服务；控制服务用 `x/crypto/acme` 的 CSR 下单完成网络交互，拿到证书链后经 `cert.install` 交给主机代理。ACME 账号私钥在 `ctl.db`，用 `port.Sealer` 封存、登记 `SealedColumns`、纳入 rekey。
- 手工导入：私钥只在控制服务内存里短暂经过，经 unix 内部通道以 `cert.key.import` 交给主机代理封存；该意图带明文，沿用 15.12 的全部约束（字段敏感、持久化前脱敏、只记密文 sha256、只走 unix 内部通道、明文扫描测试 `TestCertPrivateKeyNeverStored`）。站点私钥不走 `cred.seal` 的 inline 来源，也不走 `LoadCredentialEncrypted`。
- 落位（`T-82`）：明文只在网关运行期间存在于网关 unit 的 RuntimeDirectory（tmpfs，网关账号所有）下的 `certs/`（目录 0700，文件 0600），从不落到持久盘；Caddy 配置只引用这些路径，经管理接口热加载，不重启。顺序见 modules.md“站点证书”。不用 `load_pem`：私钥会进 Caddy 配置，经管理接口 `GET /config/` 可读、被 Caddy 的 autosave 写到持久盘。
- 远程 CLI 与跨网络内部通道在双向 TLS 落地之后才允许监听非回环地址（第 12 章决定 9）。

### 8.2 审计两层都失败即拒绝

**D-14**（任务 `T-12`、`T-13`。）

- 控制服务：每个请求（读和写）先写审计意图，写不进就拒绝（`AIR-INTERNAL`，审计不可用），什么都不做；完成后写结果。
- 主机代理：每个意图先写 `exec_log`，写不进就拒绝；只读的 `state.*` 也一样（修改 daemon-spi.md 第 6.2 节）。
- 两层各自有哈希链，链头定期写进 journald；`request_id` 把两层的记录对上。
- 启动时为悬空意图补一条“进程在结果写入前停止”的结果。

---

## 9. 设计模式的使用 <a id="d9"></a>

只在能解决具体问题的地方用，下面每条都写清用在哪、为什么值得。

| 模式 | 用在哪 | 为什么值得 |
|---|---|---|
| 纯函数渲染 | 控制服务里：服务配置 → unit drop-in 与底座 unit 全文；网关站点 → Caddy 配置；sshd 片段；authorized_keys 托管块 | 输入相同输出就相同，可以对渲染结果做快照测试；渲染结果的摘要就是 owned 的期望摘要，偏差判断不用再读业务配置 |
| 适配器 | `host/*` 对 SPI；控制服务的 `control/adapter/caddy` 对网关端口 `control/port.Gateway`（Caddy 只是一个适配器），`control/adapter/sqlite` 对仓库端口 | 隔离第三方技术：换反向代理、换存储只换一个包 |
| SPI | 主机代理与机器之间（第 5 章） | 让“替换实现也必须记账”由结构保证，而不是靠自觉 |
| 事件发件箱 | 主机代理 `events` + 控制服务的取件游标（`event_cursor`） | 状态变化与事件写在同一个事务里，不会出现“改了但没通知”；控制服务宕机后按游标补取，不丢事件 |
| 工作单元（`UnitOfWork`） | 两个库的应用层都只拿到作用域化的工作单元（`port.UnitOfWork[R]`），看不到整库 | 模块只能改自己拥有的表；跨表原子提交在一个事务里 |
| 日志与恢复（`operations` + `Recoverer`） | 主机代理的每个机器改动：先写计划，副作用之前先写撤销步骤 | kill -9 后启动即可恢复到一致状态；崩溃测试按操作 × 状态点覆盖 |
| 先回执再动作（`SelfRestart`） | `system.control.restart`、主密钥轮换后重启控制服务 | 重启会断开当前连接，先把结果提交并回给调用方，再重启 |
| 命令对象（`journal.Change`，改名后在 `app/oplog`） | 跨对象的原子改动（删服务连带删审批对应的 drop-in） | 一次提交、一次恢复 |
| 幂等键 + 期望摘要（乐观并发） | plan（一组意图整组原子执行，幂等键查重，`plan.query` 补查）；角色版本的 `expect_version` | 控制服务重试不会做两遍；并发修改不会互相覆盖 |

明确不用的：插件式运行时加载（Go plugin、dlopen）、通用事件总线跨进程、ORM、依赖注入框架。

---

## 10. 零侵入与非侵入设计点 <a id="d10"></a>

| 设计点 | 方式 | 说明 |
|---|---|---|
| 收编服务只加 drop-in | 不改厂商原件 | 卸载即删 drop-in，厂商行为完整回来；没有 `originals` 表 |
| authorized_keys 托管块 | 标记段 | 只替换 airctl 的标记段，用户手写的其他行原样保留 |
| sshd 片段 | 独立片段文件 | 不改 `sshd_config` 主文件 |
| sudoers | `/etc/sudoers.d/` 下独立文件 | 不改主文件 |
| 网关与 Caddy 不持凭证 | 站点只按名字引用证书；私钥经 `LoadCredentialEncrypted` 交付 | 网关配置泄露不等于私钥泄露 |
| unit 名配置注入 | `web.control_unit`、`gateway.unit` 有默认值、可覆盖 | 代码里不写死部署细节 |
| SPI 实现的选择 | 组合根编译期组装；后端按配置名从已编译实现中选 | 业务代码不知道具体实现 |
| 机器安全底线 | `domain/machine` 的白名单，不依赖业务 | 控制服务怎么变，主机代理的底线不变 |
| 模块之间 | 端口接口 + 模块契约（拥有的仓库、提供、订阅） | 模块之间不 import 彼此 |
| 控制面与数据面 | 只经内部通道意图协议（`internal/api`） | 两边的代码树互不 import（archtest 规则） |
| 前端 | 只经控制服务 HTTP API 和契约指纹 | 前端仓库不 import 后端代码 |

---

## 11. 前端并行 <a id="d11"></a>

**D-15　前端是独立仓库 `/workspace/programs/AirCLI-Web`，与后端完全并行，没有先后依赖。**（任务组 P-1，第 15.9 节。）

- **第一阶段只做基础层**：
  - 设计 token：色板（品牌色航迹青 `#3dd6e6` 与暗色主题，来自 `docs/design/brand.md`、`dark-theme.md`）、字体层级、间距、圆角与阴影、动效参数（时长、缓动，尊重 `prefers-reduced-motion`）；
  - 基础组件：按钮、输入框、卡片、布局容器、对话框、按住确认按钮、确认气泡、勾选框、表格、空状态；
  - app-shell：视口固定外框，各区域独立滚动；
  - 模块骨架与目录结构。
- 视觉标准：“非常惊艳”。基础层的完整设计文档经用户确认之后，才开始做业务页面。
- **接口契约在哪里约定**：
  - 控制服务 HTTP API（`/api/login`、`/api/logout`、`/api/session`、`/api/op/{op}` 等）；类型与操作表由 `tools/apigen` 生成 `internal/contract/contract.json` / `contract.ts` 和内容指纹，页面连接时（`GET /api/contract`）与每个已登录请求（`X-AirCreach-Contract`，不一致 409）校验指纹，不一致就拒绝（不设版本号）。
  - 插件：沙箱 iframe（不带 `allow-same-origin`）、每个插件独立 CSP、`postMessage` 桥、清单里的操作白名单，插件清单也带内容指纹，宿主和桥各查一次。
- **后端改动对网页的影响（随批次记录，由用户转达前端）**：T-06 1b 起，主机代理的 `system.health` 去掉 `drift` 与 `services`；`service.list/status/show` 的 `ServiceInfo` 去掉 `drift`；`system.status` 去掉 `drift`；偏差改由控制服务的 `reconcile.status`（`drifted` 与每服务漂移）提供，`reconcile.plan/apply` 也由控制服务处理。`service.show` 新增 `expected`（已安装产物摘要、应运行的 ExecStart、解析后的 uid/gid）。系统设置新增可改项 `reconcile.fallback_seconds`（兜底核对间隔，默认 600，范围 60..86400）；主机代理设置不再有 `reconcile_interval_seconds`。
- **前端依赖后端的能力**：`access.explain`（按钮可用状态与拒绝原因）、操作表里的确认档元数据（`none`/`standard`/`critical`，随契约导出）、只读模式（`system.status` 与会话信息里带 `read_only`）、卸载勾选项（第 7.1 节）、角色版本与差异预览（第 3.7 节）。这些在后端相应步骤里提供；在提供之前，前端基础层用契约里的类型和假数据开发，互不阻塞。

---

## 12. 十四个待决问题的最终决定 <a id="d12"></a>

所有条目统一遵守“不保留任何向后兼容”（第 13 章）。“任务”列指向第 15 章。

| # | 原决定（提交） | 最终状态 | 设计章节 | 任务 |
|---|---|---|---|---|
| 1 | 授权判断放在主机代理（`7b9b1f5`） | **推翻**：授权在控制服务 | [3.9](#d3-9)、[1](#d1) | `T-05`、`T-08`、`T-20` |
| 2 | 一个账号一个角色 | **推翻**：多角色权限并集 | [3.4](#d3-4)、[3.2](#d3-2) | `T-20` |
| 3 | 内置 `admin`/`member` 不能挂权限，建库预置 `operator` | **改为**：内置只有 `admin`（锁死全部权限）和 `user`（默认角色，可改可重置：不可变版本 + 指针，升级新默认只提示不自动补）；自定义角色自由；**删除 `operator` 预置预置** | [3.4](#d3-4)、[3.5](#d3-5)、[3.6](#d3-6) | `T-21`～`T-25` |
| 4 | root 不是账号、不能经网页登录 | **沿用**（用户确认按设计） | [3.9](#d3-9) | `T-08` |
| 5 | 本机没有绑定账号的 uid 一律拒绝（`7b9b1f5`） | **沿用**；新架构下非 root 本地 CLI 经控制服务 unix socket，按 uid 找绑定账号 | [1](#d1)、[3.9](#d3-9) | `T-08` |
| 6 | 两档确认只用于网页，CLI 统一 y/N（`fc4b936`） | **用户当场确认** | [7.2](#d7) | `T-71`、`T-72` |
| 7 | OIDC 签名只支持 EdDSA（`78dc737`） | **改为** EdDSA / ES256 / RS256 | [4.1](#d4-1) | `T-40` |
| 8 | 旧签名密钥验证 10 分钟（硬编码） | **改为**可配：默认 10 分钟，最小 1 分钟，热生效 | [4.2](#d4-2) | `T-41` |
| 9 | 远程 CLI 只监听回环，跨机器走 SSH 隧道（`fc4b936`） | **已放开**：任意地址，双向 TLS（远端自带私钥与证书请求，内部通道 CA 签发，控制服务经主机代理查吊销）；共享密钥准入已删除，认证只有 unix 的内核凭据与双向 TLS | [1](#d1)、[8.1](#d8) | `T-09`、`T-82` |
| 10 | TOTP 密钥只靠数据库文件权限保护，5 次锁 15 分钟（`fe17636`） | **改为** systemd-creds 体系加密（4.3），锁定规则可配，提示模糊 | [4.4](#d4-4) | `T-50`～`T-52` |
| 11 | 原生服务给最小底座 unit（`48d30ce`） | **纳入** systemd 三统一 | [6.1](#d6) | `T-60` |
| 12 | 卸载收编服务总是重启（`48d30ce`、`5d10c47`） | **改为**勾选式确认是否重启 | [7.1](#d7) | `T-70` |
| 13 | `web.control_unit`、`gateway.unit` 必填无默认（`c93f1a7`、`4a0c221`） | **改为**有默认值：主机代理 `airctld.service`、控制服务 `airctl.service`、网关 `gateway-caddy.service`（按用户口径解读，用户已确认） | [6.2](#d6) | `T-61`～`T-63` |
| 14 | 34 个结构性跳过没有逐条核对，修补单独提交（`7e6c72a`） | **改为**逐条核对，并 fixup 合回原提交 | [15.8](#t-skip) | `T-100`、`T-101` |

授权章节的反向引用：3.2 的并集 ← 条目 2；3.4、3.5、3.6 ← 条目 3；3.9 ← 条目 1、4、5；3.3 的 zookie 借鉴服务于条目 1（授权迁到控制服务之后的一致性）。

---

## 13. 硬性执行约束 <a id="d13"></a>

**不保留任何向后兼容。** 下列约束对每个任务都成立，评审时逐条查：

1. **旧表结构直接删除重建**：两个库都按新 DDL 建；代码里不出现 `ALTER TABLE` 迁移、schema 版本号或“检测旧表”的分支。
2. **旧接口直接移除**：旧操作名、旧 HTTP 端点、旧内部通道帧、旧配置字段直接删除；未知字段照旧严格拒绝。
3. **旧数据不写迁移代码**：`docs/operations/manual-migration.md` 只作部署时的参考说明。
4. **旧命令直接替换**：例如 `identity account set-role` 由 `identity account role add/remove` 取代，旧命令不留。
5. **无别名、无 shim、无版本标记**：不留兼容别名、转发层、带版本号的包名或类型名；一个概念一个名字（例如 `member` 全面改名 `user`）。
6. 通用件只进 `internal/primitive/*`，不建 `common`、`utils`。
7. 外部命令只经 `execx` 固定 argv，不用 `sh -c`；systemd 只经 D-Bus。
8. 审计两层都失败即拒绝。
9. 每个任务提交前 `scripts/check.sh` 全绿；需要 root 或 systemd 的用例在 harness 里跑。只本地提交，不推送、不部署、不连服务器。

---

## 14. 模块边界、数据流向与信任边界 <a id="d14"></a>

**D-16**（任务 `T-01`、`T-04`、`T-08`、`T-90`。）

```mermaid
flowchart TD
    subgraph U["不受信"]
        BR["浏览器 / 外部服务"]
        RCLI["远程 CLI（经 SSH 隧道）"]
    end
    subgraph L["本机非特权"]
        LCLI["本机非 root CLI"]
        GW["网关 gateway-caddy.service<br/>（不持凭证）"]
    end
    subgraph C["控制面：控制服务 airctl.service（专用账号）"]
        HTTP["HTTP / ctl.sock / 远程 CLI 回环监听"]
        AUTHN["认证：会话、OIDC、TOTP"]
        AUTHZ["授权：角色并集、authz_revision、确认档、只读模式"]
        BIZ["业务模块：服务配置、凭据元数据、网关站点、证书、监控结论、通知"]
        AUD["审计（先写，失败即拒绝）"]
        RND["纯函数渲染 → 机器意图"]
        CDB[("ctl.db")]
    end
    subgraph D["数据面：主机代理 airctld.service（root）"]
        ADM["内部通道准入（control-service / local-root）"]
        DSP["分派：严格解码、机器安全底线、幂等键"]
        EL["exec_log（先写，失败即拒绝）"]
        CO["协调：operations、owned、events（发件箱）"]
        SPI["SPI（internal/spi）"]
        HOST["host/*"]
        DDB[("airctl.db：8 张表")]
    end
    ROOT["本机 root：airctl admin …"]
    M["机器：systemd（D-Bus）、/etc、/aircreach、passwd、Caddy 管理 socket"]

    BR -->|HTTPS| GW --> HTTP
    RCLI -->|TCP + 双向 TLS| HTTP
    LCLI -->|ctl.sock，SO_PEERCRED| HTTP
    HTTP --> AUTHN --> AUTHZ --> AUD --> BIZ --> RND
    BIZ --- CDB
    AUTHZ --- CDB
    RND -->|"内部通道：api.sock 0660 / 回环 TCP / 双向 TLS"| ADM
    ROOT -->|api.sock，uid 0| ADM
    ADM --> DSP --> EL --> CO --> SPI --> HOST --> M
    CO --- DDB
    EL --- DDB
    CO -.->|"events.fetch / ack（游标）"| BIZ
```

| 层 | 代码位置（目标） | 职责 | 信任 |
|---|---|---|---|
| 客户端 | `internal/cli`、`internal/apiclient`、AirCLI-Web | 发请求、Y/N 或两档确认的交互 | 不受信 |
| 网关 | Caddy（`gateway-caddy.service`） | TLS 终止、反向代理到控制服务 | 不持凭证、不做判断 |
| 控制面入口 | `internal/control/server`（由 `internal/ctlservice` 改造） | HTTP、`ctl.sock`、远程 CLI 监听、OIDC 端点 | 第一道信任边界：在这里认出账号 |
| 控制面应用 | `internal/control/app/*`、`internal/control/domain/*`、`internal/control/port`、`internal/control/adapter/sqlite` | 认证、授权、审计、业务、渲染 | 业务数据只在这里 |
| 内部通道协议 | `internal/api`（意图信封、结果、错误码）、`internal/fault` | 两面之间唯一的共享代码（另加 `internal/primitive/*`） | 第二道信任边界：主机代理只认内部通道准入 |
| 数据面入口 | `internal/daemon` | 监听、准入、帧 | 只有 `control-service` 与 `local-root` |
| 数据面应用 | `internal/app/*`（`dispatch`、`execlog`、`oplog`、`owned`、`outbox`、`fswatch`、`linkca` 与意图处理器）、`internal/domain/machine`、`internal/port`、`internal/adapter/sqlite` | 底线检查、记账、恢复 | 第三道边界：机器安全底线 |
| SPI 与实现 | `internal/spi`、`internal/host/*`、`internal/primitive/*` | 碰机器 | 无业务名词 |

数据流向：读请求控制服务 → 自己的库（必要时 `state.*` 读机器）；写请求控制服务 → 审计 intent（写不进即拒绝）→ 渲染成 plan（一组意图 + 幂等键）→ 内部通道 `plan.apply` → `exec_log` → `operations`（整组原子执行，失败按撤销步骤整组回滚）→ SPI → 提交 `owned` 与 `events` → 回复（含 `exec_log` seq）→ 控制服务提交业务数据并写审计 result；控制服务在回复之前停止的，重启后用幂等键调 `plan.query` 补提交或记失败；补提交的业务变更在发 plan 之前写进 ctl.db 的 `plan_pending`，提交后与业务数据同一事务删除，Settle 幂等（见 daemon-spi.md §7）；机器变化主机代理 → `events` → 控制服务按游标取件 → 监控结论与通知。

---

## 15. 执行任务清单

每个任务：**来源**（设计决定或第 12 章条目）、**范围**（已用 `rg` 在 `1efde62` 核实的现有路径；“新增”表示新建）、**删除**、**验收**。所有任务的验收都隐含“`scripts/check.sh` 全绿（含 `go test -race ./...` 与 archtest）”，下面只写额外的测试与检查。新测试名是计划中的名字。

### 15.1 数据拆分与两层审计（排期 ①）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-01` 控制面代码树与层规则 | D-1、D-16 | 新增 `internal/control/{domain,port,app,adapter/sqlite,server}`；`internal/archtest/layers.go`、`archtest.go` 加规则 `control-imports`（控制面不能 import `internal/app/**`、`internal/spi`、`internal/host/**`、`internal/daemon`）与 `daemon-imports`（数据面不能 import `internal/control/**`） | — | `TestLayerTable`、`TestRepositoryFollowsArchitecture`；`TestCheckerCatchesViolations` 新增正反例 |
| `T-02` 控制服务自有库 | D-2 | 新增 `internal/control/adapter/sqlite`（第 2.2 节归控制服务的表 + `access_role_versions`、`access_assignments`、`host_users`、`host_groups`、`event_cursor`）；`airctl.service` 的 `StateDirectory=airctl` | — | 新增 `TestCTLSchemaFresh`（新库建表、重开不重建）；库文件 0600、目录 0700 的检查 |
| `T-03` 主机代理 8 张表 | D-2 | `internal/adapter/sqlite/sqlite.go`、`sqlite_test.go`、`busy_test.go`；`internal/port/*` | 删除 `identity_*`、`policy_*`、`approvals`、`drift_state`、`secret*`、`groups`、`users`、`sshkeys`、`gateway_sites`、`monitor_findings`、`notification*`、`audit`、`settings` 的 DDL 与仓库代码；`monitor_items`/`monitor_scans` 改名 `fs_items`/`fs_scans` | 新增 `TestDaemonSchemaTables` 断言恰好 8 张表；`rg 'CREATE TABLE' internal/adapter/sqlite` 只出现这 8 个名字 |
| `T-04` 内部通道意图协议 | D-1、D-16 | `internal/api/plan.go`（plan：一组意图 + 幂等键 + 每步期望摘要，严格解码）、`ops.go`；`operations.idem_key` 与 `journal.BeginKeyed`；内部通道操作 `plan.query`（按幂等键查结果，daemon-spi.md 第 7 节） | 主机代理上的业务操作名（`service.*`、`identity.*`、`policy.*` 等）随模块搬迁从主机代理的操作表删除 | `TestIntentEnvelopeStrict`（未知字段、未知意图、读意图、坏键拒绝）；`TestIdempotencyKey`（同键只建一个操作）；`TestPlanQuery` |
| `T-05` 业务模块搬到控制面 | 条目 1、D-1 | `internal/app/{identity,policy,authz,notify,audit,secret,service/approval,gateway,monitor,account,sshkey,settings}`、`internal/domain/{account,identity,oidc,notify,secretref,sshkey,service,gateway,monitor,audit,access}` → `internal/control/...`；`internal/adapter/{argon2id,channel,sshkeygen}` → 控制面 | 主机代理侧这些包整体删除；`domain/access` 缩成 `domain/machine.Caller` | `rg -l 'app/identity|app/policy|app/authz' internal/app internal/daemon cmd/airctl/daemon.go` 为空；`internal/testkit/world` 的对应用例迁到控制面后全部通过 |
| `T-06` 数据面协调层 | D-2、D-8 | `internal/app/journal` → `app/oplog`；`app/reconcile` → `app/owned`；`app/event` → `app/outbox`；新增 `app/execlog`、`app/fswatch`（由 `app/monitor` 的扫描部分来） | 旧包名不留 | 崩溃套件 `test/acceptance/zz_crash_test.go` 在 harness 中全绿；新增 `TestOwnedCommitSameTx` |
| `T-07` 发件箱与取件游标 | D-2、第 9 章 | `app/outbox`；`internal/control/app/feed`（读取器，新增）、`internal/control/app/events`（合并事件流，新增）；意图 `events.fetch`、`events.ack`；控制服务业务事件出口（新增）：业务语义的事件（如 `sshd.updated`）由控制服务在业务操作提交后从自己的事件出口发出，主机代理只发机器事件（`plan.apply` 等），`system.events` 与 `airctl events --follow` 合并两路；sshd 是第一个用例（搬到控制服务后主机代理不再发 `sshd.updated`，目前没有通知规则、事件订阅或网页入口按这个名字用它，只有 `events` 的输出少了这一种） | `app/event` 的进程内总线跨模块订阅 | 新增 `TestOutboxCursorResume`（控制服务重启后从游标补取、不重复不丢）；新增 `TestCTLBusinessEventAfterCommit`（sshd set 提交后出现 `sshd.updated` 业务事件，失败或回滚时没有） |
| `T-08` 入口与调用方 | 条目 1、4、5；D-1a | `internal/daemon/transport.go`、`admission*.go`；`internal/control/server` 新增 `ctl.sock`；`internal/cli/root.go` 选择连接；`internal/app/install/units.go` 的 socket 权限 | `api.sock` 0666 与“任意本地用户直连主机代理”的路径；主机代理侧按 uid 找账号的代码 | 已完成（第①步）：`TestBuiltinCallers`（主机代理只认 root 与控制服务内部通道）；`TestCTLSockUnboundUIDRejected`（决定 5）；`TestResolve`（root 映射为 admin、不是账号，不能建名为 root 的账号，因而不能网页登录，决定 4）；`TestInstallSocketGroup`（api.sock 属组取控制服务账号实际主组）；harness `TestCTLServiceAPISocketPrivate`（0660 root:主组，非 root 得到 EACCES） |
| `T-09` 远程 CLI 迁到控制面 | 条目 9 | `internal/cli/remote.go`、`internal/app/install/config.go` 的 `RemoteCLIConfig` → 控制服务配置 `remote_cli`；共享密钥准入（已删除） | 主机代理的 `remote_cli` 监听与配置段 | harness：经 SSH 隧道登录、执行一次读操作（`TestR_RemoteCLIOverSSHTunnel`，验收表 R-CLI-SSH） |
| `T-10` 删除 `airctl ui` | D-1 | `internal/webui`、`internal/cli/commands.go` 中 `ui` 命令 | 整个包与命令 | `rg -n 'webui' internal cmd` 为空 |
| `T-11` 配置拆分 | D-1 | `internal/app/install/config.go`（主机代理 `<root>/.airctl/etc/config.json` 只留机器侧字段）、`internal/ctlservice/config.go` → `internal/control/server/config.go`（`<root>/.airctl/etc/ctl-service.json` 收入 `web.*`、`remote_cli`、OIDC） | 主机代理配置里的 `web` 业务字段、`notify_channels` | `TestParseConfigStrict`、`TestConfigValidate` 按新字段改写；旧字段出现即报未知字段 |
| `T-12` 主机代理 `exec_log` 失败即拒绝 | D-14 | `internal/app/dispatch/dispatch.go`、`app/execlog`、`internal/adapter/journald` → 锚 `exec_log` | `dispatch.Recorder` 与“AUDIT WRITE FAILED 只记日志”的分支 | 新增 `TestExecLogFailureRefusesAll`（写和 `state.*` 读都不执行处理器）；悬空意图启动补结果的测试 |
| `T-13` 控制服务审计失败即拒绝 | D-14 | `internal/control/app/audit`、控制面分派 | — | 新增 `TestCTLAuditFailureRefuses`；补写悬空意图（`machine.Settle`）不再扫整条审计链：审计仓库加"只取没有结果的意图"的专门查询（按 `request_id`、`phase` 建索引）；每个写操作恰好一条意图 + 一条结果（`TestWriteOpsAudited` 迁到控制面） |

### 15.2 授权模块重写（排期 ②）

可分 6 次提交：`T-20`+`T-24` → `T-21`+`T-22` → `T-23` → `T-25`+`T-26` → `T-27` → `T-28`+`T-29`。

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-20` 多角色并集 | 条目 2；3.4 | `internal/control/app/policy`、`control/app/authz`、`control/app/identity/accounts.go`；表 `access_assignments`；CLI `identity account role add/remove` | `identity_accounts.role` 列与索引；`identity account set-role` 命令 | 新增 `TestRoleUnionOfAssignments`、`TestNoRoleOnlySelf` |
| `T-21` `user` 预置模板与版本表 | 条目 3；3.5 | `internal/control/domain/policy`（预置模板与摘要）；表 `access_role_versions`、`access_roles.current_version` | `policy_permissions` 表与代码 | 新增 `TestManagedTemplateDigestStable`、`TestVersionsImmutable`（仓库没有更新、删除版本的方法） |
| `T-22` 修改、重置、回滚 | 条目 3；3.5 | `control/app/policy`；CLI `access role show/history/edit/reset/rollback`；`--expect-version` | `policy grant/revoke` 命令（由 `access role edit` 取代） | 新增 `TestResetPublishesTemplateAsNewVersion`、`TestRollbackMovesPointer`、`TestEditStaleVersionConflict`（`AIR-CONFLICT`） |
| `T-23` 新预置默认只提示 | 条目 3；3.6 | `control/app/policy` 启动检查、`control/app/notify` | — | 新增 `TestTemplateChangeNotifiesOnly`（生效版本不变、恰好一条去重通知、差异正确） |
| `T-24` 删除 `operator` 预置（已在第①步随控制面搬迁完成：ctl.db 不种任何自定义角色） | 条目 3 | `cmd/airctl/daemon.go`（`sqlite.Seed{Role: install.OperatorRole, Ops: install.OperatorOps}`）、`internal/app/install/config.go`（`OperatorRole`、`OperatorOps`）、`internal/adapter/sqlite/sqlite.go`（`Seed` 与 `create` 里的种子）、`sqlite_test.go`、`internal/testkit/teststore/teststore.go`、`internal/testkit/world/world.go`、`world/policy_test.go`、`internal/app/authz/authz_test.go`、`internal/app/identity/identity_test.go`、`test/acceptance/{main_test.go,p_policy_test.go,security_test.go}`；文档 `architecture.md`、`modules.md`、`graph/*`、`manual-migration.md`；i18n：`internal/i18n/catalog/*.json` 现在没有 `operator` 文案（已核实），保持为空 | `OperatorRole`、`OperatorOps`、`Seed` 类型及其参数 | `rg -n -i operator --glob '!docs/archive/**'` 只剩自定义角色示例里的说明性文字或为空；新增 `TestFreshDBHasNoCustomRoles` |
| `T-25` `admin` 锁死、`member` 改名 `user` | 条目 3；3.4 | `internal/domain/access/access.go`（`RoleMember`）→ 控制面 `domain/policy`；`app/policy/policy.go`、`app/identity/identity.go`、测试与 i18n 中的 `member` | `RoleMember` 与字符串 `"member"` | 新增 `TestAdminImmutable`（改、删、加规则都 `AIR-INVALID`）；`rg -n '"member"' internal` 为空 |
| `T-26` 授权版本号（zookie 借鉴） | 3.3 | `control/adapter/sqlite`（`meta.authz_revision`）、`control/app/authz`、`control/app/policy`、`control/app/identity`；长连接 | — | 新增 `TestAuthzRevisionBumpsSameTx`、`TestEvaluateSingleSnapshot`、`TestRevokedStreamDisconnects`、`TestSessionHoldsNoPermissions` |
| `T-27` 差异预览、dry-run、防提权 | 3.7 | `control/app/policy`、CLI、HTTP | — | 新增 `TestDryRunWritesNothing`、`TestNoEscalation`、`TestDiffImpactCount` |
| `T-28` explain 与审计字段 | 3.8 | `control/app/authz`、`control/app/audit`；CLI `policy explain` | — | 新增 `TestExplainReasons`（每个固定拒绝原因各一例；不再丢失“权限不适用”的步骤：自定义角色的权限逐条不适用时，每条都出现在解释步骤里）、`TestAuditRecordsRoleVersions` |
| `T-29` 类别约束与选择器 | 3.4 | `control/domain/policy`、操作表 | 选择器里的任何通配符支持（若有） | 新增 `TestAdminOnlyNeverInNonAdminRole`、`TestInternalNeverInAnyRole`、`TestSelectorExactMatch` |

### 15.3 OIDC 三算法迁入控制面（排期 ③）

三算法与可配宽限期已随数据拆分落在控制服务（`control/domain/oidc`、`control/app/identity`、`control/server`），主机代理里没有 OIDC 代码和表；本步按下表的验收编号补齐测试、核对设计（15.29），并实现主密钥（T-42）。

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-40` 三算法 | 条目 7；4.1 | `internal/domain/oidc` → `control/domain/oidc`；`internal/app/identity/oidc.go` → 控制面；`internal/ctlservice/oidc.go` → `control/server` | 主机代理里的 OIDC 代码与表 | `TestJWKSListsAllAlgs`、`TestAuthCodeEachAlg`、`TestClientCredentialsEachAlg`、`TestRejectAlgMismatchAndNone`、`TestRotateOneAlgOnly` |
| `T-41` 宽限期可配 | 条目 8；4.2 | `control/app/setting`、`control/app/identity`（清扫与 JWKS） | 常量 10 分钟 | `TestGraceDefault600Min60`、`TestGraceHotReload`（改设置后无需重启即按新值清扫） |
| `T-42` 控制服务主密钥 | D-6 | 意图 `cred.seal` 封存主密钥（generate 来源随本任务实现，见 [15.12](#t-credseal)）；`airctl.service` drop-in 的 `LoadCredentialEncrypted`；AEAD 用标准库，读取凭据目录的小函数放 `internal/primitive/fsx` | OIDC 私钥经主机代理 `Creds.Open` 解封的路径 | `TestSealedRowBoundToKey`（挪行解不开）；扫描测试：`ctl.db` 中无明文私钥；harness：控制服务启动后能签发，停掉 `LoadCredentialEncrypted` 则拒绝启动 |

### 15.4 TOTP（排期 ④）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-50` 密钥加密 | 条目 10；4.4 | `control/app/identity`（TOTP）、`control/adapter/sqlite` | 明文 `totp_secret` 读写路径 | `TestTOTPSecretEncryptedAtRest`；harness：`sqlite3 ctl.db` 读出的列不是 base32 明文 |
| `T-51` 锁定规则可配 | 条目 10 | `internal/domain/identity`（`MaxFailures`、`LockFor` 常量）→ 设置项 | 两个常量 | `TestLockoutDefaults`、`TestLockoutConfigurableBounds`、`TestLockoutHotReload` |
| `T-52` 模糊提示（验证与保留） | 条目 10 | 登录回答与 i18n 文案 | 任何区分口令与验证码的文案 | `TestLoginFailureIndistinguishable`（口令错、验证码错、锁定的回答除解锁时间外一致） |

### 15.5 systemd 三统一与 unit 改名（排期 ⑤）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-60` 三统一 | 条目 11；6.1 | `internal/adapter/unitfile`、`systemdbus`（后续 `host/systemd`）、`internal/domain/unit` 的渲染 → 控制面 | 任何写整份厂商 unit 的代码（若残留） | `TestVendorUnitUntouched`、`TestBaseUnitMarkerAndInstall`、`TestDropInOnlyPath`、`TestNoExecReloadInDropIn`；harness：systemd 257 上底座 + drop-in 能加载 |
| `T-61` 主机代理改名 `airctld` | 条目 13；6.2 | `internal/app/install/units.go`（`SocketUnit`、`ServiceUnit`）、`internal/daemon/transport.go`、`test/acceptance/{a_release_test.go,functional_test.go,security_test.go,zz_crash_test.go}`、README、`docs/spec/*` | `airctld.socket`/`airctl.service` 作为主机代理名的一切出现 | `rg -n 'airctl\.socket'` 为空；harness：`admin install` 后 `airctld.service` active |
| `T-62` 内置 unit 默认值 | 条目 13 | `internal/app/install/config.go`（`WebConfig.ControlUnit`、`GatewayConfig.Unit`）→ 新配置位置；`internal/app/service/builtin.go` | “缺了拒绝启动”的校验 | `TestWebSection`、`TestGatewaySection` 改为断言默认 `airctl.service`、`gateway-caddy.service` |
| `T-63` 网关底座 unit | 6.2 | `internal/app/gateway/unit.go` → 控制面渲染 + 意图 `unit.dropin.apply`（带底座） | — | `TestGatewayBaseUnitRender`；harness：`gateway.restart` 先回执再重启 |

### 15.6 卸载与确认（排期 ⑥）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-70` 卸载勾选是否重启 | 条目 12；7.1 | `internal/control/app/service/lifecycle.go`（`service.uninstall {name, restart}`）；`internal/cli/service.go`（`--restart`/`--no-restart` 与终端提问）；i18n `cli.cmd.airctl.service.uninstall`、`cli.service.uninstall.*` | “收编单元卸载总是重启”的代码与文案 | `TestUninstallRestartChoice`（控制服务单元）、world `TestUninstallAdoptedRestartChoice`（MainPID 变或不变、缺选择时 `AIR-INVALID`）；harness `TestF_SVC_5_AdoptOverridesWithDropIn`（非终端缺参数退出码 2，`--restart` 后 MainPID 变）、`TestSEC_C2_VendorUnitNeverWritten`（`--no-restart` 后 MainPID 不变） | 已完成 |
| `T-71` CLI 统一 Y/N | 条目 6；7.2 | `internal/cli/commands.go`、`secret.go`；本地与 `--remote` 共用同一套命令与 `e.confirm` | 任何“输入操作名”的确认；`secret set` 不经确认直接写入 | `cmd/airctl/confirm_test.go` `TestEveryWriteOpPromptsYN`：控制面每个写操作的命令（本地与 `--remote`）在发送前问 `[y/N]`，回答非 y 时什么都不发；先读后问的（预览 dry_run、读当前状态）停在第一次读取；不提问的只有会话登录/登出、标记自己的通知已读/未读，以及必须显式 `--yes` 的 `sshkey generate`；`--from-stdin` 时 stdin 承载值，确认只能用 `--yes` | 已完成 |
| `T-72` 网页两档与只读（迁到控制面） | 条目 6；7.2 | 主机代理操作的确认档由操作表导出（`api.Confirm`、`api.Spec.Confirm`）；`internal/control/app/dispatch` 对本地与转发的操作统一检查确认串与只读模式；主机代理装配检查账号能发的写操作必有导出档 | 主机代理的 `module.OpDef.Confirm`、`module.Confirm`（含 `upstream` 档）、分派器 `confirmed()`、`apiclient.Envelope.Confirm` 转发 | `TestConfirmTable`（主机代理侧读导出档）；新增 world `TestReadOnlyWebOnly`（转发的主机代理写操作也要确认串、只读模式下网页写操作被拒、CLI 不受限）；`TestTablesSelfCheck` 检查导出档与写操作双向一致 | 已完成 |
| `T-73` 网关卸载（先回执后执行） | 用户追加（⑥ 的网关部分） | 意图 `gateway.uninstall`（`plan.Deferred`）及其三步 `gateway.stop`、`gateway.dropin.remove`、`gateway.base.remove`；op `gateway.uninstall`（AdminOnly、critical）；`api.Receipt`（原 `RestartReceipt`）；`plan.Module.Execute`；回执承诺（`app/module` 的 `Promise`、`Keep`、`Promises`，journal 类型 `receipt.after`）与 `journal.Recoverer.Settle`（回执之后崩溃补报 `gateway.uninstall_failed` / `gateway.restart_failed`，控制服务重启补报 `control.restart_failed`）；CLI `airctl gateway uninstall` | `RestartReceipt` 旧名 | world `TestGatewayUninstall`、`TestGatewayUninstallRollsBack`；harness `TestG_GatewayUninstall`、`TestCR_CrashAfterReceipt`；崩溃矩阵含回执计划与三个意图 | 已完成 |
| `T-74` 事件列表取最新 N 条 | 用户追加 | `system.events` 不跟随时返回最新 N 条、按时间正序，`before` 游标翻页（`api.EventsParams.Before`、`EventRepo.LatestEvents`）；CLI `airctl events -n N [--before SEQ]` | 取最早 N 条的语义 | world `TestEventsNewestFirstPaging`；harness 的 `allEvents` 用 `--before` 翻页 | 已完成 |

### 15.7 证书模块（排期 ⑤ 之后、⑥ 之前，记为 ⑤′）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-80` 内部通道 CA 与双向 TLS 准入 | D-13 | 新增 `internal/app/linkca`；`internal/daemon` 加 `MutualTLSAdmission`；控制面 `Link` 加双向 TLS 实现 | 配置里“写 `mutual_tls` 即拒绝”的占位校验 | `TestMutualTLSAdmission`（无证书、吊销证书、他 CA 证书被拒）；`creds-open` 只允许 `app/linkca` | 已完成（见 modules.md“内部通道 CA”） |
| `T-80b` 远程 CLI 双向 TLS | D-13、条目 9 | `control/app/cert`（`cert.remote_cli.*`）、意图 `linkca.issue`/`linkca.revoke`、主机代理 `system.channel.certs`/`system.remote.verify`、`server.TLSAdmission`、CLI `--remote-cert` 与 `cert remote-cli request` | 远程 CLI “只能回环”的校验（mutual_tls 下） | `TestCertRemoteIssueRevoke`、`TestRemoteEntryMutualTLS`；harness：控制服务内部通道与远程 CLI 全走双向 TLS，崩溃帧覆盖两个新意图 | 已完成 |
| `L-1` 控制服务内部通道证书吊销 | D-13 | `cert.channel.list`/`cert.channel.revoke`（意图 `linkca.issue` 目标 `ctl`，吊销即换发）、`Link.Rotate` 加锁作为续期与吊销的唯一入口、主机代理每帧复查 `CA.Valid`、远程 CLI 入口每个请求复查 `system.remote.verify`、`issued.json` 按文件身份缓存、`system.channel.certs` 与 `api.ChannelCert`、`cert.remote_cli.revoke` 带 reason 并经 `Planner.Change`、事件 `cert.channel_revoked`/`cert.channel_revoke_failed`/`cert.remote_cli_revoked` | 旧的远程证书记录 op 与结果类型、“吊销从下一个连接起生效” | `TestCertLinkRevoke`、`TestLinkCACheck`、`TestRecordCacheFollowsTheFile`、`TestRemoteEntry`；harness：`TestS_LinkCertRevoke`、崩溃帧 linkca-issue-ctl、`TestCR_CTLLinkRevokeCrash` | 已完成 |
| `T-81` 站点证书、ACME、到期提醒 | D-13 | 新增 `internal/control/{domain,app}/cert`、表 `certs`（只存公开信息）与 `acme_accounts`（账号私钥 `port.Sealer` 封存、`SealedColumns`、rekey）、`control/adapter/acme`（唯一可引入 `x/crypto/acme`）、主机代理只读请求 `system.cert.keygen` 与意图 `cert.key.import`/`cert.install`/`cert.remove`；测试用自写的假 ACME 服务器，不连外网 | — | `TestCertPrivateKeyNeverStored`、`TestExpiryNotice`（用 `Clock`）、删除仍被站点引用的证书被拒；崩溃帧覆盖三个新意图 | 分批：主机代理意图已完成（`TestSiteCertIntents`，崩溃帧 `cert-*` 与导入私钥的明文扫描）；手工导入、列表、删除已完成（`TestCertImportListDelete`、harness `TestCERT_ImportListDelete`）；ACME 已完成（`TestCertACMEIssue`、`TestACMEChallengeRoute`、`TestIssueAgainstFakeServer`）；到期提醒与自动续期已完成（`TestExpiryNotice`、`TestCertAutoRenew`、`TestCertRenewBackoff`、`TestRenewPrincipalOnlyRenews`，harness `TestCR_CTLCertCrash`）|
| `T-82` 证书落位与网关加载 | D-13、条目 9 | 控制服务编排（`control/app/gateway`）：请主机代理把被引用证书落位到网关运行目录（tmpfs）下的落位根目录（内部通道请求 `system.cert.place`，目标 `<root>/<证书名>-<链摘要前 16 位>`，私钥由主机代理解封），再经网关端口 `Load`（只加载从 `gateway.Config` 渲染的配置，落位根目录只许出现在 tls 行）和 `Verify`（SNI 握手比对叶子指纹、`/config/`）；失败回滚到 ctl.db `gateway_applied` / `gateway_placed` 记录的上次通过的配置，发 `gateway.load_failed`、`gateway.rolled_back` 或 `gateway.rollback_failed` 并通知管理员；成功后 `system.cert.prune` 只留生效目标。网关 unit 变为 active（按 MainPID 判重）、证书安装时由控制服务循环重新落位并加载，防抖 1 秒、同一时间只跑一次、失败退避；失败发 `gateway.placement_failed` 并通知管理员，恢复发 `gateway.placement_recovered`。站点引用检查只在控制服务 `cert.delete` | 网关渲染里的 `$CREDENTIALS_DIRECTORY` 证书路径；主机代理里的网关程序适配器与站点配置存档（archtest `no-caddy`） | `TestCheckAdaptedRefusesOtherUsesOfThePlacementRoot`、`TestRuntimeLoadsAndVerifiesThePlacedLeaf`；`app/placement` 的 `TestPlace*`、`TestPruneKeepsOnlyTheNamedTargets`；world `TestGatewayPlacesCertificates`、`TestGatewayLoadFailureRollsBack`、`TestPlacement*`、`TestCertDeleteRefusedWhileASiteReferences`；harness `TestG_GatewayServesImportedCertificate`（导入自签名证书、apply 后网关用落位文件提供 TLS，核对证书指纹）、`TestCR_CTLGatewayConverges`（落位后、加载后崩溃，重启收敛）、`TestSYS_BuiltinServices`（重启后站点自动重新加载） | 已完成 |

### 15.8 34 个结构性跳过核对与 fixup（排期 ⑦） <a id="t-skip"></a>

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-100` 逐条核对 | 条目 14 | `test/acceptance/zz_crash_test.go`（跳过点：`t.Skipf("%s has no %s step (database-only operation)", …)`） | 理由不成立的跳过改成真实用例 | 一张表列出 34 条（操作 × 状态点 × 具体原因 × 是否属实）；不合理的跳过为 0 |
| `T-101` fixup 合回原提交 | 条目 14 | `7e6c72a` 的两行分别合回：`OpSystemCTLRestart` 用例 → `c93f1a7`，`OpGatewayRestart` 用例 → `4a0c221`；先打本地备份分支，再 `git rebase -i --autosquash` | `7e6c72a` 作为独立提交消失 | 每个被改写的提交单独检出，崩溃覆盖检查与 `go test` 通过；HEAD 上 harness 全绿；给出新旧哈希对照。注意：`c93f1a7` 之后所有提交（含 `78e9e0f`、`1efde62` 以及之后的）哈希都会变，本分支 `docs/refactor-plan` 要随之 rebase 到改写后的 `1efde62` 对应提交 |

### 15.9 前端并行轨道 P-1（AirCLI-Web）

| 任务 | 范围 | 验收 |
|---|---|---|
| `P-1.1` 基础层设计文档 | `AirCLI-Web/docs/design/`：token、组件、app-shell、动效、目录结构 | 用户确认（视觉标准“非常惊艳”） |
| `P-1.2` 设计 token | `src/styles/tokens.css` 扩展：色板、字体层级、间距、动效参数 | 令牌 lint、对比度脚本、三套主题检查 |
| `P-1.3` 基础组件 | 按钮、输入框、卡片、布局容器、对话框、按住确认、确认气泡、勾选框 | 组件画廊；`prefers-reduced-motion` 检查 |
| `P-1.4` app-shell 与模块骨架 | 固定外框、区域独立滚动；路由与模块目录 | 体积预算；滚动区域测试 |
| `P-1.5` 接入契约 | 使用 `tools/apigen` 生成的 `contract.ts` 与指纹 | 指纹不一致时页面拒绝连接 |

后端为前端提供的能力分别在 `T-28`（explain）、`T-72`（确认档元数据、只读模式）、`T-70`（卸载勾选）、`T-27`（差异预览）里交付；前端在此之前用契约类型和假数据开发。

### 15.10 SPI 对齐与文档（排期 ⑧）

| 任务 | 来源 | 范围 | 删除 | 验收 |
|---|---|---|---|---|
| `T-90` 修改 daemon-spi.md | D-8 | 第 5 章列出的 6 处 | 与本计划冲突的句子；第 8 节待改清单 | 文档评审；archtest 版本标记规则通过（已完成） |
| `T-91` SPI 包与默认实现 | D-8 | 新增 `internal/spi`；评估把控制面操作的归属从 `api.Op.Control()` 的名字前缀认领（`identity.`、`policy.`、`audit.authz.`、`notify.`、`setting.`、`system.config.`）改成由模块登记归属，结论写进本任务；`internal/adapter/*` → `internal/host/*`（daemon-spi.md 第 4.2 节的映射）；`testkit/hostfake`；`spi/spitest` | `internal/adapter/*` 中被替代的包、`adapter/backend` 注册表 | `spitest` 对 `host` 与 `hostfake` 都通过；archtest `spi-imports`、`spi-neutral`、`spi-callers`、`creds-open` 各带正反例。归属评估结论：保留名字前缀认领。`api.Op.Control()` 在线协议层，CLI、`ctlhttp` 和分派不加载模块就要判定平面；改为模块登记会让 `api` 依赖模块装配，前缀已与模块一一对应，没有收益 |
| `T-92` 文档改写 | 全部 | `architecture.md`、`modules.md`、`schema.md`、`graph/`（`go run ./tools/archgraph`）、`docs/spec/{api,cli,schema,systemd-dbus}.md`、`manual-migration.md`（仅参考说明：两个新库直接新建；主机代理 unit 改名的手工步骤；`caddy.service` 停用；TOTP 重新绑定；角色与分配手工重建） | 文档里的旧说法（不留两种说法） | graph 一致性测试通过；`rg -n 'airctl\.socket|set-role|operator'` 在 `docs/architecture` 与 `docs/spec` 为空 |

---

### 15.11 服务模块迁入控制服务（服务子批次 2+3） <a id="t-service"></a>

- `state.secrets`（主机代理 internal 读，返回密钥当前版本的加密文件路径，供控制服务渲染 drop-in）是过渡接口：密钥模块迁到控制服务时删除，在 secret 批次里删掉。
- 业务事件订阅：reconcile 不由服务模块直接调用，而是在装配层订阅控制服务合并事件流里的 `service.*` 业务事件（见 modules.md §4.4）。
- 不安全契约：create/update/adopt 与 install 时拒绝（`fault.Unsafe`）；list/show 不因某条记录不合规而整体失败。`service.unsafe_contract` 事件已删除。
- 密钥轮换后的重投递由控制服务事件驱动；与轮换非原子，窗口内由 reconcile 的 `unit.render` 漂移发现。
- 主机代理 drop-in 执行器的底线：unit 必须属于已登记服务且 drop-in 的运行身份与登记一致；例外（非 ops 身份或放宽加固）要求程序链封存、服务目录 root 所有且组/其他不可写；写入前按片段 verify，daemon-reload 后检查 unit 已加载；expect 摘要不符即冲突。重新登记不改动已存在目录的属主和权限。
- 网页侧：服务操作的分类（可授予角色的操作）由控制服务操作表提供，与主机代理上报的分类合并。
- 崩溃覆盖：主机代理崩溃表对 plan.apply 的每种机器意图（plan 执行器登记的全部意图）各有一个 planned/prepared/applied 用例，完整性检查按意图做（缺一种即失败）；start/restart 之后 unit 未运行时整组回滚另有用例（`TestCR_PlanStartCheckRollsBack`）。控制服务侧对 service.install（多步 plan）和密钥轮换重投递各有 ctl.plan:before/after/commit 用例，检查业务数据、审计 result、unit 状态三者一致。


### 15.12 服务子批次 4：主机代理剩余 service 残留与 `cred.seal` 方案 <a id="t-credseal"></a>

- 删除 `api` 里没有执行器的意图声明：`cred.seal`、`file.put`、`file.remove`、`host.*`、`ssh.segment.put`。`api.Intents` 只列 plan 执行器真正执行的意图，`TestPlanExecutesEveryIntent` 检查两者一致；其余意图在 daemon-spi.md 7.2 标为“计划中”，随第一个使用方加入。
- restart 没有撤销步骤：plan 回滚（含 applied 阶段崩溃后的回滚）后 unit 保持重启后的新进程，按现状保留，daemon-spi.md 7.2 已写明。
- （已由 15.15 解决：prune 按绑定记录的已投递版本判断，主机代理底线拒绝删除被 drop-in 引用的文件。）移交 secret 批次：`secret.prune` 目前只按“retiring”状态删除旧版本，不确认绑定的服务已重投递新版本；重投递失败时会删掉仍被 unit 引用的密文。secret 迁入控制服务时，prune 按控制服务记录的已投递版本拒绝仍在用的版本。
- `cred.seal` 方案（随第一个使用方实现，不提前写只有一种来源的执行器）：
  - 两种来源，载荷二选一：`generate {bytes: 16..64}`，主机代理用 `crypto/rand` 生成并立即封存，明文不出主机代理（`T-42` 主密钥）；`inline {plaintext: base64}`，明文由控制服务放进 plan（`T-82` 私钥、secret 批次的密钥值），字段标为敏感。
  - 路径由主机代理按布局推出：`target` 只给 `<owner>/<name>`，文件为 `<root>/.airctl/secrets/creds/<owner>/<name>.cred`，不接受任意路径；登记为 owned `cred-file`。
  - 持久化前脱敏：inline 明文在写 `operations`、`exec_log`、控制服务待提交记录、审计哈希之前替换掉；不记明文摘要（低熵明文可被猜出）。
  - 只记密文摘要：owned 摘要、步骤结果、`expect` 比较都用密文的 sha256（secret 版本文件已按此登记为 owned `cred-file`，见 15.15）。
  - 恢复不需要明文：撤销步骤是删除新密文或恢复旧密文文件，回滚和崩溃恢复都不用明文。
  - inline 结果不明（内部通道断开、控制服务在发出 plan 后重启）：不重发；控制服务用 `plan.query` 查键，未提交或查不到就把业务请求结算为 `interrupted`，由调用方重试；控制服务内存里不保留明文（请求结束即丢弃）。
  - 内部通道要求（已执行，见 15.15）：带明文的 plan 只走本机 unix socket + peercred（`control-service`）；任何 TCP 内部通道（双向 TLS）一律以 `AIR-SAFETY-CHECK` 拒绝——控制服务发送前拒绝（`Link.Private`），主机代理收到时再拒绝（`Peer.TCP`）。
  - 测试：明文扫描测试——在 planned/prepared/applied 各崩溃点跑一次 inline 封存，扫描 `airctl.db`、`ctl.db`、journal、日志与审计，找不到明文字节；generate 来源同样扫描主密钥明文。
  - 归属：generate → `T-42`；inline 由 secret 批次以 `secret.version.seal` 先实现（15.15）。站点证书私钥不用 inline 来源：手工导入走专门意图 `cert.key.import`，沿用同一套约束（D-13）。

### 15.13 account 批次：主机账号迁入控制服务 <a id="t-account"></a>

- 业务数据：ctl.db `host_users`、`host_groups`（airctl 建的用户及种类、建的组）；主机代理 `users`、`groups` 表、`app/account`、`port.AccountRepo` 删除。
- 控制服务 `control/app/account`：user.*、group.* 的写操作各渲染成一个 host.* plan，经 pending 变更在 plan 提交后写记录、发事件（Settle 同路径）；机器事实来自新内部通道只读 `state.accounts`（passwd、group）。
- 主机代理 `app/plan` 新增 Hosts 执行器（六个 host.* 意图），底线在 `domain/machine/host.go`；删除用户和删除组不可撤销，plan 模块新增 `Finality`：这类步骤独占一个 plan，崩溃恢复时账号已不在就前滚提交，否则回滚。
- 名字规则（保留用户、特权组、shell、bots/sudo 组、用户种类）移到 L0 `internal/validate`，两面共用一份。
- 事件：`host_user.*`、`group.*` 改用 api 常量，由控制服务发；身份模块解绑主机账号改为在 host_user.delete 的 Finisher 里调用（幂等，先解绑后删记录，崩溃后 Settle 重做），删掉 feed 里的 `host_user.deleted` 处理器。archtest 的“事件都有发布方”检查认 pending 变更的 Event 字段。
- sshkey：删除对 user 的进程内订阅；已删除用户的密钥记录由启动清扫删除。过渡：重启前同名重建的用户会看到旧记录，sshkey 批次密钥迁入控制服务后由 host_user.delete 同事务删除，窗口消失（已完成，见 15.14）。
- 过渡内部通道只读 `state.sshkeys`（host_user.show 的密钥），sshkey 批次删除（已删除，见 15.14）。
- 崩溃覆盖：主机代理崩溃表六个 host.* 意图各 planned/prepared/applied（直接对主机代理用户 crh、组 crhg）；原 user.*/group.* 用例移除（已不是主机代理操作）；控制服务侧 `TestCR_CTLAccountCrash`（host_user.create bot 多步、host_user.delete 不可逆）ctl.plan before/after/commit。

### 15.14 sshkey 批次：SSH 密钥迁入控制服务 <a id="t-sshkey"></a>

- 业务数据：ctl.db `sshkeys`（经 airctl 加的密钥：名字、状态、来源）；主机代理 `sshkeys` 表、`port.SSHKeyRepo`、`app/sshkey`（含启动清扫 `Sweep` 与 `sshkey.orphan_removed` 事件）删除；过渡只读 `state.sshkeys` 删除。
- 语法共用：`domain/sshkey` 拆开——公钥解析、authorized_keys 编辑、C5 增删核对、内容摘要移到 L0 `internal/authkeys`（两面共用）；记录类型与状态移到 `control/port.SSHKey`。
- 控制服务 `control/app/sshkey`：sshkey.* 操作、类别与确认不变；业务规则（外部密钥只读、不停用/吊销最后一把有效密钥、系统账号不管）在控制服务判断；每个写操作渲染成一个 ssh.keys.* 步骤，经 pending 变更在 plan 提交后写记录、发事件（api 常量 `sshkey.add/disable/enable/revoke/rotate/generate`）。已不在 authorized_keys 里的密钥吊销只改记录，不发 plan。host_user.show 的密钥改由 account 模块调用 sshkey 模块的 Describe。
- 机器侧：`app/plan` 新增 Keys 执行器（`ssh.keys.apply`、`ssh.keys.generate`、`ssh.keys.cleanup`，底线与载荷见 daemon-spi 7.2）；新内部通道只读 `state.authkeys`（`app/observe`）。
- 偏离 daemon-spi 原定“密钥生成搬到控制服务”：在控制服务生成就要经内部通道内联传私钥（同 cred.seal inline 的全部约束），而私钥只需留在 root 目录供管理员取走，所以生成留在主机代理执行器里；generate 的 Finisher 从 `state.authkeys` 读回该文件的公钥补全记录（Settle 同路径）。原来“先生成后登记”的孤儿问题随之消失：生成在 journal 步骤里，撤销登记在生成之前，回滚删掉这对文件，`sshkey.generate:staged` 崩溃点与 `TestCR_KeygenOrphan` 删除。
- host_user.delete：account 的 Finisher 在删用户记录的同一事务里删该用户的密钥记录（account Repo 只多一个 `DeleteKeys`），同名重建的用户不继承旧记录（`TestUserDeleteDropsKeys`）。
- 崩溃覆盖：主机代理崩溃表三个 ssh.keys.* 意图各 planned/prepared/applied（直接对 crh）；原七个 sshkey.* 主机代理用例移除（已不是主机代理操作）；控制服务侧 `TestCR_CTLKeyCrash`（sshkey.add、sshkey.generate）ctl.plan before/after/commit。

### 15.15 secret 批次：密钥业务数据迁入控制服务 <a id="t-secret"></a>

- 业务数据：ctl.db `secrets`、`secret_versions`（name、version、state、created_at）、`secret_bindings`（service、credential、secret、delivered）；不存路径和密文摘要——没有读者，路径由控制服务按 secretref 版本路径规则推出（state 目录来自 `state.host`）。主机代理 `app/secret`、`port.SecretRepo`、secret 三张表、注册表里的 credentials、启动清扫 `Sweeps` 与过渡只读 `state.secrets` 删除。
- 控制服务 `control/app/secret`：secret.* 操作、类别与确认不变；每个写操作渲染成 secret.version.* 步骤，经 pending 变更在 plan 提交后写记录、发事件。待提交记录不含 value。
- 机器侧：`app/plan` 新增 Secrets 执行器（`secret.version.seal`、`secret.version.remove`，底线与载荷见 daemon-spi 7.2）。用专门意图而不是通用 `cred.seal`：路径规则是 secretref 的版本路径；`cred.seal` 的 generate 来源仍随 T-42。`plan.apply` 标为 Sensitive，`Plan.Redacted` 在 journal 与审计前去掉 value。
- service lifecycle 改用控制服务自己的数据：渲染时读 ctl.db 的当前版本推出路径，并把每个凭据投递的版本记进绑定（`Record.Delivered`）；install 记当前版本，uninstall 清空，重投递记新版本。
- “版本仍在使用”两层判断：控制服务层 prune 只删没有任何绑定还在用的 retiring 版本，只剩在用版本时 `AIR-CONFLICT`；主机代理底线拒绝删除被任何 drop-in 引用的文件。rotate 在提交的同一个 ctl.db 事务里给每个绑定服务写一条持久的待重投递记录（`secret_redeliveries`），提交后唤醒服务模块的重投递循环，由它以内部主体 system:secret-rotation 把每条记录作为独立的 service.redeliver 请求分派（不在 rotate 请求里嵌套分派，Dispatch 拒绝嵌套）；每个服务的投递在记录新版本的同一事务里删掉它那条，没事可做的（已在当前版本、不再引用、审批不再覆盖）直接删掉。控制服务启动结算完后、每次轮换后和每 5 分钟兜底时补发剩下的记录（幂等）。重投递失败不算 rotate 失败，旧版本保持投递、prune 保留它，循环下一轮再投。测试：`TestSecretPruneKeepsVersionStillDelivered`（控制服务层）、`TestSecretRemoveRefusedWhileReferenced`（主机代理层）。
- 孤儿：seal 的撤销在写文件之前登记，回滚删掉新文件，所以启动清扫和 `secret.orphan_removed` 删除。
- 15.12 的 inline 约束已执行：带明文的 plan（`Plan.CarriesPlaintext`，即含 secret.version.seal）只在 unix 内部通道上接受。控制服务在 TCP 内部通道上发送前以 `AIR-SAFETY-CHECK` 拒绝（`TestPlaintextNotSentOverTCP`）；主机代理把经 TCP 准入的连接标为 `Peer.TCP`，在分派处以 `AIR-SAFETY-CHECK` 拒绝并审计（`TestPlaintextRefusedOverTCPLink`，文件和记录都不留）。harness 的控制服务改走 api.sock（unix）；主机代理仍开 TCP 内部通道，内部通道用例直接拨 TCP，不在上面发明文。
- owned 密文摘要：seal 把版本文件登记为 owned `cred-file`，只记密文 sha256（不存内容），remove 让它出账（`TestSecretVersionOwnedDigest`）。
- 崩溃覆盖：主机代理崩溃表两个 secret.version.* 意图各 planned/prepared/applied（直接对 crs），seal 用例在每个阶段扫描 airctl.db、ctl.db 与 journald 找不到明文；原四个 secret.* 主机代理用例移除（已不是主机代理操作），其中 secret.prune、secret.delete 原来的四个跳过随之消失——它们是只改库的主机代理操作，没有 prepared/applied 点；控制服务侧 `TestCR_CTLSecretCrash`（secret.set、secret.rotate）ctl.plan before/after/commit。
- world `forward_test` 改用 `apt.install`（仍留在主机代理、需要转发授权）。
- 崩溃点可按变更类别限定（`ctl.plan:before:service`，只在 crashtest 构建里）：rotate 自己的 seal plan 现在先经过 ctl.plan，`TestCR_CTLRedeliverCrash` 只让重投递（service 类别）的 plan 崩溃。重投递的 plan 之前崩溃时，重启后的 Settle 从待重投递记录续上，`TestCR_CTLRedeliverCrash` 断言崩溃后自动投递当前版本。生成密钥的文件名改为 `<名字前 32 字节>-<UTC 秒>-<8 位随机十六进制>`，同一秒生成两次不再冲突（`TestGenerateTwiceInOneSecond`），崩溃测试不再等待。

### 15.16 gateway 批次：网关业务迁入控制服务 <a id="t-gateway"></a>

- 业务数据：ctl.db `gateway_sites`，由控制服务 `control/app/gateway` 读写；纯模型 `domain/gateway` 移到 `control/domain/gateway`。主机代理 `app/gateway`、`port.GatewayRepo`、`gateway_sites` 表与 `gateway.*` 操作全部删除（`gateway.` 归入控制面模块前缀）。
- 渲染与加载在控制服务：`control/adapter/caddy` 实现网关端口 `control/port.Gateway`（`Startup`、`Load`、`Verify`），站点配置是普通反向代理，不含 admin、全局块和任何凭据。控制台路由的上游来自控制服务自己的监听配置（`listen`：unix → socket，tcp → 地址），作为渲染输入。主机代理配置 `gateway` 段是 `config`、`unit`、`program`、`args`、`runtime_dir`、`user`、`group`，另有 `placement` 段；控制服务配置 `gateway` 段是 `admin_socket`、`tls_addr`。
- `gateway.apply`：落位 → 加载 → 健康检查 → 记录 → 清理（见 T-82）。网关管理接口只由控制服务访问（管理套接字 0660，属网关组，控制服务账号在 `gateway install` 时入组）；威胁模型见 architecture.md“网关与证书落位”。测试：`TestRenderIsPlainProxyWithoutCredentials`、`TestCheckAdaptedRefusesOtherUsesOfThePlacementRoot`、world `TestGatewayApply`。
- `gateway.restart`：控制服务发 `unit.restart` 计划（已有 `plan.Units` 执行器，D-Bus，无撤销），unit 名来自 `state.host` 的 `Units["gateway"]`；回复 `OpResult`，unit 已以新进程运行后才回复。“先回执后重启”只留给控制服务重启自己（`system.control.restart`）；`gateway.restart_failed` 通知随之删除，失败直接作为请求错误（`AIR-SERVICE-FAILED`）返回。`gateway.status` 去掉重启次数，unit 状态经 `state.units` 读取。
- 崩溃覆盖：主机代理崩溃表的 `cert-place`、`cert-prune` 帧覆盖两个内部通道请求；gateway.site.set、gateway.site.delete、gateway.apply、gateway.restart 不是主机代理操作。控制服务侧 `TestCR_CTLGatewayConverges`：gateway.apply 在落位之后（`ctl.gateway:placed`）或加载之后、记录之前（`ctl.gateway:loaded`）崩溃，请求结算为 interrupted，重启后放置循环收敛到 ctl.db 记录的生效配置（旧证书、只留它的落位文件），之后的 apply 照常生效。
- 跳过 6 → 1：gateway.site.set、gateway.site.delete 的 prepared/applied 四个跳过消失——它们是只改库的主机代理操作，没有 prepared/applied 点，现在是控制服务操作；gateway.restart/applied 消失——主机代理操作删除，重启改用已有 unit.restart（崩溃表 restart 帧已覆盖三个阶段）。剩下的是 system.control.restart/applied（先回执后重启，没有 applied 步骤）。

### 15.17 T-03 余下：主机代理 8 张表 <a id="t-03-rest"></a>

- 主机代理表现为 `meta`、`services`、`fs_items`、`fs_scans`、`operations`、`audit`、`owned`、`events`，共 8 张（`TestDaemonSchemaTables`）。`audit` 改为 `exec_log` 并改成失败即拒绝随 T-12 做：那是同一张表的语义变化，单独改名只会留下一个名不副实的中间态。
- `monitor_items` / `monitor_scans` 改名 `fs_items` / `fs_scans`。
- `monitor_findings` 上移到 ctl.db，由新的 `control/app/monitor` 持有；主机代理的 `PutFinding`、`ResolveFindings`、`ListFindings`、`port.StoredFinding`、`monitor.findings` 操作删除。
- 交接方式：主机代理每次扫描后发发件箱事件 `monitor.scanned`（全部去重后的 finding + `resolve_before`），控制服务的 feed 处理器写库、解决、通知。选事件而不是新的内部通道读操作：feed 已有游标、至少一次投递和重放检查（`TestFeedHandlersIdempotent` 加了 monitor.scanned 夹具），扫描顺序就是事件顺序，不需要新的轮询或新的状态接口。没有新意图：扫描只写主机代理自己的表，不改机器。
- 新 finding 的通知先于写库，按“事件键 + finding 键”去重；写库用扫描自己的时间。所以任一点崩溃后重放都恰好一条通知、同样的记录。`monitor.scan` 的结果去掉 `new`（主机代理已不知道哪些是新的）；`monitor.finding_raised` 事件改由控制服务发。
- 崩溃覆盖：控制服务侧 `TestCR_CTLMonitorCrash`（ctl.monitor before/after）。控制服务崩溃点抽到 `control/app/module.Crashpoint`，plan 与 monitor 共用。
- 仍留在主机代理、随后续任务处理：条目的业务归类（`category`、`service` 列）依赖主机代理 `services` 里的监控范围，随 services 瘦身一起搬到控制服务。

### 15.18 T-12/T-13：两层审计写不进即拒绝 <a id="t-12-13"></a>

- 主机代理 `audit` 表改为 `exec_log`：按请求记，先写意图（Journaled 操作带去掉敏感字段的请求）后执行，再写结果（带 plan 各步骤的结果，`api.PlanStatus.Steps`），索引 `(request_id, phase)`。意图写不进即拒绝，读写都一样；"审计写失败只记日志"的分支删除，结果写不进报给调用者。
- 启动补结算：journal 恢复后用 `OpenIntents` 找有意图没结果的请求，plan 按 journal 状态补 ok 或 `AIR-INTERRUPTED`，其它补 `AIR-INTERRUPTED`。
- journald：从持久化位置逐条同步（启动、每 10 秒、关闭时），至少送达一次，失败只告警；原来"每小时写一次链头"的锚点删除，`spi.Anchor` 改名 `port.ExecSink`（`Write` 写一条记录），原 `audit.exec.anchor` 改名 `audit.exec.flush`（CLI `audit exec flush`），表示立即同步。
- 控制服务：`AuditRepo.OpenIntents(upTo)` 专门查询（索引 `(request_id, phase)`），`machine.Settle` 不再扫整条链；分派层 `TestCTLAuditFailureRefuses` 之外新增端到端 `TestCTLStoreAuditFailureRefuses`，`TestWriteOpsAudited` 在控制面（每个请求恰好一条意图一条结果）。
- 崩溃覆盖：没有新意图；崩溃套件每个 plan.apply 用例恢复后检查补结算结果与 journal 状态一致、没有悬空的 plan 意图。主机代理表仍是 8 张（`exec_log` 取代 `audit`，`TestDaemonSchemaTables`）。
- 文档：modules §9 按两层重写。

### 15.19 T-09/T-11：配置拆分收尾与特权服务 <a id="t-09-11"></a>

- 配置拆分（T-11）已在前几批完成：主机代理配置只有机器侧字段（`web` 段只剩委托账号、内部通道与控制服务 unit，`remote_cli` 只剩入口证书包 `cert_file`），`notify_channels`、OIDC、远程 CLI 监听都在控制服务配置；旧字段按未知字段拒绝（`TestParseConfigStrict`）。远程 CLI 监听任意地址（T-09，harness `r_remote_test.go` 经双向 TLS 登录与读操作）。
- `privileged_services`：主机代理配置列出服务名（合法、不重复）；`<root>/.airctl/etc/config.json` 必须 root:root、组和他人无权限，否则拒绝启动（`TestLoadConfigRootOnly`；安装器与 harness 写 0600）。
- 是否特权以注册表为准：`service.register` 只对列出的服务登记 root:root 时豁免 `CheckRunAs`；`unit.dropin.apply` 的 `Run` 先取该 unit 的注册，再按注册服务名调用 `machine.CheckDropIn(content, root, privileged)`，`Check` 没有注册表，按 unit 名预检。特权只放开 `User=root`/`Group=root`，白名单、加固项、ExecStart 位置、程序链封存与服务目录权限不变（`TestCheckDropInPrivileged`、`TestPrivilegedServiceRunsAsRoot`、`TestUnprivilegedServiceNotRoot`）。
- 崩溃覆盖：没有新意图，也没有新的 journal 步骤（特权走的是 `service.register` 与 `unit.dropin.apply` 原有执行路径，两者三阶段崩溃用例已在 `TestCR_CrashRecoveryEveryWriteOp`）。
- 改名：`audit.exec.anchor` → `audit.exec.flush`（CLI `audit exec flush`），`spi.Anchor` → `port.ExecSink`。

### 15.20 T-20/T-24：多角色并集、Self 类与无种子角色 <a id="t-20-24"></a>

- 数据：`identity_accounts` 删掉 `role` 列与索引（直接重建，不做迁移）；新表 `access_assignments(account, role)`，主键 `(account, role)`，账号删除级联删除。角色外键留到 T-21（届时 `access_roles` 有内置角色行），T-20 在应用层校验角色存在。
- 接口：`identity.account.set_role` 与 CLI `set-role` 删除，换成 `identity.account.role.add` / `identity.account.role.remove`（AdminOnly，按住确认；CLI `identity account role add|remove NAME ROLE`）；`identity account create` 的 `--role` 可重复、可省略（省略即无角色）。`whoami` 与 `identity.account.list` 的 `role` 字段换成 `roles` 数组；OIDC 令牌删掉 `role` 声明（令牌只放 `sub`，每次按 `sub` 重新判断）。
- 求值：`policy.Subject.Roles`；任一角色是 `admin` 即全权；ServiceOp 匹配所有角色权限的并集。还有人持有的自定义角色不能删除（`AIR-CONFLICT`），原来"删除角色时持有者改回 member"的逻辑删掉。
- 新类别：`Entry`（入口在认出账号之前的表单，匿名可做：login、logout、OIDC discovery/jwks/token）与 `Self`（只作用于调用者自己，任何已登录账号可做：whoami、TOTP begin/confirm、OIDC authorize、notify list/count、policy explain）。`RoleRead` 改为"持有任一角色"；没有角色的账号只剩 `Self` 和本人资源上的 `OwnerOrAdmin`，其余以 `no-role` 拒绝。`Self` 永远不能放进角色：`policy.CheckDelegable` 拒绝（`AIR-INVALID`），archtest `TestSelfOpsNeverInRoles` 对整张控制面操作表检查。
- 单一入口：`policy.Explain` 并入 `policy.Evaluate`（返回决定与逐步记录），archtest `policy-entry` 重新有意义：只有 `control/app/authz` 调用它。
- 测试：`TestRoleUnionOfAssignments`、`TestNoRoleOnlySelf`、`TestSelfOpNeverPermitted`（world）、`TestEvaluateRoleUnion`、`TestEvaluateNoRole`、`TestCheckDelegable`（领域）、`TestFreshDBHasNoCustomRoles`、`TestAssignments`（ctl.db）。崩溃：`TestCR_CTLAssignmentCrash` 在 `ctl.assignment:before-commit` / `after` 杀掉控制服务，重启后请求被结算、分配要么不变要么已变。本地写在提交后崩溃的结算见 15.22。

### 15.21 T-25：admin 锁死、member 改名 user <a id="t-25"></a>

- 内置默认角色直接改名 `user`（`policy.RoleUser`），不留别名、不做迁移代码；主机代理 `internal/domain/access` 里不再有任何角色（删掉 `RoleAdmin`/`RoleMember`/`BuiltinRole` 和 `Subject.Role`：主机代理只认内部通道调用方）。角色只存在于控制面 `control/domain/policy`。
- `admin` 锁死：以它为名的创建、删除、加规则一律 `AIR-INVALID`，root 也一样（`TestAdminImmutable`）。`user` 的可改、可重置、版本表在 T-21/T-22。
- `rg -n '"member"' internal` 为空；CLI、i18n、测试夹具、文档同步改名；`access role delete` 的帮助改成"仍有账号持有时拒绝"（随 T-20 的语义）。手工迁移文档的 SQL 同步到无 `role` 列 + `access_assignments`。

### 15.22 控制服务本地写崩溃后的结算 <a id="local-commit-settle"></a>

- 问题：不发 plan 的本地写（如 `identity.account.role.add/remove`）在提交后、写结果前崩溃，Settle 只问主机代理，查不到 plan 就补成 `AIR-INTERRUPTED`，与实际已提交不符；多事务处理函数中途崩溃、提交后返回业务错误的处理函数崩溃，也都不能按实际结果结算。
- 一个请求一个写事务：分派器给每个处理函数（控制服务内部主体的请求同样经 `Dispatch`）的 context 放一个 `port.Request`（`port.WithRequest`，请求级的值，不是全局状态）。ctl.db 适配器的 `Write` 第一次调用时占用它（`Claim`），同一请求再次 `Write` 直接返回 `AIR-INTERNAL`（"a local write runs in one transaction"）、什么都不写。要分步而且要碰机器的处理函数走 plan 路径：`Planner` 在第一次写之前调用 `Plan()`（已经写过 ctl.db 再发 plan 也是 `AIR-INTERNAL`），之后的 pending 与收尾写由 plan 状态结算，不受单事务限制、不打标记。审计 intent/result 用的 context 不带请求号。
- 盘点结果：本地写处理函数里多事务的只有"提交后在另一个事务里追加业务事件"这一类（`gateway.site.set/delete`、`service.approve.run_as/sandbox`、`service.approval.revoke.*`）。改为在同一个事务里 `events.Log.Append`，提交后 `Published` 唤醒 follower 与订阅者；`Publish`（自带事务）只留给 plan 路径与后台循环。secret rotate、service 安装等多步写本来就在 `Plan()` 之后。
- 标记与结果码：`Write` 在提交的同一个事务里写一行 `request_commits(request_id, kind, reason)`。处理函数要"提交后返回业务错误"时，在回调里返回 `port.CommitWith(err)`：事务照常提交，错误的 fault 种类与消息写进同一行，`Write` 提交后返回该错误（如登录失败计数：写回失败次数，返回 `AIR-DENIED`）。写入该请求的审计结果时同一事务删掉标记，表里只留"已提交、未结算"的请求。
- Settle：主机代理有 plan → 按 plan 状态；没有 plan → 有标记且没有 `plan_pending` 行：kind 为空补 ok（无 exec_seq），kind 非空补 error，错误码按 kind 映射（`module.Code`，与分派器同一张表），原因为记下的消息；没有标记补 `AIR-INTERRUPTED`（并丢弃 pending）。对所有本地写路径统一生效，不按 op 列举。没有已知的误判边界。
- API 没有单独的 `AIR-DENIED`：登录失败（密码、验证码错或已锁定）一律是 `AIR-DENIED`，所以"提交后返回认证失败再崩溃"结算为 `AIR-DENIED`。
- 测试：`TestRequestOneWrite`（第二次写 → `AIR-INTERNAL` 且不落库；plan 请求不受限、不打标记；写过的请求不能再 `Plan`）、`TestCommitWithRecordsOutcome`、`TestRequestCommitMark`（ctl.db）；`TestSettleLocalCommit`（machine，含按记下的 kind 补 `AIR-DENIED`）；崩溃套件 `TestCR_CTLAssignmentCrash`（after 断言 ok、`exec_seq=0`）、`TestCR_CTLLoginCrash`（崩溃点 `ctl.login:after`：结算为 `AIR-DENIED`，崩溃前计入的失败次数保留，再错 4 次即锁定）。

### 15.23 角色版本、预置模板、编辑重置回滚（T-21、T-22） <a id="role-versions"></a>

- 模型（`control/domain/policy`）：角色 `Role{Name, Builtin, Note, Current}`；规则 `Rule{Ops, Selector}`；版本 `Version{Role, Version, Rules, Digest, Source, TemplateDigest}`。`Canonical` 把规则规范化（列表排序去重，规则按 JSON 排序去重），`Digest` 是规范化 JSON 的 sha256。`MemberTemplate` 是 user 的预置模板：全部公开读的显式列表，archtest `TestMemberTemplateIsThePublicReads` 对照主机代理与控制服务两张操作表，`TestManagedTemplateDigestStable` 钉住摘要常量。
- 类别：`Class.Delegable` = role-read + service-op。`CheckRules`：op 必须存在且可委派；Self 类单独报"never part of a role"；通配符（`service.*`）只选 service-op，至少选中一个；带选择器的规则不能列公开读。违反一律 `AIR-INVALID`。
- 求值：role-read 由"持有任一角色"收紧为"某个所持角色的生效版本按名字列出该 op"；service-op 按所有角色生效版本的规则并集匹配选择器。决定的规则写 `role/<名字>@<版本>`，取代 `builtin/role-read` 与 `permission:<id>`。`authz` 只在可委派类别、非 admin、有角色时，用一个读事务取所有角色的生效版本。
- 表：`access_roles` 加 `builtin`、`current_version`（CHECK：只有 admin 为 NULL），建库插入内置行 admin 与 user（user 第 1 版 source=factory，`created_by=airctl`，`created_at=0`：适配器不读时钟）；新表 `access_role_versions`（主键 `(role, version)`，外键级联，`source` CHECK，UPDATE 触发器拒绝）；`access_assignments.role` 外键到 `access_roles`；`policy_permissions` 删除。旧库不迁移，直接重建。
- 操作：`access.role.show/history`（AdminOnly 读）；`access.role.create`（角色行 + 第 1 版，standard）；`access.role.edit/reset/rollback`（critical，都带 `expect_version`，生效版本不符 `AIR-CONFLICT`，admin `AIR-INVALID`，reset 只对 user，rollback 追加 source=rollback 的副本）；`access.role.delete` 级联删版本。`policy.grant`、`policy.revoke` 及其参数、结果、CLI 命令删除；`access.show` 只返回角色与生效版本号。CLI `--rules FILE|-` 读 JSON 规则数组（`-` 需要 `--yes`）。
- 事务：每个写是一个 ctl.db 事务（读指针、比较、追加版本、移动指针都在里面），崩溃点 `ctl.policy:before-commit`（事务内）与 `ctl.policy:after`（提交后）。策略模块不发业务事件。
- 测试：`TestCheckRules`、`TestCanonicalDigest`、`TestPublicReadNeedsListing`、`TestManagedTemplateDigestStable`（domain）；`TestFreshDBHasNoCustomRoles`、`TestVersionsImmutable`（ctl.db）；`TestMemberTemplateIsThePublicReads`、`TestSelfOpsNeverInRoles`（archtest）；`TestEditStaleVersionConflict`、`TestResetPublishesTemplateAsNewVersion`、`TestRollbackMovesPointer`、`TestPolicyRuleValidation`（world）；验收 `TestP_PolicyRoles` 与崩溃 `TestCR_CTLPolicyCrash`（create/edit/rollback/reset/delete × 两个崩溃点）。夹具：ops 持有 deployer 与 user，alice 持有 alice 与 user。

### 15.24 预置默认变化只提示（T-23） <a id="factory-notice"></a>

- 建库时 `access_template` 记下 user 预置模板的摘要（状态 `adopted`，与内置行同一个事务）。
- 控制服务启动时（账号清扫之后、开始服务之前）`policy.Module.CheckTemplate` 比较 `policy.MemberTemplate` 的摘要与记下的摘要：相同什么都不做；不同则给管理员发一条通知（主题 `access.template_changed`，事件键与去重键都是 `access.template.user:<新摘要>`，正文列出重置到新模板会增加和去掉的 op、当前生效版本号和 `reset --expect-version` 命令），再记下新摘要。user 的生效版本从不自动改变，采纳新模板是管理员的 `access role reset`。
- 先存通知后记摘要：两步之间崩溃，下次启动会再检查一次，事件键保证通知只有一条。两步都不在请求里，不受"一个请求一个写事务"约束。
- 测试：`TestTemplateChangeNotifiesOnly`（world：模板未变不提示；模拟升级后只通知管理员一次、重复检查不重复、user 仍是管理员编辑的版本；记下后再次启动无新通知）。

### 15.25 授权版本号（T-26） <a id="authz-revision"></a>

- 存储：建库时 `meta` 写入 `authz_revision=0`；七个触发器（`access_roles` 插入与删除、`access_role_versions` 插入、`access_assignments` 插入与删除、`identity_accounts` 的 `disabled` 或 `host_user` 变化、账号删除）在同一事务里加一。失败登录计数等其他账号字段的更新不动它。
- 判断：`authz.Policy` 的仓库视图是 `authz.Repo`（`AuthzRevision`、`Account`、`RolesOf`、`Current`），一次判断只开一个读事务；`policy.Decision.Revision` 记下所用的版本号。账号在快照里不存在或已停用 → `builtin/deny`。
- 回复：`api.Response.authz_revision`（见 api.md）。
- 长连接：分发器在每条流式消息（本地 `system.events` 跟随与转发给主机代理的流）发出前读当前版本号，和上次放行时的不同就用同一资源重新判断；不再允许 → 流以 `AIR-DENIED` 结束（"the permission was withdrawn"），审计 result 记为该错误。空闲的事件流每 30 秒发一次心跳，撤销最迟在下一条消息或心跳时生效。
- 会话与 OIDC 令牌：会话行只有令牌摘要、账号名和时间；每个请求按账号名重新判断。
- 测试：`TestAuthzRevisionBumpsSameTx`、`TestSessionsHoldNoPermissions`（ctl.db）；`TestEvaluateSingleSnapshot`（authz：一个读事务，解析时的角色不算）；`TestAuthzRevisionMovesWithEveryAuthzChange`、`TestRevokedStreamDisconnects`、`TestSessionHoldsNoPermissions`（world）。没有新的写路径（版本号随已有写事务提交），所以没有新的崩溃点。

### 15.26 类别约束与精确选择器（T-29） <a id="class-constraints"></a>

- 角色规则只能写公开读和服务操作（`policy.CheckRules` 写死，`AIR-INVALID`）：admin-only、owner-or-admin、internal、entry、self 一律不行，按名字、按通配符、带不带选择器都一样；`user` 也受同一检查。即使库里存着一条写了这些 op 的版本（绕过检查写入），`Evaluate` 先按类别判断，照样不放行。
- 选择器按整串精确匹配服务名和 kind：没有前缀、大小写折叠或模式；名字和 kind 里出现 `*?[]` 或空串，写规则时就 `AIR-INVALID`。
- 测试：`TestAdminOnlyNeverInNonAdminRole`、`TestInternalNeverInAnyRole`（archtest，遍历主机代理与控制服务的整张操作表，并用伪造版本验证求值）；`TestSelectorExactMatch`（domain）。

### 15.27 变更预览、dry-run 与防提权（T-27） <a id="dry-run"></a>

- 变更内容：`policy.Change(have, want)` 把规则展开成“op × 选择器”，返回新增和移除的部分（同一个 op 换了选择器算一删一增，因为选择器精确匹配），按选择器重新分组。
- 回复：`access.role.create/edit/reset/rollback` 的结果带 `change`（新增、移除、持有该角色的账号数；create 的账号数为 0）。`identity.account.role.add/remove` 的结果改为 `AccountRoleResult{account, role, dry_run, change}`：`change` 只列这个账号其余角色还没有给到的部分，账号数为 1；给或收 `admin` 时 `change.admin=true`。
- dry-run：`edit/reset/rollback` 与 `role.add/remove` 的参数有 `dry_run`。同样的检查（版本冲突、角色是否已持有等）在一个**读事务**里做完，算出变更，不写库、不动 `authz_revision`、不碰崩溃点；审计 result 的 `outcome` 是 `dry-run`。参数实现 `api.DryRunner`，分发器据此写 outcome。
- CLI：这些命令先发 dry-run，打印变更（`+`/`-` 行与受影响账号数），再确认并真正执行；加 `--dry-run` 只打印不执行。
- 防提权：能改变任何人权限的操作（角色的建改重置回滚删除、分配增减、账号的创建删除停用启用绑定解绑）全部是 admin-only，而 admin-only 永远进不了角色（15.26）。所以没有 admin 的账号既不能写角色也不能分配角色，拿不到、也给不出自己没有的权限；admin 持有一切，天然满足“操作者必须已持有要放进去的权限”。不另写一套“操作者持有哪些权限”的比较：那段代码在当前类别表下永远走不到，按“不留死代码”不写；若将来开放非 admin 管理角色，再把检查加在 `publish` 与 `assignment` 里。
- 测试：`TestChangeOpsBySelector`（domain）；`TestDryRunWritesNothing`、`TestDiffImpactCount`、`TestNoEscalation`（world）。没有新的写路径，没有新的崩溃点。

### 15.28 explain 与审计字段（T-28） <a id="explain-audit"></a>

- `policy.Decision` 增加 `ReasonCode`（固定词）与 `Roles`（判断所依据的所持角色版本，`role/<名字>@<版本>`），连同 T-26 的 `Revision`。固定词：允许 `entry`、`self`、`admin`、`owner`、`role`；拒绝 `unknown-op`、`internal-only`、`no-account`、`not-owner`、`no-role`、`out-of-scope`、`admin-required`、`service-info-unavailable`、`out-of-scope`、`no-rule`，以及授权器快照给出的 `account-disabled`、`account-deleted`、`policy-unavailable`（`policy.ReasonCodes` 是完整列表）。
- 授权器对任何类别都读出所持角色的生效版本，审计因此总能复现“当时持有哪几版”。
- `access.explain` 的 `decision` 增加 `reason_code`、`roles`、`authz_revision`；`reason` 仍是给人看的句子。trace 列出每条没有生效的规则（公开读“没有列出”、服务操作“没有覆盖”或选择器不符），顺带修正了服务操作的 trace 之前没有带回的问题。
- 控制服务审计表 `audit` 增加 `reason_code`、`roles`（JSON 数组）、`authz_revision` 三列，都进入哈希链；`reason` 列保留文字（result 记录的结算说明、内部动作的原因都写在这里，不是固定词），固定词单独放在 `reason_code`。`audit.authz.list` 的记录带这三个字段。
- 测试：`TestExplainReasons`（domain：每个固定词各一例，trace 含每条未生效规则）、`TestExplainAccountReasons`、`TestEvaluateSingleSnapshot`（authz）、`TestAuditRecordsRoleVersions`（world：intent 的固定词、角色版本、版本号，explain 同样三项）。

### 15.29 OIDC 核对与验收编号（T-40、T-41） <a id="oidc-check"></a>

- 核对结果：三算法、按客户端算法签名、JWKS 与发现文档、按 `kid` 找密钥并核对 `alg`、按算法独立轮换、宽限期读取时计算，都已符合 4.1、4.2。改动的不符合处：设置键由 `oidc.key_grace_seconds` 改名为设计里的 `identity.oidc.rotation_grace_seconds`（不保留旧键）。
- 令牌只带 `sub`：声明限于 `iss`、`sub`、`aud`、`exp`、`iat`、`client_id`、`scope`、`nonce`，测试逐个检查声明名。
- 测试：`TestJWKSListsAllAlgs`、`TestAuthCodeEachAlg`、`TestClientCredentialsEachAlg`、`TestRotateOneAlgOnly`、`TestGraceHotReload`（app/identity）；`TestRejectAlgMismatchAndNone`（domain：`none`、HS256、缺 `alg`、头里换成另两种算法都拒绝）；`TestGraceDefault600Min60`（domain/setting）；harness `TestI_OIDCEachAlg`（三种算法各签发一次，头里的 `kid` 在 JWKS 中且算法一致，控制服务接受令牌）。

### 15.30 主密钥接口（T-42）

- 端口 `control/port.Sealer`：`Seal(Binding, 明文)`、`Open(Binding, 密文)`；`Binding{Table, Row, Purpose}` 按“长度 + 内容”逐段编成 AEAD 附加数据，三段之间不会混淆。OIDC 签名私钥绑定 `(identity_oidc_keys, kid, alg)`；第④步 TOTP 密钥绑定 `(identity_accounts, 账号, totp)`，同一接口、同一把主密钥。
- 实现 `control/adapter/masterkey`：标准库 AES-256-GCM，随机数来自 `port.IDs`；主密钥由 `fsx.ReadCredential` 从 `$CREDENTIALS_DIRECTORY/ctl-master` 读出（不跟随符号链接、必须恰好 32 字节），缺失或长度不对拒绝启动。
- 主机代理侧的 `Unseal`（原 `port.Unsealer`）已删除，`Creds` 只剩封存与校验。
- 意图 `cred.seal`（generate 来源）已实现：执行器 `app/plan.Credentials`，路径 `<root>/.airctl/secrets/creds/<owner>/<name>.cred`，随机值经 `port.IDs.Secret` 取得、封存后立即清零；expect 空表示新建，非空表示替换该摘要的密文；撤销是删除新密文或恢复旧密文，登记为 owned `cred-file`。inline 来源仍随 T-82。
- 安装：`airctl admin install` 在有 web 段时写控制服务 unit 的 drop-in `<unit_dir>/<web.control_unit>.d/airctl-master-key.conf`（`LoadCredentialEncrypted=ctl-master:/aircreach/.airctl/secrets/creds/airctl/ctl-master.cred`），经 D-Bus `DaemonReload`；主机代理起来后，若密文不存在，以本机 root 发一个 `cred.seal` generate plan（键 `install:ctl-master:<id>`）由主机代理生成并封存主密钥；已存在则保留（库里的行仍用它加密）。drop-in 计入安装快照，回滚一并还原，卸载时删除；主密钥密文属于数据，卸载保留。
- 轮换已实现（见 4.3）：`identity.MasterKeys`（启动时核对 ID、重新封存、审计）、`port.SealedColumns` 登记表与 `SealedRepo`、主机代理 `system.control.rekey` 与 `system.control.rekey.promote`；archtest 规则 sealed：生产代码里每个 `Binding` 的表名必须是登记过的字符串字面量，新增封存用途不登记就编译期之外的检查失败。测试：`TestRekeyResealsEveryRow`（world：全部行换钥、旧钥一行也解不开、审计意图与结果、转正前重启只请求转正、转正后正常、未知钥拒绝启动）、`TestKeyIDDerived`、崩溃套件 `system.control.rekey` 与 `system.control.rekey.promote` 各三个崩溃点、harness `TestSYS_CTLRekey`（轮换后 drop-in 一行、正式密文已换、每行密文都变了、审计两条、用户能登录、OIDC 能签发）。
- 测试与 harness：`TestCredSealGenerate`（world：新建、无 expect 覆盖被拒、按摘要替换、失败 plan 回滚删除新文件与目录、非法 target 与字节数被拒）；崩溃套件新增 `cred-seal`（planned/prepared/applied 三点，提交与否和文件是否存在一致）；harness `TestCTLServiceMasterKeyFromInstall`（主密钥由安装经主机代理封存、root 0600、owned 登记；drop-in 内容正确；拿掉 drop-in 后控制服务拒绝启动并在 journal 写明原因，放回后恢复）；`TestS_CredSealLeavesNoPlaintext`（以 root 解开探针凭据，值不在 `airctl.db`、`ctl.db`、journal 备份、临时目录、journald 和回复里）。harness 不再生成主密钥，所有外部进程（含后台进程）都经 `execx`（新增 `execx.Start`），archtest 规则 exec 对测试与测试支撑同样适用。
- 验收：`TestSealedRowBoundToKey`（换行、换表、换算法、换成 TOTP 用途都解不开）；`TestCTLDBHoldsNoPlaintextPrivateKey`（三种算法各建密钥并轮换一次后，`ctl.db`、WAL、共享内存里找不到任何私钥的 DER 或私钥标量）。

### 15.31 gateway-child 批次（COD-37）：网关成为控制服务的子进程 <a id="t-gateway-child"></a>

- 网关不再是 systemd unit：systemd 只启动控制服务，公网 80/443 由 `airctl-http.socket`、`airctl-https.socket`（主机代理配置 `web.gateway_listen`，`admin install` 写入，连同控制服务 unit 的 drop-in `airctl-gateway.conf`）交给控制服务，控制服务把描述符传给子进程（Caddy `bind fd/N`）。监督在 `control/adapter/procsup`（不认识 caddy；退避 1 秒到 5 分钟、永不放弃；Pdeathsig 加 `KillMode=control-group`），每一代的命令、管理套接字与回环健康检查地址在 `control/adapter/caddy`，`cmd/airctl` 组合成 `control/port.GatewayProcess`；落位循环的触发改为监督者报告的代号。
- 沙箱：`internal/sandbox`（Landlock，内核不支持即拒绝运行），入口 `airctl sandbox-exec` 先设 no_new_privs 再 exec。
- 删除：主机代理的 `gateway.*` 意图与配置段、网关的 install/restart/uninstall 操作与 CLI、网关账号与组及其入组例外、`plan.Deferred` 与 `plan.Module.Execute`（只为网关服务）、`fault.NotInstalled` 与对应错误码、`spi.Files.Lstat`、`placement.user`（落位文件属控制服务账号，落位根在控制服务运行目录下）、控制服务配置的 `listen.group`（网关以控制服务账号运行，控制台套接字 0600）。程序可信性检查移到 L0 包 `internal/trustpath`，由控制服务检查 `gateway.program`。
- 代价（已接受）：控制服务每次重启都会断开在途连接。只有升级网关程序时才零停机（G-3）。
- 零停机升级（G-3）：替换网关程序文件即升级。`procsup` 轮询程序文件（10 秒、连续两次相同才动手），新的一代在旁边就绪后过 `gateway.Module.Gate`（同一把锁下把上次通过的配置按原落位目标加载并健康检查，再切换当前一代），旧的一代经管理接口 `POST /stop` 在 `grace_period`（`gateway.grace_seconds`，默认 30 秒）内收尾，监督者多等 5 秒后按确切进程组停掉。失败停掉新的一代、旧的一代继续服务，发 `gateway.upgrade_failed` 并通知管理员；成功发 `gateway.upgraded`。每一代启动前重新核对程序的可信链。

## 16. 实施顺序与验收（执行层总排期）

```mermaid
graph LR
  S0[本计划] --> S1[① 数据拆分 + 两层审计]
  S1 --> S2[② 授权重写]
  S2 --> S3[③ OIDC 迁入控制面]
  S3 --> S4[④ TOTP 加密]
  S4 --> S5[⑤ systemd 三统一]
  S5 --> S5b[⑤′ 证书]
  S5b --> S6[⑥ 卸载勾选与确认]
  S6 --> S7[⑦ 跳过核对 fixup]
  S7 --> S8[⑧ SPI 对齐与文档]
  S8 --> R[两轮自审]
  P1[P-1 前端基础层（并行）]
```

| 步 | 包含任务 | 前置 | 提交粒度 | 验收 |
|---|---|---|---|---|
| 0 | 本计划 | — | 1 次（本提交） | archtest 版本标记规则通过 |
| ① 数据拆分 | `T-01`～`T-13` | 0；主工作目录进行中的 OIDC、TOTP 提交先落地 | 约 6 次：层规则与骨架；控制服务自有库；主机代理 8 张表；内部通道意图与模块搬迁；入口、远程 CLI、配置拆分；两层审计 | 每次 `check.sh`；最后一次 harness 全绿（含崩溃套件）；主机代理库恰好 8 张表 |
| ② 授权重写 | `T-20`～`T-29` | ①（授权数据在控制服务自有库） | 6 次（见 15.2） | `check.sh`；harness：多角色、重置、回滚、撤销后立即拒绝 |
| ③ OIDC | `T-40`～`T-42` | ①、②（令牌换账号后走新授权） | 2 次：主密钥；三算法与宽限期迁移 | `check.sh`；harness：三种算法各签发一次并验签 |
| ④ TOTP | `T-50`～`T-52` | ③（共用主密钥） | 1～2 次 | `check.sh`；harness：绑定、登录、锁定 |
| ⑤ systemd | `T-60`～`T-63` | ① | 2 次：三统一；改名与默认值 | `check.sh`；harness：`admin install`、三个内置 unit |
| ⑤′ 证书 | `T-80`～`T-82` | ⑤（网关底座 unit 与管理接口）、③（主密钥机制）。放在 ⑥ 之前，因为网页写入口要在站点 TLS 与双向 TLS 内部通道之后才对外开放；放在 ⑤ 之后，因为证书落位依赖网关底座的 RuntimeDirectory 与管理接口 | 3 次 | `check.sh`；harness：内部通道双向 TLS、站点证书热加载 |
| 两层审计 | `T-12`、`T-13`（在 ① 内） | — | — | 放在 ①：两张审计表（`exec_log`、控制服务 `audit`）在 ① 里新建，一次设计到位；且必须早于任何网页写入口 |
| ⑥ 卸载与确认 | `T-70`～`T-74` | ①、⑤ | 7 次 | `check.sh`；harness：卸载两种选择、网关卸载与回执之后崩溃 |
| ⑦ 跳过核对 fixup | `T-100`、`T-101` | 无代码依赖（改写的是 `c93f1a7`、`4a0c221`）；若主工作目录已先完成，本步只做核实 | 历史改写，不新增提交 | 被改写的每个提交单独检出通过崩溃覆盖检查与 `go test`；新旧哈希对照 |
| ⑧ SPI 对齐 | `T-90`～`T-92` | ①～⑥ | 3 次 | `check.sh`；`spitest`；harness 全绿 |
| 自审 | — | ⑧ | 每轮发现单独提交 | 两轮：第一轮对照第 13 章硬约束与第 18 章逐条核对；第二轮从信任边界（第 14 章）找越权路径 |
| **P-1 前端（并行）** | `P-1.1`～`P-1.5` | 无；已在另一进程开始 | AirCLI-Web 仓库自己的提交 | 不阻塞也不被阻塞；接入真实接口时只依赖契约指纹 |

---

## 17. 已按推荐方案确认的决定

用户已确认“其他的都按照你的设计来”。写作中发现、原本待定的点，按推荐方案定为设计决定：

| 编号 | 问题 | 已确认的方案 | 所在章节 / 任务 |
|---|---|---|---|
| R-1 | 内置 unit 映射 | 主机代理 `airctld.socket`/`airctld.service`，控制服务 `airctl.service`，网关 `gateway-caddy.service` | 6.2 / `T-61`～`T-63` |
| R-2 | `gateway-caddy.service` 没有厂商原件 | 按三统一写 airctl 底座 unit + drop-in；发行版的 `caddy.service` 部署时手工停用 | 6.2 / `T-63` |
| R-3 | 默认角色叫 `member` 还是 `user` | 全面改名 `user`，不留别名 | 3.4 / `T-25` |
| R-4 | 上移到非 root 的控制服务后 OIDC、TOTP 密钥怎么用 systemd-creds | 控制服务主密钥：systemd-creds 封存，`LoadCredentialEncrypted` 启动时解密；记录级 AES-256-GCM | 4.3 / `T-42` |
| R-5 | 控制服务库放哪 | `/var/lib/airctl/ctl.db`（`StateDirectory=airctl`，0700/0600） | 2.3 / `T-02` |
| R-6 | 审计“两层都失败即拒绝”是否包含读 | 包含：两层对读和写都失败即拒绝（修改 daemon-spi.md 第 6.2 节） | 8.2 / `T-12`、`T-13` |
| R-7 | 自定义角色能否包含仅管理员操作 | 不能：`AdminOnly` 只属于 `admin`；内部通道专用的 `Internal` 不进任何角色 | 3.4 / `T-29` |
| R-8 | 升级新默认时 `user` 从未改过，是否自动跟随 | 不跟随，一律只提示（可一键 `reset`） | 3.6 / `T-23` |
| R-10 | 卸载重启勾选框默认值；非交互 CLI | 默认不勾；非交互且未给 `--restart`/`--no-restart` 时报错 | 7.1 / `T-70` |
| R-11 | `users`、`groups`、`drift_state`、`settings` 的归属 | `users`/`groups` 拆为主机代理 owned + 控制服务 `host_users`/`host_groups`；`drift_state` 删除；`settings` 归控制服务 | 2.2 / `T-02`、`T-03` |
| R-12 | 远程 CLI 监听放哪 | 移到控制服务（由它认证账号），仍只监听回环 | 1 / `T-09` |
| R-13 | `api.sock` 权限 | 0660，root:控制服务主组 | 1 / `T-08` |
| R-14 | 控制面代码放哪 | `internal/control/*`，两面互不 import，由 archtest 保证 | 14 / `T-01` |
| R-15 | 证书拆分 | 内部通道 CA 与准入在主机代理；站点证书元数据、ACME 网络交互、到期提醒在控制服务；站点私钥生成与封存、证书落位、Caddy 重载在主机代理 | 8.1 / `T-80`～`T-82` |
| R-16 | fixup 改写历史后本分支怎么办 | 本分支随之 rebase 到改写后的 `1efde62` 对应提交 | 15.8 / `T-101` |
| R-17 | 事件相关包与名字（收尾时按实际状态定） | 主机代理 `app/event`：机器事件流（带类型的发布、落表、唤醒跟随者；事件名 `<来源>.<事实>`）；`app/outbox`：经内部通道交出已落表事件（`events.fetch/ack`）；控制服务 `control/app/feed`：读取器（游标、处理器、确认）；控制服务 `control/app/events`：合并事件流（`event_stream`，来源 `daemon`/`ctl`）。跨进程订阅的事件名是 `internal/api/events.go` 的常量，archtest 检查订阅名都有发布。主机代理进程内的跨模块订阅只剩 sshkey 订阅 `user`，随 account/sshkey 搬到控制服务删除，届时 `app/event` 不再有订阅，只是机器事件记录器，名字不变 | 7.9（modules.md） / `T-07` |

---

## 18. 设计决定 → 执行任务对照表

状态取值：已写入（有执行任务与验收）/ 仅有描述无执行步骤 / 缺失。本表没有“仅有描述”或“缺失”的条目。

| 设计决定 | 执行任务 | 状态 |
|---|---|---|
| D-1 控制面与数据面分离；D-2 8 张表与上移表划分 | `T-01`～`T-11` | 已写入 |
| 条目 1 授权在控制服务 | `T-05`、`T-08`、`T-20` | 已写入 |
| 条目 2 多角色并集 | `T-20` | 已写入 |
| 条目 3 `admin` 锁死、`user` 可改可重置（不可变版本 + 指针）、升级只提示、自定义角色自由、删除 `operator` 预置 | `T-21`～`T-25`、`T-29` | 已写入 |
| 条目 4 root 不是账号、不能网页登录（沿用） | `T-08` | 已写入 |
| 条目 5 未绑定 uid 拒绝（沿用；非 root 经控制服务 socket） | `T-08` | 已写入 |
| 条目 6 CLI 统一 Y/N、网页两档、只读只对网页 | `T-71`、`T-72` | 已写入 |
| 条目 7 OIDC 三算法 | `T-40` | 已写入 |
| 条目 8 宽限期可配（默认 10 分钟、最小 1 分钟、热生效） | `T-41` | 已写入 |
| 条目 9 远程 CLI 仅回环（沿用），双向 TLS 后开放 | `T-09`、`T-82` | 已写入 |
| 条目 10 TOTP 加密、锁定可配、提示模糊 | `T-42`、`T-50`～`T-52` | 已写入 |
| 条目 11 systemd 三统一 | `T-60` | 已写入 |
| 条目 12 卸载勾选重启 | `T-70` | 已写入 |
| 条目 13 unit 默认名 `airctld.service` / `airctl.service` / `gateway-caddy.service` | `T-61`～`T-63` | 已写入 |
| 条目 14 34 个跳过逐条核对并 fixup | `T-100`、`T-101` | 已写入 |
| 3.3 zookie 借鉴：单调授权版本号 | `T-26` | 已写入 |
| 3.7 差异预览、dry-run、防提权 | `T-27` | 已写入 |
| 3.8 explain、审计记录角色版本与拒绝原因 | `T-28` | 已写入 |
| 3.4 精确匹配选择器、不做 deny、不做授权缓存 | `T-29`、`T-26`（`TestSessionHoldsNoPermissions`） | 已写入 |
| D-6 控制服务主密钥（`LoadCredentialEncrypted`） | `T-42` | 已写入 |
| D-8 SPI 与 `host`；对 daemon-spi.md 的修改 | `T-90`、`T-91` | 已写入 |
| D-13 证书拆分 | `T-80`～`T-82` | 已写入 |
| D-14 审计两层失败即拒绝 | `T-12`、`T-13` | 已写入 |
| 第 9 章设计模式、第 10 章零侵入 | 使用点落在 `T-06`、`T-07`、`T-60`、`T-63`、`T-91` 等任务的范围里 | 已写入 |
| 第 13 章不保留向后兼容 | 每个任务的“删除”列；`T-92` 文档改写；自审第一轮 | 已写入 |
| D-15 前端基础层先行、独立仓库并行 | `P-1.1`～`P-1.5`；后端支持 `T-27`、`T-28`、`T-70`、`T-72` | 已写入 |
