# airctl 架构精修（ARCHITECTURE-refinement）

> 状态：**只做研究与评审，不改代码、不改配置、不动密钥、不动 unit**。
> 撰写日期：2026-12-11（UTC）；依据：总架构文档
> `docs/ARCHITECTURE-ssh-systemd.md`（§0–§9，Phase 1–7 已落地，Phase 8 特权显式 root
> 与 Phase 9 审计正在并行实施，本文写作时均未落地）+ 服务器实测
> `/aircreach/.system/airctl/airctl_pkg/` + 2026-12-11 00:26 UTC 全量测试实测：
> root 下 360 个测试，2 个失败（见 §0.1）。
> 适用范围：Aircreach-Tokyo-Server 单节点（Oracle ap-tokyo-1，Ubuntu 24.04）。
> 语言：正文中文，代码标识符、字段名、命令名保持英文原文。
> 原则：开发阶段，没有版本概念，没有兼容行为。凡精修与现行代码冲突，以精修为准，旧代码直接改，
> 不留兼容层、不留“旧路径也能跑”的兜底；字段、命令、格式变了就直接变，
> 不合新模型的旧记录直接报错，不自动迁移。

## 0. 结论先行

1. **airctl 现在最缺的不是功能，是三条主线**：(a) 从“命令式操作集合”升级为
   **声明式调和器**（Kubernetes/Terraform 的路）；(b) 从“清单是事实来源”
   升级为**事件日志是事实来源、清单是派生投影**（Event Sourcing 的路，
   但要按单节点收敛，不能照搬分布式那套）；(c) 从“特权 helper 是唯一 root
   写入口”升级为**能力（capability）+ 审计门**：每一次 root 写都要有
   可验证的授权、可重放的意图、可追溯的记录（Teleport/CloudTrail 的路）。
   这三条加起来，就是精修的骨架。其余都是在这三条上的修补。
2. **最值得偷的五个机制**（§1 表格的精华，§3 排了序）：
   ① Kubernetes 的**水平触发调和 + spec/status 分离 + finalizer**；
   ② Terraform 的**plan/apply 分离 + 三方 diff + 状态锁**；
   ③ Hexagonal/Clean 的**依赖规则 + 契约测试**（端口与适配器各有一套测试）；
   ④ Spring 的**@Transactional 式事务边界 + Actuator 健康端点**；
   ⑤ auditd/CloudTrail 的**单写路径 + hash 链 + 异地锚定**。
3. **最不该偷的三样**：Kubernetes 的 etcd/operator 全套运行时、Teleport/Vault
   的整套 CA 与代理、微服务/消息队列那套分布式底座——单节点上都是大炮打蚊子，
   详见 §4。
4. **当前基线有一个必须先修的红灯**：2026-12-11 00:26 UTC 实测，root 下
   360 个测试 2 个失败，均在 `tests/test_observe.py`
   （`TestAuditUnifiedAttribution`：`test_scan_strays_uses_containers_field`
   等），失败原因是测试读到了 live 清单里已收编的
   `airctl-komari-agent.service`，期望的 drift 与 live 不符。**测试依赖了
   live 状态**——这是精修要首先修掉的架构债（R-01），与 Phase 8/9 无关，
   Phase 8/9 落地前就该修。

### 0.1 本次评审的实测基线（2026-12-11）

| 项目 | 实测值 |
|---|---|
| 代码树 | `airctl_pkg/`：domain、services、platform、plugins、events、interfaces；`interfaces/api.py` 只有 `available_operations()` 一个占位函数，未扩展 |
| 测试 | root：360 个，2 失败（见上）；ops：此前基线为 2 个已知 chown 失败 + 3 skip，本次未重测 ops |
| 事件日志 | `inventory/events.jsonl` 15 行；`observed.json` 4383 行 |
| 清单 | 7 条服务；komari-agent 已收编为 `airctl-komari-agent.service`（managed，Restart=always）；cursor 仍 installed、无 unit |
| Phase 8/9 | 备份目录已存在（`2026-12-10-airctl-phase8-privileged-root/`、`2026-12-10-airctl-phase9-audit/`），代码未落地；`airctl_pkg/audit/` 不存在 |
| 敏感信息 | 本文档不含任何私钥、密码、token 原文；指纹只写已公开的 Muse 密钥指纹，不抄其他用户的指纹全文 |

---

## 1. 成熟设计 → 机制 → 现状 → 吸收 → 具体改动

> 阅读方法：每一行只偷**一个具体机制**，不偷整套产品；“具体改动”一栏写到
> 文件/模块级，不写“加强”“优化”这种空话。优先级见 §3（P0 最高）。

| # | 成熟设计 | 具体机制（偷什么） | airctl 现在怎么做 | 吸收后变成什么 | 具体改动（文件/模块） | 优先级 |
|---|---|---|---|---|---|---|
| 1 | **Kubernetes：控制器模式**（controller-runtime / kube-rs；level-triggered reconcile） | **水平触发调和**：调和函数只看“当前期望状态 vs 当前实际状态”，不依赖事件流；事件丢了、进程重启了、重复触发了，结果都一样收敛。外加 **informer + workqueue**：watch 推 key、队列去重与限速重试、单 key 单 worker。 | `status` 是点查：每次全量读 live 再 diff，写命令是“执行一次、验一次”。没有常驻调和循环；drift 只在人跑 `status` 时才被发现；`observer` 的 drift 同步只对新/消失的 drift 发事件（已是半个 informer，但没有队列与重试）。 | 增加一个**调和器（reconciler）**：`airctl reconcile [--dry-run] [--watch]`。输入 = 清单（期望）+ live 探测（实际）；输出 = 最小动作集（只做差值，不重做已对的部分）；每一步幂等；失败进带指数退避的重试队列，同一 key 不并发。`status` 变成“调和器的只读快照”，不再是唯一发现 drift 的入口。 | 新增 `services/reconciler.py`（L3，调和循环 + 工作队列，去重 + 退避）与 `domain/reconcile.py`（L2 纯函数：期望 vs 实际 → 动作集，含 `observedGeneration` 语义，见行 2）；`services/observer.py` 只保留“读 live + 写快照”，调和决策搬出 observer。测试：同一动作跑两次，第二跑为 no-op（见 §3 R-03）。 | P0 |
| 2 | **Kubernetes：CRD + spec/status 分离** | **spec（期望，用户写）与 status（观测，控制器写）是两个写路径**：用户永远不写 status，控制器永远不写 spec；`metadata.generation` 每改一次 spec 就 +1，控制器把“已处理的 generation”抄进 `status.observedGeneration`，一眼看出“期望改了、还没生效”。 | 清单 `InstallRecord` 把期望（exec_start、restart、worker_dir）与观测（status、unit_hash、health）混在一个对象里，同一个 `save_manifest` 写两边；`status` 直接改 `status` 字段，没有 generation 概念。 | 清单记录拆成 **spec 段与 status 段**（同一 JSON 文件内分段，不另建文件，见行 13 的收敛决定）：spec 只由写命令改，status 只由调和器/观测写；加 `generation`（spec 每改 +1）与 `observed_generation`（调和器已处理到的 generation）；`status` 发现 spec 改了但 observed_generation 落后时，报 `spec_not_applied` drift，而不是静默。 | `domain/manifest.py`：`InstallRecord` 拆 `spec: ServiceSpec` + `status: ServiceStatus{generation, observed_generation, conditions[]}`；`platform/manifest_store.py`：写 spec 与写 status 走两个函数（`save_spec` / `save_status`），status 写路径拒绝改 spec 字段（测试守住）；`services/observer.py` 只写 status 段。 | P0 |
| 3 | **Kubernetes：finalizer（删除钩子）** | **删东西先挂 finalizer**：删除请求只打标记，控制器跑完清理（删 unit、吊销自己创建的 key、删备份）才摘掉 finalizer、真正删除；清理失败，对象留在“正在删除”状态，不会半删半留。 | `service remove` 是“停 → 删 unit → 清单置空”，`uninstall` 是整树删除；清理失败时靠“失败回滚”，但没有“正在删除”这个中间状态，也没有“清理未完成就不能算删完”的保证。Phase 2 的“卸载时清理自己创建的 key”至今是“待用户决定”，没有落到状态机里。 | 每个可删除对象加 `deletion_timestamp` + `finalizers[]`：删除先打标记进 `deleting` 状态，清理器逐项跑（删 unit → 吊销 airctl 创建的 key → 归档备份），每项完成摘一个 finalizer，全部摘完才从清单移除；清理失败留在 `deleting`，`status` 明确报出卡在哪一项。 | `domain/manifest.py` + `domain/service.py`：状态机加 `deleting` 态与 `finalizers` 字段；新增 `services/deletion.py`（L3 清理编排）；`services/service_manager.py::remove` 与 `services/lifecycle.py::do_uninstall` 改走清理器，不再各自手写删除步骤。 | P1 |
| 4 | **Kubernetes：RBAC + admission webhook** | **授权与校验是两道独立的门，且都在“写进去之前”**：RBAC 决定“你有没有资格做这件事”，admission 决定“这个请求本身合不合法”；两者都在持久化之前拒绝，拒绝的请求不留半成品。 | airctl 有“特权 helper 重新校验”（admission 的雏形），但没有 RBAC：ops 能调的 action 就是 allowlist 里的全部，没有“谁、什么角色、能对哪个对象做什么”的区分；`--confirm-root` 是散在各命令里的特例，不是统一的授权模型。 | 加一个**最小 RBAC**：主体（actor：ops / ubuntu / system）、动作（action）、对象（user / service / unit 名）三元组；每条特权 action 在 helper 侧先过 RBAC 再过 admission 校验；`--confirm-root` 收敛成一条 RBAC 规则（root 对象的写需要 `confirm` 角色断言），不再是各命令的特例。单节点上 RBAC 表就是清单里的一小段静态配置，不另建数据库。 | 新增 `domain/rbac.py`（L2 纯函数：`authorize(actor, action, subject) -> bool`，规则表为数据）；`platform/privileged_ops.py`：dispatch 先调 RBAC、再调 action 校验；`services/service_auth.py` 的 auth-gate 改调同一 RBAC（auth_check 是“外部认证”，RBAC 是“本地授权”，两者都要过，见 §2.2）。 | P1 |
| 5 | **Terraform：plan/apply 分离 + 三方 diff** | **plan 是三方比较**：配置（想要什么）vs 状态文件（上次记了什么）vs 实时刷新（现在实际是什么）。`plan -out=tfplan` 把“被评审过的计划”锁死，`apply tfplan` 只执行那份计划，状态变了就拒绝执行，不悄悄重算。 | airctl 的写命令是“打印确认摘要 → 用户确认 → 执行”，摘要是 L3 手写的打印，没有“计划”这个一等对象；执行时重新读 live，可能与确认时看到的不一样（TOCTOU），也没有“计划过期就拒绝”的机制。 | 写命令统一走 **plan → apply**：`plan` 产出一个带 hash 的计划对象（要改什么、改前值、改后值、备份位置、回滚步骤），`apply` 只执行 hash 对得上的计划，执行前重读 live、与 plan 的“改前值”对不上就拒绝（不悄悄重算）；`--yes` 只是跳过交互确认，不跳过 plan 校验。`ssh add`、`sshd config set`、`service install/adopt` 先上 plan。 | 新增 `domain/plan.py`（L2 纯数据：Plan{hash, steps[], before, after, rollback}）与 `services/planner.py`（L3：由期望+live 生成 plan）；各写命令的 L3 入口先调 planner 生成 plan、打印、再调 apply；`platform/privileged_ops.py` 的写 action 接受 `plan_hash` 并校验。 | P0 |
| 6 | **Terraform：状态文件 + 状态锁** | **状态是“配置到真实资源 ID 的映射”，丢了状态就不知道自己管什么**；状态写操作要加锁，两个人同时 apply 会 corrupt 状态，所以写前拿锁、写完放锁，锁超时要能识别是死锁还是活锁。 | 清单是 JSON 文件，`save_manifest` 是原子写（临时文件 + rename），但**没有锁**：两个 airctl 进程同时写清单，后写的会覆盖前写的改动；备份目录名曾因“只用日期+操作名”碰撞过（Phase 2 已修为 UTC 时分秒唯一名，但那是备份名，不是写锁）。 | 清单写加**文件锁**（`fcntl.flock`，stdlib 已有）：写清单（spec/status/事件/审计）先拿排他锁，读快照拿共享锁；锁文件与清单同目录；锁超时（默认 10s）报“另一进程正在写，请重试”，不静默等待、不覆盖。锁的持有者信息（pid、命令、开始时间）写进锁文件，方便排查死锁。 | `platform/manifest_store.py`：全部写路径包一层 `with manifest_lock():`；新增 `platform/locking.py`（L1，flock 封装 + 锁超时 + 持有者信息）；测试：两个进程并发写清单，最终状态不丢改动（串行化证明）。 | P0 |
| 7 | **Ansible：幂等模块 + validate-before-replace** | **模块只做差值**：`authorized_key` 模块先读当前文件，只在差值非空时写；写文件前用 `validate='visudo -c %s' / 'sshd -t %s'` 验模板，验不过不替换原文件；第二次跑同一任务报告 `changed=0`。 | airctl 的写路径已是“全量重写 + 备份 + 校验”，但**没有“差值为空就不写”**：等值 `sshd config set` 也会写一次 drop-in、reload 一次 sshd（Phase 4 的等值验证就走了全流程）；`authorized_keys` 全量重写也不先算差值。 | 每个写操作先算差值：差值为空 → 报告 `changed=false`，**不写文件、不 reload、不记“写事件”**（只记一条 info 级“已是期望状态”事件）；差值非空才走“写 → 校验 → reload/重读 → 核对”全流程；`sshd -t` / `visudo -c` 式“验模板再替换”成为所有文件写的统一前置步骤（现在只有 sshd 有，authorized_keys 与 unit 文件也要有等价的“验渲染结果再写”）。 | 各写命令的 L3 入口先调 L2 的 `diff_*` 纯函数算差值；`services/ssh_keys.py`、`services/sshd_config.py`、`plugins/systemd.py` 的写路径加 `if not diff: return unchanged`；`domain/ssh.py` 与 `domain/systemd_units.py` 加“渲染结果校验”纯函数（unit 文本进 `systemd-analyze verify` 的等价检查，见行 18）。 | P1 |
| 8 | **Hexagonal / Clean Architecture**（Cockburn 2005；Martin 2012） | **依赖规则**：源码依赖只能指向内层；内层不知道外层的存在。**端口与适配器**：核心定义端口（驱动端口 = 对外提供的用例；被驱动端口 = 对外需要的接口），适配器去实现；**契约测试**：每个端口有一套测试，证明“内存适配器与真实适配器行为一致”。 | Phase 7 已落地分层与两个 SPI（AuthPlugin、LifecycleBackend），但有三处缺口：① 契约测试缺失——fake 后端/插件的测试只测“能替换”，不测“行为与真实一致”；② `interfaces/api.py` 只有占位函数，不是真正的驱动端口；③ 事件包与审计包的边界没有测试守住（Phase 6 有源码扫描测试守事件包不 import 业务，但没有反向的“业务不 import 事件基础设施”的等价测试）。 | 补三件事：① 每个 SPI 加**契约测试套件**（`tests/contract/`）：同一套用例跑两遍，一遍 fake 适配器、一遍真实适配器（staging 目录），行为必须一致；② `interfaces/api.py` 升级为真正的驱动端口（见行 15）；③ 加**架构测试**（import-linter 式，用 stdlib `ast` 扫描，不引新依赖）：domain 不 import platform/services/interfaces/events.infrastructure；services 不直接 open()/subprocess；plugins 之间不互相 import。测试失败即构建失败。 | 新增 `tests/contract/test_auth_plugin_contract.py`、`tests/contract/test_lifecycle_backend_contract.py` 与 `tests/test_architecture.py`（ast 扫描）；`interfaces/api.py` 重写为驱动端口（见行 15）。 | P0 |
| 9 | **Spring：@Transactional 事务边界** | **事务是声明式的**：方法上打 `@Transactional`，代理在方法前后做 begin/commit/rollback；业务代码不知道事务存在；嵌套调用有 propagation 语义（REQUIRED / REQUIRES_NEW）；失败只回滚，不留半成品。 | airctl 的“写之前备份、写之后校验、失败回滚”是每个写命令手写的编排，没有统一的事务边界；嵌套写操作（rotate = add + revoke；adopt = 删旧 unit + 建新 unit）是 L3 手写顺序，中间失败时回滚逻辑散在各处。 | 加一个**事务边界装饰器/上下文管理器**（Python 版 `@Transactional`）：`@transactional(rollback=...)` 包在 L3 用例入口上；进入时记“事务开始 + 备份点”，成功时 commit（写清单 + 记事件 + 记审计），失败时按注册的补偿动作倒序回滚；嵌套事务默认 REQUIRED（加入外层事务，不另开备份点），显式 `REQUIRES_NEW` 才另开。rotate 与 adopt 改走同一事务边界，不再手写回滚顺序。 | 新增 `services/transaction.py`（L3，装饰器 + 上下文管理器 + 补偿注册表）；`services/ssh_keys.py::rotate_key` 与 `services/service_adoption.py::adopt_external_unit` 改走它；`services/service_manager.py::install` 与 `services/sshd_config.py::set_config` 同样收敛（先试点两个，再推广）。 | P1 |
| 10 | **Spring Boot Actuator** | **健康端点是产品的一部分**：`/actuator/health` 聚合各组件的 HealthIndicator（数据库、磁盘、外部依赖），`/actuator/metrics` 暴露指标，`/actuator/info` 暴露版本信息；敏感端点默认关闭，只对本地/授权开放。 | `airctl status` 是人读的文本，没有机器可读的健康端点；`interfaces/api.py` 是占位；观测快照（`observed.json`）是派生视图，但没有“健康”这个一等概念（只有 drift 列表）。 | 加**健康端点**（先是 CLI 命令，再是 API）：`airctl health` 输出机器可读的健康聚合（manifest 可读、特权 helper 可达、sshd 在跑、systemd 可达、磁盘余量、事件日志可写、审计链完整），每项是 `UP / DOWN / DEGRADED` + 原因；`interfaces/api.py` 的 `health()` 与 `info()` 是同一聚合的两种呈现（CLI 与 HTTP 共用同一 L3 函数，不各写一套）。敏感信息（指纹、路径）不进 health 输出。 | 新增 `services/health.py`（L3 健康聚合，HealthIndicator 注册表）与 `domain/health.py`（L2 健康模型）；`interfaces/cli.py` 加 `health` 命令；`interfaces/api.py` 的 `health()`/`info()` 调同一函数。 | P1 |
| 11 | **Teleport / Vault：短命证书 + 身份感知访问** | **不发长期密钥，发短期证书**：用户认证一次，CA 签发几小时就过期的证书；sshd 只信任 CA，不再看 `authorized_keys` 散落的公钥；证书过期访问自动消失，泄露的影响面被时间与 scope 双重限定；每一次访问都有身份、角色、审计记录。 | airctl 现在是静态长期密钥模型：钥匙一旦加上，除非有人记得吊销，否则一直有效；`expires_at` 字段存在但到期只报 drift、不自动删。 | **单节点上不引入 Teleport/Vault**（见 §4 非目标），但偷两样东西：① **有效期语义收紧**：`expires_at` 到期不再只是 warn——到期后 `status` 报 `key_expired`（error），且 `verify` 拒绝把它当作“可用的登录 key”；② **证书路径预留**：在 User 的 AuthPlugin SPI 上加一个可选方法 `issue_short_lived_credential(user, ttl)`，本期不实现（返回 `NotImplemented` 并明确报错），只留接口位置与文档，说明“将来接 CA 时从这里接，不用改 UserService”。 | `domain/ssh.py`：`expires_at` 的 drift 从 warn 升为 error + `verify` 拒绝过期 key；`domain/user.py`：AuthPlugin 加可选方法（带默认实现，明确拒绝）；设计文档 §3.2 的字段说明同步。 | P2 |
| 12 | **systemd 自身：声明式 unit + D-Bus API + 事务** | **unit 文件是声明**，不是脚本；PID 1 通过 D-Bus 提供 API（StartUnit/StopUnit/RestartUnit，mode 有 replace/fail/isolate 等）；一次启动/停止请求会先把相关 unit 与依赖收进一个**事务**，校验无环、去重、抑制不必要的停服务，校验通过才执行；job 有明确的完成状态（done/canceled/timeout/failed/dependency/skipped）。 | airctl 现在调 `systemctl` 命令行（shell adapter），不是 D-Bus；`render_unit` 是手写文本拼接，没有“渲染 → `systemd-analyze verify` → 写”的校验环；多 unit 操作没有事务概念（adopt 是删旧+建新，两步之间没有“要么都成、要么都不变”的保证，只有事后回滚）。 | 偷三样，不偷 D-Bus 本身（见 §4）：① **渲染后校验**：每个 unit 文本写盘前先跑 `systemd-analyze verify`（或等价的纯函数校验），不过不写；② **事务语义**：adopt / install 的多步操作包进 §1 行 9 的事务边界，失败倒序补偿；③ **job 模式**：`service start/stop/restart` 接受 `--mode replace|fail`（systemd 的 mode 语义），默认 `replace`，并把 job 结果（done/failed/timeout）原样报出来，不只报“成功/失败”。 | `plugins/systemd.py`：`render_unit` 后加 `verify_unit_text`（先调 `systemd-analyze verify`，失败返回结构化错误）；`services/service_manager.py` 的 start/stop/restart 加 `mode` 参数并透传；adopt 改走事务边界（行 9）。 | P1 |
| 13 | **Event Sourcing / CQRS**（Fowler 2005；Young） | **事件日志是事实来源，状态是左折叠**：只追加事件，当前状态是把事件按顺序折叠出来的；读模型是派生投影，删了可重建；命令与查询走不同模型（CQRS），写模型管规则，读模型管查询。 | airctl 现在是“清单是事实来源，事件日志是补充”：事件只在写命令成功后记一笔，`status` 的权威读路径仍是直接探测；事件日志丢了不影响业务（可重建），但清单丢了就不知道自己管什么。两者各说各话，没有“谁是源、谁是派生”的单一答案。 | **收敛为单一答案，分两步走**（不一步到位，见 §3 R-02）：第一步，事件日志成为**审计与告警的事实来源**（Phase 9 的审计日志与事件日志合并为一条 hash 链，见行 14）；第二步（将来，多节点时），清单本身也改成事件折叠的投影（`installs.json` 由事件重放生成，写操作只追加事件、不直接写清单）。本期只做第一步，不动清单的写路径。 | 本期：Phase 9 的审计日志与 `events.jsonl` 合并为同一条 hash 链（见行 14）；`domain/manifest.py` 加注释“清单仍是事实来源；将来多节点时再改为事件投影，不提前写代码”，不改写路径。 | P2 |
| 14 | **auditd / CloudTrail：审计为一等公民** | **审计有独立的写路径、不可变存储、hash 链、异地锚定**：所有审计事件走一个窄网关（单写路径），每条带序号 + 上一条 hash，定期把链头签名后锚定到信任根之外（外部时间戳/透明度服务）；查询层只读，永远不是事实来源；日志的写权限与读权限分离（写者不能删、不能读旧记录）。 | Phase 9 正在做审计模块（hash 链、只追加、非侵入），但写作时尚未落地；事件日志（`events.jsonl`）与审计日志是两条日志，没有合并；审计日志还在本机，没有异地副本。 | 审计与事件**合并为一条日志**：`inventory/audit.jsonl`（或保留 `events.jsonl` 之名，二选一，不留两条）是唯一的事实日志，带序号 + prev_hash + entry_hash；审计是它上面的一个投影（按 actor/action 过滤），告警是另一个投影（按规则过滤），事件是第三个投影——**三者同源，不再是三条日志**。异地锚定：每小时把链头 hash + 计数写进备份目录的一份签名检查点文件（本期只做本地检查点，不做外部时间戳，那是多节点/产品化时再做的事）。 | Phase 9 落地时合并（若 Phase 9 已按两条日志实现，实施时先合并再发布，不留两条并存的过渡态）；新增 `services/audit_checkpoint.py`（每小时检查点，链头 + 计数 + 签名占位）；`tests/test_phase9_audit.py` 加“篡改中间一条记录，verify 必须失败”的用例。 | P0（与 Phase 9 同步做，不另立阶段） |
| 15 | **Hexagonal：驱动端口（Driving Adapter）** | **CLI、HTTP、测试都是驱动适配器**，它们把外部输入翻译成同一个用例调用；核心不知道自己是被谁调的。**API 不是“再写一套逻辑”，是“同一用例的另一种呈现”**。 | `interfaces/api.py` 只有 `available_operations()` 一个占位函数，返回一堆 service 类的引用；CLI 与“API”各写各的，没有共用的用例入口。 | `interfaces/api.py` 升级为真正的驱动端口：`health()`、`list_services()`、`ssh_list()`、`events_list()` 等函数全部调 L3 用例，不直接调 L1/L2；CLI 的每个子命令只是“解析参数 → 调 api → 打印”的薄壳；HTTP/MCP/前端以后只接 api，不接 CLI。 | 重写 `interfaces/api.py`（L4 驱动端口，函数签名即 API 契约）；`interfaces/cli.py` 的每个 `cmd_*` 改为“参数解析 + 调 api + 打印”，业务逻辑不再留在 CLI 里；加契约测试（同一用例经 CLI 与经 api 跑，结果一致）。 | P1 |
| 16 | **Prometheus / Alertmanager** | **告警是“规则 → 分组 → 去重 → 静默 → 抑制 → 路由”的流水线**，不是“条件一到就发一条”：grouping 按 label 分组、dedup 按 label 去重、inhibition 用高优先级告警压住低优先级（同源症状只报根因）、silence 是带时间的显式静默、route 是按 label 的树形路由、group_wait/group_interval/repeat_interval 是三档不同的时间参数。 | Phase 6 的告警投影只有 grouping + dedup（24h 窗口、count++），没有 inhibition、silence、routing、group_wait 三档时间参数；规则只有 4 条，写死在 `ALERT_RULES` 里。 | 告警投影升级为**流水线**：规则（可配置，清单里一小段，不另建数据库）→ 分组（kind+subject）→ 去重 → **抑制**（restart_loop  critical 压住同 subject 的 unit_inactive warn）→ **静默**（带过期时间的显式静默记录，过期自动失效）→ **路由**（目前只有一个接收方：`airctl alerts list` + 事件日志，将来接 webhook/邮件时再加接收方，不提前写）。三档时间参数明确区分：group_wait（首条等多久）、group_interval（同组后续更新间隔）、repeat_interval（未解决多久重报一次）。 | `events/services/event_projection.py`：规则改走可配置的 `ALERT_RULES`（数据，不硬编码在函数里）；加 `inhibit_rules`（一期只做 restart_loop → unit_inactive 这一条）与 `silences[]`（带 expires_at）；`airctl alerts silence <kind> <subject> --for 2h` 命令；测试：抑制与静默的用例各一。 | P2 |
| 17 | **Kubernetes：admission webhook / ValidatingAdmissionPolicy** | **校验在“写进去之前”发生，且校验逻辑与业务逻辑分离**：API server 收到写请求先过 admission 链，任一环节拒绝，请求不落地；校验失败返回结构化错误，不留半成品。 | airctl 的校验散在各处：L2 有纯函数校验，L3 有用例校验，特权 helper 侧有重新校验，三者没有统一的“校验链”概念；`--yes` 跳过的是交互确认，不是校验（这一点是对的，但没有写进统一的校验模型里）。 | 加一个**校验链（validation chain）**：每个写操作声明自己的校验器列表（格式 → 权限 → 唯一性 → 最后一把 key → 锁定检测 → auth-gate），按顺序跑，任一失败即拒绝并返回结构化错误（哪个校验器、为什么、怎么修）；校验器是纯函数（L2），可单独测试、可复用；特权 helper 侧的重新校验是同一条链的“最后一环”，不是另一套逻辑。 | 新增 `domain/validation_chain.py`（L2：校验器注册表 + 顺序执行 + 结构化错误）；各写命令的 L3 入口改调它；`platform/privileged_ops.py` 的 root 侧校验改调同一条链的纯函数（不另写一份）。 | P1 |
| 18 | **systemd / 1Panel / Cockpit：面板与 CLI 的关系** | **面板是 CLI 的另一种呈现，不是另一套管理逻辑**：1Panel、 Cockpit 都是“后端服务 + 前端”，后端只做一件事——把前端的操作翻译成同一套系统调用；面板与 CLI 共用同一套后端，面板改的东西 CLI 能看到，反之亦然。 | airctl 现在只有 CLI；`interfaces/api.py` 是占位；MCS（muse-character-studio）与 gateway 是另外的产品，不共用 airctl 的后端。 | **精修不建面板**，但把路铺好：`interfaces/api.py` 成为唯一后端入口（行 15），CLI 是它的薄壳；将来前端只接 api，不直接读清单、不直接调特权 helper。面板本身（如果做）是另一个产品，不塞进 airctl 的仓库。 | 行 15 的 api 升级即铺路；设计文档记一条“前端只接 api”的硬规则（架构测试守住：前端代码不 import airctl_pkg 的 domain/services）。 | P2（路，不建房） |

---

## 2. 精修后的分层模块图（L0–L4）

> 与现行 §9 的图相比，变化集中在五处（标 ★）：① 调和器成为 L3 的一等公民；
> ② 清单拆 spec/status；③ 审计与事件合并为一条 hash 链日志；
> ④ 事务边界与校验链成为 L3 的共用基础设施；⑤ api 成为真正的驱动端口。
> 其余不变——分层本身是对的，不推倒重来。

```text
L4 Interface（界面层）      CLI / HTTP API / MCP / 未来前端
  依赖：只依赖 L3 用例门面与 interfaces/api.py（驱动端口，★行 15）。
  禁止：直接读清单、直接调 probe、直接 import domain.* 做业务判断、
        直接调 shell / 特权 helper。
  新增：health 端点（★行 10）是 L4 的一部分，CLI 与 HTTP 共用同一 L3 函数。

L3 Application（应用 / 用例层）  编排 + 事务 + 校验链 + 调和器
  依赖：L2（规则、模型、SPI）与 L1（适配器、插件、probe）。
  禁止：直接碰操作系统（同 §9）；禁止在用例里手写回滚顺序（★行 9，
        回滚走事务边界的补偿注册表）；禁止在用例里手写校验顺序
        （★行 17，校验走校验链）。
  新增（★）：
    services/reconciler.py      调和器：期望 vs 实际 → 最小动作集，幂等 + 重试队列
    services/planner.py         计划器：plan → apply，plan 带 hash，过期拒绝
    services/transaction.py     事务边界：@transactional 装饰器 + 补偿注册表
    domain/plan.py（L2）        Plan 数据模型（实际文件在 L2，见下）
    services/health.py          健康聚合：HealthIndicator 注册表
    services/audit_checkpoint.py 审计检查点：每小时链头 + 计数
  职责：一个用例 = 校验链 → plan → 事务边界内执行 → 核对 live →
        写清单（spec/status 分开写）→ 记事件 → 记审计（审计是订阅者，
        不是用例里的一行调用）。

L2 Domain core（领域核心）  纯模型 + 纯规则 + SPI 定义，不碰 I/O
  依赖：什么都不依赖（只依赖 Python 标准库与本层内的其他 domain 模块）。
  禁止：同 §9；新增禁止：domain 不 import events 的 infrastructure，
        不 import 事务/计划的实现（只定义它们的数据模型）。
  新增（★）：
    domain/reconcile.py         调和纯函数：期望 vs 实际 → 动作集
    domain/plan.py              Plan{hash, steps[], before, after, rollback}
    domain/rbac.py              最小 RBAC：authorize(actor, action, subject)
    domain/validation_chain.py  校验链：校验器注册表 + 顺序执行 + 结构化错误
    domain/health.py            健康模型：Health{status, checks[]}
    domain/manifest.py          InstallRecord 拆 spec/status + generation /
                                observed_generation + finalizers[] +
                                deletion_timestamp
  内容（不变）：User、Service、Manifest 记录、Event 模型、validation、
        生命周期状态机、drift diff、SPI 接口定义（AuthPlugin、
        LifecycleBackend）。

L1 Adapters / plugins（适配器 / 插件层）  唯一碰操作系统的地方
  依赖：L2 的 SPI（实现它）与 L2 的纯函数（校验、渲染、解析）。
  禁止：插件之间互相依赖；业务编排不在插件里。
  新增（★）：
    platform/locking.py         清单文件锁（fcntl.flock，★行 6）
    platform/manifest_store.py  写路径包锁 + spec/status 分开写（★行 2/6）
    plugins/systemd.py          render 后加 systemd-analyze verify（★行 12）；
                                start/stop/restart 接受 mode 参数（★行 12）
    platform/privileged_ops.py  dispatch 先过 RBAC 再过 admission（★行 4）；
                                写 action 接受 plan_hash 并校验（★行 5）
  内容（不变）：SSH 认证插件、systemd 后端插件、文件系统、特权 helper
        客户端与 root 侧 dispatcher、probes。

L0 Platform（平台层）  服务器本身
  sshd、systemd、文件系统、sudoers。airctl 不“实现”这一层，只通过
  L1 与它交互；L0 的行为变化只影响 L1 的适配代码，不向上冒泡。
```

### 2.1 模块 × 层矩阵（精修变化部分；未列出的模块位置与 §9 一致）

| 模块 | L2 变化 | L1 变化 | L3 变化 | L4 变化 |
|---|---|---|---|---|
| **User（核心）** | AuthPlugin 加可选方法 `issue_short_lived_credential`（★行 11，不实现，只留接口）；`expires_at` 到期语义收紧（error + verify 拒绝） | 不变 | UserService 的写入口先走校验链（★行 17）与 plan（★行 5）；rotate 改走事务边界（★行 9） | 不变 |
| **Service（核心）** | LifecycleBackend 加 `mode` 参数（★行 12）；状态机加 `deleting` 态 + finalizers（★行 3） | systemd 插件：渲染后 verify、mode 透传 | ServiceManager 只依赖 SPI（不变）；install/adopt 改走 plan + 事务边界；新增 reconciler 与 deletion 清理器 | `service` 子命令加 `--mode`；新增 `airctl reconcile` |
| **Manifest（清单）** | spec/status 分段 + generation/observed_generation（★行 2） | store：锁 + 分开写（★行 2/6） | 注册/存储经 store 读写（不变，换函数名） | L4 不直接读清单（不变，测试守住） |
| **Observer / Audit** | observed 模型不变；audit 记录模型进 `domain/audit.py`（纯记录形状） | probes 不变 | observer 只读 live + 写 status 段（★行 2）；audit 是事件日志上的投影（★行 14）；新增健康聚合与审计检查点 | `status` / `audit` / `health` / `events` / `alerts` 共用同一 L3 聚合 |
| **Event bus** | Event 模型不变 | EventLog 与 AuditLog 合并为一条 hash 链（★行 14） | 告警投影升级为流水线（★行 16：抑制、静默、路由、三档时间） | 不变 |
| **Privileged helper** | RBAC 规则表是 L2 数据（★行 4） | dispatch：RBAC → admission → action；写 action 验 plan_hash（★行 4/5）；显式 root（Phase 8） | L3 只通过插件调 helper（不变） | `_privileged` 入口不变 |
| **Interface** | — | — | bootstrap 不变 | api 成为驱动端口（★行 15）；CLI 变薄壳；health 端点 |

### 2.2 什么没变（精修刻意保留的现行设计）

- 分层 L0–L4 本身、依赖方向（上层依赖下层，绝不反向）、L2 纯度（不碰 I/O）。
- User 核心 + SSH 插件、Service 核心 + systemd 插件的归属（Phase 7 的结论是对的）。
- 清单是唯一事实来源（将来多节点时再改为事件投影，见行 13，现在不动）。
- 特权 helper 是唯一 root 写入口；sudoers 只有一条无参数规则。
- 事件框架是 opt-in 基础能力（Phase 6 的决策规则不变）；直接调用与 SPI 各归其位。
- 开发阶段无兼容行为：清单格式、命令、特权协议变了就直接断掉；不合新模型的旧记录直接报错，不自动迁移、不留默认值兜底。
- 单节点、Python 标准库 + sh 的技术选型（见 §4.3：不换语言，只补接口与协议）。

---

## 3. 优先重构清单（按价值/风险排序）

> 每一项都写明：做什么、为什么、风险、怎么验证、现在能不能做（还是必须等
> Phase 8/9 落地）。“现在能做”指不依赖 Phase 8/9 未落地的代码；“等 Phase 8/9”
> 指必须等它们落地后再做，否则会改到同一批文件、互相覆盖。

### P0 — 先做（价值最高，风险可控）

**R-01 修测试对 live 状态的依赖（先修红灯，再谈精修）**

- 做什么：`tests/test_observe.py` 的 `TestAuditUnifiedAttribution` 两个失败用例，
  改为只用 fixture / 临时清单，不读 live `installs.json`；加一条架构测试：
  任何测试不得读 `/aircreach/inventory/installs.json` 与 `/etc/systemd/system`
  的 live 内容（读 fixture 目录里的副本）。
- 为什么：测试依赖 live 状态，live 一变测试就红——2026-12-11 实测已经红了
  （komari-agent 收编后，测试期望的 drift 与 live 不符）。测试红了不可信，
  后面所有重构都失去安全网。
- 风险：低。只改测试，不改产品代码。
- 怎么验证：root 下 360 个测试全过（含原来那 2 个）；再故意改 live 清单
  （ staging 副本里）重跑，测试结果不变。
- 现在能做：**能，立即做**，与 Phase 8/9 无关。

**R-02 清单写加文件锁（行 6）**

- 做什么：`platform/manifest_store.py` 全部写路径包 `fcntl.flock` 排他锁，
  读快照拿共享锁；锁文件与清单同目录，含 pid/命令/开始时间；超时 10s 报
  “另一进程正在写，请重试”。
- 为什么：现在两个 airctl 进程同时写清单，后写的会覆盖前写的改动；这是
  数据丢失，不是小毛病。Terraform 靠状态锁解决同一问题，airctl 也该有。
- 风险：低。stdlib 已有 `fcntl`，不引新依赖；锁只影响并发写，单进程行为不变。
- 怎么验证：两个进程并发写清单各 100 次，最终状态包含两边的改动，无丢失；
  锁超时用例：占着锁 11s 再写，报超时错误。
- 现在能做：**能**，与 Phase 8/9 无关（锁在 manifest_store 层，Phase 9 的审计
  日志写路径也要包同一把锁，写的时候顺手包上，别各写一把）。

**R-03 调和器：`airctl reconcile --dry-run`（行 1，不含 watch 常驻）**

- 做什么：新增 `services/reconciler.py` + `domain/reconcile.py`：
  期望（清单 spec）vs 实际（live 探测）→ 最小动作集；`--dry-run` 只打印
  动作集，不执行；不带 `--dry-run` 时按动作集执行，每步幂等，失败进重试
  队列（指数退避，同一 key 不并发）。第一期只做“报动作 + 执行动作”，
  不做常驻 watch（watch 是下一期，见 R-10）。
- 为什么：现在 drift 只在人跑 `status` 时才被发现，写命令是“执行一次、
  验一次”，没有“持续把实际推向期望”的机制。Kubernetes 的控制器模式
  证明这是最 robust 的收敛方式：事件丢了、进程重启了，结果都一样。
- 风险：中。调和器“自动改东西”有误伤风险，所以第一期默认 `--dry-run`，
  执行要显式确认；动作集只含“已在清单里登记且 unit_origin=managed”
  的对象，外部 unit 永远不在动作集里。
- 怎么验证：同一动作跑两次，第二跑为 no-op（`changed=false`，见行 7）；
  故意把一个托管 unit 停掉，跑 reconcile，它被重新拉起；故意改一个
  外部 unit，reconcile 不碰它。
- 现在能做：**能**，但要等 R-01 修完（测试安全网先可信）。

**R-04 plan/apply 分离（行 5，先上三个写命令）**

- 做什么：`domain/plan.py` + `services/planner.py`；先上 `ssh add`、
  `sshd config set`、`service install` 三个写命令：生成带 hash 的 plan
  → 打印 → 用户确认 → apply 时重读 live、与 plan 的改前值对不上就拒绝。
- 为什么：现在的“确认摘要”是手写打印，没有“计划”这个一等对象；确认
  与执行之间 live 可能变了（TOCTOU），执行的是“当时看到的”，不是
  “被评审过的”。Terraform 的 `plan -out=tfplan` + `apply tfplan`
  就是解决这个问题的。
- 风险：中。改三个写命令的入口，测试要覆盖“plan 过期拒绝”与“改前值
  不符拒绝”。
- 怎么验证：生成 plan 后故意改 live（staging 里），再 apply，报“计划已过期”
  并拒绝；plan hash 被改一位，apply 拒绝。
- 现在能做：**能**，与 Phase 8/9 无关（plan 在 L3，不碰特权协议）。

**R-05 审计与事件合并为一条 hash 链日志（行 14，与 Phase 9 同步）**

- 做什么：Phase 9 的审计日志与 `events.jsonl` 合并为同一条日志
  （`inventory/audit.jsonl` 或保留 `events.jsonl` 之名，二选一，不留两条）；
  每条带序号 + prev_hash + entry_hash；审计、告警、事件是它上面的三个投影。
- 为什么：现在是两条日志，各说各话；审计是事实记录，事件也是事实记录，
  两条事实来源就是没有事实来源。auditd/CloudTrail 的教训是：单写路径
  才是可信的。
- 风险：中。涉及 Phase 9 正在写的代码，必须与 Phase 9 的实施者同步，
  不能各写各的。
- 怎么验证：篡改中间一条记录，`airctl audit verify` 必须失败并指出
  断在第几条；审计、告警、事件三个查询读同一条日志，结果一致。
- 现在能做：**等 Phase 9 落地后再合并不迟**——如果 Phase 9 已按两条日志
  实现，实施时先合并再发布，不留两条并存的过渡态；如果 Phase 9
  还没写完日志部分，直接按一条日志写。

### P1 — 其次做（价值高，风险中）

**R-06 spec/status 分离 + generation（行 2）**

- 做什么：`InstallRecord` 拆 spec/status 段，加 `generation` /
  `observed_generation`；写 spec 与写 status 走两个函数，status 写路径
  拒绝改 spec 字段。
- 为什么：现在期望与观测混在一个对象里，同一个 `save_manifest` 写两边，
  出了问题分不清“是谁改了期望”还是“是谁改了观测”。Kubernetes 的
  spec/status 分离是同一问题的标准答案。
- 风险：中。清单记录结构要动（不合新模型的旧记录直接报错、不自动迁移、不留默认值兜底），全部读写清单的
  地方都要过一遍。
- 怎么验证：只改 status 段，spec 段的 md5 不变；spec 改一次，generation +1，
  observed_generation 落后时报 `spec_not_applied`。
- 现在能做：**能**，但要在 R-02（锁）之后做，否则并发写更容易丢改动。
- 落地（Phase 16，2026-12-11）：`InstallRecord` 拆 spec/status 两段，`save_spec` / `save_status` 各写各段（status 写拒 spec 字段与 `generation` 键），generation 只随 spec 变而 +1；`spec_not_applied` drift + observer 追 observed_generation；旧扁平记录报 `ManifestError` 不迁移。偏差：ServiceSpec 允许空 user/group（非 systemd 记录无运行身份）；live 清单 7 条记录部署时一次性转嵌套格式。

**R-07 每个 SPI 加契约测试 + 架构测试（行 8）**

- 做什么：`tests/contract/` 两套契约测试（AuthPlugin、LifecycleBackend），
  同一套用例跑两遍（fake 适配器 + 真实适配器 staging），行为必须一致；
  `tests/test_architecture.py` 用 stdlib `ast` 扫描：domain 不 import
  platform/services/interfaces/events.infrastructure；services 不直接
  open()/subprocess；plugins 之间不互相 import。
- 为什么：Phase 7 的 SPI 只有“能替换”的测试，没有“行为一致”的测试；
  分层也只有文档，没有测试守住。Hexagonal 的教训是：没有契约测试，
  端口迟早被绕过。
- 风险：低。只加测试，不改产品代码（除非测试发现越层，那时再改代码）。
- 怎么验证：故意在 domain 里 import 一个 platform 模块，架构测试必须失败。
- 现在能做：**能，立即做**。
- 落地（Phase 16，2026-12-11）：`tests/contract/` 两套契约（AuthPlugin 26 个、LifecycleBackend 18 个，fake + 真实适配器同一套用例，真实侧门控 staging）；`tests/test_architecture.py` 9 个（ast 扫描 domain 不 import platform/services/interfaces、services 无直接 open()/subprocess、plugins 互不 import）。扫描发现的唯一越层是 `services/health.py` 的 `open()`，已改 `platform.fs.safe_path().read_text()`。

**R-08 事务边界装饰器（行 9，先试点两个用例）**

- 做什么：`services/transaction.py`（`@transactional` + 补偿注册表）；
  先试点 `rotate_key` 与 `adopt_external_unit`，再推广到 install 与
  sshd config set。
- 为什么：rotate 与 adopt 的回滚逻辑现在是 L3 手写顺序，中间失败时
  各写各的；Spring 的 `@Transactional` 证明“声明式事务边界”比手写
  回滚可靠得多。
- 风险：中。补偿动作要写对（倒序、幂等），测试要覆盖“第二步失败，
  第一步已回滚”。
- 怎么验证：rotate 时故意让 revoke 失败，新 key 必须被回滚掉，live
  文件回到改前状态。
- 现在能做：**能**，与 Phase 8/9 无关。
- 落地（Phase 16，2026-12-11）：`services/transaction.py`（`@transactional` + 补偿注册表，嵌套默认 REQUIRED，补偿倒序、失败不中断其余，`TransactionRollbackError` 带原始错误）；试点 rotate_key 与 adopt_external_unit，并已推广到 install 与 sshd config set（手写回滚删掉，改为补偿）。

**R-09 最小 RBAC（行 4）**

- 做什么：`domain/rbac.py`（纯函数 + 静态规则表）；特权 dispatch 先过
  RBAC 再过 admission；`--confirm-root` 收敛成一条 RBAC 规则。
- 为什么：现在 ops 能调的 action 就是 allowlist 的全部，没有“谁能对
  哪个对象做什么”的区分；root 的写需要各命令自己加 `--confirm-root`
  特例，迟早漏一个。
- 风险：中。规则表要写对，默认拒绝（fail-closed）是底线。
- 怎么验证：一个没有 root 角色的 actor 调 root 写，RBAC 拒绝，且
  admission 校验根本没跑（拒绝发生在更早）。
- 现在能做：**能**，但要等 Phase 8（特权协议）落地——RBAC 放在
  dispatch 的最前面，Phase 8 改 dispatch 时一起放进去，别改两次。
- 落地（Phase 16，2026-12-11）：`domain/rbac.py`（纯函数 + 静态规则表：system 全允许，ops 可调全部特权动作，subject=root 的 `ssh.authorized_keys` 写须带 `confirm_root` 断言，默认拒绝）；`_dispatch` 在 `validate_privileged_root` 之后、admission 之前过 RBAC；`--confirm-root` 收敛成这一条规则，`ssh add` 也加了该参数。

**R-10 健康端点 + api 驱动端口（行 10 + 行 15，一起做）**

- 做什么：`services/health.py`（HealthIndicator 注册表）+ `interfaces/api.py`
  重写为驱动端口（health/info/list/ssh_list/events_list 调 L3 用例）；
  CLI 的 `health` 命令与 api 的 `health()` 共用同一 L3 函数。
- 为什么：现在 `status` 是人读的文本，没有机器可读的健康聚合；api 是占位，
  CLI 与 api 各写各的。Spring Actuator 的教训是：健康端点是产品的一部分，
  不是事后加的监控。
- 风险：低。只加新入口，不改现有命令。
- 怎么验证：同一健康聚合经 CLI 与经 api 跑，结果一致；故意停一个托管
  unit，health 报 DEGRADED 并点名。
- 现在能做：**能**。
- 落地（Phase 13，2026-12-11）：第一步已做——`services/health.py`（`collect_health`，L3）+ `domain/health.py`（`CheckResult` + `overall_status`，L2）+ CLI `health` 命令（stdout 只有 JSON，DOWN 返回 1）+ `interfaces/api.py::health()`（与 CLI 共用同一 L3 函数）。api 驱动端口的全面重写（health/info/list/ssh_list/events_list 全部调 L3 用例、CLI 变薄壳）仍是 P1 待办。
- 落地（Phase 16，2026-12-11）：第二步已做——`interfaces/api.py` 重写为驱动端口（health/info/list/ssh_list/events_list 全部调 L3 用例，新增 `services/info.py::collect_info`）；CLI 的 `health` / `config` / `list` / `ssh list` / `events list` 变薄壳（解析参数 → 调 api → 打印）；`TestR10CliApiAgreement` 7 个测 CLI 与 api 结果一致。

**R-11 校验链（行 17）**

- 做什么：`domain/validation_chain.py`（校验器注册表 + 顺序执行 +
  结构化错误）；各写命令的 L3 入口改调它；特权 helper 侧的重新校验
  改调同一条链的纯函数。
- 为什么：校验现在散在 L2、L3、特权 helper 三处，没有统一的“校验链”
  概念；Kubernetes admission webhook 的教训是：校验要在写进去之前、
  在一个地方、按顺序发生。
- 风险：低。纯函数重组，不改校验逻辑本身。
- 怎么验证：同一条非法输入，在 L3 与在特权 helper 侧被拒的原因
  完全一致（同一个校验器、同一条错误）。
- 现在能做：**能**，但要等 Phase 8——特权侧的校验改动与 Phase 8 的
  协议改动是同一批文件。
- 落地（Phase 16，2026-12-11）：`domain/validation_chain.py`（注册表 + 顺序执行 + `ChainValidationError`，带 validator / reason / fix）；L3 六条写链与 helper 两条链共用同一批校验步骤（sshd 设置名校验抽到 `domain/ssh.py::validate_sshd_setting_name`，备份名校验抽到 `domain/validation.py::validate_backup_name`）；`TestR11ChainParity` 9 个测同一条非法输入在 L3 与 helper 被拒的 validator 与 reason 逐字相同。

**R-12 渲染后校验 + job 模式（行 12）**

- 做什么：`render_unit` 后跑 `systemd-analyze verify`，不过不写盘；
  `service start/stop/restart` 加 `--mode replace|fail` 并透传，把 job
  结果（done/failed/timeout）原样报出来。
- 为什么：现在 unit 文本是手写拼接，写盘前没有“验渲染结果再写”
  的环节（Phase 7 的 WorkingDirectory 引号 bug 就是这么漏过去的，
  是 live 安装失败才发现的）；多 unit 操作也没有事务语义。
- 风险：低。只加校验与参数透传。
- 怎么验证：故意渲染一个非法 unit（WorkingDirectory 带引号），
  verify 必须拒绝且不写盘。
- 现在能做：**能**。
- 落地（Phase 16，2026-12-11）：`plugins/systemd.py::verify_unit_text`（渲染后、写盘前跑 `systemd-analyze verify`，只按 exit 码判定）；`service start/stop/restart` 加 `--mode replace|fail`（默认 replace），dispatch 返回 mode + job_result（done/failed/timeout）。

### P2 — 最后做（价值明确，但可以等）

**R-13 幂等：差值为空就不写（行 7）**

- 做什么：每个写操作先算差值，差值为空报 `changed=false`，不写文件、
  不 reload、不记“写事件”。
- 为什么：现在等值 `sshd config set` 也会走全流程写一次、reload 一次；
  Ansible 的幂等模块证明“第二次跑报告 changed=0”才是可信的自动化。
- 风险：低。只加前置判断。
- 怎么验证：同一写命令跑两次，第二跑 `changed=false` 且文件 md5 不变。
- 现在能做：**能**，建议与 R-03（调和器）一起做——调和器的“最小动作集”
  本来就是差值，同一套差值函数两边共用。

**R-14 告警流水线升级（行 16：抑制、静默、路由、三档时间）**

- 做什么：告警投影加 inhibition（restart_loop critical 压住同 subject 的
  unit_inactive warn）、silences（带 expires_at）、可配置的 ALERT_RULES、
  group_wait/group_interval/repeat_interval 三档时间。
- 为什么：Phase 6 只有 grouping + dedup；Alertmanager 证明没有抑制与
  静默，告警迟早变成噪音。
- 风险：低。只改投影，不改事件模型。
- 怎么验证：restart_loop 与 unit_inactive 同时 firing，只报前者；
  静默一条告警 2h，2h 内不报，过期后恢复。
- 现在能做：**能**，等 Phase 6 的告警投影稳定后再做（它是 Phase 6 的
  扩展，不是重写）。

**R-15 finalizer 删除钩子（行 3）**

- 做什么：删除加 `deletion_timestamp` + `finalizers[]`，清理器逐项跑，
  全部摘完才从清单移除；清理失败留在 `deleting`。
- 为什么：现在删除是“停 → 删 → 置空”，没有“正在删除”中间态；Phase 2
  的“卸载时清理自己创建的 key”至今没有落到状态机里。
- 风险：中。状态机要加一态，删除路径要改。
- 怎么验证：删除时故意让其中一项清理失败，对象留在 `deleting`，
  `status` 点名卡在哪一项；修好后重跑，清理完成才移除。
- 现在能做：**能**，建议与 R-06（spec/status 分离）一起做——deleting
  态是 status 段的事。

**R-16 事件日志成为清单的事实来源（第二阶段，行 13）**

- 做什么：将来（多节点时）清单本身改成事件折叠的投影，写操作只追加
  事件、不直接写清单。
- 为什么：Event Sourcing 的完整形态是这样，但单节点上直接写清单更简单、
  更可调试；现在改是 premature。
- 风险：高。改写路径是全系统最大的一次改动。
- 怎么验证：删掉清单，由事件重放生成，结果与原清单一致。
- 现在能做：**不能，现在不做**。本期只做第一步（审计与事件合并为一条
  日志，R-05），清单的写路径不动；设计文档里记一条“第二阶段待定”，
  不提前写代码。

---

## 4. 明确不吸收的优秀想法（非目标）

> “优秀”不等于“适合”。下面这些设计本身都很好，但对单节点 airctl 来说，
> 成本大于收益，或规模不对，或会引入新的依赖与运维负担。记下来是为了
> 将来有人提议时不用重新论证一遍。

| 不吸收 | 它本身哪里好 | 为什么不吸收（单节点 airctl 的具体原因） |
|---|---|---|
| **Kubernetes 全套运行时**：etcd、apiserver、controller-runtime、operator 全套 | 声明式 API、CRD、自愈、多租户，是业界最成熟的控制面 | 需要一个分布式数据库（etcd）与一个常驻控制面进程；单台服务器上为 7 个服务搭一套 etcd + apiserver，是拿航母运一箱苹果。只偷控制器模式与 spec/status 分离（§1 行 1–2），不偷运行时。 |
| **Teleport / Vault 整套 CA 与代理** | 短命证书、身份感知、会话录制、统一审计，是多机器、多人团队的正确答案 | 需要 CA、代理、身份提供方三件套，还要改 sshd 的信任根（`TrustedUserCAKeys`）；单人、单台机器上，静态密钥 + 清单管理已经够用，且用户已决定 Q1 不动 root 登录。只偷“有效期语义收紧 + 证书接口预留”（§1 行 11），不引入 CA。 |
| **微服务 / 消息队列底座**（Kafka、NATS、RabbitMQ 等） | 解耦、削峰、可扩展，是分布式系统的标准底座 | 单节点进程内总线（Phase 6 的同步 Pub-Sub）已经够用；引入外部队列等于引入一个需要自己管的服务，故障面反而变大。多节点时再换传输适配器（§1 行 13 的 Adapter 位置已留好），现在不引。 |
| **systemd D-Bus API 直调**（不用 `systemctl` 命令行） | 类型安全、结构化错误、job 模式是原生语义 | Python 标准库没有 D-Bus 客户端，要引 `dasbus` / `pydbus` 等第三方依赖，违背“标准库 + sh”的选型；`systemctl` 命令行是 systemd 的官方稳定接口，且已有 shell adapter 封装。只偷“事务语义 + job 模式 + 渲染后校验”（§1 行 12），不换传输。 |
| **换语言重写**（Go / Rust） | 静态二进制、跨平台、并发好，是基础设施工具的主流选择 | 单节点核心逻辑已用 Python 标准库跑通（360 个测试），重写成本远大于收益；技术选型的结论（总架构文档 §4.3 的延续）是：先补 API 与协议，多节点时再选 Go 做 agent、Python 做控制面，或全 Go。现在重写是 premature。 |
| **引入 ORM / 数据库**（SQLite/Postgres） | 查询、事务、索引，比 JSON 文件强得多 | 清单、事件、审计现在都是 JSON/JSONL 文件，单节点上够用、可直接打开看、可 git 备份；引入数据库等于引入备份、迁移、损坏修复三件新事。等清单大到文件读不过来（远未到），或多节点需要中心存储时，再换。 |
| **GitOps / 配置仓库**（清单进 git、PR 评审、自动同步） | 配置可评审、可回滚、可追溯，是 Terraform/Kubernetes 的标准工作流 | 清单里含公钥与 unit 信息，进 git 是可行的，但现在只有一个操作者（用户本人），PR 评审没有第二个人；先做到“清单备份 + 审计日志”，GitOps 是产品化、多人协作时再做的事。 |
| **OpenTelemetry / 全链路追踪** | 分布式追踪、指标、日志三合一，是可观测性的标准答案 | 单节点、单进程、同步调用为主，追踪的收益几乎为零；`health` 端点 + 事件日志 + 审计日志已经覆盖可观测性。将来多节点、有 HTTP API 调用链时，再接 OTel。 |

### 4.1 技术选型复核（Python 标准库 + sh，单节点 → 多节点）

- **现在**：Python 标准库 + sh 是对的。零依赖、审计清楚、特权入口那块尤其需要
  “代码全是标准库、没有第三方包可被投毒”的确定性；单节点上性能与并发都不是瓶颈。
- **以后（多节点 / 产品化）**：标准库 + sh 撑不住，原因不在语言，在**协议与
  传输**：每台机器一个账本，没有同步、没有下发、没有认证。精修的铺路是：
  ① `interfaces/api.py` 成为唯一后端入口（行 15）；② 清单与事件的 JSON
  格式定死，成为多节点的协议基础；③ EventBus/EventLog 留出传输适配器位置
  （行 13）。到那时再选：Go 做 agent（静态二进制、跨平台）+ Python/FastAPI
  做控制面，或全 Go。**现在不换语言**，先把单台的接口与协议定死。

---

## 5. “精美架构”检查清单（以后每次改动都拿这张表过一遍）

>  checklist 不是口号：每一条都能在代码或测试里找到对应的检查点；
>  过不了的改动不合入，改了 checklist 本身要说明原因。

### 5.1 结构（分层与依赖）

- [ ] 依赖方向只有一条：上层依赖下层，绝不反向；L2 不依赖任何层。
- [ ] domain 不 import platform/services/interfaces/events.infrastructure
  （`tests/test_architecture.py` 的 ast 扫描守住）。
- [ ] services 不直接 `open()`/`subprocess`/`systemctl`/`sshd`（走 L1 适配器）。
- [ ] plugins 之间不互相 import；插件只依赖它实现的 SPI。
- [ ] L4 只调 L3 门面与 `interfaces/api.py`，不直接读清单、不直接调 probe。
- [ ] 新模块先写进 §2 的矩阵表，再写代码；矩阵表里没有位置的模块不写。

### 5.2 写操作（安全与可验证）

- [ ] 每个写操作先走校验链（行 17），再生成 plan（行 5），再进事务边界（行 9）。
- [ ] 每个写操作先算差值，差值为空报 `changed=false`，不写文件、不 reload（行 7）。
- [ ] 每个写操作：写之前备份、写之后校验、失败回滚；回滚本身也要可验证。
- [ ] 每个写操作成功后记一笔事件（past tense 命名，如 `ssh.key_added`），
  失败记一笔拒绝事件；事件里不含秘密（构造时校验）。
- [ ] 每个写操作成功后记一笔审计记录（审计是订阅者，不是业务代码里的一行调用）。
- [ ] 特权写操作：dispatch 先过 RBAC 再过 admission；payload 含显式 root
  （Phase 8）与 plan_hash（行 5）；root 侧重新校验，不信任调用方。
- [ ] 最后一把 key 保护是 per user；root 的写另须 `--confirm-root`（RBAC 规则）。

### 5.3 读操作与观测（诚实）

- [ ] 读操作不写文件、不改清单、不记“写事件”；读失败不抛写回滚。
- [ ] 看不到完整信息时，输出里明说“未检查/不完整”，不把未知当成正常。
- [ ] drift 是“期望 vs 实际”的三方比较结果，不是“上次看到的样子”；
  同一 drift 跑两次，第二跑不重复报（去重）。
- [ ] `status` 的权威读路径是直接探测；事件日志与快照是派生视图，
  删了可重建，不替代直接探测。

### 5.4 事件与审计（事实来源）

- [ ] 事件日志与审计日志是同一条 hash 链（行 14），不是两条日志。
- [ ] 事件只追加、不改写、不删除；没有删除事件/审计的命令。
- [ ] 每条事件带序号 + prev_hash + entry_hash；`audit verify` 能发现
  中间被篡改的一条。
- [ ] 审计是订阅者：业务代码里零审计 import/调用（grep 证明），接线只在
  事件订阅者与 CLI 边界装饰器/中间件两处。
- [ ] 审计写失败不影响业务结果，只记一条“审计缺口”事件。

### 5.5 插件与 SPI（可换）

- [ ] 每个 SPI 有契约测试：同一套用例跑两遍（fake + 真实 staging），行为一致。
- [ ] 新插件只实现已有 SPI，不另开接口；没有第二个实现的 SPI 方法不写（不留空壳）。
- [ ] 插件只执行，不拥有状态；状态归核心（清单）所有，后端返回 live 结果，
  L3 核对后再写清单。
- [ ] 换一个插件实现，不改核心代码、不改 CLI 命令、不改清单 schema。

### 5.6 测试与文档（可信）

- [ ] 每个重构先修测试安全网（R-01）：测试不读 live 清单、不读 live unit 文件。
- [ ] 单元测试全过（root）+ ops 下只有已知的 2 个 chown 失败 + 3 skip；
  新增失败先修测试或修代码，不跳过、不标记 `xfail` 了事。
- [ ] 每个新 drift kind / 事件 kind / 告警规则，至少一个测试覆盖“触发”与“解除”。
- [ ] 文档同步：改代码必改 `ARCHITECTURE.md` / `README.md` / 设计文档，
  三份 md5 一致，不另立第四份说法；改动记在设计文档的落地记录里，
  含备份位置、测试数、live 验证结果。

---

## 附录 A：本文引用的来源（只列用到的机制，不列整本书）

| 来源 | 用到的机制 | 链接（搜索结果原文，2026-12-11 查到） |
|---|---|---|
| Kubernetes 控制器模式 | 水平触发调和、informer + workqueue、spec/status 分离、finalizer | https://notes.kodekloud.com/docs/Prep-Course-Certified-Cloud-Native-Platform-Engineering-CNPE/Platform-APIs-and-Self-Service-Capabilities/Operators-Controllers-Reconcile-Like-a-Pro/page ；https://www.aicassindra.com/blogs/distributed/kubernetes_operator_pattern.html |
| Terraform | plan/apply 分离、三方 diff、状态文件、状态锁、幂等 | http://danielcosenza.com/posts/devops-iac-terraform/ ；https://www.cruxly.in/problem/do-iac-drift-discipline |
| Hexagonal / Clean Architecture（Cockburn 2005；Martin 2012） | 依赖规则、端口与适配器、契约测试 | https://hld.handbook.academy/curriculum/architecture-patterns/hexagonal-clean-architecture/ ；https://www.engineer-atlas.dev/arch/learn/hexagonal-architecture |
| Spring Boot / Spring AOP | @Transactional 代理、Actuator 健康端点、Filter/Interceptor/AOP 三层 | https://askfilo.com/user-question-answers-smart-solutions/1-explain-the-concept-of-inversion-of-control-ioc-in-spring-3536313936363837 ；https://www.aicancode.org/cheatsheet/interview/spring-boot |
| Teleport / Vault | 短命证书、身份感知、CA、审计为一等公民 | https://zarguell.github.io/research-reports/devsecops/analyzing-gravitational-teleport ；https://hogin.pro/posts/teleport-infrastructure-access-zero-trust/ |
| systemd | 声明式 unit、D-Bus API、事务、job 模式 | https://www.freedesktop.org/software/systemd/man/259/systemd.html ；https://bl33pbl0p.github.io/systemd.html |
| auditd / CloudTrail | 单写路径、hash 链、WORM、异地锚定 | https://www.syslabs.in/technical-articles/tamper-evident-audit-logging-architecting-immutable-audit-trails-for-soc-2-and-iso-27001 ；https://www.systemshardening.com/articles/observability/log-integrity/ |
| Prometheus / Alertmanager | 分组、去重、抑制、静默、路由、三档时间参数 | https://last9.io/blog/prometheus-alertmanager/ ；https://blog.hashhackers.com/blog/prometheus-alertmanager/ |
| Event Sourcing / CQRS（Fowler 2005；Young） | append-only 日志、左折叠、派生投影、命令查询分离 | https://bewiseapps.com/software-architecture-wise/data-architecture/cqrs-and-event-sourcing ；https://www.mikebild.dev/en/blog/event-sourcing-the-event-store-as-a-logbook/ |
| Ansible | authorized_key 模块、幂等、validate-before-replace | https://masdzub.com/articles/writing-ansible-playbooks-for-idempotent-linux-user-and-sudo-management.aspx ；https://hsecurities.in/blog/mastering-linux-automation-ansible-for-user-management-ssh-keys-automated-logging |

## 附录 B：本文未包含的敏感信息

- 任何私钥、密码、token 原文（包括 komari-agent unit 里 ExecStart 带的 token、Muse 私钥）。
- `authorized_keys` 的公钥全文（清单里可以存，本文档里不抄）。
- 服务器上其他用户的密钥指纹（除已公开的 Muse 密钥指纹外，本文只写数量）。
