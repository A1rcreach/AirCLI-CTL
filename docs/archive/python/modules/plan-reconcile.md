# Phase 10 P0 精修：测试去 live 化、清单写锁、调和器、plan/apply

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §11（§11.1–§11.4），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 11. Phase 10 P0 精修（R-01–R-04，2026-12-10/11）

精修文档 `docs/ARCHITECTURE-refinement.md` §3 的 P0 四项。R-05（审计与
事件合并为一条 hash 链）本期明确延期：Phase 9 刚按两条日志落地，合并
须等 Phase 9 稳定后再做，不留两条并存的过渡态；见 Phase 11（§12）。

### 11.1 R-01：测试去 live 化

- `tests/test_observe.py` 的 `TestAuditUnifiedAttribution` 两个用例改走
  fixture / 临时清单，不再读 live `installs.json` 与 live unit 文件——
  这两个用例就是 Phase 8/9 报告里“komari-agent 收编后已失败”的 2 个
  scan_strays 测试：live 一变测试就红，修完后它们重新变绿。
- 新增 `TestLiveStateIsolation`（2 个测试，两层守卫）：静态检查
  `tests/` 源码里不出现 live 清单路径字面量（`/aircreach/inventory/installs.json`、
  `observed.json`）；行为检查同一组 fixture 在两段不同的“假 live”
  unit 观测下 `scan_strays` 结果相同，证明结果与真实 live 无关。

### 11.2 R-02：清单写锁

- 新增 `airctl_pkg/platform/locking.py`：`manifest_lock(ctx)`——
  `fcntl.flock` 排他锁 + 非阻塞轮询，超时 10s（`settings.MANIFEST_LOCK_TIMEOUT_S`）
  报 `ManifestError`“另一进程正在写，请重试”；锁文件与清单同目录
  （`inventory/installs.json.lock`），内写持有者信息（pid/argv/开始时间），
  锁文件本身不删；同一进程内嵌套拿锁是 no-op（线程本地计数器），可重入。
- 全部清单写路径包在同一把锁里：`platform/manifest_store.py` 的
  `save_manifest` / `save_ssh_section` / `record`（读-改-写全程持锁），
  `services/observer.py` 的 `write_snapshot`（快照与清单是同一轮观测的
  一对写，串行化后不出现“快照已更新、清单还在旧状态”的交叉窗口）。
  读不加锁，靠原子写 rename 保证不读到撕裂文件。
- 事件/审计日志是只追加写、无读-改-写，本期不走这把锁。但合并后的
  统一日志追加是读链尾定 seq 的读-改-写（R-05），合并时复用同一把锁，
  不另起一把——见 §12.3。

### 11.3 R-03：调和器 dry-run

- 新增 `airctl_pkg/domain/reconcile.py`（L2 纯函数）：期望（清单里
  `unit_origin=managed` 的记录）vs 实际（live 探测摘要）→ 最小动作集
  （`compute_actions`）；动作种类 `install_unit` / `start_unit` /
  `rerender_unit` / `sync_manifest_status`，每一步幂等；外部 unit
  （external / 系统 unit）永远不在动作集里，只进 skipped 说明。
  `RetryQueue`（指数退避、同一 key 不并发）本期只有定义，执行循环
  是 apply 模式的一部分，随 apply 一起落地，不提前写半截执行代码。
- 新增 `airctl_pkg/services/reconciler.py`（L3）：`airctl reconcile
  [--dry-run]` 打印动作集，不改任何东西；不带 flag 默认就是 dry-run
  （安全默认）。`airctl reconcile --apply` 明确拒绝（exit 2，
  `ServiceManagerError`“执行模式尚未实现”），不静默当 dry-run 跑、
  也不偷偷执行。

### 11.4 R-04：plan/apply 分离

- 新增 `airctl_pkg/domain/plan.py`（L2 纯数据）：`Plan`（kind / subject /
  steps / before / after / rollback / live_hash + 内容 hash）；`seal` /
  `verify_hash` / `verify_live`——hash 对不上或 live 变了就报
  `PlanStaleError` 拒绝，不悄悄重算。hash 是对除 hash 本身外的全部内容
  做规范 JSON（sort_keys、紧凑分隔）再 sha256。
- 新增 `airctl_pkg/services/planner.py`（L3）：各命令专属的 plan 生成与
  live 摘要。先上三个写命令：`ssh add`、`sshd config set`、`service install`。
  正常执行时先打印 plan、再确认、apply 前重算 live 摘要，过期拒绝；
  `--plan` 只打印 plan、不执行、不写任何东西（plan 不进审计日志，
  否则一条没加 key 的 `ssh add` 会被记成 `ssh.key_add success`）；
  `airctl plan <写命令…>` 是同一调用方式的转发（参数转发 + 补 `--plan`）。
- live_hash 定义（各命令专属，只含与本次写相关的 live 状态）：ssh add
  取某用户 live `authorized_keys` 的 active 指纹集合 + 清单 ssh 段；
  sshd config set 取 live 生效的托管值 + drop-in 现有设置 + 配置 hash；
  service install 取该记录的 service_unit / unit_origin / unit_hash /
  status + 磁盘上 `airctl-<name>.service` 的文件 hash。

> 落地记录已移至 [Phase 10 落地记录：P0 精修 R-01–R-04](../history/phase-10-p0.md)，此处只留指针，不重复内容。
