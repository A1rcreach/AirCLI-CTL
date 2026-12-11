# 分层架构（Phase 7）

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §9（§9.1–§9.8），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 9. 分层架构（Phase 7，2026-12-10）

> 状态：**已落地的分层，不只是图**。本节先定层、再定每个模块在层里的
> 位置，最后定实施顺序。Phase 7 之前代码大致按 `domain / services /
> platform / interfaces` 分了包，但有四处越层（见 §9.4）；Phase 7
> 把它们逐一搬正，搬不走的写明原因、不留暗债。

### 9.1 分层总图

分层是横轴，模块是纵轴：一个模块跨多层，但每一层里的那部分只做那层的事。

```text
L4 Interface（界面层）      CLI / HTTP API / MCP / 未来前端
  依赖：只依赖 L3（用例门面），绝不直接依赖 L2 / L1。
  禁止：直接读清单、直接调 probe、直接 import domain.* 做业务判断、
        直接调 shell / 特权 helper。
  例外：无。连 Context 的构造也走 L3 的 bootstrap（见 §9.4 第 4 条），
        L4 不直接读 config.yaml。

L3 Application（应用 / 用例层）  编排，不做操作系统 I/O
  依赖：L2（规则、模型、SPI）与 L1（适配器、插件、probe）。
  禁止：直接碰操作系统——不直接 open()/read()/write() 文件、不直接
        跑 shell 命令（走 L1 的 shell adapter）、不直接调 systemctl /
        sshd / ssh-keygen、不直接读写 /etc / /home / /root。
  职责：一个用例 = 一串步骤（校验 → 确认 → 调 L1 执行 → 核对 live →
        写清单 → 记事件），步骤本身不含操作系统调用；失败回滚也在
        这一层编排，执行在 L1。
  例子：rotate key = add + verify + revoke；install service =
        render + write + enable + start + verify。

L2 Domain core（领域核心）  纯模型 + 纯规则，不碰 I/O、不认进程身份
  依赖：什么都不依赖（只依赖 Python 标准库与本层内的其他 domain 模块）。
  禁止：import platform / services / interfaces / events 的 infrastructure；
        读文件、跑命令、调时间以外的任何外部状态（时间戳由调用方传入
        或用注入的时钟，不在领域里读系统时间做业务判断——现有代码的
        `_now()` 在 L3，不在 L2）；不知道自己是以 ops 还是 root 在跑。
  内容：User、Service、Manifest 记录、Event 模型、validation、生命
        周期状态机、drift diff、SPI 接口定义（AuthPlugin、
        LifecycleBackend——接口属于领域，定义它不依赖实现）。
  判定：一个 domain 模块如果 import 了 platform，就是越层，必须搬走。

L1 Adapters / plugins（适配器 / 插件层）  唯一碰操作系统的地方
  依赖：L2 的 SPI（实现它）与 L2 的纯函数（校验、渲染、解析）。
  禁止：插件之间互相依赖（SSH 插件不 import systemd 插件，反之亦然）；
        业务编排（多步用例的顺序、确认、回滚编排在 L3，不在插件里）。
  内容：SSH 认证插件（User 之下）、systemd 后端插件（Service 之下）、
        文件系统、特权 helper 客户端（ops 侧）与 root 侧 dispatcher、
        probes（只读采集器）。
  判定：`shell.run`、`open()`、`systemctl`、`sshd`、`ssh-keygen`、
        `/etc` 与 `/home` 的读写，只允许出现在这里。

L0 Platform（平台层）  服务器本身
  sshd、systemd、文件系统、sudoers。airctl 不“实现”这一层，只通过
  L1 与它交互；L0 的行为变化（如云镜像换了 drop-in 文件名）只影响
  L1 的适配代码，不向上冒泡。
```

依赖方向只有一条：**上层依赖下层，绝不反向**；L2 不依赖任何层；
插件依赖 SPI（L2/L3 定义的接口），不依赖其他插件。

### 9.2 模块 × 层 矩阵（Phase 7 落地后的位置）

| 模块 | L2 领域 | L1 适配器/插件 | L3 应用/用例 | L4 界面 |
|---|---|---|---|---|
| **User（核心）** | `domain/user.py`：UserRecord、UserSection、USER_POLICIES、AuthPlugin SPI、AuthCredential、插件注册表 | `plugins/ssh.py`：SshAuthPlugin（实现 AuthPlugin；特权 authorized_keys / sshd I/O 只走这里）；`platform/probes/ssh_probe.py`（只读采集） | `services/user.py`：UserService 门面（add / verify / disable / enable / revoke / rotate / list / adopt / seed / config），编排插件 + 清单 + 事件；`services/ssh_keys.py`、`services/sshd_config.py`、`services/ssh_discovery.py`、`services/ssh_migration.py` 是 User 模块的用例实现（同属 L3，不再以 `services/ssh_*` 的散名示人——见 §9.7） | `interfaces/cli.py` 的 `ssh` 子命令只调 `services/user.py`，不直接调 `ssh_keys` / `privileges` |
| **Service（核心）** | `domain/service.py`：LifecycleBackend SPI、生命周期状态机（允许的状态转移）、DEFAULT_WORKER_DIR、worker-dir argv 纯函数；`domain/service_spec.py`：ServiceSpec（+ auth_check、+ worker_dir）；`domain/systemd_units.py`：unit 规则、restart_loop、日志脱敏 | `plugins/systemd.py`：SystemdBackend（实现 LifecycleBackend；唯一生成/安装 unit、daemon-reload、启停服务的地方；由 `platform/systemd.py` 搬来，见 §9.4 第 5 条） | `services/service_manager.py`：ServiceManager 只依赖 LifecycleBackend（构造注入，默认 systemd 插件）；`services/service_auth.py`：auth-gate 共享实现；`services/service_adoption.py`：外部 unit 显式迁移收编；`services/systemd_discovery.py`（只读发现编排） | `interfaces/cli.py` 的 `service` 子命令；`interfaces/wizard.py` 的 `add`（经 registration） |
| **Manifest（清单）** | `domain/manifest.py`：InstallRecord（+ worker_dir）、SshSection 的存取形状——只剩纯记录与校验，不做文件 I/O | `platform/manifest_store.py`：清单 JSON 文件的读/写/原子写（由 `domain/manifest.py` 的 I/O 部分搬来，见 §9.4 第 2 条） | `services/registration.py`、`services/storage.py` 等通过 store 读写清单 | —（L4 不直接读清单文件） |
| **Observer / Audit（观测/审计）** | `domain/observed.py`（观测模型与纯 diff）、`domain/audit.py`（只剩纯函数：claimed_paths / is_claimed / scan_outside_dir / check_outside_path） | probes（fs / net / docker / systemd / systemd_units / ssh） | `services/observer.py`（唯一编排点）、`services/audit_service.py`（scan_strays + docker_available，由 `domain/audit.py` 搬来，见 §9.4 第 1 条） | `status` / `audit` 命令只调 L3 |
| **Event bus（事件）** | `events/domain/events.py`（Event 模型与秘密校验） | `events/infrastructure/`（总线、JSONL 日志） | `events/services/`（emitter、告警投影） | `events list/show`、`alerts list`（只读） |
| **Privileged helper（特权）** | —（helper 本身不定义业务规则；校验用的纯函数在 L2，helper 只调用） | `platform/privileged_ops.py`（root 侧 action allowlist，新增 `systemd.remove_external` 与 `sshd.pins`，见 §9.8；Phase 8 起每个请求 payload 显式带 `root`，`validate_privileged_root()` 在分发前校验，不一致拒绝，见 §9.9）+ `platform/privileges.py`（ops 侧客户端，唯一拼请求的地方，总从 `Context.root` 带 `root`） | —（L3 只通过插件调 helper，不直接拼请求） | `_privileged` 入口（只做 JSON 分发，调 `dispatch()`；测试专用 `dispatch_in_process()` 永不接 CLI） |
| **Interface（界面）** | — | — | `services/bootstrap.py`：Context 构造（读 config 的唯一入口调用点） | `interfaces/cli.py`（参数解析、分发、打印）、`interfaces/wizard.py`（交互确认）、`interfaces/api.py` |

### 9.3 SPI 契约（接口属于 L2，定义不依赖实现）

**AuthPlugin（User 模块的认证 SPI，`domain/user.py`）**——“一个用户
可以有多种登录认证方式，SSH 只是其中一种”：

```python
class AuthPlugin(Protocol):
    name: str  # 如 "ssh"
    def list_credentials(self, ctx, user) -> list[AuthCredential]: ...
    def read_key_lines(self, ctx, user) -> list[str]: ...
    def write_key_lines(self, ctx, user, lines, backup_name) -> dict: ...
    def read_sshd(self, ctx) -> dict: ...
    def read_drop_in(self, ctx) -> dict: ...
    def read_pins(self, ctx) -> dict: ...  # Q5：各 drop-in 锁定的托管设置
    def write_sshd_settings(self, ctx, settings, backup_name) -> dict: ...
```

- `AuthCredential`（L2 数据）：fingerprint、type、comment、status、
  added_by（origin）、added_at、last_seen_at、last_seen_from、
  public_key（仅迁移时用）。SSH 插件在 `SshKeyRecord` 与它之间做
  适配，不把插件的记录类型漏到 User 核心里。
- 将来加 password / certificate / SSO 插件时，只需实现同一接口并
  注册，不改 UserService 与 CLI；本期只实现 SSH 一个插件，不留
  空壳接口（没有第二个实现的 SPI 方法不写）。
- 插件注册表在 `domain/user.py`（`register_auth_plugin` /
  `get_auth_plugin`），默认注册 `"ssh"`；测试可注册 fake 插件，
  不必碰特权 helper。

**LifecycleBackend（Service 模块的生命周期 SPI，`domain/service.py`）**——
“一个服务可以有多种执行后端，systemd 只是其中一种”：

```python
class LifecycleBackend(Protocol):
    def install(self, spec) -> dict: ...
    def start(self, name) -> dict: ...
    def stop(self, name) -> dict: ...
    def restart(self, name) -> dict: ...
    def status(self, name) -> dict: ...
    def disable(self, name) -> dict: ...
    def remove(self, name) -> dict: ...
    def logs(self, name, lines=50, since=None) -> dict: ...
```

- `ServiceManager(ctx, backend=None)`：backend 缺省时取默认注册的
  systemd 插件；测试注入 fake backend，不必碰 systemctl。
- 后端只执行，不拥有状态：状态（service_unit / unit_origin /
  unit_hash / status）归 Service 核心（清单）所有，后端返回 live
  结果，L3 核对后再写清单。
- 将来加容器 / timer 后端时，同样实现此接口；本期只实现 systemd
  一个后端，不留空壳。

**Command-Query Separation（本层通用规则）**：读操作（list / show /
status / discover / verify）不写文件、不改清单、不记“写事件”；
写操作（add / install / set / remove / adopt）先校验、再执行、执行
完核对 live、最后写清单与事件；读操作失败不抛写回滚，写操作失败
必回滚（见 §1.3 原则 4）。

### 9.4 Phase 7 之前已存在的越层问题（逐一搬正）

| # | 越层 | 搬法（Phase 7） |
|---|---|---|
| 1 | `domain/audit.py`（L2）import `platform.shell/systemd` 与 probes，`scan_strays` 直接跑 docker / systemctl / probe | `scan_strays` 与 `docker_available` 搬到 L3 `services/audit_service.py`；`domain/audit.py` 只剩纯函数（claimed / is_claimed / 根外目录检查）。CLI 与测试改调 L3 |
| 2 | `domain/manifest.py`（L2）经 `platform.fs` 做 JSON 文件读写（`_read/_write_raw_manifest`、`load/save_manifest`、`load/save_ssh_section`、`record`） | 文件 I/O 搬到 L1 `platform/manifest_store.py`（同名函数）；`domain/manifest.py` 只剩 `InstallRecord` 与纯校验。全部调用方改 import，函数签名不变 |
| 3 | `domain/service_spec.py`（L2）的 `probe_service` 做 `os.walk` 与配方文件读取 | `probe_service` 搬到 L1 `platform/probes/service_probe.py`；`domain/service_spec.py` 只剩 `ServiceSpec` / `DirectoryNeed` / 校验。`registration.discover` 与 `storage` 改调 probe |
| 4 | `domain/context.py`（L2）的 `Context.from_pkg_dir` 经 `platform.config` 读 config.yaml | `from_pkg_dir` 搬到 L3 `services/bootstrap.py::build_context`；`Context` 回归纯 frozen dataclass（只校验字段）；`platform/config.py` 仍是读文件的唯一位置（L1）。CLI 的 `main()` 只调 bootstrap，不再直接 import domain |
| 5 | `services/service_manager.py`（L3）直接 import 并默认构造具体的 `platform.systemd.SystemdAdapter` | `platform/systemd.py` 整体搬到 L1 `plugins/systemd.py`（`SystemdAdapter` 改名 `SystemdBackend`，实现 `LifecycleBackend`）；`ServiceManager` 构造注入 backend，缺省取注册表里的默认后端；`privileged_ops` 的 `systemd` action 改调新位置。无兼容 shim：旧 import 路径直接断掉，测试同步改 |
| 6 | `services/ssh_keys.py` 与 `services/sshd_config.py`（L3）直接调 `privileges.request_privileged`（拼 action 名与 payload），SSH 没有插件边界 | 新增 L1 `plugins/ssh.py` 的 `SshAuthPlugin`：它是唯一拼 `ssh.*` / `sshd.*` 特权请求的地方；L3 经注入的插件调它（`plugin=` 参数，缺省取注册表）。`ssh_probe` 仍是 L1 只读采集，归属 SSH 插件（文档与 import 位置不变，头注写明归属） |
| 7 | `interfaces/cli.py`（L4）直接 import `domain.audit/kinds/manifest/service_spec/validation` 与 `services.ssh_keys/sshd_config` | CLI 只调 L3 门面：`services/user.py`（UserService）、`services/service_manager.py`、`services/registration.py`、`services/observer.py`、`services/audit_service.py`、`services/bootstrap.py` 与一个 L3 的 `list` 门面（`services/listing.py::list_services`，由 `cmd_list` 的清单读取搬来）；`_needs_sudo_context` 的 kind 查询走 L3（`registration.requires_sudo_context`）；`cmd_migrate` 的归档 ServiceSpec 恢复走 L3（`storage.archived_spec_for_restore`）。L4 不再 import domain.*（bootstrap 例外已消除） |

### 9.5 实施顺序：L2 → L1 → L3 → L4，一层测完再下一层

| 顺序 | 做什么 | 完成标准 |
|---|---|---|
| **L2** | 新建 `domain/user.py`（UserRecord、USER_POLICIES、AuthPlugin、AuthCredential、注册表）、`domain/service.py`（LifecycleBackend、状态机、worker-dir 纯函数）；`domain/ssh.py` 瘦身（用户模型与策略表搬走；加 Q5 的 pinned 解析与 Q3 的 key-info 纯函数）；`domain/service_spec.py` 加 `auth_check` / `worker_dir`；`domain/manifest.py` 的 InstallRecord 加 `worker_dir`；搬走 §9.4 第 1–4 条的越层代码（audit / manifest store / service probe / bootstrap 的 L2 部分） | `tests/test_phase7_product_refactor.py` 的 L2 用例过：SPI 是 Protocol、fake 插件能注册、状态机拒绝非法转移、worker-dir argv 纯函数、pinned 解析；旧测试中只改 import 的部分过 |
| **L1** | 新建 `plugins/ssh.py`（SshAuthPlugin）与 `plugins/systemd.py`（由 `platform/systemd.py` 搬来）；`privileged_ops` 加 `sshd.pins`（只读）与 `systemd.remove_external`（写，收编用）；`platform/manifest_store.py`、`platform/probes/service_probe.py` 落地 | 插件用例过：fake 后端 / fake 插件可替换；`sshd.pins` 在 fixture 的 conf 目录上算出正确的锁定文件；`systemd.remove_external` 拒绝非登记的外部 unit；全量旧测试过（除已搬移的 import） |
| **L3** | `services/user.py`（UserService 门面，经插件编排）、`services/service_manager.py`（只依赖 SPI）、`services/service_auth.py`（共享 auth-gate）、`services/service_adoption.py`（komari 收编）、`services/registration.py`（apply 先过 gate 再建骨架、登记、再经 ServiceManager.install）、`services/audit_service.py`、`services/listing.py`、`services/bootstrap.py` | L3 用例过：auth-gate 在 `add` 路径上拒绝失败的 auth_check 且不写 unit（fake backend 断言 install 未调）；收编迁移在 staging 上走完（fake 后端 + 临时清单）；Q5 预检在 L3 拒绝被锁定的设置并点名文件；Q3 的 list 输出含 added_at / origin / last_seen；Q6 的每记录 worker-dir 进 unit |
| **L4** | `interfaces/cli.py` 只调 L3 门面（`ssh` / `service adopt` / `add --auth-check --worker-dir`）；`interfaces/wizard.py` 透传 auth_check / worker_dir 并在确认摘要里列出 | 全量测试过；`airctl --help` 与各命令的 CLI 形状不变（除新增的 `service adopt`、`--auth-check`、`--worker-dir`）；live 验证（见 §9.8） |

每层结束的标准与 §6 相同：单元测试全过 + 服务器实测通过 + 文档同步，
三者缺一不可；不把两层的改动混进一次提交。

### 9.6 不做的事（本节的边界）

- 不引入 HTTP API / MCP / 前端：L4 目前只有 CLI + wizard；API 文件
  `interfaces/api.py` 已存在但不扩展，本期只保证 CLI 层干净。
- 不把事件总线改成必经之路：事件仍是 opt-in（§8.1 决策规则不变）；
  插件执行结果以事件发布（已有 `systemd.unit_*` / `ssh.*`），但执行
  本身走 SPI 直接调用，不走总线发号施令。
- 不做多节点：EventBus / EventLog 的传输层替换仍是未来工作（§8.6）。
- 不给 SPI 写“未来插件”的空壳：本期只有一个 AuthPlugin 实现（SSH）
  与一个 LifecycleBackend 实现（systemd）；容器 / timer / password /
  SSO 只是接口上留得住位置，不写空实现、不写占位方法。

### 9.7 Phase 7 自己的决定（实现者定、记在这里）

1. **物理布局：层是包，模块是包内的归属，不是另起一套顶层目录。**
   备选是按模块另起 `airctl_pkg/user/`、`airctl_pkg/service/` 顶层包、
   每模块内再分层；否决的原因：现有代码的层包（domain / services /
   platform / interfaces）已经是事实上的分层骨架，另起一套等于同时
   维护两套包结构、import 全改、测试全改，收益只是“目录名像模块名”。
   Phase 7 的做法：层包不动，模块归属用三处落实——① SPI 与核心模型
   进 domain（`domain/user.py`、`domain/service.py`）；② 插件进
   `plugins/`（`plugins/ssh.py`、`plugins/systemd.py`）；③ 每个文件
   头注与本节矩阵表写明它属于哪个模块、哪一层。将来模块大到需要
   独立包时，再按本节矩阵整包搬移，不提前搬。
2. **UserService 是门面，不是第二套用例。** `services/user.py` 不复制
   `ssh_keys.py` / `sshd_config.py` 的逻辑，只做两件事：持有注入的
   AuthPlugin，并把 CLI 的调用转给已有的用例函数（传 `plugin=`）。
   这样 CLI 只依赖一个 User 门面，而用例逻辑仍在一处。
3. **Manifest I/O 与 probe_service 的搬移不改函数签名。** 调用方只改
   import 行（`domain.manifest.load_manifest` → 
   `platform.manifest_store.load_manifest` 等），行为、返回值、错误
   码不变；测试里凡只测行为的用例不用改，只改 import 的用例同步改。
4. **auth-gate 只实现一次。** `services/service_auth.py::check_service_auth`
   是唯一实现：`ServiceManager.install` 与 `registration.apply` 都调它；
   `apply` 在建骨架之前就先过 gate（失败时连目录都不建，比“不写 unit”
   的要求更严）。`ServiceSpec.auth_check` 与清单 `InstallRecord.auth_check`
   是同一份数据，不各存一份。
5. **Q5 的锁定检测读全部 drop-in，不只读 99-airctl.conf。** 新特权
   只读 action `sshd.pins` 在 root 侧读 `/etc/ssh/sshd_config.d/*.conf`
  （字典序），用 L2 的 `parse_sshd_conf_pinned` 只提取托管设置；
   非托管行直接忽略（不像 `parse_sshd_drop_in` 那样报错——别的软件的
   drop-in 里有什么都不关 airctl 的事）。判定在 L3：字典序更靠前的文件
   锁定了该设置且值与目标不同 → 拒绝并点名文件；值相同 → 提示已锁定
   为同一值、不写文件。
6. **Q3 的 last_seen 不编造。** `sshd -T` 的 `loglevel` 不是 VERBOSE 时，
   `airctl ssh list` 的 last_seen 写“unknown（sshd LogLevel 不是
   VERBOSE）”，不改 LogLevel（本期不做，改 LogLevel 会放大日志量，
   另案决定）。
7. **Q6 的 worker-dir 是记录字段 + 渲染输入，不是注释。** `ServiceSpec`
   加 `worker_dir`（默认 `/aircreach/workspace`）；`InstallRecord` 加
   `worker_dir`（默认 `""` 表示未显式设置，生效值由
   `domain/service.py::effective_worker_dir` 取记录值、否则取
   `DEFAULT_WORKER_DIR = "/aircreach/workspace"`——不给 komari /
   gateway 这类与 worker 无关的记录也写上一个 worker-dir）；`registration.discover`
   在 exec_start 已含 `--worker-dir` 时替换它的值、未含时追加；
   替换/追加是 L2 纯函数（`apply_worker_dir_to_argv`）。cursor 的记录
   显式写上 `worker_dir=/aircreach/workspace`。
8. **komari-agent 的收编用显式迁移命令，不复用 install。** 新 L3
   `services/service_adoption.py::adopt_external_unit` 与 CLI
   `airctl service adopt <name>`：备份原 unit → 停用并删除原 unit
   （新特权 action `systemd.remove_external`，只接受清单登记的外部
   unit）→ 用 systemd 插件按 airctl 模板重建 `airctl-<name>.service`
   （ExecStart 取自原 unit 文件的 live 内容，token 只在内存与 unit
   文件里出现，永不进清单、日志、文档、事件）→ daemon-reload →
   enable --now → 核对 active → 清单 `unit_origin` external→managed、
   `service_unit` 改名、`unit_hash` 更新 → 记 `systemd.unit_removed` 与
   `systemd.unit_installed` 两笔事件。1panel 不收编，不碰。

> 落地记录已移至 [Phase 7 落地记录：分层产品重构](../history/phase-07-layered.md)，此处只留指针，不重复内容。
