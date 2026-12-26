# 后续规划（未实现）

> 返回总索引：[模块设计索引](./modules.md) · 系统总纲：[architecture.md](./architecture.md)
>
> 本文件集中收拢尚未落地的演进设计。按文档约定，所有章节标题均带“规划（未实现）”，`tools/doccheck` 跳过其内部未实现包名与标识符核对（错误码与 unit 名照常核对）。已落地的模块设计均位于 [modules.md](./modules.md) 索引下的子文档。

---

## 11. 规划（未实现）：可观测性（metrics）

### 11.1 职责

主机代理自己在本机回环地址上提供 Prometheus 文本格式的指标，供本机或 Caddy 转发后的采集器拉取。**不**放进网关模块（网关是仓库外的 Caddy，不是 airctl 的模块）：Caddy 要不要转发、转发时怎么鉴权，是网关配置的事。

覆盖：主机代理状态、各服务健康、reconcile 偏差数、监控扫描耗时、密钥数量、请求数/耗时/错误、journal 未完成数、审计与备份状态。**不做告警**（`architecture.md` §5 不变）；阈值和告警由采集端决定。

### 11.2 方案：手写文本输出，不引入 `client_golang`

- 文本格式（`text/plain; version=0.0.4`）只需要 `# HELP`、`# TYPE`、样本行、直方图的 `_bucket/_sum/_count`、标签值转义和稳定排序，约 200 行，加一个黄金文件测试就能钉死。
- 官方客户端库会带来一串传递依赖、全局默认注册表和默认采集器（go 运行时、进程），都不是我们要的；`archtest` 的 `thirdparty` 规则也要为它开例外。主机代理是 root 常驻进程，依赖越少越好。
- 代价：不支持 OpenMetrics 的 exemplar 等高级特性——用不上。若将来真要，替换的只是 `domain/metric` 的编码函数。

### 11.3 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/metric` | `Desc`（名字、HELP、类型、标签名）、`ValidName`/`ValidLabels`（命名规范，§11.5）、`Registry`（进程内计数器与直方图，带互斥）、`Family`/`Sample`、`Encode(w io.Writer, []Family)` |
| L4.1 | `app/metrics` | 模块：把各模块提供的只读查询拼成采集器（拉取式）；提供 `metrics.meter` 给分派器推送请求指标；`metrics.show` op |
| L4.2 | `app/dispatch` | 通过消费方接口 `Meter.ObserveRequest(module, op, result, kind string, d time.Duration)` 推送请求指标 |
| L4.3 | `app/wiring` | `App.Gather(ctx) ([]byte, error)` |
| L5 | `daemon` | `MetricsServer`：回环 HTTP 服务，只调 `Gather` |

拉取式为主：除请求计数与耗时外（由分派器推送），所有指标都在抓取时从各模块**已有的只读查询**读出（`journal.stats`、`audit.chain`、`service.drifted`、`service.catalog`、`monitor.stats`、`backup.status`、`secret.catalog`），模块自己不需要知道指标的存在。抓取结果缓存 `metrics.cache_seconds`（默认 5）秒，整次采集预算 250 ms；超时的采集器本轮缺席并计入 `airctl_metrics_collect_errors_total{collector}`。

### 11.4 HTTP 端点

- 地址：`metrics.listen`，默认 `127.0.0.1:9877`；配置校验要求主机部分是回环地址（`127.0.0.0/8` 或 `::1`），否则拒绝启动；空字符串 = 关闭（dev 默认关，staging/prod 默认开）。
- 路由：只有 `GET /metrics` 和 `GET /healthz`（主机代理存活即 200）；其它方法与路径 404/405。**不鉴权**：能连上回环地址的本机进程都能读。指标的标签规则（§11.5）保证里面没有秘密、路径、用户名。
- 经 Caddy 转发是可选的，由网关配置负责鉴权；为避免"误配置成公网可读"，请求若带 `Forwarded` 或 `X-Forwarded-*` 头，默认返回 403（配置 `metrics.allow_forwarded` 才放行，prod 默认 false）。

### 11.5 命名规范

| 规则 | 内容 |
|---|---|
| 前缀 | 全部以 `airctl_` 开头，随后是子系统（模块名）：`airctl_journal_…`、`airctl_reconcile_…` |
| 字符 | 小写字母、数字、下划线；以 `[a-z_:]` 规则校验，不用冒号（留给记录规则） |
| 单位 | 基本单位写进名字结尾：`_seconds`、`_bytes`；不用毫秒、不用 KiB；时间点用 `_timestamp_seconds`（Unix 秒） |
| 计数器 | 只增不减，以 `_total` 结尾；重启归零（Prometheus 按计数器处理） |
| 仪表 | 当前状态，不加 `_total`；布尔状态用 0/1，名字用 `_up`、`_ok` 这类 |
| 直方图 | 名字不带 `_bucket`；桶固定为 `0.005 0.01 0.025 0.05 0.1 0.25 0.5 1 2.5 5 10`（秒） |
| 标签名 | 白名单：`op`、`module`、`result`、`kind`、`service`、`mode`、`state`、`severity`、`collector`、`release`、`environment`、`host` |
| 标签值 | 只能来自**封闭集合**或**登记的名字**（op 名、模块名、服务名）；绝不使用用户名、uid、路径、请求 ID、错误文本、秘密名 |
| 基数 | 每个指标族最多 200 个序列；超出的丢弃并计入 `airctl_metrics_dropped_series_total{metric}`，不崩溃 |
| 校验 | `domain/metric.Registry` 在注册时校验名字与标签（违规 panic，启动即发现）；archtest 规则 `metric-name` 检查源码里写死的 `airctl_` 字符串字面量符合规范 |

### 11.6 指标清单

| 名字 | 类型 | 标签 | 来源 | 含义 |
|---|---|---|---|---|
| `airctl_up` | gauge | — | 常量 1 | 主机代理在线（抓取成功即为 1） |
| `airctl_build_info` | gauge | `release`、`environment`、`host` | 构建信息 | 常量 1，信息放在标签里 |
| `airctl_start_time_seconds` | gauge | — | 进程启动时刻 | |
| `airctl_uptime_seconds` | gauge | — | 抓取时 `now - start` | |
| `airctl_requests_total` | counter | `module`、`op`、`result`（`ok`/`error`/`denied`/`invalid`） | 分派器推送 | 请求数 |
| `airctl_request_errors_total` | counter | `op`、`kind`（`fault.Kind` 名，如 `not_found`、`conflict`、`internal`） | 分派器推送 | 失败请求按错误种类计数 |
| `airctl_request_duration_seconds` | histogram | `op` | 分派器推送 | 从解码到响应的耗时 |
| `airctl_services` | gauge | `origin` | `service.catalog` | 已登记服务数 |
| `airctl_service_up` | gauge | `service` | 目录 + 一次批量 unit 观测 | 1 = 运行中（相位 running） |
| `airctl_service_drifted` | gauge | `service` | 控制服务 `reconcile_drift` | 1 = 有未收敛的偏差 |
| `airctl_reconcile_drifted_services` | gauge | — | 控制服务 `reconcile_drift` | 有偏差的服务数（控制服务 `reconcile.status` 的 `drifted`） |
| `airctl_reconcile_last_pass_timestamp_seconds` | gauge | — | reconcile 状态 | 最近一次 pass 完成时刻 |
| `airctl_reconcile_corrections_total` | counter | `result` | 控制服务授权审计里 `reconcile.correct` 的 result | 自动纠正次数 |
| `airctl_monitor_last_scan_duration_seconds` | gauge | `mode`（`full`/`incremental`/`check`） | `monitor.stats`（`fs_scans` 最新行） | 最近一次扫描耗时 |
| `airctl_monitor_last_scan_timestamp_seconds` | gauge | `mode` | 同上 | 最近一次扫描完成时刻 |
| `airctl_monitor_scan_complete` | gauge | — | 同上 | 1 = 最近一次完整扫描没有被截断 |
| `airctl_fs_scans_total` | counter | `mode`、`result`（`ok`/`error`） | `fs_scans` 计数 | 扫描次数 |
| `airctl_monitor_open_findings` | gauge | `severity` | ctl.db `monitor_findings`（控制服务） | 未解决的发现数 |
| `airctl_secrets` | gauge | — | `secret.catalog` | 密钥数量（只有数量，没有名字） |
| `airctl_secret_versions` | gauge | `state` | 同上 | 各状态的版本数 |
| `airctl_journal_pending_operations` | gauge | — | `journal.stats` | 未完成的 journal 操作数（`Unfinished`） |
| `airctl_journal_operations_total` | counter | `state`（`committed`/`rolled_back`） | `journal.stats` | 已结束的操作数 |
| `airctl_audit_entries_total` | counter | — | `audit.chain` | 审计记录数 |
| `airctl_audit_write_failures_total` | counter | `phase` | 审计器 | 审计写入失败次数 |
| `airctl_audit_chain_ok` | gauge | — | `audit.exec.verify` | 1 = 整条链校验通过 |
| `airctl_backup_last_success_timestamp_seconds` | gauge | — | `backup.status` | 最近一次成功备份时刻 |
| `airctl_backup_last_duration_seconds`、`airctl_backup_last_size_bytes` | gauge | — | 同上 | 最近一次备份耗时与大小 |
| `airctl_backup_failures_total` | counter | — | 同上 | 失败次数 |
| `airctl_metrics_collect_errors_total` | counter | `collector` | 自身 | 某个采集器失败或超时 |
| `airctl_metrics_dropped_series_total` | counter | `metric` | 自身 | 因基数上限被丢弃的序列 |

### 11.7 Contract、op 与 CLI

```go
var Contract = module.Contract{
	Module: "metrics",
	Requires: []module.Name{"journal.stats", "audit.chain", "service.catalog",
		"monitor.stats", "backup.status", "secret.catalog"},
	Provides: []module.Name{"metrics.meter", "metrics.gatherer"},
}
```

`monitor.stats`、`secret.catalog` 是对应模块新增的只读提供；`service.drifted` 已有。依赖是一棵无环图：metrics 是叶子消费者，没有任何模块依赖它（分派器经 wiring 拿到 `metrics.meter`，不是模块之间的依赖）。

| op | 类别 | 效果 | 资源 | 说明 |
|---|---|---|---|---|
| `metrics.show` | authorized | Read | system | 返回指标族（JSON）；`text=true` 返回与 HTTP 相同的文本 |

```
airctl metrics [--text]
```

### 11.8 数据模型

没有新表，指标计数在内存里，重启归零。

### 11.9 依赖规则与验收标准

- 依赖：`domain/metric` 纯（不 import os/net）；`daemon.MetricsServer` 只依赖 `wiring.App.Gather`；`app/metrics` 不 import 其它用例模块，只用 Contract 声明的提供。
- 验收：
  1. 文本输出的黄金文件测试（含标签转义、直方图、稳定排序）；若本机有 `promtool`，harness 里再用它校验一次。
  2. 命名规则的单元测试：非法名字/标签注册会 panic；超过基数上限的序列被丢弃并计数。
  3. 端点：非回环监听地址拒绝启动；带 `X-Forwarded-For` 的请求得 403；`POST` 得 405。
  4. 标签里搜不到用户名、路径、秘密名（扫描测试：用含这些字符串的夹具跑一遍，输出中不得出现）。
  5. 一次抓取的耗时在假端口下 < 50 ms；缓存期内多次抓取只读一次库。

---

## 12. 规划（未实现）：环境隔离（config）

### 12.1 职责与现状

现状（代码）：配置是单个文件 `<root>/.airctl/etc/config.json`，由 `app/install` 里的 `Config`、`LoadConfig`、`ParseConfig` 严格解码（`DisallowUnknownFields`）并校验，`LoadConfig` 先要求文件 root:root、组和他人无权限；`privileged_services` 列出可以 root 身份运行的服务（注册与 drop-in 底线只对它们放开 root，其余底线不变，见 daemon-spi 7.3）；没有"环境"概念；`bus`（非系统 D-Bus 地址）与 `daemon --listen`（改用指定 socket）这两个开发开关混在正式配置和命令行里。

目标：
1. 引入环境 `dev`/`staging`/`prod`；配置按环境分文件；
2. 环境变量可覆盖，优先级固定；
3. 严格校验：未知字段、非法值、未知的 `AIRCTL_*` 变量一律拒绝启动；
4. 开发开关集中在 `dev` 段，prod/staging 里出现就拒绝，archtest 再从源码层面检查随仓库发布的 prod 配置；
5. CLI 在启动时显示当前环境。

### 12.2 层与包

| 层 | 包 | 内容 |
|---|---|---|
| L1 | `domain/config` | `Environment`（`Dev`/`Staging`/`Prod`）、`Config` 与各段、默认值（按环境）、`Overlay`（把 `map[string]string` 形式的环境变量按固定映射覆盖到配置上）、`Validate`（通用规则 + 按环境的规则 + dev 开关规则）；全部纯函数，不读文件、不读环境 |
| L2 | `port` | 复用 `Files`；新增 `Environ`（`Lookup(key) (string, bool)`、`All() []string`，由 `os` 实现） |
| L3b | `adapter/environ` | `port.Environ` 的 `os.Environ` 实现 |
| 根 | `cmd/airctl` | 解析 `--env`，读文件（`host/files`）与环境变量（`adapter/environ`），调用 `config.Resolve`；`airctl admin config show` |
| L4.1 | `app/install` | 安装时写入 `<root>/.airctl/etc/config.<env>.json` 与带 `--env` 的 unit；`Config` 类型迁到 `domain/config`（`install` 改为使用它，不留旧位置） |
| 测试 | `archtest` | 规则 `env-config`（§12.6） |

`app/*` 用例模块不 import 配置：组合根把需要的值（根目录、ops 用户、间隔等）按原样传给它们。这样环境是组合根的事，模块不知道也不判断环境。

### 12.3 文件与优先级

文件（`<root>/.airctl/etc/`，root:root）：`config.dev.json`、`config.staging.json`、`config.prod.json`；一台机器上可以同时放几份，但**一个主机代理实例只加载一份**，实例用的环境由 `--env` 决定。

选择环境：`airctl daemon --env <env>`（安装时写进 unit 的 `ExecStart`）；`AIRCTL_ENV` 可以替代 `--env`；两者都没有 → 拒绝启动（不存在"默认环境"，避免静默落到 prod 或 dev）。

优先级（高 → 低）：

1. 命令行参数：只有 `--env`、`--config-dir`；
2. 环境变量 `AIRCTL_<段>_<字段>`（全大写）：如 `AIRCTL_BACKUP_KEEP_LAST=14`、`AIRCTL_LOG_LEVEL=debug`；数组用逗号分隔；只支持标量和标量数组，不支持嵌套更深的对象；
3. 环境配置文件 `config.<env>.json`；
4. 内置默认值（按环境不同，见 §12.4）。


严格规则：文件里有未知字段、`AIRCTL_*` 变量不对应任何字段（`AIRCTL_ENV` 与 `AIRCTL_CONFIG_DIR` 除外）、值类型或范围不对、环境变量试图覆盖 `dev` 段而环境不是 `dev`，都**拒绝启动**并在错误里写明来源（"文件 <root>/.airctl/etc/config.prod.json 的字段 x"、"环境变量 AIRCTL_X"）。

### 12.4 配置结构与按环境的规则

```json
{
  "root": "/aircreach",
  "ops_user": "ops", "ops_group": "ops",
  "unit_dir": "/etc/systemd/system",
  "sshd_config_dir": "/etc/ssh/sshd_config.d", "sshd": "/usr/sbin/sshd", "ssh_unit": "ssh.service",
  "apt_get": "/usr/bin/apt-get",
  "socket": "/run/airctl/api.sock",
  "notify_channels": [],
  "log":     {"level": "info"},
  "metrics": {"listen": "127.0.0.1:9877", "cache_seconds": 5, "allow_forwarded": false},
  "backup":  {"enabled": true, "interval_hours": 24, "keep_last": 7, "keep_days": 30},
  "dev":     {"bus": "", "socket": "", "skip_self_check": false}
}
```

与现有 `install.Config` 的关系：已有字段保持名字与含义不变；新增 `log`、`metrics`、`backup`、`dev` 四段；`bus` 移入 `dev.bus`；`daemon --listen` 命令行参数删除，改用 `dev.socket`。`dev` 段里恰好是"只应该在开发/测试中出现的开关"，实现时按 harness 实际用到的收敛。

| 规则 | dev | staging | prod |
|---|---|---|---|
| `dev` 段非零 | 允许 | **拒绝** | **拒绝** |
| `log.level` 可取 | debug/info/warn/error | 同左 | info/warn/error（拒绝 debug） |
| `backup.enabled` | 默认 false | 默认 true | **必须 true** 且 `keep_last ≥ 3` |
| `metrics.listen` | 默认空（关） | 默认开 | 默认开；`allow_forwarded` 默认 false |
| `notify_channels` | 只允许已实现的通道 | 同左 | 同左 |
| 默认 `socket` | `/run/airctl/dev/api.sock` | `/run/airctl/staging/api.sock` | `/run/airctl/api.sock` |
| 默认 `root` | `/aircreach-dev` | `/aircreach-staging` | `/aircreach` |

同一台主机上并存多个环境时，`root`（因此数据库）、`socket`、unit 名（非 prod 为 `airctl-<env>.service`/`.socket`）都按环境区分，互不共享。

### 12.5 环境与数据的绑定

数据库首次创建时在 `meta` 表写入 `environment`（和已有的 `instance_id`）。之后每次启动，主机代理核对配置的环境与库里的 `environment`，**不一致就拒绝启动**——防止 staging 的配置指到 prod 的库。`admin restore` 也核对（§10.5）。

### 12.6 archtest：prod 配置不含开发开关

1. 随仓库发布的配置模板放在 `deploy/config/{dev,staging,prod}.json`，安装时按所选环境复制并填入机器相关的值。
2. archtest 规则 `env-config`（源码与文件层面，不 import 被测代码）：
   - 用 AST 读 `internal/domain/config` 里 `Dev` 结构体的 JSON 字段名，得到"开发开关集合"；
   - 读 `deploy/config/prod.json` 与 `staging.json`，其中不得出现 `dev` 段（哪怕值为空或 false）；
   - 三个模板的键都必须是 `Config` 结构体 JSON 字段的子集（防止模板与结构体漂移）；
   - 不得有字段在 `Dev` 之外被标注为开发专用而漏进 prod 模板（结构体字段的 tag `airctl:"dev"` 只允许出现在 `Dev` 里）。
3. 运行期再查一道：`config.Validate` 对 prod/staging 的 `dev` 段非零直接报错（规则表第一行）。
4. 规则有正反例（`archtest/testdata`：一个带 `dev` 段的 prod 模板应被报出）。

### 12.7 CLI 显示当前环境

环境由主机代理决定：`system.status`（和 `identity.whoami`）的结果增加 `environment`、`release`。CLI：
- `airctl status`、`whoami`、`health` 的文本输出第一行是 `AirCreach · <environment>`；
- 每个写命令在确认提示前先取一次 `system.status`，提示里带环境，如 `[prod] stop service web-api? [y/N]`；`--yes` 时也打印这一行到 stderr；
- 非 prod 环境的这一行加醒目颜色（TTY 时）；`--json` 不加横幅，字段在结果里；
- `airctl admin …`（本地用例）直接读配置文件，显示它正在操作的环境。

### 12.8 依赖规则与验收标准

- 依赖：`domain/config` 纯；`Resolve` 只接收 `[]byte`（文件内容）、`map[string]string`（环境变量）、环境名，返回 `Config` 与"每个键来自哪里"的来源表（供 `admin config show --sources`）。
- 验收：
  1. 优先级：同一个键在默认、文件、环境变量、参数里各设一个值，结果取优先级最高者（表驱动）。
  2. 严格：未知字段、未知的 `AIRCTL_*` 变量、类型错误、范围错误都拒绝，错误里带来源。
  3. prod 配置带 `dev.bus` 拒绝；`log.level=debug` 在 prod 拒绝；`backup.enabled=false` 在 prod 拒绝。
  4. 环境与库不一致拒绝启动；两份环境的 root/socket 默认值互不相同。
  5. archtest `env-config` 正反例。
  6. CLI 的写命令提示里出现环境名（假端口的 world 测试）。

---

---

## 15. 规划（未实现）：airctl 自身的升级通道

### 15.1 现状

`airctl admin install` 兼管首次安装与升级（"install or upgrade to this binary"）：对将被改动的路径与自有 unit 的状态做快照（`port.Snapshots`）→ 写 `<root>/.airctl/bin/airctl-<release>` → 原子替换 `/usr/local/bin/airctl` 链接 → 写配置与 unit → D-Bus `Reload`/`Enable`/`Start(socket)`/`Restart(service)`。unit 名取解析后的 `units`（默认 `airctld.socket` / `airctld.service`）。已经具备的关键性质：
- 主机代理 socket 由 systemd 持有（`Accept=no`），`install` 只 `Start` 它、不重启；主机代理服务是 `Requires=` 该 socket 的 `Type=notify` 服务，所以重启服务时监听 socket 不关闭，连接请求在内核队列里等待，**不会被拒绝**；
- 数据库不被安装/回滚触碰；`rollback` 把快照逐条还原。

缺口：没有升级前的预检；重启后只看 unit 是否启动，不核对"新版本真的健康"；失败时要人手 `rollback`；在途请求直接被断开。

### 15.2 设计：`airctl admin upgrade`

分工：`admin install` 只做**首次安装**（已安装则拒绝并提示用 `upgrade`，不留"兼管"的别名）；`admin upgrade` 由**新版本的二进制**执行（"新二进制安装自己"）。逻辑是 `app/install` 的新用例 `Upgrade`，只用端口。

| 步骤 | 做什么 | 失败时 |
|---|---|---|
| 1 预检 | 以 root 运行；用严格校验解析配置（§12）；新二进制 `daemon --check` 的**影子运行**：对数据库的一份 `VACUUM INTO` 副本，跑配置校验、`wiring.Build` 自检、`integrity_check`，在临时目录的私有 socket 上起服务并调一次 `system.health`，然后退出并删除副本 | 中止，什么都没改 |
| 2 快照 | `port.Snapshots.Take`（沿用现有机制）记录将被改动的路径与 unit 状态 | 中止 |
| 3 落地 | 写 `airctl-<新 release>`（不影响运行中的进程）→ 重写 unit（ExecStart 固定到新二进制）→ 切换 `/usr/local/bin/airctl` 链接 → `Reload`。若 socket unit 的内容变了，需要 `--allow-socket-restart` 才继续（重启 socket 会短暂拒绝连接） | 自动回滚 |
| 4 切换 | `Restart(airctld.service)`：旧进程收到 SIGTERM 后**优雅退出**——不再读新帧，等在途请求完成（受 `TimeoutStopSec` 限制，默认 30 s），未完成的 journal 操作留给新进程的 `Recover`；新进程恢复与清扫完成后发 `READY=1` | 自动回滚 |
| 5 健康检查 | 经 socket 调 `system.status`、`system.health`：`release` 等于新版本、`environment` 与配置一致、`契约指纹` 与新二进制一致、审计链完好、`unfinished` 为 0（恢复报告里的除外）；连续 3 次、间隔 3 s 通过才算成功，总超时 60 s | 自动回滚 |
| 6 回滚 | `Rollback(快照 ID)`（逐字节还原文件与 unit 状态）→ `Restart` → 对旧版本做同样的健康检查 → 报告失败原因并以非零退出；主机代理起来后读标记文件 `<root>/.airctl/data/host/upgrade.json` 给管理员发 `error` 通知"升级失败，已回滚到 <release>" | 若回滚后旧版本也不健康：停下并保留现场，明确提示人工介入 |
| 7 收尾 | 保留上一个二进制（`airctl-<旧 release>`），默认只保留最近 2 个，多余的由 `admin upgrade --prune` 删除 | — |

关于"不中断"，说清楚边界：
- **监听 socket 不断**（systemd 持有），升级窗口内的新连接排队等待，窗口通常是几秒（取决于恢复与清扫耗时）；`Backlog` 提高到 256，CLI 与控制服务对连接失败重试 3 次（读操作）。
- **在途的连接会被断开**：已发出但未完成的写请求，客户端收到的是连接断开，不是结果。CLI 对写操作**不自动重试**，提示"用 `airctl audit exec list --request-id` 或 journal 查看是否已完成"。这正是审计"先意图后结果"（§9.4）能帮上的地方。
- 这是**重启式升级**，不是进程内热补丁：不做 fd 传递、不让新旧进程并存。理由：socket 激活已经解决了"监听不断"，再做并存要让两个进程同时写同一个 SQLite，风险大于收益。

systemd 侧要补的两项（实现时在 `RenderService` 里加）：`TimeoutStopSec=30`；`WatchdogSec=30s` 已由基础框架任务启用（主机代理按 `WATCHDOG_USEC` 的一半发送 `WATCHDOG=1`）。

### 15.3 配置与数据库不做迁移

- 配置文件解析是严格的，新二进制遇到旧配置里已删除或改名的字段会拒绝启动（有错误来源）；数据库没有迁移机制，换 schema 就手动迁移（`docs/operations/manual-migration.md`）。升级预检因此会在影子运行里发现问题并中止，而不是带着旧配置硬上。

---

## 16. 规划（未实现）：文档站

### 16.1 目标

把 `docs/architecture/` 渲染成可浏览的静态站点：层级导航、代码高亮、内嵌 `docs/architecture/graph/index.html` 的 3D 分层视图；纯静态输出，**部署方式待定**。

### 16.2 候选比较

| | mdBook | VitePress | Hugo | Zola |
|---|---|---|---|---|
| 运行时 | 一个 Rust 二进制，无 npm | Node + npm 依赖树 | 一个 Go 二进制 | 一个 Rust 二进制 |
| 导航 | 手写 `SUMMARY.md`，层级清楚；侧栏只列页面，不列页内标题 | 侧栏 + 右侧自动页内目录 | 靠目录结构与主题；需要选/写主题 | 靠目录结构与模板 |
| 代码高亮 | 内置（highlight.js，覆盖 go/sql/json/bash） | 内置（Shiki） | 内置（Chroma） | 内置 |
| 嵌入 3D 视图 | 页面里直接写 `<iframe>`，目录里的静态文件原样复制 | 放进 `public/`，页面里写 `<iframe>` | 放进 `static/` | 放进 `static/` |
| 现有 md 要不要改 | 不用加前置元数据 | 不用 | 最好加前置元数据 | 需要前置元数据 |
| 品牌化 | 附加 CSS 覆盖变量，够用 | 主题变量，最容易做得精致，可直接复用前端的令牌 | 要自己写模板 | 要自己写模板 |
| 中文全文搜索 | 弱（内置搜索不做中文分词） | 一般（本地搜索，中文需要额外配置分词） | 需另配 | 需另配 |
| 与本仓库的契合 | 仓库保持无 Node；文档在 `docs/architecture` 原地即可 | 文档构建要装 npm 依赖，但前端仓库本来就有 Node | Go 生态一致，但要自己搭主题 | 同 Hugo |

没有列入的：MkDocs Material（Python 依赖，较重）、Docusaurus（React 全家桶，对纯文档过重）。

### 16.3 推荐：mdBook

理由：单个二进制，**airctl 仓库继续不需要 Node**（Node 只存在于前端仓库，与 §13.7 所述原则一致）；现有 Markdown 一个字不用改，只加一个 `SUMMARY.md`；高亮与静态文件复制开箱即用，3D 视图就是一个 `<iframe src="graph/index.html">`；品牌样式用附加 CSS 覆盖变量即可。

已知的弱点与应对：
- 页内标题不进侧栏、`modules.md` 很长：先用页内目录插件（如 `mdbook-pagetoc`，实装时核对），不急着拆文件——代码注释里有多处"`modules.md` §x.y"的引用，拆文件会让它们失效，真要拆时同步改这些引用；
- 中文全文搜索弱：靠导航与页内目录，可接受；若成为痛点，再换 VitePress（备选，文档不用改）。

### 16.4 结构草案（实现时才建）

```
docs/architecture/
  book.toml            title = "AirCreach airctl 架构"，language = "zh-CN"，src = "."，build-dir 指向仓库外的临时目录
  SUMMARY.md           总纲 → 模块设计（按 §1…§16 分组）→ 表结构 → 审查 → 3D 分层视图
  graph.md             一个全宽 <iframe src="graph/index.html">，外加"单独打开"的链接
  theme/aircreach.css  附加样式：暗色默认，沿用前端仓库的品牌变量名
```

- 检查：一个 Go 测试 `TestDocsSummary` 保证 `docs/architecture/*.md`（除 `SUMMARY.md`）都出现在 `SUMMARY.md` 里、`SUMMARY.md` 里的链接都存在、`graph/index.html` 存在——这样不装 mdBook 也能在 `scripts/check.sh` 里守住"文档站不丢页"；真正的渲染由 `scripts/docs.sh`（调 `mdbook build`）完成，不放进 `check.sh`（避免没装 mdBook 的环境失败）。
- 3D 视图由 `go run ./tools/archgraph` 生成、测试保证与代码一致；文档站只是引用它，不拷贝。
- 版本标记规则同样适用于这些文档。

### 16.5 部署（待定，列出选项，不做决定）

| 选项 | 优点 | 代价 |
|---|---|---|
| 网关模块（Caddy 适配器）提供静态目录，经控制服务登录后可见（内部可见） | 不出内网；复用已有网关与登录 | 要在网关配置里加一个站点；构建产物要同步到服务器 |
| 公开托管（如代码托管平台的静态页） | 免运维 | 需要推送仓库，**要用户单独批准**；架构文档是否适合公开也要先判断 |
| 内嵌进 airctl 的网页前端（`/docs`） | 一个入口 | 二进制变大，文档与产品发布绑定，不推荐 |

---
