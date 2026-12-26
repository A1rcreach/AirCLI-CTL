# 待办：AirCreach 原生遥测规范（Sentinel）

状态：待评审，尚未实现。记录于 2026-12-19。供后续架构讨论使用，不代表已经采纳的实现。

命名说明：Sentinel 是 AirCreach 自有的主机遥测探针。Komari、Beszel 等只是调研时参考的外部产品，不是本模块的名字。现状代码注释里仍有 “Komari-grade” 一类字样（例如 \`internal/spi/telemetry.go\`、\`internal/control/app/telemetry/hub.go\`），属于待改名范围，本文统一称 Sentinel。

## 0. 现状盘点（只读核对）

对照 AirCLI-CTL \`main\` 与 AirCLI-Web \`feat/aurora-brand-ui\`（\`7127ffe\`）。

### 0.1 后端已采字段

\`spi.HostSample\`（\`internal/spi/telemetry.go\`）与 API \`NodeTelemetrySample\` 字段一致：

| 字段 | 来源（\`internal/host/proc/telemetry.go\` + \`internal/primitive/procfs/host.go\`） | 说明 |
| --- | --- | --- |
| \`ts\` | 采样时钟 | Unix 秒 |
| \`cpu_percent\` | \`/proc/stat\` 两次 tick 差 | 首次采样为 0 |
| \`load1/5/15\` | \`/proc/loadavg\` | |
| \`mem_used_bytes\` / \`mem_total_bytes\` | \`/proc/meminfo\` | used = total − MemAvailable |
| \`swap_used_bytes\` / \`swap_total_bytes\` | \`/proc/meminfo\` | |
| \`disk_used_bytes\` / \`disk_total_bytes\` | \`statfs("/")\` | 只看根文件系统，不看 inode 与其他挂载点 |
| \`net_rx_bps\` / \`net_tx_bps\` | \`/proc/net/dev\` 差值 | 排除 lo、docker、veth、br-、virbr、cni、flannel、tun、tap |
| \`net_rx_total_bytes\` / \`net_tx_total_bytes\` | 同上累计 | 用于月流量 |
| \`uptime_sec\` | \`/proc/uptime\` | |

### 0.2 后端链路与存储

- 采样节奏：节点侧 \`pushTelemetryLoop\` 默认 2 s 一次，可由 Hub 下发的 \`TelemetryIntervalMS\` 调整。
- Hub 侧 \`control/app/telemetry.Hub\`：每节点内存环形缓冲 450 点（2 s 间隔约 15 分钟）；每 5 s 做一次评估；离线阈值 15 s；阈值告警为 CPU / 内存 / 磁盘 ≥ 95%，冷却 300 s。
- 落盘：\`node_telemetry_1m\`（\`cpu_avg\`、\`mem_used\`、\`mem_total\`、\`disk_used\`、\`net_rx_bps\`、\`net_tx_bps\`）与 \`node_traffic_monthly\`。
- 查询：\`node.telemetry.latest\`、\`node.telemetry.series\`（\`since > 0\` 时读 1m 表，否则读环形缓冲）、\`node.telemetry.traffic\`，均为 admin-only。
- 单机模式：\`SpokeLoop\` 只在 \`mode == HubOn\` 时通过进程内隧道驱动本机节点；Hub 关闭且本机未登记为节点时，本机没有节点级遥测通道。这正是单机首页本机卡片显示 \`—\` 的原因。

现状中值得在 Sentinel 设计时一并处理的问题：

1. \`node_telemetry_1m.cpu_avg\` 实际写入的是该分钟切换时的**最新一个样本**，不是分钟平均值；\`mem_used\`、\`disk_used\`、网络速率同理。
2. 历史 1m 行回填到 \`NodeTelemetrySample\` 时，load、swap、uptime、累计流量为 0。前端若直接画这些字段，会把“没有保存”显示成 0，违反“无样本显示 \`—\`”。
3. 未发现 \`node_telemetry_1m\` 的清理逻辑，1m 行会无限增长。
4. 磁盘只统计根文件系统。

### 0.3 前端展示位置

- 首页主机卡 \`src/modules/overview/HostCard.tsx\`：状态行（在线时显示 uptime）、CPU / 内存 / 磁盘细线进度条与百分比、内存与磁盘的“已用 / 总量”明细、底栏下行 ↓ / 上行 ↑ 速率与 load1、Hub 服务数与站点数。离线或无样本时显示 \`—\`。
- 主机目录 \`src/primitive/host-directory.ts\`：单机模式目录为本机 \`local\`；本机没有登记 node_id 时，只在全集群恰好一条样本时认定为本机样本，否则不猜。
- \`/hosts/:id\` 详情：\`src/modules/nodes/NodeTelemetryBento.tsx\` 提供 15 分钟 / 1 小时 / 6 小时 / 24 小时窗口，CPU、内存、磁盘、网络联动曲线，load 1/5/15，Swap，实时速率，累计流量，规格信息（CPU 型号、系统、地区、心跳、代数、能力）。
- 前端契约 \`NodeTelemetrySample\` 与后端字段一一对应。

## 1. 竞品横评矩阵

资料来源为各项目公开 README、协议定义、源码与官方文档（2026-12-19 查阅）：Komari \`protocol/v2\` 与 README；Beszel “What is Beszel” 与 \`internal/records/records.go\`；Uptime Kuma README；Netdata Complete Product Description；Cockpit 官网与 \`pkg/metrics/metrics.jsx\`；Grafana Alloy \`prometheus.exporter.unix\`；Prometheus node_exporter README；哪吒监控 agent \`model/host.go\` 与 \`proto/nezha.proto\`；Glances README 与插件目录。

| 产品 | 定位与形态 | 实际采集范围 | 架构与开销特征 | 精华（取其精华） | 糟粕（去其糟粕） |
| --- | --- | --- | --- | --- | --- |
| Komari | 轻量自托管服务器监控，agent + 面板 | 上报体含 CPU 名称/核数/架构/使用率，内存与 Swap 总量/已用，load 1/5/15，磁盘总量/已用，网络上下行速率与累计，TCP/UDP 连接数，进程数，uptime，可选 GPU（数量、平均使用率、每卡名称/显存/使用率/温度）。另有 ping 任务结果、远程执行、文件操作、网页终端、iperf3、NextTrace 与网格路由追踪 | README 称 1 秒级实时展示；agent 主动上报 | 卡片信息密度合适：CPU、内存、磁盘、网络、连接数、进程数、uptime 一屏可读；流量累计；ping 延迟与丢包作为可达性信号 | 远程执行、文件管理、网页终端把监控 agent 变成远程控制通道，攻击面大；路由追踪与 iperf 属于网络诊断工具，不该常驻探针；主题/插件同源带来的隔离问题 |
| Beszel | 轻量 Hub + agent，PocketBase | 主机与容器 CPU、内存（含 Swap、ZFS ARC）、多分区磁盘用量、磁盘 I/O、网络、load、温度、风扇、GPU（NVIDIA/AMD/Intel）使用率与功耗、电池、容器状态与指标、S.M.A.R.T.（含 eMMC 磨损、mdraid 健康）、ZFS 池与数据集、由 agent 发起的 ICMP/TCP/HTTP/DNS 网络探测 | 1m → 10m → 20m → 120m → 480m 逐级聚合；agent 可经 SSH 或 WebSocket 连接 | 分层保留做得干净；硬件健康（SMART、温度）按能力采集；容器指标与主机指标分开 | 多用户/OIDC/共享系统等账号体系与控制面重复；ZFS 数据集级明细对轻量控制面偏细 |
| Uptime Kuma | 可用性监控，无主机 agent | 不做主机资源采集。监控类型：HTTP(s)、HTTP 关键字、HTTP JSON 查询、TCP、WebSocket、Ping、DNS 记录、Push、Steam 游戏服务器、Docker 容器；附证书信息 | 默认 20 秒间隔；集中式探测 | “服务是否可用”与“主机资源”分开；状态页与通知渠道丰富；证书到期信息 | 它不回答“机器为什么慢”；若在 Sentinel 内复制一套拨测会与现有服务监控模块重复 |
| Netdata | 全栈可观测 agent | 每秒系统指标；systemd 单元状态与资源、logind 会话；逐进程/应用组 CPU、内存、磁盘 I/O、打开文件、socket；cgroups 容器与 Kubernetes；硬件传感器、SMART/NVMe、RAID、ZFS；GPU；eBPF；journal 原地查询与日志管理；SNMP、流、OpenTelemetry 指标/日志/追踪 | 本地多级时序库：tier0 每秒 14 天、tier1 每分钟 3 个月、tier2 每小时 2 年，每级默认上限 1 GiB；可流式汇聚到 Parent | 多级保留与压缩思路；systemd 单元与 cgroup 维度；告警与异常检测就地运行 | 每秒采集 + 逐进程 + eBPF + 日志/追踪 + ML，远超轻量控制面的开销与边界；属于独立监控平台 |
| Cockpit | 单机 Web 管理界面 | 基于 PCP 的指标页：CPU user/system/nice（总计与每核）、load、内存已用、Swap、磁盘读写、挂载点用量、网卡收发、CPU 温度、按 cgroup 的服务 CPU/内存/磁盘前几名；与 journal 日志联动查看 | 按需运行，systemd socket 激活，不看时不驻留 | 指标曲线与日志时间轴联动定位问题；按 cgroup 找“谁在吃资源”；历史默认 12 小时 | 面向单机人工排查，无集群汇聚与长期保留；依赖 PCP 组件 |
| Grafana Alloy（原 Grafana Agent 体系） | 采集与转发管道 | \`prometheus.exporter.unix\` 内嵌 node_exporter，采集范围同 node_exporter；另负责日志、追踪等管道 | 推送到 Prometheus/远端存储，自身不做展示与保留 | 采集、处理、转发分层清晰；采集器可开关 | 需要外部时序库与看板，本身不是控制面；管道配置复杂 |
| Prometheus node_exporter | 主机指标导出器 | 默认启用：cpu、diskstats、filesystem、meminfo、loadavg、netdev、netstat、sockstat、pressure（PSI）、hwmon、thermal_zone、stat（启动时间等）、filefd、conntrack、mdadm、nvme、powersupplyclass 等。默认关闭：processes、systemd、tcpstat、swap、ethtool、interrupts 等 | 拉取式，无存储；官方说明默认关闭的原因包括高基数、运行时间过长、资源消耗大 | 采集器按需启停的分级思想；PSI、iowait、steal、inode、conntrack 等“饱和度”信号 | 指标种类与标签基数很大，需要 PromQL 与外部存储；逐项暴露不适合直接给控制面卡片 |
| 哪吒监控（Nezha） | 轻量探针 + 面板 | 状态流：CPU、内存/Swap/磁盘已用、网络累计与速率、uptime、load 1/5/15、TCP/UDP 连接数、进程数、传感器温度、GPU 使用率与显存；主机信息：平台、版本、CPU、各项总量、架构、虚拟化、启动时间、GPU 型号；另有任务下发与 IO 流 | gRPC 双向流上报，状态与主机信息分开上报 | 静态主机信息与动态状态分离上报，省带宽；连接数、进程数、温度作为轻量补充 | 任务下发与 IO 流（终端类）同样扩大探针权限；缺少磁盘 I/O 与细分 CPU 态 |
| Glances | 跨平台 top 类工具 | 插件：cpu、percpu、load、mem、memswap、diskio、fs、network、sensors、gpu、npu、containers、vms、processlist、processcount、connections、ports、raid、smart、wifi、irq、folders、amps 等；可导出到多种时序库 | 默认按读取时采集；单机为主 | 插件可开关，能力不存在就不显示；SMART、RAID、端口监听作为可选插件 | 逐进程列表与大量导出后端；更像交互式工具而非集群遥测 |

### 1.1 横向结论

- **所有轻量探针的共同核心**：CPU 使用率、load、内存、Swap、磁盘用量、网络速率与累计、uptime。这是 P0。
- **轻量探针普遍补充、而 AirCreach 目前缺失**：TCP/UDP 连接数（Komari、哪吒、Glances）、进程数（Komari、哪吒、Glances）、温度（哪吒、Beszel、Glances）、GPU（Komari、哪吒、Beszel）。
- **重型平台才有、但对故障定位价值高、可以低频采集**：磁盘 I/O（Beszel、Cockpit、node_exporter）、CPU 细分态 iowait/steal（Cockpit、Glances、node_exporter）、PSI（node_exporter、Netdata）、inode 与多挂载点（node_exporter、Beszel）、systemd 失败单元（Netdata、node_exporter 可选）、SMART（Beszel、Netdata、Glances）。
- **应当排除**：远程执行 / 终端 / 文件管理、逐进程明细常驻采集、日志与追踪存储、eBPF、网络设备 SNMP、外部拨测平台化。

## 2. Sentinel 分层指标清单（按运维价值排序）

通用规则：

- 每个样本带 \`ts\`（采样时刻）和 \`collected\` 标记；某一项本次未采集或主机不支持时，该项为“缺失”，不得用 0 代替。
- 单机模式（Hub 关闭）：控制面本机拥有一等的本机遥测通道，Sentinel 在本机直接采样并写入同一个遥测 Hub，不要求本机登记为 Hub 成员节点，也不经 mTLS 回环。
- Hub 模式：纳管节点与 Hub 本机使用同一套 Sentinel 采样器与同一份样本结构，经节点会话的遥测流上报；Hub 本机走进程内通道。两种模式下字段、频率、保留完全一致。
- 静态信息（CPU 型号、核数、内存总量、系统、内核、架构、虚拟化类型、启动时间）只在启动或变化时上报一次，与动态样本分开。

### 2.1 P0 核心实时层

| 序 | 指标 | 字段建议 | 纳入理由 | 现状 |
| --- | --- | --- | --- | --- |
| 1 | 在线状态与最后样本时间 | \`ts\`、由 Hub 判定在线/离线 | 态势感知的第一信号；离线判定依赖最后样本时间 | 已有（15 s 离线阈值） |
| 2 | CPU 使用率 | \`cpu_percent\` | 最直接的负载信号，阈值告警依据 | 已有 |
| 3 | 内存已用 / 总量（按 MemAvailable） | \`mem_used_bytes\`、\`mem_total_bytes\` | 容量预警；用 MemAvailable 避免把缓存误算为占用 | 已有 |
| 4 | 磁盘已用 / 总量（最满的本地挂载点 + 根分区） | \`disk_used_bytes\`、\`disk_total_bytes\`，另记 \`disk_mount\` | 磁盘写满是最常见的服务故障原因；只看 \`/\` 会漏掉独立数据盘 | 已有但仅 \`/\` |
| 5 | 网络下行 / 上行速率 | \`net_rx_bps\`、\`net_tx_bps\` | 实时流量态势；异常流量与攻击的直观信号 | 已有 |
| 6 | Load 1/5/15 | \`load1\`、\`load5\`、\`load15\` | 反映排队与不可中断等待，CPU 百分比看不出的压力 | 已有 |
| 7 | Uptime / 启动时间 | \`uptime_sec\` | 判断是否刚刚重启、重启循环 | 已有 |
| 8 | 网络累计与月流量 | \`net_rx_total_bytes\`、\`net_tx_total_bytes\`、月流量表 | 流量配额与月度账单核对 | 已有 |
| 9 | Swap 已用 / 总量 | \`swap_used_bytes\`、\`swap_total_bytes\` | 内存压力外溢的直接证据 | 已有，首页未展示 |
| 10 | 服务与站点计数 | 来自清单缓存，不由 Sentinel 重复采集 | 首页卡片展示服务运行数、失败数、站点数 | 已有（清单来源） |

### 2.2 P1 运维增强层

| 序 | 指标 | 字段建议 | 纳入理由 | 采集成本 |
| --- | --- | --- | --- | --- |
| 1 | CPU 细分态：user / system / iowait / steal / irq | \`cpu_user_pct\` 等 | 区分计算忙、等 IO、被宿主机抢占（steal 对 VPS 很关键） | 低，\`/proc/stat\` 同一行 |
| 2 | 磁盘 I/O：读写字节速率、IOPS、IO 利用率 | \`disk_read_bps\`、\`disk_write_bps\`、\`disk_read_iops\`、\`disk_write_iops\`、\`disk_io_util_pct\` | 定位“CPU 不高但很慢”的 IO 瓶颈 | 低，\`/proc/diskstats\` |
| 3 | inode 使用率（各本地挂载点） | \`inode_used_pct\` | 空间未满但 inode 耗尽同样导致写入失败 | 低，\`statfs\` |
| 4 | 各本地挂载点用量 | \`mounts[] {mount, fs, used, total, inode_used_pct}\` | 数据盘、日志盘单独预警 | 低，排除伪文件系统与容器挂载 |
| 5 | TCP / UDP 连接数，TCP ESTABLISHED 数 | \`tcp_conn\`、\`udp_conn\`、\`tcp_established\` | 连接耗尽、异常连接暴涨 | 低，\`/proc/net/sockstat\`（不用逐条遍历 \`/proc/net/tcp\`） |
| 6 | 进程 / 线程总数 | \`process_count\`、\`thread_count\` | 进程泄漏、fork 风暴 | 低到中，遍历 \`/proc\` 目录，放在 P1 节奏 |
| 7 | 文件描述符已用 / 上限 | \`fd_used\`、\`fd_max\` | “too many open files” 类故障 | 低，\`/proc/sys/fs/file-nr\` |
| 8 | PSI 压力：CPU / 内存 / IO 的 some avg10 | \`psi_cpu_some\`、\`psi_mem_some\`、\`psi_io_some\` | 直接度量“因资源等待而卡住”的时间占比；内核不支持时标记缺失 | 低，\`/proc/pressure/*\` |
| 9 | 内存细分：available、cached、buffers | \`mem_available_bytes\` 等 | 详情页解释内存构成 | 低 |
| 10 | 每网卡速率与错误 / 丢包 | \`nics[] {name, rx_bps, tx_bps, rx_errs, tx_errs, rx_drop, tx_drop}\` | 区分业务网卡与隧道；丢包与错误定位链路问题 | 低 |
| 11 | 时钟同步状态 | \`clock_synced\` | 时钟漂移会导致证书、令牌、日志时间错乱 | 低 |

### 2.3 P2 按需 / 能力驱动层

仅当主机具备对应能力时启用；能力探测结果应与 \`docs/todo/host-capabilities.md\` 讨论的“宿主能力是观测结果”一致，并带观测时间。

| 能力 | 指标 | 纳入理由 |
| --- | --- | --- |
| systemd 可用 | 失败单元数量、失败单元名列表（有上限）、受管服务对应单元状态 | 直接指向“哪个服务挂了”，与服务模块联动 |
| Docker / Podman 就绪 | 运行中 / 停止 / 异常容器数；容器合计 CPU、内存 | 容器层态势；逐容器历史曲线默认不开 |
| Kubernetes 就绪 | 本节点 Ready 状态、本节点 Pod 数（仅节点自身视角） | 节点健康；集群级对象不在 Sentinel 范围 |
| 温度传感器存在（hwmon / thermal_zone） | 最高温度、对应传感器名 | 过热降频与硬件风险；虚拟机通常没有传感器，缺失即不显示 |
| SMART / NVMe 健康可读 | 健康结论（通过 / 预警 / 失败）、NVMe 已用寿命百分比、温度 | 磁盘故障提前预警；读取需要权限，失败时标记缺失 |
| mdraid / ZFS 存在 | 阵列或池健康状态、降级标志 | 冗余失效预警 |
| GPU 存在 | 每卡使用率、显存已用 / 总量、温度、功耗 | GPU 主机的核心容量信号 |
| 电池 / UPS 存在 | 电量、供电状态 | 边缘设备断电预警 |

按需诊断（不是周期采集）：Top N 进程（按 CPU、内存各取前若干个，带进程名与受管服务归属，不带完整命令行与环境变量）。只在用户打开 \`/hosts/:id\` 的进程面板时请求一次。

## 3. 明确排除清单（Explicit Exclusions）

| 不采集项 | 原因 |
| --- | --- |
| 逐进程明细的常驻周期采集与历史存储 | 基数随进程数膨胀，存储与传输成本高；需要时用按需 Top N |
| 进程完整命令行、环境变量 | 可能含密钥与隐私；对容量判断无增益 |
| 日志内容、journal 存储与检索 | 属于日志平台职责；AirCreach 只在服务维度已有的范围内处理日志，不经 Sentinel 汇聚 |
| 分布式追踪、APM、OpenTelemetry 接收 | 属于应用性能平台，超出主机控制面边界 |
| eBPF 级内核观测（逐文件、逐 socket、DNS） | 开销与内核依赖高，权限面大 |
| 远程命令执行、网页终端、远程文件管理作为探针能力 | 把只读遥测变成远程控制通道，扩大攻击面；远程操作应走既有受审计的控制通道 |
| iperf 带宽测试、路由追踪、节点间网格测速 | 主动产生流量、按需诊断工具，不常驻 |
| 外部拨测（HTTP/TCP/DNS 可用性）并入 Sentinel | 可用性由现有服务监控模块与网关负责，避免重复采集与重复告警 |
| 中断、软中断明细、slab、NUMA、buddyinfo、sysctl 全量导出 | node_exporter 亦因高基数或开销将部分默认关闭；对控制面判断价值低 |
| 每容器、每 Pod 的长期历史曲线（默认） | 基数 = 节点数 × 容器数；默认只保留计数与合计 |
| SNMP 网络设备、流量镜像、网络流 | 属于网络性能监控平台 |
| 硬件资产清单（内存条、PCIe、DMI 明细） | 静态资产信息，不支撑实时态势与容量预警 |
| 用户自定义指标接入 | 会把 Sentinel 变成通用指标库；如有需要另行设计 |

## 4. 采集频率、存储保留与开销预算

### 4.1 采样与上报

| 层级 | 采样间隔 | 上报 | 说明 |
| --- | --- | --- | --- |
| P0 | 2 s（沿用现状默认值，可由 Hub 下发调整） | 每次采样上报，SSE 推送前端 | 保持首页与详情页实时感 |
| P1 | 10–15 s | 随下一次 P0 上报附带，或合并进同一帧 | 变化慢，降低遍历成本 |
| P2 | 60 s；SMART 5–15 min | 变化时或低频附带 | 硬件读取慢，避免频繁唤醒磁盘 |
| 静态信息 | 启动时、变化时 | 单独上报一次 | 不随样本重复 |
| 按需 Top N | 用户打开时 | 请求-响应 | 不进入历史 |

单机本机通道与 Hub 节点通道使用相同节奏。页面不可见时前端可暂停订阅渲染，但后端采样节奏不变。

### 4.2 存储与保留

| 层 | 内容 | 保留 | 说明 |
| --- | --- | --- | --- |
| 内存环形缓冲 | P0 + P1 原始样本 | 约 15 分钟（沿用 450 点 @2 s） | 详情页 15 分钟窗口 |
| 1 分钟聚合 | 每项 avg / max；计数类保留 max；状态类保留最差值 | 48 小时 | 1 小时、6 小时、24 小时窗口；必须是真正的聚合，修正现状“取最新值” |
| 10 分钟聚合 | 同上 | 30 天 | 长期趋势与容量回看 |
| 月流量 | 收发累计 | 长期（按月一行） | 沿用现状 |

- 聚合行只保存该层实际采集到的字段；未采集字段存为 NULL，查询时返回缺失。
- 必须有定期清理，按保留期删除过期聚合行。
- 分层思路参考 Beszel 的 1m → 10m → 20m → 120m → 480m 与 Netdata 的秒 / 分 / 时多级保留，但 Sentinel 只保留两级落盘。

### 4.3 开销红线（设计目标，需实测验证）

| 项目 | 单机本机 / 每个节点上的 Sentinel | Hub 中心（100 节点） |
| --- | --- | --- |
| CPU | P0 平均 < 0.5% 单核；含 P1/P2 平均 < 1% 单核 | 汇聚与聚合平均 < 5% 单核 |
| 常驻内存 | < 30 MiB（采样器本身）；环形缓冲每节点约 450 点 | 环形缓冲 100 节点合计 < 100 MiB |
| 上行流量 | 平均 < 2 KiB/s | 入站合计 < 200 KiB/s |
| 落盘 | 不在节点落盘 | 每节点每天 1m 行约 1440 条、10m 行 144 条；100 节点 30 天预计在数百 MiB 以内，以实测为准 |
| 磁盘唤醒 | SMART 不低于 5 分钟一次 | — |

超预算时的退让顺序：先降低 P2 频率，再降低 P1 频率，P0 不降到 5 s 以上。

## 5. 前后端映射设计

### 5.1 首页主机卡

| 卡片位置 | 数据 | 规则 |
| --- | --- | --- |
| 状态点与状态行 | 在线状态、\`uptime_sec\` | 在线且有样本显示 uptime；离线显示离线；无样本不显示伪造时长 |
| 2×2 微型进度条第 1 格：CPU | \`cpu_percent\` | 有样本显示百分比并填充进度条 |
| 第 2 格：负载 | \`load1\` 相对逻辑核数 | 进度比例 = load1 / 核数，封顶 100%；核数来自静态信息，缺失时只显示数值、不画比例 |
| 第 3 格：内存 | \`mem_used_bytes / mem_total_bytes\` | 附“已用 / 总量” |
| 第 4 格：磁盘 | 最满本地挂载点的已用 / 总量 | 附“已用 / 总量”；后续可在悬浮提示中显示挂载点 |
| 实时上下行胶囊 | \`net_rx_bps\`（↓）、\`net_tx_bps\`（↑） | 显示速率 |
| 在线态流光与呼吸星点 | 仅在线且样本新鲜时启用 | 离线卡片完全静态、去饱和 |
| 服务 / 站点 | 清单缓存 | 不来自 Sentinel |

2×2 的第四格若评审决定保留“流量”，则流量没有天然百分比上限，只能显示速率或相对历史峰值的比例，后者需要额外定义峰值口径。

无样本规则：主机离线、尚未收到样本、字段缺失、单机本机无法确定对应样本时，对应数值显示 \`—\`，进度条为空且不发光，不显示 0%。

### 5.2 \`/hosts/:id\` 详情遥测页

| 区域 | 数据 | 窗口与来源 |
| --- | --- | --- |
| 历史曲线：CPU | \`cpu_percent\`，可叠加 user/system/iowait/steal | ≤ 15 分钟用环形缓冲；更长窗口用 1m / 10m 聚合 |
| 历史曲线：内存 | 已用比例，Swap 比例 | 同上 |
| 历史曲线：磁盘 | 用量比例；P1 磁盘读写速率与 IO 利用率 | 同上 |
| 历史曲线：网络 | 上下行速率 | 同上 |
| 容量面板 | 内存、Swap、各挂载点用量与 inode、月流量 | 最新样本 + 月流量表 |
| 磁盘细分 | 挂载点列表、inode、I/O、SMART/NVMe 健康（P2） | 最新样本；能力不存在时整块隐藏或显示“不支持”，不显示 0 |
| 网络细分 | 每网卡速率、错误与丢包、TCP/UDP 连接数 | 最新样本 + 曲线 |
| 系统压力 | load 1/5/15、PSI、进程数、文件描述符 | 最新样本 |
| 服务与硬件 | systemd 失败单元、容器计数、温度、GPU（P2） | 能力驱动 |
| 进程 Top N | 按需请求 | 不入历史 |

历史窗口沿用现状的 15 分钟 / 1 小时 / 6 小时 / 24 小时。聚合行中缺失的字段在曲线上断开，不补 0；这同时修正现状历史回填时 load、swap、uptime 为 0 的问题。

### 5.3 契约演进原则

- 单机本机样本必须有稳定的主机标识，使 \`host-directory\` 能精确匹配，不再依赖“全集群只有一条样本”的推断。
- 新增字段一律可选并区分“缺失”与“零值”；旧字段含义不变。
- 遥测读取权限沿用 admin-only，除非评审另行决定。

## 6. 待讨论

1. 首页 2×2 第四格用“负载”还是“流量”。
2. 1m 聚合保留 48 小时、10m 聚合保留 30 天是否合适。
3. 单机本机遥测通道的主机标识取值（例如固定 \`local\`）。
4. SMART 读取所需权限与失败时的展示方式。
5. 现状注释与文档中的 “Komari” 字样改名为 Sentinel 的范围。
