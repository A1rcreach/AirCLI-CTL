# airctl 服务器管理能力模块：总架构设计（SSH + systemd）

> 状态：**设计文档，不改代码、不改配置、不动密钥、不动 unit**。本文只定边界、数据模型、生命周期和实现顺序。
> 撰写日期：2026-12-10；依据：服务器实测状态 + `/aircreach/.system/airctl/` 现有代码（`airctl_pkg/`）。
> 适用范围：Aircreach-Tokyo-Server（Oracle ap-tokyo-1，Ubuntu 24.04，`129.203.149.13`）。
> 语言：正文中文，代码标识符、字段名、命令名保持英文原文。
> Phase 15（2026-12-11）：本文原是 2057 行的单文件，现已拆为 `docs/architecture/` 下的文档集；**本文件是入口总览，详细设计在各分册里**。旧文件内容全部搬运，未删改（对照表见 `docs/architecture/README.md`）。

## 这是什么

airctl 是 `/aircreach` 服务器的统一管理入口。两个核心模块：

- **SSH 模块管“谁能进来”**：用户、公钥、sshd 配置。私钥永远不进 airctl、不进清单、不进日志。
- **systemd 模块管“什么在跑”**：分三类 unit —— airctl 托管的（`airctl-<name>.service`）、外部/自装的（软件自己建的，如 1panel、komari-agent）、系统自带的（sshd、containerd 等）。三类只能登记、观测、审计，**只有第一类能被 airctl 安装/启停/删除**。

**安装模块明确搁置。**安装任意软件千奇百怪，无法用一个配方框住；本文不设计安装模块。SSH / systemd 模块只接管“已经存在的东西”和“airctl 自己生成的 unit”。

## 五条硬规则（有争议时按这条判）

1. **清单唯一**：一个东西是否“被 airctl 管”，只看清单（`inventory/installs.json`）里有没有它。
2. **root 写唯一**：任何要 root 才能改的东西，只能走 `airctl _privileged` 里的固定 action allowlist；每个特权请求必须显式带 `root`，root 侧先校验再干活。
3. **领域模型无副作用**：`domain/` 里的模型、校验、纯函数不碰 I/O、不认进程身份。
4. **写之前备份，写之后校验，失败回滚**。
5. **不静默降级**：看不到完整信息时，必须在输出里明说“未检查/不完整”。

完整版见 [`docs/architecture/principles.md`](architecture/principles.md)。

## 分层（L0–L4）

依赖方向只有一条：**上层依赖下层，绝不反向**；L2 不依赖任何层；插件依赖 SPI，不依赖其他插件。

| 层 | 内容 | 禁止 |
|---|---|---|
| L4 Interface | CLI / HTTP API / MCP / 未来前端 | 只依赖 L3，绝不直接依赖 L2 / L1 |
| L3 Application | 用例编排（校验 → 确认 → 执行 → 核对 → 写清单 → 记事件） | 不直接碰操作系统 |
| L2 Domain core | 纯模型 + 纯规则（User、Service、Event、状态机、SPI 定义） | 不碰 I/O、不认进程身份 |
| L1 Adapters / plugins | 唯一碰操作系统的地方（SSH 插件、systemd 插件、probes、特权 helper） | 插件之间互相依赖 |
| L0 Platform | 服务器本身（sshd、systemd、文件系统、sudoers） | airctl 不“实现”这一层 |

完整版见 [`docs/architecture/modules/layered.md`](architecture/modules/layered.md)。

## 文档地图

顶层产品文档（控制面根目录）：

| 文档 | 作用 | 读者 |
|---|---|---|
| `README.md` | airctl 是什么、怎么用（快速开始、配方、命令） | 第一次用的人 |
| `ARCHITECTURE.md` | 架构总览（模块边界、数据流、变更记录表） | 想了解架构的人 |
| `docs/ARCHITECTURE-ssh-systemd.md`（本文件） | 设计总览 + 文档地图 | 想找详细设计的人 |
| `docs/ARCHITECTURE-refinement.md` | 精修对照：18 个成熟设计 → 偷什么 → 具体改哪个文件，P0/P1/P2 清单 | 做重构的人 |

详细设计在 `docs/architecture/`（对照表与导航见 [`docs/architecture/README.md`](architecture/README.md)）：

| 分册 | 内容 |
|---|---|
| `principles.md` | 目标、非目标、决定性原则、结论先行（原文 §0–§1） |
| `baseline.md` | 现状基线 2026-12-10 实测（原文 §2） |
| `modules/ssh.md` | SSH 模块：范围、数据模型、状态机、关键设计点、全用户模型、密钥所有权（原文 §3） |
| `modules/systemd.md` | systemd 模块：范围、unit 三分类、数据模型、状态机（原文 §4） |
| `modules/shared.md` | 共享底座：清单 schema、特权 helper allowlist、备份、观测快照、测试策略（原文 §5） |
| `modules/events.md` | 事件驱动基础框架（原文 §8） |
| `modules/layered.md` | 分层架构与 SPI 契约（原文 §9.1–§9.8） |
| `modules/audit.md` | 审计模块：schema、hash 链、非侵入三原则、AOP 接线（原文 §10.1–§10.8） |
| `modules/plan-reconcile.md` | plan/apply 与调和器（原文 §11.1–§11.4） |
| `modules/unified-log.md` | 统一日志：一条日志、三个投影、迁移（原文 §12.1–§12.5） |
| `modules/audit-visibility.md` | 审计缺口的产品级可见性（原文 §13.1–§13.7） |
| `modules/privileged.md` | 全局资源的特权访问（原文 §14.1–§14.7） |
| `decisions/` | ADR：每条重大决定一个文件（Q1–Q8、无兼容、密钥所有权、事件 opt-in、审计无侵入、统一日志、plan/apply、不默认提权） |
| `history/` | 落地记录：每个阶段一个文件（Phase 7–14 + 实施计划），含日期、测试数、md5 |
| `appendix.md` | 附录：代码位置对照、刻意不写的东西（原文附录 A–B） |

## 决定（ADR，一句话版）

| 决定 | 一句话 |
|---|---|
| ADR-001 无版本、无兼容 | 开发阶段，字段/命令变了就直接变，旧记录对不上就报错，不迁移、不留兼容层 |
| ADR-002 Q1–Q8 | PermitRootLogin 不动、ops 不登录、只提供轮换原语、komari 收编、1panel 不动、7 项托管 sshd 设置、worker-dir 每记录可配、告警走通用事件框架、opc 不动 |
| ADR-003 密钥所有权 | airctl 只改自己创建的密钥，其他来源只读 |
| ADR-004 事件 opt-in | 事件框架是可选基础能力，直接调用 / SPI / 事件三选一 |
| ADR-005 审计无侵入 | 业务、目标系统、代码三层无侵入 |
| ADR-006 统一日志 | 审计与事件合成一条 hash 链日志，三个投影 |
| ADR-007 plan/apply | 写操作先 plan 再 apply，apply 时重查 live 状态 |
| ADR-008 不默认提权 | 全局资源不默认提权，提权只走特权入口白名单动作 |

## 怎么读

- **第一次来**：读本文件 + `principles.md`，再读 `ARCHITECTURE.md`。
- **要改某个模块**：读对应的 `modules/*.md`，再读 `decisions/` 里相关的 ADR。
- **要查某次改动为什么这样做**：读 `history/phase-*.md`（落地记录，含测试数与 md5）。
- **§ 编号是原文编号**，保留用于追溯；新旧对照见 `docs/architecture/README.md`。
