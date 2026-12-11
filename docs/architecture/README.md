# airctl 设计文档集：导航与新旧对照

本目录是 `docs/ARCHITECTURE-ssh-systemd.md` 的详细设计分册。入口总览在
[`../ARCHITECTURE-ssh-systemd.md`](../ARCHITECTURE-ssh-systemd.md)；顶层产品文档在控制面根目录
（`README.md` = 怎么用，`ARCHITECTURE.md` = 架构总览）。

## 结构

```text
docs/
  ARCHITECTURE-ssh-systemd.md   入口总览（本文档集的地图）
  ARCHITECTURE-refinement.md    精修对照（成熟设计 → 偷什么 → 改哪个文件）
  architecture/
    README.md                   本文件：导航与新旧对照
    principles.md               目标、非目标、决定性原则（原文 §0–§1）
    baseline.md                 现状基线 2026-12-10 实测（原文 §2）
    appendix.md                 附录 A–B
    modules/
      ssh.md                    SSH 模块（原文 §3）
      systemd.md                systemd 模块（原文 §4）
      shared.md                 共享底座（原文 §5）
      events.md                 事件驱动基础框架（原文 §8）
      layered.md                分层架构与 SPI（原文 §9.1–§9.8）
      audit.md                  审计模块（原文 §10.1–§10.8）
      plan-reconcile.md         plan/apply 与调和器（原文 §11.1–§11.4）
      unified-log.md            统一日志（原文 §12.1–§12.5）
      audit-visibility.md       审计缺口的产品级可见性（原文 §13.1–§13.7）
      privileged.md             全局资源的特权访问（原文 §14.1–§14.7）
      user-group.md             用户与用户组模块（Phase 17）
      ops-execution.md          调用身份与内部执行身份（Phase 18）
    decisions/
      adr-001-no-compat.md      无版本、无兼容（原文 §1.3 的决定）
      adr-002-q1-q8.md          Q1–Q8 已决定的开放问题（原文 §7，全文搬运）
      adr-003-ssh-ownership.md  密钥所有权（原文 §3.7 的决定）
      adr-004-event-opt-in.md   事件框架 opt-in（原文 §8.1 的决定）
      adr-005-audit-non-invasive.md  审计三层无侵入（原文 §10.4 的决定）
      adr-006-unified-log.md    统一日志（原文 §12.1 的决定）
      adr-007-plan-apply.md     plan/apply（原文 §11.4 的决定）
      adr-008-no-default-elevation.md  不默认提权（原文 §14.2 的决定）
      adr-009-bot-is-not-a-module.md  bot 不是模块：用户+用户组，bot 是上层业务（Phase 17）
      adr-010-invocation-open-execution-ops.md  调用开放、内部执行默认 ops（Phase 18）
      adr-011-gap-acknowledgement.md  审计缺口确认：只追加确认记录，不改写缺口（Phase 19）
      adr-012-ops-cannot-su-root.md  ops 不能 su 到 root：pam_wheel 纵深防御（Phase 21）
      adr-013-per-service-run-as.md  per-service 运行身份例外：komari-agent 改 ubuntu（Phase 22）
    history/
      implementation-plan.md    分阶段实施计划（原文 §6）
      phase-07-layered.md       Phase 7 落地记录：分层产品重构（原文 §9.8）
      phase-08-privileged-root.md  Phase 8 落地记录：特权 helper 显式 root（原文 §9.9）
      phase-09-audit.md         Phase 9 落地记录：审计模块（原文 §10.9）
      phase-10-p0.md            Phase 10 落地记录：P0 精修 R-01–R-04（原文 §11.5）
      phase-11-unified-log.md   Phase 11 落地记录：统一日志迁移（原文 §12.6）
      phase-12-refusal-audit.md Phase 12 落地记录：拒绝审计丢失修复（原文 §12.7）
      phase-13-audit-visibility.md  Phase 13 落地记录：审计缺口可见性（原文 §13.8）
      phase-14-privileged.md    Phase 14 落地记录：全局资源的特权访问（原文 §14.8）
      phase-17-user-group.md    Phase 17 落地记录：用户与用户组（bot 管理）
      phase-16-p1.md            Phase 16 落地记录：P1 精修 R-06–R-12（新增，非原文搬运）
      phase-18-ops-execution.md   Phase 18 落地记录：调用开放、内部执行默认 ops
      phase-19-gap-ack.md       Phase 19 落地记录：审计缺口确认（gap acknowledgement）
      phase-20-grok-sudo.md     Phase 20 落地记录：授 sudo 的能力（给 grok 的实际授权未执行）
      phase-21-ops-no-su-root.md  Phase 21 落地记录：ops 不能 su 到 root
      phase-22-per-service-run-as.md  Phase 22 落地记录：per-service 运行身份例外（komari-agent 改 ubuntu）
```

## 新旧对照（Phase 15 拆分，原文 2057 行）

| 原文位置 | 新位置 | 说明 |
|---|---|---|
| 标题 + 状态块（第 1–9 行） | `docs/ARCHITECTURE-ssh-systemd.md`（入口总览） | 原文搬运 |
| §0 结论先行、§1 目标/非目标/原则 | `principles.md` | 原文搬运 |
| §2 现状基线 | `baseline.md` | 原文搬运 |
| §3 SSH 模块设计 | `modules/ssh.md` | 原文搬运 |
| §4 systemd 模块设计 | `modules/systemd.md` | 原文搬运 |
| §5 共享设计 | `modules/shared.md` | 原文搬运 |
| §6 分阶段实施计划 | `history/implementation-plan.md` | 原文搬运 |
| §7 开放问题 Q1–Q8 | `decisions/adr-002-q1-q8.md` | 原文搬运 |
| §8 事件驱动基础框架 | `modules/events.md` | 原文搬运 |
| §9.1–§9.8 分层架构 | `modules/layered.md` | 原文搬运；落地记录见下 |
| §9.8 Phase 7 落地记录 | `history/phase-07-layered.md` | 原文搬运（从 layered.md 抽出，留指针） |
| §9.9 Phase 8 | `history/phase-08-privileged-root.md` | 原文搬运 |
| §10.1–§10.8 审计模块 | `modules/audit.md` | 原文搬运；落地记录见下 |
| §10.9 Phase 9 落地记录 | `history/phase-09-audit.md` | 原文搬运（从 audit.md 抽出，留指针） |
| §11.1–§11.4 Phase 10 P0 | `modules/plan-reconcile.md` | 原文搬运；落地记录见下 |
| §11.5 Phase 10 落地记录 | `history/phase-10-p0.md` | 原文搬运（从 plan-reconcile.md 抽出，留指针） |
| §12.1–§12.5 统一日志 | `modules/unified-log.md` | 原文搬运；落地记录见下 |
| §12.6 Phase 11 落地记录 | `history/phase-11-unified-log.md` | 原文搬运（从 unified-log.md 抽出，留指针） |
| §12.7 Phase 12 | `history/phase-12-refusal-audit.md` | 原文搬运（从 unified-log.md 抽出，留指针） |
| §13.1–§13.7 审计缺口可见性 | `modules/audit-visibility.md` | 原文搬运；落地记录见下 |
| §13.8 Phase 13 落地记录 | `history/phase-13-audit-visibility.md` | 原文搬运（从 audit-visibility.md 抽出，留指针） |
| §14.1–§14.7 特权访问 | `modules/privileged.md` | 原文搬运；落地记录见下 |
| §14.8 Phase 14 落地记录 | `history/phase-14-privileged.md` | 原文搬运（从 privileged.md 抽出，留指针） |
| 附录 A–B | `appendix.md` | 原文搬运 |

## 规则

- **一个事实只在一个地方**：模块设计在 `modules/`，决定在 `decisions/`（ADR-002 除外，它本身就是 §7 全文），落地记录在 `history/`。其他地方只给一句话摘要 + 链接，不复制段落。
- **§ 编号是原文编号**，保留用于追溯；正文里的“§N”引用按本表查新位置。
- **Phase 15 的两处有意改动**（不是删除）：`history/phase-14-privileged.md` 里“设计 §13”旧号的句子后加了 Phase 15 澄清注；`history/phase-13-audit-visibility.md` 里“它的文档节应记 §14”一句后加了 Phase 15 澄清注。旧文件其余内容逐行搬运，核对见下。
- **内容核对**：Phase 15 拆分时逐行核对——原文 2057 行、1724 行非空行，除标题/状态块 5 行（已进入口总览）与上述 1 行有意改写外，全部非空行逐字出现在新文档集里。

## 以后加新内容

- 新模块 → `modules/<name>.md`，入口总览的文档地图表加一行。
- 新决定 → `decisions/adr-<nnn>-<slug>.md`，按 ADR 格式（状态 / 背景 / 决定 / 后果）。
- 新阶段 → `history/phase-<nn>-<slug>.md`，模块文件里只留指针，不把落地记录堆回模块文件。
- 不要把新内容堆回单文件：单文件超过约 400 行就该拆。
