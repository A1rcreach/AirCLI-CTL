# ADR-008：全局资源不默认提权

- 状态：已决定（2026-12-11，用户提问后定）
- 来源：设计文档 §14。

## 背景

全局资源（docker socket、systemd、系统文件）都在 root 手里。默认提权等于默认给 root；docker 组约等于 root。

## 决定

airctl 平时以 ops 运行，不以 root 运行、不整体 sudo、不默认把用户加进 root 等价组。提权只走 `_privileged` helper 的 allowlist 动作，只取该动作所需的最小范围，每次提权都可查（写操作逐条审计，读探针每轮观测在 `privileged_reads` 里记一次）。

## 后果

- 先只做 docker 只读动作（`docker.list_containers`、`docker.inspect_container`）；写动作以后加白名单 + plan/apply + 审计 + 用户点头。
- 完整规则见 `modules/privileged.md` §14.2–§14.4。
