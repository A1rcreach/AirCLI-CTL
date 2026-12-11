# Phase 13 落地记录：审计缺口的产品级可见性

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §13（§13.1–§13.7） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 13.8 落地记录（2026-12-11 实施完成）

- 备份：`/aircreach/backups/2026-12-10-airctl-phase13-audit-visibility/`
  （`airctl/` 完整复制、`installs.json`、`observed.json`、`audit.jsonl`，md5
  与 live 一致；`events.jsonl` 不存在，R-05 已删，不重建）。`installs.json`
  基线 `1f15453347d9db54133301fff48e62c8`（Phase 12 行文时记为
  `65cd9bec…`，那是活验证中途的快照；吊销 throwaway key 后清单变为
  `1f154533…`，Phase 13 基线以此为准）。
- 并发事故（必须记下来）：实施中途（04:39:50 UTC）另一路 Phase 14 的 agent
  跑了 `rsync -a --delete /tmp/airctl-phase14-push/ /aircreach/.system/airctl/`，
  把已落地的 patch 1/3/5 与两个新建的 `health.py` 文件整批抹掉（它的树基于
  Phase 13 之前）；04:40 之后的 patch（cli、api、projection 重跑、测试文件）
  未受影响。发现后按当前树（Phase 14 的 `privileged_reads` 已进
  `build_snapshot` / observer）重写了 patch 5 的锚点重贴，全部 14 个标记
  复查通过。教训：多路 agent 同时推整树必须串行——`rsync --delete` 是整树
  覆盖，不是合并。另：Phase 14 的代码里引用的“设计 §13”
  （`privileged_reads`）与本节撞号，它的文档节应记 §14（或它的 §13 引用改道）。

> Phase 15 注：已解决。Phase 14 的文档节现为 `docs/architecture/modules/privileged.md`；代码里 `domain/observed.py:332` 与 `tests/test_phase14_global_resources.py:3` 的“设计 §13”引用已在 Phase 15 改为“设计 §14”。
- 测试：`tests/test_phase13_audit_visibility.py`，19 个（警告格式、单失败 /
  双失败、落点文件往返、CLI 退出码、status/verify/health 可见性、告警规则、
  非侵入扫描）。全量 root 下 514/514（477 基线 + 19 Phase 13 + 18 Phase 14
  的 `tests/test_phase14_global_resources.py`，并发落地的另一路）；ops 下 2
  个已知 chown 失败 + 3 个 skip，与基线一致。`compileall` 通过。
- live 验证（只读 + 一次拒绝探针 + staging 模拟，未改任何服务状态）：拒绝
  探针 `ssh config set PasswordAuthentication yes --yes`（ops）exit 2，记为
  审计 seq 53 refused，无警告（写成功了）；其后 live status 跑出两条
  `service.unattributed_listener.resolved` 事件（Phase 14 的特权 docker
  通道现在能归属 docker-proxy 端口），日志 55 条；verify 55 条、链通过、
  缺口事件 0 条、exit 0；health 总体 UP（链 55 条、缺口 0、
  `last_audit_append` ok、锁 0660 root、清单 7 条服务）、exit 0；status
  无“审计缺口”段（0 条，正确），快照 `observed.json` 带 `audit` 段（全零、
  `log_readable` true）。staging 模拟（`/tmp/airctl-stage13`，root 指到
  `/tmp/stage13-root`，`audit.jsonl` 换成目录，live 日志未碰）：拒绝探针
  exit 2，stderr 一行 `[AIR-AUDIT-001]`（原因含 Is a directory，双失败，
  附“已记入 audit-gaps.jsonl”），落点文件 1 行；staging verify 0 条、链未
  通过、损坏 1 行、“审计缺口事件：统一日志不可读，未知。”、exit 1；staging
  health DOWN（`audit_gaps` degraded：日志内 0 条、未能入链 1 条；
  `last_audit_append` failed 于 04:47:40）；staging status 打出“== 审计缺口
  （1 条）==”段。staging 的业务错误是 `[AIR-CMD-001]` 而非 live 的
  `[AIR-INPUT-001]`：staging 路径不在 sudoers 里，特权 helper 不可达，是
  staging 的人造差异，与产品无关。
- 终态 md5：`authorized_keys` `581c882e…`、`sshd_config` `0a12ef5c…`、
  `99-airctl.conf` `20eaa8b3…`、`installs.json` `1f154533…`，与基线一致；
  `audit.jsonl` 55 条、`0a95312e…`，hash 链通过，缺口事件 0 条；live
  `inventory/` 里没有 `audit-gaps.jsonl`（从未发生双失败）。
