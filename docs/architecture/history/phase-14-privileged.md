# Phase 14 落地记录：全局资源的特权访问

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §14（§14.1–§14.7） 中的落地记录小节，Phase 15 拆分时原文搬运，未改内容。

### 14.8 落地记录

- 测试：`tests/test_phase14_global_resources.py`，18 个（白名单校验：非法动作 /
  非法参数拒绝、无 shell、无 exec；读动作对 fake docker 的行为；归属：
  docker-proxy 监听 → 容器名）。全量 root 下 **514/514**（477 基线 + 19 Phase 13
  + 18 Phase 14，并发落地）；ops 下 2 个已知 chown 失败 + 3 个 skip，与基线一致。
  `compileall` 通过。
- live 验证（只读 + 一次拒绝探针，未改任何服务状态、未启动/停止任何容器）：
  `airctl status` 归属如 14.6；拒绝探针
  `airctl ssh config set PasswordAuthentication yes --yes` exit 2，CLI 的详情行
  命名 `60-cloudimg-settings.conf`；`airctl audit-log verify` **56 条、hash 链
  通过、缺口事件 0 条**；`airctl health` **UP**。
- 终态 md5：`authorized_keys` `581c882e…`、`sshd_config` `0a12ef5c…`、
  `99-airctl.conf` `20eaa8b3…`、`installs.json` `1f154533…`，与基线一致；
  `audit.jsonl` 56 条。
- 并发事故的收尾：Phase 14 的代码在 2026-12-11 04:39:50 UTC 的一次
  `rsync -a --delete` 整树推送中抹掉了 Phase 13 已落地的部分补丁（见 §13.8），
  Phase 13 重贴后复查通过；**教训：多路 agent 推整树必须串行，`rsync --delete`
  是整树覆盖，不是合并。** 本节（§14）是文档收尾，不改代码、不推树、不跑
  `rsync --delete`。
- 已知小偏差：`airctl_pkg/platform/probes/docker_probe.py` 的模块注释里仍引用
  “设计 §13”（`privileged_reads`），那是 Phase 14 代码写 §13 时的旧号（Phase 15 已改为 §14）；文档
  以 §14 为准，代码注释不在本期改（只改文档，不改代码）。
