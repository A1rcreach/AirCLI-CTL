# 剩余待办（跨仓汇总）

> 截至 2026-12-25。前期 7 份规范、评审与审计底稿已全部归档至各自仓库的 `docs/archive/`；这里仅保留尚未完成或待拍板的条目。

## 1. 真实外部环境联调（后端 / 运维）

- **异地备份存储**：真实 S3 Object Lock 与真实 SFTP 远端环境联调（适配器与本地回环测试已就绪，代码侧无缺口，仅缺真实外部凭据与远端环境）。
- **告警通知外送**：真实外部通知渠道（Webhook / Slack / Telegram / SMTP）端到端投递联调（适配器与单测已就绪，仅缺真实外部凭据与目标渠道）。

## 2. Sentinel 真机生产开销复测（后端）

- **硬件级探针已落地**：`mdraid`（原生 `/proc/mdstat` + sysfs）、`ZFS`（`zpool` via `execx`，零多余 exec 快路径）、GPU 功耗（NVIDIA `power.draw` + AMD DRM `hwmon` µW→W）与 NVMe 已用寿命百分比（`smartctl -j` `percentage_used` + 无权限/缺失显式降级标记）均已补齐并接入告警状态机；开发机基准实测单次采集约 22 µs / 4.36 KB（静默无硬件）与 52 µs / 11.9 KB（合成四类硬件）。
- **待真机复测**：对照原预算红线在配备真实物理 RAID/ZFS/GPU/NVMe 的目标生产主机上复测 CPU、内存与带宽占用。

## 3. 前端导航拆分（`AirCLI-Web`）

- ~~**P2 主机接入（`/governance/enroll`）**~~：已于 `AirCLI-Web` `a31692a9` 完成并归档，当前无待拍板前端导航条目。
