# systemd D-Bus 接口清单

目标：服务器 systemd **255**（本机 harness 是 257）。适配器 `internal/host/systemd` 只使用下表接口，全部在 255 之前就已存在；架构测试禁止代码里出现 `systemctl` 字符串。

连接：system bus `unix:path=/run/dbus/system_bus_socket`（测试时注入私有 dbus-daemon 地址）。库：`github.com/godbus/dbus/v5`。

| 接口 | 成员 | 引入版本（≤255） | 用途 |
|---|---|---|---|
| Manager | `Subscribe()` / `Unsubscribe()` | 早于 v200 | 打开信号 |
| Manager | `Reload()` | 早于 v200 | 写 unit 文件后重新加载 |
| Manager | `StartUnit(s name, s mode) → o job` | 早于 v200 | start |
| Manager | `StopUnit` / `RestartUnit` / `ReloadOrRestartUnit` | 早于 v200 | |
| Manager | `ReloadUnit(s name, s mode) → o job` | 早于 v200 | service reload（unit 没有 ExecReload= 时 systemd 回 JobTypeNotApplicable，控制服务先按 CanReload 拒绝） |
| Manager | `EnableUnitFiles(as files, b runtime, b force) → (b, a(sss))` | v189 | enable |
| Manager | `DisableUnitFiles(as files, b runtime) → a(sss)` | v189 | disable |
| Manager | `GetUnitFileState(s) → s` | v189 | enabled/disabled |
| Manager | `LoadUnit(s) → o` | 早于 v200 | 取 unit 对象路径（不论是否活动） |
| Manager | `ListUnitsByPatterns(as states, as patterns)` | v230 | service candidates（`state.candidates`） |
| Manager | `ListUnitFilesByPatterns(as states, as patterns)` | v230 | 未加载的 unit 文件 |
| Manager | `StartTransientUnit(s name, s mode, a(sv) props, a(sa(sv)) aux) → o` | v206 | apt install |
| Manager | `ResetFailedUnit(s)` | 早于 v200 | 清除失败的临时单元（apt install）；验收测试用它清 StartLimit 计数 |
| Manager 信号 | `JobRemoved(u id, o job, s unit, s result)` | 早于 v200 | job 完成 |
| Manager 信号 | `UnitNew` / `UnitRemoved` / `Reloading` | 早于 v200 | |
| Manager 信号 | `UnitFilesChanged()` | 早于 v200 | 启用状态变化 → 触发 reconcile |
| Properties 信号 | `PropertiesChanged` on unit 路径 | 早于 v200 | 状态订阅 |
| Unit 属性 | `Id LoadState ActiveState SubState FragmentPath UnitFileState InvocationID DropInPaths CanReload LoadError` | ≤ v232 | DropInPaths：reconcile 检查覆盖片段；CanReload：reload 能力；LoadError：相位原因 |
| Service 属性 | `MainPID ExecMainStatus Result NRestarts User Group WorkingDirectory ExecStart` | NRestarts v235 | |
| Service 属性（资源） | `CPUUsageNSec MemoryCurrent MemoryMax TasksCurrent IOReadBytes IOWriteBytes` | systemd 255 都有 | service stats；未计数时为 2^64-1（报告为 -1），相应的 *Accounting 关闭或服务没在运行 |

不在 D-Bus 上的两件事仍用 argv 执行，只取结构化结果：

- `systemd-analyze verify FILE`：只看退出码；
- `journalctl -u UNIT -o json --no-pager` 加 `--after-cursor=C`、`--since=`T` 或 `-n N` 之一：逐行 JSON，取 `__CURSOR`、`__REALTIME_TIMESTAMP` 与 `MESSAGE`。

JobRemoved 除了关联自己发起的作业，也按 unit 转发给 reconcile 的订阅者（`unit.job_finished` 事件）。

要点：先订阅 `JobRemoved` 再调用 `StartUnit`，按返回的 job 路径关联结果；`PropertiesChanged` 按单元对象路径精确匹配，不轮询。D-Bus 错误名映射为 `AIR-NOT-FOUND`（`org.freedesktop.systemd1.NoSuchUnit`）、`AIR-DENIED`（`org.freedesktop.DBus.Error.AccessDenied`）、其余 `AIR-SERVICE-FAILED`。

## 255 约束的执行方式

- 适配器只调用上表成员；`internal/host/systemd` 的测试在私有 dbus-daemon 上的假 systemd1 只实现这些成员，调用表外成员会失败。
- harness 里的真实 systemd 是 257，所以"真实 systemd 能跑通"不等于"255 能跑通"；255 的保证来自"只用上表、且上表全部 ≤255"。上线前在服务器上做一次只读冒烟（`busctl introspect org.freedesktop.systemd1 /org/freedesktop/systemd1`，确认上表成员都在）。
- 单元文件里用到的指令（`Type=notify`、`StartLimitIntervalSec`、`ProtectClock`、`RemoveOnStop` 等）也都早于 255。
