"""调和器（L3，Phase 10 R-03，精修行 1）。

Kubernetes 控制器模式：期望（清单）vs 实际（live 探测）→ 最小
动作集；每一步幂等；失败进带指数退避的重试队列（domain/reconcile
的 RetryQueue），同一 key 不并发。

本期范围（Phase 10）：只做 --dry-run。
- `airctl reconcile [--dry-run]`：打印精确动作集，什么都不改。
- `airctl reconcile --apply`：拒绝——执行模式尚未实现，退出码 2，
  并明确说“本期只做 dry-run”。不静默把 --apply 当 dry-run 跑，
  也不偷偷执行。
- 不带任何 flag 时默认就是 dry-run（安全默认）：只打印动作集。

重试队列本期只有定义（domain/reconcile.RetryQueue），执行循环
是 apply 模式的一部分，随 apply 一起落地，不提前写半截执行代码。

动作集只含清单里登记且 unit_origin=managed 的对象；外部 unit
永远不在动作集里（见 domain/reconcile.compute_actions）。
"""
import hashlib
import json
from pathlib import Path

from ..domain import reconcile as reconcile_domain
from ..domain.errors import ServiceManagerError
from ..platform import manifest_store as manifest_mod
from ..platform.probes import systemd_probe


def _disk_unit_hash(unit):
    path = Path("/etc/systemd/system") / unit
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def collect_actual(ctx, records):
    """live 探测：只查清单里登记的托管 unit（逐个 systemctl show）。"""
    observations = {}
    for record in records:
        if record.unit_origin != "managed" or not record.service_unit:
            continue
        state = systemd_probe.unit_state(record.service_unit)
        observations[record.service_unit] = {
            "load_state": state.load_state,
            "active_state": state.active_state,
            "unit_hash": _disk_unit_hash(record.service_unit),
        }
    return observations


def compute_reconcile(ctx):
    """期望 vs 实际 → ReconcileResult（纯比较，不改任何东西）。"""
    records = manifest_mod.load_manifest(ctx)
    observations = collect_actual(ctx, records)
    return reconcile_domain.compute_actions(records, observations)


def print_result(result):
    print("== 调和（reconcile --dry-run，Phase 10 R-03）==")
    print("期望：清单里登记的托管服务；实际：live systemd 探测。")
    if result.in_sync:
        print(f"已是期望状态（{len(result.in_sync)}）："
              + ", ".join(result.in_sync))
    if result.actions:
        print(f"动作集（{len(result.actions)}，dry-run，不执行）：")
        for action in result.actions:
            print(f"  - {action.kind} {action.service} "
                  f"({action.unit})：{action.reason}——{action.detail}")
    else:
        print("动作集为空：无 drift，不需要任何动作。")
    if result.skipped:
        print(f"跳过（{len(result.skipped)}，只观测、不碰）：")
        for note in result.skipped:
            print(f"  - {note}")
    print("  完整动作集（JSON）：")
    print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    return result


def reconcile(ctx, dry_run=True, apply=False):
    """调和入口。dry_run 默认 True；apply=True 时明确拒绝。"""
    if apply:
        raise ServiceManagerError(
            "reconcile 的执行（apply）模式尚未实现：Phase 10 只做 "
            "--dry-run（打印动作集、不改任何东西）。执行模式随下期落地。")
    result = compute_reconcile(ctx)
    print_result(result)
    return result
