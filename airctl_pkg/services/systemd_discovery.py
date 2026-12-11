"""systemd unit 发现服务：编排 systemd_units_probe → domain/systemd_units
→ 快照 dict。只读：不写 unit、不 daemon-reload、不启停。

unit 三分类只看清单 + FragmentPath（见 domain/systemd_units），
不凭 ExecStart 猜归属；外部 unit 只登记观测，不接管。
"""
from ..domain import systemd_units as units_domain
from ..platform.probes import systemd_units_probe


def discover(ctx, records):
    """返回 (units_snapshot_list, drift_list, degraded_notes)。"""
    manifest_units = [r.service_unit for r in records if r.service_unit]
    external_units = [r.service_unit for r in records
                      if r.service_unit
                      and not r.service_unit.startswith("airctl-")]
    record_by_unit = {r.service_unit: r for r in records if r.service_unit}
    scan = systemd_units_probe.collect(
        manifest_units=manifest_units,
        manifest_external_units=external_units)
    for obs in scan.observations:
        record = record_by_unit.get(obs.unit)
        obs.service = record.name if record is not None else None
        # unit_hash 对照在 domain/systemd_units.diff_units 里做：记录有
        # unit_hash 且与磁盘文件 hash 不一致时报 unit_changed（Phase 3
        # 安装时写 unit_hash）。
    drift = units_domain.diff_units(scan.observations, records)
    units_out = [{
        "unit": obs.unit,
        "origin": obs.origin,
        "load_state": obs.load_state,
        "active_state": obs.active_state,
        "sub_state": obs.sub_state,
        "fragment_path": obs.fragment_path,
        "main_pid": obs.main_pid,
        "n_restarts": obs.n_restarts,
        "need_daemon_reload": obs.need_daemon_reload,
        "unit_hash": obs.unit_hash,
        "in_manifest": obs.in_manifest,
        "service": obs.service,
        "probed": obs.probed,
    } for obs in scan.observations]
    degraded = []
    if scan.note:
        degraded.append(scan.note)
    unprobed = [o.unit for o in scan.observations if not o.probed]
    if unprobed:
        degraded.append(
            f"其余 {len(unprobed)} 个系统 unit 只列名，未逐个查状态。")
    return units_out, drift, degraded
