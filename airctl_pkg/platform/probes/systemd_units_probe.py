"""systemd unit 采集器：一个数据源一个文件，分两层——纯函数解析在
domain/systemd_units，这里只有很薄的执行层（调 shell.run）。
只读：不写 unit、不 daemon-reload、不启停。

逐个查状态的 unit 只有三类：airctl 托管的、清单登记的、以及 sshd
相关的（NAMED_SYSTEM_UNITS）。其余系统 unit 只列名（list-unit-files），
不逐个 systemctl show——200 多个 unit 全查一遍又慢又没意义；
快照里写明 probed=false，不把“没查”当成“没问题”。
"""
import hashlib
from dataclasses import dataclass, field

from .. import shell
from ...domain import systemd_units as units_domain

_SHOW_PROPS = ("LoadState,ActiveState,SubState,FragmentPath,MainPID,"
               "NRestarts,NeedDaemonReload")


@dataclass
class UnitsScan:
    observations: list = field(default_factory=list)  # UnitObservation
    complete: bool = False
    note: str = ""


def list_unit_files():
    """`systemctl list-unit-files --type=service`，返回 [(unit, state)]。"""
    result = shell.run(["systemctl", "list-unit-files", "--type=service",
                        "--no-legend", "--no-pager"])
    if result.returncode != 0:
        return []
    return units_domain.parse_list_unit_files(result.stdout)


def unit_file_hash(fragment_path):
    """unit 文件的 sha256（外部 unit 也记，供 unit_changed 对照）。
    读不到返回 ""，不抛错。"""
    if not fragment_path:
        return ""
    try:
        digest = hashlib.sha256(open(fragment_path, "rb").read()).hexdigest()
        return digest
    except OSError:
        return ""


def show_unit(unit):
    """`systemctl show <unit>` 一次读全 7 个字段，解析成 UnitObservation。"""
    result = shell.run(["systemctl", "show", unit, "-p", _SHOW_PROPS,
                        "--no-pager"])
    if result.returncode != 0:
        return units_domain.UnitObservation(unit=unit, load_state="not-found",
                                            probed=True)
    return units_domain.parse_systemctl_show_full(unit, result.stdout)


def collect(manifest_units=(), manifest_external_units=()):
    """unit 发现总入口。

    manifest_units: 清单里登记的全部 service_unit 名；
    manifest_external_units: 其中非 airctl-* 的（外部 unit）。
    """
    observations = []
    try:
        listed = list_unit_files()
    except Exception:
        listed = []
    listed_names = {name for name, _state in listed}
    # 要逐个查的 unit：清单登记的 + airctl-* + sshd 相关的 +
    # /etc/systemd/system/ 下的真实 unit 文件（本地装的软件自己建的，
    # 如 1panel-agent；别名软链不算，只算真实文件，数量很少）。
    to_probe = set(manifest_units)
    to_probe.update(name for name, _ in listed if name.startswith("airctl-"))
    to_probe.update(units_domain.NAMED_SYSTEM_UNITS)
    try:
        import os
        import stat as stat_mod
        from ... import settings
        for entry in os.listdir(settings.SYSTEMD_UNIT_DIR):
            if not entry.endswith(".service"):
                continue
            path = settings.SYSTEMD_UNIT_DIR / entry
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat_mod.S_ISREG(st.st_mode):
                to_probe.add(entry)
    except OSError:
        pass
    # ssh.socket 不在 --type=service 列表里，单独列出来。
    to_probe.add("ssh.socket")
    for unit in sorted(to_probe):
        obs = show_unit(unit)
        is_local_file = False
        if obs.fragment_path:
            try:
                import os
                st = os.lstat(obs.fragment_path)
                import stat as stat_mod
                is_local_file = (units_domain.local_unit_file(obs.fragment_path)
                                 and stat_mod.S_ISREG(st.st_mode))
            except OSError:
                is_local_file = False
        obs.origin = units_domain.classify_unit(
            unit, external_units=manifest_external_units,
            fragment_is_local_file=is_local_file)
        obs.in_manifest = unit in set(manifest_units)
        obs.unit_hash = unit_file_hash(obs.fragment_path)
        observations.append(obs)
    # 其余系统 unit：只列名，不逐个查。
    probed_names = {obs.unit for obs in observations}
    for name, _state in listed:
        if name in probed_names:
            continue
        observations.append(units_domain.UnitObservation(
            unit=name, origin="system", load_state="unknown",
            active_state="unknown", probed=False))
    observations.sort(key=lambda o: o.unit)
    # 清单里登记了、磁盘上完全没有的 unit（list 里也没有、show 也 not-found）
    # 已在 to_probe 里查过，load_state=not-found，diff 会报 missing_unit。
    note = ""
    if not listed:
        note = "无法列出 systemd unit 文件：unit 发现不完整。"
    elif len([o for o in observations if o.probed]) < len(to_probe):
        note = "部分 unit 未能逐个查状态。"
    return UnitsScan(observations=observations,
                     complete=bool(listed), note=note)
