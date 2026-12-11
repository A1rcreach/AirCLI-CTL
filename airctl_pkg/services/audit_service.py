"""审计用例（L3）：对照清单与宿主机运行态，找未登记的东西。

由 domain/audit.py 搬来（设计 §9.4 第 1 条）：scan_strays 跑 docker /
systemctl / probe，是编排 + I/O，不属于纯领域层。认领规则本身仍在
domain/audit.py（纯函数），这里只调用。`audit` 命令的直接检查仍是
权威；事件投影只是补充视图（见 cli.cmd_audit）。
"""
from pathlib import Path

from .. import settings
from ..domain import audit as audit_domain
from ..domain import observed
from ..platform import manifest_store as manifest_mod
from ..platform.probes import docker_probe
from ..plugins import systemd as systemd_plugin


def scan_strays(ctx):
    problems = []
    records = manifest_mod.load_manifest(ctx)
    known_units = {item.service_unit for item in records if item.service_unit}
    claimed = audit_domain.claimed_paths(records)

    # Phase 14：容器 stray 检查走 docker_probe.collect——它先试特权
    # 通道（_privileged helper 的 docker.list_containers），失败再
    # 直接跑 docker。ops 不在 docker 组时直接跑会失败，特权通道
    # 才是正常工作的路径；不可用时仍只记一条注意，不让 audit 失败。
    try:
        docker = docker_probe.collect(ctx)
    except Exception:
        problems.append("注意：无法运行 docker，容器 stray 检查已跳过。")
    else:
        if not docker.available:
            problems.append("注意：无法运行 docker，容器 stray 检查已跳过。")
        else:
            for container in docker.containers:
                # 容器归属只认清单的 containers 字段，与 status 共用
                # observed.container_record；旧的按记录名匹配已删掉。
                if observed.container_record(container.name, records) is None:
                    problems.append(f"容器 {container.name} 未在安装清单中登记")

    try:
        managed_units = systemd_plugin.list_managed_unit_files()
    except Exception:
        problems.append("注意：无法列出 systemd unit，unit 检查已跳过。")
    else:
        for unit in managed_units:
            if unit not in known_units:
                problems.append(f"AirCLI unit {unit} 未在清单登记")

    # Phase 1：unit drift 与 status 共用同一套 domain 规则
    # （domain/systemd_units.diff_units），不另写一套判定。
    try:
        from ..platform.probes import systemd_units_probe
        from ..domain import systemd_units as units_domain
        external_units = [item.service_unit for item in records
                          if item.service_unit
                          and not item.service_unit.startswith("airctl-")]
        scan = systemd_units_probe.collect(
            manifest_units=sorted(known_units),
            manifest_external_units=external_units)
        for item in units_domain.diff_units(scan.observations, records):
            problems.append(f"[{item.severity}] {item.kind}：{item.detail}")
    except Exception:
        problems.append("注意：unit drift 检查失败，unit 差异部分已跳过。")

    problems.extend(audit_domain.scan_outside_dir(
        Path("/opt"), claimed,
        allow_names={"containerd", "inventory", "unified-monitoring-agent"}))
    problem = audit_domain.check_outside_path(Path("/etc/1panel"), claimed)
    if problem is not None:
        problems.append(problem)

    def _is_control_link(item):
        if item.name == ctx.command_name and item.is_symlink():
            try:
                return item.resolve() == settings.CONTROL_ENTRY.resolve()
            except OSError:
                return False
        return False

    bin_dir = settings.SYMLINK_DIR
    if bin_dir.is_dir():
        for item in sorted(bin_dir.iterdir()):
            if _is_control_link(item):
                continue
            if audit_domain.is_claimed(item, claimed):
                continue
            problems.append(f"{item} 位于 AirCLI 控制目录外，需核对")
    return problems


def docker_available(ctx):
    """当前上下文能不能读到容器列表（特权通道或直接跑，任一通路）。"""
    try:
        return docker_probe.collect(ctx).available
    except Exception:
        return False
