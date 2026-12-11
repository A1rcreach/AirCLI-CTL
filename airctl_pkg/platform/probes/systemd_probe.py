"""解析 `systemctl show` 输出；解析函数是纯函数。

Phase 1 扩展：除 MainPID/ActiveState 外，还解析 LoadState、SubState、
FragmentPath、NRestarts、NeedDaemonReload（unit_changed drift 靠
NeedDaemonReload=yes 判定，见 domain/systemd_units）。旧的两个字段
保持原样，旧测试不受影响。
"""
from dataclasses import dataclass

from .. import shell

# unit_changed / restart_loop 判定要用的全部字段，一次读全。
SHOW_PROPS = ("LoadState,ActiveState,SubState,FragmentPath,MainPID,"
              "NRestarts,NeedDaemonReload")


@dataclass(frozen=True)
class UnitState:
    unit: str
    pid: int | None = None
    active_state: str = "unknown"
    load_state: str = "unknown"
    sub_state: str = ""
    fragment_path: str = ""
    n_restarts: int = 0
    need_daemon_reload: bool = False


def parse_systemctl_show(unit, text):
    """解析 `systemctl show <unit> -p ...` 输出。缺失字段取默认值，
    不抛错——status 命令不应该因为一个 unit 查不到就整个失败。"""
    fields = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()
    pid_value = fields.get("MainPID", "0")
    pid = int(pid_value) if pid_value.isdigit() and int(pid_value) > 0 else None
    try:
        n_restarts = int(fields.get("NRestarts", "0"))
    except ValueError:
        n_restarts = 0
    return UnitState(
        unit=unit,
        pid=pid,
        active_state=fields.get("ActiveState", "unknown") or "unknown",
        load_state=fields.get("LoadState", "unknown") or "unknown",
        sub_state=fields.get("SubState", ""),
        fragment_path=fields.get("FragmentPath", ""),
        n_restarts=n_restarts,
        need_daemon_reload=fields.get("NeedDaemonReload", "no") == "yes",
    )


def unit_state(unit):
    """查一个 unit 的主进程号和状态。查不到返回 unknown，不抛错——
    status 命令不应该因为一个 unit 查不到就整个失败。"""
    try:
        result = shell.run(["systemctl", "show", unit, "-p", SHOW_PROPS,
                            "--no-pager"])
    except Exception:
        return UnitState(unit=unit)
    if result.returncode != 0:
        return UnitState(unit=unit)
    return parse_systemctl_show(unit, result.stdout)
