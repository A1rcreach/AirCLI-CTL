"""解析 `ss -tlnp` 输出；解析函数是纯函数。

ss 只返回端口、地址、进程名和 PID，不含完整命令行；特权通道
（privileged_ops 的 net.listen）也是只返回这些解析后的字段。
"""
import re
from dataclasses import dataclass

from .. import shell

_PROCESS_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


@dataclass(frozen=True)
class Listener:
    port: int
    address: str
    process: str | None = None
    pid: int | None = None


def parse_ss_listening(text):
    """解析 `ss -tlnp` 输出，返回 Listener 列表。

    非 root 运行时 Process 列是空的，process/pid 为 None——调用方
    必须把这种情况标为"不完整"，不能当成"没有进程"。
    """
    listeners = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line or line.startswith("State"):
            continue
        parts = line.split(None, 5)
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        local = parts[3]
        address, sep, port = local.rpartition(":")
        if not sep or not port.isdigit():
            continue
        address = address.strip("[]").split("%", 1)[0]
        process = None
        pid = None
        if len(parts) > 5:
            match = _PROCESS_RE.search(parts[5])
            if match:
                process = match.group(1)
                pid = int(match.group(2))
        listeners.append(Listener(port=int(port), address=address,
                                  process=process, pid=pid))
    return listeners


@dataclass
class NetScan:
    listeners: list
    complete: bool  # 是否看到全部进程信息（root 运行时为 True）
    via_privileged: bool
    note: str = ""


def collect(ctx):
    """拿监听端口列表。先走特权通道（root 下跑 ss，全量 PID）；
    失败则直接跑 ss（非 root 时无 PID），并在 note 里明说不完整。"""
    from ..privileges import request_privileged
    try:
        result = request_privileged(ctx, "net.listen", {})
        listeners = [Listener(port=item["port"], address=item["address"],
                              process=item.get("process"), pid=item.get("pid"))
                     for item in result.get("listeners", [])]
        return NetScan(listeners=listeners,
                       complete=bool(result.get("complete", False)),
                       via_privileged=True)
    except Exception:
        pass
    try:
        result = shell.run(["ss", "-tlnp"])
    except Exception:
        return NetScan(listeners=[], complete=False, via_privileged=False,
                       note="无法运行 ss：监听端口部分已跳过。")
    if result.returncode != 0:
        return NetScan(listeners=[], complete=False, via_privileged=False,
                       note="无法运行 ss：监听端口部分已跳过。")
    listeners = parse_ss_listening(result.stdout)
    complete = all(item.pid is not None for item in listeners)
    note = "" if complete else "ss 未以 root 运行：进程信息不完整，仅显示端口。"
    return NetScan(listeners=listeners, complete=complete,
                   via_privileged=False, note=note)
