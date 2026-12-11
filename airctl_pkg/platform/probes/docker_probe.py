"""解析 `docker ps` / `docker inspect` 输出；解析函数是纯函数。

`docker ps -a` 用 Tab 分隔的格式（含 Status，才能区分 running /
exited；空格分隔切不准 Status 里的空格）。inspect 只取容器的
State.Pid 和已发布端口——host 网络的容器没有 published 端口，
靠 PID 对应 ss 里的监听进程。

Phase 14：collect 先走特权通道（privileged_ops 的
docker.list_containers，root 下跑同一套固定命令），失败再直接
跑 docker。ops 故意不在 docker 组（docker 组约等于 root），所以
直接跑通常会因权限失败，特权通道才是正常工作的路径；sudoers
不用改，_privileged 入口已经覆盖新 action。
"""
import json
from dataclasses import dataclass

from .. import shell

PS_FORMAT = "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
INSPECT_FORMAT = "{{.Name}} {{.State.Pid}} {{json .NetworkSettings.Ports}}"


@dataclass(frozen=True)
class ContainerState:
    name: str
    image: str
    status: str
    running: bool
    published_ports: tuple = ()
    pid: int | None = None


def parse_published_ports(field):
    """解析 Ports 列：`0.0.0.0:25774->25774/tcp, [::]:25774->25774/tcp`
    返回去重后的宿主机端口（按出现顺序）。空串返回空元组。"""
    ports = []
    for item in (field or "").split(","):
        item = item.strip()
        if "->" not in item:
            continue
        host, _, _ = item.partition("->")
        _, _, port = host.rpartition(":")
        if port.isdigit() and int(port) not in ports:
            ports.append(int(port))
    return tuple(ports)


def parse_ps_line(line):
    """解析一行 `docker ps -a`（Tab 分隔）；格式不对返回 None。"""
    parts = line.rstrip("\n").split("\t")
    if len(parts) < 3 or not parts[0].strip():
        return None
    ports = parse_published_ports(parts[3] if len(parts) > 3 else "")
    return ContainerState(name=parts[0].strip(), image=parts[1].strip(),
                          status=parts[2].strip(),
                          running=parts[2].strip().startswith("Up"),
                          published_ports=ports)


def parse_ps(text):
    return [item for item in (parse_ps_line(line) for line in text.splitlines())
            if item is not None]


def parse_inspect(text):
    """解析 `docker inspect -f` 输出，返回 {容器名: (pid, published_ports)}。

    行格式：`/name pid {"3000/tcp": [{"HostIp": ..., "HostPort": "3000"}]}`。
    pid 为 0（容器未运行）记为 None。解析失败的行跳过——容器可能
    在 ps 和 inspect 两次调用之间停掉，这是正常竞态，不是错误。
    """
    info = {}
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        name = parts[0].lstrip("/")
        try:
            pid = int(parts[1])
        except ValueError:
            continue
        try:
            ports = json.loads(parts[2])
        except (json.JSONDecodeError, ValueError):
            continue
        published = []
        if isinstance(ports, dict):
            for bindings in ports.values():
                if not isinstance(bindings, list):
                    continue
                for binding in bindings:
                    host_port = (binding or {}).get("HostPort", "")
                    if str(host_port).isdigit() and int(host_port) not in published:
                        published.append(int(host_port))
        info[name] = (pid if pid > 0 else None, tuple(published))
    return info


@dataclass
class DockerScan:
    available: bool  # 当前用户能不能访问 Docker
    containers: list
    note: str = ""
    # 不可用时的原因：ok | permission（无 Docker 权限）| missing（命令不可用）。
    # domain 层据此写容器状态文案，不靠解析 note 字符串判断。
    reason: str = "ok"
    # 容器列表是否经特权通道（_privileged helper）拿到：observer 把它
    # 写进快照的 privileged_reads，status 打出来，提权使用情况可查。
    via_privileged: bool = False


def merge_inspect(containers, info):
    """把 inspect 结果并进 ps 列表（纯函数）：有 inspect 行的容器
    取 inspect 的 PID 与 published 端口，没有的保留 ps 的值。
    特权通道与直接跑共用这一处，不各写一套。"""
    merged = []
    for container in containers:
        pid, ports = info.get(container.name, (None, None))
        merged.append(ContainerState(
            name=container.name, image=container.image,
            status=container.status, running=container.running,
            published_ports=ports if ports is not None
            else container.published_ports,
            pid=pid if pid is not None else container.pid))
    return merged


def collect(ctx):
    """拿容器列表。先走特权通道（root 下跑 docker，全量容器信息），
    失败再直接跑 docker（非 root 时通常因权限失败，降级并明说）。
    docker 命令本身不存在时同样降级，不让整个 status 失败。"""
    from ..privileges import request_privileged
    try:
        result = request_privileged(ctx, "docker.list_containers", {})
    except Exception:
        result = None
    if isinstance(result, dict) and result.get("available"):
        containers = [ContainerState(
            name=item["name"], image=item["image"], status=item["status"],
            running=bool(item["running"]),
            published_ports=tuple(item.get("published_ports", ())),
            pid=item.get("pid")) for item in result.get("containers", [])]
        return DockerScan(available=True, containers=containers,
                          via_privileged=True)
    try:
        result = shell.run(["docker", "ps", "-a", "--format", PS_FORMAT])
    except Exception:
        return DockerScan(available=False, containers=[],
                          note="无法运行 docker：容器部分已跳过。",
                          reason="missing")
    if result.returncode != 0:
        return DockerScan(available=False, containers=[],
                          note="当前用户没有 Docker 访问权限，容器部分已跳过。",
                          reason="permission")
    containers = parse_ps(result.stdout)
    if containers:
        try:
            inspect = shell.run(["docker", "inspect", "-f", INSPECT_FORMAT]
                                + [c.name for c in containers])
        except Exception:
            inspect = None
        if inspect is not None and inspect.returncode == 0:
            containers = merge_inspect(
                containers, parse_inspect(inspect.stdout))
    return DockerScan(available=True, containers=containers)
