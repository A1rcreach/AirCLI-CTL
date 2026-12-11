"""apt.* / net.* / docker.* ：软件包安装与只读观测。"""
from ...platform import shell


def apt_install(call):
    package = call.payload["package"]
    result = shell.run(["apt-get", "install", "-y", package], check=True,
                       timeout=1800)
    return {"package": package, "stdout": result.stdout[-4000:]}


def net_listen(call):
    from ...platform.probes import net_probe
    result = shell.run(["ss", "-tlnp"], check=True)
    listeners = net_probe.parse_ss_listening(result.stdout)
    return {"listeners": [{"port": i.port, "address": i.address,
                           "process": i.process, "pid": i.pid}
                          for i in listeners],
            "complete": all(i.pid is not None for i in listeners)}


def docker_list_containers(call):
    from ...platform.probes import docker_probe
    unavailable = {"available": False, "reason": "docker_unavailable",
                   "containers": []}
    try:
        result = shell.run(["docker", "ps", "-a", "--format", docker_probe.PS_FORMAT])
    except Exception:  # noqa: BLE001
        return unavailable
    if result.returncode != 0:
        return unavailable
    containers = docker_probe.parse_ps(result.stdout)
    if containers:
        try:
            inspect = shell.run(["docker", "inspect", "-f",
                                 docker_probe.INSPECT_FORMAT]
                                + [c.name for c in containers])
        except Exception:  # noqa: BLE001
            inspect = None
        if inspect is not None and inspect.returncode == 0:
            containers = docker_probe.merge_inspect(
                containers, docker_probe.parse_inspect(inspect.stdout))
    return {"available": True, "reason": "ok",
            "containers": [{"name": c.name, "image": c.image,
                            "status": c.status, "running": c.running,
                            "published_ports": list(c.published_ports),
                            "pid": c.pid} for c in containers]}


def docker_inspect_container(call):
    from ...platform.probes import docker_probe
    name = call.payload["name"]
    try:
        result = shell.run(["docker", "inspect", "-f",
                            docker_probe.INSPECT_FORMAT, name])
    except Exception:  # noqa: BLE001
        return {"found": False}
    if result.returncode != 0:
        return {"found": False}
    info = docker_probe.parse_inspect(result.stdout)
    if not info:
        return {"found": False}
    found_name, (pid, ports) = next(iter(info.items()))
    return {"found": True, "name": found_name, "pid": pid,
            "published_ports": list(ports)}
