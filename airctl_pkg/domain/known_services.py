"""已知系统服务表：纯数据，domain 层共用。

监听端口归属时，先对清单（期望状态），再对这张表（系统自带服务）。
匹配必须 (进程名, 端口) 同时对上：只按端口会把未知进程占了系统
端口的情况漏掉；只按进程名会把系统进程跑在别的端口上错认成系统服务。
"""
KNOWN_SYSTEM_SERVICES = (
    ("sshd", 22, "系统 SSH 服务"),
    ("systemd-resolve", 53, "系统 DNS 解析"),
    ("rpcbind", 111, "系统 RPC 服务"),
    ("containerd", 33021, "容器运行时"),
)


def known_system_service(process, port):
    """(进程名, 端口) 对上已知系统服务时返回说明，否则 None。

    process 为 None（ss 未以 root 运行、看不到进程信息）时不认领，
    不能凭端口 alone 猜。
    """
    if process is None:
        return None
    for name, known_port, description in KNOWN_SYSTEM_SERVICES:
        if process == name and port == known_port:
            return description
    return None
