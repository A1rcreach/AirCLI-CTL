"""认证前置检查（L3，Phase 7）：安装前运行的 auth_check argv。

唯一实现（设计 §9.7 第 4 条）：ServiceManager.install 与
registration.apply 都调这里，不各写一套。检查本身是只读的（跑一次
外部命令看退出码与输出），执行走 L1 的 shell adapter；本层不直接
跑子进程以外的操作系统调用。

规则（设计 §4.4a）：auth_check 为空表示不依赖外部认证，直接通过；
非空时运行该 argv：退出码非 0，或输出含 "Not logged in"，都算未通过——
Cursor 的 `status` 未登录时退出码仍是 0，只看退出码会放过它，所以
必须同时看输出。
"""
from ..domain.errors import ServiceManagerError
from ..platform import shell


def check_service_auth(auth_check, service_name):
    """跑一次 auth_check；未通过时报 ServiceManagerError。"""
    check = list(auth_check or [])
    if not check:
        return
    result = shell.run(check, check=False, timeout=30)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        raise ServiceManagerError(
            f"服务 {service_name} 的认证检查未通过"
            f"（{check[0]} 退出码 {result.returncode}）："
            "先完成登录/配置认证，再安装 unit。")
    if "not logged in" in output.lower():
        raise ServiceManagerError(
            f"服务 {service_name} 的认证检查未通过"
            f"（{check[0]} 报告 Not logged in）："
            "先完成登录/配置认证，再安装 unit。")
