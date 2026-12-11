"""在降权子进程里执行函数（broker 内部，L1）。

写/读用户家目录时，broker 不以 root 身份碰那些路径：fork 一个子进程，
setgroups/setresgid/setresuid 降成目标用户，再在子进程里做文件操作。
用户在自己家里放的任何符号链接、硬链接、换目录把戏，最多只能让
操作落到“该用户本来就能写”的地方——不可能借 root 写到别处。

结果经管道以 JSON 回传；异常按 domain.errors 的类名还原。
"""
import json
import os
import pwd

from ..domain.errors import AirctlError, PermissionBoundaryError
from . import protocol


def _sanitize_fds(keep):
    """子进程只留结果管道：stdin 换成 /dev/null，其余 fd（客户端连接、
    状态目录等）全部关掉——降权后的子进程及其 exec 的程序（ssh-keygen）
    拿不到 broker 的任何句柄。stdout/stderr 保留（journal）。"""
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.closerange(3, keep)
    os.closerange(keep + 1, _max_fd())


def _max_fd():
    try:
        return os.sysconf("SC_OPEN_MAX")
    except (ValueError, OSError):
        return 65536


def run_as_user(user, fn, *args):
    """以 user（账户名）的 uid/gid/附加组执行 fn(*args)，返回其结果。

    fn 必须返回可 JSON 序列化的值。非 root 进程只能“降”到自己
    （测试与本机集成用），否则拒绝。
    """
    account = pwd.getpwnam(user)
    uid, gid = account.pw_uid, account.pw_gid
    if os.geteuid() != 0 and uid != os.geteuid():
        raise PermissionBoundaryError("非 root 进程不能切换到其他用户。")
    groups = os.getgrouplist(account.pw_name, gid)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - 子进程，覆盖率工具看不到
        status = 0
        try:
            os.close(read_fd)
            _sanitize_fds(write_fd)
            if os.geteuid() == 0:
                os.setgroups(groups)
                os.setresgid(gid, gid, gid)
                os.setresuid(uid, uid, uid)
            if os.geteuid() != uid or os.getuid() != uid:
                raise PermissionBoundaryError("降权失败。")
            os.umask(0o077)
            try:
                payload = {"ok": True, "result": fn(*args)}
            except Exception as exc:  # noqa: BLE001
                payload = {"ok": False, "error": protocol.error_response(0, exc)["error"]}
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            view = memoryview(data)
            while view:
                view = view[os.write(write_fd, view):]
        except BaseException:  # noqa: BLE001
            status = 1
        finally:
            os._exit(status)
    os.close(write_fd)
    chunks = []
    try:
        while True:
            chunk = os.read(read_fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(read_fd)
        _, status = os.waitpid(pid, 0)
    if not chunks:
        raise PermissionBoundaryError(f"降权子进程失败（{user}，状态 {status}）。")
    payload = json.loads(b"".join(chunks).decode("utf-8"))
    if payload.get("ok"):
        return payload.get("result")
    protocol.raise_from_error(payload.get("error"))
    raise AirctlError("unreachable")  # pragma: no cover
