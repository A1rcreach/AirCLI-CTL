"""broker 客户端（L1，供 L3/插件调用的唯一特权入口）。

身份怎么带过 `sudo -u ops` 这一跳：

1. CLI 一启动（仍是原始调用方身份）就 connect 到 broker socket——内核
   把这一刻的 uid 记进连接（SO_PEERCRED）。
2. 重执行 `sudo -C 4 -u ops airctl …` 时把这个已连接 socket 作为 fd 3
   传下去（sudoers 对该入口开 closefrom_override，只允许保留 fd 0-3）。
3. ops 子进程先 PR_SET_DUMPABLE=0（同 uid 进程不能 ptrace/取 fd），再
   收养 fd 3：必须是 AF_UNIX 流 socket、对端地址是 broker socket 路径、
   对端进程 uid 是 0；否则拒绝使用并关闭。
4. 之后所有特权请求都走这条连接；broker 看到的永远是第 1 步的 uid。

进程里没有连接时（ops 自己直接运行、broker 未安装）才自己 connect；
以 root 运行且没有连接时（init/uninstall、sudo airctl 的提权命令）在
进程内直接调用同一个 Broker（同一套 schema/授权/审计）。
"""
import ctypes
import os
import socket
import stat

from ..domain.errors import PermissionBoundaryError
from . import identity, protocol

SOCKET_PATH = "/run/airctl/broker.sock"
INHERITED_FD = 3
_PR_SET_DUMPABLE = 4

_connection = None


class BrokerConnection:
    def __init__(self, sock):
        self.sock = sock
        self._next_id = 1
        self._buffer = b""

    def fileno(self):
        return self.sock.fileno()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def call(self, action, payload):
        request_id = self._next_id
        self._next_id += 1
        self.sock.sendall(protocol.encode({"v": protocol.VERSION, "id": request_id,
                                           "action": action, "payload": payload}))
        while b"\n" not in self._buffer:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise PermissionBoundaryError("broker 连接被关闭。")
            self._buffer += chunk
            if len(self._buffer) > protocol.MAX_FRAME:
                raise PermissionBoundaryError("broker 响应超过上限。")
        line, self._buffer = self._buffer.split(b"\n", 1)
        response = protocol.decode(line)
        if response.get("id") != request_id or response.get("v") != protocol.VERSION:
            raise PermissionBoundaryError("broker 响应与请求不匹配。")
        if response.get("ok") is True:
            return response.get("result")
        protocol.raise_from_error(response.get("error"))


def verify_server(sock, path=SOCKET_PATH, *, server_uid=0):
    """确认 sock 连的是真正的 broker：对端地址 = path，对端 uid = root。"""
    if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
        raise PermissionBoundaryError("broker 连接不是 unix 流 socket。")
    peer = sock.getpeername()
    if isinstance(peer, bytes):
        peer = peer.decode("utf-8", errors="replace")
    if peer != path:
        raise PermissionBoundaryError(f"broker 连接对端不是 {path}（是 {peer!r}）。")
    _pid, uid, _gid = identity.peer_credentials(sock)
    if uid != server_uid:
        raise PermissionBoundaryError(f"broker 对端 uid 是 {uid}，不是 {server_uid}。")


def connect(path=SOCKET_PATH, *, server_uid=0):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(path)
        verify_server(sock, path, server_uid=server_uid)
    except Exception:
        sock.close()
        raise
    return BrokerConnection(sock)


def disable_ptrace():
    """同 uid 的其他进程不得 ptrace 本进程或用 pidfd_getfd 取走 broker fd。"""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
    except OSError:
        pass


def adopt_inherited(fd=INHERITED_FD, path=SOCKET_PATH, *, server_uid=0):
    """收养父进程传下来的已认证连接；fd 不存在返回 None，可疑则拒绝。"""
    try:
        info = os.fstat(fd)
    except OSError:
        return None
    if not stat.S_ISSOCK(info.st_mode):
        return None
    sock = socket.socket(fileno=fd)
    try:
        verify_server(sock, path, server_uid=server_uid)
    except Exception:
        sock.close()
        raise
    os.set_inheritable(sock.fileno(), False)
    return BrokerConnection(sock)


def install_connection(connection):
    global _connection
    if _connection is not None and _connection is not connection:
        _connection.close()
    _connection = connection


def current_connection():
    return _connection


def establish(path=SOCKET_PATH, *, adopt=False):
    """CLI 入口用。adopt=True（已是 ops 子进程）时先收养 fd 3；收养失败
    （不是 broker、对端不是 root）就关掉它，自己以当前身份连接——
    伪造的 fd 只会让请求以 ops 身份发出，得不到任何额外权限。
    broker 不可用时返回 None。"""
    if _connection is not None:
        return _connection
    connection = None
    if adopt:
        try:
            connection = adopt_inherited(path=path)
        except (PermissionBoundaryError, OSError):
            connection = None
    if connection is None:
        try:
            connection = connect(path)
        except (FileNotFoundError, ConnectionRefusedError, PermissionError):
            return None
    install_connection(connection)
    return connection


def handoff_fd(connection):
    """把连接 dup 到 fd 3（可继承），供 `sudo -C 4` 子进程使用。"""
    os.dup2(connection.fileno(), INHERITED_FD, inheritable=True)
    return INHERITED_FD


def request(ctx, action, payload):
    """唯一的特权请求入口。"""
    payload = dict(payload or {})
    if _connection is not None:
        return _connection.call(action, payload)
    if os.geteuid() == 0:
        from .server import Broker
        from .state import store_for
        return Broker(ctx, store_for(ctx)).handle(
            identity.caller_for_current_process(), action, payload)
    raise PermissionBoundaryError(
        "特权 broker 不可用（/run/airctl/broker.sock 未连接）；"
        "请确认已用 sudo airctl init 安装并启动 airctl-broker.socket。")
