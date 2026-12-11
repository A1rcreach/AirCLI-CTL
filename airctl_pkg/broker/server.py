"""broker 服务端：认证 → schema → 授权 → 审计 → 分发。

生产入口 `airctl _broker`：由 systemd socket 激活（airctl-broker.socket，
Accept=yes），每个连接一个 root 进程，连接 socket 在 fd 0。进程启动后
先关掉 core dump / ptrace（PR_SET_DUMPABLE=0），再从 SO_PEERCRED 取
调用方身份；一个连接内可以顺序处理多个请求（同一身份）。
"""
import ctypes
import os
import socket

from .. import settings
from ..domain.errors import AirctlError, PermissionBoundaryError
from . import audit, identity, policy, protocol, schema
from .actions import HANDLERS
from .actions._common import Call
from .state import StateStore, store_for

_PR_SET_DUMPABLE = 4
IDLE_TIMEOUT_S = 900
MAX_REQUESTS_PER_CONNECTION = 10000


def _check_tables():
    names = set(HANDLERS)
    if names != set(schema.SCHEMAS) or names != set(policy.RULES):
        raise RuntimeError(
            "broker action 表不一致："
            f"handlers^schemas={sorted(names ^ set(schema.SCHEMAS))} "
            f"handlers^rules={sorted(names ^ set(policy.RULES))}")


_check_tables()


class Broker:
    def __init__(self, ctx, state):
        if not isinstance(state, StateStore):
            raise TypeError("state 必须是 StateStore")
        self.ctx = ctx
        self.state = state

    def policy_config(self):
        return policy.PolicyConfig.from_dict(self.state.policy_data())

    def handle(self, caller, action, payload):
        """处理一个请求；返回结果或抛 AirctlError。每个请求都进审计。"""
        digest = audit.request_digest(action, payload)
        decision = policy.Decision(False, policy.ANYONE, "未通过 schema 校验")
        try:
            clean = schema.validate(action, payload)
            config = self.policy_config()
            decision = policy.authorize(caller, action, clean, config)
            if not decision.allowed:
                raise PermissionBoundaryError(f"broker 拒绝 {action}：{decision.reason}")
            call = Call(ctx=self.ctx, caller=caller,
                        roles=policy.roles_for(caller, config),
                        payload=clean, state=self.state)
            result = HANDLERS[action](call)
        except AirctlError as exc:
            self._audit(caller, action, digest, decision, "error", exc.code)
            raise
        except Exception:
            self._audit(caller, action, digest, decision, "error", "AIR-PRIV-001")
            raise
        self._audit(caller, action, digest, decision, "ok")
        return result

    def _audit(self, caller, action, digest, decision, outcome, code=""):
        audit.append(self.state, caller=caller, action=action, digest=digest,
                     decision=decision, outcome=outcome, error_code=code)


def _read_frames(sock):
    buffer = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            yield line
        if len(buffer) > protocol.MAX_FRAME:
            raise PermissionBoundaryError("broker 帧超过上限。")


def serve_connection(broker, sock):
    """处理一个连接直到对端关闭。身份在连接建立时取一次。"""
    caller = identity.caller_from_socket(sock)
    sock.settimeout(IDLE_TIMEOUT_S)
    handled = 0
    try:
        for line in _read_frames(sock):
            handled += 1
            if handled > MAX_REQUESTS_PER_CONNECTION:
                break
            request_id = 0
            try:
                request_id, action, payload = protocol.parse_request(
                    protocol.decode(line))
                response = protocol.ok_response(
                    request_id, broker.handle(caller, action, payload))
            except Exception as exc:  # noqa: BLE001 - 一律回错误帧
                response = protocol.error_response(request_id, exc)
            sock.sendall(protocol.encode(response))
    except (socket.timeout, ConnectionError):
        return


def harden_process():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise PermissionBoundaryError("无法设置 PR_SET_DUMPABLE=0。")
    os.umask(0o077)


def serve_socket_activated(ctx):
    """`airctl _broker`：systemd Accept=yes 把已连接 socket 放在 fd 0。"""
    if os.geteuid() != 0:
        raise PermissionBoundaryError("broker 必须以 root 运行（由 systemd 拉起）。")
    harden_process()
    sock = socket.socket(fileno=os.dup(0))
    null = os.open(os.devnull, os.O_RDONLY)  # fd 0 不再是连接：子进程拿不到它
    os.dup2(null, 0)
    os.close(null)
    try:
        # 入口与状态目录必须不可被非 root 替换，否则拒绝服务（失败即关闭）。
        from .deploy import assert_control_plane_sealed
        from .state import state_path
        assert_control_plane_sealed(settings.CONTROL_ENTRY, state_path(ctx))
    except Exception:
        sock.close()
        raise
    try:
        serve_connection(Broker(ctx, store_for(ctx)), sock)
    finally:
        sock.close()
