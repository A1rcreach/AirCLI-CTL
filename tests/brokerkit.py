"""测试工具：把 broker_client.request 接到进程内真实的 Broker 上。

走的是生产同一条路径：schema → 授权（按 Caller 角色）→ handler → 审计，
结果和错误都经线协议编解码一遍（与 socket 上看到的一致）。状态目录
在临时目录里，属主是当前测试进程（生产是 root）。

不模拟的东西要由各测试自己 patch：shell.run（systemctl/useradd…）、
os.fchown 到 root、/etc 下的路径（settings.SYSTEMD_UNIT_DIR 等）。
"""
import contextlib
import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airctl_pkg.broker import client as broker_client  # noqa: E402
from airctl_pkg.broker import protocol  # noqa: E402
from airctl_pkg.broker.identity import Caller  # noqa: E402
from airctl_pkg.broker.server import Broker  # noqa: E402
from airctl_pkg.broker.state import StateStore  # noqa: E402


def caller(user="alice", uid=1001, groups=(), gid=None, pid=4242):
    return Caller(uid=uid, gid=uid if gid is None else gid, pid=pid,
                  user=user, groups=frozenset(groups))


ROOT = caller("root", 0, ("root",))
ADMIN = caller("admin1", 1500, ("admin1", "sudo"))
OPS = caller("ops", 999, ("ops",))
ALICE = caller("alice", 1001, ("alice",))
BOB = caller("bob", 1002, ("bob",))


def make_state(base=None):
    base = Path(base or tempfile.mkdtemp(prefix="airctl-state-"))
    base.mkdir(parents=True, exist_ok=True)
    return StateStore.create(base / "state", owner_uid=os.geteuid())


class InProcessBroker:
    def __init__(self, ctx, *, caller=ROOT, state=None):
        self.ctx = ctx
        self.state = state or make_state()
        self.broker = Broker(ctx, self.state)
        self.caller = caller
        self.calls = []

    def handle(self, action, payload, *, caller=None):
        who = caller or self.caller
        self.calls.append((who.user, action, dict(payload or {})))
        try:
            result = self.broker.handle(who, action, dict(payload or {}))
        except Exception as exc:  # 经线协议还原，和 socket 上一致
            protocol.raise_from_error(protocol.error_response(1, exc)["error"])
        return protocol.decode(protocol.encode(
            protocol.ok_response(1, result))[:-1])["result"]

    def request(self, ctx, action, payload):
        return self.handle(action, payload)

    def actions(self):
        return [a for _u, a, _p in self.calls]

    @contextlib.contextmanager
    def as_caller(self, who):
        old, self.caller = self.caller, who
        try:
            yield self
        finally:
            self.caller = old

    def patch(self):
        return mock.patch.object(broker_client, "request", self.request)


@contextlib.contextmanager
def routed(ctx, *, caller=ROOT, state=None):
    fake = InProcessBroker(ctx, caller=caller, state=state)
    with fake.patch():
        yield fake


class RecordingBroker:
    """只记录请求、按 action 返回预设结果的替身（L3 单元测试用）。"""

    def __init__(self, responses=None):
        self.responses = dict(responses or {})
        self.calls = []

    def request(self, ctx, action, payload):
        self.calls.append((action, dict(payload or {})))
        value = self.responses.get(action, {})
        if isinstance(value, BaseException):
            raise value
        return value(dict(payload or {})) if callable(value) else value

    def actions(self):
        return [a for a, _p in self.calls]

    def patch(self):
        return mock.patch.object(broker_client, "request", self.request)


@contextlib.contextmanager
def recorded_chown():
    """非 root 测试进程不能 fchown 给 root/ops：记录调用、不真改属主。"""
    calls = []

    def fake_fchown(fd, uid, gid):
        calls.append((uid, gid))

    with mock.patch.object(os, "fchown", side_effect=fake_fchown):
        yield calls


@contextlib.contextmanager
def ops_is_me(name="ops"):
    """沙箱里没有 ops 账户：把 ops 用户/组解析成当前进程的 uid/gid，
    其它名字照常查系统账户库。"""
    import grp
    import pwd
    real_pw, real_gr = pwd.getpwnam, grp.getgrnam
    me = pwd.getpwuid(os.geteuid())
    fake_user = pwd.struct_passwd((name, "x", me.pw_uid, os.getegid(), "",
                                   me.pw_dir, "/bin/sh"))
    fake_group = grp.struct_group((name, "x", os.getegid(), []))

    def getpwnam(user):
        return fake_user if user == name else real_pw(user)

    def getgrnam(group):
        return fake_group if group == name else real_gr(group)

    with mock.patch.object(pwd, "getpwnam", side_effect=getpwnam), \
            mock.patch.object(grp, "getgrnam", side_effect=getgrnam):
        yield fake_user


@contextlib.contextmanager
def trust_my_files():
    """测试里的“系统目录”是临时目录、属主是测试进程：把当前 euid 当作
    root 通过 assert_trusted（模式位检查照旧）。"""
    import stat as stat_mod
    from airctl_pkg.broker import safefs
    from airctl_pkg.domain.errors import UnsafePathError
    me = os.geteuid()

    def assert_trusted(info, what, *, allow_group_write=False):
        mask = 0o002 if allow_group_write else 0o022
        if info.st_uid not in (0, me) or info.st_mode & mask:
            raise UnsafePathError(
                f"{what} 不是 root 独占可写（uid={info.st_uid}, "
                f"mode={stat_mod.S_IMODE(info.st_mode):o}）")

    with mock.patch.object(safefs, "assert_trusted", side_effect=assert_trusted):
        yield
