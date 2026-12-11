"""调用方身份（broker 内部，L1）。

唯一的身份来源是内核：unix socket 的 SO_PEERCRED（connect() 那一刻
对端进程的 pid/uid/gid，由内核填写，用户态无法伪造）。环境变量
（SUDO_USER/SUDO_UID）、命令行参数、payload 里的任何名字都不参与
身份判断。

组成员关系按 uid 对应的账户从系统账户库（getgrouplist）现查，不用
进程自带的附加组——管理员被移出 sudo 组后立即失去 admin，不需要
重新登录。
"""
import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass, field

from ..domain.errors import PermissionBoundaryError


@dataclass(frozen=True)
class Caller:
    """经内核认证的调用方。user 为空表示 uid 没有账户（只能是 anyone）。"""
    uid: int
    gid: int
    pid: int
    user: str
    groups: frozenset = field(default_factory=frozenset)

    def as_dict(self):
        return {"uid": self.uid, "gid": self.gid, "pid": self.pid,
                "user": self.user, "groups": sorted(self.groups)}


def peer_credentials(sock):
    """(pid, uid, gid)；不是 AF_UNIX 流 socket 时拒绝。"""
    if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
        raise PermissionBoundaryError("broker 只接受 unix 流 socket 连接。")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                          struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    if uid < 0 or pid <= 0:
        raise PermissionBoundaryError("无法取得对端凭据。")
    return pid, uid, gid


def resolve_caller(pid, uid, gid):
    """把内核给的 uid 解析成账户名与组名集合（现查账户库）。"""
    try:
        account = pwd.getpwuid(uid)
    except KeyError:
        return Caller(uid=uid, gid=gid, pid=pid, user="", groups=frozenset())
    names = set()
    try:
        gids = os.getgrouplist(account.pw_name, account.pw_gid)
    except OSError:
        gids = [account.pw_gid]
    for group_id in gids:
        try:
            names.add(grp.getgrgid(group_id).gr_name)
        except KeyError:
            continue
    return Caller(uid=uid, gid=gid, pid=pid, user=account.pw_name,
                  groups=frozenset(names))


def caller_from_socket(sock):
    return resolve_caller(*peer_credentials(sock))


def caller_for_current_process():
    """本进程自身（只用于 root 进程在进程内直接调 broker 的场景）。"""
    return resolve_caller(os.getpid(), os.geteuid(), os.getegid())
