"""清单写锁（L1，Phase 10 R-02，精修行 6）。

问题：save_manifest 是原子写（临时文件 + rename），单次写不会撕裂，
但两个 airctl 进程同时做“读-改-写”时，后写的会覆盖前写的改动而丢数据。
Terraform 靠状态锁解决同一问题，这里用 stdlib 的 fcntl.flock。

选择（已定，不再讨论）：
- 排他锁 + 非阻塞轮询 + 超时：flock(LOCK_EX | LOCK_NB) 循环重试，
  默认 10s 超时后报 ManifestError（“另一进程正在写，请重试”），
  不静默等待、不覆盖。阻塞式 flock 可能被一个死掉但未释放锁的
  进程拖住无限久；纯非阻塞一次失败又太脆弱；轮询 + 超时是折中。
- 锁文件与清单同目录：inventory/installs.json.lock。锁文件里写持有
  者信息（pid、argv、开始时间），方便排查死锁；锁文件本身不删，
  删了会破坏“同名即同锁”的不变式。
- 读不加锁：读路径靠 atomic_write 的 rename 保证永不读到撕裂文件；
  只有“读-改-写”的写路径需要串行化。写函数内部先拿锁、再读、再写，
  锁覆盖整个读-改-写区间。
- 可重入：同一进程内嵌套拿锁是 no-op（线程本地计数器），否则
  flock 在两个不同 fd 上会自锁。跨进程仍由内核 flock 串行化。
- 只锁清单写（installs.json 的 services 段与 ssh 段、observed 快照）。
  事件/审计日志是只追加写，本身无读-改-写，不走这把锁；R-05 合并
  后若审计日志也需要读-改-写，再复用同一把锁，不另起一把。

锁超时与持有者信息见 settings.MANIFEST_LOCK_TIMEOUT_S。
"""
import fcntl
import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .. import settings
from ..domain.errors import ManifestError

_lock_depth = threading.local()


def lock_path_for(ctx):
    """锁文件路径：与清单同目录（inventory/installs.json.lock）。"""
    return Path(ctx.manifest_path).with_suffix(".json.lock")


def _holder_info():
    import sys
    return {
        "pid": os.getpid(),
        "argv": list(sys.argv),
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


@contextmanager
def file_lock(lock_path, timeout=None):
    """对任意文件加排他锁（fcntl.flock + 非阻塞轮询 + 超时）。

    `manifest_lock` 是它在清单上的特化；统一日志（Phase 11 R-05）
    的链式追加复用它——追加要先读链尾定 seq 再写，是读-改-写，
    不加锁时两个进程并发追加会算出同一个 seq、断掉 hash 链。
    同一把锁文件（inventory/installs.json.lock），不另起一把：
    锁文件里仍只写持有者信息（pid/argv/开始时间）。
    同一进程/线程内嵌套调用不重复加锁（计数器），只在最外层释放。

    Phase 12：锁文件的打开模式。`os.open` 的 mode 只在创建时生效，
    还受 umask 影响——R-05 迁移时 root 建的锁文件是 0640，非 root
    用户 O_RDWR 打不开，统一日志的追加（审计拒绝记录、事件）就
    静默丢失（best-effort 的 gap 补记走同一把锁，同样失败）。所以：
    O_RDWR 打不开时退回 O_RDONLY 只做加锁——Linux 上 flock 的排他性
    只认 inode，与打开模式无关，O_RDONLY 的 fd 拿到的 LOCK_EX 照样
    与 O_RDWR 的持有者互斥；打开成功后 fchmod 0660（best-effort），
    让锁文件的模式不再被 umask 偷改成 0640。
    """
    if timeout is None:
        timeout = settings.MANIFEST_LOCK_TIMEOUT_S
    depth = getattr(_lock_depth, "depth", 0)
    if depth > 0:
        _lock_depth.depth = depth + 1
        try:
            yield
        finally:
            _lock_depth.depth = depth
        return
    path = Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o660)
    except PermissionError as exc:
        # Phase 12：锁文件可能由 root 创建（umask 022 → 0640），
        # 非 root 用户 O_RDWR 打不开。退回 O_RDONLY 只做加锁
        # （flock 排他性只认 inode，见上）；文件不存在时 O_RDONLY
        # 报 FileNotFoundError，此时仍抛原始 PermissionError——
        # 目录不可写，锁确实拿不到，不静默放行。
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            raise exc from None
    # 锁文件模式只在创建时由 open 的 mode 决定，还受 umask 影响
    # （root 建的锁文件曾是 0640，堵住了非 root 的追加写）；
    # 拿到 fd 后显式 fchmod 0660，umask 再怎么变也不影响。
    # 非属主时 fchmod 报 EPERM，忽略（只读退路已能加锁）。
    try:
        os.fchmod(fd, 0o660)
    except OSError:
        pass
    try:
        deadline = time.monotonic() + float(timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ManifestError(
                        "另一进程正在写（"
                        f"{timeout:g} 秒内未拿到写锁），请稍后重试；"
                        f"锁文件 {path} 里有持有者信息（pid/命令/开始时间）。"
                    ) from None
                time.sleep(0.05)
        # 持有锁期间写持有者信息（截断重写，不影响锁本身）。
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, (json.dumps(_holder_info(), ensure_ascii=False)
                          + "\n").encode("utf-8"))
        except OSError:
            pass
        _lock_depth.depth = 1
        try:
            yield
        finally:
            _lock_depth.depth = 0
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


@contextmanager
def manifest_lock(ctx, timeout=None):
    """清单写锁：排他、非阻塞轮询、超时报错。

    timeout 秒内拿不到锁 → ManifestError。timeout=None 时取
    settings.MANIFEST_LOCK_TIMEOUT_S（默认 10s）。
    同一进程/线程内嵌套调用不重复加锁（计数器），只在最外层释放。
    """
    with file_lock(lock_path_for(ctx), timeout=timeout):
        yield


def lock_holder(ctx):
    """读锁文件里的持有者信息（排查用）；没有/读不到时返回 None。"""
    try:
        return json.loads(Path(lock_path_for(ctx)).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
