#!/usr/bin/env python3
# Test-only syscall tracer: runs the given command and makes the first fsync of a
# directory after a rename onto a path ending with SUFFIX fail with EIO, which
# mimics a directory fsync failure right after an atomic publish.
import ctypes, os, signal, sys

suffix = sys.argv[1].encode()
cmd = sys.argv[2:]

libc = ctypes.CDLL("libc.so.6", use_errno=True)
PTRACE_TRACEME, PTRACE_SYSCALL, PTRACE_GETREGS, PTRACE_SETREGS = 0, 24, 12, 13
PTRACE_SETOPTIONS, PTRACE_GETEVENTMSG = 0x4200, 0x4201
OPTS = 0x1 | 0x2 | 0x4 | 0x8 | 0x00100000  # TRACESYSGOOD|TRACEFORK|TRACEVFORK|TRACECLONE|EXITKILL
SYS_rename, SYS_renameat, SYS_renameat2, SYS_fsync = 82, 264, 316, 74

class Regs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs")]

def getregs(pid):
    r = Regs()
    libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(r))
    return r

def setregs(pid, r):
    libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(r))

def readstr(pid, addr):
    out = b""
    with open("/proc/%d/mem" % pid, "rb", 0) as m:
        m.seek(addr)
        while True:
            chunk = m.read(256)
            if not chunk:
                break
            i = chunk.find(b"\0")
            if i >= 0:
                return out + chunk[:i]
            out += chunk
            if len(out) > 4096:
                break
    return out

pid = os.fork()
if pid == 0:
    libc.ptrace(PTRACE_TRACEME, 0, None, None)
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execvp(cmd[0], cmd)
    os._exit(127)

os.waitpid(pid, 0)
libc.ptrace(PTRACE_SETOPTIONS, pid, None, OPTS)
libc.ptrace(PTRACE_SYSCALL, pid, None, None)

in_syscall = {}
fail_exit = set()
pending_rename = {}
armed = False
injected = False
status_main = None

while True:
    try:
        wpid, status = os.waitpid(-1, 0)
    except ChildProcessError:
        break
    if os.WIFEXITED(status) or os.WIFSIGNALED(status):
        if wpid == pid:
            status_main = status
        in_syscall.pop(wpid, None)
        continue
    sig = os.WSTOPSIG(status)
    event = status >> 16
    deliver = 0
    if sig == (signal.SIGTRAP | 0x80) and event == 0:
        r = getregs(wpid)
        nr = r.orig_rax & 0xffffffff
        if not in_syscall.get(wpid, False):
            in_syscall[wpid] = True
            if nr in (SYS_rename, SYS_renameat, SYS_renameat2):
                addr = r.rsi if nr == SYS_rename else r.r10
                try:
                    pending_rename[wpid] = readstr(wpid, addr)
                except Exception:
                    pending_rename[wpid] = b""
            elif nr == SYS_fsync and armed:
                try:
                    st = os.stat("/proc/%d/fd/%d" % (wpid, r.rdi))
                    isdir = (st.st_mode & 0o170000) == 0o040000
                except OSError:
                    isdir = False
                if isdir:
                    armed = False
                    injected = True
                    r.orig_rax = 0xffffffff
                    setregs(wpid, r)
                    fail_exit.add(wpid)
        else:
            in_syscall[wpid] = False
            if wpid in fail_exit:
                fail_exit.discard(wpid)
                r.rax = (-5) & 0xffffffffffffffff
                setregs(wpid, r)
            elif nr in (SYS_rename, SYS_renameat, SYS_renameat2):
                dst = pending_rename.pop(wpid, b"")
                if r.rax == 0 and dst.endswith(suffix):
                    armed = True
    elif sig == signal.SIGTRAP or sig == signal.SIGSTOP or sig == (signal.SIGTRAP | 0x80):
        deliver = 0
    else:
        deliver = sig
    libc.ptrace(PTRACE_SYSCALL, wpid, None, deliver)

sys.stderr.write("tracer: injected=%s\n" % injected)
if status_main is None:
    sys.exit(1)
if os.WIFEXITED(status_main):
    sys.exit(os.WEXITSTATUS(status_main))
sys.exit(128 + os.WTERMSIG(status_main))
