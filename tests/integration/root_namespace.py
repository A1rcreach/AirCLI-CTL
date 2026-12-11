"""以 root 在私有挂载命名空间里做的真实集成测试（不改宿主的 /etc）。

运行：tests/integration/run_root_namespace.sh（需要免密 sudo 与 unshare）。

命名空间里：
- /etc/passwd、group、shadow、gshadow 换成临时副本（加 ops/alice/bob/
  adm1 四个账户，adm1 在 sudo 组）；/etc/sudoers.d 换成只含
  render_sudoers() 生成的 airctl 规则的 tmpfs；
- /home、/aircreach、/run 各挂一个 tmpfs；/aircreach 按 init 的布局放
  控制面副本（root:ops，目录 2755、文件 0644、入口 0755，.system 2751，根目录 3771 带 sticky）；
- /proc/sys/kernel 盖一层 tmpfs，只放 yama/ptrace_scope（本机内核没有
  yama，用它模拟 Ubuntu 默认的 1）；
- 一个 root 进程在 /run/airctl/broker.sock（0666）上 accept，每个连接
  按 systemd Accept=yes 的约定 exec `python3 -I -B <entry> _broker`，
  连接在 fd 0。

覆盖：真实 sudo -C 4 + closefrom_override 交接 fd 3、跨 uid 的
SO_PEERCRED、broker 的真实 root 进程、privdrop 到其他用户、真实
fchown 给 root:ops、封死控制面检查、sticky 根目录。
不覆盖：systemd/systemctl（容器里没有 systemd）、useradd/usermod
（/etc 是绑定挂载的文件，不能被 rename 替换）、真实 yama 行为。
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ROOT = Path("/aircreach")
CONTROL = ROOT / ".system" / "airctl"
ENTRY = CONTROL / "airctl"
SOCK = "/run/airctl/broker.sock"
PY = "/usr/bin/python3"
USERS = {"ops": 61000, "alice": 61001, "bob": 61002, "adm1": 61003}
KEY1 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIJsyUu5Olo3KGF95mqVM4l+dKl"
        "BAqlVw3SS8nTGdKL abuse-k1")
FP1 = "SHA256:2/w/QUPkW6dh4qT9FWUv2Ld3iKh6kRaRRAWiWqI5O0k"
BACKUP = "2026-12-11-000000-ssh-keys-nstest"
RESULTS = []


def settings_root_mode():
    from airctl_pkg import settings
    return settings.ROOT_DIR_MODE


def sh(*argv, check=True, **kw):
    out = subprocess.run(list(argv), capture_output=True, text=True, **kw)
    if check and out.returncode:
        raise RuntimeError(f"{argv}: {out.returncode} {out.stdout} {out.stderr}")
    return out


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail and not ok else ""))


# -- 命名空间布置 --------------------------------------------------------------

def setup(tmp):
    etc = tmp / "etc"
    etc.mkdir()
    for name in ("passwd", "group", "shadow", "gshadow"):
        shutil.copy2(f"/etc/{name}", etc / name)
    with open(etc / "passwd", "a") as f:
        for user, uid in USERS.items():
            f.write(f"{user}:x:{uid}:{uid}::/home/{user}:/bin/bash\n")
    lines = (etc / "group").read_text().splitlines()
    out = []
    for line in lines:
        if line.startswith("sudo:"):
            parts = line.split(":")
            members = [m for m in parts[3].split(",") if m] + ["adm1"]
            parts[3] = ",".join(members)
            line = ":".join(parts)
        out.append(line)
    for user, uid in USERS.items():
        out.append(f"{user}:x:{uid}:")
    (etc / "group").write_text("\n".join(out) + "\n")
    with open(etc / "shadow", "a") as f:
        for user in USERS:
            f.write(f"{user}:!:20000:0:99999:7:::\n")
    with open(etc / "gshadow", "a") as f:
        for user in USERS:
            f.write(f"{user}:!::\n")
    for name in ("passwd", "group", "shadow", "gshadow"):
        sh("mount", "--bind", str(etc / name), f"/etc/{name}")

    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/home")
    for user, uid in USERS.items():
        home = Path("/home") / user
        home.mkdir(mode=0o750)
        os.chown(home, uid, uid)

    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/run")
    os.makedirs("/run/airctl", mode=0o755)

    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/proc/sys/kernel")
    os.makedirs("/proc/sys/kernel/yama")
    Path("/proc/sys/kernel/yama/ptrace_scope").write_text("1\n")

    sys.path.insert(0, str(REPO))
    from airctl_pkg import settings
    from airctl_pkg.broker import deploy
    from airctl_pkg.broker.state import StateStore

    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/etc/sudoers.d")
    rule = Path("/etc/sudoers.d/airctl")
    rule.write_text(deploy.render_sudoers("ops", str(ENTRY)))
    os.chmod(rule, 0o440)
    check("visudo 接受生成的 sudoers", sh("visudo", "-c", check=False).returncode == 0)

    ops_gid = USERS["ops"]
    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", str(ROOT))
    os.chown(ROOT, 0, ops_gid)
    os.chmod(ROOT, settings.ROOT_DIR_MODE)
    for rel, owner, mode in ((".system", 0, settings.SYSTEM_ROOT_DIR_MODE), ("inventory", 0, 0o2770),
                             ("server", 0, 0o2770), ("container", 0, 0o2770),
                             ("workspace", 0, 0o2770),
                             ("agents", USERS["ops"], 0o755)):
        path = ROOT / rel
        path.mkdir()
        os.chown(path, owner, ops_gid)
        os.chmod(path, mode)
    shutil.copytree(REPO / "airctl_pkg", CONTROL / "airctl_pkg",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(REPO / "airctl", ENTRY)
    for dirpath, dirnames, filenames in os.walk(CONTROL):
        os.chown(dirpath, 0, ops_gid)
        os.chmod(dirpath, settings.CONTROL_DIR_MODE)
        for name in filenames:
            p = os.path.join(dirpath, name)
            os.chown(p, 0, ops_gid)
            os.chmod(p, settings.CONTROL_FILE_MODE)
    os.chmod(ENTRY, settings.CONTROL_ENTRY_MODE)
    StateStore.create(ROOT / ".system" / "state", owner_uid=0)


# -- 模拟 systemd 的 socket 激活（Accept=yes） ---------------------------------

def start_broker(log):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(SOCK)
    os.chmod(SOCK, 0o666)
    listener.listen(16)
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "LANG": "C.UTF-8"}

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            subprocess.Popen([PY, "-I", "-B", str(ENTRY), "_broker"],
                             stdin=conn.fileno(), stdout=log, stderr=log,
                             env=env, close_fds=True, cwd="/")
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener


# -- 以某个用户身份运行 ----------------------------------------------------------

CLIENT = r'''
import json, os, socket, sys
sys.path.insert(0, "/aircreach/.system/airctl")
from airctl_pkg.broker import client
mode, action, payload = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
try:
    if mode == "forge":
        a, b = socket.socketpair()
        os.dup2(a.fileno(), 3)
        conn = client.establish(adopt=True)
    else:
        conn = client.connect()
    print(json.dumps({"ok": conn.call(action, payload)}))
except Exception as exc:
    print(json.dumps({"error": type(exc).__name__, "msg": str(exc)[:300]}))
'''


def as_user(user, argv):
    return sh("sudo", "-n", "-u", user, "--", *argv, check=False, cwd="/")


def call(user, action, payload=None, mode="direct"):
    out = as_user(user, [PY, "-I", "/tmp/airctl-ns-client.py", mode, action,
                         json.dumps(payload or {})])
    try:
        return json.loads(out.stdout.strip().splitlines()[-1])
    except Exception:
        return {"error": "nooutput", "msg": out.stderr[-300:]}


def cli(user, *args):
    return as_user(user, [str(ENTRY), *args])


def keys_payload(user):
    return {"user": user, "keys": [KEY1], "add": [FP1], "remove": [],
            "backup_name": BACKUP}


# -- 场景 ------------------------------------------------------------------------

def scenarios():
    # 身份：CLI 经 sudo -C 4 -u ops 重执行，broker 仍认原始调用方。
    out = cli("alice", "broker", "whoami")
    who = json.loads(out.stdout) if out.returncode == 0 else {}
    check("alice 的 CLI（经 ops 子进程）在 broker 眼里仍是 alice",
          who.get("caller", {}).get("user") == "alice" and who.get("roles") == ["anyone"],
          out.stdout + out.stderr)
    out = cli("adm1", "broker", "whoami")
    who = json.loads(out.stdout) if out.returncode == 0 else {}
    check("sudo 组成员 adm1 是 admin", "admin" in who.get("roles", []), out.stdout + out.stderr)
    out = cli("ops", "broker", "whoami")
    who = json.loads(out.stdout) if out.returncode == 0 else {}
    check("ops 直接运行只是 anyone", who.get("caller", {}).get("user") == "ops"
          and who.get("roles") == ["anyone"], out.stdout + out.stderr)

    # yama 不保护时不交出连接（失败即关闭）
    Path("/proc/sys/kernel/yama/ptrace_scope").write_text("0\n")
    out = cli("alice", "broker", "whoami")
    who = json.loads(out.stdout) if out.returncode == 0 else {}
    check("ptrace_scope=0 时不交接 fd，请求按 ops 授权",
          who.get("caller", {}).get("user") == "ops", out.stdout + out.stderr)
    Path("/proc/sys/kernel/yama/ptrace_scope").write_text("1\n")

    # sudo 规则：只有到 ops 的规则
    out = as_user("alice", ["sudo", "-n", "-u", "root", "true"])
    check("alice 不能 sudo 到 root", out.returncode != 0)
    out = as_user("alice", ["sudo", "-n", "-l"])
    check("alice 的 sudo -l 只有 (ops)", "(ops)" in out.stdout and "(root)" not in out.stdout
          and "(ALL" not in out.stdout, out.stdout)

    # C1：管理动作
    r = call("alice", "user.grant_sudo", {"name": "bob"})
    check("C1 alice 授 sudo 被拒", r.get("error") == "PermissionBoundaryError", str(r))
    r = call("ops", "ssh.authorized_keys", keys_payload("root"))
    check("C1 ops 写 root 密钥被拒", r.get("error") == "PermissionBoundaryError", str(r))
    r = call("alice", "ssh.authorized_keys", {**keys_payload("alice"), "confirm_root": True})
    check("C1 confirm_root 字段是 schema 错误", r.get("error") == "ValidationError", str(r))
    r = call("ops", "user.grant_sudo", {"name": "bob"}, mode="forge")
    check("伪造的 fd 3 被拒，回退成 ops 自己的身份", r.get("error") == "PermissionBoundaryError", str(r))
    r = call("ops", "broker.whoami", {}, mode="forge")
    check("伪造 fd 后 whoami = ops", r.get("ok", {}).get("caller", {}).get("user") == "ops", str(r))

    # C4 / privdrop：写自己的密钥（真实降权到 alice）
    r = call("alice", "ssh.authorized_keys", keys_payload("alice"))
    key = Path("/home/alice/.ssh/authorized_keys")
    st = key.stat() if key.exists() else None
    check("alice 写自己的密钥：经 privdrop 以 alice 身份落盘 0600",
          r.get("ok") and st and st.st_uid == USERS["alice"] and (st.st_mode & 0o777) == 0o600,
          str(r))
    r = call("alice", "ssh.authorized_keys", keys_payload("bob"))
    check("alice 写 bob 的密钥被拒", r.get("error") == "PermissionBoundaryError", str(r))
    before = sorted(os.listdir("/etc/sudoers.d")), oct(os.stat("/etc/sudoers.d").st_mode)
    os.symlink("/etc/sudoers.d", "/home/bob/.ssh")
    os.lchown("/home/bob/.ssh", USERS["bob"], USERS["bob"])
    r = call("bob", "ssh.authorized_keys", keys_payload("bob"))
    after = sorted(os.listdir("/etc/sudoers.d")), oct(os.stat("/etc/sudoers.d").st_mode)
    check("C4 bob 的 ~/.ssh → /etc/sudoers.d：拒绝且目标不变",
          r.get("error") in ("UnsafePathError", "PermissionBoundaryError") and before == after,
          f"{r} {before} {after}")

    # M1 / 真实 fchown
    r = call("alice", "fs.ensure_dirs", {"paths": ["server/demo/state"]})
    demo = ROOT / "server" / "demo"
    st = os.stat(demo) if demo.exists() else os.stat("/")
    check("fs.ensure_dirs：真实 root:ops 2770",
          r.get("ok") and st.st_uid == 0 and st.st_gid == USERS["ops"]
          and (st.st_mode & 0o7777) == 0o2770, str(r))
    r = call("alice", "fs.ensure_dirs", {"paths": [".system/evil"]})
    check(".system 子树仅管理员", r.get("error") == "PermissionBoundaryError", str(r))

    # H1：批准只能由管理员写
    spec = {"name": "demo", "target": "/aircreach/server/demo", "user": "bob",
            "group": "bob", "exec_start": ["/aircreach/server/demo/run"]}
    r = call("alice", "policy.approve_run_as", {"service": "demo", "reason": "x", "spec": spec})
    check("H1 非管理员不能批准运行身份", r.get("error") == "PermissionBoundaryError", str(r))
    r = call("adm1", "policy.approve_run_as",
             {"service": "demo", "reason": "x", "spec": {**spec, "user": "adm1", "group": "adm1"}})
    check("H1 管理组成员不能被批准为运行身份", r.get("error") == "UnsafePathError", str(r))

    # H3
    r = call("adm1", "group.add_member", {"group": "disk", "user": "bob"})
    check("H3 管理员也不能往 disk 组加人", r.get("error") == "PermissionBoundaryError", str(r))

    # 审计
    r = call("adm1", "broker.audit_verify")
    check("审计链完整且记录了以上请求", r.get("ok", {}).get("intact") is True
          and r["ok"]["records"] >= 10, str(r))
    r = call("alice", "broker.audit_verify")
    check("审计校验仅管理员", r.get("error") == "PermissionBoundaryError", str(r))
    st = os.stat(ROOT / ".system" / "state")
    check("状态目录 root 0700", st.st_uid == 0 and (st.st_mode & 0o777) == 0o700)

    # C6：sticky 根目录 + broker 启动自检
    out = as_user("ops", [PY, "-c", "import os; os.rename('/aircreach/.system','/aircreach/.x')"])
    check("C6 ops 不能改名替换 .system（根目录 sticky）", out.returncode != 0, out.stderr[-200:])
    out = as_user("ops", ["sh", "-c", f"echo x >> {ENTRY}"])
    check("ops 不能改控制面入口", out.returncode != 0)
    out = as_user("alice", ["sh", "-c", "touch /run/airctl/evil.sock"])
    check("普通用户不能在 /run/airctl 放假 socket", out.returncode != 0)
    os.chmod(ROOT, 0o2771)
    out = as_user("ops", [PY, "-c",
                          "import os; os.rename('/aircreach/.system','/aircreach/.x'); "
                          "os.rename('/aircreach/.x','/aircreach/.system')"])
    check("（对照）没有 sticky 时 ops 确实能改名 .system——这就是 C6",
          out.returncode == 0, out.stderr[-200:])
    r = call("alice", "broker.whoami")
    # broker 启动自检失败（AIR-PATH-002）即关闭连接，客户端看到连接被重置/关闭。
    check("C6 根目录未封死时 broker 拒绝服务（失败即关闭）",
          r.get("error") in ("ConnectionResetError", "BrokenPipeError",
                             "PermissionBoundaryError"), str(r))
    os.chmod(ROOT, settings_root_mode())
    r = call("alice", "broker.whoami")
    check("恢复 sticky 后 broker 正常", r.get("ok", {}).get("caller", {}).get("user") == "alice", str(r))


def main():
    if os.geteuid() != 0:
        sys.exit("需要 root（在 unshare -m 里运行）")
    if not ROOT.is_dir():
        sys.exit("/aircreach 挂载点不存在（run_root_namespace.sh 会建一个空目录）")
    tmp = Path(tempfile.mkdtemp(prefix="airctl-ns-"))
    setup(tmp)
    Path("/tmp/airctl-ns-client.py").write_text(CLIENT)
    os.chmod("/tmp/airctl-ns-client.py", 0o644)
    log = open(tmp / "broker.log", "w")
    start_broker(log)
    time.sleep(0.2)
    try:
        scenarios()
    finally:
        log.flush()
        os.unlink("/tmp/airctl-ns-client.py")
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} 通过")
    if failed:
        print("broker 日志尾部：\n" + (tmp / "broker.log").read_text()[-3000:])
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
