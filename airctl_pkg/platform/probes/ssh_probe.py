"""SSH 采集器：一个数据源一个文件，分两层——纯函数解析在 domain/ssh，
这里只有很薄的执行层（调 shell.run / 特权 helper）。不放业务逻辑、
不读清单。只读：不写任何文件、不改配置、不动密钥。

为什么要走特权 helper：ops 读不到 ubuntu 的 0700 .ssh，也跑不了
sshd -T（要读 host key）。sshd.test / ssh.read_keys 都是只读 action，
payload 固定、root 侧重新校验；返回的只有指纹，不含公钥全文。
"""
import hashlib
from dataclasses import dataclass, field

from .. import shell
from ...domain import ssh as ssh_domain
from ...broker import client as broker_client

# 全用户模型（设计 §3.6）：服务器上每个登录用户都登记、都存指纹，
# 没有永久“不管”的用户。ops 虽然不登录（无 .ssh），记录本身仍是
# 托管记录；区别只在清单里的 login_allowed / policy，不在 probe。
# MANAGED_USERS 只是无清单时的启动兜底（Phase 1 的四名老用户）：
# “谁是托管用户”以清单为准，由调用方（services/ssh_discovery）
# 从清单 ssh 段算出 managed_names 传进来；probe 自己不读清单、
# 不维护用户名单——Phase 17 新建 grok / cue 后 probe 仍只认这四
# 个名字，指纹读到了也被丢掉，ssh list 才报 missing_key。
MANAGED_USERS = ("ubuntu", "root", "opc", "ops")


@dataclass
class SshScan:
    users: list = field(default_factory=list)  # list[ssh_domain.SshUser]
    sshd: object = None  # ssh_domain.SshdConfig 或 None（读不到时）
    complete: bool = False
    note: str = ""


def _read_keys_via_privileged(ctx, user):
    """走特权 helper 读某用户的 authorized_keys（只读）。"""
    return broker_client.request(ctx, "ssh.read_keys", {"user": user})


def read_authorized_keys_lines(ctx, user):
    """走特权 helper 读某用户的 authorized_keys 全文行（只读）。

    只用于种子与回滚：返回的是公钥行（公开的），不含私钥。
    ops 不登录、无 .ssh，root 侧会拒绝读它的全文行。
    """
    return broker_client.request(ctx, "ssh.read_authorized_keys",
                              {"user": user})


def _read_keys_direct(user, home):
    """直接读（当前用户有权时才用，如 root 跑 airctl 时）。"""
    import os
    from pathlib import Path

    ssh_dir = Path(home) / ".ssh"
    key_file = ssh_dir / "authorized_keys"
    # 家目录不可 stat（如 /root/.ssh 对非 root 用户）时不抛错：
    # 这是“直接读”兜底路径，读不到就报不存在/不可读，让调用方
    # 降级（unreadable），而不是把整个发现过程炸掉。
    try:
        ssh_dir_exists = ssh_dir.is_dir()
    except OSError:
        ssh_dir_exists = False
    try:
        key_file_exists = key_file.is_file()
    except OSError:
        key_file_exists = False
    result = {"user": user, "home": home,
              "ssh_dir_exists": ssh_dir_exists,
              "authorized_keys_exists": key_file_exists,
              "readable": False, "keys": [], "key_count": 0}
    try:
        result["ssh_dir_mode"] = oct(os.stat(ssh_dir).st_mode & 0o777)
        result["authorized_keys_mode"] = oct(os.stat(key_file).st_mode & 0o777)
        result["authorized_keys_owner"] = key_file.owner()
    except OSError:
        pass
    try:
        text = key_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result
    # 直接读时用 ssh-keygen 算指纹，不自己拼格式。
    try:
        out = shell.run(["ssh-keygen", "-l", "-f", str(key_file)])
    except Exception:
        return result
    if out.returncode != 0:
        return result
    keys = ssh_domain.parse_ssh_keygen_l(out.stdout)
    result.update({"readable": True, "keys": [
        {"fingerprint": k.fingerprint, "type": k.type, "comment": k.comment}
        for k in keys], "key_count": len(keys)})
    return result


def _collect_user_keys(ctx, name, uid, home, shell_name, managed=None):
    """采一个用户：目录/文件存在与权限 + 指纹（托管用户才存指纹）。

    managed 由调用方从清单算出后传入；不传（None）时用启动兜底
    MANAGED_USERS 判断。托管用户才存指纹——非托管用户的 key 不进
    快照，diff 时也不按它下结论。"""
    if managed is None:
        managed = name in MANAGED_USERS
    user = ssh_domain.SshUser(name=name, uid=uid, home=home, shell=shell_name,
                              managed=managed)
    try:
        data = _read_keys_via_privileged(ctx, name)
    except Exception:
        data = _read_keys_direct(name, home)
    user.ssh_dir_exists = bool(data.get("ssh_dir_exists"))
    user.authorized_keys_exists = bool(data.get("authorized_keys_exists"))
    mode = data.get("ssh_dir_mode")
    user.ssh_dir_mode = int(mode, 8) if isinstance(mode, str) else mode
    mode = data.get("authorized_keys_mode")
    user.authorized_keys_mode = int(mode, 8) if isinstance(mode, str) else mode
    user.authorized_keys_owner = data.get("authorized_keys_owner", "")
    user.readable = bool(data.get("readable"))
    user.key_count = int(data.get("key_count", 0))
    if not user.ssh_dir_exists:
        user.note = "无 .ssh 目录"
    elif not user.authorized_keys_exists:
        user.note = "无 authorized_keys"
    elif not user.readable:
        user.note = "authorized_keys 存在但本次未读到指纹"
    if managed and user.readable:
        user.keys = [ssh_domain.SshKey(fingerprint=item["fingerprint"],
                                       type=item.get("type", ""),
                                       comment=item.get("comment", ""))
                     for item in data.get("keys", [])
                     if ssh_domain.is_valid_fingerprint(item["fingerprint"])]
    # 全用户模型：每个用户的指纹都存（ops 无 .ssh，自然没有 key）。
    return user


def collect_users(ctx, managed_names=None):
    """枚举登录用户（root + uid>=1000），采各自的 authorized_keys。

    managed_names：清单 ssh 段里 managed 的用户名集合（由调用方
    算出）；不传时 probe 用启动兜底 MANAGED_USERS 判断。"""
    try:
        text = open("/etc/passwd", encoding="utf-8").read()
    except OSError:
        return [], "无法读取 /etc/passwd。"
    users = []
    for name, uid, home, shell_name in ssh_domain.parse_passwd(text):
        if name != "root" and uid < 1000:
            continue
        managed = None if managed_names is None else name in managed_names
        users.append(_collect_user_keys(ctx, name, uid, home, shell_name,
                                        managed=managed))
    return users, ""


def collect_sshd(ctx):
    """读 sshd 生效配置：先走特权 sshd.test，失败则直接跑 sshd -T。

    特权路径返回的 config_hash 是 root 侧算的（能读全部配置文件，
    含 0640 的文件）；直接用它，不在本地重算——本地重算会因读不到
    某些文件而算出不一样的 hash，造成假 drift（Phase 4 实测发现）。
    直接跑 sshd -T 的后备路径才在本地算文件 hash。
    """
    sources = ["/etc/ssh/sshd_config"]
    try:
        import glob
        sources += sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))
    except OSError:
        pass
    try:
        data = broker_client.request(ctx, "sshd.test", {})
        effective = data.get("effective", {})
        if data.get("config_hash"):
            managed = data.get("managed") or {
                k: effective.get(k, "") for k in
                ssh_domain.MANAGED_SSHD_SETTINGS}
            observed = data.get("observed") or {
                k: effective.get(k, "") for k in
                ssh_domain.OBSERVED_SSHD_SETTINGS}
            return ssh_domain.SshdConfig(
                managed=managed, observed=observed,
                config_valid=bool(data.get("config_valid", False)),
                config_hash=data["config_hash"],
                config_sources=data.get("config_sources", sources)), ""
        # 特权返回里没有 hash（不应发生）：回落到本地算 hash。
    except Exception:
        pass
    file_hashes = []
    for path in sources:
        try:
            digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
            file_hashes.append(f"{path}:{digest}")
        except OSError:
            continue
    try:
        out = shell.run(["sshd", "-T"])
    except Exception:
        return None, "sshd -T 无法运行：sshd 配置部分已跳过。"
    if out.returncode != 0:
        return None, "sshd -T 失败：sshd 配置部分已跳过。"
    effective = ssh_domain.parse_sshd_T(out.stdout)
    return ssh_domain.sshd_config_snapshot(
        effective, file_hashes=file_hashes,
        config_valid=True, config_sources=sources), ""


def collect(ctx, managed_names=None):
    """SSH 发现总入口：用户 + sshd 配置。只读。"""
    users, user_note = collect_users(ctx, managed_names=managed_names)
    sshd, sshd_note = collect_sshd(ctx)
    notes = [n for n in (user_note, sshd_note) if n]
    return SshScan(users=users, sshd=sshd,
                   complete=bool(users) and sshd is not None,
                   note="；".join(notes))
