"""ssh.* ：authorized_keys 读写与密钥生成。

家目录 I/O 一律在降成目标用户的子进程里做（privdrop）；root 自己
的家（/root）由 root 直接做。备份与私钥 staging 只落在 root 独占的
broker 状态目录。不读任何 ops 可写的清单来决定“能管哪些用户”。
"""
import os
import pwd
import stat

from ...domain import ssh as ssh_domain
from ...domain import validation_chain as chain_mod
from ...domain.errors import (PermissionBoundaryError, UnsafePathError,
                              ValidationError)
from ...platform import shell
from .. import privdrop, safefs
from ._common import login_target

_KEY_FILE = "authorized_keys"


def _as_target(entry, fn, *args):
    if entry.pw_uid == 0:
        return fn(*args)
    return privdrop.run_as_user(entry.pw_name, fn, *args)


# -- 在目标用户身份下运行的函数 -------------------------------------------

def _inspect(home, want_text):
    """返回 .ssh / authorized_keys 的存在性、权限、属主与（可选）全文。"""
    result = {"ssh_dir_exists": False, "authorized_keys_exists": False,
              "text": None}
    with safefs.open_dir(home) as home_dir:
        info = home_dir.lstat(".ssh")
        if info is None or not stat.S_ISDIR(info.st_mode):
            return result
        result["ssh_dir_exists"] = True
        result["ssh_dir_mode"] = oct(stat.S_IMODE(info.st_mode))
        with home_dir.open_dir(".ssh") as ssh_dir:
            key_info = ssh_dir.lstat(_KEY_FILE)
            if key_info is None or not stat.S_ISREG(key_info.st_mode):
                return result
            result["authorized_keys_exists"] = True
            result["authorized_keys_mode"] = oct(stat.S_IMODE(key_info.st_mode))
            try:
                result["authorized_keys_owner"] = pwd.getpwuid(key_info.st_uid).pw_name
            except KeyError:
                result["authorized_keys_owner"] = str(key_info.st_uid)
            if want_text:
                data = ssh_dir.read_bytes(_KEY_FILE, allow_hardlinks=False)
                result["text"] = data.decode("utf-8", errors="strict")
    return result


def _fingerprints(home):
    path = os.path.join(home, ".ssh", _KEY_FILE)
    out = shell.run(["ssh-keygen", "-l", "-f", path])
    if out.returncode != 0:
        return None
    return [{"fingerprint": k.fingerprint, "type": k.type, "comment": k.comment}
            for k in ssh_domain.parse_ssh_keygen_l(out.stdout)]


def _read_keys(home):
    info = _inspect(home, want_text=False)
    info.pop("text", None)
    keys = _fingerprints(home) if info["authorized_keys_exists"] else None
    info.update({"readable": keys is not None, "keys": keys or [],
                 "key_count": len(keys or [])})
    return info


def _write_keys(home, text, expected, previous):
    """原子重写 authorized_keys；指纹核对失败则恢复 previous（None=删除）。"""
    with safefs.open_dir(home) as home_dir:
        with home_dir.make_dir(".ssh", 0o700, exist_ok=True) as ssh_dir:
            ssh_dir.write_atomic(_KEY_FILE, text.encode("utf-8"), 0o600)
            live = _fingerprints(home)
            if live is None or {k["fingerprint"] for k in live} != set(expected):
                if previous is None:
                    ssh_dir.unlink(_KEY_FILE)
                else:
                    ssh_dir.write_atomic(_KEY_FILE, previous.encode("utf-8"), 0o600)
                raise ValidationError(
                    "写入后 ssh-keygen 校验失败或指纹与预期不符，已回滚。")
    return sorted({k["fingerprint"] for k in live})


# -- handlers ---------------------------------------------------------------

def read_keys(call):
    """只读：任一现有账户的指纹列表（不返回公钥全文）。"""
    name = call.payload["user"]
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        raise ValidationError(f"用户不存在：{name}") from None
    result = {"user": name, "home": entry.pw_dir}
    try:
        result.update(_as_target(entry, _read_keys, entry.pw_dir))
    except (UnsafePathError, OSError, ValidationError):
        result.update({"ssh_dir_exists": False, "authorized_keys_exists": False,
                       "readable": False, "keys": [], "key_count": 0})
    return result


def read_authorized_keys(call):
    entry, home = login_target(call.ctx, call.payload["user"])
    info = _as_target(entry, _inspect, str(home), True)
    text = info.pop("text")
    lines = text.splitlines() if text is not None else []
    count = sum(1 for line in lines
                if ssh_domain.parse_authorized_keys_line(line) is not None)
    info.update({"user": entry.pw_name, "home": str(home),
                 "readable": text is not None, "lines": lines,
                 "key_count": count})
    return info


def _active_fingerprints(text):
    active = set()
    for line in (text or "").splitlines():
        try:
            item = ssh_domain.parse_authorized_keys_line(line)
        except ValidationError:
            continue
        if item is not None and not item[0]:
            active.add(item[1]["fingerprint"])
    return active


def authorized_keys(call):
    payload = call.payload
    expected = chain_mod.run_chain("ssh.authorized_keys", payload)[
        "authorized_keys_lines"]
    entry, home = login_target(call.ctx, payload["user"])
    current = _as_target(entry, _inspect, str(home), True)["text"]
    declared = (_active_fingerprints(current) - set(payload["remove"])) \
        | set(payload["add"])
    if set(expected) != declared:
        raise PermissionBoundaryError(
            "authorized_keys 的 active 密钥变化与声明不符（多出 "
            f"{sorted(set(expected) - declared)}，缺少 "
            f"{sorted(declared - set(expected))}）；拒绝写入。")
    backup_path = ""
    if current is not None:
        with call.state.backup_dir(payload["backup_name"]) as backup:
            leaf = f"authorized_keys-{entry.pw_name}"
            backup.create_file(leaf, current.encode("utf-8"), 0o600)
            backup_path = call.state.display_path(
                "backups", payload["backup_name"], leaf)
    text = "\n".join(payload["keys"]) + "\n"
    live = _as_target(entry, _write_keys, str(home), text,
                      sorted(expected), current)
    return {"user": entry.pw_name, "fingerprints": live,
            "key_count": len(live), "backup_path": backup_path,
            "ssh_dir_mode": "0700", "authorized_keys_mode": "0600"}


def generate_key(call):
    """生成 Ed25519 密钥对；私钥只落在 root 独占的 keys/<backup_name>/。"""
    payload = call.payload
    entry, _home = login_target(call.ctx, payload["name"])
    comment = payload["comment"] or f"{entry.pw_name}@aircreach"
    with call.state.key_dir(payload["backup_name"]) as key_dir:
        for leaf in ("id_ed25519", "id_ed25519.pub"):
            if key_dir.lstat(leaf) is not None:
                raise ValidationError(
                    f"密钥 staging 目标已存在：{payload['backup_name']}")
    priv = call.state.display_path("keys", payload["backup_name"], "id_ed25519")
    shell.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment,
               "-f", priv], check=True, timeout=120)
    with call.state.open_existing("keys", payload["backup_name"]) as key_dir:
        for leaf in ("id_ed25519", "id_ed25519.pub"):
            fd = key_dir.open_file(leaf)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        pub_line = key_dir.read_bytes("id_ed25519.pub").decode("utf-8").strip()
    parsed = ssh_domain.parse_public_key_line(pub_line)
    return {"user": entry.pw_name, "public_key": parsed["public_key"],
            "fingerprint": parsed["fingerprint"], "key_type": parsed["type"],
            "comment": parsed["comment"], "path": priv,
            "backup_name": payload["backup_name"]}


def cleanup_staged_key(call):
    """删除 staging 私钥（取走之后）；只删注释为 <name>@aircreach 的那对。"""
    name, backup_name = call.payload["name"], call.payload["backup_name"]
    try:
        key_dir = call.state.open_existing("keys", backup_name)
    except (FileNotFoundError, UnsafePathError):
        raise ValidationError(f"staging 密钥不存在（已被删）：{backup_name}") from None
    with key_dir:
        pub = key_dir.read_bytes("id_ed25519.pub", missing_ok=True)
        if pub is None or key_dir.lstat("id_ed25519") is None:
            raise ValidationError(f"staging 密钥不存在（已被删）：{backup_name}")
        parsed = ssh_domain.parse_public_key_line(pub.decode("utf-8").strip())
        if parsed["comment"] != f"{name}@aircreach":
            raise ValidationError(
                f"staging 密钥不属于 {name}（注释 {parsed['comment']!r}），拒绝删除。")
        key_dir.unlink("id_ed25519")
        key_dir.unlink("id_ed25519.pub")
    return {"user": name, "backup_name": backup_name, "removed": True,
            "fingerprint": parsed["fingerprint"]}
