"""sshd.* ：sshd 配置的只读观测与 airctl drop-in 写入。"""
import glob
import hashlib

from ...domain import ssh as ssh_domain
from ...domain import validation_chain as chain_mod
from ...domain.errors import ValidationError
from ...platform import shell
from .. import safefs

_CONFIG = "/etc/ssh/sshd_config"
_DROP_IN_GLOB = "/etc/ssh/sshd_config.d/*.conf"


def _reload_ssh():
    shell.run(["systemctl", "reload", "ssh"], check=True, timeout=60)


def _effective():
    out = shell.run(["sshd", "-T"])
    if out.returncode != 0:
        raise ValidationError("sshd -T 失败，无法校验生效配置。")
    return ssh_domain.parse_sshd_T(out.stdout)


def _snapshot(config_valid, effective):
    sources = [_CONFIG] + sorted(glob.glob(_DROP_IN_GLOB))
    hashes = []
    for path in sources:
        try:
            with open(path, "rb") as stream:
                hashes.append(f"{path}:{hashlib.sha256(stream.read()).hexdigest()}")
        except OSError:
            continue
    snap = ssh_domain.sshd_config_snapshot(
        effective, file_hashes=hashes, config_valid=config_valid,
        config_sources=sources)
    return {"config_valid": snap.config_valid, "effective": effective,
            "managed": snap.managed, "observed": snap.observed,
            "config_hash": snap.config_hash,
            "config_sources": snap.config_sources}


def test(call):
    config_valid = shell.run(["sshd", "-t"]).returncode == 0
    out = shell.run(["sshd", "-T"])
    if out.returncode != 0:
        return {"config_valid": config_valid, "effective": {}}
    return _snapshot(config_valid, ssh_domain.parse_sshd_T(out.stdout))


def _drop_in():
    return safefs.open_parent(ssh_domain.SSHD_DROP_IN_PATH)


def read_config(call):
    directory, leaf = _drop_in()
    with directory:
        data = directory.read_bytes(leaf, missing_ok=True)
    if data is None:
        return {"exists": False, "content": "", "settings": {}}
    content = data.decode("utf-8")
    return {"exists": True, "content": content,
            "settings": ssh_domain.parse_sshd_drop_in(content)}


def pins(call):
    result = []
    for path in sorted(glob.glob(_DROP_IN_GLOB)):
        try:
            with open(path, encoding="utf-8") as stream:
                text = stream.read()
        except OSError:
            continue
        result.append({"file": path.rsplit("/", 1)[-1],
                       "settings": ssh_domain.parse_sshd_conf_pinned(text)})
    return {"pins": result}


def reload(call):
    _reload_ssh()
    return {"reloaded": True}


def _write_drop_in(directory, leaf, merged):
    if not merged:
        directory.unlink(leaf)
        return
    text = ssh_domain.render_sshd_drop_in(merged)
    directory.write_atomic(leaf, text.encode("utf-8"), 0o644)


def _restore_drop_in(directory, leaf, old_bytes):
    if old_bytes is None:
        directory.unlink(leaf)
    else:
        directory.write_atomic(leaf, old_bytes, 0o644)
    shell.run(["sshd", "-t"], check=True)
    _reload_ssh()


def config(call):
    payload = call.payload
    changes = chain_mod.run_chain("sshd.config", payload)["sshd_setting"]
    directory, leaf = _drop_in()
    with directory:
        old_bytes = directory.read_bytes(leaf, missing_ok=True)
        current = (ssh_domain.parse_sshd_drop_in(old_bytes.decode("utf-8"))
                   if old_bytes is not None else {})
        merged = ssh_domain.merge_sshd_drop_in_settings(current, changes)
        backup_path = ""
        if old_bytes is not None:
            with call.state.backup_dir(payload["backup_name"]) as backup:
                backup.create_file("99-airctl.conf.prev", old_bytes, 0o600)
            backup_path = call.state.display_path(
                "backups", payload["backup_name"], "99-airctl.conf.prev")
        try:
            _write_drop_in(directory, leaf, merged)
            if shell.run(["sshd", "-t"]).returncode != 0:
                raise ValidationError("sshd -t 未通过。")
            _reload_ssh()
            effective = _effective()
            for key, wanted in merged.items():
                if effective.get(key, "") != wanted:
                    raise ValidationError(
                        f"生效值与预期不符：{key} 预期 {wanted}，live 生效 "
                        f"{effective.get(key, '') or '（未读到）'}"
                        f"（可能被排序更靠前的配置文件先行锁定）。")
        except Exception:
            _restore_drop_in(directory, leaf, old_bytes)
            raise
    check = shell.run(["sshd", "-t"])
    snap = _snapshot(check.returncode == 0, _effective())
    return {"drop_in": ssh_domain.SSHD_DROP_IN_NAME, "settings": merged,
            "effective": snap["effective"], "managed": snap["managed"],
            "config_hash": snap["config_hash"],
            "config_sources": snap["config_sources"],
            "config_valid": snap["config_valid"], "reloaded": True,
            "previous_existed": old_bytes is not None,
            "backup_path": backup_path}
