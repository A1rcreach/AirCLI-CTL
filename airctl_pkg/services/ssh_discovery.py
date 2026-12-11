"""SSH 发现服务：编排 ssh_probe → domain/ssh 模型 → 快照 dict。

只读：不写清单、不写文件、不改配置。Phase 1 不发明清单记录：
快照里的 ssh 段是观测结果，不是登记；清单里还没有 ssh 段，
diff_ssh 的期望值传 {}，只报权限 drift。
"""
from ..domain import ssh as ssh_domain
from ..domain import user as user_domain
from ..platform import manifest_store as manifest_mod
from ..platform.probes import ssh_probe


def discover(ctx):
    """返回 (ssh_snapshot_dict, drift_list, degraded_notes)。"""
    # 清单先读：谁是托管用户以清单 ssh 段为准（Phase 18 修复：
    # probe 的 MANAGED_USERS 硬编码只认四名老用户，新建的 grok /
    # cue 指纹读到了也被丢掉，ssh list 误报 missing_key）。清单
    # 读不到时传 None，probe 用启动兜底判断。
    manifest_names = None
    raw = None
    try:
        raw = manifest_mod.load_ssh_section(ctx)
    except Exception:
        raw = None
    section = None
    if raw is not None:
        try:
            section = user_domain.UserSection.from_dict(raw)
            manifest_names = {user.name for user in section.users
                              if user.managed}
        except Exception:
            section = None
            manifest_names = None
    scan = ssh_probe.collect(ctx, managed_names=manifest_names)
    # 全用户模型（设计 §3.6）：清单里每个用户都是托管记录，期望值
    # 按用户分别对照（active 才要求在文件里，disabled 允许只以注释
    # 行存在，revoked 不要求在文件里）；没有 ssh 段时传 {}，只报
    # 权限 drift，不对 key 下结论。
    expected = {}
    manifest_sshd = None
    if section is not None:
        manifest_sshd = section.sshd
        expected = {user.name: {key.fingerprint: key.status
                                for key in user.keys}
                    for user in section.users if user.managed}
    drift = ssh_domain.diff_ssh(scan.users, expected=expected)
    # Phase 4：sshd 生效配置与清单 sshd 快照对照（托管值 + hash）。
    # 清单里还没有 sshd 快照时不报（没有期望值就不下结论）。
    if scan.sshd is not None and manifest_sshd:
        drift.extend(ssh_domain.diff_sshd_config(
            manifest_sshd, scan.sshd.managed, scan.sshd.config_hash))
    users_out = []
    for user in scan.users:
        users_out.append({
            "name": user.name,
            "uid": user.uid,
            "home": user.home,
            "shell": user.shell,
            "managed": user.managed,
            # 全用户模型：每个用户的指纹都存进快照（只存指纹，不存公钥全文）。
            "keys": [{"fingerprint": k.fingerprint, "type": k.type,
                      "comment": k.comment} for k in user.keys]
                    if user.managed else [],
            "key_count": user.key_count,
            "ssh_dir_exists": user.ssh_dir_exists,
            "authorized_keys_exists": user.authorized_keys_exists,
            "readable": user.readable,
            "note": user.note,
        })
    sshd_out = None
    if scan.sshd is not None:
        sshd_out = {
            "port": scan.sshd.managed.get("port", ""),
            "permit_root_login": scan.sshd.managed.get("permitrootlogin", ""),
            "password_authentication":
                scan.sshd.managed.get("passwordauthentication", ""),
            "pubkey_authentication":
                scan.sshd.managed.get("pubkeyauthentication", ""),
            "max_auth_tries": scan.sshd.managed.get("maxauthtries", ""),
            "login_grace_time": scan.sshd.managed.get("logingracetime", ""),
            "client_alive_interval":
                scan.sshd.managed.get("clientaliveinterval", ""),
            # 只读观测项（sshd -T 的原 key 名，见 domain/ssh）。
            "kbdinteractiveauthentication":
                scan.sshd.observed.get("kbdinteractiveauthentication", ""),
            "strictmodes": scan.sshd.observed.get("strictmodes", ""),
            "usepam": scan.sshd.observed.get("usepam", ""),
            "x11forwarding": scan.sshd.observed.get("x11forwarding", ""),
            "authorizedkeysfile":
                scan.sshd.observed.get("authorizedkeysfile", ""),
            # Phase 7（Q3）：LogLevel 只观测——last_seen 只有 VERBOSE
            # 时才可从日志算出，否则 list 里如实报 unknown。
            "loglevel": scan.sshd.observed.get("loglevel", ""),
            "config_valid": scan.sshd.config_valid,
            "config_hash": scan.sshd.config_hash,
            "config_sources": scan.sshd.config_sources,
        }
    snapshot = {
        "users": users_out,
        "sshd": sshd_out,
        "complete": scan.complete,
        "drift": [item.kind for item in drift],
    }
    degraded = []
    if scan.note:
        degraded.append(scan.note)
    if scan.sshd is None:
        degraded.append("sshd 配置未读到：SSH 部分不完整。")
    return snapshot, drift, degraded


def ssh_summary(snapshot):
    """给 `airctl ssh list` / status 用的一行摘要（纯展示）。

    全用户模型：每个用户都显示托管状态与登录策略（login_allowed
    在快照里没有，服务层 list_ssh 从清单取 policy 备注补上；这里
    只按 live 状态显示 key 数量）。
    """
    lines = []
    for user in snapshot.get("users", []):
        keys = f"{user['key_count']} 把密钥" if user["authorized_keys_exists"] \
            else "无 authorized_keys"
        managed = "托管" if user["managed"] else "未登记"
        lines.append(f"- {user['name']} (uid {user['uid']}, {managed})：{keys}"
                     + (f"；{user['note']}" if user["note"] else ""))
    sshd = snapshot.get("sshd") or {}
    if sshd:
        lines.append(
            f"sshd：端口 {sshd.get('port')}，"
            f"PermitRootLogin {sshd.get('permit_root_login')}，"
            f"PasswordAuthentication {sshd.get('password_authentication')}，"
            f"PubkeyAuthentication {sshd.get('pubkey_authentication')}，"
            f"配置校验 {'通过' if sshd.get('config_valid') else '未通过'}")
    return lines
