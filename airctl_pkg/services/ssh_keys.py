"""SSH 密钥生命周期用例层（Phase 2 写操作，Phase 7 归属 User 模块）。

编排：domain/user（User 模型与策略）→ domain/ssh（纯函数）→
plugins/ssh.SshAuthPlugin（AuthPlugin 的 SSH 实现，唯一拼
ssh.* / sshd.* 特权请求的地方）→ domain/manifest（清单 ssh 段）。
本层不直接写 /home/*/.ssh，不直接调 shell 写文件；systemd 代码
一律不调用。plugin 由调用方注入（测试用 fake）；缺省时取默认的
SSH 插件（设计 §9.4 第 6 条）。

写操作顺序（每次都一样）：先读 live 指纹核对（拒绝未登记 key
在场时写入）→ 备份清单 ssh 段快照到本次操作备份目录 → 特权
helper 全量重写 authorized_keys（helper 内再备份旧文件、校验
指纹）→ 校验通过后再保存清单 → 任一步失败回滚文件并报错。
最后-key 保护在 domain 层做纯函数检查，写之前、写之后各算一次。
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from ..platform import manifest_store as manifest_mod
from ..domain import ssh as ssh_domain
from ..domain import user as user_domain
from ..domain.errors import ConfirmationError, ManifestError, ValidationError
from ..events.services import emitter as events_emitter
from ..plugins import default_auth_plugin
from . import ssh_discovery


def _plugin(plugin):
    """取调用方注入的 AuthPlugin；缺省时取默认的 SSH 插件。"""
    return plugin or default_auth_plugin()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _utc_date():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def load_ssh_section(ctx):
    """读清单 ssh 段并模型化；没有时返回空 UserSection（未登记）。"""
    raw = manifest_mod.load_ssh_section(ctx)
    return user_domain.UserSection.from_dict(raw)


def save_ssh_section(ctx, section):
    manifest_mod.save_ssh_section(ctx, section.as_dict())


def backup_name(operation):
    """本次写操作的备份目录名：<日期>-<时分秒UTC>-ssh-keys-<操作>。

    同一天同一操作可能发生多次（例如 rotate 内部又调 add），
    只用日期+操作名会在第二次写时撞上已存在的备份文件而被
    特权 helper 拒绝；带上时分秒让每次操作都有自己的备份目录。
    格式仍符合特权 helper 的备份名白名单正则。
    """
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")
    return f"{stamp}-ssh-keys-{operation}"


def _backup_dir(ctx, name):
    """创建本次操作的备份目录（/aircreach/backups 下，ops 可写）。"""
    backup_dir = ctx.root / "backups" / name
    backup_dir.mkdir(parents=True, exist_ok=True)
    return backup_dir


def _snapshot_manifest_ssh(ctx, backup_dir):
    """把改前的清单 ssh 段快照写进备份目录（改后可对照、可恢复）。"""
    raw = manifest_mod.load_ssh_section(ctx)
    path = backup_dir / "installs-ssh.json"
    path.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    os.chmod(path, 0o640)
    return path


def _live_fingerprints(ctx, user, plugin=None):
    """读某用户 live authorized_keys 的 active 指纹集合。"""
    credentials = _plugin(plugin).list_credentials(ctx, user)
    return {c.fingerprint for c in credentials
            if ssh_domain.is_valid_fingerprint(c.fingerprint)}


def _check_live_matches_manifest(ctx, user_record, plugin=None):
    """写前守卫：live 文件里不能有清单外的 key。

    全量重写会删掉任何不在清单里的行；若 live 里有未登记的 key，
    拒绝写入，让用户先用 `airctl ssh list` 看清、手动处理——
    不静默删掉一把不知道是谁的登录密钥。
    """
    live = _live_fingerprints(ctx, user_record.name, plugin=plugin)
    known = {k.fingerprint for k in user_record.keys
             if k.status in ("active", "disabled")}
    extra = sorted(live - known)
    if extra:
        raise ValidationError(
            f"拒绝写入：用户 {user_record.name} 的 authorized_keys 里有 "
            f"{len(extra)} 把清单没有的密钥（指纹 "
            + ", ".join(extra) + "）；先核查来源再操作。")


def _rewrite_authorized_keys(ctx, user_record, operation, plugin=None,
                             confirm_root=False):
    """全量重写某托管用户的 authorized_keys（经特权 helper）。

    返回 helper 的校验结果。清单不在这里保存——调用方在校验通过后
    再保存清单；保存失败时调用方用旧行列表回滚文件。
    confirm_root 是 RBAC 断言（Phase 16 R-09）：写 root 的密钥时
    必须为 True（调用方从自己的 --confirm-root 传下来；回滚写同样
    要带，否则 RBAC 连回滚都拦住）。
    """
    name = backup_name(operation)
    backup_dir = _backup_dir(ctx, name)
    _snapshot_manifest_ssh(ctx, backup_dir)
    lines = ssh_domain.render_authorized_keys_lines(user_record.keys)
    result = _plugin(plugin).write_key_lines(
        ctx, user_record.name, lines, name, confirm_root=confirm_root)
    expected = ssh_domain.active_fingerprints(user_record)
    if set(result.get("fingerprints", [])) != expected:
        raise ValidationError(
            f"写入后指纹与清单不符（预期 {sorted(expected)}，"
            f"实测 {result.get('fingerprints', [])}）。")
    return result, backup_dir


def _save_and_verify(ctx, section, user_record):
    """保存清单 ssh 段；保存失败是致命错误，由调用方回滚文件。"""
    save_ssh_section(ctx, section)


def _confirm(yes, message):
    if yes:
        print(message)
        return
    print(message)
    answer = input("确认继续？[y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        raise ConfirmationError("操作未获确认，已取消。")


def _print_fingerprints(ctx, user_name, plugin=None):
    """打印某用户改后的 live 指纹列表（只打印指纹，不打印公钥）。"""
    credentials = _plugin(plugin).list_credentials(ctx, user_name)
    for item in credentials:
        print(f"  - {item.fingerprint} {item.comment} "
              f"({item.type})")
    if not credentials:
        print("  （无 active 密钥）")


def _seed_keys_from_live(ctx, record, item, plugin=None):
    """从 live authorized_keys 全文行给一条用户记录补 key（种子/认领共用）。

    只补清单里还没有的指纹；已有记录一律不动。返回新增的 key 名列表。
    ubuntu 的两把已知 key 按注释定 added_by / purpose，其余一律
    external（发现时已存在、来源不明，不冒充是 airctl 加的）。
    公钥全文经特权 helper 读回（公开的）；私钥不在这个文件里。
    """
    if not item.get("authorized_keys_exists"):
        return []
    lines = _plugin(plugin).read_key_lines(ctx, record.name)
    added_at = ""
    try:
        import pwd
        mtime = Path(pwd.getpwnam(record.name).pw_dir,
                     ".ssh", "authorized_keys").stat().st_mtime
        added_at = datetime.fromtimestamp(
            mtime, tz=timezone.utc).isoformat(timespec="seconds")
    except (OSError, KeyError):
        # 文件不存在或用户在 passwd 里查不到：added_at 留空，不阻断登记。
        pass
    known = {k.fingerprint for k in record.keys}
    added = []
    for line in lines:
        parsed_line = ssh_domain.parse_authorized_keys_line(line)
        if parsed_line is None:
            continue
        disabled, parsed = parsed_line
        if parsed["fingerprint"] in known:
            continue
        comment = parsed["comment"]
        if record.name == "ubuntu":
            if comment == "aircreach-tokyo":
                added_by, purpose = "external", "用户自己的登录密钥"
            elif comment == "muse-aircreach-ubuntu":
                added_by, purpose = "user-paste", "Muse 直连 SSH"
            else:
                added_by, purpose = "external", ""
        else:
            added_by, purpose = "external", "遗留密钥（发现时已存在）"
            if parsed.get("options"):
                purpose += "，带 options 限制"
        record.keys.append(ssh_domain.SshKeyRecord(
            name=comment or parsed["fingerprint"][:16],
            fingerprint=parsed["fingerprint"],
            type=parsed["type"], comment=comment,
            public_key=parsed["public_key"],
            options=parsed.get("options", ""),
            added_at=added_at,
            added_by=added_by, purpose=purpose,
            status="disabled" if disabled else "active"))
        added.append(comment or parsed["fingerprint"][:16])
    record.key_count = len(record.keys)
    return added


def seed_ssh_manifest(ctx, plugin=None):
    """从 Phase 1 发现结果种子化清单 ssh 段（一次性迁移）。

    只在清单还没有 ssh 段时执行；已有则拒绝，避免覆盖已登记的数据。
    全用户模型（设计 §3.6）：每个登录用户都有记录（managed=True），
    login_allowed / policy 按策略表取；有 authorized_keys 的用户
    （ubuntu / root / opc）的公钥全文经特权 helper 全文读回后登记；
    ops 无 .ssh，记为无登录 key 的用户。added_at 取 authorized_keys
    文件 mtime。
    """
    existing = manifest_mod.load_ssh_section(ctx)
    if existing is not None:
        raise ValidationError("清单里已有 ssh 段，拒绝重复种子化。")
    snapshot, _drift, _degraded = ssh_discovery.discover(ctx)
    users = []
    for item in snapshot.get("users", []):
        name = item["name"]
        login_allowed, policy = user_domain.user_policy(name)
        record = user_domain.UserRecord(
            name=name, uid=item["uid"], home=item["home"],
            shell=item["shell"], managed=True,
            login_allowed=login_allowed, policy=policy,
            key_count=item["key_count"],
            note=item.get("note", ""))
        _seed_keys_from_live(ctx, record, item, plugin=plugin)
        users.append(record)
    sshd = snapshot.get("sshd") or {}
    section = user_domain.UserSection(users=users, sshd={
        "port": int(sshd.get("port") or 22),
        "permit_root_login": sshd.get("permit_root_login", ""),
        "password_authentication":
            sshd.get("password_authentication", "") == "yes",
        "pubkey_authentication":
            sshd.get("pubkey_authentication", "") == "yes",
        "config_source": " + ".join(sshd.get("config_sources", []) or []),
        "config_hash": sshd.get("config_hash", ""),
        "last_checked_at": _now(),
    })
    save_ssh_section(ctx, section)
    return section


def adopt_all_users(ctx, plugin=None):
    """把已有的清单 ssh 段升级到全用户模型（Phase 5 认领）。

    只在清单已有 ssh 段时执行（没有时用 seed_ssh_manifest）。对每个
    live 发现的用户：
    - 记录不存在则新建；存在则保留已有密钥记录一律不动（包括 ubuntu
      已有的两把 active key 与两把 revoked 测试 key）；
    - managed 置 True，login_allowed / policy 按设计 §3.6 的策略表取；
    - 有 authorized_keys 但记录里还没有 key 的用户（root / opc），
      经特权 helper 全文读回后按 origin=external 登记（只补缺失的
      指纹）；ops 无 .ssh，记为无 key。
    不改任何 authorized_keys 文件、不改 sshd 配置；只写清单。返回
    (section, changed: 本次改动说明列表)。
    """
    section = load_ssh_section(ctx)
    if section is None:
        raise ValidationError("清单里还没有 ssh 段，先用 seed 种子化。")
    snapshot, _drift, _degraded = ssh_discovery.discover(ctx)
    changed = []
    for item in snapshot.get("users", []):
        name = item["name"]
        login_allowed, policy = user_domain.user_policy(name)
        record = section.find_user(name)
        if record is None:
            record = user_domain.UserRecord(
                name=name, uid=item["uid"], home=item["home"],
                shell=item["shell"], managed=True,
                login_allowed=login_allowed, policy=policy,
                key_count=item["key_count"],
                note=item.get("note", ""))
            section.users.append(record)
            changed.append(f"新建用户记录：{name}")
        else:
            record.managed = True
            record.login_allowed = login_allowed
            record.policy = policy
            record.uid = item["uid"]
            record.home = item["home"]
            record.shell = item["shell"]
            if item.get("note") is not None:
                record.note = item["note"]
        for key_name in _seed_keys_from_live(ctx, record, item, plugin=plugin):
            changed.append(f"登记密钥：{name} / {key_name}（origin=external）")
    save_ssh_section(ctx, section)
    return section, changed


def add_key(ctx, user, key_line, purpose, name=None, yes=False, plugin=None,
            plan_only=False, confirm_root=False):
    """加一把新 key：校验 → plan → 确认 → 验 plan 新鲜度 → 写文件 → 校验 → 保存清单。

    Phase 10 R-04：校验通过后先生成带 hash 的 plan 并打印；--plan
    （plan_only）时只打印 plan 就返回，不确认、不写任何东西；正常
    执行时确认后、写文件前重算 live 摘要，plan 过期（生成后 live
    或清单 ssh 段变了）就拒绝，不按旧计划执行。

    Phase 16 R-09：confirm_root 是 RBAC 断言——给 root 加 key 时
    必须为 True（CLI --confirm-root），否则特权 helper 在 admission
    之前就拒绝；回滚写同样带上它。

    Phase 16 R-11：入口先跑校验链 `ssh.add_key`（用户名 + 公钥行，
    纯校验），再碰清单/live；链返回规范化后的 parsed，直接用它，
    不再单独调 parse_public_key_line。
    """
    from ..domain.validation_chain import run_chain
    parsed = run_chain("ssh.add_key",
                       {"user": user, "key_line": key_line})["public_key_line"]
    section = load_ssh_section(ctx)
    record = section.find_user(user)
    if record is None:
        raise ValidationError(f"清单里没有用户 {user}（先种子化 ssh 段）。")
    if not record.managed:
        raise ValidationError(f"用户 {user} 不是 airctl 托管用户。")
    if not record.login_allowed:
        raise ValidationError(
            f"用户 {user} 不作 SSH 登录（策略：{record.policy or '未登记'}），"
            f"拒绝添加密钥。")
    if record.find_key(parsed["fingerprint"]) is not None:
        raise ValidationError(
            f"指纹 {parsed['fingerprint']} 已在清单里，拒绝重复添加。")
    key_name = name or parsed["comment"] or parsed["fingerprint"][:16]
    _check_live_matches_manifest(ctx, record, plugin=plugin)
    from . import planner
    plan = planner.build_ssh_add_plan(ctx, user, parsed, key_name,
                                      purpose or "", plugin)
    planner.print_plan(plan)
    if plan_only:
        return plan.as_dict()
    _confirm(yes, f"将给用户 {user} 添加密钥：\n"
                  f"  名称：{key_name}\n"
                  f"  类型：{parsed['type']}，注释：{parsed['comment'] or '无'}\n"
                  f"  指纹：{parsed['fingerprint']}\n"
                  f"  用途：{purpose or '未注明'}\n"
                  f"备份到：/aircreach/backups/{backup_name('add')}/")
    # apply 前的 TOCTOU 检查：确认期间 live 或清单 ssh 段变了就拒绝。
    planner.check_plan_fresh(
        plan, planner.ssh_add_live_hash(ctx, user, plugin))
    new_key = ssh_domain.SshKeyRecord(
        name=key_name, fingerprint=parsed["fingerprint"],
        type=parsed["type"], comment=parsed["comment"],
        public_key=parsed["public_key"], added_at=_now(),
        added_by="airctl", purpose=purpose or "", status="active")
    new_record = user_domain.UserRecord(
        name=record.name, uid=record.uid, home=record.home,
        shell=record.shell, managed=record.managed,
        login_allowed=record.login_allowed, policy=record.policy,
        keys=list(record.keys) + [new_key],
        key_count=len(record.keys) + 1, note=record.note)
    old_lines = _plugin(plugin).read_key_lines(ctx, user)
    try:
        result, backup_dir = _rewrite_authorized_keys(
            ctx, new_record, "add", plugin=plugin,
            confirm_root=confirm_root)
    except Exception:
        raise
    try:
        section.users = [new_record if u.name == user else u
                         for u in section.users]
        _save_and_verify(ctx, section, new_record)
    except Exception:
        # 清单保存失败：把文件滚回改前内容，再报错。
        _plugin(plugin).write_key_lines(
            ctx, user, old_lines, backup_name("rollback"),
            confirm_root=confirm_root)
        raise
    print(f"已添加密钥 {key_name}（{parsed['fingerprint']}），"
          f"备份在 {backup_dir}。改后 live 指纹：")
    _print_fingerprints(ctx, user, plugin=plugin)
    # Phase 6：写操作成功后记一笔事件（附加通知，不替代返回值）。
    events_emitter.emit(ctx, source="ssh", kind="ssh.key_added",
                        severity="info", subject=parsed["fingerprint"],
                        payload={"user": user, "key_name": key_name,
                                 "key_type": parsed["type"]})
    return result


def verify_user(ctx, user, plugin=None):
    """校验某托管用户：live 指纹与清单 active 密钥对照 + 权限。

    只做指纹与权限核对，不做实际登录测试——私钥不在服务器上，
    完整登录测试须由持有私钥的一方（用户或 Muse）确认，本命令
    明确报告这一点，不编造“已登录验证通过”。
    """
    section = load_ssh_section(ctx)
    record = section.find_user(user)
    snapshot, drift, degraded = ssh_discovery.discover(ctx)
    live_user = next((u for u in snapshot.get("users", [])
                      if u["name"] == user), None)
    if live_user is None:
        raise ValidationError(f"未发现用户 {user}。")
    login = ("可登录" if (record.login_allowed if record is not None
                          else True) else "不登录")
    print(f"用户 {user}（uid {live_user['uid']}，托管，{login}）：")
    if record is not None and record.policy:
        print(f"  策略：{record.policy}")
    print(f"  .ssh 存在：{live_user['ssh_dir_exists']}，"
          f"authorized_keys 存在：{live_user['authorized_keys_exists']}")
    if live_user.get("note"):
        print(f"  备注：{live_user['note']}")
    problems = [d for d in drift if d.service == user]
    if record is not None:
        wanted = {k.fingerprint for k in record.active_keys()}
        found = {k["fingerprint"] for k in live_user.get("keys", [])}
        print(f"  清单 active 密钥：{len(wanted)} 把；"
              f"live 密钥：{len(found)} 把")
        for fp in sorted(wanted & found):
            print(f"  ✓ {fp}")
        for fp in sorted(wanted - found):
            print(f"  ✗ 清单有、live 缺失：{fp}")
        for fp in sorted(found - wanted):
            print(f"  ! live 有、清单没有：{fp}")
    else:
        print("  清单里还没有该用户的 ssh 登记。")
    if problems:
        print(f"  差异（{len(problems)} 项）：")
        for item in problems:
            print(f"  ! [{item.severity}] {item.kind}: {item.detail}")
        return 1
    print("  校验通过：live 指纹与清单一致，权限正常。")
    print("  注：本命令只核对指纹与权限；实际登录测试（ssh -i）须由"
          "持有私钥的一方确认，airctl 不代为登录。")
    return 0


def set_key_status(ctx, fingerprint, status, yes=False, confirm_root=False,
                   plugin=None):
    """disable / enable / revoke 一把 key（按指纹定位用户）。

    disable：行首加 `#`，原文保留，可恢复；revoke：从文件移除，
    清单记录保留为 revoked；enable：把 disabled 恢复为 active。
    disable/revoke 受最后-key 保护（per user）；root 额外受最严规则：
    须有一把已验证在 live 文件里的替代密钥，并且调用方显式确认
    （--confirm-root），两者缺一不可。enable 不受保护。
    所有权边界：只改 airctl 自己创建的 key（added_by=airctl）；
    user-paste / external 的 key 是只读的，disable / enable / revoke
    一律拒绝（见 domain.can_modify_key）。

    Phase 16 R-11：入口先跑校验链 `ssh.set_key_status`（指纹格式 +
    目标状态），再碰清单。
    """
    from ..domain.validation_chain import run_chain
    run_chain("ssh.set_key_status",
              {"fingerprint": fingerprint, "status": status})
    section = load_ssh_section(ctx)
    user_record, key = section.find_key(fingerprint)
    if key is None:
        raise ValidationError(f"清单里没有指纹为 {fingerprint} 的密钥。")
    if key.status == status:
        print(f"密钥 {key.name}（{fingerprint}）已是 {status}，无需操作。")
        return {"changed": False}
    ok, reason = ssh_domain.can_modify_key(key)
    if not ok:
        raise ValidationError(reason)
    action_word = {"disabled": "禁用", "active": "启用",
                   "revoked": "吊销"}[status]
    strict = user_record.name == "root"
    if status in ("disabled", "revoked"):
        if strict:
            # root 最严规则：替代密钥必须已验证在 live 文件里。
            live = _live_fingerprints(ctx, user_record.name, plugin=plugin)
            ok, reason = ssh_domain.can_deactivate(
                user_record, fingerprint, live_fingerprints=live,
                strict=True)
            if not ok:
                raise ValidationError(reason)
            if not confirm_root:
                raise ValidationError(
                    "root 的密钥吊销/禁用需要显式确认：请重新执行并加上 "
                    "--confirm-root（已验证替代密钥在 live 文件里）。"
                    "PermitRootLogin 的改动不在此列，仍待用户决定（Q1）。")
        else:
            ok, reason = ssh_domain.can_deactivate(user_record, fingerprint)
            if not ok:
                raise ValidationError(reason)
    _check_live_matches_manifest(ctx, user_record, plugin=plugin)
    confirm_text = (f"将{action_word}用户 {user_record.name} 的密钥：\n"
                    f"  名称：{key.name}\n"
                    f"  指纹：{fingerprint}\n"
                    f"  当前状态：{key.status} → {status}\n"
                    f"备份到：/aircreach/backups/{backup_name(status)}/")
    if strict and status in ("disabled", "revoked"):
        confirm_text += ("\n  注意：root 最严规则——已验证替代密钥在 live "
                         "文件里，且本次为显式确认（--confirm-root）。")
    _confirm(yes, confirm_text)
    new_keys = []
    for item in user_record.keys:
        if item.fingerprint == fingerprint:
            new_keys.append(ssh_domain.SshKeyRecord(
                name=item.name, fingerprint=item.fingerprint,
                type=item.type, comment=item.comment,
                public_key=item.public_key, options=item.options,
                added_at=item.added_at,
                added_by=item.added_by, purpose=item.purpose,
                status=status, expires_at=item.expires_at,
                last_seen_at=item.last_seen_at,
                last_seen_from=item.last_seen_from))
        else:
            new_keys.append(item)
    new_record = user_domain.UserRecord(
        name=user_record.name, uid=user_record.uid, home=user_record.home,
        shell=user_record.shell, managed=user_record.managed,
        login_allowed=user_record.login_allowed,
        policy=user_record.policy,
        keys=new_keys, key_count=user_record.key_count,
        note=user_record.note)
    old_lines = _plugin(plugin).read_key_lines(ctx, user_record.name)
    try:
        result, backup_dir = _rewrite_authorized_keys(
            ctx, new_record, status, plugin=plugin,
            confirm_root=confirm_root)
    except Exception:
        raise
    try:
        section.users = [new_record if u.name == user_record.name else u
                         for u in section.users]
        _save_and_verify(ctx, section, new_record)
    except Exception:
        _plugin(plugin).write_key_lines(
            ctx, user_record.name, old_lines, backup_name("rollback"),
            confirm_root=confirm_root)
        raise
    print(f"已{action_word}密钥 {key.name}（{fingerprint}），"
          f"备份在 {backup_dir}。改后 live 指纹：")
    _print_fingerprints(ctx, user_record.name, plugin=plugin)
    # Phase 6：写操作成功后记一笔事件（附加通知，不替代返回值）。
    _status_kind = {"disabled": "ssh.key_disabled",
                    "active": "ssh.key_enabled",
                    "revoked": "ssh.key_revoked"}.get(status)
    if _status_kind is not None:
        events_emitter.emit(ctx, source="ssh", kind=_status_kind,
                            severity="info", subject=fingerprint,
                            payload={"user": user_record.name,
                                     "key_name": key.name})
    return result


def rotate_key(ctx, user, old_fingerprint, new_key_line, purpose, yes=False,
               confirm_root=False, plugin=None):
    """轮换：先加新 key 并验证，再吊销旧 key。

    Phase 16 R-08：包进 @transactional——第 3 步（吊销旧 key）失败
    时补偿动作把新 key 吊销掉，回到“只有旧 key”的改前状态，不留
    “新旧两把都 active”的一半状态；第 2 步验证失败同样回滚。
    两步之间旧 key 仍在，任何时候不断掉唯一登录 key；root 轮换时
    吊销旧 key 同样受最严规则（须显式 --confirm-root），补偿吊销
    新 key 时同样带上它。
    所有权边界：旧 key 必须是 airctl 创建的（added_by=airctl），
    否则在第一步之前就拒绝——不先加新 key 再发现旧 key 动不了。
    """
    from .transaction import current_transaction, transactional

    @transactional("ssh.rotate")
    def _rotate():
        return _rotate_inner(ctx, user, old_fingerprint, new_key_line,
                             purpose, yes=yes, confirm_root=confirm_root,
                             plugin=plugin)

    return _rotate()


def _rotate_inner(ctx, user, old_fingerprint, new_key_line, purpose,
                  yes=False, confirm_root=False, plugin=None):
    from .transaction import current_transaction
    # Phase 16 R-11：入口先跑校验链 `ssh.rotate`（用户名 + 新公钥行
    # + 旧指纹格式），再碰清单；链返回规范化后的 parsed，直接用它。
    from ..domain.validation_chain import run_chain
    parsed = run_chain("ssh.rotate",
                       {"user": user, "old_fingerprint": old_fingerprint,
                        "key_line": new_key_line})["public_key_line"]
    section = load_ssh_section(ctx)
    record = section.find_user(user)
    if record is None:
        raise ValidationError(f"清单里没有用户 {user}。")
    if not record.managed:
        raise ValidationError(f"用户 {user} 不是 airctl 托管用户。")
    if not record.login_allowed:
        raise ValidationError(
            f"用户 {user} 不作 SSH 登录（策略：{record.policy or '未登记'}），"
            f"拒绝轮换密钥。")
    _draft, error = ssh_domain.check_rotate(record, old_fingerprint, parsed)
    if error:
        raise ValidationError(error)
    old_key = record.find_key(old_fingerprint)
    ok, reason = ssh_domain.can_modify_key(old_key)
    if not ok:
        raise ValidationError(reason)
    _confirm(yes, f"将轮换用户 {user} 的密钥：\n"
                  f"  旧：{old_key.name}（{old_fingerprint}）\n"
                  f"  新：{parsed['type']}，注释：{parsed['comment'] or '无'}，"
                  f"指纹：{parsed['fingerprint']}\n"
                  f"顺序：先加新 key 并验证，再吊销旧 key。\n"
                  f"备份到：/aircreach/backups/{backup_name('rotate')}/")
    print("第 1 步：添加新密钥……")
    add_key(ctx, user, new_key_line, purpose or f"轮换替代 {old_key.name}",
            name=parsed["comment"] or None, yes=True, plugin=plugin,
            confirm_root=confirm_root)
    # 补偿：后续任一步失败，把刚加的新 key 吊销掉（回到只有旧 key）。
    tx = current_transaction()
    if tx is not None:
        new_fingerprint = parsed["fingerprint"]

        def _undo_add():
            set_key_status(ctx, new_fingerprint, "revoked", yes=True,
                           confirm_root=confirm_root, plugin=plugin)

        tx.compensate(_undo_add, "吊销新加的密钥")
    print("第 2 步：验证新密钥在 live 文件里……")
    live = _live_fingerprints(ctx, user, plugin=plugin)
    if parsed["fingerprint"] not in live:
        raise ValidationError(
            f"新密钥 {parsed['fingerprint']} 未出现在 live 文件里，"
            f"旧密钥未动（仍 active），请核查后再手动吊销旧密钥。")
    print("第 3 步：吊销旧密钥……")
    set_key_status(ctx, old_fingerprint, "revoked", yes=True,
                   confirm_root=confirm_root, plugin=plugin)
    print(f"轮换完成：新密钥 {parsed['fingerprint']} active，"
          f"旧密钥 {old_fingerprint} revoked。")
    # Phase 6：轮换本身也是一件事（add + revoke 各已记一笔，这里
    # 只记轮换的关联，不重复记密钥内容）。
    events_emitter.emit(ctx, source="ssh", kind="ssh.key_rotated",
                        severity="info", subject=parsed["fingerprint"],
                        payload={"user": user,
                                 "old_fingerprint": old_fingerprint,
                                 "new_fingerprint": parsed["fingerprint"]})
    return {"old": old_fingerprint, "new": parsed["fingerprint"]}


def list_ssh(ctx, plugin=None):
    """扩展版 ssh list：live 发现 + 清单登记对照。

    每把 live key 标出清单状态（active/disabled/未登记）；
    清单里 revoked 的 key 单独列出（已从文件移除，仅留历史）。
    全用户模型：每个用户都列指纹与策略，不再有“只记数量”的用户。
    公钥全文不打印。
    Q3（Phase 7）：每把已登记的 key 另起一行标出 added_at / origin /
    status / last_seen；last_seen 只有 LogLevel=VERBOSE 时才可从
    日志算出，否则如实报 unknown（sshd LogLevel not VERBOSE），
    不编造。本函数不改 sshd LogLevel。
    """
    section = load_ssh_section(ctx)
    snapshot, drift, degraded = ssh_discovery.discover(ctx)
    lines = ["== SSH：登录用户与密钥（只显示指纹，不打印公钥）=="]
    for item in snapshot.get("users", []):
        name = item["name"]
        record = section.find_user(name) if section else None
        login = ("可登录" if (record.login_allowed if record is not None
                              else True) else "不登录")
        lines.append(f"- {name} (uid {item['uid']}, 托管, {login})：")
        if record is not None and record.policy:
            lines.append(f"    策略：{record.policy}")
        if not item["authorized_keys_exists"]:
            lines.append(f"    无 authorized_keys"
                         + (f"；{item['note']}" if item.get("note") else ""))
            continue
        loglevel = (snapshot.get("sshd") or {}).get("loglevel", "")
        for key in item.get("keys", []):
            status = "未登记"
            found = None
            if record is not None:
                found = record.find_key(key["fingerprint"])
                if found is not None:
                    status = found.status
            lines.append(f"    {key['fingerprint']} {key['comment']} "
                         f"({key['type']}) [{status}]")
            if found is not None:
                info = ssh_domain.key_info_display(found, loglevel=loglevel)
                lines.append(
                    f"      added_at={info['added_at'] or '未知'} "
                    f"origin={info['origin'] or '未知'} "
                    f"status={info['status']} "
                    f"last_seen={info['last_seen']}")
        if record is not None:
            revoked = [k for k in record.keys if k.status == "revoked"]
            disabled = [k for k in record.keys if k.status == "disabled"]
            for key in disabled:
                lines.append(f"    {key.fingerprint} {key.comment} "
                             f"({key.type}) [disabled，未在 live 文件里"
                             f"显示为 active]")
            for key in revoked:
                lines.append(f"    {key.fingerprint} {key.comment} "
                             f"({key.type}) [revoked，已从文件移除，仅留记录]")
    sshd = snapshot.get("sshd") or {}
    if sshd:
        lines.append(
            f"sshd：端口 {sshd.get('port')}，"
            f"PermitRootLogin {sshd.get('permit_root_login')}，"
            f"PasswordAuthentication {sshd.get('password_authentication')}，"
            f"PubkeyAuthentication {sshd.get('pubkey_authentication')}，"
            f"配置校验 {'通过' if sshd.get('config_valid') else '未通过'}")
    if drift:
        lines.append(f"== SSH 差异（{len(drift)} 项）==")
        for item in drift:
            lines.append(f"  ! [{item.severity}] {item.kind}: {item.detail}")
    for note in degraded:
        lines.append(f"注：{note}")
    return lines
