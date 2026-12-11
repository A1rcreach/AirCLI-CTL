"""sshd 配置管理用例层（Phase 4 写操作，Phase 7 归属 User 模块）。

编排：domain/ssh（纯函数校验与渲染）→ plugins/ssh.SshAuthPlugin
（AuthPlugin 的 SSH 实现，唯一拼 sshd.* 特权请求的地方）→
domain/manifest（清单 sshd 快照）。写操作经插件调特权 helper
（sshd.config / sshd.reload / sshd.read_config / sshd.pins）。
本模块不直接拼 action 名与 payload（设计 §9.4 第 6 条）。

写操作顺序（每次都一样）：domain 层先校验（禁区与非托管直接拒绝，
连特权 helper 都不调）→ 读 live 生效值与现有 drop-in → 用户确认
→ 备份清单 ssh 段快照 → 特权 helper 合并写 drop-in（helper 内再备
份旧 drop-in、sshd -t、reload、sshd -T 校验生效值，不符回滚）→
校验通过后再保存清单 sshd 快照 → 清单保存失败时按改前 drop-in
状态回滚（在 drop-in 里就设回旧值，不在就删掉该项）。

安全红线：本模块不改任何 live sshd 值以外的东西——不直接改
/etc/ssh/sshd_config 本体，不碰 60-cloudimg-settings.conf，不提供
restart（只有 reload）。PermitRootLogin 的改动本身在技术上是允许
的（它是托管设置），但改之前必须先有用户决定（设计开放问题 Q1：
/root/.ssh/authorized_keys 存在）；Phase 4 只建能力、做等值验证，
不在本服务器上改任何生效值。
"""
import json
from datetime import datetime, timezone

from ..platform import manifest_store as manifest_mod
from ..domain import ssh as ssh_domain
from ..domain import user as user_domain
from ..domain.errors import ValidationError
from ..events.services import emitter as events_emitter
from . import ssh_discovery
from .ssh_keys import (_backup_dir, _plugin, _snapshot_manifest_ssh,
                      backup_name)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _live_sshd(ctx, plugin=None):
    """读 live sshd 生效配置（经插件 sshd.test，只读）。"""
    return _plugin(plugin).read_sshd(ctx)


def _read_drop_in(ctx, plugin=None):
    """读现有 drop-in（经插件 sshd.read_config，只读）。"""
    return _plugin(plugin).read_drop_in(ctx)


def _update_manifest_sshd_snapshot(ctx, live):
    """用 live 生效值刷新清单 sshd 快照（7 项托管值 + hash + 来源）。

    清单里没有 ssh 段时不新建——sshd 快照只在已有 ssh 段上更新，
    不凭空造登记。
    """
    raw = manifest_mod.load_ssh_section(ctx)
    if raw is None:
        raise ValidationError("清单里还没有 ssh 段，先种子化再改 sshd 配置。")
    section = user_domain.UserSection.from_dict(raw)
    managed = live.get("managed") or {}
    # live.get("managed") 只有托管项；sshd -T 全量在 effective 里，
    # managed 不全时用 effective 补。
    if len(managed) < len(ssh_domain.MANAGED_SSHD_SETTINGS):
        effective = live.get("effective") or {}
        managed = {k: effective.get(k, "") for k in
                   ssh_domain.MANAGED_SSHD_SETTINGS}
    section.sshd = ssh_domain.manifest_sshd_snapshot(
        managed, live.get("config_hash", ""),
        live.get("config_sources", []), _now())
    manifest_mod.save_ssh_section(ctx, section.as_dict())
    return section.sshd


def test_config(ctx, plugin=None):
    """`airctl ssh config test`：sshd -t + sshd -T，只读。

    打印 config_valid 与生效的托管值；校验未通过返回 1。
    """
    live = _live_sshd(ctx, plugin=plugin)
    print(f"配置校验（sshd -t）：{'通过' if live.get('config_valid') else '未通过'}")
    managed = live.get("managed") or {}
    if not managed and live.get("effective"):
        effective = live["effective"]
        managed = {k: effective.get(k, "") for k in
                   ssh_domain.MANAGED_SSHD_SETTINGS}
    print("== sshd 生效配置（托管项）==")
    for key in ssh_domain.MANAGED_SSHD_SETTINGS:
        print(f"  {key}: {managed.get(key, '')}")
    print(f"配置 hash：{live.get('config_hash', '')}")
    print("配置来源：" + ", ".join(live.get("config_sources", []) or ["无"]))
    return 0 if live.get("config_valid") else 1


def show_config(ctx):
    """`airctl ssh config show`（Phase 4 扩展版）：生效配置 + 清单对照。

    在 Phase 1 的托管项/只读项/校验/hash/来源之外，加一行与清单
    sshd 快照的 drift 对照（sshd_config_changed 时列出原因）。
    """
    snapshot, drift, degraded = ssh_discovery.discover(ctx)
    sshd = snapshot.get("sshd")
    if sshd is None:
        print("sshd 配置未读到。")
        for note in degraded:
            print(f"注：{note}")
        return 1
    from ..domain.ssh import MANAGED_SSHD_SETTINGS, OBSERVED_SSHD_SETTINGS
    _KEY_MAP = {
        "port": "port",
        "permitrootlogin": "permit_root_login",
        "passwordauthentication": "password_authentication",
        "pubkeyauthentication": "pubkey_authentication",
        "maxauthtries": "max_auth_tries",
        "logingracetime": "login_grace_time",
        "clientaliveinterval": "client_alive_interval",
        "kbdinteractiveauthentication": "kbdinteractiveauthentication",
        "strictmodes": "strictmodes",
        "usepam": "usepam",
        "x11forwarding": "x11forwarding",
        "authorizedkeysfile": "authorizedkeysfile",
        "loglevel": "loglevel",
    }
    print("== sshd 生效配置（托管项）==")
    for key in MANAGED_SSHD_SETTINGS:
        print(f"  {key}: {sshd.get(_KEY_MAP[key], '')}")
    print("== sshd 生效配置（只读观测项）==")
    for key in OBSERVED_SSHD_SETTINGS:
        if key in MANAGED_SSHD_SETTINGS:
            continue
        print(f"  {key}: {sshd.get(_KEY_MAP[key], '')}")
    print(f"配置校验：{'通过' if sshd.get('config_valid') else '未通过'}")
    print(f"配置 hash：{sshd.get('config_hash', '')}")
    print("配置来源：" + ", ".join(sshd.get("config_sources", []) or ["无"]))
    config_drift = [d for d in drift if d.kind == "sshd_config_changed"]
    if config_drift:
        print("== 与清单快照的差异 ==")
        for item in config_drift:
            print(f"  ! [{item.severity}] {item.kind}: {item.detail}")
    else:
        print("与清单快照一致：无 sshd 配置差异。")
    for note in degraded:
        print(f"注：{note}")
    return 0


def set_config(ctx, setting, value, yes=False, plugin=None, plan_only=False):
    """`airctl ssh config set <设置> <值>`：单次只改一个托管设置。

    全流程：写 drop-in → sshd -t → reload → sshd -T 再校验 → 更新
    清单快照；任一步失败回滚 drop-in。--yes 只跳过确认，不跳过
    安全检查与校验。返回特权 helper 的校验结果。

    Phase 10 R-04：plan 先行——校验通过后生成带 hash 的 plan 并打印；
    --plan（plan_only）时只打印 plan 就返回；正常执行时确认后、写
    drop-in 前重算 live 摘要，过期就拒绝。

    Phase 16 R-08：包进 @transactional——drop-in 写成功后清单保存
    失败时，补偿动作把 drop-in 滚回改前值（替代以前的手写回滚；
    回滚本身失败时报 TransactionRollbackError）。
    """
    from .transaction import transactional

    @transactional("sshd.config.set")
    def _set():
        return _set_inner(ctx, setting, value, yes=yes, plugin=plugin,
                          plan_only=plan_only)

    return _set()


def _set_inner(ctx, setting, value, yes=False, plugin=None, plan_only=False):
    # Phase 16 R-11：入口先跑校验链 `sshd.config_set`（设置名 + 值，
    # 纯校验），再碰 live/清单；链返回 (小写 key, 规范化值)，直接用它。
    from ..domain.validation_chain import run_chain
    key, canonical = run_chain(
        "sshd.config_set", {"setting": setting, "value": value})["sshd_setting"]
    live = _live_sshd(ctx, plugin=plugin)
    effective = live.get("effective") or {}
    old_effective = str(effective.get(key, ""))
    drop_in = _read_drop_in(ctx, plugin=plugin)
    # Q5 预检（Phase 7）：写之前先查更早的 drop-in 是否已把该设置
    # 锁定在另一个值上（sshd 取字典序第一个值，写 99-airctl.conf
    # 不会生效）。锁定为不同值 → 拒绝并点名锁定文件；锁定为同一值 →
    # 提示后不写（changed=False）。
    pins = _plugin(plugin).read_pins(ctx).get("pins", [])
    conflict = ssh_domain.find_pinning_file(pins, key, canonical)
    if conflict is not None:
        pin_file, pin_value = conflict
        # Phase 11：拒绝原因里点名锁定文件。message 仍含完整原因；
        # safe_detail 只放可安全公开的细节（文件名 + 锁定值），CLI
        # 与审计 reason 只打印 safe_message + safe_detail，不打印 message。
        raise ValidationError(
            f"拒绝写入：{key} 已被更早的 drop-in {pin_file} 锁定为 "
            f"{pin_value}，写入 99-airctl.conf 不会生效（sshd 按字典序"
            f"取第一个值）。请先处理 {pin_file}，或改用锁定值 "
            f"{pin_value}。",
            safe_detail=f"锁定文件：{pin_file}（{key}={pin_value}）；"
                        "sshd 按字典序取第一个值，写入 99-airctl.conf "
                        "不会生效。")
    same_pin = ssh_domain.find_pinning_file(pins, key)
    if same_pin is not None:
        pin_file, pin_value = same_pin
        print(f"注意：{key} 已被更早的 drop-in {pin_file} 锁定为同一值 "
              f"{pin_value}，写入 99-airctl.conf 不会改变生效值，不写。")
        if plan_only:
            from . import planner as _planner
            _plan = _planner.build_noop_plan(
                "sshd-config-set", f"sshd:{key}",
                {"setting": key, "effective_value": old_effective,
                 "drop_in_value": old_drop_in_value,
                 "pinned_by": pin_file, "changed": False})
            _planner.print_plan(_plan)
        return {"changed": False, "settings": drop_in.get("settings") or {}}
    old_in_drop_in = key in (drop_in.get("settings") or {})
    old_drop_in_value = (drop_in.get("settings") or {}).get(key)
    if old_in_drop_in and old_drop_in_value == canonical:
        print(f"{key} 在 drop-in 里已经是 {canonical}，无需操作。")
        if plan_only:
            from . import planner as _planner
            _plan = _planner.build_noop_plan(
                "sshd-config-set", f"sshd:{key}",
                {"setting": key, "effective_value": old_effective,
                 "drop_in_value": old_drop_in_value, "changed": False})
            _planner.print_plan(_plan)
        return {"changed": False, "settings": drop_in.get("settings") or {}}
    if not old_in_drop_in and old_effective == canonical:
        print(f"注意：{key} 的 live 生效值已经是 {canonical}（来自主配置"
              f"或默认值），本次写入只是把它显式记进 drop-in，生效值不变。")
    # Phase 10 R-04：生成 plan 并打印；--plan 时只打印、不执行。
    from . import planner
    plan = planner.build_sshd_set_plan(ctx, key, canonical, old_effective,
                                       old_drop_in_value, plugin)
    planner.print_plan(plan)
    if plan_only:
        return plan.as_dict()
    name = backup_name("sshd-config")
    print(f"将设置 sshd {key}：{old_effective or '（未读到）'} → {canonical}")
    print(f"  写入：{ssh_domain.SSHD_DROP_IN_PATH}（只改 airctl 的 drop-in，"
          f"不动 sshd_config 本体与 60-cloudimg-settings.conf）")
    print("  流程：写 drop-in → sshd -t → systemctl reload ssh（不是 "
          "restart，不断已建立的连接）→ sshd -T 再校验生效值")
    print(f"备份到：/aircreach/backups/{name}/（清单 ssh 段快照 + 旧 drop-in）")
    if not yes:
        answer = input("确认继续？[y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            from ..domain.errors import ConfirmationError
            raise ConfirmationError("操作未获确认，已取消。")
    # apply 前的 TOCTOU 检查：确认期间 live 或 drop-in 变了就拒绝。
    planner.check_plan_fresh(plan, planner.sshd_live_hash(ctx, plugin))
    backup_dir = _backup_dir(ctx, name)
    _snapshot_manifest_ssh(ctx, backup_dir)
    result = _plugin(plugin).write_sshd_settings(
        ctx, {key: canonical}, name)
    returned_managed = result.get("managed") or {}
    if str(returned_managed.get(key, "")) != canonical:
        # root 侧已回滚；这里只报错，不再二次回滚。
        raise ValidationError(
            f"写入后生效值与预期不符（{key} 预期 {canonical}，实测 "
            f"{returned_managed.get(key, '')}）；特权 helper 已回滚。")
    # 补偿：drop-in 已写，后续清单保存失败时把 drop-in 滚回改前值
    #（在 drop-in 里就设回旧值，不在就删掉该项）。
    from .transaction import current_transaction
    tx = current_transaction()
    if tx is not None:
        rollback = ({key: old_drop_in_value} if old_in_drop_in
                    else {key: None})

        def _undo_write():
            _plugin(plugin).write_sshd_settings(
                ctx, rollback, backup_name("rollback"))

        tx.compensate(_undo_write, "把 drop-in 滚回改前值")
    # 清单保存失败：异常直接抛，@transactional 的补偿回滚 drop-in。
    snapshot = _update_manifest_sshd_snapshot(ctx, result)
    print(f"已设置 {key} = {canonical}，sshd 已 reload 并校验通过。")
    print(f"配置 hash：{snapshot.get('config_hash', '')}")
    print(f"备份在 {backup_dir}。")
    # Phase 6：写操作成功后记一笔事件（附加通知，不替代返回值）。
    # payload 只放设置名与新旧值（托管设置的值不是秘密）。
    events_emitter.emit(ctx, source="ssh", kind="ssh.sshd_config_changed",
                        severity="warn", subject="sshd",
                        payload={"setting": key, "old_value": old_effective,
                                 "new_value": canonical})
    return result
