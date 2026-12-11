"""计划器（L3，Phase 10 R-04，精修行 5）。

职责：由期望 + live 生成带 hash 的 plan（domain/plan.py 的数据
对象），并在 apply 前重算 live 摘要、拒绝过期 plan。
本模块不执行写操作：执行仍在各写命令的 L3 用例里（ssh_keys /
sshd_config / service_manager），plan 只是它们之间的契约。

live_hash 的定义（各命令专属，只含与本次写相关的 live 状态）：
- ssh add：某用户 live authorized_keys 的 active 指纹集合 +
  清单 ssh 段的规范 JSON。live 里多/少一把 key，或清单 ssh 段
  被别的进程改过，plan 都过期。
- sshd config set：live 生效的托管值 + drop-in 现有设置 +
  配置 hash。别人改了 sshd 或 drop-in，plan 过期。
- service install：该记录的 service_unit / unit_origin /
  unit_hash / status + 磁盘上 airctl-<name>.service 的文件 hash。
  记录被改过、或 unit 文件已被人装过，plan 过期。

--plan（只看计划不执行）与正常执行共用同一 builder：正常执行
时先打印 plan、再确认、apply 前再验一次 live_hash；--plan 时
只打印 plan 就返回，不确认、不执行、不写任何东西。
"""
import json
from datetime import datetime, timezone

from ..domain.plan import Plan, PlanStep, content_hash
from ..platform import manifest_store as manifest_mod


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def print_plan(plan):
    """打印 plan：人读摘要 + 机器读 JSON（含 hash）。"""
    print("== 计划（plan/apply 分离，Phase 10 R-04）==")
    print(f"  类型：{plan.kind}；主体：{plan.subject}")
    print(f"  hash：{plan.hash}")
    print(f"  生成时间：{plan.created_at}")
    print("  步骤：")
    for step in plan.steps:
        params = ", ".join(f"{k}={v}" for k, v in step.params.items())
        print(f"    - {step.action} {step.target}"
              + (f"（{params}）" if params else ""))
    print(f"  改前：{json.dumps(plan.before, ensure_ascii=False)}")
    print(f"  改后：{json.dumps(plan.after, ensure_ascii=False)}")
    if plan.rollback:
        print("  回滚：")
        for step in plan.rollback:
            print(f"    - {step.action} {step.target}")
    print("  完整计划（JSON）：")
    print(json.dumps(plan.as_dict(), ensure_ascii=False, indent=2))


def build_noop_plan(kind, subject, before):
    """差值为空的 plan：步骤为空，改前即改后（changed=false 的凭证）。"""
    return Plan(kind=kind, subject=subject, steps=[],
                before=dict(before), after=dict(before), rollback=[],
                live_hash=content_hash(before),
                created_at=_now()).seal()


def check_plan_fresh(plan, current_live_hash):
    """apply 前的 TOCTOU 检查：hash + live 摘要都对不上就拒绝。"""
    plan.verify_live(current_live_hash)


# -- ssh add ----------------------------------------------------------

def ssh_add_live_hash(ctx, user, plugin):
    """ssh add 的 live 摘要：live 指纹 + 清单 ssh 段。"""
    from . import ssh_keys
    live = sorted(ssh_keys._live_fingerprints(ctx, user, plugin=plugin))
    raw = manifest_mod.load_ssh_section(ctx)
    return content_hash({"live_fingerprints": live,
                         "manifest_ssh": raw})


def build_ssh_add_plan(ctx, user, parsed, key_name, purpose, plugin):
    """parsed：domain/ssh.parse_public_key_line 的结果 dict。"""
    from . import ssh_keys
    section = ssh_keys.load_ssh_section(ctx)
    record = section.find_user(user)
    before = {
        "user": user,
        "live_fingerprints": sorted(
            ssh_keys._live_fingerprints(ctx, user, plugin=plugin)),
        "manifest_fingerprints": sorted(
            k.fingerprint for k in record.keys),
        "key_count": len(record.keys),
    }
    after = dict(before)
    after["manifest_fingerprints"] = sorted(
        before["manifest_fingerprints"] + [parsed["fingerprint"]])
    after["key_count"] = len(record.keys) + 1
    live_hash = ssh_add_live_hash(ctx, user, plugin)
    return Plan(
        kind="ssh-add", subject=f"{user}:{parsed['fingerprint']}",
        steps=[PlanStep("write_authorized_keys", user,
                        {"key_name": key_name,
                         "fingerprint": parsed["fingerprint"],
                         "type": parsed["type"]}),
               PlanStep("save_manifest_ssh_section", user, {}),
               PlanStep("verify_live_fingerprints", user, {})],
        before=before, after=after,
        rollback=[PlanStep("write_authorized_keys", user,
                           {"restore": "previous_lines"})],
        live_hash=live_hash, created_at=_now()).seal()


# -- sshd config set ---------------------------------------------------

def sshd_live_hash(ctx, plugin):
    """sshd config set 的 live 摘要：生效托管值 + drop-in + 配置 hash。"""
    from . import sshd_config
    live = sshd_config._live_sshd(ctx, plugin=plugin)
    drop_in = sshd_config._read_drop_in(ctx, plugin=plugin)
    return content_hash({
        "effective": live.get("effective") or {},
        "drop_in_settings": drop_in.get("settings") or {},
        "config_hash": live.get("config_hash", ""),
    })


def build_sshd_set_plan(ctx, key, canonical, old_effective,
                        old_drop_in_value, plugin):
    live_hash = sshd_live_hash(ctx, plugin)
    before = {"setting": key, "effective_value": old_effective,
              "drop_in_value": old_drop_in_value}
    after = {"setting": key, "effective_value": canonical,
             "drop_in_value": canonical}
    return Plan(
        kind="sshd-config-set", subject=f"sshd:{key}",
        steps=[PlanStep("write_drop_in", key, {"value": canonical}),
               PlanStep("sshd_config_test", key, {}),
               PlanStep("reload_sshd", key, {}),
               PlanStep("verify_effective_value", key,
                        {"value": canonical}),
               PlanStep("save_manifest_sshd_snapshot", key, {})],
        before=before, after=after,
        rollback=[PlanStep("write_drop_in", key,
                           {"value": old_drop_in_value,
                            "delete_if_null": old_drop_in_value is None})],
        live_hash=live_hash, created_at=_now()).seal()


# -- service install ---------------------------------------------------

def service_install_live_hash(ctx, name, unit_hash_of=None):
    """service install 的 live 摘要：记录关键字段 + 磁盘 unit 文件 hash。

    unit_hash_of：unit 名 → sha256 的函数（ServiceManager 传自己的后端；
    默认经 broker 读，含秘密的 unit 是 0600，ops 读不到）。"""
    records = manifest_mod.load_manifest(ctx)
    record = next((r for r in records if r.name == name), None)
    if unit_hash_of is None:
        from ..plugins.systemd import unit_file_hash

        def unit_hash_of(unit):
            return unit_file_hash(ctx, unit)
    unit_hash = unit_hash_of(f"airctl-{name}.service")
    before = {
        "name": name,
        "service_unit": record.service_unit if record else None,
        "unit_origin": record.unit_origin if record else None,
        "unit_hash": record.unit_hash if record else None,
        "status": record.status if record else None,
        "disk_unit_hash": unit_hash,
    }
    return content_hash(before), before


def build_service_install_plan(ctx, name, unit_hash_of=None):
    """记录必须已登记且未装 unit；校验失败直接抛错（与 install 同规则）。"""
    live_hash, before = service_install_live_hash(ctx, name, unit_hash_of)
    after = dict(before)
    after["service_unit"] = f"airctl-{name}.service"
    after["unit_origin"] = "managed"
    after["status"] = "active"
    after["disk_unit_hash"] = "(new unit file)"
    return Plan(
        kind="service-install", subject=name,
        steps=[PlanStep("render_unit", name,
                        {"unit": f"airctl-{name}.service"}),
               PlanStep("enable_and_start_unit", name, {}),
               PlanStep("verify_active", name, {}),
               PlanStep("save_manifest", name,
                        {"service_unit": f"airctl-{name}.service",
                         "unit_origin": "managed", "status": "active"})],
        before=before, after=after,
        rollback=[PlanStep("remove_unit", name, {})],
        live_hash=live_hash, created_at=_now()).seal()
