"""健康聚合（L3，Phase 13，精修 R-10 的第一步）。

`airctl health` 与 `interfaces/api.py::health()` 共用同一函数
（R-10 的“CLI 与 HTTP 共用同一 L3 函数”，api 驱动端口重写本身
仍是 P1 待办，这里只先把 health() 接上同一聚合）。

只读：不写统一日志、不写清单、不改任何状态——health 是观测，
不是写操作，所以它自己不进审计（读命令不在 AUDITED_COMMANDS
表里），也不往日志里写“探针”记录（写一条就污染一次审计）。

检查项（每项都是“能读就报、读不到就明说”，不静默降级）：
- unified_log：hash 链校验（verify）+ 记录数 + 损坏行数。
- audit_gaps：缺口摘要（日志内缺口事件 + 落点文件双失败），
  数据来自事件投影 + 落点文件读口——本模块不 import 审计包
  （Phase 9 非侵入扫描禁 services/* import audit），只读日志。
- last_audit_append：最近一次审计追加的结果。派生值，不是实
  测探针：无缺口且日志可读 → ok；有缺口 → failed（取最近一次
  缺口的时间与原因）；日志不可读 → unknown。
- manifest_lock：锁文件存在性、mode、属主。mode 须是 0660
  （Phase 12 的自愈值）；不是 → degraded；文件尚未创建 →
  unknown（还没写过东西，不等于坏了）。
- manifest：清单可读、可解析为 JSON。读不出 → down。

总体状态见 domain/health.py::overall_status。
"""
import os
import pwd
import stat
from datetime import datetime, timezone

from ..domain import health as health_domain
from ..events.services import emitter as events_emitter
from ..events.services import event_projection as projection
from ..log.infrastructure.unified_log import (
    UnifiedLog,
    log_path_for,
    read_unrecorded_gaps,
)
from ..platform import locking as locking_mod

EXPECTED_LOCK_MODE = 0o660


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Phase 19：确认记录的审计动作名（与
# audit/services/audit_service.py::GAP_ACK_ACTION 同值，此处复述
# 而不 import 审计包——Phase 9 非侵入扫描禁 services/* import
# audit；健康只读统一日志里的审计投影，不走审计包）。
_GAP_ACK_ACTION = "audit.gap_acknowledge"


def _gap_acknowledgements(ctx):
    """读统一日志里的确认记录（只读，不 import 审计包）。

    返回 projection.audit_gap_summary 要的 acknowledgements 列表：
    每条 {gap_ref, gap_at, acknowledged_at, acknowledged_by,
    reason}。读失败返回 []（确认读不到时缺口按未确认计——不知道
    就是不知道，不把缺口算成已确认）。"""
    try:
        entries, _corrupt = UnifiedLog(log_path_for(ctx)).query(
            entry_kind="audit", action=_GAP_ACK_ACTION)
    except Exception:
        return []
    acknowledgements = []
    for entry in entries:
        after = entry.after or {}
        acknowledgements.append({
            "gap_ref": entry.subject,
            "gap_at": after.get("gap_at"),
            "acknowledged_at": entry.timestamp,
            "acknowledged_by": entry.invoked_by or entry.actor,
            "reason": entry.reason})
    return acknowledgements


def _last_append_from_summary(summary):
    """由缺口摘要派生“最近一次审计追加”的结果。

    只有未确认的缺口才算“最近一次追加失败”：有未确认缺口时取最
    近一次未确认缺口的时间与原因；缺口全已确认时追加失败仍是历史
    事实（确认不改写历史），状态仍为 failed，但 detail 写明缺口已
    确认——健康总体只看 down / degraded，所以它不拉低总体；零缺
    口且日志不可读时才是 unknown（那时既无失败证据，也无法确认成功）。
    """
    unacknowledged = summary.get("unacknowledged") or []
    if unacknowledged:
        last = sorted(unacknowledged, key=lambda item: str(item.get("at") or ""))[-1]
        return {"status": "failed", "at": last.get("at"),
                "reason": last.get("reason"),
                "detail": f"最近一次审计追加失败于 {last.get('at')}。"}
    if summary.get("total_gaps", 0) == 0:
        if not summary.get("log_readable", False):
            return {"status": "unknown", "at": None, "reason": None,
                    "detail": "统一日志不可读，无法判断最近一次追加。"}
        return {"status": "ok", "at": None, "reason": None,
                "detail": "未记录到审计追加失败。"}
    last_ack = (summary.get("acknowledged") or [])[-1]
    return {"status": "failed",
            "at": last_ack.get("gap_at"),
            "reason": last_ack.get("gap_reason"),
            "detail": (f"最近一次审计追加失败于 {last_ack.get('gap_at')}，"
                       "缺口已确认（确认不改写历史，见 ADR-011）。")}


def collect_health(ctx):
    """聚合全部健康检查，返回可直接 json.dumps 的 dict。

    形状：{"status": UP|DEGRADED|DOWN, "generated_at": ..., "checks":
    {"unified_log": {...}, "audit_gaps": {...},
    "last_audit_append": {...}, "manifest_lock": {...},
    "manifest": {...}}}。每项 check 含 status + detail + data。
    """
    checks = {}

    # 统一日志：hash 链 + 计数。
    try:
        result = UnifiedLog(log_path_for(ctx)).verify()
        checks["unified_log"] = health_domain.CheckResult(
            name="unified_log",
            status="ok" if result["ok"] else "down",
            detail=("hash 链通过，%d 条记录" % result["count"]
                    if result["ok"]
                    else "hash 链未通过或有损坏行"),
            data={"records": result["count"],
                  "corrupt": result["corrupt"],
                  "errors": len(result["errors"]),
                  "first_seq": result["first_seq"],
                  "last_seq": result["last_seq"]})
    except Exception as exc:
        checks["unified_log"] = health_domain.CheckResult(
            name="unified_log", status="down",
            detail=f"统一日志不可读：{exc}",
            data={"records": 0, "corrupt": 0, "errors": 0,
                  "first_seq": None, "last_seq": None})

    # 审计缺口：日志内缺口事件 + 落点文件（只读，不 import 审计包）。
    # Phase 19：只有未确认的缺口才拉低健康——已确认的缺口仍在
    # total_gaps 里（事实没变），但状态只看 unacknowledged_gaps。
    try:
        events, _corrupt = events_emitter.list_events(ctx)
        unrecorded, _gap_corrupt = read_unrecorded_gaps(log_path_for(ctx))
        summary = projection.audit_gap_summary(
            events, unrecorded, corrupt=_corrupt,
            acknowledgements=_gap_acknowledgements(ctx))
    except Exception as exc:
        summary = {"gap_events": 0, "gap_event_last_at": None,
                   "gap_event_last_reason": None, "unrecorded_gaps": 0,
                   "unrecorded_last_at": None,
                   "unrecorded_last_reason": None, "total_gaps": 0,
                   "acknowledged_gaps": 0, "unacknowledged_gaps": 0,
                   "acknowledged": [], "unacknowledged": [],
                   "log_readable": False}
        gap_detail = f"缺口摘要不可读：{exc}"
        checks["audit_gaps"] = health_domain.CheckResult(
            name="audit_gaps", status="unknown", detail=gap_detail,
            data=dict(summary))
    else:
        total = summary["total_gaps"]
        unacked = summary["unacknowledged_gaps"]
        acked = summary["acknowledged_gaps"]
        checks["audit_gaps"] = health_domain.CheckResult(
            name="audit_gaps",
            status="ok" if unacked == 0 else "degraded",
            detail=("无审计缺口" if total == 0
                    else (f"审计缺口 {total} 条，全部已确认"
                          if unacked == 0 else
                          f"审计缺口 {total} 条（未确认 {unacked} 条，"
                          f"已确认 {acked} 条）")),
            data=dict(summary))
    last_append = _last_append_from_summary(summary)
    checks["last_audit_append"] = health_domain.CheckResult(
        name="last_audit_append", status=last_append["status"],
        detail=last_append["detail"],
        data={"status": last_append["status"],
              "at": last_append["at"], "reason": last_append["reason"]})

    # 锁文件：存在性、mode、属主。
    lock_path = locking_mod.lock_path_for(ctx)
    try:
        st = os.stat(lock_path)
        mode = stat.S_IMODE(st.st_mode)
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except (KeyError, OverflowError):
            owner = str(st.st_uid)
        lock_ok = mode == EXPECTED_LOCK_MODE
        checks["manifest_lock"] = health_domain.CheckResult(
            name="manifest_lock",
            status="ok" if lock_ok else "degraded",
            detail=(f"锁文件 mode {mode:04o}，属主 {owner}"
                    if lock_ok else
                    f"锁文件 mode {mode:04o}（期望 0660），属主 {owner}"),
            data={"path": str(lock_path), "exists": True,
                  "mode": "%04o" % mode, "owner": owner})
    except FileNotFoundError:
        checks["manifest_lock"] = health_domain.CheckResult(
            name="manifest_lock", status="unknown",
            detail="锁文件尚未创建（尚未有写操作创建它）。",
            data={"path": str(lock_path), "exists": False,
                  "mode": None, "owner": None})
    except OSError as exc:
        checks["manifest_lock"] = health_domain.CheckResult(
            name="manifest_lock", status="unknown",
            detail=f"锁文件不可读：{exc}",
            data={"path": str(lock_path), "exists": None,
                  "mode": None, "owner": None})

    # 清单：可读、可解析为 JSON（只读原始 JSON，不经 load_manifest
    # 的严格模型校验——health 是“清单文件可读吗”的探针，不是模型
    # 校验；读文件走 platform fs，不直接 open，见 R-07 架构测试）。
    try:
        import json as _json

        from ..platform import fs as _fs
        path = _fs.safe_path(ctx.root, ctx.manifest_path)
        manifest = _json.loads(path.read_text(encoding="utf-8"))
        services = manifest.get("services", [])
        checks["manifest"] = health_domain.CheckResult(
            name="manifest", status="ok",
            detail=f"清单可读，{len(services)} 条服务记录。",
            data={"path": str(ctx.manifest_path),
                  "services": len(services)})
    except Exception as exc:
        checks["manifest"] = health_domain.CheckResult(
            name="manifest", status="down",
            detail=f"清单不可读：{exc}",
            data={"path": str(ctx.manifest_path), "services": 0})

    ordered = [checks[name] for name in (
        "unified_log", "audit_gaps", "last_audit_append",
        "manifest_lock", "manifest")]
    return {
        "status": health_domain.overall_status(ordered),
        "generated_at": _now_iso(),
        "checks": {
            name: {"status": item.status, "detail": item.detail,
                   "data": item.data}
            for name, item in checks.items()
        },
    }


def health_status_is_down(report):
    """health 报告的总体状态是否为 DOWN（CLI 据此定退出码）。"""
    return report.get("status") == "DOWN"
