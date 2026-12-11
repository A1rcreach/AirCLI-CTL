"""驱动端口（L4，Phase 16 R-10，精修行 10）：CLI 之外的第二入口。

同一套 L3 用例，两种调用方式：CLI 是“解析参数 → 调 api →
打印”的薄壳；api 是给脚本/外部调用准备的函数入口。两者结果
必须一致（tests/test_phase16_p1.py::TestR10CliApiAgreement
守住这一点）——CLI 里不允许再有一份自己的查询逻辑。

health() 是 Phase 13 已做的第一步（与 `airctl health` 共用
services/health.py::collect_health），本期补齐其余四个。
"""


def health(ctx):
    """机器可读的健康聚合（与 `airctl health` 同一 L3 函数）。"""
    from ..services import health as health_mod
    return health_mod.collect_health(ctx)


def info(ctx):
    """控制面配置（与 `airctl config` 同一 L3 函数）。"""
    from ..services import info as info_mod
    return info_mod.collect_info(ctx)


def list_services(ctx):
    """已登记服务的文本行（与 `airctl list` 同一 L3 函数）。"""
    from ..services import listing as listing_mod
    return listing_mod.list_services(ctx)


def ssh_list(ctx):
    """登录用户与密钥指纹的文本行（与 `airctl ssh list` 同一 L3）。"""
    from ..services.user import UserService
    return UserService(ctx).list_ssh()


def events_list(ctx, kind=None, severity=None, subject=None, since=None,
                limit=None):
    """统一日志里的事件（与 `airctl events list` 同一 L3 函数）。

    since 是 datetime（CLI 的 _parse_since 负责把 --since 字符串
    解析成它）；limit 是条数（取最后 N 条；0 或负数取空）。
    返回 {"events": [Event...], "corrupt": <跳过的损坏行数>}。
    """
    from ..events.services import emitter as events_emitter
    events, corrupt = events_emitter.list_events(ctx)
    if kind is not None:
        events = [e for e in events if e.kind == kind]
    if severity is not None:
        events = [e for e in events if e.severity == severity]
    if since is not None:
        from datetime import datetime as _dt
        events = [e for e in events
                  if _dt.fromisoformat(e.timestamp.replace("Z", "+00:00"))
                  >= since]
    if subject is not None:
        events = [e for e in events if e.subject == subject]
    if limit is not None:
        events = events[-limit:] if limit > 0 else []
    return {"events": events, "corrupt": corrupt}


def available_operations():
    from ..services import installer, lifecycle, registration, service_manager, storage
    return {
        "install": installer.create_installer,
        "register_service": registration.apply,
        "service_manager": service_manager.ServiceManager,
        "backup": storage.backup_service,
        "migrate": storage.migrate_service,
        "init": lifecycle.do_init,
        "uninstall": lifecycle.do_uninstall,
    }
