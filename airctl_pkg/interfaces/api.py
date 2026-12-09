"""预留 API 层：复用同一套 service 用例，不另行管理服务进程。"""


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
