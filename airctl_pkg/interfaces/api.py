"""预留的网页层（api）。

设计：网页服务调同一套 services（installer / scaffolder / lifecycle），
不碰 core 逻辑。以后接 FastAPI/Flask 时，在这里把 service 函数包成 HTTP 接口，
例如：
    POST /api/install  -> installer.create_installer(type).install(ctx, name, ...)
    GET  /api/list     -> manifest.load_manifest(ctx)
    GET  /api/audit    -> audit.scan_strays(ctx)
    POST /api/init     -> lifecycle.do_init(ctx, root)

现在只暴露操作清单，证明 services 是可复用的、与界面无关的。
"""


def available_operations():
    """网页层以后要包的操作（都是 services 层现成的函数）。"""
    from ..services import installer, lifecycle, scaffolder
    return {
        "install": installer.create_installer,
        "create_skeleton": scaffolder.create_skeleton,
        "init": lifecycle.do_init,
        "uninstall": lifecycle.do_uninstall,
    }
