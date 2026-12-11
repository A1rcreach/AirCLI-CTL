"""插件包（L1，Phase 7）：SPI 实现的落点。

- `plugins/ssh.py`：SSH 认证插件（User 模块之下，AuthPlugin 的实现）。
- `plugins/systemd.py`：systemd 生命周期后端插件（Service 模块之下，
  LifecycleBackend 的实现；由 platform/systemd.py 搬来）。

插件之间互不依赖；插件依赖 L2 的 SPI，不依赖其他插件。默认插件的
组合（composition root）在这里：L3 在没有注入时调 default_auth_plugin /
default_lifecycle_backend 取默认实现。
"""
from ..domain.user import get_auth_plugin, register_auth_plugin


def default_auth_plugin():
    """默认认证插件（ssh）：构造并注册，未注册时才注册。"""
    from .ssh import SshAuthPlugin

    try:
        return get_auth_plugin("ssh")
    except Exception:
        plugin = SshAuthPlugin()
        register_auth_plugin(plugin)
        return plugin


def default_lifecycle_backend(ctx):
    """默认生命周期后端（systemd）：按 ctx 构造 SystemdBackend。

    后端实例持有 ctx（目标根目录等），不在模块级缓存——每次构造都是
    新实例，无状态残留。
    """
    from ..domain.service import get_lifecycle_backend
    from .systemd import SystemdBackend

    try:
        backend = get_lifecycle_backend("systemd")
        if getattr(backend, "ctx", None) is ctx:
            return backend
    except Exception:
        pass
    backend = SystemdBackend(ctx)
    try:
        from ..domain.service import register_lifecycle_backend
        register_lifecycle_backend("systemd", backend)
    except Exception:
        pass
    return backend
