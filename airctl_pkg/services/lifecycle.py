"""AirCLI 生命周期：安全安装控制面、初始化根目录与精确 sudo 权限。"""
import grp
import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .. import settings
from ..domain.context import Context
from ..domain.errors import ConfigurationError, UnsafePathError
from ..domain.validation import validate_command_name, validate_root, validate_user_name
from ..platform import config as config_mod
from ..broker import deploy as broker_deploy
from ..broker.actions._common import PRIVILEGED_GROUPS
from ..broker.state import StateStore, state_path
from ..platform import fs, privileges, shell, users


def _require_real_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise UnsafePathError(f"拒绝使用符号链接目录：{path}")
    if path.exists() and not path.is_dir():
        raise ConfigurationError(f"需要目录但目标不是目录：{path}")
    return path


def _control_gid(group):
    return grp.getgrnam(group).gr_gid


def _fix_control_tree(target, group):
    """控制面定型：目录 2750、文件 0640、入口 0750，全部 root:管理组。

    控制面在 .system 下面，按 .system 的规矩来（ops 只读），不能用 0755/0644
    让 ops 改写 sudo 目标程序；同时 ops 组要能读可执行入口才能跑非提权命令。
    """
    gid = _control_gid(group)
    for base, dirs, files in os.walk(target):
        os.chown(base, 0, gid)
        os.chmod(base, settings.CONTROL_DIR_MODE)
        for filename in files:
            file_path = Path(base) / filename
            os.chown(file_path, 0, gid)
            os.chmod(file_path, settings.CONTROL_ENTRY_MODE
                     if file_path.name == "airctl" else settings.CONTROL_FILE_MODE)


def _copy_control_files(source, stage, *, root, user, group, command_name):
    source = Path(source).resolve()
    entry = source / "airctl"
    package = source / "airctl_pkg"
    if not entry.is_file() or not package.is_dir():
        raise ConfigurationError(f"控制程序源目录不完整：{source}")
    shutil.copy2(entry, stage / "airctl")
    shutil.copytree(package, stage / "airctl_pkg",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (stage / "config.yaml").write_text(
        config_mod.render_config(root=root, user=user, group=group,
                                 command_name=command_name), encoding="utf-8")
    _fix_control_tree(stage, group)


def _install_control_plane(ctx, *, root, user, group, command_name):
    lib_parent = _require_real_directory(settings.CONTROL_DIR.parent)
    lib_parent.mkdir(parents=True, exist_ok=True)
    target = settings.CONTROL_DIR
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise UnsafePathError(f"控制目录已存在但不安全：{target}")
    if target.resolve(strict=False) == Path(ctx.pkg_dir).resolve(strict=False):
        # 已在控制面内运行 init：只重写配置，并按控制面规矩定型权限。
        config_path = target / "config.yaml"
        config_path.write_text(
            config_mod.render_config(root=root, user=user, group=group,
                                     command_name=command_name), encoding="utf-8")
        os.chown(config_path, 0, _control_gid(group))
        os.chmod(config_path, settings.CONTROL_FILE_MODE)
    else:
        stage = Path(tempfile.mkdtemp(prefix=".airctl-install-", dir=lib_parent))
        old = None
        try:
            _copy_control_files(ctx.pkg_dir, stage, root=root, user=user,
                                group=group, command_name=command_name)
            if target.exists():
                old = lib_parent / f".airctl-old-{os.getpid()}"
                if old.exists() or old.is_symlink():
                    raise UnsafePathError(f"控制目录备份目标已存在：{old}")
                os.rename(target, old)
            try:
                os.rename(stage, target)
            except Exception:
                if old is not None and old.exists() and not target.exists():
                    os.rename(old, target)
                raise
            if old is not None and old.exists():
                shutil.rmtree(old)
        finally:
            if stage.exists() and not stage.is_symlink():
                shutil.rmtree(stage)
    # 明确固定控制代码所有权，不能由 ops 改写 sudo 目标程序。
    _fix_control_tree(target, group)


def _install_sudoers(user):
    user = validate_user_name(user)
    directory = _require_real_directory(settings.SUDOERS_PATH.parent)
    directory.mkdir(parents=True, exist_ok=True)
    destination = settings.SUDOERS_PATH
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise UnsafePathError(f"sudoers 目标不是安全普通文件：{destination}")
    content = broker_deploy.render_sudoers(user, settings.CONTROL_ENTRY)
    fd, temporary = tempfile.mkstemp(prefix=".airctl-sudoers-", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o440)
        check = shell.run(["visudo", "-cf", temporary])
        if check.returncode != 0:
            raise ConfigurationError(
                f"visudo 校验失败，未替换现有规则：{check.stderr.strip() or check.stdout.strip()}"
            )
        if destination.is_symlink():
            raise UnsafePathError(f"sudoers 目标在校验后变成符号链接：{destination}")
        os.replace(temporary, destination)
        os.chmod(destination, 0o440)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _observe_legacy_state(command_name):
    """只读观测 v1 遗留物状态，不改动任何东西。

    返回 dict：legacy_sudoers_present（/etc/sudoers.d/ops-airctl 是否存在）、
    legacy_sudoers_is_symlink（是否为符号链接）、command_link_target
    （/usr/local/bin/<命令名> 软链解析后的目标，不存在时为 None）。
    """
    legacy_sudoers = settings.LEGACY_SUDOERS_PATH
    link = settings.SYMLINK_DIR / validate_command_name(command_name)
    return {
        "legacy_sudoers_present": legacy_sudoers.exists() or legacy_sudoers.is_symlink(),
        "legacy_sudoers_is_symlink": legacy_sudoers.is_symlink(),
        "command_link_target": (
            str(link.resolve(strict=False)) if link.is_symlink() else None
        ),
    }


def plan_legacy_cleanup(*, command_link_target, legacy_sudoers_present,
                        legacy_sudoers_is_symlink):
    """根据 init 前观测到的 v1 遗留状态，决定清理计划（纯函数，可单测）。

    返回按执行顺序排列的动作名，目前只有 "remove_legacy_sudoers" 一种：
    删掉 v1 的通配符 sudoers /etc/sudoers.d/ops-airctl——它允许 ops 以 root
    跑任意 airctl 参数，升级后其中一段会指向新程序，是提权旁路。
    旧程序目录 /aircreach/.system/airctl/ 不在清理之列：它现在就是新版
    控制面，_install_control_plane 会把里面的旧代码换成新版。

    状态异常时直接抛错（fail-closed）：调用方必须在动手改任何东西之前
    先跑这个检查，不能装到一半才失败。
    """
    actions = []
    if legacy_sudoers_present:
        if legacy_sudoers_is_symlink:
            raise UnsafePathError(
                "v1 遗留 sudoers 是符号链接，拒绝删除，请先手动处理："
                f"{settings.LEGACY_SUDOERS_PATH}"
            )
        actions.append("remove_legacy_sudoers")
    if command_link_target is not None:
        expected = str(settings.CONTROL_ENTRY.resolve(strict=False))
        if command_link_target != expected:
            raise UnsafePathError(
                "命令软链指向未知位置，拒绝继续，请先手动处理："
                f"{command_link_target}（应指向 {expected}）"
            )
    return tuple(actions)


def _apply_legacy_cleanup(actions):
    """执行清理计划。只删计划里的东西；执行前再复查一次，防止观测与
    执行之间状态被换掉。调用方保证在调用它之前还没改过任何东西。"""
    for action in actions:
        if action == "remove_legacy_sudoers":
            target = settings.LEGACY_SUDOERS_PATH
            if target.is_symlink():
                raise UnsafePathError(
                    f"v1 遗留 sudoers 在清理前变成符号链接，拒绝删除：{target}"
                )
            if target.exists():
                target.unlink()
                print(f"已清理 v1 遗留 sudoers：{target}")
        else:  # 防御：planner 只产出已知动作
            raise ConfigurationError(f"未知的遗留清理动作：{action}")


def _remove_legacy_sudoers():
    """uninstall 也要清理 v1 遗留 sudoers：是符号链接就拒绝，不存在就跳过。"""
    target = settings.LEGACY_SUDOERS_PATH
    if target.is_symlink():
        raise UnsafePathError(f"拒绝删除符号链接 sudoers：{target}")
    if target.exists():
        target.unlink()
        print(f"已清理 v1 遗留 sudoers：{target}")


def _write_root_file(path, content, mode):
    path = Path(path)
    directory = _require_real_directory(path.parent)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise UnsafePathError(f"目标不是安全普通文件：{path}")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}-", dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _install_broker_units(state_dir):
    """装 socket 激活的 broker（每连接一个 root 进程）并启用 socket。"""
    unit_dir = Path("/etc/systemd/system")
    broker_deploy.assert_control_plane_sealed(settings.CONTROL_ENTRY, state_dir)
    _write_root_file(unit_dir / broker_deploy.SOCKET_UNIT,
                     broker_deploy.render_socket_unit(), 0o644)
    _write_root_file(unit_dir / broker_deploy.SERVICE_UNIT,
                     broker_deploy.render_service_unit(settings.CONTROL_ENTRY),
                     0o644)
    for argv in (["systemctl", "daemon-reload"],
                 ["systemctl", "enable", "--now", broker_deploy.SOCKET_UNIT],
                 ["systemctl", "restart", broker_deploy.SOCKET_UNIT]):
        result = shell.run(argv)
        if result.returncode != 0:
            raise ConfigurationError(
                f"{' '.join(argv)} 失败：{(result.stderr or result.stdout).strip()}")


def _remove_broker_units():
    shell.run(["systemctl", "disable", "--now", broker_deploy.SOCKET_UNIT])
    unit_dir = Path("/etc/systemd/system")
    for name in (broker_deploy.SOCKET_UNIT, broker_deploy.SERVICE_UNIT):
        path = unit_dir / name
        if path.is_symlink():
            raise UnsafePathError(f"拒绝删除符号链接 unit：{path}")
        if path.exists():
            path.unlink()
    shell.run(["systemctl", "daemon-reload"])


def _init_broker_state(ctx, root, group):
    """root 独占状态目录；托管组只从清单里“收窄”地播种一次。"""
    target = Context(root=root, user=ctx.user, group=group,
                     command_name=ctx.command_name, pkg_dir=ctx.pkg_dir)
    store = StateStore.create(state_path(target), owner_uid=0)
    if not store.managed_groups():
        from ..platform import manifest_store
        try:
            names = [g.name for g in
                     manifest_store.load_user_groups_section(target).groups]
        except Exception:
            names = []
        for name in broker_deploy.seed_groups(
                names, getgrnam=grp.getgrnam,
                protected=PRIVILEGED_GROUPS | {group}):
            store.add_managed_group(name)
    return store


def _check_ptrace_scope():
    scope = broker_deploy.ptrace_scope()
    if scope is None or scope < 1:
        print("警告：kernel.yama.ptrace_scope 不是 ≥1（当前 "
              f"{scope if scope is not None else '无 yama'}）。同 uid 进程可能"
              "借 ptrace 取走他人传给 ops 的 broker 连接；请设为 1 或更高"
              "（/etc/sysctl.d/10-ptrace.conf）。")


def _install_command_link(command_name):
    command_name = validate_command_name(command_name)
    directory = _require_real_directory(settings.SYMLINK_DIR)
    directory.mkdir(parents=True, exist_ok=True)
    link = directory / command_name
    if link.is_symlink():
        if link.resolve(strict=False) == settings.CONTROL_ENTRY.resolve(strict=False):
            return link
        raise UnsafePathError(f"命令软链已指向其他位置，拒绝覆盖：{link}")
    if link.exists():
        raise UnsafePathError(f"命令目标已存在且不是 AirCLI 软链，拒绝覆盖：{link}")
    link.symlink_to(settings.CONTROL_ENTRY)
    return link


def do_init(ctx, root=None, *, user=None, group=None, command_name=None):
    privileges.require_root()
    root = validate_root(root or ctx.root)
    user = validate_user_name(user or ctx.user)
    group = validate_user_name(group or ctx.group, "组名")
    command_name = validate_command_name(command_name or ctx.command_name)
    if user == "root" or group == "root":
        raise ConfigurationError("AirCLI 管理用户和组不能是 root。")
    print(f"== airctl init: 根目录 {root}, 用户 {user}:{group} ==")

    # 先做 v1 遗留清理检查：观测 → 计划 → 执行，全部发生在改动任何东西之前。
    # 状态异常（遗留 sudoers 是符号链接、命令软链指向未知位置）直接报错退出，
    # 不会留下一个一半新一半旧的系统。
    _apply_legacy_cleanup(plan_legacy_cleanup(**_observe_legacy_state(command_name)))

    identity = users.ensure_user(user, group, str(root))
    fs.ensure_dir(root, root=root, owner="root", group=group,
                  mode=settings.ROOT_DIR_MODE)
    for relative in settings.TOP_LEVEL_DIRS:
        # .system 及其子目录 2750（root 所有、ops 只读），其余 2770；
        # agents 例外：普通服务器目录，ops 所有、0755。init 重复跑也
        # 不能把 agents/ 改回 root 所有，否则智能体的工作目录就变了属主。
        # ensure_dir 还会按组件逐层再算一遍，这里是调用方显式表态。
        fs.ensure_dir(root / relative, root=root,
                      owner=user if relative == "agents" else "root", group=group,
                      mode=settings.mode_for_directory(root, root / relative))
    runtime = {
        "schema": 1,
        "user": user,
        "group": group,
        "uid": identity["uid"],
        "gid": identity["gid"],
        "initialized_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    fs.atomic_write(root / "inventory" / settings.IDENTITY_NAME,
                    json.dumps(runtime, ensure_ascii=False, indent=2) + "\n",
                    root=root, mode=0o640, owner="root", group=group)

    _install_control_plane(ctx, root=root, user=user, group=group,
                           command_name=command_name)
    state = _init_broker_state(ctx, root, group)
    _install_broker_units(state.path)
    _install_sudoers(user)
    _check_ptrace_scope()
    link = _install_command_link(command_name)
    print(f"管理用户已就绪：{user}:{group} (UID {identity['uid']}, GID {identity['gid']})")
    print(f"控制程序：{settings.CONTROL_DIR}")
    print(f"命令已就绪：{link}")
    print(f"根目录：{root}；清单：{root / 'inventory' / settings.MANIFEST_NAME}")
    return 0


def do_uninstall(ctx, yes=False):
    """只删除 AirCLI 自身的控制文件，不删除根目录、服务数据或管理账户。"""
    privileges.require_root()
    print("将删除 AirCLI 控制程序、broker unit、命令软链和 sudoers 规则；服务数据、broker 状态及管理用户不动。")
    if not yes and input("确认卸载 AirCLI 控制面? [y/N] ").strip().lower() not in ("y", "yes"):
        print("已取消。")
        return 1
    # v1 遗留的通配符 sudoers 也要清掉（符号链接就拒绝，不动其他东西）。
    _remove_legacy_sudoers()
    if settings.SUDOERS_PATH.is_symlink():
        raise UnsafePathError(f"拒绝删除符号链接 sudoers：{settings.SUDOERS_PATH}")
    if settings.SUDOERS_PATH.exists():
        settings.SUDOERS_PATH.unlink()
    _remove_broker_units()
    if settings.SYMLINK_DIR.is_dir() and not settings.SYMLINK_DIR.is_symlink():
        for link in settings.SYMLINK_DIR.iterdir():
            if link.is_symlink() and link.resolve(strict=False) == settings.CONTROL_ENTRY.resolve(strict=False):
                link.unlink()
    if settings.CONTROL_DIR.is_symlink():
        raise UnsafePathError(f"拒绝递归删除符号链接控制目录：{settings.CONTROL_DIR}")
    if settings.CONTROL_DIR.exists():
        shutil.rmtree(settings.CONTROL_DIR)
    print("AirCLI 控制面已卸载；/aircreach 内容和管理账户未删除。")
    return 0
