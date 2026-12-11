"""systemd 生命周期后端插件（L1，Phase 7）。

Service 模块的 LifecycleBackend 的第一个实现（见 domain/service.py）：
唯一允许生成/安装 unit、daemon-reload 和管理生命周期的地方。由
platform/systemd.py 整体搬来（设计 §9.4 第 5 条）；SystemdAdapter
改名 SystemdBackend，方法名与行为不变。无兼容 shim：旧 import 路径
`airctl_pkg.platform.systemd` 直接断掉。

后端只执行，不拥有状态：状态归 Service 核心（清单）所有。
"""
import os
import re
import stat
import tempfile
from pathlib import Path

from .. import settings
from ..domain import systemd_units as units_domain
from ..domain.errors import ServiceManagerError, UnsafePathError, ValidationError
from ..domain.service import validate_job_mode
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..platform import fs, shell

_ACTIONS = {"install", "start", "stop", "restart", "status", "remove",
            "disable", "logs", "remove_external", "restore_external",
            "show_unit"}

# journalctl --since 只接受这种受限格式，拒绝任意字符串进 argv。
_SINCE_RE = re.compile(r"^\d+ (minutes?|hours?) ago$")


def validate_run_as(ctx, spec):
    """托管服务运行身份守卫（Phase 22，特权边界上的第二道检查）。

    默认规则不变：服务以管理用户/组运行。例外只有一种放行条件——
    spec 带有批准的 run_as 记录，且 user/group 与规格本身一致、
    用户/组真实存在、不是 root（UID/GID 0）。L3 的 set-run-as
    已经验过一遍；这里对着 JSON 过来的 spec 再验一次（特权侧
    不信任调用方的口头保证，见 Phase 8）。
    """
    if spec.user == ctx.user and spec.group == ctx.group:
        if spec.run_as is not None:
            raise ValidationError(
                "服务已是管理用户/组身份，不应带有运行身份例外。")
        return
    exc = spec.run_as
    if exc is None:
        raise UnsafePathError(
            "拒绝将托管服务配置为管理用户/组以外的身份。")
    if exc.user != spec.user or exc.group != spec.group:
        raise ValidationError("运行身份例外与服务规格的 user/group 不一致。")
    if not exc.reason:
        raise ValidationError("运行身份例外必须有原因。")
    import grp
    import pwd
    try:
        account = pwd.getpwnam(exc.user)
    except KeyError as exc2:
        raise ValidationError(
            f"运行身份例外用户不存在：{exc.user}") from exc2
    try:
        group_entry = grp.getgrnam(exc.group)
    except KeyError as exc2:
        raise ValidationError(
            f"运行身份例外组不存在：{exc.group}") from exc2
    if account.pw_uid == 0 or group_entry.gr_gid == 0:
        raise UnsafePathError("拒绝将 systemd 服务配置为 root UID 或 root GID。")


def validate_sandbox_override(ctx, spec):
    """沙箱例外守卫（Phase 23，特权边界上的第二道检查）。

    默认规则不变：无例外时渲染 NoNewPrivileges=yes。例外只有一种
    放行条件——spec 带有批准的 sandbox 记录，且 no_new_privileges
    是 False、原因非空、服务不以 root 运行。L3 的
    set-no-new-privileges 已经验过一遍；这里对着 JSON 过来的
    spec 再验一次（特权侧不信任调用方的口头保证，见 Phase 8）。
    """
    exc = spec.sandbox
    if exc is None:
        return
    if exc.no_new_privileges is not False:
        raise ValidationError("沙箱例外只支持 NoNewPrivileges=no。")
    if not exc.reason:
        raise ValidationError("沙箱例外必须有原因。")
    import pwd
    try:
        account = pwd.getpwnam(spec.user)
    except KeyError as exc2:
        raise ValidationError(
            f"沙箱例外服务用户不存在：{spec.user}") from exc2
    if account.pw_uid == 0:
        raise UnsafePathError(
            "拒绝给 root 运行的服务放开 NoNewPrivileges。")


def list_managed_unit_files():
    """只读列出 AirCLI 命名空间下的 unit；systemctl 调用仍集中于 adapter。"""
    result = shell.run(["systemctl", "list-unit-files", "--type=service",
                        "--no-legend", "--no-pager"])
    if result.returncode:
        raise ServiceManagerError(result.stderr.strip() or "无法列出 systemd service unit")
    units = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and fields[0].startswith("airctl-") and fields[0].endswith(".service"):
            units.append(fields[0])
    return tuple(units)


def verify_unit_text(text):
    """Phase 16 R-12：渲染后校验——写盘前跑一遍 `systemd-analyze verify`。

    判定只看退出码（verify 加载整套 unit 时会把无关 timer 的警告
    也打到 stderr，不代表目标 unit 有问题）。不过不写盘，直接报
    ServiceManagerError（附 verify 输出的尾部）；systemd-analyze
    本身不可用时同样拒绝（fail-loud，不跳过校验静默写盘）。
    text 必须是 render_unit 产出的完整 unit 文本。
    """
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("待校验的 unit 文本为空。")
    fd, tmp = tempfile.mkstemp(prefix=".airctl-verify-",
                               suffix=".service")
    tmp_path = Path(tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            result = shell.run(["systemd-analyze", "verify", str(tmp_path)],
                               check=False, timeout=60)
        except Exception as exc:
            raise ServiceManagerError(
                f"渲染后校验无法执行（systemd-analyze verify 跑不起来："
                f"{exc}），拒绝写盘。") from exc
        if result.returncode != 0:
            detail = (result.stderr or "").strip()
            detail = detail[-2000:] if len(detail) > 2000 else detail
            raise ServiceManagerError(
                "渲染后校验未通过（systemd-analyze verify 退出码 "
                f"{result.returncode}），unit 未写盘：\n{detail or '（无输出）'}")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def _unit_quote(value):
    value = str(value)
    if any(ch in value for ch in "\x00\r\n"):
        raise ValidationError("systemd unit 字段不能包含换行或控制字符。")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def _command_for_unit(spec, target, working):
    argv = list(spec.exec_start)
    if not argv or argv[0].startswith("-"):
        raise ValidationError("ExecStart 的可执行项无效。")
    executable = Path(argv[0])
    if executable.is_absolute():
        if ".." in executable.parts:
            raise ValidationError("ExecStart 可执行路径不能包含 '..'。")
        # 服务树内的可执行路径同样逐段检查符号链接；系统路径则由 OS 软件包管理。
        try:
            executable.relative_to(target)
        except ValueError:
            pass
        else:
            fs.safe_path(target, executable)
    elif "/" in argv[0]:
        resolved = fs.safe_path(target, working / executable)
        argv[0] = str(resolved)
    return argv


def _environment_paths_for_unit(spec, target):
    # Revalidate in the privileged process and reject symlink traversal at render time.
    paths = {"HOME": ".", "TMPDIR": ".", **spec.environment_paths}
    result = {}
    for name, relative in paths.items():
        resolved = fs.safe_path(target, target / relative)
        result[name] = resolved
    return result


def render_unit(spec, writable_root=None):
    spec = spec if isinstance(spec, ServiceSpec) else ServiceSpec.from_dict(spec)
    if not spec.exec_start:
        raise ValidationError("尚未配置 ExecStart，不能注册 systemd 服务。")
    target = Path(spec.target).absolute()
    working = target if spec.working_directory == "." else target / spec.working_directory
    working = fs.safe_path(target, working)
    if not working.is_dir():
        raise ValidationError(f"systemd 工作目录尚未创建：{working}")
    environment_paths = _environment_paths_for_unit(spec, target)
    argv = _command_for_unit(spec, target, working)
    read_write = Path(writable_root).resolve(strict=False) if writable_root else target.parent.parent.resolve(strict=False)
    unit = [
        "[Unit]",
        f"Description=AirCLI managed service {spec.name}",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={spec.user}",
        f"Group={spec.group}",
        "SupplementaryGroups=",
        f"Environment=HOME={_unit_quote(environment_paths['HOME'])}",
        f"Environment=TMPDIR={_unit_quote(environment_paths['TMPDIR'])}",
        *[f"Environment={name}={_unit_quote(path)}" for name, path in environment_paths.items()
          if name.startswith("XDG_")],
        # 额外 Environment（ServiceSpec.environment，如收编的 GODEBUG）：
        # 键值已在 ServiceSpec 校验过（秘密键名拒绝进清单），这里只渲染。
        *[f"Environment={name}={_unit_quote(value)}"
          for name, value in sorted(spec.environment.items())],
        # WorkingDirectory / ReadWritePaths must NOT be quoted: systemd
        # takes the quotes literally ("path is not absolute"). Only
        # ExecStart argv and Environment= values support quoting.
        f"WorkingDirectory={working}",
        "ExecStart=" + " ".join(_unit_quote(part) for part in argv),
        f"Restart={spec.restart}",
        "RestartSec=3s",
        "UMask=0007",
        # Phase 23：NoNewPrivileges 默认 yes；只有带批准的 sandbox
        # 例外（no_new_privileges=False）时渲染 no。其余沙箱行
        # （ProtectSystem/ProtectHome/ReadWritePaths/RestrictSUIDSGID）
        # 不受例外影响，永远按模板渲染。
        "NoNewPrivileges=" + ("no" if (spec.sandbox is not None
                                        and spec.sandbox.no_new_privileges
                                        is False) else "yes"),
        "ProtectSystem=strict",
        "ProtectHome=yes",
        f"ReadWritePaths={read_write}",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "RestrictNamespaces=yes",
        "CapabilityBoundingSet=",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(unit)


def _safe_unit_path(unit_name, *, required=False):
    if not re.fullmatch(r"airctl-[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit_name):
        raise ValidationError("拒绝管理非 AirCLI 管理的 systemd unit。")
    directory = settings.SYSTEMD_UNIT_DIR
    if directory.is_symlink() or not directory.is_dir():
        raise UnsafePathError(f"systemd unit 目录不安全：{directory}")
    path = directory / unit_name
    if path.is_symlink():
        raise UnsafePathError(f"拒绝覆盖符号链接 unit：{path}")
    if required and not path.exists():
        raise ServiceManagerError(f"找不到 AirCLI 管理的 systemd unit：{path}")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise UnsafePathError(f"unit 目标不是普通文件：{path}")
        content = path.read_text(encoding="utf-8", errors="replace")
        if "Description=AirCLI managed service " not in content:
            raise UnsafePathError(f"现有 unit 并非 AirCLI 管理，拒绝覆盖：{path}")
    return path


def _write_unit(path, text):
    fd, tmp = tempfile.mkstemp(prefix=".airctl-unit-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, 0o644)
        if path.is_symlink():
            raise UnsafePathError(f"unit 目标在写入前变成符号链接：{path}")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class SystemdBackend:
    """systemd 生命周期后端：所有 unit 与生命周期操作都通过此后端。"""
    def __init__(self, ctx):
        self.ctx = ctx

    def _request(self, action, payload):
        if action not in _ACTIONS:
            raise ValidationError(f"未知 systemd 操作：{action}")
        # Phase 8：内层 systemd 请求同样显式带 root（取自 Context）。
        # 走特权通道时外层 payload 也由 request_privileged 再带一份；
        # 两份都由 root 侧校验，必须与 helper 配置的根一致。
        request = {"action": action, "root": str(self.ctx.root), **payload}
        if os.geteuid() == 0:
            return dispatch_as_root(self.ctx, request)
        from ..platform.privileges import request_privileged
        return request_privileged(self.ctx, "systemd", request)

    def install(self, spec):
        spec = spec if isinstance(spec, ServiceSpec) else ServiceSpec.from_dict(spec)
        return self._request("install", {"spec": spec.as_dict()})

    def start(self, name, mode="replace"):
        return self._request("start", {"name": validate_instance_name(name),
                                       "mode": validate_job_mode(mode)})

    def stop(self, name, mode="replace"):
        return self._request("stop", {"name": validate_instance_name(name),
                                      "mode": validate_job_mode(mode)})

    def restart(self, name, mode="replace"):
        return self._request("restart", {"name": validate_instance_name(name),
                                         "mode": validate_job_mode(mode)})

    def status(self, name):
        return self._request("status", {"name": validate_instance_name(name)})

    def show_unit(self, unit):
        """读任意 unit 的 live 状态（收编迁移核对收编前状态用，只读）。

        不是 LifecycleBackend 的一部分：只有 systemd 后端有这个概念。
        unit 是完整 unit 名（如 komari-agent.service）。
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        return self._request("show_unit", {"unit": unit})

    def remove(self, name):
        return self._request("remove", {"name": validate_instance_name(name)})

    def disable(self, name):
        """只禁用自启（systemctl disable），不停服务。"""
        return self._request("disable", {"name": validate_instance_name(name)})

    def logs(self, name, lines=50, since=None):
        """journalctl 读 unit 日志（脱敏后返回）。lines 限 1..200。"""
        if not isinstance(lines, int) or not 1 <= lines <= 200:
            raise ValidationError("日志行数必须在 1..200 之间。")
        if since is not None and not _SINCE_RE.fullmatch(str(since)):
            raise ValidationError("日志时间范围格式无效（只接受如 '10 minutes ago'）。")
        return self._request("logs", {"name": validate_instance_name(name),
                                      "lines": lines, "since": since})

    def read_unit(self, unit):
        """读一个 unit 文件的全文（收编迁移用，只读）。

        不是 LifecycleBackend 的一部分：只有 systemd 后端有“读 unit
        文件”这个概念。unit 名须合法、文件须是普通文件且不是软链；
        返回 {"unit": ..., "content": ...}。内容可能含秘密参数
        （如 -t token），调用方只在内存里处理，永不记进清单/日志。
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        path = settings.SYSTEMD_UNIT_DIR / unit
        if path.is_symlink() or not path.is_file():
            raise ServiceManagerError(f"找不到 systemd unit 文件：{path}")
        return {"unit": unit, "content": path.read_text(encoding="utf-8")}

    def remove_external(self, unit, backup_name):
        """收编迁移用：停止并删除一个清单登记的外部 unit（L3 显式迁移才调）。

        unit 是完整 unit 名（如 komari-agent.service），不是服务名；
        backup_name 是备份目录名（须符合特权侧的 adopt 命名规则）。
        airctl-* 的托管 unit 不走这里（走 remove）。
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        if unit.startswith("airctl-"):
            raise ValidationError("托管 unit 不走 remove_external（走 remove）。")
        if not isinstance(backup_name, str) or not backup_name:
            raise ValidationError("收编备份目录名无效。")
        return self._request("remove_external",
                             {"unit": unit, "backup_name": backup_name})

    def restore_external(self, unit, backup_name, start=False):
        """收编回滚用（Phase 16 R-08）：把备份的外部 unit 文件恢复回去。

        只恢复 remove_external 备份过的 unit（备份目录 + 文件名须
        符合收编命名规则；文件已存在且内容与备份一致时视为已恢复，
        不重复写——补偿幂等）。start=True 时恢复后 enable --now，
        还原收编前的运行状态。
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        if unit.startswith("airctl-"):
            raise ValidationError("托管 unit 不走 restore_external。")
        if not isinstance(backup_name, str) or not backup_name:
            raise ValidationError("收编备份目录名无效。")
        if not isinstance(start, bool):
            raise ValidationError("start 必须是布尔值。")
        return self._request("restore_external",
                             {"unit": unit, "backup_name": backup_name,
                              "start": start})


def dispatch_as_root(ctx, request):
    """仅供固定 privileged dispatcher 调用，输入在 root 侧重新验证。"""
    if os.geteuid() != 0:
        raise ServiceManagerError("systemd adapter 的写操作需要 root。")
    if not isinstance(request, dict):
        raise ValidationError("systemd 请求必须是对象。")
    action = request.get("action")
    if action not in _ACTIONS:
        raise ValidationError("无效的 systemd 操作。")
    _EXPECTED_KEYS = {
        "install": {"action", "spec", "root"},
        "logs": {"action", "name", "lines", "since", "root"},
        "remove_external": {"action", "unit", "backup_name", "root"},
        "restore_external": {"action", "unit", "backup_name", "start", "root"},
        "show_unit": {"action", "unit", "root"},
        "start": {"action", "name", "root", "mode"},
        "stop": {"action", "name", "root", "mode"},
        "restart": {"action", "name", "root", "mode"},
    }
    expected_keys = _EXPECTED_KEYS.get(action, {"action", "name", "root"})
    if action in ("start", "stop", "restart"):
        # mode 可选（旧调用不带 mode 时默认 replace）；多余键一律拒绝。
        if not set(request) <= expected_keys or \
                not {"action", "name", "root"} <= set(request):
            raise ValidationError("systemd 请求字段与操作不匹配。")
    elif set(request) != expected_keys:
        raise ValidationError("systemd 请求字段与操作不匹配。")
    # Phase 8：内层请求同样要校验显式 root——直接调用 dispatch_as_root
    #（本机 root 进程）与走特权通道（外层 dispatch 已校验过）两条路都
    # 在任何写操作之前核对 root 与 ctx 的根一致。校验函数在特权边界
    # 模块里只有一份（懒 import，避免与 privileged_ops 的循环 import）。
    from ..platform.privileged_ops import validate_privileged_root
    validated_root = validate_privileged_root(request.get("root"), ctx.root)
    from dataclasses import replace as _replace_ctx
    ctx = _replace_ctx(ctx, root=validated_root)
    if action == "remove_external":
        # 收编迁移的第一步（Phase 7，见 services/service_adoption.py）：
        # 停止并删除一个清单登记的外部 unit。root 侧重新校验三件事：
        # ① unit 名合法且不是 airctl-*（托管 unit 不走这里）；
        # ② 清单里确实登记了这个外部 unit（未登记的外部 unit 不删——
        #    删错一个陌生 unit 无法挽回）；③ unit 文件存在且不是软链。
        # 先备份原文件到收编备份目录，再 stop / disable / unlink /
        # daemon-reload，最后核对 LoadState=not-found。
        import grp as _grp
        import shutil as _shutil

        from ..platform import manifest_store as _manifest_mod
        unit = request.get("unit", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        if unit.startswith("airctl-"):
            raise ValidationError("托管 unit 不走 remove_external（走 remove）。")
        backup_name = request.get("backup_name", "")
        if (not isinstance(backup_name, str)
                or not re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}-\d{6}-systemd-adopt-[a-z0-9-]+$",
                    backup_name)):
            raise ValidationError("收编备份目录名无效。")
        records = _manifest_mod.load_manifest(ctx)
        owner = next((r for r in records if r.service_unit == unit), None)
        if owner is None:
            raise ValidationError(
                f"拒绝删除未登记的外部 unit：{unit}（清单里没有它）。")
        unit_path = settings.SYSTEMD_UNIT_DIR / unit
        if unit_path.is_symlink() or not unit_path.is_file():
            raise ValidationError(f"外部 unit 文件不存在或不是普通文件：{unit_path}")
        backup_dir = ctx.root / "backups" / backup_name
        gid = _grp.getgrnam(ctx.group).gr_gid
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chown(backup_dir, 0, gid)
        os.chmod(backup_dir, 0o2770)
        backup_path = backup_dir / f"{unit}.orig"
        if backup_path.exists() or backup_path.is_symlink():
            raise ValidationError(f"备份目标已存在：{backup_path}")
        _shutil.copy2(unit_path, backup_path)
        os.chown(backup_path, 0, gid)
        os.chmod(backup_path, 0o640)
        shell.run(["systemctl", "stop", unit], check=False)
        shell.run(["systemctl", "disable", unit], check=False)
        unit_path.unlink()
        shell.run(["systemctl", "daemon-reload"], check=True)
        gone = shell.run(["systemctl", "show", "--no-pager",
                          "--property=LoadState", unit], check=False)
        load = dict(line.split("=", 1) for line in gone.stdout.splitlines()
                    if "=" in line).get("LoadState")
        if unit_path.exists() or load != "not-found":
            raise ServiceManagerError(
                f"外部 unit {unit} 删除后仍在（LoadState={load}），请人工检查。")
        return {"unit": unit, "state": "removed",
                "backup_path": str(backup_path)}
    if action == "restore_external":
        # 收编回滚（Phase 16 R-08）：把 remove_external 备份过的外部
        # unit 文件恢复回去。root 侧重新校验：① unit 名合法且不是
        # airctl-*；② 备份目录名符合收编命名规则；③ 备份文件存在且
        # 是普通文件；④ 目标 unit 文件不存在，或内容与备份一致（已
        # 恢复过——补偿幂等，不重复写）。恢复后 daemon-reload；
        # start=True 时 enable --now，还原收编前的运行状态。
        import hashlib as _hashlib
        import shutil as _shutil2

        unit = request.get("unit", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        if unit.startswith("airctl-"):
            raise ValidationError("托管 unit 不走 restore_external。")
        backup_name = request.get("backup_name", "")
        if (not isinstance(backup_name, str)
                or not re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}-\d{6}-systemd-adopt-[a-z0-9-]+$",
                    backup_name)):
            raise ValidationError("收编备份目录名无效。")
        start = request.get("start")
        if not isinstance(start, bool):
            raise ValidationError("start 必须是布尔值。")
        backup_path = ctx.root / "backups" / backup_name / f"{unit}.orig"
        if backup_path.is_symlink() or not backup_path.is_file():
            raise ValidationError(f"收编备份文件不存在或不是普通文件：{backup_path}")
        unit_path = settings.SYSTEMD_UNIT_DIR / unit
        if unit_path.is_symlink():
            raise ValidationError(f"目标 unit 文件是软链，拒绝恢复：{unit_path}")
        backup_hash = _hashlib.sha256(backup_path.read_bytes()).hexdigest()
        already = (unit_path.is_file() and _hashlib.sha256(
            unit_path.read_bytes()).hexdigest() == backup_hash)
        if not already:
            _shutil2.copy2(backup_path, unit_path)
            os.chmod(unit_path, 0o644)
        shell.run(["systemctl", "daemon-reload"], check=True)
        if start:
            shell.run(["systemctl", "enable", "--now", unit], check=True)
            live = shell.run(["systemctl", "show", "--no-pager",
                              "--property=ActiveState", unit])
            fields = dict(line.split("=", 1)
                          for line in live.stdout.splitlines() if "=" in line)
            if fields.get("ActiveState") != "active":
                raise ServiceManagerError(
                    f"旧 unit {unit} 恢复后未进入 active"
                    f"（{fields.get('ActiveState')}），请人工检查。")
        return {"unit": unit, "state": "restored", "started": bool(start),
                "already_restored": already}
    if action == "install":
        spec = ServiceSpec.from_dict(request.get("spec"))
        # Phase 22：默认仍是管理用户/组；例外身份只在批准记录齐全
        # 时放行（validate_run_as 在特权侧再验一遍）。
        validate_run_as(ctx, spec)
        # Phase 23：沙箱例外只在批准记录齐全时放行（validate_
        # sandbox_override 在特权侧再验一遍）；无例外时默认不变。
        validate_sandbox_override(ctx, spec)
        try:
            import grp
            import pwd
            account = pwd.getpwnam(spec.user)
            group_entry = grp.getgrnam(spec.group)
        except KeyError as exc:
            raise ValidationError(f"systemd 运行身份不存在：{exc}") from exc
        if account.pw_uid == 0 or group_entry.gr_gid == 0:
            raise UnsafePathError("拒绝将 systemd 服务配置为 root UID 或 root GID。")
        allowed_targets = {ctx.root / "server" / spec.name,
                         ctx.root / "agents" / spec.name}
        target = fs.safe_path(ctx.root, spec.target)
        if target not in allowed_targets or not target.is_dir() or not stat.S_ISDIR(target.lstat().st_mode):
            raise UnsafePathError(f"服务目标不是已创建的 AirCLI server/agents 目录：{target}")
        for need in spec.directories:
            directory = fs.safe_path(target, target / need.path)
            if not directory.is_dir():
                raise ValidationError(f"服务规格目录尚未创建：{directory}")
        for variable, relative in spec.environment_paths.items():
            directory = fs.safe_path(target, target / relative)
            if relative != "." and not directory.is_dir():
                raise ValidationError(f"服务环境路径 {variable} 尚未创建：{directory}")
        working = fs.safe_path(target, target / spec.working_directory)
        if not working.is_dir():
            raise ValidationError(f"systemd 工作目录尚未创建：{working}")
        unit_path = _safe_unit_path(spec.unit_name)
        previous = unit_path.read_text(encoding="utf-8") if unit_path.exists() else None
        # Phase 16 R-12：渲染后校验——verify 不过不写盘（Phase 7 的
        # WorkingDirectory 引号 bug 就是这么漏过去的）。
        rendered = render_unit(spec, writable_root=ctx.root)
        verify_unit_text(rendered)
        _write_unit(unit_path, rendered)
        try:
            shell.run(["systemctl", "daemon-reload"], check=True)
            shell.run(["systemctl", "enable", "--now", spec.unit_name], check=True)
            # 启用后立即核对 live 状态：不是 active 就当作安装失败，
            # 把脱敏后的 journal 尾部带进错误里，再走下面的回滚。
            live = shell.run(["systemctl", "show", "--no-pager",
                              "--property=ActiveState,SubState",
                              spec.unit_name])
            fields = dict(line.split("=", 1) for line in live.stdout.splitlines()
                          if "=" in line)
            if fields.get("ActiveState") != "active":
                tail = shell.run(["journalctl", "-u", spec.unit_name,
                                  "--no-pager", "-n", "30"], check=False)
                redacted = units_domain.redact_logs(tail.stdout)
                raise ServiceManagerError(
                    f"unit {spec.unit_name} 启用后不是 active"
                    f"（{fields.get('ActiveState')}/{fields.get('SubState')}）。"
                    f"\n最近日志（已脱敏）：\n{redacted or '（无日志）'}")
        except Exception:
            try:
                if unit_path.exists() and not unit_path.is_symlink():
                    if previous is None:
                        unit_path.unlink()
                    else:
                        _write_unit(unit_path, previous)
                shell.run(["systemctl", "daemon-reload"], check=False)
            finally:
                raise
        return {"unit": spec.unit_name, "path": str(unit_path), "state": "enabled"}
    if action == "show_unit":
        # 收编迁移的只读核对：读任意 unit 的 live 状态（收编前的旧
        # unit 不归 airctl 托管名管，所以不能走 status 的 airctl-* 路径）。
        unit = request.get("unit", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        result = shell.run(["systemctl", "show", "--no-pager",
                            "--property=LoadState,ActiveState,SubState,FragmentPath,"
                            "MainPID,NRestarts", unit])
        if result.returncode:
            raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit} 状态")
        fields = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key] = value
        return {"unit": unit, **fields}
    name = validate_instance_name(request.get("name", ""))
    unit_name = f"airctl-{name}.service"
    unit_path = _safe_unit_path(unit_name, required=True)
    if action == "remove":
        shell.run(["systemctl", "disable", "--now", unit_name], check=False)
        if unit_path.exists():
            unit_path.unlink()
            shell.run(["systemctl", "daemon-reload"], check=True)
        # 核对 unit 确实没了：文件不存在且 LoadState=not-found，否则报错。
        gone = shell.run(["systemctl", "show", "--no-pager",
                          "--property=LoadState", unit_name], check=False)
        load = dict(line.split("=", 1) for line in gone.stdout.splitlines()
                    if "=" in line).get("LoadState")
        if unit_path.exists() or load != "not-found":
            raise ServiceManagerError(
                f"unit {unit_name} 删除后仍在（LoadState={load}），请人工检查。")
        return {"unit": unit_name, "state": "removed"}
    if action == "disable":
        shell.run(["systemctl", "disable", unit_name], check=True)
        enabled = shell.run(["systemctl", "is-enabled", unit_name], check=False)
        state = enabled.stdout.strip()
        if state != "disabled":
            raise ServiceManagerError(
                f"unit {unit_name} 禁用后仍是 {state or '未知状态'}。")
        return {"unit": unit_name, "state": "disabled"}
    if action == "logs":
        lines = request.get("lines", 50)
        if not isinstance(lines, int) or not 1 <= lines <= 200:
            raise ValidationError("日志行数必须在 1..200 之间。")
        since = request.get("since")
        if since is not None and not _SINCE_RE.fullmatch(str(since)):
            raise ValidationError("日志时间范围格式无效。")
        argv = ["journalctl", "-u", unit_name, "--no-pager", "-n", str(lines)]
        if since:
            argv += ["--since", str(since)]
        result = shell.run(argv, check=False)
        if result.returncode:
            raise ServiceManagerError(
                result.stderr.strip() or f"无法读取 {unit_name} 日志")
        return {"unit": unit_name,
                "lines": units_domain.redact_logs(result.stdout),
                "count": len(result.stdout.splitlines())}
    if action == "status":
        result = shell.run(["systemctl", "show", "--no-pager",
                            "--property=LoadState,ActiveState,SubState,FragmentPath,"
                            "MainPID,NRestarts", unit_name])
        if result.returncode:
            raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit_name} 状态")
        fields = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key] = value
        return {"unit": unit_name, **fields}
    # Phase 16 R-12：job 模式——systemctl start/stop/restart 接受
    # --job-mode replace|fail（默认 replace），并把 job 结果原样报出来
    # （done/failed/timeout），不只报“成功/失败”。timeout 是
    # systemctl 本身超时（shell.run 的 CommandError 带 failure=timeout）。
    mode = validate_job_mode(request.get("mode", "replace"))
    from ..domain.errors import CommandError as _CommandError
    try:
        result = shell.run(["systemctl", action, f"--job-mode={mode}",
                            unit_name], check=False, timeout=120)
    except _CommandError as exc:
        if (exc.context or {}).get("failure") == "timeout":
            return {"unit": unit_name, "state": action, "mode": mode,
                    "job_result": "timeout",
                    "detail": f"systemctl {action} 超时（120s）。"}
        raise
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        detail = detail[-1000:] if len(detail) > 1000 else detail
        return {"unit": unit_name, "state": action, "mode": mode,
                "job_result": "failed",
                "detail": detail or f"systemctl {action} 退出码 "
                                    f"{result.returncode}。"}
    return {"unit": unit_name, "state": action, "mode": mode,
            "job_result": "done"}
