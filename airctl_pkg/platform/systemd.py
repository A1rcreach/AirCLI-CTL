"""systemd adapter：唯一允许生成/安装 unit、daemon-reload 和管理生命周期的模块。"""
import os
import re
import stat
import tempfile
from pathlib import Path

from .. import settings
from ..domain.errors import ServiceManagerError, UnsafePathError, ValidationError
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from . import fs, shell

_ACTIONS = {"install", "start", "stop", "restart", "status", "remove"}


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
        f"WorkingDirectory={_unit_quote(working)}",
        "ExecStart=" + " ".join(_unit_quote(part) for part in argv),
        "Restart=on-failure",
        "RestartSec=3s",
        "UMask=0007",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        f"ReadWritePaths={_unit_quote(read_write)}",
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


class SystemdAdapter:
    """所有 unit 与生命周期操作都通过此适配器。"""
    def __init__(self, ctx):
        self.ctx = ctx

    def _request(self, action, payload):
        if action not in _ACTIONS:
            raise ValidationError(f"未知 systemd 操作：{action}")
        request = {"action": action, **payload}
        if os.geteuid() == 0:
            return dispatch_as_root(self.ctx, request)
        from .privileges import request_privileged
        return request_privileged(self.ctx, "systemd", request)

    def install(self, spec):
        spec = spec if isinstance(spec, ServiceSpec) else ServiceSpec.from_dict(spec)
        return self._request("install", {"spec": spec.as_dict()})

    def start(self, name):
        return self._request("start", {"name": validate_instance_name(name)})

    def stop(self, name):
        return self._request("stop", {"name": validate_instance_name(name)})

    def restart(self, name):
        return self._request("restart", {"name": validate_instance_name(name)})

    def status(self, name):
        return self._request("status", {"name": validate_instance_name(name)})

    def remove(self, name):
        return self._request("remove", {"name": validate_instance_name(name)})


def dispatch_as_root(ctx, request):
    """仅供固定 privileged dispatcher 调用，输入在 root 侧重新验证。"""
    if os.geteuid() != 0:
        raise ServiceManagerError("systemd adapter 的写操作需要 root。")
    if not isinstance(request, dict):
        raise ValidationError("systemd 请求必须是对象。")
    action = request.get("action")
    if action not in _ACTIONS:
        raise ValidationError("无效的 systemd 操作。")
    expected_keys = {"action", "spec"} if action == "install" else {"action", "name"}
    if set(request) != expected_keys:
        raise ValidationError("systemd 请求字段与操作不匹配。")
    if action == "install":
        spec = ServiceSpec.from_dict(request.get("spec"))
        if spec.user != ctx.user or spec.group != ctx.group:
            raise UnsafePathError("拒绝将托管服务配置为管理用户/组以外的身份。")
        try:
            import grp
            import pwd
            account = pwd.getpwnam(spec.user)
            group_entry = grp.getgrnam(spec.group)
        except KeyError as exc:
            raise ValidationError(f"systemd 运行身份不存在：{exc}") from exc
        if account.pw_uid == 0 or group_entry.gr_gid == 0:
            raise UnsafePathError("拒绝将 systemd 服务配置为 root UID 或 root GID。")
        expected_target = ctx.root / "server" / spec.name
        target = fs.safe_path(ctx.root, spec.target)
        if target != expected_target or not target.is_dir() or not stat.S_ISDIR(target.lstat().st_mode):
            raise UnsafePathError(f"服务目标不是已创建的 AirCLI server 目录：{target}")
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
        _write_unit(unit_path, render_unit(spec, writable_root=ctx.root))
        try:
            shell.run(["systemctl", "daemon-reload"], check=True)
            shell.run(["systemctl", "enable", "--now", spec.unit_name], check=True)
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
    name = validate_instance_name(request.get("name", ""))
    unit_name = f"airctl-{name}.service"
    unit_path = _safe_unit_path(unit_name, required=True)
    if action == "remove":
        shell.run(["systemctl", "disable", "--now", unit_name], check=False)
        if unit_path.exists():
            unit_path.unlink()
            shell.run(["systemctl", "daemon-reload"], check=True)
        return {"unit": unit_name, "state": "removed"}
    if action == "status":
        result = shell.run(["systemctl", "show", "--no-pager",
                            "--property=LoadState,ActiveState,SubState,FragmentPath", unit_name])
        if result.returncode:
            raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit_name} 状态")
        fields = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key] = value
        return {"unit": unit_name, **fields}
    shell.run(["systemctl", action, unit_name], check=True)
    return {"unit": unit_name, "state": action}
