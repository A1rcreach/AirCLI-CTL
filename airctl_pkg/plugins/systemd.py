"""systemd 生命周期后端插件（L1，Phase 7）。

Service 模块的 LifecycleBackend 的第一个实现（见 domain/service.py）：
唯一允许生成/安装 unit、daemon-reload 和管理生命周期的地方。由
platform/systemd.py 整体搬来（设计 §9.4 第 5 条）；SystemdAdapter
改名 SystemdBackend，方法名与行为不变。无兼容 shim：旧 import 路径
`airctl_pkg.platform.systemd` 直接断掉。

后端只执行，不拥有状态：状态归 Service 核心（清单）所有。
"""
import re
from pathlib import Path

from ..domain.errors import ServiceManagerError, ValidationError
from ..domain.service import validate_job_mode
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..broker import client as broker_client
from ..platform import fs, shell

_ACTIONS = {"install", "start", "stop", "restart", "status", "remove",
            "disable", "logs", "remove_external", "restore_external",
            "show_unit", "unit_hash", "read_unit"}

# journalctl --since 只接受这种受限格式，拒绝任意字符串进 argv。
_SINCE_RE = re.compile(r"^\d+ (minutes?|hours?) ago$")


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


class SystemdBackend:
    """systemd 生命周期后端：所有 unit 与生命周期操作都通过此后端。"""
    def __init__(self, ctx):
        self.ctx = ctx

    def _request(self, action, payload):
        if action not in _ACTIONS:
            raise ValidationError(f"未知 systemd 操作：{action}")
        return broker_client.request(self.ctx, f"systemd.{action}", payload)

    def install(self, spec):
        """按模板安装 unit。spec 里的 run_as / sandbox 只是清单上的
        说明，不上线：例外是否放行只看 broker 状态里的批准记录。"""
        spec = spec if isinstance(spec, ServiceSpec) else ServiceSpec.from_dict(spec)
        wire = spec.as_dict()
        wire.pop("run_as", None)
        wire.pop("sandbox", None)
        return self._request("install", {"spec": wire})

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
        """读一个 unit 文件的全文（收编/改身份用，只读，仅管理员）。

        内容可能含秘密参数（如 -t token），所以经 broker 读、只给管理员；
        调用方只在内存里处理，永不记进清单/日志。
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        return self._request("read_unit", {"unit": unit})

    def unit_hash(self, unit):
        """unit 文件的 sha256（文件不存在时为空串）；任何人可读。"""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service", unit):
            raise ValidationError(f"unit 名无效：{unit}")
        return self._request("unit_hash", {"unit": unit}).get("sha256", "")

    # -- 例外批准（仅管理员；记录只存在于 broker 的 root 独占状态） ----
    def approve_run_as(self, spec, reason):
        """批准服务以 spec.user/group 运行，绑定 spec 的 ExecStart/目录/环境。"""
        spec = spec if isinstance(spec, ServiceSpec) else ServiceSpec.from_dict(spec)
        wire = spec.as_dict()
        wire.pop("run_as", None)
        wire.pop("sandbox", None)
        return broker_client.request(self.ctx, "policy.approve_run_as",
                                     {"service": spec.name, "spec": wire,
                                      "reason": reason})

    def revoke_run_as(self, name):
        return broker_client.request(self.ctx, "policy.revoke_run_as",
                                     {"service": validate_instance_name(name)})

    def approve_sandbox(self, name, reason):
        return broker_client.request(self.ctx, "policy.approve_sandbox",
                                     {"service": validate_instance_name(name),
                                      "reason": reason})

    def revoke_sandbox(self, name):
        return broker_client.request(self.ctx, "policy.revoke_sandbox",
                                     {"service": validate_instance_name(name)})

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


def unit_file_hash(ctx, unit):
    """/etc/systemd/system/<unit> 的 sha256（不存在时空串），经 broker 读。"""
    return SystemdBackend(ctx).unit_hash(unit)
