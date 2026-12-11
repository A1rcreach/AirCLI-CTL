"""systemd.* ：root 侧的 systemd 适配器。

规则（全部在这里强制，请求方无法绕开）：

1. unit 只由模板渲染（plugins.systemd.render_unit），只写
   /etc/systemd/system/airctl-<name>.service；不接受任何 unit 文本。
2. 运行身份默认是管理用户/组（ops）。其他身份只在 root 独占状态里
   有管理员的批准记录、且调用方本身是管理员时才安装；请求里不允许
   携带任何批准记录（run_as / sandbox 字段直接拒绝）。
3. 非 ops 身份的 unit：身份不得是 uid/gid 0、不得属于任何 root 等价组
   或管理组；ExecStart 涉及的二进制/脚本以及整个服务目录必须 root
   独占（父目录链 root 所有，可写目录必须带 sticky 位）。
4. 收编（remove_external）把原 unit 备份进 root 独占状态目录并记录
   sha256；restore_external 只从这份记录恢复，校验 hash 后才写回。
5. 含秘密参数的 unit 以 0600 写入；hash 与全文经 broker 读取。
"""
import hashlib
import os
import re
import stat
import tempfile
from dataclasses import replace

from ... import settings
from ...domain import systemd_units as units_domain
from ...domain.errors import (CommandError, PermissionBoundaryError,
                              ServiceManagerError, UnsafePathError,
                              ValidationError)
from ...domain.service import validate_job_mode
from ...domain.service_spec import SandboxOverride, ServiceSpec
from ...platform import fs, manifest_store, shell
from ...plugins.systemd import render_unit
from .. import safefs
from ._common import PRIVILEGED_GROUPS, account, group_entry, groups_of
from .policy_actions import RUN_AS, SANDBOX, spec_digest

_MANAGED_RE = re.compile(r"airctl-[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.service")
_MARKER = "Description=AirCLI managed service "


# -- unit 文件 ---------------------------------------------------------------

def _unit_dir():
    directory = safefs.open_dir(str(settings.SYSTEMD_UNIT_DIR))
    safefs.assert_trusted(directory.stat(), str(settings.SYSTEMD_UNIT_DIR))
    return directory


def _read_unit_bytes(unit, *, missing_ok=True):
    with _unit_dir() as directory:
        return directory.read_bytes(unit, missing_ok=missing_ok)


def _managed_unit_text(unit, *, required):
    if not _MANAGED_RE.fullmatch(unit):
        raise ValidationError("拒绝管理非 AirCLI 管理的 systemd unit。")
    data = _read_unit_bytes(unit)
    if data is None:
        if required:
            raise ServiceManagerError(f"找不到 AirCLI 管理的 systemd unit：{unit}")
        return None
    text = data.decode("utf-8", errors="replace")
    if _MARKER not in text:
        raise UnsafePathError(f"现有 unit 并非 AirCLI 管理，拒绝覆盖：{unit}")
    return text


def _write_unit(unit, text, mode):
    with _unit_dir() as directory:
        directory.write_atomic(unit, text.encode("utf-8"), mode)


def _unit_mode(spec):
    return 0o600 if units_domain.exec_start_has_secret(list(spec.exec_start)) else 0o644


def _unit_fields(text):
    fields = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.startswith(("#", ";")):
            key, value = line.split("=", 1)
            fields.setdefault(key.strip(), value.strip())
    return fields


def _is_exception_unit(ctx, text):
    """现有 unit 是否以非 ops 身份或关闭 NoNewPrivileges 运行。"""
    fields = _unit_fields(text)
    return (fields.get("User") != ctx.user or fields.get("Group") != ctx.group
            or fields.get("NoNewPrivileges") == "no")


def verify_unit_text(text):
    """写盘前 `systemd-analyze verify`；跑不起来或不过都拒绝写盘。"""
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("待校验的 unit 文本为空。")
    fd, tmp = tempfile.mkstemp(prefix=".airctl-verify-", suffix=".service")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        try:
            result = shell.run(["systemd-analyze", "verify", tmp], check=False,
                               timeout=60)
        except Exception as exc:  # noqa: BLE001
            raise ServiceManagerError(
                f"渲染后校验无法执行（systemd-analyze verify 跑不起来：{exc}），拒绝写盘。") from exc
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[-2000:]
            raise ServiceManagerError(
                "渲染后校验未通过（systemd-analyze verify 退出码 "
                f"{result.returncode}），unit 未写盘：\n{detail or '（无输出）'}")
    finally:
        os.unlink(tmp)


def _show(unit, properties):
    result = shell.run(["systemctl", "show", "--no-pager",
                        f"--property={properties}", unit], check=False)
    return dict(line.split("=", 1) for line in result.stdout.splitlines()
                if "=" in line), result


# -- 身份与可信二进制 -----------------------------------------------------------

def assert_run_as_identity(ctx, user, group):
    """非 ops 运行身份的硬约束（与批准记录无关，批准了也要满足）。"""
    entry, gentry = account(user), group_entry(group)
    if entry.pw_uid == 0 or gentry.gr_gid == 0:
        raise UnsafePathError("拒绝将 systemd 服务配置为 root UID 或 root GID。")
    if group in PRIVILEGED_GROUPS:
        raise UnsafePathError(f"拒绝以 root 等价组 {group} 运行服务。")
    member_of = groups_of(user) & PRIVILEGED_GROUPS
    if member_of:
        raise UnsafePathError(
            f"拒绝以 {user} 运行服务：它属于 root 等价/管理组 {sorted(member_of)}。")
    if user == ctx.user or user in ("root", "ubuntu", "opc"):
        raise UnsafePathError(f"拒绝以保留账户 {user} 作为例外运行身份。")


def _assert_sealed_tree(target, depth=0):
    """服务目录整棵树 root 独占（无 group/other 写，无链接/特殊文件）。"""
    with safefs.open_dir(str(target)) as directory:
        _walk_sealed(directory, depth)


def _walk_sealed(directory, depth):
    if depth > 64:
        raise UnsafePathError("服务目录过深。")
    safefs.assert_trusted(directory.stat(), directory.path)
    for name in directory.listdir():
        info = directory.lstat(name)
        if info is None:
            continue
        where = f"{directory.path}/{name}"
        if stat.S_ISDIR(info.st_mode):
            with directory.open_dir(name) as child:
                _walk_sealed(child, depth + 1)
        elif stat.S_ISREG(info.st_mode):
            safefs.assert_trusted(info, where)
            if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                raise UnsafePathError(f"服务目录含 setuid/setgid 文件：{where}")
        else:
            raise UnsafePathError(f"服务目录含符号链接或特殊文件：{where}")


def _assert_trusted_exec(spec, target):
    safefs.assert_sealed_chain(target)
    _assert_sealed_tree(target)
    for arg in spec.exec_start:
        if arg.startswith("/") and os.path.lexists(arg):
            safefs.assert_sealed_chain(arg)


# -- handlers ---------------------------------------------------------------

def _effective_spec(call, spec):
    """按 root 独占状态决定身份与沙箱；请求里的批准记录一律拒绝。"""
    ctx = call.ctx
    if spec.run_as is not None or spec.sandbox is not None:
        raise PermissionBoundaryError(
            "请求不能携带运行身份/沙箱批准记录；批准只由管理员经 "
            "policy.approve_* 写入 broker 状态。")
    exception = (spec.user, spec.group) != (ctx.user, ctx.group)
    sandbox = call.state.approval(SANDBOX, spec.name)
    if exception:
        call.require_admin("以管理用户以外的身份运行服务")
        approval = call.state.approval(RUN_AS, spec.name)
        if approval is None or (approval.get("user"), approval.get("group")) \
                != (spec.user, spec.group):
            raise UnsafePathError(
                f"服务 {spec.name} 没有 {spec.user}:{spec.group} 的运行身份批准记录。")
        if approval.get("spec_sha256") != spec_digest(spec):
            raise UnsafePathError(
                f"服务 {spec.name} 的规格（ExecStart/目录/环境）与批准时不一致，"
                "拒绝以例外身份安装；请管理员重新批准。")
        assert_run_as_identity(ctx, spec.user, spec.group)
    if sandbox is not None:
        call.require_admin("关闭 NoNewPrivileges 的沙箱例外")
        if account(spec.user).pw_uid == 0:
            raise UnsafePathError("拒绝给 root 运行的服务放开 NoNewPrivileges。")
        spec = replace(spec, sandbox=SandboxOverride(
            no_new_privileges=False, reason=sandbox["reason"],
            approved_by=sandbox["approved_by"]))
    return spec, exception or sandbox is not None


def install(call):
    ctx = call.ctx
    spec = ServiceSpec.from_dict(call.payload["spec"])
    spec, needs_seal = _effective_spec(call, spec)
    if account(spec.user).pw_uid == 0 or group_entry(spec.group).gr_gid == 0:
        raise UnsafePathError("拒绝将 systemd 服务配置为 root UID 或 root GID。")
    allowed = {ctx.root / "server" / spec.name, ctx.root / "agents" / spec.name}
    target = fs.safe_path(ctx.root, spec.target)
    if target not in allowed or not stat.S_ISDIR(os.lstat(target).st_mode):
        raise UnsafePathError(f"服务目标不是已创建的 AirCLI server/agents 目录：{target}")
    for need in spec.directories:
        if not fs.safe_path(target, target / need.path).is_dir():
            raise ValidationError(f"服务规格目录尚未创建：{target / need.path}")
    for variable, relative in spec.environment_paths.items():
        directory = fs.safe_path(target, target / relative)
        if relative != "." and not directory.is_dir():
            raise ValidationError(f"服务环境路径 {variable} 尚未创建：{directory}")
    if needs_seal:
        _assert_trusted_exec(spec, target)
    previous = _managed_unit_text(spec.unit_name, required=False)
    if previous is not None and _is_exception_unit(ctx, previous):
        call.require_admin("覆盖以例外身份/沙箱运行的现有 unit")
    rendered = render_unit(spec, writable_root=ctx.root)
    verify_unit_text(rendered)
    _write_unit(spec.unit_name, rendered, _unit_mode(spec))
    try:
        shell.run(["systemctl", "daemon-reload"], check=True)
        shell.run(["systemctl", "enable", "--now", spec.unit_name], check=True)
        fields, _ = _show(spec.unit_name, "ActiveState,SubState")
        if fields.get("ActiveState") != "active":
            tail = shell.run(["journalctl", "-u", spec.unit_name, "--no-pager",
                              "-n", "30"], check=False)
            raise ServiceManagerError(
                f"unit {spec.unit_name} 启用后不是 active"
                f"（{fields.get('ActiveState')}/{fields.get('SubState')}）。"
                f"\n最近日志（已脱敏）：\n"
                f"{units_domain.redact_logs(tail.stdout) or '（无日志）'}")
    except Exception:
        try:
            if previous is None:
                with _unit_dir() as directory:
                    directory.unlink(spec.unit_name)
            else:
                _write_unit(spec.unit_name, previous, _unit_mode(spec))
            shell.run(["systemctl", "daemon-reload"], check=False)
        finally:
            raise
    return {"unit": spec.unit_name,
            "path": str(settings.SYSTEMD_UNIT_DIR / spec.unit_name),
            "state": "enabled",
            "unit_hash": hashlib.sha256(rendered.encode("utf-8")).hexdigest()}


def _managed(call, *, required=True):
    name = call.payload["name"]
    unit = f"airctl-{name}.service"
    return unit, _managed_unit_text(unit, required=required)


def _lifecycle(call, verb):
    unit, _ = _managed(call)
    mode = validate_job_mode(call.payload["mode"])
    try:
        result = shell.run(["systemctl", verb, f"--job-mode={mode}", unit],
                           check=False, timeout=120)
    except CommandError as exc:
        if (exc.context or {}).get("failure") == "timeout":
            return {"unit": unit, "state": verb, "mode": mode,
                    "job_result": "timeout", "detail": f"systemctl {verb} 超时（120s）。"}
        raise
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-1000:]
        return {"unit": unit, "state": verb, "mode": mode, "job_result": "failed",
                "detail": detail or f"systemctl {verb} 退出码 {result.returncode}。"}
    return {"unit": unit, "state": verb, "mode": mode, "job_result": "done"}


def start(call):
    return _lifecycle(call, "start")


def stop(call):
    return _lifecycle(call, "stop")


def restart(call):
    return _lifecycle(call, "restart")


def status(call):
    unit, _ = _managed(call)
    fields, result = _show(unit, "LoadState,ActiveState,SubState,FragmentPath,"
                                 "MainPID,NRestarts")
    if result.returncode:
        raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit} 状态")
    return {"unit": unit, **fields}


def show_unit(call):
    unit = call.payload["unit"]
    fields, result = _show(unit, "LoadState,ActiveState,SubState,FragmentPath,"
                                 "MainPID,NRestarts")
    if result.returncode:
        raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit} 状态")
    return {"unit": unit, **fields}


def unit_hash(call):
    data = _read_unit_bytes(call.payload["unit"])
    return {"unit": call.payload["unit"],
            "sha256": hashlib.sha256(data).hexdigest() if data is not None else ""}


def read_unit(call):
    """unit 全文（可能含秘密参数，只给管理员；见 policy）。"""
    data = _read_unit_bytes(call.payload["unit"], missing_ok=True)
    if data is None:
        raise ServiceManagerError(f"找不到 systemd unit 文件：{call.payload['unit']}")
    return {"unit": call.payload["unit"], "content": data.decode("utf-8")}


def logs(call):
    unit, _ = _managed(call)
    argv = ["journalctl", "-u", unit, "--no-pager", "-n", str(call.payload["lines"])]
    if call.payload["since"]:
        argv += ["--since", call.payload["since"]]
    result = shell.run(argv, check=False)
    if result.returncode:
        raise ServiceManagerError(result.stderr.strip() or f"无法读取 {unit} 日志")
    return {"unit": unit, "lines": units_domain.redact_logs(result.stdout),
            "count": len(result.stdout.splitlines())}


def remove(call):
    unit, text = _managed(call)
    if _is_exception_unit(call.ctx, text):
        call.require_admin("删除以例外身份/沙箱运行的 unit")
    shell.run(["systemctl", "disable", "--now", unit], check=False)
    with _unit_dir() as directory:
        directory.unlink(unit)
    shell.run(["systemctl", "daemon-reload"], check=True)
    fields, _ = _show(unit, "LoadState")
    if _read_unit_bytes(unit) is not None or fields.get("LoadState") != "not-found":
        raise ServiceManagerError(
            f"unit {unit} 删除后仍在（LoadState={fields.get('LoadState')}），请人工检查。")
    return {"unit": unit, "state": "removed"}


def disable(call):
    unit, text = _managed(call)
    if _is_exception_unit(call.ctx, text):
        call.require_admin("禁用以例外身份/沙箱运行的 unit")
    shell.run(["systemctl", "disable", unit], check=True)
    state = shell.run(["systemctl", "is-enabled", unit], check=False).stdout.strip()
    if state != "disabled":
        raise ServiceManagerError(f"unit {unit} 禁用后仍是 {state or '未知状态'}。")
    return {"unit": unit, "state": "disabled"}


def remove_external(call):
    unit, backup_name = call.payload["unit"], call.payload["backup_name"]
    if unit.startswith("airctl-"):
        raise ValidationError("托管 unit 不走 remove_external（走 remove）。")
    records = manifest_store.load_manifest(call.ctx)
    if not any(r.service_unit == unit for r in records):
        raise ValidationError(f"拒绝删除未登记的外部 unit：{unit}（清单里没有它）。")
    data = _read_unit_bytes(unit, missing_ok=True)
    if data is None:
        raise ValidationError(f"外部 unit 文件不存在或不是普通文件：{unit}")
    digest = hashlib.sha256(data).hexdigest()
    with _unit_dir() as directory:
        mode = stat.S_IMODE(directory.lstat(unit).st_mode) & 0o644
    with call.state.backup_dir(backup_name) as backup:
        backup.create_file(f"{unit}.orig", data, 0o600)
    call.state.record_unit_backup(backup_name, unit, digest, call.caller,
                                  mode=mode)
    shell.run(["systemctl", "stop", unit], check=False)
    shell.run(["systemctl", "disable", unit], check=False)
    with _unit_dir() as directory:
        directory.unlink(unit)
    shell.run(["systemctl", "daemon-reload"], check=True)
    fields, _ = _show(unit, "LoadState")
    if _read_unit_bytes(unit) is not None or fields.get("LoadState") != "not-found":
        raise ServiceManagerError(
            f"外部 unit {unit} 删除后仍在（LoadState={fields.get('LoadState')}），请人工检查。")
    return {"unit": unit, "state": "removed", "sha256": digest,
            "backup_path": call.state.display_path("backups", backup_name, f"{unit}.orig")}


def restore_external(call):
    unit, backup_name = call.payload["unit"], call.payload["backup_name"]
    start_after = call.payload["start"]
    if unit.startswith("airctl-"):
        raise ValidationError("托管 unit 不走 restore_external。")
    record = call.state.unit_backup(backup_name, unit)
    if record is None:
        raise PermissionBoundaryError(
            f"broker 状态里没有 {backup_name}/{unit} 的收编备份记录，拒绝恢复。")
    with call.state.open_existing("backups", backup_name) as backup:
        data = backup.read_bytes(f"{unit}.orig")
    digest = hashlib.sha256(data).hexdigest()
    if digest != record.get("sha256"):
        raise UnsafePathError(f"收编备份 {backup_name}/{unit} 的 hash 与记录不符，拒绝恢复。")
    current = _read_unit_bytes(unit, missing_ok=True)
    already = current is not None and hashlib.sha256(current).hexdigest() == digest
    if not already:
        with _unit_dir() as directory:
            directory.write_atomic(unit, data, int(record.get("mode", 0o600)) & 0o644)
    shell.run(["systemctl", "daemon-reload"], check=True)
    if start_after:
        shell.run(["systemctl", "enable", "--now", unit], check=True)
        fields, _ = _show(unit, "ActiveState")
        if fields.get("ActiveState") != "active":
            raise ServiceManagerError(
                f"旧 unit {unit} 恢复后未进入 active（{fields.get('ActiveState')}），请人工检查。")
    return {"unit": unit, "state": "restored", "started": bool(start_after),
            "already_restored": already}
