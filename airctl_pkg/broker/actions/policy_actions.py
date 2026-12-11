"""policy.* / broker.* ：批准记录与自省。

批准记录是“某个服务可以以某身份运行 / 可以关闭 NoNewPrivileges”的
唯一权威来源，只存在于 root 独占状态目录，只有管理员能写。记录里的
approved_by 取自内核认证的调用方，不取任何请求字段。
"""
import hashlib
import time

from ...domain.errors import ValidationError
from .. import audit as audit_mod
from ..policy import roles_for
from ._common import account, group_entry

RUN_AS = "run_as"
SANDBOX = "sandbox"


def _stamp(call):
    return {"approved_by": call.caller.user or f"uid{call.caller.uid}",
            "approved_by_uid": call.caller.uid,
            "approved_at": int(time.time())}


def spec_digest(spec):
    """决定“以该身份执行什么代码”的全部字段的 sha256。"""
    from ..audit import canonical
    data = spec.as_dict()
    subset = {key: data[key] for key in (
        "name", "target", "user", "group", "directories", "exec_start",
        "working_directory", "environment_paths", "environment")}
    return hashlib.sha256(canonical(subset)).hexdigest()


def approve_run_as(call):
    from ...domain.service_spec import ServiceSpec
    from .systemd_actions import assert_run_as_identity
    p = call.payload
    spec = ServiceSpec.from_dict(p["spec"])
    if spec.run_as is not None or spec.sandbox is not None:
        raise ValidationError("批准规格不能再携带批准记录。")
    if spec.name != p["service"]:
        raise ValidationError("批准规格的服务名与 service 不一致。")
    account(spec.user)
    group_entry(spec.group)
    if (spec.user, spec.group) == (call.ctx.user, call.ctx.group):
        raise ValidationError("管理用户/组是默认身份，不需要批准记录。")
    assert_run_as_identity(call.ctx, spec.user, spec.group)
    record = {"user": spec.user, "group": spec.group, "reason": p["reason"],
              "spec_sha256": spec_digest(spec), **_stamp(call)}
    call.state.set_approval(RUN_AS, p["service"], record)
    return {"service": p["service"], "run_as": record}


def revoke_run_as(call):
    existed = call.state.clear_approval(RUN_AS, call.payload["service"])
    return {"service": call.payload["service"], "revoked": existed}


def approve_sandbox(call):
    p = call.payload
    record = {"no_new_privileges": False, "reason": p["reason"], **_stamp(call)}
    call.state.set_approval(SANDBOX, p["service"], record)
    return {"service": p["service"], "sandbox": record}


def revoke_sandbox(call):
    existed = call.state.clear_approval(SANDBOX, call.payload["service"])
    return {"service": call.payload["service"], "revoked": existed}


def show(call):
    service = call.payload["service"]
    return {"service": service,
            "run_as": call.state.approval(RUN_AS, service),
            "sandbox": call.state.approval(SANDBOX, service)}


def whoami(call):
    return {"caller": call.caller.as_dict(), "roles": sorted(call.roles)}


def audit_verify(call):
    with call.state.open() as directory:
        data = directory.read_bytes(audit_mod.AUDIT_NAME, missing_ok=True,
                                    max_size=512 * 1024 * 1024)
    lines = (data or b"").decode("utf-8").splitlines()
    return {"records": audit_mod.verify(lines), "intact": True}


__all__ = ["RUN_AS", "SANDBOX", "roles_for"]
