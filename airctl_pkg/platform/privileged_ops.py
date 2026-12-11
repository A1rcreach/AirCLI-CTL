"""固定 root helper 的 action allowlist；不接受任意命令或路径。

Phase 8（特权信任边界）：每个请求 payload 必须显式带 `root`——
调用方声明自己以为在操作的根目录；root 侧在分发任何 action
之前校验它（绝对路径、真实目录、无符号链接组件、等于 helper
自身配置的根），不一致/缺失一律拒绝，不静默用自己的根替调用
方做事。全部路径解析都以校验过的 root 为准，没有隐式根。"""
import grp
import json
import os
import pwd
import re
import shutil
import tempfile
from pathlib import Path

from .. import settings
from ..domain.errors import PermissionBoundaryError, ValidationError
from ..domain.validation import (
    BACKUP_NAME_PATTERN, validate_relative_path, validate_user_name)
from . import fs, shell

# 全用户模型（设计 §3.6）：可写 authorized_keys 的用户是 ubuntu、
# root、opc。ops 不在其中——ops 不作 SSH 登录、无 .ssh，写它的
# key 会被 root 侧拒绝（清单里的 login_allowed=False 是同一策略
# 的服务层表达）。家目录白名单：root 是 /root，其余是 /home/<user>。
_MANAGED_SSH_USERS = ("ubuntu", "root", "opc")
# user.* / group.* 动作的保护集（Phase 17，用户组子模块）：
# 保留用户永不由 airctl 创建/删除/改 shell；保留组永不由 airctl
# 创建/删除/加人——其中 sudo / docker / adm 是 root 等价组。
_PROTECTED_USERS = ("root", "ubuntu", "opc", "ops")
_PROTECTED_GROUPS = ("root", "sudo", "docker", "adm", "ops",
                     "ubuntu", "opc")
# 旧名保留供测试引用；校验统一走 domain 的 validate_backup_name
#（校验链的 backup_name 步），不直接用它。
_BACKUP_NAME_RE = re.compile(BACKUP_NAME_PATTERN)
# Docker 容器名/ID 白名单（Phase 14）：首字符须为字母或数字，其余只
# 允许字母、数字、_ . -；斜杠、空格、shell 元字符、-- 开头的 flag
# 全部拒绝——inspect 的名字只作单个 argv 元素传，不进 shell，但
# 仍不接受 flag 形与路径形的输入，defense in depth。
_DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
# airctl 托管的 per-user sudoers 文件目录（Phase 20）：固定
# /etc/sudoers.d，只写 airctl-<name> 一个文件。模块级常量、测试
# 可 patch 到临时目录——helper 里不拼其它 sudoers 路径。
_SUDOERS_DIR = Path("/etc/sudoers.d")


def _manifest_login_users(ctx):
    """清单 ssh 段里 login_allowed 的用户名集合（root 侧再校验）。

    清单文件不存在 → 空集（只剩 _MANAGED_SSH_USERS 三个老用户）；
    存在但解析失败 → 直接拒绝（fail closed，不静默收窄 allowlist，
    也不用一份读坏的清单放行写操作）。
    """
    path = ctx.root / "inventory" / "installs.json"
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValidationError(
            f"无法读取清单，拒绝 SSH 管理：{exc}") from exc
    users = set()
    section = data.get("ssh") if isinstance(data, dict) else None
    if isinstance(section, dict):
        for item in section.get("users", []) or []:
            if isinstance(item, dict) and item.get("login_allowed"):
                name = item.get("name")
                if isinstance(name, str) and name:
                    users.add(name)
    return users


def _ssh_managed_home(ctx, user):
    """root 侧重新校验：可写用户 + 家目录白名单，返回 (user, home)。

    Phase 17（通用化）：可写用户 = 老三用户（ubuntu/root/opc）
    + 清单 ssh 段里 login_allowed 的托管登录用户（例如 airctl 新建
    的 grok / cue）。ops 仍不在其中（login_allowed=False，拒绝）。
    家目录白名单不变：root 是 /root，其余是 /home/<user>。
    """
    user = validate_user_name(user)
    if user not in _MANAGED_SSH_USERS \
            and user not in _manifest_login_users(ctx):
        raise PermissionBoundaryError(
            f"拒绝管理用户 {user} 的 SSH 密钥（ops 不作 SSH 登录，"
            f"可写用户只有 {', '.join(_MANAGED_SSH_USERS)}，或清单里 "
            f"login_allowed 的托管登录用户）。")
    try:
        home = Path(pwd.getpwnam(user).pw_dir)
    except KeyError:
        raise ValidationError(f"用户不存在：{user}") from None
    expected_home = Path("/root") if user == "root" else Path("/home") / user
    if home != expected_home:
        raise PermissionBoundaryError(
            f"用户 {user} 的家目录不在白名单内：{home}")
    return user, home


def _ssh_key_file(user, home):
    return home / ".ssh", home / ".ssh" / "authorized_keys"


def _rollback_authorized_keys(user, home, backup_path):
    """把 authorized_keys 恢复到备份内容；没有备份时删掉刚写的文件。"""
    import pwd as _pwd
    ssh_dir, key_file = _ssh_key_file(user, home)
    uid = _pwd.getpwnam(user).pw_uid
    if backup_path and Path(backup_path).is_file():
        fd, tmp = tempfile.mkstemp(dir=str(ssh_dir),
                                   prefix=".authorized_keys-rollback-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(Path(backup_path).read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o600)
            os.chown(tmp, uid, -1)
            os.replace(tmp, key_file)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    elif key_file.exists():
        key_file.unlink()



def _reload_ssh():
    """`systemctl reload ssh`（reload，不是 restart）。

    本机 sshd 跑在 ssh.service 下（ExecReload 是 sshd -t +
    kill -HUP），reload 不断已建立的连接。失败直接抛错，由调用方
    决定是否回滚——reload 本身不改文件，失败意味着配置未生效。
    """
    shell.run(["systemctl", "reload", "ssh"], check=True, timeout=60)


def _write_sshd_drop_in(drop_in, merged_settings):
    """原子写 drop-in：有设置则渲染后写临时文件 fsync + rename
    （0644），无设置则删文件（回到“没有 drop-in”的状态）。

    0644 而不是 0640：drop-in 里只有公开的 sshd 设置、没有秘密，
    与 /etc/ssh/sshd_config 本体和 60-cloudimg-settings.conf 的
    0644 一致；0640 会让非 root 的观测（ssh_probe 本地算文件 hash）
    读不到它、算出的 hash 与 root 侧不一致，造成假 drift。
    """
    from ..domain import ssh as ssh_domain
    if not merged_settings:
        if drop_in.is_file():
            drop_in.unlink()
        return
    text = ssh_domain.render_sshd_drop_in(merged_settings)
    fd, tmp = tempfile.mkstemp(dir=str(drop_in.parent),
                               prefix=".99-airctl-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, drop_in)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _rollback_sshd_drop_in(drop_in, old_bytes):
    """把 drop-in 恢复到改前状态（有旧内容则恢复，没有则删文件），
    再 sshd -t + reload。回滚步骤本身失败也不静默：抛出的错会盖掉
    原错并明说回滚失败，调用方（service 层）会把两种情况都报出来。"""
    if old_bytes is None:
        if drop_in.is_file():
            drop_in.unlink()
    else:
        fd, tmp = tempfile.mkstemp(dir=str(drop_in.parent),
                                   prefix=".99-airctl-rollback-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(old_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o644)
            os.replace(tmp, drop_in)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    shell.run(["sshd", "-t"], check=True)
    _reload_ssh()


def _read_sshd_T_effective():
    """跑 `sshd -T` 并解析成 {小写 key: 值}；跑不起来直接抛错。"""
    from ..domain import ssh as ssh_domain
    out = shell.run(["sshd", "-T"])
    if out.returncode != 0:
        raise ValidationError("sshd -T 失败，无法校验生效配置。")
    return ssh_domain.parse_sshd_T(out.stdout)


def _sshd_snapshot_after_change():
    """改完后重读 sshd -t / -T 与配置文件 hash，拼一份快照 dict
    （与 sshd.test 返回的口径一致：托管项 + 观测项 + hash + 来源）。"""
    from ..domain import ssh as ssh_domain
    import glob
    import hashlib
    check = shell.run(["sshd", "-t"])
    config_valid = check.returncode == 0
    effective = _read_sshd_T_effective()
    sources = ["/etc/ssh/sshd_config"] + sorted(
        glob.glob("/etc/ssh/sshd_config.d/*.conf"))
    file_hashes = []
    for path in sources:
        try:
            digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
            file_hashes.append(f"{path}:{digest}")
        except OSError:
            continue
    snapshot = ssh_domain.sshd_config_snapshot(
        effective, file_hashes=file_hashes,
        config_valid=config_valid, config_sources=sources)
    return {"config_valid": snapshot.config_valid,
            "effective": effective,
            "managed": snapshot.managed,
            "observed": snapshot.observed,
            "config_hash": snapshot.config_hash,
            "config_sources": snapshot.config_sources}


def validate_privileged_root(requested, expected_root):
    """校验特权请求里显式声明的 root（Phase 8，见设计 §9.9）。

    规则（缺一不可，任一条不满足都在任何写操作之前拒绝）：
    1. 必须存在且是字符串；2. 必须是绝对路径（不含控制字符）；
    3. 本身与每个已存在组件都不是符号链接；
    4. 必须是真实存在的目录；
    5. 必须等于 helper 自身配置的根（expected_root，生产上即
       helper 读到的 config.yaml 的 root）——调用方声明的根与
       helper 自己的根不一致时拒绝，不静默用自己的根替它做事。
    expected_root 本身同样不得含符号链接组件、必须是目录，否则
    fail closed。返回校验通过的绝对路径（Path）。
    """
    if requested is None:
        raise ValidationError(
            "特权请求缺少 root：调用方必须显式声明根目录，"
            "不声明的旧请求不再被默认接受。")
    if not isinstance(requested, str):
        raise ValidationError("特权请求 root 必须是文本路径。")
    if any(ch in requested for ch in "\x00\r\n"):
        raise ValidationError("特权请求 root 含控制字符。")
    if not Path(requested).is_absolute():
        raise ValidationError("特权请求 root 必须是绝对路径。")
    requested_path = Path(os.path.abspath(requested))
    expected = Path(os.path.abspath(os.fspath(expected_root)))
    # 先校验 helper 自己的根：配置根本身是链接或不是目录时 fail closed。
    fs.assert_no_symlink_components(expected)
    if not expected.is_dir():
        raise ValidationError(f"特权 helper 自身配置的根不是目录：{expected}")
    fs.assert_no_symlink_components(requested_path)
    if not requested_path.is_dir():
        raise ValidationError(
            f"特权请求 root 不是真实存在的目录：{requested_path}")
    if requested_path != expected:
        raise PermissionBoundaryError(
            f"特权请求 root 与 helper 配置的根不一致：请求 {requested_path}，"
            f"配置 {expected}。")
    return requested_path


def dispatch(ctx, request):
    """生产入口：只走 CLI 的 `_privileged`（sudo 提权后以 root 运行）。"""
    return _dispatch(ctx, request, require_root_euid=True)


def dispatch_in_process(ctx, request):
    """测试专用入口：与 dispatch 同一套分发与 root 校验逻辑，但不要求 euid==0。

    供单元测试用临时配置根（temp dir）调用：同一份 helper 代码、测试
    配置根、不走 sudo、不碰真实树。永不接 CLI（CLI 的 _privileged
    入口只调 dispatch）；生产代码禁止调用本函数（测试扫源码守住）。
    """
    return _dispatch(ctx, request, require_root_euid=False)


def _dispatch(ctx, request, *, require_root_euid):
    if require_root_euid and os.geteuid() != 0:
        raise PermissionBoundaryError("特权操作入口必须以 root 执行。")
    if not isinstance(request, dict) or set(request) != {"action", "payload"}:
        raise ValidationError("特权请求格式无效。")
    action, payload = request["action"], request["payload"]
    if not isinstance(payload, dict):
        raise ValidationError("特权请求 payload 必须是对象。")
    # Phase 8：信任边界——调用方必须在 payload 里显式声明 root，
    # helper 在任何 action 分发之前校验它（缺失/相对/链接/非目录/
    # 与配置根不一致一律拒绝）。此后全部路径解析都以这个校验过的
    # root 为准，不再用任何隐式全局或硬编码根。ctx 本身来自 helper
    # 自己的配置；校验通过后把 ctx 的 root 换成校验过的 root（生产
    # 上两者相等，这里只是让数据流显式化：后续代码读到的 root 一定
    # 是校验过的）。
    validated_root = validate_privileged_root(payload.get("root"), ctx.root)
    from dataclasses import replace as _replace_ctx
    ctx = _replace_ctx(ctx, root=validated_root)
    # Phase 16 R-09：RBAC——root 校验之后、任何 action 的 admission
    # 校验之前。actor 从 SUDO_USER 来（没有就是直接 root）；断言
    # 只从 payload 里取（confirm_root）。拒绝时 admission 根本没跑。
    from ..domain import rbac as _rbac
    _actor = _rbac.actor_from_environment(os.environ)
    _subject = _rbac.subject_for(action, payload)
    if _subject is None:
        raise PermissionBoundaryError(
            f"RBAC：无法确定 {action} 的操作对象，默认拒绝。")
    _assertions = {}
    for _key in ("confirm_root", "confirm_sudo"):
        if _key in payload:
            _assertions[_key] = payload.get(_key) is True
    _allowed, _reason = _rbac.authorize(
        _actor, action, _subject, _assertions)
    if not _allowed:
        raise PermissionBoundaryError(f"RBAC 拒绝：{_reason}")
    if action == "fs.ensure_dirs":
        if set(payload) != {"paths", "group", "root"} or not isinstance(payload["paths"], list):
            raise ValidationError("目录创建请求字段无效。")
        group = validate_user_name(payload["group"], "组名")
        if group != ctx.group:
            raise PermissionBoundaryError("拒绝为非配置管理组创建目录。")
        created = []
        for rel in payload["paths"]:
            rel = validate_relative_path(rel, allow_dot=True)
            first = rel.split("/", 1)[0]
            if first not in {"server", "container", "workspace", "agents", ".system"} or rel == ".":
                raise PermissionBoundaryError(f"拒绝在受管理服务分类外创建目录：{rel}")
            target = ctx.root / rel
            # fs.ensure_dir 按组件逐层取权限：.system 子树一律 2750，agents
            # 一律 0755（ops 所有），其余 2770；调用方传什么 mode 都改不了
            # .system 的保护，也改不了 agents 的普通目录规矩。
            if first == "agents":
                owner, mode = ctx.user, settings.DIR_MODE_AGENTS
            else:
                owner, mode = "root", settings.DIR_MODE_SHARED
            fs.ensure_dir(target, root=ctx.root, owner=owner, group=group,
                          mode=mode)
            created.append(str(target))
        return {"created": created}
    if action == "fs.normalize_tree":
        if set(payload) != {"path", "group", "root"}:
            raise ValidationError("目录树归一化请求字段无效。")
        group = validate_user_name(payload["group"], "组名")
        if group != ctx.group:
            raise PermissionBoundaryError("拒绝使用非配置管理组归一化目录树。")
        rel = validate_relative_path(payload["path"])
        if rel.split("/", 1)[0] not in {"server", "container", "workspace", ".system"}:
            raise PermissionBoundaryError("目录树归一化目标不属于受管理分类。")
        parent = Path(rel).parent.as_posix()
        if (parent not in {"server", "workspace", ".system", ".system/env"}
                or not re.fullmatch(r"\.airctl-migrate-[0-9a-f]{32}", Path(rel).name)):
            raise PermissionBoundaryError("仅允许归一化 AirCLI 生成的迁移暂存目录。")
        target = fs.safe_path(ctx.root, ctx.root / rel)
        return {"path": str(fs.normalize_tree(ctx.root, target, group))}
    if action == "systemd":
        from ..plugins.systemd import dispatch_as_root
        # logs 动作额外带 lines/since（adapter 已校验范围与格式）；
        # remove_external / show_unit 额外带 unit/backup_name（收编迁移用）。
        # start/stop/restart 额外带 mode（Phase 16 R-12 的 job-mode）。
        # restore_external 额外带 start（收编回滚用，Phase 16 R-08）。
        if set(payload) - {"action", "spec", "name", "lines", "since",
                           "unit", "backup_name", "mode", "start", "root"}:
            raise ValidationError("systemd 请求含未知字段。")
        if "root" not in payload:
            raise ValidationError("systemd 请求缺少 root：调用方必须显式声明根目录。")
        return dispatch_as_root(ctx, payload)
    if action == "apt.install":
        from ..domain.validation import validate_apt_package
        if set(payload) != {"package", "root"}:
            raise ValidationError("apt 请求字段无效。")
        package = validate_apt_package(payload["package"])
        result = shell.run(["apt-get", "install", "-y", package], check=True, timeout=1800)
        return {"package": package, "stdout": result.stdout[-4000:]}
    if action == "net.listen":
        # 只读：固定跑 `ss -tlnp`，除显式 root 外不接受任何参数；
        # 只返回解析后的端口/地址/进程名/PID，不返回完整命令行。
        if set(payload) != {"root"}:
            raise ValidationError("net.listen 只接受 root，不接受其他参数。")
        from .probes import net_probe
        result = shell.run(["ss", "-tlnp"], check=True)
        listeners = net_probe.parse_ss_listening(result.stdout)
        complete = all(item.pid is not None for item in listeners)
        return {"listeners": [{"port": item.port, "address": item.address,
                               "process": item.process, "pid": item.pid}
                              for item in listeners],
                "complete": complete}
    if action == "docker.list_containers":
        # 只读（Phase 14）：固定跑 `docker ps -a` + `docker inspect`，
        # 除显式 root 外不接受任何参数；只返回解析后的容器名、镜像、
        # 状态、已发布端口与主进程 PID。inspect 用 -f 只取 Name /
        # State.Pid / NetworkSettings.Ports——不取 Env、不取挂载、不取
        # 完整配置，秘密不可能从这里流出。docker 不可用（命令不存在、
        # daemon 未起、返回非 0）时返回 available=False，不抛错，
        # 调用方按降级处理；这是读探针，不是写操作。
        if set(payload) != {"root"}:
            raise ValidationError("docker.list_containers 只接受 root，不接受其他参数。")
        from .probes import docker_probe
        try:
            result = shell.run(["docker", "ps", "-a", "--format",
                                docker_probe.PS_FORMAT])
        except Exception:
            return {"available": False, "reason": "docker_unavailable",
                    "containers": []}
        if result.returncode != 0:
            return {"available": False, "reason": "docker_unavailable",
                    "containers": []}
        containers = docker_probe.parse_ps(result.stdout)
        if containers:
            try:
                inspect = shell.run(
                    ["docker", "inspect", "-f", docker_probe.INSPECT_FORMAT]
                    + [c.name for c in containers])
            except Exception:
                inspect = None
            if inspect is not None and inspect.returncode == 0:
                containers = docker_probe.merge_inspect(
                    containers, docker_probe.parse_inspect(inspect.stdout))
        return {"available": True, "reason": "ok",
                "containers": [{"name": c.name, "image": c.image,
                                "status": c.status, "running": c.running,
                                "published_ports": list(c.published_ports),
                                "pid": c.pid} for c in containers]}
    if action == "docker.inspect_container":
        # 只读（Phase 14）：按名或 ID 查单个容器，只返回 Name / PID /
        # 已发布端口（与 list_containers 同一口径）。名字先过白名单
        # 再作单个 argv 元素传，不进 shell；不存在返回 found=False，
        # 不抛错。docker 不可用时同样 found=False。
        if set(payload) != {"name", "root"}:
            raise ValidationError("docker.inspect_container 只接受 name 与 root。")
        name = payload["name"]
        if not isinstance(name, str) or not _DOCKER_NAME_RE.fullmatch(name):
            raise ValidationError(
                "容器名/ID 无效：只允许字母、数字、_ . -，首字符须为字母或数字。")
        from .probes import docker_probe
        try:
            result = shell.run(["docker", "inspect", "-f",
                                docker_probe.INSPECT_FORMAT, name])
        except Exception:
            return {"found": False}
        if result.returncode != 0:
            return {"found": False}
        info = docker_probe.parse_inspect(result.stdout)
        if not info:
            return {"found": False}
        # 按 ID 查时输出里的名字是容器名、不是 ID，取唯一一条即可。
        found_name, (pid, ports) = next(iter(info.items()))
        return {"found": True, "name": found_name, "pid": pid,
                "published_ports": list(ports)}
    if action == "ssh.read_keys":
        # 只读（Phase 1）：读某用户的 authorized_keys，只返回指纹列表、
        # 存在性与权限位，不返回公钥全文，不返回私钥。用户名在 root 侧
        # 重新校验；全用户模型下每个用户的指纹都可读、都进清单。
        if set(payload) != {"user", "root"}:
            raise ValidationError("ssh.read_keys 请求字段无效。")
        user = validate_user_name(payload["user"])
        try:
            home = pwd.getpwnam(user).pw_dir
        except KeyError:
            raise ValidationError(f"用户不存在：{user}") from None
        from ..domain import ssh as ssh_domain
        ssh_dir = Path(home) / ".ssh"
        key_file = ssh_dir / "authorized_keys"
        result = {"user": user, "home": home,
                  "ssh_dir_exists": ssh_dir.is_dir(),
                  "authorized_keys_exists": key_file.is_file(),
                  "readable": False, "keys": [], "key_count": 0}
        try:
            result["ssh_dir_mode"] = oct(ssh_dir.stat().st_mode & 0o777)
            result["authorized_keys_mode"] = oct(
                key_file.stat().st_mode & 0o777)
            result["authorized_keys_owner"] = key_file.owner()
        except OSError:
            pass
        if not key_file.is_file():
            return result
        out = shell.run(["ssh-keygen", "-l", "-f", str(key_file)])
        if out.returncode != 0:
            return result
        keys = ssh_domain.parse_ssh_keygen_l(out.stdout)
        result.update({"readable": True,
                       "keys": [{"fingerprint": k.fingerprint,
                                 "type": k.type, "comment": k.comment}
                                for k in keys],
                       "key_count": len(keys)})
        return result
    if action == "ssh.read_authorized_keys":
        # 只读（Phase 2，种子与回滚用）：返回某用户的 authorized_keys
        # 全文行（公钥是公开的；私钥不在这个文件里）。只允许可写用户
        # （ubuntu/root/opc），root 侧重新校验用户名与家目录；ops
        # 不登录、无 .ssh，会被拒绝。
        if set(payload) != {"user", "root"}:
            raise ValidationError("ssh.read_authorized_keys 请求字段无效。")
        from ..domain import ssh as ssh_domain
        user, home = _ssh_managed_home(ctx, payload["user"])
        ssh_dir, key_file = _ssh_key_file(user, home)
        result = {"user": user, "home": str(home),
                  "ssh_dir_exists": ssh_dir.is_dir(),
                  "authorized_keys_exists": key_file.is_file(),
                  "readable": False, "lines": [], "key_count": 0}
        try:
            result["ssh_dir_mode"] = oct(ssh_dir.stat().st_mode & 0o777)
            result["authorized_keys_mode"] = oct(
                key_file.stat().st_mode & 0o777)
            result["authorized_keys_owner"] = key_file.owner()
        except OSError:
            pass
        if not key_file.is_file():
            return result
        try:
            lines = key_file.read_text(
                encoding="utf-8", errors="strict").splitlines()
        except (OSError, UnicodeError):
            return result
        count = 0
        for line in lines:
            if ssh_domain.parse_authorized_keys_line(line) is not None:
                count += 1
        result.update({"readable": True, "lines": lines, "key_count": count})
        return result
    if action == "ssh.authorized_keys":
        # 写（Phase 2）：全量重写 authorized_keys，绝不做行级追加。
        # payload: {user, keys: [全文行], backup_name}，可选
        # confirm_root（Phase 16 R-09：写 root 的密钥时 RBAC 要求
        # 的断言；RBAC 在 _dispatch 里已查过，这里只校验类型）。
        # Phase 16 R-11：纯校验走校验链 `ssh.authorized_keys`（与
        # L3 的 ssh.add_key 共用 user_name / key_line 步骤）；这里
        # 只留需要 ctx 的部分：可写用户 allowlist（_ssh_managed_home）
        # 与写盘流程。流程：备份旧文件 → 确保 .ssh 0700 → 临时文件
        # fsync → 原子 rename → ssh-keygen 重读指纹对照 → 不符则
        # 回滚备份。
        if set(payload) - {"user", "keys", "backup_name", "root",
                           "confirm_root"} or \
                not {"user", "keys", "backup_name", "root"} <= set(payload):
            raise ValidationError("ssh.authorized_keys 请求字段无效。")
        if "confirm_root" in payload \
                and not isinstance(payload["confirm_root"], bool):
            raise ValidationError("confirm_root 必须是布尔值。")
        from ..domain import ssh as ssh_domain
        from ..domain import validation_chain as chain_mod
        _chain_result = chain_mod.run_chain("ssh.authorized_keys", payload)
        active_fps = _chain_result["authorized_keys_lines"]
        user, home = _ssh_managed_home(ctx, payload["user"])
        keys = payload["keys"]
        backup_name = payload["backup_name"]
        ssh_dir, key_file = _ssh_key_file(user, home)
        backup_dir = ctx.root / "backups" / backup_name
        gid = grp.getgrnam(ctx.group).gr_gid
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chown(backup_dir, 0, gid)
        os.chmod(backup_dir, 0o2770)
        backup_path = backup_dir / f"authorized_keys-{user}"
        if backup_path.exists() or backup_path.is_symlink():
            raise ValidationError(f"备份目标已存在：{backup_path}")
        if key_file.is_file():
            shutil.copy2(key_file, backup_path)
            os.chown(backup_path, 0, gid)
            os.chmod(backup_path, 0o640)
            backup_path_str = str(backup_path)
        else:
            backup_path_str = ""
        uid = pwd.getpwnam(user).pw_uid
        ssh_dir.mkdir(mode=0o700, exist_ok=True)
        os.chown(ssh_dir, uid, -1)
        os.chmod(ssh_dir, 0o700)
        text = "\n".join(keys) + "\n"
        fd, tmp = tempfile.mkstemp(dir=str(ssh_dir),
                                   prefix=".authorized_keys-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp, 0o600)
            os.chown(tmp, uid, -1)
            os.replace(tmp, key_file)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        out = shell.run(["ssh-keygen", "-l", "-f", str(key_file)])
        if out.returncode != 0:
            _rollback_authorized_keys(user, home, backup_path_str)
            raise ValidationError("写入后 ssh-keygen 校验失败，已回滚。")
        live = ssh_domain.parse_ssh_keygen_l(out.stdout)
        live_fps = {k.fingerprint for k in live}
        if live_fps != active_fps:
            _rollback_authorized_keys(user, home, backup_path_str)
            raise ValidationError("写入后指纹与预期不符，已回滚。")
        return {"user": user, "fingerprints": sorted(live_fps),
                "key_count": len(live_fps), "backup_path": backup_path_str,
                "ssh_dir_mode": "0700", "authorized_keys_mode": "0600"}
    if action == "sshd.test":
        # 只读（Phase 1）：`sshd -t` 校验 + `sshd -T` 生效配置。
        # 不接受任何参数；只返回托管/观测项的解析值与配置文件 hash，
        # 不返回 host key、私钥路径以外的内容。
        if set(payload) != {"root"}:
            raise ValidationError("sshd.test 只接受 root，不接受其他参数。")
        from ..domain import ssh as ssh_domain
        import glob
        import hashlib
        check = shell.run(["sshd", "-t"])
        config_valid = check.returncode == 0
        out = shell.run(["sshd", "-T"])
        if out.returncode != 0:
            return {"config_valid": config_valid, "effective": {}}
        effective = ssh_domain.parse_sshd_T(out.stdout)
        sources = ["/etc/ssh/sshd_config"] + sorted(
            glob.glob("/etc/ssh/sshd_config.d/*.conf"))
        file_hashes = []
        for path in sources:
            try:
                digest = hashlib.sha256(
                    open(path, "rb").read()).hexdigest()
                file_hashes.append(f"{path}:{digest}")
            except OSError:
                continue
        snapshot = ssh_domain.sshd_config_snapshot(
            effective, file_hashes=file_hashes,
            config_valid=config_valid, config_sources=sources)
        return {"config_valid": snapshot.config_valid,
                "effective": effective,
                "managed": snapshot.managed,
                "observed": snapshot.observed,
                "config_hash": snapshot.config_hash,
                "config_sources": snapshot.config_sources}
    if action == "sshd.read_config":
        # 只读（Phase 4）：读 airctl 的 drop-in（99-airctl.conf）。
        # 不接受任何参数；返回存在性、全文与解析后的托管设置。
        # drop-in 是 airctl 自己写的文件，出现非法行说明有人手工改过，
        # 直接报错，不静默跳过。
        if set(payload) != {"root"}:
            raise ValidationError("sshd.read_config 只接受 root，不接受其他参数。")
        from ..domain import ssh as ssh_domain
        drop_in = Path(ssh_domain.SSHD_DROP_IN_PATH)
        if not drop_in.is_file():
            return {"exists": False, "content": "", "settings": {}}
        try:
            content = drop_in.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"无法读取 drop-in：{exc}") from exc
        return {"exists": True, "content": content,
                "settings": ssh_domain.parse_sshd_drop_in(content)}
    if action == "sshd.pins":
        # 只读（Phase 7，Q5 预检）：读 /etc/ssh/sshd_config.d/*.conf，
        # 返回每个文件锁定的托管设置（字典序）。不接受任何参数。
        # 注意：主配置文件的 Include 在文件头，所以 drop-in 先于主配置
        # 剩余行生效——主文件里的值赢不过任何一个 drop-in，因此“锁定方”
        # 只可能是字典序更靠前的 drop-in，主文件不列入 pins。
        # 每个文件只提取托管设置（宽松解析，非托管行忽略、不报错）。
        if set(payload) != {"root"}:
            raise ValidationError("sshd.pins 只接受 root，不接受其他参数。")
        from ..domain import ssh as ssh_domain
        import glob
        pins = []
        for path in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
            try:
                text = Path(path).read_text(encoding="utf-8")
            except OSError:
                continue
            pins.append({"file": Path(path).name,
                         "settings": ssh_domain.parse_sshd_conf_pinned(text)})
        return {"pins": pins}
    if action == "sshd.reload":
        # 只做 reload，不接受参数、不做 restart。sshd 跑在 ssh.service
        # 下（ExecReload 是 sshd -t + kill -HUP），reload 不断已建立
        # 的连接；本机 sshd 经 ssh.socket 触发，reload ssh 同样适用。
        if set(payload) != {"root"}:
            raise ValidationError("sshd.reload 只接受 root，不接受其他参数。")
        _reload_ssh()
        return {"reloaded": True}
    if action == "sshd.config":
        # 写（Phase 4）：改 airctl 的 drop-in（99-airctl.conf），只接受
        # {settings: {设置: 值字符串 | null}, backup_name}。
        # null 表示从 drop-in 里删掉这一项（回滚到“不在 drop-in 里”，
        # 不是设回旧生效值）。
        # Phase 16 R-11：纯校验走校验链 `sshd.config`（与 L3 的
        # sshd.config_set 共用 sshd_setting 步骤，禁区/非托管/值
        # 格式的错误与 L3 逐字相同）；这里只留写盘流程。root 侧与
        # 现有 drop-in 合并、渲染、原子写、sshd -t、reload、sshd -T
        # 再校验生效值，任一步失败回滚到改前 drop-in（存在则恢复内
        # 容，不存在则删文件）并 reload。不直接改 /etc/ssh/sshd_config
        # 本体，不碰 60-cloudimg。
        if set(payload) != {"settings", "backup_name", "root"}:
            raise ValidationError("sshd.config 请求字段无效。")
        from ..domain import ssh as ssh_domain
        from ..domain import validation_chain as chain_mod
        _chain_result = chain_mod.run_chain("sshd.config", payload)
        changes = _chain_result["sshd_setting"]
        backup_name = payload["backup_name"]
        drop_in = Path(ssh_domain.SSHD_DROP_IN_PATH)
        drop_in_dir = drop_in.parent
        old_bytes = drop_in.read_bytes() if drop_in.is_file() else None
        current = (ssh_domain.parse_sshd_drop_in(old_bytes.decode("utf-8"))
                   if old_bytes is not None else {})
        merged = ssh_domain.merge_sshd_drop_in_settings(current, changes)
        backup_dir = ctx.root / "backups" / backup_name
        gid = grp.getgrnam(ctx.group).gr_gid
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chown(backup_dir, 0, gid)
        os.chmod(backup_dir, 0o2770)
        backup_path = backup_dir / "99-airctl.conf.prev"
        if old_bytes is not None:
            if backup_path.exists() or backup_path.is_symlink():
                raise ValidationError(f"备份目标已存在：{backup_path}")
            backup_path.write_bytes(old_bytes)
            os.chown(backup_path, 0, gid)
            os.chmod(backup_path, 0o640)
            backup_path_str = str(backup_path)
        else:
            backup_path_str = ""
        try:
            _write_sshd_drop_in(drop_in, merged)
            check = shell.run(["sshd", "-t"])
            if check.returncode != 0:
                raise ValidationError("sshd -t 未通过。")
            _reload_ssh()
            effective = _read_sshd_T_effective()
            for key, wanted in merged.items():
                if effective.get(key, "") != wanted:
                    raise ValidationError(
                        f"生效值与预期不符：{key} 预期 {wanted}，"
                        f"live 生效 {effective.get(key, '') or '（未读到）'}"
                        f"（可能被排序更靠前的配置文件先行锁定）。")
        except Exception:
            _rollback_sshd_drop_in(drop_in, old_bytes)
            raise
        snapshot = _sshd_snapshot_after_change()
        return {"drop_in": ssh_domain.SSHD_DROP_IN_NAME,
                "settings": merged,
                "effective": snapshot["effective"],
                "managed": snapshot["managed"],
                "config_hash": snapshot["config_hash"],
                "config_sources": snapshot["config_sources"],
                "config_valid": snapshot["config_valid"],
                "reloaded": True,
                "previous_existed": old_bytes is not None,
                "backup_path": backup_path_str}
    if action == "user.create":
        # 写（Phase 17，通用用户创建）：建一个普通登录用户。
        # useradd -m -s <shell>（只接受 LOGIN_SHELLS），不设密码、
        # passwd -l 锁住密码（只允许密钥登录）；建完逐项验：uid>=1000、
        # 家目录 /home/<name>、shell、主组外无任何附加组（sudo /
        # docker 一个都不加——默认不提权，Phase 14 规则）。
        # 私钥、密码、token 不进出：这里只建账户，不碰密钥。
        if set(payload) != {"name", "shell", "root"}:
            raise ValidationError("user.create 请求字段无效。")
        from ..domain import user as user_domain
        spec = user_domain.validate_new_login_user(
            payload["name"], payload.get("shell", "/bin/bash"))
        name = spec["name"]
        try:
            pwd.getpwnam(name)
            raise ValidationError(f"用户已存在：{name}")
        except KeyError:
            pass
        shell.run(["useradd", "-m", "-s", spec["shell"], "--comment",
                   "airctl managed user", name], check=True, timeout=120)
        shell.run(["passwd", "-l", name], check=True, timeout=60)
        account = pwd.getpwnam(name)
        if account.pw_uid < 1000:
            raise ValidationError(
                f"新建用户 {name} 的 uid 是 {account.pw_uid}，不是普通"
                f"登录用户（uid>=1000），拒绝。")
        if Path(account.pw_dir) != Path(spec["home"]):
            raise ValidationError(
                f"新建用户 {name} 的家目录是 {account.pw_dir}，不是 "
                f"{spec['home']}，拒绝。")
        if account.pw_shell != spec["shell"]:
            raise ValidationError(
                f"新建用户 {name} 的 shell 是 {account.pw_shell}，不是 "
                f"{spec['shell']}，拒绝。")
        import spwd
        try:
            shadow = spwd.getspnam(name).sp_pwdp or ""
        except KeyError:
            raise ValidationError(f"新建用户 {name} 没有 shadow 记录。") from None
        if not shadow.startswith("!"):
            raise ValidationError(
                f"新建用户 {name} 的密码未锁定（只允许密钥登录），拒绝。")
        out = shell.run(["id", "-nG", name])
        groups = out.stdout.split()
        if groups != [name]:
            raise ValidationError(
                f"新建用户 {name} 的附加组不是只有主组：{groups}，拒绝。")
        return {"user": name, "uid": account.pw_uid,
                "gid": account.pw_gid, "home": spec["home"],
                "shell": spec["shell"], "groups": groups}
    if action == "user.delete":
        # 写（Phase 17，通用用户删除）：userdel -r 删账户 + 家目录。
        # 保留用户（root/ubuntu/opc/ops）与系统用户（uid<1000）一律
        # 拒绝；服务层另有所有权检查（非 airctl 密钥在场的用户不删），
        # root 侧只守“删的是谁”这一道。
        if set(payload) != {"name", "root"}:
            raise ValidationError("user.delete 请求字段无效。")
        name = validate_user_name(payload["name"])
        if name in _PROTECTED_USERS:
            raise PermissionBoundaryError(
                f"拒绝删除保留用户 {name}（airctl 的管理身份，不删）。")
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            raise ValidationError(f"用户不存在：{name}") from None
        if account.pw_uid < 1000:
            raise PermissionBoundaryError(
                f"拒绝删除系统用户 {name}（uid {account.pw_uid}<1000）。")
        shell.run(["userdel", "-r", name], check=True, timeout=120)
        try:
            pwd.getpwnam(name)
            raise ValidationError(f"删除后用户 {name} 仍存在。")
        except KeyError:
            pass
        return {"user": name, "deleted": True}
    if action == "user.set_shell":
        # 写（Phase 17，disable/enable 的通用原语）：只在 /bin/bash
        # 与 /usr/sbin/nologin 之间切换。保留用户与系统用户拒绝。
        if set(payload) != {"name", "shell", "root"}:
            raise ValidationError("user.set_shell 请求字段无效。")
        from ..domain import user as user_domain
        name = validate_user_name(payload["name"])
        if name in _PROTECTED_USERS:
            raise PermissionBoundaryError(
                f"拒绝改保留用户 {name} 的 shell。")
        wanted = payload["shell"]
        if wanted not in user_domain.LOGIN_SHELLS:
            raise ValidationError(
                f"shell 只能是 {' / '.join(user_domain.LOGIN_SHELLS)}，"
                f"不接受 {wanted}。")
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            raise ValidationError(f"用户不存在：{name}") from None
        if account.pw_uid < 1000:
            raise PermissionBoundaryError(
                f"拒绝改系统用户 {name} 的 shell（uid {account.pw_uid}<1000）。")
        shell.run(["usermod", "-s", wanted, name], check=True, timeout=60)
        if pwd.getpwnam(name).pw_shell != wanted:
            raise ValidationError(f"改 shell 后校验失败：{name}。")
        return {"user": name, "shell": wanted}
    if action == "group.create":
        # 写（Phase 17，通用用户组创建）：groupadd。保留组拒绝
        # （sudo / docker / adm 是 root 等价组，airctl 不建、也不往
        # 里加人）；已存在时报错，不静默复用别人的组。
        if set(payload) != {"name", "root"}:
            raise ValidationError("group.create 请求字段无效。")
        from ..domain import user as user_domain
        name = user_domain.validate_group_name(payload["name"])
        try:
            grp.getgrnam(name)
            raise ValidationError(f"组已存在：{name}")
        except KeyError:
            pass
        shell.run(["groupadd", name], check=True, timeout=60)
        entry = grp.getgrnam(name)
        return {"group": name, "gid": entry.gr_gid}
    if action == "group.delete":
        # 写（Phase 17，通用用户组删除）：只删空组；有成员时拒绝，
        # 先移出成员再删组。保留组拒绝。
        if set(payload) != {"name", "root"}:
            raise ValidationError("group.delete 请求字段无效。")
        from ..domain import user as user_domain
        name = user_domain.validate_group_name(payload["name"])
        try:
            entry = grp.getgrnam(name)
        except KeyError:
            raise ValidationError(f"组不存在：{name}") from None
        if entry.gr_mem:
            raise ValidationError(
                f"组 {name} 仍有成员（{', '.join(sorted(entry.gr_mem))}），"
                f"先移出成员再删组。")
        shell.run(["groupdel", name], check=True, timeout=60)
        try:
            grp.getgrnam(name)
            raise ValidationError(f"删除后组 {name} 仍存在。")
        except KeyError:
            pass
        return {"group": name, "deleted": True}
    if action == "group.add_member":
        # 写（Phase 17）：usermod -aG。往 sudo / docker / root /
        # adm 加人一律拒绝（defense in depth：即使组是 airctl 建的，
        # 这四个组名也永不接受）。已是成员时返回 changed=False，不报错。
        if set(payload) != {"group", "user", "root"}:
            raise ValidationError("group.add_member 请求字段无效。")
        group = validate_user_name(payload["group"], "组名")
        user = validate_user_name(payload["user"])
        if group in ("sudo", "docker", "root", "adm"):
            raise PermissionBoundaryError(
                f"拒绝往 {group} 组加人：它是 root 等价组。")
        try:
            entry = grp.getgrnam(group)
        except KeyError:
            raise ValidationError(f"组不存在：{group}") from None
        try:
            pwd.getpwnam(user)
        except KeyError:
            raise ValidationError(f"用户不存在：{user}") from None
        if user in entry.gr_mem:
            return {"group": group, "user": user, "member": True,
                    "changed": False}
        shell.run(["usermod", "-aG", group, user], check=True, timeout=60)
        if user not in grp.getgrnam(group).gr_mem:
            raise ValidationError(
                f"加成员后校验失败：{user} 不在组 {group} 里。")
        return {"group": group, "user": user, "member": True,
                "changed": True}
    if action == "group.remove_member":
        # 写（Phase 17）：gpasswd -d。往 sudo / docker / root /
        # adm 删人同样拒绝（与 add_member 同一条防线）。不是成员时
        # 返回 changed=False，不报错。
        if set(payload) != {"group", "user", "root"}:
            raise ValidationError("group.remove_member 请求字段无效。")
        group = validate_user_name(payload["group"], "组名")
        user = validate_user_name(payload["user"])
        if group in ("sudo", "docker", "root", "adm"):
            raise PermissionBoundaryError(
                f"拒绝从 {group} 组删人：它是 root 等价组。")
        try:
            entry = grp.getgrnam(group)
        except KeyError:
            raise ValidationError(f"组不存在：{group}") from None
        try:
            pwd.getpwnam(user)
        except KeyError:
            raise ValidationError(f"用户不存在：{user}") from None
        if user not in entry.gr_mem:
            return {"group": group, "user": user, "member": False,
                    "changed": False}
        shell.run(["gpasswd", "-d", user, group], check=True, timeout=60)
        if user in grp.getgrnam(group).gr_mem:
            raise ValidationError(
                f"删成员后校验失败：{user} 仍在组 {group} 里。")
        return {"group": group, "user": user, "member": False,
                "changed": True}
    if action == "user.grant_sudo":
        # 写（Phase 20）：给用户 ubuntu 同款免密 sudo——两部分缺一
        # 不可：sudo 组成员（/etc/sudoers 的 %sudo 行）+ 免密行
        # （与 90-cloud-init-users 里 ubuntu 的行同形，写进
        # /etc/sudoers.d/airctl-<name>）。只授清单里 login_allowed
        # 的 airctl 托管用户；保留用户与系统用户一律拒绝。
        # confirm_sudo 断言由 RBAC 在 _dispatch 入口查过（REQUIRE
        # 规则），这里再校验类型（与 confirm_root 同一条防线）。
        # 流程：usermod -aG sudo → 临时文件写免密行 → visudo -cf
        # 先验 → 原子 rename（0440）→ visudo -c 全量校验 →
        # id / sudo -l -U 再校验；任一步失败回滚（移出组 + 恢复/
        # 删除 sudoers 文件 + visudo -c），回滚不完整也不静默。
        if set(payload) != {"name", "confirm_sudo", "root"}:
            raise ValidationError("user.grant_sudo 请求字段无效。")
        if payload["confirm_sudo"] is not True:
            raise PermissionBoundaryError(
                "user.grant_sudo 需要显式确认 --confirm-sudo。")
        from ..domain import user as user_domain
        name = validate_user_name(payload["name"])
        if name in _PROTECTED_USERS:
            raise PermissionBoundaryError(
                f"拒绝给保留用户 {name} 授 sudo（airctl 的管理身份，"
                f"不授 root 等价权限）。")
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            raise ValidationError(f"用户不存在：{name}") from None
        if account.pw_uid < 1000:
            raise PermissionBoundaryError(
                f"拒绝给系统用户 {name} 授 sudo（uid "
                f"{account.pw_uid}<1000）。")
        try:
            sudo_members = grp.getgrnam("sudo").gr_mem
        except KeyError:
            raise ValidationError("系统上没有 sudo 组。") from None
        already_member = name in sudo_members
        sudoers_file = _SUDOERS_DIR / user_domain.sudoers_file_name(name)
        try:
            old_bytes = sudoers_file.read_bytes() \
                if sudoers_file.is_file() else None
        except OSError as exc:
            raise ValidationError(
                f"无法读取 sudoers 文件：{exc}") from exc
        had_file = old_bytes is not None
        wanted_text = (
            "# airctl managed: passwordless sudo for "
            f"{name} (Phase 20, user decision 2026-12-11)\n"
            f"{user_domain.sudoers_nopasswd_line(name)}\n")
        wanted_bytes = wanted_text.encode("utf-8")
        changed = (not already_member) or (not had_file) \
            or (old_bytes != wanted_bytes)
        added_member = False
        wrote_file = False
        try:
            if not already_member:
                shell.run(["usermod", "-aG", "sudo", name],
                          check=True, timeout=60)
                added_member = True
            if old_bytes != wanted_bytes:
                fd, tmp = tempfile.mkstemp(
                    dir=str(_SUDOERS_DIR), prefix=f".airctl-{name}-")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        stream.write(wanted_text)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(tmp, 0o440)
                    check = shell.run(["visudo", "-cf", tmp])
                    if check.returncode != 0:
                        raise ValidationError(
                            "visudo -cf 未通过 sudoers 文件。")
                    os.replace(tmp, sudoers_file)
                    wrote_file = True
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
            check_all = shell.run(["visudo", "-c"])
            if check_all.returncode != 0:
                raise ValidationError("visudo -c 未通过整份 sudoers 配置。")
            groups = shell.run(["id", "-nG", name]).stdout.split()
            if "sudo" not in groups:
                raise ValidationError(
                    f"授 sudo 后校验失败：{name} 不在 sudo 组里。")
            sudo_l = shell.run(["sudo", "-l", "-U", name])
            if sudo_l.returncode != 0 or \
                    "NOPASSWD: ALL" not in sudo_l.stdout:
                raise ValidationError(
                    f"授 sudo 后校验失败：sudo -l -U {name} 未显示 "
                    f"NOPASSWD: ALL。")
        except Exception:
            rollback_errors = []
            if added_member:
                try:
                    shell.run(["gpasswd", "-d", name, "sudo"],
                              check=True, timeout=60)
                except Exception as exc:  # noqa: BLE001
                    rollback_errors.append(f"gpasswd -d 失败：{exc}")
            if wrote_file:
                try:
                    if had_file:
                        sudoers_file.write_bytes(old_bytes)
                        os.chmod(sudoers_file, 0o440)
                    else:
                        sudoers_file.unlink()
                except Exception as exc:  # noqa: BLE001
                    rollback_errors.append(f"sudoers 文件回滚失败：{exc}")
            try:
                shell.run(["visudo", "-c"], check=True)
            except Exception as exc:  # noqa: BLE001
                rollback_errors.append(f"回滚后 visudo -c 失败：{exc}")
            if rollback_errors:
                raise ValidationError(
                    "授 sudo 失败且回滚不完整："
                    + "；".join(rollback_errors)) from None
            raise
        return {"user": name, "member": True, "changed": changed,
                "sudoers_file": str(sudoers_file),
                "groups": groups, "sudo_l": sudo_l.stdout}
    if action == "user.revoke_sudo":
        # 写（Phase 20）：收回免密 sudo——移出 sudo 组 + 删除
        # airctl 的 sudoers 文件（只删 airctl-<name> 那个文件，不动
        # 90-cloud-init-users 等别人的文件）。保留用户与系统用户
        # 拒绝（ubuntu 的 sudo 不在 airctl 的授权限内，不收）。
        # 校验：id 不再含 sudo，且 sudo -l -U 不再显示 NOPASSWD:
        # ALL——别处若另有免密行，校验失败、如实报错，不假装收干净。
        if set(payload) != {"name", "root"}:
            raise ValidationError("user.revoke_sudo 请求字段无效。")
        name = validate_user_name(payload["name"])
        if name in _PROTECTED_USERS:
            raise PermissionBoundaryError(
                f"拒绝收保留用户 {name} 的 sudo（不在 airctl 的授权限内）。")
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            raise ValidationError(f"用户不存在：{name}") from None
        if account.pw_uid < 1000:
            raise PermissionBoundaryError(
                f"拒绝收系统用户 {name} 的 sudo（uid "
                f"{account.pw_uid}<1000）。")
        try:
            member = name in grp.getgrnam("sudo").gr_mem
        except KeyError:
            raise ValidationError("系统上没有 sudo 组。") from None
        from ..domain import user as user_domain
        sudoers_file = _SUDOERS_DIR / user_domain.sudoers_file_name(name)
        had_file = sudoers_file.is_file()
        changed = member or had_file
        if member:
            shell.run(["gpasswd", "-d", name, "sudo"],
                      check=True, timeout=60)
        if had_file:
            sudoers_file.unlink()
        check_all = shell.run(["visudo", "-c"])
        if check_all.returncode != 0:
            raise ValidationError("收 sudo 后 visudo -c 未通过。")
        groups = shell.run(["id", "-nG", name]).stdout.split()
        if "sudo" in groups:
            raise ValidationError(
                f"收 sudo 后校验失败：{name} 仍在 sudo 组里。")
        sudo_l = shell.run(["sudo", "-l", "-U", name])
        if "NOPASSWD: ALL" in sudo_l.stdout:
            raise ValidationError(
                f"收 sudo 后校验失败：sudo -l -U {name} 仍显示 "
                f"NOPASSWD: ALL（别处另有免密行）。")
        return {"user": name, "member": False, "changed": changed,
                "sudoers_file": str(sudoers_file),
                "groups": groups, "sudo_l": sudo_l.stdout}
    if action == "ssh.generate_key":
        # 写（Phase 17，SSH 插件的通用能力）：现场生成一对 Ed25519
        # 密钥，公钥返回给调用方装 authorized_keys，私钥只落在备份
        # 目录的 staging 文件里（0640 root:ops，供持有人 scp 取走后
        # 删除）。私钥原文永不进返回值、不进日志、不进清单——
        # 返回的只有公钥行、指纹、staging 路径。
        if set(payload) != {"name", "backup_name", "comment", "root"}:
            raise ValidationError("ssh.generate_key 请求字段无效。")
        from ..domain import ssh as ssh_domain
        user, _home = _ssh_managed_home(ctx, payload["name"])
        backup_name = payload["backup_name"]
        if (not isinstance(backup_name, str)
                or not _BACKUP_NAME_RE.fullmatch(backup_name)):
            raise ValidationError("备份目录名无效。")
        comment = payload["comment"] or f"{user}@aircreach"
        if (not isinstance(comment, str) or not comment
                or len(comment) > 64
                or any(ch in comment for ch in " \t\r\n\x00")):
            raise ValidationError("密钥注释无效（单个 token，不含空白）。")
        backup_dir = ctx.root / "backups" / backup_name
        gid = grp.getgrnam(ctx.group).gr_gid
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chown(backup_dir, 0, gid)
        os.chmod(backup_dir, 0o2770)
        priv = backup_dir / "id_ed25519"
        pub = backup_dir / "id_ed25519.pub"
        if priv.exists() or priv.is_symlink() \
                or pub.exists() or pub.is_symlink():
            raise ValidationError(f"密钥 staging 目标已存在：{backup_name}")
        shell.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment,
                   "-f", str(priv)], check=True, timeout=120)
        for path in (priv, pub):
            os.chown(path, 0, gid)
            os.chmod(path, 0o640)
        pub_line = pub.read_text(encoding="utf-8").strip()
        parsed = ssh_domain.parse_public_key_line(pub_line)
        return {"user": user, "public_key": parsed["public_key"],
                "fingerprint": parsed["fingerprint"],
                "key_type": parsed["type"], "comment": parsed["comment"],
                "path": str(priv), "backup_name": backup_name}
    raise PermissionBoundaryError(f"root helper 拒绝未授权操作：{action!r}")
