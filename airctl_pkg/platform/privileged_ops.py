"""固定 root helper 的 action allowlist；不接受任意命令或路径。"""
import os
import json
import re
import tempfile
from pathlib import Path

from .. import settings
from ..domain.errors import PermissionBoundaryError, UnsafePathError, ValidationError
from ..domain.validation import validate_instance_name, validate_relative_path, validate_user_name
from . import fs, shell


def dispatch(ctx, request):
    if os.geteuid() != 0:
        raise PermissionBoundaryError("特权操作入口必须以 root 执行。")
    if not isinstance(request, dict) or set(request) != {"action", "payload"}:
        raise ValidationError("特权请求格式无效。")
    action, payload = request["action"], request["payload"]
    if not isinstance(payload, dict):
        raise ValidationError("特权请求 payload 必须是对象。")
    if action == "fs.ensure_dirs":
        if set(payload) != {"paths", "group"} or not isinstance(payload["paths"], list):
            raise ValidationError("目录创建请求字段无效。")
        group = validate_user_name(payload["group"], "组名")
        if group != ctx.group:
            raise PermissionBoundaryError("拒绝为非配置管理组创建目录。")
        created = []
        for rel in payload["paths"]:
            rel = validate_relative_path(rel, allow_dot=True)
            first = rel.split("/", 1)[0]
            if first not in {"server", "container", "workspace", ".system"} or rel == ".":
                raise PermissionBoundaryError(f"拒绝在受管理服务分类外创建目录：{rel}")
            target = ctx.root / rel
            fs.ensure_dir(target, root=ctx.root, owner="root", group=group,
                          mode=settings.DIR_MODE_SHARED)
            created.append(str(target))
        return {"created": created}
    if action == "fs.normalize_tree":
        if set(payload) != {"path", "group"}:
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
        from .systemd import dispatch_as_root
        if set(payload) - {"action", "spec", "name"}:
            raise ValidationError("systemd 请求含未知字段。")
        return dispatch_as_root(ctx, payload)
    if action == "apt.install":
        from ..domain.validation import validate_apt_package
        if set(payload) != {"package"}:
            raise ValidationError("apt 请求字段无效。")
        package = validate_apt_package(payload["package"])
        result = shell.run(["apt-get", "install", "-y", package], check=True, timeout=1800)
        return {"package": package, "stdout": result.stdout[-4000:]}
    if action == "compose.up":
        if set(payload) != {"name"}:
            raise ValidationError("Compose helper 请求字段无效。")
        name = validate_instance_name(payload["name"])
        target = fs.safe_path(ctx.root, ctx.root / "container" / name)
        compose_file = fs.safe_path(ctx.root, target / "docker-compose.yml")
        if not target.is_dir():
            raise UnsafePathError("Compose 目标目录或文件不存在/不安全。")
        compose_text = fs.read_text_under_root(ctx.root, compose_file)
        if re.search(r"(?i)\b(?:env_file|configs|secrets|extends|include)\b", compose_text):
            raise PermissionBoundaryError(
                "root helper 不支持 env_file/configs/secrets/extends/include 等外部文件引用。"
            )
        dotenv = fs.safe_path(ctx.root, target / ".env")
        dotenv_text = fs.read_text_under_root(ctx.root, dotenv) if dotenv.exists() else ""
        with tempfile.TemporaryDirectory(prefix="airctl-compose-", dir="/run") as private_dir:
            env_snapshot = Path(private_dir) / "env"
            env_snapshot.write_text(dotenv_text, encoding="utf-8")
            os.chmod(env_snapshot, 0o600)
            render = shell.run([
                "docker", "compose", "--project-directory", str(target),
                "--env-file", str(env_snapshot), "-f", "-", "-p", name,
                "config", "--format", "json",
            ], input_text=compose_text, check=True, timeout=300)
            try:
                normalized = json.loads(render.stdout)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"Docker Compose 未返回有效规范化 JSON：{exc}") from exc
            from ..domain.compose import analyze_compose_config
            analysis = analyze_compose_config(normalized, target)
            if analysis["bad"]:
                raise PermissionBoundaryError("root helper 拒绝 Compose 风险配置：" + ", ".join(analysis["bad"]))
            snapshot = Path(private_dir) / "normalized.json"
            snapshot.write_text(json.dumps(normalized, ensure_ascii=False), encoding="utf-8")
            os.chmod(snapshot, 0o600)
            result = shell.run([
                "docker", "compose", "--project-directory", str(target),
                "--env-file", str(env_snapshot), "-f", str(snapshot),
                "-p", name, "up", "-d",
            ], check=True, timeout=1800)
        return {"name": name, "stdout": result.stdout[-4000:]}
    raise PermissionBoundaryError(f"root helper 拒绝未授权操作：{action!r}")
