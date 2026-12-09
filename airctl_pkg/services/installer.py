"""安装策略：argv-only 执行；server 目录由配方/探测和用户确认配置。"""
import os
import re
import shutil
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ..domain import compose, kinds, manifest as manifest_mod
from ..domain.errors import UnsafePathError, ValidationError
from ..domain.validation import validate_apt_package, validate_instance_name, validate_url
from ..platform import fs, privileges, shell
from . import scaffolder


def confirm(prompt):
    return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")


class BaseInstaller(ABC):
    type_name = ""
    kind = "server"

    def install(self, ctx, name, *, yes=False, **kw):
        name = validate_instance_name(name)
        info = self.analyze(ctx, name, **kw)
        if info is None:
            return 1
        self.report(info)
        if not yes and not confirm("确认继续?"):
            print("已取消。")
            return 1
        result = self.execute(ctx, name, info, **kw)
        if result != 0:
            return result
        self.record(ctx, name, info)
        print(f"已完成并登记：{ctx.manifest_path}")
        return 0

    @abstractmethod
    def analyze(self, ctx, name, **kw):
        raise NotImplementedError

    def report(self, info):
        print(f"目标：{info.get('target')}")

    @abstractmethod
    def execute(self, ctx, name, info, **kw):
        raise NotImplementedError

    def record(self, ctx, name, info):
        manifest_mod.record(ctx, name, self.kind, self.type_name, info["target"],
                            ports=info.get("ports", []), paths=info.get("paths", []),
                            directories=info.get("directories", []),
                            note=info.get("note", ""))


class AptInstaller(BaseInstaller):
    type_name = "apt"
    kind = "system"

    def analyze(self, ctx, name, **kw):
        package = validate_apt_package(kw.get("package", name))
        policy = shell.run(["apt-cache", "policy", package])
        print(policy.stdout.strip() or policy.stderr.strip())
        dry_run = shell.run(["apt-get", "install", "--dry-run", package])
        if dry_run.returncode:
            print(dry_run.stderr.strip() or "apt dry-run 失败。")
            return None
        packages = sorted(set(re.findall(r"Inst (\S+)", dry_run.stdout + dry_run.stderr)))
        print(f"将安装/升级：{', '.join(packages) or package}")
        print("注意：apt 是系统级例外，会写入 /usr、/etc、/var 等系统目录。")
        return {"target": "系统包管理器", "package": package,
                "note": "apt 系统级安装"}

    def execute(self, ctx, name, info, **kw):
        privileges.request_privileged(ctx, "apt.install", {"package": info["package"]})
        return 0


class BinaryInstaller(BaseInstaller):
    type_name = "binary"

    def analyze(self, ctx, name, **kw):
        url = validate_url(kw.get("url", ""))
        target = kinds.target_dir(ctx, self.kind, name)
        filename = Path(unquote(urlsplit(url).path)).name
        if not filename or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,159}", filename):
            raise ValidationError("下载 URL 必须包含简单、安全的文件名。")
        return {"target": str(target), "url": url, "filename": filename,
                "note": "程序文件直接放在服务根目录；未假设固定子目录"}

    def report(self, info):
        print(f"来源：{info['url']}\n目标：{info['target']}/{info['filename']}")
        print("不会自动创建 app/config/data/logs 等目录。")

    def execute(self, ctx, name, info, **kw):
        target = Path(info["target"])
        scaffolder.create_skeleton(ctx, self.kind, name, directories=())
        destination = fs.safe_path(ctx.root, target / info["filename"])
        if destination.parent != target or destination.exists() or destination.is_symlink():
            print(f"目标文件已存在或不安全，拒绝覆盖：{destination}")
            return 1
        temporary = destination.with_name(f".{destination.name}.download")
        try:
            request = urllib.request.Request(info["url"], headers={"User-Agent": "airctl/1"})
            with urllib.request.urlopen(request, timeout=60) as response:
                validate_url(response.geturl())
                with temporary.open("xb") as output:
                    shutil.copyfileobj(response, output)
            fs.safe_path(ctx.root, destination)
            os.replace(temporary, destination)
            os.chmod(destination, 0o770)
        except Exception as exc:
            if temporary.exists() and not temporary.is_symlink():
                temporary.unlink()
            print(f"下载失败：{exc}")
            return 1
        print(f"下载完成：{destination}（{destination.stat().st_size} 字节）。")
        print("如需运行服务，请先通过 airctl add/服务配方探测确认目录与 ExecStart，再交由 systemd adapter 管理。")
        return 0


# 兼容现有调用接口；实际规则集中在 domain/compose.py。
def analyze_compose_text(text, root):
    return compose.analyze_compose_text(text, root)


class ComposeInstaller(BaseInstaller):
    type_name = "compose"
    kind = "container"

    def analyze(self, ctx, name, **kw):
        compose_file = kw.get("file")
        if not compose_file:
            raise ValidationError("Compose 安装需要指定 --file。")
        compose_file = Path(compose_file).expanduser().absolute()
        if compose_file.is_symlink() or not compose_file.is_file():
            raise UnsafePathError(f"Compose 文件必须是普通文件：{compose_file}")
        target = kinds.target_dir(ctx, "container", name)
        info = compose.analyze_compose_text(compose_file.read_text(encoding="utf-8"), target)
        info.update({"target": str(target), "compose_file": str(compose_file),
                     "note": "仅接受根目录内 bind mount；拒绝外部和 named volume"})
        if info["bad"]:
            raise ValidationError("拒绝 Compose 风险配置：" + ", ".join(info["bad"]))
        if target.exists() and any(target.iterdir()):
            raise ValidationError(f"目标目录已存在且非空，拒绝覆盖：{target}")
        return info

    def report(self, info):
        print(f"镜像：{', '.join(info['images']) or '未声明'}")
        print(f"端口：{', '.join(info['ports']) or '无'}")
        print(f"目标：{info['target']}")
        print("确认的容器内目录：" + (", ".join(info["directories"]) or "无"))
        for host, container_path in info["vols"]:
            print(f"  bind：{host} -> {container_path}")

    def execute(self, ctx, name, info, **kw):
        target = Path(info["target"])
        scaffolder.create_skeleton(ctx, "container", name,
                                   directories=info.get("directories", []))
        compose_target = fs.safe_path(ctx.root, target / "docker-compose.yml")
        if compose_target.exists() or compose_target.is_symlink():
            raise UnsafePathError(f"Compose 目标文件已存在：{compose_target}")
        shutil.copyfile(info["compose_file"], compose_target)
        os.chmod(compose_target, 0o660)
        try:
            privileges.request_privileged(ctx, "compose.up", {"name": name})
        except Exception as exc:
            print(f"容器启动失败；Compose 文件保留在 {compose_target} 供检查：{exc}")
            return 1
        print(f"Compose 项目已启动：{name}")
        return 0

    def record(self, ctx, name, info):
        manifest_mod.record(ctx, name, "container", "compose", info["target"],
                            ports=info.get("ports", []),
                            paths=[host for host, _ in info.get("vols", [])],
                            directories=[{"path": path, "purpose": "Compose bind source"}
                                         for path in info.get("directories", [])],
                            note=info.get("note", ""))


def create_installer(type_, **kw):
    if type_ == "apt":
        return AptInstaller()
    if type_ == "binary":
        kind = kw.get("kind", "server")
        if kind not in kinds.KINDS:
            raise ValidationError(f"未知安装类别：{kind}")
        installer = BinaryInstaller()
        installer.kind = kind
        return installer
    if type_ == "compose":
        return ComposeInstaller()
    raise ValidationError(f"未知安装类型：{type_}")
