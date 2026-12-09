"""安装器：Template Method（模板方法）+ Strategy（策略）+ Factory（工厂）。

三种安装方式共用同一套流程骨架（模板方法），各自定义分析与执行（策略）：
    分析 → 汇报 → 确认 → （system 才提权） → 执行 → 登记

加新安装方式：写一个 BaseInstaller 子类，在 INSTALLERS 里注册一行即可，
流程、确认、登记都不用重写。

用到的设计模式：
- Template Method：BaseInstaller.install() 定流程，子类填 analyze/execute。
- Strategy：Compose/Apt/Binary 三种策略可互换。
- Factory：create_installer(type) 按类型造策略。
- Registry：INSTALLERS 注册表。
"""
import os
import re
from abc import ABC, abstractmethod
from pathlib import Path

from ..domain import kinds, manifest as manifest_mod
from ..platform import privileges, shell
from . import scaffolder


def confirm(prompt):
    return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")


class BaseInstaller(ABC):
    """模板方法：流程固定，步骤由子类实现。"""
    type_name = ""
    kind = "server"
    needs_escalation = False

    def install(self, ctx, name, **kw):
        info = self.analyze(ctx, name, **kw)
        if info is None:
            return 1
        self.report(info)
        if self.needs_escalation:
            print("这是系统模式安装，需要确认并提权。")
        if not privileges.is_escalated():
            if not confirm(self.confirm_prompt()):
                print("已取消。")
                return 1
            if self.needs_escalation:
                # 提权后重跑：带上原来的参数 + --escalated，不再问第二遍
                privileges.escalate(ctx, self.escalate_argv(name, **kw))
                return 0
        rc = self.execute(ctx, name, info, **kw)
        if rc != 0:
            return rc
        self.record(ctx, name, info)
        print(f"已安装并记入 {ctx.manifest_path}")
        return 0

    def confirm_prompt(self):
        return "确认安装?"

    def escalate_argv(self, name, **kw):
        return ["install", "--type", self.type_name, "--name", name]

    @abstractmethod
    def analyze(self, ctx, name, **kw):
        """分析：返回 info dict，失败返回 None（拒绝安装）。"""

    def report(self, info):
        pass

    @abstractmethod
    def execute(self, ctx, name, info, **kw):
        """执行：返回 0 成功。"""

    def record(self, ctx, name, info):
        manifest_mod.record(ctx, name, self.kind, self.type_name,
                            info.get("target", ""), ports=info.get("ports", ""),
                            paths=info.get("paths", ""),
                            note=info.get("note", ""))


# ---------------- 纯函数：compose 分析（可单测，不碰系统） ----------------

def analyze_compose_text(text, root):
    """解析 compose 文本：镜像、端口、挂载卷；挂到 root 外面的进 bad。
    只有绝对路径才可能是外面：相对路径（./data、data）是相对 compose 文件的，
    而 compose 文件在 /aircreach/container/<name>/ 里，所以是安全的。"""
    images = sorted(set(re.findall(r"image:\s*(\S+)", text)))
    ports = sorted(set(re.findall(r'"?(\d+:\d+)"?', text)))
    vols = re.findall(r"-\s+([^:\s][^:]*):(/[^:\s]*)", text)
    bad = [hp.strip() for hp, _ in vols
           if hp.strip().startswith("/") and not hp.strip().startswith(str(root))]
    return {"images": images, "ports": ports, "vols": vols, "bad": bad}


class ComposeInstaller(BaseInstaller):
    type_name = "compose"
    kind = "container"

    def analyze(self, ctx, name, **kw):
        compose_file = kw.get("file")
        if not compose_file:
            print("compose 安装需要 --file 指定 compose 文件。")
            return None
        info = analyze_compose_text(Path(compose_file).read_text(), ctx.root)
        info["compose_file"] = compose_file
        info["target"] = kinds.target_dir(ctx, "container", name)
        if info["bad"]:
            print("拒绝安装：有挂载在 /aircreach 外面，请先改 compose。")
            return None
        return info

    def report(self, info):
        print(f"镜像: {', '.join(info['images']) or '无'}")
        print(f"端口映射: {', '.join(info['ports']) or '无'}")
        for hp, cp in info["vols"]:
            flag = "  <-- 写到 /aircreach 外面!" if hp.strip() in info["bad"] else ""
            print(f"挂载: {hp} -> {cp}{flag}")
        print(f"目标目录: {info['target']}/")

    def escalate_argv(self, name, **kw):
        return ["install", "--type", "compose", "--name", name,
                "--file", kw.get("file", "")]

    def execute(self, ctx, name, info, **kw):
        target = info["target"]
        if target.exists() and any(target.iterdir()):
            print(f"{target} 已存在且非空，请先检查。")
            return 1
        scaffolder.create_skeleton(ctx, "container", name)
        shell.run(f"cp {info['compose_file']} {target}/docker-compose.yml")
        # docker 本身要 root：ops 不能直接 docker，只把 up 这一步提权
        #（走 sudo airctl _docker_up，在 sudo 白名单内）
        if privileges.is_root():
            r = shell.run(f"cd {target} && docker compose up -d")
        else:
            r = shell.run(f"sudo {ctx.entry_path()} _docker_up {target}")
        print(r.stdout[-2000:] + r.stderr[-2000:])
        if r.returncode != 0:
            print("启动失败，compose 文件已留在目标目录，请检查。")
            return 1
        return 0

    def record(self, ctx, name, info):
        manifest_mod.record(ctx, name, "container", "compose", info["target"],
                            ports=",".join(info["ports"]),
                            paths=",".join(h for h, _ in info["vols"]))


class AptInstaller(BaseInstaller):
    type_name = "apt"
    kind = "system"
    needs_escalation = True

    def confirm_prompt(self):
        return "确认用 apt 安装?"

    def analyze(self, ctx, name, **kw):
        r = shell.run(f"apt-cache policy {name}")
        print(r.stdout.strip() or r.stderr.strip())
        r = shell.run(f"apt-get install --dry-run {name}")
        pkgs = sorted(set(re.findall(r"Inst (\S+)", r.stdout + r.stderr)))
        print(f"将安装/升级的包: {', '.join(pkgs) or '无'}")
        print("注意：apt 包天生写 /usr、/etc、/var 等系统目录，不进 /aircreach。")
        return {"target": "/usr (系统目录)", "note": "apt 包，系统级"}

    def execute(self, ctx, name, info, **kw):
        r = shell.run(f"apt-get install -y {name}")
        print(r.stdout[-2000:] + r.stderr[-2000:])
        if r.returncode != 0:
            print("安装失败。")
            return 1
        return 0


class BinaryInstaller(BaseInstaller):
    type_name = "binary"

    def __init__(self, kind="server"):
        self.kind = kind
        self.needs_escalation = kind in ("system", "env")

    def confirm_prompt(self):
        return "确认来源可信并安装?"

    def analyze(self, ctx, name, **kw):
        url = kw.get("url")
        if not url:
            print("binary 安装需要 --url 指定下载地址。")
            return None
        target = kinds.target_dir(ctx, self.kind, name)
        print(f"来源: {url}")
        print(f"目标目录: {target}/ (app / data / logs)")
        return {"target": target, "url": url,
                "note": f"来源 {url}，待人工解压到 app/"}

    def escalate_argv(self, name, **kw):
        return ["install", "--type", "binary", "--name", name,
                "--kind", self.kind, "--url", kw.get("url", "")]

    def execute(self, ctx, name, info, **kw):
        scaffolder.create_skeleton(ctx, self.kind, name)
        tmp = f"/tmp/airctl-{name}.pkg"
        r = shell.run(f"curl -fSL -o {tmp} {info['url']}")
        if r.returncode != 0:
            print(f"下载失败: {r.stderr[-500:]}")
            return 1
        print(f"已下载到 {tmp} ({os.path.getsize(tmp)} 字节)，"
              f"请人工解压到 {info['target']}/app 后再登记。")
        print("二进制安装分两步走：本命令只负责建目录 + 下载 + 登记，解压和配置由你确认。")
        return 0


# ---------------- Factory + Registry ----------------

INSTALLERS = {
    "compose": ComposeInstaller,
    "apt": AptInstaller,
    "binary": BinaryInstaller,
}


def create_installer(type_, **kw):
    """工厂：按类型造策略。binary 要带 kind 参数。"""
    cls = INSTALLERS[type_]
    if type_ == "binary":
        return cls(kind=kw.get("kind", "server"))
    return cls()
