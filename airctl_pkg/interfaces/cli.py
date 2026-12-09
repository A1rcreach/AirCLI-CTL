"""cli 层：命令行入口（Facade 外观）。

只负责三件事：解析参数、构造 Context、按权限模型分流到各层。
不做任何业务逻辑——业务在 services，规则在 domain，原语在 platform。

用到的设计模式：
- Facade：cli 是唯一入口，后面四层对用户不可见。
- Command：每个子命令是一个独立的分发目标（init/add/install/...）。
- Dependency Injection：Context 在入口构造一次，以参数注入各层。
- Singleton（弱）：Context 每进程只构造一次。
"""
import argparse
import sys
from pathlib import Path

from ..domain import audit as audit_mod
from ..domain import context as context_mod
from ..domain import manifest as manifest_mod
from ..platform import privileges
from ..services import installer as installer_mod
from ..services import lifecycle
from . import wizard


def cmd_audit(ctx, _args):
    print("== 审计: 检查有没有绕过 airctl 装的东西 ==")
    if not audit_mod.docker_available():
        print("注: 当前用户没有 docker 权限, 容器检查已跳过 (用 sudo airctl audit 看全)。")
    problems = audit_mod.scan_strays(ctx)
    if not problems:
        print("审计通过: 没发现绕过安装的东西。")
        return 0
    print(f"发现 {len(problems)} 个问题:")
    for p in problems:
        print(f"  ! {p}")
    return 0


def cmd_list(ctx, _args):
    items = manifest_mod.load_manifest(ctx)
    if not items:
        print("清单是空的, 还没经 airctl 装过东西。")
        return 0
    for it in items:
        print(f"- {it.name} ({it.kind}/{it.type}) -> {it.target}  {it.installed_at}")
    return 0


def cmd_config(ctx, _args):
    print("当前配置 (见 .system/airctl/config.yaml, 改名改这里):")
    print(f"  command_name: {ctx.command_name}")
    print(f"  root: {ctx.root}")
    print(f"  user: {ctx.user}")
    print(f"  group: {ctx.group}")
    return 0


def cmd_docker_up(ctx, args):
    """内部命令：以 root 跑 docker compose up（只给 airctl 自己调）。"""
    privileges.require_root()
    from ..platform import shell
    target = Path(args.target)
    r = shell.run(f"cd {target} && docker compose up -d")
    # 容器写出的数据改回 root:ops，让 ops 还能管
    shell.run(f"chown -R root:ops {target}/data {target}/logs 2>/dev/null; "
              f"chmod 2770 {target}/data {target}/logs 2>/dev/null")
    return r.returncode


def cmd_install(ctx, a):
    inst = installer_mod.create_installer(a.type, kind=a.kind)
    kw = {}
    if a.type == "compose":
        kw["file"] = a.file
    if a.type == "binary":
        kw["url"] = a.url
    return inst.install(ctx, a.name, **kw)


def main(argv=None):
    pkg_dir = Path(__file__).resolve().parent.parent.parent
    ctx = context_mod.Context.from_pkg_dir(pkg_dir)

    p = argparse.ArgumentParser(prog="airctl", description="Aircreach 服务器管理命令")
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("init", help="初始化: 建用户、建根目录骨架、配权限和 sudo")
    pi.add_argument("--root", default="/aircreach")
    pi.set_defaults(fn=lambda a: lifecycle.do_init(ctx, Path(a.root)))
    pu = sub.add_parser("uninstall", help="卸载 airctl 自身: 删软链、sudo 白名单和程序目录")
    pu.add_argument("--yes", action="store_true")
    pu.set_defaults(fn=lambda a: lifecycle.do_uninstall(ctx, yes=a.yes))
    pa = sub.add_parser("add", help="引导安装: 问类别、名字、目录和端口, 一步步装")
    pa.add_argument("--kind", default=None)
    pa.add_argument("--name", default=None)
    pa.add_argument("--subdirs", default=None)
    pa.add_argument("--ports", default=None)
    pa.add_argument("--file", default=None)
    pa.add_argument("--yes", action="store_true")
    pa.add_argument("--escalated", action="store_true", help=argparse.SUPPRESS)
    pa.set_defaults(fn=lambda a: wizard.add(ctx, a))
    pins = sub.add_parser("install", help="直接安装 (非引导)")
    pins.add_argument("--type", choices=["apt", "compose", "binary"], required=True)
    pins.add_argument("--name", required=True)
    pins.add_argument("--kind", default="server")
    pins.add_argument("--file", help="compose 文件 (type=compose)")
    pins.add_argument("--url", help="下载地址 (type=binary)")
    pins.add_argument("--escalated", action="store_true", help=argparse.SUPPRESS)
    pins.set_defaults(fn=lambda a: cmd_install(ctx, a))
    pau = sub.add_parser("audit", help="审计绕过安装的东西")
    pau.set_defaults(fn=lambda a: cmd_audit(ctx, a))
    pl = sub.add_parser("list", help="列出已安装记录")
    pl.set_defaults(fn=lambda a: cmd_list(ctx, a))
    pc = sub.add_parser("config", help="查看当前配置")
    pc.set_defaults(fn=lambda a: cmd_config(ctx, a))
    pd = sub.add_parser("_docker_up", help=argparse.SUPPRESS)
    pd.add_argument("target")
    pd.set_defaults(fn=lambda a: cmd_docker_up(ctx, a))
    a = p.parse_args(argv)

    # --escalated 是显式参数（sudo 会清环境变量，不能只靠环境变量传状态）
    if getattr(a, "escalated", False):
        privileges.ESCALATED = True

    # 权限路由：add/install 默认以 ops 执行（init/audit/list/config 不动）。
    # apt 在 installer 内自己处理提权，所以这里跳过 apt。
    if a.cmd in ("add", "install"):
        if not (a.cmd == "install" and a.type == "apt"):
            privileges.ensure_ops_context(ctx, sys.argv[1:])
    return a.fn(a)
