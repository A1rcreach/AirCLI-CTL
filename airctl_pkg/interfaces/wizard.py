"""引导式安装（wizard）。

只负责问问题和汇总，不直接碰系统，安装逻辑全在 services 层。
默认以 ops 执行（入口分流保证）；选了 system/env 类时，确认后提权重跑。
"""
from ..domain import kinds
from ..platform import privileges
from ..services import installer as installer_mod
from ..services import scaffolder


def _ask(prompt, default=None):
    suffix = f" [{default}]" if default else ""
    ans = input(f"{prompt}{suffix}: ").strip()
    return ans or (default or "")


def _ask_yn(prompt, default=True):
    d = "Y/n" if default else "y/N"
    ans = input(f"{prompt} [{d}] ").strip().lower()
    if not ans:
        return default
    return ans in ("y", "yes")


def add(ctx, args=None):
    kind = getattr(args, "kind", None)
    name = getattr(args, "name", None)
    subdirs_arg = getattr(args, "subdirs", None)
    ports_arg = getattr(args, "ports", None)
    auto_yes = getattr(args, "yes", False)
    interactive = kind is None

    if interactive:
        print("== airctl 引导安装 (以 ops 执行, 系统类才提权) ==")
        print("类别:")
        for k, v in kinds.KINDS.items():
            print(f"  {k:<10} {v.desc}")
        kind = _ask("属于哪类", "server")
        if kind not in kinds.KINDS:
            print(f"没有这个类别: {kind}")
            return 1
        name = _ask("名字")
        if not name:
            print("名字不能为空。")
            return 1
    elif kind not in kinds.KINDS:
        print(f"没有这个类别: {kind}")
        return 1

    spec = kinds.KINDS[kind]
    target = kinds.target_dir(ctx, kind, name)
    print(f"将创建: {target}/")

    if kind == "container":
        compose = getattr(args, "file", None)
        if interactive:
            compose = _ask("compose 文件路径")
        if not compose:
            print("container 安装需要 compose 文件。")
            return 1
        return installer_mod.create_installer("compose").install(
            ctx, name, file=compose)

    if interactive:
        subdirs = list(spec.subdirs)
        print(f"默认子目录: {', '.join(subdirs) or '无'}")
        extra = _ask("还要哪些子目录 (逗号分隔, 没有就回车)", "")
        if extra:
            subdirs += [s.strip() for s in extra.split(",") if s.strip()]
        ports = _ask("要开的端口 (逗号分隔, 没有就回车)", "")
    else:
        # 非引导：--subdirs 传进来的就是完整列表，直接用，别再拼默认的
        #（否则每次提权重跑都会翻倍，之前死循环就是这么来的）
        if subdirs_arg:
            subdirs = [s.strip() for s in subdirs_arg.split(",") if s.strip()]
        else:
            subdirs = list(spec.subdirs)
        ports = ports_arg or ""

    print(f"汇总: 类别={kind} 名字={name} 目录={target}/ 子目录={subdirs} 端口={ports or '无'}")

    # system/env 类：系统模式，须确认并提权（提权后重跑，带 --yes 不再问）
    if spec.sudo:
        print("注意: 这是系统级类别，需要确认并提权。")
        if not privileges.is_escalated():
            if not auto_yes and not _ask_yn("确认创建?"):
                print("已取消。")
                return 1
            privileges.escalate(ctx, ["add", "--kind", kind, "--name", name,
                                      "--subdirs", ",".join(subdirs),
                                      "--ports", ports, "--yes"])
            return 0
    else:
        if not auto_yes and not _ask_yn("确认创建?"):
            print("已取消。")
            return 1

    from ..domain import manifest as manifest_mod
    created = scaffolder.create_skeleton(
        ctx, kind, name,
        extra_subdirs=[s for s in subdirs if s not in spec.subdirs])
    manifest_mod.record(ctx, name, kind, "skeleton", created, ports=ports,
                        note="引导创建骨架，软件本体待安装")
    print(f"骨架已创建: {created}/, 并记入 {ctx.manifest_path}")
    print("软件本体请用 airctl install --type ... 安装，或人工装进 app/。")
    return 0
