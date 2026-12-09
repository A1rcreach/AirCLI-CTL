"""唯一命令行入口：参数解析、上下文构造与用例分发。"""
import argparse
import json
import shlex
import sys
import unicodedata
from pathlib import Path

from ..domain import audit as audit_mod
from ..domain import context as context_mod
from ..domain import manifest as manifest_mod
from ..domain.errors import AirctlError, CommandError, ValidationError
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..platform import privileges
from ..platform import privileged_ops
from ..services import installer as installer_mod
from ..services import lifecycle, service_manager, storage
from . import wizard


def cmd_audit(ctx):
    print("== 审计：检查 AirCLI 登记与宿主机状态 ==")
    if not audit_mod.docker_available():
        print("注：当前用户没有 Docker 访问权限，容器检查已跳过。")
    problems = audit_mod.scan_strays(ctx)
    if not problems:
        print("审计通过：未发现未登记的 AirCLI unit 或明显异常路径。")
        return 0
    print(f"发现 {len(problems)} 个问题：")
    for problem in problems:
        print(f"  ! {problem}")
    return 0


def cmd_list(ctx):
    records = manifest_mod.load_manifest(ctx)
    if not records:
        print("清单为空。")
        return 0
    for item in records:
        directories = ", ".join(d.get("path", "") for d in item.directories) or "无"
        print(f"- {item.name} ({item.kind}/{item.type}, {item.status}) -> {item.target}")
        print(f"  目录：{directories}; unit：{item.service_unit or '未配置'}")
    return 0


def cmd_config(ctx):
    print("当前配置（控制程序目录中的 config.yaml 是唯一来源）：")
    print(f"  command_name: {ctx.command_name}")
    print(f"  root: {ctx.root}")
    print(f"  user: {ctx.user}")
    print(f"  group: {ctx.group}")
    if ctx.identity_path.exists():
        print("  identity: " + ctx.identity_path.read_text(encoding="utf-8").strip())
    return 0


def cmd_install(ctx, args):
    installer = installer_mod.create_installer(args.type, kind=args.kind)
    return installer.install(ctx, args.name, package=args.name, url=args.url,
                             file=args.file, yes=args.yes)


def cmd_service(ctx, args):
    manager = service_manager.ServiceManager(ctx)
    result = getattr(manager, args.action)(args.name)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _terminal_safe(value, limit=240):
    text = "".join(ch if not unicodedata.category(ch).startswith("C") else "?"
                   for ch in str(value))
    return text[:limit]


def cmd_backup(ctx, args):
    result = storage.backup_service(ctx, args.name)
    consistency = result["consistency"]
    print("注意：备份不会自动停止服务；这是在线文件级副本，不是应用一致性快照。")
    if consistency.get("may_be_inconsistent"):
        print("若服务正在写入，文件之间的状态可能不一致；需要一致性时请先自行协调服务写入。")
    print("归档包含服务目录、登记元数据及可用的已确认服务规格。")
    print(f"备份完成：{result['path']}")
    return 0


def cmd_migrate(ctx, args):
    # 目录和归档都先静态解读，再确认；执行时会复核 payload、配方和元数据。
    from ..domain import kinds
    source = Path(args.source).expanduser().absolute()
    inspection = storage.inspect_migration_source(source, args.recipe)
    probe = inspection.probe
    target = kinds.target_dir(ctx, args.kind, args.name)
    print("注意：迁移不会自动停止源服务；若源服务仍在写入，文件级复制可能不一致。")
    print("探测仅为静态候选扫描，不执行安装脚本或启动程序来追踪路径。")
    print(f"迁移源：{source}")
    print(f"源配方：{'已发现' if probe.recipe_found else '未发现'}")
    print("静态候选目录：" + (", ".join(probe.candidate_directories) or "无"))
    if inspection.consistency:
        print("归档一致性：不是快照；备份未停止服务，源数据可能不一致。")

    archived_spec = None
    archived_kind = None
    metadata = inspection.metadata
    if metadata:
        registration = metadata.get("registration", {})
        archived_kind = registration.get("kind")
        print("归档元数据：已校验")
        print("  原登记：" + _terminal_safe(registration.get("name", "?"))
              + " / " + _terminal_safe(archived_kind or "?")
              + " / " + _terminal_safe(registration.get("status", "?")))
        if metadata.get("service_spec"):
            archived_spec = ServiceSpec.from_dict(metadata["service_spec"])
            print("  已确认规格目录：" + (
                ", ".join(_terminal_safe(item.path) for item in archived_spec.directories) or "无"))
            print("  规格工作目录：" + _terminal_safe(archived_spec.working_directory))
            print("  规格 ExecStart：" + _terminal_safe(shlex.join(archived_spec.exec_start))
                  if archived_spec.exec_start else "  规格 ExecStart：未配置")
            print("  规格环境路径：" + ", ".join(
                f"{key}={_terminal_safe(value)}"
                for key, value in archived_spec.environment_paths.items()))
        else:
            print("  归档没有完整的 server ServiceSpec；将仅使用源配方/静态探测结果。")
    else:
        print("归档登记元数据：无（旧版归档或目录源）。")

    restore_spec = None
    if archived_spec and args.kind == "server" and archived_kind == "server":
        restore_spec = ServiceSpec(
            name=args.name, target=str(target), user=ctx.user, group=ctx.group,
            directories=archived_spec.directories,
            exec_start=archived_spec.exec_start,
            working_directory=archived_spec.working_directory,
            environment_paths=archived_spec.environment_paths,
        )
        print("归档 ServiceSpec 将在确认后恢复到新登记（身份按当前配置重绑定）；不会创建或启动 systemd unit。")
    elif archived_spec:
        print("目标类别与归档服务类别不符；不会恢复归档 ServiceSpec。")

    needs = storage.migration_directory_needs(inspection, args.kind)
    print("确认后将确保的目录：" + (", ".join(_terminal_safe(item.path) for item in needs) or "无"))
    if probe.exec_start:
        print("源配方 ExecStart argv：" + _terminal_safe(shlex.join(probe.exec_start)))
        print(f"源配方工作目录：{_terminal_safe(probe.working_directory)}")
    if probe.environment_paths:
        print("源配方环境路径：" + ", ".join(
            f"{key}={_terminal_safe(value)}" for key, value in probe.environment_paths.items()))
    print(f"将迁移 {source} -> {target}")
    if not args.yes and input("确认复制目录并按以上摘要登记规格？[y/N] ").strip().lower() not in ("y", "yes"):
        print("已取消。")
        return 1
    result = storage.migrate_service(ctx, source, args.name, args.kind,
                                    recipe=args.recipe, confirmed_probe=inspection)
    probe = result["probe"]
    if restore_spec:
        directories = needs
        exec_start = list(restore_spec.exec_start)
        working_directory = restore_spec.working_directory
        environment_paths = dict(restore_spec.environment_paths)
        run_user, run_group = restore_spec.user, restore_spec.group
    else:
        directories = needs
        exec_start = list(probe.exec_start) if args.kind == "server" else []
        working_directory = probe.working_directory if args.kind == "server" else "."
        environment_paths = ({"HOME": ".", "TMPDIR": ".", **probe.environment_paths}
                             if args.kind == "server" else dict(probe.environment_paths))
        run_user, run_group = (ctx.user, ctx.group) if args.kind == "server" else ("", "")
    manifest_mod.record(ctx, args.name, args.kind, "migration", result["target"],
                        directories=[{"path": item.path, "purpose": item.purpose}
                                     for item in directories],
                        exec_start=exec_start,
                        working_directory=working_directory,
                        user=run_user, group=run_group,
                        environment_paths=environment_paths,
                        status="prepared",
                        note=f"迁移自 {result['source']}；未自动启动服务")
    print(f"迁移完成：{result['target']}；已写入确认规格；未停止源服务、未创建或启动 systemd unit。")
    if args.kind == "server" and exec_start:
        print(f"如需之后显式安装、启用并启动：{ctx.command_name} service install {_terminal_safe(args.name)}")
    return 0


def _build_parser(ctx):
    parser = argparse.ArgumentParser(prog=ctx.command_name,
                                     description="安全整理 AirCLI 服务目录、备份和迁移")
    sub = parser.add_subparsers(dest="cmd", required=True)

    init = sub.add_parser("init", help="初始化根目录、管理账户与受保护控制面")
    init.add_argument("--root", default=str(ctx.root))
    init.add_argument("--user", default=ctx.user)
    init.add_argument("--group", default=ctx.group)
    init.add_argument("--command-name", default=ctx.command_name)
    init.set_defaults(fn=lambda a: lifecycle.do_init(ctx, Path(a.root), user=a.user,
                                                     group=a.group, command_name=a.command_name))

    uninstall = sub.add_parser("uninstall", help="卸载 AirCLI 控制面，不删除服务数据")
    uninstall.add_argument("--yes", action="store_true")
    uninstall.set_defaults(fn=lambda a: lifecycle.do_uninstall(ctx, yes=a.yes))

    add = sub.add_parser("add", help="静态候选探测配方并配置普通服务目录")
    add.add_argument("--kind", choices=["server", "container", "workspace", "system", "env"])
    add.add_argument("--name")
    add.add_argument("--source", help="已有软件目录，仅用于静态候选探测；不执行安装脚本")
    add.add_argument("--recipe", help="服务 JSON 配方路径；默认探测 source/airctl-service.json")
    add.add_argument("--directories", help="确认要创建的服务内目录，逗号分隔")
    add.add_argument("--exec-start", help="ExecStart argv；用引号分隔参数，不经 shell 执行")
    add.add_argument("--working-directory", help="服务根目录内相对工作目录")
    add.add_argument("--environment-path", action="append", metavar="KEY=PATH",
                     help="配置服务环境路径（可重复），如 HOME=. 或 TMPDIR=runtime")
    add.add_argument("--file", help="Compose 文件（本轮不作为重点）")
    add.add_argument("--yes", action="store_true")
    add.set_defaults(fn=lambda a: wizard.add(ctx, a))

    install = sub.add_parser("install", help="安装单个 apt 包或下载一个 binary 文件")
    install.add_argument("--type", choices=["apt", "binary", "compose"], required=True)
    install.add_argument("--name", required=True)
    install.add_argument("--kind", choices=["server", "workspace", "system", "env"], default="server")
    install.add_argument("--url", help="binary 的 HTTPS 来源")
    install.add_argument("--file", help="预留 Compose 文件参数")
    install.add_argument("--yes", action="store_true")
    install.set_defaults(fn=lambda a: cmd_install(ctx, a))

    service = sub.add_parser("service", help="通过 systemd adapter 管理已登记服务")
    service_sub = service.add_subparsers(dest="action", required=True)
    service_help = {
        "install": "从已登记规格显式安装、启用并启动服务",
        "start": "启动已登记服务",
        "stop": "停止已登记服务",
        "restart": "重启已登记服务",
        "status": "显示已登记服务状态",
        "remove": "停止并移除已登记 unit",
    }
    for action in ("install", "start", "stop", "restart", "status", "remove"):
        command = service_sub.add_parser(action, help=service_help[action])
        command.add_argument("name")
        command.set_defaults(fn=lambda a: cmd_service(ctx, a))

    backup = sub.add_parser("backup", help="在线备份已登记服务（不停止服务，可能不一致）")
    backup.add_argument("--name", required=True)
    backup.set_defaults(fn=lambda a: cmd_backup(ctx, a))

    migrate = sub.add_parser("migrate", help="静态检查并迁移目录或 AirCLI 归档；不停止/启动服务")
    migrate.add_argument("--source", required=True)
    migrate.add_argument("--name", required=True)
    migrate.add_argument("--kind", choices=["server", "workspace", "system", "env"], default="server")
    migrate.add_argument("--recipe")
    migrate.add_argument("--yes", action="store_true")
    migrate.set_defaults(fn=lambda a: cmd_migrate(ctx, a))

    audit = sub.add_parser("audit", help="检查未登记的 AirCLI systemd unit")
    audit.set_defaults(fn=lambda a: cmd_audit(ctx))
    listing = sub.add_parser("list", help="列出已登记服务和目录")
    listing.set_defaults(fn=lambda a: cmd_list(ctx))
    config = sub.add_parser("config", help="显示唯一配置来源与系统身份记录")
    config.set_defaults(fn=lambda a: cmd_config(ctx))

    internal = sub.add_parser("_privileged", help=argparse.SUPPRESS)
    internal.set_defaults(internal=True)
    return parser


def main(argv=None):
    pkg_dir = Path(__file__).resolve().parents[2]
    try:
        ctx = context_mod.Context.from_pkg_dir(pkg_dir)
        parser = _build_parser(ctx)
        supplied = list(sys.argv[1:] if argv is None else argv)
        args = parser.parse_args(supplied)
        if getattr(args, "internal", False):
            privileges.require_root()
            try:
                request = json.load(sys.stdin)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValidationError(f"特权请求不是有效 JSON：{exc}") from exc
            print(json.dumps(privileged_ops.dispatch(ctx, request), ensure_ascii=False))
            return 0
        if args.cmd in {"add", "install"}:
            # apt 由受限 helper 执行；其他操作以配置的管理用户运行。
            if not (args.cmd == "install" and args.type == "apt"):
                privileges.ensure_ops_context(ctx, supplied)
        return args.fn(args)
    except AirctlError as exc:
        # Never print arbitrary exception text here: existing call sites may embed
        # paths, command arguments, or subprocess output in it.
        print(f"airctl: [{exc.code}] {exc.safe_message}", file=sys.stderr)
        if isinstance(exc, CommandError):
            rc = exc.context.get("returncode")
            if rc is not None:
                print(f"  退出码：{rc}", file=sys.stderr)
            failure = exc.context.get("failure")
            if failure in {"timeout", "spawn", "nonzero_exit"}:
                print(f"  失败类别：{failure}", file=sys.stderr)
            timeout = exc.context.get("timeout_seconds")
            if isinstance(timeout, (int, float)):
                print(f"  超时秒数：{timeout:g}", file=sys.stderr)
            err_no = exc.context.get("errno")
            if isinstance(err_no, int):
                print(f"  系统错误号：{err_no}", file=sys.stderr)
        return 2
    except OSError:
        print("airctl: [AIR-SYS-001] 文件系统或系统调用失败。", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("airctl: [AIR-INTERRUPT-001] 用户中断。", file=sys.stderr)
        return 130
    except Exception:
        print("airctl: [AIR-INTERNAL-001] 内部错误。", file=sys.stderr)
        return 2
