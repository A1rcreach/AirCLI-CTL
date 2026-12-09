"""交互层：呈现配方探测结果、让用户确认目录和命令，再调用 service 用例。"""
import shlex
from dataclasses import replace

from ..domain import kinds
from ..domain.errors import ValidationError
from ..domain.service_spec import DirectoryNeed, validate_environment_paths
from ..domain.validation import validate_instance_name, validate_relative_path
from ..services import installer as installer_mod
from ..services import registration


def _ask(prompt, default=""):
    suffix = f" [{default}]" if default else ""
    answer = input(f"{prompt}{suffix}: ").strip()
    return answer or default


def _ask_yn(prompt, default=False):
    suffix = "Y/n" if default else "y/N"
    answer = input(f"{prompt} [{suffix}] ").strip().lower()
    return default if not answer else answer in {"y", "yes"}


def _csv_paths(value):
    if not value:
        return []
    return [validate_relative_path(part.strip()) for part in value.split(",") if part.strip()]


def _argv_from_text(value):
    if not value:
        return ()
    try:
        return tuple(shlex.split(value, posix=True))
    except ValueError as exc:
        raise ValidationError(f"ExecStart 参数格式无效：{exc}") from exc


def _parse_environment_paths(values):
    if not values:
        return None
    result = {}
    for value in values:
        if "=" not in value:
            raise ValidationError("环境路径格式须为 KEY=相对路径。")
        key, path = value.split("=", 1)
        if key in result:
            raise ValidationError(f"环境路径重复配置：{key}")
        result[key] = path
    return validate_environment_paths(result)


def add(ctx, args):
    kind = getattr(args, "kind", None)
    name = getattr(args, "name", None)
    missing_identity = kind is None or name is None
    interactive = missing_identity or not getattr(args, "yes", False)
    if missing_identity:
        print("== AirCLI 服务目录配置 ==")
        for key, spec in kinds.KINDS.items():
            print(f"  {key:<10} {spec.desc}")
        kind = kind or _ask("类别", "server")
        if kind not in kinds.KINDS:
            raise ValidationError(f"未知类别：{kind}")
        name = name or _ask("服务名称")
    if kind not in kinds.KINDS:
        raise ValidationError(f"未知类别：{kind}")
    name = validate_instance_name(name)

    if kind == "container":
        print("Compose 本轮不作为重点；只读分析功能保留。")
        return installer_mod.create_installer("compose").install(
            ctx, name, file=getattr(args, "file", None),
            yes=getattr(args, "yes", False))

    source = getattr(args, "source", None)
    recipe = getattr(args, "recipe", None)
    if interactive and not source and _ask_yn("是否指定已有软件目录以供探测？", False):
        source = _ask("探测目录")
    if source and not recipe:
        recipe = None  # probe 会自动查找标准名称 airctl-service.json。

    directory_arg = getattr(args, "directories", None)
    exec_arg = getattr(args, "exec_start", None)
    working_arg = getattr(args, "working_directory", None)
    environment_arg = _parse_environment_paths(getattr(args, "environment_path", None))
    plan = registration.discover(
        ctx, name, kind=kind, source=source, recipe=recipe,
        directories=_csv_paths(directory_arg) if directory_arg is not None else None,
        exec_start=_argv_from_text(exec_arg) if exec_arg else None,
        working_directory=working_arg,
        environment_paths=environment_arg,
    )
    probe = plan["probe"]
    if probe:
        print("探测仅做静态候选扫描；不会执行安装脚本、启动程序或追踪运行时文件访问。")
        print(f"静态候选探测源：{probe.source}")
        print(f"软件配方：{'已发现' if probe.recipe_found else '未发现'}")
        if probe.candidate_directories:
            print("扫描到的现有目录（仅候选，不会自动创建）：")
            print("  " + ", ".join(probe.candidate_directories))
        if probe.executable_candidates:
            print("扫描到的可执行文件（候选）：")
            print("  " + ", ".join(probe.executable_candidates))
        if probe.required_directories:
            print("配方声明的目录需求：")
            for item in probe.required_directories:
                suffix = f" — {item.purpose}" if item.purpose else ""
                print(f"  {item.path}{suffix}")
        if probe.exec_start:
            print(f"配方 ExecStart：{shlex.join(probe.exec_start)}")
    spec = plan["spec"]
    if interactive and directory_arg is None:
        proposed = ",".join(item.path for item in spec.directories)
        answer = _ask("确认服务内目录（逗号分隔；配方和运行环境明确要求的目录仍会保留）", proposed)
        selected = [DirectoryNeed(path) for path in _csv_paths(answer)]
        # Recipe, working-directory and environment paths are explicit requirements,
        # not optional scan candidates; preserve them if the user shortens the list.
        required = {item.path: item for item in (probe.required_directories if probe else ())}
        for variable, path in spec.environment_paths.items():
            if path != ".":
                required.setdefault(path, DirectoryNeed(path, f"{variable} 环境目录"))
        if spec.exec_start and spec.working_directory != ".":
            required.setdefault(spec.working_directory,
                                DirectoryNeed(spec.working_directory, "systemd 工作目录"))
        selected_paths = {item.path for item in selected}
        missing = set(required) - selected_paths
        if missing:
            print("配方/运行环境明确要求的目录已自动保留：" + ", ".join(sorted(missing)))
        selected.extend(item for path, item in required.items() if path not in selected_paths)
        spec = replace(spec, directories=tuple(selected))
        plan["spec"] = spec

    if interactive and kind == "server" and not spec.exec_start:
        command = _ask("ExecStart argv（不经 shell；留空则仅准备目录）")
        if command:
            spec = replace(spec, exec_start=_argv_from_text(command))
            plan["spec"] = spec
    if interactive and spec.exec_start and not working_arg:
        working = _ask("工作目录（服务根目录内相对路径）", spec.working_directory)
        directories = list(spec.directories)
        selected_paths = {item.path for item in directories}
        if working != "." and working not in selected_paths:
            directories.append(DirectoryNeed(working, "systemd 工作目录"))
        spec = replace(spec, directories=tuple(directories), working_directory=working)
        plan["spec"] = spec

    spec = plan["spec"]
    print("\n确认摘要")
    print(f"  服务：{spec.name} ({kind})")
    print(f"  目标：{spec.target}/")
    print("  将创建目录：" + (", ".join(item.path for item in spec.directories) or "无（只创建服务根目录）"))
    print(f"  运行身份：{spec.user}:{spec.group}")
    print("  服务环境路径（相对服务根目录）：")
    for variable, path in spec.environment_paths.items():
        print(f"    {variable}={path}")
    if not any(key.startswith("XDG_") for key in spec.environment_paths):
        print("    XDG_* 未显式设置；应用可按 HOME 的常规约定选择目录")
    print(f"  工作目录：{spec.working_directory}")
    print(f"  ExecStart：{shlex.join(spec.exec_start) if spec.exec_start else '未配置；不会创建 systemd unit'}")
    if not getattr(args, "yes", False) and not _ask_yn("按以上计划执行？", False):
        print("已取消，未创建任何目录。")
        return 1
    result = registration.apply(ctx, plan)
    print(f"服务目录已就绪：{result['target']}")
    if result["unit"]:
        print(f"已通过 systemd adapter 安装并启动：{result['unit']}")
    elif kind != "server":
        print("该类别的目录已准备并登记；systemd 接入仅支持 server 类别。")
    else:
        print("服务规格已登记；尚未配置 ExecStart，因此未创建 systemd unit。")
    return 0
