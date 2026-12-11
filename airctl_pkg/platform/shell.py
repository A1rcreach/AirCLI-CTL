"""无 shell 的进程执行器；调用方必须传参数数组。"""
import subprocess

from ..domain.errors import CommandError, ValidationError


def run(argv, *, check=False, input_text=None, timeout=120, cwd=None, env=None):
    if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)) or not argv:
        raise ValidationError("进程命令必须是非空 argv 数组，禁止 shell 字符串。")
    args = [str(arg) for arg in argv]
    if any("\x00" in arg for arg in args):
        raise ValidationError("进程参数含 NUL 字符。")
    try:
        result = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            text=True,
            input=input_text,
            # 不把调用方的 stdin（broker 里是客户端连接 socket）传给子进程。
            stdin=subprocess.DEVNULL if input_text is None else None,
            timeout=timeout,
            cwd=cwd,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandError(
            args, 124, stderr=str(exc),
            context={"failure": "timeout", "timeout_seconds": timeout},
        ) from exc
    except OSError as exc:
        raise CommandError(
            args, 127, stderr=str(exc),
            context={"failure": "spawn", "errno": exc.errno},
        ) from exc
    if check and result.returncode != 0:
        raise CommandError(
            args, result.returncode, result.stdout, result.stderr,
            context={"failure": "nonzero_exit"},
        )
    return result
