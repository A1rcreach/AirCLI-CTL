"""跑 shell 命令。只返回结果，不解释业务含义。"""
import subprocess


def run(cmd, check=False):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"命令失败: {cmd}\n{r.stderr}")
    return r
