"""用户原语：查用户、建用户。"""
from . import shell


def user_exists(name):
    return shell.run(f"id {name}").returncode == 0


def ensure_user(name, home, comment=""):
    """用户不存在就创建：无密码锁定、家目录指向 root、不进 docker 组。"""
    if user_exists(name):
        return False
    shell.run(f"useradd -d {home} -s /bin/bash -c '{comment}' {name}", check=True)
    shell.run(f"passwd -l {name}", check=True)
    return True
