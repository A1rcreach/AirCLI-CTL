"""SSH 一键迁移：清单 ssh 段 → 可重放的导出（Phase 4）。

设计（docs/ARCHITECTURE-ssh-systemd.md §3.4d）：清单就是迁移包。
迁移只重放 **active 的托管用户公钥**（公钥全文 + 指纹 + 用途）与
sshd 快照（只作记录，不应用）；私钥永不迁移，disabled / revoked
的 key 不迁移。

两种形态，共用同一份重放脚本实现（只有一份逻辑，不搞两套）：
- `airctl ssh export --format json`：导出 JSON（默认），给机器读。
- `airctl ssh export --format script [--user <用户>]`：导出重放 shell
  脚本——把它拷到目标服务器上跑，就在目标上重建 authorized_keys。
- `airctl ssh migrate --user <用户> --target-home <目录>`：在**本机**
  用同一份重放脚本对一个暂存家目录做重放（用于验证；没有第二台
  服务器时就用它证明端到端）。目标家目录必须是 /home、/root 之外
  的目录（拒绝写真实用户的家目录），重放保留目标已有的 key（只追
  加缺失的），改完按指纹校验。

目标已有 key 的处理（preserve-then-verify）：重放脚本只追加“整行
不在文件里”的公钥，不删除、不注释目标已有的任何行；跑完后用
ssh-keygen -l 核对：清单 active 指纹必须全在，跑之前已有的指纹
必须还在，缺一个就报错。
"""
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ..domain import ssh as ssh_domain
from ..domain.errors import ConfirmationError, ValidationError
from ..platform import shell as shell_mod
from .ssh_keys import load_ssh_section

EXPORT_FORMAT_VERSION = 1


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_export(ctx):
    """从清单 ssh 段拼导出 dict（只含公开信息）。

    全用户模型：每个用户的 active 密钥都导出（root / opc 的遗留密钥
    也在内，origin=external）；disabled / revoked 的 key 不导出。
    sshd 快照原样附带，只作记录——重放脚本不应用它。
    """
    section = load_ssh_section(ctx)
    users = []
    for user in section.users:
        if not user.managed:
            users.append({"name": user.name, "uid": user.uid,
                          "home": user.home, "managed": False,
                          "key_count": user.key_count, "keys": []})
            continue
        users.append({
            "name": user.name, "uid": user.uid, "home": user.home,
            "managed": True,
            "keys": [{
                "name": key.name,
                "fingerprint": key.fingerprint,
                "type": key.type,
                "comment": key.comment,
                "public_key": key.public_key,
                "purpose": key.purpose,
                "added_at": key.added_at,
                "status": "active",
            } for key in user.active_keys()],
        })
    return {
        "format_version": EXPORT_FORMAT_VERSION,
        "exported_at": _now(),
        "exported_by": "airctl ssh export",
        "users": users,
        "sshd": dict(section.sshd),
    }


def _shell_quote(text):
    """单引号包裹 shell 字符串（公钥行里不含单引号也照此处理，
    注释万一含引号也不破）。"""
    return "'" + text.replace("'", "'\\''") + "'"


def render_replay_script(export_data, user_name):
    """把导出渲染成重放 shell 脚本（纯函数，目标机上不需 airctl）。

    脚本只依赖 sh + mkdir/chmod/touch/grep/ssh-keygen。
    用法：sh replay.sh <目标家目录> [目标用户名]
    - 目标家目录不存在时报错（不替目标建家目录）；
    - 只追加缺失的公钥行，目标已有的 key 一行都不动；
    - 跑完用 ssh-keygen -l 核对全部 active 指纹都在，缺一个就
      退出 1；以 root 运行时把 .ssh 与 authorized_keys 属主交给
      目标用户（非 root 运行时跳过 chown，只改权限位）。
    """
    user = next((u for u in export_data.get("users", [])
                 if u["name"] == user_name), None)
    if user is None:
        raise ValidationError(f"导出里没有用户 {user_name}。")
    if not user.get("managed"):
        raise ValidationError(f"用户 {user_name} 不是托管用户，不导出迁移。")
    keys = user.get("keys", [])
    if not keys:
        raise ValidationError(f"用户 {user_name} 没有 active 密钥可迁移。")
    lines = [
        "#!/bin/sh",
        "# airctl SSH 一键迁移重放脚本（由 `airctl ssh export --format script` 生成）。",
        "# 只重放清单里 active 的托管用户公钥；私钥永不迁移，disabled / revoked 的 key 不迁移。",
        f"# 用户：{user_name}；导出时间：{export_data.get('exported_at', '')}；"
        f"active 密钥 {len(keys)} 把。",
        "# 用法：sh replay.sh <目标家目录> [目标用户名]",
        "# 行为：保留目标 authorized_keys 里已有的 key（只追加缺失的），改完按指纹校验。",
        "# sshd 快照只作记录（见文件尾注释），本脚本不改目标的 sshd 配置。",
        "set -eu",
        'TARGET_HOME="${1:?用法：sh $0 <目标家目录> [目标用户名]}"',
        'TARGET_USER="${2:-}"',
        'if [ ! -d "$TARGET_HOME" ]; then echo "目标家目录不存在：$TARGET_HOME" >&2; exit 1; fi',
        'SSH_DIR="$TARGET_HOME/.ssh"',
        'KEY_FILE="$SSH_DIR/authorized_keys"',
        'mkdir -p "$SSH_DIR"',
        'chmod 0700 "$SSH_DIR"',
        'if [ ! -f "$KEY_FILE" ]; then touch "$KEY_FILE"; fi',
        'chmod 0600 "$KEY_FILE"',
        "add_key() {",
        '  _line="$1"',
        '  _fp="$2"',
        '  if grep -Fxq -- "$_line" "$KEY_FILE"; then',
        '    echo "已存在：$_fp"',
        "  else",
        '    printf \'%s\\n\' "$_line" >> "$KEY_FILE"',
        '    echo "已追加：$_fp"',
        "  fi",
        "}",
    ]
    for key in keys:
        parsed = ssh_domain.parse_public_key_line(key["public_key"])
        if parsed["fingerprint"] != key["fingerprint"]:
            raise ValidationError(
                f"导出校验失败：{key['name']} 的公钥与指纹不符，拒绝生成脚本。")
        lines.append(
            f"add_key {_shell_quote(key['public_key'])} "
            f"{_shell_quote(key['fingerprint'])}")
    lines.append('echo "校验指纹……"')
    lines.append('LIVE="$(ssh-keygen -l -f "$KEY_FILE")"')
    for key in keys:
        fp = key["fingerprint"]
        lines.append(
            f'echo "$LIVE" | grep -Fq -- {_shell_quote(fp)} '
            f'|| {{ echo "校验失败：缺少指纹 {fp}" >&2; exit 1; }}')
    lines.append(
        'if [ "$(id -u)" = "0" ] && [ -n "$TARGET_USER" ] '
        '&& id "$TARGET_USER" >/dev/null 2>&1; then '
        'chown "$TARGET_USER" "$SSH_DIR" "$KEY_FILE"; fi')
    lines.append(
        f'echo "迁移完成：用户 {user_name}，{len(keys)} 把 active 密钥已确认在 '
        f'$KEY_FILE 里，目标原有密钥未动。"')
    sshd = export_data.get("sshd") or {}
    lines.append("# ---- sshd 快照（只作记录，本脚本不应用） ----")
    for item in (f"port={sshd.get('port', '')}",
                 f"permit_root_login={sshd.get('permit_root_login', '')}",
                 f"password_authentication={sshd.get('password_authentication', '')}",
                 f"pubkey_authentication={sshd.get('pubkey_authentication', '')}",
                 f"config_hash={sshd.get('config_hash', '')}"):
        lines.append(f"# {item}")
    return "\n".join(lines) + "\n"


def export_ssh(ctx, fmt="json", user=None):
    """`airctl ssh export`：打印导出（json 默认，script 是重放脚本）。

    json 导出含全部托管用户；script 导出是单用户的（默认取唯一的
    托管用户，有多个时必须用 --user 指定）。导出里没有任何私钥、
    密码、token——只有公钥全文、指纹与元数据。
    """
    export_data = build_export(ctx)
    if fmt == "json":
        text = json.dumps(export_data, ensure_ascii=False, indent=2) + "\n"
        print(text, end="")
        return text
    if fmt == "script":
        managed = [u["name"] for u in export_data.get("users", [])
                   if u.get("managed")]
        target = user or (managed[0] if len(managed) == 1 else None)
        if target is None:
            raise ValidationError(
                "script 导出是单用户的：有多个托管用户时请用 --user 指定。")
        text = render_replay_script(export_data, target)
        print(text, end="")
        return text
    raise ValidationError(f"未知导出格式：{fmt}（只支持 json / script）。")


def _fingerprints_in_file(key_file):
    """用 ssh-keygen -l 读一个 authorized_keys 文件的指纹集合。"""
    if not key_file.is_file():
        return set()
    out = shell_mod.run(["ssh-keygen", "-l", "-f", str(key_file)])
    if out.returncode != 0:
        raise ValidationError(f"ssh-keygen 读 {key_file} 失败。")
    return {k.fingerprint
            for k in ssh_domain.parse_ssh_keygen_l(out.stdout)}


def migrate(ctx, user, target_home, yes=False):
    """`airctl ssh migrate`：在本机用重放脚本对暂存家目录做迁移。

    target_home 必须是已存在的目录，且不能在 /home 或 /root 之下
    （拒绝写真实用户的家目录；真机迁移是把 export 的 script 拷到
    目标服务器上跑，不是在本机指一个真实家目录）。流程：先读目标
    已有指纹（跑完要还在）→ 生成重放脚本到临时文件 → sh 跑它 →
    再读指纹核对（清单 active 全在 + 目标原有全在）→ 删临时脚本。
    """
    target = Path(target_home)
    if not target.is_dir():
        raise ValidationError(f"目标家目录不存在：{target_home}")
    resolved = target.resolve()
    if resolved == Path("/home") or Path("/home") in resolved.parents:
        raise ValidationError("拒绝：migrate 不写 /home 下的真实用户家目录。")
    if resolved == Path("/root") or Path("/root") in resolved.parents:
        raise ValidationError("拒绝：migrate 不写 /root。")
    export_data = build_export(ctx)
    section = load_ssh_section(ctx)
    record = section.find_user(user)
    if record is None:
        raise ValidationError(f"清单里没有用户 {user}。")
    if not record.managed:
        raise ValidationError(f"用户 {user} 不是托管用户。")
    active = record.active_keys()
    if not active:
        raise ValidationError(f"用户 {user} 没有 active 密钥可迁移。")
    key_file = resolved / ".ssh" / "authorized_keys"
    before = _fingerprints_in_file(key_file)
    print(f"将迁移用户 {user} 的 {len(active)} 把 active 密钥到 {resolved}：")
    for key in active:
        print(f"  - {key.fingerprint} {key.name}")
    if before:
        print(f"  目标已有 {len(before)} 把密钥，重放会保留它们：")
        for fp in sorted(before):
            print(f"    保留：{fp}")
    print("  私钥不迁移；disabled / revoked 的 key 不迁移。")
    if not yes:
        answer = input("确认继续？[y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            raise ConfirmationError("操作未获确认，已取消。")
    script = render_replay_script(export_data, user)
    script_path = None
    try:
        with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix="-airctl-ssh-replay.sh",
                delete=False) as handle:
            handle.write(script)
            script_path = Path(handle.name)
        result = shell_mod.run(
            ["sh", str(script_path), str(resolved), user], timeout=120)
        print(result.stdout, end="")
        if result.returncode != 0:
            print(result.stderr, end="")
            raise ValidationError(
                f"重放脚本退出码 {result.returncode}，迁移失败。")
    finally:
        if script_path is not None and script_path.exists():
            script_path.unlink()
    after = _fingerprints_in_file(key_file)
    wanted = {k.fingerprint for k in active}
    missing = sorted(wanted - after)
    lost = sorted(before - after)
    if missing:
        raise ValidationError(
            f"迁移后校验失败：缺少清单 active 指纹 {missing}。")
    if lost:
        raise ValidationError(
            f"迁移后校验失败：目标原有指纹被删了 {lost}（重放不应删 key）。")
    print(f"迁移完成：{len(wanted)} 把清单 active 密钥已在目标文件里，"
          f"目标原有 {len(before)} 把密钥全部保留。")
    return {"user": user, "target_home": str(resolved),
            "migrated": sorted(wanted), "preserved": sorted(before)}
