"""SSH 认证插件（L1，Phase 7）：AuthPlugin 的第一个实现。

User 模块之下的认证插件：一个用户的一种登录认证方式，SSH 是其中
一种（将来 password / certificate / SSO 实现同一接口，不改
UserService 与 CLI）。本模块是 L1 唯一拼 `ssh.*` / `sshd.*` 特权
请求的地方：L3（services/ssh_keys.py、services/sshd_config.py）
经注入的插件调它，不直接拼 action 名与 payload（设计 §9.4 第 6 条）。

只处理公开信息：公钥全文、指纹、sshd 设置值可以进出；私钥、密码、
token 原文永不进出。读 authorized_keys 全文行只用于种子与回滚。
"""
from ..domain import ssh as ssh_domain
from ..domain import user as user_domain
from ..broker import client as broker_client


class SshAuthPlugin:
    """SSH 认证插件：authorized_keys 与 sshd 配置的特权 I/O。"""

    name = "ssh"

    # -- 凭证（authorized_keys） -------------------------------------
    def list_credentials(self, ctx, user):
        """列出某用户 live authorized_keys 里的 active 凭证。"""
        data = broker_client.request(ctx, "ssh.read_keys",
                                             {"user": user})
        credentials = []
        for item in data.get("keys", []):
            fingerprint = item.get("fingerprint", "")
            if not ssh_domain.is_valid_fingerprint(fingerprint):
                continue
            credentials.append(user_domain.AuthCredential(
                fingerprint=fingerprint, type=item.get("type", ""),
                comment=item.get("comment", ""), status="active",
                added_by="external", added_at=""))
        return credentials

    def read_key_lines(self, ctx, user):
        """读某用户 authorized_keys 全文行（种子与回滚用）。"""
        data = broker_client.request(
            ctx, "ssh.read_authorized_keys", {"user": user})
        return list(data.get("lines", []))

    def write_key_lines(self, ctx, user, lines, backup_name, *, add=(),
                        remove=()):
        """全量重写某用户 authorized_keys（原子写 + 备份 + 指纹校验）。

        add / remove 声明本次 active 指纹的变化（来自命令参数这类调用
        方意图，不来自清单）；broker 核对新文件的 active 集合恰好等于
        live − remove + add。谁能写谁的密钥由 broker 按调用方身份决定
        （本人或管理员），这里没有任何授权参数。
        """
        return broker_client.request(
            ctx, "ssh.authorized_keys",
            {"user": user, "keys": list(lines), "backup_name": backup_name,
             "add": sorted(set(add)), "remove": sorted(set(remove))})

    def cleanup_staged_key(self, ctx, user, backup_name):
        """删除 broker 状态目录里的 staging 私钥（仅管理员）。"""
        return broker_client.request(
            ctx, "ssh.cleanup_staged_key",
            {"name": user, "backup_name": backup_name})

    def generate_keypair(self, ctx, user, backup_name, comment=""):
        """现场生成一对 Ed25519 密钥（Phase 17，通用能力）。

        只返回公钥行、指纹与私钥 staging 路径；私钥原文永不进出
        （broker 只把私钥写进 root 独占状态目录 keys/<backup_name>/，
        管理员取走后用 cleanup 删掉）。backup_name 须符合 ssh-keys 备份名规则。
        """
        # 注意：helper 的 ssh.generate_key 动作要求 payload 键是
        # "name"（与其他 user.*/group.* 动作一致），不是 "user"。
        return broker_client.request(
            ctx, "ssh.generate_key",
            {"name": user, "backup_name": backup_name,
             "comment": comment or None})

    # -- sshd 配置 ----------------------------------------------------
    def read_sshd(self, ctx):
        """读 live sshd 生效配置（sshd -t + sshd -T，只读）。"""
        return broker_client.request(ctx, "sshd.test", {})

    def read_drop_in(self, ctx):
        """读 airctl 的 sshd drop-in（99-airctl.conf，只读）。"""
        return broker_client.request(ctx, "sshd.read_config", {})

    def read_pins(self, ctx):
        """读各 sshd_config.d/*.conf 锁定的托管设置（Q5 预检用，只读）。

        返回 {"pins": [{"file": "<文件名>", "settings": {key: value}}]}
        （字典序；含 99-airctl.conf 本身，调用方在判定里跳过它）。
        """
        return broker_client.request(ctx, "sshd.pins", {})

    def write_sshd_settings(self, ctx, settings, backup_name):
        """合并写 drop-in（sshd -t → reload → sshd -T 再校验，失败回滚）。"""
        return broker_client.request(
            ctx, "sshd.config",
            {"settings": dict(settings), "backup_name": backup_name})
