# CLI

一个二进制 `airctl`。除 `admin install|uninstall|rollback`、`ui` 与隐藏的 `daemon`、`__privdrop`、`__credexec` 外，所有命令都是**瘦客户端**：解析参数 → 发 API 请求 → 渲染结果。客户端不读写系统文件（`--from-file`/`--from-stdin` 只读调用者自己能读的输入）。

全局参数：`--json`（机器可读输出，原样输出 API result）、`--socket PATH`（默认 `/run/airctl/api.sock`）。

退出码：0 成功；1 运行失败；2 用法/校验错误（AIR-INVALID）；3 拒绝（AIR-DENIED/AIR-UNSAFE）；4 不存在；5 冲突；6 守护进程不可用。`monitor check` 另有：1 = warn，2 = fail（`--json` 时同样生效）。

写命令一律需要 `--yes` 或交互确认（确认只是客户端交互，不进请求，不参与授权）。

## 命令树

下表由 `airctl … --help` 生成（只列叶子命令与其选项）。全局选项 `--remote HOST:PORT`、`--link-key FILE`、`--session-file FILE`（默认取 `AIRCTL_REMOTE`、`AIRCTL_LINK_KEY`、`~/.config/airctl/session`）让命令发往远程守护进程的 `remote_cli` 监听，并带上 `identity login` 保存的会话令牌；不给 `--remote` 时走本机 `api.sock`。

| 命令 | 选项 | 说明 |
|---|---|---|
| `airctl service builtin list` |  | airctl's own services (CTL service, gateway): unit state and the commands that manage them |
| `airctl gateway status` |  | the gateway program's unit state and the stored sites count |
| `airctl gateway restart [flags]` | --yes | restart the gateway program: the receipt comes back first, the restart follows it (admin) |
| `airctl system settings show` |  | the System section: the daemon's and the CTL service's settings, the link key versions and the run-time settings with default and allowed range (admin) |
| `airctl system settings set KEY VALUE` | --yes | change a run-time setting (`oidc.key_grace_seconds`); validated, audited, in force at once without a restart (admin) |
| `airctl system link status LINK` |  | a link key's versions and hot-reload record; LINK is ctl or remote (admin) |
| `airctl system link rotate LINK [flags]` | --yes | write a link key's next version (LINK: ctl or remote); both ends hot-reload it (admin) |
| `airctl system ctl restart [flags]` | --yes | restart the CTL service: the receipt comes back first, the restart follows it (admin) |
| `airctl identity login ACCOUNT [flags]` | --from-stdin --totp | sign an account in on a remote daemon (--remote) and keep its session token |
| `airctl identity logout [flags]` |  | end the remote session (--remote) and forget its token |
| `airctl admin install [flags]` |  | install or upgrade to this binary |
| `airctl admin rollback [flags]` | --snapshot | go back to the previous release (or uninstalled, after a first install) |
| `airctl admin uninstall [flags]` |  | stop and remove the units and command link; keep data |
| `airctl apt install PACKAGE [flags]` | --yes | install a Debian package in a transient unit (admin) |
| `airctl audit anchor [flags]` |  | write the chain head to journald now (admin) |
| `airctl audit list [flags]` | --limit | recent audit records (admin) |
| `airctl audit verify [flags]` |  | verify the audit hash chain (admin) |
| `airctl events [flags]` | --follow --limit --since | unit state changes, drift and operation events |
| `airctl group add-member GROUP USER [flags]` | --yes | add a member to an airctl group (admin) |
| `airctl group create NAME [flags]` | --yes | create a group (admin) |
| `airctl group delete NAME [flags]` | --yes | delete an airctl group (admin) |
| `airctl group list [flags]` |  | list groups |
| `airctl group remove-member GROUP USER [flags]` | --yes | remove a member (admin) |
| `airctl health [flags]` |  | structured health counters (JSON) |
| `airctl sshkey add USER [flags]` | --key --key-file --name --yes | add one public key (self or admin) |
| `airctl sshkey cleanup USER [flags]` | --yes | delete staged private keys (admin) |
| `airctl sshkey disable USER FINGERPRINT [flags]` | --yes | disable a key |
| `airctl sshkey enable USER FINGERPRINT [flags]` | --yes | enable a key |
| `airctl sshkey generate USER [flags]` | --name --yes | generate a key pair; the private key stays in root's state dir (admin) |
| `airctl sshkey list [USER] [flags]` |  | list keys (live file + airctl state) |
| `airctl sshkey revoke USER FINGERPRINT [flags]` | --yes | revoke a key |
| `airctl sshkey rotate USER [flags]` | --key --key-file --old --yes | add a new key, then revoke the old one (self or admin) |
| `airctl monitor check NAME [flags]` | --window | post-deploy health check (exit 0 pass, 1 warn, 2 fail) |
| `airctl monitor findings [flags]` | --open | what the monitor reported (admin) |
| `airctl monitor items [flags]` | --registered --unregistered | what lives under the root, registered and unregistered (admin) |
| `airctl monitor scan [flags]` |  | run a full scan now (admin) |
| `airctl notify count [flags]` |  | how many notifications (and unread) |
| `airctl notify list [flags]` | --before --limit --severity --topic --unread | your notifications, newest first |
| `airctl notify read ID...|--all [flags]` | --all | mark notifications read |
| `airctl notify unread ID... [flags]` |  | mark notifications unread |
| `airctl policy explain OP [RESOURCE] [flags]` | --as | show how policy decides an operation |
| `airctl policy grant ROLE --ops OP[,OP...] [flags]` | --allow-privileged --kinds --note --ops --services --yes | permit a custom role service operations (admin) |
| `airctl policy revoke ID [flags]` | --yes | remove a permission (admin) |
| `airctl policy role create NAME [flags]` | --note, --yes | create a custom role (admin) |
| `airctl policy role delete NAME [flags]` | --yes | delete a custom role and its permissions; its holders become members (admin) |
| `airctl identity account list|create|delete|disable|enable|set-role|bind|unbind` | --role, --host, --note, --yes | the account store (admin) |
| `airctl identity oidc client list|create|delete` | --redirect-uri, --account, --public, --sign-alg, --note, --yes | OIDC clients (admin; a confidential client's secret is shown once; `--sign-alg` is EdDSA (default), ES256 or RS256) |
| `airctl identity oidc key list|rotate` | --alg, --yes | OIDC signing keys, one current key per algorithm (admin); `rotate` needs `--alg EdDSA|ES256|RS256` and rotates that algorithm only |
| `airctl policy show [flags]` |  | roles and their permissions (admin) |
| `airctl reconcile apply PLAN-ID [flags]` | --yes | run the plan's permitted corrections if the state is unchanged (admin) |
| `airctl reconcile plan [NAME...] [flags]` |  | compare desired and actual state (an admin's plan can be applied) |
| `airctl reconcile status [NAME...] [flags]` |  | drift found by the convergence loop's last pass (no new observation) |
| `airctl secret delete NAME [flags]` | --yes | delete a secret no service references |
| `airctl secret list [flags]` |  | secrets (metadata only) |
| `airctl secret prune NAME [flags]` | --yes | remove versions retired by a rotation |
| `airctl secret rotate NAME [flags]` | --from-stdin --note --yes | store a new version and restart every installed service using it |
| `airctl secret set NAME [flags]` | --from-stdin --note --yes | store a new secret (value from the terminal or --from-stdin, never an argument) |
| `airctl secret show NAME [flags]` |  | one secret's metadata and versions |
| `airctl service adopt UNIT [flags]` | --kind --name --yes | take over an external unit (admin) |
| `airctl service backup NAME [flags]` | --yes | archive the service directory as the service user |
| `airctl service create NAME [flags]` | --backend --container --credential --depends-on --description --env --env-path --exec --external-dep --from-file --hardening --kind --monitor-path --port --restart --run-group --run-user --rw-path --workdir --yes | create a managed service from its contract |
| `airctl service delete NAME [flags]` | --yes | delete the record (unit must be uninstalled; data kept) |
| `airctl service disable NAME [flags]` | --yes | disable the unit |
| `airctl service enable NAME [flags]` | --yes | enable the unit |
| `airctl service install NAME [flags]` | --yes | render, write, enable and start the unit |
| `airctl service list [flags]` | --all | list managed and registered services |
| `airctl service logs NAME [flags]` | --lines | recent journal lines (secrets redacted) |
| `airctl service register NAME [flags]` | --backend --container --external-dep --kind --monitor-path --note --port --run-group --run-user --unit --yes | record a service airctl only supervises (admin) |
| `airctl service restart NAME [flags]` | --yes | restart the unit |
| `airctl service run-as approve NAME [flags]` | --group --reason --user --yes | approve the contract's run-as identity (admin) |
| `airctl service run-as revoke NAME [flags]` | --yes | revoke the run-as exception |
| `airctl service sandbox approve NAME [flags]` | --reason --yes | approve the contract's relaxed hardening (admin) |
| `airctl service sandbox revoke NAME [flags]` | --yes | revoke the sandbox exception |
| `airctl service set-desired NAME [flags]` | --enabled --policy --state --yes | set the desired state reconcile converges to |
| `airctl service show NAME [flags]` |  | contract, facts and drift summary |
| `airctl service start NAME [flags]` | --yes | start the unit |
| `airctl service status NAME [flags]` |  | service record and live state |
| `airctl service stop NAME [flags]` | --yes | stop the unit |
| `airctl service uninstall NAME [flags]` | --yes | remove airctl's drop-in: a managed unit is stopped, disabled and removed; an adopted unit is restarted with its vendor settings and released (record kept) |
| `airctl service unit NAME [flags]` |  | full unit text (admin) |
| `airctl service update NAME [flags]` | --from-file --revision --yes | replace a service's contract (compare-and-swap) |
| `airctl sshd set KEY VALUE [flags]` | --yes | set an allow-listed sshd key (admin) |
| `airctl sshd show [flags]` |  | effective sshd settings (allow-listed keys) |
| `airctl status [flags]` | --watch | managed services, live state and drift |
| `airctl ui [flags]` | --listen | local notification page on 127.0.0.1 (one-time login link; ssh -L for remote use) |
| `airctl user create NAME [flags]` | --kind --yes | create a login user (admin) |
| `airctl user delete NAME [flags]` | --yes | delete user and home (admin) |
| `airctl user disable NAME [flags]` | --yes | disable login (admin) |
| `airctl user enable NAME [flags]` | --yes | enable login (admin) |
| `airctl user list [flags]` | --group --kind | list login users |
| `airctl user show NAME [flags]` |  | show one user with keys |
| `airctl user sudo grant NAME [flags]` | --yes | grant passwordless sudo (admin) |
| `airctl user sudo revoke NAME [flags]` | --yes | revoke sudo (admin) |
| `airctl whoami [flags]` |  | show caller identity and role |

## 本地命令

- `airctl admin install|uninstall|rollback`：root 在本机执行，见 `ARCHITECTURE.md` 的“安装”。
- `airctl ui [--listen 127.0.0.1:0]`：以调用者身份连 socket，在 127.0.0.1 上起只读收件箱页面，打印一次性登录链接（令牌只能用一次，换成 HttpOnly、SameSite=Strict 的会话 cookie）；只接受 127.0.0.1 监听地址。

## 与 Python 版的对照

| Python 版 | Go 版 |
|---|---|
| `bot add/list/show/remove/rotate/key-cleanup` | `user … --kind bot`、`sshkey …` |
| `service list`、`service-list`、`systemd list`、`list` | `service list [--all]` |
| `user grant-sudo/revoke-sudo` | `user sudo grant/revoke` |
| `user rotate`、`ssh rotate` | `sshkey rotate` |
| `ssh add/verify/disable/enable/revoke/list` | `sshkey …`（verify 并入 `sshkey list` 的 live 对照） |
| `ssh config` | `sshd show/set` |
| `audit`（未登记 unit 检查） | `monitor items/findings` 与 `status`（漂移） |
| `audit-log`、`events`、`alerts` | `audit list/verify`、`events`、`notify …` |
| `broker whoami/audit-verify` | `whoami`、`audit verify` |
| `add` | `service create` |
| `service set-run-as`、`set-no-new-privileges` | `service run-as …`、`service sandbox …` |
| `init`、`uninstall` | `admin install`、`admin uninstall` |

旧数据不提供导入命令，部署时按 `docs/operations/manual-migration.md` 手动迁移。

删除（不再提供）：`install --type binary`（任意 URL 下载执行）、`migrate`、旧的 `plan`、`ssh export/migrate/adopt-all-users`、`config`。
