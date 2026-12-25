# CLI

一个二进制 `airctl`。除本地管理的 `admin install|uninstall|rollback|doctor|backup|restore` 与内部进程命令 `daemon`、`ctl-service`、`__privdrop`、`__credexec`、`sandbox-exec` 外，所有命令都是**瘦客户端**：解析参数 → 发 API 请求 → 渲染结果。客户端不读写系统文件（`--from-file`/`--from-stdin` 只读调用者自己能读的输入）。

全局参数：`--json`（机器可读输出，原样输出 API result）、`--socket PATH`（默认按请求选：root 的主机代理操作走主机代理的 `/run/airctl/api.sock`，其余一律走控制服务的 `/run/airctl-ctl/ctl.sock`；非 root 连 api.sock 得到 EACCES）、`--node ID`（把请求的 `node_id` 写成该节点；Hub 全局 op 忽略远端执行含义）。

退出码：0 成功；1 运行失败；2 用法/校验错误（AIR-INVALID）；3 拒绝（AIR-DENIED/AIR-SAFETY-CHECK）；4 不存在；5 冲突；6 不可用（连不上 socket，或控制服务连不上主机代理：AIR-UNAVAILABLE）。`monitor check` 另有：1 = warn，2 = fail（`--json` 时同样生效）。

写命令一律需要 `--yes` 或交互确认（确认只是客户端交互，不进请求，不参与授权）。

## 命令树

下表由命令树生成（`TestCLIDocMatchesCommands` 校验，`AIRCTL_WRITE_DOC=1 go test ./cmd/airctl -run TestCLIDocMatchesCommands` 重新生成；只列可见的叶子命令与其自身选项）。全局选项 `--remote HOST:PORT`、`--remote-cert FILE`、`--remote-cert-key FILE`、`--session-file FILE`（默认取 `AIRCTL_REMOTE`、`AIRCTL_REMOTE_CERT`、`AIRCTL_REMOTE_CERT_KEY`、`~/.config/airctl/session`）让命令发往控制服务的远程 CLI 入口（控制服务配置 `remote_cli` 段的监听，双向 TLS，可以是任意地址），并带上 `identity login` 保存的会话令牌；不给 `--remote` 时走本机 socket（见上文 `--socket`）。

<!-- cli:begin -->
| 命令 | 选项 | 说明 |
|---|---|---|
| `airctl access capabilities [flags]` | --node | what you may do: the verdict of every operation on no particular resource |
| `airctl access check OP[=RESOURCE]... [flags]` | --node --params | whether you may run operations on resources (at most 200) |
| `airctl access explain OP [RESOURCE] [flags]` | --account --node --params | show how policy decides an operation |
| `airctl access grant create [flags]` | --account --dry-run --not-after --not-before --role --rules --source --yes | give an account a role, direct, or temporary grant (admin) |
| `airctl access grant list [flags]` | --account | grants of every account, or of one account (admin) |
| `airctl access grant revoke ID [flags]` | --dry-run --yes | revoke a grant (admin) |
| `airctl access role create NAME [flags]` | --note --rules --yes | create a custom role; --rules is its version 1 (admin) |
| `airctl access role delete NAME [flags]` | --yes | delete a custom role and its versions; refused while an account holds it (admin) |
| `airctl access role edit NAME --expect-version N --rules FILE|- [flags]` | --dry-run --expect-version --rules --yes | replace a role's rules with a new version (admin) |
| `airctl access role history NAME [flags]` |  | every version of a role, oldest first (admin) |
| `airctl access role reset member --expect-version N [flags]` | --dry-run --expect-version --yes | publish the managed template of role member as its new version (admin) |
| `airctl access role rollback NAME --to M --expect-version N [flags]` | --dry-run --expect-version --to --yes | publish a copy of an earlier version as a role's new version (admin) |
| `airctl access role show NAME [flags]` |  | a role and the rules of its version in effect (admin) |
| `airctl access show [flags]` |  | roles and their versions in effect (admin) |
| `airctl access template dismiss DIGEST [flags]` | --yes | ignore this managed template of role member; it keeps its version in effect (admin) |
| `airctl access template show [flags]` |  | the notice of role member's new managed template: what a reset adds and drops, and its decision (admin) |
| `airctl admin backup [flags]` | --out --passphrase-file | Create an AES-256-GCM encrypted backup of the control-plane database and master key |
| `airctl admin doctor [flags]` |  | Check host prerequisites, sockets, SQLite integrity, and runtime tools |
| `airctl admin install [flags]` | --admin-password-stdin --admin-user --gateway-http --gateway-https --gateway-program --gateway-source | install or upgrade to this binary (with the gateway module and the initial administrator) |
| `airctl admin restore [flags]` | --dest --in --passphrase-file | Restore an AES-256-GCM encrypted control-plane backup |
| `airctl admin rollback [flags]` | --snapshot | go back to the previous release (or uninstalled, after a first install) |
| `airctl admin uninstall [flags]` |  | stop and remove the units and command link; keep data |
| `airctl apt install PACKAGE [flags]` | --yes | install a Debian package in a transient unit (admin) |
| `airctl audit authz list [flags]` | --account --cursor --kind --limit --op --outcome --request-id --since --target --until --via | records of the authorization audit, newest first (admin) |
| `airctl audit authz verify [flags]` |  | verify the authorization audit hash chain (admin) |
| `airctl audit exec flush [flags]` |  | send the unsent exec_log records to journald now (admin) |
| `airctl audit exec list [flags]` | --account --cursor --kind --limit --op --outcome --request-id --since --target --until --via | records of the host agent's execution audit, newest first (admin) |
| `airctl audit exec verify [flags]` |  | verify the host agent's execution audit hash chain (admin) |
| `airctl backup policy create [flags]` | --file | create a backup policy from a JSON file |
| `airctl backup policy delete ID [flags]` | --yes | delete a backup policy |
| `airctl backup policy disable ID [flags]` |  | disable a backup policy |
| `airctl backup policy enable ID [flags]` |  | enable a backup policy |
| `airctl backup policy list [flags]` |  | list backup policies |
| `airctl backup policy preview ID [flags]` |  | preview next 5 scheduled runs and retention simulation |
| `airctl backup policy show ID [flags]` |  | show one backup policy |
| `airctl backup policy update ID [flags]` | --file | update a backup policy from a JSON file |
| `airctl backup recovery-key confirm [flags]` | --code --pending-id | confirm and persist a pending recovery public key |
| `airctl backup recovery-key convert [flags]` | --in --out --passphrase-file --protect-passphrase-file --stdin --to | locally convert between airk1 Bech32, 24-word BIP-39 mnemonic, and airkp1 protected carriers |
| `airctl backup recovery-key init [flags]` | --format --out | initiate a one-time offline recovery key ceremony |
| `airctl backup recovery-key rotate [flags]` | --format | rotate the active recovery key (retires previous public key on confirm) |
| `airctl backup recovery-key status [flags]` |  | show active and retired recovery public keys |
| `airctl backup restore-hub [flags]` | --confirm-replace --drill-only --from --latest-verified --mnemonic-stdin --new-master-key-out --passphrase-file --recovery-key-file --recovery-key-stdin --replace-existing --snapshot --target-db | offline bare-metal restore of a Hub control-plane ACBK snapshot |
| `airctl backup run cancel RUN [flags]` |  | cancel an active backup run |
| `airctl backup run list [flags]` | --limit --policy | list backup runs |
| `airctl backup run show RUN [flags]` |  | show one backup run |
| `airctl backup run start POLICY [flags]` |  | manually trigger a backup policy run |
| `airctl backup snapshot delete ID [flags]` | --yes | delete a backup snapshot (writes tombstone) |
| `airctl backup snapshot drill report ID [flags]` | --detail --passed | record an offline recovery drill result for a snapshot |
| `airctl backup snapshot list [flags]` | --include-deleted --policy | list backup snapshots |
| `airctl backup snapshot pin ID [flags]` |  | pin a snapshot against retention deletion |
| `airctl backup snapshot show ID [flags]` |  | show one backup snapshot |
| `airctl backup snapshot unpin ID [flags]` |  | unpin a snapshot |
| `airctl backup snapshot verify ID [flags]` |  | run Hub-side ciphertext integrity verification on a snapshot |
| `airctl backup status [flags]` |  | show backup activation, health, and summary counts |
| `airctl backup target create [flags]` | --file | create a backup target from a JSON file |
| `airctl backup target delete ID [flags]` | --yes | delete a backup target |
| `airctl backup target list [flags]` |  | list backup storage targets |
| `airctl backup target probe ID [flags]` |  | synchronously probe target connectivity and conditional-create support |
| `airctl backup target show ID [flags]` |  | show one backup target |
| `airctl backup target update ID [flags]` | --file | update a backup target from a JSON file |
| `airctl backup verify SNAPSHOT_ID [flags]` | --from --mnemonic-stdin --passphrase-file --recovery-key-file --recovery-key-stdin | offline recovery-key decryption drill in an isolated sandbox |
| `airctl cert acme NAME [flags]` | --domain --yes | order a site certificate from the configured ACME directory; the host agent makes and keeps the key (admin) |
| `airctl cert channel list [flags]` |  | the internal channel certificates (admin) |
| `airctl cert channel revoke CHANNEL [flags]` | --reason --serial --yes | revoke the internal channel's current certificate; the host agent issues the next one at once (admin) |
| `airctl cert delete NAME [flags]` | --yes | delete a site certificate no gateway site uses (admin) |
| `airctl cert import NAME [flags]` | --chain --key --yes | import a site certificate and its private key; the key goes to the host agent only (admin) |
| `airctl cert list [flags]` |  | site certificates |
| `airctl cert remote-cli issue NAME [flags]` | --csr --out --yes | sign a remote host's certificate request with the internal CA; the one before is revoked (admin) |
| `airctl cert remote-cli list [flags]` |  | remote CLI certificates (admin) |
| `airctl cert remote-cli request [flags]` | --key | on the remote host: make (or reuse) your private key and print a certificate request for an administrator |
| `airctl cert remote-cli revoke NAME [flags]` | --reason --yes | revoke a remote host's current certificate (admin) |
| `airctl cert show NAME [flags]` |  | a site certificate with its chain |
| `airctl events [flags]` | --before --follow --limit --since | unit state changes, drift and operation events: the newest -n, oldest first (--before SEQ for the page before; --follow shows the newest -n, default 10, then streams new ones) |
| `airctl gateway apply [flags]` | --yes | place the sites' certificates, load the sites into the running gateway and health-check them (admin) |
| `airctl gateway history [flags]` | --before-revision --limit | recorded immutable applied gateway revisions |
| `airctl gateway preview [flags]` | --rollback-revision | dry-run diff plan for staged gateway sites |
| `airctl gateway rollback [flags]` | --expect-revision --expect-sha256 --note --target-revision --yes | restore a historical gateway revision with optimistic locking (admin) |
| `airctl gateway show [REVISION] [flags]` |  | canonical text of one gateway revision (default: newest) |
| `airctl gateway site delete NAME [flags]` | --yes | delete a gateway site (admin) |
| `airctl gateway site list [flags]` |  | stored gateway sites |
| `airctl gateway site set NAME [flags]` | --cert --host --route --yes | create or replace a gateway site (admin) |
| `airctl gateway status [flags]` |  | the gateway program's process (a child of the control service) and the placed certificates |
| `airctl group create NAME [flags]` | --yes | create a group (admin) |
| `airctl group delete NAME [flags]` | --yes | delete an airctl group (admin) |
| `airctl group list [flags]` |  | list groups |
| `airctl group member add GROUP HOST_USER [flags]` | --yes | add a host user to an airctl group (admin) |
| `airctl group member remove GROUP HOST_USER [flags]` | --yes | remove a host user from an airctl group (admin) |
| `airctl health [flags]` |  | structured health counters (JSON) |
| `airctl host-user create NAME [flags]` | --kind --yes | create a login user (admin) |
| `airctl host-user delete NAME [flags]` | --yes | delete user and home (admin) |
| `airctl host-user disable NAME [flags]` | --yes | disable login (admin) |
| `airctl host-user enable NAME [flags]` | --yes | enable login (admin) |
| `airctl host-user list [flags]` | --group --kind | list login users |
| `airctl host-user show NAME [flags]` |  | show one user with keys |
| `airctl host-user sudo grant NAME [flags]` | --yes | grant passwordless sudo (admin) |
| `airctl host-user sudo revoke NAME [flags]` | --yes | revoke sudo (admin) |
| `airctl identity account attr list NAME [flags]` |  | list the attributes of an account (admin) |
| `airctl identity account attr set NAME KEY [flags]` | --value --yes | set an attribute of an account (admin) |
| `airctl identity account bind NAME HOST [flags]` | --yes | bind a host account to an account (admin) |
| `airctl identity account create NAME [flags]` | --note --yes | create an account (admin) |
| `airctl identity account delete NAME [flags]` | --yes | delete an account and end its sessions (admin) |
| `airctl identity account disable NAME [flags]` | --yes | disable an account and end its sessions (admin) |
| `airctl identity account enable NAME [flags]` | --yes | enable an account (admin) |
| `airctl identity account list [flags]` |  | list accounts (admin) |
| `airctl identity account unbind NAME [flags]` | --yes | remove an account's host binding (admin) |
| `airctl identity group create NAME [flags]` | --note --yes | create an identity group (admin) |
| `airctl identity group delete NAME [flags]` | --yes | delete an identity group (admin) |
| `airctl identity group list [flags]` |  | list identity groups (admin) |
| `airctl identity group member add GROUP ACCOUNT [flags]` | --yes | add an account to an identity group (admin) |
| `airctl identity group member remove GROUP ACCOUNT [flags]` | --yes | remove an account from an identity group (admin) |
| `airctl identity login ACCOUNT [flags]` | --from-stdin --totp | sign an account in on a remote control service (--remote) and keep its session token |
| `airctl identity logout [flags]` |  | end the remote session (--remote) and forget its token |
| `airctl identity passwd [ACCOUNT] [flags]` | --from-stdin | set an account password (argon2id; signs the account out everywhere) |
| `airctl identity session list [flags]` | --account | login sessions (yours; an administrator's --account anyone's) |
| `airctl identity session revoke ID [flags]` | --yes | end a session: its token is refused from the next request on |
| `airctl identity session revoke-all ACCOUNT [flags]` | --yes | end every session of an account (admin) |
| `airctl identity token create NAME [flags]` | --expires-in --nodes --ops --services --yes | create a scoped control-plane API token |
| `airctl identity token list [flags]` | --account | list scoped API tokens |
| `airctl identity token revoke ID [flags]` | --yes | revoke a scoped API token |
| `airctl identity totp begin [flags]` | --yes | start binding a TOTP second factor to your own account (shows the secret once) |
| `airctl identity totp confirm CODE [flags]` | --yes | finish binding with the first code from your authenticator |
| `airctl identity totp disable [ACCOUNT] [flags]` | --code --yes | remove a second factor (your own with --code; an administrator for anyone) |
| `airctl identity whoami [flags]` |  | show caller identity and role |
| `airctl jit grant list [flags]` | --node | list JIT grants for a node |
| `airctl jit grant request [flags]` | --node --reason --ttl --user --yes | request a time-bounded JIT privilege grant on a node |
| `airctl jit grant revoke ID [flags]` | --yes | revoke an active JIT grant immediately |
| `airctl node desired submit NODE [flags]` | --intents --ttl --yes | submit signed desired intents JSON (admin) |
| `airctl node enroll [flags]` | --ca-fingerprint --hub --name --token --yes | enroll this machine to a remote hub (generates key, joins, saves session material) |
| `airctl node hub disable [flags]` | --yes | disable hub mode (admin) |
| `airctl node hub enable [flags]` | --heartbeat --listen --offline --yes | enable this control service as a hub (admin) |
| `airctl node hub status [flags]` |  | show whether this control service is a hub |
| `airctl node join [flags]` | --name --public-key --token --yes | join this machine to a hub with a token |
| `airctl node labels set ID [flags]` | --label --yes | replace node labels (admin) |
| `airctl node leave [flags]` | --yes | remove a node from the hub directory (admin) |
| `airctl node list [flags]` |  | list managed nodes (admin) |
| `airctl node rename ID NAME [flags]` | --yes | rename a node (admin) |
| `airctl node restore cancel ID [flags]` | --yes | cancel a restore job (admin) |
| `airctl node restore create [flags]` | --archive --service --sha256 --source --target --yes | create a cross-node restore job (admin) |
| `airctl node restore list [flags]` |  | list restore jobs (admin) |
| `airctl node restore show ID [flags]` |  | show a restore job (admin) |
| `airctl node revoke ID [flags]` | --yes | revoke a node (admin) |
| `airctl node show ID [flags]` |  | show one node (admin) |
| `airctl node sync cancel ID [flags]` | --yes | cancel a sync job (admin) |
| `airctl node sync create [flags]` | --conflict --object --source --target --yes | create a portable-object sync job (admin) |
| `airctl node sync list [flags]` |  | list sync jobs (admin) |
| `airctl node sync show ID [flags]` |  | show a sync job (admin) |
| `airctl node telemetry latest [flags]` |  | show latest host telemetry for all reporting nodes |
| `airctl node telemetry series NODE [flags]` | --since | show recent telemetry series for a node |
| `airctl node telemetry stream [NODE] [flags]` |  | stream live host telemetry snapshots (all visible nodes or one NODE) |
| `airctl node telemetry top NODE [flags]` | --limit | show on-demand Top N processes by CPU and memory for a node |
| `airctl node telemetry traffic [flags]` | --month | show monthly cumulative network traffic per node |
| `airctl node token create [flags]` | --expires-in --kind --label --uses --yes | create a join token (admin) |
| `airctl node token list [flags]` |  | list join tokens (admin) |
| `airctl node token revoke ID [flags]` | --yes | revoke a join token (admin) |
| `airctl notify channel create [flags]` | --config-json --credential-stdin --disabled --kind --name | create a notification delivery channel |
| `airctl notify channel delete ID [flags]` |  | delete a notification delivery channel |
| `airctl notify channel get ID [flags]` |  | show one notification delivery channel |
| `airctl notify channel list [flags]` |  | list notification delivery channels |
| `airctl notify channel test ID [flags]` |  | send a test notification to a channel |
| `airctl notify channel update ID [flags]` | --config-json --credential-stdin --kind --name --state | update a notification delivery channel |
| `airctl notify count [flags]` |  | how many notifications (and unread) |
| `airctl notify delivery discard ID... [flags]` | --reason | discard dead or queued deliveries (max 100) |
| `airctl notify delivery get ID [flags]` |  | show delivery detail and attempt timeline |
| `airctl notify delivery list [flags]` | --channel --cursor --group --limit --state --topic | list notification deliveries (outbox & DLQ) |
| `airctl notify delivery replay ID... [flags]` |  | replay dead-lettered deliveries (max 100) |
| `airctl notify inhibit create [flags]` | --equal --name --source-matchers --target-matchers | create a notification inhibit rule |
| `airctl notify inhibit delete ID [flags]` |  | delete a notification inhibit rule |
| `airctl notify inhibit get ID [flags]` |  | show one notification inhibit rule |
| `airctl notify inhibit list [flags]` |  | list notification inhibit rules |
| `airctl notify inhibit update ID [flags]` | --enabled --name | update a notification inhibit rule |
| `airctl notify list [flags]` | --before --limit --severity --topic --unread | your notifications, newest first |
| `airctl notify pipeline status [flags]` |  | show notification delivery pipeline status |
| `airctl notify read ID...|--all [flags]` | --all | mark notifications read |
| `airctl notify route create [flags]` | --channel --continue --escalate-after --escalate-channel --group-by --group-wait --matchers --name --priority --repeat-interval | create a notification route |
| `airctl notify route delete ID [flags]` |  | delete a notification route |
| `airctl notify route get ID [flags]` |  | show one notification route |
| `airctl notify route list [flags]` |  | list notification routes |
| `airctl notify route preview [flags]` | --fingerprint --labels | preview routing, silence, and inhibition for labels |
| `airctl notify route update ID [flags]` | --continue --enabled --matchers --name --priority | update a notification route |
| `airctl notify silence create [flags]` | --comment --ends-at --matchers --starts-at | create a notification silence |
| `airctl notify silence delete ID [flags]` |  | delete a notification silence |
| `airctl notify silence get ID [flags]` |  | show one notification silence |
| `airctl notify silence list [flags]` |  | list notification silences |
| `airctl notify silence update ID [flags]` | --comment --ends-at | update a notification silence |
| `airctl notify unread ID... [flags]` |  | mark notifications unread |
| `airctl reconcile apply PLAN-ID [flags]` | --yes | run the plan's permitted corrections if the state is unchanged (admin) |
| `airctl reconcile plan [NAME...] [flags]` |  | compare desired and actual state (an admin's plan can be applied) |
| `airctl reconcile status [NAME...] [flags]` |  | drift found by the convergence loop's last pass (no new observation) |
| `airctl runtime docker inventory [flags]` |  | the engine's images, networks and volumes (admin) |
| `airctl runtime ext docker df [flags]` | --params | docker df |
| `airctl runtime ext docker engine preview [flags]` | --params | docker engine.preview |
| `airctl runtime ext docker engine set [flags]` | --params --yes | docker engine.set |
| `airctl runtime ext docker engine show [flags]` | --params | docker engine.show |
| `airctl runtime ext docker image prune [flags]` | --params --yes | docker image.prune |
| `airctl runtime ext docker image pull [flags]` | --params --yes | docker image.pull |
| `airctl runtime ext docker image remove [flags]` | --params --yes | docker image.remove |
| `airctl runtime ext docker image tag [flags]` | --params --yes | docker image.tag |
| `airctl runtime ext docker network create [flags]` | --params --yes | docker network.create |
| `airctl runtime ext docker network remove [flags]` | --params --yes | docker network.remove |
| `airctl runtime ext docker volume create [flags]` | --params --yes | docker volume.create |
| `airctl runtime ext docker volume remove [flags]` | --params --yes | docker volume.remove |
| `airctl runtime ext task OPID [flags]` |  | a long task's state and log (admin) |
| `airctl runtime list [flags]` |  | every runtime's availability |
| `airctl runtime start RUNTIME [flags]` | --yes | start a stopped runtime's engine (admin) |
| `airctl secret delete NAME [flags]` | --yes | delete a secret no service references |
| `airctl secret list [flags]` |  | secrets (metadata only) |
| `airctl secret prune NAME [flags]` | --yes | remove versions retired by a rotation |
| `airctl secret rotate NAME [flags]` | --from-stdin --note --yes | store a new version and restart every installed service using it |
| `airctl secret set NAME [flags]` | --from-stdin --note --yes | store a new secret (value from the terminal or --from-stdin, never an argument) |
| `airctl secret show NAME [flags]` |  | one secret's metadata and versions |
| `airctl service adopt (UNIT | --container NAME | --workload NS/KIND/NAME | --process PID [--env NAME]...) [flags]` | --container --dry-run --env --group --home --name --process --workload --yes | take over an external unit, a container, a Kubernetes workload or a process (admin): shows what is recorded, then asks |
| `airctl service backup NAME [flags]` | --mount --policy --yes | archive the service via its ACBK backup policy |
| `airctl service builtin list [flags]` |  | airctl's own services (the control service) and the commands that manage them |
| `airctl service candidates [flags]` |  | objects of the runtimes no service records (admin) |
| `airctl service compose history NAME [flags]` | --before-revision --limit --path | recorded versions of the project's compose files |
| `airctl service compose import NAME [flags]` | --note --yes | record the project's files as they are on the machine |
| `airctl service compose preview NAME [flags]` | --file --path | dry-run diff plan for a proposed compose file edit |
| `airctl service compose set NAME [flags]` | --expect-sha256 --expect-version --file --note --path --yes | write a compose file of an adopted project and record it |
| `airctl service compose show NAME [VERSION] [flags]` |  | the text of a version (default: the newest) |
| `airctl service create NAME [flags]` | --cmd --container-user --credential --depends-on --description --env --env-path --exec --external-dep --from-file --group --hardening --home --image --monitor-path --mount --port --publish --restart --run-group --run-user --runtime --rw-path --workdir --yes | create a managed service from its contract (a systemd unit, or a container airctl creates) |
| `airctl service delete NAME [flags]` | --yes | delete the record (unit must be uninstalled; data kept) |
| `airctl service desired-state set NAME [flags]` | --enabled --policy --state --yes | set the desired state reconcile converges to |
| `airctl service disable NAME [flags]` | --yes | disable the unit |
| `airctl service discovery config get [flags]` |  | list the service roots (admin) |
| `airctl service discovery config set [flags]` | --add --as-default --default --ignore --mode --no-monitor --path --pattern --remove --yes | add, replace (--add) or remove (--remove) a service root, or make one the default (--default) (admin) |
| `airctl service discovery ignore OBJECT [flags]` | --undo --yes | keep Docker discovery off an object (compose/<project> or container/<name>; admin) |
| `airctl service discovery items [flags]` | --category --root | what lives in the service roots and how each entry is attributed (admin) |
| `airctl service discovery pending [flags]` |  | what Docker discovery sees and does with each object (admin) |
| `airctl service discovery run [flags]` | --yes | run a Docker discovery pass now (admin) |
| `airctl service enable NAME [flags]` | --yes | enable the unit |
| `airctl service export NAME [flags]` |  | a managed container as docker run and compose (read only) |
| `airctl service ext docker compose down NAME [flags]` | --params --yes | docker compose.down |
| `airctl service ext docker compose files NAME [flags]` | --params | docker compose.files |
| `airctl service ext docker compose pull NAME [flags]` | --params --yes | docker compose.pull |
| `airctl service ext docker compose rebuild NAME [flags]` | --params --yes | docker compose.rebuild |
| `airctl service ext docker compose show NAME [flags]` | --params | docker compose.show |
| `airctl service ext docker compose up NAME [flags]` | --params --yes | docker compose.up |
| `airctl service ext docker exec NAME -- CMD [ARG...] [flags]` | --no-tty --user --yes | run a command in a docker service's container (an audited session) |
| `airctl service ext docker image check NAME [flags]` | --params | docker image.check |
| `airctl service ext docker kill NAME [flags]` | --params --yes | docker kill |
| `airctl service ext docker logs clear NAME [flags]` | --params --yes | docker logs.clear |
| `airctl service ext docker logs export NAME [flags]` | --params | docker logs.export |
| `airctl service ext docker network connect NAME [flags]` | --params --yes | docker network.connect |
| `airctl service ext docker network disconnect NAME [flags]` | --params --yes | docker network.disconnect |
| `airctl service ext docker pause NAME [flags]` | --params --yes | docker pause |
| `airctl service ext docker purge NAME [flags]` | --params --yes | docker purge |
| `airctl service ext docker recreate NAME [flags]` | --params --yes | docker recreate |
| `airctl service ext docker remove NAME [flags]` | --params --yes | docker remove |
| `airctl service ext docker top NAME [flags]` | --params | docker top |
| `airctl service ext docker unpause NAME [flags]` | --params --yes | docker unpause |
| `airctl service ext kube history NAME [flags]` | --params | kube history |
| `airctl service ext kube hpa NAME [flags]` | --params | kube hpa |
| `airctl service ext kube pods NAME [flags]` | --params | kube pods |
| `airctl service ext kube related NAME [flags]` | --params | kube related |
| `airctl service ext kube rollout undo NAME [flags]` | --params --yes | kube rollout.undo |
| `airctl service ext kube scale NAME [flags]` | --params --yes | kube scale |
| `airctl service install NAME [flags]` | --yes | render, write, enable and start the unit |
| `airctl service list [flags]` |  | list managed and registered services |
| `airctl service logs NAME [flags]` | --cursor --follow --lines --since | the service's logs (secrets redacted); --follow polls for new lines |
| `airctl service monitor alerts [flags]` |  | alert rules firing now (admin) |
| `airctl service monitor catalog [flags]` |  | the metrics, folds and limits a service's collection may use (admin) |
| `airctl service monitor check NAME [flags]` | --window | post-deploy health check (exit 0 pass, 1 warning, 2 fail) |
| `airctl service monitor findings [flags]` | --open | behavior-monitor findings (admin) |
| `airctl service monitor observe PATH [flags]` |  | one-shot check of a path or candidate (admin; does not register) |
| `airctl service monitor query NAME [flags]` | --agg --last --metric --step | a service's collected time series (admin) |
| `airctl service monitor scan [flags]` | --all --path --root --runtime | scan now (admin; default the managed roots) |
| `airctl service register NAME [flags]` | --compose --container --external-dep --monitor-path --note --port --run-group --run-user --unit --workload --yes | record a service airctl only supervises (admin) |
| `airctl service reload NAME [flags]` | --yes | reload the unit (its reload command) |
| `airctl service restart NAME [flags]` | --yes | restart the unit |
| `airctl service restore NAME [flags]` | --mount --snapshot --yes | restore an ACBK backup snapshot into a service (admin, final) |
| `airctl service run-as grant NAME [flags]` | --group --reason --user --yes | grant the contract's run-as identity (admin) |
| `airctl service run-as revoke NAME [flags]` | --yes | revoke the run-as exception |
| `airctl service sandbox grant NAME [flags]` | --reason --yes | grant the contract's relaxed hardening (admin) |
| `airctl service sandbox revoke NAME [flags]` | --yes | revoke the sandbox exception |
| `airctl service show NAME [flags]` |  | contract, facts and drift summary |
| `airctl service start NAME [flags]` | --yes | start the unit |
| `airctl service stats NAME [flags]` |  | a resource sample of the service |
| `airctl service status NAME [flags]` |  | service record and live state |
| `airctl service stop NAME [flags]` | --yes | stop the unit |
| `airctl service template list [ID] [flags]` |  | built-in templates of managed containers (with ID: its contract as JSON) |
| `airctl service uninstall NAME [flags]` | --no-restart --restart --yes | remove airctl's drop-in: a managed unit is stopped, disabled and removed; an adopted unit is released, restarted with its vendor settings only if chosen (--restart/--no-restart; record kept) |
| `airctl service unit apply NAME [flags]` | --expect-revision --expect-sha256 --note --yes | apply rendered systemd unit drop-in with optimistic locking (admin) |
| `airctl service unit history NAME [flags]` | --before-revision --limit | recorded immutable systemd unit revisions |
| `airctl service unit preview NAME [flags]` | --rollback-revision | dry-run diff plan for a service's systemd unit drop-in |
| `airctl service unit show NAME [REVISION] [flags]` |  | sanitized text of one systemd unit revision (default: newest) |
| `airctl service update NAME [flags]` | --from-file --revision --yes | replace a service's contract (compare-and-swap) |
| `airctl setting catalog [flags]` |  | every configuration item: scope, type, range and default |
| `airctl setting lock clear KEY [flags]` | --yes | drop the policy of a user item (admin) |
| `airctl setting lock set KEY [flags]` | --floor --lock --yes | lock a user item for every account or set its floor (admin) |
| `airctl setting reset [KEY...] [flags]` |  | go back to the defaults for the keys (all of your values without one) |
| `airctl setting set KEY VALUE [flags]` |  | set one of your own values (VALUE is JSON, or a bare word for a choice) |
| `airctl setting show [flags]` |  | the values in force for your account, the ones you set and the administrators' policies |
| `airctl setting system set KEY VALUE [flags]` | --yes | change a system value; it is in force at once (admin) |
| `airctl setting system show [flags]` |  | every system item's value (admin) |
| `airctl sshd set KEY VALUE [flags]` | --yes | set an allow-listed sshd key (admin) |
| `airctl sshd show [flags]` |  | effective sshd settings (allow-listed keys) |
| `airctl sshkey add USER [flags]` | --key --key-file --name --yes | add one public key (admin) |
| `airctl sshkey disable USER FINGERPRINT [flags]` | --yes | disable a key |
| `airctl sshkey enable USER FINGERPRINT [flags]` | --yes | enable a key |
| `airctl sshkey generate USER [flags]` | --name --yes | generate a key pair; the private key stays in root's keys directory .airctl/secrets/keys (admin) |
| `airctl sshkey list USER [flags]` |  | list keys (live file + airctl state) |
| `airctl sshkey prune HOST_USER [flags]` | --yes | delete staged private keys (admin) |
| `airctl sshkey revoke USER FINGERPRINT [flags]` | --yes | revoke a key |
| `airctl sshkey rotate USER [flags]` | --key --key-file --old --yes | add a new key, then revoke the old one (admin) |
| `airctl sso account create USERNAME [flags]` | --display-name --email --from-stdin --groups --password --yes | create an isolated business SSO account |
| `airctl sso account delete USERNAME [flags]` | --yes | delete a business SSO account |
| `airctl sso account groups set USERNAME [flags]` | --groups | replace groups for a business SSO account |
| `airctl sso account list [flags]` |  | list business SSO accounts |
| `airctl sso key rotate [flags]` | --yes | rotate the Ed25519 forward-auth ticket signing key |
| `airctl sso oidc client create ID [flags]` | --alg --note --public --redirect-uri --yes | register a business SSO OIDC relying party |
| `airctl sso oidc client delete ID [flags]` | --yes | delete a business SSO OIDC client |
| `airctl sso oidc client list [flags]` |  | list business SSO OIDC clients |
| `airctl sso oidc key list [flags]` | --alg | list SSO OIDC signing keys |
| `airctl sso oidc key rotate ALG [flags]` | --yes | rotate the current SSO OIDC signing key for an algorithm |
| `airctl sso session list [flags]` |  | list active business SSO sessions |
| `airctl sso session revoke ID_HASH [flags]` | --yes | revoke a business SSO session |
| `airctl status [flags]` | --watch | managed services and live state |
| `airctl system config show [flags]` |  | the host agent's and the control service's configured settings (in force until a restart) and the internal channels' certificate generations (admin) |
| `airctl system control rekey [flags]` | --yes | rotate the control service's master key: a next key is sealed, the control service restarts, reseals every sealed record and makes the next key current (admin) |
| `airctl system control restart [flags]` | --yes | restart the control service: the receipt comes back first, the restart follows it (admin) |
<!-- cli:end -->

## 本地命令

- `airctl admin install|uninstall|rollback`：root 在本机执行，见 `docs/architecture/architecture.md` 的“安装”。安装要求控制服务账号（`web.delegate_user`）已存在：api.sock 的属组取它的实际主组。
- `admin install` 的选项：`--gateway-http ADDR`、`--gateway-https ADDR` 写 `web.gateway_listen`（`host:port` 或 `:port`，例如 `--gateway-https :320`；开启网关模块要两个都给，之后可只改一个）。网关模块开启时自动安装内置网关程序（docs/architecture/modules.md §7.8），`--gateway-source URL|DIR` 换成镜像或离线目录，`--gateway-program FILE` 用运维自己提供的程序（不下载）。控制服务运行后，空账号库得到唯一的初始管理员：`--admin-user NAME`（默认 `admin`），密码默认生成并写入 `<root>/.airctl/secrets/admin-initial-password`（0600），`--admin-password-stdin` 改为从标准输入读取；已有账号时不建也不改密码（modules.md §7.6.1）。`admin` 的隐藏选项 `--root DIR` 指定 AirCreach 的根（默认：本二进制或命令链接所在的树，否则 `/aircreach`），配置读写 `<root>/.airctl/etc/config.json`。
