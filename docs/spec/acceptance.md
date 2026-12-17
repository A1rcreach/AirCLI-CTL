# 验收场景清单

每条场景都有对应测试：`test/acceptance`（`//go:build harness`，在 harness 里以真实 systemd + 真实账户 + 多用户 CLI 运行，`scripts/harness-test.sh`）；标 `unit` 的在 `go test` 里运行。用户：`ops`（由 `admin install` 创建）、`alice`、`bob`、`adm1`（sudo 组）；uid 由 useradd 分配，不固定。

测试名对照：`TestSEC_<ID>…`、`TestF_<ID>…`、`TestCR_CrashRecoveryEveryWriteOp`（子测试 `<op>/<state>`）。

## 安全回归（上一轮发现）

| ID | 发现 | 场景 |
|---|---|---|
| SEC-C1a | C1 | alice 执行 `user sudo grant alice` → AIR-DENIED，sudo 组成员不变，审计有 deny 记录 |
| SEC-C1b | C1 | 请求里加 `confirm_root:true`、`uid:0` 等字段 → AIR-INVALID（未知字段） |
| SEC-C1c | C1 | `whoami` 的角色列表：alice 为 alice+user、ops 为 deployer+user、bob 为 user、adm1 与 root 为 admin（`TestSEC_C1c_WhoamiRoles`） |
| SEC-C2 | C2 | airctl 从不写不属于它的 unit：收编并安装后厂商 unit 一字节不变，卸载只删 airctl 的 drop-in，其他管理员的 drop-in 保留 |
| SEC-C3 | C3 | 备份目录树里预置指向 /etc 的符号链接 → 备份不跟随，/etc 未被改属主 |
| SEC-C4 | C4 | bob 把 `~/.ssh` 链到 `/etc/sudoers.d`，管理员给 bob 加密钥 → AIR-SAFETY-CHECK，目标目录不变；alice 给自己加密钥 → 文件属主 alice、0600 |
| SEC-C5 | C5 | `sshkey add` 只写入请求那一把：新文件 = live − remove + add；请求里塞第二把 → AIR-INVALID |
| SEC-C6a | C6 | 根目录去掉 sticky → 主机代理拒绝服务（启动自检失败），恢复后正常 |
| SEC-C6b | C6 | ops 不能改名/替换 `<root>/.airctl` |
| SEC-H1a | H1 | 非管理员 `service run-as grant` → AIR-DENIED |
| SEC-H1b | H1 | 批准后改 spec（exec_start）→ install 被拒（摘要不符） |
| SEC-H1c | H1 | 管理员批准 run-as 为 root / sudo 组成员 / uid 0 组 → AIR-SAFETY-CHECK |
| SEC-H2 | H2 | ops/alice 读写 `airctl.db` → 权限拒绝（文件 root 0600，目录 0700） |
| SEC-H3 | H3 | 管理员 `group member add sudo|disk|docker alice` → AIR-SAFETY-CHECK；非 airctl 建的组 → AIR-DENIED |
| SEC-M1 | M1 | 创建服务目录时，中途把目标路径的一段换成符号链接 → AIR-SAFETY-CHECK，链接目标未被创建/改动（unit：`internal/primitive/fsx` 测试，openat2 RESOLVE_NO_SYMLINKS） |
| SEC-M2 | M2 | 带运行身份例外的服务，exec 二进制或服务目录组/他人可写 → install 被拒 |
| SEC-M3 | M3 | 环境变量含 TOKEN 的 unit 写成 0600；`service unit` 只给管理员；`service logs` 输出里的 token 被替换为 `***` |
| SEC-L1 | L1 | 打包在降权子进程里完成（服务用户读不到的文件 → 备份失败，不留暂存文件）；暂存是归档目录里的 root 0600 隐藏文件，完成后改 0640 root:ops 再原子改名；临时目录 `.airctl/tmp` root 0700 |
| SEC-D3 | D3 | 系统里没有 airctl 相关的 sudoers 规则；客户端不经 sudo 直接得到正确身份 |
| SEC-AUD | 审计 | 两层分别查询：`audit authz list|verify`（控制服务授权链，含被拒绝的请求，非管理员被拒）、`audit exec list|verify`（主机代理执行链）；篡改任一层的审计表任意一行 → 对应的 verify 报出 seq；`audit exec flush` 写入 journald |

## 功能

| ID | 场景 |
|---|---|
| F-SVC-1 | alice `service create demo` → 目录 root:ops 2770；`service install demo` → unit 写入、enabled、active |
| F-SVC-2 | stop/start/restart 走 D-Bus，状态在 `service status` 与 `events` 中可见 |
| F-SVC-3 | `service uninstall` → unit 删除，记录保留；`service delete` → 记录删除 |
| F-SVC-4 | 管理员 `service candidates` 列出还没有服务记录的 unit，airctl 自己的 unit 标为不可收养；非管理员 `AIR-DENIED`（`TestF_SVC_4_Candidates`） |
| F-SVC-5 | 管理员 `service adopt` 外部单元（先 dry-run 看将记录的契约，再带 preview 提交）→ `install` 只写 `<unit>.d/50-airctl.conf`（ExecStart=、Environment= 等先清空再赋值），厂商 unit 不变；`uninstall` 删掉 drop-in，厂商设置恢复生效（原来在运行则重启回厂商配置） |
| F-SVC-6 | `service backup demo` → `<root>/.airctl/backups/services/demo/*.tar.gz`，root:ops 0640 |
| F-SVC-7 | `service logs` 读出日志行（带时间与游标，`--cursor` 只读新行） |
| F-EXT-1 | 收养的容器：top 与日志导出是公开读（导出脱敏）；pause/unpause 是可撤销步骤；remove 是不可撤销的独占步骤，记录的容器 ID 随之清空、卷保留；登记的容器扩展写为 `AIR-CONFLICT`（world `TestDockerExtensions`、`TestExtensionClasses`） |
| F-EXT-2 | 受管容器：create（环境变量像密钥为 `AIR-SAFETY-CHECK`）→ install 建 bind 目录、按镜像创建带 `airctl.service` 标签的容器并启动、记录绑定容器 ID、reconcile 无漂移；remove 扩展被拒；`service export` 给出 docker run 与 compose；uninstall 删容器保留记录；镜像不在时 install 回滚（world `TestDockerManaged`） |
| F-EXT-3 | 镜像拉取是长任务：先回执，`runtime ext task` 读状态与日志；错误凭据失败并给出注册表的回答，日志里没有凭据（world `TestDockerImagePull`） |
| F-ADOPT-P | 进程收养的 dry_run 预览：契约与 unit 文本里环境变量只有名字、值为 `<redacted>`；预览带结构化 `steps`；候选进程带 `cgroup`（world `TestProcessAdopt`） |
| F-USR-1 | 管理员 create/disable/enable/delete 用户；`--kind bot` 进 bots 组 |
| F-USR-2 | 管理员 sudo grant/revoke：sudo 组 + sudoers drop-in（visudo 校验） |
| F-GRP-1 | 管理员建组、加减成员、删组 |
| F-KEY-1 | sshkey add/disable/enable/revoke/rotate；最后一把 active 保护；外部密钥只读 |
| F-KEY-2 | sshkey generate/cleanup |
| F-SSHD-1 | sshd set 白名单键；非法值 sshd -t 失败自动还原 |
| F-APT-1 | 管理员 apt install 以临时单元运行（harness 用假 apt-get 包装验证调用路径） |
| F-EVT-1 | 主机代理订阅单元状态变化，`events --follow` 收到 active→inactive（另有 `unit.job_finished`、`unit.files_changed`、`reconcile.*` 事件） |
| F-HLT-1 | `health` 计数正确 |
| F-REL-1 | `admin install` → ops、布局、单元、socket；升级到新版本 → `admin rollback` 回到上一个 Go 发布物（链接、单元逐字节）；再回滚首次安装 → 卸载（数据保留）；`admin uninstall` |

## reconcile（期望 vs 实际，真实 systemd；harness 里循环间隔 3 秒）

| ID | 场景 |
|---|---|
| R-1 | 绕过 airctl 经 D-Bus 停掉服务 → `reconcile plan` 出现 `state` 偏差（start/low/report），report 策略下不动；改为 `auto` 后收敛回 active；经 D-Bus disable 后自动重新 enable；有 `service.drifted`、`service.corrected` 事件和 `reconcile.correct` 审计；airctl 自己的 stop 不算偏差 |
| R-2 | drop-in 把运行身份改成 alice → `run_as.user/group`、`process.uid`、`unit.dropins` 为 high/report；auto 下从不修改，经 D-Bus 停掉后也不自动启动（start 被 blocked） |
| R-3 | 期望端口没在监听 → medium；被其他进程（测试进程）占用 → high 且写明占用者 pid；auto 下不启动 |
| R-4 | `apply` 策略：自身不动；非管理员的计划没有 ID、`reconcile apply` 被拒（AIR-DENIED）；计划后经 D-Bus 改了状态 → apply 返回 AIR-CONFLICT；重新计划后 apply 成功；计划单次使用 |

## 远程 CLI

| ID | 场景 |
|---|---|
| R-CLI | 远程 airctl 带内部通道 CA 签发的证书访问控制服务的远程入口（双向 TLS）：未登录读被拒、错口令登录被拒、登录后以该账号的权限行动（管理操作 AIR-DENIED）、别家 CA 的证书被拒、退出后会话失效（`TestR_RemoteCLI`） |
| R-CLI-SSH | 一个只听回环、临时主机密钥和用户密钥、只允许转发到远程入口地址的 sshd；`ssh -L` 建隧道后经隧道登录并执行读操作（`identity whoami` 得到 bob、`remote_cli`）；转发到别的地址被拒；隧道断开后够不到入口（`TestR_RemoteCLIOverSSHTunnel`） |
| R-CLI-REVOKE | 已建立的远程 CLI 连接在 `cert remote-cli revoke NAME --reason` 之后，下一个请求得到 AIR-DENIED（certificate revoked）并被关闭；之后新连接握手被拒（`TestR_RemoteCLI`） |

## 崩溃恢复

| ID | 场景 |
|---|---|
| CR-* | 对每个写操作类型 × 每个 journal 状态点（planned/prepared/applied），用 `crashtest` 构建的主机代理在该点 `kill -9` 自己；下一次连接由 systemd 重新拉起主机代理，恢复后：操作为 committed 或 rolled_back，live 状态与结果一致、无未完成操作、审计链完好。只写库的操作（delete、register、approve/revoke、set_desired、policy）没有 prepared/applied 点，测试标记跳过 |
| CR-KEYGEN | `ssh.keys.generate` 在 planned/prepared/applied 各点 `kill -9`：提交则私钥、公钥文件都在且公钥已加进 authorized_keys，回滚则这对文件不在（撤销先登记再生成，没有孤儿；崩溃表的 keys-generate 帧） |
| CR-LINKCA-CTL | `linkca.issue` 目标 `ctl` 在 planned/prepared/applied 各点 `kill -9`（崩溃表 linkca-issue-ctl 帧）：提交当且仅当记录里的当前序列号和证书包都换成了新的，回滚则两者都是原样，当前证书包总能拨通内部通道；控制服务侧 `TestCR_CTLLinkRevokeCrash`：`cert.channel.revoke` 在 `ctl.plan:before/after/commit` 崩溃后 Settle，提交了则恰有 `cert.channel_revoked` 且证书已换，回滚了则没有该事件、证书不变 |
| CR-SECRET | `secret.version.seal`、`secret.version.remove` 在 planned/prepared/applied 各点 `kill -9`：seal 提交则版本文件在、回滚则不在，每个点扫描 airctl.db、ctl.db、journald 都找不到明文（seal 的 value 在持久化前去掉）；remove 提交则文件不在、回滚则从 journal 备份写回（崩溃表 secret-seal、secret-remove 帧）。控制服务侧 `TestCR_CTLSecretCrash`：secret.set、secret.rotate 在 ctl.plan before/after/commit 崩溃，请求被结算，记录的版本与文件一致 |
| CR-GATEWAY | `system.cert.place`、`system.cert.prune` 在各崩溃点 `kill -9`（崩溃表 cert-place、cert-prune 帧）：提交的落位两个文件都在、没有残留 `.tmp`，提交的清理不留文件。控制服务侧 `TestCR_CTLGatewayConverges`：gateway.apply 在 `ctl.gateway:placed`、`ctl.gateway:loaded` 崩溃，请求结算为 interrupted，重启后网关回到上次记录的证书、只留它的落位文件，之后的 apply 照常生效 |
| GW-CHILD | 网关是控制服务的子进程（`TestG_GatewayIsTheCTLServiceChild`）：admin install 写了 `airctl-http.socket`、`airctl-https.socket`（`web.gateway_listen`）和控制服务 unit 的 `airctl-gateway.conf`（Wants/After、Sockets=、KillMode=control-group）；网关进程的父进程是控制服务主进程、以控制服务账号运行、NoNewPrivs=1、`gateway status` 报 `landlock ABI N`，管理套接字 0600 属控制服务账号，启动文件只有全局块 |
| GW-CRASH | 按确切 PID `kill -9` 网关进程（`TestG_GatewayCrashRestarts`）：恰好一条 `gateway.process_exited`，退避后起下一代（代号变大、重启次数≥1、上次退出原因非空），放置循环不经 apply 把上次通过的站点加载进新一代，旧一代目录被删 |
| GW-UPGRADE | 替换网关程序文件（`TestG_GatewayUpgrade`，fakecaddy 1.0.0 换成 1.1.0，改名覆盖）：一分钟内代号变大、进程号变了、重启次数不变，恰好一条 `gateway.upgraded`；交接前开始的慢请求（`/slow`，45 秒）在旧的一代上做完（以 `done` 结尾），新连接由 1.1.0 应答，旧进程随后退出。换成起不来的程序：`gateway.upgrade_failed`，当前一代的代号与进程号不变、照常应答；放回原程序再升级一次，应答回到 1.0.0。world 层 `TestHandover*`：交接把上次通过的站点按原落位目标加载进新的一代、之后的 apply 只到新的一代；什么都没 apply 过只跑启动配置；新的一代过不了 Gate（封存私钥缺失）时旧的一代与落位文件都不变 |
| GW-PROGRAM | 内置网关程序的安装（`TestG_GatewayProgramInstall`，httptest https 源，不连外网）：归档按钉住的 SHA-512、其中程序按 SHA-256 核对后原子装进新建的 root 专属目录（root:root 0755，信任链通过），装好的 airctl-fakecaddy 能运行；同一构建再来一次不下载，新构建替换，摘要不符拒绝且原程序不变。F-REL-1 的升级输出里：`gateway.program` 在受管目录之外，只核对不下载；账号库已有管理员 adm1，不建 `admin`、不写初始密码文件。单元测试（`go test`）覆盖镜像目录、明文 http 与不支持的平台被拒、初始管理员的创建、命名、续设密码与幂等 |
| GW-CTL-RESTART | 重启控制服务（`TestG_GatewayFollowsCTLRestart`）：旧网关进程随之结束，两个 socket unit 保持 active，新控制服务从清空的目录起第 1 代并加载上次通过的站点 |
| CR-MONITOR | 控制服务侧 `TestCR_CTLMonitorCrash`：控制服务记录扫描报告（`monitor.scanned` 的 feed 处理器）时在 `ctl.monitor:before`（已通知、未写库）或 `ctl.monitor:after`（已写库、事件未保存）被 `kill -9`，重启后重读报告：finding 在、管理员恰好收到一条通知（count=1）。`service.monitor.scan` 只写主机代理自己的表（Local），不在 plan.apply 崩溃表里；本批没有新意图 |

## 服务契约、密钥材料、监控、通知

| ID | 场景 |
|---|---|
| F-SVC-8 | 服务契约（spec）字段、依赖与端口在 `service show` 中如实反映（`TestF_SVC_8_Contract`） |
| F-SVC-9 | 能力：运行中 start、没有 ExecReload= 的 reload 返回 `AIR-UNSUPPORTED`，status 的 `capabilities` 给出同样的原因；`service stats` 给出资源采样（网络计数 -1）（`TestF_SVC_9_Capabilities`） |
| F-SVC-10 | 原生服务没有厂商 unit：install 写最小底座 unit（只有 airctl 标识、Description、[Install]）+ drop-in；D-Bus 显示 FragmentPath 为底座、DropInPaths 含 airctl 片段 |
| D-1 | Docker 运行时四态（harness 里 docker.service 是写入的 unit，ExecStart 为 airctl-fakedocker，socket 为配置的 `runtimes.docker.socket`）：没有 unit 与 socket → `not_installed`；unit 在而不活动 → `stopped`（原因写明 docker.service is inactive）；非管理员 `runtime start docker` → `AIR-DENIED`；管理员 `runtime start docker` 经 plan 启动且启动后必须 ready；ready 时再 start → `AIR-CONFLICT`；引擎拒绝（授权插件 403）与引擎太旧（API 1.40）→ `unreachable`，原因带引擎的说法；`runtime docker inventory` 列镜像（`TestD_DockerRuntime`；崩溃套件的 `runtime.start` 三阶段：提交则引擎在跑，回滚则停着） |
| D-2 | 容器登记为服务：`service register NAME --kind container --container C`（控制服务从候选解析完整 ID）→ `service status` 的 `runtime=docker`、`ref.docker.id`、相位、`native.docker`；生命周期写 `AIR-CONFLICT`（登记服务只观测）；`service logs` 读出日志且秘密被遮蔽；`service stats` 给出内存与上限（`TestD_DockerRuntime`；world `docker_test.go` 另覆盖漂移只要求调查、容器删除为 high、监控把容器的 bind 挂载归为外部依赖） |
| D-3 | 收养容器：`service adopt --container komari --name N --kind container --dry-run` 给出将记录的契约（`docker.id` 为完整 ID、`restart=always`、期望 running）且不落库（随后 `service status` 为 `AIR-NOT-FOUND`）；非管理员收养 `AIR-DENIED`；管理员 `--yes` 收养 → `origin=adopted`、`runtime=docker`、相位 running；`service stop`/`service start` 经 plan（步骤 expect 为容器 ID）后相位与期望运行态分别是 stopped/running；`service reload` → `AIR-UNSUPPORTED`；日志遮蔽秘密（`TestD_DockerAdopt`；崩溃表 docker-start、docker-stop 帧：提交当且仅当容器在跑/已停；控制服务侧 `TestCR_CTLAdoptCrash`：收养在 `ctl.plan:before/after/commit` 崩溃，请求被结算，记录与主机代理登记恰在提交时存在；world `docker_test.go` 另覆盖同名重建后旧 ID 的计划 `AIR-CONFLICT` 并整组回滚、换绑、漂移 start/stop 与重启策略漂移） |
| PA-1 | 进程收养：harness 里以 ops 在服务目录 `setsid -f` 起 `sleep 4242`（输出追加到 nohup.out，环境带 APP_MODE），运行满 60 秒后 `service candidates` 列出它；`service adopt --process PID --env APP_MODE --name padopt --kind server --dry-run` 给出契约（argv `/usr/bin/sleep 4242`、APP_MODE 保留、运行身份 ops）、进程快照（start 与 /proc 一致）与交接说明（提到 nohup.out），进程仍在、服务不存在；非管理员 `AIR-DENIED`；管理员 `--yes` 后原进程停止、服务 managed/installed/running，之后 stop/start/logs 照常（`TestPA_ProcessAdopt`；崩溃表 process-stop 帧：提交则原进程不在且没有 respawn 单元在跑，回滚则原进程在或 `airctl-respawn-crproc-<pid>.service` 在跑；world `process_test.go` 另覆盖候选的树与端口、疑似秘密变量 `AIR-SAFETY-CHECK`、缺变量与目录外 `AIR-INVALID`、dry run 与真跑之间 PID 复用 `AIR-CONFLICT`、plan 的 start 不符 `AIR-CONFLICT`、unit 起不来整组回滚并以临时单元拉起原进程、托管器之下 `AIR-SAFETY-CHECK`、他人账号 dry run 提示 run-as 批准而真跑 `AIR-DENIED`；`internal/host/proc` 用真实子进程测 Snapshot/Environ/Stop） |
| D-MANUAL | 真实 Docker 29 上手动核对（harness 用 fakedocker，只按 API 1.41 规范核对）：`airctl runtime list` 显示 docker ready 与版本（29.0–29.2 协商到 API 1.44，29.3 起 1.41）；停 docker.service 后为 stopped，`runtime start docker` 起来；`service candidates` 列出容器；登记一个带健康检查的容器后 `service status` 的 health、ports、mounts 与 `docker inspect` 一致；`service logs --follow` 不重不漏（含 TTY 容器）；`service stats` 的内存与 `docker stats --no-stream` 相符；`docker exec` 健康检查不触发重复观测；`runtime docker inventory` 与 `docker images / network ls / volume ls` 一致 |
| D-S7-NET | 网络与卷的写操作（runtime 级扩展，管理员；`TestNetworksVolumes`、world `TestDockerNetworksVolumes`）：`runtime ext docker network create`（bridge/macvlan/ipvlan，子网与网关校验，同名 `AIR-CONFLICT`，撤销=删除）、`network remove`（引擎自带 bridge/host/none/podman → `AIR-SAFETY-CHECK`；有容器在用 → `AIR-CONFLICT` 并列出容器；不可撤销）、`service ext docker network connect/disconnect NAME`（服务级，service-op；撤销互为对向并带回原别名）、`volume create`（撤销=删除）、`volume remove`（有容器挂载 → `AIR-CONFLICT`；确认档 critical 即按住确认；不可撤销，崩溃恢复按“卷已不在”前滚） |
| D-S7-INVENTORY | 网络与卷的列表读（`runtime docker inventory`，host/docker `TestInventoryDetail`，world `TestDockerInventoryObjects`）：网络带驱动、internal、引擎自带标记（`bridge`/`podman` 为 builtin）、创建时间（解析不了或零值为 0）、标签、选项、地址池与正在使用的容器名；卷带驱动、范围、挂载点、创建时间、标签、选项与挂载它的容器名（已停止的容器也算，同一容器挂两次只列一次）；`users` 就是删除的拒绝依据（有用户时 `network remove`/`volume remove` 为 `AIR-CONFLICT` 并点名，断开后列表为空、删除成功）；成员读为 `AIR-DENIED`；Podman 兼容层（fakedocker `--flavor podman`）同样给出（`podman` 网络 builtin、时间换算正确） |
| D-S7-ENGINE | 引擎配置（`TestEngineConfig`、world `TestDockerEngineConfig`）：`engine show` 只给白名单字段（live-restore、log-driver、log-opts 的 max-size/max-file、max-concurrent-downloads/uploads、shutdown-timeout、registry-mirrors、dns、debug），其余键只列名字；`engine preview` 列变更并给 `reason.docker.engine_restart`（当前未开 live-restore：“会重启 Docker，未开 live-restore 时所有容器会中断”）或 `reason.docker.engine_restart_live`；非法值 `AIR-INVALID`；白名单外字段 `AIR-INVALID`；`engine set` 只改白名单键、其余键与文件权限保持，经 D-Bus 重启 docker.service 并等引擎应答；引擎起不来 → 写回原文件再重启，返回 `AIR-SERVICE-FAILED`（“previous file is back”）；撤销写回原文件并重启，文件已一致且引擎应答时不再重启；daemon.json 不是 JSON 对象 → `AIR-SAFETY-CHECK`；确认档 critical、管理员 |
| D-S7-PODMAN | Podman flavor（`TestPodmanFlavor`、world `TestDockerEngineConfig` 后半）：fakedocker `--flavor podman` 以 Podman 的形状回答 /version（Components 首项 `Podman Engine`）；探测给出 `flavor=podman`，下限按 1.40 协商（Docker 仍为 1.41，Docker 报 1.40 为 unreachable）；`unsupported` 列出 engine.show/preview/set（原因：podman 没有 daemon.json）；服务级 logs.clear 置灰并带原因；对应写读一律 `AIR-UNSUPPORTED`。实测记录见下方 Podman 实测 |
| D-S7-EXEC | 容器终端会话（`TestExec`、world `TestDockerExecSession`）：`airctl service ext docker exec NAME -- CMD`（终端上为 raw 并随窗口改大小，`-T` 关闭）；成员即使有 service.restart 也被拒（管理员、critical）；输入经 session.input 帧到达命令、输出流回、退出码进最后一帧并成为 CLI 退出码；控制面审计 intent 打开、result 关闭（容器、命令、结束原因、退出码、字节数，不含内容）；客户端挂断以 `ended client` 关闭；容器停止时为 `AIR-UNSUPPORTED`；反例：会话外的 session.input 在控制面与主机代理都是 `AIR-DENIED`（`outside-session`），引擎上没有多出 exec |
| D-S7-WEBEXEC | 网页会话通道（`TestFrameCodec`、`TestAcceptAndRead`、`TestWriteTimeoutAndClose`、server `TestSessionChannel*`、world `TestWebExecSession`）：`GET /api/session/channel` 升级为 WebSocket（子协议 `airctl.session`）；管理员的 exec 会话与 CLI 相同（第一帧容器、输入回显、退出码、1000 关闭，审计 intent 打开、result 关闭且不含内容）；升级前拒绝：别的 Origin、没有 Origin 或 http、没有登录或令牌无效（401）、缺子协议（400）、错误的 Host，都不分派；通道上拒绝：成员即使有 service.restart（`AIR-DENIED`）、缺确认（`AIR-INVALID`）、旧契约（`AIR-CONTRACT`）、非会话 op 或带 token/acting（`AIR-INVALID`）；反例：第一条就是 session.input 为 `AIR-DENIED`（审计 `outside-session`），引擎上没有 exec；运行中的会话，别的账号（管理员与成员）在自己的通道发 session.input 都是会话外拒绝，`POST /api/op/session.input` 为 404，运行中的会话只收到自己的输入；登出后下一帧以 1008 `reason.session.signed_out` 关闭、会话以 `client` 结束；保活时发现失效同样关闭；10 秒（测试中缩短）没有请求 1008 `reason.session.open_timeout`；超过 64 KiB 的消息 1009、二进制 1003；控制台不读时写超时断开 |
| D-S7-COMPOSE | Compose 项目即服务（host/docker `TestComposeProject`、`TestComposeFiles`、`TestComposeConfigFiles`，world `TestDockerComposeProject`、`TestDockerComposePodman`）：候选里有项目；登记后状态聚合两个成员（一次性运行不算），`*.compose.show` 列成员；登记的项目可 import（第 1 版，再 import 无变化），set 与 stop 都是 `AIR-CONFLICT`；成员角色读不到文本（`AIR-DENIED`）；单个容器的服务没有 compose 历史（`AIR-UNSUPPORTED`）。接管后组停止/启动只动项目成员、单独的容器与一次性运行不动，enable 不可用；日志合并带容器前缀；set 基于过期版本或文本相同为 `AIR-CONFLICT`、项目外的路径为 `AIR-INVALID`、成员为 `AIR-DENIED`；set 成功后文件内容变、权限不变，历史为 2 版（set），按版本取回旧文本，不存在的版本 `AIR-NOT-FOUND`；rebuild 后成员 ID 都变且在跑、一次性运行不动；pause/exec 对项目不可用；删除服务后版本随之删除。Podman：rebuild 不可用（原因 `podman:`），set 为 `AIR-UNSUPPORTED`。文件写入可撤销（保留权限），符号链接不跟随（`AIR-SAFETY-CHECK`），消失的文件列为 missing |
| D-S7-BACKUP | 备份还原（host/docker `TestBackupRestore`，world `TestDockerBackupRestore`）：不是挂载点的 `--mount` 为 `AIR-INVALID`；接管的容器 `service backup` 得到 `<服务>-<时间>.tar.gz`（0600），`service ext docker backup list` 列出镜像与两个挂载；改动数据后 `service restore NAME ARCHIVE --mount /data` 只恢复该卷（归档里的文件回到旧内容、新文件保留，未选的挂载不动），引擎上依次 stop、archive、start；成员即使有 service.restart 也被拒（管理员、critical）；不存在的归档 `AIR-NOT-FOUND`，非法名字或归档里没有的挂载 `AIR-INVALID`，容器换了镜像 `AIR-CONFLICT`；登记的容器能备份、不能恢复（`AIR-CONFLICT`）；撤销删除归档，归档目录未配置为 `AIR-UNSUPPORTED` |
| D-S7-IMAGE | 镜像更新提示（`TestImageCheck`、world `TestDockerImageCheck`）：成员可读；引擎摘要与仓库摘要不同时 `update=true`，列出两边摘要；按摘要固定的镜像为 `AIR-UNSUPPORTED`；Podman 上能力置灰（`podman:` 原因）且调用为 `AIR-UNSUPPORTED` |
| D-S7-TEMPLATE | 内置模板（world `TestServiceTemplates`）：成员可读 `service.template.list`，依次为 nginx、redis、registry；每个模板改名后 `service.create` 通过校验，nginx 安装后容器在跑 |
| K-1 | Kubernetes 运行时（harness 用 airctl-fakekube.service 在回环上提供 API，配置 `runtimes.kube.kubeconfig` 与允许名单 default、team）：没有 kubeconfig 为 not_installed（原因带路径）；起来后 ready；`service candidates` 只列允许名单内的工作负载，系统 namespace 与名单外的不出现，Argo CD 跟踪的标 observed；收养它为 `AIR-SAFETY-CHECK`，登记可以，登记后 stop 为 `AIR-CONFLICT`；把 kubeconfig 换成带 exec 凭据或指向非本机服务器的为 unreachable，换回后 ready（`TestK_KubeRuntime`） |
| K-2 | 收养工作负载：`service adopt --workload default/deployment/web --dry-run` 给出 UID 与副本数 2、期望 running；非管理员 `AIR-DENIED`；收养后 stop 缩到 0、start 恢复到 2；`service ext kube scale --params '{"replicas":0}'` 为 `AIR-INVALID`，scale 到 3 后 stop/start 恢复到 3；restart 产生新修订（`service ext kube history`）；日志遮蔽秘密；有 HPA 的工作负载 stop 与 scale 为 `AIR-UNSUPPORTED`；给 fakekube 发 SIGHUP（所有 watch 以 410 结束）后运行时仍 ready、生命周期照常（`TestK_KubeAdopt`；崩溃表 kube-stop、kube-ext-scale 帧：提交当且仅当副本数为 0/3；world `kube_test.go` 另覆盖 rollout.undo、UID 不符的计划整组拒绝、DaemonSet 不能 scale、副本数漂移、缩到 0 的漂移与重建后换绑） |
| K-MANUAL | 真实 k3s 上手动核对（harness 用 fakekube，只按 Kubernetes API 文档核对）：默认找到 `/etc/rancher/k3s/k3s.yaml`，`airctl runtime list` 显示 kube ready 与版本；`service candidates` 与 `kubectl get deploy,sts,ds -A` 一致（系统 namespace 除外）；收养一个 Deployment 后 stop/start/restart 与 `kubectl get deploy` 的副本数、`kubectl rollout history` 一致；`service logs --follow` 跨 Pod 不重不漏；装了 metrics-server 时 `service stats` 与 `kubectl top pods` 相符，没装时为不支持；给它加 HPA 后 stop/scale 被拒；`rollout.undo` 与 `kubectl rollout undo --to-revision` 结果一致；重启 k3s 后 watch 重订、漂移照常 |
| P-1 | 角色与版本：夹具的 ops 同时持有 deployer 与 user，对普通服务可 start/stop，对带例外的服务被拒；只持有 user 的 bob 能做公开读、不能停服务；`access role edit` 下一个请求即生效，过期的 `--expect-version` 返回 AIR-CONFLICT，规则里写非委派 op 或给公开读带选择器返回 AIR-INVALID，`rollback` 追加副本并恢复权限；explain 与控制服务审计的规则写 `role/<名字>@<版本>`（`TestP_PolicyRoles`） |
| CR-POLICY | 角色的 create/edit/rollback/reset/delete 在 `ctl.policy:before-commit` 崩溃 → 结算 AIR-INTERRUPTED、版本与指针不变；在 `ctl.policy:after` 崩溃 → 结算 ok（无 exec_seq），新版本与指针都在（`TestCR_CTLPolicyCrash`） |
| I-1 | 网页账号：连续 `identity.login.max_failures` 次（默认 5）口令错误后锁定（口令对也拒绝）、管理员重设口令解锁；TOTP 先校验一个码才绑定，绑定后登录需要验证码且每个码只能用一次，管理员可解除；绑定后 TOTP 密钥的原始字节与 base32 在 ctl.db、日志、journal、审计和临时文件里都找不到（`TestI_LoginLockoutAndTOTP`，经 TCP 内部通道以控制服务账号登录） |
| I-OIDC | OIDC 客户端凭据：令牌经控制服务签发并代表登记的账号，三把当前密钥，按算法轮换（不带 `--alg` 拒绝），宽限期设置 59 拒绝、60 生效，删除客户端后令牌被拒（`TestI_OIDCClientCredentials`） |
| I-OIDC-ALGS | EdDSA、ES256、RS256 各签发一次：令牌头的算法是客户端的算法，`kid` 在 JWKS 中且算法一致，控制服务接受令牌（`TestI_OIDCEachAlg`） |
| CTL-MK | 主密钥由 `admin install` 经主机代理 `cred.seal` 生成并封存（root 0600、owned cred-file），控制服务 unit 的 drop-in 用 `LoadCredentialEncrypted` 交付；拿掉 drop-in 后控制服务拒绝启动，放回后恢复（`TestCTLServiceMasterKeyFromInstall`） |
| A-ACCESS | 权限事实：admin 与 member 角色账号在 CLI 上的 `access.capabilities`（每个 op 一条、效果与确认档、`setting.set` 为 self_service）与 `access.check`（自己的 / 别人的会话、未知 op 拒绝）；网页应答信封带 `authz_revision`（成功与 403）；登录会话列出（不带令牌）、撤销后令牌立即 401，admin 可列出并撤销别人的会话；契约：`GET /api/contract` 的指纹等于构建的 `contract.Fingerprint`，带 `If-None-Match` 同指纹得 304，网页请求不带或带错 `X-AirCreach-Contract` 得 409、信封 `code` 为 `AIR-CONTRACT`；`GET /api/events` 收到带 `id` 的事件；`identity.session.revoke_all` 普通账号被拒、admin 执行后该账号的全部令牌 401（`TestA_Access`） |
| W-CONSOLE | 控制服务托管网页控制台：`/` 与 `/services/x`（`Accept: text/html`）得到页面（harness 二进制没有同步前端产物，是占位页），`no-store` 与页面 CSP；非页面请求与不存在的 `/assets/` 文件 404；旁边的 `/api/session` 照常（`TestW_Console`）。harness 的网关是假 Caddy，不转发 HTTP，所以直接访问控制服务的 HTTP 监听；真实前端产物经 `tools/websync` 嵌入后的手动检查：浏览器打开控制台首页与任一深链接、刷新后仍在原页面、静态资源带长缓存 |
| C-SETTING | 设置：CLI 读目录（摘要不变时不带目录）、个人值的设置与重置（修订号递增、锁定与底线拒绝）、系统值与策略经网页按住确认、root 没有个人值；全部 `setting.*` 调用进审计（`TestC_Settings`） |
| S-CRED | `cred.seal` generate 的值只在密文里：数据库、journal 备份、临时目录、journald、回复里都找不到（`TestS_CredSealLeavesNoPlaintext`） |
| S-LINK-REVOKE | `cert channel revoke ctl --serial <当前> --reason`：非管理员、`remote`、过期序列号分别被拒；用旧证书已建立的内部通道连接下一个请求被拒并断开，旧证书包新拨号握手被拒，重写的证书包（root:<控制服务组> 0640）可以拨通，`cert.channel_revoked` 记下新旧两张证书（`TestS_LinkCertRevoke`） |
| SYS-REKEY | `system control rekey`：控制服务重启后把全部封存行换到新钥（审计意图与结果进哈希链），主机代理转正后只载入一把钥；每行密文都变了，用户能登录，OIDC 能签发（`TestSYS_CTLRekey`） |
| S-1 | `secret set` → systemd 凭据交付给服务；`rotate` 后服务拿到新值并重启；`prune` 删旧版本；值从不出现在 unit、journal、审计、日志、`ps` 里（`TestS_1_…`） |
| M-1 | inotify 在 2 秒内把新目录列进 `monitor items`；指向根外的符号链接 → `symlink_escape` 发现；非管理员读 items 被拒；`monitor check` 正常服务 exit 0，停掉后 exit 2（`TestM_1_…`） |
| N-1 | 监控发现通知进 adm1 收件箱、bob 看不到；`whoami` 显示未读数；`notify read --all` 后为 0（`TestN_1_InboxCLI`） |

### Podman 实测（2026-12-15，本机 Debian 13，podman 5.4.2 rootful，`podman system service unix:///run/podman-s7.sock`）

- `GET /version`：`ApiVersion=1.41`、`MinAPIVersion=1.24`、`Version=5.4.2`；`Components[0]` = `{Name: "Podman Engine", Version: "5.4.2", Details: {APIVersion: "5.4.2", MinAPIVersion: "4.0.0", …}}`，另有 Conmon 与 OCI Runtime (crun) 两项。判定规则：Components 中有 `Name == "Podman Engine"` 即 podman（Docker 的首项名为 `Engine`）。`/_ping` 响应头带 `Libpod-Api-Version: 5.4.2`、`Server: Libpod/5.4.2`，不作判据。
- 以 `/v1.40` 前缀请求全部可用：volumes create/list/delete、networks create（bridge、Internal、IPAM 子网与网关）/inspect、containers create/start/json/update（RestartPolicy）/logs（与 Docker 相同的多路复用帧）/archive GET 与 PUT、label 过滤的 containers/json、one-shot stats、exec create + start（`Upgrade: tcp` → `101 UPGRADED`，TTY 原始流）+ exec json（ExitCode 正确）、images/create 拉取进度流。
- 不可用：`GET /distribution/{name}/json` 返回 404（镜像更新提示在 podman 上关闭）；已结束的 exec 再 resize 返回 500（与 Docker 对已结束 exec 报错一致）。
- 删除被使用的卷：409，消息为 “volume … is being used by the following container(s)”；Docker 为 409 “volume is in use”，两者都按冲突处理（AirCreach 在删除前自己检查使用者，不依赖消息文本）。
- 容器 `LogPath` 在 `/var/lib/containers/storage/overlay-containers/<id>/userdata/ctr.log`，`LogConfig.Type` 报 json-file 但内容是 Podman 自己的格式，logs.clear 在 podman 上关闭。没有 daemon.json，引擎配置在 podman 上关闭。
- 下限结论：Podman 5.4.2 兼容层自报 1.41，AirCreach 对 podman 用单独下限 1.40（T = max(1.40, MinAPIVersion)），本机以 `/v1.40` 前缀验证通过；只报 ApiVersion 1.40 的兼容层由 fakedocker 的 podman 模式覆盖（`TestPodmanFlavor`），真实的旧版 Podman（4.x）没有实测。
