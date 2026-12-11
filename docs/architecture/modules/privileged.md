# Phase 14：全局资源的特权访问

> 来源：原 `docs/ARCHITECTURE-ssh-systemd.md` §14（§14.1–§14.7），Phase 15 拆分时原文搬运，未改内容（落地记录另见 `history/`，指针行注明）。
>
> § 编号是原文编号，保留用于追溯；新旧对照见 `docs/architecture/README.md`。

## 14. Phase 14：全局资源的特权访问（2026-12-11）

### 14.1 问题：全局资源能不能默认提权

Docker socket（`/var/run/docker.sock`，`root:docker 0660`）、systemd、系统文件
都在 root 手里。`docker` 组现在是空的，ubuntu 与 ops 都不在组里，`docker ps`
直接报 permission denied，`sudo docker ps` 才能看到容器。于是漂移里 9091、
3000 两个 docker-proxy 监听一直报 `unattributed_listener`（“当前用户无
Docker 访问权限，无法确认归属”）。用户问：这种针对全局资源的，能不能默认提权？
还是怎么设计？

答案是：**不能默认提权。** 默认提权等于：任何一个 airctl 的 bug、任何一次误操作，
都直接是 root 级别的破坏；审计也失去意义——反正都是 root，谁干的、分不出来；
而 docker 组约等于 root（能进 docker 组的人，挂个宿主机目录就能拿到 root），
默认把人加进 docker 组，等于默认给了 root，还不如直接给 root。

### 14.2 规则：不默认提权

- airctl 平时以 ops 用户跑，只碰自己有权限的东西；读清单、读状态、算漂移都不用 root。
- 提权只走一个口子：特权入口（`_privileged` helper）。sudoers 只允许一件事：
  `ops` 免密跑 `airctl _privileged`，不带任何参数，参数是 JSON 从 stdin 传进去的。
  入口跑起来是 root，但先校验、再干活：动作在白名单里、参数合法、无 shell、
  干完备份、原子写、验证、失败回滚；每一次提权写操作都记进审计日志。
- 不以 root 跑 airctl，不包一层 `sudo docker`，不默认把任何用户加进 docker 组。
  docker 组的去留是用户的一个待定选择（见 14.7），没选之前不动。

### 14.3 全局资源分类

全局资源先分类，再给权限：

- **只读探针**（`docker ps` / `docker inspect`、看监听端口、读 unit 状态）：
  最低权限，先做。本期只做这一类。
- **改状态的动作**（启动、停止、删除容器、改系统文件、写 unit）：要走 plan /
  apply + `--yes`，不能悄悄做。本期不做，见 14.7。

### 14.4 两个只读动作（白名单）

都在 `airctl_pkg/platform/privileged_ops.py::dispatch()` 里，沿用 Phase 8 的
显式 root 协议（每个 payload 显式带 `root`，root 侧在分发前校验与 helper 自身
配置的根一致；sudoers 不用改，`_privileged` 入口已经覆盖新 action）：

- **`docker.list_containers`**：除显式 `root` 外不接受任何参数。固定跑
  `docker ps -a --format <Tab 分隔格式>`，有容器再固定跑
  `docker inspect -f {{.Name}} {{.State.Pid}} {{json .NetworkSettings.Ports}}`。
  只返回解析后的容器名、镜像、状态、是否 running、已发布端口、主进程 PID。
  inspect 的 `-f` 只取 Name / State.Pid / NetworkSettings.Ports——不取 Env、
  不取挂载、不取完整配置，秘密不可能从这里流出。docker 不可用（命令不存在、
  daemon 未起、返回非 0）时返回 `available=False`，不抛错，调用方按降级处理；
  这是读探针，不是写操作。
- **`docker.inspect_container`**：只接受 `name` 与 `root`。名字先过白名单
  `_DOCKER_NAME_RE`（`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`，首字符须为字母
  或数字），再作单个 argv 元素传，不进 shell。只返回 Name / PID / 已发布端口
  （与 `list_containers` 同一口径）。容器不存在返回 `found=False`，不抛错；
  docker 不可用时同样 `found=False`。

两个动作都**永远不做**的事：不进 shell、不接受额外参数、不 `exec`、不读日志、
不取 Env / 挂载 / 完整配置、不加 `--privileged`、不挂卷。解析是纯函数
（`airctl_pkg/platform/probes/docker_probe.py`：`parse_ps` / `parse_inspect` /
`merge_inspect`），特权通道与直接跑共用这一处，不各写一套。`collect()` 先走
特权通道，失败再直接跑 docker（ops 故意不在 docker 组，直接跑通常因权限失败，
降级并明说；docker 命令本身不存在时同样降级，不让整个 `status` 失败）。

### 14.5 读探针的审计处理（与原简报的偏差）

原简报说“每一次提权都记进审计日志”，读探针**不是**这样做的——这是有意的偏差，
不是遗漏：

- Phase 9 定下的规则是**只审写操作与拒绝，不审读操作**。读探针每轮观测都要跑，
  逐条进审计会把 hash 链刷爆（一次 `status` 就多出几条），而且读操作本身不改
  状态，没有可审计的“改了什么”。
- 替代做法：每轮观测经特权通道读过的全局资源，只在快照
  `observed.json` 的 `privileged_reads` 里记一次（一次观测记一次，不逐条记），
  `airctl status` 把它打出来（“== 特权读取（只读，经 _privileged helper，
  白名单动作）==”一节）。提权使用情况可查，但不进审计日志。
- 特权**写**操作仍按写命令逐条进审计（`command_span`），这条不变。
- 实现位置：`airctl_pkg/services/observer.py`（唯一编排点，见 14.5 上面的注释）；
  `docker_probe.DockerScan.via_privileged` 标记容器列表是否经特权通道拿到。

### 14.6 归属结果（live）

- `airctl status` 现在打“== 特权读取 ==”一节：`net.listen`（listening sockets）
  与 `docker.list_containers`（docker），都是 ok。
- 9091、3000 两个 docker-proxy 监听现在归属到 `gateway`（`observed.json` 的
  listeners 里 `service: gateway`），并发出两条
  `service.unattributed_listener.resolved` 事件（统一日志 seq 54、55，
  2026-12-11T04:47:19+00:00）。
- 漂移 **7 项 → 5 项**：消失的是两条 `unattributed_listener`；剩下 5 项是
  `unregistered_dir`（telegram-bot 目录）、`undeclared_port`（gateway 的 2019）、
  3 条 `unregistered_external_unit`（1panel-agent 与两个 snap oracle-cloud-agent）。
  2019 仍是 `undeclared_port`——它已归属到 gateway（caddy 进程），只是清单没申报，
  归属与申报是两回事。

### 14.7 不在范围内（明确不做）

- **docker 写动作**（start / stop / rm / exec / logs）：以后要加，得先加白名单、
  再加 plan / apply + 审计 + 用户点头。
- **把用户加进 docker 组**：用户的一个待定选择（之前给过三个选项：只加 ubuntu、
  ubuntu 与 ops 都加、先不加），没选之前不动。docker 组约等于 root，这不是
  技术默认值，是安全决定。
- **以 root 跑 airctl、包一层 `sudo docker`**：这就是默认提权，不做。
- **改 sudoers**：本期没改，`_privileged` 入口已覆盖新 action。

> 落地记录已移至 [Phase 14 落地记录：全局资源的特权访问](../history/phase-14-privileged.md)，此处只留指针，不重复内容。
