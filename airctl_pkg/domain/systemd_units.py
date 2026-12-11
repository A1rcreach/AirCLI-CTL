"""systemd unit 分类与 drift：纯函数，不碰 I/O、不 import platform。

设计依据：docs/ARCHITECTURE-ssh-systemd.md §4。

分类只看两点，不凭 ExecStart 路径猜：
- unit 名是 airctl-*.service → managed（airctl 托管）
- unit 在清单的 service_unit 里但不是 airctl-* → external（软件自装）
- 其余 → system（发行版/云镜像自带），按 FragmentPath 再分：
  /etc/systemd/system/ 下的是本地装的（external），/usr/lib 下的是厂商的。

restart_loop 阈值暂定 NRestarts >= 5（设计开放问题 Q7，待用户确认）。
"""
from dataclasses import dataclass, field

# 发现阶段逐个查状态的 unit：托管的、清单登记的、以及 sshd 相关的。
# 其余系统 unit 只列名，不逐个 systemctl show（见 systemd_discovery）。
NAMED_SYSTEM_UNITS = (
    "ssh.service",
    "ssh.socket",
    "containerd.service",
    "systemd-resolved.service",
    "rpcbind.service",
    "docker.service",
)

# restart_loop 的暂定阈值：设计 Q7 未决，先用 10 分钟内 5 次重启。
# systemctl show 只给累计 NRestarts、没有时间窗口，所以窗口版检测
# 读 journalctl --since "10 minutes ago" 数 "Started" 行（见
# count_started_in_window）；累计值 >= 5 只作为 journal 不可用时的
# 后备判定。两者都标明是暂定值，Q7 确认后只改这两个常量。
RESTART_LOOP_THRESHOLD = 5
RESTART_LOOP_WINDOW_MINUTES = 10
RESTART_LOOP_WINDOW_THRESHOLD = 5

# 日志脱敏：含这些标记的行只输出 "[已脱敏]"，不打印值。
# komari-agent 的 ExecStart token 就是现成的例子。
_SENSITIVE_MARKERS = ("token=", "api_key", "apikey", "password", "secret",
                      "authorization:")


@dataclass
class UnitObservation:
    """一个 unit 的观测结果（快照里 units[] 的一条）。"""

    unit: str
    origin: str = "unknown"  # managed | external | system | unknown
    load_state: str = "unknown"  # loaded | not-found | masked | unknown
    active_state: str = "unknown"  # active | inactive | failed | unknown
    sub_state: str = ""
    fragment_path: str = ""
    main_pid: int | None = None
    n_restarts: int = 0
    need_daemon_reload: bool = False  # 磁盘改过、未 daemon-reload
    unit_hash: str = ""  # unit 文件 sha256（外部 unit 也记，供 unit_changed 对照）
    in_manifest: bool = False
    service: str | None = None  # 清单里登记它的服务名，没有则 None
    probed: bool = False  # 是否逐个查过 systemctl show（系统 unit 默认不查）


def is_restart_loop(n_restarts, threshold=RESTART_LOOP_THRESHOLD):
    """累计重启次数是否达到 restart_loop 阈值（暂定值，见上）。"""
    try:
        return int(n_restarts) >= threshold
    except (TypeError, ValueError):
        return False


def count_started_in_window(journal_text):
    """数 journal 文本里 "Started " 的行数（一次成功启动记一行）。

    journalctl -u <unit> --since "10 minutes ago" 的输出传进来；
    返回窗口期内的启动次数，供 restart_loop 窗口版判定用。
    """
    count = 0
    for line in (journal_text or "").splitlines():
        if "Started " in line:
            count += 1
    return count


def restart_loop_in_window(journal_text, threshold=RESTART_LOOP_WINDOW_THRESHOLD):
    """窗口期内启动次数是否达到阈值（暂定：10 分钟 5 次，Q7 未决）。"""
    return count_started_in_window(journal_text) >= threshold


def redact_log_line(line):
    """含敏感标记的日志行只输出占位符，不打印值。"""
    lowered = line.lower()
    if any(marker in lowered for marker in _SENSITIVE_MARKERS):
        return "[已脱敏]"
    if " -t " in line:
        # komari-agent 式 ExecStart：-t 后面是 token，只留命令头。
        return line.split(" -t ", 1)[0] + " -t [已脱敏]"
    return line


def redact_logs(text):
    """逐行脱敏，返回脱敏后的日志文本。"""
    return "\n".join(redact_log_line(line) for line in (text or "").splitlines())


def parse_systemctl_show_full(unit, text):
    """解析 `systemctl show <unit> -p LoadState,ActiveState,SubState,
    FragmentPath,MainPID,NRestarts,NeedDaemonReload` 的输出。"""
    fields = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()
    pid = fields.get("MainPID", "0")
    try:
        pid = int(pid)
    except ValueError:
        pid = 0
    try:
        n_restarts = int(fields.get("NRestarts", "0"))
    except ValueError:
        n_restarts = 0
    return UnitObservation(
        unit=unit,
        load_state=fields.get("LoadState", "unknown") or "unknown",
        active_state=fields.get("ActiveState", "unknown") or "unknown",
        sub_state=fields.get("SubState", ""),
        fragment_path=fields.get("FragmentPath", ""),
        main_pid=pid if pid > 0 else None,
        n_restarts=n_restarts,
        need_daemon_reload=fields.get("NeedDaemonReload", "no") == "yes",
        probed=True,
    )


def parse_list_unit_files(text):
    """解析 `systemctl list-unit-files --type=service --no-legend`，
    返回 [(unit, state)]，只要 .service 结尾的行。"""
    result = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(".service"):
            result.append((parts[0], parts[1]))
    return result


def classify_unit(unit, managed_units=(), external_units=(),
                  fragment_is_local_file=False):
    """给一个 unit 定 origin。managed_units 是清单里 airctl 托管的 unit
    名集合（目前为空），external_units 是清单里登记的外部 unit 名集合。

    规则：airctl-* → managed；清单登记的外部 unit → external；
    FragmentPath 在 /etc/systemd/system/ 下且是真实文件（不是指向
    /usr/lib 的别名软链）→ external（本地装的软件自己建的 unit）；
    其余一律 system（发行版/云镜像自带）。不凭 ExecStart 猜归属。
    """
    if unit.startswith("airctl-") and unit.endswith(".service"):
        return "managed"
    if unit in set(external_units):
        return "external"
    if fragment_is_local_file:
        return "external"
    return "system"


def local_unit_file(fragment_path):
    """/etc/systemd/system/ 下的 unit 文件路径（是不是真实文件由调用方
    用 stat 判断，别名软链不算本地 unit）。"""
    return fragment_path.startswith("/etc/systemd/system/")


def diff_units(observations, records):
    """对照观测到的 unit 与清单，返回 DriftItem 列表。

    observations: list[UnitObservation]（含 load_state=not-found 的
    清单 unit）；records: 清单 InstallRecord 列表。
    只对逐个查过状态（probed）的 unit 报 unit_not_loaded /
    unit_inactive / unit_changed / restart_loop；没查过的不下结论。
    """
    from .observed import DriftItem

    drift = []
    manifest_units = {r.service_unit: r for r in records if r.service_unit}
    observed_names = {obs.unit for obs in observations}
    for obs in observations:
        if obs.origin == "managed" and not obs.in_manifest:
            drift.append(DriftItem(
                "unregistered_unit", "error", obs.service,
                f"磁盘上有 airctl 托管 unit {obs.unit}，清单里没有登记。"))
        elif obs.origin == "external" and not obs.in_manifest:
            drift.append(DriftItem(
                "unregistered_external_unit", "info", obs.service,
                f"发现外部 unit {obs.unit}，清单里没有登记（可登记为 external，"
                f"airctl 不接管它）。"))
        if not obs.probed:
            continue
        if obs.load_state == "not-found":
            if not obs.fragment_path:
                # 磁盘上没有这个 unit 文件：清单登记了、文件不存在。
                drift.append(DriftItem(
                    "missing_unit", "error", obs.service,
                    f"清单登记的 unit {obs.unit} 在磁盘上不存在"
                    f"（{'服务 ' + obs.service + ' ' if obs.service else ''}"
                    f"LoadState=not-found）。"))
            else:
                drift.append(DriftItem(
                    "unit_not_loaded", "warn", obs.service,
                    f"unit {obs.unit} 未加载（LoadState=not-found），"
                    f"文件在 {obs.fragment_path}。"))
            continue
        if obs.need_daemon_reload:
            drift.append(DriftItem(
                "unit_changed", "warn", obs.service,
                f"unit {obs.unit} 的文件在磁盘上改过、尚未 daemon-reload"
                f"（NeedDaemonReload=yes）。"))
        record = manifest_units.get(obs.unit)
        if record is not None and record.status == "active" \
                and obs.active_state != "active":
            drift.append(DriftItem(
                "unit_inactive", "warn", record.name,
                f"清单状态是 active 的服务 {record.name}，unit {obs.unit} "
                f"当前是 {obs.active_state}。"))
        if is_restart_loop(obs.n_restarts):
            drift.append(DriftItem(
                "restart_loop", "error", obs.service,
                f"unit {obs.unit} 已重启 {obs.n_restarts} 次（暂定阈值 "
                f"{RESTART_LOOP_THRESHOLD} 次，见设计开放问题 Q7），"
                f"可能在反复失败重拉。"))
        if record is not None and getattr(record, "unit_hash", "") \
                and obs.unit_hash and record.unit_hash != obs.unit_hash:
            drift.append(DriftItem(
                "unit_changed", "warn", record.name,
                f"unit {obs.unit} 的文件 hash 与清单登记的不一致"
                f"（磁盘上的 unit 被改过）。"))
    for unit, record in manifest_units.items():
        if unit not in observed_names:
            drift.append(DriftItem(
                "missing_unit", "error", record.name,
                f"清单登记服务 {record.name} 的 unit {unit} 在磁盘上不存在。"))
    return drift


# ---------------------------------------------------------------------------
# Phase 7：收编迁移用的 unit 文件解析（纯函数）
# ---------------------------------------------------------------------------

def parse_unit_service_section(text):
    """解析 unit 文件的 [Service] 段，返回 dict。

    只取收编需要的键：ExecStart（argv tuple，systemd 引号规则用
    shlex 拆）、User、Group、WorkingDirectory、Restart、Environment
    （dict，可多行）。其他键忽略。没有 [Service] 段时返回空 dict。
    解析出的 ExecStart 可能含秘密参数——调用方只在内存里处理，
    永不记进清单/日志/文档（见 services/service_adoption.py）。
    """
    import shlex

    section = {}
    in_service = False
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_service = line == "[Service]"
            continue
        if not in_service or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key == "ExecStart":
            try:
                section["exec_start"] = tuple(shlex.split(value))
            except ValueError:
                section["exec_start"] = ()
        elif key in ("User", "Group", "WorkingDirectory", "Restart"):
            # WorkingDirectory 归一化为 working_directory（与 ServiceSpec
            # 的字段名一致；不要写成 workingdirectory）。
            section[{"user": "user", "group": "group",
                     "workingdirectory": "working_directory",
                     "restart": "restart"}[key.lower()]] = value
        elif key == "Environment":
            env = section.setdefault("environment", {})
            try:
                parts = shlex.split(value)
            except ValueError:
                parts = [value]
            for part in parts:
                if "=" in part:
                    name, val = part.split("=", 1)
                    env[name] = val
    return section


_SECRET_FLAG_NAMES = ("-t", "--token", "--api-key", "--apikey",
                      "--secret", "--password")
_SECRET_INLINE_MARKERS = ("token=", "api_key=", "api-key=",
                          "apikey=", "secret=", "password=")


def exec_start_has_secret(argv):
    """启发式判断 ExecStart argv 是否含秘密参数（收编用）。

    命中任一即 True：① 秘密旗标（-t / --token / --api-key / --secret /
    --password）后跟一个取值；② 某项含 token= / api_key= / secret= /
    password= 形赋值。启发式——漏报时秘密仍只活在 unit 文件里（清单
    不存它），最坏情况是 install 守卫没拦住一次从清单的重建；收编时
    的人工核对是最后一道防线。
    """
    argv = list(argv or ())
    for index, token in enumerate(argv):
        lowered = token.lower()
        if lowered in _SECRET_FLAG_NAMES and index + 1 < len(argv):
            return True
        if any(marker in lowered for marker in _SECRET_INLINE_MARKERS):
            return True
    return False


def exec_start_public_prefix(argv):
    """live argv 的非秘密前缀（Phase 22，set-run-as 用）。

    从第一个秘密元素处截断：秘密旗标（-t / --token 等）连同它
    的取值一起去掉；含 token= 等内联标记的单项也去掉；截断点
    之后的元素一律不要（秘密通常在末尾；清单前缀只要是 live
    argv 的非秘密前缀即可，短一点不影响前缀核对）。
    无秘密时原样返回。返回 tuple。
    """
    argv = list(argv or ())
    for index, token in enumerate(argv):
        lowered = token.lower()
        if lowered in _SECRET_FLAG_NAMES and index + 1 < len(argv):
            return tuple(argv[:index])
        if any(marker in lowered for marker in _SECRET_INLINE_MARKERS):
            return tuple(argv[:index])
    return tuple(argv)
