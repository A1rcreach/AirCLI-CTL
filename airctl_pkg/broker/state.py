"""root 独占的权威状态（broker 内部，L1）。

位置：<root>/.system/state（root:root 0700）。只有 broker（root）能
读写；ops 和任何普通用户既看不到也改不了。凡是“授权依据”都只从
这里读，绝不从 ops 可写的清单（inventory/installs.json）读：

- policy.json        管理组/管理用户（只由 root 手工或 init 写）
- approvals.json     运行身份例外、沙箱例外的批准记录（管理员经 broker 写）
- groups.json        airctl 创建、允许加/减成员的组
- unit-backups.json  收编时备份的外部 unit：sha256 + 存档路径
- backups/<name>/    broker 写的全部备份（authorized_keys、drop-in、unit 原件）
- keys/<name>/       ssh.generate_key 生成的私钥 staging（0600 root）
- audit.jsonl        broker 审计链
"""
import contextlib
import fcntl
import json
import os
import stat
import time

from ..domain.errors import UnsafePathError, ValidationError
from . import safefs

STATE_DIR_NAME = "state"


def state_path(ctx):
    return ctx.root / ".system" / STATE_DIR_NAME


class StateStore:
    def __init__(self, path, *, owner_uid=0):
        self.path = str(path)
        self.owner_uid = owner_uid

    # -- 目录 ---------------------------------------------------------
    def open(self):
        directory = safefs.open_dir(self.path)
        info = directory.stat()
        if info.st_uid != self.owner_uid or stat.S_IMODE(info.st_mode) & 0o077:
            directory.close()
            raise UnsafePathError(
                f"broker 状态目录必须是 uid {self.owner_uid} 独占（0700）："
                f"{self.path}（uid={info.st_uid}, "
                f"mode={stat.S_IMODE(info.st_mode):o}）")
        return directory

    @classmethod
    def create(cls, path, *, owner_uid=0):
        """init 用：在已存在的父目录下建状态目录（0700），已存在则校验。"""
        parent, leaf = safefs.open_parent(str(path))
        with parent:
            child = parent.make_dir(leaf, 0o700, uid=owner_uid,
                                    gid=owner_uid if owner_uid == 0 else -1,
                                    exist_ok=True)
            child.close()
        store = cls(path, owner_uid=owner_uid)
        store.open().close()
        return store

    @contextlib.contextmanager
    def locked(self):
        directory = self.open()
        try:
            fcntl.flock(directory.fd, fcntl.LOCK_EX)
            yield directory
        finally:
            directory.close()

    # -- JSON 文档 ------------------------------------------------------
    @staticmethod
    def _load(directory, name):
        data = directory.read_bytes(name, missing_ok=True)
        if data is None:
            return {}
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"broker 状态文件损坏：{name}") from exc
        if not isinstance(obj, dict):
            raise ValidationError(f"broker 状态文件损坏：{name}")
        return obj

    @staticmethod
    def _save(directory, name, obj):
        text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True)
        directory.write_atomic(name, (text + "\n").encode("utf-8"), 0o600)

    def read(self, name):
        with self.locked() as directory:
            return self._load(directory, name)

    @contextlib.contextmanager
    def update(self, name):
        with self.locked() as directory:
            obj = self._load(directory, name)
            yield obj
            self._save(directory, name, obj)

    # -- 策略 ---------------------------------------------------------
    def policy_data(self):
        return self.read("policy.json")

    # -- 批准记录 -------------------------------------------------------
    def approval(self, kind, service):
        record = self.read("approvals.json").get(kind, {}).get(service)
        return dict(record) if isinstance(record, dict) else None

    def set_approval(self, kind, service, record):
        with self.update("approvals.json") as data:
            data.setdefault(kind, {})[service] = dict(record)

    def clear_approval(self, kind, service):
        with self.update("approvals.json") as data:
            existed = service in data.get(kind, {})
            data.get(kind, {}).pop(service, None)
        return existed

    # -- 托管组 ---------------------------------------------------------
    def managed_groups(self):
        groups = self.read("groups.json").get("groups", [])
        return set(g for g in groups if isinstance(g, str))

    def add_managed_group(self, name):
        with self.update("groups.json") as data:
            groups = set(data.get("groups", []))
            groups.add(name)
            data["groups"] = sorted(groups)

    def remove_managed_group(self, name):
        with self.update("groups.json") as data:
            data["groups"] = sorted(set(data.get("groups", [])) - {name})

    # -- 备份 -----------------------------------------------------------
    def _sub_dir(self, top, name):
        directory = self.open()
        try:
            parent = directory.make_dir(top, 0o700, exist_ok=True)
        finally:
            directory.close()
        try:
            return parent.make_dir(name, 0o700, exist_ok=True)
        finally:
            parent.close()

    def backup_dir(self, backup_name):
        """root 独占的备份目录（已存在则复用；文件一律 O_EXCL 新建）。"""
        return self._sub_dir("backups", backup_name)

    def key_dir(self, backup_name):
        return self._sub_dir("keys", backup_name)

    def open_existing(self, top, name):
        directory = self.open()
        try:
            return directory.walk_dir((top, name))
        finally:
            directory.close()

    def display_path(self, *parts):
        return "/".join([self.path.rstrip("/"), *parts])

    # -- 外部 unit 备份记录 -------------------------------------------------
    def record_unit_backup(self, backup_name, unit, digest, caller, *,
                           mode=0o600):
        with self.update("unit-backups.json") as data:
            key = f"{backup_name}/{unit}"
            if key in data:
                raise UnsafePathError(f"unit 备份记录已存在：{key}")
            data[key] = {"unit": unit, "sha256": digest, "mode": int(mode),
                         "created_by_uid": caller.uid,
                         "created_by": caller.user,
                         "created_at": int(time.time())}

    def unit_backup(self, backup_name, unit):
        record = self.read("unit-backups.json").get(f"{backup_name}/{unit}")
        return dict(record) if isinstance(record, dict) else None


def store_for(ctx):
    """生产：<root>/.system/state，必须 root 所有。"""
    return StateStore(state_path(ctx), owner_uid=0)


def default_owner_uid():
    return 0 if os.geteuid() == 0 else os.geteuid()
