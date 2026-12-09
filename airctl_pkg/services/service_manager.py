"""服务层统一接入面；实际 unit 与生命周期操作仅由 systemd adapter 执行。"""
from ..domain.errors import ServiceManagerError, StorageError, ValidationError
from ..domain.service_spec import ServiceSpec
from ..domain.validation import validate_instance_name
from ..platform import systemd
from ..domain import manifest


class ServiceManager:
    def __init__(self, ctx, adapter=None):
        self.ctx = ctx
        self.adapter = adapter or systemd.SystemdAdapter(ctx)

    def _registered(self, name):
        name = validate_instance_name(name)
        record = next((item for item in manifest.load_manifest(self.ctx)
                       if item.name == name), None)
        if record is None or record.kind != "server":
            raise StorageError(f"没有登记的 server 服务：{name}")
        if not record.service_unit:
            raise StorageError(f"服务 {name} 尚未配置 ExecStart/systemd unit。")
        return name

    def install(self, name):
        """显式从清单中的已确认规格安装并启动 unit；迁移本身不会调用此方法。"""
        name = validate_instance_name(name)
        records = manifest.load_manifest(self.ctx)
        record = next((item for item in records if item.name == name), None)
        if record is None or record.kind != "server":
            raise StorageError(f"没有登记的 server 服务：{name}")
        if record.service_unit:
            raise StorageError(f"服务 {name} 已登记 systemd unit：{record.service_unit}")
        if not record.exec_start:
            raise ServiceManagerError(f"服务 {name} 未登记 ExecStart，无法安装 systemd unit。")
        environment_paths = {"HOME": ".", "TMPDIR": ".", **(record.environment_paths or {})}
        spec = ServiceSpec(
            name=record.name, target=record.target,
            user=record.user or self.ctx.user, group=record.group or self.ctx.group,
            directories=tuple(record.directories), exec_start=tuple(record.exec_start),
            working_directory=record.working_directory,
            environment_paths=environment_paths,
        )
        result = self.adapter.install(spec)
        record.service_unit = result.get("unit", spec.unit_name)
        record.status = "active"
        record.user, record.group = spec.user, spec.group
        record.environment_paths = dict(spec.environment_paths)
        try:
            manifest.save_manifest(self.ctx, records)
        except Exception as exc:
            try:
                self.adapter.remove(name)
            except Exception as rollback_error:
                raise StorageError(
                    "systemd unit 已安装并启动，但清单写入及回滚均失败；请检查服务状态。"
                ) from rollback_error
            raise
        return result

    def start(self, name):
        return self.adapter.start(self._registered(name))

    def stop(self, name):
        return self.adapter.stop(self._registered(name))

    def restart(self, name):
        return self.adapter.restart(self._registered(name))

    def status(self, name):
        return self.adapter.status(self._registered(name))

    def remove(self, name):
        name = self._registered(name)
        result = self.adapter.remove(name)
        records = [item for item in manifest.load_manifest(self.ctx) if item.name != name]
        manifest.save_manifest(self.ctx, records)
        return result
