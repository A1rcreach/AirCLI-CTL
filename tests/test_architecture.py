"""Phase 16 R-07（精修行 8）：架构测试——stdlib ast 扫描，不引新依赖。

守住三条依赖规则（测试失败即构建失败）：
1. domain（airctl_pkg/domain/* 与各子包的 domain/*）不 import
   platform / services / interfaces / plugins，也不 import 任何
   *.infrastructure / *.services 子包（事件/审计/日志的基础设施
   与服务层同样在 domain 之外）。
2. services（airctl_pkg/services/*.py）不直接 open() / subprocess /
   os.system / os.popen——文件 I/O 与进程调用只活在 L1（platform /
   plugins），L3 只调适配器。Path.open / tarfile.open 不在
   此列（它们是平台管理路径上的文件对象 API，见 storage /
   installer；规则只禁 builtin open 与进程调用）。
3. plugins 之间不互相 import（plugins/__init__.py 是组合根，
   显式允许它 import 各插件实现）。

另有反向对照：扫描器本身必须能检出故意写坏的 import（见
TestScannerCatchesViolations），否则这套测试只是摆设。
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "airctl_pkg"

# domain 层禁 import 的目标（模块名前缀）。
_DOMAIN_FORBIDDEN_PREFIXES = (
    "airctl_pkg.platform",
    "airctl_pkg.services",
    "airctl_pkg.interfaces",
    "airctl_pkg.plugins",
)
# 任何 airctl_pkg.<子包>.infrastructure / .services 都是 L1/L3，
# domain 不得碰（events/audit/log 三个子包同理）。
_DOMAIN_FORBIDDEN_MIDDLE = ("infrastructure", "services")


def _module_name(path):
    """文件路径 → 点分模块名（airctl_pkg.domain.manifest 这种）。"""
    rel = path.relative_to(ROOT)
    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3]
    return ".".join(parts)


def _resolved_imports(module, tree):
    """某模块里全部 import 解析成绝对模块名集合。"""
    found = set()
    parts = module.split(".")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                base = node.module or ""
            else:
                # level=1 是当前包，level=2 再上一级，依此类推。
                base = ".".join(parts[:len(parts) - node.level])
                if node.module:
                    base = f"{base}.{node.module}" if base else node.module
            found.add(base)
            for alias in node.names:
                found.add(f"{base}.{alias.name}" if base else alias.name)
    return found


def _is_domain_forbidden(imported):
    if imported.startswith(_DOMAIN_FORBIDDEN_PREFIXES):
        return True
    parts = imported.split(".")
    return len(parts) >= 3 and parts[0] == "airctl_pkg" \
        and parts[2] in _DOMAIN_FORBIDDEN_MIDDLE


def check_domain_file(path):
    """扫描一个 domain 文件，返回违规 import 列表。"""
    module = _module_name(path)
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return sorted({name for name in _resolved_imports(module, tree)
                   if _is_domain_forbidden(name)})


def check_services_file(path):
    """扫描一个 services 文件，返回直接 open()/subprocess 的违规描述。"""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess" \
                        or alias.name.startswith("subprocess."):
                    problems.append(f"import subprocess（行 {node.lineno}）")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "") == "subprocess":
                problems.append(f"from subprocess import（行 {node.lineno}）")
            if (node.module or "") == "os" and any(
                    alias.name in ("system", "popen")
                    for alias in node.names):
                problems.append(f"from os import system/popen（行 {node.lineno}）")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "open":
                problems.append(f"直接 open()（行 {node.lineno}）")
            if isinstance(func, ast.Attribute) \
                    and isinstance(func.value, ast.Name) \
                    and func.value.id == "os" \
                    and func.attr in ("system", "popen"):
                problems.append(f"os.{func.attr}()（行 {node.lineno}）")
    return problems


def check_plugin_file(path):
    """扫描一个插件文件，返回它 import 其他插件的违规列表。"""
    module = _module_name(path)
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    bad = []
    for name in _resolved_imports(module, tree):
        if name.startswith("airctl_pkg.plugins.") and name != module:
            bad.append(name)
    return sorted(set(bad))


def domain_files():
    files = sorted((PKG / "domain").glob("*.py"))
    for sub in ("audit", "events", "log"):
        files.extend(sorted((PKG / sub / "domain").glob("*.py")))
    return files


class TestDomainBoundaries(unittest.TestCase):
    def test_domain_does_not_import_outer_layers(self):
        violations = {}
        for path in domain_files():
            bad = check_domain_file(path)
            if bad:
                violations[str(path.relative_to(ROOT))] = bad
        self.assertEqual(violations, {}, "domain 越层 import：")

    def test_services_do_not_call_open_or_subprocess(self):
        violations = {}
        for path in sorted((PKG / "services").glob("*.py")):
            bad = check_services_file(path)
            if bad:
                violations[str(path.relative_to(ROOT))] = bad
        self.assertEqual(violations, {}, "services 直接 I/O/进程调用：")

    def test_plugins_do_not_import_each_other(self):
        violations = {}
        for path in sorted((PKG / "plugins").glob("*.py")):
            if path.name == "__init__.py":
                continue  # 组合根，显式允许 import 各插件实现。
            bad = check_plugin_file(path)
            if bad:
                violations[str(path.relative_to(ROOT))] = bad
        self.assertEqual(violations, {}, "插件互相 import：")


class TestScannerCatchesViolations(unittest.TestCase):
    """反向对照：扫描器必须检出故意写坏的代码，否则测试只是摆设。"""

    def test_domain_import_of_platform_is_caught(self):
        tree = ast.parse("from airctl_pkg.platform import fs\n")
        found = {name for name in
                 _resolved_imports("airctl_pkg.domain.manifest", tree)
                 if _is_domain_forbidden(name)}
        self.assertIn("airctl_pkg.platform.fs", found)

    def test_domain_relative_import_of_services_is_caught(self):
        tree = ast.parse("from ..services import health\n")
        found = {name for name in
                 _resolved_imports("airctl_pkg.domain.manifest", tree)
                 if _is_domain_forbidden(name)}
        self.assertIn("airctl_pkg.services.health", found)

    def test_domain_import_of_events_infrastructure_is_caught(self):
        tree = ast.parse(
            "from ..events.infrastructure.event_bus import EventBus\n")
        found = {name for name in
                 _resolved_imports("airctl_pkg.domain.manifest", tree)
                 if _is_domain_forbidden(name)}
        self.assertIn("airctl_pkg.events.infrastructure.event_bus", found)

    def test_services_open_is_caught(self):
        import tempfile
        with tempfile.NamedTemporaryFile(
                "w", suffix=".py", delete=False) as handle:
            handle.write("with open(path) as stream:\n    pass\n")
            tmp = Path(handle.name)
        try:
            self.assertTrue(check_services_file(tmp))
        finally:
            tmp.unlink()

    def test_services_subprocess_is_caught(self):
        import tempfile
        with tempfile.NamedTemporaryFile(
                "w", suffix=".py", delete=False) as handle:
            handle.write("import subprocess\nsubprocess.run(['true'])\n")
            tmp = Path(handle.name)
        try:
            self.assertTrue(check_services_file(tmp))
        finally:
            tmp.unlink()

    def test_plugin_import_of_sibling_is_caught(self):
        tree = ast.parse("from .systemd import SystemdBackend\n")
        found = set()
        for name in _resolved_imports("airctl_pkg.plugins.ssh", tree):
            if name.startswith("airctl_pkg.plugins.") \
                    and name != "airctl_pkg.plugins.ssh":
                found.add(name)
        self.assertIn("airctl_pkg.plugins.systemd", found)


if __name__ == "__main__":
    unittest.main()
