package archtest

import "strings"

// Layer is one row of the layer table. The table is the single source of
// truth for the layering: the layer check (allow, rulesFor) and the
// architecture view generator (tools/archgraph) both read it.
type Layer struct {
	// Prefix is a package path relative to the module; a package belongs
	// to the row with the longest matching prefix.
	Prefix string
	// Level is the layer number: 0–6 for L0–L6, RootLevel for the
	// composition root, SupportLevel for test support and dev tools.
	Level int
	// Sub orders sub-layers inside one level (L3a before L3b, L4.0 … L4.3).
	Sub int
	// Name is the human name of the row (shown in the view).
	Name string
	// Allow lists the internal prefixes packages of this row may import.
	Allow []string
}

// Special levels outside the numbered stack.
const (
	RootLevel    = 7
	SupportLevel = -1
)

// Layers is the layer table (docs/architecture/architecture.md §2).
var Layers = []Layer{
	{"internal/api", 0, 0, "L0 契约", nil},

	// L1 domain (pure). validate is the domain's own base.
	{"internal/domain/validate", 1, 0, "L1 领域底座", nil},
	{"internal/domain", 1, 1, "L1 领域", []string{"internal/domain"}},

	// L2 ports (interfaces + data types only)
	{"internal/port", 2, 0, "L2 端口", []string{"internal/domain"}},

	// L3a system primitives; L3b adapters implement ports and never
	// import each other (the list holds adapter/sys, not adapter).
	{"internal/adapter/sys", 3, 0, "L3a 系统原语", nil},
	{"internal/adapter", 3, 1, "L3b 适配器", []string{"internal/port", "internal/domain", "internal/adapter/sys"}},

	// L4 application: modules see neither policy, core nor each other.
	{"internal/app/kit", 4, 0, "L4.0 底座", []string{"internal/api", "internal/domain", "internal/port"}},
	{"internal/app/journal", 4, 0, "L4.0 底座", []string{"internal/domain", "internal/port", "internal/app/kit"}},
	{"internal/app/policy", 4, 1, "L4.1 策略", []string{"internal/api", "internal/domain", "internal/port", "internal/app/kit"}},
	{"internal/app", 4, 2, "L4.2 用例模块", []string{"internal/api", "internal/domain", "internal/port", "internal/app/kit", "internal/app/journal"}},
	{"internal/app/core", 4, 3, "L4.3 聚合", []string{"internal/api", "internal/domain", "internal/port", "internal/app"}},

	// L5 entry
	{"internal/daemon", 5, 0, "L5 入口", []string{"internal/api", "internal/app/core"}},

	// L6 clients
	{"internal/apiclient", 6, 0, "L6 客户端", []string{"internal/api"}},
	{"internal/cli", 6, 1, "L6 客户端", []string{"internal/api", "internal/apiclient"}},
	{"internal/webui", 6, 1, "L6 客户端", []string{"internal/api", "internal/apiclient"}},

	// composition root
	{"cmd", RootLevel, 0, "组合根", []string{"internal"}},

	// test support and dev tools (never linked into airctl: no row above
	// lists them, so nothing in internal/ or cmd/ may import them)
	{"internal/testkit", SupportLevel, 0, "测试与工具", []string{"internal"}},
	{"internal/archtest", SupportLevel, 0, "测试与工具", nil},
	{"test", SupportLevel, 0, "测试与工具", []string{"internal"}},
	{"tools", SupportLevel, 0, "测试与工具", []string{"internal/archtest"}},
}

// LayerOf returns the layer row of a package (path relative to the module).
func LayerOf(pkg string) (Layer, bool) {
	best, ok := Layer{}, false
	for _, l := range Layers {
		if (pkg == l.Prefix || strings.HasPrefix(pkg, l.Prefix+"/")) && len(l.Prefix) >= len(best.Prefix) {
			best, ok = l, true
		}
	}
	return best, ok
}

// Allowed reports whether production code of package from may import
// package to (both relative to the module), by the layer table.
func Allowed(from, to string) bool {
	if from == to {
		return true
	}
	list, known := rulesFor(from)
	return known && under(to, list)
}

// devTool reports a package under tools/: developer programs that are run
// with go run and never linked into airctl.
func devTool(pkg string) bool { return pkg == "tools" || strings.HasPrefix(pkg, "tools/") }
