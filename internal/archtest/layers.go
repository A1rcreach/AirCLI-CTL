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

// PurePrimitives are L0 pure-logic primitives (no OS, network, filesystem,
// wall-clock, or random I/O). Domain and L4.1 use-case layers may import any
// package listed here without hand-editing every layer row; host/runtime
// primitives remain under L3a (internal/primitive).
var PurePrimitives = []string{
	"internal/primitive/redact",
	"internal/primitive/hashchain",
	"internal/primitive/membership",
	"internal/primitive/sha256hex",
	"internal/primitive/jsonstrict",
	"internal/primitive/resilience",
	"internal/primitive/matcher",
	"internal/primitive/tmpl",
	"internal/primitive/schedule",
	"internal/primitive/sigv4",
	"internal/primitive/aeadstream",
	"internal/primitive/keyset",
	"internal/primitive/cfgver",
	"internal/primitive/bounded",
	"internal/primitive/lease",
	"internal/primitive/genguard",
	"internal/primitive/outbox",
	"internal/primitive/cursor",
	"internal/primitive/registry",
}

func withPure(base ...string) []string {
	out := make([]string, 0, len(base)+len(PurePrimitives))
	out = append(out, base...)
	out = append(out, PurePrimitives...)
	return out
}

// Layers is the layer table (docs/architecture/architecture.md §2).
var Layers = []Layer{
	// L0: the wire contract and the error kinds every layer reports.
	{"internal/fault", 0, 0, "L0 错误种类", nil},
	{"internal/api", 0, 1, "L0 契约", []string{"internal/runtimes", "internal/primitive/jsonstrict"}},
	// the generated API contract and its fingerprint (tools/apigen)
	{"internal/contract", 0, 1, "L0 契约", nil},
	{"internal/i18n", 0, 2, "L0 消息目录", nil},
	// a pure leaf both planes' domains use (secret-looking text)
	{"internal/primitive/redact", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/hashchain", 0, 3, "L0 纯原语", []string{"internal/primitive/sha256hex"}},
	{"internal/primitive/membership", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/sha256hex", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/jsonstrict", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/resilience", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/matcher", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/tmpl", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/schedule", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/sigv4", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/aeadstream", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/keyset", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/cfgver", 0, 3, "L0 纯原语", []string{"internal/primitive/redact", "internal/primitive/sha256hex"}},
	{"internal/primitive/bounded", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/lease", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/genguard", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/outbox", 0, 3, "L0 纯原语", []string{"internal/fault", "internal/primitive/resilience", "internal/primitive/registry"}},
	{"internal/primitive/cursor", 0, 3, "L0 纯原语", nil},
	{"internal/primitive/registry", 0, 3, "L0 纯原语", nil},
	// the input rules both planes hold the wire's values to (names, paths,
	// text) and the syntax of secret references (pure leaves)
	{"internal/validate", 0, 4, "L0 输入规则", []string{"internal/fault"}},
	{"internal/secretref", 0, 5, "L0 秘密引用语法", []string{"internal/fault", "internal/validate"}},
	{"internal/authkeys", 0, 6, "L0 公钥与 authorized_keys 语法", []string{"internal/fault", "internal/validate", "internal/primitive/sha256hex"}},
	{"internal/sshdconf", 0, 7, "L0 sshd 托管项语法", []string{"internal/fault"}},
	{"internal/trustpath", 0, 8, "L0 可信程序路径规则", nil},
	// the one table of the runtimes services live in (kinds, origins and
	// the facts both planes and the wire share; pure leaf)
	{"internal/runtimes", 0, 9, "L0 运行时描述表", nil},

	// L1 domain (pure).
	{"internal/domain", 1, 1, "L1 领域", withPure("internal/runtimes", "internal/domain", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys")},

	// L2 ports (interfaces + data types only)
	{"internal/port", 2, 0, "L2 端口", []string{"internal/runtimes", "internal/domain", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/primitive/outbox"}},
	{"internal/spi/spitest", SupportLevel, 0, "测试与工具", []string{"internal/spi", "internal/fault"}},
	{"internal/spi", 2, 0, "L2 SPI", []string{"internal/fault", "internal/primitive/registry"}},

	// L3a primitives; L3b: host/* implements the SPI, adapter/* the ports
	// (store, clock, ids, snapshots); neither imports another of its kind
	// (their lists hold primitive, not host or adapter).
	{"internal/primitive", 3, 0, "L3a 原语", []string{"internal/fault"}},
	{"internal/primitive/ids", 3, 0, "L3a 原语", []string{"internal/fault", "internal/primitive/clock"}},
	// the confinement of the control service's child (Landlock now): it sees
	// fault and execx (the exec into the confined program) only
	{"internal/sandbox", 3, 0, "L3a 沙箱", []string{"internal/fault", "internal/primitive/execx", "internal/primitive/jsonstrict"}},
	// host implements the SPI on the machine: it sees the SPI, the
	// primitives, fault and validate (L0 input rules); domain rules reach
	// it as values the composition root injects.
	{"internal/host", 3, 1, "L3b SPI 默认实现", []string{"internal/spi", "internal/primitive", "internal/fault", "internal/validate"}},
	{"internal/adapter", 3, 1, "L3b 适配器", []string{"internal/runtimes", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/domain", "internal/primitive", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys"}},

	// L4 application. L4.0 is the base every module stands on; modules see
	// neither dispatch, wiring nor each other.
	{"internal/app/module", 4, 0, "L4.0 底座", []string{"internal/runtimes", "internal/api", "internal/domain", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/primitive/jsonstrict", "internal/spi", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/app/event", "internal/app/journal"}},
	{"internal/app/journal", 4, 0, "L4.0 底座", []string{"internal/primitive/sha256hex", "internal/primitive/jsonstrict", "internal/primitive/registry", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/fault"}},
	{"internal/app/event", 4, 0, "L4.0 底座", []string{"internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/fault"}},
	{"internal/app/placement", 4, 0, "L4.0 底座", []string{"internal/primitive/sha256hex", "internal/spi", "internal/fault"}},
	{"internal/app", 4, 1, "L4.1 用例模块", withPure("internal/runtimes", "internal/api", "internal/sshdconf", "internal/domain", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/app/module", "internal/app/journal", "internal/app/event", "internal/app/placement")},
	{"internal/app/dispatch", 4, 2, "L4.2 分派", []string{"internal/runtimes", "internal/primitive/sha256hex", "internal/api", "internal/domain", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/app/module"}},
	{"internal/app/wiring", 4, 3, "L4.3 装配", []string{"internal/runtimes", "internal/api", "internal/domain", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/primitive/outbox", "internal/spi", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/app"}},

	// L5 entry
	{"internal/daemon", 5, 0, "L5 入口", []string{"internal/api", "internal/port", "internal/primitive/clock", "internal/primitive/ids", "internal/spi", "internal/domain/access", "internal/primitive/peercred", "internal/primitive/activation", "internal/primitive/sdnotify", "internal/primitive/flock", "internal/app/dispatch", "internal/app/wiring"}},

	// The control plane (the control service, airctl.service): the same stack
	// in its own tree. It holds the business data and decides; it reaches
	// the machine only through link intents to the host agent. The two planes
	// share only internal/api, internal/fault and internal/primitive, and
	// never import each other (rules control-imports and daemon-imports).
	{"internal/control/domain", 1, 1, "控制面 L1 领域", withPure("internal/runtimes", "internal/control/domain", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys")},
	{"internal/control/port", 2, 0, "控制面 L2 端口", []string{"internal/runtimes", "internal/control/domain", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/primitive/outbox"}},
	{"internal/control/adapter", 3, 1, "控制面 L3b 适配器", []string{"internal/runtimes", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/control/domain", "internal/primitive", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/sandbox"}},
	{"internal/control/app/module", 4, 0, "控制面 L4.0 底座", []string{"internal/runtimes", "internal/api", "internal/control/domain", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/primitive/jsonstrict", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys"}},
	{"internal/control/app/authz", 4, 0, "控制面 L4.0 授权底座", []string{"internal/api", "internal/control/domain", "internal/control/port", "internal/primitive/clock", "internal/fault", "internal/control/app/module"}},
	{"internal/control/app", 4, 1, "控制面 L4.1 用例", withPure("internal/runtimes", "internal/api", "internal/sshdconf", "internal/control/domain", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/control/app/module", "internal/primitive/periodic", "internal/primitive/platsign", "internal/i18n")},
	{"internal/control/app/dispatch", 4, 2, "控制面 L4.2 分派", []string{"internal/runtimes", "internal/primitive/sha256hex", "internal/api", "internal/control/domain", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/control/app/module", "internal/control/app/authz"}},
	{"internal/control/app/wiring", 4, 3, "控制面 L4.3 装配", []string{"internal/runtimes", "internal/api", "internal/control/domain", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/primitive/outbox", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys", "internal/control/app", "internal/contract"}},
	{"internal/control/server", 6, 2, "控制面入口", []string{"internal/runtimes", "internal/api", "internal/contract", "internal/apiclient", "internal/control/app", "internal/control/port", "internal/primitive/clock", "internal/primitive/ids", "internal/control/domain", "internal/primitive", "internal/fault", "internal/validate", "internal/secretref", "internal/authkeys"}},

	// L6 clients
	{"internal/apiclient", 6, 0, "L6 客户端", []string{"internal/api"}},
	// the web console's build output the control service serves (cmd hands it over)
	{"internal/webui", 6, 3, "L6 网页控制台产物", nil},
	{"internal/cli", 6, 1, "L6 客户端", []string{"internal/runtimes", "internal/api", "internal/apiclient", "internal/i18n", "internal/primitive/tlsbundle", "internal/primitive/jsonstrict", "internal/primitive/atomicfs", "internal/primitive/bounded"}},

	// composition root and the process entries it runs (__credexec, …)
	{"cmd", RootLevel, 0, "组合根", []string{"internal", "cmd"}},

	// test support and dev tools (never linked into airctl: no row above
	// lists them, so nothing in internal/ or cmd/ may import them)
	{"internal/testkit", SupportLevel, 0, "测试与工具", []string{"internal"}},
	{"internal/archtest", SupportLevel, 0, "测试与工具", nil},
	{"test", SupportLevel, 0, "测试与工具", []string{"internal"}},
	{"tools/doccheck", SupportLevel, 0, "测试与工具", []string{"internal/api", "internal/app/install", "internal/control/server"}},
	{"tools/apigen", SupportLevel, 0, "测试与工具", []string{"internal/primitive/atomicfs", "internal/runtimes", "internal/api", "internal/contract", "internal/app/wiring", "internal/control/app/module", "internal/control/app/wiring", "internal/control/app/authz", "internal/control/domain/service", "internal/domain/access", "internal/i18n"}},
	{"tools/websync", SupportLevel, 0, "测试与工具", []string{"internal/contract", "internal/primitive/atomicfs"}},
	{"tools/redactgen", SupportLevel, 0, "测试与工具", []string{"internal/api"}},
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
