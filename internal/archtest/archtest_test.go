package archtest

import (
	"strings"
	"testing"
)

func TestRepositoryFollowsArchitecture(t *testing.T) {
	v, err := Check("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range v {
		t.Error(x)
	}
}

// The checker allows what the rules permit (positive test): the
// composition root picks a host implementation, the SPI imports fault and
// names machine things, the link CA opens its key.
func TestCheckerAllowsPermitted(t *testing.T) {
	v, err := Check("testdata/good")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range v {
		t.Errorf("permitted code flagged: %s", x)
	}
}

// The checker must catch deliberate violations (negative test).
func TestCheckerCatchesViolations(t *testing.T) {
	v, err := Check("testdata/bad")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"internal/cli/bad.go:layer":                                false, // cli imports an adapter
		"internal/domain/x/bad.go:layer":                           false, // domain imports a primitive
		"internal/app/svc/bad.go:layer":                            false, // app imports a host package
		"internal/app/svc/bad.go:exec":                             false, // os/exec outside execx
		"internal/adapter/foo/bad.go:layer":                        false, // sibling adapters
		"internal/adapter/foo/bad.go:systemctl":                    false,
		"internal/adapter/foo/dbus.go:thirdparty":                  false, // godbus outside dbusx
		"internal/domain/y/bad.go:pure":                            false, // os + time.Now in L1
		"internal/port/bad.go:port-shape":                          false,
		"internal/app/svc2/bad.go:secret-literal":                  false,
		"internal/app/svc2/bad.go:policy-entry":                    false,
		"internal/daemon/bad.go:layer":                             false, // daemon sees only api, dispatch and wiring
		"cmd/tool/bad.go:shell":                                    false,
		"internal/api/bad.go:version":                              false, // V2 identifier and comment
		"docs/architecture/x.md:version":                           false,
		"tools/x/bad.go:layer":                                     false, // a dev tool imports an adapter
		"cmd/usetool/bad.go:layer":                                 false, // the binary imports a dev tool
		"internal/adapter/foo/code.go:error-code":                  false, // AIR-* outside api
		"internal/app/journal/bad.go:layer":                        false, // journal sees a domain package
		"internal/app/svc/tx.go:unit-of-work":                      false, // a module reaches the whole transaction
		"internal/app/svc3/bad.go:clock":                           false, // time.Now outside the clock adapter
		"internal/app/svc3/bad.go:ids":                             false, // crypto/rand outside the ids adapter
		"internal/control/app/x/bad.go:control-imports":            false, // the control plane reaches into the host agent
		"internal/control/domain/y/bad.go:pure":                    false, // control domain is pure too
		"internal/app/svc4/bad.go:daemon-imports":                  false, // the host agent reaches into the control plane
		"internal/control/app/x/seal.go:sealed":                    false, // a sealed table the rekey does not know
		"internal/app/svc5/creds.go:creds-open":                    false, // a credential opened outside the link CA
		"internal/app/svc7/bad.go:no-caddy":                        false, // daemon code names the gateway program
		"internal/spi/bad.go:spi-imports":                          false, // the SPI borrows a domain type
		"internal/host/docker/bad.go:docker-api":                   false, // the Docker backend runs the docker command
		"internal/spi/bad.go:spi-neutral":                          false, // the SPI names a business thing
		"internal/app/svc6/bad.go:spi-callers":                     false, // a module picks an SPI implementation
		"internal/control/server/internal.go:internal-caller":      false, // an entry making an internal principal
		"internal/control/app/reconcile/borrow.go:internal-caller": false, // reconcile makes the renewal's principal
		"internal/control/app/service/dynamic.go:internal-caller":  false, // a principal that is no constant
		"internal/app/svc8/bad.go:root-bootstrap":                  false, // a module assumes the builtin root
		"internal/daemon/world_test.go:world-layer":                false, // unit test imports internal/testkit/world
		"internal/testkit/hostfake/world.go:testkit-world":         false, // testkit subpackage imports world
		"internal/api/legacy_test.go:no-legacy-brand":              false, // legacy brand fixture name in test
		"internal/control/app/x/notempdir.go:no-os-tempdir":        false, // os.TempDir() in control-plane module
		"internal/control/app/x/bgctx.go:bounded-bg-context":       false, // bare context.Background() passed to external/store I/O
		"internal/control/app/x/rawparams.go:typed-handler-params": false, // raw .Params.(*api.X) assertion in control-plane module
		"internal/control/app/x/createtemp.go:no-os-tempdir":       false, // os.CreateTemp/MkdirTemp("", ...) falls back to os.TempDir()
		"internal/control/app/x/todoctx.go:bounded-bg-context":     false, // bare context.TODO() passed to external/store I/O
	}
	count := map[string]int{}
	for _, x := range v {
		k := x.File + ":" + x.Rule
		count[k]++
		if _, ok := want[k]; ok {
			want[k] = true
		}
		if x.File == "tools/x/bad.go" && x.Rule == "exec" {
			t.Errorf("dev tools may import os/exec: %s", x)
		}
	}
	// Each violating call is reported exactly once; permitted variants are not.
	for k, n := range map[string]int{
		"internal/control/app/x/createtemp.go:no-os-tempdir":   3, // CreateTemp("", ...), MkdirTemp((""), ...), TempDir()
		"internal/control/app/x/todoctx.go:bounded-bg-context": 2, // relay.Push(TODO), bs.Delete(TODO); WithTimeout(TODO) derives a bound
	} {
		if count[k] != n {
			t.Errorf("%s reported %d times, want %d", k, count[k], n)
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("violation not detected: %s (got %v)", k, strings.Join(func() []string {
				var s []string
				for _, x := range v {
					s = append(s, x.String())
				}
				return s
			}(), "; "))
		}
	}
}

func TestVersionMarker(t *testing.T) {
	for s, want := range map[string]bool{
		"v2": true, "API v1": true, "ServiceV2": true, "schema_v2": true, "spec-v2.md": true, "(v3)": true,
		"dbus/v5": true, // only import paths are exempt, by the caller
		"dev":     false, "v2.cred": true, "1.0.0": false, "nv12": false, "svc": false, "systemd 255": false,
		"≥v250": true, "uuid": false, "level": false,
	} {
		if got := HasVersionMarker(s); got != want {
			t.Errorf("HasVersionMarker(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestLayerTable(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range Layers {
		if seen[l.Prefix] {
			t.Errorf("prefix %s listed twice", l.Prefix)
		}
		seen[l.Prefix] = true
		if l.Name == "" || l.Level < SupportLevel || l.Level > RootLevel {
			t.Errorf("bad row %+v", l)
		}
		for _, a := range l.Allow {
			if lt, ok := LayerOf(a); ok && lt.Level >= 0 && l.Level >= 0 && l.Level != RootLevel && lt.Level > l.Level {
				t.Errorf("%s (L%d) may import the higher layer %s (L%d)", l.Prefix, l.Level, a, lt.Level)
			}
		}
	}
	for pkg, want := range map[string]string{
		"internal/api": "L0 契约", "internal/validate": "L0 输入规则", "internal/secretref": "L0 秘密引用语法", "internal/domain/account": "L1 领域",
		"internal/primitive/fsx": "L3a 原语", "internal/fault": "L0 错误种类", "internal/host/systemd": "L3b SPI 默认实现",
		"internal/app/service": "L4.1 用例模块", "internal/app/dispatch": "L4.2 分派", "internal/app/wiring": "L4.3 装配", "cmd/airctl": "组合根",
		"tools/archgraph": "测试与工具", "test/e2e": "测试与工具", "internal/control/app/identity": "控制面 L4.1 用例", "internal/control/adapter/sqlite": "控制面 L3b 适配器",
	} {
		if l, ok := LayerOf(pkg); !ok || l.Name != want {
			t.Errorf("LayerOf(%s) = %q, %v; want %q", pkg, l.Name, ok, want)
		}
	}
	if _, ok := LayerOf("internal/nowhere"); ok {
		t.Error("unknown package has a layer")
	}
	for _, c := range []struct {
		from, to string
		ok       bool
	}{
		{"internal/app/service", "internal/port", true},
		{"internal/app/service", "internal/app/module", true},
		{"internal/app/service", "internal/fault", true},
		{"internal/app/journal", "internal/domain/service", false},
		{"internal/app/service", "internal/app/secret", false},
		{"internal/host/files", "internal/primitive/fsx", true},
		{"internal/host/files", "internal/adapter/sqlite", false},
		{"internal/domain/service", "internal/port", false},
		{"internal/daemon", "internal/app/wiring", true},
		{"internal/daemon", "internal/app/service", false},
		{"cmd/airctl", "tools/archgraph", false},
		{"tools/archgraph", "internal/archtest", true},
		{"internal/nowhere", "internal/api", false},
		{"internal/control/app/identity", "internal/control/port", true},
		{"internal/control/app/identity", "internal/port", false},
		{"internal/control/app/identity", "internal/app/module", false},
		{"internal/control/adapter/sqlite", "internal/primitive/fsx", true},
		{"internal/control/server", "internal/api", true},
		{"internal/daemon", "internal/control/app", false},
		{"internal/app/service", "internal/control/port", false},
	} {
		if got := Allowed(c.from, c.to); got != c.ok {
			t.Errorf("Allowed(%s, %s) = %v, want %v", c.from, c.to, got, c.ok)
		}
	}
}
