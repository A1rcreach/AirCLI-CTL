// Package archtest enforces the layering rules of the code base by parsing
// Go sources (and docs/architecture, docs/spec for the version rule). It is used from
// tests (see archtest_test.go). The layer table lives in layers.go and is
// shared with tools/archgraph; docs/architecture/architecture.md §2
// explains it.
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Module is the module path.
const Module = "github.com/A1rcreach/AirCLI-CTL"

// allow is the import rule of every layer row, keyed by prefix (derived
// from Layers, the single layer table).
var allow = func() map[string][]string {
	m := make(map[string][]string, len(Layers))
	for _, l := range Layers {
		m[l.Prefix] = l.Allow
	}
	return m
}()

// readOnly packages may not reference ports that change the host.
var readOnly = map[string][]string{"internal/app/monitor": {"Backend", "Backends", "Files", "Accounts", "Dropped", "KeyGen", "Creds", "Sshd", "UnitFiles", "UnitControl", "TransientRunner", "Units", "UserAdmin", "GroupAdmin", "Sudoers"}}

// thirdParty restricts third-party (and x/sys) imports to the packages
// listed (prefixes). Imports not listed here are free for L3+ and
// forbidden for L0–L2 by the purity rule.
var thirdParty = map[string][]string{
	"github.com/A1rcreach/air-kit/go/authz": {"internal/control/app/authz"},
	"github.com/godbus/dbus":                {"internal/primitive/dbusx", "internal/testkit"},
	"modernc.org/sqlite":                    {"internal/adapter/sqlite", "internal/control/adapter/sqlite", "internal/primitive/sqlmigrate", "internal/primitive/sqliteopen", "test"},
	"golang.org/x/crypto/argon2":            {"internal/control/adapter/argon2id", "internal/control/adapter/backupfmt"},
	"golang.org/x/crypto/chacha20poly1305":  {"internal/primitive/aeadstream", "internal/control/adapter/backupfmt"},
	"golang.org/x/crypto/ssh":               {"internal/control/adapter/blobstore/sftp"},
	"github.com/klauspost/compress/zstd":    {"internal/control/adapter/backupfmt"},
	"golang.org/x/crypto/acme":              {"internal/control/adapter/acme"},
	"golang.org/x/sys/unix":                 {"internal/primitive", "internal/sandbox", "internal/daemon", "internal/cli" /* terminal echo */},
	"github.com/spf13/cobra":                {"internal/cli", "cmd"},
	"github.com/coder/websocket":            {"internal/primitive/websocket", "internal/testkit/wsdial"},
	"github.com/hashicorp/yamux":            {"internal/primitive/mux"},
	"gopkg.in/yaml.v3":                      {"internal/primitive/composeyaml"},
}

// internalCallers is the one package that may construct each internal
// principal (control/app/module.InternalCaller with the principal's
// constant): its own background code. No entry may make one, and no
// package another's.
var internalCallers = map[string]string{
	"RenewPrincipal":     "internal/control/app/cert",
	"ReconcilePrincipal": "internal/control/app/reconcile",
	"RotationPrincipal":  "internal/control/app/service",
	"DiscoveryPrincipal": "internal/control/app/discovery",
}

// credsOpeners may call spi.Creds.Open: the link CA (the host agent's own
// key), the certificate placement (app/placement: the site keys, written
// only under the placement root), the adapter and the fake that
// implement it. A key names a package or one file of one.
var credsOpeners = map[string]bool{"internal/app/linkca": true, "internal/app/placement": true, "internal/app/task": true, "internal/host/creds": true, "internal/testkit/hostfake": true}

// credsValue reports whether e names a spi.Creds value (creds, c.Creds).
func credsValue(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return strings.HasSuffix(strings.ToLower(x.Name), "creds")
	case *ast.SelectorExpr:
		return strings.HasSuffix(strings.ToLower(x.Sel.Name), "creds")
	}
	return false
}

// randomPkgs build random values; identifiers come from ids.IDs.
var randomPkgs = map[string]bool{"crypto/rand": true, "math/rand": true, "math/rand/v2": true}

// clockReads are the time functions that read the wall clock.
var clockReads = map[string]bool{"Now": true, "Since": true, "Until": true}

// pureForbidden are standard packages L1/L2 may not import.
var pureForbidden = map[string]bool{"os": true, "os/exec": true, "net": true, "syscall": true, "database/sql": true}

// useCase reports whether pkg is an L4.1 use-case module.
func useCase(pkg string) bool {
	l, ok := LayerOf(pkg)
	return ok && l.Level == 4 && l.Sub == 1
}

// isPure reports L1/L2 domain purity (port/spi/domain): no OS/net, no wall
// clock, and no third-party imports.
func isPure(pkg string) bool {
	return under(pkg, []string{"internal/port", "internal/spi", "internal/domain", "internal/control/port", "internal/control/domain"})
}

// isPurePrimitive reports L0 PurePrimitives purity: no OS/net/filesystem and no
// wall clock. Third-party imports remain gated by the thirdParty allowlist
// (e.g. aeadstream may use golang.org/x/crypto/chacha20poly1305).
func isPurePrimitive(pkg string) bool {
	return under(pkg, PurePrimitives)
}

func isPureLogic(pkg string) bool {
	return isPure(pkg) || isPurePrimitive(pkg)
}

// dataPlane are the trees of the host agent (the root machine side); the
// control plane may import none of them, and none of them the control plane.
var dataPlane = []string{"internal/app", "internal/domain", "internal/port", "internal/adapter", "internal/daemon", "internal/spi", "internal/host"}

// planeRule names the broken plane rule of an import of target by pkg,
// or "" when the import stays inside a plane or uses shared code.
func planeRule(pkg, target string) string {
	control := []string{"internal/control"}
	switch {
	case under(pkg, control) && under(target, dataPlane):
		return "control-imports"
	case under(pkg, dataPlane) && under(target, control):
		return "daemon-imports"
	}
	return ""
}

// Violation is one broken rule.
type Violation struct {
	File string
	Rule string
	Msg  string
}

func (v Violation) String() string { return fmt.Sprintf("%s: [%s] %s", v.File, v.Rule, v.Msg) }

func longest(m map[string][]string, rel string) (string, bool) {
	best, ok := "", false
	for k := range m {
		if (rel == k || strings.HasPrefix(rel, k+"/")) && len(k) >= len(best) {
			best, ok = k, true
		}
	}
	return best, ok
}

func rulesFor(rel string) ([]string, bool) {
	k, ok := longest(allow, rel)
	if !ok {
		return nil, false
	}
	return append([]string{}, allow[k]...), true
}

func under(target string, list []string) bool {
	for _, a := range list {
		if target == a || strings.HasPrefix(target, a+"/") {
			return true
		}
	}
	return false
}

func isThirdParty(ip string) bool {
	first := strings.SplitN(ip, "/", 2)[0]
	return strings.Contains(first, ".")
}

var shells = map[string]bool{"sh": true, "/bin/sh": true, "/usr/bin/sh": true, "bash": true, "/bin/bash": true, "/usr/bin/bash": true, "dash": true, "/bin/dash": true}

// versionMarker matches a version token such as v2 or V1. The project keeps
// no compatibility during development, so nothing is versioned: no
// versioned packages, types, tables, ops or docs (import paths of
// third-party modules, e.g. dbus/v5, are exempt).
var versionMarker = regexp.MustCompile(`(^|[^A-Za-z0-9])[vV][0-9]+($|[^A-Za-z0-9.]|\.[^0-9])|[a-z]V[0-9]+($|[^a-z0-9])`)

// versionPaths may hold versioned strings: the Kubernetes REST API's own
// group/version paths (they are the cluster's wire paths, not ours).
var versionPaths = map[string]bool{"internal/host/kube/paths.go": true}

// hasVersionDigit is an O(n) zero-allocation prefilter for versionMarker: every
// branch of versionMarker requires 'v' or 'V' immediately followed by an ASCII digit.
func hasVersionDigit(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if (s[i] == 'v' || s[i] == 'V') && s[i+1] >= '0' && s[i+1] <= '9' {
			return true
		}
	}
	return false
}

// HasVersionMarker reports whether s contains a version marker.
func HasVersionMarker(s string) bool {
	if !hasVersionDigit(s) {
		return false
	}
	return versionMarker.MatchString(s)
}

// VersionDocDirs are documentation trees held to the version rule.
var VersionDocDirs = []string{"docs/architecture", "docs/spec"}

// thirdPartyDocImport matches third-party Go module import paths with a
// semantic import version suffix (e.g. github.com/godbus/dbus/v5), which are
// exempt in docs just as third-party imports are exempt in Go source.
var thirdPartyDocImport = regexp.MustCompile(`[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[A-Za-z0-9._-]+)+/v[0-9]+\b`)

const secretScheme = "secret:" + "//"

const legacyBrand = "kom" + "ari"

// Check scans every Go file under root (a module root) and returns violations.
func Check(root string) ([]Violation, error) {
	type target struct {
		path string
		rel  string
	}
	var targets []target
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		if !strings.HasPrefix(rel, "internal/") && !strings.HasPrefix(rel, "cmd/") && !strings.HasPrefix(rel, "test/") && !strings.HasPrefix(rel, "tools/") {
			return nil
		}
		targets = append(targets, target{path: p, rel: rel})
		return nil
	})
	if err != nil {
		return nil, err
	}

	var (
		sealed    []Violation
		sealedErr error
		docs      []Violation
		docsErr   error
		auxWG     sync.WaitGroup
	)
	auxWG.Add(2)
	go func() {
		defer auxWG.Done()
		sealed, sealedErr = checkSealed(root)
	}()
	go func() {
		defer auxWG.Done()
		docs, docsErr = checkDocs(root)
	}()

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(targets) && len(targets) > 0 {
		workers = len(targets)
	}
	jobs := make(chan target, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	var (
		mu       sync.Mutex
		out      []Violation
		firstErr error
		wg       sync.WaitGroup
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fset := token.NewFileSet()
			var local []Violation
			for t := range jobs {
				f, parseErr := parser.ParseFile(fset, t.path, nil, parser.ParseComments)
				if parseErr != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = parseErr
					}
					mu.Unlock()
					return
				}
				local = append(local, checkFile(t.rel, fset, f)...)
			}
			if len(local) > 0 {
				mu.Lock()
				out = append(out, local...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	auxWG.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	if sealedErr != nil {
		return nil, sealedErr
	}
	out = append(out, sealed...)
	out = append(out, docs...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, docsErr
}

// gatewayNeutral reports whether rel is daemon code, which must not name
// the gateway program (the control service drives it, control/port.Gateway):
// the host agent's use cases, SPI and its implementations, ports, domain,
// entry and its wiring in cmd. testkit/fakecaddy and the acceptance
// harness stand in for the program and are not daemon code.
func gatewayNeutral(rel string) bool {
	if rel == "cmd/airctl/daemon.go" {
		return true
	}
	for _, p := range []string{"internal/app/", "internal/host/", "internal/daemon/", "internal/spi/", "internal/port/", "internal/domain/"} {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// serverAppImports is the closed set of control/app packages the transport
// package internal/control/server is allowed to import from production files.
var serverAppImports = map[string]bool{
	"internal/control/app/module": true,
	"internal/control/app/node":   true,
	"internal/control/app/sso":    true,
}

func checkFile(rel string, fset *token.FileSet, f *ast.File) []Violation {
	var out []Violation
	add := func(rule, msg string) { out = append(out, Violation{rel, rule, msg}) }
	isTest := strings.HasSuffix(rel, "_test.go")
	pkg := filepath.ToSlash(filepath.Dir(rel))
	list, known := rulesFor(pkg)
	if !known {
		add("layer", "package "+pkg+" is not in the layer table")
	}
	testkit := strings.HasPrefix(pkg, "internal/testkit")
	// production is code linked into airctl (not tests, test support or dev tools)
	production := !isTest && !testkit && !strings.HasPrefix(pkg, "test") && !devTool(pkg) && pkg != "internal/archtest"
	var kitAuthzAlias string
	for _, im := range f.Imports {
		ip, _ := strconv.Unquote(im.Path.Value)
		if ip == "github.com/A1rcreach/air-kit/go/authz" {
			kitAuthzAlias = "authz"
			if im.Name != nil && im.Name.Name != "" && im.Name.Name != "_" && im.Name.Name != "." {
				kitAuthzAlias = im.Name.Name
			}
		}
		if isThirdParty(ip) && strings.HasPrefix(ip, "github.com/A1rcreach/air-kit/go/authz") && !isTest && pkg != "internal/control/app/authz" && pkg != "internal/archtest" {
			add("policy-entry", "only control/app/authz may import github.com/A1rcreach/air-kit/go/authz* (single anti-corruption layer)")
		}
		if ip == "os/exec" && pkg != "internal/primitive/execx" && !devTool(pkg) {
			add("exec", "os/exec may only be imported by internal/primitive/execx (and dev tools); tests and test support start processes through execx too")
		}
		if isPureLogic(pkg) && !isTest {
			if pureForbidden[ip] || strings.HasPrefix(ip, "golang.org/x/sys") {
				add("pure", pkg+" must not import "+ip)
			} else if isPure(pkg) && isThirdParty(ip) && !strings.HasPrefix(ip, Module+"/") {
				add("pure", pkg+" (L1/L2) must not import third-party "+ip)
			}
		}
		if randomPkgs[ip] && production && pkg != "internal/primitive/ids" {
			add("ids", ip+" may only be imported by internal/primitive/ids; inject ids.IDs")
		}
		if pkg == "internal/api" && isThirdParty(ip) && !strings.HasPrefix(ip, Module+"/") {
			add("thirdparty", "the API contract imports the standard library only, not "+ip)
		}
		for mod, who := range thirdParty {
			if (ip == mod || strings.HasPrefix(ip, mod+"/")) && !under(pkg, who) {
				add("thirdparty", fmt.Sprintf("%s may only be imported by %s", mod, strings.Join(who, ", ")))
			}
		}
		if !strings.HasPrefix(ip, Module+"/") || isTest && pkg == "internal/archtest" {
			continue
		}
		target := strings.TrimPrefix(ip, Module+"/")
		if target == pkg {
			continue
		}
		// metrics-dip is package-wide (not tied to the file name metrics.go): the
		// transport package may only reach the dispatch runtime (app/module), the
		// node session protocol (app/node) and the SSO flow (app/sso). Business
		// modules such as app/backup and app/notify are observed only through
		// internal/control/port interfaces (e.g. port.MetricsCollector), so a
		// renamed or newly added server file cannot reintroduce the dependency.
		if pkg == "internal/control/server" && !isTest && strings.HasPrefix(target, "internal/control/app/") && !serverAppImports[target] {
			add("metrics-dip", "internal/control/server must not import "+target+"; it may import only app/module, app/node and app/sso, and must depend on internal/control/port interfaces (e.g. port.MetricsCollector) for business modules")
		}
		if under(target, []string{"internal/testkit/world"}) {
			if under(pkg, []string{"internal/testkit"}) && pkg != "internal/testkit/world" {
				add("testkit-world", pkg+" must not import "+target+": internal/testkit subpackages must not depend on internal/testkit/world")
				continue
			}
			if !worldCaller(pkg) {
				add("world-layer", pkg+" must not import "+target+": only test/e2e and test/acceptance may import internal/testkit/world")
				continue
			}
		}
		if isTest && (under(target, []string{"internal/testkit"})) {
			continue
		}
		if pkg == "internal/host/docker" && target == "internal/primitive/execx" {
			add("docker-api", "internal/host/docker talks to the engine through its API only (primitive/unixhttp), never the docker command")
		}
		if pkg == "internal/spi" && target != "internal/fault" && !strings.HasPrefix(target, "internal/primitive/") {
			add("spi-imports", "internal/spi imports only fault and primitive (its types are its own), not "+target)
		}
		if strings.HasPrefix(target, "internal/host/") && !hostCaller(pkg, isTest) {
			add("spi-callers", pkg+" must not import "+target+": only the composition root (cmd), the test world and the acceptance tests pick an SPI implementation; the rest uses internal/spi")
		}
		if rule := planeRule(pkg, target); rule != "" {
			add(rule, fmt.Sprintf("%s must not import %s: the control plane and the host agent share only api, fault and primitive", pkg, target))
		} else if known && !under(target, list) {
			add("layer", fmt.Sprintf("%s must not import %s", pkg, target))
		}
	}
	if pkg == "internal/archtest" {
		return out
	}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if HasVersionMarker(c.Text) {
				add("version", "version marker in comment: "+c.Text)
			}
		}
	}
	if pkg == "internal/spi" && !isTest {
		for _, name := range declaredNames(f) {
			if w := businessWord(name); w != "" {
				add("spi-neutral", "the SPI names machine things only: "+name+" carries the business word "+w)
			}
		}
	}
	imports := map[*ast.BasicLit]bool{}
	layoutName := "" // the name this file imports internal/domain/layout as
	osAlias := ""
	ctxAlias := ""
	apiAlias := ""
	timeAlias := ""
	portAlias := ""
	spiAlias := ""
	for _, im := range f.Imports {
		imports[im.Path] = true
		ip, _ := strconv.Unquote(im.Path.Value)
		alias := path.Base(ip)
		if im.Name != nil {
			alias = im.Name.Name
		}
		switch ip {
		case Module + "/internal/domain/layout":
			layoutName = alias
		case "os":
			osAlias = alias
		case "context":
			ctxAlias = alias
		case Module + "/internal/api":
			apiAlias = alias
		case "time":
			timeAlias = alias
		case Module + "/internal/port", Module + "/internal/control/port":
			portAlias = alias
		case Module + "/internal/spi":
			spiAlias = alias
		}
	}
	isControlApp := strings.HasPrefix(pkg, "internal/control/app/") && !isTest
	isAppOrServer := (isControlApp || strings.HasPrefix(pkg, "internal/app/") || pkg == "internal/control/server") && !isTest
	if gatewayNeutral(rel) {
		checkASTForbiddenToken(f, "caddy", "no-caddy", "the host agent must stay gateway-agnostic: Caddy identifiers, imports, and strings belong to internal/control/adapter/caddy (explanatory comments are permitted)", add)
	}
	if isTest || strings.HasPrefix(rel, "internal/testkit/") {
		checkASTForbiddenToken(f, legacyBrand, "no-legacy-brand", "test and testkit identifiers/strings must not reference legacy brand names", add)
	}
	if isAppOrServer && pkg != "internal/control/app/wiring" && pkg != "internal/app/wiring" && pkg != "internal/control/app/authz" {
		checkBoundedBgContext(fset, f, ctxAlias, add)
	}
	if isAppOrServer {
		checkNoOSTempDir(fset, f, osAlias, add)
	}
	checkExecPrimitives(fset, f, add)
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if HasVersionMarker(x.Name) {
				add("version", "version marker in identifier "+x.Name)
			}
		case *ast.SelectorExpr:
			if kitAuthzAlias != "" && !isTest && pkg != "internal/control/app/authz" {
				if id, ok := x.X.(*ast.Ident); ok && id.Name == kitAuthzAlias {
					switch x.Sel.Name {
					case "New", "Engine", "Snapshot", "Filter", "FilterWithDecisions", "DelegationRequest", "Option":
						add("policy-entry", "only control/app/authz may reference air-kit/go/authz."+x.Sel.Name+" (single PDP entry)")
					default:
						if strings.HasPrefix(x.Sel.Name, "With") {
							add("policy-entry", "only control/app/authz may reference air-kit/go/authz."+x.Sel.Name+" (single PDP entry)")
						}
					}
				}
			}
			if id, ok := x.X.(*ast.Ident); ok && timeAlias != "" && timeAlias != "." && timeAlias != "_" && id.Name == timeAlias && x.Sel.Name == "Now" && isPureLogic(pkg) && !isTest {
				add("pure", "pure logic packages must not read the clock (time.Now); inject clock.Clock")
			}
			if id, ok := x.X.(*ast.Ident); ok && timeAlias != "" && timeAlias != "." && timeAlias != "_" && id.Name == timeAlias && clockReads[x.Sel.Name] && production && pkg != "internal/primitive/clock" {
				add("clock", "time."+x.Sel.Name+" reads the clock; inject clock.Clock (only internal/primitive/clock calls time.Now)")
			}
			if id, ok := x.X.(*ast.Ident); ok && portAlias != "" && portAlias != "." && portAlias != "_" && id.Name == portAlias && (x.Sel.Name == "Tx" || x.Sel.Name == "Store") && useCase(pkg) && !isTest {
				add("unit-of-work", pkg+" sees only its own repositories (port.UnitOfWork[R], journal.Scope[R]), not port."+x.Sel.Name)
			}
			if id, ok := x.X.(*ast.Ident); ok && layoutName != "" && id.Name == layoutName && rootBootstrap[x.Sel.Name] && production && !rootBootstrappers[pkg] {
				add("root-bootstrap", pkg+" must not name layout."+x.Sel.Name+": the fresh install's service roots are the bootstrap's (app/layout, app/install); read the configured roots (port.RootCatalog, layout.Catalog)")
			}
			if id, ok := x.X.(*ast.Ident); ok && spiAlias != "" && spiAlias != "." && spiAlias != "_" && id.Name == spiAlias && slices.Contains(readOnly[pkg], x.Sel.Name) {
				add("read-only", pkg+" only observes; it may not reference spi."+x.Sel.Name)
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && pkg != "internal/control/app/authz" && !isTest {
				if sel.Sel.Name == "AuthorizeDelegation" || sel.Sel.Name == "AuthorizeDelegationInTx" || sel.Sel.Name == "DecideBatch" {
					add("policy-entry", "only control/app/authz may call air-kit authz engine/delegation entrypoints (single PDP entry)")
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "InternalCaller" && !isTest {
				if name := principalArg(x); internalCallers[name] != pkg {
					add("internal-caller", "module.InternalCaller("+name+") outside its own package: each internal principal is made only by its purpose's background code (cert renews, reconcile corrects, service re-delivers), never by an entry")
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Open" && credsValue(sel.X) && !credsOpeners[pkg] && !credsOpeners[pkg+"/"+path.Base(rel)] {
				add("creds-open", "only internal/app/linkca (the link CA key), internal/app/placement (the site keys) and internal/app/task (a long task's registry credential) open a sealed credential (spi.Creds.Open)")
			}
		case *ast.TypeAssertExpr:
			if isControlApp && apiAlias != "" {
				if typeName := rawAPIParamsAssert(x, apiAlias); typeName != "" {
					line := fset.Position(x.Pos()).Line
					add("typed-handler-params", fmt.Sprintf("line %d: raw .Params.(*%s.%s) type assertion is forbidden; register handler via module.Typed / TypedHandler", line, apiAlias, typeName))
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && !imports[x] {
				s, _ := strconv.Unquote(x.Value)
				if HasVersionMarker(s) && !versionPaths[pkg+"/"+path.Base(rel)] {
					add("version", fmt.Sprintf("version marker in string %q", s))
				}
				if strings.Contains(s, "AIR-") && pkg != "internal/api" && !isTest {
					add("error-code", "AIR-* codes are defined only in internal/api; return a fault kind instead")
				}
				if strings.Contains(s, secretScheme) && pkg != "internal/secretref" && !isTest && !strings.HasPrefix(pkg, "test") {
					add("secret-literal", "secret references are parsed and built only by internal/secretref")
				}
			}
		}
		return true
	})
	return out
}

func checkDocs(root string) ([]Violation, error) {
	var out []Violation
	for _, d := range VersionDocDirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return filepath.SkipDir
				}
				return err
			}
			if e.IsDir() || !strings.HasSuffix(p, ".md") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			for i, line := range strings.Split(string(b), "\n") {
				if HasVersionMarker(thirdPartyDocImport.ReplaceAllString(line, "")) {
					out = append(out, Violation{filepath.ToSlash(rel), "version", fmt.Sprintf("line %d: version marker in %q", i+1, strings.TrimSpace(line))})
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// principalArg is the principal constant InternalCaller is called with
// (module.XPrincipal), or "" when it is not one.
func principalArg(c *ast.CallExpr) string {
	if len(c.Args) != 1 {
		return ""
	}
	if sel, ok := c.Args[0].(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "module" {
			if _, known := internalCallers[sel.Sel.Name]; known {
				return sel.Sel.Name
			}
		}
	}
	return ""
}

// rootBootstrap are the names of the fresh install's service roots
// (domain/layout); rootBootstrappers the packages that may name them:
// the layout module (the defaults until an admin configures roots) and
// the installer (the builtin root's directory). Every other package
// reads the configured roots, never assumes one is called services.
var (
	rootBootstrap     = map[string]bool{"BuiltinRoot": true, "DefaultRoots": true}
	rootBootstrappers = map[string]bool{"internal/domain/layout": true, "internal/app/layout": true, "internal/app/install": true}
)

// hostCaller tells the packages that pick SPI implementations: the
// composition root, the test world and the acceptance tests (and a host
// package's own tests).
func hostCaller(pkg string, isTest bool) bool {
	return under(pkg, []string{"cmd", "test", "internal/testkit/world"}) || isTest && strings.HasPrefix(pkg, "internal/host/")
}

// worldCaller reports whether pkg may import internal/testkit/world:
// only the in-memory E2E suite (test/e2e), the acceptance suite
// (test/acceptance), and internal/testkit/world itself.
func worldCaller(pkg string) bool {
	return under(pkg, []string{"test/e2e", "test/acceptance", "internal/testkit/world"})
}

// spiBusiness are words of the business model the SPI must not name: it
// knows files, units, processes, ports, host accounts and ciphertext,
// not what airctl makes of them.
var spiBusiness = []string{"Service", "Gateway", "Secret", "Policy", "Role", "Grant", "Site", "Cert", "Notif", "Audit",
	"Monitor", "Finding", "Spec", "Revision", "Session", "Identity", "Tenant", "Airctl", "Business", "Sentinel"}

func businessWord(name string) string {
	if name == "" {
		return ""
	}
	for _, tok := range camelTokens(name) {
		for _, w := range spiBusiness {
			if strings.EqualFold(tok, w) {
				return w
			}
		}
	}
	return ""
}

// declaredNames lists a file's declared identifiers: types, their fields
// and methods, functions, constants and variables.
func declaredNames(f *ast.File) []string {
	var out []string
	fields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, fd := range fl.List {
			for _, n := range fd.Names {
				out = append(out, n.Name)
			}
		}
	}
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			out = append(out, x.Name.Name)
		case *ast.GenDecl:
			for _, sp := range x.Specs {
				switch s := sp.(type) {
				case *ast.TypeSpec:
					out = append(out, s.Name.Name)
					switch t := s.Type.(type) {
					case *ast.StructType:
						fields(t.Fields)
					case *ast.InterfaceType:
						fields(t.Methods)
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						out = append(out, n.Name)
					}
				}
			}
		}
	}
	return out
}

// unboundedContextCall returns "Background" or "TODO" when e is a direct
// context.Background() / context.TODO() call, and "" otherwise.
func unboundedContextCall(e ast.Expr, ctxAlias string) string {
	if ctxAlias == "." || ctxAlias == "_" {
		return ""
	}
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != ctxAlias {
		return ""
	}
	return sel.Sel.Name
}

// isEmptyStringLit reports whether e is an empty string literal ("" or the
// raw equivalent), possibly parenthesized.
func isEmptyStringLit(e ast.Expr) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && s == ""
}

// exprTailName extracts the trailing identifier of a receiver expression
// (e.g. "Store" from m.Store, "bs" from bs).
func exprTailName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

// rawAPIParamsAssert reports the api type name when x is a raw
// <expr>.Params.(*<apiAlias>.<Type>) type assertion.
func rawAPIParamsAssert(x *ast.TypeAssertExpr, apiAlias string) string {
	sel, ok := x.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Params" {
		return ""
	}
	star, ok := x.Type.(*ast.StarExpr)
	if !ok {
		return ""
	}
	tsel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	id, ok := tsel.X.(*ast.Ident)
	if !ok || id.Name != apiAlias {
		return ""
	}
	return tsel.Sel.Name
}
