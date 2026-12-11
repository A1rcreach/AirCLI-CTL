// Package archtest enforces the layering rules of the code base by parsing
// Go sources (and docs/architecture for the version rule). It is used from
// tests (see archtest_test.go). The rules are those of
// docs/architecture/architecture.md §2.3.
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Module is the module path.
const Module = "github.com/A1rcreach/AirCLI-CTL"

// allow maps a package prefix (relative to the module) to the internal
// prefixes it may import. The longest matching key wins. A package that
// matches no key is a violation.
var allow = map[string][]string{
	// L0 contract
	"internal/api": {},

	// L1 domain (pure). validate is the domain's own base.
	"internal/domain/validate": {},
	"internal/domain":          {"internal/domain"},

	// L2 ports (interfaces + data types only)
	"internal/port": {"internal/domain"},

	// L3a system primitives
	"internal/adapter/sys": {},
	// L3b adapters (implement ports; siblings never import each other)
	"internal/adapter": {"internal/port", "internal/domain", "internal/adapter/sys"},

	// L4 application
	"internal/app/kit":     {"internal/api", "internal/domain", "internal/port"},
	"internal/app/journal": {"internal/domain", "internal/port", "internal/app/kit"},
	"internal/app/policy":  {"internal/api", "internal/domain", "internal/port", "internal/app/kit"},
	"internal/app":         {"internal/api", "internal/domain", "internal/port", "internal/app/kit", "internal/app/journal"},
	"internal/app/core":    {"internal/api", "internal/domain", "internal/port", "internal/app"},

	// L5 entry
	"internal/daemon": {"internal/api", "internal/app/core"},

	// L6 clients
	"internal/apiclient": {"internal/api"},
	"internal/cli":       {"internal/api", "internal/apiclient"},
	"internal/webui":     {"internal/api", "internal/apiclient"},

	// composition root and test support
	"cmd":               {"internal"},
	"internal/testkit":  {"internal"},
	"internal/archtest": {},
	"test":              {"internal"},
}

// transitional lists the packages still awaiting their phase of the
// redesign, with the extra imports they keep until then. Every entry is
// deleted by the phase named in its comment; the list must end empty.
var transitional = map[string][]string{
	"internal/release": {"internal/port", "internal/domain", "internal/adapter/sys/fsx"}, // P8: becomes app/install
}

// backendOnly are the service use cases: they reach runtimes only
// through port.Backend, never through units or unit files directly.
var backendOnly = map[string]bool{"internal/app/service": true, "internal/app/reconcile": true}

// readOnly packages may not reference ports that change the host.
var readOnly = map[string][]string{"internal/app/monitor": {"Backend", "Backends", "Files", "Accounts", "Dropped", "KeyGen", "Creds", "Sshd", "UnitFiles"}}

// thirdParty restricts third-party (and x/sys) imports to the packages
// listed (prefixes). Imports not listed here are free for L3+ and
// forbidden for L0–L2 by the purity rule.
var thirdParty = map[string][]string{
	"github.com/godbus/dbus": {"internal/adapter/sys/dbusx", "internal/testkit"},
	"modernc.org/sqlite":     {"internal/adapter/sqlite", "test"},
	"golang.org/x/sys/unix":  {"internal/adapter/sys", "internal/daemon", "internal/cli" /* terminal echo */, "internal/release" /* P8 */},
	"github.com/spf13/cobra": {"internal/cli", "cmd"},
}

// pureForbidden are standard packages L1/L2 may not import.
var pureForbidden = map[string]bool{"os": true, "os/exec": true, "net": true, "syscall": true, "database/sql": true}

func isPure(pkg string) bool {
	return pkg == "internal/port" || strings.HasPrefix(pkg, "internal/port/") || pkg == "internal/domain" || strings.HasPrefix(pkg, "internal/domain/")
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
	_, tok := transitional[rel]
	if !ok && !tok {
		return nil, false
	}
	list := append([]string{}, allow[k]...)
	if t, ok := longest(transitional, rel); ok && (len(t) >= len(k) || t == rel) {
		list = append(list, transitional[t]...)
	}
	return list, true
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

// HasVersionMarker reports whether s contains a version marker.
func HasVersionMarker(s string) bool { return versionMarker.MatchString(s) }

// VersionDocDirs are documentation trees held to the version rule.
var VersionDocDirs = []string{"docs/architecture"}

const secretScheme = "secret:" + "//"

// Check scans every Go file under root (a module root) and returns violations.
func Check(root string) ([]Violation, error) {
	var out []Violation
	fset := token.NewFileSet()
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
		if !strings.HasPrefix(rel, "internal/") && !strings.HasPrefix(rel, "cmd/") && !strings.HasPrefix(rel, "test/") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		out = append(out, checkFile(rel, f)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	docs, err := checkDocs(root)
	out = append(out, docs...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, err
}

func checkFile(rel string, f *ast.File) []Violation {
	var out []Violation
	add := func(rule, msg string) { out = append(out, Violation{rel, rule, msg}) }
	isTest := strings.HasSuffix(rel, "_test.go")
	pkg := filepath.ToSlash(filepath.Dir(rel))
	list, known := rulesFor(pkg)
	if !known {
		add("layer", "package "+pkg+" is not in the layer table")
	}
	testkit := strings.HasPrefix(pkg, "internal/testkit")
	for _, im := range f.Imports {
		ip, _ := strconv.Unquote(im.Path.Value)
		if ip == "os/exec" && pkg != "internal/adapter/sys/execx" && !testkit && !(isTest && strings.HasPrefix(pkg, "test")) {
			add("exec", "os/exec may only be imported by internal/adapter/sys/execx (and test support)")
		}
		if isPure(pkg) && !isTest {
			if pureForbidden[ip] || strings.HasPrefix(ip, "golang.org/x/sys") {
				add("pure", pkg+" (L1/L2) must not import "+ip)
			} else if isThirdParty(ip) && !strings.HasPrefix(ip, Module+"/") {
				add("pure", pkg+" (L1/L2) must not import third-party "+ip)
			}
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
		if isTest && (under(target, []string{"internal/testkit"})) {
			continue
		}
		if known && !under(target, list) {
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
	imports := map[*ast.BasicLit]bool{}
	for _, im := range f.Imports {
		imports[im.Path] = true
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if HasVersionMarker(x.Name) {
				add("version", "version marker in identifier "+x.Name)
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "time" && x.Sel.Name == "Now" && isPure(pkg) && !isTest {
				add("pure", "L1/L2 must not read the clock (time.Now); inject port.Clock")
			}
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "port" && (x.Sel.Name == "Units" || x.Sel.Name == "UnitFiles") && backendOnly[pkg] {
				add("backend", pkg+" drives services only through port.Backend, not port."+x.Sel.Name)
			}
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "port" && slices.Contains(readOnly[pkg], x.Sel.Name) {
				add("read-only", pkg+" only observes; it may not reference port."+x.Sel.Name)
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Evaluate" && pkg != "internal/app/core" && pkg != "internal/app/policy" && !isTest {
				add("policy-entry", "only app/core may call Evaluate (single policy entry)")
			}
		case *ast.FuncDecl:
			if (pkg == "internal/port" || strings.HasPrefix(pkg, "internal/port/")) && !isTest && x.Body != nil &&
				len(x.Body.List) > 3 && !(strings.HasPrefix(x.Name.Name, "New") && strings.HasSuffix(x.Name.Name, "Error")) && x.Name.Name != "String" {
				add("port-shape", "port holds interfaces and data types; "+x.Name.Name+" has logic")
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && !imports[x] {
				s, _ := strconv.Unquote(x.Value)
				if HasVersionMarker(s) {
					add("version", fmt.Sprintf("version marker in string %q", s))
				}
				if strings.Contains(s, "systemctl") {
					add("systemctl", "systemd is managed over D-Bus; the string \"systemctl\" is forbidden")
				}
				if strings.Contains(s, "sh -c") || strings.Contains(s, "bash -c") {
					add("shell", "shell command strings are forbidden")
				}
				if strings.Contains(s, secretScheme) && pkg != "internal/domain/secretref" && !isTest && !strings.HasPrefix(pkg, "test") {
					add("secret-literal", "secret references are parsed and built only by domain/secretref")
				}
			}
		case *ast.CompositeLit:
			var hasShell, hasC bool
			for _, e := range x.Elts {
				if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					s, _ := strconv.Unquote(bl.Value)
					hasShell = hasShell || shells[s]
					hasC = hasC || s == "-c"
				}
			}
			if hasShell && hasC {
				add("shell", "argv invoking a shell with -c is forbidden")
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
				if HasVersionMarker(line) {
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
