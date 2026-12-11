// Package archtest enforces the layering rules of the code base by parsing
// Go sources. It is used from tests (see archtest_test.go).
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Module is the module path.
const Module = "github.com/A1rcreach/AirCLI-CTL"

// allow maps a package prefix (relative to the module) to the internal
// prefixes it may import. The longest matching key wins.
var allow = map[string][]string{
	"internal/api":            {},
	"internal/apiclient":      {"internal/api"},
	"internal/cli":            {"internal/api", "internal/apiclient"},
	"internal/domain":         {"internal/domain"},
	"internal/authz":          {"internal/api"},
	"internal/app/ports":      {"internal/domain"},
	"internal/app/journal":    {"internal/app/ports"},
	"internal/app":            {"internal/api", "internal/authz", "internal/domain", "internal/app/ports", "internal/app/journal", "internal/app/kit"},
	"internal/app/modules":    {"internal/api", "internal/authz", "internal/domain", "internal/app"},
	"internal/store":          {"internal/app/ports", "internal/domain"},
	"internal/platform/fsx":   {},
	"internal/platform/execx": {},
	"internal/platform":       {"internal/domain", "internal/app/ports", "internal/platform/fsx", "internal/platform/execx"},
	"internal/daemon":         {"internal/api", "internal/authz", "internal/app", "internal/domain/audit"},
	"internal/release":        {"internal/platform", "internal/store", "internal/domain", "internal/app/ports"},
	"internal/testkit":        {"internal"},
	"internal/archtest":       {},
	"cmd":                     {"internal"},
	"test":                    {"internal"}, // harness suites (string/shell rules still apply)
}

// Violation is one broken rule.
type Violation struct {
	File string
	Rule string
	Msg  string
}

func (v Violation) String() string { return fmt.Sprintf("%s: [%s] %s", v.File, v.Rule, v.Msg) }

func rulesFor(rel string) ([]string, bool) {
	best := ""
	for k := range allow {
		if (rel == k || strings.HasPrefix(rel, k+"/")) && len(k) > len(best) {
			best = k
		}
	}
	if best == "" {
		return nil, false
	}
	return allow[best], true
}

func allowed(target string, list []string) bool {
	for _, a := range list {
		if target == a || strings.HasPrefix(target, a+"/") {
			return true
		}
	}
	return false
}

var shells = map[string]bool{"sh": true, "/bin/sh": true, "/usr/bin/sh": true, "bash": true, "/bin/bash": true, "/usr/bin/bash": true, "dash": true, "/bin/dash": true}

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
		isTest := strings.HasSuffix(p, "_test.go")
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		pkgRel := filepath.ToSlash(filepath.Dir(rel))
		list, known := rulesFor(pkgRel)
		if !known {
			out = append(out, Violation{rel, "layer", "package " + pkgRel + " is not in the layer table"})
		}
		for _, im := range f.Imports {
			ip, _ := strconv.Unquote(im.Path.Value)
			if ip == "os/exec" && !isTest && pkgRel != "internal/platform/execx" && !strings.HasPrefix(pkgRel, "internal/testkit") {
				out = append(out, Violation{rel, "exec", "os/exec may only be imported by internal/platform/execx (and test support)"})
			}
			if !strings.HasPrefix(ip, Module+"/") || isTest && pkgRel == "internal/archtest" {
				continue
			}
			target := strings.TrimPrefix(ip, Module+"/")
			if target == pkgRel {
				continue
			}
			if isTest && (allowed(target, []string{"internal/testkit", "internal/store", "internal/apiclient"})) {
				continue // tests may wire real storage and fakes
			}
			if known && !allowed(target, list) {
				out = append(out, Violation{rel, "layer", fmt.Sprintf("%s must not import %s", pkgRel, target)})
			}
		}
		if pkgRel == "internal/archtest" {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					s, _ := strconv.Unquote(x.Value)
					if strings.Contains(s, "systemctl") {
						out = append(out, Violation{rel, "systemctl", "systemd is managed over D-Bus; the string \"systemctl\" is forbidden"})
					}
					if strings.Contains(s, "sh -c") || strings.Contains(s, "bash -c") {
						out = append(out, Violation{rel, "shell", "shell command strings are forbidden"})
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
					out = append(out, Violation{rel, "shell", "argv invoking a shell with -c is forbidden"})
				}
			}
			return true
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, err
}
