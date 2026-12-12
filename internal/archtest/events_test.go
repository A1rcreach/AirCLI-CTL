package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/reconcile"
)

// eventConsts reads the event kind constants of internal/api/events.go
// (name → value).
func eventConsts(t *testing.T, root string) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, "internal/api/events.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && strings.HasPrefix(n.Name, "Event") {
					v, _ := strconv.Unquote(lit.Value)
					out[n.Name] = v
				}
			}
		}
	}
	return out
}

func apiSelectors(n ast.Node, consts map[string]string, add func(string)) {
	ast.Inspect(n, func(x ast.Node) bool {
		if s, ok := x.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Name == "api" {
				if v, ok := consts[s.Sel.Name]; ok {
					add(v)
				}
			}
		}
		return true
	})
}

// daemonPublished is the set of event kinds the daemon publishes with
// the api constants: the kind argument of every Publish/publish call in
// internal/app, followed through event.Kind(...), a package-level table
// it indexes and a local variable assigned in the same function, plus
// the event.UnitKinds the wiring hands to WatchUnits. A kind
// written as a string literal that equals an api constant is reported:
// those kinds are published with the constant only.
func daemonPublished(t *testing.T, root string, consts map[string]string) (map[string]bool, []string) {
	t.Helper()
	values := map[string]bool{}
	for _, v := range consts {
		values[v] = true
	}
	pkgs := map[string][]*ast.File{}
	names := map[*ast.File]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal/app"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		pkgs[filepath.Dir(p)] = append(pkgs[filepath.Dir(p)], f)
		names[f], _ = filepath.Rel(root, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := map[string]bool{}
	add := func(v string) { pub[v] = true }
	var bad []string
	for _, files := range pkgs {
		for _, f := range files { // the kinds the wiring hands to event.WatchUnits
			ast.Inspect(f, func(x ast.Node) bool {
				if cl, ok := x.(*ast.CompositeLit); ok {
					if s, ok := cl.Type.(*ast.SelectorExpr); ok && s.Sel.Name == "UnitKinds" {
						apiSelectors(cl, consts, add)
					}
				}
				return true
			})
		}
		tables := map[string]ast.Node{}
		for _, f := range files {
			for _, d := range f.Decls {
				if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
					for _, s := range g.Specs {
						vs := s.(*ast.ValueSpec)
						for i, n := range vs.Names {
							if i < len(vs.Values) {
								tables[n.Name] = vs.Values[i]
							}
						}
					}
				}
			}
		}
		for _, f := range files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				locals := func(name string) {
					ast.Inspect(fn.Body, func(x ast.Node) bool {
						switch a := x.(type) {
						case *ast.AssignStmt:
							for i, l := range a.Lhs {
								if id, ok := l.(*ast.Ident); ok && id.Name == name && i < len(a.Rhs) {
									apiSelectors(a.Rhs[i], consts, add)
								}
							}
						case *ast.ValueSpec:
							for i, id := range a.Names {
								if id.Name == name && i < len(a.Values) {
									apiSelectors(a.Values[i], consts, add)
								}
							}
						}
						return true
					})
				}
				var kind func(e ast.Expr)
				kind = func(e ast.Expr) {
					switch k := e.(type) {
					case *ast.SelectorExpr:
						apiSelectors(k, consts, add)
					case *ast.CallExpr:
						if len(k.Args) == 1 {
							kind(k.Args[0])
						}
					case *ast.IndexExpr:
						if id, ok := k.X.(*ast.Ident); ok && tables[id.Name] != nil {
							apiSelectors(tables[id.Name], consts, add)
						}
					case *ast.Ident:
						locals(k.Name)
					case *ast.BasicLit:
						if v, _ := strconv.Unquote(k.Value); values[v] {
							bad = append(bad, names[f]+": event "+k.Value+" written as a literal; use its api constant")
						}
					}
				}
				ast.Inspect(fn.Body, func(x ast.Node) bool {
					c, ok := x.(*ast.CallExpr)
					if !ok || len(c.Args) < 2 {
						return true
					}
					name := ""
					switch f := c.Fun.(type) {
					case *ast.SelectorExpr:
						name = f.Sel.Name
					case *ast.Ident:
						name = f.Name
					}
					if name == "Publish" || name == "publish" {
						kind(c.Args[1])
					}
					return true
				})
			}
		}
	}
	return pub, bad
}

// Every event kind the CTL service's reconcile pass is triggered by is
// published by the daemon (with the same api constant), so a trigger
// without an end-to-end case still cannot name an event that never comes.
func TestReconcileTriggersArePublished(t *testing.T) {
	root := "../.."
	consts := eventConsts(t, root)
	pub, bad := daemonPublished(t, root, consts)
	for _, b := range bad {
		t.Error(b)
	}
	for _, k := range reconcile.TriggerKinds {
		if !pub[k] {
			t.Errorf("reconcile trigger %q is not published by the daemon", k)
		}
	}
	// the checker sees the publish forms in use (table, local variable)
	for _, k := range []string{"service.enable", "service.sandbox_revoked", "unit.state", "plan.apply"} {
		if !pub[k] {
			t.Errorf("checker missed the published kind %q", k)
		}
	}
	// every constant is published (an unused one would be dead code)
	for n, v := range consts {
		if !pub[v] {
			t.Errorf("api.%s (%q) is never published", n, v)
		}
	}
}
