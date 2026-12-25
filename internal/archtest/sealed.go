package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// sealedRegistry is the file declaring port.SealedColumns.
const sealedRegistry = "internal/control/port/sealer.go"

// sealedPortPkg is the full import path of the control port package that
// defines Binding.
const sealedPortPkg = Module + "/internal/control/port"

// checkSealed is rule sealed: every port.Binding written in production
// code names its table as a string literal registered in
// port.SealedColumns, so a master key rotation (which reseals exactly the
// registered columns) covers every sealed use.
func checkSealed(root string) ([]Violation, error) {
	fset := token.NewFileSet()
	registered := map[string]bool{}
	if f, err := parser.ParseFile(fset, filepath.Join(root, sealedRegistry), nil, 0); err == nil {
		ast.Inspect(f, func(n ast.Node) bool {
			vs, ok := n.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "SealedColumns" || len(vs.Values) != 1 {
				return true
			}
			ast.Inspect(vs.Values[0], func(n ast.Node) bool {
				if kv, ok := n.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Table" {
						if s, ok := stringLit(kv.Value); ok {
							registered[s] = true
						}
					}
				}
				return true
			})
			return false
		})
	}
	var out []Violation
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || !(strings.HasPrefix(rel, "internal/") || strings.HasPrefix(rel, "cmd/")) ||
			strings.HasPrefix(rel, "internal/testkit") || strings.HasPrefix(rel, "internal/archtest/") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		aliases, bareAllowed := resolveSealedPortImports(f, rel)
		if len(aliases) == 0 && !bareAllowed {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok || !isBindingType(cl.Type, aliases, bareAllowed) {
				return true
			}
			table := ""
			for _, e := range cl.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Table" {
						if s, ok := stringLit(kv.Value); ok {
							table = s
						} else {
							table = "\x00"
						}
					}
				}
			}
			switch {
			case table == "\x00":
				out = append(out, Violation{rel, "sealed", "a Binding's table must be a string literal (registered in port.SealedColumns)"})
			case table != "" && !registered[table]:
				out = append(out, Violation{rel, "sealed", "table " + table + " is sealed but not registered in port.SealedColumns: a master key rotation would not reseal it"})
			}
			return true
		})
		return nil
	})
	return out, err
}

// resolveSealedPortImports inspects f's actual import paths (via
// strconv.Unquote) and returns all local identifiers bound to sealedPortPkg,
// plus whether bare Binding refers to port.Binding (dot import or inside
// internal/control/port). Blank imports (_) bind no identifier and are ignored.
func resolveSealedPortImports(f *ast.File, rel string) (aliases map[string]bool, bareAllowed bool) {
	if strings.HasPrefix(rel, "internal/control/port/") {
		bareAllowed = true
	}
	for _, imp := range f.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil || importPath != sealedPortPkg {
			continue
		}
		switch {
		case imp.Name == nil:
			if aliases == nil {
				aliases = map[string]bool{}
			}
			aliases[path.Base(importPath)] = true
		case imp.Name.Name == "_":
			// Blank import binds no identifier.
		case imp.Name.Name == ".":
			bareAllowed = true
		default:
			if aliases == nil {
				aliases = map[string]bool{}
			}
			aliases[imp.Name.Name] = true
		}
	}
	return aliases, bareAllowed
}

// isBindingType reports whether e names port.Binding using the file's resolved
// import bindings.
func isBindingType(e ast.Expr, aliases map[string]bool, bareAllowed bool) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return bareAllowed && t.Name == "Binding"
	case *ast.SelectorExpr:
		id, ok := t.X.(*ast.Ident)
		return ok && t.Sel.Name == "Binding" && aliases[id.Name]
	}
	return false
}

func stringLit(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}
