package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
)

// sealedRegistry is the file declaring port.SealedColumns.
const sealedRegistry = "internal/control/port/sealer.go"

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
		ast.Inspect(f, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok || !isBindingType(cl.Type) {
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

// isBindingType reports Binding or <pkg>.Binding.
func isBindingType(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "Binding"
	case *ast.SelectorExpr:
		id, ok := t.X.(*ast.Ident)
		return ok && t.Sel.Name == "Binding" && strings.HasSuffix(id.Name, "port")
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
