package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// No result type can carry a secret value back out: only request params
// (SecretSetParams hands a secret in) may have a value field.
func TestNoValueFieldsOutsideSecretParams(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, fld := range st.Fields.List {
				for _, name := range fld.Names {
					switch strings.ToLower(name.Name) {
					case "value", "plaintext", "secret":
						if !strings.HasSuffix(ts.Name.Name, "Params") {
							t.Errorf("%s.%s: result types must not carry secret values", ts.Name.Name, name.Name)
						}
					}
				}
			}
			return true
		})
	}
}
