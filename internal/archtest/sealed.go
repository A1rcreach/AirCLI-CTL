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

// sealedRegistryConsumer is the SQLite SealedRepo implementation that iterates
// port.SealedColumns itself during master key rotation.
const sealedRegistryConsumer = "internal/control/adapter/sqlite/sealed.go"

// sealedPortPkg is the full import path of the control port package that
// defines Binding.
const sealedPortPkg = Module + "/internal/control/port"

type sealedTableSpec struct {
	purposes       map[string]bool
	dynamicPurpose bool
}

// checkSealed is rule sealed: every port.Binding constructed in production
// code uses a keyed composite literal whose (Table, Purpose) is registered in
// port.SealedColumns, with no positional literals, empty Table/Purpose, type
// alias bypasses, or post-construction Table/Purpose mutation, so a master key
// rotation covers every sealed use.
func checkSealed(root string) ([]Violation, error) {
	fset := token.NewFileSet()
	registered := parseSealedRegistry(fset, filepath.Join(root, sealedRegistry))

	type parsedSealedFile struct {
		rel         string
		file        *ast.File
		aliases     map[string]bool
		bareAllowed bool
	}
	byDir := map[string][]parsedSealedFile{}
	var dirs []string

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
		dir := path.Dir(rel)
		if _, seen := byDir[dir]; !seen {
			dirs = append(dirs, dir)
		}
		byDir[dir] = append(byDir[dir], parsedSealedFile{
			rel:         rel,
			file:        f,
			aliases:     aliases,
			bareAllowed: bareAllowed,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	var out []Violation
	for _, dir := range dirs {
		files := byDir[dir]
		// Collect package-scoped type aliases transitively across all files in
		// the directory so fileB.go constructing B{...} (where fileA.go defines
		// type B = port.Binding) is caught even if fileB.go does not import port.
		pkgTypes := map[string]bool{}
		type fileSpec struct {
			pf   parsedSealedFile
			spec *ast.TypeSpec
		}
		var specs []fileSpec
		for _, pf := range files {
			ast.Inspect(pf.file, func(n ast.Node) bool {
				if ts, ok := n.(*ast.TypeSpec); ok {
					specs = append(specs, fileSpec{pf: pf, spec: ts})
				}
				return true
			})
		}
		for changed := true; changed; {
			changed = false
			for _, fs := range specs {
				if pkgTypes[fs.spec.Name.Name] {
					continue
				}
				if isBindingType(fs.spec.Type, fs.pf.aliases, fs.pf.bareAllowed, pkgTypes) {
					pkgTypes[fs.spec.Name.Name] = true
					changed = true
				}
			}
		}

		for _, pf := range files {
			if len(pf.aliases) == 0 && !pf.bareAllowed && len(pkgTypes) == 0 {
				continue
			}
			isBinding := func(e ast.Expr) bool {
				return isBindingType(e, pf.aliases, pf.bareAllowed, pkgTypes)
			}
			bindingVars := collectBindingVars(pf.file, isBinding)

			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CompositeLit:
					if !isBinding(node.Type) {
						return true
					}
					if v, bad := validateBindingLiteral(pf.rel, node, registered); bad {
						out = append(out, v)
					}
				case *ast.AssignStmt:
					if pf.rel == sealedRegistryConsumer {
						return true
					}
					for _, lhs := range node.Lhs {
						sel, ok := lhs.(*ast.SelectorExpr)
						if !ok || (sel.Sel.Name != "Table" && sel.Sel.Name != "Purpose") {
							continue
						}
						if id, ok := sel.X.(*ast.Ident); ok && bindingVars[id.Name] {
							out = append(out, Violation{pf.rel, "sealed", "Binding." + sel.Sel.Name + " must be set in a keyed composite literal, not mutated via assignment"})
						} else if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Binding" {
							out = append(out, Violation{pf.rel, "sealed", "Binding." + sel.Sel.Name + " must be set in a keyed composite literal, not mutated via assignment"})
						}
					}
				}
				return true
			})
		}
	}
	return out, nil
}

func parseSealedRegistry(fset *token.FileSet, path string) map[string]sealedTableSpec {
	registered := map[string]sealedTableSpec{}
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return registered
	}
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "SealedColumns" || len(vs.Values) != 1 {
			return true
		}
		sl, ok := vs.Values[0].(*ast.CompositeLit)
		if !ok {
			return false
		}
		for _, elt := range sl.Elts {
			cl, ok := elt.(*ast.CompositeLit)
			if !ok {
				continue
			}
			var tbl, purpose, purposeCol string
			for _, field := range cl.Elts {
				kv, ok := field.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				k, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				s, ok := stringLit(kv.Value)
				if !ok {
					continue
				}
				switch k.Name {
				case "Table":
					tbl = s
				case "Purpose":
					purpose = s
				case "PurposeColumn":
					purposeCol = s
				}
			}
			if tbl == "" {
				continue
			}
			spec := registered[tbl]
			if spec.purposes == nil {
				spec.purposes = map[string]bool{}
			}
			if purpose != "" {
				spec.purposes[purpose] = true
			}
			if purposeCol != "" {
				spec.dynamicPurpose = true
			}
			registered[tbl] = spec
		}
		return false
	})
	return registered
}

func validateBindingLiteral(rel string, cl *ast.CompositeLit, registered map[string]sealedTableSpec) (Violation, bool) {
	if len(cl.Elts) == 0 {
		return Violation{rel, "sealed", "a Binding composite literal must specify keyed Table and Purpose registered in port.SealedColumns"}, true
	}
	var (
		hasTable     bool
		tableLit     string
		tableIsLit   bool
		hasPurpose   bool
		purposeLit   string
		purposeIsLit bool
	)
	for _, e := range cl.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return Violation{rel, "sealed", "a Binding composite literal must use keyed fields (unkeyed positional literals are forbidden)"}, true
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch k.Name {
		case "Table":
			hasTable = true
			if s, ok := stringLit(kv.Value); ok {
				tableLit = s
				tableIsLit = true
			}
		case "Purpose":
			hasPurpose = true
			if s, ok := stringLit(kv.Value); ok {
				purposeLit = s
				purposeIsLit = true
			}
		}
	}
	if !hasTable {
		return Violation{rel, "sealed", "a Binding must specify a non-empty Table string literal registered in port.SealedColumns"}, true
	}
	if !tableIsLit {
		return Violation{rel, "sealed", "a Binding's Table must be a string literal (registered in port.SealedColumns)"}, true
	}
	if tableLit == "" {
		return Violation{rel, "sealed", "a Binding's Table must not be empty"}, true
	}
	spec, ok := registered[tableLit]
	if !ok {
		return Violation{rel, "sealed", "table " + tableLit + " is sealed but not registered in port.SealedColumns: a master key rotation would not reseal it"}, true
	}
	if !hasPurpose {
		return Violation{rel, "sealed", "a Binding for table " + tableLit + " must specify Purpose registered in port.SealedColumns"}, true
	}
	if !purposeIsLit {
		if !spec.dynamicPurpose {
			return Violation{rel, "sealed", "table " + tableLit + " has static Purpose in port.SealedColumns: Binding.Purpose must be a registered string literal"}, true
		}
		return Violation{}, false
	}
	if purposeLit == "" {
		return Violation{rel, "sealed", "a Binding's Purpose for table " + tableLit + " must not be empty"}, true
	}
	if !spec.dynamicPurpose && !spec.purposes[purposeLit] {
		return Violation{rel, "sealed", "purpose " + purposeLit + " is not registered for table " + tableLit + " in port.SealedColumns: a master key rotation would not reseal it"}, true
	}
	return Violation{}, false
}

// collectBindingVars collects identifier names in f declared or initialized as
// port.Binding (or a pointer/alias to it) so post-construction field mutations
// can be flagged.
func collectBindingVars(f *ast.File, isBinding func(ast.Expr) bool) map[string]bool {
	vars := map[string]bool{}
	isBindingOrPtr := func(e ast.Expr) bool {
		if star, ok := e.(*ast.StarExpr); ok {
			e = star.X
		}
		return isBinding(e)
	}
	exprIsBinding := func(e ast.Expr) bool {
		if ue, ok := e.(*ast.UnaryExpr); ok && ue.Op == token.AND {
			e = ue.X
		}
		if cl, ok := e.(*ast.CompositeLit); ok {
			return isBinding(cl.Type)
		}
		return false
	}
	addFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			if isBindingOrPtr(field.Type) {
				for _, name := range field.Names {
					vars[name.Name] = true
				}
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if node.Type != nil && isBindingOrPtr(node.Type) {
				for _, name := range node.Names {
					vars[name.Name] = true
				}
			}
			for i, v := range node.Values {
				if i < len(node.Names) && exprIsBinding(v) {
					vars[node.Names[i].Name] = true
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for i, v := range node.Rhs {
					if i < len(node.Lhs) && exprIsBinding(v) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok {
							vars[id.Name] = true
						}
					}
				}
			}
		case *ast.FuncDecl:
			addFieldList(node.Type.Params)
			addFieldList(node.Type.Results)
		case *ast.FuncLit:
			addFieldList(node.Type.Params)
			addFieldList(node.Type.Results)
		}
		return true
	})
	return vars
}

// resolveSealedPortImports inspects f's actual import paths (via
// strconv.Unquote) and returns all local identifiers bound to sealedPortPkg,
// plus whether bare Binding refers to port.Binding (dot import or inside
// internal/control/port). Blank imports (_) bind no identifier and are ignored.
func resolveSealedPortImports(f *ast.File, rel string) (aliases map[string]bool, bareAllowed bool) {
	if path.Dir(rel) == "internal/control/port" {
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
// import bindings and local type aliases.
func isBindingType(e ast.Expr, aliases map[string]bool, bareAllowed bool, localTypes map[string]bool) bool {
	switch t := e.(type) {
	case *ast.Ident:
		if localTypes[t.Name] {
			return true
		}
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
