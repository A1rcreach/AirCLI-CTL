package archtest

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"
	"unicode"
)

// isContextBoundCall reports whether call derives a bounded or cancellable
// context from a parent context (WithTimeout*, WithDeadline*, WithCancel*).
// context.WithValue is intentionally NOT included: it does not bound lifetime.
func isContextBoundCall(call *ast.CallExpr, ctxAlias string) bool {
	if ctxAlias == "" || ctxAlias == "." || ctxAlias == "_" {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != ctxAlias {
		return false
	}
	switch sel.Sel.Name {
	case "WithTimeout", "WithTimeoutCause",
		"WithDeadline", "WithDeadlineCause",
		"WithCancel", "WithCancelCause":
		return true
	}
	return false
}

// isContextWithValueCall reports whether call is context.WithValue(parent, k, v).
func isContextWithValueCall(call *ast.CallExpr, ctxAlias string) bool {
	if ctxAlias == "" || ctxAlias == "." || ctxAlias == "_" {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "WithValue" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == ctxAlias
}

// collectUnboundedContextFuncs scans same-file function declarations that return
// an unbounded context.Background() / context.TODO() directly (without wrapping
// it in WithTimeout/WithDeadline/WithCancel).
func collectUnboundedContextFuncs(f *ast.File, ctxAlias string) map[string]bool {
	out := map[string]bool{}
	if ctxAlias == "" || ctxAlias == "." || ctxAlias == "_" {
		return out
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ret, ok := n.(*ast.ReturnStmt)
			if !ok {
				return true
			}
			for _, res := range ret.Results {
				if unboundedContextCall(res, ctxAlias) != "" {
					out[fn.Name.Name] = true
				}
			}
			return true
		})
	}
	return out
}

// checkBoundedBgContext enforces that control-plane use-case modules never pass
// an unbounded context.Background() or context.TODO() — whether directly, via a
// local variable alias, via context.WithValue, or via a local wrapper helper —
// into a call that does not bound its lifetime.
func checkBoundedBgContext(fset *token.FileSet, f *ast.File, ctxAlias string, add func(rule, msg string)) {
	if ctxAlias == "" || ctxAlias == "." || ctxAlias == "_" {
		return
	}
	unboundedFuncs := collectUnboundedContextFuncs(f, ctxAlias)

	var inspectBody func(body *ast.BlockStmt, inherited map[string]string)
	inspectBody = func(body *ast.BlockStmt, inherited map[string]string) {
		if body == nil {
			return
		}
		vars := make(map[string]string, len(inherited))
		for k, v := range inherited {
			vars[k] = v
		}

		// originOf returns a human-readable origin ("context.Background()", "bg()", etc.)
		// if e evaluates to an unbounded context, or "" if bounded/unknown.
		var originOf func(e ast.Expr) string
		originOf = func(e ast.Expr) string {
			for {
				p, ok := e.(*ast.ParenExpr)
				if !ok {
					break
				}
				e = p.X
			}
			if name := unboundedContextCall(e, ctxAlias); name != "" {
				return "context." + name + "()"
			}
			switch x := e.(type) {
			case *ast.Ident:
				return vars[x.Name]
			case *ast.CallExpr:
				if isContextWithValueCall(x, ctxAlias) && len(x.Args) > 0 {
					if orig := originOf(x.Args[0]); orig != "" {
						return "context.WithValue(" + orig + ", ...)"
					}
				}
				callee := calleeSimpleName(x.Fun)
				if callee != "" && unboundedFuncs[callee] {
					return callee + "()"
				}
			}
			return ""
		}

		var walkStmt func(s ast.Stmt)
		var walkExpr func(e ast.Expr)

		walkExpr = func(e ast.Expr) {
			if e == nil {
				return
			}
			switch x := e.(type) {
			case *ast.FuncLit:
				inspectBody(x.Body, vars)
			case *ast.CallExpr:
				walkExpr(x.Fun)
				if isContextBoundCall(x, ctxAlias) {
					// Bounding call (WithTimeout/WithDeadline/WithCancel) may legitimately
					// take an unbounded context as its parent; still inspect non-parent args.
					for i, arg := range x.Args {
						if i == 0 {
							continue
						}
						walkExpr(arg)
					}
					return
				}
				if isContextWithValueCall(x, ctxAlias) {
					// WithValue propagates unboundedness to its return value; if its result
					// is passed directly to an outer call, the outer call will flag it.
					for _, arg := range x.Args {
						walkExpr(arg)
					}
					return
				}
				callee := exprDisplayName(x.Fun)
				for _, arg := range x.Args {
					if orig := originOf(arg); orig != "" {
						line := fset.Position(arg.Pos()).Line
						add("bounded-bg-context", fmt.Sprintf(
							"line %d: unbounded %s passed to %s; unbounded contexts can hang Module.Stop() and leak goroutines — derive a bounded context (context.WithTimeout/WithDeadline or lifecycle context.WithCancel) or propagate caller ctx",
							line, orig, callee,
						))
						continue
					}
					walkExpr(arg)
				}
			case *ast.CompositeLit:
				for _, elt := range x.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if orig := originOf(kv.Value); orig != "" {
							line := fset.Position(kv.Value.Pos()).Line
							add("bounded-bg-context", fmt.Sprintf(
								"line %d: unbounded %s embedded in struct/composite literal; derive a bounded context or propagate caller ctx",
								line, orig,
							))
							continue
						}
						walkExpr(kv.Value)
					} else {
						walkExpr(elt)
					}
				}
			case *ast.SelectorExpr:
				walkExpr(x.X)
			case *ast.UnaryExpr:
				walkExpr(x.X)
			case *ast.BinaryExpr:
				walkExpr(x.X)
				walkExpr(x.Y)
			case *ast.ParenExpr:
				walkExpr(x.X)
			case *ast.IndexExpr:
				walkExpr(x.X)
				walkExpr(x.Index)
			case *ast.SliceExpr:
				walkExpr(x.X)
			case *ast.TypeAssertExpr:
				walkExpr(x.X)
			case *ast.StarExpr:
				walkExpr(x.X)
			}
		}

		walkStmt = func(s ast.Stmt) {
			if s == nil {
				return
			}
			switch x := s.(type) {
			case *ast.BlockStmt:
				for _, st := range x.List {
					walkStmt(st)
				}
			case *ast.AssignStmt:
				for _, rhs := range x.Rhs {
					walkExpr(rhs)
				}
				for i, lhs := range x.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || id.Name == "_" {
						continue
					}
					if i < len(x.Rhs) {
						if orig := originOf(x.Rhs[i]); orig != "" {
							vars[id.Name] = orig
						} else {
							delete(vars, id.Name)
						}
					} else {
						// Multi-return (e.g. ctx, cancel := context.WithTimeout(...)):
						// result is bounded unless explicitly proven otherwise.
						delete(vars, id.Name)
					}
				}
			case *ast.DeclStmt:
				if gd, ok := x.Decl.(*ast.GenDecl); ok {
					for _, sp := range gd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, val := range vs.Values {
							walkExpr(val)
						}
						for i, name := range vs.Names {
							if name.Name == "_" {
								continue
							}
							if i < len(vs.Values) {
								if orig := originOf(vs.Values[i]); orig != "" {
									vars[name.Name] = orig
								} else {
									delete(vars, name.Name)
								}
							}
						}
					}
				}
			case *ast.ExprStmt:
				walkExpr(x.X)
			case *ast.GoStmt:
				walkExpr(x.Call)
			case *ast.DeferStmt:
				walkExpr(x.Call)
			case *ast.ReturnStmt:
				for _, r := range x.Results {
					walkExpr(r)
				}
			case *ast.IfStmt:
				walkStmt(x.Init)
				walkExpr(x.Cond)
				walkStmt(x.Body)
				walkStmt(x.Else)
			case *ast.ForStmt:
				walkStmt(x.Init)
				walkExpr(x.Cond)
				walkStmt(x.Post)
				walkStmt(x.Body)
			case *ast.RangeStmt:
				walkExpr(x.X)
				walkStmt(x.Body)
			case *ast.SwitchStmt:
				walkStmt(x.Init)
				walkExpr(x.Tag)
				walkStmt(x.Body)
			case *ast.TypeSwitchStmt:
				walkStmt(x.Init)
				walkStmt(x.Assign)
				walkStmt(x.Body)
			case *ast.CaseClause:
				for _, e := range x.List {
					walkExpr(e)
				}
				for _, st := range x.Body {
					walkStmt(st)
				}
			case *ast.SelectStmt:
				walkStmt(x.Body)
			case *ast.CommClause:
				walkStmt(x.Comm)
				for _, st := range x.Body {
					walkStmt(st)
				}
			case *ast.SendStmt:
				walkExpr(x.Chan)
				walkExpr(x.Value)
			case *ast.LabeledStmt:
				walkStmt(x.Stmt)
			}
		}

		for _, st := range body.List {
			walkStmt(st)
		}
	}

	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			inspectBody(fn.Body, nil)
		}
	}
}

func calleeSimpleName(fun ast.Expr) string {
	switch x := fun.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	}
	return ""
}

func exprDisplayName(fun ast.Expr) string {
	switch x := fun.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if tail := exprTailName(x.X); tail != "" {
			return tail + "." + x.Sel.Name
		}
		return x.Sel.Name
	}
	return "call"
}

// checkNoOSTempDir enforces that control-plane modules never depend on the
// host-shared os.TempDir() — catching direct calls, function values
// (fn := os.TempDir), and os.CreateTemp/MkdirTemp("", ...) including when "" is
// passed via a local const or variable.
func checkNoOSTempDir(fset *token.FileSet, f *ast.File, osAlias string, add func(rule, msg string)) {
	if osAlias == "" || osAlias == "." || osAlias == "_" {
		return
	}
	// File-level empty-string constants/vars.
	fileEmpty := map[string]bool{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) && isEmptyStringLit(vs.Values[i]) {
					fileEmpty[name.Name] = true
				}
			}
		}
	}

	// Flag any selector os.TempDir (catches both os.TempDir() and fn := os.TempDir).
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == osAlias && sel.Sel.Name == "TempDir" {
			line := fset.Position(sel.Pos()).Line
			add("no-os-tempdir", fmt.Sprintf(
				"line %d: os.TempDir is forbidden in control-plane modules (shared /tmp risks secret/file leakage); inject a controlled 0700 directory via wiring",
				line,
			))
		}
		return true
	})

	// Check os.CreateTemp / os.MkdirTemp with empty dir (literal or local const/var).
	var checkBlock func(body *ast.BlockStmt, inherited map[string]bool)
	checkBlock = func(body *ast.BlockStmt, inherited map[string]bool) {
		if body == nil {
			return
		}
		emptyVars := make(map[string]bool, len(inherited))
		for k, v := range inherited {
			emptyVars[k] = v
		}
		isEmptyExpr := func(e ast.Expr) bool {
			for {
				p, ok := e.(*ast.ParenExpr)
				if !ok {
					break
				}
				e = p.X
			}
			if isEmptyStringLit(e) {
				return true
			}
			if id, ok := e.(*ast.Ident); ok {
				return emptyVars[id.Name]
			}
			return false
		}

		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					if i < len(x.Rhs) && isEmptyExpr(x.Rhs[i]) {
						emptyVars[id.Name] = true
					} else {
						delete(emptyVars, id.Name)
					}
				}
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if i < len(x.Values) && isEmptyExpr(x.Values[i]) {
						emptyVars[name.Name] = true
					} else {
						delete(emptyVars, name.Name)
					}
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "CreateTemp" && sel.Sel.Name != "MkdirTemp") || len(x.Args) == 0 {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == osAlias && isEmptyExpr(x.Args[0]) {
					line := fset.Position(x.Pos()).Line
					add("no-os-tempdir", fmt.Sprintf(
						"line %d: os.%s with empty dir falls back to os.TempDir() (shared /tmp risks secret/file leakage); pass an injected 0700 directory",
						line, sel.Sel.Name,
					))
				}
			}
			return true
		})
	}

	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			checkBlock(fn.Body, fileEmpty)
		}
	}
}

// isSystemctlBin reports whether s names the systemctl binary (bare or path).
func isSystemctlBin(s string) bool {
	s = strings.TrimSpace(s)
	return s == "systemctl" || strings.HasSuffix(s, "/systemctl") || strings.HasPrefix(s, "systemctl ")
}

// checkExecPrimitives inspects command invocations and argv slice literals for
// forbidden systemctl invocations and shell -c invocations, without false-
// positiving on comments, prose error messages, or unrelated string literals.
func checkExecPrimitives(fset *token.FileSet, f *ast.File, add func(rule, msg string)) {
	// Track simple file/func string bindings for argv resolution.
	strVal := func(e ast.Expr, locals map[string]string) (string, bool) {
		if bl, ok := e.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			s, err := strconv.Unquote(bl.Value)
			return s, err == nil
		}
		if id, ok := e.(*ast.Ident); ok {
			v, exists := locals[id.Name]
			return v, exists
		}
		return "", false
	}

	fileStrs := map[string]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if s, ok := strVal(vs.Values[i], fileStrs); ok {
						fileStrs[name.Name] = s
					}
				}
			}
		}
	}

	execCallee := map[string]bool{
		"Run": true, "Output": true, "CombinedOutput": true,
		"Start": true, "Command": true, "CommandContext": true,
		"Exec": true, "ExecOutput": true,
	}

	inspectNode := func(root ast.Node, locals map[string]string) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok {
						continue
					}
					if i < len(x.Rhs) {
						if s, ok := strVal(x.Rhs[i], locals); ok {
							locals[id.Name] = s
						} else {
							delete(locals, id.Name)
						}
					}
				}
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if i < len(x.Values) {
						if s, ok := strVal(x.Values[i], locals); ok {
							locals[name.Name] = s
						} else {
							delete(locals, name.Name)
						}
					}
				}
			case *ast.CompositeLit:
				// Check argv slices such as []string{"/usr/bin/systemctl", ...} or []string{"/bin/sh", "-c", ...}.
				var hasShell, hasC bool
				for _, elt := range x.Elts {
					s, ok := strVal(elt, locals)
					if !ok {
						continue
					}
					if isSystemctlBin(s) {
						line := fset.Position(x.Pos()).Line
						add("systemctl", fmt.Sprintf(
							"line %d: systemd is managed over D-Bus (internal/primitive/dbusx), never by spawning systemctl",
							line,
						))
					}
					if strings.Contains(s, "sh -c") || strings.Contains(s, "bash -c") {
						line := fset.Position(x.Pos()).Line
						add("shell", fmt.Sprintf(
							"line %d: shell command strings (sh -c / bash -c) are forbidden; invoke the target binary directly via execx with explicit argv",
							line,
						))
					}
					hasShell = hasShell || shells[s]
					hasC = hasC || s == "-c"
				}
				if hasShell && hasC {
					line := fset.Position(x.Pos()).Line
					add("shell", fmt.Sprintf(
						"line %d: argv invoking a shell with -c is forbidden; invoke the target binary directly via execx with explicit argv",
						line,
					))
				}
			case *ast.CallExpr:
				callee := calleeSimpleName(x.Fun)
				if !execCallee[callee] {
					return true
				}
				var hasShell, hasC bool
				for _, arg := range x.Args {
					s, ok := strVal(arg, locals)
					if !ok {
						continue
					}
					if isSystemctlBin(s) {
						line := fset.Position(arg.Pos()).Line
						add("systemctl", fmt.Sprintf(
							"line %d: systemd is managed over D-Bus (internal/primitive/dbusx), never by calling %s with systemctl",
							line, callee,
						))
					}
					if strings.Contains(s, "sh -c") || strings.Contains(s, "bash -c") {
						line := fset.Position(arg.Pos()).Line
						add("shell", fmt.Sprintf(
							"line %d: shell command string passed to %s is forbidden; invoke the target binary directly via execx with explicit argv",
							line, callee,
						))
					}
					hasShell = hasShell || shells[s]
					hasC = hasC || s == "-c"
				}
				if hasShell && hasC {
					line := fset.Position(x.Pos()).Line
					add("shell", fmt.Sprintf(
						"line %d: %s invoking a shell with -c is forbidden; invoke the target binary directly via execx with explicit argv",
						line, callee,
					))
				}
			}
			return true
		})
	}

	// Inspect package-level variable/const initializers and each function body.
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.GenDecl:
			locals := make(map[string]string, len(fileStrs))
			for k, v := range fileStrs {
				locals[k] = v
			}
			inspectNode(x, locals)
		case *ast.FuncDecl:
			if x.Body == nil {
				continue
			}
			locals := make(map[string]string, len(fileStrs))
			for k, v := range fileStrs {
				locals[k] = v
			}
			inspectNode(x.Body, locals)
		}
	}
}

// checkASTForbiddenToken scans AST imports, identifiers, and string literals
// (explicitly NOT comments) for a case-insensitive forbidden token.
func checkASTForbiddenToken(f *ast.File, tokenLower, rule, msg string, add func(rule, msg string)) {
	found := false
	for _, im := range f.Imports {
		ip, _ := strconv.Unquote(im.Path.Value)
		if strings.Contains(strings.ToLower(ip), tokenLower) {
			found = true
			break
		}
	}
	if !found {
		ast.Inspect(f, func(n ast.Node) bool {
			if found {
				return false
			}
			switch x := n.(type) {
			case *ast.Ident:
				if strings.Contains(strings.ToLower(x.Name), tokenLower) {
					found = true
					return false
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					s, _ := strconv.Unquote(x.Value)
					if strings.Contains(strings.ToLower(s), tokenLower) {
						found = true
						return false
					}
				}
			}
			return true
		})
	}
	if found {
		add(rule, msg)
	}
}

// camelTokens splits an identifier into CamelCase / snake_case word tokens so
// spi-neutral matches whole domain words ("ServiceSpec" -> ["Service","Spec"])
// without false-positiving on unrelated words ("Special", "Uncertain").
func camelTokens(name string) []string {
	var out []string
	runes := []rune(name)
	start := 0
	flush := func(end int) {
		if end > start {
			w := strings.Trim(string(runes[start:end]), "_")
			if w != "" {
				out = append(out, w)
			}
		}
	}
	for i := 0; i < len(runes); i++ {
		if runes[i] == '_' {
			flush(i)
			start = i + 1
			continue
		}
		if i > start && unicode.IsUpper(runes[i]) {
			prevLower := unicode.IsLower(runes[i-1])
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if prevLower || nextLower {
				flush(i)
				start = i
			}
		}
	}
	flush(len(runes))
	return out
}

// keep path imported check clean
var _ = path.Base
