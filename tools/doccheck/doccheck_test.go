package doccheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/server"
)

const root = "../.."

var (
	codeRe  = regexp.MustCompile(`\bAIR\b-?[A-Z0-9-]*\*?`)
	codeTok = regexp.MustCompile(`^AIR-[A-Z]+(-[A-Z]+)*$`)
	tickRe  = regexp.MustCompile("\x60([^\x60\n]+)\x60")
	litRe   = regexp.MustCompile(`"([a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+)(?::[a-z0-9_-]*)?"`)
	unitRe  = regexp.MustCompile(`^airctl[a-z0-9-]*@?\.(service|socket|timer|path)$`)
	pathRe  = regexp.MustCompile(`^(internal/)?(app|domain|host|spi|primitive|port|adapter|testkit|control|api|module|archtest|fault|validate|cli|apiclient)(/[a-z0-9_]+)+(\.go)?/?$`)
	repoRe  = regexp.MustCompile(`^(cmd|tools|test|scripts|internal|docs)/[A-Za-z0-9_./-]+$`)
)

// docs lists the checked documents: docs/**/*.md except docs/archive.
func docs(t *testing.T) map[string]string {
	out := map[string]string{}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "archive" {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".md") {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// constStrings returns the string constants of a Go file whose names start
// with prefix.
func constStrings(t *testing.T, file, prefix string) map[string]bool {
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, file), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			v := s.(*ast.ValueSpec)
			for i, n := range v.Names {
				if i < len(v.Values) && strings.HasPrefix(n.Name, prefix) {
					if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						s, _ := strconv.Unquote(lit.Value)
						out[s] = true
					}
				}
			}
		}
	}
	return out
}

// keys adds the dotted JSON keys of a configuration type.
func keys(typ reflect.Type, prefix string, out map[string]bool) {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		out[prefix+name] = true
		keys(f.Type, prefix+name+".", out)
	}
}

// goNames collects what the production Go code spells: dotted string
// literals (step kinds, journal types, setting keys, notification kinds)
// and airctl unit names.
func goNames(t *testing.T) (dotted, units, suffixes map[string]bool) {
	dotted, units, suffixes = map[string]bool{}, map[string]bool{}, map[string]bool{}
	suffixLit := regexp.MustCompile(`"(\.[a-z][a-z0-9_]*)"`)
	unitLit := regexp.MustCompile(`"(airctl[a-z0-9-]*@?\.(service|socket|timer|path))"`)
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "testdata") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range litRe.FindAllStringSubmatch(string(b), -1) {
				dotted[m[1]] = true
			}
			for _, m := range suffixLit.FindAllStringSubmatch(string(b), -1) {
				suffixes[m[1]] = true
			}
			for _, m := range unitLit.FindAllStringSubmatch(string(b), -1) {
				units[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dotted, units, suffixes
}

// history are documents that record the hand migration from an older
// layout: they name what was, so only their error codes are checked.
var history = map[string]bool{
	"docs/operations/manual-migration.md": true,
}

var (
	fileExt = regexp.MustCompile(`\.(go|json|jsonl|md|sh|mjs|toml|yaml|caddy|cred|db)$`)
	heading = regexp.MustCompile(`^(#+) (.*)$`)
)

// Planned is the heading word of a section that describes what is not
// built yet (docs/architecture/architecture.md, 文档约定): names and paths
// inside it are not checked; everything else is.
const Planned = "规划（未实现）"

// ticks returns the backquoted tokens outside planned sections.
func ticks(text string) []string {
	var out []string
	var stack []bool // per heading level: planned
	for _, line := range strings.Split(text, "\n") {
		if m := heading.FindStringSubmatch(line); m != nil {
			lvl := len(m[1])
			if len(stack) >= lvl {
				stack = stack[:lvl-1]
			}
			for len(stack) < lvl-1 {
				stack = append(stack, false)
			}
			stack = append(stack, strings.Contains(m[2], Planned))
		}
		skip := false
		for _, p := range stack {
			skip = skip || p
		}
		if skip {
			continue
		}
		for _, m := range tickRe.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// expand turns the shorthand a.b/c/d into a.b, a.c, a.d; each part after
// the first may hang off any prefix of the first (access.role.create/grant
// means access.role.create and policy.grant).
func expand(tok string, known func(string) bool) (bad []string) {
	parts := strings.Split(tok, "/")
	if !known(parts[0]) {
		bad = append(bad, parts[0])
	}
	segs := strings.Split(parts[0], ".")
	for _, p := range parts[1:] {
		ok := false
		for i := len(segs) - 1; i >= 1 && !ok; i-- {
			ok = known(strings.Join(segs[:i], ".") + "." + p)
		}
		if !ok {
			bad = append(bad, parts[0]+"/"+p)
		}
	}
	return bad
}

// pkgExists resolves internal/x, x (under internal/) and x under
// internal/control/; a trailing .go names a file.
func pkgExists(tok string) bool {
	tok = strings.TrimSuffix(strings.TrimPrefix(tok, "internal/"), "/")
	for _, base := range []string{"internal", "internal/control"} {
		if _, err := os.Stat(filepath.Join(root, base, tok)); err == nil {
			return true
		}
	}
	return false
}

type finding struct{ file, msg string }

// Every error code, operation, event, configuration key, airctl unit and
// package path the documents name exists in the code.
func TestDocsMatchCode(t *testing.T) {
	codes := constStrings(t, "internal/api/wire.go", "Code")
	names := map[string]bool{}
	domains := map[string]bool{}
	for op := range api.Ops {
		names[string(op)] = true
		domains[strings.Split(string(op), ".")[0]] = true
	}
	for ev := range constStrings(t, "internal/api/events.go", "Event") {
		names[ev] = true
		domains[strings.Split(ev, ".")[0]] = true
	}
	keys(reflect.TypeOf(install.Config{}), "", names)
	keys(reflect.TypeOf(server.Config{}), "", names)
	dotted, units, suffixes := goNames(t)
	for n := range dotted {
		names[n] = true
	}
	exports := map[string]map[string]bool{}
	for q, dirs := range qualPkgs {
		exports[q] = map[string]bool{}
		for _, d := range dirs {
			for n := range declared(t, d) {
				exports[q][n] = true
			}
		}
	}
	known := func(n string) bool {
		if names[n] {
			return true
		}
		// names the code splices: "<component>" + ".restarted"
		i := strings.LastIndex(n, ".")
		return i > 0 && suffixes[n[i:]] && domains[strings.Split(n, ".")[0]]
	}
	shape := regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+(/[a-z][a-z0-9_.]*)*$`)
	var bad []finding
	for file, text := range docs(t) {
		for _, m := range tickRe.FindAllStringSubmatch(text, -1) {
			if tok := strings.TrimSpace(m[1]); unitRe.MatchString(tok) && !units[tok] && !strings.HasSuffix(file, "manual-migration.md") {
				bad = append(bad, finding{file, "unit `" + tok + "` is not named in the code"})
			}
		}
		for _, c := range codeRe.FindAllString(text, -1) {
			if strings.HasSuffix(c, "-*") {
				continue // AIR-* means every code
			}
			if !codeTok.MatchString(c) {
				bad = append(bad, finding{file, "incomplete error code " + strconv.Quote(c) + " (name the code)"})
			} else if !codes[c] {
				bad = append(bad, finding{file, "error code " + c + " is not in internal/api/wire.go"})
			}
		}
		if history[file] {
			continue // a record of changes: codes and units only
		}
		for _, m := range ticks(text) {
			tok := strings.TrimSpace(m)
			name, _, _ := strings.Cut(tok, ":") // plan.apply:deferred
			switch {
			case qualRe.MatchString(tok):
				m := qualRe.FindStringSubmatch(tok)
				if !exports[m[1]][m[2]] {
					bad = append(bad, finding{file, "`" + m[1] + "." + m[2] + "` is not declared in " + strings.Join(qualPkgs[m[1]], " or ")})
				}
			case fileExt.MatchString(name):
			case shape.MatchString(name) && domains[strings.Split(name, ".")[0]]:
				for _, b := range expand(name, known) {
					bad = append(bad, finding{file, "`" + b + "` is not an operation, an event, a configuration key or a name the code uses"})
				}
			case pathRe.MatchString(tok):
				if !pkgExists(tok) {
					bad = append(bad, finding{file, "package path `" + tok + "` does not exist"})
				}
			case repoRe.MatchString(tok) && !strings.ContainsAny(tok, "*<"):
				if _, err := os.Stat(filepath.Join(root, strings.TrimSuffix(tok, "/"))); err != nil {
					bad = append(bad, finding{file, "path `" + tok + "` does not exist"})
				}
			}
		}
	}
	sort.Slice(bad, func(i, j int) bool {
		if bad[i].file != bad[j].file {
			return bad[i].file < bad[j].file
		}
		return bad[i].msg < bad[j].msg
	})
	seen := map[finding]bool{}
	for _, f := range bad {
		if !seen[f] {
			seen[f] = true
			t.Errorf("%s: %s", f.file, f.msg)
		}
	}
}

// qualPkgs are the package qualifiers a document may use in front of an
// exported name, and the packages they stand for (port and module exist
// on both planes).
var qualPkgs = map[string][]string{
	"spi":          {"internal/spi"},
	"port":         {"internal/port", "internal/control/port"},
	"control/port": {"internal/control/port"},
	"api":          {"internal/api"},
	"fault":        {"internal/fault"},
	"clock":        {"internal/primitive/clock"},
	"ids":          {"internal/primitive/ids"},
	"module":       {"internal/app/module", "internal/control/app/module"},
	"journal":      {"internal/app/journal"},
	"machine":      {"internal/domain/machine"},
}

var qualRe = regexp.MustCompile(`^(spi|port|control/port|api|fault|clock|ids|module|journal|machine)\.([A-Z][A-Za-z0-9_]*)(\.[A-Za-z_][A-Za-z0-9_]*)*(\[[A-Za-z]*\])?(\(\))?$`)

// declared returns the exported top-level names of a package directory.
func declared(t *testing.T, dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		{
			for _, d := range f.Decls {
				switch x := d.(type) {
				case *ast.FuncDecl:
					if x.Recv == nil && x.Name.IsExported() {
						out[x.Name.Name] = true
					}
				case *ast.GenDecl:
					for _, sp := range x.Specs {
						switch s := sp.(type) {
						case *ast.TypeSpec:
							out[s.Name.Name] = true
						case *ast.ValueSpec:
							for _, n := range s.Names {
								out[n.Name] = true
							}
						}
					}
				}
			}
		}
	}
	return out
}

// Every operation and every error code the code declares is documented in
// the API or the CLI specification.
func TestSpecCoversContract(t *testing.T) {
	var spec strings.Builder
	for _, f := range []string{"docs/spec/api.md", "docs/spec/cli.md"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		spec.Write(b)
	}
	text := spec.String()
	words := map[string]bool{}
	for _, m := range tickRe.FindAllStringSubmatch(text, -1) {
		for _, w := range regexp.MustCompile(`[A-Za-z0-9_.*-]+`).FindAllString(m[1], -1) {
			words[w] = true
		}
	}
	var missing []string
	for op := range api.Ops {
		if !words[string(op)] {
			missing = append(missing, "operation "+string(op))
		}
	}
	for c := range constStrings(t, "internal/api/wire.go", "Code") {
		if !strings.Contains(text, c) {
			missing = append(missing, "error code "+c)
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s is not in docs/spec/api.md or docs/spec/cli.md", m)
	}
}

// TestRootDocsAndLinks checks root-level docs (README.md, ARCHITECTURE.md)
// and active docs/**/*.md for broken relative Markdown links and banned
// stale terms from removed features.
func TestRootDocsAndLinks(t *testing.T) {
	all := docs(t)
	for _, name := range []string{"README.md", "ARCHITECTURE.md"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		all[name] = string(b)
	}
	fencedRe := regexp.MustCompile("(?s)```.*?```")
	linkRe := regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	banned := []string{"airctl ui", "/var/lib/airctl", "role-write"}
	for file, text := range all {
		for _, tok := range banned {
			if strings.Contains(text, tok) {
				t.Errorf("%s contains removed/invalid term %q", file, tok)
			}
		}
		stripped := fencedRe.ReplaceAllString(text, "")
		stripped = tickRe.ReplaceAllString(stripped, "")
		for _, m := range linkRe.FindAllStringSubmatch(stripped, -1) {
			target := strings.TrimSpace(m[1])
			if strings.Contains(target, "://") || strings.HasPrefix(target, "#") {
				continue
			}
			pathPart, _, _ := strings.Cut(target, "#")
			if pathPart == "" {
				continue
			}
			resolved := filepath.Join(root, filepath.Dir(file), filepath.FromSlash(pathPart))
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s: broken relative link %q", file, target)
			}
		}
	}
}
