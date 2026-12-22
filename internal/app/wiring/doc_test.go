package wiring

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

// apiDoc is the API spec whose operation table is checked against the
// operation tables the modules declare.
const apiDoc = "../../../docs/spec/api.md"

// opTableDoc renders the operation table of docs/spec/api.md from the
// declarations: op, class, effect (and wire framing), params.
func opTableDoc(defs map[string]module.OpDef, wire func(op string) (params any, stream, sensitive bool)) string {
	ops := make([]string, 0, len(defs))
	for op := range defs {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	var b strings.Builder
	b.WriteString("| op | 类别 | 效果 | params |\n|---|---|---|---|\n")
	for _, op := range ops {
		d := defs[op]
		p, stream, sensitive := wire(op)
		effect := map[module.Effect]string{module.Read: "", module.Local: "本地写", module.Journaled: "写（journal）"}[d.Effect]
		if stream {
			effect = strings.TrimSpace(effect + " 流式")
		}
		if sensitive {
			effect = strings.TrimSpace(effect + " 敏感")
		}
		b.WriteString("| `" + op + "` | " + d.Meta.Mode.String() + " | " + effect + " | `{" + strings.Join(jsonFields(reflect.TypeOf(p).Elem()), ", ") + "}` |\n")
	}
	return b.String()
}

// The operation table in docs/spec/api.md is the one the modules declare.
// Regenerate it with: AIRCTL_WRITE_DOC=1 go test ./internal/app/wiring -run TestAPIDocMatchesOps
func TestAPIDocMatchesOps(t *testing.T) {
	app, err := Build(Deps{})
	if err != nil {
		t.Fatal(err)
	}
	defs := map[string]module.OpDef{}
	for op, d := range app.Ops {
		defs[string(op)] = d
	}
	want := opTableDoc(defs, wireSpec)
	raw, err := os.ReadFile(apiDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	const start, end = "<!-- ops:begin -->\n", "<!-- ops:end -->"
	i, j := strings.Index(doc, start), strings.Index(doc, end)
	if i < 0 || j < i {
		t.Fatalf("%s has no %q … %q block", apiDoc, start, end)
	}
	got := doc[i+len(start) : j]
	if got == want {
		return
	}
	if os.Getenv("AIRCTL_WRITE_DOC") != "" {
		if err := os.WriteFile(apiDoc, []byte(doc[:i+len(start)]+want+doc[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s operation table is stale; regenerate with AIRCTL_WRITE_DOC=1 go test ./internal/app/wiring -run TestAPIDocMatchesOps", apiDoc)
}

// jsonFields lists the JSON names of a struct's fields, flattening
// embedded structs the way encoding/json does.
func jsonFields(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		switch {
		case f.Anonymous && tag == "" && f.Type.Kind() == reflect.Struct:
			out = append(out, jsonFields(f.Type)...)
		case tag != "" && tag != "-":
			out = append(out, tag)
		}
	}
	return out
}

func wireSpec(op string) (any, bool, bool) {
	s := api.Ops[api.Op(op)]
	return s.New(), s.Stream, s.Sensitive
}
