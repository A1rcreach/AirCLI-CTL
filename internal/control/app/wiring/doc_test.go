package wiring

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// apiDoc is the API spec whose control-plane operation table is checked
// against the operation tables the control modules declare.
const apiDoc = "../../../../docs/spec/api.md"

// The control-plane operation table in docs/spec/api.md is the one the
// control modules declare. Regenerate it with:
// AIRCTL_WRITE_DOC=1 go test ./internal/control/app/wiring -run TestAPIDocMatchesOps
func TestAPIDocMatchesOps(t *testing.T) {
	app, err := Build(Deps{LoginDecoy: "doc"})
	if err != nil {
		t.Fatal(err)
	}
	ops := make([]string, 0, len(app.Dispatcher.Ops))
	for op := range app.Dispatcher.Ops {
		ops = append(ops, string(op))
	}
	sort.Strings(ops)
	var b strings.Builder
	b.WriteString("| op | 类别 | 效果 | params |\n|---|---|---|---|\n")
	for _, op := range ops {
		d := app.Dispatcher.Ops[api.Op(op)]
		s := api.Ops[api.Op(op)]
		effect := map[module.Effect]string{module.Read: "", module.Write: "写", module.SelfService: "自助"}[d.Effect]
		if s.Stream {
			effect = strings.TrimSpace(effect + " 流式")
		}
		if s.Sensitive {
			effect = strings.TrimSpace(effect + " 敏感")
		}
		b.WriteString("| `" + op + "` | " + d.Meta.Mode.String() + " | " + effect + " | `{" + strings.Join(jsonFields(reflect.TypeOf(s.New()).Elem()), ", ") + "}` |\n")
	}
	want := b.String()
	raw, err := os.ReadFile(apiDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	const start, end = "<!-- ctl-ops:begin -->\n", "<!-- ctl-ops:end -->"
	i, j := strings.Index(doc, start), strings.Index(doc, end)
	if i < 0 || j < i {
		t.Fatalf("%s has no %q … %q block", apiDoc, start, end)
	}
	if doc[i+len(start):j] == want {
		return
	}
	if os.Getenv("AIRCTL_WRITE_DOC") != "" {
		if err := os.WriteFile(apiDoc, []byte(doc[:i+len(start)]+want+doc[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s control-plane operation table is stale; regenerate with AIRCTL_WRITE_DOC=1 go test ./internal/control/app/wiring -run TestAPIDocMatchesOps", apiDoc)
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
