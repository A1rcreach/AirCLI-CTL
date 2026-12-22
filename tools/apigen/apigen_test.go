package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
)

type inner struct {
	Deep string `json:"deep"`
}

type sample struct {
	inner
	S     string           `json:"s"`
	I     int64            `json:"i"`
	U     uint32           `json:"u,omitempty"`
	F     float64          `json:"f"`
	B     bool             `json:"b"`
	P     *int             `json:"p"`
	L     []string         `json:"l"`
	Bytes []byte           `json:"bytes"`
	M     map[string]inner `json:"m"`
	Raw   json.RawMessage  `json:"raw"`
	At    time.Time        `json:"at"`
	Anon  struct{ X int }  `json:"anon"`
	Skip  string           `json:"-"`
	Bare  string
	quiet string
}

// TestTypeTable pins how each Go type becomes a contract type.
func TestTypeTable(t *testing.T) {
	if (sample{quiet: "unexported"}).quiet == "" {
		t.Fatal("unreachable")
	}
	tr := &translator{types: map[string][]Field{}, visiting: map[string]bool{}}
	got, err := tr.of(reflect.TypeFor[*sample]())
	if err != nil || got.Kind != "ref" || got.Ref != "apigen_sample" {
		t.Fatalf("sample = %+v, %v", got, err)
	}
	str, integer := Type{Kind: "string"}, Type{Kind: "integer"}
	want := []Field{
		{Name: "deep", Type: str},
		{Name: "s", Type: str},
		{Name: "i", Type: integer},
		{Name: "u", Type: integer, Optional: true},
		{Name: "f", Type: Type{Kind: "number"}},
		{Name: "b", Type: Type{Kind: "boolean"}},
		{Name: "p", Type: integer, Optional: true},
		{Name: "l", Type: Type{Kind: "array", Elem: &str}},
		{Name: "bytes", Type: str},
		{Name: "m", Type: Type{Kind: "map", Elem: &Type{Kind: "ref", Ref: "apigen_inner"}}},
		{Name: "raw", Type: Type{Kind: "unknown"}},
		{Name: "at", Type: str},
		{Name: "anon", Type: Type{Kind: "object", Fields: []Field{{Name: "X", Type: integer}}}},
		{Name: "Bare", Type: str},
	}
	if !reflect.DeepEqual(tr.types["apigen_sample"], want) {
		t.Fatalf("fields =\n%+v\nwant\n%+v", tr.types["apigen_sample"], want)
	}
	if _, err := tr.of(reflect.TypeFor[map[int]string]()); err == nil {
		t.Fatal("a map with integer keys must be refused")
	}
	if _, err := tr.of(reflect.TypeFor[chan int]()); err == nil {
		t.Fatal("a channel must be refused")
	}
	got, _ = tr.of(reflect.TypeFor[api.Empty]())
	if got.Ref != "Empty" {
		t.Fatalf("an api type is named bare, got %q", got.Ref)
	}
}

// TestCurrent: the committed contract is what the code generates, twice
// the same bytes, and internal/contract's fingerprint is its hash.
func TestCurrent(t *testing.T) {
	in, err := collect()
	if err != nil {
		t.Fatal(err)
	}
	js, ts, err := Generate(in)
	if err != nil {
		t.Fatal(err)
	}
	js2, ts2, _ := Generate(in)
	if !bytes.Equal(js, js2) || !bytes.Equal(ts, ts2) {
		t.Fatal("the same input must give the same bytes")
	}
	for name, want := range map[string][]byte{"contract.json": js, "contract.ts": ts} {
		got, err := os.ReadFile("../../" + Dir + "/" + name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not what the code generates: run go run ./tools/apigen", name)
		}
	}
	wantClass := GenerateOpClass(in)
	gotClass, err := os.ReadFile("../../internal/api/opclass_gen.go")
	if err != nil || !bytes.Equal(gotClass, wantClass) {
		t.Error("internal/api/opclass_gen.go is not what the code generates: run go run ./tools/apigen")
	}
	for op, spec := range api.Ops {
		if !op.Control() && spec.Class.Mode == "" {
			t.Errorf("daemon op %s has empty api.Spec.Class.Mode", op)
		}
		if op.Control() && spec.Class.Mode != "" {
			t.Errorf("control-plane op %s must not set api.Spec.Class", op)
		}
	}
	if contract.Fingerprint != fingerprint(js) || !strings.Contains(string(ts), contract.Fingerprint) {
		t.Error("the fingerprint is not the hash of contract.json")
	}
	if len(in.Ops) != len(api.Ops) || len(in.Settings) == 0 || len(in.ErrorCodes) != len(api.Codes) {
		t.Errorf("input incomplete: %d ops, %d settings, %d codes", len(in.Ops), len(in.Settings), len(in.ErrorCodes))
	}
}

// TestFingerprintFollowsContent: any change to what the contract says
// changes the fingerprint.
func TestFingerprintFollowsContent(t *testing.T) {
	in, err := collect()
	if err != nil {
		t.Fatal(err)
	}
	base, _, _ := Generate(in)
	o := in.Ops[api.OpServiceRestart]
	o.Confirm += "-changed"
	in.Ops[api.OpServiceRestart] = o
	changed, _, _ := Generate(in)
	if fingerprint(base) == fingerprint(changed) {
		t.Fatal("changing a confirmation tier must change the fingerprint")
	}
	in.Ops[api.OpServiceRestart] = Op{Class: o.Class, Spec: api.Spec{New: o.Spec.New}}
	if _, _, err := Generate(in); err == nil {
		t.Fatal("an operation without a result type must be refused")
	}
}
