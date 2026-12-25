package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	wantMeta := GenerateOpMeta(in)
	gotMeta, err := os.ReadFile("../../internal/api/opmeta_gen.go")
	if err != nil || !bytes.Equal(gotMeta, wantMeta) {
		t.Error("internal/api/opmeta_gen.go is not what the code generates: run go run ./tools/apigen")
	}
	for op, spec := range api.Ops {
		if !op.Control() && spec.Meta.Mode == "" {
			t.Errorf("daemon op %s has empty api.Spec.Meta.Mode", op)
		}
		if op.Control() && spec.Meta.Mode != "" {
			t.Errorf("control-plane op %s must not set api.Spec.Meta", op)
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
	// Verify Spec.Session, Spec.Plane, Spec.Locality, Effect, and wire Envelopes
	// all contribute to contract.Fingerprint.
	cases := []struct {
		name   string
		mutate func(*Input)
	}{
		{"Spec.Session", func(in *Input) {
			o := in.Ops[api.OpServiceRestart]
			o.Spec.Session = !o.Spec.Session
			in.Ops[api.OpServiceRestart] = o
		}},
		{"Spec.Plane", func(in *Input) {
			o := in.Ops[api.OpServiceRestart]
			o.Spec.Plane = api.PlaneHost
			in.Ops[api.OpServiceRestart] = o
		}},
		{"Spec.Locality", func(in *Input) {
			o := in.Ops[api.OpServiceRestart]
			o.Spec.Locality = api.LocalityHubGlobal
			in.Ops[api.OpServiceRestart] = o
		}},
		{"Effect", func(in *Input) {
			o := in.Ops[api.OpServiceRestart]
			o.Effect = string(api.EffectRead)
			in.Ops[api.OpServiceRestart] = o
		}},
		{"Envelope field", func(in *Input) {
			type extraRequest struct {
				api.Request
				TraceID string `json:"trace_id,omitempty"`
			}
			in.Envelopes["request"] = reflect.TypeFor[extraRequest]()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in2, err := collect()
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(&in2)
			mut, _, err := Generate(in2)
			if err != nil {
				t.Fatal(err)
			}
			if fingerprint(base) == fingerprint(mut) {
				t.Fatalf("changing %s must change contract.Fingerprint", tc.name)
			}
		})
	}
	in.Ops[api.OpServiceRestart] = Op{Meta: o.Meta, Spec: api.Spec{New: o.Spec.New}}
	if _, _, err := Generate(in); err == nil {
		t.Fatal("an operation without a result type must be refused")
	}
}

// TestWriteAllAtomicRollsBackFilePublishedBeforeSyncFailure runs
// writeAllAtomic in a child process under a ptrace syscall tracer that fails
// the directory fsync right after contract.ts is renamed into place, so
// slot.Commit reports an error for a file that is already published.
func TestWriteAllAtomicRollsBackFilePublishedBeforeSyncFailure(t *testing.T) {
	if os.Getenv("APIGEN_ROLLBACK_CHILD") == "1" {
		root := os.Getenv("APIGEN_ROLLBACK_ROOT")
		if err := writeAllAtomic(root, []byte("new-json"), []byte("new-ts"), []byte("new-opmeta")); err == nil {
			fmt.Fprintln(os.Stderr, "child: writeAllAtomic unexpectedly succeeded")
			os.Exit(3)
		}
		os.Exit(0)
	}
	root := filepath.Join(t.TempDir(), "root")
	files := map[string]string{
		filepath.Join(root, Dir, "contract.json"):         "old-json",
		filepath.Join(root, Dir, "contract.ts"):           "old-ts",
		filepath.Join(root, "internal/api/opmeta_gen.go"): "old-opmeta",
	}
	for p, c := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Build the child without -race: the race runtime's SIGURG preemption
	// makes ptrace syscall-stop pairing unreliable.
	child := filepath.Join(t.TempDir(), "apigen.test")
	if out, err := exec.Command("go", "test", "-c", "-o", child, ".").CombinedOutput(); err != nil {
		t.Fatalf("build child test binary: %v\n%s", err, out)
	}
	cmd := exec.Command("python3", "testdata/fail_dirsync_after_rename.py", "contract.ts",
		child, "-test.run=^TestWriteAllAtomicRollsBackFilePublishedBeforeSyncFailure$")
	cmd.Env = append(os.Environ(), "APIGEN_ROLLBACK_CHILD=1", "APIGEN_ROLLBACK_ROOT="+root)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("traced child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "injected=True") {
		t.Fatalf("directory sync failure was not injected:\n%s", out)
	}
	for p, want := range files {
		got, rerr := os.ReadFile(p)
		if rerr != nil || string(got) != want {
			t.Errorf("%s = %q (%v), want rolled back to %q\ntracer output: %s", p, got, rerr, want, out)
		}
	}
}
