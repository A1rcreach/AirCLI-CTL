package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSampleFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSealedResolvesRealImportPaths(t *testing.T) {
	root := t.TempDir()
	// Minimal registry declaring one registered table.
	writeSampleFile(t, root, sealedRegistry, `package port

type SealedColumn struct{ Table string }

var SealedColumns = []SealedColumn{
	{Table: "registered_tbl"},
}
`)

	// 1. Negative sample: arbitrary non-"port" alias must NOT bypass checkSealed.
	writeSampleFile(t, root, "internal/control/app/badalias/bad.go", `package badalias

import sneaky "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = sneaky.Binding{Table: "unregistered_alias_tbl"}
`)

	// 2. Negative sample: dot import must NOT bypass checkSealed.
	writeSampleFile(t, root, "internal/control/app/baddot/bad.go", `package baddot

import . "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = Binding{Table: "unregistered_dot_tbl"}
`)

	// 3. Negative sample: dynamic table expression through alias must be caught.
	writeSampleFile(t, root, "internal/control/app/baddyn/bad.go", `package baddyn

import x "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

func f(tbl string) any { return x.Binding{Table: tbl} }
`)

	// 4. Positive sample: registered table via arbitrary alias is allowed.
	writeSampleFile(t, root, "internal/control/app/goodalias/good.go", `package goodalias

import p "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = p.Binding{Table: "registered_tbl"}
`)

	// 5. Positive sample: unrelated package ending with "port" must NOT false-positive.
	writeSampleFile(t, root, "internal/control/app/otherport/good.go", `package otherport

import "example.com/customport"

var _ = customport.Binding{Table: "not_in_sealed_columns"}
`)

	// 6. Positive sample: blank import + unrelated local Binding must NOT false-positive.
	writeSampleFile(t, root, "internal/control/app/blankimp/good.go", `package blankimp

import _ "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

type Binding struct{ Table string }

var _ = Binding{Table: "local_only"}
`)

	vs, err := checkSealed(root)
	if err != nil {
		t.Fatalf("checkSealed error: %v", err)
	}
	byFile := map[string]string{}
	for _, v := range vs {
		byFile[v.File] = v.Msg
	}
	wantBad := map[string]string{
		"internal/control/app/badalias/bad.go": "unregistered_alias_tbl",
		"internal/control/app/baddot/bad.go":   "unregistered_dot_tbl",
		"internal/control/app/baddyn/bad.go":   "string literal",
	}
	for f, substr := range wantBad {
		msg, ok := byFile[f]
		if !ok {
			t.Errorf("expected violation for %s, got none (all=%+v)", f, vs)
			continue
		}
		if !strings.Contains(msg, substr) {
			t.Errorf("violation for %s = %q, want substring %q", f, msg, substr)
		}
	}
	if len(vs) != len(wantBad) {
		t.Fatalf("got %d violations %+v, want exactly %d", len(vs), vs, len(wantBad))
	}
}
