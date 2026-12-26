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
	// Minimal registry declaring one static-purpose table and one dynamic-purpose table.
	writeSampleFile(t, root, sealedRegistry, `package port

type SealedColumn struct {
	Table         string
	Key           string
	Column        string
	PurposeColumn string
	Purpose       string
}

var SealedColumns = []SealedColumn{
	{Table: "registered_tbl", Key: "id", Column: "sec", Purpose: "reg-purpose"},
	{Table: "dynamic_tbl", Key: "id", Column: "sec", PurposeColumn: "alg"},
}
`)

	// 1. Negative sample: arbitrary non-"port" alias must NOT bypass checkSealed.
	writeSampleFile(t, root, "internal/control/app/badalias/bad.go", `package badalias

import sneaky "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = sneaky.Binding{Table: "unregistered_alias_tbl", Purpose: "p"}
`)

	// 2. Negative sample: dot import must NOT bypass checkSealed.
	writeSampleFile(t, root, "internal/control/app/baddot/bad.go", `package baddot

import . "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = Binding{Table: "unregistered_dot_tbl", Purpose: "p"}
`)

	// 3. Negative sample: dynamic table expression through alias must be caught.
	writeSampleFile(t, root, "internal/control/app/baddyn/bad.go", `package baddyn

import x "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

func f(tbl string) any { return x.Binding{Table: tbl, Purpose: "reg-purpose"} }
`)

	// 4. Negative sample: unkeyed positional literal must be caught.
	writeSampleFile(t, root, "internal/control/app/badpos/bad.go", `package badpos

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = port.Binding{"unregistered_pos", "1", "p"}
`)

	// 5. Negative sample: empty Binding{} literal must be caught.
	writeSampleFile(t, root, "internal/control/app/badempty/bad.go", `package badempty

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = port.Binding{}
`)

	// 6. Negative sample: empty Table string literal must be caught.
	writeSampleFile(t, root, "internal/control/app/bademptytbl/bad.go", `package bademptytbl

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = port.Binding{Table: "", Purpose: "reg-purpose"}
`)

	// 7. Negative sample: unregistered Purpose on registered table must be caught.
	writeSampleFile(t, root, "internal/control/app/badpurpose/bad.go", `package badpurpose

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = port.Binding{Table: "registered_tbl", Row: "1", Purpose: "wrong-purpose"}
`)

	// 8. Negative sample: dynamic Purpose on static-purpose table must be caught.
	writeSampleFile(t, root, "internal/control/app/baddynpurpose/bad.go", `package baddynpurpose

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

func f(p string) any { return port.Binding{Table: "registered_tbl", Row: "1", Purpose: p} }
`)

	// 9. Negative sample: post-construction field assignment on var Binding must be caught.
	writeSampleFile(t, root, "internal/control/app/badassign/bad.go", `package badassign

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

func f() any {
	var b port.Binding
	b.Table = "unregistered_mutated"
	return b
}
`)

	// 10. Negative sample: local type alias bypass must be caught.
	writeSampleFile(t, root, "internal/control/app/badtypealias/bad.go", `package badtypealias

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

type myBinding = port.Binding

var _ = myBinding{Table: "unregistered_type_alias", Row: "1", Purpose: "p"}
`)

	// 10b. Negative sample: cross-file same-package type alias bypass (fileB does not import port).
	writeSampleFile(t, root, "internal/control/app/badcrossalias/alias.go", `package badcrossalias

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

type crossBinding = port.Binding
`)
	writeSampleFile(t, root, "internal/control/app/badcrossalias/use.go", `package badcrossalias

var _ = crossBinding{Table: "unregistered_cross_alias", Row: "1", Purpose: "p"}
`)

	// 11. Positive sample: registered (Table, Purpose) via arbitrary alias is allowed.
	writeSampleFile(t, root, "internal/control/app/goodalias/good.go", `package goodalias

import p "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

var _ = p.Binding{Table: "registered_tbl", Row: "1", Purpose: "reg-purpose"}
`)

	// 12. Positive sample: dynamic Purpose on PurposeColumn table is allowed.
	writeSampleFile(t, root, "internal/control/app/gooddyn/good.go", `package gooddyn

import "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

func f(alg string) any { return port.Binding{Table: "dynamic_tbl", Row: "k1", Purpose: alg} }
`)

	// 13. Positive sample: unrelated package ending with "port" must NOT false-positive.
	writeSampleFile(t, root, "internal/control/app/otherport/good.go", `package otherport

import "example.com/customport"

var _ = customport.Binding{Table: "not_in_sealed_columns", Purpose: "whatever"}
`)

	// 14. Positive sample: blank import + unrelated local Binding must NOT false-positive.
	writeSampleFile(t, root, "internal/control/app/blankimp/good.go", `package blankimp

import _ "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

type Binding struct{ Table, Purpose string }

var _ = Binding{Table: "local_only", Purpose: "local"}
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
		"internal/control/app/badalias/bad.go":      "unregistered_alias_tbl",
		"internal/control/app/baddot/bad.go":        "unregistered_dot_tbl",
		"internal/control/app/baddyn/bad.go":        "string literal",
		"internal/control/app/badpos/bad.go":        "positional",
		"internal/control/app/badempty/bad.go":      "keyed Table and Purpose",
		"internal/control/app/bademptytbl/bad.go":   "must not be empty",
		"internal/control/app/badpurpose/bad.go":    "wrong-purpose",
		"internal/control/app/baddynpurpose/bad.go": "static Purpose",
		"internal/control/app/badassign/bad.go":     "mutated via assignment",
		"internal/control/app/badtypealias/bad.go":  "unregistered_type_alias",
		"internal/control/app/badcrossalias/use.go": "unregistered_cross_alias",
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
