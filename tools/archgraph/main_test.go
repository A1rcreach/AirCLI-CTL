package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "github.com/A1rcreach/AirCLI-CTL"

func TestBuildAssignsLayersAndFlagsViolations(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.go", "package a\n\nfunc A() {}\n")
	write("a_test.go", "package a\n")
	write("noeol.go", "package a")
	pkgs := []listPkg{
		{ImportPath: mod + "/internal/api", Dir: dir, GoFiles: []string{"a.go"}, TestGoFiles: []string{"a_test.go"}},
		{ImportPath: mod + "/internal/domain/service", Dir: dir, GoFiles: []string{"a.go", "noeol.go"},
			Imports: []string{"fmt", mod + "/internal/api"}}, // forbidden: domain must not see api
		{ImportPath: mod + "/internal/primitive/fsx", Dir: dir, GoFiles: []string{"a.go"}, Imports: []string{"golang.org/x/sys/unix"}},
		{ImportPath: mod + "/internal/host/files", Dir: dir, GoFiles: []string{"a.go"},
			Imports: []string{mod + "/internal/primitive/fsx", mod + "/internal/domain/service"}}, // forbidden: host sees spi and primitive only
		{ImportPath: mod + "/internal/mystery", Dir: dir, GoFiles: []string{"a.go"}},
		{ImportPath: mod + "/test/acceptance", Dir: dir}, // test-only package: skipped
		{ImportPath: "example.com/other", Dir: dir, GoFiles: []string{"a.go"}},
	}
	g := Build(mod, pkgs)
	if g.Stats.Packages != 5 || g.Stats.Unassigned != 1 || g.Stats.Edges != 3 || g.Stats.Violations != 2 {
		t.Fatalf("stats = %+v", g.Stats)
	}
	n := map[string]*Node{}
	for _, x := range g.Nodes {
		n[x.ID] = x
		if math.IsNaN(x.X) || math.IsNaN(x.Y) || math.IsNaN(x.Z) {
			t.Errorf("%s has no position", x.ID)
		}
	}
	if s := n["internal/domain/service"]; s.Layer != "L1 领域" || s.Level != 1 || s.LOC != 4 || s.Group != "domain" || s.Module != "domain/service" {
		t.Errorf("domain/service = %+v", s)
	}
	if a := n["internal/api"]; a.TestLOC != 1 || a.ImportedBy != 1 || a.Level != 0 {
		t.Errorf("api = %+v", a)
	}
	if f := n["internal/primitive/fsx"]; f.Module != "primitive" || f.Layer != "L3a 原语" || len(f.External) != 1 {
		t.Errorf("fsx = %+v", f)
	}
	if n["internal/mystery"].Layer != "未登记" {
		t.Error("unknown package not marked")
	}
	for _, e := range g.Edges {
		if want := e.To == "internal/api" || e.To == "internal/domain/service"; e.Violation != want {
			t.Errorf("edge %+v: violation should be %v", e, want)
		}
	}
	if z0, z1, z3 := n["internal/api"].Z, n["internal/domain/service"].Z, n["internal/host/files"].Z; !(z0 < z1 && z1 < z3) {
		t.Errorf("planes are not stacked: %v %v %v", z0, z1, z3)
	}
	again := Build(mod, pkgs)
	a, _ := json.Marshal(g)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Error("Build is not deterministic")
	}
}

func TestRenderEmbedsGraph(t *testing.T) {
	g := &Graph{Module: mod, Nodes: []*Node{{ID: "</script><b>"}}}
	html, err := Render(g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, placeholder) || strings.Contains(html, "</script><b>") || !strings.Contains(html, `"module":"`+mod+`"`) {
		t.Error("graph not embedded safely")
	}
}

// The real repository: every package has a layer, no import breaks the
// layer table, the binary never reaches a dev tool, and the committed view
// has the same packages and imports as the code.
func TestRepositoryGraph(t *testing.T) {
	g, err := Load("../..")
	if err != nil {
		t.Fatal(err)
	}
	if g.Stats.Unassigned != 0 || g.Stats.Violations != 0 || g.Stats.Packages < 50 {
		t.Fatalf("stats = %+v", g.Stats)
	}
	deps, err := goCmd("../..", "list", "-deps", "./cmd/airctl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(deps, mod+"/tools/") {
		t.Error("the airctl binary depends on a dev tool")
	}
	b, err := os.ReadFile("../../docs/architecture/graph/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	var committed Graph
	if err := json.Unmarshal(b, &committed); err != nil {
		t.Fatal(err)
	}
	shape := func(g *Graph) string {
		var s []string
		for _, n := range g.Nodes {
			s = append(s, n.ID+"@"+n.Layer)
		}
		for _, e := range g.Edges {
			s = append(s, e.From+">"+e.To)
		}
		return strings.Join(s, "\n")
	}
	if shape(&committed) != shape(g) {
		t.Error("docs/architecture/graph is stale (packages, layers or imports changed): run go run ./tools/archgraph")
	}
	if _, err := os.Stat("../../docs/architecture/graph/index.html"); err != nil {
		t.Error(err)
	}
}
