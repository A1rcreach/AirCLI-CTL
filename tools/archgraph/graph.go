package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/archtest"
)

// listPkg is the part of `go list -json` output the graph needs.
type listPkg struct {
	ImportPath   string
	Dir          string
	Doc          string
	GoFiles      []string
	TestGoFiles  []string
	XTestGoFiles []string
	Imports      []string
}

// Graph is the architecture graph written to graph.json.
type Graph struct {
	Module    string  `json:"module"`
	Generator string  `json:"generator"`
	Levels    []Level `json:"levels"`
	Nodes     []*Node `json:"nodes"`
	Edges     []Edge  `json:"edges"`
	Stats     Stats   `json:"stats"`
}

// Level summarizes one plane of the view.
type Level struct {
	Level    int      `json:"level"`
	Label    string   `json:"label"`
	Names    []string `json:"names"`
	Z        float64  `json:"z"`
	Packages int      `json:"packages"`
	LOC      int      `json:"loc"`
}

// Node is one Go package.
type Node struct {
	ID         string   `json:"id"`
	Layer      string   `json:"layer"`
	Level      int      `json:"level"`
	Sub        int      `json:"sub"`
	Group      string   `json:"group"`
	Module     string   `json:"module"`
	Doc        string   `json:"doc,omitempty"`
	LOC        int      `json:"loc"`
	TestLOC    int      `json:"testLoc"`
	Files      []File   `json:"files"`
	External   []string `json:"external,omitempty"`
	Imports    int      `json:"imports"`
	ImportedBy int      `json:"importedBy"`
	X          float64  `json:"x"`
	Y          float64  `json:"y"`
	Z          float64  `json:"z"`
}

// File is one non-test source file of a package.
type File struct {
	Name string `json:"name"`
	LOC  int    `json:"loc"`
}

// Edge is one production import between two packages of the module.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Violation is set when the layer table forbids the import.
	Violation bool `json:"violation,omitempty"`
}

// Stats are whole-graph totals.
type Stats struct {
	Packages   int `json:"packages"`
	LOC        int `json:"loc"`
	TestLOC    int `json:"testLoc"`
	Edges      int `json:"edges"`
	Violations int `json:"violations"`
	Unassigned int `json:"unassigned"`
}

// Plane spacing and level labels of the view.
const (
	planeGap = 90.0
	subLift  = 12.0
)

var levelLabels = map[int]string{
	0: "L0 契约 api", 1: "L1 领域 domain", 2: "L2 端口 port", 3: "L3 适配器 adapter",
	4: "L4 应用 app", 5: "L5 入口 daemon", 6: "L6 客户端 client",
	archtest.RootLevel: "组合根 cmd", archtest.SupportLevel: "测试与工具",
}

// planeZ places the support plane under L0 and the root above L6.
func planeZ(level int) float64 { return float64(level) * planeGap }

// lineCount counts the lines of a file.
func lineCount(path string) int {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return 0
	}
	n := bytes.Count(b, []byte("\n"))
	if b[len(b)-1] != '\n' {
		n++
	}
	return n
}

// cluster is the module a package is drawn with: nested packages
// (adapter/sys/*, adapter/backend/*, testkit/*) cluster under their parent;
// the direct children of the layer directories stand alone.
func cluster(rel string) string {
	short := strings.TrimPrefix(rel, "internal/")
	parent := filepath.ToSlash(filepath.Dir(short))
	switch parent {
	case ".", "domain", "app", "adapter", "cmd", "tools", "test":
		return short
	}
	return parent
}

// group is the big module (top directory) of a package.
func group(rel string) string {
	return strings.SplitN(strings.TrimPrefix(rel, "internal/"), "/", 2)[0]
}

func thirdParty(ip string) bool {
	return strings.Contains(strings.SplitN(ip, "/", 2)[0], ".")
}

// Build turns `go list` packages into the graph.
func Build(module string, pkgs []listPkg) *Graph {
	g := &Graph{Module: module, Generator: "go run ./tools/archgraph"}
	byID := map[string]*Node{}
	for _, p := range pkgs {
		if len(p.GoFiles) == 0 || p.ImportPath != module && !strings.HasPrefix(p.ImportPath, module+"/") {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, module), "/")
		n := &Node{ID: rel, Group: group(rel), Module: cluster(rel), Doc: p.Doc, Level: math.MinInt}
		if l, ok := archtest.LayerOf(rel); ok {
			n.Layer, n.Level, n.Sub = l.Name, l.Level, l.Sub
		} else {
			n.Layer = "未登记"
			g.Stats.Unassigned++
		}
		for _, f := range p.GoFiles {
			c := lineCount(filepath.Join(p.Dir, f))
			n.Files = append(n.Files, File{f, c})
			n.LOC += c
		}
		for _, f := range append(append([]string{}, p.TestGoFiles...), p.XTestGoFiles...) {
			n.TestLOC += lineCount(filepath.Join(p.Dir, f))
		}
		for _, ip := range p.Imports {
			if thirdParty(ip) && !strings.HasPrefix(ip, module+"/") {
				n.External = append(n.External, ip)
			}
		}
		byID[rel] = n
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	for _, p := range pkgs {
		from := strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, module), "/")
		if byID[from] == nil {
			continue
		}
		for _, ip := range p.Imports {
			if !strings.HasPrefix(ip, module+"/") {
				continue
			}
			to := strings.TrimPrefix(ip, module+"/")
			if byID[to] == nil {
				continue
			}
			e := Edge{From: from, To: to, Violation: !archtest.Allowed(from, to)}
			g.Edges = append(g.Edges, e)
			byID[from].Imports++
			byID[to].ImportedBy++
			if e.Violation {
				g.Stats.Violations++
			}
		}
	}
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		return g.Edges[i].To < g.Edges[j].To
	})
	g.Stats.Edges = len(g.Edges)
	for _, n := range g.Nodes {
		g.Stats.Packages++
		g.Stats.LOC += n.LOC
		g.Stats.TestLOC += n.TestLOC
	}
	g.levels()
	g.layout()
	return g
}

func (g *Graph) levels() {
	idx := map[int]*Level{}
	for _, n := range g.Nodes {
		if n.Level == math.MinInt {
			continue
		}
		l := idx[n.Level]
		if l == nil {
			l = &Level{Level: n.Level, Label: levelLabels[n.Level], Z: planeZ(n.Level)}
			idx[n.Level] = l
		}
		l.Packages++
		l.LOC += n.LOC
		if !contains(l.Names, n.Layer) {
			l.Names = append(l.Names, n.Layer)
		}
	}
	for _, l := range idx {
		sort.Strings(l.Names)
		g.Levels = append(g.Levels, *l)
	}
	sort.Slice(g.Levels, func(i, j int) bool { return g.Levels[i].Level < g.Levels[j].Level })
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

// layout places every node: one plane per level on the z axis (sub-layers
// lifted a little), modules as small rings inside the plane. The highest
// sub-layer that is a single module sits in the middle (core, adapter/sys,
// domain/validate); the other sub-layers ring around it, inside out.
func (g *Graph) layout() {
	type clus struct {
		name  string
		sub   int
		nodes []*Node
		r     float64
	}
	byLevel := map[int][]*Node{}
	for _, n := range g.Nodes {
		if n.Level == math.MinInt {
			n.Z = planeZ(archtest.SupportLevel - 1)
			continue
		}
		byLevel[n.Level] = append(byLevel[n.Level], n)
	}
	for level, nodes := range byLevel {
		cm := map[string]*clus{}
		var subs []int
		bySub := map[int][]*clus{}
		for _, n := range nodes {
			c := cm[n.Module]
			if c == nil {
				c = &clus{name: n.Module, sub: n.Sub}
				cm[n.Module] = c
				if bySub[n.Sub] == nil {
					subs = append(subs, n.Sub)
				}
				bySub[n.Sub] = append(bySub[n.Sub], c)
			}
			c.nodes = append(c.nodes, n)
		}
		sort.Ints(subs)
		for _, c := range cm {
			sort.Slice(c.nodes, func(i, j int) bool { return c.nodes[i].ID < c.nodes[j].ID })
			c.r = 0
			if len(c.nodes) > 1 {
				c.r = 10 + 4*float64(len(c.nodes))
			}
		}
		center := -1
		for i := len(subs) - 1; i >= 0; i-- {
			if len(bySub[subs[i]]) == 1 {
				center = subs[i]
				break
			}
		}
		radius := 0.0
		place := func(c *clus, cx, cy float64) {
			for i, n := range c.nodes {
				a := 2 * math.Pi * float64(i) / float64(len(c.nodes))
				n.X = round(cx + c.r*math.Cos(a))
				n.Y = round(cy + c.r*math.Sin(a))
				n.Z = round(planeZ(level) + float64(n.Sub)*subLift)
			}
		}
		if center >= 0 {
			c := bySub[center][0]
			place(c, 0, 0)
			radius = c.r + 8
		}
		for _, s := range subs {
			if s == center {
				continue
			}
			cs := bySub[s]
			sort.Slice(cs, func(i, j int) bool { return cs[i].name < cs[j].name })
			maxR, circ := 0.0, 0.0
			for _, c := range cs {
				maxR = math.Max(maxR, c.r)
				circ += 2*c.r + 46
			}
			ring := math.Max(radius+maxR+30, circ/(2*math.Pi))
			if len(cs) == 1 && radius == 0 {
				ring = 0
			}
			for i, c := range cs {
				a := 2*math.Pi*float64(i)/float64(len(cs)) + float64(s)*0.4
				place(c, ring*math.Cos(a), ring*math.Sin(a))
			}
			radius = ring + maxR + 8
		}
	}
}

func round(f float64) float64 { return math.Round(f*10) / 10 }
