// Command archgraph regenerates the architecture view of airctl from the
// code: it reads the package graph with `go list -json`, assigns every
// package its layer from the archtest layer table (the same table the
// layering check uses), and writes graph.json and a self-contained 3D
// viewer (index.html) to docs/architecture/graph.
//
//	go run ./tools/archgraph            # from the module root
//	go run ./tools/archgraph -out DIR
//
// It is a developer tool: nothing in internal/ or cmd/ may import it, so
// it is never part of the airctl binary.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed viewer.html
var viewer string

// placeholder is replaced by the graph in viewer.html.
const placeholder = "/*GRAPH*/null"

func main() {
	root := flag.String("root", ".", "module root")
	out := flag.String("out", "docs/architecture/graph", "output directory (relative to the root)")
	flag.Parse()
	g, err := Load(*root)
	if err == nil {
		err = Write(g, filepath.Join(*root, *out))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "archgraph:", err)
		os.Exit(1)
	}
	fmt.Printf("archgraph: %d packages, %d imports, %d violations, %d unassigned → %s\n",
		g.Stats.Packages, g.Stats.Edges, g.Stats.Violations, g.Stats.Unassigned, *out)
	if g.Stats.Violations > 0 || g.Stats.Unassigned > 0 {
		os.Exit(2)
	}
}

// Load lists the packages of the module at root and builds the graph.
func Load(root string) (*Graph, error) {
	mod, err := goCmd(root, "list", "-m")
	if err != nil {
		return nil, err
	}
	raw, err := goCmd(root, "list", "-e", "-json", "./...")
	if err != nil {
		return nil, err
	}
	var pkgs []listPkg
	dec := json.NewDecoder(strings.NewReader(raw))
	for dec.More() {
		var p listPkg
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return Build(strings.TrimSpace(mod), pkgs), nil
}

func goCmd(dir string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %v: %s", strings.Join(args, " "), err, stderr.String())
	}
	return string(b), nil
}

// Write writes graph.json and index.html into dir.
func Write(g *Graph, dir string) error {
	js, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	html, err := Render(g)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "graph.json"), append(js, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "index.html"), []byte(html), 0o644)
}

// Render embeds the graph in the viewer. json.Marshal escapes <, > and &,
// so the data cannot close the script element.
func Render(g *Graph) (string, error) {
	if !strings.Contains(viewer, placeholder) {
		return "", errors.New("viewer.html lost its graph placeholder")
	}
	js, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return strings.Replace(viewer, placeholder, string(js), 1), nil
}
