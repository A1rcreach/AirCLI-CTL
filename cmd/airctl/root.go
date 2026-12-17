package main

import (
	"os"
	"path/filepath"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

// installRoot is the AirCreach root this binary belongs to: the tree its
// own file lies in (<root>/.airctl/bin/airctl-<release>: the units run
// it from there, the command link resolves to it), else the tree the
// command link points into (a new release run from elsewhere, e.g. for
// admin install), else layout.DefaultRoot (a fresh host).
func installRoot() string {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, exe)
	}
	candidates = append(candidates, layout.BinLink)
	for _, p := range candidates {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			if root, ok := layout.RootOf(real); ok {
				return root
			}
		}
	}
	return layout.DefaultRoot
}

// installLayout is the layout of installRoot.
func installLayout() layout.Layout { return layout.Layout{Root: installRoot()} }
