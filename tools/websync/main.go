// Command websync puts the AirCLI-Web build output into
// internal/webui/site, which the airctl binary embeds and the control service
// serves as the console. It refuses a build made against another API
// contract: the build's contract-fingerprint.txt (the fingerprint of the
// contract.ts it was compiled with) must be this repository's
// contract.Fingerprint, and the build must have its index.html.
//
//	go run ./tools/websync --from ../AirCLI-Web/dist
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/atomicfs"
)

// Site is where the build goes, relative to the repository root.
const Site = "internal/webui/site"

// FingerprintFile names, in the build, the contract it was built against.
const FingerprintFile = "contract-fingerprint.txt"

func main() {
	from := flag.String("from", "", "the AirCLI-Web build output (its dist directory)")
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := Sync(os.DirFS(*from), filepath.Join(*root, Site), contract.Fingerprint); err != nil {
		fmt.Fprintln(os.Stderr, "websync:", err)
		os.Exit(1)
	}
}

// Check reports whether build is a console build for the contract with
// fingerprint fp.
func Check(build fs.FS, fp string) error {
	b, err := fs.ReadFile(build, FingerprintFile)
	if err != nil {
		return fmt.Errorf("the build has no %s: %w", FingerprintFile, err)
	}
	if got := strings.TrimSpace(string(b)); got != fp {
		return fmt.Errorf("the build is for contract %q, this repository speaks %q: build AirCLI-Web against the current contract.ts", got, fp)
	}
	if st, err := fs.Stat(build, "index.html"); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("the build has no index.html")
	}
	return nil
}

// Sync checks build and atomically replaces dir (preserving its .gitignore)
// by staging all files into a sibling temporary directory, fsyncing the tree,
// and swapping it into place.
func Sync(build fs.FS, dir, fp string) error {
	if err := Check(build, fp); err != nil {
		return err
	}
	cleanDir := filepath.Clean(dir)
	stage, err := atomicfs.NewStageDir(filepath.Dir(cleanDir), ".websync-stage-*", 0o755)
	if err != nil {
		return err
	}
	defer func() { _ = stage.Abort() }()

	// Preserve existing .gitignore if present.
	if gi, err := os.ReadFile(filepath.Join(cleanDir, ".gitignore")); err == nil {
		if err := os.WriteFile(filepath.Join(stage.Path(), ".gitignore"), gi, 0o644); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := fs.WalkDir(build, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		dst := filepath.Join(stage.Path(), filepath.FromSlash(p))
		if d.IsDir() {
			return os.Mkdir(dst, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file", p)
		}
		b, err := fs.ReadFile(build, p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	}); err != nil {
		return err
	}
	return stage.SwapDir(cleanDir)
}
