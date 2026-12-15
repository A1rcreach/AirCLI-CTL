package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func build(fp string) fstest.MapFS {
	return fstest.MapFS{
		FingerprintFile:      {Data: []byte(fp + "\n")},
		"index.html":         {Data: []byte("<!doctype html>")},
		"assets/app-1a2b.js": {Data: []byte("1")},
	}
}

// A build for this contract replaces the old one (the .gitignore stays);
// one for another contract, without its fingerprint or without its page
// is refused and leaves the directory as it was.
func TestSync(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{".gitignore": "*\n", "old.js": "old", "assets/old.css": "x"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	noPage := build("fp")
	delete(noPage, "index.html")
	noPrint := build("fp")
	delete(noPrint, FingerprintFile)
	for name, b := range map[string]fstest.MapFS{"other contract": build("other"), "no page": noPage, "no fingerprint": noPrint} {
		if err := Sync(b, dir, "fp"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "old.js")); err != nil {
			t.Errorf("%s: the old build was touched", name)
		}
	}
	if err := Sync(build("fp"), dir, "fp"); err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			got = append(got, rel)
		}
		return nil
	})
	if strings.Join(got, ",") != ".gitignore,assets/app-1a2b.js,contract-fingerprint.txt,index.html" {
		t.Fatalf("after sync: %v", got)
	}
}
