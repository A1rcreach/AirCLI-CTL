package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedProjectionIsCurrent(t *testing.T) {
	got, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", generated))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("generated projection is stale; run go run ./tools/redactgen")
	}
}
