package webui

import (
	"io/fs"
	"strings"
	"testing"
)

// Site is the synced build when there is one, otherwise the placeholder
// page alone.
func TestSite(t *testing.T) {
	b, err := fs.ReadFile(Site(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, synced := fs.Stat(site, "site/index.html"); synced == nil {
		built, _ := fs.ReadFile(site, "site/index.html")
		if string(b) != string(built) {
			t.Fatal("a synced build is embedded but not served")
		}
		return
	}
	if !strings.Contains(string(b), "tools/websync") {
		t.Fatalf("placeholder: %s", b)
	}
	if entries, _ := fs.ReadDir(Site(), "."); len(entries) != 1 {
		t.Fatalf("the placeholder site has %d files", len(entries))
	}
}
