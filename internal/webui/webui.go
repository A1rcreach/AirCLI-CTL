// Package webui holds the web console the control service serves: the
// AirCLI-Web build output in site/, which tools/websync puts there after
// checking it was built against this build's API contract. The
// repository commits site/ empty (its .gitignore keeps the build out);
// a binary built without it serves only placeholder.html as the console.
package webui

import (
	"embed"
	"io/fs"
	"testing/fstest"
)

//go:embed all:site
var site embed.FS

//go:embed placeholder.html
var placeholder []byte

// Site is the console's files: the synced build, or the placeholder page
// as index.html when there is none.
func Site() fs.FS {
	sub, err := fs.Sub(site, "site")
	if err == nil {
		if _, err = fs.Stat(sub, "index.html"); err == nil {
			return sub
		}
	}
	return fstest.MapFS{"index.html": {Data: placeholder}}
}
