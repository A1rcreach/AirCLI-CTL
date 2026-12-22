package server

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Static paths of the console.
const (
	// AssetsPrefix holds the build's content-hashed files: cached for good.
	AssetsPrefix = "/assets/"
	// PluginAssetsPrefix is reserved for plugins' own files: never
	// answered with the console page.
	PluginAssetsPrefix = "/plugin-assets/"
	// IndexPage is the console's single page.
	IndexPage = "index.html"
)

// pageCSP is the console page's policy: its own scripts, styles, images
// and fonts, requests to itself only, plugin frames from itself, never
// framed.
const pageCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; " +
	"connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// static answers a GET or HEAD outside /api/: a file of the console
// (under /assets/ cached for good, others revalidated), or, for a page
// path a browser asks for (Accept names text/html), the console page
// itself (no-store), whose client router reads the path. /assets/ and
// /plugin-assets/ never fall back; nothing else answers.
func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if s.Site == nil {
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.Detail("err.detail.not_found"), "")
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if data, ok := file(s.Site, name); ok && name != IndexPage {
		cache := "no-cache"
		if strings.HasPrefix(r.URL.Path, AssetsPrefix) {
			cache = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cache)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
		return
	}
	page := r.URL.Path == "/" || name == IndexPage ||
		!strings.HasPrefix(r.URL.Path, AssetsPrefix) && !strings.HasPrefix(r.URL.Path, PluginAssetsPrefix) && strings.Contains(r.Header.Get("Accept"), "text/html")
	data, ok := file(s.Site, IndexPage)
	if !page || !ok {
		s.fail(w, r, http.StatusNotFound, api.CodeNotFound, api.Detail("err.detail.not_found"), "")
		return
	}
	w.Header().Set("Content-Security-Policy", pageCSP)
	http.ServeContent(w, r, IndexPage, time.Time{}, bytes.NewReader(data))
}

// file reads a regular file of the site (false for a directory, a
// missing file or an invalid name).
func file(site fs.FS, name string) ([]byte, bool) {
	if !fs.ValidPath(name) || name == "." {
		return nil, false
	}
	f, err := site.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	data, err := io.ReadAll(f)
	return data, err == nil
}
