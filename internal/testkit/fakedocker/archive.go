package fakedocker

import (
	"archive/tar"
	"errors"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
)

// dataKey is where a mount's files live: a volume's name, a bind's source.
func dataKey(m Mount) string {
	if m.Type == "volume" {
		return "volume:" + m.Name
	}
	return "bind:" + m.Source
}

// SetData puts files (path relative to the mount -> content) into the
// volume named name ("volume:NAME") or the bind source ("bind:/path").
func (e *Engine) SetData(key string, files map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.data == nil {
		e.data = map[string]map[string]string{}
	}
	e.data[key] = map[string]string{}
	for k, v := range files {
		e.data[key][k] = v
	}
}

// Data is a copy of the files of a volume or bind source.
func (e *Engine) Data(key string) map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]string{}
	for k, v := range e.data[key] {
		out[k] = v
	}
	return out
}

// serveArchive answers GET and PUT /containers/{id}/archive for a mount's
// path (the files the engine holds for it) and GET /distribution.
func (e *Engine) serveArchive(w http.ResponseWriter, r *http.Request, p string) bool {
	if ref, ok := strings.CutPrefix(p, "/distribution/"); ok && strings.HasSuffix(ref, "/json") && r.Method == http.MethodGet {
		ref = strings.TrimSuffix(ref, "/json")
		e.mu.Lock()
		digest := ""
		for _, i := range e.st.Registry {
			for _, t := range i.Tags {
				if t == ref {
					digest = i.Digest
				}
			}
		}
		e.mu.Unlock()
		if digest == "" {
			fail(w, http.StatusNotFound, "manifest unknown: "+ref)
			return true
		}
		answer(w, map[string]any{"Descriptor": map[string]any{"digest": digest, "size": 1}})
		return true
	}
	rest, ok := strings.CutPrefix(p, "/containers/")
	if !ok || !strings.HasSuffix(rest, "/archive") {
		return false
	}
	c, found := e.container(strings.TrimSuffix(rest, "/archive"))
	if !found {
		fail(w, http.StatusNotFound, "No such container: "+strings.TrimSuffix(rest, "/archive"))
		return true
	}
	at := r.URL.Query().Get("path")
	switch r.Method {
	case http.MethodGet:
		e.getArchive(w, c, at)
	case http.MethodPut:
		e.putArchive(w, r, c, at)
	default:
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
	}
	return true
}

func (e *Engine) getArchive(w http.ResponseWriter, c Container, at string) {
	i := -1
	for j, m := range c.Mounts {
		if m.Destination == at {
			i = j
		}
	}
	if i < 0 {
		fail(w, http.StatusNotFound, "Could not find the file "+at+" in container "+c.Name)
		return
	}
	files := e.Data(dataKey(c.Mounts[i]))
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	w.Header().Set("Content-Type", "application/x-tar")
	tw := tar.NewWriter(w)
	base := path.Base(at)
	_ = tw.WriteHeader(&tar.Header{Name: base + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	for _, n := range names {
		_ = tw.WriteHeader(&tar.Header{Name: base + "/" + n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n]))})
		_, _ = tw.Write([]byte(files[n]))
	}
	_ = tw.Close()
}

// putArchive extracts into the mount below at (the archive's top entry
// names it): files replace those of the same name, others stay.
func (e *Engine) putArchive(w http.ResponseWriter, r *http.Request, c Container, at string) {
	e.mu.Lock()
	msg := e.FailArchivePut
	if msg != "" {
		e.FailArchivePut = ""
	}
	e.mu.Unlock()
	if msg == "" {
		msg = c.FailArchivePut
	}
	if msg != "" {
		fail(w, http.StatusInternalServerError, msg)
		return
	}
	tr := tar.NewReader(r.Body)
	got := map[string]map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			fail(w, http.StatusBadRequest, "bad archive: "+err.Error())
			return
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		top, rel, _ := strings.Cut(h.Name, "/")
		dest := path.Join(at, top)
		k := ""
		for _, m := range c.Mounts {
			if m.Destination == dest {
				k = dataKey(m)
			}
		}
		if k == "" {
			fail(w, http.StatusBadRequest, "not a mount: "+dest)
			return
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad archive: "+err.Error())
			return
		}
		if got[k] == nil {
			got[k] = map[string]string{}
		}
		got[k][rel] = string(b)
	}
	e.mu.Lock()
	if e.data == nil {
		e.data = map[string]map[string]string{}
	}
	for k, files := range got {
		if e.data[k] == nil {
			e.data[k] = map[string]string{}
		}
		for n, v := range files {
			e.data[k][n] = v
		}
	}
	e.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}
