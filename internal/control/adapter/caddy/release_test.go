package caddy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// tarball is a release archive holding files (name → content).
func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, name := range []string{"LICENSE", "README.md", "caddy"} {
		body, ok := files[name]
		if !ok {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const platform = "linux/arm64"

// fixture is a release whose arm64 archive holds program, served by an
// https test server that counts its downloads.
func fixture(t *testing.T, program string) (Release, []byte, *httptest.Server, *atomic.Int32) {
	t.Helper()
	archive := tarball(t, map[string]string{"LICENSE": "license", "README.md": "readme", "caddy": program})
	rel := Release{Version: "9.9.9", Assets: map[string]Asset{platform: {ArchiveSHA512: sum512(archive), ProgramSHA256: sha256hex.Sum([]byte(program))}}}
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mirror/"+rel.ArchiveName(platform) {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		_, _ = w.Write(archive)
	}))
	t.Cleanup(srv.Close)
	return rel, archive, srv, &hits
}

// The pinned release covers both supported platforms under the upstream
// archive names, fetched from the upstream release page by default.
func TestPinnedRelease(t *testing.T) {
	for _, p := range []string{"linux/amd64", "linux/arm64"} {
		a, ok := Pinned.Assets[p]
		if !ok || len(a.ArchiveSHA512) != 128 || len(a.ProgramSHA256) != 64 {
			t.Fatalf("%s: %+v", p, a)
		}
	}
	if n := Pinned.ArchiveName("linux/arm64"); n != "caddy_"+Pinned.Version+"_linux_arm64.tar.gz" {
		t.Fatal(n)
	}
	if s := Pinned.OfficialSource(); s != "https://github.com/caddyserver/caddy/releases/download/v"+Pinned.Version {
		t.Fatal(s)
	}
}

// Ensure downloads the archive, checks both digests and installs the
// program atomically (0755, parents made); a second Ensure finds the
// pinned build in place and downloads nothing; another build in place is
// replaced.
func TestEnsureDownloadsVerifiesAndInstalls(t *testing.T) {
	rel, _, srv, hits := fixture(t, "#!fakecaddy 1.0.0\n")
	prog := filepath.Join(t.TempDir(), "libexec", "airctl", "gateway")
	in := ProgramInstaller{Release: rel, Platform: platform, Source: srv.URL + "/mirror", Client: srv.Client(), UID: -1, GID: -1}
	st, err := in.Ensure(context.Background(), prog)
	if err != nil || !st.Installed || st.Version != "9.9.9" || !strings.HasSuffix(st.Source, rel.ArchiveName(platform)) {
		t.Fatalf("%+v %v", st, err)
	}
	b, err := os.ReadFile(prog)
	if err != nil || string(b) != "#!fakecaddy 1.0.0\n" {
		t.Fatalf("%q %v", b, err)
	}
	if fi, _ := os.Stat(prog); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if st, err := in.Ensure(context.Background(), prog); err != nil || st.Installed || hits.Load() != 1 {
		t.Fatalf("second: %+v %v hits %d", st, err, hits.Load())
	}
	if err := os.WriteFile(prog, []byte("another build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st, err := in.Ensure(context.Background(), prog); err != nil || !st.Installed || hits.Load() != 2 {
		t.Fatalf("replace: %+v %v hits %d", st, err, hits.Load())
	}
	if b, _ := os.ReadFile(prog); string(b) != "#!fakecaddy 1.0.0\n" {
		t.Fatalf("after replace: %q", b)
	}
	left, _ := os.ReadDir(filepath.Dir(prog))
	if len(left) != 1 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// An archive or a program whose digest is not the pinned one is refused
// and nothing is installed.
func TestEnsureRefusesWrongDigests(t *testing.T) {
	rel, _, srv, _ := fixture(t, "program")
	for name, mutate := range map[string]func(*Asset){
		"archive": func(a *Asset) { a.ArchiveSHA512 = strings.Repeat("0", 128) },
		"program": func(a *Asset) { a.ProgramSHA256 = strings.Repeat("0", 64) },
	} {
		r := Release{Version: rel.Version, Assets: map[string]Asset{}}
		a := rel.Assets[platform]
		mutate(&a)
		r.Assets[platform] = a
		prog := filepath.Join(t.TempDir(), "gateway")
		_, err := ProgramInstaller{Release: r, Platform: platform, Source: srv.URL + "/mirror", Client: srv.Client(), UID: -1, GID: -1}.Ensure(context.Background(), prog)
		if fault.KindOf(err) != fault.SafetyCheck {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(prog); !os.IsNotExist(err) {
			t.Fatalf("%s: installed anyway (%v)", name, err)
		}
	}
}

// A local directory holding the upstream archive is a source (offline
// hosts); it is held to the same digests.
func TestEnsureFromDirectory(t *testing.T) {
	rel, archive, _, _ := fixture(t, "offline build")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, rel.ArchiveName(platform)), archive, 0o644); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(t.TempDir(), "gateway")
	st, err := ProgramInstaller{Release: rel, Platform: platform, Source: dir, UID: -1, GID: -1}.Ensure(context.Background(), prog)
	if err != nil || !st.Installed {
		t.Fatalf("%+v %v", st, err)
	}
	if b, _ := os.ReadFile(prog); string(b) != "offline build" {
		t.Fatalf("%q", b)
	}
	if _, err := (ProgramInstaller{Release: rel, Platform: platform, Source: t.TempDir(), UID: -1, GID: -1}).Ensure(context.Background(), filepath.Join(t.TempDir(), "g")); err == nil {
		t.Fatal("an empty directory installed something")
	}
}

// Unsupported platforms, plain http, a relative path and a missing
// archive are refused.
func TestEnsureRefusals(t *testing.T) {
	rel, _, srv, _ := fixture(t, "x")
	dir := t.TempDir()
	cases := map[string]ProgramInstaller{
		"platform":  {Release: rel, Platform: "linux/riscv64", Source: srv.URL + "/mirror", Client: srv.Client(), UID: -1, GID: -1},
		"http":      {Release: rel, Platform: platform, Source: "http://example.invalid/mirror", UID: -1, GID: -1},
		"not found": {Release: rel, Platform: platform, Source: srv.URL + "/elsewhere", Client: srv.Client(), UID: -1, GID: -1},
	}
	for name, in := range cases {
		if _, err := in.Ensure(context.Background(), filepath.Join(dir, name)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := cases["http"].Ensure(context.Background(), "relative/gateway"); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("relative: %v", err)
	}
}

// A group- or world-writable program directory is refused.
func TestEnsureRefusesWritableDirectory(t *testing.T) {
	rel, _, srv, _ := fixture(t, "x")
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_, err := ProgramInstaller{Release: rel, Platform: platform, Source: srv.URL + "/mirror", Client: srv.Client(), UID: -1, GID: -1}.Ensure(context.Background(), filepath.Join(dir, "gateway"))
	if fault.KindOf(err) != fault.SafetyCheck {
		t.Fatalf("%v", err)
	}
}
