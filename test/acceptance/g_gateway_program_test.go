//go:build harness

package acceptance

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/trustpath"
)

// managedProgram is where this test installs the gateway program, a
// managed directory of its own (the suite's control service runs
// gwProgram).
const managedProgram = "/usr/local/libexec/airctl-acc-managed/gateway"

// platform is the machine's, which the harness binaries are built for.
const platform = runtime.GOOS + "/" + runtime.GOARCH

// gatewayRelease is a release archive holding program's build as the
// upstream lays it out, and a Release pinning its digests.
func gatewayRelease(t *testing.T, version, program string) (caddy.Release, []byte) {
	t.Helper()
	bin, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range []struct {
		name string
		body []byte
	}{{"LICENSE", []byte("license")}, {"README.md", []byte("readme")}, {"caddy", bin}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(buf.Bytes())
	return caddy.Release{Version: version, Assets: map[string]caddy.Asset{platform: {ArchiveSHA512: hex.EncodeToString(sum[:]), ProgramSHA256: sha256hex.Sum(bin)}}}, buf.Bytes()
}

// GW-PROGRAM: the gateway program is downloaded from an https source
// (httptest, never the network), held to the pinned SHA-512 of the archive
// and SHA-256 of the program, and installed atomically root:root 0755 in a
// root-only directory made for it, where the trust rule holds; the
// installed airctl-fakecaddy runs. The same build again downloads nothing,
// a newer build replaces it, a build that does not match the pins is
// refused and leaves the installed program as it was.
func TestG_GatewayProgramInstall(t *testing.T) {
	ctx := context.Background()
	rel, archive := gatewayRelease(t, "1.0.0", filepath.Join(binDir, "airctl-fakecaddy"))
	next, nextArchive := gatewayRelease(t, "1.1.0", filepath.Join(binDir, "airctl-fakecaddy-next"))
	serve := map[string][]byte{"/r/" + rel.ArchiveName(platform): archive}
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := serve[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		hits++
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	defer os.RemoveAll(filepath.Dir(managedProgram))
	in := caddy.ProgramInstaller{Release: rel, Platform: platform, Source: srv.URL + "/r", Client: srv.Client(), UID: 0, GID: 0}
	st, err := in.Ensure(ctx, managedProgram)
	if err != nil || !st.Installed {
		t.Fatalf("install: %+v %v", st, err)
	}
	fi, err := os.Stat(managedProgram)
	if err != nil {
		t.Fatal(err)
	}
	if s := fi.Sys().(*syscall.Stat_t); s.Uid != 0 || s.Gid != 0 || fi.Mode().Perm() != 0o755 {
		t.Fatalf("program %d:%d %v", s.Uid, s.Gid, fi.Mode())
	}
	if di, _ := os.Stat(filepath.Dir(managedProgram)); di.Mode().Perm() != 0o755 {
		t.Fatalf("directory %v", di.Mode())
	}
	lstat := func(p string) (trustpath.PathEntry, error) {
		e, err := fsx.Lstat(p)
		return trustpath.PathEntry(e), err
	}
	if err := trustpath.Check(managedProgram, lstat); err != nil {
		t.Fatalf("trust: %v", err)
	}
	if out, err := sh(managedProgram); err == nil || !strings.Contains(out, "usage: airctl-fakecaddy run") {
		t.Fatalf("the installed program does not run: %v %s", err, out)
	}
	if st, err := in.Ensure(ctx, managedProgram); err != nil || st.Installed || hits != 1 {
		t.Fatalf("same build: %+v %v hits %d", st, err, hits)
	}
	// a newer pinned build replaces it
	serve["/r/"+next.ArchiveName(platform)] = nextArchive
	in.Release = next
	if st, err := in.Ensure(ctx, managedProgram); err != nil || !st.Installed {
		t.Fatalf("upgrade: %+v %v", st, err)
	}
	cur, _ := os.ReadFile(managedProgram)
	if sha256hex.Sum(cur) != next.Assets[platform].ProgramSHA256 {
		t.Fatal("not the newer build")
	}
	// a release pinned to other digests is refused, the program kept
	bad := caddy.Release{Version: "1.0.0", Assets: map[string]caddy.Asset{platform: {ArchiveSHA512: strings.Repeat("0", 128), ProgramSHA256: rel.Assets[platform].ProgramSHA256}}}
	in.Release = bad
	if _, err := in.Ensure(ctx, managedProgram); fault.KindOf(err) != fault.SafetyCheck {
		t.Fatalf("wrong digest: %v", err)
	}
	if after, _ := os.ReadFile(managedProgram); !bytes.Equal(after, cur) {
		t.Fatal("a refused build changed the program")
	}
}
