package privdrop

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeysRoundTripAndSymlinkRefusal(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("child refuses root")
	}
	home := t.TempDir()
	var out, errb bytes.Buffer
	if rc := Main([]string{"read-keys", home}, nil, &out, &errb); rc != exitNotFound {
		t.Fatalf("missing file rc=%d %s", rc, errb.String())
	}
	if rc := Main([]string{"write-keys", home}, strings.NewReader("ssh-ed25519 AAAA x\n"), &out, &errb); rc != 0 {
		t.Fatalf("write rc=%d %s", rc, errb.String())
	}
	st, _ := os.Stat(filepath.Join(home, ".ssh", "authorized_keys"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	out.Reset()
	if rc := Main([]string{"read-keys", home}, nil, &out, &errb); rc != 0 || out.String() != "ssh-ed25519 AAAA x\n" {
		t.Fatalf("read rc=%d %q", rc, out.String())
	}
	// SEC-C4 (unit): ~/.ssh pointing elsewhere is refused, target untouched.
	evil := t.TempDir()
	home2 := t.TempDir()
	os.Symlink(evil, filepath.Join(home2, ".ssh"))
	if rc := Main([]string{"write-keys", home2}, strings.NewReader("k\n"), &out, &errb); rc != exitUnsafe {
		t.Fatalf("symlinked .ssh rc=%d", rc)
	}
	if ents, _ := os.ReadDir(evil); len(ents) != 0 {
		t.Fatal("symlink target modified")
	}
	if rc := Main([]string{"read-keys", home2}, nil, &out, &errb); rc != exitUnsafe {
		t.Fatalf("read through symlink rc=%d", rc)
	}
}

// SEC-C3 (unit): the archive records symlinks and never follows them.
func TestTarDoesNotFollowSymlinks(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("child refuses root")
	}
	dir := filepath.Join(t.TempDir(), "svc")
	os.MkdirAll(filepath.Join(dir, "data"), 0o755)
	os.WriteFile(filepath.Join(dir, "data", "a.txt"), []byte("hello"), 0o644)
	os.Symlink("/etc", filepath.Join(dir, "etc-link"))
	var out, errb bytes.Buffer
	if rc := Main([]string{"tar", dir}, nil, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errb.String())
	}
	gz, err := gzip.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[h.Name] = h.Typeflag
		if strings.HasPrefix(h.Name, "svc/etc-link/") {
			t.Fatal("followed symlink")
		}
	}
	if seen["svc/etc-link"] != tar.TypeSymlink || seen["svc/data/a.txt"] != tar.TypeReg {
		t.Fatalf("entries %v", seen)
	}
}
