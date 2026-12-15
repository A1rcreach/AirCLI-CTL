package trustpath

import (
	"io/fs"
	"testing"
)

// fakeTree is a filesystem for Check: path → entry.
type fakeTree map[string]PathEntry

func (f fakeTree) lstat(p string) (PathEntry, error) {
	if e, ok := f[p]; ok {
		return e, nil
	}
	return PathEntry{}, fs.ErrNotExist
}

func dir() PathEntry          { return PathEntry{Dir: true, Mode: 0o755} }
func prog() PathEntry         { return PathEntry{Regular: true, Mode: 0o755} }
func link(t string) PathEntry { return PathEntry{Link: t, Mode: 0o777} }

// The gateway program's whole chain is root's: a writable directory on
// the way, a symlink into a writable place, a program others may write or
// own refuse it; a root-owned symlink chain to a root-owned file passes.
func TestProgramChain(t *testing.T) {
	base := func() fakeTree {
		return fakeTree{"/": dir(), "/usr": dir(), "/usr/bin": dir(), "/usr/bin/gw": prog(),
			"/opt": dir(), "/opt/gw": dir(), "/opt/gw/gw": prog(), "/tmp": {Dir: true, Mode: 0o1777}, "/tmp/gw": prog(),
			"/bin": link("usr/bin"), "/home": dir(), "/home/u": {Dir: true, Mode: 0o755, UID: 1000}, "/home/u/gw": prog()}
	}
	ok := func(name, p string, tr fakeTree) {
		t.Helper()
		if err := Check(p, tr.lstat); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := func(name, p string, tr fakeTree) {
		t.Helper()
		if err := Check(p, tr.lstat); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok("plain", "/usr/bin/gw", base())
	ok("symlinked directory", "/bin/gw", base())
	tr := base()
	tr["/usr/bin/gw"] = link("/opt/gw/gw")
	ok("symlink to a sealed place", "/usr/bin/gw", tr)

	tr = base()
	tr["/usr/bin"] = PathEntry{Dir: true, Mode: 0o775}
	bad("group-writable parent", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr"] = PathEntry{Dir: true, Mode: 0o757}
	bad("other-writable grandparent", "/usr/bin/gw", tr)
	tr = base()
	tr["/"] = PathEntry{Dir: true, Mode: 0o777}
	bad("writable root", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("/tmp/gw")
	bad("symlink into /tmp", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("../../home/u/gw")
	bad("symlink into a user's directory", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Link: "/opt/gw/gw", UID: 1000}
	bad("symlink owned by a user", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Regular: true, Mode: 0o775}
	bad("group-writable program", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Regular: true, Mode: 0o755, UID: 1000}
	bad("program owned by a user", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("/usr/bin/gw")
	bad("symlink loop", "/usr/bin/gw", tr)
	bad("directory", "/usr/bin", base())
	bad("missing", "/usr/bin/nope", base())
	bad("relative", "usr/bin/gw", base())
}
