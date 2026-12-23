package validate

import "testing"

func FuzzUserName(f *testing.F) {
	for _, seed := range []string{"alice", "bob1", "a", "", "Root", "has space", "dot.ok", "under_ok"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = UserName(s, "user")
	})
}

func FuzzServiceName(f *testing.F) {
	for _, seed := range []string{"web", "api-1", "", "Web", "a_b", "a.b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = ServiceName(s)
	})
}

func FuzzListenAddr(f *testing.F) {
	for _, seed := range []string{":80", "127.0.0.1:443", "", ":", ":0", "host:port"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = ListenAddr(s)
	})
}

func FuzzAbsPath(f *testing.F) {
	for _, seed := range []string{"/a", "/a/b", "a", "", "/a/../b", "//a"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = AbsPath(s)
		_ = RelPath(s, false)
		_ = RelPath(s, true)
	})
}
