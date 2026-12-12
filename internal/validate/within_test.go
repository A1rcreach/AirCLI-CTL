package validate

import "testing"

func TestWithin(t *testing.T) {
	for _, c := range []struct {
		base, p string
		want    bool
	}{
		{"/a", "/a", true}, {"/a", "/a/b", true}, {"/a/", "/a/b", true}, {"/a", "/ab", false},
		{"/", "/x", true}, {"/a", "/a/../b", false}, {"/a/b/..", "/a/c", true},
	} {
		if got := Within(c.base, c.p); got != c.want {
			t.Errorf("Within(%q, %q) = %v", c.base, c.p, got)
		}
	}
}
