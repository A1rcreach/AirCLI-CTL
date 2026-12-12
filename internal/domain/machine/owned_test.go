package machine

import "testing"

func TestJudge(t *testing.T) {
	o := Wrote(KindDropIn, "/etc/systemd/system/a.service.d/50-airctl.conf", "a", []byte("x"))
	for _, c := range []struct {
		actual string
		exists bool
		want   Drift
	}{{"x", true, InSync}, {"y", true, Modified}, {"", false, Missing}} {
		if got := Judge(o, []byte(c.actual), c.exists); got != c.want {
			t.Errorf("%q %v: %q, want %q", c.actual, c.exists, got, c.want)
		}
	}
	if r := Removed(KindDropIn, o.Path); !r.Gone || r.Digest != "" {
		t.Fatalf("removed: %+v", r)
	}
}

// Secret kinds keep only the digest: no content at all.
func TestWroteKeepsNoSecretContent(t *testing.T) {
	for _, k := range []Kind{KindCredFile, KindCertFile} {
		o := Wrote(k, "/x", "a", []byte("sealed"))
		if o.Content != nil || o.Digest != Digest([]byte("sealed")) {
			t.Errorf("%s: %+v", k, o)
		}
	}
	for _, k := range []Kind{KindDropIn, KindSshdFragment, KindFile} {
		if k.Secret() || Wrote(k, "/x", "", []byte("c")).Content == nil {
			t.Errorf("%s lost its content", k)
		}
	}
}
