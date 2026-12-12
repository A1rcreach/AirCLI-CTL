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
