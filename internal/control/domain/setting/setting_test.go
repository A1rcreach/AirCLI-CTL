package setting

import "testing"

func TestRegistry(t *testing.T) {
	seen := map[Key]bool{}
	for _, d := range All() {
		if seen[d.Key] {
			t.Errorf("%s twice", d.Key)
		}
		seen[d.Key] = true
		if d.Min > d.Default || d.Default > d.Max || d.Note == "" {
			t.Errorf("%s: default %d outside %d..%d or no note", d.Key, d.Default, d.Min, d.Max)
		}
		if got, ok := Lookup(string(d.Key)); !ok || got != d {
			t.Errorf("lookup %s", d.Key)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("unknown key found")
	}
}

func TestCheck(t *testing.T) {
	g := Of(OIDCRotationGrace)
	if g.Default != 600 || g.Min != 60 {
		t.Fatalf("grace %+v", g)
	}
	for v, ok := range map[int64]bool{59: false, 60: true, 600: true, 86400: true, 86401: false, 0: false, -1: false} {
		if (g.Check(v) == nil) != ok {
			t.Errorf("grace %d: ok=%v", v, ok)
		}
	}
}
