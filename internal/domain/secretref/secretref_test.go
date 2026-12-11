package secretref

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, ok := range []string{"secret://a", "secret://komari-agent/token", "secret://x.y_z-1"} {
		r, err := Parse(ok)
		if err != nil || r.String() != ok {
			t.Errorf("%s: %v %v", ok, r, err)
		}
	}
	for _, bad := range []string{"", "a", "secret://", "secret://A", "secret://a/b/c", "secret://-a", "secret://a/../b", "file://a", "secret://" + strings.Repeat("a", 64)} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Parse("hunter2-plaintext"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error echoes input: %v", err)
	}
}

func TestVersionPath(t *testing.T) {
	if p := VersionPath("/s", Ref{Name: "komari-agent/token"}, 3); p != "/s/secrets/komari-agent/token/3.cred" {
		t.Fatal(p)
	}
}
