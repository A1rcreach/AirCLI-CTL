package archtest

import (
	"strings"
	"testing"
)

func TestRepositoryFollowsArchitecture(t *testing.T) {
	v, err := Check("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range v {
		t.Error(x)
	}
}

// The checker must catch deliberate violations (negative test).
func TestCheckerCatchesViolations(t *testing.T) {
	v, err := Check("testdata/bad")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"internal/cli/bad.go:layer":              false, // cli imports store
		"internal/domain/x/bad.go:layer":         false, // domain imports platform
		"internal/app/svc/bad.go:layer":          false, // app imports platform
		"internal/app/svc/bad.go:exec":           false, // os/exec outside execx
		"internal/platform/foo/bad.go:systemctl": false,
		"cmd/tool/bad.go:shell":                  false,
		"internal/api/bad.go:version":            false, // V2 identifier and comment
		"docs/architecture/x.md:version":         false,
	}
	for _, x := range v {
		k := x.File + ":" + x.Rule
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("violation not detected: %s (got %v)", k, strings.Join(func() []string {
				var s []string
				for _, x := range v {
					s = append(s, x.String())
				}
				return s
			}(), "; "))
		}
	}
}

func TestVersionMarker(t *testing.T) {
	for s, want := range map[string]bool{
		"v2": true, "API v1": true, "ServiceV2": true, "schema_v2": true, "spec-v2.md": true, "(v3)": true,
		"dbus/v5": true, // only import paths are exempt, by the caller
		"dev":     false, "v2.cred": true, "1.0.0": false, "nv12": false, "svc": false, "systemd 255": false,
		"≥v250": true, "uuid": false, "level": false,
	} {
		if got := HasVersionMarker(s); got != want {
			t.Errorf("HasVersionMarker(%q) = %v, want %v", s, got, want)
		}
	}
}
