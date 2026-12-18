package runtimes

import (
	"slices"
	"testing"
)

// The table is the one list of runtimes: unique kinds, known origins,
// and a reason wherever a runtime has no enabled state.
func TestTable(t *testing.T) {
	if !slices.Equal(Kinds(), []string{Systemd, Docker, Kube}) {
		t.Fatal(Kinds())
	}
	for _, d := range All {
		if !d.HasEnabled && d.NoEnabled == "" {
			t.Errorf("%s: no enabled state and no reason", d.Kind)
		}
		for _, o := range d.HomeOrigins {
			if !slices.Contains(Origins, o) {
				t.Errorf("%s: unknown origin %s", d.Kind, o)
			}
		}
		if got, ok := Of(d.Kind); !ok || got.Kind != d.Kind {
			t.Errorf("Of(%s)", d.Kind)
		}
	}
	if Known("nomad") {
		t.Fatal("nomad")
	}
}

// The rules the table answers.
func TestRules(t *testing.T) {
	cases := []struct {
		got, want bool
	}{
		{NeedsHome(OriginManaged, Systemd), true},
		{NeedsHome(OriginAdopted, Systemd), true},
		{NeedsHome(OriginRegistered, Systemd), false},
		{NeedsHome(OriginManaged, Docker), true},
		{NeedsHome(OriginAdopted, Docker), false},
		{EnabledRequired(OriginManaged, Systemd), true},
		{EnabledRequired(OriginRegistered, Systemd), false},
		{EnabledRequired(OriginManaged, Kube), false},
		{Renders(OriginAdopted, Systemd), true},
		{Renders(OriginManaged, Docker), false},
		{MayBePlain(Systemd), true},
		{MayBePlain(Docker), false},
		{MayBePlain(Kube), false},
		{NeedsHome(OriginManaged, "nomad"), false},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Errorf("case %d: %v", i, c.got)
		}
	}
}
