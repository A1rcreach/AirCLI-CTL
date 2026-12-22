package setting

import (
	"strings"
	"testing"
)

func all(string) bool { return true }

func ints() Desc {
	return Desc{Key: "ui.hold", Scope: Account, Kind: Int, Default: "1200", Min: 800, Max: 3000, Step: 100, Category: Interaction, Security: true, Lockable: true, Floor: true}
}

func TestCheck(t *testing.T) {
	cases := []struct {
		d    Desc
		raw  string
		want string // "" = invalid
	}{
		{ints(), "1200", "1200"}, {ints(), "1250", ""}, {ints(), "700", ""}, {ints(), "3000", "3000"}, {ints(), "\"1200\"", ""}, {ints(), "1.5", ""},
		{Desc{Key: "a.b", Kind: Bool}, "true", "true"}, {Desc{Key: "a.b", Kind: Bool}, "1", ""},
		{Desc{Key: "a.b", Kind: Enum, Values: []string{"x", "y"}}, " \"y\"", "\"y\""}, {Desc{Key: "a.b", Kind: Enum, Values: []string{"x"}}, "\"z\"", ""},
		{Desc{Key: "a.b", Kind: List, Values: []string{"x", "y"}, MaxItems: 2}, "[\"y\", \"x\"]", "[\"y\",\"x\"]"},
		{Desc{Key: "a.b", Kind: List, Values: []string{"x", "y"}, MaxItems: 2}, "[\"x\",\"x\"]", ""},
		{Desc{Key: "a.b", Kind: List, Values: []string{"x", "y"}, MaxItems: 1}, "[\"x\",\"y\"]", ""},
		{Desc{Key: "a.b", Kind: List, Values: []string{"x"}, MaxItems: 1}, "null", ""},
		{Desc{Key: "a.b", Kind: List, Values: []string{"x"}, MaxItems: 1}, "[]", "[]"},
	}
	for _, c := range cases {
		got, err := c.d.Check(c.raw)
		if (err == nil) != (c.want != "") || got != c.want {
			t.Errorf("%s %s: %q %v, want %q", c.d.Kind, c.raw, got, err, c.want)
		}
	}
}

func TestRegistry(t *testing.T) {
	ok := Set{Owner: "ui", Items: []Desc{ints(), {Key: "ui.theme", Scope: Account, Kind: Enum, Values: []string{"dark", "light"}, Default: "\"dark\"", Category: Appearance}}}
	sys := Set{Owner: "identity", Items: []Desc{{Key: "identity.max", Scope: System, Kind: Int, Default: "5", Min: 3, Max: 20, Step: 1, Category: Security}}}
	r, err := NewRegistry(all, sys, ok)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, d := range r.All() {
		order = append(order, string(d.Key))
	}
	if strings.Join(order, ",") != "ui.theme,ui.hold,identity.max" {
		t.Fatalf("order %v", order)
	}
	if _, found := r.Lookup("ui.nope"); found {
		t.Error("unknown key found")
	}
	bad := []Set{
		{Owner: "ui", Items: []Desc{{Key: "other.x", Scope: Account, Kind: Bool, Default: "true", Category: Layout}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: Account, Kind: Bool, Default: "1", Category: Layout}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: Account, Kind: Bool, Default: "true", Category: Security}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: System, Kind: Bool, Default: "true", Category: Security, Lockable: true}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: Account, Kind: Bool, Default: "true", Category: Layout, Floor: true}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: Account, Kind: Bool, Default: "true", Category: Layout, Public: true}}},
		{Owner: "ui", Items: []Desc{{Key: "ui.x", Scope: Account, Kind: Int, Default: "1", Min: 1, Max: 2, Category: Layout}}},
		{Owner: "u.i", Items: nil},
	}
	for i, s := range bad {
		if _, err := NewRegistry(all, s); err == nil {
			t.Errorf("bad set %d accepted", i)
		}
	}
	if _, err := NewRegistry(all, ok, Set{Owner: "ui"}); err == nil {
		t.Error("owner twice accepted")
	}
	if _, err := NewRegistry(func(k string) bool { return !strings.HasSuffix(k, ".v.light") }, ok); err == nil || !strings.Contains(err.Error(), "ui.theme.v.light") {
		t.Errorf("missing value text: %v", err)
	}
}

func TestEffective(t *testing.T) {
	d := ints()
	s := func(v string) *string { return &v }
	n := func(v int64) *int64 { return &v }
	if got, err := Effective(d, nil, nil); err != nil || got != "1200" {
		t.Error("value or default")
	}
	if got, err := Effective(d, s("900"), nil); err != nil || got != "900" {
		t.Error("value or default")
	}
	floor := &Policy{Floor: n(1000), UpdatedBy: "root"}
	if got, err := Effective(d, s("900"), floor); err != nil || got != "1000" {
		t.Error("floor")
	}
	if got, err := Effective(d, s("1500"), floor); err != nil || got != "1500" {
		t.Error("floor")
	}
	if Allowed(d, "900", floor) == nil || Allowed(d, "1000", floor) != nil {
		t.Error("floor allowed")
	}
	lock := &Policy{Lock: s("2000"), UpdatedBy: "root"}
	if got, err := Effective(d, s("900"), lock); err != nil || got != "2000" || Allowed(d, "2000", lock) == nil {
		t.Error("lock")
	}
}
