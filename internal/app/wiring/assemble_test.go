package wiring

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

type greeter interface{ Greet() string }

type hello struct{}

func (hello) Greet() string { return "hello" }

func TestAssembleOrdersByContract(t *testing.T) {
	var got string
	parts := []part{
		{module.Contract{Module: "b", Requires: []module.Name{"a.greeter"}}, func(r *registry) any {
			got = need[greeter](r, "a.greeter").Greet()
			return struct{}{}
		}},
		{module.Contract{Module: "a", Provides: []module.Name{"a.greeter"}}, func(*registry) any { return hello{} }},
	}
	if _, err := assemble(parts); err != nil || got != "hello" {
		t.Fatalf("assemble: %v %q", err, got)
	}
}

func TestAssembleRefusesBadContracts(t *testing.T) {
	nop := func(*registry) any { return hello{} }
	for name, c := range map[string]struct {
		parts []part
		want  string
	}{
		"cycle": {[]part{
			{module.Contract{Module: "a", Requires: []module.Name{"b.x"}, Provides: []module.Name{"a.x"}}, nop},
			{module.Contract{Module: "b", Requires: []module.Name{"c.x"}, Provides: []module.Name{"b.x"}}, nop},
			{module.Contract{Module: "c", Requires: []module.Name{"a.x"}, Provides: []module.Name{"c.x"}}, nop},
		}, "dependency cycle a → b → c → a"},
		"missing": {[]part{{module.Contract{Module: "a", Requires: []module.Name{"z.x"}}, nop}}, "nothing provides"},
		"duplicate": {[]part{
			{module.Contract{Module: "a", Provides: []module.Name{"x"}}, nop},
			{module.Contract{Module: "b", Provides: []module.Name{"x"}}, nop},
		}, "provided by both"},
		"undeclared need": {[]part{
			{module.Contract{Module: "a", Provides: []module.Name{"a.greeter"}}, nop},
			{module.Contract{Module: "b"}, func(r *registry) any { return need[greeter](r, "a.greeter") }},
		}, "does not declare"},
		"wrong type": {[]part{
			{module.Contract{Module: "a", Provides: []module.Name{"a.greeter"}}, func(*registry) any { return 1 }},
			{module.Contract{Module: "b", Requires: []module.Name{"a.greeter"}}, func(r *registry) any { return need[greeter](r, "a.greeter") }},
		}, "has type int"},
	} {
		_, err := assemble(c.parts)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}
