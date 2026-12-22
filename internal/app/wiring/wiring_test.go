package wiring

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func handler(*module.Call) (any, error) { return nil, nil }

// The table check rejects missing, duplicate, unclassified and
// inconsistent definitions.
func TestTablesSelfCheck(t *testing.T) {
	if _, err := tables(); err == nil || !strings.Contains(err.Error(), "no definition: system.health") {
		t.Fatalf("empty tables: %v", err)
	}
	pub := access.OpMeta{Mode: access.ModeAuthorized, ExplicitOnly: true}
	auth := access.OpMeta{Mode: access.ModeAuthorized}
	internal := access.OpMeta{Mode: access.ModeInternal}
	ok := module.OpDef{Op: api.OpSystemHealth, Meta: pub, Effect: module.Read, Resource: module.NoResource, Handler: handler}
	bad := []struct {
		name string
		defs []module.OpDef
		want string
	}{
		{"duplicate", []module.OpDef{ok, ok}, "duplicate definition: system.health"},
		{"class", []module.OpDef{{Op: api.OpSystemHealth, Effect: module.Read, Resource: module.NoResource, Handler: handler}}, "no policy class"},
		{"effect", []module.OpDef{{Op: api.OpSystemHealth, Meta: pub, Resource: module.NoResource, Handler: handler}}, "no effect"},
		{"incomplete", []module.OpDef{{Op: api.OpSystemHealth, Meta: pub, Effect: module.Read}}, "incomplete definition"},
		{"recover", []module.OpDef{{Op: api.OpSystemHealth, Meta: pub, Effect: module.Read, Resource: module.NoResource, Handler: handler,
			Recover: journal.Recoverer{Verify: func(_ context.Context, _ port.Operation) (bool, journal.Change, error) {
				return false, journal.Change{}, nil
			}}}},
			"recoverer on a non-journaled op"},
		{"control plane", []module.OpDef{{Op: api.OpIdentityWhoami, Meta: pub, Effect: module.Read, Resource: module.NoResource, Handler: handler}},
			"control-plane op defined in the host agent: identity.whoami"},
		// the exported tier is bound both ways to writes an account can send
		{"admin write without a tier", []module.OpDef{{Op: api.OpPlanApply, Meta: auth, Effect: module.Journaled,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier none does not fit effect journaled"},
		{"internal write with a tier", []module.OpDef{{Op: api.OpSystemControlRestart, Meta: internal, Effect: module.Journaled,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier critical does not fit effect journaled"},
		{"unknown", []module.OpDef{{Op: "nope.nope", Meta: pub, Effect: module.Read, Resource: module.NoResource, Handler: handler}}, "unknown op: nope.nope"},
	}
	for _, c := range bad {
		if _, err := tables(c.defs); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// Contracts: a repository has one owner; a subscription needs an emitter.
func TestContractChecks(t *testing.T) {
	parts := []part{
		{module.Contract{Module: "a", Owns: []string{"XRepo"}, Emits: []string{"a"}}, nil},
		{module.Contract{Module: "b", Owns: []string{"XRepo"}, Subscribes: []string{"a", "ghost"}}, nil},
	}
	err := checkContracts(parts)
	if err == nil || !strings.Contains(err.Error(), "XRepo is owned by both a and b") || !strings.Contains(err.Error(), "b subscribes to ghost") {
		t.Fatalf("%v", err)
	}
	if err := checkContracts(parts[:1]); err != nil {
		t.Fatal(err)
	}
}

// The real contracts form a DAG and the merged table passes every check.
func TestBuildFromContracts(t *testing.T) {
	app, err := Build(Deps{})
	if err != nil {
		t.Fatal(err)
	}
	// state.target and state.classes are answered by the dispatcher;
	// the control-plane operations are the control service's
	want := len(api.Ops) - 2
	for op := range api.Ops {
		if op.Control() {
			want--
		}
	}
	if len(app.Ops) != want {
		t.Fatalf("%d definitions, want %d", len(app.Ops), want)
	}
}

// Every intent a plan may hold has an executor, and no executor runs an
// undeclared intent.
func TestPlanExecutesEveryIntent(t *testing.T) {
	app, err := Build(Deps{})
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(slices.Values(api.Intents))
	if !slices.Equal(app.Intents, want) {
		t.Fatalf("plan executes %v, api declares %v", app.Intents, want)
	}
}
