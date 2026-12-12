package wiring

import (
	"context"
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
	ok := module.OpDef{Op: api.OpSystemHealth, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: handler}
	bad := []struct {
		name string
		defs []module.OpDef
		want string
	}{
		{"duplicate", []module.OpDef{ok, ok}, "duplicate definition: system.health"},
		{"class", []module.OpDef{{Op: api.OpSystemHealth, Effect: module.Read, Resource: module.NoResource, Handler: handler}}, "no policy class"},
		{"effect", []module.OpDef{{Op: api.OpSystemHealth, Class: access.PublicRead, Resource: module.NoResource, Handler: handler}}, "no effect"},
		{"incomplete", []module.OpDef{{Op: api.OpSystemHealth, Class: access.PublicRead, Effect: module.Read}}, "incomplete definition"},
		{"recover", []module.OpDef{{Op: api.OpSystemHealth, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: handler,
			Recover: journal.Recoverer{Verify: func(_ context.Context, _ port.Operation) (bool, journal.Change, error) {
				return false, journal.Change{}, nil
			}}}},
			"recoverer on a non-journaled op"},
		{"control plane", []module.OpDef{{Op: api.OpIdentityWhoami, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: handler}},
			"control-plane op defined in the daemon: identity.whoami"},
		// upstream and internal are bound both ways to their class
		{"upstream on an admin write", []module.OpDef{{Op: api.OpPlanApply, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmUpstream,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier upstream is for link-only writes"},
		{"link-only write clicked", []module.OpDef{{Op: api.OpPlanApply, Class: access.LinkOnly, Effect: module.Journaled, Confirm: module.ConfirmClick,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier upstream is for link-only writes"},
		{"internal on an admin write", []module.OpDef{{Op: api.OpReconcileCorrect, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmInternal,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier internal is for internal-only writes"},
		{"internal-only write clicked", []module.OpDef{{Op: api.OpReconcileCorrect, Class: access.InternalOnly, Effect: module.Journaled, Confirm: module.ConfirmClick,
			Resource: module.NoResource, Handler: handler}}, "confirmation tier internal is for internal-only writes"},
		{"internal on a read", []module.OpDef{{Op: api.OpSystemHealth, Class: access.InternalOnly, Effect: module.Read, Confirm: module.ConfirmInternal,
			Resource: module.NoResource, Handler: handler}}, "does not fit effect read"},
		{"unknown", []module.OpDef{{Op: "nope.nope", Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: handler}}, "unknown op: nope.nope"},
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
	// access.describe and access.classes are answered by the dispatcher;
	// the control-plane operations are the CTL service's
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
