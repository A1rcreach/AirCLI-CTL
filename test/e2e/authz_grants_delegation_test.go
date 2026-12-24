package e2e_test

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// TestGrantCreateAndRoleCreateUseAuthorizeGrantInTx verifies end-to-end that:
// 1. A caller holding only a temporary grant cannot mint a permanent grant or role.
// 2. A caller using an ops-scoped API token cannot delegate ops outside its token scope.
// 3. A caller holding a valid bounded temporary grant CAN delegate a narrower temporary grant.
func TestGrantCreateAndRoleCreateUseAuthorizeGrantInTx(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Account("delegator", "", "")
	w.Account("target", "", "")
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "delegator", Password: "a-very-long-password-1"}, nil)

	now := time.Now().Unix()
	notAfter := now + 3600
	// Give delegator a TEMPORARY grant allowing grant.create, role.create, service.list, and service.restart.
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "delegator",
		Source:    port.GrantTemporary,
		NotBefore: now - 60,
		NotAfter:  notAfter,
		Rules: []api.RoleRule{{
			Effect: string(dpol.EffectAllow),
			Ops:    []string{string(api.OpAccessGrantCreate), string(api.OpAccessRoleCreate), string(api.OpServiceList), string(api.OpServiceRestart)}, Fields: api.AllFields(),
		}},
	}, nil)

	_, delWeb := login(t, w, "delegator", "a-very-long-password-1")

	// 1a. Temporary holder cannot mint a permanent direct grant
	if err := webCall(w, delWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "target",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("temporary grant holder minted permanent direct grant: %v", err)
	}

	// 1b. Temporary holder cannot mint a permanent custom role
	if err := webCall(w, delWeb, api.OpAccessRoleCreate, api.AccessRoleParams{
		Name:  "laundered",
		Rules: []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("temporary grant holder created permanent role: %v", err)
	}

	// 1c. Temporary holder cannot extend NotAfter beyond its own window
	if err := webCall(w, delWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter + 600,
		Rules:     []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("temporary grant holder extended NotAfter: %v", err)
	}

	// 1d. Narrower temporary grant within holder's window succeeds
	var created api.AccessGrantResult
	if err := webCall(w, delWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter - 60,
		Rules:     []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, &created); err != nil {
		t.Fatalf("narrower temporary grant failed: %v", err)
	}

	// 2. Scoped API token cannot delegate ops outside its TokenScopes
	var tok api.APITokenCreated
	if err := webCall(w, delWeb, api.OpIdentityTokenCreate, api.APITokenCreateParams{
		Name: "limited",
		Ops:  []string{string(api.OpAccessGrantCreate), string(api.OpServiceList)},
	}, &tok); err != nil {
		t.Fatalf("token create: %v", err)
	}
	scopedCaller, err := w.CTL.Identity.Bearer(context.Background(), tok.Token, "control-service", "web")
	if err != nil {
		t.Fatalf("bearer scoped token: %v", err)
	}
	// Delegating service.restart (outside token Ops) must be denied
	if err := webCall(w, scopedCaller, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter - 60,
		Rules:     []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceRestart)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("scoped API token delegated op outside its scope: %v", err)
	}
	// Delegating service.list (inside token Ops) succeeds
	if err := webCall(w, scopedCaller, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter - 60,
		Rules:     []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err != nil {
		t.Fatalf("scoped API token delegating within scope failed: %v", err)
	}
}

func condIn(ref string, vals ...string) api.Cond {
	return api.Cond{In: &api.InCmp{Left: api.Expr{Ref: ref}, Right: vals}}
}

// TestNodeScopedTokenDelegationAllowsDefaultLocalCall verifies that a grant
// limited to the local node, delegated by bob through a token whose nodes axis
// is "local" to carol, allows carol to call a node-local operation without
// naming --node (and denies remote spoke nodes).
func TestNodeScopedTokenDelegationAllowsDefaultLocalCall(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Account("delegator", "", "")
	w.Account("carol", "", "")
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "delegator", Password: "a-very-long-password-3"}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "carol", Password: "a-very-long-password-4"}, nil)
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "delegator",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpAccessGrantCreate)}, Fields: api.AllFields()},
			{
				Effect: string(dpol.EffectAllow),
				Ops:    []string{string(api.OpServiceList)},
				When:   []api.Cond{condIn("context.node", "local")}, Fields: api.AllFields(),
			},
		},
	}, nil)
	_, delegatorWeb := login(t, w, "delegator", "a-very-long-password-3")
	var tok api.APITokenCreated
	if err := webCall(w, delegatorWeb, api.OpIdentityTokenCreate, api.APITokenCreateParams{
		Name:  "local-only",
		Ops:   []string{string(api.OpAccessGrantCreate), string(api.OpServiceList)},
		Nodes: []string{"local"},
	}, &tok); err != nil {
		t.Fatalf("token create: %v", err)
	}
	scoped, err := w.CTL.Identity.Bearer(context.Background(), tok.Token, "control-service", "web")
	if err != nil {
		t.Fatalf("bearer: %v", err)
	}
	// 1. A node-scoped token may call a node-local op without naming --node.
	if err := webCall(w, scoped, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("scoped token default local service.list: %v", err)
	}
	// 2. A node-scoped token fails closed on Hub-global ops (no execution node).
	if err := webCall(w, scoped, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "carol",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{{
			Effect: string(dpol.EffectAllow),
			Ops:    []string{string(api.OpServiceList)},
			When:   []api.Cond{condIn("context.node", "local")}, Fields: api.AllFields(),
		}},
	}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("expected node-scoped token to be denied Hub-global access.grant.create, got %v", err)
	}
	// 3. Delegating the local-node grant via delegator's session lets carol call
	// service.list without naming --node.
	if err := webCall(w, delegatorWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "carol",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{{
			Effect: string(dpol.EffectAllow),
			Ops:    []string{string(api.OpServiceList)},
			When:   []api.Cond{condIn("context.node", "local")}, Fields: api.AllFields(),
		}},
	}, nil); err != nil {
		t.Fatalf("delegated grant create for local node: %v", err)
	}
	_, carolWeb := login(t, w, "carol", "a-very-long-password-4")
	if err := webCall(w, carolWeb, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("carol default local service.list after delegation: %v", err)
	}
	// 4. Delegating without context.node restriction must be refused.
	if err := webCall(w, delegatorWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "carol",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil {
		t.Fatal("expected unrestricted grant delegation to be refused")
	}
}

// TestPolicySweepExpiredBumpsRevision verifies that Policy.SweepExpired prunes
// expired temporary grants and advances authz_revision.
func TestPolicySweepExpiredBumpsRevision(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "bob",
		Source:    port.GrantTemporary,
		NotBefore: 1,
		NotAfter:  10, // already expired relative to real clock
		Rules:     []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil)
	revBefore := revision(t, w)
	deleted, err := w.CTL.Policy.SweepExpired(context.Background())
	if err != nil {
		t.Fatalf("SweepExpired: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 expired grant pruned, got %d", deleted)
	}
	if revAfter := revision(t, w); revAfter <= revBefore {
		t.Fatalf("expected authz_revision to advance after SweepExpired: before=%d after=%d", revBefore, revAfter)
	}
}

// TestHubEnableDisableReenableLocalAliasAndUUID verifies 6A end-to-end:
//   - Rules bound to "local" survive Hub enable -> disable -> re-enable.
//   - Rules bound to the Hub instance UUID match while that Hub instance is
//     active, fail after hub.disable, and stay invalid after hub.enable issues
//     a new UUID.
func TestHubEnableDisableReenableLocalAliasAndUUID(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var st1 api.NodeHubStatusResult
	w.Must("alice", api.OpNodeHubEnable, api.NodeHubEnableParams{Listen: "127.0.0.1:0"}, &st1)
	if st1.NodeID == "" {
		t.Fatal("hub.enable did not assign a NodeID")
	}

	w.Account("local-user", "", "")
	w.Account("uuid-user", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "local-user",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, When: []api.Cond{condEq("context.node", "local")}, Fields: api.AllFields()}},
	}, nil)
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "uuid-user",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList)}, When: []api.Cond{condEq("context.node", st1.NodeID)}, Fields: api.AllFields()}},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "local-user", Password: "a-very-long-password-14"}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "uuid-user", Password: "a-very-long-password-15"}, nil)
	_, localCaller := login(t, w, "local-user", "a-very-long-password-14")
	_, uuidCaller := login(t, w, "uuid-user", "a-very-long-password-15")

	// While first Hub instance is active: both "local" and st1.NodeID succeed.
	if err := webCall(w, localCaller, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("local-user while hub enabled: %v", err)
	}
	if err := webCall(w, uuidCaller, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("uuid-user while hub enabled: %v", err)
	}

	// After hub.disable: "local" keeps matching; st1.NodeID stops matching.
	w.Must("alice", api.OpNodeHubDisable, api.Empty{}, nil)
	if err := webCall(w, localCaller, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("local-user after hub disable: %v", err)
	}
	if err := webCall(w, uuidCaller, api.OpServiceList, api.Empty{}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("uuid-user must be denied after hub disable, got %v", err)
	}

	// After re-enable: new UUID issued; "local" survives; old UUID stays denied.
	var st2 api.NodeHubStatusResult
	w.Must("alice", api.OpNodeHubEnable, api.NodeHubEnableParams{Listen: "127.0.0.1:0"}, &st2)
	if st2.NodeID == "" || st2.NodeID == st1.NodeID {
		t.Fatalf("expected fresh UUID on re-enable: old=%q new=%q", st1.NodeID, st2.NodeID)
	}
	if err := webCall(w, localCaller, api.OpServiceList, api.Empty{}, nil); err != nil {
		t.Fatalf("local-user after hub re-enable: %v", err)
	}
	if err := webCall(w, uuidCaller, api.OpServiceList, api.Empty{}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("old uuid-user must remain denied after hub re-enable, got %v", err)
	}
}
