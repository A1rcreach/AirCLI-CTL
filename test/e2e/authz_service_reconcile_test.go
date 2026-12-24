package e2e_test

import (
	"context"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// TestLocalListStatusAndShowShareFullServiceFacts verifies that rules
// referencing resource.run_user and resource.hardening produce identical
// decisions across service.list, system.status (and listening_ports),
// service.show, and access.check.
func TestLocalListStatusAndShowShareFullServiceFacts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "strict-svc", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Unit.Hardening = "strict"
	}); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "relaxed-svc", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Unit.Hardening = "relaxed"
	}); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "strict-svc"}, nil)
	w.Procs.Listen = []spi.Listener{
		{Port: 8101, Unit: "strict-svc.service"},
		{Port: 8102, Unit: "relaxed-svc.service"},
	}

	w.Account("hardening-only", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "hardening-only",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList), string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{
				Effect: string(dpol.EffectAllow),
				Ops:    []string{string(api.OpServiceShow)},
				When:   []api.Cond{condEq("resource.hardening", "strict")}, Fields: api.AllFields(),
			},
			{
				Effect: string(dpol.EffectDeny),
				Ops:    []string{string(api.OpServiceShow)},
				When:   []api.Cond{condEq("resource.hardening", "relaxed")}, Fields: api.AllFields(),
			},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "hardening-only", Password: "a-very-long-password-6"}, nil)
	_, caller := login(t, w, "hardening-only", "a-very-long-password-6")

	var list api.ServiceListResult
	if err := webCall(w, caller, api.OpServiceList, api.Empty{}, &list); err != nil {
		t.Fatalf("service.list: %v", err)
	}
	if len(list.Services) != 1 || list.Services[0].Name != "strict-svc" {
		t.Fatalf("service.list want [strict-svc], got %+v", list.Services)
	}

	var st api.StatusResult
	if err := webCall(w, caller, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "strict-svc" {
		t.Fatalf("system.status want [strict-svc], got %+v", st.Services)
	}
	if !slices.Equal(st.Ports, []int{8101}) {
		t.Fatalf("system.status ports want [8101], got %v", st.Ports)
	}

	if err := webCall(w, caller, api.OpServiceShow, api.NameParams{Name: "strict-svc"}, nil); err != nil {
		t.Fatalf("service.show strict-svc should be allowed: %v", err)
	}
	if err := webCall(w, caller, api.OpServiceShow, api.NameParams{Name: "relaxed-svc"}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("service.show relaxed-svc should be denied: %v", err)
	}

	var chk api.AccessCheckResult
	if err := webCall(w, caller, api.OpAccessCheck, api.AccessCheckParams{
		Items: []api.AccessCheckItem{
			{Op: string(api.OpServiceShow), Resource: "strict-svc"},
			{Op: string(api.OpServiceShow), Resource: "relaxed-svc"},
		},
	}, &chk); err != nil {
		t.Fatalf("access.check: %v", err)
	}
	if len(chk.Results) != 2 || !chk.Results[0].Allow || chk.Results[1].Allow {
		t.Fatalf("access.check mismatch: %+v", chk.Results)
	}
}

// TestCanAdoptUsesFullProposedFacts verifies that service.create evaluates
// CanAdopt using full proposed service facts (e.g. resource.plain) rather
// than only kind/name.
func TestCanAdoptUsesFullProposedFacts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	// Place a pre-existing systemd unit so service.create must check CanAdopt.
	w.Units.State["preexist.service"] = &spi.UnitStatus{Name: "preexist.service", LoadState: "loaded", ActiveState: "active", SubState: "running"}
	w.Account("adopter", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "adopter",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceCreate)}, Fields: api.AllFields()},
			{
				Effect: string(dpol.EffectAllow),
				Ops:    []string{string(api.OpServiceAdopt)},
				When:   []api.Cond{condEq("resource.plain", "true")}, Fields: api.AllFields(),
			},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "adopter", Password: "a-very-long-password-7"}, nil)
	_, caller := login(t, w, "adopter", "a-very-long-password-7")

	// Plain service matches resource.plain == "true": CanAdopt succeeds and create passes.
	if err := webCall(w, caller, api.OpServiceCreate, api.ServiceCreateParams{
		ServiceSpec: api.ServiceSpec{
			Name: "preexist",
			Runtime: api.RuntimeSpec{
				Kind:    "systemd",
				Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/aircreach/services/preexist/run"}}, Unit: api.ServiceUnit{ReadWritePaths: []string{"data"}}},
			},
		},
	}, nil); err != nil {
		t.Fatalf("service.create with matching resource.plain adopt grant failed: %v", err)
	}

	// Non-plain service (relaxed hardening) fails resource.plain == "true" CanAdopt:
	// service.create MUST refuse when a same-name unit already exists.
	w.Units.State["preexist-priv.service"] = &spi.UnitStatus{Name: "preexist-priv.service", LoadState: "loaded", ActiveState: "active", SubState: "running"}
	if err := webCall(w, caller, api.OpServiceCreate, api.ServiceCreateParams{
		ServiceSpec: api.ServiceSpec{
			Name: "preexist-priv",
			Runtime: api.RuntimeSpec{
				Kind:    "systemd",
				Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/aircreach/services/preexist-priv/run"}}, Unit: api.ServiceUnit{Hardening: "relaxed", ReadWritePaths: []string{"data"}}},
			},
		},
	}, nil); err == nil {
		t.Fatalf("expected service.create for non-plain unit without adopt grant to be denied/refused")
	}
}

// TestCandidatesAndDiscoveryExplicitOnlyAndFiltering verifies:
//  1. Wildcard service.* does not cover ExplicitOnly intake and discovery
//     operations: candidates, pending, register, adopt, discovery.run,
//     discovery.ignore.
//  2. Explicit grants with narrowed service.show keep unclaimed items and
//     allowed services while hiding unauthorized claimed services.
func TestCandidatesAndDiscoveryExplicitOnlyAndFiltering(t *testing.T) {
	t.Parallel()
	w, _ := discoveryWorld(t, dockerState())
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-svc",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "web"}},
	}, nil)
	if err := create(w, "alice", "secret-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)

	// 1. Wildcard service.* must not allow intake or discovery operations.
	w.Account("wild", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "wild",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(dpol.EffectAllow), Ops: []string{"service.*"}, Fields: api.AllFields()}},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "wild", Password: "a-very-long-password-9"}, nil)
	_, wildWeb := login(t, w, "wild", "a-very-long-password-9")
	explicitOps := []api.Op{
		api.OpServiceCandidates, api.OpServiceDiscoveryPending, api.OpServiceRegister,
		api.OpServiceAdopt, api.OpServiceDiscoveryRun, api.OpServiceDiscoveryIgnore,
	}
	for _, op := range []api.Op{api.OpServiceCandidates, api.OpServiceDiscoveryPending, api.OpServiceDiscoveryRun} {
		if err := webCall(w, wildWeb, op, api.Empty{}, nil); err == nil || err.Code != api.CodeDenied {
			t.Fatalf("wildcard service.* unexpectedly allowed %s: %v", op, err)
		}
	}
	if err := webCall(w, wildWeb, api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: "container/web"}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("wildcard service.* unexpectedly allowed %s: %v", api.OpServiceDiscoveryIgnore, err)
	}
	var caps api.CapabilitiesResult
	if err := webCall(w, wildWeb, api.OpAccessCapabilities, api.CapabilitiesParams{}, &caps); err != nil {
		t.Fatalf("access.capabilities: %v", err)
	}
	for _, op := range explicitOps {
		if caps.Ops[string(op)].Allow {
			t.Fatalf("access.capabilities leaked ExplicitOnly op %s: %+v", op, caps.Ops[string(op)])
		}
	}
	items := make([]api.AccessCheckItem, len(explicitOps))
	for i, op := range explicitOps {
		items[i] = api.AccessCheckItem{Op: string(op)}
		if op == api.OpServiceRegister || op == api.OpServiceAdopt {
			items[i].Resource = "pub-svc"
		}
	}
	var chk api.AccessCheckResult
	if err := webCall(w, wildWeb, api.OpAccessCheck, api.AccessCheckParams{Items: items}, &chk); err != nil {
		t.Fatalf("access.check: %v", err)
	}
	for i, op := range explicitOps {
		if chk.Results[i].Allow {
			t.Fatalf("access.check leaked ExplicitOnly op %s: %+v", op, chk.Results[i])
		}
	}

	// 2. Explicit grant + service.show only on pub-svc filters out secret-svc.
	w.Account("auditor", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "auditor",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceCandidates), string(api.OpServiceDiscoveryPending)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "auditor", Password: "a-very-long-password-10"}, nil)
	_, audWeb := login(t, w, "auditor", "a-very-long-password-10")

	var cands api.CandidatesResult
	if err := webCall(w, audWeb, api.OpServiceCandidates, api.Empty{}, &cands); err != nil {
		t.Fatalf("service.candidates: %v", err)
	}
	for _, x := range cands.Candidates {
		if x.Service == "secret-svc" {
			t.Fatalf("service.candidates leaked hidden claimed service secret-svc: %+v", x)
		}
	}
	var pend api.DiscoveryPendingResult
	if err := webCall(w, audWeb, api.OpServiceDiscoveryPending, api.Empty{}, &pend); err != nil {
		t.Fatalf("service.discovery.pending: %v", err)
	}
	for _, it := range pend.Items {
		if it.Service == "secret-svc" && (it.Outcome == "registered" || it.Rule == "claimed" || it.Rule == "taken") {
			t.Fatalf("service.discovery.pending leaked hidden service secret-svc: %+v", it)
		}
	}
}

// TestReconcilePlanStatusDigestAndTokenScopes verifies:
//  1. Narrow caller planning full scope gets no ID, empty Digest, recomputed
//     Executable count, and does not see secret-svc in plan or status.
//  2. Naming hidden secret-svc in reconcile.plan/status returns NotFound.
//  3. Services-scoped API token can plan+apply its allowed service only.
func TestReconcilePlanStatusDigestAndTokenScopes(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "pub-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "secret-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "pub-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)
	_, _ = w.Units.Stop(context.Background(), "secret-svc.service")
	w.Pass(context.Background())

	w.Account("ops-pub", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "ops-pub",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpReconcilePlan), string(api.OpReconcileStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow), string(api.OpReconcileApply)}, When: []api.Cond{condEq("resource.name", "pub-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "ops-pub", Password: "a-very-long-password-11"}, nil)
	_, pubWeb := login(t, w, "ops-pub", "a-very-long-password-11")

	// Full-scope plan: secret-svc filtered out, Digest & ID cleared, counts recomputed.
	var fullPlan api.PlanResult
	if err := webCall(w, pubWeb, api.OpReconcilePlan, api.ReconcilePlanParams{}, &fullPlan); err != nil {
		t.Fatalf("full reconcile.plan: %v", err)
	}
	if len(fullPlan.Services) != 1 || fullPlan.Services[0].Name != "pub-svc" {
		t.Fatalf("expected only pub-svc in plan, got %+v", fullPlan.Services)
	}
	if fullPlan.ID != "" || fullPlan.Digest != "" || fullPlan.Drifted != 0 || fullPlan.Executable != 0 {
		t.Fatalf("narrowed full plan leaked metadata: %+v", fullPlan)
	}

	// Named hidden service returns NotFound (indistinguishable from nonexistent).
	if err := webCall(w, pubWeb, api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"secret-svc"}}, nil); err == nil || err.Code != api.CodeNotFound {
		t.Fatalf("expected NotFound naming hidden service in reconcile.plan, got %v", err)
	}
	if err := webCall(w, pubWeb, api.OpReconcileStatus, api.ReconcilePlanParams{Services: []string{"secret-svc"}}, nil); err == nil || err.Code != api.CodeNotFound {
		t.Fatalf("expected NotFound naming hidden service in reconcile.status, got %v", err)
	}

	// Unfiltered reconcile.status hides secret-svc and its drift count.
	var st api.ReconcileStatusResult
	if err := webCall(w, pubWeb, api.OpReconcileStatus, api.ReconcilePlanParams{}, &st); err != nil {
		t.Fatalf("reconcile.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "pub-svc" || st.Drifted != 0 {
		t.Fatalf("reconcile.status leaked hidden service: %+v", st)
	}

	// Scoped API token limited to pub-svc can obtain a plan ID for ["pub-svc"] and apply it.
	var tok api.APITokenCreated
	if err := webCall(w, pubWeb, api.OpIdentityTokenCreate, api.APITokenCreateParams{
		Name:     "pub-reconcile",
		Ops:      []string{string(api.OpReconcilePlan), string(api.OpReconcileApply), string(api.OpServiceShow)},
		Services: []string{"pub-svc"},
	}, &tok); err != nil {
		t.Fatalf("token create: %v", err)
	}
	tokCaller, err := w.CTL.Identity.Bearer(context.Background(), tok.Token, "control-service", "web")
	if err != nil {
		t.Fatalf("bearer: %v", err)
	}
	var pubPlan api.PlanResult
	if err := webCall(w, tokCaller, api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"pub-svc"}}, &pubPlan); err != nil {
		t.Fatalf("scoped token reconcile.plan pub-svc: %v", err)
	}
	if pubPlan.ID == "" {
		t.Fatalf("expected plan ID for in-scope services token, got %+v", pubPlan)
	}
	if err := webCall(w, tokCaller, api.OpReconcileApply, api.ReconcileApplyParams{PlanID: pubPlan.ID}, nil); err != nil {
		t.Fatalf("scoped token reconcile.apply pub-svc failed: %v", err)
	}
}

// TestLocalListStatusAndShowRunUserFacts verifies resource.run_user allow/deny
// conditions agree identically across service.list, system.status, service.show,
// and access.check.
func TestLocalListStatusAndShowRunUserFacts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "ops-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "ops-svc"}, nil)
	if err := create(w, "alice", "bob-svc", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Run = api.RunIdentity{User: "bob", Group: "bob"}
	}); err != nil {
		t.Fatal(err)
	}
	w.Procs.Listen = []spi.Listener{
		{Port: 8201, Unit: "ops-svc.service"},
		{Port: 8202, Unit: "bob-svc.service"},
	}

	w.Account("runuser-viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "runuser-viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceList), string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.run_user", "ops")}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectDeny), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.run_user", "bob")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "runuser-viewer", Password: "a-very-long-password-12"}, nil)
	_, caller := login(t, w, "runuser-viewer", "a-very-long-password-12")

	var list api.ServiceListResult
	if err := webCall(w, caller, api.OpServiceList, api.Empty{}, &list); err != nil {
		t.Fatalf("service.list: %v", err)
	}
	if len(list.Services) != 1 || list.Services[0].Name != "ops-svc" {
		t.Fatalf("service.list want [ops-svc], got %+v", list.Services)
	}
	var st api.StatusResult
	if err := webCall(w, caller, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "ops-svc" || !slices.Equal(st.Ports, []int{8201}) {
		t.Fatalf("system.status mismatch: services=%+v ports=%v", st.Services, st.Ports)
	}
	if err := webCall(w, caller, api.OpServiceShow, api.NameParams{Name: "ops-svc"}, nil); err != nil {
		t.Fatalf("service.show ops-svc should be allowed: %v", err)
	}
	if err := webCall(w, caller, api.OpServiceShow, api.NameParams{Name: "bob-svc"}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("service.show bob-svc should be denied: %v", err)
	}
	var chk api.AccessCheckResult
	if err := webCall(w, caller, api.OpAccessCheck, api.AccessCheckParams{
		Items: []api.AccessCheckItem{
			{Op: string(api.OpServiceShow), Resource: "ops-svc"},
			{Op: string(api.OpServiceShow), Resource: "bob-svc"},
		},
	}, &chk); err != nil {
		t.Fatalf("access.check: %v", err)
	}
	if len(chk.Results) != 2 || !chk.Results[0].Allow || chk.Results[1].Allow {
		t.Fatalf("access.check mismatch: %+v", chk.Results)
	}
}

// TestReconcileApplyDenyAnyService verifies existential deny over multi-service
// AttrSets: an account with unconditional reconcile.apply plus a deny targeting
// secret-svc must not receive a plan ID for full or mixed plans, while a
// pub-svc-only plan succeeds.
func TestReconcileApplyDenyAnyService(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "pub-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "secret-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "pub-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)

	w.Account("deny-secret", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "deny-secret",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpReconcilePlan), string(api.OpReconcileApply), string(api.OpServiceShow)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectDeny), Ops: []string{string(api.OpReconcileApply)}, When: []api.Cond{condEq("resource.name", "secret-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "deny-secret", Password: "a-very-long-password-16"}, nil)
	_, caller := login(t, w, "deny-secret", "a-very-long-password-16")

	var full api.PlanResult
	if err := webCall(w, caller, api.OpReconcilePlan, api.ReconcilePlanParams{}, &full); err != nil {
		t.Fatalf("full reconcile.plan: %v", err)
	}
	if full.ID != "" {
		t.Fatalf("full plan containing denied secret-svc must not issue ID, got %+v", full)
	}

	var mixed api.PlanResult
	if err := webCall(w, caller, api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"pub-svc", "secret-svc"}}, &mixed); err != nil {
		t.Fatalf("mixed reconcile.plan: %v", err)
	}
	if mixed.ID != "" {
		t.Fatalf("mixed plan containing denied secret-svc must not issue ID, got %+v", mixed)
	}

	var pub api.PlanResult
	if err := webCall(w, caller, api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"pub-svc"}}, &pub); err != nil {
		t.Fatalf("pub-svc reconcile.plan: %v", err)
	}
	if pub.ID == "" {
		t.Fatalf("pub-svc-only plan should issue ID, got %+v", pub)
	}
	if err := webCall(w, caller, api.OpReconcileApply, api.ReconcileApplyParams{PlanID: pub.ID}, nil); err != nil {
		t.Fatalf("pub-svc-only reconcile.apply failed: %v", err)
	}
}

// TestServiceUpdateDenySeesExistingAndProposed verifies existential deny over
// [existing, proposed] AttrSets on service.update:
//   - escalating plain=true -> plain=false (relaxed) is denied;
//   - updating an already plain=false service back to strict is also denied
//     because existing matches deny (fail-closed).
func TestServiceUpdateDenySeesExistingAndProposed(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "escalate-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "relaxed-svc", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Unit.Hardening = "relaxed"
	}); err != nil {
		t.Fatal(err)
	}

	w.Account("updater", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "updater",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceUpdate), string(api.OpServiceShow)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectDeny), Ops: []string{string(api.OpServiceUpdate)}, When: []api.Cond{condEq("resource.plain", "false")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "updater", Password: "a-very-long-password-17"}, nil)
	_, caller := login(t, w, "updater", "a-very-long-password-17")

	// 1. plain=true -> plain=false (proposed hits deny)
	esc := show(t, w, "alice", "escalate-svc")
	escSpec := esc.Spec
	escSpec.Runtime.Systemd.Unit.Hardening = "relaxed"
	if err := webCall(w, caller, api.OpServiceUpdate, api.ServiceUpdateParams{Spec: escSpec, Revision: esc.Info.Revision}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("escalating plain=true to plain=false must be denied, got %v", err)
	}

	// 2. plain=false -> plain=true (existing hits deny: fail-closed)
	rel := show(t, w, "alice", "relaxed-svc")
	relSpec := rel.Spec
	relSpec.Runtime.Systemd.Unit.Hardening = "strict"
	if err := webCall(w, caller, api.OpServiceUpdate, api.ServiceUpdateParams{Spec: relSpec, Revision: rel.Info.Revision}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("updating existing plain=false service must be denied, got %v", err)
	}

	// 3. plain=true -> plain=true remains allowed (re-read spec so step 1's pointer mutation does not leak).
	ok := show(t, w, "alice", "escalate-svc")
	okSpec := ok.Spec
	okSpec.Description = "still plain"
	if err := webCall(w, caller, api.OpServiceUpdate, api.ServiceUpdateParams{Spec: okSpec, Revision: ok.Info.Revision}, nil); err != nil {
		t.Fatalf("updating plain=true -> plain=true should succeed: %v", err)
	}
}
