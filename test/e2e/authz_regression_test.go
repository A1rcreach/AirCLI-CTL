package e2e_test

import (
	"context"
	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
	authzspi "github.com/A1rcreach/air-kit/go/authz/spi"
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
			Effect: string(authzspi.EffectAllow),
			Ops:    []string{string(api.OpAccessGrantCreate), string(api.OpAccessRoleCreate), string(api.OpServiceList), string(api.OpServiceRestart)}, Fields: api.AllFields(),
		}},
	}, nil)

	_, delWeb := login(t, w, "delegator", "a-very-long-password-1")

	// 1a. Temporary holder cannot mint a permanent direct grant
	if err := webCall(w, delWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "target",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("temporary grant holder minted permanent direct grant: %v", err)
	}

	// 1b. Temporary holder cannot mint a permanent custom role
	if err := webCall(w, delWeb, api.OpAccessRoleCreate, api.AccessRoleParams{
		Name:  "laundered",
		Rules: []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("temporary grant holder created permanent role: %v", err)
	}

	// 1c. Temporary holder cannot extend NotAfter beyond its own window
	if err := webCall(w, delWeb, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter + 600,
		Rules:     []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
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
		Rules:     []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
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
		Rules:     []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceRestart)}, Fields: api.AllFields()}},
	}, nil); err == nil || err.Code != api.CodeDenied {
		t.Fatalf("scoped API token delegated op outside its scope: %v", err)
	}
	// Delegating service.list (inside token Ops) succeeds
	if err := webCall(w, scopedCaller, api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account:   "target",
		Source:    port.GrantTemporary,
		NotBefore: now,
		NotAfter:  notAfter - 60,
		Rules:     []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
	}, nil); err != nil {
		t.Fatalf("scoped API token delegating within scope failed: %v", err)
	}
}

// TestSystemStatusFiltersUnauthorizedPorts verifies that system.status does not
// leak listening ports of services the caller is not authorized to see.
func TestSystemStatusFiltersUnauthorizedPorts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "public-svc", func(s *api.ServiceSpec) { s.ListenPorts = []int{8080} }); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "secret-svc", func(s *api.ServiceSpec) { s.ListenPorts = []int{9090} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "public-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)
	// Declared ports stay 8080/9090; actual listeners use different ports
	// attributed by unit, plus an unowned socket that must not leak.
	w.Procs.Listen = []spi.Listener{
		{Port: 8081, Unit: "public-svc.service"},
		{Port: 9091, Unit: "secret-svc.service"},
		{Port: 22},
	}

	w.Account("narrow", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "narrow",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "public-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "narrow", Password: "a-very-long-password-2"}, nil)
	_, narrowWeb := login(t, w, "narrow", "a-very-long-password-2")

	var st api.StatusResult
	if err := webCall(w, narrowWeb, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "public-svc" {
		t.Fatalf("expected only public-svc, got %+v", st.Services)
	}
	if slices.Contains(st.Ports, 9091) {
		t.Fatalf("unauthorized service actual port 9091 leaked in system.status: %v", st.Ports)
	}
	if slices.Contains(st.Ports, 22) {
		t.Fatalf("unattributed listener 22 leaked in system.status: %v", st.Ports)
	}
	if !slices.Contains(st.Ports, 8081) {
		t.Fatalf("authorized service actual port 8081 missing from system.status: %v", st.Ports)
	}
	if slices.Contains(st.Ports, 8080) || slices.Contains(st.Ports, 9090) {
		t.Fatalf("declared ports must not stand in for actual listeners: %v", st.Ports)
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpAccessGrantCreate)}, Fields: api.AllFields()},
			{
				Effect: string(authzspi.EffectAllow),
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
			Effect: string(authzspi.EffectAllow),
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
			Effect: string(authzspi.EffectAllow),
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
		Rules:   []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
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
		Rules:     []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, Fields: api.AllFields()}},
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

// TestSystemStatusDockerPortAttributionAndDedupe verifies end-to-end through
// spi.PortReporter that:
//  1. A Docker container with empty declared listen_ports still keeps its
//     actual published HostPort in partial system.status;
//  2. A public container declaring a colliding port does NOT leak an
//     unauthorized container's actual listening port;
//  3. Duplicate host listener rows (e.g. dual-stack sockets) are deduplicated
//     in system.status.listening_ports.
func TestSystemStatusDockerPortAttributionAndDedupe(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	pubID := fakedocker.ID("pub-ctr")
	secID := fakedocker.ID("sec-ctr")
	st := fakedocker.State{
		Containers: []fakedocker.Container{
			{
				ID: pubID, Name: "pub-ctr", Image: "nginx:1", Status: "running",
				Ports: []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8088}},
			},
			{
				ID: secID, Name: "sec-ctr", Image: "redis:7", Status: "running",
				Ports: []fakedocker.Port{{ContainerPort: 6379, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 6388}},
			},
		},
	}
	w.StartDocker(st, fakedocker.Options{})
	// Empty listen_ports on pub-ctr; register both containers.
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-ctr",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "pub-ctr"}},
	}, nil)
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "sec-ctr",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "sec-ctr"}},
	}, nil)
	// Simulate dual-stack duplicate listeners for 8088 and another container on 6388.
	w.Procs.Listen = []spi.Listener{
		{Port: 8088, PID: 1001, Unit: "docker-" + pubID + ".scope"},
		{Port: 8088, PID: 1002, Unit: "docker-" + pubID + ".scope"},
		{Port: 6388, PID: 2001, Unit: "docker-" + secID + ".scope"},
		{Port: 22, PID: 1, Unit: "init.scope"},
	}

	w.Account("viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-ctr")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "viewer", Password: "a-very-long-password-5"}, nil)
	_, viewerWeb := login(t, w, "viewer", "a-very-long-password-5")

	var partial api.StatusResult
	if err := webCall(w, viewerWeb, api.OpSystemStatus, api.Empty{}, &partial); err != nil {
		t.Fatalf("partial system.status: %v", err)
	}
	if len(partial.Services) != 1 || partial.Services[0].Name != "pub-ctr" {
		t.Fatalf("expected only pub-ctr, got %+v", partial.Services)
	}
	if !slices.Equal(partial.Services[0].ListeningPorts, []int{8088}) {
		t.Fatalf("expected pub-ctr listening_ports [8088], got %v", partial.Services[0].ListeningPorts)
	}
	if !slices.Equal(partial.Ports, []int{8088}) {
		t.Fatalf("expected deduplicated partial ports [8088], got %v", partial.Ports)
	}

	// Admin view must deduplicate 8088 and strictly exclude unowned init.scope:22 (2A).
	var full api.StatusResult
	w.Must("alice", api.OpSystemStatus, api.Empty{}, &full)
	if !slices.Equal(full.Ports, []int{6388, 8088}) {
		t.Fatalf("expected deduplicated service-scoped full ports [6388 8088], got %v", full.Ports)
	}
}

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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList), string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{
				Effect: string(authzspi.EffectAllow),
				Ops:    []string{string(api.OpServiceShow)},
				When:   []api.Cond{condEq("resource.hardening", "strict")}, Fields: api.AllFields(),
			},
			{
				Effect: string(authzspi.EffectDeny),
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

// TestSystemStatusFailsWhenListenersFail verifies that a /proc listener read
// failure propagates loudly instead of returning an empty listening_ports list.
func TestSystemStatusFailsWhenListenersFail(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Procs.ListenErr = errors.New("proc net tcp unavailable")
	var st api.StatusResult
	if err := w.As("root", api.OpSystemStatus, api.Empty{}, &st); err == nil {
		t.Fatalf("expected system.status to fail on Listeners error, got %+v", st)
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceCreate)}, Fields: api.AllFields()},
			{
				Effect: string(authzspi.EffectAllow),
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

// TestSystemStatusZeroAndAllVisibleNeverLeakUnownedPorts verifies 2A:
// neither a zero-service host nor a narrow caller who sees all registered
// services may ever receive unattributed host ports such as sshd:22.
func TestSystemStatusZeroAndAllVisibleNeverLeakUnownedPorts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Procs.Listen = []spi.Listener{
		{Port: 22, PID: 1, Unit: "init.scope"},
		{Port: 7001, PID: 500, Unit: "only-svc.service"},
	}
	w.Account("viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "viewer", Password: "a-very-long-password-8"}, nil)
	_, viewer := login(t, w, "viewer", "a-very-long-password-8")

	// Zero registered services (len(kept)==0==len(r.Services)): must NOT leak port 22.
	var emptyStatus api.StatusResult
	if err := webCall(w, viewer, api.OpSystemStatus, api.Empty{}, &emptyStatus); err != nil {
		t.Fatalf("system.status (0 services): %v", err)
	}
	if len(emptyStatus.Ports) != 0 {
		t.Fatalf("0-service host leaked unowned ports: %v", emptyStatus.Ports)
	}

	// Single registered service, all visible (len(kept)==1==len(r.Services)): only 7001, never 22.
	if err := create(w, "alice", "only-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "only-svc"}, nil)
	var oneStatus api.StatusResult
	if err := webCall(w, viewer, api.OpSystemStatus, api.Empty{}, &oneStatus); err != nil {
		t.Fatalf("system.status (1 service): %v", err)
	}
	if !slices.Equal(oneStatus.Ports, []int{7001}) {
		t.Fatalf("1-service all-visible host want ports [7001], got %v", oneStatus.Ports)
	}
}

// TestDockerPortCollisionFailClosed verifies that a Docker container declaring
// a published HostPort whose kernel listener is owned by a foreign service or
// unknown PID 0 never claims or leaks that port.
func TestDockerPortCollisionFailClosed(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	pubID := fakedocker.ID("pub-col")
	w.StartDocker(fakedocker.State{
		Containers: []fakedocker.Container{
			{
				ID: pubID, Name: "pub-col", Image: "nginx:1", Status: "running",
				Ports: []fakedocker.Port{
					{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7777},
					{ContainerPort: 81, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7778},
					{ContainerPort: 82, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 7779},
				},
			},
		},
	}, fakedocker.Options{})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-col",
		Ref:  api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "pub-col"}},
	}, nil)
	w.Procs.Listen = []spi.Listener{
		{Port: 7777, PID: 2001, Unit: "secret.service", Comm: "pasta"}, // foreign .service spoofing comm
		{Port: 7778, PID: 0},                         // unknown holder PID 0
		{Port: 7779, PID: 2003, Comm: "rootlesskit"}, // legitimate rootless Docker proxy
	}
	var st api.StatusResult
	w.Must("alice", api.OpSystemStatus, api.Empty{}, &st)
	if !slices.Equal(st.Ports, []int{7779}) {
		t.Fatalf("expected only verified proxy port [7779], got %v", st.Ports)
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
		Rules:   []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{"service.*"}, Fields: api.AllFields()}},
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceCandidates), string(api.OpServiceDiscoveryPending)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-svc")}, Fields: api.AllFields()},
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpReconcilePlan), string(api.OpReconcileStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow), string(api.OpReconcileApply)}, When: []api.Cond{condEq("resource.name", "pub-svc")}, Fields: api.AllFields()},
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList), string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.run_user", "ops")}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectDeny), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.run_user", "bob")}, Fields: api.AllFields()},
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

// TestSystemStatusKubeHolderVerification verifies end-to-end in world that
// Kubernetes ObservedPorts attributes ONLY host sockets whose cgroup/unit
// matches a running pod of the workload, never claiming colliding foreign
// services even when declared as hostPort in the pod template.
func TestSystemStatusKubeHolderVerification(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	tmpl := `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"app","image":"web:1","ports":[{"containerPort":80,"hostPort":9443,"protocol":"TCP"}]}]}}`
	w.StartKube(fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 1, Template: []byte(tmpl)},
		},
	})
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{
		Name: "pub-kube",
		Ref:  api.RuntimeRef{Kind: "kube", Kube: &api.KubeRef{Namespace: "default", Kind: "deployment", Name: "web"}},
	}, nil)
	if err := create(w, "alice", "secret-sd", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-sd"}, nil)

	cid := fakekube.PodContainerID("default", "web", 0, "app")
	w.Procs.Listen = []spi.Listener{
		{Port: 9444, PID: 3001, Unit: "cri-containerd-" + cid + ".scope"}, // owned by running pod
		{Port: 9443, PID: 3002, Unit: "secret-sd.service"},                // collides with declared hostPort!
		{Port: 22, PID: 0}, // unowned socket
	}

	w.Account("kube-viewer", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "kube-viewer",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpSystemStatus)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-kube")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "kube-viewer", Password: "a-very-long-password-13"}, nil)
	_, caller := login(t, w, "kube-viewer", "a-very-long-password-13")

	var st api.StatusResult
	if err := webCall(w, caller, api.OpSystemStatus, api.Empty{}, &st); err != nil {
		t.Fatalf("system.status: %v", err)
	}
	if len(st.Services) != 1 || st.Services[0].Name != "pub-kube" {
		t.Fatalf("expected only pub-kube, got %+v", st.Services)
	}
	if !slices.Equal(st.Ports, []int{9444}) {
		t.Fatalf("expected only pod-holder-verified port [9444], got %v", st.Ports)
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
		Rules:   []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, When: []api.Cond{condEq("context.node", "local")}, Fields: api.AllFields()}},
	}, nil)
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "uuid-user",
		Source:  port.GrantDirect,
		Rules:   []api.RoleRule{{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceList)}, When: []api.Cond{condEq("context.node", st1.NodeID)}, Fields: api.AllFields()}},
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpReconcilePlan), string(api.OpReconcileApply), string(api.OpServiceShow)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectDeny), Ops: []string{string(api.OpReconcileApply)}, When: []api.Cond{condEq("resource.name", "secret-svc")}, Fields: api.AllFields()},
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
			{Effect: string(authzspi.EffectAllow), Ops: []string{string(api.OpServiceUpdate), string(api.OpServiceShow)}, Fields: api.AllFields()},
			{Effect: string(authzspi.EffectDeny), Ops: []string{string(api.OpServiceUpdate)}, When: []api.Cond{condEq("resource.plain", "false")}, Fields: api.AllFields()},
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
