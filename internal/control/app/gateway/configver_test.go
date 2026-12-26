package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
)

type fakeClock struct{}

func (fakeClock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

type fakeRepo struct {
	port.EventRepo
	sites      map[string]dgw.Site
	applied    []dgw.Site
	hasApplied bool
	placed     []port.GatewayPlaced
	certs      map[string]dcert.Cert
	versions   []port.ConfigVersion
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{sites: map[string]dgw.Site{}, certs: map[string]dcert.Cert{}}
}

func (r *fakeRepo) ListSites() ([]dgw.Site, error) {
	out := make([]dgw.Site, 0, len(r.sites))
	for _, s := range r.sites {
		out = append(out, s)
	}
	return out, nil
}
func (r *fakeRepo) GetSite(name string) (dgw.Site, error) {
	s, ok := r.sites[name]
	if !ok {
		return dgw.Site{}, fault.NotFound
	}
	return s, nil
}
func (r *fakeRepo) PutSite(s dgw.Site, _ int64) error { r.sites[s.Name] = s; return nil }
func (r *fakeRepo) DeleteSite(name string) error {
	if _, ok := r.sites[name]; !ok {
		return fault.NotFound
	}
	delete(r.sites, name)
	return nil
}
func (r *fakeRepo) Applied() ([]dgw.Site, bool, error) { return r.applied, r.hasApplied, nil }
func (r *fakeRepo) PutApplied(sites []dgw.Site, placed []port.GatewayPlaced, _ int64) error {
	r.applied = append([]dgw.Site(nil), sites...)
	r.hasApplied = true
	r.placed = append([]port.GatewayPlaced(nil), placed...)
	return nil
}
func (r *fakeRepo) ListPlaced() ([]port.GatewayPlaced, error) { return r.placed, nil }
func (r *fakeRepo) AppendEvent(port.Event) (bool, error)      { return true, nil }
func (r *fakeRepo) ListEvents(int64, int) ([]port.Event, error) {
	return nil, nil
}
func (r *fakeRepo) GetCert(name string) (dcert.Cert, error) {
	c, ok := r.certs[name]
	if !ok {
		return dcert.Cert{}, fault.NotFound
	}
	return c, nil
}
func (r *fakeRepo) ListConfigVersions(domain, target string, f port.ConfigVersionFilter) (port.ConfigVersionPage, error) {
	limit := cfgver.ClampLimit(f.Limit)
	var all []port.ConfigVersion
	for i := len(r.versions) - 1; i >= 0; i-- {
		v := r.versions[i]
		if v.Domain == domain && v.Target == target {
			all = append(all, v)
		}
	}
	total := len(all)
	out := []port.ConfigVersion{}
	for _, v := range all {
		if f.BeforeRevision > 0 && v.Revision >= f.BeforeRevision {
			continue
		}
		v.Text = ""
		out = append(out, v)
	}
	hasMore := false
	nextBefore := 0
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
		nextBefore = out[len(out)-1].Revision
	}
	return port.ConfigVersionPage{Versions: out, Total: total, HasMore: hasMore, NextBefore: nextBefore}, nil
}
func (r *fakeRepo) GetConfigVersion(domain, target string, rev int) (port.ConfigVersion, error) {
	for i := len(r.versions) - 1; i >= 0; i-- {
		v := r.versions[i]
		if v.Domain == domain && v.Target == target && (rev == 0 || v.Revision == rev) {
			return v, nil
		}
	}
	return port.ConfigVersion{}, fault.NotFound
}
func (r *fakeRepo) LatestConfigVersion(domain, target, path string) (port.ConfigVersion, bool, error) {
	for i := len(r.versions) - 1; i >= 0; i-- {
		v := r.versions[i]
		if v.Domain == domain && v.Target == target && (path == "" || v.Path == path) {
			return v, true, nil
		}
	}
	return port.ConfigVersion{}, false, nil
}
func (r *fakeRepo) AddConfigVersion(v port.ConfigVersion) (int, error) {
	v.Revision = 1
	for _, o := range r.versions {
		if o.Domain == v.Domain && o.Target == v.Target && o.Revision >= v.Revision {
			v.Revision = o.Revision + 1
		}
	}
	r.versions = append(r.versions, v)
	return v.Revision, nil
}

type fakeStore struct{ r *fakeRepo }

func (s fakeStore) Read(_ context.Context, fn func(Repo) error) error  { return fn(s.r) }
func (s fakeStore) Write(_ context.Context, fn func(Repo) error) error { return fn(s.r) }

type fakeMachine struct{}

func (fakeMachine) Host(context.Context) (api.StateHostResult, error) {
	return api.StateHostResult{PlacementRoot: "/run/airctl/certs"}, nil
}
func (fakeMachine) UnitState(context.Context, api.StateUnitsParams) (api.StateUnitsResult, error) {
	return api.StateUnitsResult{}, nil
}
func (fakeMachine) CertPlace(context.Context, api.CertPlaceParams) (api.CertPlaceResult, error) {
	return api.CertPlaceResult{}, nil
}
func (fakeMachine) CertPrune(context.Context, []string) (api.CertPruneResult, error) {
	return api.CertPruneResult{}, nil
}

type fakeProc struct{}

func (fakeProc) Current() (port.GatewayGeneration, bool) {
	return port.GatewayGeneration{Number: 1, PID: 42}, true
}
func (fakeProc) Status() port.GatewayProcessStatus {
	return port.GatewayProcessStatus{Phase: "running", Generation: 1, PID: 42}
}

type fakeGateway struct {
	loads int
	fail  error
}

func (g *fakeGateway) Load(context.Context, port.GatewayGeneration, dgw.Config, port.GatewayPlacement) error {
	g.loads++
	return g.fail
}
func (g *fakeGateway) Verify(context.Context, port.GatewayGeneration, dgw.Config, port.GatewayPlacement) error {
	return g.fail
}

func TestGatewayPreviewApplyTOCTOUAndRollback(t *testing.T) {
	t.Parallel()
	r := newFakeRepo()
	gw := &fakeGateway{}
	m := &Module{
		Env:     module.Env{Clock: fakeClock{}},
		Store:   fakeStore{r: r},
		Machine: fakeMachine{},
		Process: fakeProc{},
		Gateway: gw,
		Console: dgw.Console{Socket: "/run/airctl/ctl.sock"},
	}
	call := &module.Call{Ctx: context.Background(), Caller: module.Caller{User: "alice"}}

	// Seed site 1 (console) and preview before first apply.
	r.sites["ctl"] = dgw.Site{
		Name: "ctl", Hosts: []string{"ctl.example.org"},
		Routes: []dgw.Route{{Path: "/", Upstream: dgw.ConsoleUpstream}},
	}
	rawPlan, err := m.preview(module.TypedCall[api.GatewayPreviewParams]{Call: call, Params: &api.GatewayPreviewParams{}})
	if err != nil {
		t.Fatalf("preview 1: %v", err)
	}
	plan1 := rawPlan.(api.ConfigDiffPlan)
	if !plan1.Changed || plan1.ExpectedRevision != 0 || plan1.RiskLevel != api.ConfigRiskCritical || !plan1.Stateless {
		t.Fatalf("plan1 = %+v", plan1)
	}

	// Apply with matching expect_revision=0 => records revision 1.
	rev0 := 0
	if _, err := m.apply(module.TypedCall[api.GatewayApplyParams]{
		Call: call, Params: &api.GatewayApplyParams{ExpectRevision: &rev0, ExpectSHA256: plan1.ExpectedSHA256, Note: "initial console"},
	}); err != nil {
		t.Fatalf("apply 1: %v", err)
	}

	// Stage site 2 (api) and apply with STALE expect_revision=0 => MUST fail with Conflict before touching Caddy!
	loadsBefore := gw.loads
	r.sites["api"] = dgw.Site{
		Name: "api", Hosts: []string{"api.example.org"},
		Routes: []dgw.Route{{Path: "/", Upstream: "127.0.0.1:8080"}},
	}
	if _, err := m.apply(module.TypedCall[api.GatewayApplyParams]{
		Call: call, Params: &api.GatewayApplyParams{ExpectRevision: &rev0},
	}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected Conflict on stale expect_revision, got %v", err)
	}
	if gw.loads != loadsBefore {
		t.Fatalf("gateway Load should not be called on optimistic-lock conflict")
	}

	// Preview staged diff => expected_revision=1, high risk.
	rawPlan2, err := m.preview(module.TypedCall[api.GatewayPreviewParams]{Call: call, Params: &api.GatewayPreviewParams{}})
	if err != nil {
		t.Fatalf("preview 2: %v", err)
	}
	plan2 := rawPlan2.(api.ConfigDiffPlan)
	if !plan2.Changed || plan2.ExpectedRevision != 1 || plan2.RiskLevel != api.ConfigRiskHigh {
		t.Fatalf("plan2 = %+v", plan2)
	}

	// Apply with matching expect_revision=1 & expect_sha256 => records revision 2.
	rev1 := 1
	if _, err := m.apply(module.TypedCall[api.GatewayApplyParams]{
		Call: call, Params: &api.GatewayApplyParams{ExpectRevision: &rev1, ExpectSHA256: plan2.ExpectedSHA256, Note: "add api"},
	}); err != nil {
		t.Fatalf("apply 2: %v", err)
	}

	// Preview with missing cert reports error issue.
	badSites := []api.GatewaySite{{Name: "tls", Hosts: []string{"tls.example.org"}, Cert: "missing-cert", Routes: []api.GatewayRoute{{Path: "/", Upstream: "127.0.0.1:8080"}}}}
	rawBad, err := m.preview(module.TypedCall[api.GatewayPreviewParams]{Call: call, Params: &api.GatewayPreviewParams{Sites: &badSites}})
	if err != nil {
		t.Fatalf("preview missing cert: %v", err)
	}
	badPlan := rawBad.(api.ConfigDiffPlan)
	if badPlan.RiskLevel != api.ConfigRiskCritical || len(badPlan.Issues) == 0 {
		t.Fatalf("expected critical risk + cert issue, got %+v", badPlan)
	}

	// Rollback to revision 1 with stale expect_revision=1 => Conflict.
	if _, err := m.rollbackOp(module.TypedCall[api.GatewayRollbackParams]{
		Call: call, Params: &api.GatewayRollbackParams{TargetRevision: 1, ExpectRevision: 1},
	}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected Conflict on stale rollback, got %v", err)
	}

	// Rollback to revision 1 with expect_revision=2 => restores only "ctl" site and records revision 3 (source=rollback).
	if _, err := m.rollbackOp(module.TypedCall[api.GatewayRollbackParams]{
		Call: call, Params: &api.GatewayRollbackParams{TargetRevision: 1, ExpectRevision: 2},
	}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if _, exists := r.sites["api"]; exists {
		t.Fatalf("api site should be removed after rollback to rev 1")
	}

	rawHist, err := m.history(module.TypedCall[api.GatewayHistoryParams]{Call: call, Params: &api.GatewayHistoryParams{Limit: 2}})
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	hist := rawHist.(api.ConfigHistoryResult)
	if hist.Total != 3 || len(hist.Versions) != 2 || !hist.HasMore || hist.Versions[0].Revision != 3 || hist.Versions[0].Source != api.ConfigSourceRollback {
		t.Fatalf("history = %+v", hist)
	}

	rawShow, err := m.show(module.TypedCall[api.GatewayShowParams]{Call: call, Params: &api.GatewayShowParams{Revision: 3}})
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	shown := rawShow.(api.ConfigVersionResult)
	if !strings.Contains(shown.Text, "ctl.example.org") || strings.Contains(shown.Text, "api.example.org") {
		t.Fatalf("unexpected rollback snapshot:\n%s", shown.Text)
	}
}
