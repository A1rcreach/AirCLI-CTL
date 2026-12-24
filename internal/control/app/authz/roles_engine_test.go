package authz

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// loadContractMetas reads the full operation metadata table (daemon + control
// plane) from internal/contract/contract.json without importing wiring layers,
// keeping the air-kit single anti-corruption layer intact.
func loadContractMetas(t *testing.T) map[string]api.OpMeta {
	t.Helper()
	raw, err := os.ReadFile("../../../contract/contract.json")
	if err != nil {
		t.Fatalf("read contract.json: %v", err)
	}
	var doc struct {
		Ops map[string]struct {
			Mode          string `json:"mode"`
			OwnerRelation bool   `json:"owner_relation"`
			ExplicitOnly  bool   `json:"explicit_only"`
		} `json:"ops"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse contract.json: %v", err)
	}
	metas := make(map[string]api.OpMeta, len(doc.Ops))
	for op, spec := range doc.Ops {
		metas[op] = api.OpMeta{
			Mode:          spec.Mode,
			OwnerRelation: spec.OwnerRelation,
			ExplicitOnly:  spec.ExplicitOnly,
		}
	}
	if len(metas) == 0 {
		t.Fatal("contract.json contains no operations")
	}
	return metas
}

func opWildcards(op string) []string {
	out := []string{"*"}
	for i := range op {
		if op[i] == '.' {
			out = append(out, op[:i]+".*")
		}
	}
	return out
}

// TestEngineInternalOpsNeverGranted verifies through the real air-kit PDP engine
// that every ModeInternal operation is:
//  1. rejected by CheckRules (exact name, with or without When conditions), and
//  2. denied with ReasonInternalOnly even if a forged stored role or direct grant
//     explicitly names the op, adds a matching When clause, or grants wildcards.
func TestEngineInternalOpsNeverGranted(t *testing.T) {
	metas := loadContractMetas(t)
	var internalOps []string
	for op, m := range metas {
		if m.Mode == api.ModeInternal {
			internalOps = append(internalOps, op)
		}
	}
	slices.Sort(internalOps)
	if len(internalOps) == 0 {
		t.Fatal("expected at least one ModeInternal operation")
	}

	when := []dpol.Cond{eqStr("resource.name", "web")}
	res := module.WithAttrs(module.Service, "web", map[string]string{
		"kind": module.Service, "name": "web", "home": "plain", "plain": "true",
	})
	clk := hostfake.NewClock(time.Unix(1000, 0))

	for _, op := range internalOps {
		for _, r := range []dpol.Rule{
			{Effect: dpol.EffectAllow, Actions: []string{op}, Fields: dpol.AllFields()},
			{Effect: dpol.EffectAllow, Actions: []string{op}, When: when, Fields: dpol.AllFields()},
		} {
			if err := CheckRules(metas, []dpol.Rule{r}, nil); err == nil {
				t.Errorf("CheckRules unexpectedly accepted internal op %s: %+v", op, r)
			}
		}

		forgedActions := append([]string{op}, opWildcards(op)...)
		repo := &fakeRepo{
			rev:      1,
			accounts: map[string]port.Account{"bob": {User: "bob"}},
			grants: map[string][]port.AccessGrant{
				"bob": {
					{ID: "g-role", Account: "bob", Source: port.GrantRole, Role: "forged"},
					{
						ID: "g-direct", Account: "bob", Source: port.GrantDirect,
						Rules: []dpol.Rule{
							{Effect: dpol.EffectAllow, Actions: forgedActions, Fields: dpol.AllFields()},
							{Effect: dpol.EffectAllow, Actions: []string{op}, When: when, Fields: dpol.AllFields()},
						},
					},
				},
			},
			versions: map[string]port.RoleVersion{
				"forged": {
					Role:    "forged",
					Version: 1,
					Rules: []dpol.Rule{
						{Effect: dpol.EffectAllow, Actions: forgedActions, Fields: dpol.AllFields()},
					},
				},
			},
		}
		p := &PDP{Store: repo, Clock: clk, Metas: staticMetas(metas)}
		snap := p.Snapshot(context.Background(), module.Caller{User: "bob", Via: "cli"})
		dec := snap.Decide(DecideRequest{Op: api.Op(op), Meta: metas[op], Resource: res})
		if dec.Allow {
			t.Errorf("real PDP allowed forged grant for internal op %s: %+v", op, dec)
		}
		if dec.ReasonCode != ReasonInternalOnly {
			t.Errorf("internal op %s reason=%q, want %q", op, dec.ReasonCode, ReasonInternalOnly)
		}
	}
}

// TestEngineExplicitOnlyNotMatchedByWildcard verifies through the real air-kit
// PDP engine that every ExplicitOnly operation is denied under all prefix
// wildcards (and "*") yet allowed when granted by exact operation name.
func TestEngineExplicitOnlyNotMatchedByWildcard(t *testing.T) {
	metas := loadContractMetas(t)
	var explicitOps []string
	for op, m := range metas {
		if m.ExplicitOnly {
			explicitOps = append(explicitOps, op)
		}
	}
	slices.Sort(explicitOps)
	if len(explicitOps) == 0 {
		t.Fatal("expected at least one ExplicitOnly operation")
	}

	clk := hostfake.NewClock(time.Unix(1000, 0))
	for _, op := range explicitOps {
		// 1. All prefix wildcards + "*" must NOT grant an ExplicitOnly op.
		wildRepo := &fakeRepo{
			rev:      1,
			accounts: map[string]port.Account{"bob": {User: "bob"}},
			grants: map[string][]port.AccessGrant{
				"bob": {{
					ID: "g-wild", Account: "bob", Source: port.GrantDirect,
					Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: opWildcards(op), Fields: dpol.AllFields()}},
				}},
			},
		}
		pWild := &PDP{Store: wildRepo, Clock: clk, Metas: staticMetas(metas)}
		decWild := pWild.Snapshot(context.Background(), module.Caller{User: "bob", Via: "cli"}).
			Decide(DecideRequest{Op: api.Op(op), Meta: metas[op]})
		if decWild.Allow {
			t.Errorf("real PDP allowed wildcard grant for ExplicitOnly op %s: %+v", op, decWild)
		}

		// 2. Exact operation name grant MUST allow the ExplicitOnly op.
		exactRepo := &fakeRepo{
			rev:      1,
			accounts: map[string]port.Account{"bob": {User: "bob"}},
			grants: map[string][]port.AccessGrant{
				"bob": {{
					ID: "g-exact", Account: "bob", Source: port.GrantDirect,
					Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{op}, Fields: dpol.AllFields()}},
				}},
			},
		}
		pExact := &PDP{Store: exactRepo, Clock: clk, Metas: staticMetas(metas)}
		decExact := pExact.Snapshot(context.Background(), module.Caller{User: "bob", Via: "cli"}).
			Decide(DecideRequest{Op: api.Op(op), Meta: metas[op]})
		if !decExact.Allow {
			t.Errorf("real PDP denied exact grant for ExplicitOnly op %s: %+v", op, decExact)
		}
	}
}
