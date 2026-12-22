package reconcile

import (
	"fmt"
	"regexp"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// storedPlan is an admin's plan kept in memory until applied or expired.
// Plans do not survive a restart of the control service.
type storedPlan struct {
	scope   []string
	digest  string
	expires time.Time
}

const maxPlans = 32

var planIDRe = regexp.MustCompile(`p-[0-9A-Za-z-]{1,64}$`)

func (m *Module) ttl() time.Duration {
	if m.PlanTTL > 0 {
		return m.PlanTTL
	}
	return 15 * time.Minute
}

func driftAPI(ds []dr.Drift) []api.DriftItem {
	out := make([]api.DriftItem, 0, len(ds))
	for _, d := range ds {
		item := api.DriftItem{Field: d.Field, Expected: d.Expected, Actual: d.Actual, Action: d.Action,
			Risk: d.Risk, Permit: d.Permit}
		if d.Blocked != "" {
			item.Blocked = api.Result(d.Blocked, "field", d.BlockedField)
		}
		out = append(out, item)
	}
	return out
}

// plan implements reconcile.plan. Callers must hold reconcile.plan (or
// service.show for collection opening); a plan ID is issued only when
// CanApply permits every service in the resulting plan scope (including
// multi-service API token scope checks).
func (m *Module) plan(c *module.Call) (any, error) {
	p := c.Params.(*api.ReconcilePlanParams)
	if len(p.Services) > 0 && m.ServiceFacts != nil && m.CanShow != nil {
		for _, n := range p.Services {
			if err := validate.ServiceName(n); err != nil {
				return nil, err
			}
		}
		facts, err := m.ServiceFacts(c.Ctx, p.Services)
		if err != nil {
			return nil, err
		}
		byName := make(map[string]policy.Resource, len(facts))
		for _, f := range facts {
			byName[f.Name] = f.Resource
		}
		for _, n := range p.Services {
			if r, ok := byName[n]; ok && !m.CanShow(c.Ctx, c.Caller, r) {
				// Indistinguishable from missing service (prevents Conflict/existence oracle).
				return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(n)}, "service %s is not registered", n)
			}
		}
	}
	subs, err := m.snapshot(c.Ctx, p.Services)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now()
	res := api.PlanResult{Digest: digest(subs), CreatedAt: now.Unix(), Services: []api.ServicePlan{}}
	for _, s := range subs {
		sp := api.ServicePlan{Name: s.rec.Name, Unit: s.rec.Unit, Origin: s.rec.Origin, Policy: s.target.Desired.Policy, Drift: driftAPI(s.drift)}
		if len(s.drift) > 0 {
			res.Drifted++
		}
		for _, d := range s.drift {
			if d.Permit != dr.PermitReport {
				res.Executable++
			}
		}
		res.Services = append(res.Services, sp)
	}
	if len(subs) > 0 && m.CanApply != nil {
		allVisible := true
		planRes := policy.Resource{Kind: policy.Service, Name: "plan"}
		for _, s := range subs {
			attrs := serviceFactAttrs(s.facts)
			planRes.AttrSets = append(planRes.AttrSets, attrs)
			if m.CanShow != nil && !m.CanShow(c.Ctx, c.Caller, policy.WithAttrs(policy.Service, s.rec.Name, attrs)) {
				allVisible = false
			}
		}
		// Never store a plan in the bounded book when any service in scope is
		// hidden (planItems would strip its ID anyway, leaving an orphan slot).
		// CanApply submits every service's AttrSet in one Decide: policy
		// requires allow on all services and deny matching none.
		if allVisible && m.CanApply(c.Ctx, c.Caller, planRes) {
			res.ID = "p-" + m.Env.IDs.New()
			exp := now.Add(m.ttl())
			res.ExpiresAt = exp.Unix()
			m.mu.Lock()
			if m.plans == nil {
				m.plans = map[string]storedPlan{}
			}
			for id, sp := range m.plans {
				if now.After(sp.expires) {
					delete(m.plans, id)
				}
			}
			for len(m.plans) >= maxPlans {
				oldest := ""
				for id, sp := range m.plans {
					if oldest == "" || sp.expires.Before(m.plans[oldest].expires) {
						oldest = id
					}
				}
				delete(m.plans, oldest)
			}
			m.plans[res.ID] = storedPlan{scope: scope(subs), digest: res.Digest, expires: exp}
			m.mu.Unlock()
		}
	}
	return res, nil
}

// take removes and returns a live plan (plans are single-use).
func (m *Module) take(id string) (storedPlan, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sp, ok := m.plans[id]
	delete(m.plans, id)
	if !ok || m.Env.Now().After(sp.expires) {
		return storedPlan{}, false
	}
	return sp, true
}
