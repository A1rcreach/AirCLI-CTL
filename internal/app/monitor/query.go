package monitor

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// items answers the service roots, their items as the last scan
// attributed them and that scan's runtime objects.
func (m *Module) items(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorItemsParams)
	switch dm.Category(p.Category) {
	case "", dm.Service, dm.Explained, dm.Unregistered, dm.Group, dm.Ignored:
	default:
		return nil, fault.New(fault.Invalid, "category must be service, explained, unregistered, group or ignored")
	}
	roots, err := m.roots(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.MonitorItemsResult{Roots: wireRoots(roots), Items: []api.MonitorItem{}, Objects: []api.DiscoveryObject{}}
	err = m.Store.Read(c.Ctx, func(tx Repo) error {
		items, err := tx.ListItems(false)
		if err != nil {
			return err
		}
		for _, it := range items {
			if p.Category != "" && string(it.Category) != p.Category || p.Root != "" && it.Root != p.Root {
				continue
			}
			svcs := it.Services
			if svcs == nil {
				svcs = []string{}
			}
			res.Items = append(res.Items, api.MonitorItem{Path: it.Path, Root: it.Root, Group: it.Group, Name: it.Name, Category: string(it.Category),
				Rule: it.Rule, Services: svcs, Object: it.Object, Severity: it.Severity, Truncated: it.Truncated,
				UID: it.UID, GID: it.GID, Mode: it.Mode, IsDir: it.IsDir, FirstSeen: it.FirstSeen, LastSeen: it.LastSeen})
		}
		last, err := tx.LastScans(ModeFull, 1)
		if err != nil {
			return err
		}
		if len(last) == 1 {
			info := scanInfo(last[0])
			res.LastScan = &info
		}
		return nil
	})
	m.objMu.Lock()
	for _, o := range m.objects {
		anchors := o.Anchors
		if anchors == nil {
			anchors = []string{}
		}
		res.Objects = append(res.Objects, api.DiscoveryObject{Key: o.Key(), Kind: o.Kind, Name: o.Name, Project: o.Project,
			Anchors: anchors, Rule: string(o.Rule), Service: o.Service, Reason: o.Reason})
	}
	m.objMu.Unlock()
	return res, err
}

func wireRoots(roots []layout.ServiceRoot) []api.ServiceRoot {
	out := make([]api.ServiceRoot, 0, len(roots))
	for _, r := range roots {
		ig := r.Ignore
		if ig == nil {
			ig = []string{}
		}
		out = append(out, api.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern, Mode: string(r.Mode),
			MonitorDefault: r.MonitorDefault, Ignore: ig, Builtin: r.Builtin})
	}
	return out
}

func scanInfo(s port.MonitorScan) api.MonitorScanInfo {
	return api.MonitorScanInfo{Mode: s.Mode, StartedAt: s.StartedAt, FinishedAt: s.Finished, Complete: s.Complete,
		Entries: s.Entries, Findings: s.Findings, Error: s.Error}
}

// scanOp runs a full scan now (monitor.scan).
func (m *Module) scanOp(c *module.Call) (any, error) { return m.Full(c.Ctx) }
