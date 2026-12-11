package monitor

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func (m *Module) items(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorItemsParams)
	switch dm.Category(p.Category) {
	case "", dm.Registered, dm.Unregistered, dm.System:
	default:
		return nil, fault.New(fault.Invalid, "category must be registered, unregistered or system")
	}
	res := api.MonitorItemsResult{Registered: []api.MonitorItem{}, Unregistered: []api.MonitorItem{}, System: []api.MonitorItem{}}
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		items, err := tx.ListItems(false)
		if err != nil {
			return err
		}
		for _, it := range items {
			if p.Category != "" && string(it.Category) != p.Category {
				continue
			}
			a := api.MonitorItem{Path: it.Path, Kind: it.Kind, Name: it.Name, Category: string(it.Category), Service: it.Service,
				UID: it.UID, GID: it.GID, Mode: it.Mode, IsDir: it.IsDir, FirstSeen: it.FirstSeen, LastSeen: it.LastSeen}
			switch it.Category {
			case dm.Registered:
				res.Registered = append(res.Registered, a)
			case dm.Unregistered:
				res.Unregistered = append(res.Unregistered, a)
			case dm.System:
				res.System = append(res.System, a)
			}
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
	return res, err
}

func scanInfo(s port.MonitorScan) api.MonitorScanInfo {
	return api.MonitorScanInfo{Mode: s.Mode, StartedAt: s.StartedAt, FinishedAt: s.Finished, Complete: s.Complete,
		Entries: s.Entries, Findings: s.Findings, Error: s.Error}
}

func (m *Module) findings(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorFindingsParams)
	res := api.MonitorFindingsResult{Findings: []api.MonitorFinding{}}
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		fs, err := tx.ListFindings(p.Open)
		for _, f := range fs {
			res.Findings = append(res.Findings, api.MonitorFinding{ID: f.ID, Kind: string(f.Kind), Subject: f.Subject, Detail: f.Detail,
				Severity: f.Severity, Declared: f.Declared, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen, ResolvedAt: f.ResolvedAt})
		}
		return err
	})
	return res, err
}

// scanOp runs a full scan now (monitor.scan).
func (m *Module) scanOp(c *module.Call) (any, error) { return m.Full(c.Ctx) }
