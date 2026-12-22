package monitor

import (
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// observe is a thin one-shot check of a path: existence, mode bits and
// whether it sits under the managed root. It does not register a service,
// start background monitoring, or notify.
func (m *Module) observePath(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorObserveParams)
	if p.Path == "" || !path.IsAbs(p.Path) {
		return nil, fault.User(fault.Invalid, "err.detail.service.path_must_be_absolute", nil, "path must be absolute")
	}
	if err := validate.AbsPath(p.Path); err != nil {
		return nil, err
	}
	root := m.Env.Layout.Root
	res := api.MonitorObserveResult{Path: p.Path, Checks: []api.MonitorCheckItem{}}
	add := func(name, status, detail string) {
		res.Checks = append(res.Checks, api.MonitorCheckItem{Name: name, Status: status, Detail: detail})
	}
	under := p.Path == root || strings.HasPrefix(p.Path, root+"/")
	if under {
		add("under_root", "pass", "path is under "+root)
	} else {
		add("under_root", "warn", "path is outside the managed root")
	}
	e, err := m.Scanner.Lstat(p.Path)
	if err != nil {
		add("exists", "fail", err.Error())
		res.Status = "fail"
		return res, nil
	}
	add("exists", "pass", "")
	if e.Mode&0o002 != 0 {
		add("world_writable", "warn", "mode has other-write")
	} else {
		add("world_writable", "pass", "")
	}
	res.Status = "pass"
	for _, c := range res.Checks {
		if c.Status == "fail" {
			res.Status = "fail"
			break
		}
		if c.Status == "warn" && res.Status == "pass" {
			res.Status = "warn"
		}
	}
	return res, nil
}
