package monitor

import (
	"fmt"
	"sort"
	"strings"
)

// Health statuses, worst last.
const (
	Pass = "pass"
	Warn = "warning"
	Fail = "fail"
)

// CheckItem is one line of a health check.
type CheckItem struct {
	Name   string
	Status string
	Detail string
}

// CheckResult is a post-deploy health check of one service.
type CheckResult struct {
	Service string
	Status  string
	Checks  []CheckItem
}

// CheckInput is everything observed for a health check.
type CheckInput struct {
	Service string
	// Running applies to services with a runtime (Present false = no
	// unit or process to check).
	Present        bool
	Active         bool
	State          string // e.g. "active/running"
	RestartsBefore uint32
	RestartsAfter  uint32
	Window         string // human form of the stability window
	Drift          []string
	Ports          []int         // declared
	Listening      map[int]bool  // declared ports held by this service
	Paths          []PathState   // declared Monitor.Paths
	WantUID        int64         // -1 = unset; 0 = root
	Undeclared     []ExternalDep // external dependencies not declared
}

// Judge decides a health check: not active, restarting, a declared port
// not listening or a declared path missing fail; drift or undeclared
// external dependencies warn; otherwise pass.
func Judge(in CheckInput) CheckResult {
	r := CheckResult{Service: in.Service}
	add := func(name, status, detail string) { r.Checks = append(r.Checks, CheckItem{name, status, detail}) }
	if in.Present {
		if in.Active {
			add("active", Pass, in.State)
		} else {
			add("active", Fail, in.State)
		}
		if in.RestartsAfter > in.RestartsBefore {
			add("stable", Fail, fmt.Sprintf("restarted %d time(s) within %s", in.RestartsAfter-in.RestartsBefore, in.Window))
		} else {
			add("stable", Pass, "no restart within "+in.Window)
		}
	} else {
		add("active", Fail, "no runtime found")
	}
	ports := append([]int(nil), in.Ports...)
	sort.Ints(ports)
	for _, p := range ports {
		if in.Listening[p] {
			add(fmt.Sprintf("port %d", p), Pass, "listening")
		} else {
			add(fmt.Sprintf("port %d", p), Fail, "not listening (by this service)")
		}
	}
	for _, f := range PathFindings(in.Service, in.Paths, in.WantUID, -1) {
		st := Fail
		if f.Kind == KindOwnerMismatch {
			st = Warn
		}
		add("path", st, f.Detail)
	}
	for _, p := range in.Paths {
		if p.Exists {
			add("path", Pass, p.Path)
		}
	}
	if len(in.Drift) > 0 {
		add("drift", Warn, strings.Join(in.Drift, "; "))
	} else {
		add("drift", Pass, "none")
	}
	for _, d := range in.Undeclared {
		add("external dependency", Warn, fmt.Sprintf("%s via %s (undeclared)", d.Path, d.Source))
	}
	r.Status = Pass
	for _, c := range r.Checks {
		if c.Status == Fail {
			r.Status = Fail
		} else if c.Status == Warn && r.Status == Pass {
			r.Status = Warn
		}
	}
	return r
}
