package cli

import (
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// exitStatus is a non-error outcome with its own exit code (monitor check
// warn = 1, fail = 2).
type exitStatus struct {
	code int
	msg  string
}

func (e *exitStatus) Error() string { return e.msg }

func ms(t int64) string {
	if t == 0 {
		return "-"
	}
	return time.UnixMilli(t).Format(time.DateTime)
}

func (e *env) serviceDiscoveryCmd() *cobra.Command {
	var service, external bool
	items := &cobra.Command{Use: "items", Short: "what lives under the root (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cat := ""
			switch {
			case service && external:
				return usagef("--service and --external exclude each other")
			case service:
				cat = "service"
			case external:
				cat = "external"
			}
			var r api.MonitorItemsResult
			return e.call(api.OpServiceDiscoveryItems, api.MonitorItemsParams{Category: cat}, &r, func() {
				var rows [][]string
				for _, col := range [][]api.MonitorItem{r.Service, r.External, r.System} {
					for _, it := range col {
						rows = append(rows, []string{it.Category, it.Path, it.Service, fmt.Sprintf("%d:%d", it.UID, it.GID), fmt.Sprintf("%04o", it.Mode)})
					}
				}
				e.table("CATEGORY\tPATH\tSERVICE\tOWNER\tMODE", rows)
				if r.LastScan != nil {
					fmt.Fprintf(e.out, "last full scan %s (complete=%v, %d entries)\n", ms(r.LastScan.StartedAt), r.LastScan.Complete, r.LastScan.Entries)
				} else {
					fmt.Fprintln(e.out, "no full scan yet")
				}
			})
		}}
	items.Flags().BoolVar(&service, "service", false, "only the items of a service")
	items.Flags().BoolVar(&external, "external", false, "only the items no service covers")
	configGet := &cobra.Command{Use: "get", Short: "extra discovery directories (advanced; default empty)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.DiscoveryConfigResult
			return e.call(api.OpServiceDiscoveryConfigGet, api.Empty{}, &r, func() {
				if len(r.Directories) == 0 {
					fmt.Fprintln(e.out, "(no extra discovery directories)")
					return
				}
				for _, d := range r.Directories {
					fmt.Fprintln(e.out, d)
				}
			})
		}}
	configSet := e.yesFlag(&cobra.Command{Use: "set", Short: "replace extra discovery directories (advanced)", Args: cobra.MinimumNArgs(0),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.DiscoveryConfigResult
			return e.call(api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Directories: a}, &r, func() {
				fmt.Fprintf(e.out, "extra discovery directories: %d\n", len(r.Directories))
				for _, d := range r.Directories {
					fmt.Fprintln(e.out, d)
				}
			})
		}})
	return group("discovery", "service discovery under the managed root", items, group("config", "advanced discovery roots", configGet, configSet))
}

func (e *env) serviceMonitorCmd() *cobra.Command {
	var open bool
	var window int
	findings := &cobra.Command{Use: "findings", Short: "behavior-monitor findings (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorFindingsResult
			return e.call(api.OpServiceMonitorFindings, api.MonitorFindingsParams{Open: open}, &r, func() {
				var rows [][]string
				for _, f := range r.Findings {
					state := "open"
					if f.ResolvedAt != 0 {
						state = "resolved " + ms(f.ResolvedAt)
					}
					decl := ""
					if f.Declared {
						decl = " (declared)"
					}
					rows = append(rows, []string{strconv.FormatInt(f.ID, 10), f.Severity, f.Kind, f.Subject, f.Detail + decl, ms(f.LastSeen), state})
				}
				e.table("ID\tSEV\tKIND\tSUBJECT\tDETAIL\tLAST SEEN\tSTATE", rows)
			})
		}}
	findings.Flags().BoolVar(&open, "open", false, "only open findings")
	scan := &cobra.Command{Use: "scan", Short: "run a full scan now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorScanInfo
			return e.call(api.OpServiceMonitorScan, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "scan complete=%v entries=%d findings=%d\n", r.Complete, r.Entries, r.Findings)
			})
		}}
	check := &cobra.Command{Use: "check NAME", Short: "post-deploy health check (exit 0 pass, 1 warning, 2 fail)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.MonitorCheckResult
			if err := e.call(api.OpServiceMonitorCheck, api.MonitorCheckParams{Name: a[0], WindowSeconds: window}, &r, func() {
				var rows [][]string
				for _, c := range r.Checks {
					rows = append(rows, []string{c.Status, c.Name, c.Detail})
				}
				e.table("STATUS\tCHECK\tDETAIL", rows)
				fmt.Fprintf(e.out, "%s: %s\n", r.Service, r.Status)
			}); err != nil {
				return err
			}
			switch r.Status {
			case "warning":
				return &exitStatus{1, a[0] + ": health check warning"}
			case "fail":
				return &exitStatus{2, a[0] + ": health check fail"}
			}
			return nil
		}}
	check.Flags().IntVar(&window, "window", 0, "stability window in seconds (default 10)")
	observe := &cobra.Command{Use: "observe PATH", Short: "one-shot check of a path or candidate (admin; does not register)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.MonitorObserveResult
			return e.call(api.OpServiceMonitorObserve, api.MonitorObserveParams{Path: a[0]}, &r, func() {
				var rows [][]string
				for _, c := range r.Checks {
					rows = append(rows, []string{c.Status, c.Name, c.Detail})
				}
				e.table("STATUS\tCHECK\tDETAIL", rows)
				fmt.Fprintf(e.out, "observe %s: %s\n", r.Path, r.Status)
			})
		}}
	history := &cobra.Command{Use: "history NAME", Short: "resource history samples for a service", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ServiceMonitorHistoryResult
			return e.call(api.OpServiceMonitorHistory, api.ServiceMonitorHistoryParams{Name: a[0]}, &r, func() {
				var rows [][]string
				for _, p := range r.Points {
					rows = append(rows, []string{ms(p.At), fmt.Sprintf("%.2f", p.CPU), strconv.FormatInt(p.Memory, 10)})
				}
				e.table("AT\tCPU\tMEMORY", rows)
			})
		}}
	return group("monitor", "behavior monitoring and resource history", findings, scan, check, observe, history)
}
