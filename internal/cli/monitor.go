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

func (e *env) monitorCmd() *cobra.Command {
	var registered, unregistered, open bool
	var window int
	items := &cobra.Command{Use: "items", Short: "what lives under the root, registered and unregistered (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cat := ""
			switch {
			case registered && unregistered:
				return usagef("--registered and --unregistered exclude each other")
			case registered:
				cat = "registered"
			case unregistered:
				cat = "unregistered"
			}
			var r api.MonitorItemsResult
			return e.call(api.OpMonitorItems, api.MonitorItemsParams{Category: cat}, &r, func() {
				var rows [][]string
				for _, col := range [][]api.MonitorItem{r.Registered, r.Unregistered, r.System} {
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
	items.Flags().BoolVar(&registered, "registered", false, "only registered items")
	items.Flags().BoolVar(&unregistered, "unregistered", false, "only unregistered items")
	findings := &cobra.Command{Use: "findings", Short: "what the monitor reported (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorFindingsResult
			return e.call(api.OpMonitorFindings, api.MonitorFindingsParams{Open: open}, &r, func() {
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
			return e.call(api.OpMonitorScan, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "scan complete=%v entries=%d findings=%d new=%d\n", r.Complete, r.Entries, r.Findings, r.New)
			})
		}}
	check := &cobra.Command{Use: "check NAME", Short: "post-deploy health check (exit 0 pass, 1 warn, 2 fail)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.MonitorCheckResult
			if err := e.call(api.OpMonitorCheck, api.MonitorCheckParams{Name: a[0], WindowSeconds: window}, &r, func() {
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
			case "warn":
				return &exitStatus{1, a[0] + ": health check warn"}
			case "fail":
				return &exitStatus{2, a[0] + ": health check fail"}
			}
			return nil
		}}
	check.Flags().IntVar(&window, "window", 0, "stability window in seconds (default 10)")
	return group("monitor", "watch the managed root (report only)", items, findings, scan, check)
}
