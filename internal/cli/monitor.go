package cli

import (
	"fmt"
	"strconv"
	"strings"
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
	var category, root string
	items := &cobra.Command{Use: "items", Short: "what lives in the service roots and how each entry is attributed (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorItemsResult
			return e.call(api.OpServiceDiscoveryItems, api.MonitorItemsParams{Category: category, Root: root}, &r, func() {
				var rows [][]string
				for _, it := range r.Items {
					p := it.Path
					if it.Truncated {
						p += " (truncated)"
					}
					rows = append(rows, []string{it.Root, it.Category, it.Rule, p, strings.Join(it.Services, ","), fmt.Sprintf("%d:%d", it.UID, it.GID), fmt.Sprintf("%04o", it.Mode)})
				}
				e.table("cli.table.monitor.item", rows)
				if r.LastScan != nil {
					e.say("cli.status.monitor.scan", map[string]string{"at": ms(r.LastScan.StartedAt), "complete": strconv.FormatBool(r.LastScan.Complete), "n": strconv.Itoa(r.LastScan.Entries)})
				} else {
					e.say("cli.status.monitor.none", nil)
				}
			})
		}}
	items.Flags().StringVar(&category, "category", "", "only one category: service|explained|unregistered|group|ignored")
	items.Flags().StringVar(&root, "root", "", "only one service root")
	return group("discovery", "service roots, directory attribution and Docker discovery", append([]*cobra.Command{items, e.discoveryConfigCmd()}, e.discoveryDockerCmds()...)...)
}

// rootsTable prints service roots, the default one and the builtin ones
// marked (FLAGS: the two independent marks of a root).
func (e *env) rootsTable(rs []api.ServiceRoot) {
	var rows [][]string
	for _, r := range rs {
		var flags []string
		if r.Default {
			flags = append(flags, "default")
		}
		if r.Builtin {
			flags = append(flags, "builtin")
		}
		rows = append(rows, []string{r.Name, r.Path, r.Pattern, r.Mode, strconv.FormatBool(r.MonitorDefault), strings.Join(r.Ignore, ","), strings.Join(flags, ",")})
	}
	e.table("cli.table.monitor.root", rows)
}

// discoveryConfigCmd reads and changes the service roots
// (service.discovery.config.get/set: set replaces the whole list; the
// command adds or replaces one root, or removes one, on the current list).
func (e *env) discoveryConfigCmd() *cobra.Command {
	get := &cobra.Command{Use: "get", Short: "list the service roots (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.DiscoveryConfigResult
			return e.call(api.OpServiceDiscoveryConfigGet, api.Empty{}, &r, func() { e.rootsTable(r.Roots) })
		}}
	var nr api.ServiceRoot
	var add, remove, makeDefault string
	var ignore []string
	var noMonitor, asDefault bool
	set := e.yesFlag(&cobra.Command{Use: "set", Short: "add, replace (--add) or remove (--remove) a service root, or make one the default (--default) (admin)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			modes := 0
			for _, v := range []string{add, remove, makeDefault} {
				if v != "" {
					modes++
				}
			}
			if modes != 1 {
				return usagek("cli.usage.root_one", nil)
			}
			if asDefault && add == "" {
				return usagek("cli.usage.as_default", nil)
			}
			var cur api.DiscoveryConfigResult
			if err := e.call(api.OpServiceDiscoveryConfigGet, api.Empty{}, &cur, nil); err != nil {
				return err
			}
			roots := []api.ServiceRoot{}
			wasDefault := false
			for _, r := range cur.Roots {
				if r.Name != add && r.Name != remove {
					roots = append(roots, r)
				} else {
					wasDefault = r.Default
				}
			}
			if remove != "" && len(roots) == len(cur.Roots) {
				return usagek("cli.usage.no_root", map[string]string{"name": remove})
			}
			if add != "" {
				nr.Name, nr.MonitorDefault, nr.Default = add, !noMonitor, wasDefault || asDefault
				if cmd.Flags().Changed("ignore") {
					nr.Ignore = ignore
				}
				roots = append(roots, nr)
				if asDefault {
					makeDefault = add
				}
			}
			if makeDefault != "" {
				found := false
				for i := range roots {
					roots[i].Default = roots[i].Name == makeDefault
					found = found || roots[i].Default
				}
				if !found {
					return usagek("cli.usage.no_root", map[string]string{"name": makeDefault})
				}
			}
			var r api.DiscoveryConfigResult
			return e.call(api.OpServiceDiscoveryConfigSet, api.DiscoveryConfigParams{Roots: roots}, &r, func() { e.rootsTable(r.Roots) })
		}})
	f := set.Flags()
	f.StringVar(&add, "add", "", "add or replace the root of this name")
	f.StringVar(&remove, "remove", "", "remove the root of this name (refused while a service lives in it)")
	f.StringVar(&makeDefault, "default", "", "make the managed root of this name the default (where a service naming no root lives)")
	f.BoolVar(&asDefault, "as-default", false, "--add: make the root the default")
	f.StringVar(&nr.Path, "path", "", "--add: directory (a managed root lies below the install root, default <root>/NAME; a watch root anywhere outside .airctl)")
	f.StringVar(&nr.Pattern, "pattern", "{service}", "--add: {service}|{group}/{service}|{group}/{group}/{service}")
	f.StringVar(&nr.Mode, "mode", "managed", "--add: managed (services are created in it)|watch (only scanned)")
	f.BoolVar(&noMonitor, "no-monitor", false, "--add: services in it are not monitored unless their contract says so")
	f.StringSliceVar(&ignore, "ignore", nil, "--add: entry names (globs) the scan skips (default: the builtin list)")
	return group("config", "service roots (one is the default; builtin ones cannot be removed)", get, set)
}

// discoveryDockerCmds are Docker discovery's commands.
func (e *env) discoveryDockerCmds() []*cobra.Command {
	pending := &cobra.Command{Use: "pending", Short: "what Docker discovery sees and does with each object (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.DiscoveryPendingResult
			return e.call(api.OpServiceDiscoveryPending, api.Empty{}, &r, func() {
				var rows [][]string
				for _, it := range r.Items {
					why := it.Reason
					if it.StableAt != 0 {
						why = strings.TrimSpace(why + " stable at " + time.Unix(it.StableAt, 0).Format(time.DateTime))
					}
					rows = append(rows, []string{it.Key, it.Outcome, it.Rule, it.Service, it.Status, why})
				}
				e.table("cli.table.discovery", rows)
				e.say("cli.status.discovery.mode", map[string]string{"mode": r.Mode, "listed": strconv.FormatBool(r.Ready)})
			})
		}}
	var undo bool
	ignore := e.yesFlag(&cobra.Command{Use: "ignore OBJECT", Short: "keep Docker discovery off an object (compose/<project> or container/<name>; admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			key := "cli.confirm.discovery.ignore"
			if undo {
				key = "cli.confirm.discovery.unignore"
			}
			if err := e.confirm(key, map[string]string{"object": a[0]}); err != nil {
				return err
			}
			var r api.DiscoveryIgnoreResult
			return e.call(api.OpServiceDiscoveryIgnore, api.DiscoveryIgnoreParams{Key: a[0], Unignore: undo}, &r, func() {
				e.say("cli.status.discovery.ignored", map[string]string{"n": strconv.Itoa(len(r.Ignored))})
				for _, k := range r.Ignored {
					fmt.Fprintln(e.out, k)
				}
			})
		}})
	ignore.Flags().BoolVar(&undo, "undo", false, "let discovery back on the object")
	run := e.yesFlag(&cobra.Command{Use: "run", Short: "run a Docker discovery pass now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.discovery.run", nil); err != nil {
				return err
			}
			var r api.DiscoveryRunResult
			return e.call(api.OpServiceDiscoveryRun, api.Empty{}, &r, func() {
				e.say("cli.status.discovery.run", map[string]string{"mode": r.Mode, "listed": strconv.FormatBool(r.Ready), "registered": strconv.Itoa(len(r.Registered)), "refreshed": strconv.Itoa(len(r.Refreshed)), "removed": strconv.Itoa(len(r.Removed)), "pending": strconv.Itoa(r.Pending), "skipped": strconv.Itoa(r.Skipped)})
				for _, x := range r.Errors {
					e.say("cli.status.discovery.error", map[string]string{"detail": x})
				}
			})
		}})
	return []*cobra.Command{pending, ignore, run}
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
				e.table("cli.table.finding", rows)
			})
		}}
	findings.Flags().BoolVar(&open, "open", false, "only open findings")
	var sp api.MonitorScanParams
	scan := &cobra.Command{Use: "scan", Short: "scan now (admin; default the managed roots)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorScanInfo
			return e.call(api.OpServiceMonitorScan, sp, &r, func() {
				e.say("cli.status.monitor.pass", map[string]string{"mode": r.Mode, "complete": strconv.FormatBool(r.Complete), "entries": strconv.Itoa(r.Entries), "findings": strconv.Itoa(r.Findings)})
			})
		}}
	scan.Flags().BoolVar(&sp.All, "all", false, "every root and runtime (a full scan: the only one whose absences resolve findings)")
	scan.Flags().StringArrayVar(&sp.Roots, "root", nil, "a service root to scan (repeatable; any mode)")
	scan.Flags().StringArrayVar(&sp.Runtimes, "runtime", nil, "a runtime whose objects are listed (repeatable; default all)")
	scan.Flags().StringVar(&sp.Path, "path", "", "keep the scan on one absolute directory's line")
	check := &cobra.Command{Use: "check NAME", Short: "post-deploy health check (exit 0 pass, 1 warning, 2 fail)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.MonitorCheckResult
			if err := e.call(api.OpServiceMonitorCheck, api.MonitorCheckParams{Name: a[0], WindowSeconds: window}, &r, func() {
				var rows [][]string
				for _, c := range r.Checks {
					rows = append(rows, []string{c.Status, c.Name, c.Detail})
				}
				e.table("cli.table.check", rows)
				e.say("cli.status.monitor.check", map[string]string{"service": r.Service, "status": r.Status})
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
				e.table("cli.table.check", rows)
				e.say("cli.status.monitor.observe", map[string]string{"path": r.Path, "status": r.Status})
			})
		}}
	var qp api.MonitorQueryParams
	var last time.Duration
	query := &cobra.Command{Use: "query NAME", Short: "a service's collected time series (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			qp.Name = a[0]
			qp.LastSeconds = int(last / time.Second)
			var r api.MonitorQueryResult
			return e.call(api.OpServiceMonitorQuery, qp, &r, func() {
				var rows [][]string
				for _, s := range r.Series {
					for _, p := range s.Points {
						rows = append(rows, []string{s.Metric, ms(p.At), strconv.FormatFloat(p.Measure, 'g', 6, 64), s.Unit})
					}
				}
				e.table("cli.table.metric.sample", rows)
			})
		}}
	query.Flags().StringArrayVar(&qp.Metrics, "metric", nil, "a metric (repeatable; default those the service collects; see monitor catalog)")
	query.Flags().DurationVar(&last, "last", 0, "how far back (default 1h)")
	query.Flags().IntVar(&qp.StepSeconds, "step", 0, "fold points into steps of this many seconds (default every point)")
	query.Flags().StringVar(&qp.Agg, "agg", "", "fold of a step: avg (default), max, min, last or rate")
	catalog := &cobra.Command{Use: "catalog", Short: "the metrics, folds and limits a service's collection may use (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorCatalogResult
			return e.call(api.OpServiceMonitorCatalog, api.Empty{}, &r, func() {
				var rows [][]string
				for _, m := range r.Metrics {
					kind := "gauge"
					if m.Counter {
						kind = "counter"
					}
					rows = append(rows, []string{m.Name, m.Unit, m.Source, kind})
				}
				e.table("cli.table.metric", rows)
				l := r.Limits
				e.say("cli.status.metrics.defaults", map[string]string{"metrics": strings.Join(r.DefaultMetrics, ","), "interval": strconv.Itoa(l.DefaultIntervalSeconds), "min": strconv.Itoa(l.MinIntervalSeconds), "max": strconv.Itoa(l.MaxIntervalSeconds), "retention": strconv.Itoa(l.DefaultRetentionDays), "max_retention": strconv.Itoa(l.MaxRetentionDays), "aggs": strings.Join(r.Aggs, ",")})
			})
		}}
	alerts := &cobra.Command{Use: "alerts", Short: "alert rules firing now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.MonitorAlertsResult
			return e.call(api.OpServiceMonitorAlerts, api.Empty{}, &r, func() {
				var rows [][]string
				for _, x := range r.Alerts {
					rows = append(rows, []string{x.Service, x.Rule.Metric + " " + x.Rule.Op + " " + strconv.FormatFloat(x.Rule.Threshold, 'g', -1, 64),
						strconv.Itoa(x.Rule.ForSeconds), strconv.FormatFloat(x.Measure, 'g', 6, 64), ms(x.Since)})
				}
				e.table("cli.table.alert", rows)
			})
		}}
	return group("monitor", "behavior monitoring, time series and alerts", findings, scan, check, observe, query, catalog, alerts)
}
