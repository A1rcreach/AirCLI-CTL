package cli

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// setDesired: `service set-desired NAME [flags]`. Only the given flags
// change; the rest is read from the current record first.
func (e *env) setDesired() *cobra.Command {
	var state, policy string
	var enabled bool
	var ports []int
	var deps []string
	c := e.yesFlag(&cobra.Command{Use: "set-desired NAME", Short: "set the desired state reconcile converges to", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			var si api.ServiceInfo
			asJSON := e.json
			e.json = false // the status read is internal; only the write is printed
			err := e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &si, func() {})
			e.json = asJSON
			if err != nil {
				return err
			}
			if si.Desired == nil {
				return fmt.Errorf("service %s has no desired state", a[0])
			}
			d := *si.Desired
			f := cmd.Flags()
			if f.Changed("state") {
				d.State = state
			}
			if f.Changed("enabled") {
				d.Enabled = &enabled
			}
			if f.Changed("port") {
				d.Ports = ports
			}
			if f.Changed("no-ports") {
				d.Ports = []int{}
			}
			if f.Changed("depends-on") {
				d.DependsOn = deps
			}
			if f.Changed("policy") {
				d.Policy = policy
			}
			return e.write(api.OpServiceSetDesired, api.ServiceSetDesiredParams{Name: a[0], Desired: d}, fmt.Sprintf("set desired state of %s?", a[0]))
		}})
	f := c.Flags()
	f.StringVar(&state, "state", "", "running|stopped")
	f.BoolVar(&enabled, "enabled", true, "whether the unit must be enabled (--enabled=false)")
	f.IntSliceVar(&ports, "port", nil, "TCP port the service must listen on (repeatable; replaces the list)")
	f.Bool("no-ports", false, "clear the port list")
	f.StringArrayVar(&deps, "depends-on", nil, "reserved dependency note (repeatable; stored, not enforced)")
	f.StringVar(&policy, "policy", "", "report|apply|auto")
	return c
}

func (e *env) renderPlan(r api.PlanResult) {
	var rows [][]string
	for _, s := range r.Services {
		for _, d := range s.Drift {
			permit := d.Permit
			if d.Blocked != "" {
				permit += " (" + d.Blocked + ")"
			}
			rows = append(rows, []string{s.Name, s.Policy, d.Field, d.Expected, d.Actual, d.Action, d.Risk, permit})
		}
	}
	if len(rows) == 0 {
		fmt.Fprintf(e.out, "no drift in %d service(s)\n", len(r.Services))
	} else {
		e.table("SERVICE\tPOLICY\tFIELD\tEXPECTED\tACTUAL\tACTION\tRISK\tPERMIT", rows)
		fmt.Fprintf(e.out, "%d of %d service(s) drifted; %d item(s) executable by apply\n", r.Drifted, len(r.Services), r.Executable)
	}
	if r.ID != "" {
		fmt.Fprintf(e.out, "plan %s (expires %s); apply with: airctl reconcile apply %s\n", r.ID, time.Unix(r.ExpiresAt, 0).Format(time.RFC3339), r.ID)
	}
}

func (e *env) reconcileCmd() *cobra.Command {
	plan := &cobra.Command{Use: "plan [NAME...]", Short: "compare desired and actual state (an admin's plan can be applied)",
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.PlanResult
			return e.call(api.OpReconcilePlan, api.ReconcilePlanParams{Services: a}, &r, func() { e.renderPlan(r) })
		}}
	apply := e.yesFlag(&cobra.Command{Use: "apply PLAN-ID", Short: "run the plan's permitted corrections if the state is unchanged (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if !e.yes {
				fmt.Fprintf(e.out, "apply plan %s? [y/N] ", a[0])
				line, _ := bufio.NewReader(e.in).ReadString('\n')
				if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
					return usagef("not confirmed (use --yes)")
				}
			}
			var r api.ApplyResult
			return e.call(api.OpReconcileApply, api.ReconcileApplyParams{PlanID: a[0]}, &r, func() {
				for _, c := range r.Applied {
					fmt.Fprintf(e.out, "%s: %s (op %s)\n", c.Service, strings.Join(c.Actions, ","), c.OpID)
				}
				fmt.Fprintln(e.out, r.Message)
			})
		}})
	return group("reconcile", "desired vs actual state", plan, apply)
}

func desiredString(d *api.DesiredState) string {
	if d == nil {
		return ""
	}
	s := d.State
	if d.Enabled != nil {
		s += ",enabled=" + strconv.FormatBool(*d.Enabled)
	}
	for _, p := range d.Ports {
		s += ",port=" + strconv.Itoa(p)
	}
	if len(d.DependsOn) > 0 {
		s += ",depends_on=" + strings.Join(d.DependsOn, "+")
	}
	return strings.TrimPrefix(s+",policy="+d.Policy, ",")
}
