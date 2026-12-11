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

func (e *env) renderStatus(r api.ReconcileStatusResult) {
	var rows [][]string
	for _, s := range r.Services {
		since := time.Unix(s.Since, 0).Format(time.RFC3339)
		if len(s.Drift) == 0 {
			rows = append(rows, []string{s.Name, "-", "in sync", "", since})
		}
		for _, d := range s.Drift {
			rows = append(rows, []string{s.Name, d.Field, d.Actual, d.Expected, since})
		}
	}
	if len(rows) == 0 {
		fmt.Fprintln(e.out, "no reconciled services")
		return
	}
	e.table("SERVICE\tFIELD\tACTUAL\tEXPECTED\tSINCE", rows)
	fmt.Fprintf(e.out, "%d of %d service(s) drifted\n", r.Drifted, len(r.Services))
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
				fmt.Fprintf(e.out, "apply plan %s? %s ", a[0], e.cat.T("cli.confirm.suffix", nil))
				line, _ := bufio.NewReader(e.in).ReadString('\n')
				if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
					return usagef("%s", e.cat.T("cli.confirm.refused", nil))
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
	status := &cobra.Command{Use: "status [NAME...]", Short: "drift found by the convergence loop's last pass (no new observation)",
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ReconcileStatusResult
			return e.call(api.OpReconcileStatus, api.ReconcilePlanParams{Services: a}, &r, func() { e.renderStatus(r) })
		}}
	return group("reconcile", "desired vs actual state", plan, apply, status)
}

func desiredString(d *api.DesiredState) string {
	if d == nil {
		return ""
	}
	s := d.State
	if d.Enabled != nil {
		s += ",enabled=" + strconv.FormatBool(*d.Enabled)
	}
	return strings.TrimPrefix(s+",policy="+d.Policy, ",")
}
