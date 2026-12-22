package cli

import (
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
			if d.Blocked.Key != "" {
				permit += " (" + e.text(d.Blocked) + ")"
			}
			rows = append(rows, []string{s.Name, s.Policy, d.Field, d.Expected, d.Actual, d.Action, d.Risk, permit})
		}
	}
	if len(rows) == 0 {
		e.say("cli.status.plan.none", map[string]string{"n": strconv.Itoa(len(r.Services))})
	} else {
		e.table("cli.table.plan", rows)
		e.say("cli.status.plan.drift", map[string]string{"drifted": strconv.Itoa(r.Drifted), "total": strconv.Itoa(len(r.Services)), "n": strconv.Itoa(r.Executable)})
	}
	if r.ID != "" {
		e.say("cli.status.plan.id", map[string]string{"id": r.ID, "expires": time.Unix(r.ExpiresAt, 0).Format(time.RFC3339)})
	}
}

func (e *env) renderStatus(r api.ReconcileStatusResult) {
	var rows [][]string
	for _, s := range r.Services {
		since := time.Unix(s.Since, 0).Format(time.RFC3339)
		if len(s.Drift) == 0 {
			rows = append(rows, []string{s.Name, "-", e.cat.T("cli.status.plan.sync", nil), "", since})
		}
		for _, d := range s.Drift {
			rows = append(rows, []string{s.Name, d.Field, d.Actual, d.Expected, since})
		}
	}
	if len(rows) == 0 {
		e.say("cli.status.plan.empty", nil)
		return
	}
	e.table("cli.table.drift", rows)
	e.say("cli.status.plan.count", map[string]string{"drifted": strconv.Itoa(r.Drifted), "total": strconv.Itoa(len(r.Services))})
}

func (e *env) reconcileCmd() *cobra.Command {
	plan := &cobra.Command{Use: "plan [NAME...]", Short: "compare desired and actual state (an admin's plan can be applied)",
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.PlanResult
			return e.call(api.OpReconcilePlan, api.ReconcilePlanParams{Services: a}, &r, func() { e.renderPlan(r) })
		}}
	apply := e.yesFlag(&cobra.Command{Use: "apply PLAN-ID", Short: "run the plan's permitted corrections if the state is unchanged (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.reconcile.apply", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.ApplyResult
			return e.call(api.OpReconcileApply, api.ReconcileApplyParams{PlanID: a[0]}, &r, func() {
				for _, c := range r.Applied {
					e.say("cli.status.plan.applied", map[string]string{"service": c.Service, "actions": strings.Join(c.Actions, ","), "op": c.OpID})
				}
				fmt.Fprintln(e.out, e.text(r.Text))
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
