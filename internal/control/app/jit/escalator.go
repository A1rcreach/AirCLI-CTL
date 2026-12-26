package jit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// PlanLink is the narrow host-agent plan interface consumed by PlanEscalator
// (satisfied by machine.Link without introducing an L4.1-to-L4.1 import).
type PlanLink interface {
	Apply(ctx context.Context, p api.Plan) (api.PlanStatus, error)
}

// PlanEscalator applies and revokes temporary sudoers drop-ins via plan.apply
// (IntentHostSudoersPut) on the host agent. Remote node escalation requires an
// explicit node-local check so it never silently modifies the wrong machine.
type PlanEscalator struct {
	Link    PlanLink
	Clock   clock.Clock
	IDs     ids.IDs
	IsLocal func(nodeID string) bool
}

func (e *PlanEscalator) checkTarget(nodeID string) error {
	if e == nil || e.Link == nil {
		return fault.User(fault.Unsupported, "err.detail.unsupported", nil, "host plan link unavailable for JIT escalation")
	}
	if nodeID != "" && e.IsLocal != nil && !e.IsLocal(nodeID) {
		return fault.User(fault.Unsupported, "err.detail.unsupported", nil, "JIT escalation on remote node %s is not enabled", nodeID)
	}
	return nil
}

func (e *PlanEscalator) applySudoers(ctx context.Context, action, nodeID, hostUser string, present bool, expiresAt int64) error {
	if err := e.checkTarget(nodeID); err != nil {
		return err
	}
	payload, err := json.Marshal(api.HostSudoers{Present: present, Slot: "jit", ExpiresAt: expiresAt})
	if err != nil {
		return err
	}
	id := ""
	if e.IDs != nil {
		id = e.IDs.New()
	} else if e.Clock != nil {
		id = fmt.Sprintf("%d", e.Clock.Now().UnixNano())
	}
	plan := api.Plan{
		RequestID: "jit-" + action + "-" + id,
		Key:       fmt.Sprintf("jit:%s:%s:%s", action, hostUser, id),
		Subject:   hostUser,
		Target:    hostUser,
		Steps: []api.Step{{
			Intent:  api.IntentHostSudoersPut,
			Target:  hostUser,
			Payload: payload,
		}},
	}
	st, err := e.Link.Apply(ctx, plan)
	if err != nil {
		return err
	}
	if st.State != "committed" {
		return fault.User(fault.CommandFailed, "err.detail.host.plan_s_ended_in_s", map[string]string{"state": st.State}, "JIT sudoers plan %s ended in %s", plan.Key, st.State)
	}
	return nil
}

// GrantSudo writes the managed sudoers drop-in for hostUser via plan.apply with
// an explicit expiry deadline embedded in the drop-in metadata.
func (e *PlanEscalator) GrantSudo(ctx context.Context, nodeID, hostUser string, expiresAt time.Time) error {
	if expiresAt.IsZero() || expiresAt.Unix() <= 0 {
		return fault.User(fault.Invalid, "err.detail.access.jit_ttl_between_seconds", nil, "jit grant requires explicit expires_at")
	}
	return e.applySudoers(ctx, "grant", nodeID, hostUser, true, expiresAt.Unix())
}

// RevokeSudo removes the managed sudoers drop-in for hostUser via plan.apply.
func (e *PlanEscalator) RevokeSudo(ctx context.Context, nodeID, hostUser string) error {
	return e.applySudoers(ctx, "revoke", nodeID, hostUser, false, 0)
}
