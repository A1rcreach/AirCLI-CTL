package account

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// change is the pending business change of one request: the records to
// put or delete, and the event to publish once it is committed.
type change struct {
	Put         *port.HostAccount `json:"put,omitempty"`
	Delete      string            `json:"delete,omitempty"`
	AddGroup    string            `json:"add_group,omitempty"`
	RemoveGroup string            `json:"remove_group,omitempty"`
	Event       string            `json:"event"`
	Subject     string            `json:"subject"`
	Data        string            `json:"data"`
}

// Finish commits a pending change after its plan committed, and deletes
// the pending record in the same transaction (control/app/machine). A
// deleted user's sign-in bindings are dropped first (idempotent, so a
// Finish repeated after a crash does it again harmlessly). A change
// already finished is not applied again. A deleted user's key records
// are deleted with its account record.
func (m *Module) Finish(ctx context.Context, requestID string, data []byte) error {
	var ch change
	if err := jsonstrict.Decode(data, &ch); err != nil {
		return err
	}
	if ch.Delete != "" {
		if err := m.Unbind.HostUserDeleted(ctx, ch.Delete); err != nil {
			return err
		}
	}
	applied := false
	err := m.Store.Write(ctx, func(tx Repo) error {
		if _, err := tx.GetPending(requestID); errors.Is(err, fault.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if ch.AddGroup != "" {
			if err := tx.AddHostGroup(ch.AddGroup, m.Env.Now().Unix()); err != nil {
				return err
			}
		}
		if ch.Put != nil {
			if err := tx.PutHostAccount(*ch.Put); err != nil {
				return err
			}
		}
		if ch.Delete != "" {
			if err := tx.DeleteHostAccount(ch.Delete); err != nil {
				return err
			}
			if err := tx.DeleteKeys(ch.Delete); err != nil {
				return err
			}
		}
		if ch.RemoveGroup != "" {
			if err := tx.RemoveHostGroup(ch.RemoveGroup); err != nil {
				return err
			}
		}
		applied = true
		return tx.DeletePending(requestID)
	})
	if err == nil && applied && ch.Event != "" {
		m.Events.Publish(ctx, ch.Event, ch.Subject, ch.Data)
	}
	return err
}

// commit sends the request's plan and commits ch once it is committed.
func (m *Module) commit(c *module.Call, ch change, subject string, steps ...api.Step) (api.PlanStatus, error) {
	data, err := json.Marshal(ch)
	if err != nil {
		return api.PlanStatus{}, err
	}
	return m.Planner.Change(c, m, Kind, data, subject, c.Grant.Resource.Revision, steps...)
}

func step(intent api.Intent, target string, payload any) api.Step {
	s := api.Step{Intent: intent, Target: target}
	if payload != nil {
		s.Payload, _ = json.Marshal(payload)
	}
	return s
}

func result(st api.PlanStatus, text api.Text) api.OpResult {
	return api.OpResult{OpID: st.OpID, Text: text}
}
