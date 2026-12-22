package secret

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

// change is the pending business change of one request: the secret
// record to put (compare-and-swap on Expect; Expect 0 inserts) or delete,
// the versions to put, and the event to publish once it is committed. It
// never holds a value.
type change struct {
	Put      *port.SecretMeta     `json:"put,omitempty"`
	Expect   int64                `json:"expect"`
	Delete   string               `json:"delete,omitempty"`
	Versions []port.SecretVersion `json:"versions,omitempty"`
	// Redeliver are the bound services the rotation queues a re-delivery
	// for (port.Redelivery), in the same transaction.
	Redeliver []string `json:"redeliver,omitempty"`
	At        int64    `json:"at,omitempty"`
	Event     string   `json:"event"`
	Subject   string   `json:"subject"`
	Data      string   `json:"data"`
}

// Finish commits a pending change after its plan committed, and deletes
// the pending record in the same transaction (control/app/machine). A
// change already finished is not applied again.
func (m *Module) Finish(ctx context.Context, requestID string, data []byte) error {
	var ch change
	if err := jsonstrict.Decode(data, &ch); err != nil {
		return err
	}
	applied := false
	err := m.Store.Write(ctx, func(tx Repo) error {
		if _, err := tx.GetPending(requestID); errors.Is(err, fault.NotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if ch.Put != nil {
			if err := tx.PutSecret(*ch.Put, ch.Expect); err != nil {
				return err
			}
		}
		for _, v := range ch.Versions {
			if err := tx.PutVersion(v); err != nil {
				return err
			}
		}
		for _, s := range ch.Redeliver {
			if err := tx.PutRedelivery(port.Redelivery{Secret: ch.Subject, Service: s, Version: ch.Put.Current, CreatedAt: ch.At}); err != nil {
				return err
			}
		}
		if ch.Delete != "" {
			if err := tx.DeleteSecret(ch.Delete, ch.Expect); err != nil {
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
func (m *Module) commit(c *module.Call, ch change, name string, steps ...api.Step) (api.PlanStatus, error) {
	data, err := json.Marshal(ch)
	if err != nil {
		return api.PlanStatus{}, err
	}
	return m.Planner.Change(c, m, Kind, data, name, 0, steps...)
}

// seal is the secret.version.seal step of a value; the caller clears
// value (and the payload is cleared when the request ends).
func seal(name string, v int, value []byte) api.Step {
	p, _ := json.Marshal(api.SecretSeal{Version: v, Value: value})
	return api.Step{Intent: api.IntentSecretSeal, Target: name, Payload: p}
}

func remove(name string, v int) api.Step {
	p, _ := json.Marshal(api.SecretRemove{Version: v})
	return api.Step{Intent: api.IntentSecretRemove, Target: name, Payload: p}
}
