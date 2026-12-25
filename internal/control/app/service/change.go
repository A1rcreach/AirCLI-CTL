package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// change is the pending business change of one request: the record to
// put (compare-and-swap on Expect; Expect 0 inserts) or the service to
// delete, and the event to publish once it is committed.
type change struct {
	Record *svc.Record `json:"record,omitempty"`
	Expect int64       `json:"expect"`
	Delete string      `json:"delete,omitempty"`
	// Redelivered is the queued re-delivery the change completes: it is
	// deleted in the same transaction as the record is put.
	Redelivered *port.Redelivery `json:"redelivered,omitempty"`
	// Bind names the service whose record takes the identity of the
	// object its daemon registration names once the plan committed (an
	// extension that replaced the container).
	Bind string `json:"bind,omitempty"`
	// ConfigVersion is the immutable sanitized configuration version the change
	// records once its plan committed (compose or systemd_unit), numbered then.
	ConfigVersion        *port.ConfigVersion `json:"config_version,omitempty"`
	ExpectConfigRevision *int                `json:"expect_config_revision,omitempty"`
	ExpectConfigSHA256   string              `json:"expect_config_sha256,omitempty"`
	Event                string              `json:"event"`
	Subject              string              `json:"subject"`
	Data                 string              `json:"data"`
}

// Finish commits a pending change after its plan committed, and deletes
// the pending record in the same transaction (control/app/machine). A
// change already finished is not applied again.
func (m *Module) Finish(ctx context.Context, requestID string, _ []byte) error {
	var ch change
	applied := false
	bound, err := m.bound(ctx, requestID)
	if err != nil {
		return err
	}
	err = m.Store.Write(ctx, func(tx Repo) error {
		p, err := tx.GetPending(requestID)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := jsonstrict.Decode(p.Data, &ch); err != nil {
			return err
		}
		switch {
		case ch.Delete != "":
			err = tx.DeleteService(ch.Delete, ch.Expect)
		case ch.Record != nil:
			if bound != nil && ch.Record.Spec.Runtime.Docker != nil {
				ch.Record.Spec.Runtime.Docker.ID = *bound
			}
			err = tx.PutService(*ch.Record, ch.Expect)
		case bound != nil:
			var rec svc.Record
			if rec, err = tx.GetService(ch.Bind); err == nil && rec.Spec.Runtime.Docker != nil {
				rec.Spec.Runtime.Docker.ID = *bound
				rec.UpdatedAt = m.Env.Clock.Now().Unix()
				err = tx.PutService(rec, rec.Revision)
			}
		}
		if err != nil {
			return err
		}
		if v := ch.ConfigVersion; v != nil {
			if ch.ExpectConfigRevision != nil || ch.ExpectConfigSHA256 != "" {
				cur, _, err := tx.LatestConfigVersion(v.Domain, v.Target, v.Path)
				if err != nil {
					return err
				}
				expRev := -1
				if ch.ExpectConfigRevision != nil {
					expRev = *ch.ExpectConfigRevision
				}
				if mismatch := cfgver.CheckLock(cur.Revision, cur.SHA256, expRev, ch.ExpectConfigSHA256); mismatch != nil {
					return fmt.Errorf("%w: %v", fault.Conflict, mismatch)
				}
			}
			if _, err := tx.AddConfigVersion(*v); err != nil {
				return err
			}
		}
		if r := ch.Redelivered; r != nil {
			if err := tx.DeleteRedelivery(*r); err != nil {
				return err
			}
		}
		applied = true
		return tx.DeletePending(requestID)
	})
	if err == nil && applied && ch.Event != "" {
		m.publish(ctx, ch.Event, ch.Subject, ch.Data)
	}
	return err
}

// bound is the container ID the host agent's registration of a pending
// change's Bind service names (nil: no Bind, or no pending change).
func (m *Module) bound(ctx context.Context, requestID string) (*string, error) {
	var ch change
	err := m.Store.Read(ctx, func(tx Repo) error {
		p, err := tx.GetPending(requestID)
		if err != nil {
			return err
		}
		return jsonstrict.Decode(p.Data, &ch)
	})
	if errors.Is(err, fault.NotFound) || err == nil && ch.Bind == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st, err := m.Machine.ServiceState(ctx, api.StateServiceParams{Names: []string{ch.Bind}})
	if err != nil {
		return nil, err
	}
	for _, o := range st.Services {
		if o.Name == ch.Bind && o.Ref.Docker != nil {
			return &o.Ref.Docker.ID, nil
		}
	}
	return nil, fault.User(fault.NotFound, "err.detail.service.host_agent_registration_service", map[string]string{"service": fmt.Sprint(ch.Bind)}, "the host agent has no registration of service %s", ch.Bind)
}

// event is what a committed change publishes.
type event struct{ kind, subject, data string }

// commit sends the request's plan and commits ch once it is committed;
// ev is published then.
func (m *Module) commit(c *module.Call, ch change, ev event, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error) {
	ch.Event, ch.Subject, ch.Data = ev.kind, ev.subject, ev.data
	data, err := json.Marshal(ch)
	if err != nil {
		return api.PlanStatus{}, err
	}
	return m.Planner.Change(c, m, Kind, data, subject, revision, steps...)
}

// put commits rec (stored at revision expect) through steps; the host agent's
// registration of the service follows the record in the same plan.
func (m *Module) put(c *module.Call, rec svc.Record, expect int64, ev event, before, after []api.Step) (api.PlanStatus, error) {
	return m.putDone(c, rec, expect, nil, ev, before, after)
}

// putDone is put that also completes the queued re-delivery done.
func (m *Module) putDone(c *module.Call, rec svc.Record, expect int64, done *port.Redelivery, ev event, before, after []api.Step) (api.PlanStatus, error) {
	return m.putWithVersion(c, rec, expect, done, nil, nil, "", ev, before, after)
}

// putWithVersion commits rec, optional redelivery completion, and optional
// immutable ConfigVersion atomically in Finish.
func (m *Module) putWithVersion(c *module.Call, rec svc.Record, expect int64, done *port.Redelivery, cv *port.ConfigVersion, expectCfgRev *int, expectCfgSHA string, ev event, before, after []api.Step) (api.PlanStatus, error) {
	if err := rec.Monitor.Check(); err != nil {
		return api.PlanStatus{}, err
	}
	rec.Revision = expect + 1
	rec.UpdatedAt = m.Env.Clock.Now().Unix()
	if expect == 0 {
		rec.ID, rec.CreatedAt = m.Env.IDs.Token(), rec.UpdatedAt
	}
	reg, err := m.registerStep(c.Ctx, rec)
	if err != nil {
		return api.PlanStatus{}, err
	}
	stored := rec
	stored.Revision = expect // PutService sets expect+1
	steps := append(append(append([]api.Step{}, before...), reg), after...)
	ch := change{
		Record:               &stored,
		Expect:               expect,
		Redelivered:          done,
		ConfigVersion:        cv,
		ExpectConfigRevision: expectCfgRev,
		ExpectConfigSHA256:   expectCfgSHA,
	}
	if managedContainer(rec) {
		ch.Bind = rec.Name()
	}
	return m.commit(c, ch, ev, rec.Name(), rec.Revision, steps...)
}

// keep runs steps that change nothing in the record (it is re-registered
// at its revision, so the host agent's registry stays in step).
func (m *Module) keep(c *module.Call, rec svc.Record, ev event, steps ...api.Step) (api.PlanStatus, error) {
	reg, err := m.registerStep(c.Ctx, rec)
	if err != nil {
		return api.PlanStatus{}, err
	}
	return m.commit(c, change{}, ev, rec.Name(), rec.Revision, append([]api.Step{reg}, steps...)...)
}

func step(intent api.Intent, target, expect string, payload any) (api.Step, error) {
	s := api.Step{Intent: intent, Target: target, Expect: expect}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return s, err
		}
		s.Payload = b
	}
	return s, nil
}

// wireRef is the runtime object of a spec on the wire.
func wireRef(s svc.Spec) api.RuntimeRef {
	r := api.RuntimeRef{Kind: string(s.Runtime.Kind)}
	if s.Runtime.Systemd != nil {
		r.Systemd = &api.SystemdRef{Unit: s.Runtime.Systemd.Unit.Name}
	}
	if d := s.Runtime.Docker; d != nil {
		r.Docker = &api.DockerRef{Name: d.Container, ID: d.ID, Project: d.Project}
	}
	if k := s.Runtime.Kube; k != nil {
		r.Kube = &api.KubeRef{Namespace: k.Namespace, Kind: k.Kind, Name: k.Name, UID: k.UID, Replicas: k.Replicas}
	}
	return r
}

// registerStep renders the machine facts of rec (service.register):
// where its roots place its directory, and what its runtime's traits
// say a registration carries (the program the artifact runs, the
// subdirectories the host agent ensures).
func (m *Module) registerStep(ctx context.Context, rec svc.Record) (api.Step, error) {
	h, err := m.layout(ctx)
	if err != nil {
		return api.Step{}, err
	}
	s := rec.Spec
	t, ok := svc.Traits(s.Runtime.Kind)
	if !ok {
		return api.Step{}, fault.User(fault.Invalid, "err.detail.service.unknown_runtime", map[string]string{"service": fmt.Sprint(s.Name), "runtime": fmt.Sprint(s.Runtime.Kind)}, "service %s: unknown runtime %q", s.Name, s.Runtime.Kind)
	}
	dir, err := h.Roots.Dir(s)
	if err != nil {
		return api.Step{}, err
	}
	reg := api.ServiceRegistration{Home: s.Home, Group: s.Group, Dir: dir, Origin: string(rec.Origin), Ref: wireRef(s), Installed: rec.Installed,
		Revision: rec.Revision, RunUser: s.RunAs().User, RunGroup: s.RunAs().Group,
		Program: t.Program(s, rec.Origin, dir), Dirs: t.RegistrationDirs(s, rec.Origin),
		Monitor: api.MonitorTargets{Enabled: rec.Monitor.Enabled, Paths: nonNil(rec.Monitor.Paths), Ports: nonNilInts(s.ListenPorts),
			ExternalDeps: nonNil(rec.Monitor.ExternalDeps), Anchors: nonNil(rec.Monitor.Anchors)}}
	return step(api.IntentServiceRegister, s.Name, "", reg)
}

func forgetStep(name string) api.Step {
	return api.Step{Intent: api.IntentServiceForget, Target: name}
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilInts(v []int) []int {
	if v == nil {
		return []int{}
	}
	return v
}

func result(st api.PlanStatus, text api.Text) api.OpResult {
	return api.OpResult{OpID: st.OpID, Text: text}
}
