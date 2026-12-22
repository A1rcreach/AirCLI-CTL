// Package owned keeps the ledger of machine objects the host agent wrote
// (the owned table): plan.apply commits what it wrote in the operation's
// own transaction, and a background pass compares each object with the
// machine and records drift. It never decides whether drift is corrected:
// the control service reads the ledger (state.owned) and decides (T-06).
package owned

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var Contract = module.Contract{Module: "owned", Owns: []string{"OwnedRepo"},
	Provides: []module.Name{"owned.ledger"}, Emits: []string{"managed_file"}}

// MaxContent bounds what a pass reads of one object.
const MaxContent = 1 << 20

type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[port.OwnedRepo]
	Journal journal.Scope[port.OwnedRepo]
	Files   spi.Files
}

func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpStateOwned, Meta: access.OpMeta{Mode: access.ModeInternal}, Effect: module.Read, Resource: module.SystemResource, Handler: m.list},
	}
}

// Record is the change that commits what an operation wrote or removed;
// plan.apply passes it to the operation's commit.
func (m *Module) Record(objs ...machine.Owned) journal.Change {
	at := m.Env.Clock.Now().Unix()
	return m.Journal.Change(func(r port.OwnedRepo) error {
		for _, o := range objs {
			var err error
			if o.Gone {
				err = r.ForgetOwned(o.Path)
			} else {
				err = r.PutOwned(o, at)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *Module) list(c *module.Call) (any, error) {
	var objs []machine.Owned
	if err := m.Store.Read(c.Ctx, func(r port.OwnedRepo) (err error) { objs, err = r.ListOwned(); return }); err != nil {
		return nil, err
	}
	res := api.OwnedResult{Items: []api.OwnedItem{}}
	for _, o := range objs {
		res.Items = append(res.Items, api.OwnedItem{Kind: string(o.Kind), Path: o.Path, Service: o.Service,
			Digest: o.Digest, Drift: string(o.Drift), Since: o.Since})
	}
	return res, nil
}

// Scan compares every owned file with the machine and records the drift
// that changed, publishing managed_file.drifted for each. Objects that are not
// files (host users, groups) are left to their own kinds' passes.
func (m *Module) Scan(ctx context.Context) error {
	var objs []machine.Owned
	if err := m.Store.Read(ctx, func(r port.OwnedRepo) (err error) { objs, err = r.ListOwned(); return }); err != nil {
		return err
	}
	now := m.Env.Clock.Now().Unix()
	for _, o := range objs {
		if o.Kind == machine.KindHostUser || o.Kind == machine.KindHostGroup {
			continue
		}
		data, _, err := m.Files.ReadFile(o.Path, MaxContent)
		exists := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			continue // unreadable now; judge next pass
		}
		d := machine.Judge(o, data, exists)
		if d == o.Drift {
			continue
		}
		since := int64(0)
		if d != machine.InSync {
			since = now
		}
		if err := m.Store.Write(ctx, func(r port.OwnedRepo) error { return r.SetOwnedDrift(o.Path, d, since) }); err != nil {
			return err
		}
		if m.Env.Events != nil {
			m.Env.Events.Publish(ctx, api.EventManagedFileDrifted, o.Path, string(d))
		}
	}
	return nil
}

// Run scans every interval until ctx ends.
// ScanEvery is the period of the drift scan (the control service's fallback
// reconcile pass runs at the same rhythm by default).
const ScanEvery = 10 * time.Minute

func (m *Module) Run(ctx context.Context, every time.Duration, log func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := m.Scan(ctx); err != nil && log != nil {
			log(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
