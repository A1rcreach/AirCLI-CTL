package service

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// CatalogContract declares the read model of service records: records
// with their approvals, the facts policy classifies and the resources
// operations are decided on. It is a part of its own so that the modules
// it serves (approval, reconcile, monitor, service itself) need not
// depend on the service write side.
var CatalogContract = module.Contract{
	Module:   "service.catalog",
	Requires: []module.Name{"approval.reader"},
	Provides: []module.Name{"service.catalog"},
}

// Approvals reads the approval table (app/service/approval).
type Approvals interface {
	Approvals(ctx context.Context, name string) (svc.Approvals, error)
	ForServices(ctx context.Context, names []string) (map[string]svc.Approvals, error)
}

// Catalog is the read model of service records.
type Catalog struct {
	Env       module.Env
	Store     port.Reader[Repo]
	Approvals Approvals
}

// All lists every record with its approvals.
func (c *Catalog) All(ctx context.Context) ([]svc.Record, map[string]svc.Approvals, error) {
	var recs []svc.Record
	if err := c.Store.Read(ctx, func(r Repo) error {
		var err error
		recs, err = r.ListServices()
		return err
	}); err != nil {
		return nil, nil, err
	}
	names := make([]string, len(recs))
	for i, r := range recs {
		names[i] = r.Name()
	}
	apps, err := c.Approvals.ForServices(ctx, names)
	return recs, apps, err
}

// Records lists every record with the approval kinds it holds.
func (c *Catalog) Records(ctx context.Context) ([]svc.Record, map[string][]string, error) {
	recs, apps, err := c.All(ctx)
	if err != nil {
		return nil, nil, err
	}
	ks := make(map[string][]string, len(apps))
	for n, a := range apps {
		ks[n] = a.Kinds()
	}
	return recs, ks, nil
}

// Record returns one stored record (fault.NotFound when absent).
func (c *Catalog) Record(ctx context.Context, name string) (svc.Record, error) {
	var rec svc.Record
	err := c.Store.Read(ctx, func(r Repo) error {
		var err error
		rec, err = r.GetService(name)
		return err
	})
	return rec, err
}

// Facts classifies a stored service (nil when absent).
func (c *Catalog) Facts(ctx context.Context, name string) (*svc.Facts, error) {
	rec, err := c.Record(ctx, name)
	if errors.Is(err, fault.NotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	apps, err := c.Approvals.Approvals(ctx, name)
	if err != nil {
		return nil, err
	}
	f := svc.Classify(rec, apps.Kinds(), c.Env.Ops())
	return &f, nil
}

// Resource builds the policy resource of an operation on one service.
func (c *Catalog) Resource(ctx context.Context, name string) (access.Resource, error) {
	f, err := c.Facts(ctx, name)
	if err != nil {
		return access.Resource{}, err
	}
	r := access.Resource{Kind: access.Service, Name: name, Service: f}
	if f != nil {
		r.Revision = f.Revision
	}
	return r, nil
}
