package service

// The interfaces this module provides to others (see Contract):
// service.query (records, facts, policy resources) and
// service.redeliverer (credentials.go).

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Records lists every service record with the approval kinds it holds.
func (m *Module) Records(ctx context.Context) ([]svc.Record, map[string][]string, error) {
	recs, apps, err := m.records(ctx)
	if err != nil {
		return nil, nil, err
	}
	ks := make(map[string][]string, len(apps))
	for n, a := range apps {
		ks[n] = kinds(a)
	}
	return recs, ks, nil
}

// Record returns one stored record (fault.NotFound when absent).
func (m *Module) Record(ctx context.Context, name string) (svc.Record, error) {
	var rec svc.Record
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		rec, err = r.GetService(name)
		return err
	})
	return rec, err
}

// Facts loads the facts of a stored service (nil when absent).
func (m *Module) Facts(ctx context.Context, name string) (*svc.Facts, error) {
	var f *svc.Facts
	err := m.Store.Read(ctx, func(r Repo) error {
		rec, err := r.GetService(name)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		apps, err := approvals(r, name)
		if err != nil {
			return err
		}
		c := svc.Classify(rec, kinds(apps), m.Env.Ops())
		f = &c
		return nil
	})
	return f, err
}

// Resource builds the policy resource of an operation on one service.
func (m *Module) Resource(ctx context.Context, name string) (access.Resource, error) {
	f, err := m.Facts(ctx, name)
	if err != nil {
		return access.Resource{}, err
	}
	r := access.Resource{Kind: access.Service, Name: name, Service: f}
	if f != nil {
		r.Revision = f.Revision
	}
	return r, nil
}
