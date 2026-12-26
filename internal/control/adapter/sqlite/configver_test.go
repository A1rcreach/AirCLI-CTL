package sqlite

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
)

func TestConfigVersionsCRUDPaginationAndCascade(t *testing.T) {
	t.Parallel()
	db, err := Open(":memory:", "k1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	// Reject unknown domains by default.
	err = db.Write(ctx, func(tx port.Tx) error {
		_, err := tx.AddConfigVersion(port.ConfigVersion{Domain: "firewall", Target: "gw", Text: "x", SHA256: "abc", Source: "apply"})
		return err
	})
	if !errors.Is(err, fault.Invalid) {
		t.Fatalf("expected fault.Invalid for unknown domain, got %v", err)
	}

	// Insert versions across domains and verify bounded pagination.
	err = db.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutService(service.Record{
			Spec:   service.Spec{Name: "api", Home: "/srv", Group: "app", Runtime: service.RuntimeSpec{Kind: service.RuntimeSystemd}},
			Origin: service.OriginManaged,
		}, 0); err != nil {
			return err
		}
		for i := 1; i <= 5; i++ {
			rev, err := tx.AddConfigVersion(port.ConfigVersion{
				Domain: string(cfgver.DomainSystemdUnit), Target: "api", Path: "api.service",
				Text: "unit-v", SHA256: "sha", Source: "install", Author: "alice", CreatedAt: int64(i),
			})
			if err != nil || rev != i {
				t.Fatalf("AddConfigVersion = %d, %v; want %d", rev, err, i)
			}
		}
		if _, err := tx.AddConfigVersion(port.ConfigVersion{
			Domain: string(cfgver.DomainGateway), Target: "gateway", Text: "[]\n", SHA256: "gw1", Source: "apply", Author: "alice", CreatedAt: 10,
		}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Paginate with limit=2 and cursor BeforeRevision.
	err = db.Read(ctx, func(tx port.Tx) error {
		p1, err := tx.ListConfigVersions(string(cfgver.DomainSystemdUnit), "api", port.ConfigVersionFilter{Limit: 2})
		if err != nil {
			return err
		}
		if p1.Total != 5 || len(p1.Versions) != 2 || !p1.HasMore || p1.Versions[0].Revision != 5 || p1.Versions[1].Revision != 4 || p1.NextBefore != 4 {
			t.Fatalf("page1 = %+v", p1)
		}
		p2, err := tx.ListConfigVersions(string(cfgver.DomainSystemdUnit), "api", port.ConfigVersionFilter{BeforeRevision: p1.NextBefore, Limit: 2})
		if err != nil {
			return err
		}
		if len(p2.Versions) != 2 || !p2.HasMore || p2.Versions[0].Revision != 3 || p2.Versions[1].Revision != 2 || p2.NextBefore != 2 {
			t.Fatalf("page2 = %+v", p2)
		}
		p3, err := tx.ListConfigVersions(string(cfgver.DomainSystemdUnit), "api", port.ConfigVersionFilter{BeforeRevision: p2.NextBefore, Limit: 2})
		if err != nil {
			return err
		}
		if len(p3.Versions) != 1 || p3.HasMore || p3.Versions[0].Revision != 1 {
			t.Fatalf("page3 = %+v", p3)
		}
		latest, ok, err := tx.LatestConfigVersion(string(cfgver.DomainSystemdUnit), "api", "api.service")
		if err != nil || !ok || latest.Revision != 5 {
			t.Fatalf("latest = %+v, %v, %v", latest, ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Deleting service cleans up systemd_unit/compose versions, leaving gateway untouched.
	err = db.Write(ctx, func(tx port.Tx) error {
		return tx.DeleteService("api", 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Read(ctx, func(tx port.Tx) error {
		p, err := tx.ListConfigVersions(string(cfgver.DomainSystemdUnit), "api", port.ConfigVersionFilter{})
		if err != nil || p.Total != 0 {
			t.Fatalf("expected 0 versions after DeleteService, got %+v, %v", p, err)
		}
		gw, ok, err := tx.LatestConfigVersion(string(cfgver.DomainGateway), "gateway", "")
		if err != nil || !ok || gw.Revision != 1 {
			t.Fatalf("gateway version should remain: %+v, %v, %v", gw, ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
