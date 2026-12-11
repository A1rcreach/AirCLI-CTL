package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func open(t *testing.T) *DB {
	db, err := Open(filepath.Join(t.TempDir(), "airctl.db"), seed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

var seed = Seed{AdminGroups: []string{"sudo"}, OpsGroup: "ops", OpsOps: []string{"service.start"}, Now: 1}

// A new database is created and seeded once; reopening keeps its state
// and never seeds again.
func TestCreateSeedAndReopen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.db")
	db, err := Open(p, seed)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := db.Write(ctx, func(tx port.Tx) error {
		gs, err := tx.ListGrants()
		if err != nil || len(gs) != 1 || gs[0].Group != "ops" || !gs[0].Selector.PlainOnly {
			t.Fatalf("seeded grants %+v %v", gs, err)
		}
		return tx.DeleteGrant(gs[0].ID)
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = Open(p, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.Read(ctx, func(tx port.Tx) error {
		gs, _ := tx.ListGrants()
		pol, _ := tx.GetPolicy()
		if len(gs) != 0 || len(pol.AdminGroups) != 1 || pol.AdminGroups[0] != "sudo" {
			t.Fatalf("reopen reseeded or lost policy: %+v %+v", gs, pol)
		}
		return nil
	})
	var mode string
	db.db.QueryRow("PRAGMA journal_mode").Scan(&mode)
	if mode != "wal" {
		t.Fatalf("journal mode %s", mode)
	}
}

func TestServiceCAS(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	r := service.Record{Origin: service.OriginManaged, Spec: service.Spec{Name: "demo", Kind: "server", Backend: service.BackendSystemd}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutService(r, 0) }))
	if err := db.Write(ctx, func(tx port.Tx) error { return tx.PutService(r, 0) }); !errors.Is(err, fault.Conflict) {
		t.Fatalf("duplicate insert: %v", err)
	}
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutService(r, 1) }))
	if err := db.Write(ctx, func(tx port.Tx) error { return tx.PutService(r, 1) }); !errors.Is(err, fault.Conflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	must(db.Read(ctx, func(tx port.Tx) error {
		got, err := tx.GetService("demo")
		if err == nil && got.Revision != 2 {
			t.Errorf("revision %d", got.Revision)
		}
		return err
	}))
	// rollback on error
	_ = db.Write(ctx, func(tx port.Tx) error {
		tx.DeleteService("demo", 2)
		return errors.New("boom")
	})
	must(db.Read(ctx, func(tx port.Tx) error { _, err := tx.GetService("demo"); return err }))
}

func TestAuditChainDetectsTampering(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := db.Write(ctx, func(tx port.Tx) error {
			_, err := tx.AppendAudit(audit.Entry{TS: int64(i), User: "alice", Op: "x", Decision: "allow", Outcome: "ok"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() int64 {
		var bad int64
		db.Read(ctx, func(tx port.Tx) error {
			all, err := tx.AllAudit()
			bad, _ = audit.Verify(all)
			return err
		})
		return bad
	}
	if b := verify(); b != 0 {
		t.Fatalf("clean chain bad at %d", b)
	}
	db.Exec(`UPDATE audit SET user='mallory' WHERE seq=3`)
	if b := verify(); b != 3 {
		t.Fatalf("tamper not detected, bad=%d", b)
	}
	db.Exec(`UPDATE audit SET user='alice' WHERE seq=3`)
	db.Exec(`DELETE FROM audit WHERE seq=2`)
	if b := verify(); b != 3 {
		t.Fatalf("deletion not detected, bad=%d", b)
	}
}

func TestPolicyDefaultsAndEvents(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	db.Read(ctx, func(tx port.Tx) error {
		p, _ := tx.GetPolicy()
		if len(p.AdminGroups) != 1 || p.AdminGroups[0] != "sudo" {
			t.Errorf("default policy %+v", p)
		}
		return nil
	})
	db.Write(ctx, func(tx port.Tx) error {
		tx.AppendEvent(port.Event{Kind: "unit", Subject: "a"})
		tx.AppendEvent(port.Event{Kind: "unit", Subject: "b"})
		return nil
	})
	db.Read(ctx, func(tx port.Tx) error {
		ev, _ := tx.ListEvents(1, 10)
		if len(ev) != 1 || ev[0].Subject != "b" {
			t.Errorf("events %+v", ev)
		}
		return nil
	})
}

func TestDriftStateFollowsService(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	r := service.Record{Origin: service.OriginManaged, Spec: service.Spec{Name: "demo", Kind: "server", Backend: service.BackendSystemd}}
	st := reconcile.State{Service: "demo", Fingerprint: "f", Drift: []reconcile.Drift{{Field: "state", Expected: "active", Actual: "inactive"}}, Since: 5, CheckedAt: 6}
	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutService(r, 0); err != nil {
			return err
		}
		if err := tx.PutDrift(st); err != nil {
			return err
		}
		st.CheckedAt = 9
		return tx.PutDrift(st)
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Read(ctx, func(tx port.Tx) error {
		got, err := tx.GetDrift("demo")
		if err != nil || got.CheckedAt != 9 || got.Since != 5 || len(got.Drift) != 1 || got.Drift[0].Actual != "inactive" {
			t.Fatalf("%+v %v", got, err)
		}
		return nil
	})
	if err := db.Write(ctx, func(tx port.Tx) error { return tx.DeleteService("demo", 1) }); err != nil {
		t.Fatal(err)
	}
	_ = db.Read(ctx, func(tx port.Tx) error {
		if all, _ := tx.ListDrift(); len(all) != 0 {
			t.Fatalf("drift outlived its service: %+v", all)
		}
		return nil
	})
}
