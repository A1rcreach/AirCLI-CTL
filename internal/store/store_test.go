package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

func open(t *testing.T) *DB {
	db, err := Open(filepath.Join(t.TempDir(), "airctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestMigrateAndReopen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.db")
	db, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v, _ := db.Version(); v != SchemaVersion {
		t.Fatalf("version %d", v)
	}
	var mode string
	db.db.QueryRow("PRAGMA journal_mode").Scan(&mode)
	if mode != "wal" {
		t.Fatalf("journal mode %s", mode)
	}
}

func TestServiceCAS(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	r := service.Record{Name: "demo", Kind: "server", Origin: "managed", Spec: service.Spec{Name: "demo"}, State: "prepared"}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Write(ctx, func(tx ports.Tx) error { return tx.PutService(r, 0) }))
	if err := db.Write(ctx, func(tx ports.Tx) error { return tx.PutService(r, 0) }); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("duplicate insert: %v", err)
	}
	must(db.Write(ctx, func(tx ports.Tx) error { return tx.PutService(r, 1) }))
	if err := db.Write(ctx, func(tx ports.Tx) error { return tx.PutService(r, 1) }); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	must(db.Read(ctx, func(tx ports.Tx) error {
		got, err := tx.GetService("demo")
		if err == nil && got.Revision != 2 {
			t.Errorf("revision %d", got.Revision)
		}
		return err
	}))
	// rollback on error
	_ = db.Write(ctx, func(tx ports.Tx) error {
		tx.DeleteService("demo", 2)
		return errors.New("boom")
	})
	must(db.Read(ctx, func(tx ports.Tx) error { _, err := tx.GetService("demo"); return err }))
}

func TestAuditChainDetectsTampering(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := db.Write(ctx, func(tx ports.Tx) error {
			_, err := tx.AppendAudit(audit.Entry{TS: int64(i), User: "alice", Op: "x", Decision: "allow", Outcome: "ok"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() int64 {
		var bad int64
		db.Read(ctx, func(tx ports.Tx) error {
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
	db.Read(ctx, func(tx ports.Tx) error {
		p, _ := tx.GetPolicy()
		if len(p.AdminGroups) != 1 || p.AdminGroups[0] != "sudo" {
			t.Errorf("default policy %+v", p)
		}
		return nil
	})
	db.Write(ctx, func(tx ports.Tx) error {
		tx.AppendEvent(ports.Event{Kind: "unit", Subject: "a"})
		tx.AppendEvent(ports.Event{Kind: "unit", Subject: "b"})
		return nil
	})
	db.Read(ctx, func(tx ports.Tx) error {
		ev, _ := tx.ListEvents(1, 10)
		if len(ev) != 1 || ev[0].Subject != "b" {
			t.Errorf("events %+v", ev)
		}
		return nil
	})
}
