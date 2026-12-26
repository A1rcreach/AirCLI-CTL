package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func open(t *testing.T) *DB {
	db, err := Open(filepath.Join(t.TempDir(), "airctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// A registration is replaced whole and can be deleted.
func TestRegistration(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := machine.Service{Name: "demo", Origin: "managed", Ref: machine.Ref{Kind: runtimes.Systemd, Systemd: &machine.SystemdRef{Unit: "demo.service"}}, Revision: 1,
		Monitor: machine.Monitor{Paths: []string{}, Ports: []int{8080}}, Dirs: []string{"data"}}
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutRegistration(r) }))
	r.Revision = 2
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutRegistration(r) }))
	must(db.Read(ctx, func(tx port.Tx) error {
		got, err := tx.Registration("demo")
		if err == nil && (got.Revision != 2 || got.Monitor.Ports[0] != 8080 || got.Dirs[0] != "data") {
			t.Errorf("registration %+v", got)
		}
		return err
	}))
	must(db.Write(ctx, func(tx port.Tx) error { return tx.DeleteRegistration("demo") }))
	must(db.Read(ctx, func(tx port.Tx) error {
		if _, err := tx.Registration("demo"); !errors.Is(err, fault.NotFound) {
			t.Errorf("deleted registration: %v", err)
		}
		return nil
	}))
}

func TestAuditChainDetectsTampering(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := db.Write(ctx, func(tx port.Tx) error {
			_, err := tx.AppendAudit(audit.Entry{TS: int64(i), Phase: audit.Intent, Account: "alice", Op: "x", Decision: "allow", Outcome: "ok"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() int64 {
		var bad int64
		db.Read(ctx, func(tx port.Tx) error {
			all, err := tx.AllAudit()
			var ok bool
			bad, _, ok = audit.Verify(all)
			if !ok && bad == 0 {
				bad = -1 // broken at seq 0 must not look intact
			}
			return err
		})
		return bad
	}
	if b := verify(); b != 0 {
		t.Fatalf("clean chain bad at %d", b)
	}
	db.Exec(`UPDATE exec_log SET account='mallory' WHERE seq=3`)
	if b := verify(); b != 3 {
		t.Fatalf("tamper not detected, bad=%d", b)
	}
	db.Exec(`UPDATE exec_log SET account='alice' WHERE seq=3`)
	db.Exec(`DELETE FROM exec_log WHERE seq=2`)
	if b := verify(); b != 3 {
		t.Fatalf("deletion not detected, bad=%d", b)
	}
}

// The host agent keeps exactly its machine-side tables (refactor-plan 2.1);
// the business tables are the control service's (ctl.db).
func TestDaemonSchemaTables(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "airctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		got = append(got, n)
	}
	want := "events,exec_log,fs_items,fs_scans,meta,operations,outbox,owned,services,task_outcomes"
	if g := strings.Join(got, ","); g != want {
		t.Fatalf("daemon tables %s, want %s", g, want)
	}
}

func TestDaemonSchemaRefusesStamp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airctl.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("expected Open to refuse a schema stamp that is not 1")
	}
}

func TestDaemonSchemaRefusesMissingIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airctl.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`DROP INDEX operations_state`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("expected Open to refuse a database missing operations_state")
	}
}

func TestDaemonSchemaRefusesForeignFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airctl.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`DROP TABLE meta`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := Open(path); err == nil {
		t.Fatal("expected Open to refuse a file with tables but no meta")
	}
}
