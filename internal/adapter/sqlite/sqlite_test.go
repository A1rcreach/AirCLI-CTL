package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func open(t *testing.T) *DB {
	db, err := Open(filepath.Join(t.TempDir(), "airctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// A registration is replaced whole, keeps its secret bindings in step
// (an unknown secret is refused) and goes with its bindings.
func TestRegistration(t *testing.T) {
	db := open(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := machine.Service{Name: "demo", Kind: "server", Origin: "managed", Backend: "systemd", Unit: "demo.service", Revision: 1,
		Monitor: machine.Monitor{Paths: []string{}, Ports: []int{8080}}, Dirs: []string{"data"},
		Credentials: []machine.Credential{{Name: "token", Secret: "api"}}}
	if err := db.Write(ctx, func(tx port.Tx) error { return tx.PutRegistration(r) }); !errors.Is(err, fault.NotFound) {
		t.Fatalf("unknown secret accepted: %v", err)
	}
	must(db.Write(ctx, func(tx port.Tx) error {
		return tx.PutSecret(port.SecretMeta{Name: "api", Current: 1, Revision: 1, CreatedBy: "root", CreatedAt: 1}, 0)
	}))
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutRegistration(r) }))
	r.Revision = 2
	must(db.Write(ctx, func(tx port.Tx) error { return tx.PutRegistration(r) }))
	must(db.Read(ctx, func(tx port.Tx) error {
		got, err := tx.Registration("demo")
		if err == nil && (got.Revision != 2 || len(got.Credentials) != 1 || got.Monitor.Ports[0] != 8080 || got.Dirs[0] != "data") {
			t.Errorf("registration %+v", got)
		}
		return err
	}))
	must(db.Write(ctx, func(tx port.Tx) error { return tx.DeleteRegistration("demo") }))
	must(db.Read(ctx, func(tx port.Tx) error {
		if _, err := tx.Registration("demo"); !errors.Is(err, fault.NotFound) {
			t.Errorf("deleted registration: %v", err)
		}
		bs, err := tx.Bindings("api")
		if len(bs) != 0 {
			t.Errorf("bindings left: %v", bs)
		}
		return err
	}))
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
