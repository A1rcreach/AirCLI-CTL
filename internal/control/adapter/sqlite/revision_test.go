package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// TestAuthzRevisionBumpsSameTx: the revision moves in the transaction of
// the change (visible to it at once, committed with it) and a change that
// rolls back takes its bump with it.
func TestAuthzRevisionBumpsSameTx(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	read := func() int64 {
		t.Helper()
		var n int64
		if err := s.Read(ctx, func(tx port.Tx) (err error) { n, err = tx.AuthzRevision(); return }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	start := read()
	v := policy.Version{Role: policy.RoleMember, Version: 2, Digest: policy.Digest(nil), Source: policy.SourceEdit, CreatedBy: "a", CreatedAt: 2}
	errAbort := errors.New("abort")
	err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.AddVersion(v); err != nil {
			return err
		}
		if n, err := tx.AuthzRevision(); err != nil || n <= start {
			t.Errorf("inside the transaction: %d %v (start %d)", n, err, start)
		}
		return errAbort
	})
	if !errors.Is(err, errAbort) || read() != start {
		t.Fatalf("a rolled-back change moved the revision: %v %d", err, read())
	}
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.AddVersion(v) }); err != nil {
		t.Fatal(err)
	}
	if read() <= start {
		t.Fatal("a committed change did not move the revision")
	}
}

// TestSessionsHoldNoPermissions: a session row names its account and
// nothing it may do.
func TestSessionsHoldNoPermissions(t *testing.T) {
	i := strings.Index(schema, "CREATE TABLE identity_sessions(")
	ddl := schema[i : i+strings.Index(schema[i:], ");")]
	for _, col := range []string{"role", "perm", "scope", "class"} {
		if strings.Contains(ddl, col) {
			t.Fatalf("identity_sessions holds %s: %s", col, ddl)
		}
	}
}

// TestRedeliveryVersion: a rotation queued again before the delivery
// raises the entry's version, and the entry goes only with the version
// delivered (a delivery of the older version leaves the newer queued).
func TestRedeliveryVersion(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	if err := s.Write(ctx, func(tx port.Tx) error {
		_, err := tx.(*txn).tx.Exec("INSERT INTO services(id,name,home,origin,runtime,spec,monitor,revision,created_at,updated_at) VALUES('id1','web','services','managed','systemd','{}','{}',1,1,1)")
		if err != nil {
			return err
		}
		if err := tx.PutRedelivery(port.Redelivery{Secret: "tok", Service: "web", Version: 2, CreatedAt: 5}); err != nil {
			return err
		}
		return tx.PutRedelivery(port.Redelivery{Secret: "tok", Service: "web", Version: 3, CreatedAt: 6})
	}); err != nil {
		t.Fatal(err)
	}
	list := func() []port.Redelivery {
		t.Helper()
		var rs []port.Redelivery
		if err := s.Read(ctx, func(tx port.Tx) (err error) { rs, err = tx.ListRedeliveries(); return }); err != nil {
			t.Fatal(err)
		}
		return rs
	}
	if rs := list(); len(rs) != 1 || rs[0].Version != 3 || rs[0].CreatedAt != 5 {
		t.Fatalf("queued again: %+v", rs)
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.DeleteRedelivery(port.Redelivery{Secret: "tok", Service: "web", Version: 2})
	}); err != nil || len(list()) != 1 {
		t.Fatalf("the delivery of version 2 dropped version 3: %v %+v", err, list())
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.DeleteRedelivery(port.Redelivery{Secret: "tok", Service: "web", Version: 3})
	}); err != nil || len(list()) != 0 {
		t.Fatalf("delivered entry kept: %v %+v", err, list())
	}
}
