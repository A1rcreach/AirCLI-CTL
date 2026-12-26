package sqlite

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// A write transaction under a request marks it committed in the same
// transaction; a rolled-back one does not; the request's audit result
// clears the mark.
func TestRequestCommitMark(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := port.WithRequest(context.Background(), "r1")
	commit := func(id string) port.Commit {
		var c port.Commit
		_ = s.Read(context.Background(), func(tx port.Tx) error { var err error; c, err = tx.Committed(id); return err })
		return c
	}
	committed := func(id string) bool { return commit(id).Done }
	_ = s.Write(port.WithRequest(context.Background(), "r0"), func(tx port.Tx) error { return context.Canceled })
	if committed("r0") {
		t.Error("a rolled-back transaction marked its request")
	}
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.PutAccount(port.Account{User: "a", CreatedAt: 1, UpdatedAt: 1}) }); err != nil {
		t.Fatal(err)
	}
	if !committed("r1") {
		t.Fatal("no mark after the commit")
	}
	if err := s.Write(context.Background(), func(tx port.Tx) error {
		return tx.InsertAudit(audit.Record{Seq: 1, Phase: audit.Result, RequestID: "r1", Outcome: "ok"})
	}); err != nil {
		t.Fatal(err)
	}
	if committed("r1") {
		t.Error("the mark outlived the result")
	}
}

// A request writes ctl.db in one transaction: a second one is refused
// (AIR-INTERNAL) and writes nothing.
func TestRequestOneWrite(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := port.WithRequest(context.Background(), "r1")
	put := func(name string) error {
		return s.Write(ctx, func(tx port.Tx) error { return tx.PutAccount(port.Account{User: name, CreatedAt: 1, UpdatedAt: 1}) })
	}
	if err := put("a"); err != nil {
		t.Fatal(err)
	}
	if err := put("b"); fault.KindOf(err) != fault.Internal {
		t.Fatalf("second write: %v", err)
	}
	_ = s.Read(context.Background(), func(tx port.Tx) error {
		if _, found, err := tx.Account("b"); err != nil || found {
			t.Errorf("the refused write stored b: %v", err)
		}
		return nil
	})
	// a plan request is settled by its plan: its writes are not limited
	// nor marked
	pctx := port.WithRequest(context.Background(), "p1")
	if !port.RequestOf(pctx).Plan() {
		t.Fatal("a fresh request cannot plan")
	}
	for _, n := range []string{"c", "d"} {
		if err := s.Write(pctx, func(tx port.Tx) error { return tx.PutAccount(port.Account{User: n, CreatedAt: 1, UpdatedAt: 1}) }); err != nil {
			t.Fatal(err)
		}
	}
	if committed := func() bool {
		var c port.Commit
		_ = s.Read(context.Background(), func(tx port.Tx) error { var err error; c, err = tx.Committed("p1"); return err })
		return c.Done
	}(); committed {
		t.Error("a plan request's write was marked")
	}
	if port.RequestOf(ctx).Plan() {
		t.Error("a request that wrote may still plan")
	}
}

// A write that commits and fails the request (port.CommitWith) returns
// the error after the commit and records its fault kind and message.
func TestCommitWithRecordsOutcome(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := port.WithRequest(context.Background(), "r1")
	bad := fault.User(fault.Denied, "err.detail.host.wrong_user_name_password_or_code", nil, "wrong user name, password or code")
	err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "a", Failures: 1, CreatedAt: 1, UpdatedAt: 1}); err != nil {
			return err
		}
		return port.CommitWith(bad)
	})
	if !errors.Is(err, bad) {
		t.Fatalf("returned %v", err)
	}
	var c port.Commit
	var a port.Account
	_ = s.Read(context.Background(), func(tx port.Tx) error {
		c, _ = tx.Committed("r1")
		a, _, _ = tx.Account("a")
		return nil
	})
	if !c.Done || c.Kind != string(fault.Denied) || c.Reason != bad.Error() || a.Failures != 1 {
		t.Fatalf("commit %+v account %+v", c, a)
	}
}
