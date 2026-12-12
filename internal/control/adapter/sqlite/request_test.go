package sqlite

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// A write transaction under a request marks it committed in the same
// transaction; a rolled-back one does not; the request's audit result
// clears the mark.
func TestRequestCommitMark(t *testing.T) {
	s := fresh(t)
	ctx := port.WithRequest(context.Background(), "r1")
	committed := func(id string) bool {
		var ok bool
		_ = s.Read(context.Background(), func(tx port.Tx) error { var err error; ok, err = tx.Committed(id); return err })
		return ok
	}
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
