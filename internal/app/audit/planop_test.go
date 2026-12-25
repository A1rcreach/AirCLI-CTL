package audit

import (
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

type stubAuditRepo struct {
	port.AuditRepo
	op    port.Operation
	found bool
	err   error
}

func (s stubAuditRepo) OpByKey(string) (port.Operation, bool, error) {
	return s.op, s.found, s.err
}

func TestPlanOpDoesNotFoldStorageError(t *testing.T) {
	dbErr := errors.New("sqlite disk I/O error")
	entry := audit.Entry{
		Op:   string(api.OpPlanApply),
		Body: `{"op":"plan.apply","params":{"idempotency_key":"k-1"}}`,
	}

	// Storage error must propagate, not fold into (zero, false, nil).
	_, found, err := planOp(stubAuditRepo{err: dbErr}, entry)
	if !errors.Is(err, dbErr) || found {
		t.Fatalf("storage error folded: found=%v err=%v, want %v", found, err, dbErr)
	}

	// Not found returns (zero, false, nil).
	_, found, err = planOp(stubAuditRepo{found: false, err: nil}, entry)
	if err != nil || found {
		t.Fatalf("not found: found=%v err=%v, want (false, nil)", found, err)
	}

	// Found returns (op, true, nil).
	want := port.Operation{ID: "op-1", Key: "k-1"}
	got, found, err := planOp(stubAuditRepo{op: want, found: true}, entry)
	if err != nil || !found || got.ID != want.ID {
		t.Fatalf("found: got=%+v found=%v err=%v", got, found, err)
	}
}
