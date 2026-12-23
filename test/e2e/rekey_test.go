package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func freshKey(t *testing.T) *masterkey.Key {
	t.Helper()
	raw := make([]byte, masterkey.Size)
	_, _ = rand.Read(raw)
	k, err := masterkey.New(raw, ids.Random{Clock: clock.System{}})
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestRekeyResealsEveryRow: with the next key loaded, the start reseals
// every registered sealed row under it in one transaction between an
// audit intent and result in the chain, records the next key's ID and
// asks for the promotion; afterwards the old key opens no row, a restart
// on both keys only asks for the promotion again, and after the
// promotion (next loaded as current) the start is plain. A key that did
// not seal the rows refuses the start.
func TestRekeyResealsEveryRow(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, alg := range []string{"EdDSA", "ES256", "RS256"} {
		w.Must("root", api.OpSSOOIDCKeyRotate, api.OIDCKeyRotateParams{Alg: alg}, nil)
	}
	ctx := context.Background()
	old, next := w.MasterKey, freshKey(t)
	log := &ctlaudit.Log{Store: ctlwiring.View(w.CTLDB, ctlwiring.AuditRepo), Clock: clock.System{}}
	keys := func(cur, nxt identity.MasterKey) *identity.MasterKeys {
		return &identity.MasterKeys{Store: ctlwiring.View(w.CTLDB, ctlwiring.SealedRepo), Audit: log, IDs: ids.Random{Clock: clock.System{}}, Current: cur, Next: nxt}
	}
	records := func() []ctlport.SealedRecord {
		var recs []ctlport.SealedRecord
		if err := w.CTLDB.Read(ctx, func(tx ctlport.Tx) (err error) { recs, err = tx.SealedRecords(); return }); err != nil {
			t.Fatal(err)
		}
		return recs
	}
	if _, promote, err := keys(old, nil).Open(ctx); err != nil || promote {
		t.Fatalf("first start: %v %v", promote, err)
	}
	before := records()
	if len(before) < 3 {
		t.Fatalf("%d sealed rows", len(before))
	}
	s, promote, err := keys(old, next).Open(ctx)
	if err != nil || !promote || s != ctlport.Sealer(next) {
		t.Fatalf("rekey start: %v %v", promote, err)
	}
	after := records()
	for i, r := range after {
		if bytes.Equal(r.Sealed, before[i].Sealed) {
			t.Errorf("row %s/%s not resealed", r.Binding.Table, r.Binding.Row)
		}
		if _, err := old.Open(r.Binding, r.Sealed); err == nil {
			t.Errorf("the old key opens %s/%s", r.Binding.Table, r.Binding.Row)
		}
		if _, err := next.Open(r.Binding, r.Sealed); err != nil {
			t.Errorf("the next key does not open %s/%s: %v", r.Binding.Table, r.Binding.Row, err)
		}
	}
	recs, err := log.List(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	for _, r := range recs {
		if r.Op == identity.OpReseal {
			phases = append(phases, r.Phase+":"+r.Outcome)
		}
	}
	if strings.Join(phases, ",") != audit.Intent+":,"+audit.Result+":ok" {
		t.Fatalf("reseal audit %v", phases)
	}
	if _, err := log.Verify(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	// a crash before the promotion: both keys again, only the promotion
	if _, promote, err := keys(old, next).Open(ctx); err != nil || !promote {
		t.Fatalf("restart before the promotion: %v %v", promote, err)
	}
	if !bytes.Equal(records()[0].Sealed, after[0].Sealed) {
		t.Fatal("resealed twice")
	}
	// promoted: next is the current key
	if _, promote, err := keys(next, nil).Open(ctx); err != nil || promote {
		t.Fatalf("after the promotion: %v %v", promote, err)
	}
	if _, _, err := keys(old, nil).Open(ctx); err == nil || !strings.Contains(err.Error(), "sealed under key") {
		t.Fatalf("the old key alone was accepted: %v", err)
	}
	if _, _, err := keys(freshKey(t), nil).Open(ctx); err == nil {
		t.Fatal("an unknown key was accepted")
	}
}
