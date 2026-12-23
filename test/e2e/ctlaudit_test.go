package e2e_test

import (
	"context"
	"database/sql"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// T-13, end to end (ctl_dispatch_test.go: TestCTLAuditFailureRefuses is the unit
// level): the CTL audit is fail-closed. With ctl.db refusing audit records a
// read and a write are refused with AIR-INTERNAL and change nothing.
func TestCTLStoreAuditFailureRefuses(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	raw, err := sql.Open("sqlite", "file:"+w.CTLDBPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER audit_full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	if err := w.As("bob", api.OpIdentityWhoami, api.Empty{}, nil); world.Code(err) != api.CodeInternal {
		t.Fatalf("read with the audit unwritable: %v", err)
	}
	if err := w.As("alice", api.OpSecretSet, api.SecretSetParams{Name: "nolog", Value: []byte("v")}, nil); world.Code(err) != api.CodeInternal {
		t.Fatalf("write with the audit unwritable: %v", err)
	}
	if _, err := raw.Exec(`DROP TRIGGER audit_full`); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpSecretShow, api.NameParams{Name: "nolog"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("the refused write took effect: %v", err)
	}
}

// Every request through the control plane leaves exactly one intent and
// one result under its request id, writes included (TestWriteOpsAudited,
// moved to the control plane with T-13), and none stays open.
func TestWriteOpsAudited(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpSecretSet, api.SecretSetParams{Name: "aud", Value: []byte("first")}, nil)
	w.Must("alice", api.OpSecretRotate, api.SecretSetParams{Name: "aud", Value: []byte("second")}, nil)
	w.Must("alice", api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "aud", Hosts: []string{"aud.example.org"},
		Routes: []api.GatewayRoute{{Path: "/", Upstream: "127.0.0.1:3000"}}}}, nil)
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "aud"}, nil)
	_ = w.As("bob", api.OpSecretDelete, api.NameParams{Name: "aud"}, nil) // denied
	w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "aud"}, nil)
	phases := map[string][]string{}
	ops := map[string]string{}
	_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
		rs, err := tx.ListAudit(0, 0)
		for _, r := range rs {
			phases[r.RequestID] = append(phases[r.RequestID], r.Phase)
			ops[r.RequestID] = r.Op
		}
		return err
	})
	writes := 0
	for id, ps := range phases {
		if len(ps) != 2 || ps[0] != "intent" || ps[1] != "result" {
			t.Errorf("%s %s: records %v", ops[id], id, ps)
		}
		if d, ok := api.Ops[api.Op(ops[id])]; ok && d.New != nil && (ops[id] == string(api.OpSecretSet) || ops[id] == string(api.OpSecretRotate) ||
			ops[id] == string(api.OpSecretDelete) || ops[id] == string(api.OpGatewaySiteSet) || ops[id] == string(api.OpGatewaySiteDelete)) {
			writes++
		}
	}
	if writes != 6 {
		t.Fatalf("%d write requests audited, want 6", writes)
	}
	var open []any
	_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
		rs, err := tx.OpenIntents(1 << 62)
		for range rs {
			open = append(open, nil)
		}
		return err
	})
	if len(open) != 0 {
		t.Fatalf("%d open intents", len(open))
	}
}
