package e2e_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// TestContractFingerprint: a signed-in account's web request must carry
// the fingerprint of the contract this build speaks; a missing or another
// one is refused (AIR-CONFLICT) before the params are read, and audited.
// The entry forms and the OIDC and CLI channels carry none.
func TestContractFingerprint(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if w.CTL.Dispatcher.Contract != contract.Fingerprint || len(contract.Fingerprint) != 64 {
		t.Fatalf("the dispatcher speaks %q, the build %q", w.CTL.Dispatcher.Contract, contract.Fingerprint)
	}
	call := func(c ctlmodule.Caller, rid, fp string, params string) *api.Error {
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), c, rid, api.Request{ID: "1", Op: api.OpIdentityWhoami, Params: json.RawMessage(params), Contract: fp}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	bob := ctlmodule.Caller{User: "bob", Host: "bob", Via: "web"}
	if e := call(bob, "fp-ok", contract.Fingerprint, "{}"); e != nil {
		t.Fatalf("the right fingerprint: %+v", e)
	}
	for rid, fp := range map[string]string{"fp-none": "", "fp-other": "0000"} {
		// params the current contract does not know: the mismatch comes first
		if e := call(bob, rid, fp, `{"from_an_old_console":1}`); world.Code(e) != api.CodeContract {
			t.Fatalf("%s: %+v", rid, e)
		}
	}
	plugin := bob
	plugin.Via = "web:plugin:demo"
	if e := call(plugin, "fp-plugin", "", "{}"); world.Code(e) != api.CodeContract {
		t.Fatalf("a plugin's web request without the fingerprint: %+v", e)
	}
	for _, via := range []string{"oidc", "cli"} {
		c := bob
		c.Via = via
		if e := call(c, "fp-"+via, "", "{}"); e != nil {
			t.Fatalf("%s needs no fingerprint: %+v", via, e)
		}
	}
	d, err := sql.Open("sqlite", "file:"+w.CTLDBPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var decision string
	if err := d.QueryRow("SELECT decision FROM audit WHERE request_id='fp-other' AND phase='intent'").Scan(&decision); err != nil || decision != "invalid" {
		t.Fatalf("the refusal audited as %q (%v)", decision, err)
	}
}

// TestContractAgreesWithCapabilities: the generated contract says of
// every operation what the running control plane does: the effect and
// confirmation tier access.capabilities reports, the resource and
// framing of the operation table.
func TestContractAgreesWithCapabilities(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var doc struct {
		Ops map[string]struct {
			Effect, Confirm   string
			Stream, Sensitive bool
			Resource          struct{ Kind, Field string }
		}
	}
	if err := json.Unmarshal(contract.JSON, &doc); err != nil {
		t.Fatal(err)
	}
	var caps api.CapabilitiesResult
	admin := ctlmodule.Caller{User: "alice", Via: "cli"}
	if e := webCall(w, admin, api.OpAccessCapabilities, api.Empty{}, &caps); e != nil {
		t.Fatal(e)
	}
	if len(doc.Ops) != len(api.Ops) || len(caps.Ops) != len(api.Ops) {
		t.Fatalf("%d ops in the contract, %d in the capabilities, %d in the table", len(doc.Ops), len(caps.Ops), len(api.Ops))
	}
	for op, spec := range api.Ops {
		c, v := doc.Ops[string(op)], caps.Ops[string(op)]
		if c.Effect != string(v.Effect) || c.Confirm != string(v.Confirm) {
			t.Errorf("%s: contract %s/%s, capabilities %s/%s", op, c.Effect, c.Confirm, v.Effect, v.Confirm)
		}
		if c.Resource.Kind != string(spec.Resource.Of()) || c.Resource.Field != spec.Resource.Field || c.Stream != spec.Stream || c.Sensitive != spec.Sensitive {
			t.Errorf("%s: contract %+v differs from the operation table", op, c)
		}
	}
}
