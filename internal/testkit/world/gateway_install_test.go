package world

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
)

// gateway.install is one plan: the account and the program are checked,
// the daemon writes the base unit it renders from its configuration and
// the CTL's hardening drop-in, records both as owned and enables the unit.
// A program whose chain is not root's refuses the whole plan; generic
// plans cannot touch the gateway's unit; a deferred step goes alone.
func TestGatewayInstall(t *testing.T) {
	w := New(t)
	_ = w.Files.SetOwnerMode("/usr/bin", 0o775, 0, 0)
	if err := w.As("alice", api.OpGatewayInstall, api.Empty{}, nil); Code(err) != api.CodeUnsafe {
		t.Fatalf("install with a group-writable /usr/bin: %v", err)
	}
	if ok, _ := w.Files.Exists("/etc/systemd/system/" + GatewayUnit); ok {
		t.Fatal("a refused install wrote the base unit")
	}
	_ = w.Files.SetOwnerMode("/usr/bin", 0o755, 0, 0)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	base, _, err := w.Files.ReadFile("/etc/systemd/system/"+GatewayUnit, 1<<20)
	if err != nil || !strings.Contains(string(base), "ExecStart="+GatewayProgram+" run --config "+GatewayConfig) || !strings.Contains(string(base), "User="+GatewayUser) {
		t.Fatalf("base unit %v:\n%s", err, base)
	}
	drop, _, err := w.UnitFiles.Read(GatewayUnit)
	if err != nil || strings.Contains(string(drop), "ExecStart") || !strings.Contains(string(drop), "ProtectSystem=strict") {
		t.Fatalf("drop-in %v:\n%s", err, drop)
	}
	if it, ok := ownedOf(t, w, "/etc/systemd/system/"+GatewayUnit); !ok || it.Kind != string(machine.KindBaseUnit) {
		t.Fatalf("base unit owned %+v %v", it, ok)
	}
	st, _ := w.Units.Status(t.Context(), GatewayUnit)
	if st.UnitFileState != "enabled" {
		t.Fatalf("gateway unit %+v", st)
	}
	// installing again is the same plan (the base is airctl's)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)

	b, _ := json.Marshal(api.UnitDropin{Content: "[Service]\nUser=root\n"})
	plan := func(key string, steps ...api.Step) error {
		return w.Daemon(api.OpPlanApply, api.Plan{RequestID: "req-" + key, Key: key, Subject: "gateway", Steps: steps}, nil)
	}
	if err := plan("ctl:gw-generic", api.Step{Intent: api.IntentUnitDropinApply, Target: GatewayUnit, Payload: b}); Code(err) != api.CodeUnsafe {
		t.Fatalf("generic drop-in on the gateway unit: %v", err)
	}
	if err := plan("ctl:gw-unit", api.Step{Intent: api.IntentUnitRestart, Target: GatewayUnit}); Code(err) != api.CodeUnsafe {
		t.Fatalf("generic restart of the gateway unit: %v", err)
	}
	if err := plan("ctl:gw-exec", api.Step{Intent: api.IntentGatewayDropin, Target: "gateway", Payload: b}); Code(err) != api.CodeUnsafe {
		t.Fatalf("gateway drop-in with User=: %v", err)
	}
	if err := plan("ctl:gw-pair", api.Step{Intent: api.IntentGatewayRestart, Target: "gateway"}, api.Step{Intent: api.IntentGatewayRegister, Target: "gateway"}); Code(err) != api.CodeUnsafe {
		t.Fatalf("a restart with another step: %v", err)
	}
}
