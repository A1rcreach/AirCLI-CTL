package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"path"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// rootDropIn is goodDropIn running as root:root.
var rootDropIn = strings.NewReplacer("User=ops", "User=root", "Group=ops", "Group=root").Replace(goodDropIn)

// registerAs registers planweb (unit) to run as user:group.
func registerAs(w *world.World, unit, user, group string) error {
	if err := w.UnitFiles.Write(unit, []byte("[Service]\nExecStart=/usr/bin/sleep infinity\n"), true); err != nil {
		return err
	}
	reg, _ := json.Marshal(api.ServiceRegistration{Home: "services", Dir: world.Root + "/services/planweb", Origin: "managed", Ref: sdRef(unit),
		RunUser: user, RunGroup: group, Program: "/usr/bin/sleep", Dirs: []string{}})
	return w.Daemon(api.OpPlanApply, api.Plan{RequestID: "req-reg-" + user, Key: "ctl:reg-" + user, Subject: "planweb",
		Steps: []api.Step{{Intent: api.IntentServiceRegister, Target: "planweb", Payload: reg}}}, nil)
}

// A service in privileged_services registers as root:root and its
// drop-in runs it as root from its sealed directory; the rest of the floor still holds: a directive
// off the whitelist and an unsealed program are refused.
func TestPrivilegedServiceRunsAsRoot(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{PrivilegedServices: []string{"planweb"}})
	if err := registerAs(w, "planweb.service", "root", "root"); err != nil {
		t.Fatal(err)
	}
	// the operator seals the service directory of a root service
	if err := w.Files.SetOwnerMode(path.Join(w.Layout.Root, "services", "planweb"), 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:priv-1", dropInStep(w, "planweb.service", rootDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := w.UnitFiles.Read("planweb.service"); string(got) != rootDropIn {
		t.Fatalf("drop-in %q", got)
	}
	bad := rootDropIn + "AmbientCapabilities=CAP_SYS_ADMIN\n"
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:priv-2", dropInStep(w, "planweb.service", bad)), nil); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("directive off the whitelist: %v", err)
	}
	w.Files.Unsealed["/usr/bin/sleep"] = true
	again := strings.Replace(rootDropIn, "Description=planweb", "Description=planweb again", 1)
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:priv-3", dropInStep(w, "planweb.service", again)), nil); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("unsealed program: %v", err)
	}
	if got, _, _ := w.UnitFiles.Read("planweb.service"); string(got) != rootDropIn {
		t.Fatalf("a refused plan changed the drop-in: %q", got)
	}
}

// A service not in privileged_services neither registers as root nor
// gets a root drop-in.
func TestUnprivilegedServiceNotRoot(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{PrivilegedServices: []string{"other"}})
	if err := registerAs(w, "planweb.service", "root", "root"); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("root registration: %v", err)
	}
	addUnit(t, w, "planweb.service")
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:unpriv-1", dropInStep(w, "planweb.service", rootDropIn)), nil); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("root drop-in: %v", err)
	}
}
