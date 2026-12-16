package world

import (
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func create(w *World, user, name string, mut func(*api.ServiceSpec)) error {
	s := api.ServiceSpec{Name: name, Kind: "server",
		Runtime: api.RuntimeSpec{Kind: "systemd", Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/aircreach/server/" + name + "/run"}}, Unit: api.ServiceUnit{ReadWritePaths: []string{"data"}}}}}
	if mut != nil {
		mut(&s)
	}
	return w.As(user, api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: s}, nil)
}

func createMon(w *World, user, name string, mut func(*api.ServiceSpec), mon api.ServiceMonitorConfig) error {
	s := api.ServiceSpec{Name: name, Kind: "server",
		Runtime: api.RuntimeSpec{Kind: "systemd", Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/aircreach/server/" + name + "/run"}}, Unit: api.ServiceUnit{ReadWritePaths: []string{"data"}}}}}
	if mut != nil {
		mut(&s)
	}
	return w.As(user, api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: s, Monitor: mon}, nil)
}

func show(t *testing.T, w *World, user, name string) api.ServiceShowResult {
	t.Helper()
	var r api.ServiceShowResult
	w.Must(user, api.OpServiceShow, api.NameParams{Name: name}, &r)
	return r
}

// update reads the current contract, changes it and replaces it.
func update(t *testing.T, w *World, user, name string, mut func(*api.ServiceSpec)) error {
	t.Helper()
	r := show(t, w, "alice", name)
	mut(&r.Spec)
	return w.As(user, api.OpServiceUpdate, api.ServiceUpdateParams{Spec: r.Spec, Revision: r.Info.Revision}, nil)
}

func updateMon(t *testing.T, w *World, user, name string, mon api.ServiceMonitorConfig) error {
	t.Helper()
	r := show(t, w, "alice", name)
	return w.As(user, api.OpServiceUpdate, api.ServiceUpdateParams{Spec: r.Spec, Monitor: &mon, Revision: r.Info.Revision}, nil)
}

func TestWhoami(t *testing.T) {
	w := New(t)
	var r api.WhoamiResult
	w.Must("alice", api.OpIdentityWhoami, struct{}{}, &r)
	if !slices.Equal(r.Roles, []string{"admin"}) || r.Account != "alice" {
		t.Fatalf("%+v", r)
	}
	w.Must("bob", api.OpIdentityWhoami, struct{}{}, &r)
	if slices.Contains(r.Roles, "admin") {
		t.Fatalf("bob is admin: %+v", r)
	}
}

func TestServiceLifecycle(t *testing.T) {
	w := New(t)
	w.Permit("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "bob", "web", nil); Code(err) != api.CodeConflict {
		t.Fatalf("second create: %v", err)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	unit, mode, err := w.UnitFiles.Read("web.service")
	if err != nil {
		t.Fatal(err)
	}
	if mode != 0o644 {
		t.Errorf("unit mode %o (units carry no secrets: 0644)", mode)
	}
	for _, want := range []string{"User=ops", "Group=ops", "NoNewPrivileges=yes", `ExecStart="/aircreach/server/web/run"`} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	var info api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.Phase != "running" || !info.Installed || info.Runtime != "systemd" {
		t.Fatalf("%+v", info)
	}
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	w.Must("bob", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	w.Must("bob", api.OpServiceDisable, api.NameParams{Name: "web"}, nil)
	if r := show(t, w, "bob", "web"); *r.Spec.Desired.Enabled || fileState(r.Info) != "disabled" {
		t.Fatalf("after disable: %+v", r.Info)
	}
	w.Must("bob", api.OpServiceEnable, api.NameParams{Name: "web"}, nil)
	if r := show(t, w, "bob", "web"); !*r.Spec.Desired.Enabled || fileState(r.Info) != "enabled" || !r.Plain || r.Stale {
		t.Fatalf("after enable: %+v", r)
	}
	w.Must("bob", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "web"}, nil)
	if _, _, err := w.UnitFiles.Read("web.service"); err == nil {
		t.Fatal("unit still present after uninstall")
	}
	w.Must("bob", api.OpServiceDelete, api.NameParams{Name: "web"}, nil)
	var list api.ServiceListResult
	w.Must("bob", api.OpServiceList, api.Empty{}, &list)
	if len(list.Services) != 0 {
		t.Fatalf("%+v", list)
	}
	var v api.AuditVerifyResult
	w.Must("alice", api.OpAuditExecVerify, struct{}{}, &v)
	if !v.OK || v.Records < 8 {
		t.Fatalf("%+v", v)
	}
}

func TestServiceUpdate(t *testing.T) {
	w := New(t)
	w.Permit("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	// an installed service keeps its unit until the next install
	if err := update(t, w, "bob", "web", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Exec.Argv = append(s.Runtime.Systemd.Exec.Argv, "--verbose")
	}); err != nil {
		t.Fatal(err)
	}
	r := show(t, w, "bob", "web")
	if !r.Stale || len(r.Spec.Runtime.Systemd.Exec.Argv) != 2 {
		t.Fatalf("after update: %+v", r)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	unit, _, _ := w.UnitFiles.Read("web.service")
	if !strings.Contains(string(unit), `"--verbose"`) || show(t, w, "bob", "web").Stale {
		t.Fatalf("reinstall did not apply the update:\n%s", unit)
	}
	// fixed fields
	for _, mut := range []func(*api.ServiceSpec){
		func(s *api.ServiceSpec) { s.Kind = "workspace" },
		func(s *api.ServiceSpec) { s.Runtime.Systemd.Unit.Name = "other.service" },
	} {
		if err := update(t, w, "alice", "web", mut); Code(err) != api.CodeConflict {
			t.Errorf("fixed field changed: %v", err)
		}
	}
	// compare-and-swap on the revision
	cur := show(t, w, "bob", "web")
	if err := w.As("bob", api.OpServiceUpdate, api.ServiceUpdateParams{Spec: cur.Spec, Revision: cur.Info.Revision - 1}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("stale revision accepted: %v", err)
	}
	// a privileged result needs a grant that allows privileged services
	if err := update(t, w, "bob", "web", func(s *api.ServiceSpec) { s.Kind = "server"; s.Runtime.Systemd.Unit.Hardening = "relaxed" }); Code(err) != api.CodeDenied {
		t.Fatalf("bob made the service privileged: %v", err)
	}
	// secrets never enter the contract
	err := update(t, w, "bob", "web", func(s *api.ServiceSpec) { s.Runtime.Systemd.Exec.Env = map[string]string{"API_TOKEN": "hunter2"} })
	if Code(err) != api.CodeSafetyCheck || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("secret env accepted or echoed: %v", err)
	}
}

func TestInstallFailureRollsBack(t *testing.T) {
	w := New(t)
	w.Permit("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	w.Units.FailOn["web.service"] = true
	err := w.As("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	if Code(err) != api.CodeServiceFailed {
		t.Fatalf("want AIR-SERVICE-FAILED, got %v", err)
	}
	if _, _, err := w.UnitFiles.Read("web.service"); err == nil {
		t.Fatal("failed install left the unit file behind")
	}
	var info api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.Installed {
		t.Fatal("installed after failed install")
	}
}

func TestRunAsNeedsAdminApprovalBoundToSpec(t *testing.T) { // SEC-H1
	w := New(t)
	w.Permit("bob", "service.*")
	w.Accounts.AddUser("svcuser")
	if err := create(w, "bob", "api", func(s *api.ServiceSpec) { s.Runtime.Systemd.Run = api.RunIdentity{User: "svcuser", Group: "svcuser"} }); Code(err) != api.CodeDenied {
		t.Fatalf("bob created a privileged service: %v", err)
	}
	if err := create(w, "alice", "api", func(s *api.ServiceSpec) { s.Runtime.Systemd.Run = api.RunIdentity{User: "svcuser", Group: "svcuser"} }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("install without approval: %v", err)
	}
	if err := w.As("bob", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "x"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob approved run-as: %v", err)
	}
	if err := w.As("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "api", User: "ops", Group: "ops", Reason: "x"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("approved an identity the contract does not name: %v", err)
	}
	w.Must("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "needs own uid"}, nil)
	// changing what runs after approval invalidates it
	if err := update(t, w, "alice", "api", func(s *api.ServiceSpec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/other"} }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("install with stale approval: %v", err)
	}
	// changing what is only watched does not
	if err := update(t, w, "alice", "api", func(s *api.ServiceSpec) { s.Runtime.Systemd.Exec.Argv = []string{"/aircreach/server/api/run"} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "again"}, nil)
	if err := update(t, w, "alice", "api", func(s *api.ServiceSpec) { s.ListenPorts = []int{8080}; s.Description = "api" }); err != nil {
		t.Fatal(err)
	}
	// SEC-M2: an exception service's tree must not be writable by ops
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeSafetyCheck {
		t.Fatalf("install over ops-writable tree: %v", err)
	}
	_ = w.Files.SetOwnerMode("/aircreach/server/api", 0o755, 0, 0)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil)
	unit, _, _ := w.UnitFiles.Read("api.service")
	if !strings.Contains(string(unit), "User=svcuser") {
		t.Fatalf("unit:\n%s", unit)
	}
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob stopped privileged service: %v", err)
	}
	if err := w.As("alice", api.OpServiceRunAsRevoke, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("revoked while installed: %v", err)
	}
}

// Deleting a service deletes its grants in the same commit: a later
// service of the same name and contract does not inherit them.
func TestDeleteForgetsApprovals(t *testing.T) {
	w := New(t)
	w.Accounts.AddUser("svcuser")
	runAs := func(s *api.ServiceSpec) { s.Runtime.Systemd.Run = api.RunIdentity{User: "svcuser", Group: "svcuser"} }
	if err := create(w, "alice", "api", runAs); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "own uid"}, nil)
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "api"}, nil)
	if err := create(w, "alice", "api", runAs); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceRunAsRevoke, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("approval survived the delete: %v", err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("install with an inherited approval: %v", err)
	}
}

func TestRunAsRefusesPrivilegedIdentities(t *testing.T) {
	w := New(t)
	for _, c := range []struct{ u, g string }{{"root", "root"}, {"alice", "alice"}, {"ops", "sudo"}, {"ops", "docker"}} {
		err := create(w, "alice", "x", func(s *api.ServiceSpec) { s.Runtime.Systemd.Run = api.RunIdentity{User: c.u, Group: c.g} })
		if Code(err) != api.CodeSafetyCheck && Code(err) != api.CodeInvalid {
			t.Errorf("run-as %s:%s accepted: %v", c.u, c.g, err)
		}
	}
}

func TestRelaxedHardeningNeedsSandboxApproval(t *testing.T) {
	w := New(t)
	if err := create(w, "alice", "jit", nil); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceSandboxGrant, api.GrantSandboxParams{Name: "jit", Reason: "jit"}, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("approved strict hardening: %v", err)
	}
	if err := update(t, w, "alice", "jit", func(s *api.ServiceSpec) { s.Runtime.Systemd.Unit.Hardening = "relaxed" }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "jit"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("relaxed install without approval: %v", err)
	}
	w.Must("alice", api.OpServiceSandboxGrant, api.GrantSandboxParams{Name: "jit", Reason: "jit"}, nil)
	_ = w.Files.SetOwnerMode("/aircreach/server/jit", 0o755, 0, 0)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "jit"}, nil)
	unit, _, _ := w.UnitFiles.Read("jit.service")
	if !strings.Contains(string(unit), "NoNewPrivileges=no") {
		t.Fatalf("unit:\n%s", unit)
	}
}

func TestDependsOnIsStoredNotEnforced(t *testing.T) {
	w := New(t)
	if err := create(w, "alice", "app", func(s *api.ServiceSpec) { s.DependsOn = []string{"nosuchdb"} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "app"}, nil)
	if r := show(t, w, "alice", "app"); strings.Join(r.Spec.DependsOn, ",") != "nosuchdb" {
		t.Fatalf("depends_on: %+v", r.Spec.DependsOn)
	}
	unit, _, _ := w.UnitFiles.Read("app.service")
	if strings.Contains(string(unit), "nosuchdb") {
		t.Fatalf("depends_on reached the unit:\n%s", unit)
	}
	var plan api.PlanResult
	w.Must("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"app"}}, &plan)
	if len(plan.Services) != 1 || len(plan.Services[0].Drift) != 0 {
		t.Fatalf("depends_on produced drift: %+v", plan)
	}
}

func TestRegisteredServicesAreNeverChanged(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "ext", Kind: "server", Ref: sdRef("ext.service"), Paths: []string{"/opt/ext"}}, nil)
	for _, op := range []api.Op{api.OpServiceStart, api.OpServiceStop, api.OpServiceInstall, api.OpServiceEnable} {
		if err := w.As("alice", op, api.NameParams{Name: "ext"}, nil); Code(err) != api.CodeConflict {
			t.Errorf("%s on a registration: %v", op, err)
		}
	}
	// a registration names its runtime object
	if err := w.As("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "bad", Kind: "server", Paths: []string{"/opt/bad"}}, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("registration without a unit: %v", err)
	}
}

// fileState is the unit file state a status reports.
func fileState(info api.ServiceInfo) string {
	if info.Native == nil || info.Native.Systemd == nil {
		return ""
	}
	return info.Native.Systemd.UnitFileState
}
