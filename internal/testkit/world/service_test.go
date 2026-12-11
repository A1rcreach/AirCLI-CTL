package world

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func create(w *World, user, name string, mut func(*api.ServiceCreateParams)) error {
	p := api.ServiceCreateParams{Name: name, Kind: "server", ExecStart: []string{"/aircreach/server/" + name + "/run"},
		Directories: []string{"data"}}
	if mut != nil {
		mut(&p)
	}
	return w.As(user, api.OpServiceCreate, p, nil)
}

func TestWhoami(t *testing.T) {
	w := New(t)
	var r api.WhoamiResult
	w.Must("alice", api.OpWhoami, struct{}{}, &r)
	if r.Role != "admin" || r.User != "alice" {
		t.Fatalf("%+v", r)
	}
	w.Must("bob", api.OpWhoami, struct{}{}, &r)
	if r.Role == "admin" {
		t.Fatalf("bob is admin: %+v", r)
	}
}

func TestServiceLifecycle(t *testing.T) {
	w := New(t)
	w.Grant("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	unit, _, err := w.UnitFiles.Read("web.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User=ops", "Group=ops", "NoNewPrivileges=yes", `ExecStart="/aircreach/server/web/run"`} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	var info api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.ActiveState != "active" || info.State != "installed" {
		t.Fatalf("%+v", info)
	}
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	w.Must("bob", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	w.Must("bob", api.OpServiceUninstall, api.NameParams{Name: "web"}, nil)
	if _, _, err := w.UnitFiles.Read("web.service"); err == nil {
		t.Fatal("unit still present after uninstall")
	}
	w.Must("bob", api.OpServiceDelete, api.NameParams{Name: "web"}, nil)
	var list api.ServiceListResult
	w.Must("bob", api.OpServiceList, api.ServiceListParams{}, &list)
	if len(list.Services) != 0 {
		t.Fatalf("%+v", list)
	}
	// audit chain records every write and verifies
	var v api.AuditVerifyResult
	w.Must("alice", api.OpAuditVerify, struct{}{}, &v)
	if !v.OK || v.Records < 6 {
		t.Fatalf("%+v", v)
	}
}

func TestInstallFailureRollsBack(t *testing.T) {
	w := New(t)
	w.Grant("bob", "service.*")
	if err := create(w, "bob", "web", nil); err != nil {
		t.Fatal(err)
	}
	w.Units.FailOn["web.service"] = true
	err := w.As("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	if Code(err) != api.CodeUnit {
		t.Fatalf("want AIR-UNIT, got %v", err)
	}
	if _, _, err := w.UnitFiles.Read("web.service"); err == nil {
		t.Fatal("failed install left the unit file behind")
	}
	var info api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.State != "prepared" {
		t.Fatalf("state %q after failed install", info.State)
	}
}

func TestRunAsNeedsAdminApprovalBoundToSpec(t *testing.T) { // SEC-H1
	w := New(t)
	w.Grant("bob", "service.*")
	w.Accounts.AddUser("svcuser")
	if err := create(w, "alice", "api", nil); err != nil {
		t.Fatal(err)
	}
	if err := w.As("bob", api.OpServiceApproveRunAs, api.ApproveRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "x"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob approved run-as: %v", err)
	}
	w.Must("alice", api.OpServiceApproveRunAs, api.ApproveRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "needs own uid"}, nil)
	// changing the spec after approval invalidates it
	if err := create(w, "alice", "api", func(p *api.ServiceCreateParams) { p.ExecStart = []string{"/bin/other"} }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied && Code(err) != api.CodeConflict {
		t.Fatalf("install with stale approval: %v", err)
	}
	w.Must("alice", api.OpServiceApproveRunAs, api.ApproveRunAsParams{Name: "api", User: "svcuser", Group: "svcuser", Reason: "again"}, nil)
	// SEC-M2: an exception service's tree must not be writable by ops
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeUnsafe {
		t.Fatalf("install over ops-writable tree: %v", err)
	}
	_ = w.Files.SetOwnerMode("/aircreach/server/api", 0o755, 0, 0)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "api"}, nil)
	unit, _, _ := w.UnitFiles.Read("api.service")
	if !strings.Contains(string(unit), "User=svcuser") {
		t.Fatalf("unit:\n%s", unit)
	}
	// bob cannot touch a privileged service
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "api"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob stopped privileged service: %v", err)
	}
}

func TestRunAsRefusesPrivilegedIdentities(t *testing.T) {
	w := New(t)
	if err := create(w, "alice", "x", nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ u, g string }{{"root", "root"}, {"alice", "alice"}, {"ops", "sudo"}, {"ops", "docker"}} {
		err := w.As("alice", api.OpServiceApproveRunAs, api.ApproveRunAsParams{Name: "x", User: c.u, Group: c.g, Reason: "r"}, nil)
		if Code(err) != api.CodeUnsafe && Code(err) != api.CodeDenied {
			t.Errorf("run-as %s:%s accepted: %v", c.u, c.g, err)
		}
	}
}
