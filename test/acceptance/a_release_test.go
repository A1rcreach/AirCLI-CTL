//go:build harness

package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func link(t *testing.T) string {
	t.Helper()
	l, err := os.Readlink("/usr/local/bin/airctl")
	if err != nil {
		return ""
	}
	return l
}

// F-REL-1: upgrade, roll back to the previous Go release, roll back the
// first install (= uninstalled, data kept), install again.
// Runs first (file order a_…): the only snapshot then is the suite set-up install.
func TestF_REL_1_UpgradeRollbackUninstall(t *testing.T) {
	base := link(t)
	unitBefore := readFile(t, "/etc/systemd/system/airctl.service")
	svcBefore := decode[api.ServiceListResult](t, ok(t, "root", "service", "list"))

	out := must(filepath.Join(binDir, "airctl-next"), "admin", "install")
	if !strings.Contains(out, "sha256") || !strings.HasSuffix(link(t), "airctl-1.1.0") {
		t.Fatalf("upgrade: %s link=%s", out, link(t))
	}
	if a, _ := unitState(t, "airctl.service"); a != "active" {
		t.Fatalf("after upgrade: %s", a)
	}
	if n := len(decode[api.ServiceListResult](t, ok(t, "alice", "service", "list")).Services); n != len(svcBefore.Services) {
		t.Fatalf("services after upgrade %d, before %d", n, len(svcBefore.Services))
	}

	ok(t, "root", "admin", "rollback")
	if link(t) != base || readFile(t, "/etc/systemd/system/airctl.service") != unitBefore {
		t.Fatalf("rollback did not restore the previous release (link %s)", link(t))
	}
	ok(t, "alice", "identity", "whoami") // socket activation brings the old version back
	if n := len(decode[api.ServiceListResult](t, ok(t, "alice", "service", "list")).Services); n != len(svcBefore.Services) {
		t.Fatal("data lost by rollback")
	}

	// the first install's snapshot: rolling back leaves the host uninstalled
	ok(t, "root", "admin", "rollback")
	if _, err := os.Lstat("/usr/local/bin/airctl"); err == nil {
		t.Fatal("command link kept after rolling back the first install")
	}
	for _, u := range []string{"airctl.service", "airctl.socket"} {
		if _, err := os.Stat("/etc/systemd/system/" + u); err == nil {
			t.Fatalf("%s kept", u)
		}
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatal("database removed by rollback")
	}

	must(filepath.Join(binDir, "airctl"), "admin", "install")
	ok(t, "alice", "identity", "whoami")
	ok(t, "root", "admin", "uninstall")
	if _, err := os.Lstat("/usr/local/bin/airctl"); err == nil {
		t.Fatal("command link kept after uninstall")
	}
	if r, _ := sh("runuser", "-u", "alice", "--", "/usr/local/lib/airctl/airctl-1.0.0", "identity", "whoami"); !strings.Contains(r, "unavailable") {
		t.Fatalf("after uninstall: %s", r)
	}
	must(filepath.Join(binDir, "airctl"), "admin", "install")
	ok(t, "alice", "identity", "whoami")
	v := decode[api.AuditVerifyResult](t, ok(t, "adm1", "audit", "verify"))
	if !v.OK {
		t.Fatalf("%+v", v)
	}
}
