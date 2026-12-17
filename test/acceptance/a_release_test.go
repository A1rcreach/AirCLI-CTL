//go:build harness

package acceptance

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"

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
	unitBefore := readFile(t, "/etc/systemd/system/airctld.service")
	svcBefore := decode[api.ServiceListResult](t, ok(t, "root", "service", "list"))

	out := must(filepath.Join(binDir, "airctl-next"), "admin", "install")
	if !strings.Contains(out, "sha256") || !strings.HasSuffix(link(t), "airctl-1.1.0") {
		t.Fatalf("upgrade: %s link=%s", out, link(t))
	}
	// the upgrade keeps the operator's gateway program (gateway.program
	// outside the managed directory: nothing downloaded) and the account
	// store as it is (no admin beside adm1, no password reset)
	for _, w := range []string{"gateway program " + gwProgram + ": provided by you", "initial administrator: kept (administrators: adm1)"} {
		if !strings.Contains(out, w) {
			t.Fatalf("upgrade output misses %q:\n%s", w, out)
		}
	}
	if _, err := os.Stat(root + "/.airctl/secrets/admin-initial-password"); err == nil {
		t.Fatal("an upgrade wrote an initial password")
	}
	// everything AirCreach keeps is in its own tree: no /etc/airctl, no
	// /usr/local/libexec/airctl; the units run the release file and name
	// the configuration there
	for _, p := range []string{"/etc/airctl", "/usr/local/libexec/airctl"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s exists", p)
		}
	}
	if u := readFile(t, "/etc/systemd/system/airctld.service"); !strings.Contains(u, root+"/.airctl/bin/airctl-1.1.0 daemon --config "+etcDir+"/config.json") {
		t.Fatalf("host agent unit:\n%s", u)
	}
	if a, _ := unitState(t, "airctld.service"); a != "active" {
		t.Fatalf("after upgrade: %s", a)
	}
	if n := len(decode[api.ServiceListResult](t, ok(t, "alice", "service", "list")).Services); n != len(svcBefore.Services) {
		t.Fatalf("services after upgrade %d, before %d", n, len(svcBefore.Services))
	}

	ok(t, "root", "admin", "rollback")
	if link(t) != base || readFile(t, "/etc/systemd/system/airctld.service") != unitBefore {
		t.Fatalf("rollback did not restore the previous release (link %s)", link(t))
	}
	ok(t, "alice", "health") // socket activation brings the old version back
	if n := len(decode[api.ServiceListResult](t, ok(t, "alice", "service", "list")).Services); n != len(svcBefore.Services) {
		t.Fatal("data lost by rollback")
	}

	// the first install's snapshot: rolling back leaves the host uninstalled
	ok(t, "root", "admin", "rollback")
	if _, err := os.Lstat("/usr/local/bin/airctl"); err == nil {
		t.Fatal("command link kept after rolling back the first install")
	}
	for _, u := range []string{"airctld.service", "airctld.socket"} {
		if _, err := os.Stat("/etc/systemd/system/" + u); err == nil {
			t.Fatalf("%s kept", u)
		}
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatal("database removed by rollback")
	}

	must(filepath.Join(binDir, "airctl"), "admin", "install")
	ok(t, "alice", "health")
	ok(t, "root", "admin", "uninstall")
	if _, err := os.Lstat("/usr/local/bin/airctl"); err == nil {
		t.Fatal("command link kept after uninstall")
	}
	if r, _ := sh("runuser", "-u", "alice", "--", path.Join(layout.Layout{Root: root}.Bin(), "airctl-1.0.0"), "health"); !strings.Contains(strings.ToLower(r), "unavailable") {
		t.Fatalf("after uninstall: %s", r)
	}
	must(filepath.Join(binDir, "airctl"), "admin", "install")
	ok(t, "alice", "health")
	v := decode[api.AuditVerifyResult](t, ok(t, "adm1", "audit", "exec", "verify"))
	if !v.OK {
		t.Fatalf("%+v", v)
	}
}
