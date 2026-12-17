//go:build harness

package acceptance

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// M-*: the monitor against the real tree, inotify and a real service.

func monitorItems(t *testing.T) api.MonitorItemsResult {
	t.Helper()
	return decode[api.MonitorItemsResult](t, ok(t, "adm1", "service", "discovery", "items"))
}

func hasItem(col []api.MonitorItem, p string) bool {
	for _, it := range col {
		if it.Path == p {
			return true
		}
	}
	return false
}

func TestM_1_MonitorItemsFindingsAndCheck(t *testing.T) {
	ok(t, "alice", "service", "create", "m1", "--kind", "server", "--exec", helper, "--exec", "accept-listen",
		"--exec", "18091", "--port", "18091", "--yes")
	removeSvc(t, "m1")
	stray := root + "/workspace/m1stray"
	link := root + "/server/m1/escape"
	t.Cleanup(func() { _ = os.RemoveAll(stray); _ = os.Remove(link) })

	// inotify: a new entry is listed within 2 seconds (no scan asked for)
	if err := os.Mkdir(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for !hasItem(monitorItems(t).External, stray) {
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%s not listed within 2s", stray)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := os.Symlink("/etc/shadow", link); err != nil {
		t.Fatal(err)
	}
	ok(t, "adm1", "service", "monitor", "scan")
	it := monitorItems(t)
	if !hasItem(it.Service, root+"/server/m1") || !hasItem(it.System, root+"/.airctl") {
		t.Fatalf("columns: %+v", it)
	}
	// the findings are the control service's: it reads the scan report from
	// the host agent's outbox
	waitFor(t, "symlink_escape for "+link, func() bool {
		return hasFinding(t, "symlink_escape", link)
	})
	deny(t, api.CodeDenied, "bob", "service", "discovery", "items")

	// health check: pass when running and listening (exit 0), fail when
	// stopped (exit 2)
	ok(t, "alice", "service", "install", "m1", "--yes")
	var last result
	waitOr(t, "m1 healthy", func() bool {
		last = as("adm1", "service", "monitor", "check", "m1", "--window", "2")
		return last.Code == 0
	},
		func() string { return last.String() })
	if r := decode[api.MonitorCheckResult](t, last); r.Status != "pass" {
		t.Fatalf("check: %+v", r)
	}
	if _, err := units(t).Stop(context.Background(), "m1.service"); err != nil {
		t.Fatal(err)
	}
	r := as("adm1", "service", "monitor", "check", "m1", "--window", "1")
	if r.Code != 2 || !strings.Contains(r.Out, `"fail"`) {
		t.Fatalf("stopped service: %s", r)
	}
}

func hasFinding(t *testing.T, kind, subject string) bool {
	for _, f := range decode[api.MonitorFindingsResult](t, ok(t, "adm1", "service", "monitor", "findings", "--open")).Findings {
		if f.Kind == kind && f.Subject == subject {
			return true
		}
	}
	return false
}
