//go:build harness

package acceptance

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

// setupACBKPolicy creates a Hub-local filesystem target (hub_relay) and an
// enabled service_docker policy for svcName; returns the policy ID.
func setupACBKPolicy(t *testing.T, svcName, targetDir string) string {
	t.Helper()
	tgFile := filepath.Join(os.TempDir(), "acbk-tg-"+svcName+".json")
	tg := map[string]any{
		"name": "fs-" + svcName, "kind": "filesystem",
		"config":              map[string]any{"path": targetDir, "prefix": "svc"},
		"generate_target_key": true, "transfer_mode": "hub_relay",
		"network_scope": "private_allowed", "conditional_create": "required",
		"retention_lock": map[string]any{"mode": "none"}, "enabled": true,
	}
	b, _ := json.Marshal(tg)
	if err := os.WriteFile(tgFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	tgOut := decode[api.BackupTargetInfo](t, ok(t, "adm1", "backup", "target", "create", "--file", tgFile, "--yes"))

	polFile := filepath.Join(os.TempDir(), "acbk-pol-"+svcName+".json")
	pol := map[string]any{
		"name": "pol-" + svcName, "source_kind": "service_docker",
		"source_spec": map[string]any{"service_name": svcName},
		"target_id":   tgOut.ID, "schedule_expr": "@daily", "timezone": "UTC",
		"misfire_policy": "skip", "retention": map[string]any{"keep_last": 5, "min_keep": 1},
		"restore_drill_days": 0, "failure_alert_threshold": 1, "enabled": true,
	}
	pb, _ := json.Marshal(pol)
	if err := os.WriteFile(polFile, pb, 0o600); err != nil {
		t.Fatal(err)
	}
	pOut := decode[api.BackupPolicyInfo](t, ok(t, "adm1", "backup", "policy", "create", "--file", polFile, "--yes"))
	return pOut.ID
}

func createDemo(t *testing.T, name string) {
	ok(t, "alice", "service", "create", name, "--exec", "/usr/bin/sleep", "--exec", "infinity",
		"--rw-path", "data", "--yes")
}

func TestF_SVC_1to3_Lifecycle(t *testing.T) {
	createDemo(t, "demo")
	if m, o := stat(t, root+"/services/demo"); m != 0o2770 || o != "root:ops" {
		t.Fatalf("service dir %o %s", m, o)
	}
	ok(t, "alice", "service", "install", "demo", "--yes")
	if a, f := unitState(t, "demo.service"); a != "active" || f != "enabled" {
		t.Fatalf("after install: %s %s", a, f)
	}
	// F-SVC-2
	ok(t, "alice", "service", "stop", "demo", "--yes")
	if a, _ := unitState(t, "demo.service"); a != "inactive" {
		t.Fatalf("after stop: %s", a)
	}
	ok(t, "alice", "service", "start", "demo", "--yes")
	ok(t, "alice", "service", "restart", "demo", "--yes")
	st := decode[api.ServiceInfo](t, ok(t, "bob", "service", "status", "demo"))
	if st.Phase != "running" || !st.Installed {
		t.Fatalf("%+v", st)
	}
	// F-SVC-3
	ok(t, "alice", "service", "uninstall", "demo", "--yes")
	for _, p := range []string{"/etc/systemd/system/demo.service", "/etc/systemd/system/demo.service.d"} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s kept after uninstall", p)
		}
	}
	st = decode[api.ServiceInfo](t, ok(t, "alice", "service", "status", "demo"))
	if st.Installed {
		t.Fatalf("record after uninstall: %+v", st)
	}
	if st, err := units(t).Status(context.Background(), "demo.service"); err == nil && st.LoadState != "not-found" {
		t.Fatalf("systemd still knows demo.service after uninstall: %+v", st)
	}
	ok(t, "alice", "service", "delete", "demo", "--yes")
	deny(t, api.CodeNotFound, "alice", "service", "status", "demo")
}

// The service contract end to end on real systemd: update while
// installed, show reports the stale unit, reinstall applies it, enable
// and disable record intent, uninstall leaves systemd without the unit.
func TestF_SVC_8_Contract(t *testing.T) {
	createDemo(t, "ct")
	deny(t, api.CodeConflict, "alice", "service", "create", "ct", "--exec", "/usr/bin/true", "--yes")
	ok(t, "alice", "service", "install", "ct", "--yes")
	if r := updateSpec(t, "alice", "ct", func(s *api.ServiceSpec) { s.Runtime.Systemd.Exec.Argv = []string{"/usr/bin/sleep", "1001"} }); r.Code != 0 {
		t.Fatalf("update: %s", r)
	}
	if sh := decode[api.ServiceShowResult](t, ok(t, "bob", "service", "show", "ct")); !sh.Stale || !sh.Plain {
		t.Fatalf("show after update: %+v", sh)
	}
	ok(t, "alice", "service", "install", "ct", "--yes")
	if !strings.Contains(readFile(t, "/etc/systemd/system/ct.service.d/50-airctl.conf"), "1001") {
		t.Fatal("reinstall did not apply the update")
	}
	if m, _ := stat(t, "/etc/systemd/system/ct.service.d/50-airctl.conf"); m != 0o644 {
		t.Fatalf("unit mode %o", m)
	}
	ok(t, "alice", "service", "disable", "ct", "--yes")
	if _, f := unitState(t, "ct.service"); f != "disabled" {
		t.Fatalf("after disable: %s", f)
	}
	ok(t, "alice", "service", "enable", "ct", "--yes")
	if _, f := unitState(t, "ct.service"); f != "enabled" {
		t.Fatalf("after enable: %s", f)
	}
	sh := decode[api.ServiceShowResult](t, ok(t, "bob", "service", "show", "ct"))
	if sh.Stale || sh.Spec.Desired.Enabled == nil || !*sh.Spec.Desired.Enabled {
		t.Fatalf("show after enable: %+v", sh)
	}
	// reconcile.status is what the control service's last pass persisted; the
	// host agent's events for the reinstall and the enable trigger a pass (the
	// fallback period is minutes, so converging here proves the trigger)
	var rs api.ReconcileStatusResult
	wait.EventuallyWithin(t, "ct drift cleared after enable", 10*time.Second, func() bool {
		rs = decode[api.ReconcileStatusResult](t, ok(t, "bob", "reconcile", "status", "ct"))
		return rs.Drifted == 0
	})
	ok(t, "alice", "service", "stop", "ct", "--yes")
	ok(t, "alice", "service", "uninstall", "ct", "--yes")
	if st, err := units(t).Status(context.Background(), "ct.service"); err == nil && st.LoadState != "not-found" {
		t.Fatalf("systemd still knows ct.service: %+v", st)
	}
	ok(t, "alice", "service", "delete", "ct", "--yes")
}

// What a service cannot do now is refused with AIR-UNSUPPORTED and the
// reason status reports: start while running, reload without
// ExecReload=; stats samples the running service.
func TestF_SVC_9_Capabilities(t *testing.T) {
	createDemo(t, "cap")
	ok(t, "alice", "service", "install", "cap", "--yes")
	st := decode[api.ServiceInfo](t, ok(t, "bob", "service", "status", "cap"))
	if st.Phase != "running" || st.Capabilities == nil || st.Capabilities.Ops["start"].OK || st.Capabilities.Ops["reload"].OK || !st.Capabilities.Ops["stop"].OK {
		t.Fatalf("status: %+v", st)
	}
	deny(t, api.CodeUnsupported, "alice", "service", "start", "cap", "--yes")
	deny(t, api.CodeUnsupported, "alice", "service", "reload", "cap", "--yes")
	s := decode[api.Sample](t, ok(t, "bob", "service", "stats", "cap"))
	if s.At <= 0 || s.CPUNanos == 0 || s.NetRx != -1 || s.NetTx != -1 {
		t.Fatalf("stats: %+v", s)
	}
	ok(t, "alice", "service", "uninstall", "cap", "--yes")
	ok(t, "alice", "service", "delete", "cap", "--yes")
}

// service.candidates lists the units no service records; airctl's own
// unit is blocked.
func TestF_SVC_4_Candidates(t *testing.T) {
	r := decode[api.CandidatesResult](t, ok(t, "adm1", "service", "candidates"))
	blocked := map[string]string{}
	for _, c := range r.Candidates {
		blocked[c.Ref.Systemd.Unit] = c.Blocked.Key
	}
	if b, ok := blocked["dbus.service"]; !ok || b != "" {
		t.Fatalf("dbus.service: %q (listed %v)", b, ok)
	}
	if blocked["airctld.service"] == "" {
		t.Fatal("the host agent's own unit is adoptable")
	}
	deny(t, api.CodeDenied, "bob", "service", "candidates")
}

// An adopted vendor unit is overridden by airctl's drop-in only: the
// unit file is never written, and uninstall removes the drop-in so the
// unit runs with its vendor settings again.
func TestF_SVC_5_AdoptOverridesWithDropIn(t *testing.T) {
	orig := "[Service]\nExecStart=/usr/bin/sleep infinity\n"
	writeUnit(t, "ext5.service", orig)
	deny(t, api.CodeConflict, "alice", "service", "create", "ext5", "--exec", "/usr/bin/true", "--yes")
	ok(t, "adm1", "service", "create", "ext5", "--exec", "/usr/bin/sleep", "--exec", "1000", "--yes")
	deny(t, api.CodeConflict, "adm1", "service", "install", "ext5", "--yes") // never over an unadopted unit
	deny(t, api.CodeDenied, "alice", "service", "adopt", "ext5.service", "--name", "ext5", "--yes")
	ok(t, "adm1", "service", "adopt", "ext5.service", "--name", "ext5", "--yes")
	ok(t, "adm1", "service", "install", "ext5", "--yes")
	if readFile(t, "/etc/systemd/system/ext5.service") != orig {
		t.Fatal("install wrote the vendor unit")
	}
	drop := readFile(t, "/etc/systemd/system/ext5.service.d/50-airctl.conf")
	if !strings.Contains(drop, "ExecStart=\nExecStart=") || !strings.Contains(drop, "Environment=\n") {
		t.Fatalf("drop-in does not reset list settings:\n%s", drop)
	}
	if st, err := units(t).Status(context.Background(), "ext5.service"); err != nil || strings.Join(st.ExecStart, " ") != "/usr/bin/sleep 1000" {
		t.Fatalf("drop-in ExecStart not in effect: %v %v", st.ExecStart, err)
	}
	// the restart choice (D-11): without a terminal and without a flag
	// the CLI refuses (usage error), nothing changes
	if r := as("adm1", "service", "uninstall", "ext5", "--yes"); r.Code != 2 || !exists("/etc/systemd/system/ext5.service.d/50-airctl.conf") {
		t.Fatalf("uninstall of an adopted unit without --restart/--no-restart: %s", r)
	}
	before, _ := units(t).Status(context.Background(), "ext5.service")
	ok(t, "adm1", "service", "uninstall", "ext5", "--restart", "--yes")
	if after, _ := units(t).Status(context.Background(), "ext5.service"); after.MainPID == 0 || after.MainPID == before.MainPID {
		t.Fatalf("--restart: main pid %d → %d", before.MainPID, after.MainPID)
	}
	if _, err := os.Stat("/etc/systemd/system/ext5.service.d"); err == nil {
		t.Fatal("drop-in directory kept")
	}
	if readFile(t, "/etc/systemd/system/ext5.service") != orig {
		t.Fatal("vendor unit changed by uninstall")
	}
	if a, _ := unitState(t, "ext5.service"); a != "active" {
		t.Fatalf("vendor unit not running again: %s", a)
	}
	_, _ = units(t).Stop(context.Background(), "ext5.service")
}

// A native service has no vendor unit and systemd does not load a unit
// that has drop-ins only, so airctl writes a minimal base unit (marker,
// Description, [Install]); every setting is in the drop-in.
func TestF_SVC_10_NativeServiceBaseAndDropIn(t *testing.T) {
	ok(t, "alice", "service", "create", "nb7", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--yes")
	ok(t, "alice", "service", "install", "nb7", "--yes")
	base := readFile(t, "/etc/systemd/system/nb7.service")
	if !strings.HasPrefix(base, "# airctl base unit") || strings.Contains(base, "[Service]") {
		t.Fatalf("base unit:\n%s", base)
	}
	st, err := units(t).Status(context.Background(), "nb7.service")
	if err != nil || st.LoadState != "loaded" || st.FragmentPath != "/etc/systemd/system/nb7.service" ||
		!slices.Contains(st.DropInPaths, "/etc/systemd/system/nb7.service.d/50-airctl.conf") {
		t.Fatalf("unit %+v %v", st, err)
	}
	ok(t, "alice", "service", "enable", "nb7", "--yes")
	ok(t, "alice", "service", "uninstall", "nb7", "--yes")
	ok(t, "alice", "service", "delete", "nb7", "--yes")
}

func TestF_SVC_6_Backup(t *testing.T) {
	createDemo(t, "bk")
	targetDir := root + "/.airctl/backups/targets/bk"
	must("mkdir", "-p", targetDir)
	policyID := setupACBKPolicy(t, "bk", targetDir)
	ok(t, "alice", "service", "backup", "bk", "--policy", policyID, "--yes")
	var arch []string
	_ = filepath.Walk(targetDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() && strings.HasSuffix(p, ".acbk") {
			arch = append(arch, p)
		}
		return nil
	})
	if len(arch) != 1 {
		t.Fatalf("expected one .acbk under %s, got %v", targetDir, arch)
	}
	if m, _ := stat(t, arch[0]); m&0o077 != 0 {
		t.Fatalf("acbk permissions too open: %o", m)
	}
}

func TestF_SVC_7_Logs(t *testing.T) {
	// Type=simple + Restart=no with a one-shot exec exits at once; install's
	// start check then fails (same rule as crash-recovery deadDropIn). Keep a
	// long-running process that prints the line, then sleeps.
	ok(t, "alice", "service", "create", "lg", "--exec", "/bin/sh", "--exec", "-c",
		"--exec", "echo hello-from-lg; exec sleep infinity", "--yes")
	ok(t, "alice", "service", "install", "lg", "--yes")
	wait.EventuallyWithin(t, "log line hello-from-lg", 5*time.Second, func() bool {
		l := decode[api.LogsResult](t, ok(t, "bob", "service", "logs", "lg"))
		return strings.Contains(logText(l), "hello-from-lg")
	})
}

func TestF_USR_1_2_Users(t *testing.T) {
	deny(t, api.CodeDenied, "alice", "host-user", "create", "carol", "--yes")
	ok(t, "adm1", "host-user", "create", "carol", "--yes")
	ok(t, "adm1", "host-user", "create", "robo", "--kind", "bot", "--yes")
	if g := must("id", "-nG", "robo"); !strings.Contains(g, "bots") {
		t.Fatalf("robo groups %s", g)
	}
	ok(t, "adm1", "host-user", "disable", "carol", "--yes")
	if s := must("getent", "passwd", "carol"); !strings.HasSuffix(strings.TrimSpace(s), "nologin") {
		t.Fatalf("disabled shell: %s", s)
	}
	ok(t, "adm1", "host-user", "enable", "carol", "--yes")
	// F-USR-2
	ok(t, "adm1", "host-user", "sudo", "grant", "carol", "--yes")
	if g := must("id", "-nG", "carol"); !strings.Contains(g, "sudo") {
		t.Fatalf("carol groups %s", g)
	}
	if _, err := os.Stat("/etc/sudoers.d/airctl-carol"); err != nil {
		t.Fatal(err)
	}
	must("visudo", "-cq")
	ok(t, "adm1", "host-user", "sudo", "revoke", "carol", "--yes")
	if _, err := os.Stat("/etc/sudoers.d/airctl-carol"); err == nil {
		t.Fatal("drop-in kept")
	}
	ok(t, "adm1", "host-user", "delete", "carol", "--yes")
	if _, err := sh("id", "carol"); err == nil {
		t.Fatal("carol still exists")
	}
	shown := decode[api.UserInfo](t, ok(t, "adm1", "host-user", "show", "bob"))
	if !shown.Manageable {
		t.Fatalf("unregistered login user %+v", shown)
	}
	deny(t, api.CodeDenied, "adm1", "host-user", "delete", "root", "--yes")
}

func TestF_GRP_1_Groups(t *testing.T) {
	ok(t, "adm1", "group", "create", "team", "--yes")
	ok(t, "adm1", "group", "member", "add", "team", "alice", "--yes")
	if g := must("getent", "group", "team"); !strings.Contains(g, "alice") {
		t.Fatal(g)
	}
	ok(t, "adm1", "group", "member", "remove", "team", "alice", "--yes")
	ok(t, "adm1", "group", "delete", "team", "--yes")
	if _, err := sh("getent", "group", "team"); err == nil {
		t.Fatal("group kept")
	}
}

func TestF_KEY_1_2_Keys(t *testing.T) {
	ok(t, "adm1", "host-user", "create", "kuser", "--yes")
	if r := as("kuser", "sshkey", "list", "kuser"); r.Code == 0 || !r.Has(api.CodeDenied) {
		t.Fatalf("a uid bound to no account: %s", r)
	}
	ok(t, "adm1", "identity", "account", "create", "kuser", "--role", "member", "--host", "kuser", "--yes")
	deny(t, api.CodeDenied, "kuser", "sshkey", "add", "kuser", "--key", keyA, "--name", "a", "--yes")
	ok(t, "adm1", "sshkey", "add", "kuser", "--key", keyA, "--name", "a", "--yes")
	keys := decode[[]api.SSHKeyInfo](t, ok(t, "adm1", "sshkey", "list", "kuser"))
	if len(keys) != 1 {
		t.Fatalf("%+v", keys)
	}
	fp := keys[0].Fingerprint
	deny(t, api.CodeConflict, "adm1", "sshkey", "disable", "kuser", fp, "--yes") // last active key
	ok(t, "adm1", "sshkey", "add", "kuser", "--key", keyB, "--name", "b", "--yes")
	ok(t, "adm1", "sshkey", "disable", "kuser", fp, "--yes")
	ok(t, "adm1", "sshkey", "enable", "kuser", fp, "--yes")
	ok(t, "adm1", "sshkey", "rotate", "kuser", "--old", fp,
		"--key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA3Rd2rWl1p5GjwBdZbGSn9Uv8lU+V3HUv8b1Xb8l6yI c@x", "--yes")
	ak := readFile(t, "/home/kuser/.ssh/authorized_keys")
	if strings.Contains(ak, "AAAAIOMqq") || !strings.Contains(ak, "AAAAIA3Rd") {
		t.Fatalf("rotate:\n%s", ak)
	}
	// external keys are listed read-only
	f, _ := os.OpenFile("/home/kuser/.ssh/authorized_keys", os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGl5qbcsU8lG9M5KZp6Eo5cZ4pR2I2pXx3Yxw0hE2qZr ext@x\n")
	f.Close()
	for _, k := range decode[[]api.SSHKeyInfo](t, ok(t, "adm1", "sshkey", "list", "kuser")) {
		if k.Comment == "ext@x" {
			if k.Managed {
				t.Fatal("external key marked managed")
			}
			deny(t, api.CodeDenied, "adm1", "sshkey", "revoke", "kuser", k.Fingerprint, "--yes")
		}
	}
	// F-KEY-2
	g := decode[api.SSHKeyGenerateResult](t, ok(t, "adm1", "sshkey", "generate", "kuser", "--name", "gen", "--yes"))
	if m, o := stat(t, g.PrivatePath); m != 0o600 || o != "root:root" {
		t.Fatalf("private key %o %s", m, o)
	}
	ok(t, "adm1", "sshkey", "prune", "kuser", "--yes")
	if _, err := os.Stat(g.PrivatePath); err == nil {
		t.Fatal("private key kept after cleanup")
	}
}

func TestF_SSHD_1(t *testing.T) {
	ok(t, "adm1", "sshd", "set", "PasswordAuthentication", "no", "--yes")
	dropin := "/etc/ssh/sshd_config.d/10-airctl.conf"
	before := readFile(t, dropin)
	if !strings.Contains(before, "PasswordAuthentication no") {
		t.Fatal(before)
	}
	deny(t, api.CodeInvalid, "adm1", "sshd", "set", "Match", "all", "--yes")
	deny(t, api.CodeDenied, "alice", "sshd", "set", "PasswordAuthentication", "yes", "--yes")
	// a value sshd -t rejects is rolled back
	r := as("adm1", "sshd", "set", "MaxAuthTries", "-5", "--yes")
	if r.Code == 0 {
		t.Fatalf("invalid value accepted: %s", r)
	}
	if readFile(t, dropin) != before {
		t.Fatal("drop-in not restored")
	}
	must("/usr/sbin/sshd", "-t")
	show := ok(t, "bob", "sshd", "show")
	if !strings.Contains(strings.ToLower(show.Out), "passwordauthentication") {
		t.Fatal(show.Out)
	}
}

func TestF_APT_1(t *testing.T) {
	deny(t, api.CodeDenied, "alice", "apt", "install", "jq", "--yes")
	_ = os.Remove(aptLog)
	ok(t, "adm1", "apt", "install", "jq", "--yes")
	if l := readFile(t, aptLog); !strings.Contains(l, "install -y --no-install-recommends -- jq") {
		t.Fatalf("apt-get argv %q", l)
	}
	if r := as("adm1", "apt", "install", "failpkg", "--yes"); r.Code == 0 {
		t.Fatalf("failed apt reported success: %s", r)
	}
}

func TestF_EVT_1_Follow(t *testing.T) {
	createDemo(t, "ev")
	ok(t, "alice", "service", "install", "ev", "--yes")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, w := io.Pipe()
	follow, err := execx.Start(ctx, argv("runuser", "-u", "bob", "--", "/usr/local/bin/airctl", "--json", "events", "--follow", "-n", "0"), execx.Options{Env: os.Environ(), Stdout: w})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = follow.Wait(); _ = w.Close() }()
	// closing the reader ends the copy into the pipe, so Wait returns
	defer func() { cancel(); _ = out.Close(); _ = follow.Wait() }()
	// Real delay so the follow stream is attached before the stop event is published.
	time.Sleep(500 * time.Millisecond)
	ok(t, "alice", "service", "stop", "ev", "--yes")
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "ev.service") && strings.Contains(line, "inactive") {
			return
		}
	}
	t.Fatal("no inactive event for ev.service")
}

func TestF_HLT_1_Health(t *testing.T) {
	h := decode[api.HealthResult](t, ok(t, "bob", "health"))
	if h.Unfinished != 0 || h.AuditChain != "ok" {
		t.Fatalf("%+v", h)
	}
}
