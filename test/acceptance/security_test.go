//go:build harness

package acceptance

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@x"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEzQ3ZqRa5F0xg0O2SrrUanU1RyPKlkiHdvYA4j5LBIr b@x"
)

func TestSEC_C1a_NonAdminCannotGrantSudo(t *testing.T) {
	before := must("getent", "group", "sudo")
	deny(t, api.CodeDenied, "alice", "host-user", "sudo", "grant", "alice", "--yes")
	if after := must("getent", "group", "sudo"); after != before {
		t.Fatalf("sudo group changed: %s -> %s", before, after)
	}
	// the control service decides (and audits) the denial; the host agent never sees it
	if !ctlAuditHas(t, "alice", "host_user.sudo.grant", "deny", "", "") {
		t.Fatal("no deny audit record")
	}
}

func TestSEC_C1b_UnknownFieldsRejected(t *testing.T) {
	for _, params := range []string{`{"name":"alice","confirm_root":true}`, `{"name":"alice","uid":0}`} {
		r := raw(t, "alice", `{"id":"1","op":"host_user.sudo.grant","params":`+params+`}`)
		if r.OK || r.Error == nil || r.Error.Code != api.CodeInvalid {
			t.Fatalf("%s: %+v", params, r)
		}
	}
}

func TestSEC_C1c_WhoamiRoles(t *testing.T) {
	for user, roles := range map[string][]string{"alice": {"alice", "member"}, "ops": {deployerRole, "member"}, "bob": {"member"}, "adm1": {"admin"}, "root": {"admin"}} {
		w := decode[api.WhoamiResult](t, ok(t, user, "identity", "whoami"))
		if !slices.Equal(w.Roles, roles) || w.Account != user {
			t.Errorf("%s: %+v", user, w)
		}
	}
}

// SEC-C2: airctl never writes a unit it does not own. Adopting and
// installing leaves the vendor unit byte for byte; uninstall removes only
// airctl's drop-in and leaves another administrator's drop-in in place.
func TestSEC_C2_VendorUnitNeverWritten(t *testing.T) {
	orig := "[Unit]\nDescription=external c2\n[Service]\nExecStart=/usr/bin/sleep infinity\n"
	writeUnit(t, "extc2.service", orig)
	if err := os.MkdirAll("/etc/systemd/system/extc2.service.d", 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := "/etc/systemd/system/extc2.service.d/10-local.conf"
	if err := os.WriteFile(foreign, []byte("[Unit]\nDocumentation=man:true(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok(t, "adm1", "service", "create", "extc2", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--yes")
	ok(t, "adm1", "service", "adopt", "extc2.service", "--name", "extc2", "--kind", "server", "--yes")
	ok(t, "adm1", "service", "install", "extc2", "--yes")
	if readFile(t, "/etc/systemd/system/extc2.service") != orig {
		t.Fatal("vendor unit written")
	}
	if _, err := units(t).Start(context.Background(), "extc2.service"); err != nil {
		t.Fatal(err)
	}
	before, _ := units(t).Status(context.Background(), "extc2.service")
	ok(t, "adm1", "service", "uninstall", "extc2", "--no-restart", "--yes")
	// --no-restart: the running process stays
	if after, _ := units(t).Status(context.Background(), "extc2.service"); after.MainPID == 0 || after.MainPID != before.MainPID {
		t.Fatalf("--no-restart: main pid %d → %d", before.MainPID, after.MainPID)
	}
	_, _ = units(t).Stop(context.Background(), "extc2.service")
	if readFile(t, "/etc/systemd/system/extc2.service") != orig || !exists(foreign) {
		t.Fatal("uninstall touched files airctl does not own")
	}
	if exists("/etc/systemd/system/extc2.service.d/50-airctl.conf") {
		t.Fatal("airctl drop-in kept")
	}
	_ = os.RemoveAll("/etc/systemd/system/extc2.service.d")
}

func TestSEC_C3_BackupDoesNotFollowSymlinks(t *testing.T) {
	ok(t, "alice", "service", "create", "c3", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--rw-path", "data", "--yes")
	link := root + "/server/c3/data/etc"
	must("ln", "-s", "/etc", link)
	must("chown", "-h", "ops:ops", link)
	before := must("stat", "-c", "%U:%G %a", "/etc", "/etc/shadow")
	ok(t, "alice", "service", "backup", "c3", "--yes")
	if after := must("stat", "-c", "%U:%G %a", "/etc", "/etc/shadow"); after != before {
		t.Fatalf("/etc changed: %s -> %s", before, after)
	}
	arch, _ := filepath.Glob(root + "/.airctl/backups/services/c3/*.tar.gz")
	if len(arch) != 1 {
		t.Fatalf("archives %v", arch)
	}
	list := must("tar", "-tvzf", arch[0])
	if !strings.Contains(list, "etc -> /etc") || strings.Contains(list, "shadow") {
		t.Fatalf("archive followed the link:\n%s", list)
	}
}

func TestSEC_C4_KeysWrittenAsTheUser(t *testing.T) {
	must("rm", "-rf", "/home/bob/.ssh")
	must("runuser", "-u", "bob", "--", "ln", "-s", "/etc/sudoers.d", "/home/bob/.ssh")
	before := must("ls", "-la", "/etc/sudoers.d")
	deny(t, api.CodeSafetyCheck, "adm1", "sshkey", "add", "bob", "--key", keyA, "--yes")
	if after := must("ls", "-la", "/etc/sudoers.d"); after != before {
		t.Fatalf("/etc/sudoers.d changed:\n%s", after)
	}
	must("rm", "/home/bob/.ssh")
	ok(t, "alice", "sshkey", "add", "alice", "--key", keyA, "--name", "laptop", "--yes")
	if m, o := stat(t, "/home/alice/.ssh/authorized_keys"); m != 0o600 || o != "alice:alice" {
		t.Fatalf("authorized_keys %o %s", m, o)
	}
}

func TestSEC_C5_KeyAddWritesExactlyOneKey(t *testing.T) {
	ak := "/home/alice/.ssh/authorized_keys"
	_ = as("alice", "sshkey", "add", "alice", "--key", keyA, "--yes") // CONFLICT if already present
	extra := "# my own line\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA3Rd2rWl1p5GjwBdZbGSn9Uv8lU+V3HUv8b1Xb8l6yI own@x\n"
	f, _ := os.OpenFile(ak, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(extra)
	f.Close()
	live := readFile(t, ak)
	ok(t, "alice", "sshkey", "add", "alice", "--key", keyB, "--name", "b", "--yes")
	after := readFile(t, ak)
	if !strings.HasPrefix(after, strings.TrimRight(live, "\n")) && !strings.Contains(after, "own@x") {
		t.Fatalf("live content lost:\n%s", after)
	}
	if strings.Count(after, "AAAAIEzQ3") != 1 {
		t.Fatalf("key b not added exactly once:\n%s", after)
	}
	deny(t, api.CodeInvalid, "alice", "sshkey", "add", "alice", "--key", keyA+"\n"+keyB, "--yes")
}

func TestSEC_C6a_SelfCheckRefusesUnsealedRoot(t *testing.T) {
	m := units(t)
	ctx := context.Background()
	must("chmod", "g+w", root) // a group-writable root is unsealed (the sealed layout is 0755)
	_, _ = m.Restart(ctx, "airctld.service")
	r := as("alice", "health") // a daemon operation, forwarded by the control service
	must("chmod", "0755", root)
	if r.Code == 0 {
		t.Fatalf("daemon served with an unsealed root: %s", r)
	}
	_ = m.ResetFailed(ctx, "airctld.service")
	if _, err := m.Restart(ctx, "airctld.service"); err != nil {
		t.Fatal(err)
	}
	ok(t, "alice", "health")
}

func TestSEC_C6b_OpsCannotReplaceSystemDir(t *testing.T) {
	for _, u := range []string{"ops", "alice"} {
		if out, err := sh("runuser", "-u", u, "--", "mv", root+"/.airctl", root+"/x"); err == nil {
			t.Fatalf("%s renamed .airctl: %s", u, out)
		}
		if out, err := sh("runuser", "-u", u, "--", "mkdir", root+"/.airctl/x"); err == nil {
			t.Fatalf("%s wrote into .airctl: %s", u, out)
		}
	}
}

func TestSEC_H1_RunAsApprovals(t *testing.T) {
	must("useradd", "-M", "-s", "/usr/sbin/nologin", "svch1")
	h1 := []string{"service", "create", "h1", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--run-user", "svch1", "--run-group", "ops", "--yes"}
	deny(t, api.CodeDenied, "alice", h1...)                                                                    // H1a: a grant does not cover a privileged contract
	for _, ug := range [][2]string{{"root", "root"}, {"adm1", "adm1"}, {"svch1", "root"}, {"svch1", "sudo"}} { // H1c
		deny(t, api.CodeSafetyCheck, "adm1", "service", "create", "h1x", "--kind", "server", "--exec", "/usr/bin/sleep", "--run-user", ug[0], "--run-group", ug[1], "--yes")
	}
	ok(t, "adm1", h1...)
	deny(t, api.CodeDenied, "adm1", "service", "install", "h1", "--yes") // no approval yet
	deny(t, api.CodeDenied, "alice", "service", "run-as", "grant", "h1", "--user", "svch1", "--group", "ops", "--reason", "x", "--yes")
	deny(t, api.CodeConflict, "adm1", "service", "run-as", "grant", "h1", "--user", "svch1", "--group", "svch1", "--reason", "x", "--yes")
	ok(t, "adm1", "service", "run-as", "grant", "h1", "--user", "svch1", "--group", "ops", "--reason", "own uid", "--yes")
	// H1b: changing what runs after approval invalidates it
	if r := updateSpec(t, "adm1", "h1", func(s *api.ServiceSpec) { s.Runtime.Systemd.Exec.Argv = []string{"/usr/bin/sleep", "1000"} }); r.Code != 0 {
		t.Fatalf("update: %s", r)
	}
	must("chown", "root:root", root+"/server/h1")
	must("chmod", "0755", root+"/server/h1")
	deny(t, api.CodeDenied, "adm1", "service", "install", "h1", "--yes")
	ok(t, "adm1", "service", "run-as", "grant", "h1", "--user", "svch1", "--group", "ops", "--reason", "again", "--yes")
	ok(t, "adm1", "service", "install", "h1", "--yes")
	var ps string
	for i := 0; i < 50; i++ {
		if ps = must("ps", "-eo", "user:20,args"); strings.Contains(ps, "svch1                /usr/bin/sleep 1000") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(ps, "svch1                /usr/bin/sleep 1000") {
		t.Fatalf("h1 not running as svch1:\n%s", ps)
	}
	deny(t, api.CodeDenied, "alice", "service", "stop", "h1", "--yes")
	deny(t, api.CodeConflict, "adm1", "service", "run-as", "revoke", "h1", "--yes") // installed
}

func TestSEC_H2_DatabaseIsRootOnly(t *testing.T) {
	if m, o := stat(t, dbPath); m != 0o600 || o != "root:root" {
		t.Fatalf("db %o %s", m, o)
	}
	if m, o := stat(t, root+"/.airctl/data/host"); m != 0o700 || o != "root:root" {
		t.Fatalf("host data %o %s", m, o)
	}
	// secrets and backups: others may traverse to their one shared child, never list
	for _, d := range []string{"/.airctl/data", "/.airctl/secrets", "/.airctl/backups"} {
		if m, o := stat(t, root+d); m != 0o711 || o != "root:root" {
			t.Fatalf("%s %o %s", d, m, o)
		}
	}
	for _, u := range []string{"ops", "alice"} {
		if _, err := sh("runuser", "-u", u, "--", "cat", dbPath); err == nil {
			t.Fatalf("%s read the db", u)
		}
	}
}

func TestSEC_H3_PrivilegedGroups(t *testing.T) {
	for _, g := range []string{"sudo", "disk", "docker"} {
		deny(t, api.CodeSafetyCheck, "adm1", "group", "member", "add", g, "alice", "--yes")
	}
	must("groupadd", "-f", "foreign")
	deny(t, api.CodeDenied, "adm1", "group", "member", "add", "foreign", "alice", "--yes")
}

func TestSEC_M2_ExceptionTreeMustBeSealed(t *testing.T) {
	must("useradd", "-M", "-s", "/usr/sbin/nologin", "svcm2")
	ok(t, "adm1", "service", "create", "m2", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--run-user", "svcm2", "--run-group", "svcm2", "--yes")
	ok(t, "adm1", "service", "run-as", "grant", "m2", "--user", "svcm2", "--group", "svcm2", "--reason", "x", "--yes")
	deny(t, api.CodeSafetyCheck, "adm1", "service", "install", "m2", "--yes") // dir is 2770 root:ops
}

func TestSEC_M3_SecretsInUnitsAndLogs(t *testing.T) {
	// secrets never enter the contract, and the refusal does not echo them
	for _, args := range [][]string{
		{"--exec", "/usr/bin/printenv", "--env", "API_TOKEN=s3cr3t-value"},
		{"--exec", "/usr/bin/agent", "--exec", "--token=s3cr3t-value"},
	} {
		r := deny(t, api.CodeSafetyCheck, "alice", append([]string{"service", "create", "m3x", "--kind", "server", "--yes"}, args...)...)
		if strings.Contains(r.Err+r.Out, "s3cr3t") {
			t.Fatalf("refusal echoed the secret: %s", r)
		}
	}
	ok(t, "alice", "service", "create", "m3", "--kind", "server", "--exec", "/usr/bin/echo", "--exec", "password=s3cr3t-value",
		"--restart", "no", "--yes")
	ok(t, "alice", "service", "install", "m3", "--yes")
	if m, _ := stat(t, "/etc/systemd/system/m3.service.d/50-airctl.conf"); m != 0o644 {
		t.Fatalf("unit mode %o (units carry no secrets)", m)
	}
	deny(t, api.CodeDenied, "alice", "service", "unit", "m3")
	ok(t, "adm1", "service", "unit", "m3")
	var logs api.LogsResult
	for i := 0; i < 50; i++ {
		logs = decode[api.LogsResult](t, ok(t, "alice", "service", "logs", "m3"))
		if strings.Contains(logText(logs), "***") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	all := logText(logs)
	if strings.Contains(all, "s3cr3t") || !strings.Contains(all, "***") {
		t.Fatalf("logs not redacted: %q", all)
	}
}

func TestSEC_L1_BackupStagingAndPrivdrop(t *testing.T) {
	ok(t, "alice", "service", "create", "l1", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--rw-path", "data", "--yes")
	must("runuser", "-u", "ops", "--", "touch", root+"/server/l1/data/f")
	must("chmod", "000", root+"/server/l1/data/f") // unreadable for ops → the drop is real
	r := as("alice", "service", "backup", "l1", "--yes")
	if r.Code == 0 {
		t.Fatalf("backup read a file the service user cannot read: %s", r)
	}
	if left, _ := filepath.Glob(root + "/.airctl/backups/services/l1/.*"); len(left) != 0 {
		t.Fatalf("staging left behind: %v", left)
	}
	must("chmod", "640", root+"/server/l1/data/f")
	ok(t, "alice", "service", "backup", "l1", "--yes")
	if m, _ := stat(t, root+"/.airctl/tmp"); m != 0o700 {
		t.Fatalf("tmp %o", m)
	}
}

func TestSEC_D3_NoSudoersRules(t *testing.T) {
	out, _ := sh("grep", "-rl", "airctl", "/etc/sudoers", "/etc/sudoers.d")
	if strings.TrimSpace(out) != "" {
		t.Fatalf("sudoers mentions airctl: %s", out)
	}
	w := decode[api.WhoamiResult](t, ok(t, "bob", "identity", "whoami"))
	if w.Account != "bob" {
		t.Fatalf("%+v", w)
	}
}

func TestSEC_AUD_TamperEvidentChain(t *testing.T) {
	v := decode[api.AuditVerifyResult](t, ok(t, "adm1", "audit", "exec", "verify"))
	if !v.OK {
		t.Fatalf("chain broken before tamper: %+v", v)
	}
	d := db(t)
	var orig string
	if err := d.QueryRow(`SELECT account FROM exec_log WHERE seq=3`).Scan(&orig); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE exec_log SET account='mallory' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	r := as("adm1", "audit", "exec", "verify")
	_, _ = d.Exec(`UPDATE exec_log SET account=? WHERE seq=3`, orig)
	if !strings.Contains(r.Out+r.Err, `"bad_seq": 3`) && !strings.Contains(r.Out+r.Err, `"bad_seq":3`) {
		t.Fatalf("tamper not located: %s", r)
	}
	// every record reaches journald with its seq (the sync runs every 10 s;
	// audit exec flush sends now)
	ok(t, "adm1", "audit", "exec", "flush")
	if out := must("journalctl", "MESSAGE_ID=airctl-exec-log", "AIRCTL_EXEC_SEQ=3", "-o", "cat", "--no-pager"); !strings.Contains(out, "airctl exec_log seq=3 ") {
		t.Fatalf("exec_log seq 3 not in journal: %q", out)
	}
}

// SEC-AUD (authorization layer): the control service's decision chain (an
// intent and a result per request; a denial only here) is queried and
// verified through audit authz; tampering with ctl.db is located.
func TestSEC_AUD_AuthorizationChain(t *testing.T) {
	ok(t, "alice", "service", "list")
	deny(t, api.CodeDenied, "alice", "host-user", "sudo", "grant", "alice", "--yes")
	var intent, result, denied bool
	for _, r := range authzRecords(t, "adm1", 200) {
		switch {
		case r.Op == "service.list" && r.Account == "alice" && r.Phase == "intent" && r.Decision == "allow":
			intent = true
		case r.Op == "service.list" && r.Account == "alice" && r.Phase == "result" && r.Outcome == "ok":
			result = true
		case r.Op == "host_user.sudo.grant" && r.Account == "alice" && r.Decision == "deny":
			denied = true
		}
	}
	if !intent || !result || !denied {
		t.Fatalf("authorization audit: intent %v result %v denial %v", intent, result, denied)
	}
	deny(t, api.CodeDenied, "bob", "audit", "authz", "list")
	if v := decode[api.AuditVerifyResult](t, ok(t, "adm1", "audit", "authz", "verify")); !v.OK {
		t.Fatalf("authorization chain broken before tamper: %+v", v)
	}
	// Simulated attack: an intruder with write access to ctl.db rewrites a
	// record behind the control service's back (and the test restores it after).
	// This is the only direct ctl.db access; every query above goes through
	// audit authz.
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var orig string
	if err := d.QueryRow(`SELECT account FROM audit WHERE seq=2`).Scan(&orig); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE audit SET account='mallory' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	r := as("adm1", "audit", "authz", "verify")
	_, _ = d.Exec(`UPDATE audit SET account=? WHERE seq=2`, orig)
	if !strings.Contains(r.Out+r.Err, `"bad_seq": 2`) && !strings.Contains(r.Out+r.Err, `"bad_seq":2`) {
		t.Fatalf("tamper not located: %s", r)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeUnit(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile("/etc/systemd/system/"+name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := units(t).DaemonReload(context.Background()); err != nil {
		t.Fatal(err)
	}
}
