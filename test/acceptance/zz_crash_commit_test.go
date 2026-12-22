//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// The control service dies at ctl.plan:commit: the plan of a service write is
// committed on the machine but the pending business change is not yet
// finished in ctl.db. The restarted service settles it: the record has the
// change once, and the request is audited ok.
func TestCR_CTLFinishesPendingAtCommit(t *testing.T) {
	ctx := context.Background()
	m := units(t)
	ctlUp := func() {
		_ = m.ResetFailed(ctx, ctlServiceUnit)
		if _, err := m.Restart(ctx, ctlServiceUnit); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			if as("adm1", "identity", "whoami").Code == 0 {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal("the control service did not come back")
	}
	must("install", "-m", "0755", filepath.Join(binDir, "airctl-crash"), ctlServiceBin)
	ctlUp()
	defer func() {
		must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
		ctlUp()
	}()
	q("service", "create", "crcommit", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	defer q("service", "delete", "crcommit")
	show := func() api.ServiceShowResult {
		var res api.ServiceShowResult
		r := as("adm1", "service", "show", "crcommit")
		if err := json.Unmarshal([]byte(r.Out), &res); err != nil {
			t.Fatalf("service show: %v\n%s", err, r)
		}
		return res
	}
	before := show()
	if err := os.WriteFile(crashFile, []byte("ctl.plan:commit"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := as("adm1", "service", "desired-state", "set", "crcommit", "--policy", "apply", "--yes")
	_ = os.Remove(crashFile)
	if r.Code == 0 {
		t.Fatalf("the request succeeded although the control service died at ctl.plan:commit: %s", r)
	}
	ctlUp()
	var after api.ServiceShowResult
	for i := 0; i < 50; i++ {
		if after = show(); after.Spec.Desired.Policy == "apply" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if after.Spec.Desired.Policy != "apply" || after.Info.Revision != before.Info.Revision+1 {
		t.Fatalf("pending change not finished once: before rev %d, after %+v", before.Info.Revision, after.Info)
	}
}

// ctlRestart restarts the control service (whatever binary is installed) and
// waits until it answers.
func ctlRestart(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	m := units(t)
	_ = m.ResetFailed(ctx, ctlServiceUnit)
	if _, err := m.Restart(ctx, ctlServiceUnit); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if as("adm1", "identity", "whoami").Code == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the control service did not come back")
}

// withCrashCTL runs the crashtest build as the control service during fn.
func withCrashCTL(t *testing.T, fn func()) {
	t.Helper()
	must("install", "-m", "0755", filepath.Join(binDir, "airctl-crash"), ctlServiceBin)
	ctlRestart(t)
	defer func() {
		must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
		ctlRestart(t)
	}()
	fn()
}

func auditHead(t *testing.T) int64 {
	var head int64
	for _, d := range authzRecords(t, "adm1", 1) {
		head = d.Seq
	}
	return head
}

// settledResult is the audit result of the first request after head whose
// intent matches.
func settledResult(t *testing.T, head int64, match func(api.DecisionRecord) bool) api.DecisionRecord {
	t.Helper()
	for i := 0; i < 100; i++ {
		recs := authzRecords(t, "adm1", 500)
		req, dry := "", map[string]bool{}
		for _, d := range recs {
			if d.Phase == "result" && d.Outcome == "dry-run" {
				dry[d.RequestID] = true // the CLI's preview of the request
			}
		}
		for _, d := range recs {
			if d.Seq > head && d.Phase == "intent" && match(d) && req == "" && !dry[d.RequestID] {
				req = d.RequestID
			}
		}
		for _, d := range recs {
			if req != "" && d.RequestID == req && d.Phase == "result" {
				return d
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the request was not settled")
	return api.DecisionRecord{}
}

func checkSettled(t *testing.T, res api.DecisionRecord, committed bool) {
	t.Helper()
	if committed && (res.Outcome != "ok" || res.ExecSeq <= 0) || !committed && res.Code != string(api.CodeInterrupted) {
		t.Fatalf("settled as %+v, committed=%v", res, committed)
	}
}

func showService(t *testing.T, name string) api.ServiceShowResult {
	t.Helper()
	return decode[api.ServiceShowResult](t, ok(t, "adm1", "service", "show", name))
}

// service.install is one plan of several steps (register, drop-in,
// enable, start). The control service dies before the plan, after it, or at
// commit (plan committed, record not yet written): after the restart the
// record, the audit result and the unit agree — not installed, interrupted,
// no drop-in and not running; or installed, ok with exec_seq, the drop-in
// the record names and running.
func TestCR_CTLInstallCrash(t *testing.T) {
	ctx := context.Background()
	m := units(t)
	const unit, file = "crinst.service", "/etc/systemd/system/crinst.service.d/50-airctl.conf"
	withCrashCTL(t, func() {
		defer func() {
			q("service", "uninstall", "crinst")
			q("service", "delete", "crinst")
			_ = m.ResetFailed(ctx, unit)
		}()
		for _, point := range []string{"before", "after", "commit"} {
			t.Run(point, func(t *testing.T) {
				committed := point != "before"
				q("service", "uninstall", "crinst")
				q("service", "delete", "crinst")
				_ = m.ResetFailed(ctx, unit)
				q("service", "create", "crinst", "--exec", "/usr/bin/sleep", "--exec", "infinity")
				head := auditHead(t)
				if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
					t.Fatal(err)
				}
				r := as("adm1", "service", "install", "crinst", "--yes")
				_ = os.Remove(crashFile)
				if r.Code == 0 {
					t.Fatalf("install succeeded although the control service died at ctl.plan:%s: %s", point, r)
				}
				ctlRestart(t)
				checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
					return d.Op == string(api.OpServiceInstall) && d.Account == "adm1"
				}), committed)
				sh := showService(t, "crinst")
				a, _ := unitState(t, unit)
				if committed {
					if !sh.Info.Installed || sh.Expected.InstalledDigest == "" || sh.Expected.InstalledDigest != fileDigest(file) || a != "active" {
						t.Fatalf("installed=%v digest %q file %q unit %s", sh.Info.Installed, sh.Expected.InstalledDigest, fileDigest(file), a)
					}
				} else if sh.Info.Installed || exists(file) || a == "active" {
					t.Fatalf("installed=%v drop-in=%v unit %s after an interrupted install", sh.Info.Installed, exists(file), a)
				}
			})
		}
	})
}

// A secret rotation is re-delivered by the control service (one plan per bound
// service, run as its own audited request). The control service dies before,
// after or at commit of that plan: the request is settled (interrupted, or
// ok with exec_seq), and once the queued re-delivery resumed where it had
// not committed (the restarted service settles and resumes it), the
// record, the drop-in on disk and the running unit all carry the current
// secret version.
func TestCR_CTLRedeliverCrash(t *testing.T) {
	ctx := context.Background()
	m := units(t)
	const unit, file = "crrot.service", "/etc/systemd/system/crrot.service.d/50-airctl.conf"
	withCrashCTL(t, func() {
		_ = asIn("adm1", "rot-1", "secret", "set", "crrot", "--from-stdin", "--yes")
		q("service", "create", "crrot", "--exec", "/usr/bin/sleep", "--exec", "infinity",
			"--credential", "tok=secret://crrot,deliver=file")
		q("service", "install", "crrot")
		defer func() {
			q("service", "uninstall", "crrot")
			q("service", "delete", "crrot")
			q("secret", "delete", "crrot")
			_ = m.ResetFailed(ctx, unit)
		}()
		if sh := showService(t, "crrot"); !sh.Info.Installed {
			t.Fatalf("crrot not installed: %+v", sh.Info)
		}
		for i, point := range []string{"before", "after", "commit"} {
			t.Run(point, func(t *testing.T) {
				_ = m.ResetFailed(ctx, unit) // each re-delivery restarts the unit: stay under StartLimitBurst
				head := auditHead(t)
				was := fileDigest(file)
				pid, _ := m.Status(ctx, ctlServiceUnit)
				if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point+":service"), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = asIn("adm1", fmt.Sprintf("rot-%d", i+2), "secret", "rotate", "crrot", "--from-stdin", "--yes")
				died := false
				for j := 0; j < 400 && !died; j++ {
					st, err := m.Status(ctx, ctlServiceUnit)
					died = err == nil && (st.ActiveState != "active" || st.MainPID != pid.MainPID)
					if !died {
						time.Sleep(50 * time.Millisecond)
					}
				}
				_ = os.Remove(crashFile)
				if !died {
					t.Fatalf("the control service did not reach ctl.plan:%s", point)
				}
				ctlRestart(t)
				checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
					return d.Op == "service.redeliver"
				}), point != "before")
				var sh api.ServiceShowResult
				for j := 0; j < 100; j++ {
					sh = showService(t, "crrot")
					a, _ := unitState(t, unit)
					if !sh.Stale && sh.Expected.InstalledDigest == fileDigest(file) && a == "active" && fileDigest(file) != was {
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
				a, _ := unitState(t, unit)
				t.Fatalf("not re-delivered: stale=%v record %q file %q (was %q) unit %s", sh.Stale, sh.Expected.InstalledDigest, fileDigest(file), was, a)
			})
		}
	})
}

// Host accounts are business records in the control service and machine
// state in the host agent: host_user.create (a bot: up to three steps) and
// host_user.delete (an irreversible step) are interrupted at ctl.plan:before,
// after and commit; the request settles, and the record and the passwd
// entry agree with the outcome.
func TestCR_CTLAccountCrash(t *testing.T) {
	const name = "crctl"
	managed := func(t *testing.T) bool {
		r := as("adm1", "host-user", "show", name)
		return r.Code == 0 && decode[api.UserInfo](t, r).Manageable
	}
	withCrashCTL(t, func() {
		defer q("host-user", "delete", name)
		for _, c := range []struct {
			op    api.Op
			setup []string
			run   []string
			there bool // the user exists when the change committed
		}{
			{api.OpHostUserCreate, []string{"host-user", "delete", name}, []string{"host-user", "create", name, "--kind", "bot"}, true},
			{api.OpHostUserDelete, []string{"host-user", "create", name}, []string{"host-user", "delete", name}, false},
		} {
			for _, point := range []string{"before", "after", "commit"} {
				t.Run(string(c.op)+"/"+point, func(t *testing.T) {
					committed := point != "before"
					q(c.setup...)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := as("adm1", append(c.run, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.plan:%s: %s", c.op, point, r)
					}
					ctlRestart(t)
					checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
						return d.Op == string(c.op) && d.Account == "adm1"
					}), committed)
					want := c.there == committed
					if userExists(name) != want || managed(t) != want {
						t.Fatalf("passwd entry=%v record=%v, want %v", userExists(name), managed(t), want)
					}
				})
			}
		}
	})
}

// TestCR_CTLKeyCrash: the control service dies around sshkey.add and
// sshkey.generate at each ctl.plan point; after it restarts the key is in
// authorized_keys and recorded exactly when the plan committed.
func TestCR_CTLKeyCrash(t *testing.T) {
	const name = "crctlk"
	keys := func(t *testing.T) []api.SSHKeyInfo {
		return decode[[]api.SSHKeyInfo](t, ok(t, "adm1", "sshkey", "list", name))
	}
	managed := func(t *testing.T, label string) int {
		n := 0
		for _, k := range keys(t) {
			if k.Managed && k.Name == label && k.Status == "active" && k.Live {
				n++
			}
		}
		return n
	}
	withCrashCTL(t, func() {
		q("host-user", "create", name)
		defer q("host-user", "delete", name)
		q("sshkey", "add", name, "--key", keyB, "--name", "b")
		for _, c := range []struct {
			op    api.Op
			label string
			setup func(t *testing.T)
			run   []string
		}{
			{api.OpSSHKeyAdd, "a", func(t *testing.T) {
				if fp := fpOf(t, name, "a@x"); fp != "" {
					q("sshkey", "revoke", name, fp)
				}
			}, []string{"sshkey", "add", name, "--key", keyA, "--name", "a"}},
			{api.OpSSHKeyGenerate, "g", nil, []string{"sshkey", "generate", name, "--name", "g"}},
		} {
			for _, point := range []string{"before", "after", "commit"} {
				t.Run(string(c.op)+"/"+point, func(t *testing.T) {
					committed := point != "before"
					if c.setup != nil {
						c.setup(t)
					}
					before := managed(t, c.label)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := as("adm1", append(c.run, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.plan:%s: %s", c.op, point, r)
					}
					ctlRestart(t)
					checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
						return d.Op == string(c.op) && d.Account == "adm1"
					}), committed)
					want := before
					if committed {
						want++
					}
					if got := managed(t, c.label); got != want {
						t.Fatalf("active recorded keys %q: %d, want %d (%+v)", c.label, got, want, keys(t))
					}
				})
			}
		}
	})
}

// secret.set and secret.rotate run in the control service: it dies before,
// after or at commit of the plan sealing the version. The request is
// settled; the recorded versions and the version files agree with it, and
// the value reaches neither database nor journald.
func TestCR_CTLSecretCrash(t *testing.T) {
	const name = "crctls"
	dir := root + "/.airctl/secrets/services/" + name
	current := func(t *testing.T) int {
		r := as("adm1", "secret", "show", name)
		if r.Code != 0 {
			return 0
		}
		return decode[api.SecretInfo](t, r).Current
	}
	withCrashCTL(t, func() {
		defer q("secret", "delete", name)
		for _, c := range []struct {
			op    api.Op
			setup func(t *testing.T)
			run   []string
		}{
			{api.OpSecretSet, func(t *testing.T) { q("secret", "delete", name) }, []string{"secret", "set", name, "--from-stdin"}},
			{api.OpSecretRotate, func(t *testing.T) {
				q("secret", "delete", name)
				_ = asIn("adm1", "crash-base-value", "secret", "set", name, "--from-stdin", "--yes")
			}, []string{"secret", "rotate", name, "--from-stdin"}},
		} {
			for _, point := range []string{"before", "after", "commit"} {
				t.Run(string(c.op)+"/"+point, func(t *testing.T) {
					committed := point != "before"
					c.setup(t)
					before := current(t)
					value := randomSecret(t)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := asIn("adm1", value, append(c.run, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.plan:%s: %s", c.op, point, r)
					}
					ctlRestart(t)
					checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
						return d.Op == string(c.op) && d.Account == "adm1"
					}), committed)
					want := before
					if committed {
						want++
					}
					if got := current(t); got != want {
						t.Fatalf("current version %d, want %d", got, want)
					}
					if f := fmt.Sprintf("%s/%d.cred", dir, before+1); exists(f) != committed {
						t.Fatalf("%s present=%v, committed=%v", f, !committed, committed)
					}
					if l := scanFor(t, value, nil); len(l) > 0 {
						t.Fatalf("secret value found in %v", l)
					}
				})
			}
		}
	})
}

// The control service dies while it records a scan report (the feed handler of
// monitor.scanned): after notifying (ctl.monitor:before) or after writing the
// findings (ctl.monitor:after), before the event is saved. Restarted, it
// reads the report again: the finding is recorded and the admins are
// notified exactly once.
func TestCR_CTLMonitorCrash(t *testing.T) {
	withCrashCTL(t, func() {
		for _, point := range []string{"before", "after"} {
			t.Run("monitor.scanned/"+point, func(t *testing.T) {
				stray := root + "/services/crctlm-" + point
				if err := os.Mkdir(stray, 0o755); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(stray) })
				ctx := context.Background()
				before, err := units(t).Status(ctx, ctlServiceUnit)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(crashFile, []byte("ctl.monitor:"+point), 0o644); err != nil {
					t.Fatal(err)
				}
				_ = as("adm1", "service", "monitor", "scan")
				died := false
				for i := 0; i < 100 && !died; i++ {
					st, _ := units(t).Status(ctx, ctlServiceUnit)
					died = st.MainPID != before.MainPID
					time.Sleep(100 * time.Millisecond)
				}
				_ = os.Remove(crashFile)
				if !died {
					t.Fatalf("the control service did not reach ctl.monitor:%s", point)
				}
				ctlRestart(t)
				waitFor(t, "the finding of "+stray, func() bool { return hasFinding(t, "unregistered", stray) })
				n := 0
				for _, x := range decode[api.NotifyListResult](t, ok(t, "adm1", "notify", "list", "--topic", "monitor.unregistered")).Notifications {
					if x.Subject == stray {
						n++
						if x.Count != 1 {
							t.Fatalf("notification %+v counted %d times", x, x.Count)
						}
					}
				}
				if n != 1 {
					t.Fatalf("%d notifications for %s", n, stray)
				}
			})
		}
	})
}

// TestCR_CTLAssignmentCrash: the control service dies around identity
// account role add and remove, inside the transaction before it commits
// (ctl.assignment:before-commit) or right after (ctl.assignment:after).
// Restarted, the request is settled by what committed in ctl.db: before
// the commit AIR-INTERRUPTED and the assignment unchanged, after it ok
// and the assignment changed.
func TestCR_CTLAssignmentCrash(t *testing.T) {
	const role = "crassign"
	holds := func(t *testing.T) bool {
		for _, a := range decode[[]api.AccountInfo](t, ok(t, "adm1", "identity", "account", "list")) {
			if a.Name == "bob" {
				return slices.Contains(a.Roles, role)
			}
		}
		t.Fatal("no account bob")
		return false
	}
	grantID := func(t *testing.T) string {
		for _, g := range decode[api.AccessGrantListResult](t, ok(t, "adm1", "access", "grant", "list", "--account", "bob")).Grants {
			if g.Source == "role" && g.Role == role {
				return g.ID
			}
		}
		return ""
	}
	withCrashCTL(t, func() {
		q("access", "role", "create", role)
		defer q("access", "role", "delete", role)
		defer func() {
			if id := grantID(t); id != "" {
				q("access", "grant", "revoke", id)
			}
		}()
		for _, verb := range []string{"create", "revoke"} {
			for _, point := range []string{"before-commit", "after"} {
				t.Run(verb+"/"+point, func(t *testing.T) {
					if verb == "create" {
						if id := grantID(t); id != "" {
							q("access", "grant", "revoke", id)
						}
					} else if grantID(t) == "" {
						q("access", "grant", "create", "--account", "bob", "--source", "role", "--role", role)
					}
					was := holds(t)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.policy:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					var r result
					if verb == "create" {
						r = as("adm1", "access", "grant", "create", "--account", "bob", "--source", "role", "--role", role, "--yes")
					} else {
						r = as("adm1", "access", "grant", "revoke", grantID(t), "--yes")
					}
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("grant %s succeeded although the control service died at ctl.policy:%s: %s", verb, point, r)
					}
					ctlRestart(t)
					op := string(api.OpAccessGrantCreate)
					if verb == "revoke" {
						op = string(api.OpAccessGrantRevoke)
					}
					res := settledResult(t, head, func(d api.DecisionRecord) bool { return d.Op == op && d.Account == "adm1" })
					if point == "after" && (res.Outcome != "ok" || res.ExecSeq != 0) || point != "after" && res.Code != string(api.CodeInterrupted) {
						t.Fatalf("settled as %+v", res)
					}
					want := was
					if point == "after" {
						want = verb == "create"
					}
					if got := holds(t); got != want {
						t.Fatalf("bob holds %s: %v, want %v (was %v)", role, got, want, was)
					}
				})
			}
		}
	})
}

// CR-LOGIN: a failed login commits the failure count and then fails the
// request (AIR-DENIED; the API has no separate code for a failed sign-in).
// A crash after that commit settles the request with the code recorded
// in the same transaction, not ok, and the counted failure stands.
func TestCR_CTLLoginCrash(t *testing.T) {
	const pw = "a long crash-login password"
	login := func(password string) result {
		return asIn("root", password+"\n", remote("identity", "login", "bob", "--from-stdin")...)
	}
	withCrashCTL(t, func() {
		if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
			t.Fatalf("passwd: %s", r.Err)
		}
		// passwd clears the count: the next test starts unlocked
		defer asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin")
		head := auditHead(t)
		if err := os.WriteFile(crashFile, []byte("ctl.login:after"), 0o644); err != nil {
			t.Fatal(err)
		}
		r := login("wrong password")
		_ = os.Remove(crashFile)
		if r.Code == 0 {
			t.Fatalf("login succeeded with a wrong password: %s", r)
		}
		ctlRestart(t)
		res := settledResult(t, head, func(d api.DecisionRecord) bool { return d.Op == string(api.OpIdentityLogin) })
		if res.Outcome != "error" || res.Code != string(api.CodeDenied) || res.ExecSeq != 0 {
			t.Fatalf("settled as %+v", res)
		}
		// the crashed failure counted: MaxFailures-1 more lock the account
		maxFail, err := setting.IntValue((&identity.Module{}).Settings().Default(identity.LoginMaxFailures))
		if err != nil {
			t.Fatal(err)
		}
		for i := int64(1); i < maxFail; i++ {
			if r := login("wrong password"); r.Code == 0 {
				t.Fatal("login with a wrong password")
			}
		}
		if r := login(pw); r.Code == 0 || lastLoginReason(t) != "login-locked" {
			t.Fatalf("the crashed failure was not counted: %s", r)
		}
	})
}

// CR-POLICY: every write of the policy module (create, edit, reset,
// rollback, delete) is one ctl.db transaction: a crash before its commit
// leaves the role and its versions as they were and settles
// AIR-INTERRUPTED; after the commit the new version and the pointer are
// both there and the request settles ok without an exec_log seq.
func TestCR_CTLPolicyCrash(t *testing.T) {
	const role = "crpolicy"
	version := func(t *testing.T, name string) int64 {
		for _, r := range decode[api.AccessResult](t, ok(t, "adm1", "access", "show")).Roles {
			if r.Name == name {
				return r.Version
			}
		}
		return -1 // no such role
	}
	rules := rulesFile(role, "[{\"ops\":[\"service.stop\"]}]")
	withCrashCTL(t, func() {
		defer q("access", "role", "delete", role)
		cases := []struct {
			name string
			op   api.Op
			args func(t *testing.T) []string
			// subject and the version it is at after the change
			subject string
			after   func(before int64) int64
		}{
			{"create", api.OpAccessRoleCreate, func(*testing.T) []string { return []string{"access", "role", "create", role, "--rules", rules} },
				role, func(int64) int64 { return 1 }},
			{"edit", api.OpAccessRoleEdit, func(t *testing.T) []string {
				return []string{"access", "role", "edit", role, "--expect-version", fmt.Sprint(version(t, role)), "--rules", rules}
			}, role, func(b int64) int64 { return b + 1 }},
			{"rollback", api.OpAccessRoleRollback, func(t *testing.T) []string {
				return []string{"access", "role", "rollback", role, "--to", "1", "--expect-version", fmt.Sprint(version(t, role))}
			}, role, func(b int64) int64 { return b + 1 }},
			{"reset", api.OpAccessRoleReset, func(t *testing.T) []string {
				return []string{"access", "role", "reset", "member", "--expect-version", fmt.Sprint(version(t, "member"))}
			}, "member", func(b int64) int64 { return b + 1 }},
			{"delete", api.OpAccessRoleDelete, func(*testing.T) []string { return []string{"access", "role", "delete", role} },
				role, func(int64) int64 { return -1 }},
		}
		for _, c := range cases {
			for _, point := range []string{"before-commit", "after"} {
				t.Run(c.name+"/"+point, func(t *testing.T) {
					// create and delete need the role absent or present
					switch c.name {
					case "create":
						q("access", "role", "delete", role)
					case "delete", "edit", "rollback":
						if version(t, role) < 0 {
							q("access", "role", "create", role, "--rules", rules)
						}
					}
					before := version(t, c.subject)
					args := c.args(t)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.policy:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := as("adm1", append(args, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.policy:%s: %s", c.name, point, r)
					}
					ctlRestart(t)
					res := settledResult(t, head, func(d api.DecisionRecord) bool { return d.Op == string(c.op) && d.Account == "adm1" })
					if point == "after" && (res.Outcome != "ok" || res.ExecSeq != 0) || point != "after" && res.Code != string(api.CodeInterrupted) {
						t.Fatalf("settled as %+v", res)
					}
					want := before
					if point == "after" {
						want = c.after(before)
					}
					if got := version(t, c.subject); got != want {
						t.Fatalf("%s at version %d, want %d (was %d)", c.subject, got, want, before)
					}
					if want > 0 {
						h := decode[api.AccessRoleHistoryResult](t, ok(t, "adm1", "access", "role", "history", c.subject))
						if n := int64(len(h.Versions)); n != want {
							t.Fatalf("%s has %d versions at version %d: version and pointer diverged", c.subject, n, want)
						}
					}
				})
			}
		}
	})
}

// TestCR_CTLAdoptCrash: service.adopt of a container is one plan
// (the registration); the control service dies before it, after it or at
// commit. After the restart the request is settled and the record and
// the host agent's registration exist exactly when the plan committed; the
// container keeps running either way.
func TestCR_CTLAdoptCrash(t *testing.T) {
	const name = "cradopt"
	defer dockerDown(t)
	dockerReady(t)
	withCrashCTL(t, func() {
		defer q("service", "delete", name)
		for _, point := range []string{"before", "after", "commit"} {
			t.Run(point, func(t *testing.T) {
				committed := point != "before"
				q("service", "delete", name)
				head := auditHead(t)
				if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
					t.Fatal(err)
				}
				r := as("adm1", "service", "adopt", "--container", "komari", "--name", name, "--yes")
				_ = os.Remove(crashFile)
				if r.Code == 0 {
					t.Fatalf("adopt succeeded although the control service died at ctl.plan:%s: %s", point, r)
				}
				ctlRestart(t)
				checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
					return d.Op == string(api.OpServiceAdopt) && d.Account == "adm1"
				}), committed)
				recorded := as("adm1", "service", "show", name).Code == 0
				if recorded != committed || registered(t, name) != committed {
					t.Fatalf("record=%v registration=%v, committed=%v", recorded, registered(t, name), committed)
				}
				if st := dockerRuntime(t); st.State != "ready" {
					t.Fatalf("docker: %+v", st)
				}
			})
		}
	})
}
