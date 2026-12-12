//go:build harness

package acceptance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// CR-*: every write operation type × every journal state point. The
// daemon is the crashtest build; it SIGKILLs itself when it reaches the
// state named in /run/airctl-crashpoint. systemd brings it back on the next
// connection, recovery runs before it serves, and then:
//   - the operation is committed or rolled_back (nothing unfinished),
//   - the audit chain still verifies,
//   - live state agrees with the outcome (per-case check).

const crashFile = "/run/airctl-crashpoint"

const keyC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA3Rd2rWl1p5GjwBdZbGSn9Uv8lU+V3HUv8b1Xb8l6yI c@x"

type crashCase struct {
	op    api.Op
	setup func(t *testing.T)
	run   []string // CLI args, run as adm1 ("<VALUE" first: VALUE on stdin)
	// check verifies live state for the outcome (committed or not).
	check func(t *testing.T, committed bool)
}

// linkFrom is the key version before a crashed rotation.
var linkFrom int

func q(args ...string) { _ = as("adm1", append(args, "--yes")...) }

// crashFrames are the raw requests root sends to api.sock for link
// operations no CLI command issues (plan.apply), by the name a case gives
// after "%raw"; each gets the crash state so every run carries its own
// idempotency key.
// crashFrame is a plan.apply request root sends to api.sock and the
// machine intent it covers.
type crashFrame struct {
	intent api.Intent
	build  func(state string) string
}

var crashFrames = map[string]crashFrame{
	"units": {api.IntentUnitStart, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentUnitStart, Target: "crplan.service"})
	}},
	"stop": {api.IntentUnitStop, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentUnitStop, Target: "crplan.service"})
	}},
	"restart": {api.IntentUnitRestart, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentUnitRestart, Target: "crplan.service"})
	}},
	"enable": {api.IntentUnitEnable, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentUnitEnable, Target: "crplan.service"})
	}},
	"disable": {api.IntentUnitDisable, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentUnitDisable, Target: "crplan.service"})
	}},
	"dropin": {api.IntentUnitDropinApply, func(state string) string {
		b, _ := json.Marshal(api.UnitDropin{Content: crashDropIn})
		return rawPlan(state, "crdrop", api.Step{Intent: api.IntentUnitDropinApply, Target: "crdrop.service", Payload: b, Expect: fileDigest(crdropFile)})
	}},
	"dropin-remove": {api.IntentUnitDropinRemove, func(state string) string {
		return rawPlan(state, "crdrop", api.Step{Intent: api.IntentUnitDropinRemove, Target: "crdrop.service", Expect: fileDigest(crdropFile)})
	}},
	"register": {api.IntentServiceRegister, func(state string) string { return rawPlan(state, "crreg", crregStep()) }},
	"forget": {api.IntentServiceForget, func(state string) string {
		return rawPlan(state, "crreg", api.Step{Intent: api.IntentServiceForget, Target: "crreg"})
	}},
	"backup": {api.IntentServiceBackup, func(state string) string {
		crashArchive = fmt.Sprintf("crash-%s-%d.tar.gz", state, time.Now().UnixNano())
		b, _ := json.Marshal(api.ServiceBackup{Archive: crashArchive})
		return rawPlan(state, "crbk", api.Step{Intent: api.IntentServiceBackup, Target: "crbk", Payload: b})
	}},
	"user-ensure": {api.IntentHostUserEnsure, func(state string) string {
		return rawPlan(state, crh, hostStep(api.IntentHostUserEnsure, crh, api.HostUser{Kind: "human"}))
	}},
	"user-remove": {api.IntentHostUserRemove, func(state string) string {
		return rawPlan(state, crh, hostStep(api.IntentHostUserRemove, crh, nil))
	}},
	"group-ensure": {api.IntentHostGroupEnsure, func(state string) string {
		return rawPlan(state, crhg, hostStep(api.IntentHostGroupEnsure, crhg, nil))
	}},
	"group-remove": {api.IntentHostGroupRemove, func(state string) string {
		return rawPlan(state, crhg, hostStep(api.IntentHostGroupRemove, crhg, nil))
	}},
	"member": {api.IntentHostGroupMember, func(state string) string {
		return rawPlan(state, crhg, hostStep(api.IntentHostGroupMember, crhg, api.HostMember{User: crh, Present: true}))
	}},
	"sudoers": {api.IntentHostSudoersPut, func(state string) string {
		return rawPlan(state, crh, hostStep(api.IntentHostSudoersPut, crh, api.HostSudoers{Present: true}))
	}},
	"sshd": {api.IntentSshdFragment, func(state string) string {
		crashMaxAuth = map[string]string{"planned": "4", "prepared": "5", "applied": "6"}[state]
		var keep []string
		cur, _ := os.ReadFile(sshdDropIn)
		for _, l := range strings.Split(string(cur), "\n") {
			if l != "" && !strings.HasPrefix(l, "MaxAuthTries ") {
				keep = append(keep, l)
			}
		}
		keep = append(keep, "MaxAuthTries "+crashMaxAuth)
		b, _ := json.Marshal(api.SshdFragment{Content: strings.Join(keep, "\n") + "\n"})
		return rawPlan(state, "sshd", api.Step{Intent: api.IntentSshdFragment, Target: "10-airctl.conf", Payload: b})
	}},
}

// crh and crhg are the host user and group the host.* frames change
// directly in the daemon (no CTL record); crhSudoers is crh's drop-in.
const (
	crh        = "crh"
	crhg       = "crhg"
	crhSudoers = "/etc/sudoers.d/airctl-crh"
)

func hostStep(intent api.Intent, target string, payload any) api.Step {
	s := api.Step{Intent: intent, Target: target}
	if payload != nil {
		s.Payload, _ = json.Marshal(payload)
	}
	return s
}

// hostSetup puts crh and crhg in a known state through setup plans.
func hostSetup(t *testing.T, user, group bool) {
	t.Helper()
	if userExists(crh) != user {
		if user {
			rawOK(t, rawPlan("setup", crh, hostStep(api.IntentHostUserEnsure, crh, api.HostUser{Kind: "human"})))
		} else {
			rawOK(t, rawPlan("setup", crh, hostStep(api.IntentHostSudoersPut, crh, api.HostSudoers{Present: false})))
			rawOK(t, rawPlan("setup", crh, hostStep(api.IntentHostUserRemove, crh, nil)))
		}
	}
	if groupExists(crhg) != group {
		if group {
			rawOK(t, rawPlan("setup", crhg, hostStep(api.IntentHostGroupEnsure, crhg, nil)))
		} else {
			rawOK(t, rawPlan("setup", crhg, hostStep(api.IntentHostGroupRemove, crhg, nil)))
		}
	}
}

func groupExists(g string) bool { _, err := sh("getent", "group", g); return err == nil }

func memberOf(g, u string) bool {
	out, _ := sh("getent", "group", g)
	parts := strings.Split(strings.TrimSpace(out), ":")
	return len(parts) == 4 && slices.Contains(strings.Split(parts[3], ","), u)
}

const (
	crdropFile = "/etc/systemd/system/crdrop.service.d/50-airctl.conf"
	sshdDropIn = "/etc/ssh/sshd_config.d/10-airctl.conf"
)

// crashArchive and crashMaxAuth are what the last backup and sshd frames
// asked for; restartPID is crplan's main process before a restart case.
var (
	crashArchive string
	crashMaxAuth string
	restartPID   uint32
)

// crregStep registers crreg, a registration-only service (no unit, no
// directory) that exists only in the daemon's registry.
func crregStep() api.Step {
	b, _ := json.Marshal(api.ServiceRegistration{Kind: "server", Origin: "registered", Backend: "systemd",
		Monitor:     api.MonitorTargets{Paths: []string{"/opt"}, Ports: []int{}, Containers: []string{}, ExternalDeps: []string{}},
		Credentials: []api.CredentialUse{}, Dirs: []string{}})
	return api.Step{Intent: api.IntentServiceRegister, Target: "crreg", Payload: b}
}

// fileDigest is the sha256 of a file ("" = none), the expect of a drop-in step.
func fileDigest(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// rawOK sends a plan without a crash point (a case's setup).
func rawOK(t *testing.T, frame string) {
	t.Helper()
	out, err := sh("env", "AIRCTL_ACCEPT_RAW="+frame, helper)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("setup plan: %v %s", err, out)
	}
}

// registered reports whether the daemon's registry has name.
func registered(t *testing.T, name string) bool {
	var n int
	if err := db(t).QueryRow("SELECT count(*) FROM services WHERE name=?", name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func rawPlan(state, subject string, steps ...api.Step) string {
	b, _ := json.Marshal(map[string]any{"id": "1", "op": api.OpPlanApply, "params": api.Plan{
		RequestID: "crash-" + state, Key: fmt.Sprintf("ctl:crash-%s-%s-%d", subject, state, time.Now().UnixNano()),
		Subject: subject, Steps: steps}})
	return string(b)
}

// crashDropIn is a drop-in within the daemon's floor (the registered ops
// identity of crdrop), marked so the check can tell it from the one
// service install wrote; the plan expects the drop-in there.
const crashDropIn = "[Unit]\nDescription=crash-dropin\n[Service]\nUser=ops\nGroup=ops\nSupplementaryGroups=\n" +
	"ExecStart=\nExecStart=\"/usr/bin/sleep\" \"infinity\"\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n" +
	"RestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\nCapabilityBoundingSet=\n"

const crsDir = root + "/.system/state/secrets/crs"

func fpOf(t *testing.T, user, comment string) string {
	for _, k := range decode[[]api.SSHKeyInfo](t, ok(t, "adm1", "sshkey", "list", user)) {
		if k.Comment == comment {
			return k.Fingerprint
		}
	}
	return ""
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func userExists(u string) bool { _, err := sh("id", u); return err == nil }

func waitDaemon(t *testing.T) {
	t.Helper()
	m := units(t)
	for i := 0; i < 100; i++ {
		_ = m.ResetFailed(context.Background(), "airctl.service")
		if as("adm1", "health").Code == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("daemon did not come back")
}

func lastOpState(t *testing.T, op api.Op) string {
	var s string
	if err := db(t).QueryRow(`SELECT state FROM operations WHERE type=? ORDER BY created_at DESC, rowid DESC LIMIT 1`, string(op)).Scan(&s); err != nil {
		t.Fatalf("op %s: %v", op, err)
	}
	return s
}

func crashCases(t *testing.T) []crashCase {
	reset := func(u string) { _ = units(t).ResetFailed(context.Background(), u) } // repeated restarts hit StartLimitBurst
	// crplan: installed and running; crdrop: installed with airctl's drop-in
	crplanUp := func() {
		reset("crplan.service")
		q("service", "create", "crplan", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		q("service", "install", "crplan")
		q("service", "start", "crplan")
	}
	crdropUp := func() {
		reset("crdrop.service")
		q("service", "create", "crdrop", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		q("service", "install", "crdrop")
	}
	user := func() { q("user", "create", "cru") }
	secretClean := func() {
		q("service", "uninstall", "crsvc")
		q("service", "delete", "crsvc")
		q("secret", "delete", "crs")
	}
	keysBase := func() { user(); q("sshkey", "add", "cru", "--key", keyB, "--name", "b") }
	return []crashCase{
		// service.* runs in the CTL service: its writes reach the daemon as
		// plan.apply (the %raw cases below) and the CTL side is crashed at
		// ctl.plan:* (TestCR_CTLSettlesInterrupted, TestCR_CTLFinishesPendingAtCommit).
		{api.OpSSHKeyAdd, func(t *testing.T) {
			keysBase()
			if fp := fpOf(t, "cru", "a@x"); fp != "" {
				q("sshkey", "revoke", "cru", fp)
			}
		}, []string{"sshkey", "add", "cru", "--key", keyA, "--name", "a"},
			func(t *testing.T, c bool) {
				ak := readFile(t, "/home/cru/.ssh/authorized_keys")
				if strings.Contains(ak, "AAAAIOMqq") != c || !strings.Contains(ak, "AAAAIEzQ3") {
					t.Errorf("authorized_keys (committed=%v):\n%s", c, ak)
				}
			}},
		{api.OpSSHKeyDisable, func(t *testing.T) {
			keysBase()
			q("sshkey", "add", "cru", "--key", keyA, "--name", "a")
			q("sshkey", "enable", "cru", fpOf(t, "cru", "a@x"))
		},
			[]string{"sshkey", "disable", "cru", "@a@x"}, nil},
		{api.OpSSHKeyEnable, func(t *testing.T) {
			keysBase()
			q("sshkey", "add", "cru", "--key", keyA, "--name", "a")
			q("sshkey", "disable", "cru", fpOf(t, "cru", "a@x"))
		},
			[]string{"sshkey", "enable", "cru", "@a@x"}, nil},
		{api.OpSSHKeyRevoke, func(t *testing.T) { keysBase(); q("sshkey", "add", "cru", "--key", keyA, "--name", "a") },
			[]string{"sshkey", "revoke", "cru", "@a@x"}, nil},
		{api.OpSSHKeyRotate, func(t *testing.T) {
			keysBase()
			if fp := fpOf(t, "cru", "c@x"); fp != "" {
				q("sshkey", "revoke", "cru", fp)
			}
			q("sshkey", "add", "cru", "--key", keyA, "--name", "a")
		}, []string{"sshkey", "rotate", "cru", "--old", "@a@x", "--key", keyC}, nil},
		{api.OpSSHKeyGenerate, func(t *testing.T) { user() }, []string{"sshkey", "generate", "cru", "--name", "g"}, nil},
		{api.OpSSHKeyCleanup, func(t *testing.T) { user(); q("sshkey", "generate", "cru", "--name", "g") }, []string{"sshkey", "cleanup", "cru"},
			func(t *testing.T, c bool) {
				left, _ := filepath.Glob(root + "/.system/state/generated-keys/cru/*")
				if c && len(left) != 0 {
					t.Errorf("committed cleanup left %v", left)
				}
			}},
		// sshd set goes CTL service → plan.apply (sshd.fragment.apply)
		{api.OpPlanApply, nil, []string{"sshd", "set", "MaxAuthTries", "%n"},
			func(t *testing.T, c bool) { must("/usr/sbin/sshd", "-t") }},
		{api.OpAptInstall, nil, []string{"apt", "install", "jq"}, nil},
		{api.OpGatewaySiteSet, func(t *testing.T) { q("gateway", "site", "delete", "crgs") },
			[]string{"gateway", "site", "set", "crgs", "--host", "crgs.example.org", "--route", "/=127.0.0.1:3000"},
			func(t *testing.T, c bool) {
				l := decode[api.GatewaySiteListResult](t, ok(t, "adm1", "gateway", "site", "list"))
				if (len(l.Sites) == 1) != c {
					t.Errorf("sites %+v, committed=%v", l.Sites, c)
				}
			}},
		{api.OpGatewaySiteDelete, func(t *testing.T) {
			q("gateway", "site", "set", "crgs", "--host", "crgs.example.org", "--route", "/=127.0.0.1:3000")
		}, []string{"gateway", "site", "delete", "crgs"}, nil},
		{api.OpGatewayApply, func(t *testing.T) {
			gwCaddy.SetFail(false)
			q("gateway", "site", "set", "crgs", "--host", "crgs.example.org", "--route", "/=console")
			_ = os.Remove(gwConfig)
		}, []string{"gateway", "apply"},
			func(t *testing.T, c bool) {
				if exists(gwConfig) != c {
					t.Errorf("configuration present=%v, committed=%v", !c, c)
				}
			}},
		{api.OpSystemLinkRotate, func(t *testing.T) { linkFrom, _ = keyring.Peek(linkKey) }, []string{"system", "link", "rotate", "ctl"},
			func(t *testing.T, c bool) {
				if v, _ := keyring.Peek(linkKey); (v > linkFrom) != c {
					t.Errorf("key file version %d after %d, committed=%v", v, linkFrom, c)
				}
			}},
		// receipt-first restarts: a crash before the receipt commits rolls
		// back (nothing was restarted); no applied step
		{api.OpSystemCTLRestart, nil, []string{"system", "ctl", "restart"}, nil},
		{api.OpGatewayRestart, nil, []string{"gateway", "restart"}, nil},
		// policy.* are the CTL service's (ctl.db transactions, no daemon journal)
		{api.OpSecretSet, func(t *testing.T) { secretClean() }, []string{"<crash-value-1", "secret", "set", "crs", "--from-stdin"},
			func(t *testing.T, c bool) {
				if exists(crsDir+"/1.cred") != c {
					t.Errorf("version file present=%v, committed=%v", !c, c)
				}
			}},
		{api.OpSecretRotate, func(t *testing.T) {
			secretClean()
			reset("crsvc.service")
			_ = asIn("adm1", "crash-value-1", "secret", "set", "crs", "--from-stdin")
			q("service", "create", "crsvc", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity",
				"--credential", "token=secret://crs")
			q("service", "install", "crsvc")
		}, []string{"<crash-value-2", "secret", "rotate", "crs", "--from-stdin"},
			func(t *testing.T, c bool) {
				unit, _ := os.ReadFile("/etc/systemd/system/crsvc.service.d/50-airctl.conf")
				if strings.Contains(string(unit), "crs/2.cred") != c || exists(crsDir+"/2.cred") != c || !exists(crsDir+"/1.cred") {
					t.Errorf("unit uses version 2=%v, file 2 present=%v, committed=%v", strings.Contains(string(unit), "crs/2.cred"), exists(crsDir+"/2.cred"), c)
				}
				if a, _ := unitState(t, "crsvc.service"); a != "active" {
					t.Errorf("service %s after recovery", a)
				}
			}},
		{api.OpSecretPrune, func(t *testing.T) {
			secretClean()
			_ = asIn("adm1", "crash-value-1", "secret", "set", "crs", "--from-stdin")
			_ = asIn("adm1", "crash-value-2", "secret", "rotate", "crs", "--from-stdin", "--yes")
		}, []string{"secret", "prune", "crs"}, nil},
		{api.OpSecretDelete, func(t *testing.T) {
			secretClean()
			_ = asIn("adm1", "crash-value-1", "secret", "set", "crs", "--from-stdin")
		}, []string{"secret", "delete", "crs"}, nil},
		// plan.apply has no CLI command (the CTL service's link sends it);
		// root sends the plan to api.sock. A crashed plan rolls back whole.
		// One case per machine intent (the completeness check below).
		{api.OpPlanApply, func(t *testing.T) { crplanUp(); q("service", "stop", "crplan") }, []string{"%raw", "units"},
			func(t *testing.T, c bool) {
				if a, _ := unitState(t, "crplan.service"); (a == "active") != c {
					t.Errorf("crplan.service %s, committed=%v", a, c)
				}
			}},
		{api.OpPlanApply, func(t *testing.T) { crplanUp() }, []string{"%raw", "stop"},
			func(t *testing.T, c bool) {
				if a, _ := unitState(t, "crplan.service"); (a == "active") == c {
					t.Errorf("crplan.service %s, committed=%v", a, c)
				}
			}},
		{api.OpPlanApply, func(t *testing.T) { crplanUp(); restartPID = mainPID(t, "crplan.service") }, []string{"%raw", "restart"},
			func(t *testing.T, c bool) {
				// a restart has no undo: rolled back after it ran (applied),
				// the unit keeps its new process
				if a, _ := unitState(t, "crplan.service"); a != "active" || c && mainPID(t, "crplan.service") == restartPID {
					t.Errorf("crplan.service %s, pid %d → %d, committed=%v", a, restartPID, mainPID(t, "crplan.service"), c)
				}
			}},
		{api.OpPlanApply, func(t *testing.T) { crplanUp(); q("service", "disable", "crplan") }, []string{"%raw", "enable"},
			func(t *testing.T, c bool) {
				if _, f := unitState(t, "crplan.service"); (f == "enabled") != c {
					t.Errorf("crplan.service %s, committed=%v", f, c)
				}
			}},
		{api.OpPlanApply, func(t *testing.T) { crplanUp(); q("service", "enable", "crplan") }, []string{"%raw", "disable"},
			func(t *testing.T, c bool) {
				if _, f := unitState(t, "crplan.service"); (f == "enabled") == c {
					t.Errorf("crplan.service %s, committed=%v", f, c)
				}
			}},
		// unit.dropin.apply: a crashed plan leaves install's drop-in.
		{api.OpPlanApply, func(t *testing.T) { crdropUp() }, []string{"%raw", "dropin"}, func(t *testing.T, c bool) {
			got := readFile(t, crdropFile)
			if (got == crashDropIn) != c {
				t.Errorf("drop-in is the plan's=%v, committed=%v", got == crashDropIn, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { crdropUp() }, []string{"%raw", "dropin-remove"}, func(t *testing.T, c bool) {
			if exists(crdropFile) == c {
				t.Errorf("drop-in present=%v, committed=%v", exists(crdropFile), c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			if registered(t, "crreg") {
				rawOK(t, crashFrames["forget"].build("setup"))
			}
		}, []string{"%raw", "register"}, func(t *testing.T, c bool) {
			if registered(t, "crreg") != c {
				t.Errorf("crreg registered=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			if !registered(t, "crreg") {
				rawOK(t, crashFrames["register"].build("setup"))
			}
		}, []string{"%raw", "forget"}, func(t *testing.T, c bool) {
			if registered(t, "crreg") == c {
				t.Errorf("crreg registered=%v, committed=%v", c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			q("service", "create", "crbk", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		}, []string{"%raw", "backup"}, func(t *testing.T, c bool) {
			if a := root + "/backups/crbk/" + crashArchive; exists(a) != c {
				t.Errorf("archive %s present=%v, committed=%v", a, exists(a), c)
			}
		}},
		// host.*: the CTL service's account plans; removals cannot be undone,
		// so a crash after one ran commits it (recovery checks the account).
		{api.OpPlanApply, func(t *testing.T) { hostSetup(t, false, false) }, []string{"%raw", "user-ensure"}, func(t *testing.T, c bool) {
			if userExists(crh) != c {
				t.Errorf("crh exists=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { hostSetup(t, true, false) }, []string{"%raw", "user-remove"}, func(t *testing.T, c bool) {
			if userExists(crh) == c {
				t.Errorf("crh exists=%v, committed=%v", c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { hostSetup(t, false, false) }, []string{"%raw", "group-ensure"}, func(t *testing.T, c bool) {
			if groupExists(crhg) != c {
				t.Errorf("crhg exists=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { hostSetup(t, false, true) }, []string{"%raw", "group-remove"}, func(t *testing.T, c bool) {
			if groupExists(crhg) == c {
				t.Errorf("crhg exists=%v, committed=%v", c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			hostSetup(t, true, true)
			rawOK(t, rawPlan("setup", crhg, hostStep(api.IntentHostGroupMember, crhg, api.HostMember{User: crh, Present: false})))
		}, []string{"%raw", "member"}, func(t *testing.T, c bool) {
			if memberOf(crhg, crh) != c {
				t.Errorf("crh in crhg=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			hostSetup(t, true, false)
			rawOK(t, rawPlan("setup", crh, hostStep(api.IntentHostSudoersPut, crh, api.HostSudoers{Present: false})))
		}, []string{"%raw", "sudoers"}, func(t *testing.T, c bool) {
			if exists(crhSudoers) != c {
				t.Errorf("sudoers drop-in present=%v, committed=%v", !c, c)
			}
			must("visudo", "-cq")
		}},
		{api.OpPlanApply, nil, []string{"%raw", "sshd"}, func(t *testing.T, c bool) {
			cur, _ := os.ReadFile(sshdDropIn)
			if strings.Contains(string(cur), "MaxAuthTries "+crashMaxAuth+"\n") != c {
				t.Errorf("sshd drop-in %q, committed=%v", cur, c)
			}
		}},
	}
}

// lastGrant returns the newest permission id of role.
func lastGrant(t *testing.T, role string) string {
	id := int64(0)
	for _, g := range decode[api.PolicyResult](t, ok(t, "adm1", "policy", "show")).Permissions {
		if g.Role == role && g.ID > id {
			id = g.ID
		}
	}
	return fmt.Sprint(id)
}

func TestCR_CrashRecoveryEveryWriteOp(t *testing.T) {
	must(filepath.Join(binDir, "airctl-crash"), "admin", "install")
	waitDaemon(t)
	seen := map[api.Op]bool{}
	hit := 0
	covered := map[api.Intent]bool{}
	for i, c := range crashCases(t) {
		seen[c.op] = true
		if len(c.run) == 2 && c.run[0] == "%raw" {
			covered[crashFrames[c.run[1]].intent] = true
		}
		for _, state := range []string{"planned", "prepared", "applied"} {
			name := fmt.Sprintf("%s/%s", c.op, state)
			t.Run(name, func(t *testing.T) {
				if c.setup != nil {
					c.setup(t)
				}
				args := make([]string, 0, len(c.run)+1)
				stdin := ""
				for _, a := range c.run {
					if strings.HasPrefix(a, "<") {
						stdin = a[1:]
						continue
					}
					switch {
					case a == "%grant":
						a = lastGrant(t, "crg")
					case a == "%n":
						a = fmt.Sprint(3 + i%5 + len(state))
					case strings.HasPrefix(a, "@"):
						a = fpOf(t, "cru", a[1:])
					}
					args = append(args, a)
				}
				if err := os.WriteFile(crashFile, []byte(string(c.op)+":"+state), 0o644); err != nil {
					t.Fatal(err)
				}
				var r result
				if len(c.run) == 2 && c.run[0] == "%raw" {
					frame := crashFrames[c.run[1]].build
					out, err := sh("env", "AIRCTL_ACCEPT_RAW="+frame(state), helper)
					r.Out = out
					if err != nil || !strings.Contains(out, `"ok":true`) {
						r.Code = 1
					}
				} else {
					r = asIn("adm1", stdin, append(args, "--yes")...)
				}
				crashed := !exists(crashFile)
				_ = os.Remove(crashFile)
				if !crashed {
					if r.Code != 0 {
						t.Fatalf("operation failed before reaching %s: %s", state, r)
					}
					t.Skipf("%s has no %s step (database-only operation)", c.op, state)
				}
				hit++
				if r.Code == 0 {
					t.Fatalf("client reported success although the daemon died: %s", r)
				}
				waitDaemon(t)
				st := lastOpState(t, c.op)
				if st != "committed" && st != "rolled_back" {
					t.Fatalf("after recovery the operation is %q", st)
				}
				// a correction of the CTL reconciler may be running (a
				// recovered plan can leave a unit off its desired state):
				// recovery left nothing unfinished once that settles
				var h api.HealthResult
				for i := 0; i < 50; i++ {
					if h = decode[api.HealthResult](t, ok(t, "adm1", "health")); h.Unfinished == 0 {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if h.Unfinished != 0 || h.AuditChain != "ok" {
					t.Fatalf("%+v", h)
				}
				if c.check != nil {
					c.check(t, st == "committed")
				}
				t.Logf("recovered: %s", st)
			})
		}
	}
	app, err := wiring.Build(wiring.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	for op, def := range app.Ops {
		if def.Effect == module.Journaled && !seen[op] {
			t.Errorf("write operation %s has no crash case", op)
		}
	}
	for _, i := range app.Intents {
		if !covered[i] {
			t.Errorf("plan intent %s has no crash case", i)
		}
	}
	t.Logf("%d crash points exercised", hit)
}

// A crash after a key pair is generated but before its operation is
// journaled leaves an orphan pair; the startup sweep removes it and
// nothing references it.
func TestCR_KeygenOrphan(t *testing.T) {
	must(filepath.Join(binDir, "airctl-crash"), "admin", "install")
	waitDaemon(t)
	q("user", "create", "cru")
	q("sshkey", "cleanup", "cru")
	before := lastOpCount(t, api.OpSSHKeyGenerate)
	if err := os.WriteFile(crashFile, []byte(string(api.OpSSHKeyGenerate)+":staged"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := asIn("adm1", "", "sshkey", "generate", "cru", "--name", "orph", "--yes")
	crashed := !exists(crashFile)
	_ = os.Remove(crashFile)
	if !crashed || r.Code == 0 {
		t.Fatalf("daemon did not crash at sshkey.generate:staged: %s", r)
	}
	waitDaemon(t)
	left, _ := filepath.Glob(root + "/.system/state/generated-keys/cru/orph-*")
	if len(left) != 0 {
		t.Fatalf("orphan key files survived restart: %v", left)
	}
	if n := lastOpCount(t, api.OpSSHKeyGenerate); n != before {
		t.Fatalf("an operation was journaled (%d -> %d)", before, n)
	}
	if out := ok(t, "adm1", "sshkey", "list", "cru"); strings.Contains(out.Out, "orph") {
		t.Fatalf("orphan key listed: %s", out)
	}
	var n int
	if err := db(t).QueryRow(`SELECT count(*) FROM events WHERE kind='sshkey.orphan_removed' AND subject='cru'`).Scan(&n); err != nil || n < 2 {
		t.Fatalf("orphan events %d %v", n, err)
	}
}

func lastOpCount(t *testing.T, op api.Op) int {
	var n int
	if err := db(t).QueryRow(`SELECT count(*) FROM operations WHERE type=?`, string(op)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCR_CTLSettlesInterrupted: the CTL service dies between its audit
// intent and result, once before it sends the plan and once after the
// daemon committed it. After a restart the open request is settled
// through plan.query: AIR-INTERRUPTED with no change, or ok (exec_seq
// present) with the change in place.
func TestCR_CTLSettlesInterrupted(t *testing.T) {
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
		t.Fatal("the CTL service did not come back")
	}
	must("install", "-m", "0755", filepath.Join(binDir, "airctl-crash"), ctlServiceBin)
	ctlUp()
	defer func() {
		must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
		ctlUp()
	}()
	for _, c := range []struct {
		point, value string
		committed    bool
	}{{"before", "7", false}, {"after", "8", true}} {
		if err := os.WriteFile(crashFile, []byte("ctl.plan:"+c.point), 0o644); err != nil {
			t.Fatal(err)
		}
		r := as("adm1", "sshd", "set", "MaxAuthTries", c.value, "--yes")
		_ = os.Remove(crashFile)
		if r.Code == 0 {
			t.Fatalf("%s: the request succeeded although the CTL service died: %s", c.point, r)
		}
		ctlUp()
		var res api.DecisionRecord
		var raw string
		for i := 0; i < 50 && res.Seq == 0; i++ {
			out := ok(t, "adm1", "audit", "authz", "list", "-n", "500")
			recs := decode[[]api.DecisionRecord](t, out)
			req := ""
			for _, d := range recs {
				if d.Op == "sshd.set" && d.User == "adm1" && d.Phase == "intent" {
					req = d.RequestID
				}
			}
			for _, d := range recs {
				if req != "" && d.RequestID == req && d.Phase == "result" {
					res, raw = d, out.Out
				}
			}
			if res.Seq == 0 {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if res.Seq == 0 {
			t.Fatalf("%s: the open request was not settled", c.point)
		}
		if c.committed && res.Outcome != "ok" || !c.committed && res.Code != string(api.CodeInterrupted) {
			t.Fatalf("%s: settled as %+v", c.point, res)
		}
		if !strings.Contains(raw, `"exec_seq"`) {
			t.Fatalf("%s: no exec_seq field in the audit record", c.point)
		}
		drop := readFile(t, "/etc/ssh/sshd_config.d/10-airctl.conf")
		if strings.Contains(drop, "MaxAuthTries "+c.value) != c.committed {
			t.Fatalf("%s: drop-in %q, committed=%v", c.point, drop, c.committed)
		}
	}
	// reconcile.apply is a CTL operation: it reaches the machine only as
	// the plan it sends. The CTL service dies before or after that plan;
	// Settle closes the request (interrupted with the unit still stopped,
	// or ok with the exec_seq of the committed plan and the unit started).
	_ = m.ResetFailed(ctx, "crapply.service")
	q("service", "create", "crapply", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	q("service", "install", "crapply")
	q("service", "start", "crapply")
	q("service", "set-desired", "crapply", "--policy", "apply")
	defer func() {
		q("service", "uninstall", "crapply")
		q("service", "delete", "crapply")
		_ = m.ResetFailed(ctx, "crapply.service")
	}()
	for _, c := range []struct {
		point     string
		committed bool
	}{{"before", false}, {"after", true}} {
		t.Run("reconcile.apply/"+c.point, func(t *testing.T) {
			if _, err := m.Stop(ctx, "crapply.service"); err != nil {
				t.Fatal(err)
			}
			id := decode[api.PlanResult](t, ok(t, "adm1", "reconcile", "plan", "crapply")).ID
			if err := os.WriteFile(crashFile, []byte("ctl.plan:"+c.point), 0o644); err != nil {
				t.Fatal(err)
			}
			r := as("adm1", "reconcile", "apply", id, "--yes")
			_ = os.Remove(crashFile)
			if r.Code == 0 {
				t.Fatalf("the request succeeded although the CTL service died at ctl.plan:%s: %s", c.point, r)
			}
			ctlUp()
			var res api.DecisionRecord
			for i := 0; i < 50 && res.Seq == 0; i++ {
				recs := decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "500"))
				req := ""
				for _, d := range recs {
					if d.Op == "reconcile.apply" && d.User == "adm1" && d.Phase == "intent" {
						req = d.RequestID
					}
				}
				for _, d := range recs {
					if req != "" && d.RequestID == req && d.Phase == "result" {
						res = d
					}
				}
				if res.Seq == 0 {
					time.Sleep(200 * time.Millisecond)
				}
			}
			if res.Seq == 0 {
				t.Fatal("the open request was not settled")
			}
			if c.committed && (res.Outcome != "ok" || res.ExecSeq <= 0) || !c.committed && res.Code != string(api.CodeInterrupted) {
				t.Fatalf("settled as %+v", res)
			}
			if want := map[bool]string{true: "active", false: "inactive"}[c.committed]; func() string { a, _ := unitState(t, "crapply.service"); return a }() != want {
				t.Fatalf("committed=%v but crapply.service is not %s", c.committed, want)
			}
			_ = m.ResetFailed(ctx, "crapply.service")
			q("service", "start", "crapply")
		})
	}
	// The reconciler's automatic correction: the unit is stopped outside
	// airctl, the CTL service's pass sends the correction and dies before
	// or after the plan. Settle closes the request (interrupted, or ok
	// with the exec_seq of the committed plan); the restarted service's
	// next pass converges the unit either way.
	_ = m.ResetFailed(ctx, "crauto.service")
	q("service", "create", "crauto", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	q("service", "install", "crauto")
	q("service", "start", "crauto")
	q("service", "set-desired", "crauto", "--policy", "auto")
	defer func() {
		_ = as("adm1", "service", "set-desired", "crauto", "--policy", "report", "--yes")
		q("service", "uninstall", "crauto")
		q("service", "delete", "crauto")
		_ = m.ResetFailed(ctx, "crauto.service")
	}()
	for _, c := range []struct {
		point     string
		committed bool
	}{{"before", false}, {"after", true}} {
		before, err := m.Status(ctx, ctlServiceUnit)
		if err != nil {
			t.Fatal(err)
		}
		var head int64
		for _, d := range decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "1")) {
			head = d.Seq
		}
		if err := os.WriteFile(crashFile, []byte("ctl.plan:"+c.point), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Stop(ctx, "crauto.service"); err != nil {
			t.Fatal(err)
		}
		died := false
		for i := 0; i < 400 && !died; i++ {
			st, err := m.Status(ctx, ctlServiceUnit)
			died = err == nil && (st.ActiveState != "active" || st.MainPID != before.MainPID)
			if !died {
				time.Sleep(50 * time.Millisecond)
			}
		}
		_ = os.Remove(crashFile)
		if !died {
			t.Fatalf("%s: the CTL service did not reach its crash point", c.point)
		}
		ctlUp()
		var res api.DecisionRecord
		for i := 0; i < 50 && res.Seq == 0; i++ {
			recs := decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "1000"))
			req := ""
			for _, d := range recs {
				if d.Seq > head && d.Op == "reconcile.correct" && d.Phase == "intent" && strings.Contains(d.Reason, "service crauto:") {
					req = d.RequestID
					break // the first correction after the round began
				}
			}
			for _, d := range recs {
				if req != "" && d.RequestID == req && d.Phase == "result" {
					res = d
				}
			}
			if res.Seq == 0 {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if res.Seq == 0 {
			t.Fatalf("correction %s: the open request was not settled", c.point)
		}
		if c.committed && (res.Outcome != "ok" || res.ExecSeq <= 0) || !c.committed && res.Code != string(api.CodeInterrupted) {
			t.Fatalf("correction %s: settled as %+v", c.point, res)
		}
		for i := 0; i < 100; i++ {
			if a, _ := unitState(t, "crauto.service"); a == "active" {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if a, _ := unitState(t, "crauto.service"); a != "active" {
			t.Fatalf("correction %s: crauto.service %s after the restart", c.point, a)
		}
		_ = m.ResetFailed(ctx, "crauto.service")
	}
}

func mainPID(t *testing.T, unit string) uint32 {
	st, err := units(t).Status(context.Background(), unit)
	if err != nil {
		t.Fatal(err)
	}
	return st.MainPID
}
