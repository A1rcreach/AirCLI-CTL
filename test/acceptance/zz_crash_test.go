//go:build harness

package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

// CR-*: every write operation type × every journal state point. The
// host agent is the crashtest build; it SIGKILLs itself when it reaches the
// state named in /run/airctl-crashpoint. systemd brings it back on the next
// connection, recovery runs before it serves, and then:
//   - the operation is committed or rolled_back (nothing unfinished),
//   - the audit chain still verifies,
//   - live state agrees with the outcome (per-case check).

const crashFile = "/run/airctl-crashpoint"

type crashCase struct {
	op    api.Op
	setup func(t *testing.T)
	run   []string // CLI args, run as adm1 ("<VALUE" first: VALUE on stdin)
	// check verifies live state for the outcome (committed or not).
	check func(t *testing.T, committed bool)
}

func q(args ...string) { _ = as("adm1", append(args, "--yes")...) }

// crprocID is the process the process-stop frame stops (crprocUp).
var crprocID spi.ProcessID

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
	"units": {api.IntentServiceStart, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentServiceStart, Target: "crplan"})
	}},
	"stop": {api.IntentServiceStop, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentServiceStop, Target: "crplan"})
	}},
	"restart": {api.IntentServiceRestart, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentServiceRestart, Target: "crplan"})
	}},
	"enable": {api.IntentServiceEnable, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentServiceEnable, Target: "crplan"})
	}},
	"disable": {api.IntentServiceDisable, func(state string) string {
		return rawPlan(state, "crplan", api.Step{Intent: api.IntentServiceDisable, Target: "crplan"})
	}},
	"reload": {api.IntentServiceReload, func(state string) string {
		return rawPlan(state, "crreload", api.Step{Intent: api.IntentServiceReload, Target: "crreload"})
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
	"keys-apply": {api.IntentSSHKeysApply, func(state string) string {
		return rawPlan(state, crh, keysStep(api.IntentSSHKeysApply, api.SSHKeysDelta{Add: []string{keyA}}))
	}},
	"keys-generate": {api.IntentSSHKeysGenerate, func(state string) string {
		crashKeyFile = fmt.Sprintf("crg-%s-%d", state, time.Now().UnixNano())
		return rawPlan(state, crh, keysStep(api.IntentSSHKeysGenerate, api.SSHKeysGenerate{File: crashKeyFile, Comment: crh + "@airctl-crg"}))
	}},
	"keys-cleanup": {api.IntentSSHKeysCleanup, func(state string) string {
		return rawPlan(state, crh, hostStep(api.IntentSSHKeysCleanup, crh, nil))
	}},
	"secret-seal": {api.IntentSecretSeal, func(state string) string {
		crashSecretVersion = int(time.Now().UnixNano()%1000000) + 1
		crashSecretValue = fmt.Sprintf("crash-seal-%s-%d", state, time.Now().UnixNano())
		return rawPlan(state, crs, secretStep(api.IntentSecretSeal, api.SecretSeal{Version: crashSecretVersion, Value: []byte(crashSecretValue)}))
	}},
	"cred-seal": {api.IntentCredSeal, func(state string) string {
		crashCredName = fmt.Sprintf("c-%s-%d", state, time.Now().UnixNano())
		return rawPlan(state, "crcred", credStep(crashCredName))
	}},
	"rekey-promote": {"", func(state string) string {
		b, _ := json.Marshal(map[string]any{"id": "1", "op": api.OpSystemControlRekeyPromote, "params": api.Empty{}})
		return string(b)
	}},
	"secret-remove": {api.IntentSecretRemove, func(state string) string {
		return rawPlan(state, crs, secretStep(api.IntentSecretRemove, api.SecretRemove{Version: crashSecretVersion}))
	}},
	"linkca-issue":     {api.IntentLinkCAIssue, linkCAIssueFrame},
	"linkca-revoke":    {api.IntentLinkCARevoke, linkCARevokeFrame},
	"linkca-issue-ctl": {api.IntentLinkCAIssue, linkCAIssueCTLFrame},
	"cert-import":      {api.IntentCertKeyImport, siteImportFrame},
	"cert-install":     {api.IntentCertInstall, siteInstallFrame},
	"cert-remove":      {api.IntentCertRemove, siteRemoveFrame},
	"cert-place":       {"", placeFrame},
	"cert-prune":       {"", pruneFrame},
	"docker-start": {api.IntentServiceStart, func(state string) string {
		return rawPlan(state, "crdock", api.Step{Intent: api.IntentServiceStart, Target: "crdock", Expect: fakedocker.ID("komari")})
	}},
	"process-stop": {api.IntentProcessStop, func(state string) string {
		return rawPlan(state, "crproc", api.Step{Intent: api.IntentProcessStop, Target: "crproc",
			Expect: fmt.Sprintf("%d:%d", crprocID.PID, crprocID.Start), Payload: []byte(`{"env":["APP_MODE"]}`)})
	}},
	"docker-ext-pause": {api.IntentServiceExt, func(state string) string {
		return rawPlan(state, "crdock", api.Step{Intent: api.IntentServiceExt, Target: "crdock", Expect: fakedocker.ID("komari"),
			Payload: []byte(`{"runtime":"docker","name":"pause","params":{"name":"crdock"}}`)})
	}},
	"docker-ext-kill": {api.IntentServiceExt, func(state string) string {
		return rawPlan(state, "crdock", api.Step{Intent: api.IntentServiceExt, Target: "crdock", Expect: fakedocker.ID("komari"),
			Payload: []byte(`{"runtime":"docker","name":"kill","params":{"name":"crdock"}}`)})
	}},
	"ext-start": {"", func(string) string {
		b, _ := json.Marshal(map[string]any{"id": "1", "op": api.OpExtStart, "params": api.ExtCall{Runtime: "docker", Name: api.ExtDockerImagePull,
			Params: []byte(`{"image":"registry.example.org/app:2"}`)}})
		return string(b)
	}},
	"kube-stop": {api.IntentServiceStop, func(state string) string {
		return rawPlan(state, "crkube", api.Step{Intent: api.IntentServiceStop, Target: "crkube", Expect: fakekube.UID("deployment/default/web")})
	}},
	"kube-ext-scale": {api.IntentServiceExt, func(state string) string {
		return rawPlan(state, "crkube", api.Step{Intent: api.IntentServiceExt, Target: "crkube", Expect: fakekube.UID("deployment/default/web"),
			Payload: []byte(`{"runtime":"kube","name":"scale","params":{"name":"crkube","replicas":3}}`)})
	}},
	"docker-stop": {api.IntentServiceStop, func(state string) string {
		return rawPlan(state, "crdock", api.Step{Intent: api.IntentServiceStop, Target: "crdock", Expect: fakedocker.ID("komari")})
	}},
	"runtime-start": {api.IntentRuntimeStart, func(state string) string {
		return rawPlan(state, "runtime:docker", api.Step{Intent: api.IntentRuntimeStart, Target: "docker"})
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
// directly in the host agent (no CTL record); crhSudoers is crh's drop-in.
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

// crhKeys is crh's authorized_keys; crhGenerated its generated keys.
const (
	crhKeys      = "/home/crh/.ssh/authorized_keys"
	crhGenerated = root + "/.airctl/secrets/keys/crh"
)

// crashKeyFile is the key pair the last generate frame asked for.
var crashKeyFile string

// keysStep is an ssh.keys.* step for crh expecting its authorized_keys as
// it is now.
func keysStep(intent api.Intent, payload any) api.Step {
	s := hostStep(intent, crh, payload)
	if b, _ := os.ReadFile(crhKeys); len(b) > 0 {
		s.Expect = fileDigest(crhKeys)
	}
	return s
}

// crhHasKey reports whether crh's authorized_keys has the key of a public
// key line (its base64 blob).
func crhHasKey(line string) bool {
	f := strings.Fields(line)
	b, _ := os.ReadFile(crhKeys)
	return len(f) > 1 && strings.Contains(string(b), f[1])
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

// crregStep registers crreg, a registration-only service (its unit does
// not exist, no directory) that exists only in the host agent's registry.
func crregStep() api.Step {
	b, _ := json.Marshal(api.ServiceRegistration{Kind: "server", Origin: "registered",
		Ref:     api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: "crreg.service"}},
		Monitor: api.MonitorTargets{Paths: []string{"/opt"}, Ports: []int{}, ExternalDeps: []string{}},
		Dirs:    []string{}})
	return api.Step{Intent: api.IntentServiceRegister, Target: "crreg", Payload: b}
}

// crreloadUnit is a vendor unit with a reload command, registered as
// the registration-only service crreload (no airctl service renders a
// reload command).
const crreloadUnit = "crreload.service"

// crreloadUp writes, starts and registers crreload once.
func crreloadUp(t *testing.T) {
	t.Helper()
	if !exists("/etc/systemd/system/" + crreloadUnit) {
		writeUnit(t, crreloadUnit, "[Service]\nExecStart=/usr/bin/sleep infinity\nExecReload=/bin/true\n")
	}
	if a, _ := unitState(t, crreloadUnit); a != "active" {
		if _, err := units(t).Start(context.Background(), crreloadUnit); err != nil {
			t.Fatal(err)
		}
	}
	if !registered(t, "crreload") {
		b, _ := json.Marshal(api.ServiceRegistration{Kind: "server", Origin: "registered",
			Ref:     api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: crreloadUnit}},
			Monitor: api.MonitorTargets{Paths: []string{"/opt"}, Ports: []int{}, ExternalDeps: []string{}},
			Dirs:    []string{}})
		rawOK(t, rawPlan("setup", "crreload", api.Step{Intent: api.IntentServiceRegister, Target: "crreload", Payload: b}))
	}
}

// fileDigest is the sha256 of a file ("" = none), the expect of a drop-in step.
func fileDigest(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return sha256hex.Sum(b)
}

// rawOK sends a plan without a crash point (a case's setup).
func rawOK(t *testing.T, frame string) {
	t.Helper()
	out, err := sh("env", "AIRCTL_ACCEPT_RAW="+frame, helper)
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("setup plan: %v %s", err, out)
	}
}

// registered reports whether the host agent's registry has name.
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

// crashDropIn is a drop-in within the host agent's floor (the registered ops
// identity of crdrop), marked so the check can tell it from the one
// service install wrote; the plan expects the drop-in there.
const crashDropIn = "[Unit]\nDescription=crash-dropin\n[Service]\nUser=ops\nGroup=ops\nSupplementaryGroups=\n" +
	"ExecStart=\nExecStart=\"/usr/bin/sleep\" \"infinity\"\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n" +
	"RestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\nCapabilityBoundingSet=\n"

// crs is the secret the secret.version.* frames change directly in the
// host agent (no CTL record); crashSecretVersion the version a frame seals or
// removes and crashSecretValue the value it seals.
const (
	crs    = "crs"
	crsDir = root + "/.airctl/secrets/services/" + crs
)

var (
	crashSecretVersion int
	crashSecretValue   string
)

func secretStep(intent api.Intent, payload any) api.Step { return hostStep(intent, crs, payload) }

// crashCredName is the credential the cred-seal crash case seals (owner
// crash).
var crashCredName string

// credStep seals a generated 32-byte credential crash/<name>.
func credStep(name string) api.Step {
	b, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: 32}})
	return api.Step{Intent: api.IntentCredSeal, Target: "crash/" + name, Payload: b}
}

// crashKeyDigest is the current master key file's digest before a
// promotion crash case.
var crashKeyDigest string

// crashCTLPID is the control service's main pid before a restart case runs:
// a restart that reached no crash point answered with its receipt while
// the old process may still answer, so the case waits for the new one.
var crashCTLPID uint32

func digestOf(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return sha256hex.Sum(b)
}

func crashCredFile() string { return root + "/.airctl/secrets/creds/crash/" + crashCredName + ".cred" }

func crsFile() string { return fmt.Sprintf("%s/%d.cred", crsDir, crashSecretVersion) }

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
		_ = m.ResetFailed(context.Background(), "airctld.service")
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
		if a, _ := unitState(t, "crplan.service"); a != "active" {
			q("service", "start", "crplan")
		}
	}
	// crproc is a created service and a process started by hand in its
	// directory, old enough to be adopted
	crprocUp := func(t *testing.T) {
		q("service", "delete", "crproc")
		q("service", "create", "crproc", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "4343")
		crprocID = nohupStart(t, root+"/server/crproc", "4343")
		waitAdoptable(t, crprocID.PID)
	}
	// crdock is the container komari adopted, on a fresh engine
	crdockUp := func(t *testing.T) {
		dockerReady(t)
		q("service", "adopt", "--container", "komari", "--name", "crdock", "--kind", "container")
	}
	// crkube is the deployment web adopted, on a fresh cluster
	crkubeUp := func(t *testing.T) {
		kubeReady(t)
		q("service", "adopt", "--workload", "default/deployment/web", "--name", "crkube", "--kind", "server")
	}
	crkubeDown := func(t *testing.T) {
		q("service", "delete", "crkube")
		kubeDown(t)
	}
	crkubeReplicas := func(t *testing.T) int {
		if n := serviceInfo(t, "crkube").Native; n != nil && n.Kube != nil {
			return n.Kube.Replicas
		}
		return -1
	}
	crdockDown := func(t *testing.T) {
		q("service", "delete", "crdock")
		dockerDown(t)
	}
	crdropUp := func() {
		reset("crdrop.service")
		q("service", "create", "crdrop", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		q("service", "install", "crdrop")
	}
	return []crashCase{
		// service.* runs in the control service: its writes reach the host agent as
		// plan.apply (the %raw cases below) and the CTL side is crashed at
		// ctl.plan:* (TestCR_CTLSettlesInterrupted, TestCR_CTLFinishesPendingAtCommit).
		// sshd set goes control service → plan.apply (sshd.fragment.apply)
		// runtime.start: docker.service (fakedocker) stopped before each
		// run; committed leaves the engine running, rolled back stopped
		{api.OpPlanApply, func(t *testing.T) {
			dockerUp(t)
			_, _ = units(t).Stop(context.Background(), "docker.service")
		}, []string{"%raw", "runtime-start"}, func(t *testing.T, c bool) {
			if a, _ := unitState(t, "docker.service"); (a == "active") != c {
				t.Errorf("docker.service %s, committed=%v", a, c)
			}
			dockerDown(t)
		}},
		// service.start and service.stop of an adopted container (the steps
		// expect its ID): the container runs exactly when the start
		// committed, is stopped exactly when the stop committed
		// process.stop of a process handed over to crproc: committed, the
		// process is gone and nothing runs it again; rolled back, it runs —
		// the original (stopped before the signal) or started again in its
		// transient unit
		{api.OpPlanApply, crprocUp, []string{"%raw", "process-stop"},
			func(t *testing.T, c bool) {
				respawn := fmt.Sprintf("airctl-respawn-crproc-%d.service", crprocID.PID)
				a, _ := unitState(t, respawn)
				if runs := alive(crprocID) || a == "active"; runs == c {
					t.Errorf("process %d alive=%v, %s %s, committed=%v", crprocID.PID, alive(crprocID), respawn, a, c)
				}
				_, _ = units(t).Stop(context.Background(), respawn)
				killExact(crprocID)
				q("service", "delete", "crproc")
			}},
		{api.OpPlanApply, func(t *testing.T) { crdockUp(t); q("service", "stop", "crdock") }, []string{"%raw", "docker-start"},
			func(t *testing.T, c bool) {
				if ph := serviceInfo(t, "crdock").Phase; (ph == "running") != c {
					t.Errorf("crdock %s, committed=%v", ph, c)
				}
				crdockDown(t)
			}},
		// service.ext of an adopted container: pause (reversible) is in
		// place exactly when its plan committed; kill (final, alone in its
		// plan) is recovered by asking the engine whether it took effect
		{api.OpPlanApply, crdockUp, []string{"%raw", "docker-ext-pause"},
			func(t *testing.T, c bool) {
				if caps := serviceInfo(t, "crdock").Capabilities; caps == nil || caps.Ext["unpause"].OK != c {
					t.Errorf("crdock paused=%v, committed=%v", caps != nil && caps.Ext["unpause"].OK, c)
				}
				crdockDown(t)
			}},
		{api.OpPlanApply, crdockUp, []string{"%raw", "docker-ext-kill"},
			func(t *testing.T, c bool) {
				if ph := serviceInfo(t, "crdock").Phase; (ph != "running") != c {
					t.Errorf("crdock %s, committed=%v", ph, c)
				}
				crdockDown(t)
			}},
		// ext.start: the receipt commits or the task never started; an
		// interrupted task ends failed (Promises recoverer)
		{api.OpExtStart, dockerReady, []string{"%raw", "ext-start"}, func(t *testing.T, c bool) { dockerDown(t) }},
		// a workload: stop scales to zero, scale (reversible) sets the
		// replicas, each exactly when its plan committed
		{api.OpPlanApply, crkubeUp, []string{"%raw", "kube-stop"},
			func(t *testing.T, c bool) {
				if n := crkubeReplicas(t); (n == 0) != c {
					t.Errorf("crkube %d replicas, committed=%v", n, c)
				}
				crkubeDown(t)
			}},
		{api.OpPlanApply, crkubeUp, []string{"%raw", "kube-ext-scale"},
			func(t *testing.T, c bool) {
				if n := crkubeReplicas(t); (n == 3) != c {
					t.Errorf("crkube %d replicas, committed=%v", n, c)
				}
				crkubeDown(t)
			}},
		{api.OpPlanApply, crdockUp, []string{"%raw", "docker-stop"},
			func(t *testing.T, c bool) {
				if ph := serviceInfo(t, "crdock").Phase; (ph == "stopped") != c {
					t.Errorf("crdock %s, committed=%v", ph, c)
				}
				crdockDown(t)
			}},
		{api.OpPlanApply, nil, []string{"sshd", "set", "MaxAuthTries", "%n"},
			func(t *testing.T, c bool) { must("/usr/sbin/sshd", "-t") }},
		{api.OpAptInstall, nil, []string{"apt", "install", "jq"}, nil},
		// receipt-first restarts: a crash before the receipt commits rolls
		// back (nothing was restarted); no applied step
		{api.OpSystemControlRestart, func(t *testing.T) {
			st, err := units(t).Status(context.Background(), ctlServiceUnit)
			if err != nil || st.MainPID == 0 {
				t.Fatalf("%s %+v %v", ctlServiceUnit, st, err)
			}
			crashCTLPID = st.MainPID
		}, []string{"system", "control", "restart"}, nil},
		// a rotation that crashed rolls back whole: no next key, the
		// drop-in loads the current key alone (the control service is not
		// restarted before the commit); the restart case before it waited
		// for the new CTL process, the CLI needs it answering
		{api.OpSystemControlRekey, func(t *testing.T) {
			if !ctlAnswers() {
				t.Fatal("ctl service does not answer")
			}
		}, []string{"system", "control", "rekey"}, func(t *testing.T, c bool) {
			if c || exists(ctlNextFile) {
				t.Errorf("committed=%v next key present=%v", c, exists(ctlNextFile))
			}
			if b, _ := os.ReadFile(ctlKeyDrop); string(b) != api.MasterKeyDropIn(ctlKeyFile, "") {
				t.Errorf("drop-in after recovery:\n%s", b)
			}
		}},
		// a promotion that crashed rolls back whole: the current key file,
		// the next key file and the drop-in are as before (the setup seals
		// a next key that the CTL unit does not load)
		{api.OpSystemControlRekeyPromote, func(t *testing.T) {
			expect := ""
			if b, err := os.ReadFile(ctlNextFile); err == nil {
				expect = sha256hex.Sum(b)
			}
			step := credStep("x")
			step.Target, step.Expect = api.CTLMasterKeyOwner+"/"+api.CTLMasterKeyNext, expect
			rawOK(t, rawPlan("setup", "crnext", step))
			crashKeyDigest = digestOf(t, ctlKeyFile)
		}, []string{"%raw", "rekey-promote"}, func(t *testing.T, c bool) {
			if c || !exists(ctlNextFile) || digestOf(t, ctlKeyFile) != crashKeyDigest {
				t.Errorf("committed=%v next present=%v current key changed=%v", c, exists(ctlNextFile), digestOf(t, ctlKeyFile) != crashKeyDigest)
			}
			if b, _ := os.ReadFile(ctlKeyDrop); string(b) != api.MasterKeyDropIn(ctlKeyFile, "") {
				t.Errorf("drop-in after recovery:\n%s", b)
			}
		}},
		// policy.* are the control service's (ctl.db transactions, no daemon journal)
		// plan.apply has no CLI command (the control service's link sends it);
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
		// service.reload has no undo: whatever the crash point, the unit
		// keeps running with the same process.
		{api.OpPlanApply, func(t *testing.T) { crreloadUp(t); restartPID = mainPID(t, crreloadUnit) }, []string{"%raw", "reload"},
			func(t *testing.T, c bool) {
				if a, _ := unitState(t, crreloadUnit); a != "active" || mainPID(t, crreloadUnit) != restartPID {
					t.Errorf("%s %s, pid %d → %d, committed=%v", crreloadUnit, a, restartPID, mainPID(t, crreloadUnit), c)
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
			if a := root + "/.airctl/backups/services/crbk/" + crashArchive; exists(a) != c {
				t.Errorf("archive %s present=%v, committed=%v", a, exists(a), c)
			}
		}},
		// host.*: the control service's account plans; removals cannot be undone,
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
		{api.OpPlanApply, func(t *testing.T) {
			hostSetup(t, true, false)
			if crhHasKey(keyA) {
				k, _ := authkeys.ParseSingle(keyA)
				rawOK(t, rawPlan("setup", crh, keysStep(api.IntentSSHKeysApply, api.SSHKeysDelta{Remove: []string{k.Fingerprint}})))
			}
		}, []string{"%raw", "keys-apply"}, func(t *testing.T, c bool) {
			if crhHasKey(keyA) != c {
				t.Errorf("key in authorized_keys=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { hostSetup(t, true, false) }, []string{"%raw", "keys-generate"}, func(t *testing.T, c bool) {
			priv := crhGenerated + "/" + crashKeyFile
			pub, _ := os.ReadFile(priv + ".pub")
			if exists(priv) != c || exists(priv+".pub") != c || (c && !crhHasKey(string(pub))) {
				t.Errorf("generated pair present=%v, committed=%v", exists(priv), c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			hostSetup(t, true, false)
			if !exists(crhGenerated) {
				rawOK(t, rawPlan("setup", crh, keysStep(api.IntentSSHKeysGenerate, api.SSHKeysGenerate{File: fmt.Sprintf("crc-%d", time.Now().UnixNano()), Comment: crh + "@airctl-crc"})))
			}
		}, []string{"%raw", "keys-cleanup"}, func(t *testing.T, c bool) {
			if exists(crhGenerated) == c {
				t.Errorf("generated keys present=%v, committed=%v", c, c)
			}
		}},
		// the sealed value reaches neither airctl.db (journal, audit) nor
		// ctl.db nor journald, whatever the phase the host agent died in
		{api.OpPlanApply, nil, []string{"%raw", "secret-seal"}, func(t *testing.T, c bool) {
			if exists(crsFile()) != c {
				t.Errorf("version file present=%v, committed=%v", !c, c)
			}
			if l := scanFor(t, crashSecretValue, nil); len(l) > 0 {
				t.Errorf("sealed value found in %v", l)
			}
		}},
		// a generated credential is there exactly when the plan committed
		// (the undo removes the new ciphertext and the directories it made)
		{api.OpPlanApply, nil, []string{"%raw", "cred-seal"}, func(t *testing.T, c bool) {
			if exists(crashCredFile()) != c {
				t.Errorf("credential present=%v, committed=%v", !c, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) {
			crashSecretVersion = int(time.Now().UnixNano()%1000000) + 1
			rawOK(t, rawPlan("setup", crs, secretStep(api.IntentSecretSeal, api.SecretSeal{Version: crashSecretVersion, Value: []byte("crash-remove-value")})))
		}, []string{"%raw", "secret-remove"}, func(t *testing.T, c bool) {
			if exists(crsFile()) == c {
				t.Errorf("version file present=%v, committed=%v", c, c)
			}
		}},
		// remote certificates: the record holds the new certificate (or
		// the revocation) exactly when the plan committed
		{api.OpPlanApply, func(t *testing.T) { ensureCrashRemote() }, []string{"%raw", "linkca-issue"}, func(t *testing.T, c bool) {
			if changed := remoteSerial(crashRemote) != crashRemoteFrom; changed != c {
				t.Errorf("remote certificate changed=%v, committed=%v", changed, c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { ensureCrashRemote() }, []string{"%raw", "linkca-revoke"}, func(t *testing.T, c bool) {
			if revoked := remoteSerial(crashRemote) == ""; revoked != c {
				t.Errorf("remote certificate revoked=%v, committed=%v", revoked, c)
			}
		}},
		// the CTL link: the serial and the bundle are both the new ones
		// exactly when the plan committed (the undo restores both files)
		{api.OpPlanApply, func(t *testing.T) { recordCTLLink() }, []string{"%raw", "linkca-issue-ctl"}, func(t *testing.T, c bool) {
			now, _ := os.ReadFile(linkBundle)
			if changed := linkSerial(api.ChannelCTL) != crashCTLFrom; changed != c {
				t.Errorf("ctl link certificate changed=%v, committed=%v", changed, c)
			}
			if changed := !bytes.Equal(now, crashCTLBundle); changed != c {
				t.Errorf("ctl link bundle changed=%v, committed=%v", changed, c)
			}
			if _, alive := linkDial(t, now); !alive {
				t.Error("the CTL link refuses its current bundle")
			}
		}},
		{api.OpPlanApply, nil, []string{"%raw", "sshd"}, func(t *testing.T, c bool) {
			cur, _ := os.ReadFile(sshdDropIn)
			if strings.Contains(string(cur), "MaxAuthTries "+crashMaxAuth+"\n") != c {
				t.Errorf("sshd drop-in %q, committed=%v", cur, c)
			}
		}},
	}
}

// TestCR_CrashAfterReceipt: the host agent dies after the receipt of a control
// service restart (or master key rotation) is out and before the work
// runs. Recovery settles the open work: the unit kept its main process, the failure event names the receipt's operation and the
// administrators get one notification saying the host agent stopped before
// carrying it out; another daemon start reports nothing again.
func TestCR_CrashAfterReceipt(t *testing.T) {
	must(filepath.Join(binDir, "airctl-crash"), "admin", "install")
	waitDaemon(t)
	for _, c := range []struct {
		name, user string
		args       []string
		op         api.Op
		unit       string
		failed     string
		body       string
	}{
		{"ctl-restart", "root", []string{"system", "control", "restart"}, api.OpSystemControlRestart, ctlServiceUnit, api.EventControlRestartFailed, api.NotifyBody(api.EventControlRestartFailed) + "_interrupted"},
		{"ctl-rekey", "root", []string{"system", "control", "rekey"}, api.OpSystemControlRekey, ctlServiceUnit, api.EventControlRestartFailed, api.NotifyBody(api.EventControlRestartFailed) + "_rekey"},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := mainPID(t, c.unit)
			if err := os.WriteFile(crashFile, []byte(string(c.op)+":"+module.AfterReceipt), 0o644); err != nil {
				t.Fatal(err)
			}
			r := decode[api.Receipt](t, ok(t, c.user, append(c.args, "--yes")...))
			for i := 0; exists(crashFile); i++ {
				if i == 100 {
					_ = os.Remove(crashFile)
					t.Fatal("the host agent did not reach the crash point after the receipt")
				}
				time.Sleep(100 * time.Millisecond)
			}
			waitDaemon(t)
			reported := func() (events, notices int) {
				for _, e := range allEvents(t) {
					if e.Data == r.OpID {
						if e.Kind != c.failed {
							t.Fatalf("outcome %+v", e)
						}
						events++
					}
				}
				for _, n := range decode[api.NotifyListResult](t, ok(t, "adm1", "notify", "list", "--topic", c.failed)).Notifications {
					if n.Body.Args["op"] == r.OpID {
						if n.Body.Key != c.body || n.Body.Args["retry"] != "airctl system control restart" || n.Body.Args["unit"] != c.unit {
							t.Fatalf("notification %+v", n)
						}
						notices += n.Count
					}
				}
				return
			}
			for i := 0; ; i++ {
				if e, n := reported(); e == 1 && n == 1 {
					break
				} else if i == 100 || e > 1 || n > 1 {
					t.Fatalf("%d failure events, %d notifications", e, n)
				}
				time.Sleep(100 * time.Millisecond)
			}
			if h := decode[api.HealthResult](t, ok(t, "adm1", "health")); h.Unfinished != 0 || h.AuditChain != "ok" {
				t.Fatalf("%+v", h)
			}
			if pid := mainPID(t, c.unit); pid != before {
				t.Errorf("%s main pid %d, was %d", c.unit, pid, before)
			}
			// another start settles nothing again
			if _, err := units(t).Restart(context.Background(), "airctld.service"); err != nil {
				t.Fatal(err)
			}
			waitDaemon(t)
			time.Sleep(time.Second)
			if e, n := reported(); e != 1 || n != 1 {
				t.Fatalf("after another start: %d failure events, %d notifications", e, n)
			}
			if c.op != api.OpSystemControlRekey {
				return
			}
			// the rotation waits for the restart, and says so; the restart
			// finishes it
			if out := deny(t, api.CodeConflict, "root", "system", "control", "rekey", "--yes"); !strings.Contains(out.Err+out.Out, "airctl system control restart") {
				t.Fatalf("rekey while pending: %+v", out)
			}
			ok(t, "root", "system", "control", "restart", "--yes")
			for i := 0; exists(ctlNextFile) || !ctlAnswers(); i++ {
				if i == 300 {
					t.Fatalf("rotation did not finish after the restart: next present=%v", exists(ctlNextFile))
				}
				time.Sleep(200 * time.Millisecond)
			}
		})
	}
}

func TestCR_CrashRecoveryEveryWriteOp(t *testing.T) {
	must(filepath.Join(binDir, "airctl-crash"), "admin", "install")
	waitDaemon(t)
	seen := map[api.Op]bool{}
	hit := 0
	covered := map[api.Intent]bool{}
	for i, c := range append(append(crashCases(t), siteCrashCases()...), placeCrashCases()...) {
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
					if a == "%n" {
						a = fmt.Sprint(3 + i%5 + len(state))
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
					if c.op == api.OpSystemControlRestart {
						restartedAfterReceipt(t, units(t), ctlServiceUnit, crashCTLPID, r)
					}
					t.Skipf("%s has no %s step (database-only operation)", c.op, state)
				}
				hit++
				if r.Code == 0 {
					t.Fatalf("client reported success although the host agent died: %s", r)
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
				if c.op == api.OpPlanApply {
					settledAtStart(t, st)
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

// TestCR_CTLSettlesInterrupted: the control service dies between its audit
// intent and result, once before it sends the plan and once after the
// host agent committed it. After a restart the open request is settled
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
		t.Fatal("the control service did not come back")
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
			t.Fatalf("%s: the request succeeded although the control service died: %s", c.point, r)
		}
		ctlUp()
		var res api.DecisionRecord
		var raw string
		for i := 0; i < 50 && res.Seq == 0; i++ {
			out := ok(t, "adm1", "audit", "authz", "list", "-n", "500")
			recs := oldestFirst(decode[api.AuditAuthzListResult](t, out).Records)
			req := ""
			for _, d := range recs {
				if d.Op == "sshd.set" && d.Account == "adm1" && d.Phase == "intent" {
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
	// the plan it sends. The control service dies before or after that plan;
	// Settle closes the request (interrupted with the unit still stopped,
	// or ok with the exec_seq of the committed plan and the unit started).
	_ = m.ResetFailed(ctx, "crapply.service")
	q("service", "create", "crapply", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	q("service", "install", "crapply")
	q("service", "desired-state", "set", "crapply", "--policy", "apply")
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
				t.Fatalf("the request succeeded although the control service died at ctl.plan:%s: %s", c.point, r)
			}
			ctlUp()
			var res api.DecisionRecord
			for i := 0; i < 50 && res.Seq == 0; i++ {
				recs := authzRecords(t, "adm1", 500)
				req := ""
				for _, d := range recs {
					if d.Op == "reconcile.apply" && d.Account == "adm1" && d.Phase == "intent" {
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
	// airctl, the control service's pass sends the correction and dies before
	// or after the plan. Settle closes the request (interrupted, or ok
	// with the exec_seq of the committed plan); the restarted service's
	// next pass converges the unit either way.
	_ = m.ResetFailed(ctx, "crauto.service")
	q("service", "create", "crauto", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	q("service", "install", "crauto")
	q("service", "desired-state", "set", "crauto", "--policy", "auto")
	defer func() {
		_ = as("adm1", "service", "desired-state", "set", "crauto", "--policy", "report", "--yes")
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
		for _, d := range authzRecords(t, "adm1", 1) {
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
			t.Fatalf("%s: the control service did not reach its crash point", c.point)
		}
		ctlUp()
		var res api.DecisionRecord
		for i := 0; i < 50 && res.Seq == 0; i++ {
			recs := authzRecords(t, "adm1", 500)
			req := ""
			for _, d := range recs {
				if d.Seq > head && d.Op == "reconcile.correct" && d.Phase == "intent" && d.Account == "system:reconcile" && strings.Contains(d.Detail, "(service crauto)") {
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

// settledAtStart checks the exec_log of a crashed plan: the host agent wrote
// the intent before it ran and settled the result at start from the
// journal (ok when committed, AIR-INTERRUPTED when rolled back); no plan
// intent is left without a result.
func settledAtStart(t *testing.T, state string) {
	t.Helper()
	d := db(t)
	var open int
	if err := d.QueryRow(`SELECT count(*) FROM exec_log i WHERE i.op='plan.apply' AND i.phase='intent' AND NOT EXISTS
	  (SELECT 1 FROM exec_log r WHERE r.request_id=i.request_id AND r.phase='result')`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Fatalf("%d plan intents without a result", open)
	}
	var outcome, code string
	if err := d.QueryRow(`SELECT outcome, code FROM exec_log WHERE phase='result' AND op_id=
	  (SELECT id FROM operations WHERE type='plan.apply' ORDER BY created_at DESC, rowid DESC LIMIT 1) ORDER BY seq LIMIT 1`).Scan(&outcome, &code); err != nil {
		t.Fatalf("no result for the crashed plan: %v", err)
	}
	if want := map[string]string{"committed": "ok/", "rolled_back": "error/" + string(api.CodeInterrupted)}[state]; outcome+"/"+code != want {
		t.Fatalf("crashed plan settled as %s/%s, want %s", outcome, code, want)
	}
}
