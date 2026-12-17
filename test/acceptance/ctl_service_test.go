//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
)

// The control service as the harness deploys it: the unit airctl admin
// install renders (the link account, ctl.db under control/data, its runtime
// directory holding the local socket of the CLI), running the control
// service from its own file.
const (
	ctlServiceUnit   = "airctl.service"
	ctlServiceBin    = "/usr/local/sbin/airctl-ctl-service"
	ctlServiceConfig = etcDir + "/ctl-service.json"
	ctlServiceDropIn = "/etc/systemd/system/" + ctlServiceUnit + ".d/airctl-acceptance.conf"
	ctlSock          = "/run/airctl-ctl/ctl.sock"
	ctlDB            = "/aircreach/.airctl/data/control/ctl.db"
	ctlHTTPAddr      = "127.0.0.1:7446"
)

// startCTLService installs the control service's configuration and the
// drop-in naming its file, and starts it; the host agent must already
// listen on the link.
func startCTLService() {
	must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
	cfg := map[string]any{"allowed_hosts": []string{"ctl.test"},
		"listen": map[string]any{"mode": "tcp", "addr": ctlHTTPAddr},
		// a generation handed over drains for up to a minute (G-UPGRADE)
		"gateway": map[string]any{"program": gwProgram, "grace_seconds": 60},
		// the control service reaches the host agent on api.sock: plans carrying
		// secret plaintext travel only on the unix link. The host agent still
		// serves the mutual TLS link (the link tests dial it directly).
		"agent":               map[string]any{"mode": "unix", "socket": apiclient.DefaultSocket},
		"local_socket":        ctlSock,
		"session_ttl_seconds": 3600, "read_only": false, "oidc_issuer": "https://ctl.test",
		"remote_cli": map[string]any{"listen": remoteListen, "cert_file": remoteBundle, "session_ttl_seconds": 3600}}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(ctlServiceConfig, b, 0o640); err != nil {
		panic(err)
	}
	must("chown", "root:"+linkUser, ctlServiceConfig)
	// the unit is the one airctl admin install rendered; this drop-in only
	// runs the control service from its own file, which the crash tests
	// swap for the crashtest build
	exec := "[Service]\nExecStart=\nExecStart=" + ctlServiceBin + " ctl-service --config " + ctlServiceConfig + " --database " + ctlDB + "\n"
	if err := os.WriteFile(ctlServiceDropIn, []byte(exec), 0o644); err != nil {
		panic(err)
	}
	units, err := systemd.Dial("")
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	if err := units.DaemonReload(ctx); err != nil {
		panic(err)
	}
	if _, err := units.Start(ctx, ctlServiceUnit); err != nil {
		panic(err)
	}
	if !ctlAnswers() {
		st, _ := units.Status(ctx, ctlServiceUnit)
		panic("ctl service did not answer on " + ctlSock + ": " + st.ActiveState)
	}
}

// restartCTLService restarts the control service unit and waits until it
// answers (it picks up group memberships at start).
func restartCTLService() {
	units, err := systemd.Dial("")
	if err != nil {
		panic(err)
	}
	if _, err := units.Restart(context.Background(), ctlServiceUnit); err != nil {
		panic(err)
	}
	if !ctlAnswers() {
		panic("ctl service did not answer after its restart")
	}
}

// ctlAnswers waits up to 10 s for the control service to answer a frame on
// its local socket.
func ctlAnswers() bool {
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("unix", ctlSock, time.Second); err == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			err = api.WriteFrame(c, api.Request{ID: "up", Op: "no.such"})
			if err == nil {
				_, err = api.ReadFrame(c)
			}
			c.Close()
			if err == nil {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// TestCTLServiceMasterKeyFromInstall: admin install had the host agent seal
// the master key at the layout's path (root-only, a systemd-creds
// ciphertext, an owned cred-file) and wrote the CTL unit's drop-in that
// loads it; without that drop-in the control service refuses to start, and
// with it back the service starts and signs again.
func TestCTLServiceMasterKeyFromInstall(t *testing.T) {
	key := root + "/.airctl/secrets/creds/airctl/ctl-master.cred"
	mode, owner := stat(t, key)
	if mode.Perm() != 0o600 || owner != "root:root" {
		t.Fatalf("%s %v %s", key, mode, owner)
	}
	dropIn := "/etc/systemd/system/" + ctlServiceUnit + ".d/airctl-master-key.conf"
	b, err := os.ReadFile(dropIn)
	if err != nil || string(b) != "[Service]\nLoadCredentialEncrypted=ctl-master:"+key+"\n" {
		t.Fatalf("drop-in %q %v", b, err)
	}
	d := db(t)
	var n int
	if err := d.QueryRow("SELECT COUNT(*) FROM owned WHERE kind='cred-file' AND path=?", key).Scan(&n); err != nil || n != 1 {
		t.Fatalf("owned cred-file rows %d %v", n, err)
	}
	ctx := context.Background()
	m := units(t)
	aside := dropIn + ".aside" // same directory; systemd reads only *.conf
	if err := os.Rename(dropIn, aside); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		if _, err := os.Stat(aside); err == nil {
			_ = os.Rename(aside, dropIn)
		}
		_ = m.DaemonReload(ctx)
		_ = m.ResetFailed(ctx, ctlServiceUnit)
		_, _ = m.Restart(ctx, ctlServiceUnit)
		ctlAnswers()
	}
	defer restore()
	if err := m.DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	_, _ = m.Restart(ctx, ctlServiceUnit)
	refused := false
	for i := 0; i < 100 && !refused; i++ {
		st, _ := m.Status(ctx, ctlServiceUnit)
		// the unit restarts on failure (RestartSec=2s): a refused start is a
		// failed unit, or one waiting to restart after its main process
		// exited non-zero
		refused = st.ActiveState == "failed" ||
			(st.ActiveState == "activating" && st.SubState == "auto-restart" && st.ExecMainStatus != 0) ||
			(st.ActiveState == "inactive" && i > 10)
		time.Sleep(100 * time.Millisecond)
	}
	if !refused {
		st, _ := m.Status(ctx, ctlServiceUnit)
		t.Fatalf("the control service runs without its master key: %+v", st)
	}
	if out, _ := sh("journalctl", "-u", ctlServiceUnit, "-o", "cat", "--no-pager", "-n", "50"); !strings.Contains(out, "master key: CREDENTIALS_DIRECTORY is not set") {
		t.Errorf("no refusal reason in the journal:\n%s", out)
	}
	restore()
	if !ctlAnswers() {
		t.Fatal("the control service did not come back with its master key")
	}
	if r := as("root", "identity", "oidc", "key", "list"); r.Code != 0 {
		t.Fatalf("key list after restart: %s", r)
	}
}

// TestCTLServiceLocalSocket: the deployed control service answers on its local
// socket through the control dispatcher, and keeps ctl.db private to its
// account.
func TestCTLServiceLocalSocket(t *testing.T) {
	c, err := net.Dial("unix", ctlSock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := api.WriteFrame(c, api.Request{ID: "h1", Op: "no.such"}); err != nil {
		t.Fatal(err)
	}
	raw, err := api.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var out api.Response
	if err := api.DecodeStrict(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Error == nil || out.Error.Code != api.CodeInvalid {
		t.Fatalf("unknown op over ctl.sock: %+v", out)
	}
	st, err := os.Stat(ctlDB)
	if err != nil {
		t.Fatal(err)
	}
	uid := st.Sys().(*syscall.Stat_t).Uid
	if st.Mode().Perm() != 0o600 || uid == 0 {
		t.Fatalf("ctl.db %v uid %d", st.Mode(), uid)
	}
	if fi, err := os.Stat(ctlSock); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("ctl.sock %v %v", fi, err)
	}
}

// TestCTLServiceAPISocketPrivate: api.sock is 0660 root:<control service's
// primary group>: root and the control service connect, anyone else gets
// EACCES (and goes through ctl.sock).
func TestCTLServiceAPISocketPrivate(t *testing.T) {
	mode, owner := stat(t, apiclient.DefaultSocket)
	grp := strings.TrimSpace(must("id", "-gn", linkUser))
	if mode.Perm() != 0o660 || owner != "root:"+grp {
		t.Fatalf("api.sock %v %s, want 0660 root:%s", mode, owner, grp)
	}
	out, err := sh("runuser", "-u", "bob", "--", "env", "AIRCTL_ACCEPT_RAW={\"id\":\"1\",\"op\":\"health\"}", "AIRCTL_ACCEPT_SOCK="+apiclient.DefaultSocket, helper)
	if !strings.Contains(out, "permission denied") {
		t.Fatalf("bob on api.sock: %v %s", err, out)
	}
	if w := decode[api.WhoamiResult](t, ok(t, "root", "identity", "whoami")); !slices.Equal(w.Roles, []string{"admin"}) {
		t.Fatalf("root whoami (ctl.sock): %+v", w)
	}
	if h := decode[api.HealthResult](t, ok(t, "root", "health")); h.AuditChain != "ok" {
		t.Fatalf("root health (api.sock): %+v", h)
	}
}
