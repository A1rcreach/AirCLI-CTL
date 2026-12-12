//go:build harness

package acceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdbus"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
)

// The CTL service as the harness deploys it: its own unit running as the
// link account, its state directory holding ctl.db, its runtime directory
// holding the local socket of the CLI.
const (
	ctlServiceUnit   = "airctl-ctl.service"
	ctlServiceBin    = "/usr/local/sbin/airctl-ctl-service"
	ctlServiceConfig = "/etc/airctl/ctl-service.json"
	ctlSock          = "/run/airctl-ctl/ctl.sock"
	ctlDB            = "/var/lib/airctl/ctl.db"
	ctlHTTPAddr      = "127.0.0.1:7446"
	// ctlMasterKey is the CTL service's master key sealed by
	// systemd-creds; systemd decrypts it into $CREDENTIALS_DIRECTORY.
	ctlMasterKey = "/etc/airctl/ctl-master-key.cred"
)

// sealMasterKey seals a fresh random master key with systemd-creds (the
// plaintext only passes through a pipe).
func sealMasterKey() {
	key := make([]byte, masterkey.Size)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	cmd := exec.Command("systemd-creds", "encrypt", "--name="+masterkey.Credential, "-", ctlMasterKey)
	cmd.Stdin = bytes.NewReader(key)
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("systemd-creds encrypt: %v %s", err, out))
	}
}

// startCTLService installs the CTL service's configuration and unit and
// starts it; the daemon must already listen on the link.
func startCTLService() {
	must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
	cfg := map[string]any{"allowed_hosts": []string{"ctl.test"},
		"listen": map[string]any{"mode": "tcp", "addr": ctlHTTPAddr},
		// the CTL service reaches the daemon on api.sock: plans carrying
		// secret plaintext travel only on the unix link. The daemon still
		// serves the TCP link (link key tests dial it directly).
		"daemon":       map[string]any{"mode": "unix", "socket": apiclient.DefaultSocket},
		"local_socket": ctlSock, "database": ctlDB,
		"session_ttl_seconds": 3600, "read_only": false, "oidc_issuer": "https://ctl.test",
		"remote_cli": map[string]any{"listen": remoteAddr, "key_file": remoteKey, "session_ttl_seconds": 3600}}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(ctlServiceConfig, b, 0o640); err != nil {
		panic(err)
	}
	must("chown", "root:"+linkUser, ctlServiceConfig)
	sealMasterKey()
	unit := "[Service]\nUser=" + linkUser + "\nExecStart=" + ctlServiceBin + " ctl-service --config " + ctlServiceConfig +
		"\nLoadCredentialEncrypted=" + masterkey.Credential + ":" + ctlMasterKey +
		"\nStateDirectory=airctl\nStateDirectoryMode=0700\nRuntimeDirectory=airctl-ctl\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\nUMask=0077\n"
	if err := os.WriteFile("/etc/systemd/system/"+ctlServiceUnit, []byte(unit), 0o644); err != nil {
		panic(err)
	}
	units, err := systemdbus.Dial("")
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
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(ctlSock); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	st, _ := units.Status(ctx, ctlServiceUnit)
	panic("ctl service did not open " + ctlSock + ": " + st.ActiveState)
}

// TestCTLServiceLocalSocket: the deployed CTL service answers on its local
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

// TestCTLServiceAPISocketPrivate: api.sock is 0660 root:<CTL service's
// primary group>: root and the CTL service connect, anyone else gets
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
