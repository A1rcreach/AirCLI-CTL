//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdbus"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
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
)

// startCTLService installs the CTL service's configuration and unit and
// starts it; the daemon must already listen on the link.
func startCTLService() {
	must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
	cfg := map[string]any{"allowed_hosts": []string{"ctl.test"},
		"listen":       map[string]any{"mode": "tcp", "addr": ctlHTTPAddr},
		"daemon":       map[string]any{"mode": "tcp", "addr": linkAddr, "trust": "shared_secret", "key_file": linkKey},
		"local_socket": ctlSock, "database": ctlDB}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(ctlServiceConfig, b, 0o640); err != nil {
		panic(err)
	}
	must("chown", "root:"+linkUser, ctlServiceConfig)
	unit := "[Service]\nUser=" + linkUser + "\nExecStart=" + ctlServiceBin + " ctl-service --config " + ctlServiceConfig +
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
