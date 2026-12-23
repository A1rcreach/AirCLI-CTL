//go:build harness

package acceptance

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

// freePort is a loopback TCP port nobody listens on now.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

// run runs name with args (one by one, no shell) and fails the test with
// its output on error.
func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := sh(append([]string{name}, args...)...); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// start starts a background process that ends with the test.
func start(t *testing.T, name string, args ...string) {
	t.Helper()
	p, err := execx.Start(context.Background(), argv(name, args...), execx.Options{Env: os.Environ()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Stop)
}

// waitListening waits until addr accepts connections.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	wait.EventuallyWithin(t, "listening on "+addr, 15*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})
}

// T-09 (R-CLI-SSH): the remote CLI entry listens on loopback only; a
// remote host reaches it through an SSH tunnel. A throwaway sshd (loopback
// only, temporary host and user keys, forwarding to the entry's address
// and nothing else) carries "ssh -L"; through the tunnel the remote CLI
// signs bob in and reads, and with the tunnel gone it reaches nothing.
func TestR_RemoteCLIOverSSHTunnel(t *testing.T) {
	const pw = "a long remote password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	dir := t.TempDir()
	hostKey, userKey := filepath.Join(dir, "host"), filepath.Join(dir, "user")
	for _, k := range []string{hostKey, userKey} {
		run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "airctl-harness", "-f", k)
	}
	pub, err := os.ReadFile(userKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	authorized := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorized, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	hostPub, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	sshPort, tunnelPort := freePort(t), freePort(t)
	known := filepath.Join(dir, "known_hosts")
	hf := strings.Fields(string(hostPub))
	if err := os.WriteFile(known, []byte("[127.0.0.1]:"+sshPort+" "+hf[0]+" "+hf[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := strings.Join([]string{
		"ListenAddress 127.0.0.1", "Port " + sshPort, "HostKey " + hostKey,
		"PidFile none", "UsePAM no", "StrictModes no", "LogLevel ERROR",
		"AuthorizedKeysFile " + authorized, "AuthenticationMethods publickey",
		"PasswordAuthentication no", "KbdInteractiveAuthentication no",
		"AllowUsers root", "PermitRootLogin prohibit-password",
		"AllowTcpForwarding local", "PermitOpen " + remoteAddr, "X11Forwarding no", "",
	}, "\n")
	confPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	run(t, "/usr/sbin/sshd", "-t", "-f", confPath)
	start(t, "/usr/sbin/sshd", "-D", "-e", "-f", confPath)
	waitListening(t, "127.0.0.1:"+sshPort)

	ctx, stop := context.WithCancel(context.Background())
	tunnel, err := execx.Start(ctx, argv("ssh", "-N", "-F", "/dev/null", "-i", userKey, "-p", sshPort,
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ExitOnForwardFailure=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+known,
		"-L", "127.0.0.1:"+tunnelPort+":"+remoteAddr, "root@127.0.0.1"), execx.Options{Env: os.Environ()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); _ = tunnel.Wait() })
	waitListening(t, "127.0.0.1:"+tunnelPort)

	viaTunnel := func(args ...string) []string {
		return append([]string{"--remote", "127.0.0.1:" + tunnelPort, "--remote-cert-key", remoteClientKey, "--remote-cert", remoteClientCert,
			"--session-file", remoteSession + ".ssh"}, args...)
	}
	if r := asIn("root", pw+"\n", viaTunnel("identity", "login", "bob", "--from-stdin")...); r.Code != 0 {
		t.Fatalf("login through the tunnel: %s", r)
	}
	who := decode[api.WhoamiResult](t, ok(t, "root", viaTunnel("identity", "whoami")...))
	if who.Account != "bob" || who.Via != "remote-cli" {
		t.Fatalf("whoami through the tunnel: %+v", who)
	}
	// the tunnel carries nothing else: the sshd forwards to the entry only
	if out, err := sh("ssh", "-F", "/dev/null", "-i", userKey, "-p", sshPort, "-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile="+known, "-W", "127.0.0.1:22", "root@127.0.0.1"); err == nil {
		t.Fatalf("the throwaway sshd forwarded to another address: %s", out)
	}
	ok(t, "root", viaTunnel("identity", "logout")...)
	stop()
	_ = tunnel.Wait()
	if r := as("root", viaTunnel("identity", "whoami")...); r.Code == 0 {
		t.Fatal("reached the entry with the tunnel gone")
	}
}
