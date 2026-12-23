package procfs

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func TestFakeProc(t *testing.T) {
	r := t.TempDir()
	write(t, r+"/net/tcp", tcpHeader+
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 111 1\n"+
		"   1: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1\n"+
		"   2: 0100007F:1F92 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 333 1\n")
	write(t, r+"/net/tcp6", tcpHeader+
		"   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001 0 444 1\n")
	write(t, r+"/42/status", "Name:\tweb\nUid:\t1001\t1001\t1001\t1001\nGid:\t1002\t1002\t1002\t1002\n")
	write(t, r+"/42/cgroup", "0::/system.slice/web.service\n")
	write(t, r+"/42/stat", "42 (we b) (x)) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 1500 1 1 18446744073709551615\n")
	write(t, r+"/42/cmdline", "/usr/bin/web\x00--port\x008080\x00")
	write(t, r+"/42/environ", "LANG=C\x00EMPTY=\x00BAD\x00")
	write(t, r+"/uptime", "75.50 10.00\n")
	write(t, r+"/7/stat", "7 (other) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 1 1 1\n")
	write(t, r+"/7/status", "Name:\tother\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n")
	write(t, r+"/7/cgroup", "0::/user.slice/user-0.slice/session-1.scope\n")
	for _, d := range []string{r + "/42/fd", r + "/7/fd"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for fd, target := range map[string]string{"/42/fd/3": "socket:[111]", "/42/fd/4": "socket:[444]", "/42/fd/5": "/dev/null", "/7/fd/9": "socket:[444]"} {
		if err := os.Symlink(target, r+fd); err != nil {
			t.Fatal(err)
		}
	}
	p := &Proc{Root: r}
	ports, _ := p.Listening()
	if len(ports) != 2 || ports[0] != 8080 || ports[1] != 8081 {
		t.Fatalf("listening %v", ports)
	}
	pi, err := p.Process(42)
	if err != nil || pi.UID != 1001 || pi.GID != 1002 || pi.Unit != "web.service" || pi.Cgroup != "/system.slice/web.service" ||
		pi.Comm != "we b) (x)" || pi.PPID != 7 || pi.Start != 1500 || pi.Age != 60500*time.Millisecond {
		t.Fatalf("process %+v %v", pi, err)
	}
	if argv, err := p.Cmdline(42); err != nil || len(argv) != 3 || argv[2] != "8080" {
		t.Fatalf("cmdline %q %v", argv, err)
	}
	if env, err := p.Environ(42); err != nil || len(env) != 2 || env["LANG"] != "C" || env["EMPTY"] != "" {
		t.Fatalf("environ %v %v", env, err)
	}
	if _, err := p.Cmdline(99); !errors.Is(err, ErrNoProcess) {
		t.Fatalf("cmdline of a missing process: %v", err)
	}
	if _, err := p.Process(99); err == nil {
		t.Fatal("missing process found")
	}
	ls, err := p.Listeners()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, l := range ls {
		got[strconv.Itoa(l.Port)+"/"+strconv.Itoa(int(l.PID))+"/"+l.Unit+"/"+l.Cgroup+"/"+l.Comm] = true
	}
	for _, w := range []string{"8080/42/web.service//system.slice/web.service/we b) (x)", "8080/7/session-1.scope//user.slice/user-0.slice/session-1.scope/other", "8081/0///"} {
		if !got[w] {
			t.Errorf("missing listener %s in %v", w, ls)
		}
	}
	// Missing both net/tcp and net/tcp6 must return an error, never empty slice.
	empty := &Proc{Root: t.TempDir()}
	if _, err := empty.Listeners(); err == nil {
		t.Fatal("expected error when net/tcp and net/tcp6 are both missing")
	}
	if _, err := empty.Listening(); err == nil {
		t.Fatal("expected Listening error when net/tcp and net/tcp6 are both missing")
	}
	// IPv4-only proc (net/tcp present, net/tcp6 absent) must still succeed.
	ipv4Dir := t.TempDir()
	write(t, ipv4Dir+"/net/tcp", tcpHeader+
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n")
	if ipv4Ports, err := (&Proc{Root: ipv4Dir}).Listening(); err != nil || len(ipv4Ports) != 1 || ipv4Ports[0] != 8080 {
		t.Fatalf("IPv4-only Listening: ports=%v err=%v", ipv4Ports, err)
	}
}

func TestUnitOfCgroup(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/web.service\n":         "web.service",
		"0::/system.slice/web.service/sub\n":     "web.service",
		"0::/init.scope\n":                       "init.scope",
		"0::/\n":                                 "",
		"1:name=systemd:/x.service\n0::/a.slice": "",
	} {
		if got := UnitOfCgroup(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// TestRealProc checks that a socket of this very process is attributed to it.
func TestRealProc(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skipf("loopback listen not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	ls, err := (&Proc{}).Listeners()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ls {
		if x.Port == port && x.PID == uint32(os.Getpid()) && x.UID == uint32(os.Getuid()) {
			pi, err := (&Proc{}).Process(x.PID)
			if err != nil || pi.UID != uint32(os.Getuid()) {
				t.Fatalf("process %+v %v", pi, err)
			}
			return
		}
	}
	t.Fatalf("own listener on %d not found in %v", port, ls)
}

func TestLinksOfSelf(t *testing.T) {
	p := Proc{}
	ls, err := p.Links(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, l := range ls {
		names[l.Name] = true
	}
	if !names["exe"] || !names["cwd"] || !names["fd 0"] {
		t.Fatalf("%+v", ls)
	}
	if _, err := p.Links(1 << 30); err == nil {
		t.Fatal("missing process")
	}
}
