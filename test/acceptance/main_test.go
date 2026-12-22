//go:build harness

// Package acceptance runs every scenario of docs/spec/acceptance.md against
// a real installation: real systemd (PID 1 of the harness namespaces),
// real accounts, sshd, visudo and journald, the host agent installed with
// `airctl admin install`, and the CLI run as different Unix users.
// It must run as root inside test/harness (scripts/harness-test.sh).
package acceptance

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

const (
	root        = "/aircreach"
	etcDir      = root + "/.airctl/etc"              // AirCreach's configuration, in its own tree
	channelsDir = root + "/.airctl/secrets/channels" // the link certificate bundles
	dbPath      = root + "/.airctl/data/host/airctl.db"
	aptLog      = "/run/fake-apt.log"
	fakeApt     = "/usr/local/sbin/fake-apt-get"
)

var binDir string // directory with airctl, airctl-next, airctl-crash, airctl-fakecaddy(-next)

// bin resolves a command name on the system path: execx takes only
// absolute paths.
func bin(name string) string {
	if strings.HasPrefix(name, "/") {
		return name
	}
	for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if fi, err := os.Stat(filepath.Join(d, name)); err == nil && !fi.IsDir() {
			return filepath.Join(d, name)
		}
	}
	return name
}

// argv is a command line with its program resolved.
func argv(name string, args ...string) []string { return append([]string{bin(name)}, args...) }

// sh runs a command through execx (argv, no shell) with the harness's
// environment and returns stdout followed by stderr.
func sh(cmd ...string) (string, error) {
	r, err := execx.Run(context.Background(), argv(cmd[0], cmd[1:]...), execx.Options{Env: os.Environ(), Timeout: 5 * time.Minute})
	return string(r.Stdout) + string(r.Stderr), err
}

func must(argv ...string) string {
	out, err := sh(argv...)
	if err != nil {
		panic(fmt.Sprintf("%v: %v\n%s", argv, err, out))
	}
	return out
}

func TestMain(m *testing.M) {
	if h := os.Getenv("AIRCTL_ACCEPT_RAW"); h != "" {
		os.Exit(rawHelper(h))
	}
	if len(os.Args) == 3 && os.Args[1] == "accept-listen" {
		os.Exit(listenHelper(os.Args[2]))
	}
	if len(os.Args) == 3 && os.Args[1] == "accept-cred" {
		os.Exit(credHelper(os.Args[2]))
	}
	if os.Geteuid() != 0 {
		fmt.Println("acceptance: skipped (must run as root inside test/harness)")
		os.Exit(0)
	}
	exe, _ := os.Executable()
	binDir = filepath.Dir(exe)
	setup()
	os.Exit(m.Run())
}

func setup() {
	must("groupadd", "-f", "docker")
	for _, u := range []string{"alice", "bob", "adm1"} {
		must("useradd", "-m", "-s", "/bin/bash", u)
	}
	must("gpasswd", "-a", "adm1", "sudo")
	must("mkdir", "-p", etcDir, "/usr/local/sbin")
	must("useradd", "-r", "-s", "/usr/sbin/nologin", linkUser)
	must("install", "-D", "-o", "root", "-g", "root", "-m", "0755", filepath.Join(binDir, "airctl-fakecaddy"), gwProgram)
	must("install", "-D", "-o", "root", "-g", "root", "-m", "0755", filepath.Join(binDir, "airctl-fakedocker"), fakeDocker)
	must("install", "-D", "-o", "root", "-g", "root", "-m", "0755", filepath.Join(binDir, "airctl-fakekube"), fakeKube)
	must("mkdir", "-p", dockerSocketDir)
	// apt-get stand-in: records argv, fails for "failpkg".
	if err := os.WriteFile(fakeApt, []byte("#!/bin/bash\necho \"$*\" >> "+aptLog+"\n[ \"${@: -1}\" != failpkg ]\n"), 0o755); err != nil {
		panic(err)
	}
	cfg := map[string]any{"root": root, "ops_user": "ops", "ops_group": "ops", "unit_dir": "/etc/systemd/system",
		"sshd_config_dir": "/etc/ssh/sshd_config.d", "sshd": "/usr/sbin/sshd", "ssh_unit": sshUnit,
		"apt_get": fakeApt, "socket": "/run/airctl/api.sock",
		"placement": map[string]any{"root": gwPlaced},
		"web": map[string]any{"delegate_user": linkUser,
			"channel":        map[string]any{"mode": "tcp", "listen": linkListen, "cert_file": linkBundle},
			"gateway_listen": map[string]any{"http": fakecaddy.HTTPAddr, "https": fakecaddy.TLSAddr}}}
	cfg["remote_cli"] = map[string]any{"cert_file": remoteBundle}
	cfg["runtimes"] = map[string]any{"docker": map[string]any{"socket": dockerSocket},
		"kube": map[string]any{"kubeconfig": kubeconfigFile, "namespaces": kubeNamespaces}}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(etcDir+"/config.json", b, 0o600); err != nil {
		panic(err)
	}
	must("chmod", "0600", etcDir+"/config.json")
	exe, _ := os.Executable()
	must("install", "-m", "0755", exe, helper)
	// the gateway program is the harness's own (airctl-fakecaddy): nothing
	// is downloaded; the control service is not configured yet, so no
	// initial administrator either (the suite makes its own accounts)
	fmt.Print(must(filepath.Join(binDir, "airctl"), "admin", "install", "--gateway-program", gwProgram))
	// the control service holds the accounts and the policy: root sets them
	// up through ctl.sock once it runs; it starts the gateway
	// (gateway.program, airctl-fakecaddy) as its child
	startCTLService()
	// the suite registers and adopts its Docker objects itself: discovery
	// only suggests (automatic registration is covered by the world tests)
	fmt.Print(must(filepath.Join(binDir, "airctl"), "setting", "system", "set", "discovery.docker.mode", "suggest", "--yes"))
	// Accounts of the own account store, bound to the host users: adm1
	// is admin; ops holds user and the test role deployer (start/stop/
	// restart/backup/check on plain services; no role is preset besides
	// admin and user); alice holds user and operates plain services
	// through her own custom role; bob holds user.
	a := filepath.Join(binDir, "airctl")
	fmt.Print(must(a, "access", "role", "create", "alice", "--note", "acceptance", "--rules",
		rulesFile("alice", `[{"effect":"allow","ops":["service.*"],"when":[{"eq":{"left":{"ref":"resource.plain"},"right":{"str":"true"}}}]}]`), "--yes"))
	fmt.Print(must(a, "access", "role", "create", deployerRole, "--note", "acceptance", "--rules",
		rulesFile(deployerRole, `[{"effect":"allow","ops":["service.start","service.stop","service.restart","service.backup","service.monitor.check"],"when":[{"eq":{"left":{"ref":"resource.plain"},"right":{"str":"true"}}}]}]`), "--yes"))
	for _, acc := range [][]string{{"adm1", "admin"}, {"ops", deployerRole, "member"}, {"alice", "alice", "member"}, {"bob", "member"}} {
		fmt.Print(must(a, "identity", "account", "create", acc[0], "--host", acc[0], "--yes"))
		for _, r := range acc[1:] {
			fmt.Print(must(a, "access", "grant", "create", "--account", acc[0], "--source", "role", "--role", r, "--yes"))
		}
	}
	// the remote user's certificate for the remote CLI entry
	issueRemoteCert(remoteCertName, remoteClientKey, remoteClientCert)
}

// rulesFile writes a role's rules (JSON) to a file for --rules.
func rulesFile(name, rules string) string {
	p := filepath.Join(os.TempDir(), "airctl-rules-"+name+".json")
	if err := os.WriteFile(p, []byte(rules), 0o644); err != nil {
		panic(err)
	}
	return p
}

// deployerRole is the test fixture's custom role for the ops account.
const deployerRole = "deployer"

// helper is a copy of the test binary every user can execute.
const helper = "/usr/local/bin/airctl-accept-helper"

// result of one CLI run.
type result struct {
	Out, Err string
	Code     int
}

func (r result) String() string {
	return fmt.Sprintf("exit %d\nstdout: %s\nstderr: %s", r.Code, r.Out, r.Err)
}

// Has reports whether stderr names the API error code.
func (r result) Has(code api.Code) bool { return strings.Contains(r.Err, string(code)) }

// as runs `airctl --json ARGS` as user ("root" runs it directly).
func as(user string, args ...string) result { return asIn(user, "", args...) }

// asIn is as with stdin.
func asIn(user, stdin string, args ...string) result {
	line := append([]string{"/usr/local/bin/airctl", "--json"}, args...)
	if user != "root" {
		line = append(argv("runuser", "-u", user, "--"), line...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r, err := execx.Run(ctx, line, execx.Options{Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}, Stdin: []byte(stdin), Timeout: 60 * time.Second})
	code := r.Code
	if err != nil && code == 0 {
		code = -1
	}
	return result{string(r.Stdout), string(r.Stderr), code}
}

// ok runs as() and fails the test unless it exits 0.
func ok(t *testing.T, user string, args ...string) result {
	t.Helper()
	r := as(user, args...)
	if r.Code != 0 {
		t.Fatalf("%s %v: %s", user, args, r)
	}
	return r
}

// deny asserts the command fails with code.
func deny(t *testing.T, code api.Code, user string, args ...string) result {
	t.Helper()
	r := as(user, args...)
	if r.Code == 0 || !r.Has(code) {
		t.Fatalf("%s %v: want %s, got %s", user, args, code, r)
	}
	return r
}

func decode[T any](t *testing.T, r result) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(r.Out), &v); err != nil {
		t.Fatalf("decode %T: %v\n%s", v, err, r.Out)
	}
	return v
}

// updateSpec reads a service's contract, changes it and replaces it with
// `service update --from-file` as user.
func updateSpec(t *testing.T, user, name string, mut func(*api.ServiceSpec)) result {
	t.Helper()
	f, err := os.CreateTemp("/tmp", "airctl-spec-*.json")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })
	writeSpec(t, f.Name(), name, mut)
	return as(user, "service", "update", name, "--from-file", f.Name(), "--yes")
}

// writeSpec writes a service's current contract, changed by mut, to file
// (readable by the unprivileged CLI users).
func writeSpec(t *testing.T, file, name string, mut func(*api.ServiceSpec)) {
	t.Helper()
	cur := decode[api.ServiceShowResult](t, ok(t, "adm1", "service", "show", name))
	mut(&cur.Spec)
	b, err := json.Marshal(cur.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
}

func units(t *testing.T) *systemd.Manager {
	t.Helper()
	m, err := systemd.Dial("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func unitState(t *testing.T, unit string) (active, file string) {
	st, err := units(t).Status(context.Background(), unit)
	if err != nil {
		return "", ""
	}
	return st.ActiveState, st.UnitFileState
}

func stat(t *testing.T, p string) (mode os.FileMode, owner string) {
	t.Helper()
	out, err := sh("stat", "-c", "%a %U:%G", p)
	if err != nil {
		t.Fatalf("stat %s: %v %s", p, err, out)
	}
	var m uint32
	f := strings.Fields(out)
	fmt.Sscanf(f[0], "%o", &m)
	return os.FileMode(m), f[1]
}

func db(t *testing.T) *sql.DB {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// rawHelper sends one raw request frame as the invoking user (used through
// runuser) and prints the response JSON: root's goes to the host agent's
// api.sock, everyone else's to the control service's ctl.sock (api.sock
// refuses them).
func rawHelper(frame string) int {
	sock := apiclient.CTLSocket
	if os.Geteuid() == 0 {
		sock = apiclient.DefaultSocket
	}
	if s := os.Getenv("AIRCTL_ACCEPT_SOCK"); s != "" {
		sock = s
	}
	c, err := apiclient.Dial(sock)
	if err != nil {
		fmt.Println(err)
		return 6
	}
	defer c.Close()
	resp, err := c.Raw(json.RawMessage(frame))
	if err != nil {
		fmt.Println(err)
		return 1
	}
	b, _ := json.Marshal(resp)
	fmt.Println(string(b))
	return 0
}

func raw(t *testing.T, user, frame string) api.Response {
	t.Helper()
	res, err := execx.Run(context.Background(), argv("runuser", "-u", user, "--", "/usr/bin/env", "AIRCTL_ACCEPT_RAW="+frame, helper), execx.Options{Env: os.Environ()})
	out := res.Stdout
	if err != nil {
		t.Fatalf("raw helper: %v %s", err, out)
	}
	var r api.Response
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("raw response %q: %v", out, err)
	}
	return r
}

// logText is a log page's lines joined by newlines.
func logText(l api.LogsResult) string {
	var b strings.Builder
	for _, x := range l.Lines {
		b.WriteString(x.Text + "\n")
	}
	return b.String()
}
