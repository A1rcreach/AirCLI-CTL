//go:build harness

package acceptance

import (
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

// nohupStart starts /usr/bin/sleep marker as ops in dir the way a person
// does with nohup … &: detached (setsid -f, so it is an orphan of init),
// output appended to dir/nohup.out, APP_MODE in its environment. It
// returns the process (found by its command line).
func nohupStart(t *testing.T, dir, marker string) spi.ProcessID {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(dir+"/nohup.out", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	u, err := user.Lookup("ops")
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	p, err := os.StartProcess("/usr/bin/setsid", []string{"setsid", "-f", "/usr/bin/sleep", marker}, &os.ProcAttr{Dir: dir,
		Env: []string{"PATH=/usr/bin:/bin", "APP_MODE=accept"}, Files: []*os.File{null, out, out},
		Sys: &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	pf := &procfs.Proc{}
	var id spi.ProcessID
	wait.EventuallyWithin(t, "sleep "+marker+" adoptable", 5*time.Second, func() bool {
		ps, _ := pf.Processes()
		for _, x := range ps {
			if argv, _ := pf.Cmdline(x.PID); slices.Equal(argv, []string{"/usr/bin/sleep", marker}) {
				id = spi.ProcessID{PID: x.PID, Start: x.Start}
				return true
			}
		}
		return false
	})
	return id
}

// alive reports whether the process still runs (and is not a zombie
// waiting for init).
func alive(id spi.ProcessID) bool {
	pi, err := (&procfs.Proc{}).Process(id.PID)
	if err != nil || pi.Start != id.Start {
		return false
	}
	st, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(id.PID), 10) + "/stat")
	return err == nil && !strings.Contains(string(st), ") Z ")
}

// killExact kills the process by its exact PID while it is still the
// process started at its start time.
func killExact(id spi.ProcessID) {
	if alive(id) {
		_ = syscall.Kill(int(id.PID), syscall.SIGKILL)
	}
}

// waitAdoptable waits until service candidates offers the process as
// adoptable (it must have run for a minute).
func waitAdoptable(t *testing.T, pid uint32) {
	t.Helper()
	var last api.CandidatesResult
	wait.EventuallyWithin(t, "process offered", 150*time.Second, func() bool {
		last = decode[api.CandidatesResult](t, ok(t, "adm1", "service", "candidates"))
		return slices.ContainsFunc(last.Candidates, func(c api.Candidate) bool {
			return c.Process != nil && c.Process.Process.PID == pid && c.Blocked.Key == ""
		})
	})
}

// PA-1: a process started by hand with nohup in its service directory
// is offered, previewed (a dry run that changes nothing) and handed over
// to a managed systemd service: the process is stopped, the unit runs
// its command line, and the service starts, stops and reads its logs.
func TestPA_ProcessAdopt(t *testing.T) {
	const name = "padopt"
	dir := root + "/services/" + name
	id := nohupStart(t, dir, "4242")
	defer killExact(id)
	defer q("service", "delete", name)
	defer q("service", "uninstall", name)
	waitAdoptable(t, id.PID)
	adopt := []string{"service", "adopt", "--process", strconv.FormatUint(uint64(id.PID), 10), "--env", "APP_MODE", "--name", name}
	out := ok(t, "adm1", append(adopt, "--dry-run")...)
	dry := decode[api.ServiceAdoptResult](t, out)
	sd := dry.Spec.Runtime.Systemd
	// the preview names the variable, never its value
	if strings.Contains(out.Out, "accept") || !strings.Contains(dry.Unit, "APP_MODE="+api.RedactedValue) || len(dry.Steps) != 5 {
		t.Fatalf("the preview carries the environment value or no steps: %s", out.Out)
	}
	if sd == nil || !slices.Equal(sd.Exec.Argv, []string{"/usr/bin/sleep", "4242"}) || sd.Exec.Env["APP_MODE"] != api.RedactedValue ||
		sd.Run.User != "ops" || dry.Process == nil || dry.Process.Process.Start != id.Start || !slices.ContainsFunc(dry.Notes, func(n api.Text) bool {
		return n.Key == "result.adopt.note.output" && n.Args["file"] == dir+"/nohup.out"
	}) {
		t.Fatalf("dry run: %+v", dry)
	}
	if !alive(id) {
		t.Fatal("the dry run stopped the process")
	}
	deny(t, api.CodeNotFound, "adm1", "service", "status", name)
	deny(t, api.CodeDenied, "bob", append(adopt, "--yes")...)
	ok(t, "adm1", append(adopt, "--yes")...)
	waitOr(t, "the process stopped", func() bool { return !alive(id) }, func() string { return "still running" })
	if info := serviceInfo(t, name); info.Origin != "managed" || !info.Installed || info.Phase != "running" {
		t.Fatalf("handed over: %+v", info)
	}
	// the host agent read the value when the adoption was sent
	if show := decode[api.ServiceShowResult](t, ok(t, "adm1", "service", "show", name)); show.Spec.Runtime.Systemd.Exec.Env["APP_MODE"] != "accept" {
		t.Fatalf("the contract lost the value: %+v", show.Spec.Runtime.Systemd.Exec)
	}
	ok(t, "adm1", "service", "stop", name, "--yes")
	if info := serviceInfo(t, name); info.Phase != "stopped" {
		t.Fatalf("stopped: %+v", info)
	}
	ok(t, "adm1", "service", "start", name, "--yes")
	if info := serviceInfo(t, name); info.Phase != "running" {
		t.Fatalf("started: %+v", info)
	}
	ok(t, "bob", "service", "logs", name)
}
