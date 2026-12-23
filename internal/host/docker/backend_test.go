package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// units is the engine's units as D-Bus would report them (absent ones
// are not found); Start and Stop flip them.
type units struct {
	spi.UnitControl
	state map[string]string
	calls []string
}

func (u *units) Status(_ context.Context, unit string) (spi.UnitStatus, error) {
	s, ok := u.state[unit]
	if !ok {
		return spi.UnitStatus{}, fault.User(fault.NotFound, "err.detail.docker.unit_not_found", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s not found", unit)
	}
	return spi.UnitStatus{Name: unit, LoadState: "loaded", ActiveState: s}, nil
}

func (u *units) Start(_ context.Context, unit string) (spi.JobResult, error) {
	u.calls = append(u.calls, "start "+unit)
	u.state[unit] = "active"
	return "done", nil
}

func (u *units) Stop(_ context.Context, unit string) (spi.JobResult, error) {
	u.calls = append(u.calls, "stop "+unit)
	u.state[unit] = "inactive"
	return "done", nil
}

type fixed struct{}

func (fixed) Now() time.Time { return time.Unix(1700000000, 0) }

var t0 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func world() fakedocker.State {
	return fakedocker.State{
		Containers: []fakedocker.Container{
			{ID: fakedocker.ID("web"), Name: "web", Image: "nginx:1.27", ImageID: "sha256:" + fakedocker.ID("img"), Status: "running", Health: "healthy",
				User: "101", RestartPolicy: "unless-stopped", Memory: 512 << 20, Labels: map[string]string{"app": "web"},
				Ports:    []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8080}},
				Mounts:   []fakedocker.Mount{{Type: "bind", Source: "/srv/web", Destination: "/usr/share/nginx/html"}, {Type: "volume", Source: "/var/lib/docker/volumes/data/_data", Destination: "/data", RW: true}},
				Networks: []string{"bridge", "app"},
				Logs: []fakedocker.LogEntry{
					{At: t0, Text: "one"}, {At: t0.Add(time.Second), Stderr: true, Text: "two"},
					{At: t0.Add(time.Second), Text: "three"}, {At: t0.Add(2 * time.Second), Text: "four \x1b[31mred"}}},
			{ID: fakedocker.ID("job"), Name: "job", Image: "busybox", Status: "exited", ExitCode: 3, Tty: true,
				Logs: []fakedocker.LogEntry{{At: t0, Text: "tty one"}, {At: t0.Add(time.Second), Text: "tty two"}}},
		},
		Images:   []fakedocker.Image{{ID: "sha256:b", Tags: []string{"nginx:1.27"}, Size: 10, Created: 5}, {ID: "sha256:a", Tags: []string{"<none>:<none>"}}},
		Networks: []fakedocker.Network{{ID: "n2", Name: "bridge", Driver: "bridge", Scope: "local"}, {ID: "n1", Name: "app", Driver: "bridge", Scope: "local"}},
		Volumes:  []fakedocker.Volume{{Name: "data", Driver: "local", Mountpoint: "/var/lib/docker/volumes/data/_data"}},
	}
}

func serveEngine(t *testing.T, o fakedocker.Options) (*Backend, *fakedocker.Engine, *units) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	e, err := fakedocker.Serve(sock, world(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	u := &units{state: map[string]string{DefaultEngineUnit: "active", DefaultSocketUnit: "active"}}
	return &Backend{Socket: sock, Units: u, Clock: fixed{}}, e, u
}

func ref(name string) spi.Ref {
	return spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: name, ID: fakedocker.ID(name)}}
}

func TestNegotiate(t *testing.T) {
	for _, c := range []struct{ api, min, want, err string }{
		{"1.52", "1.44", "1.44", ""},    // Docker 29.0-29.2
		{"1.53", "1.40", "1.41", ""},    // Docker 29.3+
		{"1.47", "1.24", "1.41", ""},    // Docker 27
		{"1.41", "", "1.41", ""},        // no minimum reported
		{"1.40", "1.24", "", "older"},   // engine too old
		{"1.43", "1.44", "", "older"},   // inconsistent engine
		{"x", "1.24", "", "unreadable"}, // garbage
		{"1.47", "1.x", "", "unreadable"},
	} {
		got, err := negotiate(c.api, c.min, MinAPI)
		if got != c.want || (c.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("negotiate(%s, %s) = %q, %v", c.api, c.min, got, err)
		}
	}
}

func TestProbeFourStates(t *testing.T) {
	ctx := context.Background()
	absent := filepath.Join(t.TempDir(), "docker.sock")
	b := &Backend{Socket: absent, Units: &units{state: map[string]string{}}}
	if st := b.Probe(ctx); st.State != spi.RuntimeNotInstalled || st.Reason.Key != "err.detail.docker.not_installed" {
		t.Fatalf("no socket, no unit: %+v", st)
	}
	b = &Backend{Socket: absent, Units: &units{state: map[string]string{DefaultEngineUnit: "inactive"}}}
	if st := b.Probe(ctx); st.State != spi.RuntimeStopped || st.Reason.Key != "err.detail.docker.unit_state" || st.Reason.Args["unit"] != DefaultEngineUnit || st.Reason.Args["state"] != "inactive" {
		t.Fatalf("unit inactive: %+v", st)
	}
	b = &Backend{Socket: absent, Units: &units{state: map[string]string{DefaultSocketUnit: "failed"}}}
	if st := b.Probe(ctx); st.State != spi.RuntimeStopped || st.Reason.Key != "err.detail.docker.unit_state" || st.Reason.Args["unit"] != DefaultSocketUnit || st.Reason.Args["state"] != "failed" {
		t.Fatalf("socket unit failed: %+v", st)
	}
	// a stale socket file: nothing listens
	stale := filepath.Join(t.TempDir(), "stale.sock")
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	b = &Backend{Socket: stale, Units: &units{state: map[string]string{DefaultEngineUnit: "active"}}}
	if st := b.Probe(ctx); st.State != spi.RuntimeUnreachable || st.Reason.Key != "err.detail.docker.unreachable" {
		t.Fatalf("stale socket, unit active: %+v", st)
	}
	b.Units = &units{state: map[string]string{DefaultEngineUnit: "failed"}}
	if st := b.Probe(ctx); st.State != spi.RuntimeStopped {
		t.Fatalf("stale socket, unit failed: %+v", st)
	}
	deny, _, _ := serveEngine(t, fakedocker.Options{Deny: true})
	if st := deny.Probe(ctx); st.State != spi.RuntimeUnreachable || st.Reason.Key != "err.detail.docker.unreachable" || !strings.Contains(st.Reason.Args["detail"], "authorization denied") {
		t.Fatalf("authorization plugin: %+v", st)
	}
	old, _, _ := serveEngine(t, fakedocker.Options{APIVersion: "1.40", MinAPIVersion: "1.24"})
	if st := old.Probe(ctx); st.State != spi.RuntimeUnreachable || st.Reason.Key != "err.detail.docker.unreachable" || !strings.Contains(st.Reason.Args["detail"], "1.40") {
		t.Fatalf("old engine: %+v", st)
	}
	ready, e, _ := serveEngine(t, fakedocker.Options{})
	if st := ready.Probe(ctx); st.State != spi.RuntimeReady || st.Version != "29.1.0 (API 1.44)" || st.Endpoint != ready.Socket {
		t.Fatalf("ready: %+v", st)
	}
	ready24, e24, _ := serveEngine(t, fakedocker.Options{MinAPIVersion: "1.24"})
	if st := ready24.Probe(ctx); st.Version != "29.1.0 (API 1.41)" {
		t.Fatalf("min 1.24: %+v", st)
	}
	if _, err := ready.Observe(ctx, ref("web")); err != nil {
		t.Fatal(err)
	}
	if _, err := ready24.Observe(ctx, ref("web")); err != nil {
		t.Fatal(err)
	}
	if last := e.Requests(); !strings.HasPrefix(last[len(last)-1], "/v1.44/containers/") {
		t.Fatalf("requests %v", last)
	}
	if last := e24.Requests(); !strings.HasPrefix(last[len(last)-1], "/v1.41/containers/") {
		t.Fatalf("requests %v", last)
	}
}

func TestTransportReasons(t *testing.T) {
	e := &engine{socket: "/run/docker.sock", prefix: "/v1.44"}
	for errno, want := range map[syscall.Errno]string{syscall.EACCES: "permission denied on /run/docker.sock", syscall.ENOENT: "no socket at",
		syscall.ECONNREFUSED: "nothing listens on"} {
		err := e.transport(&net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", errno)})
		if !strings.Contains(err.Error(), want) || !errors.Is(err, fault.ServiceFailed) {
			t.Errorf("%v: %v", errno, err)
		}
	}
	if e.prefix != "" {
		t.Fatal("a transport failure keeps the negotiated version")
	}
}

func TestObserveDescribe(t *testing.T) {
	ctx := context.Background()
	b, _, _ := serveEngine(t, fakedocker.Options{})
	spitest.Backend(t, b, []spi.Ref{ref("web"), ref("job"), ref("gone")})
	o, err := b.Observe(ctx, ref("web"))
	if err != nil || !o.Present || o.RunUser != "101" {
		t.Fatalf("%+v %v", o, err)
	}
	n := o.Native.Docker
	if n.Name != "web" || n.Status != "running" || n.Health != "healthy" || n.Restart != "unless-stopped" || n.Image != "nginx:1.27" ||
		len(n.Ports) != 1 || n.Ports[0] != (spi.DockerPort{ContainerPort: 80, Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8080}) ||
		len(n.Mounts) != 2 || n.Mounts[1].Source != "/var/lib/docker/volumes/data/_data" || !n.Mounts[1].RW ||
		strings.Join(n.Networks, ",") != "app,bridge" || n.Labels["app"] != "web" {
		t.Fatalf("native %+v", n)
	}
	c := b.Describe(ctx, ref("web"), o)
	for a, want := range map[spi.Action]string{spi.ActStart: notStatus, spi.ActStop: "", spi.ActRestart: "",
		spi.ActReload: NoReload, spi.ActEnable: Enabled, spi.ActDisable: ""} {
		if c.Ops[a].OK != (want == "") || c.Ops[a].Reason.Key != want {
			t.Errorf("running, %s: %+v", a, c.Ops[a])
		}
	}
	if !c.Read[spi.ReadLogs].OK || !c.Read[spi.ReadStats].OK {
		t.Fatalf("reads %+v", c.Read)
	}
	o, _ = b.Observe(ctx, ref("job"))
	c = b.Describe(ctx, ref("job"), o)
	if c.Read[spi.ReadStats].OK || !c.Read[spi.ReadLogs].OK {
		t.Fatalf("exited: %+v", c.Read)
	}
	if !c.Ops[spi.ActStart].OK || c.Ops[spi.ActStop].OK || !c.Ops[spi.ActRestart].OK {
		t.Fatalf("exited: %+v", c.Ops)
	}
	o, err = b.Observe(ctx, ref("gone"))
	if err != nil || o.Present || o.Replaced != "" {
		t.Fatalf("absent: %+v %v", o, err)
	}
	if c := b.Describe(ctx, ref("gone"), o); c.Ops[spi.ActStop].Reason.Key != NoObject || c.Read[spi.ReadLogs].Reason.Key != NoObject {
		t.Fatalf("absent: %+v", c)
	}
	if _, err := b.Observe(ctx, spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: "web", ID: "short"}}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("short ID: %v", err)
	}
	if err := b.Act(ctx, ref("web"), spi.ActReload); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("reload: %v", err)
	}
}

// TestAct: start, stop and restart go to the engine by the container's
// ID (an action already done is not an error); a refused start carries
// the engine's message; a container gone is not found.
func TestAct(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	status := func(name string) string {
		c, _ := e.ContainerByName(name)
		return c.Status
	}
	if err := b.Act(ctx, ref("web"), spi.ActStop); err != nil || status("web") != "exited" {
		t.Fatalf("stop: %v %s", err, status("web"))
	}
	if err := b.Act(ctx, ref("web"), spi.ActStop); err != nil {
		t.Fatalf("stop again (304): %v", err)
	}
	if err := b.Act(ctx, ref("web"), spi.ActStart); err != nil || status("web") != "running" {
		t.Fatalf("start: %v %s", err, status("web"))
	}
	if err := b.Act(ctx, ref("job"), spi.ActRestart); err != nil || status("job") != "running" {
		t.Fatalf("restart: %v %s", err, status("job"))
	}
	reqs := strings.Join(e.Requests(), " ")
	for _, p := range []string{"/containers/" + fakedocker.ID("web") + "/stop", "/containers/" + fakedocker.ID("web") + "/start", "/containers/" + fakedocker.ID("job") + "/restart"} {
		if !strings.Contains(reqs, p) {
			t.Errorf("no request %s in %s", p, reqs)
		}
	}
	c, _ := e.ContainerByName("job")
	c.Status, c.FailStart = "exited", "driver failed programming external connectivity"
	e.Set(c)
	if err := b.Act(ctx, ref("job"), spi.ActStart); !errors.Is(err, fault.ServiceFailed) || !strings.Contains(err.Error(), "external connectivity") {
		t.Fatalf("failing start: %v", err)
	}
	if err := b.Act(ctx, ref("gone"), spi.ActStart); !errors.Is(err, fault.NotFound) {
		t.Fatalf("gone: %v", err)
	}
}

// TestReplaced: a container recreated under the same name is absent by
// its old ID, with the new ID as Replaced.
func TestReplaced(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	n := e.Recreate("web", "web2")
	o, err := b.Observe(ctx, ref("web"))
	if err != nil || o.Present || o.Replaced != n.ID {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestDiscoverAndInventory(t *testing.T) {
	ctx := context.Background()
	b, _, _ := serveEngine(t, fakedocker.Options{})
	cs, err := b.Discover(ctx)
	if err != nil || len(cs) != 2 || cs[0].Ref.Docker.Name != "job" || cs[1].Ref.Docker.ID != fakedocker.ID("web") ||
		cs[0].Source != spi.SourceContainer || cs[1].Summary != "result.candidate.summary.container" || cs[1].SummaryArgs["image"] != "nginx:1.27" || cs[0].Blocked != "" {
		t.Fatalf("%+v %v", cs, err)
	}
	is, err := b.Images(ctx)
	if err != nil || len(is) != 2 || is[0].ID != "sha256:a" || len(is[0].Tags) != 0 || is[1].Tags[0] != "nginx:1.27" {
		t.Fatalf("images %+v %v", is, err)
	}
	ns, err := b.Networks(ctx)
	if err != nil || len(ns) != 2 || ns[0].Name != "app" {
		t.Fatalf("networks %+v %v", ns, err)
	}
	vs, err := b.Volumes(ctx)
	if err != nil || len(vs) != 1 || vs[0].Mountpoint != "/var/lib/docker/volumes/data/_data" {
		t.Fatalf("volumes %+v %v", vs, err)
	}
}

// The inventory carries what a delete confirmation shows: a network's
// active containers, pools, labels and creation time, a volume's mounting
// containers (stopped ones too, once per container) and driver options;
// the engine's own networks are marked; an unparsable or zero time is 0.
func TestInventoryDetail(t *testing.T) {
	ctx := context.Background()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	e, err := fakedocker.Serve(sock, fakedocker.State{
		Containers: []fakedocker.Container{
			{ID: fakedocker.ID("b"), Name: "b", Status: "exited", Networks: []string{"app"},
				Mounts: []fakedocker.Mount{{Type: "volume", Name: "data", Destination: "/a"}, {Type: "volume", Name: "data", Destination: "/b"}, {Type: "bind", Source: "/srv", Destination: "/c"}}},
			{ID: fakedocker.ID("a"), Name: "a", Status: "running", Networks: []string{"app", "bridge"}, Mounts: []fakedocker.Mount{{Type: "volume", Name: "data", Destination: "/a"}}},
		},
		Networks: []fakedocker.Network{
			{ID: "n1", Name: "app", Driver: "bridge", Scope: "local", Internal: true, Created: "2026-12-01T10:00:00.25Z", Labels: map[string]string{"team": "x"},
				Subnets: []fakedocker.Subnet{{Subnet: "10.1.0.0/24", Gateway: "10.1.0.1"}}},
			{ID: "n2", Name: "bridge", Driver: "bridge", Scope: "local", Created: "0001-01-01T00:00:00Z"},
		},
		Volumes: []fakedocker.Volume{{Name: "data", Driver: "local", Mountpoint: "/m", CreatedAt: "2026-12-02T10:00:00Z", Labels: map[string]string{"k": "v"}, Options: map[string]string{"type": "nfs"}}, {Name: "bad", CreatedAt: "soon"}},
	}, fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	b := &Backend{Socket: sock, Units: &units{state: map[string]string{DefaultEngineUnit: "active", DefaultSocketUnit: "active"}}, Clock: fixed{}}
	ns, err := b.Networks(ctx)
	if err != nil || len(ns) != 2 {
		t.Fatalf("networks %+v %v", ns, err)
	}
	app, br := ns[0], ns[1]
	if app.Name != "app" || !app.Internal || app.Builtin || app.Created != 1796119200 || app.Labels["team"] != "x" ||
		len(app.Subnets) != 1 || app.Subnets[0] != (spi.DockerSubnet{Subnet: "10.1.0.0/24", Router: "10.1.0.1"}) || !slices.Equal(app.Users, []string{"a", "b"}) {
		t.Fatalf("app %+v", app)
	}
	if !br.Builtin || br.Created != 0 || !slices.Equal(br.Users, []string{"a"}) {
		t.Fatalf("bridge %+v", br)
	}
	vs, err := b.Volumes(ctx)
	if err != nil || len(vs) != 2 {
		t.Fatalf("volumes %+v %v", vs, err)
	}
	if bad := vs[0]; bad.Name != "bad" || bad.Created != 0 || len(bad.Users) != 0 {
		t.Fatalf("bad %+v", bad)
	}
	if d := vs[1]; d.Created != 1796205600 || d.Labels["k"] != "v" || d.Options["type"] != "nfs" || !slices.Equal(d.Users, []string{"a", "b"}) || d.Scope != "local" {
		t.Fatalf("data %+v", d)
	}
}

func texts(c spi.LogChunk) string {
	var s []string
	for _, l := range c.Lines {
		s = append(s, l.Text)
	}
	return strings.Join(s, "|")
}

func TestLogs(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	q := spi.LogQuery{Tail: 3, MaxLines: 2000, MaxBytes: 1 << 20}
	c, err := b.Logs(ctx, ref("web"), q)
	if err != nil || texts(c) != "two|three|four \x1b[31mred" || c.Cut || c.Lines[0].At != t0.Unix()+1 {
		t.Fatalf("tail: %q %+v %v", texts(c), c, err)
	}
	// following from the second of the two lines written in the same
	// instant skips both
	mid, err := b.Logs(ctx, ref("web"), spi.LogQuery{Since: t0.Unix() + 1, MaxLines: 2, MaxBytes: 1 << 20})
	if err != nil || texts(mid) != "two|three" || !mid.Cut {
		t.Fatalf("cut by lines: %q %+v", texts(mid), mid)
	}
	next, err := b.Logs(ctx, ref("web"), spi.LogQuery{Cursor: mid.Cursor, MaxLines: 2000, MaxBytes: 1 << 20})
	if err != nil || texts(next) != "four \x1b[31mred" {
		t.Fatalf("follow %s: %q %v", mid.Cursor, texts(next), err)
	}
	w, _ := e.ContainerByName("web")
	w.Logs = append(w.Logs, fakedocker.LogEntry{At: t0.Add(2 * time.Second), Stderr: true, Text: "five"})
	e.Set(w)
	more, err := b.Logs(ctx, ref("web"), spi.LogQuery{Cursor: next.Cursor, MaxLines: 2000, MaxBytes: 1 << 20})
	if err != nil || texts(more) != "five" {
		t.Fatalf("a line of the cursor's instant written later: %q %v", texts(more), err)
	}
	idle, err := b.Logs(ctx, ref("web"), spi.LogQuery{Cursor: more.Cursor, MaxLines: 2000, MaxBytes: 1 << 20})
	if err != nil || len(idle.Lines) != 0 || idle.Cursor != more.Cursor {
		t.Fatalf("nothing new: %+v %v", idle, err)
	}
	since, err := b.Logs(ctx, ref("web"), spi.LogQuery{Since: t0.Unix() + 2, MaxLines: 2000, MaxBytes: 1 << 20})
	if err != nil || texts(since) != "four \x1b[31mred|five" {
		t.Fatalf("since: %q %v", texts(since), err)
	}
	bytesCut, err := b.Logs(ctx, ref("web"), spi.LogQuery{Tail: 10, MaxLines: 2000, MaxBytes: 6})
	if err != nil || texts(bytesCut) != "one|two" || !bytesCut.Cut {
		t.Fatalf("cut by bytes: %q %v", texts(bytesCut), err)
	}
	tty, err := b.Logs(ctx, ref("job"), q)
	if err != nil || texts(tty) != "tty one|tty two" {
		t.Fatalf("tty: %q %v", texts(tty), err)
	}
	if _, err := b.Logs(ctx, ref("web"), spi.LogQuery{Cursor: "x", MaxLines: 1, MaxBytes: 1}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("bad cursor: %v", err)
	}
	if _, err := b.Logs(ctx, ref("gone"), q); !errors.Is(err, fault.NotFound) {
		t.Fatalf("absent: %v", err)
	}
}

func frame(stream byte, s string) []byte {
	var h [8]byte
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return append(h[:], s...)
}

func TestFrames(t *testing.T) {
	ts := "2026-12-01T08:00:00.5Z "
	var raw bytes.Buffer
	raw.Write(frame(1, ts+"split "))
	raw.Write(frame(3, "ignored"))
	raw.Write(frame(2, ts+"err\r\n"))
	raw.Write(frame(1, "line\n"+ts+"tail without newline"))
	got, cut, err := collect(&raw, false, cursor{}, spi.LogQuery{MaxLines: 10, MaxBytes: 1 << 10})
	var c spi.LogChunk
	for _, l := range got {
		c.Lines = append(c.Lines, spi.LogLine{At: l.at / 1e9, Text: l.text})
	}
	if err != nil || cut || texts(c) != "err|split line|tail without newline" || len(got) != 3 || got[2].at != 1796112000500000000 {
		t.Fatalf("%q %v", texts(c), err)
	}
}

func TestStats(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	s, err := b.Stats(ctx, ref("web"))
	want := spi.Sample{CPUNanos: 5e9, MemBytes: 48 << 20, MemLimit: 512 << 20, Pids: 3, IORead: 1 << 20, IOWrite: 2 << 20, NetRx: 1000, NetTx: 2000, CPURate: -1, At: 1700000000}
	if err != nil || s != want {
		t.Fatalf("%+v %v", s, err)
	}
	w, _ := e.ContainerByName("web")
	w.Memory = 0
	e.Set(w)
	if s, _ := b.Stats(ctx, ref("web")); s.MemLimit != 0 {
		t.Fatalf("no limit: %+v", s)
	}
	if _, err := b.Stats(ctx, ref("job")); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("exited: %v", err)
	}
}

func TestWatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	ch, err := b.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for e.Subscribers() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	e.Emit("container", "exec_start: /bin/healthcheck", fakedocker.ID("web"), "web")
	e.Emit("container", "die", fakedocker.ID("web"), "web")
	e.Emit("image", "pull", "x", "")
	e.Emit("daemon", "reload", "", "")
	if r := <-ch; r.Docker == nil || r.Docker.Name != "web" || r.Docker.ID != fakedocker.ID("web") {
		t.Fatalf("container event: %+v", r)
	}
	if r := <-ch; r.Docker != nil || r.Kind != spi.RuntimeDocker {
		t.Fatalf("engine event: %+v", r)
	}
	e.EndEvents()
	if _, open := <-ch; open {
		t.Fatal("the feed ended but the channel stays open")
	}
	_ = e.Close()
	// no socket: the feed waits for one to appear, reports the runtime
	// and ends
	ch, err = b.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := fakedocker.Serve(b.Socket, world(), fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e2.Close()
	if r, open := <-ch; !open || r.Docker != nil || r.Kind != spi.RuntimeDocker {
		t.Fatalf("socket appeared: %+v %v", r, open)
	}
	if _, open := <-ch; open {
		t.Fatal("the socket feed did not end")
	}
	// a socket nobody answers on is an error (retried by the caller)
	stale := filepath.Join(t.TempDir(), "stale.sock")
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Backend{Socket: stale, Units: &units{}}).Watch(ctx); err == nil {
		t.Fatal("watch on a dead socket")
	}
}

func TestStartStop(t *testing.T) {
	ctx := context.Background()
	u := &units{state: map[string]string{DefaultEngineUnit: "inactive"}}
	b := &Backend{Socket: filepath.Join(t.TempDir(), "s"), Units: u}
	// the unit comes up but the engine never answers
	b.Settle = resilience.Policy{Attempts: 2, Base: 20 * time.Millisecond, Max: 50 * time.Millisecond}
	if err := b.Start(ctx); !errors.Is(err, fault.ServiceFailed) || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("engine silent after start: %v", err)
	}
	e, err := fakedocker.Serve(b.Socket, world(), fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	u.calls = nil
	if err := b.Start(ctx); err != nil || u.state[DefaultEngineUnit] != "active" {
		t.Fatal(err)
	}
	if err := b.Stop(ctx); err != nil || strings.Join(u.calls, ",") != "start docker.service,stop docker.service" {
		t.Fatal(err, u.calls)
	}
	b.Units = &units{state: map[string]string{DefaultSocketUnit: "inactive"}}
	if err := b.Start(ctx); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("no engine unit: %v", err)
	}
}
