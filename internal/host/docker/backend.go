package docker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// The engine's units and configuration file unless the configuration
// names others (Podman's units are podman.service and podman.socket).
const (
	DefaultEngineUnit = "docker.service"
	DefaultSocketUnit = "docker.socket"
	DefaultDaemonJSON = "/etc/docker/daemon.json"
)

// Backend implements spi.Backend, spi.Stats, spi.Watcher, spi.Starter,
// spi.Extension and spi.DockerInventory over the Engine API. It starts,
// stops and restarts containers and sets their restart policy (enable,
// disable); its extensions pause, kill, remove, recreate and create
// containers and pull, tag and remove images (ext.go).
type Backend struct {
	Socket string // the engine's socket (the host agent configuration's runtimes.docker.socket)
	// EngineUnit, SocketUnit and DaemonJSON are the engine's units and
	// configuration file ("" = DefaultEngineUnit, DefaultSocketUnit,
	// DefaultDaemonJSON).
	EngineUnit, SocketUnit, DaemonJSON string
	// Units tells whether the engine is installed (its units) and starts
	// and stops it (D-Bus).
	Units spi.UnitControl
	// Files constrains compose file reads/writes to the host agent's
	// allowed roots without following symlinks.
	Files spi.Files
	Clock clock.Clock
	// Archives is the host agent's archive directory: backup writes a
	// service's archives in <Archives>/<service>/ ("" = no backup).
	Archives string
	// Settle bounds how long Start and engine.set wait for the engine
	// API to answer after a unit start/restart (zero = StartSettle).
	Settle resilience.Policy

	once   sync.Once
	engine *engine
}

var (
	_ spi.Backend         = (*Backend)(nil)
	_ spi.Stats           = (*Backend)(nil)
	_ spi.Watcher         = (*Backend)(nil)
	_ spi.Starter         = (*Backend)(nil)
	_ spi.DockerInventory = (*Backend)(nil)
	_ spi.Extension       = (*Backend)(nil)
)

func (b *Backend) Kind() spi.RuntimeKind { return spi.RuntimeDocker }

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (b *Backend) engineUnit() string { return or(b.EngineUnit, DefaultEngineUnit) }
func (b *Backend) socketUnit() string { return or(b.SocketUnit, DefaultSocketUnit) }
func (b *Backend) daemonJSON() string { return or(b.DaemonJSON, DefaultDaemonJSON) }

func (b *Backend) api() *engine {
	b.once.Do(func() { b.engine = &engine{socket: b.Socket} })
	return b.engine
}

// units reports the engine's units that exist, with their active state.
func (b *Backend) units(ctx context.Context) map[string]string {
	out := map[string]string{}
	for _, u := range []string{b.engineUnit(), b.socketUnit()} {
		st, err := b.Units.Status(ctx, u)
		if err == nil && st.LoadState != "" && st.LoadState != "not-found" {
			out[u] = st.ActiveState
		}
	}
	return out
}

// Probe tells the four states apart from the socket and the units
// (never the docker command): no socket and no unit is not installed; a
// unit but no answer while no unit is active is stopped; a socket that
// does not answer, refuses airctl or speaks too old an API is
// unreachable; else ready.
func (b *Backend) Probe(ctx context.Context) spi.RuntimeStatus {
	st := spi.RuntimeStatus{Kind: spi.RuntimeDocker, Endpoint: b.Socket}
	units := b.units(ctx)
	stopped := func() spi.RuntimeStatus {
		st.State = spi.RuntimeStopped
		if s, ok := units[b.engineUnit()]; ok {
			st.Reason = spi.Key("err.detail.docker.unit_state", "unit", b.engineUnit(), "state", s)
		} else {
			st.Reason = spi.Key("err.detail.docker.unit_state", "unit", b.socketUnit(), "state", units[b.socketUnit()])
		}
		return st
	}
	active := units[b.engineUnit()] == "active" || units[b.socketUnit()] == "active"
	if _, err := os.Stat(b.Socket); err != nil {
		if len(units) == 0 {
			st.State, st.Reason = spi.RuntimeNotInstalled, spi.Key("err.detail.docker.not_installed", "socket", b.Socket, "engine", b.engineUnit(), "socket_unit", b.socketUnit())
			return st
		}
		if !active {
			return stopped()
		}
	}
	if err := b.api().ping(ctx); err != nil {
		if len(units) > 0 && !active {
			return stopped()
		}
		st.State, st.Reason = spi.RuntimeUnreachable, spi.Key("err.detail.docker.unreachable", "detail", err.Error())
		return st
	}
	v, target, err := b.api().version(ctx)
	if err != nil {
		st.State, st.Reason = spi.RuntimeUnreachable, spi.Key("err.detail.docker.unreachable", "detail", err.Error())
		return st
	}
	st.State, st.Version, st.Flavor = spi.RuntimeReady, v.Version+" (API "+target+")", v.flavor()
	if st.Flavor == FlavorPodman {
		st.Unsupported = maps.Clone(PodmanRuntimeOff)
	}
	return st
}

// StartSettle bounds how long Start waits for the engine to answer: its
// unit is active before its API is (dockerd creates the socket and
// answers seconds later). About 15 s in all.
var StartSettle = resilience.Policy{Attempts: 12, Base: 100 * time.Millisecond, Max: 2 * time.Second}

// Start starts the engine's unit (D-Bus) and returns once the engine
// answers (StartSettle); Stop stops the unit.
func (b *Backend) Start(ctx context.Context) error {
	if err := b.job(ctx, true); err != nil {
		return err
	}
	return b.settle(ctx)
}

func (b *Backend) Stop(ctx context.Context) error { return b.job(ctx, false) }

func (b *Backend) job(ctx context.Context, start bool) error {
	if _, ok := b.units(ctx)[b.engineUnit()]; !ok {
		return fault.User(fault.Unsupported, "err.detail.docker.is_not_installed", map[string]string{"name": fmt.Sprint(b.engineUnit())}, "%s is not installed", b.engineUnit())
	}
	var err error
	if start {
		_, err = b.Units.Start(ctx, b.engineUnit())
	} else {
		_, err = b.Units.Stop(ctx, b.engineUnit())
	}
	return err
}

func containerOf(r spi.Ref) (spi.DockerRef, error) {
	if r.Kind != spi.RuntimeDocker || r.Docker == nil || validate.ContainerID(r.Docker.ID) != nil {
		return spi.DockerRef{}, fault.User(fault.Invalid, "err.detail.docker.not_a_docker_container_reference", nil, "not a docker container reference")
	}
	return *r.Docker, nil
}

// inspectAnswer is the part of GET /containers/{id}/json airctl reads.
type inspectAnswer struct {
	ID           string `json:"Id"`
	Name         string
	Image        string
	RestartCount int
	State        struct {
		Status    string
		Pid       uint32
		ExitCode  int
		OOMKilled bool
		StartedAt string
		Health    *struct{ Status string }
	}
	Config struct {
		Image  string
		User   string
		Tty    bool
		Labels map[string]string
	}
	HostConfig struct {
		Memory        int64
		AutoRemove    bool
		LogConfig     struct{ Type string }
		RestartPolicy struct {
			Name              string
			MaximumRetryCount int
		}
	}
	NetworkSettings struct {
		Ports    map[string][]struct{ HostIp, HostPort string }
		Networks map[string]struct{}
	}
	Mounts []struct {
		Type, Source, Destination string
		RW                        bool
	}
}

func (b *Backend) inspect(ctx context.Context, id string) (inspectAnswer, error) {
	var a inspectAnswer
	return a, b.api().get(ctx, idPath(id, "/json"), 4<<20, &a)
}

// native is an inspect answer as the SPI reports it.
func native(a inspectAnswer) *spi.DockerNative {
	n := &spi.DockerNative{ID: a.ID, Name: strings.TrimPrefix(a.Name, "/"), Status: a.State.Status, ExitCode: a.State.ExitCode,
		OOMKilled: a.State.OOMKilled, RestartCount: a.RestartCount, Restart: a.HostConfig.RestartPolicy.Name, LogDriver: a.HostConfig.LogConfig.Type,
		Image: a.Config.Image, ImageID: a.Image, StartedAt: a.State.StartedAt, PID: a.State.Pid, Labels: a.Config.Labels,
		Ports: []spi.DockerPort{}, Mounts: []spi.DockerMount{}, Networks: []string{}}
	if a.State.Health != nil {
		n.Health = a.State.Health.Status
	}
	switch rp := a.HostConfig.RestartPolicy; {
	case rp.Name == "":
		n.Restart = "no"
	case rp.Name == "on-failure" && rp.MaximumRetryCount > 0:
		n.Restart += ":" + strconv.Itoa(rp.MaximumRetryCount)
	}
	if n.Labels == nil {
		n.Labels = nil
	}
	for key, binds := range a.NetworkSettings.Ports {
		port, proto, _ := strings.Cut(key, "/")
		cp, err := strconv.Atoi(port)
		if err != nil {
			continue
		}
		for _, x := range binds {
			hp, _ := strconv.Atoi(x.HostPort)
			n.Ports = append(n.Ports, spi.DockerPort{ContainerPort: cp, Proto: proto, HostIP: x.HostIp, HostPort: hp})
		}
	}
	slices.SortFunc(n.Ports, func(x, y spi.DockerPort) int {
		if x.ContainerPort != y.ContainerPort {
			return x.ContainerPort - y.ContainerPort
		}
		if c := strings.Compare(x.Proto, y.Proto); c != 0 {
			return c
		}
		return strings.Compare(x.HostIP, y.HostIP)
	})
	for _, m := range a.Mounts {
		n.Mounts = append(n.Mounts, spi.DockerMount{Type: m.Type, Source: m.Source, Destination: m.Destination, RW: m.RW})
	}
	for name := range a.NetworkSettings.Networks {
		n.Networks = append(n.Networks, name)
	}
	sort.Strings(n.Networks)
	return n
}

// Observe inspects the container by its ID; a container the engine does
// not know, or a reference with no ID (a managed service not installed,
// a container airctl removed), is absent, Replaced by the ID of the
// container now under its name when there is one (recreated).
func (b *Backend) Observe(ctx context.Context, r spi.Ref) (spi.Observation, error) {
	if isProject(&r) {
		p, err := projectOf(r)
		if err != nil {
			return spi.Observation{}, err
		}
		return b.observeProject(ctx, p)
	}
	if r.Kind == spi.RuntimeDocker && r.Docker != nil && r.Docker.ID == "" && validate.ContainerName(r.Docker.Name) == nil {
		if now, err := b.inspect(ctx, r.Docker.Name); err == nil {
			return spi.Observation{Replaced: now.ID}, nil
		} else if !errors.Is(err, fault.NotFound) {
			return spi.Observation{}, err
		}
		return spi.Observation{}, nil
	}
	c, err := containerOf(r)
	if err != nil {
		return spi.Observation{}, err
	}
	a, err := b.inspect(ctx, c.ID)
	if errors.Is(err, fault.NotFound) {
		if now, err := b.inspect(ctx, c.Name); err == nil && now.ID != c.ID {
			return spi.Observation{Replaced: now.ID}, nil
		}
		return spi.Observation{}, nil
	}
	if err != nil {
		return spi.Observation{}, err
	}
	return spi.Observation{Present: true, Native: spi.Native{Docker: native(a)}, RunUser: a.Config.User}, nil
}

// Reasons a container action is not offered.
const (
	NoReload  = "err.detail.docker.container_no_reload"
	NoObject  = "err.detail.docker.container_missing"
	Enabled   = "err.detail.docker.restart_already"
	Disabled  = "err.detail.docker.restart_off"
	notStatus = "err.detail.docker.not_while_status"
)

// actStatuses are the container states each action starts from: start a
// created or exited container, stop a running, restarting or paused one,
// restart a running or exited one.
var actStatuses = map[spi.Action][]string{
	spi.ActStart:   {"created", "exited"},
	spi.ActStop:    {"running", "restarting", "paused"},
	spi.ActRestart: {"running", "exited"},
}

// Describe: start, stop and restart by the container's state; enable
// (restart policy unless-stopped) when the engine does not restart it,
// disable (policy no) when it does; no reload; logs for a container that
// exists, stats for a running one; the extensions by its state.
func (b *Backend) Describe(_ context.Context, r spi.Ref, o spi.Observation) spi.Capabilities {
	if isProject(&r) {
		return b.describeProject(o)
	}
	yes := spi.Support{OK: true}
	no := func(key string, kv ...string) spi.Support { return spi.Support{Reason: spi.Key(key, kv...)} }
	c := spi.Capabilities{Ops: map[spi.Action]spi.Support{spi.ActReload: no(NoReload)},
		Read: map[string]spi.Support{spi.ReadLogs: yes, spi.ReadLogsFollow: yes, spi.ReadStats: yes}, Ext: describeExt(o)}
	for _, e := range ComposeExtensions {
		c.Ext[e] = no(NotProject)
	}
	if b.api().currentFlavor() == FlavorPodman {
		for name, why := range PodmanServiceOff {
			if _, ok := c.Ext[name]; ok {
				c.Ext[name] = spi.Support{Reason: why}
			}
		}
	}
	n := o.Native.Docker
	if !o.Present || n == nil {
		for a := range actStatuses {
			c.Ops[a] = no(NoObject)
		}
		c.Ops[spi.ActEnable], c.Ops[spi.ActDisable] = no(NoObject), no(NoObject)
		for k := range c.Read {
			c.Read[k] = no(NoObject)
		}
		return c
	}
	for a, from := range actStatuses {
		c.Ops[a] = yes
		if !slices.Contains(from, n.Status) {
			c.Ops[a] = no(notStatus, "status", n.Status)
		}
	}
	c.Ops[spi.ActEnable], c.Ops[spi.ActDisable] = no(Enabled, "policy", n.Restart), yes
	if n.Restart == "no" {
		c.Ops[spi.ActEnable], c.Ops[spi.ActDisable] = yes, no(Disabled)
	}
	if n.Status != "running" {
		c.Read[spi.ReadStats] = no("err.detail.docker.container_not_running")
	}
	return c
}

// DiscoverMax bounds the containers one discovery inspects.
const DiscoverMax = 512

// Discover lists every container (running or not) and every compose
// project its containers' labels name (one candidate per project; its
// containers stay candidates of their own), each with the metadata
// discovery reads (spi.DockerCandidate: never an environment).
func (b *Backend) Discover(ctx context.Context) ([]spi.Candidate, error) {
	list, err := b.listAll(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) > DiscoverMax {
		return nil, fault.User(fault.SafetyCheck, "err.detail.docker.engine_more_containers", map[string]string{"value": fmt.Sprint(DiscoverMax)}, "the engine has more than %d containers", DiscoverMax)
	}
	out := make([]spi.Candidate, 0, len(list))
	projects := map[string]*spi.DockerCandidate{}
	var order []string
	for _, c := range list {
		name := c.name()
		if name == "" {
			continue
		}
		dc := candidateOf(c)
		if a, err := b.inspect(ctx, c.ID); err == nil {
			n := native(a)
			dc.Restart, dc.AutoRemove, dc.ExitCode = n.Restart, a.HostConfig.AutoRemove, n.ExitCode
		} else if !errors.Is(err, fault.NotFound) {
			return nil, err
		} else {
			continue // removed meanwhile
		}
		out = append(out, spi.Candidate{Source: spi.SourceContainer, Ref: spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Name: name, ID: c.ID}},
			Summary: "result.candidate.summary.container", SummaryArgs: map[string]string{"state": c.State, "image": c.Image}, Docker: dc, Anchors: slices.Clone(dc.Binds)})
		p := dc.Project
		if p == "" || dc.Oneoff || validate.ComposeProject(p) != nil {
			continue
		}
		pc := projects[p]
		if pc == nil {
			pc = &spi.DockerCandidate{Project: p, WorkingDir: dc.WorkingDir, ConfigFiles: dc.ConfigFiles, Status: "exited", Created: dc.Created,
				Labels: map[string]string{}, Members: []spi.DockerMember{}, Binds: []string{}}
			projects[p] = pc
			order = append(order, p)
		}
		pc.Members = append(pc.Members, spi.DockerMember{Name: name, ID: c.ID, Component: c.Labels[ComposeService], Status: dc.Status, ExitCode: dc.ExitCode, Restart: dc.Restart})
		pc.Binds = append(pc.Binds, dc.Binds...)
		pc.Created = min(pc.Created, dc.Created)
		for k, v := range dc.Labels {
			if !strings.HasPrefix(k, "com.docker.compose.service") {
				pc.Labels[k] = v
			}
		}
		if dc.Status == "running" || dc.Status == "restarting" || dc.Status == "paused" {
			pc.Status = "running"
		}
	}
	for _, p := range order {
		pc := projects[p]
		running := 0
		for _, m := range pc.Members {
			if m.Status == "running" {
				running++
			}
		}
		slices.Sort(pc.Binds)
		pc.Binds = slices.Compact(pc.Binds)
		anchors := slices.Clone(pc.Binds)
		if pc.WorkingDir != "" {
			anchors = append([]string{pc.WorkingDir}, anchors...)
		}
		out = append(out, spi.Candidate{Source: spi.SourceCompose, Ref: spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Project: p}},
			Summary: "result.candidate.summary.compose", SummaryArgs: map[string]string{"running": strconv.Itoa(running), "total": strconv.Itoa(len(pc.Members))}, Docker: pc, Anchors: anchors})
	}
	key := func(c spi.Candidate) string { return c.Source + "/" + c.Ref.Docker.Name + c.Ref.Docker.Project }
	slices.SortFunc(out, func(x, y spi.Candidate) int { return strings.Compare(key(x), key(y)) })
	return out, nil
}

// Act starts, stops or restarts the container by its ID (the engine's
// own stop timeout applies); enable sets the restart policy
// unless-stopped and disable sets it to no (POST
// /containers/{id}/update); reload is refused.
func (b *Backend) Act(ctx context.Context, r spi.Ref, a spi.Action) error {
	if isProject(&r) {
		p, err := projectOf(r)
		if err != nil {
			return err
		}
		return b.actProject(ctx, p, a)
	}
	c, err := containerOf(r)
	if err != nil {
		return err
	}
	switch a {
	case spi.ActStart, spi.ActStop, spi.ActRestart:
		return b.api().post(ctx, idPath(c.ID, "/"+string(a)))
	case spi.ActEnable, spi.ActDisable:
		policy := map[spi.Action]string{spi.ActEnable: RestartEnabled, spi.ActDisable: "no"}[a]
		return b.api().call(ctx, http.MethodPost, idPath(c.ID, "/update"), nil, map[string]any{"RestartPolicy": map[string]string{"Name": policy}}, ActTimeout, 64<<10, nil)
	}
	return fault.User(fault.Unsupported, "err.detail.docker.container_no_reload", nil, "%s", NoReload)
}

// RestartEnabled is the restart policy enable sets.
const RestartEnabled = "unless-stopped"

// statsAnswer is the part of GET /containers/{id}/stats airctl reads.
type statsAnswer struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage int64 `json:"total_usage"`
		} `json:"cpu_usage"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage int64            `json:"usage"`
		Limit int64            `json:"limit"`
		Stats map[string]int64 `json:"stats"`
	} `json:"memory_stats"`
	PidsStats struct {
		Current int64 `json:"current"`
	} `json:"pids_stats"`
	BlkioStats struct {
		IOServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value int64  `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
	Networks map[string]struct {
		RxBytes int64 `json:"rx_bytes"`
		TxBytes int64 `json:"tx_bytes"`
	} `json:"networks"`
}

// Stats takes a one-shot sample: memory in use is usage less the page
// cache (inactive_file under cgroup2, cache under the legacy hierarchy: the docker stats
// algorithm); the limit is reported only when the container has one.
func (b *Backend) Stats(ctx context.Context, r spi.Ref) (spi.Sample, error) {
	if isProject(&r) {
		p, err := projectOf(r)
		if err != nil {
			return spi.Sample{}, err
		}
		return b.statsProject(ctx, p)
	}
	c, err := containerOf(r)
	if err != nil {
		return spi.Sample{}, err
	}
	a, err := b.inspect(ctx, c.ID)
	if err != nil {
		return spi.Sample{}, err
	}
	if a.State.Status != "running" {
		return spi.Sample{}, fault.User(fault.Unsupported, "err.detail.docker.container_is_not_running", map[string]string{"container": fmt.Sprint(c.Name), "value": fmt.Sprint(a.State.Status)}, "container %s is %s, not running", c.Name, a.State.Status)
	}
	var s statsAnswer
	if err := b.api().get(ctx, idPath(c.ID, "/stats?stream=false&one-shot=true"), 1<<20, &s); err != nil {
		return spi.Sample{}, err
	}
	mem := s.MemoryStats.Usage
	if cache, ok := s.MemoryStats.Stats["inactive_file"]; ok && cache <= mem {
		mem -= cache
	} else if cache, ok := s.MemoryStats.Stats["cache"]; ok && cache <= mem {
		mem -= cache
	}
	out := spi.Sample{CPUNanos: s.CPUStats.CPUUsage.TotalUsage, MemBytes: mem, Pids: s.PidsStats.Current,
		IORead: -1, IOWrite: -1, NetRx: -1, NetTx: -1, CPURate: -1, At: b.Clock.Now().Unix()}
	if a.HostConfig.Memory > 0 {
		out.MemLimit = s.MemoryStats.Limit
	}
	if io := s.BlkioStats.IOServiceBytesRecursive; len(io) > 0 {
		out.IORead, out.IOWrite = 0, 0
		for _, x := range io {
			switch strings.ToLower(x.Op) {
			case "read":
				out.IORead += x.Value
			case "write":
				out.IOWrite += x.Value
			}
		}
	}
	if len(s.Networks) > 0 {
		out.NetRx, out.NetTx = 0, 0
		for _, n := range s.Networks {
			out.NetRx += n.RxBytes
			out.NetTx += n.TxBytes
		}
	}
	return out, nil
}

// Images lists the engine's images.
func (b *Backend) Images(ctx context.Context) ([]spi.DockerImage, error) {
	var list []struct {
		ID       string `json:"Id"`
		RepoTags []string
		Size     int64
		Created  int64
	}
	if err := b.api().get(ctx, "/images/json", 16<<20, &list); err != nil {
		return nil, err
	}
	out := make([]spi.DockerImage, 0, len(list))
	for _, x := range list {
		tags := slices.DeleteFunc(slices.Clone(x.RepoTags), func(t string) bool { return t == "<none>:<none>" })
		if tags == nil {
			tags = []string{}
		}
		out = append(out, spi.DockerImage{ID: x.ID, Tags: tags, Size: x.Size, Created: x.Created})
	}
	slices.SortFunc(out, func(x, y spi.DockerImage) int { return strings.Compare(x.ID, y.ID) })
	return out, nil
}

// Networks lists the engine's networks with what a delete confirmation
// shows: each is inspected for its containers, pools and labels.
func (b *Backend) Networks(ctx context.Context) ([]spi.DockerNetwork, error) {
	var list []struct {
		ID string `json:"Id"`
	}
	if err := b.api().get(ctx, "/networks", 16<<20, &list); err != nil {
		return nil, err
	}
	out := make([]spi.DockerNetwork, 0, len(list))
	for _, x := range list {
		var n struct {
			ID                  string `json:"Id"`
			Name, Driver, Scope string
			Created             string
			Internal            bool
			Labels, Options     map[string]string
			IPAM                struct {
				Config []struct{ Subnet, Gateway string }
			}
			Containers map[string]struct{ Name string }
		}
		if err := b.api().get(ctx, netPath(x.ID, ""), 4<<20, &n); err != nil {
			return nil, err
		}
		d := spi.DockerNetwork{ID: n.ID, Name: n.Name, Driver: n.Driver, Scope: n.Scope, Internal: n.Internal, Builtin: slices.Contains(BuiltinNetworks, n.Name),
			Created: unixOf(n.Created), Labels: n.Labels, Options: n.Options}
		for _, c := range n.IPAM.Config {
			d.Subnets = append(d.Subnets, spi.DockerSubnet{Subnet: c.Subnet, Router: c.Gateway})
		}
		for _, c := range n.Containers {
			d.Users = append(d.Users, c.Name)
		}
		sort.Strings(d.Users)
		out = append(out, d)
	}
	slices.SortFunc(out, func(x, y spi.DockerNetwork) int { return strings.Compare(x.Name, y.Name) })
	return out, nil
}

// Volumes lists the engine's volumes with the containers that mount
// each (stopped ones too, as volume.remove counts them).
func (b *Backend) Volumes(ctx context.Context) ([]spi.DockerVolume, error) {
	var ans struct {
		Volumes []struct {
			Name, Driver, Scope, Mountpoint, CreatedAt string
			Labels, Options                            map[string]string
		}
	}
	if err := b.api().get(ctx, "/volumes", 16<<20, &ans); err != nil {
		return nil, err
	}
	users, err := b.volumeUserMap(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]spi.DockerVolume, 0, len(ans.Volumes))
	for _, x := range ans.Volumes {
		out = append(out, spi.DockerVolume{Name: x.Name, Driver: x.Driver, Scope: x.Scope, Mountpoint: x.Mountpoint, Created: unixOf(x.CreatedAt),
			Labels: x.Labels, Options: x.Options, Users: users[x.Name]})
	}
	slices.SortFunc(out, func(x, y spi.DockerVolume) int { return strings.Compare(x.Name, y.Name) })
	return out, nil
}

// unixOf is an engine timestamp (RFC 3339) in unix seconds; 0 when it
// is absent, unparsable or the zero time.
func unixOf(s string) int64 {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 1970 {
		return 0
	}
	return t.Unix()
}

// eventsPath is the event feed of containers and of the engine itself.
var eventsPath = "/events?filters=" + url.QueryEscape(`{"type":["container","daemon"]}`)
