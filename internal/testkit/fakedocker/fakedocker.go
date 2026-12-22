// Package fakedocker is a Docker engine stand-in for tests: the subset
// of the Engine API airctl uses (_ping, version, info, containers/json,
// inspect, logs, stats, top, start, stop, restart, pause, unpause, kill,
// update, rename, create, delete, events, images with pull, tag, delete
// and prune, networks and volumes with their writes, system/df) on a
// unix socket, as Docker or as Podman's compatibility layer, with
// version negotiation, an authorization denial, a failing start, a
// registry needing a credential and a container recreated under its name
// injectable. No container ever runs: an action only changes its state.
package fakedocker

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Container is a container as the fake engine reports it.
type Container struct {
	ID, Name, Image, ImageID string
	Status, Health           string // created|running|…; starting|healthy|unhealthy
	PID                      uint32
	User                     string
	ExitCode, RestartCount   int
	Tty                      bool
	RestartPolicy            string
	Memory                   int64 // the memory limit (0 = none)
	// FailStart, when set, is the engine's message refusing a start or
	// restart (500).
	FailStart string
	// FailArchivePut, when set, is the engine's message refusing PUT /archive (500).
	FailArchivePut string
	Labels         map[string]string
	Env, Cmd       []string
	LogDriver      string // "" = json-file
	Ports          []Port
	Mounts         []Mount
	Networks       []string
	Logs           []LogEntry
}

// Port is a published port.
type Port struct {
	ContainerPort int
	Proto, HostIP string
	HostPort      int
}

// Mount is a mount of the container; a volume's Name is the volume
// (Anonymous: one the image's VOLUME made, which removing the container
// with its volumes removes).
type Mount struct {
	Type, Source, Destination string
	Name                      string
	Anonymous                 bool
	RW                        bool
}

// LogEntry is one line a container wrote.
type LogEntry struct {
	At     time.Time
	Stderr bool
	Text   string
}

// Image is an image the engine holds.
type Image struct {
	ID      string
	Digest  string // the registry's digest of its tag (RepoDigests; GET /distribution)
	Tags    []string
	Size    int64
	Created int64
}

// Network is a network the engine holds: Created is an RFC 3339 time
// ("" = not said), Subnets the pools of its IPAM configuration.
type Network struct {
	ID, Name, Driver, Scope string
	Internal                bool
	Created                 string
	Labels, Options         map[string]string
	Subnets                 []Subnet
}

// Subnet is one address pool of a network.
type Subnet struct{ Subnet, Gateway string }

// Volume is a volume the engine holds (CreatedAt: RFC 3339, "" = not said).
type Volume struct {
	Name, Driver, Mountpoint, CreatedAt string
	Labels, Options                     map[string]string
}

// State is what the engine holds. Registry is what a pull can fetch (by
// tag), RegistryAuth the "user:password" the registry wants ("" =
// none); a container created from an image of FailImages refuses to
// start.
type State struct {
	Containers   []Container
	Images       []Image
	Networks     []Network
	Volumes      []Volume
	Registry     []Image
	RegistryAuth string
	FailImages   []string
}

// Options shape the engine's answers: its versions (defaults 29.1.0,
// API 1.52, minimum 1.44), its root directory (DockerRootDir; default
// /var/lib/docker: a container's json-file log is under it) and Deny,
// which refuses every request the way an authorization plugin does
// (403); Flavor podman answers as Podman does.
type Options struct {
	Version, APIVersion, MinAPIVersion string
	RootDir                            string
	Deny                               bool
	// Flavor "podman" answers /version as Podman's compatibility layer
	// does (its Components name Podman Engine); "" is Docker.
	Flavor string
}

// Engine is a running fake engine.
type Engine struct {
	Socket string
	// FailArchivePut refuses the next PUT /archive with this message (cleared after one use).
	FailArchivePut string
	// FailRename refuses the next rename with this message (cleared after one use).
	FailRename string

	mu       sync.Mutex
	st       State
	opts     Options
	subs     map[chan []byte]bool
	execs    map[string]*Exec
	data     map[string]map[string]string // mount data: "volume:NAME" or "bind:SOURCE" -> path -> content
	requests []string
	srv      *http.Server
	done     chan error
}

// ID is a full container ID made from a short seed.
func ID(seed string) string {
	h := fmt.Sprintf("%x", seed)
	return (h + strings.Repeat("0", 64))[:64]
}

// Serve starts the engine on socket (an existing file there is replaced).
func Serve(socket string, st State, o Options) (*Engine, error) {
	if o.Version == "" {
		o.Version = "29.1.0"
	}
	if o.APIVersion == "" {
		o.APIVersion = "1.52"
	}
	if o.MinAPIVersion == "" {
		o.MinAPIVersion = "1.44"
	}
	if o.RootDir == "" {
		o.RootDir = "/var/lib/docker"
	}
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	e := &Engine{Socket: socket, st: st, opts: o, subs: map[chan []byte]bool{}, done: make(chan error, 1)}
	e.srv = &http.Server{Handler: http.HandlerFunc(e.serve)}
	go func() { e.done <- e.srv.Serve(l) }()
	return e, nil
}

// Close stops the engine and removes its socket.
func (e *Engine) Close() error {
	e.EndEvents()
	err := e.srv.Close()
	_ = os.Remove(e.Socket)
	return err
}

// Wait blocks until the engine stops.
func (e *Engine) Wait() error { return <-e.done }

// Set adds or replaces a container (by ID) and reports it on the event
// feed.
func (e *Engine) Set(c Container) {
	e.mu.Lock()
	i := slices.IndexFunc(e.st.Containers, func(x Container) bool { return x.ID == c.ID })
	if i < 0 {
		e.st.Containers = append(e.st.Containers, c)
	} else {
		e.st.Containers[i] = c
	}
	e.mu.Unlock()
	e.Emit("container", "update", c.ID, c.Name)
}

// Recreate replaces the container named name by a new one of the same
// name and settings whose ID is ID(seed), as docker rm and docker run
// do; it reports both on the event feed.
func (e *Engine) Recreate(name, seed string) Container {
	e.mu.Lock()
	i := slices.IndexFunc(e.st.Containers, func(x Container) bool { return x.Name == name })
	if i < 0 {
		e.mu.Unlock()
		panic("fakedocker: no container " + name)
	}
	old := e.st.Containers[i]
	c := old
	c.ID = ID(seed)
	e.st.Containers[i] = c
	e.mu.Unlock()
	e.Emit("container", "destroy", old.ID, name)
	e.Emit("container", "create", c.ID, name)
	return c
}

// ContainerByName returns a container.
func (e *Engine) ContainerByName(name string) (Container, bool) { return e.container(name) }

// Remove drops a container and reports it.
func (e *Engine) Remove(id string) {
	e.mu.Lock()
	name := ""
	e.st.Containers = slices.DeleteFunc(e.st.Containers, func(x Container) bool {
		if x.ID == id {
			name = x.Name
		}
		return x.ID == id
	})
	e.mu.Unlock()
	e.Emit("container", "destroy", id, name)
}

// Emit sends one event to every subscriber.
func (e *Engine) Emit(typ, action, id, name string) {
	b, _ := json.Marshal(map[string]any{"Type": typ, "Action": action, "Actor": map[string]any{"ID": id, "Attributes": map[string]string{"name": name}},
		"time": time.Now().Unix()})
	e.mu.Lock()
	defer e.mu.Unlock()
	for ch := range e.subs {
		select {
		case ch <- b:
		default:
		}
	}
}

// EndEvents closes every open event feed (as an engine restart does).
func (e *Engine) EndEvents() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for ch := range e.subs {
		close(ch)
		delete(e.subs, ch)
	}
}

// Subscribers is the number of open event feeds.
func (e *Engine) Subscribers() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.subs)
}

// State returns what the engine holds now.
func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st
}

// Requests lists the request paths seen, in order.
func (e *Engine) Requests() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.requests)
}

func apiOf(s string) [2]int {
	a, b, _ := strings.Cut(s, ".")
	x, _ := strconv.Atoi(a)
	y, _ := strconv.Atoi(b)
	return [2]int{x, y}
}

func less(a, b [2]int) bool { return a[0] < b[0] || a[0] == b[0] && a[1] < b[1] }

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (e *Engine) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.requests = append(e.requests, r.URL.RequestURI())
	o := e.opts
	e.mu.Unlock()
	if o.Deny {
		fail(w, http.StatusForbidden, "authorization denied by plugin airctl-test")
		return
	}
	path := r.URL.Path
	if rest, ok := strings.CutPrefix(path, "/v"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
		ver, tail, _ := strings.Cut(rest, "/")
		v := apiOf(ver)
		if less(v, apiOf(o.MinAPIVersion)) {
			fail(w, http.StatusBadRequest, fmt.Sprintf("client version %s is too old. Minimum supported API version is %s, please upgrade your client to a newer version", ver, o.MinAPIVersion))
			return
		}
		if less(apiOf(o.APIVersion), v) {
			fail(w, http.StatusBadRequest, fmt.Sprintf("client version %s is too new. Maximum supported API version is %s", ver, o.APIVersion))
			return
		}
		path = "/" + tail
	}
	if e.serveMore(w, r, path) {
		return
	}
	switch {
	case path == "/_ping":
		w.Header().Set("Api-Version", o.APIVersion)
		_, _ = w.Write([]byte("OK"))
	case path == "/version":
		answer(w, versionAnswer(o))
	case path == "/containers/json":
		e.list(w, r.URL.Query().Get("all") == "1")
	case strings.HasPrefix(path, "/containers/"):
		ref, what, _ := strings.Cut(strings.TrimPrefix(path, "/containers/"), "/")
		c, ok := e.container(ref)
		if !ok {
			fail(w, http.StatusNotFound, "No such container: "+ref)
			return
		}
		switch what {
		case "start", "stop", "restart":
			if r.Method != http.MethodPost {
				fail(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			e.act(w, c, what)
		case "json":
			e.mu.Lock()
			root := e.opts.RootDir
			e.mu.Unlock()
			answer(w, inspect(c, root))
		case "logs":
			logs(w, r, c)
		case "stats":
			stats(w, c)
		default:
			fail(w, http.StatusNotFound, "page not found")
		}
	case path == "/events":
		e.events(w, r)
	case path == "/images/json":
		e.mu.Lock()
		out := []map[string]any{}
		for _, i := range e.st.Images {
			out = append(out, map[string]any{"Id": i.ID, "RepoTags": i.Tags, "Size": i.Size, "Created": i.Created})
		}
		e.mu.Unlock()
		answer(w, out)
	case path == "/networks":
		e.mu.Lock()
		out := []map[string]any{}
		for _, n := range e.st.Networks {
			out = append(out, networkAnswer(n, nil))
		}
		e.mu.Unlock()
		answer(w, out)
	case path == "/volumes":
		e.mu.Lock()
		out := []map[string]any{}
		for _, v := range e.st.Volumes {
			out = append(out, volumeAnswer(v))
		}
		e.mu.Unlock()
		answer(w, map[string]any{"Volumes": out, "Warnings": []string{}})
	default:
		fail(w, http.StatusNotFound, "page not found")
	}
}

// act starts, stops or restarts a container as the engine answers: 304
// when it already is in that state, FailStart refusing a start or
// restart, else 204 and the event.
func (e *Engine) act(w http.ResponseWriter, c Container, what string) {
	up := c.Status == "running" || c.Status == "restarting" || c.Status == "paused"
	switch {
	case what == "start" && up, what == "stop" && !up:
		w.WriteHeader(http.StatusNotModified)
		return
	case what != "stop" && c.FailStart != "":
		fail(w, http.StatusInternalServerError, c.FailStart)
		return
	}
	c.Status, c.ExitCode = "running", 0
	if what == "stop" {
		c.Status = "exited"
	}
	e.mu.Lock()
	if i := slices.IndexFunc(e.st.Containers, func(x Container) bool { return x.ID == c.ID }); i >= 0 {
		e.st.Containers[i] = c
	}
	e.mu.Unlock()
	e.Emit("container", what, c.ID, c.Name)
	w.WriteHeader(http.StatusNoContent)
}

// container finds a container by ID, unique ID prefix or name.
func (e *Engine) container(ref string) (Container, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.st.Containers {
		if c.ID == ref || c.Name == ref {
			return c, true
		}
	}
	return Container{}, false
}

func (e *Engine) list(w http.ResponseWriter, all bool) {
	e.mu.Lock()
	out := []map[string]any{}
	for _, c := range e.st.Containers {
		if !all && c.Status != "running" {
			continue
		}
		mounts := []map[string]any{}
		for _, m := range c.Mounts {
			mounts = append(mounts, map[string]any{"Type": m.Type, "Name": m.Name, "Source": m.Source, "Destination": m.Destination})
		}
		out = append(out, map[string]any{"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "ImageID": c.ImageID,
			"State": c.Status, "Status": c.Status, "Labels": c.Labels, "Mounts": mounts})
	}
	e.mu.Unlock()
	answer(w, out)
}

func inspect(c Container, root string) map[string]any {
	ports := map[string]any{}
	for _, p := range c.Ports {
		k := strconv.Itoa(p.ContainerPort) + "/" + p.Proto
		var binds []map[string]string
		if prev, ok := ports[k].([]map[string]string); ok {
			binds = prev
		}
		ports[k] = append(binds, map[string]string{"HostIp": p.HostIP, "HostPort": strconv.Itoa(p.HostPort)})
	}
	nets := map[string]any{}
	for _, n := range c.Networks {
		nets[n] = map[string]any{"NetworkID": ID(n), "Aliases": []string{c.ID[:12]}}
	}
	mounts := []map[string]any{}
	for _, m := range c.Mounts {
		mounts = append(mounts, map[string]any{"Type": m.Type, "Name": m.Name, "Source": m.Source, "Destination": m.Destination, "RW": m.RW})
	}
	state := map[string]any{"Status": c.Status, "Running": c.Status == "running", "Pid": c.PID, "ExitCode": c.ExitCode, "OOMKilled": false,
		"StartedAt": "2026-12-01T00:00:00.000000000Z"}
	if c.Health != "" {
		state["Health"] = map[string]any{"Status": c.Health, "FailingStreak": 0}
	}
	rp := c.RestartPolicy
	if rp == "" {
		rp = "no"
	}
	driver := c.LogDriver
	if driver == "" {
		driver = "json-file"
	}
	hostMounts := []map[string]any{}
	bindings := map[string]any{}
	for _, m := range c.Mounts {
		if !m.Anonymous {
			src := m.Source
			if m.Type == "volume" {
				src = m.Name
			}
			hostMounts = append(hostMounts, map[string]any{"Type": m.Type, "Source": src, "Target": m.Destination, "ReadOnly": !m.RW})
		}
	}
	for _, p := range c.Ports {
		k := strconv.Itoa(p.ContainerPort) + "/" + p.Proto
		prev, _ := bindings[k].([]map[string]string)
		bindings[k] = append(prev, map[string]string{"HostIp": p.HostIP, "HostPort": strconv.Itoa(p.HostPort)})
	}
	return map[string]any{"Id": c.ID, "Name": "/" + c.Name, "Image": c.ImageID, "RestartCount": c.RestartCount, "State": state,
		"LogPath": root + "/containers/" + c.ID + "/" + c.ID + "-json.log",
		"Config":  map[string]any{"Image": c.Image, "User": c.User, "Tty": c.Tty, "Labels": c.Labels, "Env": c.Env, "Cmd": c.Cmd},
		"HostConfig": map[string]any{"Memory": c.Memory, "RestartPolicy": map[string]any{"Name": rp, "MaximumRetryCount": 0},
			"LogConfig": map[string]any{"Type": driver, "Config": map[string]string{}}, "Mounts": hostMounts, "PortBindings": bindings},
		"NetworkSettings": map[string]any{"Ports": ports, "Networks": nets}, "Mounts": mounts}
}

// logs writes the container's log as the engine does: a raw stream with
// a TTY, else 8-byte-header frames per stream.
func logs(w http.ResponseWriter, r *http.Request, c Container) {
	q := r.URL.Query()
	entries := c.Logs
	if s := q.Get("since"); s != "" {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid since")
			return
		}
		sec, frac := int64(f), s
		nsec := int64(0)
		if _, fr, ok := strings.Cut(frac, "."); ok {
			fr = (fr + "000000000")[:9]
			nsec, _ = strconv.ParseInt(fr, 10, 64)
		}
		since := time.Unix(sec, nsec)
		entries = slices.DeleteFunc(slices.Clone(entries), func(l LogEntry) bool { return l.At.Before(since) })
	}
	if t := q.Get("tail"); t != "" && t != "all" {
		n, _ := strconv.Atoi(t)
		if n < len(entries) {
			entries = entries[len(entries)-n:]
		}
	}
	w.WriteHeader(http.StatusOK)
	for _, l := range entries {
		if l.Stderr && q.Get("stderr") != "1" || !l.Stderr && q.Get("stdout") != "1" {
			continue
		}
		line := l.Text + "\n"
		if q.Get("timestamps") == "1" {
			line = l.At.UTC().Format(time.RFC3339Nano) + " " + line
		}
		if c.Tty {
			_, _ = w.Write([]byte(line))
			continue
		}
		var head [8]byte
		head[0] = 1
		if l.Stderr {
			head[0] = 2
		}
		binary.BigEndian.PutUint32(head[4:], uint32(len(line)))
		_, _ = w.Write(append(head[:], line...))
	}
}

func stats(w http.ResponseWriter, c Container) {
	limit := c.Memory
	if limit == 0 {
		limit = 8 << 30
	}
	running := c.Status == "running"
	if !running {
		answer(w, map[string]any{"read": "0001-01-01T00:00:00Z", "cpu_stats": map[string]any{}, "memory_stats": map[string]any{}})
		return
	}
	answer(w, map[string]any{"read": time.Now().UTC().Format(time.RFC3339Nano),
		"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": 5_000_000_000}},
		"memory_stats": map[string]any{"usage": 64 << 20, "limit": limit, "stats": map[string]any{"inactive_file": 16 << 20}},
		"pids_stats":   map[string]any{"current": 3},
		"blkio_stats": map[string]any{"io_service_bytes_recursive": []map[string]any{
			{"major": 8, "minor": 0, "op": "read", "value": 1 << 20}, {"major": 8, "minor": 0, "op": "write", "value": 2 << 20}}},
		"networks": map[string]any{"eth0": map[string]any{"rx_bytes": 1000, "tx_bytes": 2000}}})
}

// events streams events as JSON lines until the engine ends the feed or
// the client goes.
func (e *Engine) events(w http.ResponseWriter, r *http.Request) {
	var types map[string][]string
	if f := r.URL.Query().Get("filters"); f != "" {
		if err := json.Unmarshal([]byte(f), &types); err != nil {
			fail(w, http.StatusBadRequest, "invalid filters")
			return
		}
	}
	ch := make(chan []byte, 64)
	e.mu.Lock()
	e.subs[ch] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		if e.subs[ch] {
			delete(e.subs, ch)
		}
		e.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	for {
		select {
		case b, ok := <-ch:
			if !ok {
				return
			}
			var ev struct{ Type string }
			_ = json.Unmarshal(b, &ev)
			if ts := types["type"]; len(ts) > 0 && !slices.Contains(ts, ev.Type) {
				continue
			}
			_, _ = w.Write(append(b, '\n'))
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// Run serves the engine of a state file until it is stopped (the
// harness's docker.service): "airctl-fakedocker --socket S --state FILE
// [--api V] [--min V] [--deny]"; SIGTERM closes it (its socket goes).
func Run(args []string) error {
	var socket, state string
	var o Options
	for i := 0; i < len(args); i++ {
		arg := func() (string, error) {
			if i+1 >= len(args) {
				return "", errors.New(args[i] + " needs a value")
			}
			i++
			return args[i], nil
		}
		var err error
		switch args[i] {
		case "--socket":
			socket, err = arg()
		case "--state":
			state, err = arg()
		case "--api":
			o.APIVersion, err = arg()
		case "--min":
			o.MinAPIVersion, err = arg()
		case "--deny":
			o.Deny = true
		case "--flavor":
			o.Flavor, err = arg()
		default:
			err = errors.New("unknown argument " + args[i])
		}
		if err != nil {
			return err
		}
	}
	if socket == "" {
		return errors.New("usage: airctl-fakedocker --socket S [--state FILE] [--api V] [--min V] [--deny] [--flavor podman]")
	}
	var st State
	if state != "" {
		b, err := os.ReadFile(state)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	}
	e, err := Serve(socket, st, o)
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		_ = e.Close()
	}()
	if err := e.Wait(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
