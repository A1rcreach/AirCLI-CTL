package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// The contract's network drivers, engine log drivers and restart warning
// keys are the Docker backend's.
func TestEngineContract(t *testing.T) {
	t.Parallel()
	if !reflect.DeepEqual(docker.NetworkDrivers, api.ExtNetworkDrivers) || !reflect.DeepEqual(docker.EngineLogDrivers, api.ExtEngineLogDrivers) {
		t.Fatalf("drivers %v %v, contract %v %v", docker.NetworkDrivers, docker.EngineLogDrivers, api.ExtNetworkDrivers, api.ExtEngineLogDrivers)
	}
	if docker.ReasonEngineRestart != api.ReasonEngineRestart || docker.ReasonEngineRestartLive != api.ReasonEngineRestartLive {
		t.Fatal("restart warning keys differ")
	}
	if docker.ExecMaxArgs != api.ExecMaxArgs || docker.ExecMaxSize != api.ExecMaxSize {
		t.Fatal("exec bounds differ")
	}
}

// Networks and volumes through the control service: an admin creates
// and removes them (plan steps), a service operator connects his
// service's container to a network, a volume in use is refused, and
// removing a volume is held (critical) and admin only.
func TestDockerNetworksVolumes(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("db"), Name: "db", Status: "running",
		Mounts: []fakedocker.Mount{{Type: "volume", Name: "data", Destination: "/var/lib/data"}}})
	w.StartDocker(st, fakedocker.Options{})
	adoptContainer(t, w, "web")
	if err := w.As("bob", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob creates a network: %v", err)
	}
	w.Must("alice", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend", Subnet: "10.9.0.0/24", Gateway: "10.9.0.1"}, nil)
	if err := w.As("alice", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("create twice: %v", err)
	}
	w.Must("alice", "service.ext.docker.network.connect", api.ExtNetworkConnectParams{Name: "web", Network: "backend", Aliases: []string{"api"}}, nil)
	if c, _ := w.Docker.ContainerByName("web"); !slices.Contains(c.Networks, "backend") {
		t.Fatalf("not connected: %v", c.Networks)
	}
	if err := w.As("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("remove a used network: %v", err)
	}
	w.Must("alice", "service.ext.docker.network.disconnect", api.ExtNetworkDisconnectParams{Name: "web", Network: "backend"}, nil)
	w.Must("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil)
	w.Must("alice", "runtime.ext.docker.volume.create", api.ExtVolumeParams{Volume: "cache"}, nil)
	if err := w.As("alice", "runtime.ext.docker.volume.remove", api.ExtVolumeParams{Volume: "data"}, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.docker.volume_is_used_by") {
		t.Fatalf("remove a used volume: %v", err)
	}
	w.Must("alice", "runtime.ext.docker.volume.remove", api.ExtVolumeParams{Volume: "cache"}, nil)
	if slices.ContainsFunc(w.Docker.State().Volumes, func(v fakedocker.Volume) bool { return v.Name == "cache" }) {
		t.Fatal("cache not removed")
	}
	if c := w.CTL.Dispatcher.Ops["runtime.ext.docker.volume.remove"].Confirm; c != api.ConfirmCritical {
		t.Fatalf("volume.remove confirm %v", c)
	}
}

// What a delete confirmation shows: runtime.docker.inventory lists each
// network and volume with its driver, labels, creation time, pools and
// the containers that use it, and those users are what the removals
// refuse on (a network's active endpoints, a volume's mounts, stopped
// containers too); the engine's own networks are marked builtin.
// Admin only, and the same on Podman's compatibility layer.
func TestDockerInventoryObjects(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("db"), Name: "db", Status: "exited",
		Mounts: []fakedocker.Mount{{Type: "volume", Name: "data", Destination: "/var/lib/data"}}})
	w.StartDocker(st, fakedocker.Options{})
	adoptContainer(t, w, "web")
	w.Must("alice", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend", Subnet: "10.9.0.0/24", Gateway: "10.9.0.1", Internal: true}, nil)
	w.Must("alice", "service.ext.docker.network.connect", api.ExtNetworkConnectParams{Name: "web", Network: "backend"}, nil)
	w.Must("alice", "runtime.ext.docker.volume.create", api.ExtVolumeParams{Volume: "cache"}, nil)
	inventory := func() api.DockerInventory { return inventoryOf(t, w) }
	net, vol := netOf(t), volOf(t)
	inv := inventory()
	b := net(inv, "backend")
	if b.Driver != "bridge" || !b.Internal || b.Builtin || b.CreatedAt == 0 || !slices.Equal(b.Users, []string{"web"}) ||
		len(b.Subnets) != 1 || b.Subnets[0].Subnet != "10.9.0.0/24" || b.Subnets[0].Gateway != "10.9.0.1" || b.Labels == nil || b.Options == nil {
		t.Fatalf("backend %+v", b)
	}
	if br := net(inv, "bridge"); !br.Builtin || br.Users == nil || len(br.Users) != 0 || br.CreatedAt != 0 || br.Subnets == nil {
		t.Fatalf("bridge %+v", br)
	}
	if d := vol(inv, "data"); !slices.Equal(d.Users, []string{"db"}) || d.Driver != "local" || d.Scope != "local" || d.Labels == nil {
		t.Fatalf("data %+v", d)
	}
	if c := vol(inv, "cache"); len(c.Users) != 0 || c.Users == nil || c.CreatedAt == 0 {
		t.Fatalf("cache %+v", c)
	}
	// the listed users are what the removals refuse on
	if err := w.As("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.docker.network_is_used_by") {
		t.Fatalf("remove a listed-used network: %v", err)
	}
	if err := w.As("alice", "runtime.ext.docker.volume.remove", api.ExtVolumeParams{Volume: "data"}, nil); world.Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "err.detail.docker.volume_is_used_by") {
		t.Fatalf("remove a listed-used volume: %v", err)
	}
	w.Must("alice", "service.ext.docker.network.disconnect", api.ExtNetworkDisconnectParams{Name: "web", Network: "backend"}, nil)
	if u := net(inventory(), "backend").Users; len(u) != 0 {
		t.Fatalf("after the disconnect: %v", u)
	}
	w.Must("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil)
	if err := w.As("bob", api.OpRuntimeDockerInventory, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("member reads the inventory: %v", err)
	}

	// Podman's compatibility layer answers the same lists
	p := world.New(t)
	pst := dockerState()
	pst.Networks = append(pst.Networks, fakedocker.Network{ID: strings.Repeat("c", 64), Name: "podman", Driver: "bridge", Scope: "local", Created: "2026-12-01T10:00:00.5Z",
		Subnets: []fakedocker.Subnet{{Subnet: "10.88.0.0/16", Gateway: "10.88.0.1"}}})
	pst.Volumes[0].CreatedAt = "2026-12-02T10:00:00Z"
	p.StartDocker(pst, fakedocker.Options{Flavor: "podman", Version: "5.4.2", APIVersion: "1.41", MinAPIVersion: "1.24"})
	pinv := inventoryOf(t, p)
	if pn := net(pinv, "podman"); !pn.Builtin || pn.CreatedAt != 1796119200 || len(pn.Subnets) != 1 || pn.Subnets[0].Subnet != "10.88.0.0/16" {
		t.Fatalf("podman network %+v", pn)
	}
	if d := vol(pinv, "data"); d.CreatedAt != 1796205600 {
		t.Fatalf("podman volume %+v", d)
	}
}

func inventoryOf(t *testing.T, w *world.World) api.DockerInventory {
	t.Helper()
	var inv api.DockerInventory
	w.Must("alice", api.OpRuntimeDockerInventory, api.Empty{}, &inv)
	return inv
}

func netOf(t *testing.T) func(api.DockerInventory, string) api.DockerNetwork {
	return func(inv api.DockerInventory, name string) api.DockerNetwork {
		t.Helper()
		for _, n := range inv.Networks {
			if n.Name == name {
				return n
			}
		}
		t.Fatalf("no network %s in %+v", name, inv.Networks)
		return api.DockerNetwork{}
	}
}

func volOf(t *testing.T) func(api.DockerInventory, string) api.DockerVolume {
	return func(inv api.DockerInventory, name string) api.DockerVolume {
		t.Helper()
		for _, v := range inv.Volumes {
			if v.Name == name {
				return v
			}
		}
		t.Fatalf("no volume %s in %+v", name, inv.Volumes)
		return api.DockerVolume{}
	}
}

// The engine configuration through the control service: show, a
// preview that warns, a set that writes only the whitelist (other keys
// stay) and restarts docker.service over D-Bus; Podman turns it off.
func TestDockerEngineConfig(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.Files.WriteFile("/etc/systemd/system/docker.service", []byte("[Service]\nExecStart=/usr/bin/dockerd\n"), 0o644, 0, 0)
	w.StartDocker(dockerState(), fakedocker.Options{})
	if err := os.WriteFile(w.DaemonJSON, []byte(`{"data-root": "/srv/docker"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var show api.ExtEngineShowResult
	w.Must("alice", "runtime.ext.docker.engine.show", api.Empty{}, &show)
	if !show.Exists || !slices.Equal(show.Other, []string{"data-root"}) {
		t.Fatalf("show: %+v", show)
	}
	next := api.ExtEngineConfig{LiveRestore: true, LogMaxSize: "10m", LogMaxFile: 3}
	var pv api.ExtEnginePreviewResult
	w.Must("alice", "runtime.ext.docker.engine.preview", next, &pv)
	if !pv.Restart || len(pv.Changes) != 3 || pv.Warning == nil || pv.Warning.Key != api.ReasonEngineRestart {
		t.Fatalf("preview: %+v", pv)
	}
	if err := w.As("alice", "runtime.ext.docker.engine.set", api.ExtEngineConfig{DNS: []string{"dns.google"}}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("a bad set: %v", err)
	}
	w.Must("alice", "runtime.ext.docker.engine.set", next, nil)
	raw, _ := os.ReadFile(w.DaemonJSON)
	if !strings.Contains(string(raw), "\"data-root\": \"/srv/docker\"") || !strings.Contains(string(raw), "\"live-restore\": true") {
		t.Fatalf("daemon.json: %s", raw)
	}
	w.Must("alice", "runtime.ext.docker.engine.show", api.Empty{}, &show)
	if !reflect.DeepEqual(show.Config, next) {
		t.Fatalf("show after set: %+v", show.Config)
	}
	if c := w.CTL.Dispatcher.Ops["runtime.ext.docker.engine.set"].Confirm; c != api.ConfirmCritical {
		t.Fatalf("engine.set confirm %v", c)
	}
	_ = w.Docker.Close()
	w.StartDocker(dockerState(), fakedocker.Options{Flavor: "podman", Version: "5.4.2", APIVersion: "1.41", MinAPIVersion: "1.24"})
	st := dockerStatus(t, w)
	if st.Flavor != "podman" || st.Unsupported["engine.set"].Key == "" {
		t.Fatalf("podman: %+v", st)
	}
	if err := w.As("alice", "runtime.ext.docker.engine.show", api.Empty{}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("engine.show on podman: %v", err)
	}
}
