package world

import (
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
	w := New(t)
	st := dockerState()
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("db"), Name: "db", Status: "running",
		Mounts: []fakedocker.Mount{{Type: "volume", Name: "data", Destination: "/var/lib/data"}}})
	w.StartDocker(st, fakedocker.Options{})
	adoptContainer(t, w, "web")
	if err := w.As("bob", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob creates a network: %v", err)
	}
	w.Must("alice", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend", Subnet: "10.9.0.0/24", Gateway: "10.9.0.1"}, nil)
	if err := w.As("alice", "runtime.ext.docker.network.create", api.ExtNetworkCreateParams{Network: "backend"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("create twice: %v", err)
	}
	w.Must("alice", "service.ext.docker.network.connect", api.ExtNetworkConnectParams{Name: "web", Network: "backend", Aliases: []string{"api"}}, nil)
	if c, _ := w.Docker.ContainerByName("web"); !slices.Contains(c.Networks, "backend") {
		t.Fatalf("not connected: %v", c.Networks)
	}
	if err := w.As("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("remove a used network: %v", err)
	}
	w.Must("alice", "service.ext.docker.network.disconnect", api.ExtNetworkDisconnectParams{Name: "web", Network: "backend"}, nil)
	w.Must("alice", "runtime.ext.docker.network.remove", api.ExtNetworkParams{Network: "backend"}, nil)
	w.Must("alice", "runtime.ext.docker.volume.create", api.ExtVolumeParams{Volume: "cache"}, nil)
	if err := w.As("alice", "runtime.ext.docker.volume.remove", api.ExtVolumeParams{Volume: "data"}, nil); Code(err) != api.CodeConflict || !strings.Contains(err.Error(), "used by db") {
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

// The engine configuration through the control service: show, a
// preview that warns, a set that writes only the whitelist (other keys
// stay) and restarts docker.service over D-Bus; Podman turns it off.
func TestDockerEngineConfig(t *testing.T) {
	w := New(t)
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
	if err := w.As("alice", "runtime.ext.docker.engine.set", api.ExtEngineConfig{DNS: []string{"dns.google"}}, nil); Code(err) != api.CodeInvalid {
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
	if st.Flavor != "podman" || st.Unsupported["engine.set"] == "" {
		t.Fatalf("podman: %+v", st)
	}
	if err := w.As("alice", "runtime.ext.docker.engine.show", api.Empty{}, nil); Code(err) != api.CodeUnsupported {
		t.Fatalf("engine.show on podman: %v", err)
	}
}
