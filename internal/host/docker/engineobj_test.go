package docker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// TestPodmanFlavor: /version's Components tell Podman apart; Podman
// speaks its own lower minimum (1.40), reports the flavor, turns the
// engine configuration and logs.clear off with their reasons; Docker
// answers too old at 1.40.
func TestPodmanFlavor(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{Flavor: "podman", Version: "5.4.2", APIVersion: "1.40", MinAPIVersion: "1.24"})
	st := b.Probe(ctx)
	if st.State != spi.RuntimeReady || st.Flavor != FlavorPodman || st.Version != "5.4.2 (API 1.40)" {
		t.Fatalf("podman probe: %+v", st)
	}
	for _, name := range []string{extEngineShow, extEnginePreview, extEngineSet} {
		if st.Unsupported[name].Key != NoDaemonJSON {
			t.Errorf("%s on podman: %q", name, st.Unsupported[name].Key)
		}
	}
	o, _ := b.Observe(ctx, ref("web"))
	c := b.Describe(ctx, ref("web"), o).Ext
	if c[extLogsClear].OK || c[extLogsClear].Reason.Key != NoPodmanLogClear || !c[extPause].OK {
		t.Errorf("podman describe: %+v", c)
	}
	if !strings.HasPrefix(e.Requests()[len(e.Requests())-1], "/v1.40/") {
		t.Errorf("podman speaks %v", e.Requests())
	}
	d, _, _ := serveEngine(t, fakedocker.Options{Version: "19.03", APIVersion: "1.40", MinAPIVersion: "1.12"})
	if st := d.Probe(ctx); st.State != spi.RuntimeUnreachable || st.Flavor != "" {
		t.Errorf("docker 1.40: %+v", st)
	}
	d2, _, _ := serveEngine(t, fakedocker.Options{})
	if st := d2.Probe(ctx); st.Flavor != FlavorDocker || len(st.Unsupported) != 0 {
		t.Errorf("docker flavor: %+v", st)
	}
}

// TestNetworksVolumes: network and volume writes with their undo and
// their refusals.
func TestNetworksVolumes(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	for _, bad := range []string{`{"network":"bridge"}`, `{"network":"x","driver":"overlay"}`, `{"network":"x","driver":"macvlan"}`,
		`{"network":"x","gateway":"10.0.0.1"}`, `{"network":"x","subnet":"10.0.0.1/24"}`, `{"network":"x","subnet":"10.0.0.0/24","gateway":"10.1.0.1"}`, `{"network":"-x"}`} {
		if _, _, err := act(t, b, nil, extNetworkCreate, bad); !errors.Is(err, fault.Invalid) {
			t.Errorf("create %s: %v", bad, err)
		}
	}
	undo, _, err := act(t, b, nil, extNetworkCreate, `{"network":"backend","subnet":"10.9.0.0/24","gateway":"10.9.0.1","internal":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtUndoOf(ctx, nil, extNetworkCreate, []byte(`{"network":"backend"}`)); !errors.Is(err, fault.Conflict) {
		t.Errorf("create twice: %v", err)
	}
	web := ref("web")
	cu, _, err := act(t, b, &web, extNetworkConnect, `{"network":"backend","aliases":["api"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtUndoOf(ctx, &web, extNetworkConnect, []byte(`{"network":"backend"}`)); !errors.Is(err, fault.Conflict) {
		t.Errorf("connect twice: %v", err)
	}
	if err := b.ExtAct2(ctx, nil, extNetworkRemove, `{"network":"backend"}`); !errors.Is(err, fault.Conflict) || !strings.Contains(err.Error(), "used by web") {
		t.Errorf("remove a used network: %v", err)
	}
	if err := b.ExtUndo(ctx, &web, extNetworkConnect, cu); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.ContainerByName("web"); strings.Contains(strings.Join(c.Networks, ","), "backend") {
		t.Errorf("undo connect: %v", c.Networks)
	}
	du, _, err := act(t, b, &web, extNetworkDisconnect, `{"network":"app"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ExtUndo(ctx, &web, extNetworkDisconnect, du); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.ContainerByName("web"); !strings.Contains(strings.Join(c.Networks, ","), "app") {
		t.Errorf("undo disconnect: %v", c.Networks)
	}
	if err := b.ExtUndo(ctx, nil, extNetworkCreate, undo); err != nil {
		t.Fatal(err)
	}
	if done, err := b.ExtDone(ctx, nil, extNetworkRemove, []byte(`{"network":"backend"}`)); !done || err != nil {
		t.Errorf("network gone: %v %v", done, err)
	}
	if err := b.ExtAct2(ctx, nil, extNetworkRemove, `{"network":"host"}`); !errors.Is(err, fault.SafetyCheck) {
		t.Errorf("remove host: %v", err)
	}
	vu, _, err := act(t, b, nil, extVolumeCreate, `{"volume":"cache"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ExtUndo(ctx, nil, extVolumeCreate, vu); err != nil {
		t.Fatal(err)
	}
	if err := b.ExtAct2(ctx, nil, extVolumeRemove, `{"volume":"data"}`); err != nil {
		t.Fatalf("remove unused data: %v", err)
	}
	e.Set(fakedocker.Container{ID: fakedocker.ID("db"), Name: "db", Status: "running", Mounts: []fakedocker.Mount{{Type: "volume", Name: "pg", Destination: "/var/lib/postgresql"}}})
	if _, _, err := act(t, b, nil, extVolumeCreate, `{"volume":"pg"}`); err != nil {
		t.Fatal(err)
	}
	if err := b.ExtAct2(ctx, nil, extVolumeRemove, `{"volume":"pg"}`); !errors.Is(err, fault.Conflict) || !strings.Contains(err.Error(), "used by db") {
		t.Errorf("remove a used volume: %v", err)
	}
	if done, _ := b.ExtDone(ctx, nil, extVolumeRemove, []byte(`{"volume":"pg"}`)); done {
		t.Error("pg is still there")
	}
}

// ExtAct2 acts and drops the replaced reference (test shorthand).
func (b *Backend) ExtAct2(ctx context.Context, r *spi.Ref, name, params string) error {
	_, err := b.ExtAct(ctx, r, name, []byte(params))
	return err
}

// restarting is the engine's units whose restart runs a hook (the
// engine coming back or not).
type restarting struct {
	*units
	restart func()
}

func (u *restarting) Restart(_ context.Context, unit string) (spi.JobResult, error) {
	u.calls = append(u.calls, "restart "+unit)
	u.restart()
	return "done", nil
}

// TestEngineConfig: show reads only the whitelist (other keys by name),
// preview warns by the live-restore now, set writes the whitelist and
// keeps every other key, restarts the engine through its unit, and
// rolls back when the engine does not come back; undo writes the old
// file back.
func TestEngineConfig(t *testing.T) {
	ctx := context.Background()
	b, e, u := serveEngine(t, fakedocker.Options{})
	sock := b.Socket
	path := filepath.Join(t.TempDir(), "daemon.json")
	orig := `{"data-root": "/srv/docker", "log-opts": {"labels": "app", "max-file": "3"}, "dns": ["1.1.1.1"]}` + "\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	ru := &restarting{units: u}
	b.Units, b.DaemonJSON = ru, path
	b.Settle = resilience.Policy{Attempts: 2, Base: 20 * time.Millisecond, Max: 50 * time.Millisecond}
	ru.restart = func() {
		raw, _ := os.ReadFile(path)
		_ = e.Close()
		if strings.Contains(string(raw), "192.0.2.66") {
			return // the engine refuses this configuration and stays down
		}
		e2, err := fakedocker.Serve(sock, world(), fakedocker.Options{})
		if err != nil {
			t.Fatal(err)
		}
		e = e2
		t.Cleanup(func() { _ = e2.Close() })
	}
	raw, err := b.ExtRead(ctx, nil, extEngineShow, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var show struct {
		Exists bool
		Config engineConfig
		Other  []string
	}
	_ = json.Unmarshal(raw, &show)
	if !show.Exists || show.Config.LogMaxFile != 3 || len(show.Config.DNS) != 1 || strings.Join(show.Other, ",") != "data-root,log-opts.labels" {
		t.Fatalf("show: %s", raw)
	}
	for _, bad := range []string{`{"log_driver":"syslog"}`, `{"log_max_size":"10x"}`, `{"dns":["dns.google"]}`, `{"registry_mirrors":["ftp://m"]}`,
		`{"log_driver":"journald","log_max_file":2}`, `{"shutdown_timeout":-1}`, `{"data_root":"/x"}`} {
		if _, err := b.ExtRead(ctx, nil, extEnginePreview, []byte(bad)); !errors.Is(err, fault.Invalid) {
			t.Errorf("preview %s: %v", bad, err)
		}
	}
	next := `{"live_restore":true,"log_max_size":"10m","log_max_file":3,"dns":["1.1.1.1"]}`
	raw, err = b.ExtRead(ctx, nil, extEnginePreview, []byte(next))
	if err != nil {
		t.Fatal(err)
	}
	var pv struct {
		Changes []change
		Restart bool
		Warning struct{ Key string }
	}
	_ = json.Unmarshal(raw, &pv)
	if !pv.Restart || len(pv.Changes) != 2 || pv.Warning.Key != ReasonEngineRestart {
		t.Fatalf("preview: %s", raw)
	}
	undo, _, err := act(t, b, nil, extEngineSet, next)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	var m map[string]any
	_ = json.Unmarshal(got, &m)
	opts, _ := m["log-opts"].(map[string]any)
	if m["data-root"] != "/srv/docker" || m["live-restore"] != true || opts["labels"] != "app" || opts["max-size"] != "10m" || opts["max-file"] != "3" {
		t.Fatalf("written: %s", got)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if strings.Join(ru.calls, ",") != "restart docker.service" {
		t.Errorf("calls %v", ru.calls)
	}
	raw, _ = b.ExtRead(ctx, nil, extEnginePreview, []byte(`{"dns":["1.1.1.1"]}`))
	_ = json.Unmarshal(raw, &pv)
	if pv.Warning.Key != ReasonEngineRestartLive {
		t.Errorf("live-restore on now: %s", raw)
	}
	before, _ := os.ReadFile(path)
	if _, _, err := act(t, b, nil, extEngineSet, `{"dns":["192.0.2.66"]}`); !errors.Is(err, fault.ServiceFailed) || !strings.Contains(err.Error(), "previous file is back") {
		t.Fatalf("a configuration the engine refuses: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("rollback: %s", after)
	}
	if err := b.api().ping(ctx); err != nil {
		t.Errorf("the engine after rollback: %v", err)
	}
	if err := b.ExtUndo(ctx, nil, extEngineSet, undo); err != nil {
		t.Fatal(err)
	}
	if back, _ := os.ReadFile(path); string(back) != orig {
		t.Errorf("undo: %s", back)
	}
	calls := len(ru.calls)
	if err := b.ExtUndo(ctx, nil, extEngineSet, undo); err != nil || len(ru.calls) != calls {
		t.Errorf("undo again restarts: %v %v", err, ru.calls)
	}
	if err := os.WriteFile(path, []byte("[1]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtRead(ctx, nil, extEngineShow, []byte("{}")); !errors.Is(err, fault.SafetyCheck) {
		t.Errorf("not an object: %v", err)
	}
}
