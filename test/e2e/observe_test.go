package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"reflect"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func observeService(t *testing.T, w *world.World, names ...string) (api.StateServiceResult, error) {
	t.Helper()
	var res api.StateServiceResult
	err := w.Daemon(api.OpStateService, api.StateServiceParams{Names: names}, &res)
	return res, err
}

// state.service reports what the machine says about the services on it:
// the unit's state follows a stop done behind airctl's back, and a
// prepared (not installed) service is registered but has no unit yet.
func TestStateServiceMachineFacts(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	res, err := observeService(t, w, "web")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Services) != 1 || res.Services[0].Ref.Systemd.Unit != "web.service" || res.Services[0].Phase != "running" || !res.Services[0].Present {
		t.Fatalf("installed web: %+v", res.Services)
	}
	_, _ = w.Units.Stop(context.Background(), "web.service")
	res, _ = observeService(t, w, "web")
	if res.Services[0].Phase != "stopped" {
		t.Fatalf("after a stop: %+v", res.Services[0])
	}
	if err := create(w, "bob", "prep", nil); err != nil {
		t.Fatal(err)
	}
	res, err = observeService(t, w, "prep")
	if err != nil || len(res.Services) != 1 || res.Services[0].Present || res.Services[0].ArtifactDigest != "" {
		t.Fatalf("prepared service: %+v %v", res.Services, err)
	}
	if _, err := observeService(t, w, "nosuch"); world.Code(err) != api.CodeNotFound {
		t.Fatalf("unregistered service observed: %v", err)
	}
}

// The answer carries machine facts only: no desired state, policy or
// monitored scope may creep into it (it outlives the service records'
// move to the control service).
func TestStateServiceNoBusinessFields(t *testing.T) {
	t.Parallel()
	var names []string
	for _, v := range []any{api.StateServiceResult{}, api.ServiceObservation{}, api.ProcessFact{}, api.ListenerFact{}} {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			names = append(names, strings.ToLower(rt.Field(i).Name+" "+rt.Field(i).Tag.Get("json")))
		}
	}
	for _, n := range names {
		for _, word := range []string{"desired", "policy", "monitor", "grant", "spec", "expect", "revision", "origin", "plain"} {
			if strings.Contains(n, word) {
				t.Errorf("state.service field %q carries %q", n, word)
			}
		}
	}
}

// state.service is internal.
func TestStateServiceLinkOnly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if world.Code(w.As("alice", api.OpStateService, api.StateServiceParams{}, nil)) != api.CodeDenied {
		t.Fatal("an administrator read state.service through the control service")
	}
}
