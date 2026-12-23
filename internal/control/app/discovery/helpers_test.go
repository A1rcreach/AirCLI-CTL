package discovery

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/discovery"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func TestClaimedDiscoveryService(t *testing.T) {
	t.Parallel()
	cases := []struct {
		it   api.DiscoveryPendingItem
		want string
	}{
		{api.DiscoveryPendingItem{Service: "web", Outcome: dd.OutcomeRegistered, Rule: dd.RuleClaimed}, "web"},
		{api.DiscoveryPendingItem{Service: "web", Outcome: dd.OutcomeRegistered, Rule: dd.RuleTaken}, "web"},
		{api.DiscoveryPendingItem{Service: "web", Outcome: "skipped", Rule: "free"}, ""},
		{api.DiscoveryPendingItem{Service: "", Outcome: dd.OutcomeRegistered, Rule: dd.RuleClaimed}, ""},
	}
	for _, c := range cases {
		if got := claimedDiscoveryService(c.it); got != c.want {
			t.Fatalf("%+v: got %q want %q", c.it, got, c.want)
		}
	}
}

func TestClaimKey(t *testing.T) {
	t.Parallel()
	r := svc.Record{Spec: svc.Spec{Runtime: svc.RuntimeSpec{Docker: &svc.DockerSpec{Container: "c1", Project: "p1"}}}}
	want := runtimes.DockerKey("c1", "p1")
	if got := claimKey(r); got != want {
		t.Fatalf("%q want %q", got, want)
	}
}
