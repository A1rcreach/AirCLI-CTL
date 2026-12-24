package authz

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func BenchmarkAuthzDecision(b *testing.B) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	repo := &fakeRepo{
		rev: 7,
		accounts: map[string]port.Account{
			"alice": {User: "alice"},
		},
		grants: map[string][]port.AccessGrant{
			"alice": {{ID: "g1", Account: "alice", Source: port.GrantRole, Role: "ops"}},
		},
		versions: map[string]port.RoleVersion{
			"ops": {
				Role:    "ops",
				Version: 3,
				Rules: []dpol.Rule{{
					Effect:  dpol.EffectAllow,
					Actions: []string{"service.restart"},
					When:    []dpol.Cond{eqStr("context.node", "local")},
					Fields:  dpol.AllFields(),
				}},
			},
		},
	}
	pdp := &PDP{
		Store:     repo,
		Clock:     clk,
		Metas:     testMetas(),
		LocalNode: func() string { return "node-hub-1" },
	}
	snap := pdp.Snapshot(ctx, module.Caller{User: "alice", Via: "cli"})
	if !snap.Valid() {
		b.Fatal("invalid authz snapshot")
	}

	req := DecideRequest{
		Op:        api.OpServiceRestart,
		Resource:  module.NamedResource(module.Service, "web-01"),
		NodeID:    "node-hub-1",
		NodeLocal: true,
	}

	b.Run("SingleDecision", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			d := snap.Decide(req)
			if !d.Allow {
				b.Fatalf("unexpected deny: %+v", d)
			}
		}
	})

	reqs := make([]DecideRequest, 64)
	for i := range reqs {
		reqs[i] = DecideRequest{
			Op:        api.OpServiceRestart,
			Resource:  module.NamedResource(module.Service, fmt.Sprintf("svc-%02d", i)),
			NodeID:    "node-hub-1",
			NodeLocal: true,
		}
	}

	b.Run("BatchDecision64", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := range reqs {
				d := snap.Decide(reqs[j])
				if !d.Allow {
					b.Fatalf("unexpected deny on %d: %+v", j, d)
				}
			}
		}
	})
}
