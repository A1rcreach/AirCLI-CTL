package notify

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

func TestPolicySetRoutingContinueAndNoMatch(t *testing.T) {
	t.Parallel()
	routes := []Route{
		{
			ID: "r-low", Name: "low", Priority: 200, Enabled: true,
			Matchers:   []matcher.Spec{{Name: "env", Op: matcher.OpEqual, Value: "prod"}},
			ChannelIDs: []string{"ch-email"},
		},
		{
			ID: "r-high", Name: "high", Priority: 10, Enabled: true,
			Matchers:           []matcher.Spec{{Name: "severity", Op: matcher.OpEqual, Value: "critical"}},
			ChannelIDs:         []string{"ch-pager"},
			ContinueChain:      true,
			GroupBy:            []string{"topic", "node_id"},
			GroupWaitSec:       30,
			EscalateAfterSec:   300,
			EscalateChannelIDs: []string{"ch-mgr"},
		},
		{
			ID: "r-mid", Name: "mid", Priority: 50, Enabled: true,
			Matchers:   []matcher.Spec{{Name: "env", Op: matcher.OpEqual, Value: "prod"}},
			ChannelIDs: []string{"ch-slack"},
		},
	}

	ps, err := CompilePolicySet(routes, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	dec := ps.Evaluate("fp-1", matcher.Labels{"severity": "critical", "env": "prod", "topic": "disk", "node_id": "n1"}, nil, 1000)
	if len(dec.MatchedRouteIDs) != 2 || dec.MatchedRouteIDs[0] != "r-high" || dec.MatchedRouteIDs[1] != "r-mid" {
		t.Fatalf("MatchedRouteIDs = %v, want [r-high r-mid]", dec.MatchedRouteIDs)
	}
	if len(dec.ChannelIDs) != 2 || dec.ChannelIDs[0] != "ch-pager" || dec.ChannelIDs[1] != "ch-slack" {
		t.Fatalf("ChannelIDs = %v, want [ch-pager ch-slack]", dec.ChannelIDs)
	}
	if dec.GroupKey != "node_id=n1,topic=disk" {
		t.Fatalf("GroupKey = %q, want node_id=n1,topic=disk", dec.GroupKey)
	}
	if dec.EscalateAfterSec != 300 || len(dec.EscalateChannelIDs) != 1 || dec.EscalateChannelIDs[0] != "ch-mgr" {
		t.Fatalf("unexpected escalation plan: %+v", dec)
	}

	decNone := ps.Evaluate("fp-2", matcher.Labels{"env": "dev"}, nil, 1000)
	if len(decNone.MatchedRouteIDs) != 0 || len(decNone.ChannelIDs) != 0 {
		t.Fatalf("expected explicit no-match, got %+v", decNone)
	}
}

func TestPolicyValidationRejectsBadRegexAndWindows(t *testing.T) {
	t.Parallel()
	badRoute := Route{
		Name:       "bad-re",
		Matchers:   []matcher.Spec{{Name: "topic", Op: matcher.OpRegex, Value: "[unclosed"}},
		ChannelIDs: []string{"ch-1"},
	}
	if err := badRoute.Validate(); err == nil {
		t.Fatal("expected invalid RE2 regex to be rejected")
	}

	badSilence := Silence{
		Matchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "a"}},
		StartsAt: 200,
		EndsAt:   200,
	}
	if err := badSilence.Validate(); err == nil {
		t.Fatal("expected empty silence window to be rejected")
	}
}

func TestPolicySilenceBoundaryAndInhibitEqualLabels(t *testing.T) {
	t.Parallel()
	silences := []Silence{{
		ID:       "sil-1",
		Matchers: []matcher.Spec{{Name: "node_id", Op: matcher.OpEqual, Value: "n1"}},
		StartsAt: 1000,
		EndsAt:   2000,
	}}
	inhibits := []InhibitRule{{
		ID:             "inh-offline",
		Name:           "offline-inhibits-threshold",
		Enabled:        true,
		SourceMatchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "node.offline"}},
		TargetMatchers: []matcher.Spec{{Name: "topic", Op: matcher.OpRegex, Value: "node\\.threshold\\..*"}},
		EqualLabels:    []string{"node_id"},
	}}
	ps, err := CompilePolicySet(nil, silences, inhibits)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := ps.IsSilenced(matcher.Labels{"node_id": "n1"}, 999); ok {
		t.Error("should not be silenced before starts_at")
	}
	if id, ok := ps.IsSilenced(matcher.Labels{"node_id": "n1"}, 1000); !ok || id != "sil-1" {
		t.Error("should be silenced at starts_at")
	}
	if _, ok := ps.IsSilenced(matcher.Labels{"node_id": "n1"}, 2000); ok {
		t.Error("should not be silenced at ends_at")
	}

	sources := []ActiveSource{{Fingerprint: "fp-off-n1", Labels: matcher.Labels{"topic": "node.offline", "node_id": "n1"}}}
	if rid, sfp, ok := ps.IsInhibited("fp-cpu-n1", matcher.Labels{"topic": "node.threshold.cpu", "node_id": "n1"}, sources); !ok || rid != "inh-offline" || sfp != "fp-off-n1" {
		t.Fatalf("expected inhibition on n1, got ok=%v rid=%q sfp=%q", ok, rid, sfp)
	}
	if _, _, ok := ps.IsInhibited("fp-cpu-n2", matcher.Labels{"topic": "node.threshold.cpu", "node_id": "n2"}, sources); ok {
		t.Fatal("different node_id must NOT be inhibited")
	}
}
