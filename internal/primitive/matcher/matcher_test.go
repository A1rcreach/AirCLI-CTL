package matcher

import (
	"slices"
	"testing"
)

func TestCompileAndMatches(t *testing.T) {
	specs := []Spec{
		{Name: "severity", Op: OpEqual, Value: "critical"},
		{Name: "env", Op: OpNotEqual, Value: "dev"},
		{Name: "topic", Op: OpRegex, Value: `node\.(offline|disk)`},
		{Name: "node", Op: OpNotRegex, Value: "canary-.*"},
	}
	ms, err := CompileAll(specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}

	good := Labels{"severity": "critical", "env": "prod", "topic": "node.offline", "node": "edge-1"}
	if !MatchesAll(ms, good) {
		t.Fatalf("expected good labels to match")
	}
	bad := Labels{"severity": "critical", "env": "prod", "topic": "node.offline", "node": "canary-1"}
	if MatchesAll(ms, bad) {
		t.Fatalf("expected canary node not to match")
	}
	partial := Labels{"severity": "critical", "env": "prod", "topic": "node.offline.extra", "node": "edge-1"}
	if MatchesAll(ms, partial) {
		t.Fatalf("expected anchored regex not to match partial prefix")
	}

	if _, err := Compile(Spec{Name: "x", Op: OpRegex, Value: "[unclosed"}); err == nil {
		t.Fatalf("expected invalid regex error")
	}
	if _, err := Compile(Spec{Name: "", Op: OpEqual, Value: "a"}); err == nil {
		t.Fatalf("expected empty name error")
	}
	if _, err := Compile(Spec{Name: "a", Op: Op("?"), Value: "b"}); err == nil {
		t.Fatalf("expected unknown op error")
	}
}

func TestEvaluateModes(t *testing.T) {
	mCrit, _ := Compile(Spec{Name: "severity", Op: OpEqual, Value: "critical"})
	mProd, _ := Compile(Spec{Name: "env", Op: OpEqual, Value: "prod"})
	rules := []Rule[string]{
		{Matchers: []Matcher{mCrit}, Continue: true, Value: "pager"},
		{Matchers: []Matcher{mProd}, Continue: false, Value: "ops-slack"},
		{Matchers: nil, Continue: false, Value: "fallback"},
	}
	labels := Labels{"severity": "critical", "env": "prod"}

	if got := Evaluate(rules, labels, FirstMatch); !slices.Equal(got, []string{"pager"}) {
		t.Fatalf("FirstMatch = %v", got)
	}
	if got := Evaluate(rules, labels, ContinueChain); !slices.Equal(got, []string{"pager", "ops-slack"}) {
		t.Fatalf("ContinueChain = %v", got)
	}
	if got := Evaluate(rules, labels, AllMatch); !slices.Equal(got, []string{"pager", "ops-slack", "fallback"}) {
		t.Fatalf("AllMatch = %v", got)
	}
}
