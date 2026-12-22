package policy

import "testing"

func TestRefKindAttrKeySyntax(t *testing.T) {
	for _, ok := range []string{
		"subject.groups",
		"subject.user",
		"subject.host",
		"context.via",
		"context.node",
		"context.now",
		"subject.team",
		"subject.cost-center.1",
		"resource.run_user",
		"resource.name",
	} {
		if _, err := refKind(ok); err != nil {
			t.Errorf("valid ref %q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"subject.",
		"resource.",
		"subject.Team",
		"resource.BadName",
		"subject.a b",
		"resource.a/b",
		"subject.1abc",
	} {
		if _, err := refKind(bad); err == nil {
			t.Errorf("invalid ref %q accepted", bad)
		}
	}
}
