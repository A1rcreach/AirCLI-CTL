package module

import (
	"strings"
	"testing"
)

type contractTestModule string

func (m contractTestModule) Name() string { return string(m) }
func (contractTestModule) Ops() []OpDef   { return nil }

func TestValidateContractsRejectsMissingDependency(t *testing.T) {
	err := ValidateContracts([]Module{contractTestModule("worker")}, []Contract{
		{Name: "worker", Requires: []string{"database"}},
	})
	if err == nil || !strings.Contains(err.Error(), "worker requires missing capability database") {
		t.Fatalf("missing dependency was accepted: %v", err)
	}
}

func TestValidateContractsRejectsDuplicateProvidersAndOwners(t *testing.T) {
	err := ValidateContracts(nil, []Contract{
		{Name: "first", Owns: []string{"rows"}, Provides: []string{"store"}},
		{Name: "second", Owns: []string{"rows"}, Provides: []string{"store"}},
	})
	if err == nil || !strings.Contains(err.Error(), "capability store provided by both") || !strings.Contains(err.Error(), "data rows owned by both") {
		t.Fatalf("duplicate ownership/provider was accepted: %v", err)
	}
}

func TestValidateContractsRejectsCycles(t *testing.T) {
	err := ValidateContracts(nil, []Contract{
		{Name: "first", Provides: []string{"first.capability"}, Requires: []string{"second.capability"}},
		{Name: "second", Provides: []string{"second.capability"}, Requires: []string{"first.capability"}},
	})
	if err == nil || !strings.Contains(err.Error(), "dependency cycle:") {
		t.Fatalf("dependency cycle was accepted: %v", err)
	}
}

func TestValidateContractsRequiresEveryModuleDeclaration(t *testing.T) {
	err := ValidateContracts([]Module{contractTestModule("undeclared")}, nil)
	if err == nil || !strings.Contains(err.Error(), "module has no contract: undeclared") {
		t.Fatalf("module without a contract was accepted: %v", err)
	}
}
