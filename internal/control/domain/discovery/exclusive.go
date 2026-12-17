package discovery

import "github.com/A1rcreach/AirCLI-CTL/internal/primitive/membership"

// The exclusivity rules (primitive/membership) as the control plane's
// adoption and registration (control/app/service) apply them: the same
// verdicts Resolve reaches.
type (
	// Unit is a compose project or a container by name.
	Unit = membership.Object
	// Owners are the services naming projects and containers.
	Owners = membership.Owners
	// Verdict is one unit's rule and claimant.
	Verdict = membership.Verdict
)

// Judge applies the exclusivity rules to units; verdicts are in units'
// order (Rule is RuleClaimed, RuleMember, RuleSplit or free).
func Judge(units []Unit, own Owners) []Verdict { return membership.Judge(units, own) }
