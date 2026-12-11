package module

// Name names an interface a module provides or requires:
// "<module>.<role>", e.g. "service.catalog".
type Name string

// Contract is what a module declares to the composition root. The root
// wires modules from these declarations: it orders construction by
// Requires → Provides (a cycle or a missing provider is a startup error),
// hands each module only the repositories it Owns, lets it publish only
// the event sources it Emits and subscribes it to the sources it lists.
type Contract struct {
	Module string
	// Owns lists the port repositories (by interface name, e.g.
	// "ServiceRepo") only this module writes.
	Owns []string
	// Requires and Provides name interfaces (see Name).
	Requires []Name
	Provides []Name
	// Emits lists the event sources ("service" for "service.*") the
	// module publishes; Subscribes the sources it reacts to.
	Emits      []string
	Subscribes []string
}
