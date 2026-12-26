package api

import "fmt"

// Plane identifies which plane owns and serves an operation.
type Plane uint8

const (
	PlaneUnknown Plane = iota
	PlaneControl
	PlaneHost
)

// Valid reports whether p is a defined plane.
func (p Plane) Valid() bool { return p == PlaneControl || p == PlaneHost }

func (p Plane) String() string {
	switch p {
	case PlaneControl:
		return "control"
	case PlaneHost:
		return "host"
	default:
		return "unknown"
	}
}

// Locality identifies whether an operation executes on a specific node or
// globally on the Hub.
type Locality uint8

const (
	LocalityUnknown Locality = iota
	LocalityHubGlobal
	LocalityNodeLocal
)

// Valid reports whether l is a defined locality.
func (l Locality) Valid() bool { return l == LocalityHubGlobal || l == LocalityNodeLocal }

func (l Locality) String() string {
	switch l {
	case LocalityHubGlobal:
		return "hub_global"
	case LocalityNodeLocal:
		return "node_local"
	default:
		return "unknown"
	}
}

// Control reports whether the control plane owns op.
func (o Op) Control() bool {
	spec, ok := Ops[o]
	return ok && spec.Plane == PlaneControl
}

// NodeLocal reports whether op executes on a node. Hub-global operations
// ignore a remote NodeID and stay on the Hub.
func (o Op) NodeLocal() bool {
	spec, ok := Ops[o]
	return ok && spec.Locality == LocalityNodeLocal
}

// ValidateSpec verifies that a registered operation's explicit metadata is
// complete and internally consistent.
func ValidateSpec(op Op, s Spec) error {
	if op == "" {
		return fmt.Errorf("api: empty operation name")
	}
	if s.New == nil {
		return fmt.Errorf("api: %s missing params constructor", op)
	}
	if s.Result == nil {
		return fmt.Errorf("api: %s missing result type", op)
	}
	if !s.Plane.Valid() {
		return fmt.Errorf("api: %s missing or invalid Plane (%d)", op, s.Plane)
	}
	if !s.Locality.Valid() {
		return fmt.Errorf("api: %s missing or invalid Locality (%d)", op, s.Locality)
	}
	if !s.Effect.Valid() {
		return fmt.Errorf("api: %s missing or invalid Effect (%q)", op, s.Effect)
	}
	if s.Plane == PlaneHost && s.Locality != LocalityNodeLocal {
		return fmt.Errorf("api: %s is PlaneHost and must declare LocalityNodeLocal (got %s)", op, s.Locality)
	}
	if s.Plane == PlaneHost && s.Effect == EffectSelfService {
		return fmt.Errorf("api: %s is PlaneHost and cannot declare EffectSelfService", op)
	}
	if s.Session && !s.Stream {
		return fmt.Errorf("api: %s declares Session=true without Stream=true", op)
	}
	return nil
}

// ValidateOps verifies every registered operation in Ops.
func ValidateOps() error {
	for op, s := range Ops {
		if err := ValidateSpec(op, s); err != nil {
			return err
		}
	}
	return nil
}
