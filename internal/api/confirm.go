package api

// Confirm is the confirmation tier a web request of an operation must
// carry ("<tier>:<op>"); the control service enforces it, the CLI asks [y/N]
// itself. The control service's own operations declare it in their
// definitions; the host agent's operations, which the control service forwards,
// export it here in the operation table (Spec.Confirm).
type Confirm int

// Tiers.
const (
	// ConfirmNone: reads, self-service operations (the caller's own settings and
	// reading state), and the internal writes no account sends.
	ConfirmNone Confirm = iota
	// ConfirmStandard: ordinary create/change/delete; the console asks
	// once (a confirmation bubble).
	ConfirmStandard
	// ConfirmCritical: high-risk (privilege changes, the control
	// service's restart and rekey, the channel rotation); the console asks
	// with the gesture of ui.confirm_method (press and hold, or type).
	ConfirmCritical
)

func (c Confirm) String() string { return string(c.Tier()) }

// Tier is the wire form of this confirmation tier.
func (c Confirm) Tier() ConfirmTier {
	switch c {
	case ConfirmNone:
		return ConfirmTierNone
	case ConfirmStandard:
		return ConfirmTierStandard
	case ConfirmCritical:
		return ConfirmTierCritical
	}
	return ConfirmTier("invalid")
}

// Token is what a web request sends as confirm: "<tier>:<op>" ("" for
// ConfirmNone).
func (c Confirm) Token(op Op) string {
	if c == ConfirmNone {
		return ""
	}
	return c.String() + ":" + string(op)
}
