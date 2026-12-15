package api

// Confirm is the confirmation tier a web request of an operation must
// carry ("<tier>:<op>"); the CTL service enforces it, the CLI asks [y/N]
// itself. The CTL service's own operations declare it in their
// definitions; the daemon's operations, which the CTL service forwards,
// export it here in the operation table (Spec.Confirm).
type Confirm int

// Tiers.
const (
	// ConfirmNone: reads, self-service operations (the caller's own settings and
	// reading state), and the link-only writes no account sends.
	ConfirmNone Confirm = iota
	// ConfirmClick: ordinary create/change/delete; a click and a
	// confirmation bubble.
	ConfirmClick
	// ConfirmHold: high-risk (privilege changes, the CTL service's
	// restart and rekey, the link rotation); press and hold.
	ConfirmHold
)

func (c Confirm) String() string {
	switch c {
	case ConfirmNone:
		return "none"
	case ConfirmClick:
		return "click"
	case ConfirmHold:
		return "hold"
	}
	return "invalid"
}

// Token is what a web request sends as confirm: "<tier>:<op>" ("" for
// ConfirmNone).
func (c Confirm) Token(op Op) string {
	if c == ConfirmNone {
		return ""
	}
	return c.String() + ":" + string(op)
}
