package backup

import (
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// RunTransition declares the legal predecessor states and destination state for a RunEvent.
type RunTransition struct {
	Event RunEvent
	From  []RunState
	To    RunState
}

var runTransitions = map[RunEvent]RunTransition{
	EventStart:     {Event: EventStart, From: []RunState{RunPending}, To: RunRunning},
	EventSucceed:   {Event: EventSucceed, From: []RunState{RunRunning}, To: RunSucceeded},
	EventFail:      {Event: EventFail, From: []RunState{RunPending, RunRunning}, To: RunFailed},
	EventCancel:    {Event: EventCancel, From: []RunState{RunPending, RunRunning}, To: RunCancelled},
	EventInterrupt: {Event: EventInterrupt, From: []RunState{RunPending, RunRunning}, To: RunInterrupted},
	EventSkip:      {Event: EventSkip, From: []RunState{RunPending}, To: RunSkipped},
}

var verifyPredecessors = map[VerifyState][]VerifyState{
	VerifyIntegrity: {VerifyUnverified, VerifyIntegrity, VerifyFailed},
	VerifyRestore:   {VerifyIntegrity, VerifyRestore},
	VerifyFailed:    {VerifyUnverified, VerifyIntegrity, VerifyRestore, VerifyFailed},
}

// IsTerminalRunState reports whether s is a terminal run state with no outgoing edges.
func IsTerminalRunState(s RunState) bool {
	switch s {
	case RunSucceeded, RunFailed, RunCancelled, RunInterrupted, RunSkipped:
		return true
	default:
		return false
	}
}

// ResolveRunTransition returns the declarative predecessor/target rule for ev.
func ResolveRunTransition(ev RunEvent) (RunTransition, error) {
	tr, ok := runTransitions[ev]
	if !ok {
		return RunTransition{}, fault.New(fault.Invalid, "unknown backup run event: %s", ev)
	}
	tr.From = slices.Clone(tr.From)
	return tr, nil
}

// TransitionRun enforces the deterministic run lifecycle state machine.
func TransitionRun(from RunState, ev RunEvent) (RunState, error) {
	tr, err := ResolveRunTransition(ev)
	if err != nil {
		return from, err
	}
	if slices.Contains(tr.From, from) {
		return tr.To, nil
	}
	return from, fault.New(fault.Invalid, "invalid backup run transition: %s + %s", from, ev)
}

// ValidVerifyPredecessors returns the legal predecessor VerifyStates that may
// transition to target state to.
func ValidVerifyPredecessors(to VerifyState) ([]VerifyState, error) {
	preds, ok := verifyPredecessors[to]
	if !ok {
		return nil, fault.New(fault.Invalid, "invalid snapshot verify target state: %s", to)
	}
	return slices.Clone(preds), nil
}

// TransitionVerify validates a snapshot verify_state transition.
func TransitionVerify(from, to VerifyState) error {
	preds, err := ValidVerifyPredecessors(to)
	if err != nil {
		return fmt.Errorf("invalid snapshot verify transition: %s -> %s", from, to)
	}
	if slices.Contains(preds, from) {
		return nil
	}
	return fmt.Errorf("invalid snapshot verify transition: %s -> %s", from, to)
}
