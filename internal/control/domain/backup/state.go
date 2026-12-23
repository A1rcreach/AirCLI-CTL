package backup

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// IsTerminalRunState reports whether s is a terminal run state with no outgoing edges.
func IsTerminalRunState(s RunState) bool {
	switch s {
	case RunSucceeded, RunFailed, RunCancelled, RunInterrupted, RunSkipped:
		return true
	default:
		return false
	}
}

// TransitionRun enforces the deterministic run lifecycle state machine.
func TransitionRun(from RunState, ev RunEvent) (RunState, error) {
	switch from {
	case RunPending:
		switch ev {
		case EventStart:
			return RunRunning, nil
		case EventCancel:
			return RunCancelled, nil
		case EventSkip:
			return RunSkipped, nil
		case EventInterrupt:
			return RunInterrupted, nil
		}
	case RunRunning:
		switch ev {
		case EventSucceed:
			return RunSucceeded, nil
		case EventFail:
			return RunFailed, nil
		case EventCancel:
			return RunCancelled, nil
		case EventInterrupt:
			return RunInterrupted, nil
		}
	}
	return from, fault.New(fault.Invalid, "invalid backup run transition: %s + %s", from, ev)
}

// TransitionVerify validates a snapshot verify_state transition.
func TransitionVerify(from, to VerifyState) error {
	switch from {
	case VerifyUnverified:
		if to == VerifyIntegrity || to == VerifyFailed {
			return nil
		}
	case VerifyIntegrity:
		if to == VerifyIntegrity || to == VerifyRestore || to == VerifyFailed {
			return nil
		}
	case VerifyRestore:
		if to == VerifyRestore || to == VerifyFailed {
			return nil
		}
	case VerifyFailed:
		if to == VerifyIntegrity || to == VerifyFailed {
			return nil
		}
	}
	return fmt.Errorf("invalid snapshot verify transition: %s -> %s", from, to)
}
