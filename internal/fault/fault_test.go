package fault

import (
	"errors"
	"fmt"
	"testing"
)

func TestKinds(t *testing.T) {
	e := New(NotFound, "user %s", "bob")
	if e.Error() != "user bob" || !errors.Is(e, NotFound) || errors.Is(e, Conflict) || KindOf(e) != NotFound {
		t.Fatalf("New: %v", e)
	}
	w := fmt.Errorf("loading: %w", e)
	if KindOf(w) != NotFound {
		t.Error("kind lost through wrapping")
	}
	cause := errors.New("disk")
	c := New(CommandFailed, "run: %w", cause)
	if !errors.Is(c, cause) || KindOf(c) != CommandFailed {
		t.Error("cause or kind lost")
	}
	if KindOf(errors.New("plain")) != "" {
		t.Error("plain error has a kind")
	}
	if KindOf(fmt.Errorf("x: %w", SafetyCheck)) != SafetyCheck {
		t.Error("bare kind")
	}
}
