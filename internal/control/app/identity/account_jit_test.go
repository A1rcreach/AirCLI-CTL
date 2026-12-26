package identity

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestDisableAndDeleteNotifyAccountEnded(t *testing.T) {
	t.Parallel()
	m, _ := newModule(t)
	ctx := context.Background()
	var ended []string
	m.OnAccountEnded = func(_ context.Context, account string) error {
		ended = append(ended, account)
		return nil
	}
	if _, err := m.change(true, func(a *port.Account) error { a.Disabled = true; return nil })(named(ctx, "bob", &api.NameParams{Name: "bob"})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.change(true, func(a *port.Account) error { return errDelete })(named(ctx, "alice", &api.NameParams{Name: "alice"})); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 2 || ended[0] != "bob" || ended[1] != "alice" {
		t.Fatalf("account end notifications = %v", ended)
	}
}
