package caddy

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

func TestAdminValidateAndLoad(t *testing.T) {
	a, err := fakecaddy.Serve(t.TempDir() + "/admin.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	r := &Runtime{Admin: a.Socket}
	ctx := context.Background()
	if err := r.Validate(ctx, []byte("ok {\n}\n")); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(ctx, []byte("ok {\n\tinvalid-directive\n}\n")); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("invalid configuration: %v", err)
	}
	if err := r.Load(ctx, []byte("ok {\n}\n")); err != nil || a.Current() != "ok {\n}\n" {
		t.Fatalf("load: %v %q", err, a.Current())
	}
	a.SetFail(true)
	if err := r.Load(ctx, []byte("next {\n}\n")); fault.KindOf(err) != fault.Unit {
		t.Fatalf("failed load: %v", err)
	}
	if err := (&Runtime{Admin: a.Socket + ".missing"}).Load(ctx, nil); fault.KindOf(err) != fault.Unit {
		t.Fatalf("no admin socket: %v", err)
	}
}
