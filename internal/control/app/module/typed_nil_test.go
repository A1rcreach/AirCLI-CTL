package module

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestTypedHandlerTypedNilParams(t *testing.T) {
	called := false
	h := TypedHandler(func(c TypedCall[api.BackupIDParams]) (string, error) {
		called = true
		return c.Params.ID, nil
	})
	var nilP *api.BackupIDParams
	_, err := h(&Call{Params: nilP})
	if fault.KindOf(err) != fault.Internal {
		t.Fatalf("typed-nil params err=%v kind=%v, want fault.Internal", err, fault.KindOf(err))
	}
	if called {
		t.Fatal("handler must not run with typed-nil params")
	}
	if _, err := h(&Call{Params: nil}); fault.KindOf(err) != fault.Internal {
		t.Fatalf("untyped nil params err=%v, want fault.Internal", err)
	}
}

func TestTypedHandlerEmptyTypedNilNormalized(t *testing.T) {
	h := TypedHandler(func(c TypedCall[api.Empty]) (string, error) {
		if c.Params == nil {
			t.Fatal("expected non-nil *api.Empty")
		}
		return "ok", nil
	})
	var nilEmpty *api.Empty
	for name, p := range map[string]any{"untyped": nil, "typed": nilEmpty} {
		got, err := h(&Call{Params: p})
		if err != nil || got != "ok" {
			t.Fatalf("%s nil: got=(%v, %v) want (ok, nil)", name, got, err)
		}
	}
	if _, err := h(&Call{Params: (*api.BackupIDParams)(nil)}); fault.KindOf(err) != fault.Internal {
		t.Fatalf("typed-nil of another type err=%v, want fault.Internal", err)
	}
}

func TestTypedResourceLoaderTypedNilParams(t *testing.T) {
	called := false
	loader := TypedResourceLoader(func(_ context.Context, _ Caller, p *api.NameParams) (Resource, error) {
		called = true
		return NamedResource(Service, p.Name), nil
	})
	var nilP *api.NameParams
	if _, err := loader(context.Background(), Caller{}, nilP); fault.KindOf(err) != fault.Internal {
		t.Fatalf("typed-nil params err=%v kind=%v, want fault.Internal", err, fault.KindOf(err))
	}
	if called {
		t.Fatal("loader must not run with typed-nil params")
	}

	empty := TypedResourceLoader(func(_ context.Context, _ Caller, p *api.Empty) (Resource, error) {
		if p == nil {
			t.Fatal("expected non-nil *api.Empty")
		}
		return NamedResource(System, "sys"), nil
	})
	var nilEmpty *api.Empty
	if res, err := empty(context.Background(), Caller{}, nilEmpty); err != nil || res.ID != "sys" {
		t.Fatalf("typed-nil *api.Empty: got=(%+v, %v)", res, err)
	}
}
